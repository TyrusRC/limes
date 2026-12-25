use crate::{NetError, SystemResolver, host_matches_allowlist, resolve_vetted, vet_url};
use limes_core::ip::is_public_ip;
use reqwest::header::{HeaderMap, HeaderName, HeaderValue, LOCATION, RETRY_AFTER};
use reqwest::redirect::Policy;
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;
use url::{Host, Url};

const DEFAULT_DEADLINE: Duration = Duration::from_secs(15);
const DEFAULT_MAX_BODY_BYTES: usize = 1024 * 1024;
const USER_AGENT: &str = "limes-scanner";

/// Bounds for one request: a single deadline for connect, headers and body, and a cap on the body size.
#[derive(Debug, Clone)]
pub struct FetchLimits {
    pub deadline: Duration,
    pub max_body_bytes: usize,
}

impl Default for FetchLimits {
    fn default() -> Self {
        Self {
            deadline: DEFAULT_DEADLINE,
            max_body_bytes: DEFAULT_MAX_BODY_BYTES,
        }
    }
}

/// A response. Redirects are reported, never followed: `location` is the raw header for the caller to judge.
#[derive(Debug)]
pub struct Fetched {
    pub status: u16,
    pub location: Option<String>,
    /// The `Retry-After` header in seconds, when it was a plain number (an HTTP date is ignored).
    pub retry_after_seconds: Option<u64>,
    /// `x-ratelimit-remaining` and `x-ratelimit-reset` (seconds since 1970), when plain numbers.
    pub rate_limit_remaining: Option<u64>,
    pub rate_limit_reset: Option<u64>,
    pub body: Vec<u8>,
}

/// GET `raw_url` after vetting it, with the connection pinned to a vetted address of the URL's own host.
/// `headers` are sent as given and marked sensitive; they are never logged and never forwarded anywhere else.
pub async fn pinned_get(
    raw_url: &str,
    limits: &FetchLimits,
    headers: &[(&str, &str)],
) -> Result<Fetched, NetError> {
    pinned_request(raw_url, limits, headers, None, &|_| false).await
}

/// Like [`pinned_get`], but refused when `is_forbidden` holds for any address of the host, judged on the same answer
/// the connection is pinned to, so a name cannot move to a forbidden address between a check and the request.
pub async fn pinned_get_unless(
    raw_url: &str,
    limits: &FetchLimits,
    headers: &[(&str, &str)],
    is_forbidden: &(dyn Fn(IpAddr) -> bool + Send + Sync),
) -> Result<Fetched, NetError> {
    pinned_request(raw_url, limits, headers, None, is_forbidden).await
}

/// POST `body` to `raw_url` under the same rules as [`pinned_get`]. The caller sets `Content-Type` in `headers`
/// (for a form body: `application/x-www-form-urlencoded`).
pub async fn pinned_post(
    raw_url: &str,
    limits: &FetchLimits,
    headers: &[(&str, &str)],
    body: &[u8],
) -> Result<Fetched, NetError> {
    pinned_request(raw_url, limits, headers, Some(body), &|_| false).await
}

async fn pinned_request(
    raw_url: &str,
    limits: &FetchLimits,
    headers: &[(&str, &str)],
    body: Option<&[u8]>,
    is_forbidden: &(dyn Fn(IpAddr) -> bool + Send + Sync),
) -> Result<Fetched, NetError> {
    // One deadline covers the DNS lookup as well as the request.
    tokio::time::timeout(
        limits.deadline,
        pinned_request_unbounded(raw_url, limits, headers, body, is_forbidden),
    )
    .await
    .map_err(|_| NetError::Request("deadline exceeded".into()))?
}

async fn pinned_request_unbounded(
    raw_url: &str,
    limits: &FetchLimits,
    headers: &[(&str, &str)],
    body: Option<&[u8]>,
    is_forbidden: &(dyn Fn(IpAddr) -> bool + Send + Sync),
) -> Result<Fetched, NetError> {
    let url = vet_url(raw_url)?;
    // Caller headers and request bodies may carry credentials (an OIDC token request carries the client secret);
    // they never travel over cleartext http.
    if (!headers.is_empty() || body.is_some()) && url.scheme() != "https" {
        return Err(NetError::UrlRefused(
            "headers and bodies are only sent over https",
        ));
    }
    let addresses = match url.host() {
        Some(Host::Ipv4(address)) => vec![IpAddr::V4(address)],
        Some(Host::Ipv6(address)) => vec![IpAddr::V6(address)],
        Some(Host::Domain(domain)) => resolve_vetted(&SystemResolver, domain).await?,
        None => return Err(NetError::UrlRefused("no host")),
    };
    if addresses.iter().any(|address| is_forbidden(*address)) {
        return Err(NetError::UrlRefused("address not allowed"));
    }
    let address = *addresses.first().ok_or(NetError::DnsFailure)?;
    fetch_pinned(&url, address, limits, headers, body).await
}

/// GET `raw_url` with the connection pinned to `address` instead of what the URL's name resolves to: for asking
/// whether a server answers for a name it is not published under. The address must be public. The URL is vetted as
/// for [`pinned_get`], TLS is verified against the URL's name, and no header or body can be given.
pub async fn pinned_get_at(
    raw_url: &str,
    address: IpAddr,
    limits: &FetchLimits,
) -> Result<Fetched, NetError> {
    let url = vet_url(raw_url)?;
    // A literal address in the URL would be connected to as written, whatever the pin says.
    if !matches!(url.host(), Some(Host::Domain(_))) {
        return Err(NetError::UrlRefused("a host name is required"));
    }
    if !is_public_ip(address) {
        return Err(NetError::UrlRefused("address not allowed"));
    }
    fetch_pinned(&url, address, limits, &[], None).await
}

/// Like [`pinned_get`] for fixed third-party APIs: https on the default port only, and the host must be exactly one
/// label in front of an allowlisted suffix.
pub async fn allowlisted_get(
    raw_url: &str,
    allowed_suffixes: &[&str],
    limits: &FetchLimits,
    headers: &[(&str, &str)],
) -> Result<Fetched, NetError> {
    let url = vet_url(raw_url)?;
    if url.scheme() != "https" || url.port().is_some() {
        return Err(NetError::UrlRefused(
            "allowlisted requests are https on the default port only",
        ));
    }
    let host = url.host_str().ok_or(NetError::UrlRefused("no host"))?;
    if !host_matches_allowlist(host, allowed_suffixes) {
        return Err(NetError::NotAllowlisted);
    }
    pinned_get(raw_url, limits, headers).await
}

/// Headers the caller may not set: they would change routing or framing of the request.
const FORBIDDEN_HEADERS: &[&str] = &[
    "host",
    "content-length",
    "transfer-encoding",
    "connection",
    "upgrade",
    "te",
    "trailer",
    "expect",
];

/// A DNS resolver that always fails. reqwest consults the pinned override first and only falls back to its
/// resolver when the request host does not match the override, so this makes a mismatch an error instead of an
/// unpinned lookup.
struct RefuseUnpinnedLookup;

impl reqwest::dns::Resolve for RefuseUnpinnedLookup {
    fn resolve(&self, _name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        Box::pin(async { Err("unpinned dns lookup refused".into()) })
    }
}

fn build_client(
    host: &str,
    address: IpAddr,
    limits: &FetchLimits,
) -> Result<reqwest::Client, NetError> {
    reqwest::Client::builder()
        .redirect(Policy::none())
        .no_proxy()
        .resolve(host, SocketAddr::new(address, 0))
        .dns_resolver(std::sync::Arc::new(RefuseUnpinnedLookup))
        .timeout(limits.deadline)
        .user_agent(USER_AGENT)
        .build()
        .map_err(|_| NetError::Request("could not build the client".into()))
}

fn build_headers(headers: &[(&str, &str)]) -> Result<HeaderMap, NetError> {
    let mut header_map = HeaderMap::new();
    for (name, value) in headers {
        let name = HeaderName::from_bytes(name.as_bytes())
            .map_err(|_| NetError::UrlRefused("invalid header name"))?;
        if FORBIDDEN_HEADERS.contains(&name.as_str()) || name.as_str().starts_with("proxy-") {
            return Err(NetError::UrlRefused("header not allowed"));
        }
        let mut value = HeaderValue::from_str(value)
            .map_err(|_| NetError::UrlRefused("invalid header value"))?;
        value.set_sensitive(true);
        if header_map.insert(name, value).is_some() {
            return Err(NetError::UrlRefused("duplicate header"));
        }
    }
    Ok(header_map)
}

/// Sends the request to `address` (already vetted by the caller): a POST when `body` is given, a GET otherwise.
/// The URL's host is kept for TLS and the Host header, so certificate verification still checks the name.
pub(crate) async fn fetch_pinned(
    url: &Url,
    address: IpAddr,
    limits: &FetchLimits,
    headers: &[(&str, &str)],
    body: Option<&[u8]>,
) -> Result<Fetched, NetError> {
    let host = url.host_str().ok_or(NetError::UrlRefused("no host"))?;
    let client = build_client(host, address, limits)?;
    let header_map = build_headers(headers)?;

    let work = async {
        let request = match body {
            Some(payload) => client.post(url.clone()).body(payload.to_vec()),
            None => client.get(url.clone()),
        };
        let mut response = request
            .headers(header_map)
            .send()
            .await
            .map_err(|error| NetError::Request(error_kind(&error)))?;
        let status = response.status().as_u16();
        let location = response
            .headers()
            .get(LOCATION)
            .and_then(|value| value.to_str().ok())
            .map(str::to_owned);
        let retry_after_seconds = response
            .headers()
            .get(RETRY_AFTER)
            .and_then(|value| value.to_str().ok())
            .and_then(parse_retry_after);
        let number = |name: &str| {
            response
                .headers()
                .get(name)
                .and_then(|value| value.to_str().ok())
                .and_then(parse_retry_after)
        };
        let rate_limit_remaining = number("x-ratelimit-remaining");
        let rate_limit_reset = number("x-ratelimit-reset");
        let mut body = Vec::new();
        while let Some(chunk) = response
            .chunk()
            .await
            .map_err(|error| NetError::Request(error_kind(&error)))?
        {
            if body.len() + chunk.len() > limits.max_body_bytes {
                return Err(NetError::BodyTooLarge {
                    limit: limits.max_body_bytes,
                });
            }
            body.extend_from_slice(&chunk);
        }
        Ok(Fetched {
            status,
            location,
            retry_after_seconds,
            rate_limit_remaining,
            rate_limit_reset,
            body,
        })
    };
    tokio::time::timeout(limits.deadline, work)
        .await
        .map_err(|_| NetError::Request("deadline exceeded".into()))?
}

/// Seconds from a `Retry-After` value; only plain digits (at most 10) count, so a hostile header cannot overflow
/// or inject anything.
fn parse_retry_after(text: &str) -> Option<u64> {
    let text = text.trim();
    (!text.is_empty() && text.len() <= 10 && text.bytes().all(|byte| byte.is_ascii_digit()))
        .then(|| text.parse().ok())
        .flatten()
}

/// A short, value-free description of a transport error (the full error can embed the URL).
fn error_kind(error: &reqwest::Error) -> String {
    if error.is_timeout() {
        "timeout".into()
    } else if error.is_connect() {
        "connect failed".into()
    } else {
        "request failed".into()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retry_after_accepts_only_plain_seconds() {
        assert_eq!(parse_retry_after(" 120 "), Some(120));
        for bad in [
            "",
            "-1",
            "1e3",
            "Wed, 21 Oct 2026 07:28:00 GMT",
            "99999999999",
            "12 3",
        ] {
            assert_eq!(parse_retry_after(bad), None, "{bad:?}");
        }
    }
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    /// A one-shot HTTP server on loopback: serves `response` to each connection and counts the requests.
    async fn server(
        response: Vec<u8>,
        delay: Duration,
    ) -> (u16, std::sync::Arc<std::sync::atomic::AtomicUsize>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let requests = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counter = requests.clone();
        tokio::spawn(async move {
            loop {
                let Ok((mut socket, _)) = listener.accept().await else {
                    return;
                };
                counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let response = response.clone();
                tokio::spawn(async move {
                    let mut buffer = [0u8; 4096];
                    let _ = socket.read(&mut buffer).await;
                    tokio::time::sleep(delay).await;
                    let _ = socket.write_all(&response).await;
                });
            }
        });
        (port, requests)
    }

    fn http(status_line: &str, extra: &str, body: &str) -> Vec<u8> {
        format!("HTTP/1.1 {status_line}\r\nContent-Length: {}\r\nConnection: close\r\n{extra}\r\n{body}", body.len())
            .into_bytes()
    }

    // The target name is never resolved: the connection goes to the pinned loopback address.
    fn target(port: u16) -> Url {
        Url::parse(&format!("http://target.example:{port}/")).unwrap()
    }

    #[tokio::test]
    async fn returns_status_and_body_pinned_to_the_given_address() {
        let (port, _) = server(http("200 OK", "", "hello"), Duration::ZERO).await;
        let fetched = fetch_pinned(
            &target(port),
            "127.0.0.1".parse().unwrap(),
            &FetchLimits::default(),
            &[],
            None,
        )
        .await
        .unwrap();
        assert_eq!((fetched.status, fetched.body), (200, b"hello".to_vec()));
    }

    #[tokio::test]
    async fn redirects_are_reported_and_never_followed() {
        let (port, requests) = server(
            http(
                "302 Found",
                "Location: http://169.254.169.254/latest/meta-data/\r\n",
                "",
            ),
            Duration::ZERO,
        )
        .await;
        let fetched = fetch_pinned(
            &target(port),
            "127.0.0.1".parse().unwrap(),
            &FetchLimits::default(),
            &[],
            None,
        )
        .await
        .unwrap();
        assert_eq!(fetched.status, 302);
        assert_eq!(
            fetched.location.as_deref(),
            Some("http://169.254.169.254/latest/meta-data/")
        );
        assert_eq!(requests.load(std::sync::atomic::Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn oversized_bodies_are_refused() {
        let (port, _) = server(http("200 OK", "", &"x".repeat(10_000)), Duration::ZERO).await;
        let limits = FetchLimits {
            max_body_bytes: 1024,
            ..FetchLimits::default()
        };
        let result = fetch_pinned(
            &target(port),
            "127.0.0.1".parse().unwrap(),
            &limits,
            &[],
            None,
        )
        .await;
        assert!(matches!(
            result,
            Err(NetError::BodyTooLarge { limit: 1024 })
        ));
    }

    #[tokio::test]
    async fn a_slow_server_hits_the_deadline() {
        let (port, _) = server(http("200 OK", "", "late"), Duration::from_secs(5)).await;
        let limits = FetchLimits {
            deadline: Duration::from_millis(200),
            ..FetchLimits::default()
        };
        let result = fetch_pinned(
            &target(port),
            "127.0.0.1".parse().unwrap(),
            &limits,
            &[],
            None,
        )
        .await;
        assert!(matches!(result, Err(NetError::Request(_))));
    }

    #[tokio::test]
    async fn pinned_get_refuses_internal_targets_before_connecting() {
        let (port, requests) = server(http("200 OK", "", "secret"), Duration::ZERO).await;
        for raw in [
            format!("http://127.0.0.1:{port}/"),
            format!("http://localhost:{port}/"),
            format!("http://[::1]:{port}/"),
        ] {
            assert!(
                pinned_get(&raw, &FetchLimits::default(), &[])
                    .await
                    .is_err(),
                "{raw}"
            );
        }
        assert_eq!(requests.load(std::sync::atomic::Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn a_chosen_address_must_be_public_and_the_url_a_name() {
        let limits = FetchLimits::default();
        for (url, address) in [
            ("http://target.example/", "127.0.0.1"),
            ("http://target.example/", "10.0.0.1"),
            ("http://target.example/", "169.254.169.254"),
            ("http://93.184.216.34/", "93.184.216.34"),
        ] {
            let result = pinned_get_at(url, address.parse().unwrap(), &limits).await;
            assert!(
                matches!(result, Err(NetError::UrlRefused(_))),
                "{url} {address}"
            );
        }
    }

    #[tokio::test]
    async fn a_forbidden_address_is_refused_before_connecting() {
        let result = pinned_get_unless(
            "http://93.184.216.34/",
            &FetchLimits::default(),
            &[],
            &|_| true,
        )
        .await;
        assert!(matches!(
            result,
            Err(NetError::UrlRefused("address not allowed"))
        ));
    }

    #[tokio::test]
    async fn allowlisted_get_checks_scheme_port_and_host_before_any_request() {
        let limits = FetchLimits::default();
        let suffixes = ["example.com"];
        for raw in [
            "http://api.example.com/",
            "https://api.example.com:8443/",
            "https://example.com/",
            "https://a.b.example.com/",
            "https://evilexample.com/",
        ] {
            assert!(
                allowlisted_get(raw, &suffixes, &limits, &[]).await.is_err(),
                "{raw}"
            );
        }
    }

    #[tokio::test]
    async fn credentials_are_never_sent_over_cleartext_http() {
        let result = pinned_get(
            "http://example.com/",
            &FetchLimits::default(),
            &[("Authorization", "Bearer x")],
        )
        .await;
        assert!(matches!(
            result,
            Err(NetError::UrlRefused(
                "headers and bodies are only sent over https"
            ))
        ));
    }

    #[tokio::test]
    async fn a_post_body_is_never_sent_over_cleartext_http() {
        let result = pinned_post(
            "http://example.com/",
            &FetchLimits::default(),
            &[],
            b"client_secret=x",
        )
        .await;
        assert!(matches!(
            result,
            Err(NetError::UrlRefused(
                "headers and bodies are only sent over https"
            ))
        ));
    }

    #[tokio::test]
    async fn routing_and_framing_headers_and_duplicates_are_rejected() {
        for headers in [
            vec![("Host", "evil.example")],
            vec![("content-length", "1")],
            vec![("Transfer-Encoding", "chunked")],
            vec![("Connection", "close")],
            vec![("Proxy-Authorization", "x")],
            vec![("X-A", "1"), ("x-a", "2")],
        ] {
            assert!(build_headers(&headers).is_err(), "{headers:?}");
        }
        assert!(build_headers(&[("Authorization", "Bearer x"), ("X-Api-Key", "k")]).is_ok());
    }

    #[tokio::test]
    async fn a_host_that_does_not_match_the_pin_fails_instead_of_resolving() {
        let (port, requests) = server(http("200 OK", "", "leak"), Duration::ZERO).await;
        let client = build_client(
            "pinned.example",
            "127.0.0.1".parse().unwrap(),
            &FetchLimits::default(),
        )
        .unwrap();
        let result = client
            .get(format!("http://other.example:{port}/"))
            .send()
            .await;
        assert!(result.is_err());
        assert_eq!(requests.load(std::sync::atomic::Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn invalid_header_names_and_values_are_rejected() {
        let (port, _) = server(http("200 OK", "", "x"), Duration::ZERO).await;
        let address: IpAddr = "127.0.0.1".parse().unwrap();
        for bad in [("Bad Name", "v"), ("X-Ok", "line\r\nbreak")] {
            let result = fetch_pinned(
                &target(port),
                address,
                &FetchLimits::default(),
                &[bad],
                None,
            )
            .await;
            assert!(result.is_err(), "{bad:?}");
        }
    }

    #[tokio::test]
    async fn post_sends_the_body_and_headers_to_the_pinned_address() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let received = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut buffer = [0u8; 4096];
            let read = socket.read(&mut buffer).await.unwrap();
            socket.write_all(&http("200 OK", "", "done")).await.unwrap();
            String::from_utf8_lossy(&buffer[..read]).into_owned()
        });
        let fetched = fetch_pinned(
            &target(port),
            "127.0.0.1".parse().unwrap(),
            &FetchLimits::default(),
            &[("Content-Type", "application/x-www-form-urlencoded")],
            Some(b"code=abc&grant_type=authorization_code"),
        )
        .await
        .unwrap();
        let request = received.await.unwrap();
        assert_eq!(fetched.body, b"done");
        assert!(request.starts_with("POST / HTTP/1.1"), "{request}");
        assert!(request.contains("application/x-www-form-urlencoded"));
        assert!(request.ends_with("code=abc&grant_type=authorization_code"));
    }

    #[tokio::test]
    async fn pinned_post_refuses_internal_targets_and_cleartext_credentials() {
        let body = b"a=b";
        let limits = FetchLimits::default();
        for raw in [
            "http://127.0.0.1/",
            "https://localhost/",
            "https://10.0.0.1/",
        ] {
            assert!(pinned_post(raw, &limits, &[], body).await.is_err(), "{raw}");
        }
        let result = pinned_post(
            "http://example.com/",
            &limits,
            &[("Authorization", "Basic x")],
            body,
        )
        .await;
        assert!(matches!(result, Err(NetError::UrlRefused(_))));
    }
}
