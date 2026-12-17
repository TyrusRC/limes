use crate::{NetError, SystemResolver, host_matches_allowlist, resolve_vetted, vet_url};
use reqwest::header::{HeaderMap, HeaderName, HeaderValue, LOCATION};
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
    pub body: Vec<u8>,
}

/// GET `raw_url` after vetting it, with the connection pinned to a vetted address of the URL's own host.
/// `headers` are sent as given and marked sensitive; they are never logged and never forwarded anywhere else.
pub async fn pinned_get(
    raw_url: &str,
    limits: &FetchLimits,
    headers: &[(&str, &str)],
) -> Result<Fetched, NetError> {
    let url = vet_url(raw_url)?;
    let address = match url.host() {
        Some(Host::Ipv4(address)) => IpAddr::V4(address),
        Some(Host::Ipv6(address)) => IpAddr::V6(address),
        Some(Host::Domain(domain)) => {
            let vetted = resolve_vetted(&SystemResolver, domain).await?;
            *vetted.first().ok_or(NetError::DnsFailure)?
        }
        None => return Err(NetError::UrlRefused("no host")),
    };
    fetch_pinned(&url, address, limits, headers).await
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

/// Sends the request to `address` (already vetted by the caller). The URL's host is kept for TLS and the Host
/// header, so certificate verification still checks the name.
pub(crate) async fn fetch_pinned(
    url: &Url,
    address: IpAddr,
    limits: &FetchLimits,
    headers: &[(&str, &str)],
) -> Result<Fetched, NetError> {
    let host = url.host_str().ok_or(NetError::UrlRefused("no host"))?;
    let client = reqwest::Client::builder()
        .redirect(Policy::none())
        .no_proxy()
        .resolve(host, SocketAddr::new(address, 0))
        .timeout(limits.deadline)
        .user_agent(USER_AGENT)
        .build()
        .map_err(|_| NetError::Request("could not build the client".into()))?;

    let mut header_map = HeaderMap::new();
    for (name, value) in headers {
        let name = HeaderName::from_bytes(name.as_bytes())
            .map_err(|_| NetError::UrlRefused("invalid header name"))?;
        let mut value = HeaderValue::from_str(value)
            .map_err(|_| NetError::UrlRefused("invalid header value"))?;
        value.set_sensitive(true);
        header_map.insert(name, value);
    }

    let work = async {
        let mut response = client
            .get(url.clone())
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
            body,
        })
    };
    tokio::time::timeout(limits.deadline, work)
        .await
        .map_err(|_| NetError::Request("deadline exceeded".into()))?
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
        let result = fetch_pinned(&target(port), "127.0.0.1".parse().unwrap(), &limits, &[]).await;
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
        let result = fetch_pinned(&target(port), "127.0.0.1".parse().unwrap(), &limits, &[]).await;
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
    async fn invalid_header_names_and_values_are_rejected() {
        let (port, _) = server(http("200 OK", "", "x"), Duration::ZERO).await;
        let address: IpAddr = "127.0.0.1".parse().unwrap();
        for bad in [("Bad Name", "v"), ("X-Ok", "line\r\nbreak")] {
            let result =
                fetch_pinned(&target(port), address, &FetchLimits::default(), &[bad]).await;
            assert!(result.is_err(), "{bad:?}");
        }
    }
}
