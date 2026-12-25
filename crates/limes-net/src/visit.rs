//! One ordinary visit to a site's home page: a single HTTPS `GET /` on port 443, under the same address rules as
//! [`crate::pinned_get`], that also reports the TLS version and the certificate a visitor sees. No redirect is
//! followed, no body is read and no header or credential can be given.

use crate::{NetError, SystemResolver, resolve_vetted, vet_url};
use rustls::pki_types::ServerName;
use rustls_platform_verifier::BuilderVerifierExt;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use x509_parser::prelude::{FromDer, GeneralName, X509Certificate};

const DEADLINE: Duration = Duration::from_secs(20);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
/// Addresses tried until one accepts a connection (a host without IPv6 must still reach the IPv4 one).
const MAX_CONNECT_ATTEMPTS: usize = 3;
const MAX_HEAD_BYTES: usize = 64 * 1024;
const MAX_HEADERS: usize = 100;
const MAX_VALUE_CHARS: usize = 2048;
const MAX_NAMES: usize = 100;

/// What the certificate says about itself.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Certificate {
    pub subject_cn: String,
    pub issuer_cn: String,
    /// RFC 3339, UTC.
    pub not_after: String,
    pub sans: Vec<String>,
}

/// Why the certificate was not accepted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CertificateProblem {
    Expired,
    NameMismatch,
    Untrusted,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HomeVisit {
    /// TLS could not be set up with the certificate; nothing was sent.
    BadCertificate(CertificateProblem),
    Answered {
        tls_version: &'static str,
        certificate: Certificate,
        status: u16,
        /// Names in lower case; a repeated header's values are joined with `, `.
        headers: Vec<(String, String)>,
    },
}

/// Visits `https://{host}/`. `host` must be a DNS name whose every address is public.
pub async fn visit_home_page(host: &str) -> Result<HomeVisit, NetError> {
    let url = vet_url(&format!("https://{host}/"))?;
    let Some(url::Host::Domain(name)) = url.host() else {
        return Err(NetError::UrlRefused("a host name is required"));
    };
    let name = name.to_owned();
    tokio::time::timeout(DEADLINE, async move {
        let mut addresses = resolve_vetted(&SystemResolver, &name).await?;
        addresses.sort_by_key(IpAddr::is_ipv6);
        visit(&name, &addresses).await
    })
    .await
    .map_err(|_| NetError::Request("deadline exceeded".into()))?
}

fn failed(what: &str) -> NetError {
    NetError::Request(what.into())
}

async fn connect(addresses: &[IpAddr]) -> Result<TcpStream, NetError> {
    for address in addresses.iter().take(MAX_CONNECT_ATTEMPTS) {
        let target = SocketAddr::new(*address, 443);
        if let Ok(Ok(stream)) =
            tokio::time::timeout(CONNECT_TIMEOUT, TcpStream::connect(target)).await
        {
            return Ok(stream);
        }
    }
    Err(failed("connect failed"))
}

async fn visit(host: &str, addresses: &[IpAddr]) -> Result<HomeVisit, NetError> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .and_then(BuilderVerifierExt::with_platform_verifier)
        .map_err(|_| failed("could not build the client"))?
        .with_no_client_auth();
    let server_name =
        ServerName::try_from(host.to_owned()).map_err(|_| NetError::UrlRefused("bad host name"))?;
    let stream = connect(addresses).await?;
    let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
    let mut tls = match connector.connect(server_name, stream).await {
        Ok(tls) => tls,
        Err(error) => {
            let problem = error
                .get_ref()
                .and_then(|inner| inner.downcast_ref::<rustls::Error>())
                .and_then(certificate_problem);
            return problem
                .map(HomeVisit::BadCertificate)
                .ok_or_else(|| failed("tls handshake failed"));
        }
    };
    let (_, connection) = tls.get_ref();
    let tls_version = match connection.protocol_version() {
        Some(rustls::ProtocolVersion::TLSv1_3) => "TLSv1.3",
        Some(rustls::ProtocolVersion::TLSv1_2) => "TLSv1.2",
        _ => return Err(failed("unknown tls version")),
    };
    let certificate = connection
        .peer_certificates()
        .and_then(<[_]>::first)
        .and_then(|der| parse_certificate(der))
        .ok_or_else(|| failed("unreadable certificate"))?;

    let request = format!(
        "GET / HTTP/1.1\r\nHost: {host}\r\nUser-Agent: limes-vendor-monitor\r\nAccept: text/html\r\n\
         Connection: close\r\n\r\n"
    );
    tls.write_all(request.as_bytes())
        .await
        .map_err(|_| failed("request failed"))?;
    let mut head = Vec::new();
    let mut chunk = [0u8; 4096];
    while !head.windows(4).any(|window| window == b"\r\n\r\n") {
        let read = tls
            .read(&mut chunk)
            .await
            .map_err(|_| failed("request failed"))?;
        if read == 0 || head.len() + read > MAX_HEAD_BYTES {
            return Err(failed("no usable response"));
        }
        head.extend_from_slice(&chunk[..read]);
    }
    let (status, headers) = parse_head(&head).ok_or_else(|| failed("no usable response"))?;
    Ok(HomeVisit::Answered {
        tls_version,
        certificate,
        status,
        headers,
    })
}

fn certificate_problem(error: &rustls::Error) -> Option<CertificateProblem> {
    use rustls::CertificateError as Cert;
    let rustls::Error::InvalidCertificate(reason) = error else {
        return None;
    };
    Some(match reason {
        Cert::Expired | Cert::ExpiredContext { .. } => CertificateProblem::Expired,
        Cert::NotValidForName | Cert::NotValidForNameContext { .. } => {
            CertificateProblem::NameMismatch
        }
        _ => CertificateProblem::Untrusted,
    })
}

/// Keeps printable text only, capped: everything here is the other side's to choose.
fn clean(text: &str) -> String {
    text.chars()
        .filter(|character| !character.is_control())
        .take(MAX_VALUE_CHARS)
        .collect()
}

fn parse_certificate(der: &[u8]) -> Option<Certificate> {
    let (_, parsed) = X509Certificate::from_der(der).ok()?;
    let common_name = |name: &x509_parser::x509::X509Name<'_>| {
        name.iter_common_name()
            .next()
            .and_then(|attribute| attribute.as_str().ok())
            .map(clean)
            .unwrap_or_default()
    };
    let expires = parsed.validity().not_after.to_datetime();
    let sans = parsed
        .subject_alternative_name()
        .ok()
        .flatten()
        .map(|extension| {
            extension
                .value
                .general_names
                .iter()
                .filter_map(|name| match name {
                    GeneralName::DNSName(dns) => Some(clean(dns)),
                    _ => None,
                })
                .take(MAX_NAMES)
                .collect()
        })
        .unwrap_or_default();
    Some(Certificate {
        subject_cn: common_name(parsed.subject()),
        issuer_cn: common_name(parsed.issuer()),
        not_after: format!(
            "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
            expires.year(),
            u8::from(expires.month()),
            expires.day(),
            expires.hour(),
            expires.minute(),
            expires.second()
        ),
        sans,
    })
}

/// The status line and headers of an HTTP/1 response head.
fn parse_head(head: &[u8]) -> Option<(u16, Vec<(String, String)>)> {
    let end = head.windows(4).position(|window| window == b"\r\n\r\n")?;
    let text = String::from_utf8_lossy(&head[..end]);
    let mut lines = text.split("\r\n");
    let mut status_line = lines.next()?.split(' ');
    if !status_line.next()?.starts_with("HTTP/1.") {
        return None;
    }
    let status: u16 = status_line.next()?.parse().ok()?;
    let mut headers: Vec<(String, String)> = Vec::new();
    for line in lines {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        let name = clean(&name.trim().to_ascii_lowercase());
        let value = clean(value.trim());
        if let Some((_, existing)) = headers.iter_mut().find(|(known, _)| *known == name) {
            *existing = clean(&format!("{existing}, {value}"));
        } else if headers.len() < MAX_HEADERS {
            headers.push((name, value));
        }
    }
    Some((status, headers))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_response_head_is_read_and_hostile_values_are_bounded() {
        let long = "a".repeat(5000);
        let head = format!(
            "HTTP/1.1 301 Moved\r\nLocation: https://www.example.com/\r\nX-A: 1\r\nx-a: 2\r\n\
             X-Long: {long}\r\nnot a header\r\n\r\nbody"
        );
        let (status, headers) = parse_head(head.as_bytes()).unwrap();
        assert_eq!(status, 301);
        assert_eq!(headers[0].1, "https://www.example.com/");
        assert_eq!(headers[1], ("x-a".into(), "1, 2".into()));
        assert_eq!(headers[2].1.len(), MAX_VALUE_CHARS);
        assert_eq!(parse_head(b"SSH-2.0 x\r\n\r\n"), None);
        assert_eq!(parse_head(b"HTTP/1.1 200 OK\r\n"), None);
    }

    #[tokio::test]
    async fn internal_and_literal_targets_are_refused() {
        for host in ["localhost", "127.0.0.1", "10.0.0.1", "printer.local"] {
            assert!(visit_home_page(host).await.is_err(), "{host}");
        }
    }

    #[tokio::test]
    #[ignore = "needs the network"]
    async fn a_real_site_is_visited() {
        let HomeVisit::Answered {
            certificate,
            status,
            ..
        } = visit_home_page("example.com").await.unwrap()
        else {
            panic!("certificate refused");
        };
        assert!(status < 500);
        assert!(certificate.not_after.ends_with('Z') && !certificate.sans.is_empty());
    }

    #[tokio::test]
    #[ignore = "needs the network"]
    async fn a_bad_certificate_is_named() {
        for (host, problem) in [
            ("expired.badssl.com", CertificateProblem::Expired),
            ("wrong.host.badssl.com", CertificateProblem::NameMismatch),
            ("self-signed.badssl.com", CertificateProblem::Untrusted),
        ] {
            assert_eq!(
                visit_home_page(host).await.unwrap(),
                HomeVisit::BadCertificate(problem),
                "{host}"
            );
        }
    }
}
