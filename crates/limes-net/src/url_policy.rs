use crate::NetError;
use limes_core::ip::is_public_ip;
use url::{Host, Url};

const MAX_URL_LEN: usize = 2048;
/// Suffixes of names that are internal by convention; they never resolve on the public internet.
const INTERNAL_SUFFIXES: &[&str] = &[
    "localhost",
    "local",
    "internal",
    "lan",
    "home",
    "corp",
    "intranet",
    "private",
    "arpa",
];

/// Parses `raw` and refuses anything an outbound request must not touch.
pub fn vet_url(raw: &str) -> Result<Url, NetError> {
    if raw.len() > MAX_URL_LEN {
        return Err(NetError::UrlRefused("too long"));
    }
    // Browsers and `url` treat a backslash like a slash; parsers downstream may not, so refuse it outright.
    if raw
        .chars()
        .any(|c| c == '\\' || c.is_control() || c.is_whitespace())
    {
        return Err(NetError::UrlRefused(
            "backslash, whitespace or control character",
        ));
    }
    let url = Url::parse(raw).map_err(|_| NetError::UrlRefused("not a valid url"))?;
    if !matches!(url.scheme(), "http" | "https") {
        return Err(NetError::UrlRefused("scheme must be http or https"));
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err(NetError::UrlRefused("credentials in the url"));
    }
    match url.host() {
        None => Err(NetError::UrlRefused("no host")),
        Some(Host::Ipv4(address)) if !is_public_ip(address.into()) => {
            Err(NetError::HostRefused("non-public address"))
        }
        Some(Host::Ipv6(address)) if !is_public_ip(address.into()) => {
            Err(NetError::HostRefused("non-public address"))
        }
        Some(Host::Domain(domain)) => vet_domain(domain).map(|()| url.clone()),
        Some(_) => Ok(url),
    }
}

/// An out-of-band server as it is handed to nuclei: the `https` origin of a public host, or `None`. The host is
/// letters, digits, dots and hyphens, or a bracketed IPv6 address: nuclei reads a comma as a list of servers, which a
/// URL parser lets through.
pub fn vet_oob_origin(raw: &str) -> Option<String> {
    let url = vet_url(raw).ok()?;
    let is_plain_host = match url.host()? {
        Host::Domain(name) => name.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || b".-".contains(&byte)
        }),
        Host::Ipv4(_) | Host::Ipv6(_) => true,
    };
    let is_origin = url.scheme() == "https"
        && url.path() == "/"
        && url.query().is_none()
        && url.fragment().is_none();
    let origin = url.as_str().trim_end_matches('/');
    (is_plain_host && is_origin && origin.len() <= 300).then(|| origin.to_owned())
}

fn vet_domain(domain: &str) -> Result<(), NetError> {
    let name = domain.trim_end_matches('.');
    if !name.contains('.') {
        return Err(NetError::HostRefused("single-label name"));
    }
    let top_level = name.rsplit('.').next().unwrap_or_default();
    if INTERNAL_SUFFIXES.contains(&top_level) {
        return Err(NetError::HostRefused("internal name"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn refused(raw: &str) -> bool {
        vet_url(raw).is_err()
    }

    #[test]
    fn ordinary_public_urls_pass() {
        for raw in [
            "https://example.com/",
            "http://sub.example.co.uk:8080/a?b=c",
            "https://8.8.8.8/",
            "https://[2606:4700:4700::1111]/",
        ] {
            assert!(vet_url(raw).is_ok(), "{raw}");
        }
    }

    #[test]
    fn non_http_schemes_are_refused() {
        for raw in [
            "ftp://example.com/",
            "file:///etc/passwd",
            "gopher://example.com/",
            "javascript:alert(1)",
            "data:text/plain,x",
        ] {
            assert!(refused(raw), "{raw}");
        }
    }

    #[test]
    fn an_oob_server_is_one_public_https_origin() {
        assert_eq!(
            vet_oob_origin("https://OOB.Example.com/").as_deref(),
            Some("https://oob.example.com")
        );
        assert_eq!(
            vet_oob_origin("https://[2606:4700::1111]:8443").as_deref(),
            Some("https://[2606:4700::1111]:8443")
        );
        for refused in [
            "http://oob.example.com",
            "https://oob.example.com,evil.example.com",
            "https://a,b.example.com",
            "https://oob_x.example.com",
            "https://127.0.0.1",
            "https://10.0.0.1",
            "https://[::1]",
            "https://[fd00::1]",
            "https://oob.internal",
            "https://user:pw@oob.example.com",
            "https://oob.example.com/path",
            "https://oob.example.com?x=1",
            "oob.example.com",
        ] {
            assert_eq!(vet_oob_origin(refused), None, "{refused}");
        }
    }

    #[test]
    fn credentials_backslashes_and_control_characters_are_refused() {
        for raw in [
            "https://user:pass@example.com/",
            "https://user@example.com/",
            "https://example.com\\@evil.com/",
            "https://example.com/\r\nHost: evil",
            "https://exa mple.com/",
            "https://example.com/\t",
        ] {
            assert!(refused(raw), "{raw:?}");
        }
    }

    #[test]
    fn internal_and_single_label_names_are_refused() {
        for raw in [
            "http://localhost/",
            "http://intranet/",
            "http://db.internal/",
            "http://printer.local/",
            "http://x.lan/",
            "http://localhost./",
            "http://foo.localhost/",
            "http://1.0.0.127.in-addr.arpa/",
        ] {
            assert!(refused(raw), "{raw}");
        }
    }

    #[test]
    fn non_public_ip_literals_in_any_notation_are_refused() {
        for raw in [
            "http://127.0.0.1/",
            "http://127.1/",
            "http://2130706433/",
            "http://0x7f000001/",
            "http://017700000001/",
            "http://169.254.169.254/latest/meta-data/",
            "http://10.0.0.1/",
            "http://[::1]/",
            "http://[::ffff:127.0.0.1]/",
            "http://[fe80::1]/",
            "http://0.0.0.0/",
        ] {
            assert!(refused(raw), "{raw}");
        }
    }

    #[test]
    fn overlong_urls_are_refused() {
        assert!(refused(&format!(
            "https://example.com/{}",
            "a".repeat(MAX_URL_LEN)
        )));
    }
}
