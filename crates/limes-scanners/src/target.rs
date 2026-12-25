//! Validated scan targets. Every argument builder takes these types, so no raw string can reach an argv.

use std::fmt;
use std::net::IpAddr;
use std::path::Path;

use crate::error::TargetError;

const MAX_HOSTNAME_BYTES: usize = 253;
const MAX_LABEL_BYTES: usize = 63;
const MAX_URL_BYTES: usize = 2048;
const MAX_PATH_BYTES: usize = 4096;
/// Characters refused in a URL on top of whitespace and controls. `&` and `;` are allowed: real query strings use
/// them and argv never goes through a shell.
const URL_FORBIDDEN_CHARACTERS: &str = "`<>|^{}'\"\\";

/// Rejects empty, oversized, non-printable-ASCII (whitespace, controls, non-ASCII) and dash-leading values.
fn check_plain(raw: &str, max_bytes: usize) -> Result<(), TargetError> {
    if raw.is_empty() {
        return Err(TargetError::Empty);
    }
    if raw.len() > max_bytes {
        return Err(TargetError::TooLong { max: max_bytes });
    }
    if raw.starts_with('-') {
        return Err(TargetError::LeadingDash);
    }
    if !raw.chars().all(|character| character.is_ascii_graphic()) {
        return Err(TargetError::ForbiddenCharacter);
    }
    Ok(())
}

/// A lowercase ASCII DNS name (letters, digits, hyphens, dots; IDNs must be given as punycode).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Hostname(String);

impl Hostname {
    pub fn parse(raw: &str) -> Result<Self, TargetError> {
        check_plain(raw, MAX_HOSTNAME_BYTES)?;
        let name = raw.strip_suffix('.').unwrap_or(raw).to_ascii_lowercase();
        if name.parse::<IpAddr>().is_ok() {
            return Err(TargetError::Invalid("hostname"));
        }
        let is_valid_label = |label: &str| {
            (1..=MAX_LABEL_BYTES).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
        };
        if name.split('.').all(is_valid_label) {
            Ok(Self(name))
        } else {
            Err(TargetError::Invalid("hostname"))
        }
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for Hostname {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

/// An IPv4 or IPv6 address without zone identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct IpAddress(IpAddr);

impl IpAddress {
    pub fn parse(raw: &str) -> Result<Self, TargetError> {
        check_plain(raw, MAX_HOSTNAME_BYTES)?;
        raw.parse()
            .map(Self)
            .map_err(|_| TargetError::Invalid("IP address"))
    }

    pub fn as_ip(&self) -> IpAddr {
        self.0
    }
}

impl fmt::Display for IpAddress {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(formatter)
    }
}

/// Either kind of host target.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Host {
    Name(Hostname),
    Address(IpAddress),
}

impl Host {
    /// The DNS name, or `None` for an address target.
    pub fn name(&self) -> Option<&Hostname> {
        match self {
            Self::Name(name) => Some(name),
            Self::Address(_) => None,
        }
    }
}

impl fmt::Display for Host {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Name(name) => name.fmt(formatter),
            Self::Address(address) => address.fmt(formatter),
        }
    }
}

/// An `http` or `https` URL without userinfo, whitespace, controls, backslashes, quotes, backticks, `<`, `>`,
/// `|`, `^`, `{` or `}`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Url(String);

impl Url {
    pub fn parse(raw: &str) -> Result<Self, TargetError> {
        check_plain(raw, MAX_URL_BYTES)?;
        if raw.contains(|character| URL_FORBIDDEN_CHARACTERS.contains(character)) {
            return Err(TargetError::ForbiddenCharacter);
        }
        let host = url_host(raw).ok_or(TargetError::Invalid("URL"))?;
        if host.parse::<IpAddr>().is_err() {
            Hostname::parse(host)?;
        }
        Ok(Self(raw.to_owned()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for Url {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

/// An absolute path of a file the caller created (target lists, header files, output directories).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FilePath(String);

impl FilePath {
    pub fn parse(path: &Path) -> Result<Self, TargetError> {
        let text = path.to_str().ok_or(TargetError::ForbiddenCharacter)?;
        check_plain(text, MAX_PATH_BYTES)?;
        if !path.is_absolute() {
            return Err(TargetError::Invalid("absolute path"));
        }
        Ok(Self(text.to_owned()))
    }
}

impl fmt::Display for FilePath {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

/// The host part of an `http(s)` URL, or `None` if the URL has another scheme, userinfo, a backslash or a bad
/// port. IPv6 literals are returned without brackets.
pub(crate) fn url_host(raw: &str) -> Option<&str> {
    let (scheme, rest) = raw.split_once("://")?;
    if !scheme.eq_ignore_ascii_case("http") && !scheme.eq_ignore_ascii_case("https") {
        return None;
    }
    let authority = rest.split(['/', '?', '#']).next()?;
    if authority.contains(['@', '\\']) {
        return None;
    }
    let (host, port) = match authority.strip_prefix('[') {
        Some(bracketed) => {
            let (address, tail) = bracketed.split_once(']')?;
            (
                address,
                tail.strip_prefix(':')
                    .or_else(|| tail.is_empty().then_some("")),
            )
        }
        None => match authority.rsplit_once(':') {
            Some((host, port)) => (host, Some(port)),
            None => (authority, Some("")),
        },
    };
    let port = port?;
    let has_valid_port = port.is_empty() || port.parse::<u16>().is_ok_and(|number| number != 0);
    (!host.is_empty() && has_valid_port).then_some(host)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hostname_is_lowercased_and_loses_trailing_dot() {
        assert_eq!(
            Hostname::parse("WWW.Example.COM.").unwrap().as_str(),
            "www.example.com"
        );
    }

    #[test]
    fn hostname_rejects_hostile_values() {
        let hostile = [
            "",
            "-evil.com",
            "a b.com",
            "a\tb.com",
            "a\nb.com",
            "a\u{0}b.com",
            "a\u{202E}b.com",
            "ex\\ample.com",
            "ex;ample.com",
            "ex$(id).com",
            "a|b.com",
            "a&b.com",
            "`id`.com",
            "a'b.com",
            "*.example.com",
            "a..com",
            "-a.com",
            "a-.com",
            "exämple.com",
            "1.2.3.4",
            "::1",
            "a_b.com",
        ];
        for value in hostile {
            assert!(Hostname::parse(value).is_err(), "accepted {value:?}");
        }
        assert!(Hostname::parse(&"a".repeat(64)).is_err());
        assert!(Hostname::parse(&format!("{}.com", "a.".repeat(130))).is_err());
    }

    #[test]
    fn ip_address_accepts_both_families_and_rejects_the_rest() {
        assert_eq!(
            IpAddress::parse("93.184.216.34").unwrap().to_string(),
            "93.184.216.34"
        );
        assert!(IpAddress::parse("2606:2800:220:1::1").is_ok());
        for value in [
            "-1.2.3.4",
            "1.2.3.4 ",
            "fe80::1%eth0",
            "1.2.3",
            "example.com",
            "1.2.3.4;id",
        ] {
            assert!(IpAddress::parse(value).is_err(), "accepted {value:?}");
        }
    }

    #[test]
    fn url_accepts_plain_http_and_https() {
        for value in [
            "https://example.com",
            "http://example.com:8080/a/b?x=1#f",
            "https://example.com/a?x=1&y=2",
            "https://example.com/a;jsessionid=1?x=1&y=2;z=3",
            "https://[2606:2800::1]:443/",
        ] {
            assert!(Url::parse(value).is_ok(), "rejected {value:?}");
        }
    }

    #[test]
    fn url_rejects_hostile_values() {
        let hostile = [
            "",
            "-o /tmp/x",
            "ftp://example.com",
            "file:///etc/passwd",
            "javascript:alert(1)",
            "example.com",
            "https://exa mple.com",
            "https://example.com/a\tb",
            "https://example.com/\n",
            "https://example.com/\\x",
            "https://user:pw@example.com",
            "https://example.com@evil.com",
            "https://example.com/'x",
            "https://example.com/\"x",
            "https://example.com/`id`",
            "https://example.com/{x}",
            "https://example.com/<x>",
            "https://example.com/^x",
            "https://example.com/|x",
            "https://example.com/\u{202E}",
            "https://example.com:0/",
            "https://example.com:99999/",
            "https:///path",
            "https://",
            "https://-evil.com",
        ];
        for value in hostile {
            assert!(Url::parse(value).is_err(), "accepted {value:?}");
        }
    }

    #[test]
    fn file_path_must_be_absolute_and_plain() {
        assert!(FilePath::parse(Path::new("/work/job-1/targets.txt")).is_ok());
        for value in ["targets.txt", "-o", "/work/a b", "/work/a\nb", ""] {
            assert!(
                FilePath::parse(Path::new(value)).is_err(),
                "accepted {value:?}"
            );
        }
    }

    #[test]
    fn url_host_extracts_only_the_real_host() {
        assert_eq!(url_host("https://Example.com:8443/x"), Some("Example.com"));
        assert_eq!(url_host("http://[::1]:80/"), Some("::1"));
        assert_eq!(url_host("https://example.com@evil.com/"), None);
        assert_eq!(url_host("https://evil.com\\@example.com/"), None);
        assert_eq!(url_host("gopher://example.com/"), None);
    }
}
