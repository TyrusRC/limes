//! Small pure checks on request header values that the machine interfaces (`/mcp` and `/api`) share, so the two
//! cannot disagree on what a host, an origin or a bearer header means.

use std::str::FromStr;

const MAX_PORT_DIGITS: usize = 5;
const BEARER_SCHEME: &str = "bearer";

/// The host name of an `Authority`-shaped value (a `Host` header, or the authority of an `Origin`), lower-cased and
/// without port. A value that is not a valid authority (a non-numeric port, a space, text after the host) gives
/// `None`, and so is never allowed. User information (`name:pass@`) is not part of the host.
pub fn host_of(authority: &str) -> Option<String> {
    // User information has no place in a Host or Origin value, and the `http` parser lets a non-numeric port
    // through, so both are checked here.
    if authority.contains('@') {
        return None;
    }
    let parsed = http::uri::Authority::from_str(authority).ok()?;
    let host = parsed.host();
    let rest = authority.get(host.len()..)?;
    let port_is_valid = match rest.strip_prefix(':') {
        None => rest.is_empty(),
        Some(port) => {
            (1..=MAX_PORT_DIGITS).contains(&port.len()) && port.bytes().all(|b| b.is_ascii_digit())
        }
    };
    port_is_valid.then(|| host.to_ascii_lowercase())
}

/// Whether the host of `authority` is one of `allowed` (compared without port, case-insensitively).
pub fn is_allowed_host(allowed: &[String], authority: &str) -> bool {
    let Some(name) = host_of(authority) else {
        return false;
    };
    allowed
        .iter()
        .any(|host| host_of(host).is_some_and(|allowed_name| allowed_name == name))
}

/// Whether an `Origin` header value names one of our own hosts.
pub fn is_allowed_origin(allowed: &[String], origin: &str) -> bool {
    origin
        .split_once("://")
        .is_some_and(|(_, authority)| is_allowed_host(allowed, authority))
}

/// The token of an `Authorization: Bearer <token>` header value; any other scheme gives `None`.
pub fn bearer_token(authorization: &str) -> Option<&str> {
    let (scheme, token) = authorization.split_once(' ')?;
    scheme
        .eq_ignore_ascii_case(BEARER_SCHEME)
        .then_some(token.trim())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hosts_compare_without_port_and_case() {
        let allowed = vec!["limes.example.com".to_owned(), "[::1]".to_owned()];
        assert!(is_allowed_host(&allowed, "LIMES.example.com:8443"));
        assert!(is_allowed_host(&allowed, "[::1]:8080"));
        assert!(!is_allowed_host(&allowed, "evil.example.com"));
        assert!(!is_allowed_host(&allowed, "limes.example.com.evil.com"));
        assert!(!is_allowed_host(&allowed, ""));
    }

    #[test]
    fn malformed_authorities_are_never_allowed() {
        let allowed = vec!["allowed.example".to_owned()];
        assert!(is_allowed_host(&allowed, "allowed.example:8443"));
        assert!(!is_allowed_host(&allowed, "allowed.example:anything"));
        assert!(!is_allowed_host(&allowed, "allowed.example evil.com"));
        assert!(!is_allowed_host(&allowed, "allowed.example@evil.com"));
        assert!(!is_allowed_origin(
            &allowed,
            "https://allowed.example:@evil.com"
        ));
        assert!(!is_allowed_origin(
            &allowed,
            "https://allowed.example@evil.com"
        ));
        assert!(!is_allowed_origin(&allowed, "https://allowed.example/path"));
        assert!(is_allowed_origin(&allowed, "https://allowed.example:8443"));
    }

    #[test]
    fn origins_must_be_our_own_hosts() {
        let allowed = vec!["limes.example.com".to_owned()];
        assert!(is_allowed_origin(&allowed, "https://limes.example.com"));
        assert!(!is_allowed_origin(&allowed, "https://evil.example.com"));
        assert!(!is_allowed_origin(&allowed, "limes.example.com"));
    }

    #[test]
    fn only_the_bearer_scheme_is_read() {
        assert_eq!(bearer_token("Bearer abc"), Some("abc"));
        assert_eq!(bearer_token("bearer abc"), Some("abc"));
        assert_eq!(bearer_token("Basic abc"), None);
        assert_eq!(bearer_token("abc"), None);
    }
}
