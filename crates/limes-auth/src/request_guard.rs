//! Small pure checks on request header values that the machine interfaces (`/mcp` and `/api`) share, so the two
//! cannot disagree on what a host, an origin or a bearer header means.

const BEARER_SCHEME: &str = "bearer";

/// A host name without its port, lower-case.
pub fn host_name(authority: &str) -> String {
    let without_port = match authority.strip_prefix('[') {
        Some(rest) => rest.split(']').next().unwrap_or_default(),
        None => authority.split(':').next().unwrap_or_default(),
    };
    without_port.to_ascii_lowercase()
}

/// Whether the host of `authority` is one of `allowed` (compared without port, case-insensitively).
pub fn is_allowed_host(allowed: &[String], authority: &str) -> bool {
    let name = host_name(authority);
    allowed.iter().any(|host| host_name(host) == name)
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
