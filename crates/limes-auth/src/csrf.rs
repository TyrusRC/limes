//! CSRF protection by a synchronizer token: a random token lives in the server-side session and every unsafe
//! request must present it, in a form field or in the `X-CSRF-Token` header. These functions take values the
//! caller has already extracted, so they need no HTTP types.

use subtle::ConstantTimeEq;

/// Name of the request header that carries the token (htmx sends it on every request).
pub const CSRF_HEADER: &str = "X-CSRF-Token";
/// Name of the hidden form field that carries the token.
pub const CSRF_FIELD: &str = "csrf_token";

/// Methods that cannot change state, so they need no token. Every other method, including an unknown one,
/// requires it.
const SAFE_METHODS: [&str; 4] = ["GET", "HEAD", "OPTIONS", "TRACE"];

/// True when a request with this method must present a CSRF token (POST, PUT, PATCH, DELETE and anything unknown).
pub fn requires_csrf(method: &str) -> bool {
    !SAFE_METHODS.contains(&method)
}

/// Constant-time comparison of the session's token with the presented one. An empty value never matches, so a
/// missing token cannot pass even if the session token were somehow empty.
pub fn verify_csrf(session_token: &str, presented: &str) -> bool {
    if session_token.is_empty() || presented.is_empty() {
        return false;
    }
    session_token.as_bytes().ct_eq(presented.as_bytes()).into()
}

/// The full decision for one request. A safe method passes; otherwise the header (if non-empty) or the form
/// field must match the session token.
pub fn check_request(
    method: &str,
    session_token: &str,
    header_token: Option<&str>,
    form_token: Option<&str>,
) -> bool {
    if !requires_csrf(method) {
        return true;
    }
    let presented = header_token
        .filter(|token| !token.is_empty())
        .or(form_token)
        .unwrap_or_default();
    verify_csrf(session_token, presented)
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    const TOKEN: &str = "0123456789abcdef";

    #[test]
    fn unsafe_methods_require_the_token_and_safe_ones_do_not() {
        for method in ["POST", "PUT", "PATCH", "DELETE", "post", "PROPFIND", ""] {
            assert!(requires_csrf(method), "{method}");
        }
        for method in ["GET", "HEAD", "OPTIONS", "TRACE"] {
            assert!(!requires_csrf(method), "{method}");
        }
    }

    #[test]
    fn only_the_exact_token_verifies() {
        assert!(verify_csrf(TOKEN, TOKEN));
        assert!(!verify_csrf(TOKEN, "0123456789abcdee"));
        assert!(!verify_csrf(TOKEN, "0123456789abcde"));
        assert!(!verify_csrf(TOKEN, "0123456789abcdef0"));
    }

    #[test]
    fn empty_tokens_never_verify() {
        assert!(!verify_csrf(TOKEN, ""));
        assert!(!verify_csrf("", ""));
        assert!(!verify_csrf("", TOKEN));
    }

    #[test]
    fn a_post_is_accepted_with_the_header_or_the_form_field() {
        assert!(check_request("POST", TOKEN, Some(TOKEN), None));
        assert!(check_request("POST", TOKEN, None, Some(TOKEN)));
        assert!(check_request("POST", TOKEN, Some(""), Some(TOKEN)));
    }

    #[test]
    fn a_post_without_a_valid_token_is_refused() {
        assert!(!check_request("POST", TOKEN, None, None));
        assert!(!check_request("DELETE", TOKEN, Some(""), Some("")));
        assert!(!check_request("PUT", TOKEN, Some("wrong"), Some(TOKEN)));
        assert!(!check_request("PATCH", "", None, None));
    }

    #[test]
    fn a_get_needs_no_token() {
        assert!(check_request("GET", TOKEN, None, None));
    }

    proptest! {
        #[test]
        fn comparison_never_panics_and_matches_equality(first in ".*", second in ".*") {
            let expected = !first.is_empty() && first == second;
            prop_assert_eq!(verify_csrf(&first, &second), expected);
        }
    }
}
