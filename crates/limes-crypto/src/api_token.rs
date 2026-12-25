//! API and MCP bearer tokens: `lmk_<8-char id>_<43-char secret>`. The id is public (shown in the token list and
//! stored in clear); only the SHA-256 of the whole token is stored. The shape is checked before any database work.

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use subtle::ConstantTimeEq;

use crate::token::{RandomFailed, hash_token_bytes};

const PREFIX: &str = "lmk_";
const PUBLIC_ID_LEN: usize = 8;
const SECRET_BYTES: usize = 32;
/// Base64url of 32 bytes without padding.
const SECRET_LEN: usize = 43;
/// 32 symbols, so one random byte masked to 5 bits picks a symbol without bias.
const ID_ALPHABET: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";
/// Total length of a well-formed token.
pub const API_TOKEN_LEN: usize = PREFIX.len() + PUBLIC_ID_LEN + 1 + SECRET_LEN;

/// A freshly made token. Show `token` to the user once; store `public_id` and `sha256`.
pub struct NewApiToken {
    pub public_id: String,
    pub token: String,
    pub sha256: [u8; 32],
}

impl std::fmt::Debug for NewApiToken {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("NewApiToken")
            .field("public_id", &self.public_id)
            .finish_non_exhaustive()
    }
}

/// The credential of an enrolled remote worker (`lmw_...`) and the one-time token that enrols one (`lme_...`) have the
/// shape of an API token under their own prefix, so none of the three can be mistaken for another.
const WORKER_PREFIX: &str = "lmw_";
const ENROLMENT_PREFIX: &str = "lme_";

pub fn new_worker_token() -> Result<NewApiToken, RandomFailed> {
    new_with_prefix(WORKER_PREFIX)
}

pub fn new_enrolment_token() -> Result<NewApiToken, RandomFailed> {
    new_with_prefix(ENROLMENT_PREFIX)
}

pub fn parse_worker_token(presented: &str) -> Option<&str> {
    parse_with_prefix(presented, WORKER_PREFIX)
}

pub fn parse_enrolment_token(presented: &str) -> Option<&str> {
    parse_with_prefix(presented, ENROLMENT_PREFIX)
}

pub fn new_api_token() -> Result<NewApiToken, RandomFailed> {
    new_with_prefix(PREFIX)
}

fn new_with_prefix(prefix: &str) -> Result<NewApiToken, RandomFailed> {
    let mut id_bytes = [0u8; PUBLIC_ID_LEN];
    let mut secret_bytes = [0u8; SECRET_BYTES];
    getrandom::fill(&mut id_bytes).map_err(|_| RandomFailed)?;
    getrandom::fill(&mut secret_bytes).map_err(|_| RandomFailed)?;
    let public_id: String = id_bytes
        .iter()
        .map(|byte| char::from(ID_ALPHABET[usize::from(byte & 31)]))
        .collect();
    let token = format!(
        "{prefix}{public_id}_{}",
        URL_SAFE_NO_PAD.encode(secret_bytes)
    );
    let sha256 = hash_token_bytes(&token);
    Ok(NewApiToken {
        public_id,
        token,
        sha256,
    })
}

/// The public id of a token with exactly the shape we issue, or `None`. No hashing or lookup happens here, so
/// garbage is rejected before it costs anything.
pub fn parse_api_token(presented: &str) -> Option<&str> {
    parse_with_prefix(presented, PREFIX)
}

fn parse_with_prefix<'a>(presented: &'a str, prefix: &str) -> Option<&'a str> {
    if presented.len() != API_TOKEN_LEN || !presented.is_ascii() {
        return None;
    }
    let rest = presented.strip_prefix(prefix)?;
    let (public_id, secret) = rest.split_at(PUBLIC_ID_LEN);
    let secret = secret.strip_prefix('_')?;
    let id_is_valid = public_id.bytes().all(|byte| ID_ALPHABET.contains(&byte));
    let secret_is_valid = secret
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_');
    (id_is_valid && secret_is_valid).then_some(public_id)
}

/// Constant-time comparison of a presented token against the stored SHA-256.
pub fn api_token_matches(presented: &str, stored_sha256: &[u8]) -> bool {
    hash_token_bytes(presented)
        .as_slice()
        .ct_eq(stored_sha256)
        .into()
}

/// Finds a token-shaped value inside free text (for example a query string) and returns it. Used to detect tokens
/// that leaked into a URL.
pub fn find_api_token(text: &str) -> Option<&str> {
    text.match_indices(PREFIX).find_map(|(start, _)| {
        let candidate = text.get(start..start + API_TOKEN_LEN)?;
        parse_api_token(candidate).map(|_| candidate)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_new_token_has_the_documented_shape_and_parses() {
        let made = new_api_token().unwrap();
        assert_eq!(made.token.len(), API_TOKEN_LEN);
        assert_eq!(made.public_id.len(), 8);
        assert_eq!(parse_api_token(&made.token), Some(made.public_id.as_str()));
        assert!(api_token_matches(&made.token, &made.sha256));
    }

    #[test]
    fn the_three_kinds_of_token_are_not_interchangeable() {
        let worker = new_worker_token().unwrap();
        let enrolment = new_enrolment_token().unwrap();
        assert_eq!(
            parse_worker_token(&worker.token),
            Some(worker.public_id.as_str())
        );
        assert_eq!(
            parse_enrolment_token(&enrolment.token),
            Some(enrolment.public_id.as_str())
        );
        for wrong in [
            parse_api_token(&worker.token),
            parse_enrolment_token(&worker.token),
            parse_worker_token(&enrolment.token),
            parse_worker_token(&new_api_token().unwrap().token),
        ] {
            assert_eq!(wrong, None);
        }
    }

    #[test]
    fn tokens_are_unique() {
        assert_ne!(
            new_api_token().unwrap().token,
            new_api_token().unwrap().token
        );
    }

    #[test]
    fn another_token_or_a_truncated_hash_does_not_match() {
        let made = new_api_token().unwrap();
        assert!(!api_token_matches(
            &new_api_token().unwrap().token,
            &made.sha256
        ));
        assert!(!api_token_matches(&made.token, &made.sha256[..31]));
    }

    #[test]
    fn malformed_tokens_have_no_id() {
        let good = new_api_token().unwrap().token;
        for bad in [
            "",
            "lmk_",
            "Bearer x",
            &good[..good.len() - 1],
            &format!("{good}x"),
            &good.replacen("lmk_", "lmx_", 1),
            &good.replacen('_', "-", 2),
            &format!("{}é", &good[..good.len() - 1]),
            &good.replace(&good[4..12], "ABCDEFGH"),
        ] {
            assert_eq!(parse_api_token(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn a_token_inside_a_query_string_is_found() {
        let token = new_api_token().unwrap().token;
        assert_eq!(
            find_api_token(&format!("a=1&access_token={token}&b=2")),
            Some(token.as_str())
        );
        assert_eq!(find_api_token("a=1&lmk_short"), None);
        assert_eq!(find_api_token(""), None);
    }
}
