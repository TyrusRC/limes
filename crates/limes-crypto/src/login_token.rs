//! Short-lived signed tokens for the login form's CSRF protection. The form is shown before any session exists, so
//! its token cannot live in a session row (that would let anonymous visitors fill the table); instead it is an
//! HMAC-signed expiry. It is bound to nothing else: login CSRF only needs proof that the form came from this server
//! recently.

use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;

use crate::token::{RandomFailed, hex};

type HmacSha256 = Hmac<Sha256>;

/// How long a login form token stays valid.
pub const LOGIN_TOKEN_LIFETIME_SECONDS: u64 = 15 * 60;
/// Separates this use of the master key from every other, so a token can never be confused with another MAC.
const DERIVATION_LABEL: &[u8] = b"limes/login-csrf/v1";
const NONCE_BYTES: usize = 16;

#[derive(Clone)]
pub struct LoginTokenSigner {
    key: [u8; 32],
}

impl std::fmt::Debug for LoginTokenSigner {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("LoginTokenSigner(..)")
    }
}

fn mac_for(key: &[u8]) -> HmacSha256 {
    HmacSha256::new_from_slice(key).expect("HMAC accepts keys of any length")
}

impl LoginTokenSigner {
    /// Derives the signing key from the configured secret key material.
    pub fn new(master_key: &[u8]) -> Self {
        let mut derivation = mac_for(master_key);
        derivation.update(DERIVATION_LABEL);
        Self {
            key: derivation.finalize().into_bytes().into(),
        }
    }

    /// A token valid for [`LOGIN_TOKEN_LIFETIME_SECONDS`] from `now_unix_seconds`: `expiry.nonce.signature`.
    pub fn issue(&self, now_unix_seconds: u64) -> Result<String, RandomFailed> {
        let mut nonce = [0u8; NONCE_BYTES];
        getrandom::fill(&mut nonce).map_err(|_| RandomFailed)?;
        let payload = format!(
            "{}.{}",
            now_unix_seconds.saturating_add(LOGIN_TOKEN_LIFETIME_SECONDS),
            hex(&nonce)
        );
        let mut mac = mac_for(&self.key);
        mac.update(payload.as_bytes());
        Ok(format!("{payload}.{}", hex(&mac.finalize().into_bytes())))
    }

    /// True for an untampered token that has not expired. The signature is compared in constant time.
    pub fn verify(&self, token: &str, now_unix_seconds: u64) -> bool {
        let Some((payload, signature_hex)) = token.rsplit_once('.') else {
            return false;
        };
        let Some((expiry_text, _nonce)) = payload.split_once('.') else {
            return false;
        };
        let Some(signature) = unhex(signature_hex) else {
            return false;
        };
        let mut mac = mac_for(&self.key);
        mac.update(payload.as_bytes());
        if mac.verify_slice(&signature).is_err() {
            return false;
        }
        expiry_text
            .parse::<u64>()
            .is_ok_and(|expiry| now_unix_seconds < expiry)
    }
}

fn unhex(text: &str) -> Option<Vec<u8>> {
    if !text.len().is_multiple_of(2) || !text.is_ascii() {
        return None;
    }
    (0..text.len())
        .step_by(2)
        .map(|index| u8::from_str_radix(&text[index..index + 2], 16).ok())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: u64 = 1_800_000_000;

    fn signer() -> LoginTokenSigner {
        LoginTokenSigner::new(b"0123456789abcdef0123456789abcdef")
    }

    #[test]
    fn a_fresh_token_verifies_until_it_expires() {
        let token = signer().issue(NOW).unwrap();
        assert!(signer().verify(&token, NOW));
        assert!(signer().verify(&token, NOW + LOGIN_TOKEN_LIFETIME_SECONDS - 1));
        assert!(!signer().verify(&token, NOW + LOGIN_TOKEN_LIFETIME_SECONDS));
    }

    #[test]
    fn tokens_are_random_per_issue() {
        assert_ne!(signer().issue(NOW).unwrap(), signer().issue(NOW).unwrap());
    }

    #[test]
    fn tampering_or_another_key_is_refused() {
        let token = signer().issue(NOW).unwrap();
        let (payload, signature) = token.rsplit_once('.').unwrap();
        let (expiry, nonce) = payload.split_once('.').unwrap();
        let later = expiry.parse::<u64>().unwrap() + 1000;
        assert!(!signer().verify(&format!("{later}.{nonce}.{signature}"), NOW));
        assert!(!signer().verify(&format!("{payload}.{}", "0".repeat(signature.len())), NOW));
        assert!(!LoginTokenSigner::new(b"another key entirely, 32 bytes!!").verify(&token, NOW));
    }

    #[test]
    fn malformed_input_is_refused_without_panicking() {
        for text in [
            "",
            ".",
            "..",
            "a.b",
            "1.2.zz",
            "1.2.é",
            "x.y.abc",
            &"9".repeat(500),
        ] {
            assert!(!signer().verify(text, NOW), "{text:?}");
        }
    }
}
