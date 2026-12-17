use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

const TOKEN_BYTES: usize = 32;

#[derive(Debug, thiserror::Error)]
#[error("the operating system random generator failed")]
pub struct RandomFailed;

/// A new random API token (256 bits from the OS generator, hex). Show it to the user once and store only
/// [`hash_token`] of it.
pub fn new_token() -> Result<String, RandomFailed> {
    let mut bytes = [0u8; TOKEN_BYTES];
    getrandom::fill(&mut bytes).map_err(|_| RandomFailed)?;
    Ok(hex(&bytes))
}

/// SHA-256 of a high-entropy token, hex encoded. Tokens are random, so a fast hash is appropriate here (passwords
/// are not: they use argon2 elsewhere).
pub fn hash_token(token: &str) -> String {
    hex(&hash_token_bytes(token))
}

/// The raw SHA-256 of a high-entropy token, for storage in a `bytea` column.
pub fn hash_token_bytes(token: &str) -> [u8; 32] {
    Sha256::digest(token.as_bytes()).into()
}

/// Constant-time comparison of a presented token against a stored hash.
pub fn token_matches(presented: &str, stored_hash: &str) -> bool {
    hash_token(presented)
        .as_bytes()
        .ct_eq(stored_hash.as_bytes())
        .into()
}

pub(crate) fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tokens_are_unique_and_long() {
        let (first, second) = (new_token().unwrap(), new_token().unwrap());
        assert_ne!(first, second);
        assert_eq!(first.len(), TOKEN_BYTES * 2);
    }

    #[test]
    fn only_the_original_token_matches_its_hash() {
        let token = new_token().unwrap();
        let stored = hash_token(&token);
        assert!(token_matches(&token, &stored));
        assert!(!token_matches(&new_token().unwrap(), &stored));
        assert!(!token_matches("", &stored));
    }

    #[test]
    fn raw_hash_matches_the_hex_hash() {
        assert_eq!(hex(&hash_token_bytes("abc")), hash_token("abc"));
    }

    #[test]
    fn hash_is_a_known_sha256() {
        assert_eq!(
            hash_token("abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }
}
