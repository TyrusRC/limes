//! Argon2id password hashing with the OWASP minimum parameters, and a verification that takes the same time
//! whether or not the account exists.
//!
//! Passwords are never logged or formatted: nothing here stores one, and errors carry no input.

use argon2::password_hash::try_generate_salt;
use argon2::{Algorithm, Argon2, Params, PasswordHash, PasswordHasher, PasswordVerifier, Version};
use std::sync::LazyLock;

/// OWASP Password Storage Cheat Sheet, Argon2id: 19 MiB, 2 iterations, 1 lane.
const MEMORY_KIB: u32 = 19 * 1024;
const ITERATIONS: u32 = 2;
const PARALLELISM: u32 = 1;

/// Longer candidates are refused before hashing, so a huge request body cannot be turned into CPU work.
pub const MAX_PASSWORD_BYTES: usize = 1024;
/// Shortest password accepted when one is set (the login check does not apply it, so older accounts still work).
pub const MIN_PASSWORD_CHARS: usize = 12;

/// Only used to build [`DUMMY_HASH`]; it protects nothing.
const DUMMY_PASSWORD: &str = "limes timing equalisation, not a real password";

#[derive(Debug, thiserror::Error)]
pub enum PasswordError {
    #[error("the password is longer than {MAX_PASSWORD_BYTES} bytes")]
    TooLong,
    #[error("the password must have at least {MIN_PASSWORD_CHARS} characters")]
    TooShort,
    #[error("the password could not be hashed")]
    HashingFailed,
}

/// A valid hash of a throwaway password, verified when there is no real hash so the work done is the same.
static DUMMY_HASH: LazyLock<String> = LazyLock::new(|| {
    hash_password(DUMMY_PASSWORD).expect("hashing a short constant with fixed parameters succeeds")
});

fn current_params() -> Params {
    Params::new(MEMORY_KIB, ITERATIONS, PARALLELISM, None)
        .expect("the constant Argon2 parameters are valid")
}

fn hasher() -> Argon2<'static> {
    Argon2::new(Algorithm::Argon2id, Version::V0x13, current_params())
}

/// Hashes a new password after checking its length: at least [`MIN_PASSWORD_CHARS`] characters and at most
/// [`MAX_PASSWORD_BYTES`] bytes. Use this wherever a person chooses a password.
pub fn hash_new_password(password: &str) -> Result<String, PasswordError> {
    if password.chars().count() < MIN_PASSWORD_CHARS {
        return Err(PasswordError::TooShort);
    }
    hash_password(password)
}

/// Hashes a password into a PHC string (`$argon2id$v=19$m=19456,t=2,p=1$<salt>$<hash>`) with a fresh salt from the
/// operating system's random generator.
pub fn hash_password(password: &str) -> Result<String, PasswordError> {
    if password.len() > MAX_PASSWORD_BYTES {
        return Err(PasswordError::TooLong);
    }
    let salt = try_generate_salt().map_err(|_| PasswordError::HashingFailed)?;
    let hash = hasher()
        .hash_password_with_salt(password.as_bytes(), &salt)
        .map_err(|_| PasswordError::HashingFailed)?;
    Ok(hash.to_string())
}

/// Checks a candidate against a stored hash. With `None` (no such account, or an account without a local
/// password) or an unparsable hash it still does a full verification against a dummy hash and returns false.
/// Candidates over [`MAX_PASSWORD_BYTES`] are refused without hashing.
pub fn verify_password(stored_hash: Option<&str>, candidate: &str) -> bool {
    if candidate.len() > MAX_PASSWORD_BYTES {
        return false;
    }
    let (hash, is_real) = match stored_hash {
        Some(hash) if PasswordHash::new(hash).is_ok() => (hash, true),
        _ => (DUMMY_HASH.as_str(), false),
    };
    let matches = hasher().verify_password(candidate.as_bytes(), hash).is_ok();
    matches && is_real
}

/// True when the stored hash is not Argon2id with the current parameters (or cannot be parsed), so it should be
/// replaced after the next successful login.
pub fn needs_rehash(stored_hash: &str) -> bool {
    let Ok(parsed) = PasswordHash::new(stored_hash) else {
        return true;
    };
    let is_current = parsed.algorithm == Algorithm::Argon2id.ident()
        && Params::try_from(&parsed).is_ok_and(|params| {
            params.m_cost() == MEMORY_KIB
                && params.t_cost() == ITERATIONS
                && params.p_cost() == PARALLELISM
        });
    !is_current
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn new_passwords_need_twelve_characters() {
        assert!(matches!(
            hash_new_password("short-11-ch"),
            Err(PasswordError::TooShort)
        ));
        // Characters, not bytes: twelve multi-byte characters are enough.
        assert!(hash_new_password(&"é".repeat(MIN_PASSWORD_CHARS)).is_ok());
        assert!(matches!(
            hash_new_password(&"a".repeat(MAX_PASSWORD_BYTES + 1)),
            Err(PasswordError::TooLong)
        ));
    }

    #[test]
    fn a_correct_password_verifies_and_a_wrong_one_does_not() {
        let hash = hash_password("correct horse").unwrap();
        assert!(verify_password(Some(&hash), "correct horse"));
        assert!(!verify_password(Some(&hash), "wrong horse"));
        assert!(!verify_password(Some(&hash), ""));
    }

    #[test]
    fn the_hash_is_a_phc_argon2id_string_with_the_owasp_parameters() {
        let hash = hash_password("x").unwrap();
        assert!(hash.starts_with("$argon2id$v=19$m=19456,t=2,p=1$"));
        assert!(!needs_rehash(&hash));
    }

    #[test]
    fn each_hash_gets_a_new_salt() {
        assert_ne!(
            hash_password("same").unwrap(),
            hash_password("same").unwrap()
        );
    }

    #[test]
    fn an_unknown_account_never_verifies() {
        assert!(!verify_password(None, "anything"));
        assert!(!verify_password(None, DUMMY_PASSWORD));
        assert!(!verify_password(None, ""));
    }

    #[test]
    fn an_unparsable_stored_hash_never_verifies() {
        assert!(!verify_password(Some("not a phc string"), "anything"));
        assert!(!verify_password(Some(""), ""));
    }

    #[test]
    fn over_long_candidates_are_refused_even_when_they_would_match() {
        let long = "a".repeat(MAX_PASSWORD_BYTES + 1);
        assert!(matches!(hash_password(&long), Err(PasswordError::TooLong)));
        let limit = "a".repeat(MAX_PASSWORD_BYTES);
        let hash = hash_password(&limit).unwrap();
        assert!(verify_password(Some(&hash), &limit));
        assert!(!verify_password(Some(&hash), &long));
    }

    #[test]
    fn the_limit_counts_bytes_not_characters() {
        let multibyte = "é".repeat(MAX_PASSWORD_BYTES / 2 + 1);
        assert!(!verify_password(None, &multibyte));
        assert!(matches!(
            hash_password(&multibyte),
            Err(PasswordError::TooLong)
        ));
    }

    #[test]
    fn weaker_or_foreign_hashes_need_a_rehash() {
        let weak = Argon2::new(
            Algorithm::Argon2id,
            Version::V0x13,
            Params::new(8, 1, 1, None).unwrap(),
        )
        .hash_password_with_salt(b"pw", &[7; 16])
        .unwrap()
        .to_string();
        assert!(needs_rehash(&weak));
        assert!(verify_password(Some(&weak), "pw"));

        let argon2i = Argon2::new(Algorithm::Argon2i, Version::V0x13, current_params())
            .hash_password_with_salt(b"pw", &[7; 16])
            .unwrap()
            .to_string();
        assert!(needs_rehash(&argon2i));
        assert!(needs_rehash("garbage"));
    }

    #[test]
    fn the_dummy_hash_uses_the_current_parameters() {
        assert!(!needs_rehash(&DUMMY_HASH));
    }
}
