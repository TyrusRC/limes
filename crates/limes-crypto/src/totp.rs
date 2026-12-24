//! Time-based one-time passwords (RFC 6238) as authenticator apps make them: HMAC-SHA1, 6 digits, 30-second steps.
//! SHA-1 is what the apps support; its collisions do not matter inside an HMAC.

use hmac::{Hmac, KeyInit, Mac};
use sha1::Sha1;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::token::RandomFailed;

pub const TOTP_SECRET_BYTES: usize = 20;
pub const TOTP_DIGITS: usize = 6;
const STEP_SECONDS: u64 = 30;
/// A code is also accepted one step early or late, for clocks that differ a little.
const ALLOWED_DRIFT_STEPS: u64 = 1;
const BASE32_ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

pub fn new_totp_secret() -> Result<Zeroizing<Vec<u8>>, RandomFailed> {
    let mut secret = Zeroizing::new(vec![0u8; TOTP_SECRET_BYTES]);
    getrandom::fill(&mut secret).map_err(|_| RandomFailed)?;
    Ok(secret)
}

/// The secret as people type it into an app (base32 without padding).
pub fn totp_secret_text(secret: &[u8]) -> String {
    let (mut text, mut buffer, mut bits) = (String::new(), 0u32, 0u32);
    for byte in secret {
        buffer = (buffer << 8) | u32::from(*byte);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            text.push(char::from(
                BASE32_ALPHABET[(buffer >> bits) as usize & 0x1f],
            ));
        }
        buffer &= (1 << bits) - 1;
    }
    if bits > 0 {
        text.push(char::from(
            BASE32_ALPHABET[(buffer << (5 - bits)) as usize & 0x1f],
        ));
    }
    text
}

fn code_for_step(secret: &[u8], step: u64) -> String {
    let mut mac = Hmac::<Sha1>::new_from_slice(secret).expect("HMAC accepts keys of any length");
    mac.update(&step.to_be_bytes());
    let digest = mac.finalize().into_bytes();
    let offset = usize::from(digest[digest.len() - 1] & 0x0f);
    let number = u32::from_be_bytes([
        digest[offset] & 0x7f,
        digest[offset + 1],
        digest[offset + 2],
        digest[offset + 3],
    ]);
    format!("{:06}", number % 1_000_000)
}

/// The code an app shows at this time.
pub fn totp_code(secret: &[u8], unix_seconds: u64) -> String {
    code_for_step(secret, unix_seconds / STEP_SECONDS)
}

/// The step `code` belongs to, when it is right for about now. The caller must refuse a step it has accepted
/// before. Every allowed step is compared, in constant time.
pub fn matching_totp_step(secret: &[u8], code: &str, unix_seconds: u64) -> Option<u64> {
    let now = unix_seconds / STEP_SECONDS;
    let mut found = None;
    for step in now.saturating_sub(ALLOWED_DRIFT_STEPS)..=now.saturating_add(ALLOWED_DRIFT_STEPS) {
        if bool::from(
            code_for_step(secret, step)
                .as_bytes()
                .ct_eq(code.as_bytes()),
        ) {
            found = Some(step);
        }
    }
    found
}

#[cfg(test)]
mod tests {
    use super::*;

    const RFC_SECRET: &[u8] = b"12345678901234567890";

    #[test]
    fn matches_the_rfc_6238_test_vectors() {
        for (time, code) in [
            (59, "287082"),
            (1_111_111_109, "081804"),
            (1_111_111_111, "050471"),
            (1_234_567_890, "005924"),
            (2_000_000_000, "279037"),
            (20_000_000_000, "353130"),
        ] {
            assert_eq!(totp_code(RFC_SECRET, time), code);
        }
    }

    #[test]
    fn base32_matches_the_rfc_4648_vectors() {
        for (bytes, text) in [
            ("", ""),
            ("f", "MY"),
            ("fo", "MZXQ"),
            ("foo", "MZXW6"),
            ("foob", "MZXW6YQ"),
            ("fooba", "MZXW6YTB"),
            ("foobar", "MZXW6YTBOI"),
        ] {
            assert_eq!(totp_secret_text(bytes.as_bytes()), text);
        }
        assert_eq!(
            totp_secret_text(RFC_SECRET),
            "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
        );
    }

    #[test]
    fn a_code_is_good_for_one_step_either_side() {
        let now = 1_234_567_890;
        let step = now / STEP_SECONDS;
        let code = totp_code(RFC_SECRET, now);
        for time in [now - STEP_SECONDS, now, now + STEP_SECONDS] {
            assert_eq!(matching_totp_step(RFC_SECRET, &code, time), Some(step));
        }
        for time in [now - 2 * STEP_SECONDS, now + 2 * STEP_SECONDS] {
            assert_eq!(matching_totp_step(RFC_SECRET, &code, time), None);
        }
        for bad in ["", "5924", "0059240", "abcdef"] {
            assert_eq!(matching_totp_step(RFC_SECRET, bad, now), None);
        }
    }
}
