//! Secret storage primitives: an AES-256-GCM secret box with key ids, and token hashing.
//!
//! Ciphertexts are bound to a caller-supplied context (for example `project:7:header:Authorization`) through the
//! AEAD associated data, so a stored value cannot be moved to another row or column and still decrypt.

mod api_token;
mod login_token;
mod secret_box;
mod signature;
mod token;
mod totp;

pub use api_token::{
    API_TOKEN_LEN, NewApiToken, api_token_matches, find_api_token, new_api_token,
    new_enrolment_token, new_worker_token, parse_api_token, parse_enrolment_token,
    parse_worker_token,
};
pub use login_token::{LOGIN_TOKEN_LIFETIME_SECONDS, LoginTokenSigner};
pub use secret_box::{KEY_LEN, Key, SecretBox, SecretBoxError};
pub use signature::sign_body;
pub use token::{RandomFailed, hash_token, hash_token_bytes, new_token, token_matches};
pub use totp::{
    TOTP_DIGITS, TOTP_SECRET_BYTES, matching_totp_step, new_totp_secret, totp_code,
    totp_secret_text,
};
