//! Secret storage primitives: an AES-256-GCM secret box with key ids, and token hashing.
//!
//! Ciphertexts are bound to a caller-supplied context (for example `project:7:header:Authorization`) through the
//! AEAD associated data, so a stored value cannot be moved to another row or column and still decrypt.

mod login_token;
mod secret_box;
mod signature;
mod token;

pub use login_token::{LOGIN_TOKEN_LIFETIME_SECONDS, LoginTokenSigner};
pub use secret_box::{KEY_LEN, Key, SecretBox, SecretBoxError};
pub use signature::sign_body;
pub use token::{RandomFailed, hash_token, hash_token_bytes, new_token, token_matches};
