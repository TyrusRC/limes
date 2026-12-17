use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use base64::Engine;
use base64::engine::general_purpose::STANDARD_NO_PAD;
use secrecy::{ExposeSecret, SecretBox as Secret};
use std::collections::HashMap;
use zeroize::Zeroizing;

pub const KEY_LEN: usize = 32;
const NONCE_LEN: usize = 12;
const FORMAT_VERSION: &str = "v1";

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum SecretBoxError {
    #[error("a key must be exactly {KEY_LEN} bytes")]
    InvalidKeyLength,
    #[error("no key with id {0}")]
    UnknownKeyId(u8),
    #[error("duplicate key id {0}")]
    DuplicateKeyId(u8),
    #[error("at least one key is required")]
    NoKeys,
    #[error("malformed ciphertext")]
    Malformed,
    // Deliberately one variant for a wrong key, a changed context and a tampered value: callers learn nothing more.
    #[error("decryption failed")]
    DecryptionFailed,
    #[error("encryption failed")]
    EncryptionFailed,
    #[error("the operating system random generator failed")]
    RandomFailed,
}

/// A 256-bit key with an id, kept so that old ciphertexts stay readable after a rotation.
pub struct Key {
    id: u8,
    bytes: Secret<[u8; KEY_LEN]>,
}

impl Key {
    pub fn new(id: u8, bytes: &[u8]) -> Result<Self, SecretBoxError> {
        let array: [u8; KEY_LEN] = bytes
            .try_into()
            .map_err(|_| SecretBoxError::InvalidKeyLength)?;
        Ok(Self {
            id,
            bytes: Secret::new(Box::new(array)),
        })
    }
}

impl std::fmt::Debug for Key {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Key")
            .field("id", &self.id)
            .field("bytes", &"[redacted]")
            .finish()
    }
}

/// The authenticated data: version, key id and the length-prefixed context, so none of them can be altered or
/// re-split without failing decryption.
fn associated_data(key_id: u8, context: &str) -> Vec<u8> {
    let mut data = Vec::with_capacity(context.len() + 8);
    data.extend_from_slice(FORMAT_VERSION.as_bytes());
    data.push(key_id);
    data.extend_from_slice(
        &u32::try_from(context.len())
            .unwrap_or(u32::MAX)
            .to_be_bytes(),
    );
    data.extend_from_slice(context.as_bytes());
    data
}

/// Encrypts with the newest key and decrypts with whichever key id the ciphertext names.
///
/// `context` should be built by the caller from typed, trusted fields only (a table, a column and a row id), never by
/// joining free text from users: the context is authenticated as one opaque string.
pub struct SecretBox {
    current: u8,
    ciphers: HashMap<u8, Aes256Gcm>,
}

impl std::fmt::Debug for SecretBox {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("SecretBox")
            .field("current_key_id", &self.current)
            .finish_non_exhaustive()
    }
}

impl SecretBox {
    /// The key with the highest id encrypts; every key decrypts.
    pub fn new(keys: Vec<Key>) -> Result<Self, SecretBoxError> {
        let current = keys
            .iter()
            .map(|key| key.id)
            .max()
            .ok_or(SecretBoxError::NoKeys)?;
        let mut ciphers = HashMap::new();
        for key in keys {
            let cipher = Aes256Gcm::new_from_slice(key.bytes.expose_secret())
                .map_err(|_| SecretBoxError::InvalidKeyLength)?;
            if ciphers.insert(key.id, cipher).is_some() {
                return Err(SecretBoxError::DuplicateKeyId(key.id));
            }
        }
        Ok(Self { current, ciphers })
    }

    /// Returns `v1.<key id>.<base64 nonce||ciphertext>`; `context` is authenticated but not stored.
    pub fn encrypt(&self, plaintext: &[u8], context: &str) -> Result<String, SecretBoxError> {
        let cipher = self
            .ciphers
            .get(&self.current)
            .ok_or(SecretBoxError::UnknownKeyId(self.current))?;
        let mut nonce_bytes = [0u8; NONCE_LEN];
        getrandom::fill(&mut nonce_bytes).map_err(|_| SecretBoxError::RandomFailed)?;
        let nonce =
            Nonce::try_from(&nonce_bytes[..]).map_err(|_| SecretBoxError::EncryptionFailed)?;
        let sealed = cipher
            .encrypt(
                &nonce,
                Payload {
                    msg: plaintext,
                    aad: &associated_data(self.current, context),
                },
            )
            .map_err(|_| SecretBoxError::EncryptionFailed)?;
        let mut blob = nonce_bytes.to_vec();
        blob.extend_from_slice(&sealed);
        Ok(format!(
            "{FORMAT_VERSION}.{}.{}",
            self.current,
            STANDARD_NO_PAD.encode(blob)
        ))
    }

    pub fn decrypt(
        &self,
        stored: &str,
        context: &str,
    ) -> Result<Zeroizing<Vec<u8>>, SecretBoxError> {
        let mut parts = stored.splitn(3, '.');
        let (version, key_id, payload) = (parts.next(), parts.next(), parts.next());
        let (Some(FORMAT_VERSION), Some(key_id), Some(payload)) = (version, key_id, payload) else {
            return Err(SecretBoxError::Malformed);
        };
        let key_id_text = key_id;
        let key_id: u8 = key_id.parse().map_err(|_| SecretBoxError::Malformed)?;
        // `+1`, `01` and `001` all parse to 1; only the canonical spelling is accepted.
        if key_id.to_string() != key_id_text {
            return Err(SecretBoxError::Malformed);
        }
        let cipher = self
            .ciphers
            .get(&key_id)
            .ok_or(SecretBoxError::UnknownKeyId(key_id))?;
        let blob = STANDARD_NO_PAD
            .decode(payload)
            .map_err(|_| SecretBoxError::Malformed)?;
        if blob.len() < NONCE_LEN {
            return Err(SecretBoxError::Malformed);
        }
        let (nonce_bytes, sealed) = blob.split_at(NONCE_LEN);
        let nonce = Nonce::try_from(nonce_bytes).map_err(|_| SecretBoxError::Malformed)?;
        cipher
            .decrypt(
                &nonce,
                Payload {
                    msg: sealed,
                    aad: &associated_data(key_id, context),
                },
            )
            .map(Zeroizing::new)
            .map_err(|_| SecretBoxError::DecryptionFailed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn secret_box(ids: &[u8]) -> SecretBox {
        SecretBox::new(
            ids.iter()
                .map(|&id| Key::new(id, &[id; KEY_LEN]).unwrap())
                .collect(),
        )
        .unwrap()
    }

    #[test]
    fn round_trips_and_never_stores_plaintext() {
        let secret_box = secret_box(&[1]);
        let stored = secret_box
            .encrypt(b"Bearer abc123", "project:1:header:Authorization")
            .unwrap();
        assert!(!stored.contains("abc123"));
        let decrypted = secret_box
            .decrypt(&stored, "project:1:header:Authorization")
            .unwrap();
        assert_eq!(decrypted.as_slice(), b"Bearer abc123");
    }

    #[test]
    fn same_plaintext_encrypts_differently_each_time() {
        let secret_box = secret_box(&[1]);
        assert_ne!(
            secret_box.encrypt(b"x", "c").unwrap(),
            secret_box.encrypt(b"x", "c").unwrap()
        );
    }

    #[test]
    fn a_value_moved_to_another_context_does_not_decrypt() {
        let secret_box = secret_box(&[1]);
        let stored = secret_box.encrypt(b"x", "project:1:a").unwrap();
        assert_eq!(
            secret_box.decrypt(&stored, "project:2:a"),
            Err(SecretBoxError::DecryptionFailed)
        );
    }

    #[test]
    fn tampering_is_detected() {
        let secret_box = secret_box(&[1]);
        let stored = secret_box.encrypt(b"hello", "c").unwrap();
        let mut bytes = stored.into_bytes();
        let last = bytes.len() - 1;
        bytes[last] = if bytes[last] == b'A' { b'B' } else { b'A' };
        let tampered = String::from_utf8(bytes).unwrap();
        assert!(secret_box.decrypt(&tampered, "c").is_err());
    }

    #[test]
    fn rotation_keeps_old_ciphertexts_readable_and_encrypts_with_the_newest_key() {
        let old = secret_box(&[1]).encrypt(b"old", "c").unwrap();
        let rotated = secret_box(&[1, 2]);
        assert_eq!(*rotated.decrypt(&old, "c").unwrap(), b"old");
        assert!(rotated.encrypt(b"new", "c").unwrap().starts_with("v1.2."));
    }

    #[test]
    fn a_missing_key_and_garbage_are_rejected_without_panicking() {
        let secret_box = secret_box(&[2]);
        let from_key_one = self::secret_box(&[1]).encrypt(b"x", "c").unwrap();
        assert_eq!(
            secret_box.decrypt(&from_key_one, "c"),
            Err(SecretBoxError::UnknownKeyId(1))
        );
        for garbage in [
            "",
            "v1",
            "v1.1",
            "v2.1.AAAA",
            "v1.x.AAAA",
            "v1.2.!!!",
            "v1.2.AAAA",
        ] {
            assert!(secret_box.decrypt(garbage, "c").is_err(), "{garbage:?}");
        }
    }

    #[test]
    fn non_canonical_key_ids_are_rejected_even_when_the_key_exists() {
        let secret_box = secret_box(&[1]);
        let stored = secret_box.encrypt(b"x", "c").unwrap();
        let payload = stored.splitn(3, '.').nth(2).unwrap();
        for spelling in ["+1", "01", "001"] {
            assert_eq!(
                secret_box.decrypt(&format!("v1.{spelling}.{payload}"), "c"),
                Err(SecretBoxError::Malformed)
            );
        }
    }

    #[test]
    fn the_key_id_and_version_are_authenticated() {
        // The same key material under two ids: a ciphertext re-labelled with the other id must not decrypt.
        let both = SecretBox::new(vec![
            Key::new(1, &[9; KEY_LEN]).unwrap(),
            Key::new(2, &[9; KEY_LEN]).unwrap(),
        ])
        .unwrap();
        let stored = both.encrypt(b"x", "c").unwrap(); // sealed under id 2
        let relabelled = stored.replacen("v1.2.", "v1.1.", 1);
        assert_eq!(
            both.decrypt(&relabelled, "c"),
            Err(SecretBoxError::DecryptionFailed)
        );
    }

    #[test]
    fn key_validation() {
        assert_eq!(
            Key::new(1, &[0; 16]).unwrap_err(),
            SecretBoxError::InvalidKeyLength
        );
        assert_eq!(SecretBox::new(vec![]).unwrap_err(), SecretBoxError::NoKeys);
        let keys = vec![
            Key::new(1, &[1; KEY_LEN]).unwrap(),
            Key::new(1, &[2; KEY_LEN]).unwrap(),
        ];
        assert_eq!(
            SecretBox::new(keys).unwrap_err(),
            SecretBoxError::DuplicateKeyId(1)
        );
    }

    #[test]
    fn debug_output_never_shows_key_bytes() {
        let key = Key::new(7, &[0xAB; KEY_LEN]).unwrap();
        let shown = format!("{key:?}");
        assert!(shown.contains("redacted") && !shown.contains("171") && !shown.contains("ab"));
    }
}
