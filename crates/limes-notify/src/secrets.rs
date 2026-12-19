use limes_crypto::{SecretBox, SecretBoxError};

/// The context a channel secret is sealed under: it binds the ciphertext to one project and one integration, so a
/// value copied to another row does not decrypt.
pub fn secret_context(project_id: i64, integration_id: i64) -> String {
    format!("alert_integrations.secret:{project_id}:{integration_id}")
}

/// A tail is only shown for secrets at least this long, so it reveals a negligible part of them.
pub const MIN_SECRET_CHARS_FOR_TAIL: usize = 32;

/// Seals a secret. The second value is the last four characters of `tail_source`, shown in the UI, or `None`
/// when there is no source or it is too short for a tail to be harmless (capability URLs and API tokens never
/// pass a source).
pub fn seal_secret(
    secrets: &SecretBox,
    project_id: i64,
    integration_id: i64,
    plaintext: &str,
    tail_source: Option<&str>,
) -> Result<(Vec<u8>, Option<String>), SecretBoxError> {
    let sealed = secrets.encrypt(
        plaintext.as_bytes(),
        &secret_context(project_id, integration_id),
    )?;
    let tail = tail_source
        .filter(|text| text.chars().count() >= MIN_SECRET_CHARS_FOR_TAIL)
        .map(|text| {
            let characters: Vec<char> = text.chars().collect();
            characters[characters.len() - 4..].iter().collect()
        });
    Ok((sealed.into_bytes(), tail))
}

#[cfg(test)]
mod tests {
    use super::*;
    use limes_crypto::Key;

    fn secrets() -> SecretBox {
        SecretBox::new(vec![Key::new(1, &[7u8; 32]).unwrap()]).unwrap()
    }

    #[test]
    fn the_ciphertext_opens_only_for_its_own_row() {
        let secrets = secrets();
        let long = "super-secret-token-with-enough-length";
        let (sealed, last4) = seal_secret(&secrets, 1, 2, long, Some(long)).unwrap();
        assert_eq!(last4.as_deref(), Some("ngth"));
        let (_, short) = seal_secret(&secrets, 1, 2, "short-token", Some("short-token")).unwrap();
        assert_eq!(short, None);
        let (_, none) = seal_secret(&secrets, 1, 2, long, None).unwrap();
        assert_eq!(none, None);
        let text = String::from_utf8(sealed).unwrap();
        assert!(!text.contains("super-secret"));
        assert!(secrets.decrypt(&text, &secret_context(1, 2)).is_ok());
        assert!(secrets.decrypt(&text, &secret_context(1, 3)).is_err());
        assert!(secrets.decrypt(&text, &secret_context(2, 2)).is_err());
    }
}
