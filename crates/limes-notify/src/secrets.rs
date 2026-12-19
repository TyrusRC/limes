use limes_crypto::{SecretBox, SecretBoxError};

/// The context a channel secret is sealed under: it binds the ciphertext to one project and one integration, so a
/// value copied to another row does not decrypt.
pub fn secret_context(project_id: i64, integration_id: i64) -> String {
    format!("alert_integrations.secret:{project_id}:{integration_id}")
}

/// Seals a secret and returns the ciphertext bytes with the last four characters to show.
pub fn seal_secret(
    secrets: &SecretBox,
    project_id: i64,
    integration_id: i64,
    plaintext: &str,
) -> Result<(Vec<u8>, String), SecretBoxError> {
    let sealed = secrets.encrypt(
        plaintext.as_bytes(),
        &secret_context(project_id, integration_id),
    )?;
    let characters: Vec<char> = plaintext.chars().collect();
    let tail: String = characters[characters.len().saturating_sub(4)..]
        .iter()
        .collect();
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
        let (sealed, last4) = seal_secret(&secrets, 1, 2, "super-secret-token").unwrap();
        assert_eq!(last4, "oken");
        let text = String::from_utf8(sealed).unwrap();
        assert!(!text.contains("super-secret"));
        assert!(secrets.decrypt(&text, &secret_context(1, 2)).is_ok());
        assert!(secrets.decrypt(&text, &secret_context(1, 3)).is_err());
        assert!(secrets.decrypt(&text, &secret_context(2, 2)).is_err());
    }
}
