//! Tag names. A tag is a short lower-case label a person puts on assets; the same rule runs in the web form, the
//! repository and the database `CHECK`.

/// Longest tag name.
pub const MAX_TAG_LEN: usize = 32;
/// Tags in one project, and tags on one asset.
pub const MAX_TAGS_PER_PROJECT: i64 = 100;
pub const MAX_TAGS_PER_ASSET: i64 = 20;
/// Tags a scan puts on assets. They do not count against [`MAX_TAGS_PER_PROJECT`].
pub const AUTO_TAGS: [&str; 8] = [
    "admin-panel",
    "cdn",
    "cloud",
    "database-exposed",
    "login",
    "mail",
    "proxy",
    "waf",
];
/// The names of the automatic address tags (`public-ip`, `country-de`, `provider-aws`, `as13335`, ...), as a
/// PostgreSQL regular expression. Like [`AUTO_TAGS`], tags of these names that a scan created do not count against
/// [`MAX_TAGS_PER_PROJECT`].
pub const IP_TAG_PATTERN: &str =
    "^((public|private|cgnat|reserved)-ip|country-[a-z]{2}|provider-[a-z0-9-]+|as[0-9]+)$";
/// The most tags a list of a project's tags returns.
pub const MAX_TAGS_LISTED: i64 = 1000;
/// Tags that mark a host as business-critical for the graph rules (plan 4.8, rule `combo.expired_cert_login`).
pub const CRITICAL_TAGS: [&str; 2] = ["production", "crown-jewel"];

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum TagError {
    #[error("tag name is empty")]
    Empty,
    #[error("tag name is too long")]
    TooLong,
    #[error("tag name has a character that is not allowed")]
    BadCharacter,
}

/// The canonical tag name: trimmed, lower-case, starting with a letter or digit and continuing with letters, digits,
/// `-` and `_`, at most [`MAX_TAG_LEN`] characters.
pub fn normalise(raw: &str) -> Result<String, TagError> {
    let name = raw.trim().to_ascii_lowercase();
    if name.is_empty() {
        return Err(TagError::Empty);
    }
    if name.len() > MAX_TAG_LEN {
        return Err(TagError::TooLong);
    }
    let mut characters = name.chars();
    let first_is_valid = characters
        .next()
        .is_some_and(|first| first.is_ascii_lowercase() || first.is_ascii_digit());
    let rest_is_valid =
        characters.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' || c == '_');
    if first_is_valid && rest_is_valid {
        Ok(name)
    } else {
        Err(TagError::BadCharacter)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_are_trimmed_and_lower_cased() {
        assert_eq!(normalise("  Production ").unwrap(), "production");
        assert_eq!(normalise("crown-jewel_2").unwrap(), "crown-jewel_2");
    }

    #[test]
    fn bad_names_are_refused() {
        assert_eq!(normalise("  "), Err(TagError::Empty));
        assert_eq!(normalise(&"a".repeat(33)), Err(TagError::TooLong));
        for bad in [
            "-lead",
            "has space",
            "semi;colon",
            "<b>",
            "ünï",
            "a.b",
            "x\ny",
        ] {
            assert_eq!(normalise(bad), Err(TagError::BadCharacter), "{bad}");
        }
    }

    #[test]
    fn critical_tags_are_valid_names() {
        for tag in CRITICAL_TAGS {
            assert_eq!(normalise(tag).as_deref(), Ok(tag));
        }
    }
}
