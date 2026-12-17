//! Inline request headers for tools that cannot read them from a file (httpx).

use std::fmt;

use crate::error::TargetError;

const MAX_HEADER_NAME_BYTES: usize = 64;
const MAX_HEADER_VALUE_BYTES: usize = 8192;
pub(crate) const REDACTED: &str = "[redacted]";

/// A request header whose value is never printed: `Debug` and `Display` show `[redacted]` for every value.
#[derive(Clone, PartialEq, Eq)]
pub struct Header {
    name: String,
    value: String,
}

impl Header {
    /// The name is letters, digits and hyphens; the value has no control characters (so no CR or LF).
    pub fn new(name: &str, value: &str) -> Result<Self, TargetError> {
        let is_valid_name = !name.is_empty()
            && name.len() <= MAX_HEADER_NAME_BYTES
            && name
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-');
        if !is_valid_name {
            return Err(TargetError::Invalid("header name"));
        }
        if value.is_empty()
            || value.len() > MAX_HEADER_VALUE_BYTES
            || value.chars().any(char::is_control)
        {
            return Err(TargetError::Invalid("header value"));
        }
        Ok(Self {
            name: name.to_owned(),
            value: value.to_owned(),
        })
    }

    /// `Name: value`, or `Name: [redacted]` when `redact` is set.
    pub(crate) fn line(&self, redact: bool) -> String {
        format!(
            "{}: {}",
            self.name,
            if redact { REDACTED } else { &self.value }
        )
    }
}

impl fmt::Debug for Header {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Header")
            .field("name", &self.name)
            .field("value", &REDACTED)
            .finish()
    }
}

impl fmt::Display for Header {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.line(true))
    }
}

/// Headers for httpx, passed inline (`-H "Name: value"`) because httpx has no `@file` form. `Secret` values are
/// visible in the process table to the same OS user while the tool runs: a known, accepted exposure, mitigated by
/// redaction of the stored argv (`redacted_argv`), stdout and stderr. `Secret` also makes httpx refuse
/// cross-host redirects (`-fhr`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum InlineHeaders {
    #[default]
    None,
    Plain(Vec<Header>),
    Secret(Vec<Header>),
}

impl InlineHeaders {
    pub fn has_secrets(&self) -> bool {
        matches!(self, Self::Secret(_))
    }

    pub(crate) fn redactable(&self) -> impl Iterator<Item = (&Header, bool)> {
        let (headers, is_secret) = match self {
            Self::None => (&[][..], false),
            Self::Plain(headers) => (headers.as_slice(), false),
            Self::Secret(headers) => (headers.as_slice(), true),
        };
        headers.iter().map(move |header| (header, is_secret))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_injection_in_name_and_value() {
        assert!(Header::new("X-Api-Key", "abc").is_ok());
        for name in ["", "X Key", "X:Key", "X\nKey", "Käse"] {
            assert!(Header::new(name, "v").is_err(), "{name:?}");
        }
        for value in ["", "a\r\nX-Evil: 1", "a\0b", "a\nb"] {
            assert!(Header::new("X-Key", value).is_err(), "{value:?}");
        }
    }

    #[test]
    fn debug_and_display_hide_the_value() {
        let header = Header::new("Authorization", "Bearer s3cr3t-token").unwrap();
        for text in [format!("{header:?}"), header.to_string()] {
            assert!(!text.contains("s3cr3t"), "{text}");
            assert!(text.contains(REDACTED));
        }
    }
}
