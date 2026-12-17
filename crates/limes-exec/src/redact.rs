//! Replaces known secret values, and their encoded forms, in text.

use crate::error::ExecError;
use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE};
use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, utf8_percent_encode};
use std::collections::BTreeSet;
use std::ffi::OsString;

/// Shorter secrets are refused: they would match ordinary text and redact everything.
pub const MIN_SECRET_LEN: usize = 4;
/// What a redacted span is replaced with.
pub const REDACTION_MARKER: &str = "[REDACTED]";

/// RFC 3986 unreserved characters stay literal, as most encoders leave them.
const URL_UNRESERVED_LITERAL: AsciiSet = NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'_')
    .remove(b'.')
    .remove(b'~');

/// Redacts secret values plus their URL-encoded, JSON-escaped and base64 forms.
///
/// Overlapping matches are merged, so two secrets that overlap in the text leave no fragment behind.
#[derive(Clone)]
pub struct Redactor {
    needles: Vec<String>,
}

impl Redactor {
    /// Seeds the redactor. Fails if any secret is shorter than [`MIN_SECRET_LEN`] bytes.
    pub fn new<'a>(secrets: impl IntoIterator<Item = &'a str>) -> Result<Self, ExecError> {
        let mut needles = BTreeSet::new();
        for secret in secrets {
            if secret.len() < MIN_SECRET_LEN {
                return Err(ExecError::SecretTooShort {
                    min: MIN_SECRET_LEN,
                });
            }
            needles.extend(variants(secret));
        }
        Ok(Self {
            needles: needles.into_iter().collect(),
        })
    }

    /// Returns `text` with every secret form replaced by [`REDACTION_MARKER`].
    pub fn redact(&self, text: &str) -> String {
        let mut spans: Vec<(usize, usize)> = self
            .needles
            .iter()
            .flat_map(|needle| {
                text.match_indices(needle.as_str())
                    .map(|(start, found)| (start, start + found.len()))
            })
            .collect();
        spans.sort_unstable();

        let mut redacted = String::with_capacity(text.len());
        let mut copied_to = 0;
        let mut spans = spans.into_iter().peekable();
        while let Some((start, mut end)) = spans.next() {
            while let Some(&(next_start, next_end)) = spans.peek() {
                if next_start > end {
                    break;
                }
                end = end.max(next_end);
                spans.next();
            }
            if start >= copied_to {
                redacted.push_str(&text[copied_to..start]);
                redacted.push_str(REDACTION_MARKER);
                copied_to = end;
            }
        }
        redacted.push_str(&text[copied_to..]);
        redacted
    }

    /// Redacts an argument vector for logging or storage. Non-UTF-8 bytes are replaced lossily.
    pub fn redact_args(&self, args: &[OsString]) -> Vec<String> {
        args.iter()
            .map(|arg| self.redact(&arg.to_string_lossy()))
            .collect()
    }
}

fn variants(secret: &str) -> Vec<String> {
    let mut forms = vec![
        secret.to_owned(),
        utf8_percent_encode(secret, NON_ALPHANUMERIC).to_string(),
        utf8_percent_encode(secret, &URL_UNRESERVED_LITERAL).to_string(),
    ];
    let json = serde_json::to_string(secret).unwrap_or_default();
    forms.push(json.trim_matches('"').to_owned());
    for padded in [STANDARD.encode(secret), URL_SAFE.encode(secret)] {
        forms.push(padded.trim_end_matches('=').to_owned());
        forms.push(padded);
    }
    forms.retain(|form| form.len() >= MIN_SECRET_LEN);
    forms
}

#[cfg(test)]
mod tests {
    use super::*;

    fn redactor(secret: &str) -> Redactor {
        Redactor::new([secret]).unwrap()
    }

    #[test]
    fn redacts_the_raw_value() {
        assert_eq!(
            redactor("hunter2!x").redact("pw=hunter2!x end"),
            "pw=[REDACTED] end"
        );
    }

    #[test]
    fn redacts_url_encoded_forms() {
        let r = redactor("a b&c=d/é");
        assert_eq!(r.redact("q=a%20b%26c%3Dd%2F%C3%A9"), "q=[REDACTED]");
        assert_eq!(
            r.redact("q=a%20b%26c%3dd%2f%c3%a9"),
            "q=a%20b%26c%3dd%2f%c3%a9",
            "lowercase hex is not seeded"
        );
        assert_eq!(redactor("tok-en_1.~").redact("tok-en_1.~"), "[REDACTED]");
    }

    #[test]
    fn redacts_json_escaped_form() {
        let r = redactor("sec\"ret\\\n");
        assert_eq!(r.redact(r#"{"k":"sec\"ret\\\n"}"#), r#"{"k":"[REDACTED]"}"#);
    }

    #[test]
    fn redacts_base64_forms() {
        let r = redactor(">>>???ab");
        let standard = STANDARD.encode(">>>???ab");
        let url_safe = URL_SAFE.encode(">>>???ab");
        assert_ne!(standard, url_safe);
        for form in [
            standard.clone(),
            standard.trim_end_matches('=').to_owned(),
            url_safe.clone(),
        ] {
            assert_eq!(r.redact(&format!("x {form} y")), "x [REDACTED] y");
        }
    }

    #[test]
    fn overlapping_secrets_leave_no_fragment() {
        let r = Redactor::new(["abcd1234", "1234wxyz"]).unwrap();
        assert_eq!(r.redact("abcd1234wxyz!"), "[REDACTED]!");
    }

    #[test]
    fn nested_and_repeated_matches_are_merged() {
        let r = Redactor::new(["abcdefgh", "cdef"]).unwrap();
        assert_eq!(
            r.redact("abcdefgh cdef abcdefgh"),
            "[REDACTED] [REDACTED] [REDACTED]"
        );
    }

    #[test]
    fn short_secrets_are_refused() {
        assert!(matches!(
            Redactor::new(["abc"]),
            Err(ExecError::SecretTooShort { min: 4 })
        ));
        assert!(matches!(
            Redactor::new([""]),
            Err(ExecError::SecretTooShort { .. })
        ));
        assert!(Redactor::new(["abcd"]).is_ok());
    }

    #[test]
    fn text_without_secrets_is_unchanged() {
        assert_eq!(redactor("hunter2!x").redact("nothing here"), "nothing here");
    }

    #[test]
    fn redacts_arguments() {
        let r = redactor("hunter2!x");
        let args = vec![
            OsString::from("-H"),
            OsString::from("Authorization: hunter2!x"),
        ];
        assert_eq!(r.redact_args(&args), ["-H", "Authorization: [REDACTED]"]);
    }
}
