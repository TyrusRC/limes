//! Small helpers the project pages share.

use std::time::{SystemTime, UNIX_EPOCH};

use axum::http::StatusCode;
use limes_core::finding::{Severity, WaiverKind};

use crate::{error::AppError, policy::ProjectScope};

/// Rows per page of every list; one more is fetched to know whether a next page exists.
pub const PAGE_SIZE: i64 = 50;

/// A filter value from a query string: empty means "no filter", anything outside `allowed` is a bad request, so
/// nothing unexpected ever reaches a query.
pub fn choice<'a>(value: Option<&'a str>, allowed: &[&str]) -> Result<Option<&'a str>, AppError> {
    match value {
        None | Some("") => Ok(None),
        Some(text) if allowed.contains(&text) => Ok(Some(text)),
        Some(_) => Err(AppError::BadRequest(StatusCode::BAD_REQUEST)),
    }
}

/// `key=value&...` of the pairs whose value is not empty, percent-encoded.
pub fn query_string(pairs: &[(&str, &str)]) -> String {
    let mut serializer = form_urlencoded::Serializer::new(String::new());
    for (key, value) in pairs.iter().filter(|(_, value)| !value.is_empty()) {
        serializer.append_pair(key, value);
    }
    serializer.finish()
}

/// The project's address prefix, for building links. The slug is validated at project creation.
pub fn base_url(scope: &ProjectScope) -> String {
    format!("/projects/{}", scope.project().slug)
}

/// At most `max_chars` characters of `text`, with an ellipsis when it was cut.
pub fn shorten(text: &str, max_chars: usize) -> String {
    if text.chars().count() <= max_chars {
        return text.to_owned();
    }
    let mut cut: String = text.chars().take(max_chars).collect();
    cut.push('\u{2026}');
    cut
}

/// A message or note body: 1 to 4000 characters once trimmed (the `remediation_messages` / `notes` constraint).
pub fn clean_body(text: &str) -> Result<&str, ()> {
    let text = text.trim();
    let length = text.chars().count();
    if (1..=limes_db::remediation::MAX_BODY_CHARS).contains(&length) {
        Ok(text)
    } else {
        Err(())
    }
}

/// How long a waiver may last. There is no "never": every decision comes back for another look.
pub const EXPIRY_CHOICES_DAYS: [u32; 4] = [30, 90, 180, 365];
const MAX_JUSTIFICATION_CHARS: usize = 2000;
const SECONDS_PER_DAY: i64 = 24 * 60 * 60;

/// A checked waiver form: what was decided, why, and until when (Unix seconds).
#[derive(Debug)]
pub struct Decision<'a> {
    pub kind: WaiverKind,
    pub justification: &'a str,
    pub expires_at: i64,
}

/// Checks the fields every waiver form has, or says what to correct.
pub fn parse_decision<'a>(
    kind: &str,
    justification: &'a str,
    expires_days: &str,
) -> Result<Decision<'a>, &'static str> {
    let kind = kind
        .parse()
        .map_err(|_| "Choose accepted risk or false positive.")?;
    let justification = justification.trim();
    if !(1..=MAX_JUSTIFICATION_CHARS).contains(&justification.chars().count()) {
        return Err("Explain the decision in 1 to 2000 characters.");
    }
    let days = expires_days
        .parse::<u32>()
        .ok()
        .filter(|days| EXPIRY_CHOICES_DAYS.contains(days))
        .ok_or("Choose when the decision expires.")?;
    Ok(Decision {
        kind,
        justification,
        expires_at: unix_now() + i64::from(days) * SECONDS_PER_DAY,
    })
}

fn unix_now() -> i64 {
    i64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |elapsed| elapsed.as_secs()),
    )
    .unwrap_or(i64::MAX)
}

pub fn severity_label(severity: i16) -> &'static str {
    Severity::from_i16(severity).map_or("unknown", Severity::as_str)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn choices_are_allow_listed() {
        assert_eq!(choice(None, &["a"]).unwrap(), None);
        assert_eq!(choice(Some(""), &["a"]).unwrap(), None);
        assert_eq!(choice(Some("a"), &["a"]).unwrap(), Some("a"));
        assert!(choice(Some("a'; DROP TABLE x"), &["a"]).is_err());
    }

    #[test]
    fn query_strings_skip_empty_values_and_encode_the_rest() {
        assert_eq!(query_string(&[("a", ""), ("b", "x y&z")]), "b=x+y%26z");
    }

    #[test]
    fn a_decision_needs_a_known_kind_a_reason_and_an_offered_expiry() {
        assert!(parse_decision("accepted_risk", " tracked ", "30").is_ok());
        for (kind, why, days) in [
            ("other", "tracked", "30"),
            ("accepted_risk", "  ", "30"),
            ("accepted_risk", "tracked", ""),
            ("accepted_risk", "tracked", "31"),
        ] {
            assert!(
                parse_decision(kind, why, days).is_err(),
                "{kind} {why} {days}"
            );
        }
        assert!(parse_decision("accepted_risk", &"x".repeat(2001), "30").is_err());
    }

    #[test]
    fn shortening_counts_characters() {
        assert_eq!(shorten("abcdef", 3), "abc\u{2026}");
        assert_eq!(shorten("abc", 3), "abc");
    }
}
