//! Small helpers the project pages share.

use std::time::{SystemTime, UNIX_EPOCH};

use axum::http::{HeaderMap, StatusCode, header};
use limes_auth::password::{MIN_PASSWORD_CHARS, PasswordError};
use limes_core::finding::{Severity, WaiverKind};

use crate::{AppState, error::AppError, policy::ProjectScope};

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

/// A sortable column: its key in the address, and the `aria-sort` it shows while the list is ordered by it (each
/// key orders one way only).
pub type SortColumn = (&'static str, &'static str);

/// The query of a page whose only parameter is the column its one table is ordered by.
#[derive(serde::Deserialize, Default)]
pub struct SortQuery {
    pub sort: Option<String>,
}

/// The column headings of one sortable table. The key in the address is allow-listed, so only these texts ever
/// reach a query or a comparison.
pub struct Sorter {
    path: String,
    /// The other parameters every heading keeps, such as filters. A cursor is left out: a new order starts at
    /// the first page.
    params: Vec<(&'static str, String)>,
    name: &'static str,
    columns: &'static [SortColumn],
    /// Empty for the default order.
    pub current: &'static str,
}

pub struct SortHead {
    pub href: String,
    pub order: Option<&'static str>,
}

impl Sorter {
    pub fn new(
        path: String,
        columns: &'static [SortColumn],
        value: Option<&str>,
        params: Vec<(&'static str, String)>,
    ) -> Result<Self, AppError> {
        Self::named("sort", path, columns, value, params)
    }

    /// Like [`Sorter::new`], under another parameter name, for a second table on one page.
    pub fn named(
        name: &'static str,
        path: String,
        columns: &'static [SortColumn],
        value: Option<&str>,
        params: Vec<(&'static str, String)>,
    ) -> Result<Self, AppError> {
        let current = match value {
            None | Some("") => "",
            Some(text) => columns
                .iter()
                .find(|(key, _)| *key == text)
                .map(|(key, _)| *key)
                .ok_or(AppError::BadRequest(StatusCode::BAD_REQUEST))?,
        };
        Ok(Self {
            path,
            params,
            name,
            columns,
            current,
        })
    }

    pub fn head(&self, key: &str) -> SortHead {
        let mut pairs: Vec<(&str, &str)> = self
            .params
            .iter()
            .map(|(name, value)| (*name, value.as_str()))
            .collect();
        pairs.push((self.name, key));
        SortHead {
            href: format!("{}?{}", self.path, query_string(&pairs)),
            order: self
                .columns
                .iter()
                .find(|(name, _)| *name == key && *name == self.current)
                .map(|(_, order)| *order),
        }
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

/// What to tell a person whose new password was refused.
pub fn password_problem(error: &PasswordError) -> Result<String, AppError> {
    match error {
        PasswordError::TooShort => Ok(format!(
            "The password must have at least {MIN_PASSWORD_CHARS} characters."
        )),
        PasswordError::TooLong => Ok("The password is too long.".to_owned()),
        PasswordError::HashingFailed => Err(AppError::Internal),
    }
}

/// This server's address as the request named it, for links and commands to copy. The host allow-list has already
/// checked the host; the scheme follows the cookie setting, which is off only for plain-HTTP loopback use.
pub fn own_origin(state: &AppState, headers: &HeaderMap) -> String {
    let scheme = if state.config.cookie_secure {
        "https"
    } else {
        "http"
    };
    let host = headers
        .get(header::HOST)
        .and_then(|value| value.to_str().ok())
        .unwrap_or("localhost");
    format!("{scheme}://{host}")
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
pub const PAGE_CHANGED_NOT_WAIVABLE: &str = "A replaced page cannot be waived or marked a false positive, as that would hide later replacements too. If the change is yours, open the finding and choose Accept the new page.";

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
    if !(1..=MAX_JUSTIFICATION_CHARS).contains(&justification.chars().count())
        || justification.contains('\0')
    {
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

pub fn unix_now() -> i64 {
    i64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |elapsed| elapsed.as_secs()),
    )
    .unwrap_or(i64::MAX)
}

/// EPSS from which a CVE counts as likely to be exploited; the attack path rules use the same line.
pub const LIKELY_EPSS: f32 = 0.1;

/// EPSS, a probability, as a percentage.
pub fn epss_text(epss: f32) -> String {
    format!("{:.1}%", epss * 100.0)
}

pub fn cvss_text(cvss: f32) -> String {
    format!("{cvss:.1}")
}

/// `CVE-<year>-<number>`, the form the database holds.
pub fn is_cve(text: &str) -> bool {
    let digits = |part: &str| part.bytes().all(|byte| byte.is_ascii_digit());
    text.strip_prefix("CVE-")
        .and_then(|rest| rest.split_once('-'))
        .is_some_and(|(year, number)| {
            year.len() == 4 && number.len() >= 4 && digits(year) && digits(number)
        })
}

/// Free text typed into a filter: trimmed, empty means no filter; too long or with a control character is a bad
/// request.
pub fn clean_term(value: Option<&str>, max_chars: usize) -> Result<Option<&str>, AppError> {
    let Some(text) = value.map(str::trim).filter(|text| !text.is_empty()) else {
        return Ok(None);
    };
    if text.chars().count() > max_chars || text.chars().any(char::is_control) {
        return Err(AppError::BadRequest(StatusCode::BAD_REQUEST));
    }
    Ok(Some(text))
}

/// The class that colours a score like its grade.
pub fn band(score: &i16) -> &'static str {
    match score {
        800.. => "band-a",
        600.. => "band-b",
        400.. => "band-c",
        200.. => "band-d",
        _ => "band-f",
    }
}

/// The class that colours the status of a scan, a scan step or a job.
pub fn run_state_class(status: &str) -> &'static str {
    match status {
        "succeeded" | "done" => "state-good",
        "failed" | "dead" => "state-bad",
        "running" | "cancelling" => "state-busy",
        _ => "",
    }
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
    fn search_terms_are_trimmed_and_bounded() {
        assert_eq!(clean_term(Some("  a b "), 3).unwrap(), Some("a b"));
        assert_eq!(clean_term(Some("  "), 3).unwrap(), None);
        assert!(clean_term(Some("abcd"), 3).is_err());
        assert!(clean_term(Some("a\0"), 3).is_err());
    }

    #[test]
    fn cve_ids_are_recognised() {
        assert!(is_cve("CVE-2024-0001") && is_cve("CVE-2024-123456"));
        for bad in [
            "",
            "CVE-2024",
            "CVE-24-0001",
            "CVE-2024-001",
            "cve-2024-0001",
            "CVE-2024-00x1",
        ] {
            assert!(!is_cve(bad), "{bad}");
        }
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
