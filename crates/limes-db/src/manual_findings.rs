//! Findings a person records by hand. No scan closes one: the closing queries in [`crate::findings`] work by scanner
//! source, and only [`resolve`] marks a manual finding fixed. Manual findings are left out of the score.

use limes_core::finding::{self, Severity};
use serde_json::{Map, Value};
use sqlx::PgPool;

use crate::{DbError, findings::record_finding_events, record_audit_event, remediation_rules};

pub const CREATED_ACTION: &str = "manual_finding_created";
pub const RESOLVED_ACTION: &str = "manual_finding_resolved";
pub const REOPENED_ACTION: &str = "manual_finding_reopened";

pub const MAX_NAME_CHARS: usize = 200;
pub const MAX_TEXT_CHARS: usize = 5000;
/// Per evidence field. Both fields, JSON escaped, stay under the 64 KiB the database allows.
pub const MAX_EVIDENCE_BYTES: usize = 8000;
const MAX_URL_BYTES: usize = 2048;
const MAX_LIST_ENTRIES: usize = 20;
/// Request and response headers whose values are credentials and are not stored.
const SECRET_HEADERS: [&str; 5] = [
    "authorization",
    "proxy-authorization",
    "cookie",
    "set-cookie",
    "x-api-key",
];

/// What the person typed. Empty text stands for "not given" where a field is optional.
#[derive(Debug, Clone, Default)]
pub struct ManualInput<'a> {
    pub name: &'a str,
    pub description: &'a str,
    pub remediation: &'a str,
    pub location: &'a str,
    /// CVE ids, separated by spaces or commas.
    pub cve: &'a str,
    /// CWE ids, separated by spaces or commas.
    pub cwe: &'a str,
    /// One URL per line.
    pub references: &'a str,
    pub request: &'a str,
    pub response: &'a str,
}

/// A [`ManualInput`] that passed the checks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManualFinding {
    name: String,
    description: String,
    remediation: String,
    location: String,
    cve: Vec<String>,
    cwe: Vec<String>,
    references: Vec<String>,
    request: String,
    response: String,
}

/// Checks and normalises the input; the error is the sentence to show the person.
pub fn check(input: &ManualInput<'_>) -> Result<ManualFinding, &'static str> {
    let name = input.name.trim();
    if name.is_empty()
        || name.chars().count() > MAX_NAME_CHARS
        || name.chars().any(char::is_control)
    {
        return Err("Give the finding a name of 1 to 200 characters.");
    }
    let description = text(input.description);
    let remediation = text(input.remediation);
    let (Some(description), Some(remediation)) = (description, remediation) else {
        return Err("The description and the remediation may hold 5000 characters each.");
    };
    let location = input.location.trim();
    if !location.is_empty() && !is_web_url(location) {
        return Err("The location must be an http or https URL without a user name.");
    }
    let references: Vec<String> = input
        .references
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .map(str::to_owned)
        .collect();
    if references.len() > MAX_LIST_ENTRIES || !references.iter().all(|url| is_web_url(url)) {
        return Err("References are up to 20 http or https URLs, one per line.");
    }
    let cve = ids(input.cve, "CVE-", |number| {
        number.split_once('-').is_some_and(|(year, serial)| {
            year.len() == 4
                && is_digits(year)
                && (4..=10).contains(&serial.len())
                && is_digits(serial)
        })
    })
    .ok_or("CVE ids look like CVE-2024-12345, at most 20 of them.")?;
    let cwe = ids(input.cwe, "CWE-", |number| {
        number.len() <= 6 && is_digits(number)
    })
    .ok_or("CWE ids look like CWE-79, at most 20 of them.")?;
    let (Some(request), Some(response)) = (evidence(input.request), evidence(input.response))
    else {
        return Err("The request and the response may hold 8000 bytes of text each.");
    };
    Ok(ManualFinding {
        name: name.to_owned(),
        description,
        remediation,
        location: location.to_owned(),
        cve,
        cwe,
        references,
        request,
        response,
    })
}

fn normalised(value: &str) -> Option<String> {
    let value = value.replace("\r\n", "\n");
    let is_text = |c: char| !c.is_control() || matches!(c, '\n' | '\r' | '\t');
    value.chars().all(is_text).then(|| value.trim().to_owned())
}

fn text(value: &str) -> Option<String> {
    normalised(value).filter(|text| text.chars().count() <= MAX_TEXT_CHARS)
}

fn evidence(value: &str) -> Option<String> {
    let value = normalised(value).filter(|text| text.len() <= MAX_EVIDENCE_BYTES)?;
    let is_curl = value.contains("curl");
    let lines: Vec<String> = value
        .lines()
        .map(|line| {
            let line = redact_headers(line);
            if is_curl {
                redact_curl_flags(&line)
            } else {
                line
            }
        })
        .collect();
    Some(lines.join("\n"))
}

const REMOVED: &str = "[removed]";

/// Where the quoted text starting at `from` ends: the next `quote` that is not escaped, else the end of the line.
fn closing_quote(line: &str, from: usize, quote: char) -> usize {
    let mut is_escaped = false;
    for (at, c) in line[from..].char_indices() {
        if c == quote && !is_escaped {
            return from + at;
        }
        // A single-quoted shell string has no escapes.
        is_escaped = c == '\\' && quote == '"' && !is_escaped;
    }
    line.len()
}

/// Removes the values of [`SECRET_HEADERS`]: a header line (also with the `>` and `<` of `curl -v`), a quoted
/// header such as `-H 'Cookie: ...'`, and `-H` or `--header` without quotes.
fn redact_headers(line: &str) -> String {
    let mut out = String::new();
    let mut copied = 0;
    for (colon, _) in line.match_indices(':') {
        if colon < copied {
            continue;
        }
        let before = line[..colon].trim_end();
        let start = before
            .rfind(|c: char| !(c.is_ascii_alphanumeric() || c == '-'))
            .map_or(0, |at| {
                at + before[at..].chars().next().map_or(1, char::len_utf8)
            });
        // `-HCookie:` has the flag attached to the name.
        let start = start
            + if before[start..].starts_with("-H") {
                2
            } else {
                0
            };
        let name = &before[start..];
        if !SECRET_HEADERS
            .iter()
            .any(|secret| name.eq_ignore_ascii_case(secret))
        {
            continue;
        }
        let lead = &line[..start];
        let flag = lead.trim_end();
        let is_header_line = lead
            .chars()
            .all(|c| c.is_whitespace() || matches!(c, '<' | '>'));
        let end = if is_header_line {
            line.len()
        } else if let Some(quote @ ('\'' | '"')) = lead.chars().last() {
            closing_quote(line, colon + 1, quote)
        } else if lead.ends_with('[') {
            // HTTP/2 lines of `curl -v`: `[cookie: ...]`.
            line.rfind(']')
                .filter(|end| *end > colon)
                .unwrap_or(line.len())
        } else if flag.ends_with("-H") || flag.ends_with("--header") || flag.ends_with("--header=")
        {
            line.len()
        } else {
            continue;
        };
        out.push_str(&line[copied..=colon]);
        out.push(' ');
        out.push_str(REMOVED);
        copied = end;
    }
    out.push_str(&line[copied..]);
    out
}

/// Removes the values of the curl flags that carry credentials: `-b`/`--cookie` with a `name=value` (not a cookie
/// file) and `-u`/`--user` with a `name:password`.
fn redact_curl_flags(line: &str) -> String {
    let mut out = String::new();
    let mut copied = 0;
    for (at, _) in line.match_indices('-') {
        let starts_word = line[..at]
            .chars()
            .next_back()
            .is_none_or(char::is_whitespace);
        if at < copied || !starts_word {
            continue;
        }
        let Some((value_at, marker)) = credential_flag(&line[at..]) else {
            continue;
        };
        let rest = &line[at + value_at..];
        let value = rest.trim_start_matches(|c: char| c.is_whitespace() || c == '=');
        let value = value.strip_prefix('$').unwrap_or(value);
        let mut start = line.len() - value.len();
        let end = match value.chars().next() {
            Some(quote @ ('\'' | '"')) => {
                start += 1;
                closing_quote(line, start, quote)
            }
            _ => value
                .find(char::is_whitespace)
                .map_or(line.len(), |length| start + length),
        };
        if !line[start..end].contains(marker) {
            continue;
        }
        out.push_str(&line[copied..start]);
        out.push_str(REMOVED);
        copied = end;
    }
    out.push_str(&line[copied..]);
    out
}

/// For a word that starts with a credential flag: where its value begins, and the character that marks the value as
/// a secret.
fn credential_flag(word: &str) -> Option<(usize, char)> {
    for (flag, marker) in [("--cookie", '='), ("--user", ':')] {
        if let Some(rest) = word.strip_prefix(flag) {
            return rest
                .starts_with(|c: char| c.is_whitespace() || c == '=')
                .then_some((flag.len(), marker));
        }
    }
    let short = word.strip_prefix('-')?;
    let letters = short
        .find(|c: char| !c.is_ascii_alphabetic())
        .unwrap_or(short.len());
    let marker = |flag| match flag {
        b'b' => Some('='),
        b'u' => Some(':'),
        _ => None,
    };
    let run = &short.as_bytes()[..letters];
    // `-b value` and `-sb value`; then `-bvalue`.
    let is_separate =
        short[letters..].starts_with(|c: char| c.is_whitespace() || "'\"$".contains(c));
    if is_separate && let Some(found) = run.last().copied().and_then(marker) {
        return Some((1 + letters, found));
    }
    run.first()
        .copied()
        .and_then(marker)
        .map(|found| (2, found))
}

fn is_web_url(url: &str) -> bool {
    if url.len() > MAX_URL_BYTES || url.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return false;
    }
    let lower = url.to_ascii_lowercase();
    let Some(rest) = lower
        .strip_prefix("https://")
        .or_else(|| lower.strip_prefix("http://"))
    else {
        return false;
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    !authority.is_empty() && !authority.contains(['@', '\\'])
}

fn is_digits(text: &str) -> bool {
    !text.is_empty() && text.bytes().all(|byte| byte.is_ascii_digit())
}

fn ids(value: &str, prefix: &str, is_number: impl Fn(&str) -> bool) -> Option<Vec<String>> {
    let mut found = Vec::new();
    for entry in value
        .split(|c: char| c == ',' || c.is_whitespace())
        .filter(|entry| !entry.is_empty())
    {
        let entry = entry.to_ascii_uppercase();
        if !is_number(entry.strip_prefix(prefix)?) {
            return None;
        }
        if !found.contains(&entry) {
            found.push(entry);
        }
    }
    (found.len() <= MAX_LIST_ENTRIES).then_some(found)
}

/// Stores a manual finding on an asset of the project and returns its id. `DbError::Invalid` when the asset is not in
/// this project. Without a location URL the asset's value is the location.
pub async fn create(
    pool: &PgPool,
    project_id: i64,
    asset_id: i64,
    actor_id: i64,
    severity: Severity,
    input: &ManualFinding,
) -> Result<i64, DbError> {
    let mut transaction = pool.begin().await?;
    let asset: Option<String> =
        sqlx::query_scalar("SELECT value FROM assets WHERE project_id = $1 AND id = $2 FOR SHARE")
            .bind(project_id)
            .bind(asset_id)
            .fetch_optional(&mut *transaction)
            .await?;
    let asset = asset.ok_or(DbError::Invalid)?;
    let location = if input.location.is_empty() {
        asset.as_str()
    } else {
        input.location.as_str()
    };
    let definition_id: String = sqlx::query_scalar(
        "INSERT INTO finding_definitions
            (id, source, category, title, description, remediation, default_severity, scored, cwe, cve,
             project_id, created_by, reference_urls)
         VALUES ('manual:' || gen_random_uuid(), 'manual', 'vulnerabilities', $1, $2, $3, $4, false, $5, $6,
                 $7, $8, $9)
         RETURNING id",
    )
    .bind(&input.name)
    .bind(&input.description)
    .bind(&input.remediation)
    .bind(severity.as_i16())
    .bind(&input.cwe)
    .bind(&input.cve)
    .bind(project_id)
    .bind(actor_id)
    .bind(&input.references)
    .fetch_one(&mut *transaction)
    .await?;
    let mut evidence = Map::new();
    for (key, value) in [("request", &input.request), ("response", &input.response)] {
        if !value.is_empty() {
            evidence.insert(key.to_owned(), Value::String(value.clone()));
        }
    }
    let fingerprint = finding::fingerprint(asset_id, &definition_id, location);
    let finding_id: i64 = sqlx::query_scalar(
        "INSERT INTO findings (project_id, asset_id, definition_id, location, fingerprint, severity, confidence,
                               evidence)
         VALUES ($1, $2, $3, $4, $5, $6, 'verified', $7)
         RETURNING id",
    )
    .bind(project_id)
    .bind(asset_id)
    .bind(&definition_id)
    .bind(location)
    .bind(fingerprint.as_slice())
    .bind(severity.as_i16())
    .bind(Value::Object(evidence))
    .fetch_one(&mut *transaction)
    .await?;
    for cve in &input.cve {
        crate::findings::record_finding_cve(&mut transaction, project_id, finding_id, cve).await?;
    }
    record_finding_events(&mut transaction, project_id, "finding.new", &[finding_id]).await?;
    remediation_rules::apply_rules(&mut transaction, project_id, &[finding_id]).await?;
    record_audit_event(
        &mut *transaction,
        Some(actor_id),
        Some(project_id),
        CREATED_ACTION,
        &finding_id.to_string(),
    )
    .await?;
    transaction.commit().await?;
    Ok(finding_id)
}

/// Marks an open manual finding, or one of a gated template, fixed with the person's note; for the latter this also
/// allows its template to run once more. `false` when the finding is neither or is already closed.
pub async fn resolve(
    pool: &PgPool,
    project_id: i64,
    finding_id: i64,
    actor_id: i64,
    note: &str,
) -> Result<bool, DbError> {
    let note = note.trim();
    if note.is_empty() || note.chars().count() > crate::remediation::MAX_BODY_CHARS {
        return Err(DbError::Invalid);
    }
    let mut transaction = pool.begin().await?;
    let closed = sqlx::query(
        "UPDATE findings f SET status = 'fixed', fixed_at = now()
         FROM finding_definitions d
         WHERE f.project_id = $1 AND f.id = $2 AND d.id = f.definition_id
           AND (d.source = 'manual' OR EXISTS (
                   SELECT 1 FROM gated_template_runs g WHERE g.project_id = f.project_id AND g.finding_id = f.id))
           AND f.status IN ('open', 'regressed')",
    )
    .bind(project_id)
    .bind(finding_id)
    .execute(&mut *transaction)
    .await?
    .rows_affected();
    if closed == 0 {
        return Ok(false);
    }
    sqlx::query(
        "UPDATE gated_template_runs SET released = true WHERE project_id = $1 AND finding_id = $2",
    )
    .bind(project_id)
    .bind(finding_id)
    .execute(&mut *transaction)
    .await?;
    sqlx::query(
        "INSERT INTO finding_resolutions (project_id, finding_id, actor_id, note) VALUES ($1, $2, $3, $4)",
    )
    .bind(project_id)
    .bind(finding_id)
    .bind(actor_id)
    .bind(note)
    .execute(&mut *transaction)
    .await?;
    record_finding_events(&mut transaction, project_id, "finding.fixed", &[finding_id]).await?;
    record_audit_event(
        &mut *transaction,
        Some(actor_id),
        Some(project_id),
        RESOLVED_ACTION,
        &finding_id.to_string(),
    )
    .await?;
    transaction.commit().await?;
    Ok(true)
}

/// Opens a resolved manual finding again, as `regressed`. `first_seen` stays, so its SLA clock is not restarted. `false` when there is nothing of that kind to open.
pub async fn reopen(
    pool: &PgPool,
    project_id: i64,
    finding_id: i64,
    actor_id: i64,
) -> Result<bool, DbError> {
    let mut transaction = pool.begin().await?;
    let opened = sqlx::query(
        "UPDATE findings f SET status = 'regressed', fixed_at = NULL, last_seen = now(),
                reopened_count = f.reopened_count + 1
         FROM finding_definitions d
         WHERE f.project_id = $1 AND f.id = $2 AND d.id = f.definition_id AND d.source = 'manual'
           AND f.status = 'fixed'",
    )
    .bind(project_id)
    .bind(finding_id)
    .execute(&mut *transaction)
    .await?
    .rows_affected();
    if opened == 0 {
        return Ok(false);
    }
    record_finding_events(
        &mut transaction,
        project_id,
        "finding.reopened",
        &[finding_id],
    )
    .await?;
    remediation_rules::apply_rules(&mut transaction, project_id, &[finding_id]).await?;
    record_audit_event(
        &mut *transaction,
        Some(actor_id),
        Some(project_id),
        REOPENED_ACTION,
        &finding_id.to_string(),
    )
    .await?;
    transaction.commit().await?;
    Ok(true)
}

/// Open or regressed manual findings that no waiver covers. The score and its issue counts leave them out.
pub async fn open_count(pool: &PgPool, project_id: i64) -> Result<i64, DbError> {
    let sql = format!(
        "SELECT count(*) FROM findings f
         JOIN finding_definitions d ON d.id = f.definition_id
         {lateral}
         WHERE f.project_id = $1 AND d.source = 'manual' AND f.status IN ('open', 'regressed')
           AND active_waiver.kind IS NULL",
        lateral = crate::findings::waiver_lateral("now()")
    );
    Ok(sqlx::query_scalar(sqlx::AssertSqlSafe(sql))
        .bind(project_id)
        .fetch_one(pool)
        .await?)
}

/// What a manual finding has beyond other findings.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct ManualDetail {
    pub added_at: String,
    pub reference_urls: Vec<String>,
}

pub async fn detail(
    pool: &PgPool,
    project_id: i64,
    definition_id: &str,
) -> Result<Option<ManualDetail>, DbError> {
    Ok(sqlx::query_as(
        "SELECT d.created_at::text AS added_at, d.reference_urls
         FROM finding_definitions d WHERE d.project_id = $1 AND d.id = $2",
    )
    .bind(project_id)
    .bind(definition_id)
    .fetch_optional(pool)
    .await?)
}

/// The notes a finding was resolved with, oldest first.
pub async fn resolutions(
    pool: &PgPool,
    project_id: i64,
    finding_id: i64,
) -> Result<Vec<crate::remediation::MessageRow>, DbError> {
    Ok(sqlx::query_as(
        "SELECT COALESCE(u.username::text, 'deleted user') AS author, r.note AS body,
                r.created_at::text AS created_at
         FROM finding_resolutions r LEFT JOIN users u ON u.id = r.actor_id
         WHERE r.project_id = $1 AND r.finding_id = $2 ORDER BY r.id",
    )
    .bind(project_id)
    .bind(finding_id)
    .fetch_all(pool)
    .await?)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn input() -> ManualInput<'static> {
        ManualInput {
            name: "Broken access control",
            ..ManualInput::default()
        }
    }

    #[test]
    fn credentials_in_evidence_are_not_kept() {
        let checked = check(&ManualInput {
            request: "GET / HTTP/1.1\r\nAuthorization: Bearer abc\r\ncookie: s=1\r\nHost: a.example",
            ..input()
        })
        .unwrap();
        assert_eq!(
            checked.request,
            "GET / HTTP/1.1\nAuthorization: [removed]\ncookie: [removed]\nHost: a.example"
        );
    }

    #[test]
    fn credentials_in_curl_commands_and_verbose_output_are_not_kept() {
        for (line, kept) in [
            (
                "> Authorization: Bearer s3cret",
                "> Authorization: [removed]",
            ),
            ("< Set-Cookie: s=s3cret; Path=/", "< Set-Cookie: [removed]"),
            (
                "* [HTTP/2] [1] [cookie: s=s3cret]",
                "* [HTTP/2] [1] [cookie: [removed]]",
            ),
            (
                "curl -H 'Cookie: a=s3cret; b=2' https://a.example/",
                "curl -H 'Cookie: [removed]' https://a.example/",
            ),
            (
                r#"curl --header "Authorization: Bearer \"s3cret\"" -v"#,
                r#"curl --header "Authorization: [removed]" -v"#,
            ),
            (
                "curl -H'X-Api-Key: s3cret' --header=Proxy-Authorization:s3cret",
                "curl -H'X-Api-Key: [removed]' --header=Proxy-Authorization: [removed]",
            ),
            ("curl -HCookie:s=s3cret", "curl -HCookie: [removed]"),
            (
                "curl -b 'sid=s3cret; t=1' --cookie sid=s3cret -bsid=s3cret",
                "curl -b '[removed]' --cookie [removed] -b[removed]",
            ),
            (
                "curl -sb sid=s3cret --cookie=$'sid=s3cret' -u admin:s3cret",
                "curl -sb [removed] --cookie=$'[removed]' -u [removed]",
            ),
            (
                "curl \\\n  -b \"sid=s3cret\"",
                "curl \\\n  -b \"[removed]\"",
            ),
        ] {
            assert_eq!(evidence(line).unwrap(), kept, "{line}");
        }
        for harmless in [
            "curl -b cookies.txt -s https://a.example/?user=1",
            "The session cookie: it has no Secure flag",
            "Access-Control-Allow-Headers: authorization",
            "sort -b a=1",
        ] {
            assert_eq!(evidence(harmless).unwrap(), harmless);
        }
    }

    #[test]
    fn urls_ids_and_sizes_are_checked() {
        let ok = check(&ManualInput {
            cve: "cve-2024-12345, CVE-2024-12345",
            cwe: "CWE-79",
            references: "https://example.com/a\n\nhttp://example.com/b",
            location: "https://example.com/a?b=1",
            ..input()
        })
        .unwrap();
        assert_eq!(ok.cve, ["CVE-2024-12345"]);
        assert_eq!(ok.references.len(), 2);
        let long = "x".repeat(MAX_EVIDENCE_BYTES + 1);
        for bad in [
            ManualInput {
                name: " ",
                ..input()
            },
            ManualInput {
                location: "javascript:alert(1)",
                ..input()
            },
            ManualInput {
                location: "https://user:pass@example.com/",
                ..input()
            },
            ManualInput {
                references: "ftp://example.com",
                ..input()
            },
            ManualInput {
                cve: "CVE-1",
                ..input()
            },
            ManualInput {
                cwe: "79",
                ..input()
            },
            ManualInput {
                response: &long,
                ..input()
            },
            ManualInput {
                description: "a\0b",
                ..input()
            },
        ] {
            assert!(check(&bad).is_err(), "{bad:?}");
        }
    }
}
