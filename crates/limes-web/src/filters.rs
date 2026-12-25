//! Template filters that turn stored values into text for people. Askama escapes their result like any other text.

use std::fmt::Display;

use askama::{Result, Values, filter_fn};

/// Stored names whose words are not simply the name with spaces.
const NAMES: [(&str, &str); 62] = [
    // Assets.
    ("ip", "IP address"),
    ("cidr", "Network (CIDR)"),
    ("hostname", "Host name"),
    ("owned_root", "Owned root domain"),
    ("co_brand", "Co-brand"),
    // Scans.
    ("asm", "Attack surface"),
    // Facts and categories.
    ("cdn", "CDN"),
    ("dns", "DNS"),
    ("http", "HTTP"),
    ("github", "GitHub"),
    ("gitlab", "GitLab"),
    ("azure_devops", "Azure DevOps"),
    ("os", "Operating system"),
    ("tech", "Technology"),
    ("tls", "TLS"),
    // Decisions and requests.
    ("definition_all_assets", "All assets"),
    ("definition_selected_assets", "Selected assets"),
    ("finding", "One finding"),
    ("wont_fix", "Won't fix"),
    // Change events.
    ("asset_discovered", "New asset"),
    ("ct_new_name", "New name in a certificate"),
    ("dns_changed", "DNS records changed"),
    ("dns_dangling_cname", "Dangling CNAME"),
    ("fact_changed", "Fact changed"),
    ("fact_new", "New fact"),
    ("fact_removed", "Fact gone"),
    ("lookalike_found", "Lookalike domain found"),
    ("leaks_found", "Leaked credentials found"),
    ("vendor_change", "Vendor changed"),
    ("finding.new", "New finding"),
    ("finding.regressed", "Finding came back"),
    ("finding.fixed", "Finding fixed"),
    ("finding.waived", "Risk accepted"),
    ("finding.false_positive", "Marked false positive"),
    ("finding.reopened", "Finding reopened"),
    ("finding.fix_claimed", "Fix claimed"),
    // Background jobs.
    ("graph.evaluate_combinations", "Attack paths"),
    ("monitor.ct", "Certificate watch"),
    ("monitor.dns", "DNS watch"),
    ("notify.deliver", "Alert message"),
    ("report.generate", "Report"),
    ("retention.sweep", "Clean-up of old data"),
    ("stage.checks", "Scan: checks"),
    ("stage.crawl", "Scan: crawl"),
    ("stage.dast", "Scan: web vulnerabilities"),
    ("stage.discovery", "Scan: discovery"),
    ("stage.dns", "Scan: DNS records"),
    ("stage.network", "Scan: ports"),
    ("stage.nuclei", "Scan: known vulnerabilities"),
    ("stage.probe", "Scan: web services"),
    ("stage.resolve", "Scan: name resolution"),
    ("dead", "Gave up"),
    ("brand.lookalikes", "Lookalike domain watch"),
    ("leaks.hibp", "Leaked credentials check"),
    ("io", "Monitoring, alerts and reports"),
    // Integrations.
    ("jira", "Jira"),
    ("slack", "Slack"),
    ("teams", "Microsoft Teams"),
    // Tokens.
    ("read", "Read"),
    ("read_write", "Read and write"),
    ("read_only", "Read only"),
    // Accounts.
    ("global_admin", "Global administrator"),
];

/// A stored name such as `owned_host` in words: `Owned host`. Text that is not such a name stays as it is.
pub fn words(name: &str) -> String {
    if let Some((_, text)) = NAMES.iter().find(|(known, _)| *known == name) {
        return (*text).to_owned();
    }
    let is_name = name
        .bytes()
        .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_');
    let mut characters = name.chars();
    match characters.next() {
        Some(first) if is_name => {
            let rest = characters.as_str().replace('_', " ");
            format!("{}{rest}", first.to_ascii_uppercase())
        }
        _ => name.to_owned(),
    }
}

/// Why a job or a delivery failed, for the codes that say little on their own.
pub fn problem_text(code: &str) -> String {
    match code {
        "unknown_job" => {
            "the worker does not know this kind of job, so it is older than this server: update the worker"
                .to_owned()
        }
        "lease expired" => "the worker stopped before the job was finished".to_owned(),
        "rate_limited" => "too many messages in a short time".to_owned(),
        other => {
            let text = words(other);
            let mut characters = text.chars();
            match characters.next() {
                // Codes become the end of a sentence; other text is quoted as it is.
                Some(first) if text != other => first.to_lowercase().chain(characters).collect(),
                _ => text,
            }
        }
    }
}

/// `{{ code|problem }}`: see [`problem_text`].
#[filter_fn]
pub fn problem(code: impl Display, _: &dyn Values) -> Result<String> {
    Ok(problem_text(&code.to_string()))
}

/// A Postgres timestamp such as `2026-12-23 14:43:40.686026+00` to the minute: `2026-12-23 14:43 UTC`. Another
/// offset is kept, and text that is not a timestamp stays as it is.
pub fn minute(timestamp: &str) -> String {
    const SHAPE: &[u8] = b"0000-00-00 00:00:00";
    let bytes = timestamp.as_bytes();
    let has_shape = bytes.len() > SHAPE.len()
        && SHAPE.iter().zip(bytes).all(|(shape, byte)| match shape {
            b'0' => byte.is_ascii_digit(),
            b' ' => matches!(byte, b' ' | b'T'),
            other => other == byte,
        });
    if !has_shape {
        return timestamp.to_owned();
    }
    let zone =
        timestamp[SHAPE.len()..].trim_start_matches(|c: char| c == '.' || c.is_ascii_digit());
    let zone = match zone {
        "+00" | "+00:00" | "Z" => "UTC",
        other => other.trim(),
    };
    format!("{} {} {zone}", &timestamp[..10], &timestamp[11..16])
}

const MINUTE: i64 = 60;
const HOUR: i64 = 60 * MINUTE;
const DAY: i64 = 24 * HOUR;
/// Beyond this a date says more than a number of days.
const MAX_RELATIVE_DAYS: i64 = 60;

/// Days from 1970-01-01 to a date of the Gregorian calendar (Hinnant's `days_from_civil`).
fn days_since_epoch(year: i64, month: i64, day: i64) -> i64 {
    let year = if month <= 2 { year - 1 } else { year };
    let era = year.div_euclid(400);
    let year_of_era = year.rem_euclid(400);
    let day_of_year = (153 * ((month + 9) % 12) + 2) / 5 + day - 1;
    era * 146_097 + year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year - 719_468
}

/// Unix seconds of a UTC timestamp in the forms of [`minute`]; `None` for anything else.
fn epoch(timestamp: &str) -> Option<i64> {
    let shown = minute(timestamp);
    let text = shown.strip_suffix(" UTC")?;
    let number = |range: std::ops::Range<usize>| text.get(range)?.parse::<i64>().ok();
    let days = days_since_epoch(number(0..4)?, number(5..7)?, number(8..10)?);
    Some(days * DAY + number(11..13)? * HOUR + number(14..16)? * MINUTE)
}

/// How long ago a timestamp was at `now`, or how far ahead it is: `3 hours ago`, `in 12 days`. A time long ago is
/// its date, and text that is not a UTC timestamp stays as it is.
pub fn relative(timestamp: &str, now: i64) -> String {
    let Some(at) = epoch(timestamp) else {
        return minute(timestamp);
    };
    let distance = (now - at).abs();
    let (count, unit) = match distance {
        ..HOUR => (distance / MINUTE, "minute"),
        HOUR..DAY => (distance / HOUR, "hour"),
        _ => (distance / DAY, "day"),
    };
    let plural = if count == 1 { "" } else { "s" };
    match (count, at > now) {
        (0, _) => "just now".to_owned(),
        (_, true) => format!("in {count} {unit}{plural}"),
        (_, false) if unit == "day" && count > MAX_RELATIVE_DAYS => timestamp[..10].to_owned(),
        (_, false) => format!("{count} {unit}{plural} ago"),
    }
}

/// `{{ timestamp|ago }}`: see [`relative`]. Pair it with `when` in a `title`, as `ui::when` does.
#[filter_fn]
pub fn ago(timestamp: impl Display, _: &dyn Values) -> Result<String> {
    Ok(relative(&timestamp.to_string(), crate::pages::unix_now()))
}

/// `{{ name|label }}`: see [`words`].
#[filter_fn]
pub fn label(name: impl Display, _: &dyn Values) -> Result<String> {
    Ok(words(&name.to_string()))
}

/// `{{ timestamp|when }}`: see [`minute`].
#[filter_fn]
pub fn when(timestamp: impl Display, _: &dyn Values) -> Result<String> {
    Ok(minute(&timestamp.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stored_names_become_words() {
        for (name, text) in [
            ("owned_host", "Owned host"),
            ("wont_fix", "Won't fix"),
            ("finding.new", "New finding"),
            ("asm", "Attack surface"),
            ("high", "High"),
            ("", ""),
            // Not stored names.
            ("Nobody", "Nobody"),
            ("<b>x_y</b>", "<b>x_y</b>"),
        ] {
            assert_eq!(words(name), text);
        }
    }

    #[test]
    fn times_are_told_from_now() {
        // 2026-12-24 12:00:00 UTC.
        let now = 1_798_113_600;
        for (stored, shown) in [
            ("2026-12-24 12:00:10+00", "just now"),
            ("2026-12-24 11:58:59.5+00", "2 minutes ago"),
            ("2026-12-24 10:30:00+00", "1 hour ago"),
            ("2026-12-23 11:59:00+00", "1 day ago"),
            ("2026-12-01T12:00:00Z", "23 days ago"),
            ("2026-01-02 03:04:05+00", "2026-01-02"),
            ("2027-01-23 13:00:00+00", "in 30 days"),
            ("2026-12-24 10:30:00+05:30", "2026-12-24 10:30 +05:30"),
            ("never", "never"),
            ("", ""),
        ] {
            assert_eq!(relative(stored, now), shown, "{stored}");
        }
    }

    #[test]
    fn timestamps_are_cut_to_the_minute_and_other_text_is_kept() {
        for (stored, shown) in [
            ("2026-12-23 14:43:40.686026+00", "2026-12-23 14:43 UTC"),
            ("2026-12-23 14:43:40+00", "2026-12-23 14:43 UTC"),
            ("2026-12-23T14:43:40Z", "2026-12-23 14:43 UTC"),
            ("2026-12-23 14:43:40.6+05:30", "2026-12-23 14:43 +05:30"),
            ("2026-12-23 14:43 UTC", "2026-12-23 14:43 UTC"),
            ("2026-12-23", "2026-12-23"),
            ("never", "never"),
            (
                "\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}",
                "\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}",
            ),
        ] {
            assert_eq!(minute(stored), shown);
        }
    }
}
