//! Template filters that turn stored values into text for people. Askama escapes their result like any other text.

use std::fmt::Display;

use askama::{Result, Values, filter_fn};

/// Stored names whose words are not simply the name with spaces.
const NAMES: [(&str, &str); 32] = [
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
    ("finding.new", "New finding"),
    ("finding.regressed", "Finding came back"),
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
