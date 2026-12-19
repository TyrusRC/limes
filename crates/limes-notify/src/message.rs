use serde_json::{Value, json};

const MAX_TEXT_CHARS: usize = 200;

/// One line of text from untrusted input: control characters become spaces and the length is bounded.
pub fn single_line(text: &str) -> String {
    let cleaned: String = text
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    let trimmed = cleaned.trim();
    let mut shortened: String = trimmed.chars().take(MAX_TEXT_CHARS).collect();
    if trimmed.chars().count() > MAX_TEXT_CHARS {
        shortened.push('\u{2026}');
    }
    shortened
}

/// Slack mrkdwn treats `& < >` specially (links and mentions), so they are escaped.
pub(crate) fn slack_escape(text: &str) -> String {
    single_line(text)
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

/// What a channel may say about one event: ids, a title, a severity and a link. Nothing else exists to leak.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Item {
    pub event_kind: String,
    pub severity: &'static str,
    pub title: String,
    pub link: Option<String>,
    pub asset_id: Option<i64>,
    pub finding_id: Option<i64>,
    pub created_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Message {
    /// `event`, `digest`, `test` or `report`.
    pub kind: &'static str,
    pub project: String,
    pub summary: String,
    pub items: Vec<Item>,
    /// How many events the message stands for (a digest lists at most a capped number of them).
    pub total: i64,
    /// A link to the report, for `report` messages.
    pub link: Option<String>,
}

impl Message {
    pub fn json(&self) -> Value {
        json!({
            "type": self.kind,
            "project": self.project,
            "summary": single_line(&self.summary),
            "total": self.total,
            "link": self.link,
            "items": self.items.iter().map(|item| json!({
                "event": item.event_kind,
                "severity": item.severity,
                "title": single_line(&item.title),
                "link": item.link,
                "asset_id": item.asset_id,
                "finding_id": item.finding_id,
                "created_at": item.created_at,
            })).collect::<Vec<_>>(),
        })
    }

    /// Plain text lines, the first being the summary.
    pub fn lines(&self, escape: fn(&str) -> String) -> Vec<String> {
        let mut lines = vec![escape(&self.summary)];
        for item in &self.items {
            let mut line = format!("[{}] {}", item.severity, escape(&item.title));
            if let Some(link) = &item.link {
                line.push_str(" - ");
                line.push_str(link);
            }
            lines.push(line);
        }
        if let Some(link) = &self.link {
            lines.push(link.clone());
        }
        lines
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn untrusted_titles_become_one_bounded_line_and_slack_special_characters_are_escaped() {
        assert_eq!(single_line("a\r\nb\u{7}c"), "a  b c");
        assert_eq!(
            single_line(&"x".repeat(500)).chars().count(),
            MAX_TEXT_CHARS + 1
        );
        assert_eq!(
            slack_escape("<!channel> <https://evil|click> & more"),
            "&lt;!channel&gt; &lt;https://evil|click&gt; &amp; more"
        );
    }
}
