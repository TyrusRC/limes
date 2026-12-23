use serde_json::{Value, json};

const MAX_TEXT_CHARS: usize = 200;
/// Teams refuses a message above about 28 KB; the rest of a long digest is left to the web page.
const MAX_CARD_ITEM_BYTES: usize = 20 * 1024;
/// An email lists at most this many events.
const MAX_EMAIL_ITEMS: usize = 100;
/// A zero-width space: invisible, but it breaks a markup sequence.
const BREAK: char = '\u{200b}';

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

/// Text for a card's `TextRun`, which is defined as plain text. Some Teams clients (iOS) were reported to read it as
/// markdown anyway, so link, autolink, mention and template syntax is broken with an invisible character.
fn teams_text(text: &str) -> String {
    single_line(text)
        .replace("](", &format!("]{BREAK}("))
        .replace("://", &format!(":{BREAK}//"))
        .replace('<', &format!("<{BREAK}"))
        .replace("{{", &format!("{{{BREAK}{{"))
}

fn text_run(text: &str) -> Value {
    json!({ "type": "TextRun", "text": text })
}

fn bold_run(text: &str) -> Value {
    json!({ "type": "TextRun", "text": text, "weight": "Bolder" })
}

fn open_action(link: &str) -> Value {
    json!({ "type": "Action.OpenUrl", "title": "Open in Limes", "url": link })
}

/// Teams' own colour names; the severity is always written out too.
fn severity_color(severity: &str) -> &'static str {
    match severity {
        "critical" | "high" => "Attention",
        "medium" => "Warning",
        _ => "Default",
    }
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

    fn not_listed(&self, listed: usize) -> i64 {
        self.total - i64::try_from(listed).unwrap_or(i64::MAX)
    }

    /// The request body of the Teams "When a Teams webhook request is received" trigger: one Adaptive Card. Untrusted
    /// text only appears in `TextRun`s (see [`teams_text`]); the only URLs are links to this Limes site.
    pub(crate) fn teams_body(&self) -> Value {
        let paragraph = |runs: Vec<Value>| json!({ "type": "RichTextBlock", "inlines": runs });
        let mut blocks = vec![paragraph(vec![bold_run(&format!(
            "Limes: {}",
            teams_text(&self.project)
        ))])];
        if self.kind != "event" {
            blocks.push(paragraph(vec![text_run(&teams_text(&self.summary))]));
        }
        // One link is a button; the links of a digest sit behind each line.
        let button = match self.items.as_slice() {
            [item] => item.link.as_ref(),
            _ => self.link.as_ref(),
        };
        let mut bytes = 0;
        let mut listed = 0;
        for item in &self.items {
            let mut severity = bold_run(&format!("[{}] ", item.severity));
            severity["color"] = severity_color(item.severity).into();
            let mut runs = vec![severity, text_run(&teams_text(&item.title))];
            if let (None, Some(link)) = (button, &item.link) {
                let mut open = text_run("  Open");
                open["selectAction"] = open_action(link);
                runs.push(open);
            }
            let block = paragraph(runs);
            bytes += block.to_string().len();
            if bytes > MAX_CARD_ITEM_BYTES {
                break;
            }
            blocks.push(block);
            listed += 1;
        }
        if listed > 0 && self.not_listed(listed) > 0 {
            blocks.push(paragraph(vec![text_run(&format!(
                "and {} more in Limes",
                self.not_listed(listed)
            ))]));
        }
        let mut card = json!({
            "$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
            "type": "AdaptiveCard",
            "version": "1.2",
            "body": blocks,
        });
        if let Some(link) = button {
            card["actions"] = json!([open_action(link)]);
        }
        json!({
            "type": "message",
            "attachments": [{
                "contentType": "application/vnd.microsoft.card.adaptive",
                "contentUrl": null,
                "content": card,
            }],
        })
    }

    pub(crate) fn email_subject(&self) -> String {
        match self.items.as_slice() {
            [item] if self.kind == "event" => format!(
                "[Limes] [{}] {} ({})",
                item.severity,
                single_line(&item.title),
                self.project
            ),
            _ => format!("[Limes] {}: {}", self.project, single_line(&self.summary)),
        }
    }

    /// A plain text mail: what it is about, then one short block per event.
    pub(crate) fn email_body(&self) -> String {
        let mut text = match self.kind {
            "event" => format!("New alert in project {}\n", self.project),
            "test" => format!(
                "{}\n\nEmail alerts for project {} reach this address.\n",
                self.summary, self.project
            ),
            _ => format!("Project {}: {}\n", self.project, single_line(&self.summary)),
        };
        let listed = self.items.len().min(MAX_EMAIL_ITEMS);
        for item in &self.items[..listed] {
            let seen = item.created_at.replace('T', " ").replace('Z', " UTC");
            text.push_str(&format!(
                "\n[{}] {}\n  {seen}\n",
                item.severity,
                single_line(&item.title)
            ));
            if let Some(link) = &item.link {
                text.push_str(&format!("  {link}\n"));
            }
        }
        if listed > 0 && self.not_listed(listed) > 0 {
            text.push_str(&format!(
                "\nand {} more in Limes\n",
                self.not_listed(listed)
            ));
        }
        if let Some(link) = &self.link {
            text.push_str(&format!("\n{link}\n"));
        }
        text.push_str("\n-- \nSent by Limes. A project admin manages these messages.\n");
        text
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn item(title: &str, link: Option<&str>) -> Item {
        Item {
            event_kind: "finding.new".into(),
            severity: "high",
            title: title.into(),
            link: link.map(str::to_owned),
            asset_id: None,
            finding_id: Some(7),
            created_at: "2026-12-24T09:30:00Z".into(),
        }
    }

    fn message(kind: &'static str, summary: &str, items: Vec<Item>, total: i64) -> Message {
        Message {
            kind,
            project: "alpha".into(),
            summary: summary.into(),
            items,
            total,
            link: None,
        }
    }

    /// Fails when `hostile` appears anywhere but in the text of a `TextRun`.
    fn assert_text_only_in_runs(value: &Value, hostile: &str) {
        match value {
            Value::Object(map) => {
                let is_run = map.get("type").is_some_and(|t| t == "TextRun");
                for (key, child) in map {
                    if !(is_run && key == "text") {
                        assert_text_only_in_runs(child, hostile);
                    }
                }
            }
            Value::Array(list) => list
                .iter()
                .for_each(|child| assert_text_only_in_runs(child, hostile)),
            Value::String(text) => assert!(!text.contains(hostile), "{text}"),
            _ => {}
        }
    }

    #[test]
    fn a_teams_card_keeps_untrusted_text_inert() {
        let hostile = "HOSTILE [click](https://evil.example) <at>Everyone</at> <https://evil.example> {{DATE(2026-01-01T00:00:00Z)}} **b**";
        let link = "https://limes.example.com/projects/alpha/findings/7";
        let body = message("event", hostile, vec![item(hostile, Some(link))], 1).teams_body();
        assert_eq!(body["type"], "message");
        let attachment = &body["attachments"][0];
        assert_eq!(
            attachment["contentType"],
            "application/vnd.microsoft.card.adaptive"
        );
        assert!(attachment["contentUrl"].is_null());
        let card = &attachment["content"];
        assert_eq!(card["type"], "AdaptiveCard");
        assert_eq!(card["actions"][0]["url"], link);
        assert!(card.get("msteams").is_none(), "no mention entities");
        assert_text_only_in_runs(&body, "HOSTILE");
        let text = body.to_string();
        for markup in ["](", "https://evil", "<at>", "</at>", "<http", "{{"] {
            assert!(!text.contains(markup), "{markup}: {text}");
        }
        // The text itself is still there to read.
        let shown = text.replace(BREAK, "");
        assert!(shown.contains("[click](https://evil.example)"), "{shown}");
    }

    #[test]
    fn a_long_teams_digest_stays_under_the_size_limit_and_says_what_is_missing() {
        let link = "https://limes.example.com/projects/alpha/findings/7";
        let long = "\u{1ea3}".repeat(300);
        let items = vec![item(&long, Some(link)); 200];
        let body = message("digest", "250 events in this digest", items, 250).teams_body();
        let text = body.to_string();
        assert!(text.len() < 25 * 1024, "{}", text.len());
        let blocks = body["attachments"][0]["content"]["body"]
            .as_array()
            .unwrap();
        let listed = blocks.len() - 3; // heading, summary and the closing line
        assert!(listed > 10);
        assert_eq!(
            blocks.last().unwrap()["inlines"][0]["text"],
            format!("and {} more in Limes", 250 - listed)
        );
        assert_eq!(blocks[2]["inlines"][2]["selectAction"]["url"], link);
    }

    #[test]
    fn an_alert_email_reads_well() {
        let link = "https://limes.example.com/projects/alpha/findings/7";
        let title = "Open admin panel\r\nBcc: x@evil.example";
        let mail = message("event", title, vec![item(title, Some(link))], 1);
        assert_eq!(
            mail.email_subject(),
            "[Limes] [high] Open admin panel  Bcc: x@evil.example (alpha)"
        );
        let expected = [
            "New alert in project alpha",
            "",
            "[high] Open admin panel  Bcc: x@evil.example",
            "  2026-12-24 09:30:00 UTC",
            "  https://limes.example.com/projects/alpha/findings/7",
            "",
            "-- ",
            "Sent by Limes. A project admin manages these messages.",
            "",
        ];
        assert_eq!(mail.email_body(), expected.join("\n"));
        let digest = message(
            "digest",
            "3 events in this digest",
            vec![item("a", None)],
            3,
        );
        assert_eq!(
            digest.email_subject(),
            "[Limes] alpha: 3 events in this digest"
        );
        assert!(digest.email_body().contains("and 2 more in Limes"));
        let test = message("test", "Test message from Limes", vec![], 0).email_body();
        assert!(test.starts_with("Test message from Limes\n\nEmail alerts for project alpha"));
    }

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
