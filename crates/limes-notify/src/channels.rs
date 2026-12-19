//! The four channels: what a valid configuration looks like and how a [`Message`] is sent through each.

use crate::message::slack_escape;
use crate::transport::{HttpTransport, MailTransport};
use crate::{Message, SendError, single_line};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use limes_db::alerts::IntegrationKind;
use limes_net::vet_url;
use serde_json::{Value, json};

const MAX_URL_CHARS: usize = 500;
const SLACK_HOST: &str = "hooks.slack.com";
const MAX_RECIPIENTS: usize = 5;
const MAX_SECRET_CHARS: usize = 500;
const MIN_SIGNING_KEY_CHARS: usize = 8;
const SIGNATURE_HEADER: &str = "x-limes-signature";
const DEFAULT_ISSUE_TYPE: &str = "Task";

/// An https URL of at most 500 characters that the guarded client would accept (no credentials, no internal host).
fn vetted_https_url(text: &str) -> Result<url_parts::Parts, &'static str> {
    if text.chars().count() > MAX_URL_CHARS {
        return Err("The URL is too long.");
    }
    let url = vet_url(text).map_err(|_| "That is not an acceptable public URL.")?;
    if url.scheme() != "https" {
        return Err("The URL must use https.");
    }
    Ok(url_parts::Parts {
        host: url.host_str().unwrap_or_default().to_owned(),
        has_port: url.port().is_some(),
    })
}

mod url_parts {
    pub struct Parts {
        pub host: String,
        pub has_port: bool,
    }
}

/// Checks the non-secret settings of an integration and returns them normalised (only known keys survive).
pub fn validate_config(kind: IntegrationKind, config: &Value) -> Result<Value, &'static str> {
    let text = |key: &str| config.get(key).and_then(Value::as_str).map(str::trim);
    match kind {
        IntegrationKind::Webhook => {
            let url = text("url").ok_or("A webhook URL is required.")?;
            vetted_https_url(url)?;
            Ok(json!({ "url": url }))
        }
        IntegrationKind::Slack => Ok(json!({})),
        IntegrationKind::Jira => {
            let base = text("base_url").ok_or("The Jira site URL is required.")?;
            vetted_https_url(base)?;
            let key = text("project_key").unwrap_or_default();
            let is_key = (2..=20).contains(&key.len())
                && key.starts_with(|c: char| c.is_ascii_uppercase())
                && key
                    .chars()
                    .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_');
            if !is_key {
                return Err("The Jira project key must look like SEC.");
            }
            let issue_type = text("issue_type")
                .filter(|v| !v.is_empty())
                .unwrap_or(DEFAULT_ISSUE_TYPE);
            let is_plain = issue_type.len() <= 50
                && issue_type
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == ' ' || c == '-');
            if !is_plain {
                return Err("The Jira issue type has unexpected characters.");
            }
            Ok(
                json!({ "base_url": base.trim_end_matches('/'), "project_key": key, "issue_type": issue_type }),
            )
        }
        IntegrationKind::Email => {
            let raw = config
                .get("recipients")
                .and_then(Value::as_array)
                .ok_or("Recipients are required.")?;
            let recipients: Vec<&str> = raw
                .iter()
                .filter_map(Value::as_str)
                .map(str::trim)
                .collect();
            let is_valid = !recipients.is_empty()
                && recipients.len() <= MAX_RECIPIENTS
                && recipients.len() == raw.len()
                && recipients.iter().all(|r| is_mailbox(r));
            if !is_valid {
                return Err("Give one to five valid email addresses.");
            }
            Ok(json!({ "recipients": recipients }))
        }
    }
}

fn is_mailbox(text: &str) -> bool {
    text.len() <= 254
        && !text
            .chars()
            .any(|c| c.is_control() || c.is_whitespace() || matches!(c, '<' | '>' | ',' | ';'))
        && text.parse::<lettre::Address>().is_ok()
}

/// Checks the secret typed into the form. `None` means "no secret supplied", which is fine for a webhook (it is
/// then unsigned) and for email, and an error for Slack and Jira, which cannot work without one.
pub fn validate_secret(kind: IntegrationKind, secret: Option<&str>) -> Result<(), &'static str> {
    if secret
        .is_some_and(|s| s.chars().count() > MAX_SECRET_CHARS || s.chars().any(char::is_control))
    {
        return Err("The secret has unexpected characters or is too long.");
    }
    match (kind, secret) {
        (IntegrationKind::Webhook, None) | (IntegrationKind::Email, None) => Ok(()),
        (IntegrationKind::Webhook, Some(s)) if s.chars().count() >= MIN_SIGNING_KEY_CHARS => Ok(()),
        (IntegrationKind::Webhook, Some(_)) => Err("A signing secret needs at least 8 characters."),
        (IntegrationKind::Email, Some(_)) => Err("Email takes no secret."),
        (IntegrationKind::Slack, Some(s)) => {
            let parts = vetted_https_url(s).map_err(|_| "Enter the Slack incoming webhook URL.")?;
            if parts.host != SLACK_HOST || parts.has_port {
                return Err("The URL must be a hooks.slack.com incoming webhook.");
            }
            Ok(())
        }
        (IntegrationKind::Jira, Some(s))
            if s.contains(':') && !s.starts_with(':') && !s.ends_with(':') =>
        {
            Ok(())
        }
        (IntegrationKind::Jira, Some(_)) => Err("Use the form account-email:api-token."),
        (IntegrationKind::Slack | IntegrationKind::Jira, None) => Err("A secret is required."),
    }
}

fn status_result(status: u16) -> Result<(), SendError> {
    match status {
        200..=299 => Ok(()),
        300..=399 => Err(SendError::permanent("redirect_refused")),
        429 => Err(SendError::transient("http_429")),
        500..=599 => Err(SendError::transient("http_5xx")),
        _ => Err(SendError::permanent("http_4xx")),
    }
}

/// Sends `message` through an integration. `config` and `secret` were validated when they were stored, but the
/// URL rules are enforced again by the transport at send time.
pub async fn send(
    kind: IntegrationKind,
    config: &Value,
    secret: Option<&str>,
    message: &Message,
    http: &dyn HttpTransport,
    mail: &dyn MailTransport,
) -> Result<(), SendError> {
    let text = |key: &str| config.get(key).and_then(Value::as_str);
    match kind {
        IntegrationKind::Webhook => {
            let url = text("url").ok_or(SendError::permanent("not_configured"))?;
            let body = message.json().to_string();
            let signature =
                secret.map(|key| limes_crypto::sign_body(key.as_bytes(), body.as_bytes()));
            let mut headers = vec![("content-type", "application/json")];
            if let Some(signature) = &signature {
                headers.push((SIGNATURE_HEADER, signature));
            }
            status_result(http.post(url, &headers, body.as_bytes()).await?)
        }
        IntegrationKind::Slack => {
            let url = secret.ok_or(SendError::permanent("secret_missing"))?;
            let parts = vetted_https_url(url).map_err(|_| SendError::permanent("url_refused"))?;
            if parts.host != SLACK_HOST || parts.has_port {
                return Err(SendError::permanent("host_not_allowed"));
            }
            let body = json!({ "text": message.lines(slack_escape).join("\n") }).to_string();
            let headers = [("content-type", "application/json")];
            status_result(http.post(url, &headers, body.as_bytes()).await?)
        }
        IntegrationKind::Jira => {
            let base = text("base_url").ok_or(SendError::permanent("not_configured"))?;
            let credentials = secret.ok_or(SendError::permanent("secret_missing"))?;
            let authorization = format!("Basic {}", STANDARD.encode(credentials));
            let summary: String = single_line(&message.summary).chars().take(250).collect();
            let body = json!({ "fields": {
                "project": { "key": text("project_key").unwrap_or_default() },
                "issuetype": { "name": text("issue_type").unwrap_or(DEFAULT_ISSUE_TYPE) },
                "summary": summary,
                "description": message.lines(single_line).join("\n"),
            }})
            .to_string();
            let url = format!("{base}/rest/api/2/issue");
            let headers = [
                ("content-type", "application/json"),
                ("authorization", authorization.as_str()),
            ];
            status_result(http.post(&url, &headers, body.as_bytes()).await?)
        }
        IntegrationKind::Email => {
            let recipients: Vec<String> = config
                .get("recipients")
                .and_then(Value::as_array)
                .map(|list| {
                    list.iter()
                        .filter_map(Value::as_str)
                        .map(str::to_owned)
                        .collect()
                })
                .unwrap_or_default();
            let subject = format!("[Limes] {}", single_line(&message.summary));
            let body = message.lines(single_line).join("\n");
            mail.send(&recipients, &subject, &body).await
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn webhook_urls_must_be_public_https() {
        for bad in [
            "http://example.com/x",
            "https://localhost/x",
            "https://u:p@example.com/",
            "https://10.0.0.1/",
            "https://example.com/\\x",
        ] {
            assert!(
                validate_config(IntegrationKind::Webhook, &json!({ "url": bad })).is_err(),
                "{bad}"
            );
        }
        assert!(
            validate_config(
                IntegrationKind::Webhook,
                &json!({ "url": "https://hooks.example.com/x" })
            )
            .is_ok()
        );
    }

    #[test]
    fn slack_secret_must_be_a_hooks_slack_com_url() {
        let ok = "https://hooks.slack.com/services/T0/B0/xyz";
        assert!(validate_secret(IntegrationKind::Slack, Some(ok)).is_ok());
        for bad in [
            "https://evil.example/services/T0",
            "https://hooks.slack.com.evil.net/x",
            "http://hooks.slack.com/x",
            "https://hooks.slack.com:8443/x",
        ] {
            assert!(
                validate_secret(IntegrationKind::Slack, Some(bad)).is_err(),
                "{bad}"
            );
        }
        assert!(validate_secret(IntegrationKind::Slack, None).is_err());
    }

    #[test]
    fn email_recipients_are_checked() {
        assert!(
            validate_config(
                IntegrationKind::Email,
                &json!({ "recipients": ["a@example.com"] })
            )
            .is_ok()
        );
        for bad in [
            json!([]),
            json!(["not-an-address"]),
            json!(["a@example.com\r\nBcc: x@y.z"]),
            json!([1]),
        ] {
            assert!(
                validate_config(IntegrationKind::Email, &json!({ "recipients": bad })).is_err()
            );
        }
    }

    #[test]
    fn http_statuses_map_to_retry_decisions() {
        assert!(status_result(204).is_ok());
        assert!(status_result(503).unwrap_err().is_retryable);
        assert!(status_result(429).unwrap_err().is_retryable);
        assert!(!status_result(404).unwrap_err().is_retryable);
        assert_eq!(status_result(302).unwrap_err().code, "redirect_refused");
    }
}
