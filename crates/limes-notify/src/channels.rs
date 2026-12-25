//! The channels: what a valid configuration looks like and how a [`Message`] is sent through each.

use crate::message::slack_escape;
use crate::transport::{HttpTransport, MailTransport};
use crate::{Message, SendError, single_line, tracker};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use limes_db::alerts::IntegrationKind;
use limes_net::vet_url;
use serde_json::{Value, json};

/// Power Automate URLs are longer than the 255 characters many systems expect; Microsoft gives no upper bound.
const MAX_URL_CHARS: usize = 1000;
const SLACK_HOST: &str = "hooks.slack.com";
/// Where Microsoft serves the "When a Teams webhook request is received" trigger, per cloud: the domains its
/// "IP address configuration for Power Automate" page lists for HTTP triggers (public, GCC, GCC High, DoD, China).
/// `logic.azure.*` is on that list but no longer works for most Power Automate flows; the test button shows that.
const TEAMS_HOST_SUFFIXES: [&str; 8] = [
    ".api.powerplatform.com",
    ".api.gov.powerplatform.microsoft.us",
    ".api.high.powerplatform.microsoft.us",
    ".api.appsplatform.us",
    ".api.powerplatform.partner.microsoftonline.cn",
    ".logic.azure.com",
    ".logic.azure.us",
    ".logic.azure.cn",
];
/// Hosts of the retired Office 365 connector webhooks.
const RETIRED_TEAMS_HOST_SUFFIX: &str = ".webhook.office.com";
const MAX_RECIPIENTS: usize = 5;
const MAX_SECRET_CHARS: usize = 1000;
/// A webhook signing secret must be long enough to resist guessing.
pub const MIN_SIGNING_KEY_CHARS: usize = 32;
const SIGNATURE_HEADER: &str = "x-limes-signature";
const TIMESTAMP_HEADER: &str = "x-limes-timestamp";
const DELIVERY_HEADER: &str = "x-limes-delivery";
const DEFAULT_ISSUE_TYPE: &str = "Task";

/// An https URL of bounded length that the guarded client would accept (no credentials, no internal host).
pub(crate) fn vetted_https_url(text: &str) -> Result<url_parts::Parts, &'static str> {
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

pub(crate) mod url_parts {
    pub struct Parts {
        pub host: String,
        pub has_port: bool,
    }
}

/// A Teams workflow URL: a Power Automate host on the default port, with the signature that lets "Anyone" call it
/// (Limes has no Microsoft identity to call a flow that is limited to users of a tenant).
fn vet_teams_url(text: &str) -> Result<(), &'static str> {
    let parts = vetted_https_url(text).map_err(|_| "Enter the Teams workflow webhook URL.")?;
    if parts.host.ends_with(RETIRED_TEAMS_HOST_SUFFIX) {
        return Err(
            "Microsoft retired Office 365 connector webhooks. Create a workflow in Teams and use its URL.",
        );
    }
    let is_known_host = TEAMS_HOST_SUFFIXES
        .iter()
        .any(|suffix| parts.host.ends_with(suffix));
    if !is_known_host || parts.has_port {
        return Err("The URL must be a Teams workflow webhook (Power Automate).");
    }
    let has_signature = url::Url::parse(text)
        .is_ok_and(|url| url.query_pairs().any(|(k, v)| k == "sig" && !v.is_empty()));
    if !has_signature {
        return Err(
            "The URL has no signature (sig=). Copy it in full, and let anyone trigger the workflow.",
        );
    }
    Ok(())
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
        IntegrationKind::Slack | IntegrationKind::Teams => Ok(json!({})),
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
        IntegrationKind::Github | IntegrationKind::Gitlab | IntegrationKind::AzureDevops => {
            tracker::validate(kind, config)
        }
    }
}

/// What is stored for a webhook: the endpoint URL embeds capability tokens, so it is sealed together with the
/// signing secret; the plain config keeps only the host, for display. `config` is the output of
/// [`validate_config`]. Returns `(config to store, text to seal)`.
pub fn webhook_storage(
    config: &Value,
    signing_secret: &str,
) -> Result<(Value, String), &'static str> {
    let url = config
        .get("url")
        .and_then(Value::as_str)
        .ok_or("A webhook URL is required.")?;
    let parts = vetted_https_url(url)?;
    let sealed = json!({ "url": url, "signing_secret": signing_secret }).to_string();
    Ok((json!({ "host": parts.host }), sealed))
}

fn is_mailbox(text: &str) -> bool {
    text.len() <= 254
        && !text
            .chars()
            .any(|c| c.is_control() || c.is_whitespace() || matches!(c, '<' | '>' | ',' | ';'))
        && text.parse::<lettre::Address>().is_ok()
}

/// Checks the secret typed into the form. `None` means "no secret supplied", which is fine for a webhook (it is
/// then unsigned) and for email, and an error for Slack, Teams and Jira, which cannot work without one.
pub fn validate_secret(kind: IntegrationKind, secret: Option<&str>) -> Result<(), &'static str> {
    if secret
        .is_some_and(|s| s.chars().count() > MAX_SECRET_CHARS || s.chars().any(char::is_control))
    {
        return Err("The secret has unexpected characters or is too long.");
    }
    match (kind, secret) {
        (
            IntegrationKind::Github | IntegrationKind::Gitlab | IntegrationKind::AzureDevops,
            Some(s),
        ) if !s.is_empty() && s.chars().all(|c| c.is_ascii_graphic()) => Ok(()),
        (IntegrationKind::Github | IntegrationKind::Gitlab | IntegrationKind::AzureDevops, _) => {
            Err("An access token is required, without spaces.")
        }
        (IntegrationKind::Email, None) => Ok(()),
        (IntegrationKind::Webhook, Some(s)) if s.chars().count() >= MIN_SIGNING_KEY_CHARS => Ok(()),
        (IntegrationKind::Webhook, _) => {
            Err("A signing secret of at least 32 characters is required.")
        }
        (IntegrationKind::Email, Some(_)) => Err("Email takes no secret."),
        (IntegrationKind::Slack, Some(s)) => {
            let parts = vetted_https_url(s).map_err(|_| "Enter the Slack incoming webhook URL.")?;
            if parts.host != SLACK_HOST || parts.has_port {
                return Err("The URL must be a hooks.slack.com incoming webhook.");
            }
            Ok(())
        }
        (IntegrationKind::Teams, Some(s)) => vet_teams_url(s),
        (IntegrationKind::Jira, Some(s))
            if s.contains(':') && !s.starts_with(':') && !s.ends_with(':') =>
        {
            Ok(())
        }
        (IntegrationKind::Jira, Some(_)) => Err("Use the form account-email:api-token."),
        (IntegrationKind::Slack | IntegrationKind::Teams | IntegrationKind::Jira, None) => {
            Err("A secret is required.")
        }
    }
}

pub(crate) fn status_result(status: u16) -> Result<(), SendError> {
    match status {
        200..=299 => Ok(()),
        300..=399 => Err(SendError::permanent("redirect_refused")),
        429 => Err(SendError::transient("http_429")),
        500..=599 => Err(SendError::transient("http_5xx")),
        _ => Err(SendError::permanent("http_4xx")),
    }
}

/// Identifies one attempt: the delivery (stable across retries) and the time of this attempt, both signed into a
/// webhook so a captured request cannot be replayed later or as another delivery.
#[derive(Debug, Clone, Copy)]
pub struct Attempt {
    pub delivery_id: i64,
    pub unix_seconds: i64,
}

/// Sends `message` through an integration. `config` and `secret` were validated when they were stored, but the
/// URL rules are enforced again by the transport at send time.
pub async fn send(
    kind: IntegrationKind,
    config: &Value,
    secret: Option<&str>,
    message: &Message,
    attempt: Attempt,
    http: &dyn HttpTransport,
    mail: &dyn MailTransport,
) -> Result<(), SendError> {
    let text = |key: &str| config.get(key).and_then(Value::as_str);
    match kind {
        IntegrationKind::Webhook => {
            let sealed: Value =
                serde_json::from_str(secret.ok_or(SendError::permanent("secret_missing"))?)
                    .map_err(|_| SendError::permanent("secret_unreadable"))?;
            let field = |key: &str| sealed.get(key).and_then(Value::as_str);
            let (Some(url), Some(key)) = (field("url"), field("signing_secret")) else {
                return Err(SendError::permanent("secret_unreadable"));
            };
            let body = message.json().to_string();
            let timestamp = attempt.unix_seconds.to_string();
            let delivery = attempt.delivery_id.to_string();
            let signature = limes_crypto::sign_body(
                key.as_bytes(),
                format!("{timestamp}.{delivery}.{body}").as_bytes(),
            );
            let headers = [
                ("content-type", "application/json"),
                (TIMESTAMP_HEADER, timestamp.as_str()),
                (DELIVERY_HEADER, delivery.as_str()),
                (SIGNATURE_HEADER, signature.as_str()),
            ];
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
        IntegrationKind::Teams => {
            let url = secret.ok_or(SendError::permanent("secret_missing"))?;
            vet_teams_url(url).map_err(|_| SendError::permanent("host_not_allowed"))?;
            let body = message.teams_body().to_string();
            let headers = [("content-type", "application/json")];
            status_result(http.post(url, &headers, body.as_bytes()).await?)
        }
        IntegrationKind::Jira => {
            let base = text("base_url").ok_or(SendError::permanent("not_configured"))?;
            let credentials = secret.ok_or(SendError::permanent("secret_missing"))?;
            let authorization = format!("Basic {}", STANDARD.encode(credentials));
            let summary: String = single_line(&message.summary).chars().take(250).collect();
            // API v3 takes the description as a document of text nodes, which Jira never interprets as wiki markup
            // (`[x|http://evil]`, `{code}` and `*bold*` stay literal text).
            let paragraphs: Vec<Value> = message
                .lines(single_line)
                .into_iter()
                .filter(|line| !line.is_empty())
                .map(|line| json!({ "type": "paragraph", "content": [{ "type": "text", "text": line }] }))
                .collect();
            let body = json!({ "fields": {
                "project": { "key": text("project_key").unwrap_or_default() },
                "issuetype": { "name": text("issue_type").unwrap_or(DEFAULT_ISSUE_TYPE) },
                "summary": summary,
                "description": { "type": "doc", "version": 1, "content": paragraphs },
            }})
            .to_string();
            let url = format!("{base}/rest/api/3/issue");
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
            mail.send(&recipients, &message.email_subject(), &message.email_body())
                .await
        }
        // Issues are opened by the worker, one per finding; only the test message comes through here.
        IntegrationKind::Github | IntegrationKind::Gitlab | IntegrationKind::AzureDevops => {
            if message.kind != "test" {
                return Err(SendError::permanent("not_supported"));
            }
            let token = secret.ok_or(SendError::permanent("secret_missing"))?;
            tracker::check_access(kind, config, token, http).await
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
    fn teams_secret_must_be_a_signed_power_automate_url() {
        let path = "/powerautomate/automations/direct/cu/20/workflows/ab/triggers/manual/paths/invoke?api-version=1&sp=%2Ftriggers%2Fmanual%2Frun&sv=1.0&sig=abc";
        for host in [
            "default0123.aa.environment.api.powerplatform.com:443",
            "default0123.aa.environment.api.powerplatform.com",
            "x.environment.api.gov.powerplatform.microsoft.us",
            "prod-01.westeurope.logic.azure.com:443",
        ] {
            let url = format!("https://{host}{path}");
            assert_eq!(validate_secret(IntegrationKind::Teams, Some(&url)), Ok(()));
        }
        let good = "https://x.environment.api.powerplatform.com";
        for bad in [
            format!("http://x.environment.api.powerplatform.com{path}"),
            format!("{good}:8443{path}"),
            format!("{good}.evil.example{path}"),
            format!("https://evilapi.powerplatform.com{path}"),
            format!("https://api.powerplatform.com{path}"),
            format!("https://u:p@x.environment.api.powerplatform.com{path}"),
            format!("https://evil.example{path}"),
            format!("{good}/workflows/ab?api-version=1"),
            format!("{good}/workflows/ab?sig="),
            "not a url".to_owned(),
        ] {
            assert!(
                validate_secret(IntegrationKind::Teams, Some(&bad)).is_err(),
                "{bad}"
            );
        }
        let retired = "https://acme.webhook.office.com/webhookb2/a@b/IncomingWebhook/c/d";
        assert!(
            validate_secret(IntegrationKind::Teams, Some(retired))
                .unwrap_err()
                .contains("retired")
        );
        assert!(validate_secret(IntegrationKind::Teams, None).is_err());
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
