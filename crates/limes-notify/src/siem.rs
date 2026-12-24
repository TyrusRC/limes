//! SIEM export: posts batches from the outbox to a Splunk HTTP Event Collector style endpoint, or to Microsoft
//! Sentinel through the Azure Monitor Logs Ingestion API. Delivery is at least once: a receiver may see an
//! `event_id` again. Rows leave the queue after a 2xx reply, or counted: refused alone with 400 or 413, or over
//! the queue's limits.

use crate::channels::{status_result, vetted_https_url};
use crate::{Deps, NotifyError, SendError};
use limes_db::siem::{self, Export};
use serde_json::{Value, json};

/// The context the export's secret is sealed under.
pub const SIEM_SECRET_CONTEXT: &str = "siem_export.secret";
/// Events per request. With titles and targets capped at 300 characters this stays far below the Logs
/// Ingestion API's 1 MB per call.
pub const SIEM_BATCH: i64 = 200;
/// The most events kept waiting, and for how long.
const MAX_QUEUED_ROWS: i64 = 100_000;
const MAX_QUEUED_SECONDS: i32 = 7 * 24 * 60 * 60;
const MAX_SECRET_CHARS: usize = 1000;
const MAX_BACKOFF_SECONDS: i32 = 30 * 60;
const SENTINEL_HOST_SUFFIX: &str = ".ingest.monitor.azure.com";
const TOKEN_HOST: &str = "https://login.microsoftonline.com";
const API_VERSION: &str = "2023-01-01";

fn is_guid(text: &str) -> bool {
    text.len() == 36 && text.chars().all(|c| c.is_ascii_hexdigit() || c == '-')
}

fn is_name(text: &str, prefix: &str) -> bool {
    text.len() <= 100
        && text.strip_prefix(prefix).is_some_and(|rest| {
            !rest.is_empty() && rest.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
        })
}

/// Checks the non-secret settings and returns them normalised.
pub fn validate_siem_config(kind: &str, config: &Value) -> Result<Value, &'static str> {
    let text = |key: &str| {
        config
            .get(key)
            .and_then(Value::as_str)
            .unwrap_or_default()
            .trim()
    };
    match kind {
        "hec" => {
            let url = text("url");
            vetted_https_url(url)?;
            Ok(json!({ "url": url }))
        }
        "sentinel" => {
            let endpoint = text("endpoint").trim_end_matches('/');
            let parts = vetted_https_url(endpoint)?;
            // The access token is only ever sent to Azure Monitor (public cloud).
            let is_bare = endpoint.eq_ignore_ascii_case(&format!("https://{}", parts.host));
            if !is_bare || !parts.host.ends_with(SENTINEL_HOST_SUFFIX) {
                return Err(
                    "The endpoint must look like https://name.region.ingest.monitor.azure.com.",
                );
            }
            let (tenant, client) = (text("tenant_id"), text("client_id"));
            if !is_guid(tenant) || !is_guid(client) {
                return Err("The tenant ID and client ID must be GUIDs.");
            }
            let dcr = text("dcr_id");
            if !is_name(dcr, "dcr-") {
                return Err("The DCR immutable ID must look like dcr-0123abcd.");
            }
            let stream = text("stream");
            if !is_name(stream, "Custom-") {
                return Err("The stream name must look like Custom-Limes.");
            }
            Ok(json!({
                "endpoint": endpoint, "tenant_id": tenant, "client_id": client,
                "dcr_id": dcr, "stream": stream,
            }))
        }
        _ => Err("Choose a destination type."),
    }
}

/// The HEC token or the Entra client secret.
pub fn validate_siem_secret(secret: &str) -> Result<(), &'static str> {
    let is_plain = !secret.is_empty()
        && secret.len() <= MAX_SECRET_CHARS
        && secret.chars().all(|c| c.is_ascii_graphic());
    if is_plain {
        Ok(())
    } else {
        Err("The token or client secret is required, without spaces.")
    }
}

fn form_encode(text: &str) -> String {
    url::form_urlencoded::byte_serialize(text.as_bytes()).collect()
}

async fn sentinel_token(deps: &Deps, config: &Value, secret: &str) -> Result<String, SendError> {
    let text = |key: &str| config.get(key).and_then(Value::as_str).unwrap_or_default();
    let url = format!("{TOKEN_HOST}/{}/oauth2/v2.0/token", text("tenant_id"));
    let body = format!(
        "grant_type=client_credentials&client_id={}&client_secret={}&scope={}",
        form_encode(text("client_id")),
        form_encode(secret),
        form_encode("https://monitor.azure.com//.default"),
    );
    let headers = [("content-type", "application/x-www-form-urlencoded")];
    let reply = deps
        .http
        .exchange(&url, &headers, Some(body.as_bytes()))
        .await?;
    match reply.status {
        200 => {}
        429 => return Err(SendError::transient("token_http_429")),
        500..=599 => return Err(SendError::transient("token_http_5xx")),
        _ => return Err(SendError::permanent("token_refused")),
    }
    serde_json::from_slice::<Value>(&reply.body)
        .ok()
        .and_then(|reply| reply.get("access_token")?.as_str().map(str::to_owned))
        .ok_or(SendError::transient("token_unreadable"))
}

async fn post(
    deps: &Deps,
    export: &Export,
    secret: &str,
    events: Vec<(Value, f64)>,
) -> Result<(), SendError> {
    // Checked again at send time, so a row edited by hand cannot point the secret elsewhere.
    let config = validate_siem_config(&export.kind, &export.config)
        .map_err(|_| SendError::permanent("not_configured"))?;
    let text = |key: &str| config.get(key).and_then(Value::as_str).unwrap_or_default();
    let (url, authorization, body) = if export.kind == "hec" {
        let body: Vec<String> = events
            .into_iter()
            .map(|(event, time)| {
                json!({ "time": time, "source": "limes", "sourcetype": "_json", "event": event })
                    .to_string()
            })
            .collect();
        (
            text("url").to_owned(),
            format!("Splunk {secret}"),
            body.join("\n"),
        )
    } else {
        let token = sentinel_token(deps, &config, secret).await?;
        let rows: Vec<Value> = events
            .into_iter()
            .map(|(mut event, _)| {
                event["TimeGenerated"] = event["time"].clone();
                event
            })
            .collect();
        let url = format!(
            "{}/dataCollectionRules/{}/streams/{}?api-version={API_VERSION}",
            text("endpoint"),
            text("dcr_id"),
            text("stream"),
        );
        (
            url,
            format!("Bearer {token}"),
            Value::from(rows).to_string(),
        )
    };
    let headers = [
        ("content-type", "application/json"),
        ("authorization", authorization.as_str()),
    ];
    match deps.http.post(&url, &headers, body.as_bytes()).await? {
        // The two replies that are about what was sent.
        400 => Err(SendError::permanent("http_400")),
        413 => Err(SendError::permanent("http_413")),
        status => status_result(status),
    }
}

fn backoff(failures: i32) -> i32 {
    30i32
        .saturating_mul(2i32.saturating_pow(u32::try_from(failures.clamp(0, 10)).unwrap_or(10)))
        .min(MAX_BACKOFF_SECONDS)
}

/// Sends at most one batch. True when there is probably more to send at once.
pub async fn siem_tick(deps: &Deps) -> Result<bool, NotifyError> {
    let mut transaction = deps.pool.begin().await?;
    let dropped = siem::trim(&mut transaction, MAX_QUEUED_ROWS, MAX_QUEUED_SECONDS).await?;
    transaction
        .commit()
        .await
        .map_err(limes_db::DbError::from)?;
    if dropped > 0 {
        tracing::warn!(dropped, "SIEM export queue over its limit, events dropped");
    }
    // The destination stays locked during the send, so two workers never post the same batch.
    let mut transaction = deps.pool.begin().await?;
    let Some(export) = siem::lock_due(&mut transaction).await? else {
        return Ok(false);
    };
    let limit = i64::from(export.batch_size);
    let batch = siem::next_batch(&mut transaction, limit).await?;
    let Some(&(first_id, ..)) = batch.first() else {
        return Ok(false);
    };
    let length = batch.len();
    let is_full = i64::try_from(length).is_ok_and(|length| length == limit);
    let mut ids = Vec::with_capacity(length);
    let mut events = Vec::with_capacity(length);
    for (id, event, time) in batch {
        ids.push(id);
        events.push((event, time));
    }
    let secret = std::str::from_utf8(&export.secret)
        .ok()
        .and_then(|sealed| deps.secrets.decrypt(sealed, SIEM_SECRET_CONTEXT).ok())
        .and_then(|bytes| String::from_utf8(bytes.to_vec()).ok());
    let sent = match secret {
        None => Err(SendError::permanent("secret_unreadable")),
        Some(secret) => post(deps, &export, &secret, events).await,
    };
    let more = match sent {
        Ok(()) => {
            siem::mark_sent(&mut transaction, &ids).await?;
            is_full
        }
        Err(error) => {
            let code = error.code;
            tracing::warn!(code, events = length, "SIEM export send failed");
            let delay = backoff(export.failures);
            match code {
                "http_400" | "http_413" if length > 1 => {
                    let half = i32::try_from(length / 2).unwrap_or(1);
                    siem::mark_split(&mut transaction, code, half).await?;
                    true
                }
                "http_400" | "http_413" => {
                    tracing::warn!(code, outbox_id = first_id, "SIEM export set an event aside");
                    siem::mark_rejected(&mut transaction, first_id, code, delay).await?;
                    false
                }
                // Anything else is about the destination: the events wait.
                _ => {
                    siem::mark_failed(&mut transaction, code, delay).await?;
                    false
                }
            }
        }
    };
    transaction
        .commit()
        .await
        .map_err(limes_db::DbError::from)?;
    Ok(more)
}
