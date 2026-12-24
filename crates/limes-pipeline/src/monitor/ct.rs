//! The Certificate Transparency poller: reads the Cert Spotter issuances feed for one owned root, records a
//! sighting per certificate, adds the hostnames it names through the scope gate and raises `ct_new_name` events.
//!
//! The feed is third-party input and treated as hostile: the response is size capped, every name is normalised and
//! kept only when it sits under the root on a label boundary, SAN lists are capped, wildcards are recorded but never
//! become assets, and a certificate with no name under the root is ignored. Requests go through the guarded client
//! (https on the default port, exactly one host, no redirects, TLS verified); the API key is optional and read from a
//! file named in the environment, never logged.

use super::MonitorConfig;
use crate::error::PipelineError;
use crate::run::start_run;
use crate::sink::BoxFuture;
use limes_core::asset::{is_within_root, normalise_hostname};
use limes_db::assets;
use limes_db::monitoring::{self, NewSighting};
use limes_db::scans::{RunMode, RunTrigger, ScanError};
use limes_net::{FetchLimits, NetError, allowlisted_get};
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::PgPool;
use std::collections::BTreeSet;
use std::path::Path;
use std::time::Duration;

pub const CT_PROVIDER: &str = "certspotter";
const SOURCE: &str = "certspotter";
/// The only host the poller talks to. The URL is built from this constant, so no feed data can change it.
pub(crate) const API_HOST: &str = "api.certspotter.com";
const API_ALLOWED_SUFFIX: &str = "certspotter.com";
const API_PATH: &str = "/v1/issuances";
const MAX_RESPONSE_BYTES: usize = 4 * 1024 * 1024;
const REQUEST_DEADLINE: Duration = Duration::from_secs(30);
/// Issuances processed from one page; the cursor stops at the last one, so the rest comes with the next page.
const MAX_ISSUANCES_PER_PAGE: usize = 500;
/// Names looked at in one certificate. A hostile SAN list can be far longer than any real one.
const MAX_NAMES_SCANNED: usize = 1000;
/// Names stored per sighting (the column allows 100).
const MAX_NAMES_STORED: usize = 100;
/// Assets one job may add, so a flood of certificates cannot flood the inventory.
const MAX_NEW_HOSTS_PER_JOB: usize = 500;
const MAX_ISSUER_CHARS: usize = 300;
const MAX_KEY_FILE_BYTES: usize = 512;
const MAX_CURSOR_DIGITS: usize = 20;
const NEW_NAME_EVENT: &str = "ct_new_name";

/// One response from the feed. Redirects are never followed, so a 3xx status arrives here as it is.
#[derive(Debug)]
pub struct CtResponse {
    pub status: u16,
    /// The provider's `Retry-After` in seconds, when it sent one.
    pub retry_after_seconds: Option<u64>,
    pub body: Vec<u8>,
}

/// How the poller fetches a URL. Production uses [`GuardedCertSpotter`]; tests pass their own implementation that
/// serves fixtures from a local HTTP server, which is why this is a parameter of [`poll_root`] and not a setting.
pub trait CtTransport: Send + Sync {
    fn get<'a>(
        &'a self,
        url: &'a str,
        api_key: Option<&'a str>,
    ) -> BoxFuture<'a, Result<CtResponse, NetError>>;
}

/// The production transport: the guarded client, https to the Cert Spotter host only, response size capped.
pub struct GuardedCertSpotter;

impl CtTransport for GuardedCertSpotter {
    fn get<'a>(
        &'a self,
        url: &'a str,
        api_key: Option<&'a str>,
    ) -> BoxFuture<'a, Result<CtResponse, NetError>> {
        Box::pin(async move {
            let limits = FetchLimits {
                deadline: REQUEST_DEADLINE,
                max_body_bytes: MAX_RESPONSE_BYTES,
            };
            let authorization = api_key.map(|key| format!("Bearer {key}"));
            let headers: Vec<(&str, &str)> = authorization
                .as_deref()
                .map(|value| vec![("authorization", value)])
                .unwrap_or_default();
            let fetched = allowlisted_get(url, &[API_ALLOWED_SUFFIX], &limits, &headers).await?;
            Ok(CtResponse {
                status: fetched.status,
                retry_after_seconds: fetched.retry_after_seconds,
                body: fetched.body,
            })
        })
    }
}

/// What one poll did.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct CtOutcome {
    pub pages: usize,
    pub sightings: usize,
    pub duplicates: usize,
    pub ignored: usize,
    pub new_hosts: usize,
    /// The hourly budget ran out or the provider is in backoff; the next scheduled run resumes from the cursor.
    pub throttled: bool,
    /// Monitoring of this root is switched off or the root is no longer an active owned root.
    pub skipped: bool,
    pub check_run: Option<i64>,
}

#[derive(Debug, Deserialize)]
struct RawIssuer {
    name: Option<String>,
}

#[derive(Debug, Deserialize)]
struct RawIssuance {
    id: Value,
    tbs_sha256: Option<String>,
    cert_sha256: Option<String>,
    #[serde(default)]
    dns_names: Vec<Value>,
    not_before: Option<String>,
    not_after: Option<String>,
    issuer: Option<RawIssuer>,
}

/// The names of a certificate sorted into what the root owns and what it does not.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct ClassifiedNames {
    /// Normalised hostnames under the root (the root itself included), sorted.
    pub hosts: Vec<String>,
    /// `*.name` entries under the root, sorted. Never assets.
    pub wildcards: Vec<String>,
    /// Names outside the root, malformed names, and names past the scan cap.
    pub other: usize,
}

/// Sorts `raw` names by whether they sit under `root` (already normalised) on a label boundary. Unicode names are
/// converted to their ASCII form first, so a homoglyph of the root becomes an `xn--` name that is not under it.
pub(crate) fn classify_names(raw: &[Value], root: &str) -> ClassifiedNames {
    let mut hosts = BTreeSet::new();
    let mut wildcards = BTreeSet::new();
    let mut other = raw.len().saturating_sub(MAX_NAMES_SCANNED);
    for value in raw.iter().take(MAX_NAMES_SCANNED) {
        let Some(text) = value.as_str().map(str::trim) else {
            other += 1;
            continue;
        };
        let (is_wildcard, name) = match text.strip_prefix("*.") {
            Some(rest) => (true, rest),
            None => (false, text),
        };
        match normalise_hostname(name) {
            Ok(host) if is_within_root(&host, root) => {
                if is_wildcard {
                    wildcards.insert(format!("*.{host}"));
                } else {
                    hosts.insert(host);
                }
            }
            _ => other += 1,
        }
    }
    ClassifiedNames {
        hosts: hosts.into_iter().collect(),
        wildcards: wildcards.into_iter().collect(),
        other,
    }
}

fn decode_sha256(text: &str) -> Option<[u8; 32]> {
    if text.len() != 64 || !text.is_ascii() {
        return None;
    }
    let mut bytes = [0_u8; 32];
    for (index, slot) in bytes.iter_mut().enumerate() {
        *slot = u8::from_str_radix(text.get(index * 2..index * 2 + 2)?, 16).ok()?;
    }
    Some(bytes)
}

fn encode_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn is_digits(text: &str) -> bool {
    !text.is_empty()
        && text.len() <= MAX_CURSOR_DIGITS
        && text.bytes().all(|byte| byte.is_ascii_digit())
}

/// The feed's issuance id as digits: Cert Spotter sends a string, a number is accepted too.
fn issuance_id(value: &Value) -> Option<u64> {
    let text = match value {
        Value::String(text) => text.clone(),
        Value::Number(number) => number.to_string(),
        _ => return None,
    };
    if !is_digits(&text) {
        return None;
    }
    text.parse().ok()
}

/// Seconds since the Unix epoch of an RFC 3339 timestamp, or `None` for anything that is not one.
pub(crate) fn parse_timestamp(text: &str) -> Option<i64> {
    let bytes = text.as_bytes();
    if !text.is_ascii() || !(20..=40).contains(&bytes.len()) {
        return None;
    }
    let number = |from: usize, to: usize| -> Option<i64> {
        let part = text.get(from..to)?;
        if part.is_empty() || !part.bytes().all(|byte| byte.is_ascii_digit()) {
            return None;
        }
        part.parse().ok()
    };
    let separators = [(4, b'-'), (7, b'-'), (13, b':'), (16, b':')];
    if separators
        .iter()
        .any(|(index, expected)| bytes[*index] != *expected)
        || !matches!(bytes[10], b'T' | b't' | b' ')
    {
        return None;
    }
    let (year, month, day) = (number(0, 4)?, number(5, 7)?, number(8, 10)?);
    let (hour, minute, second) = (number(11, 13)?, number(14, 16)?, number(17, 19)?);
    let mut index = 19;
    if bytes[index] == b'.' {
        index += 1;
        let start = index;
        while index < bytes.len() && bytes[index].is_ascii_digit() {
            index += 1;
        }
        if index == start {
            return None;
        }
    }
    let offset_seconds = match bytes.get(index)? {
        b'Z' | b'z' if index + 1 == bytes.len() => 0,
        sign @ (b'+' | b'-') if index + 6 == bytes.len() && bytes[index + 3] == b':' => {
            let offset = number(index + 1, index + 3)? * 3600 + number(index + 4, index + 6)? * 60;
            if *sign == b'-' { -offset } else { offset }
        }
        _ => return None,
    };
    let leap = (year % 4 == 0 && year % 100 != 0) || year % 400 == 0;
    let month_days = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap => 29,
        2 => 28,
        _ => return None,
    };
    if !(1900..=9999).contains(&year)
        || !(1..=month_days).contains(&day)
        || hour > 23
        || minute > 59
        || second > 59
    {
        return None;
    }
    // Days since 1970-01-01 (Howard Hinnant's civil-from-days, inverted).
    let shifted_year = if month <= 2 { year - 1 } else { year };
    let era = shifted_year.div_euclid(400);
    let year_of_era = shifted_year - era * 400;
    let day_of_year = (153 * ((month + 9) % 12) + 2) / 5 + day - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    let days = era * 146_097 + day_of_era - 719_468;
    Some(days * 86_400 + hour * 3600 + minute * 60 + second - offset_seconds)
}

/// The query for one page. `root` is a normalised root domain and `after` digits, so nothing needs escaping.
fn issuances_url(root: &str, after: Option<u64>) -> String {
    let mut url = format!(
        "https://{API_HOST}{API_PATH}?domain={root}&include_subdomains=true&expand=dns_names&expand=issuer"
    );
    if let Some(after) = after {
        url.push_str(&format!("&after={after}"));
    }
    url
}

/// Whether the saved cursor says the initial catch-up is still going (or there is no cursor yet).
fn saved_baseline(cursor: Option<&Value>) -> bool {
    cursor.is_none_or(|value| {
        value
            .get("baseline")
            .and_then(Value::as_bool)
            .unwrap_or(false)
    })
}

fn saved_after(cursor: Option<&Value>) -> Option<u64> {
    cursor?
        .get("after")?
        .as_str()
        .filter(|text| is_digits(text))?
        .parse()
        .ok()
}

/// Reads the optional API key: absent when no file is configured; a configured file that cannot be read or does
/// not hold one printable token is an error, so a typo is never mistaken for "no key".
pub(crate) fn read_api_key(path: Option<&Path>) -> Result<Option<String>, PipelineError> {
    use std::io::Read;
    let Some(path) = path else {
        return Ok(None);
    };
    let mut buffer = Vec::new();
    std::fs::File::open(path)?
        .take(MAX_KEY_FILE_BYTES as u64 + 1)
        .read_to_end(&mut buffer)?;
    if buffer.len() > MAX_KEY_FILE_BYTES {
        return Err(PipelineError::InvalidTarget);
    }
    let text = String::from_utf8(buffer).map_err(|_| PipelineError::InvalidTarget)?;
    let key = text.trim();
    if key.is_empty() || !key.bytes().all(|byte| byte.is_ascii_graphic()) {
        return Err(PipelineError::InvalidTarget);
    }
    Ok(Some(key.to_owned()))
}

fn clean_issuer(issuer: Option<RawIssuer>) -> Option<String> {
    let name = issuer?.name?;
    let cleaned: String = name
        .chars()
        .filter(|character| !character.is_control())
        .take(MAX_ISSUER_CHARS)
        .collect();
    (!cleaned.trim().is_empty()).then_some(cleaned)
}

struct Root {
    id: i64,
    value: String,
}

async fn load_root(
    pool: &PgPool,
    project_id: i64,
    asset_id: i64,
) -> Result<Option<Root>, PipelineError> {
    let row: Option<(String,)> = sqlx::query_as(
        "SELECT value FROM assets
         WHERE project_id = $1 AND id = $2 AND kind = 'root_domain' AND scope_tier = 'owned_root'
           AND state = 'active'",
    )
    .bind(project_id)
    .bind(asset_id)
    .fetch_optional(pool)
    .await?;
    Ok(row.map(|(value,)| Root {
        id: asset_id,
        value,
    }))
}

/// Counters of one page, and where the cursor should move to.
#[derive(Default)]
struct PageResult {
    last_id: Option<u64>,
    outcome: CtOutcome,
    owned_new_hosts: usize,
}

/// Polls the feed for one root until it runs out of pages, the page limit, the budget or an error. The cursor and
/// the data of a page move in one transaction, so a failure never skips an issuance. `Err` is a failure for the
/// job queue to retry (provider trouble) or give up on (the provider refused us).
pub async fn poll_root(
    pool: &PgPool,
    transport: &dyn CtTransport,
    config: &MonitorConfig,
    project_id: i64,
    root_asset_id: i64,
) -> Result<CtOutcome, PipelineError> {
    let mut outcome = CtOutcome::default();
    let Some(root) = load_root(pool, project_id, root_asset_id).await? else {
        outcome.skipped = true;
        return Ok(outcome);
    };
    if !monitoring::is_enabled(pool, project_id, root.id, limes_db::monitoring::CT_KIND).await? {
        outcome.skipped = true;
        return Ok(outcome);
    }
    let api_key = read_api_key(config.certspotter_key_file.as_deref())?;
    let saved = {
        let mut connection = pool.acquire().await?;
        monitoring::cursor(&mut connection, project_id, CT_PROVIDER, root.id).await?
    };
    let mut after = saved_after(saved.as_ref());
    // A root's first catch-up through the feed only sets the baseline: what CT already knows is recorded and its
    // hosts are added, but nothing is announced. The baseline ends when a poll reaches the end of the feed; later
    // polls alert on new names.
    let is_baseline = saved_baseline(saved.as_ref());
    let mut owned_new_hosts = 0;
    for _ in 0..config.ct_max_pages {
        if !monitoring::claim_request(pool, CT_PROVIDER, config.certspotter_requests_per_hour)
            .await?
        {
            outcome.throttled = true;
            break;
        }
        let url = issuances_url(&root.value, after);
        let response = match transport.get(&url, api_key.as_deref()).await {
            Ok(response) => response,
            Err(error) => {
                tracing::warn!(%error, "the Certificate Transparency request failed");
                monitoring::record_feed_failure(pool, CT_PROVIDER, "transport error", None).await?;
                return Err(PipelineError::ProviderUnavailable);
            }
        };
        let issuances = match response.status {
            200 => match serde_json::from_slice::<Vec<RawIssuance>>(&response.body) {
                Ok(issuances) => issuances,
                Err(_) => {
                    monitoring::record_feed_failure(pool, CT_PROVIDER, "unusable response", None)
                        .await?;
                    return Err(PipelineError::ProviderRejected);
                }
            },
            status => {
                monitoring::record_feed_failure(
                    pool,
                    CT_PROVIDER,
                    &format!("http {status}"),
                    response.retry_after_seconds,
                )
                .await?;
                return Err(if status == 429 || status == 408 || status >= 500 {
                    PipelineError::ProviderUnavailable
                } else {
                    PipelineError::ProviderRejected
                });
            }
        };
        monitoring::record_feed_success(pool, CT_PROVIDER).await?;
        outcome.pages += 1;
        if issuances.is_empty() {
            if is_baseline {
                let cursor = json!({ "after": after.unwrap_or(0).to_string(), "baseline": false });
                let mut connection = pool.acquire().await?;
                monitoring::save_cursor(&mut connection, project_id, CT_PROVIDER, root.id, &cursor)
                    .await?;
            }
            break;
        }
        let page = store_page(
            pool,
            project_id,
            &root,
            &issuances,
            MAX_NEW_HOSTS_PER_JOB.saturating_sub(outcome.new_hosts),
            is_baseline,
        )
        .await?;
        outcome.sightings += page.outcome.sightings;
        outcome.duplicates += page.outcome.duplicates;
        outcome.ignored += page.outcome.ignored;
        outcome.new_hosts += page.outcome.new_hosts;
        owned_new_hosts += page.owned_new_hosts;
        match page.last_id {
            // A page that does not move the cursor would repeat forever.
            Some(last) if after.is_none_or(|current| last > current) => after = Some(last),
            _ => break,
        }
    }
    if owned_new_hosts > 0 {
        outcome.check_run = schedule_check_run(pool, project_id, root.id, config).await?;
    }
    Ok(outcome)
}

/// Stores one page and the cursor in one transaction.
async fn store_page(
    pool: &PgPool,
    project_id: i64,
    root: &Root,
    issuances: &[RawIssuance],
    host_budget: usize,
    is_baseline: bool,
) -> Result<PageResult, PipelineError> {
    let mut result = PageResult::default();
    let mut transaction = pool.begin().await?;
    let mut hosts_left = host_budget;
    for issuance in issuances.iter().take(MAX_ISSUANCES_PER_PAGE) {
        let Some(id) = issuance_id(&issuance.id) else {
            result.outcome.ignored += 1;
            continue;
        };
        result.last_id = Some(result.last_id.map_or(id, |last| last.max(id)));
        let Some(tbs) = issuance.tbs_sha256.as_deref().and_then(decode_sha256) else {
            result.outcome.ignored += 1;
            continue;
        };
        let names = classify_names(&issuance.dns_names, &root.value);
        if names.hosts.is_empty() && names.wildcards.is_empty() {
            result.outcome.ignored += 1;
            continue;
        }
        let total = names.hosts.len() + names.wildcards.len();
        let mut stored: Vec<String> = names
            .hosts
            .iter()
            .chain(names.wildcards.iter())
            .take(MAX_NAMES_STORED)
            .cloned()
            .collect();
        let dropped = total - stored.len();
        stored.shrink_to_fit();
        let cert_sha256 = issuance.cert_sha256.as_deref().and_then(decode_sha256);
        let issuer = clean_issuer(issuance.issuer.as_ref().map(|issuer| RawIssuer {
            name: issuer.name.clone(),
        }));
        let sighting = NewSighting {
            asset_id: root.id,
            tbs_sha256: &tbs,
            cert_sha256: cert_sha256.as_ref().map(|hash| hash.as_slice()),
            names: &stored,
            other_names: i32::try_from(names.other + dropped).unwrap_or(i32::MAX),
            wildcard: !names.wildcards.is_empty(),
            issuer: issuer.as_deref(),
            not_before_epoch: issuance.not_before.as_deref().and_then(parse_timestamp),
            not_after_epoch: issuance.not_after.as_deref().and_then(parse_timestamp),
            source: SOURCE,
        };
        if monitoring::insert_sighting(&mut transaction, project_id, &sighting)
            .await?
            .is_none()
        {
            result.outcome.duplicates += 1;
            continue;
        }
        result.outcome.sightings += 1;
        for host in names.hosts.iter().take(MAX_NAMES_STORED) {
            if hosts_left == 0 {
                break;
            }
            let found = assets::record_discovered_host(&mut transaction, project_id, host).await?;
            if !found.created {
                continue;
            }
            hosts_left -= 1;
            result.outcome.new_hosts += 1;
            if found.scope_tier == "owned_host" {
                result.owned_new_hosts += 1;
            }
            if is_baseline {
                continue;
            }
            let detail = json!({
                "root": root.value,
                "scope_tier": found.scope_tier,
                "tbs_sha256": encode_hex(&tbs),
                "issuer": issuer,
            });
            monitoring::record_event(
                &mut transaction,
                project_id,
                NEW_NAME_EVENT,
                found.asset_id,
                0,
                host,
                &detail,
            )
            .await?;
        }
    }
    if let Some(last) = result.last_id {
        let cursor = json!({ "after": last.to_string(), "baseline": is_baseline });
        monitoring::save_cursor(&mut transaction, project_id, CT_PROVIDER, root.id, &cursor)
            .await?;
    }
    transaction.commit().await?;
    Ok(result)
}

/// Queues a `check` run for the root so new owned hosts get probed and checked soon. Skipped when the
/// root already has a run in flight or the project is at its cap; those runs will see the new hosts anyway.
async fn schedule_check_run(
    pool: &PgPool,
    project_id: i64,
    root_id: i64,
    config: &MonitorConfig,
) -> Result<Option<i64>, PipelineError> {
    let mut transaction = pool.begin().await?;
    let in_flight: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM scan_runs
         WHERE project_id = $1 AND status IN ('queued', 'running', 'cancelling')",
    )
    .bind(project_id)
    .fetch_one(&mut *transaction)
    .await?;
    if in_flight >= config.runs_in_flight_cap {
        return Ok(None);
    }
    match start_run(
        &mut transaction,
        project_id,
        root_id,
        RunMode::Check,
        RunTrigger::Event,
        None,
    )
    .await
    {
        Ok(run_id) => {
            transaction.commit().await?;
            Ok(Some(run_id))
        }
        Err(PipelineError::Scans(ScanError::RunInFlight | ScanError::ProjectArchived)) => Ok(None),
        Err(error) => Err(error),
    }
}
