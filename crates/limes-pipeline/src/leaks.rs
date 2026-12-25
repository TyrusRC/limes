//! The `leaks.hibp` job: Have I Been Pwned's domain search for a project's root domains, with the project's own API
//! key (<https://haveibeenpwned.com/API/v3>). Sent to HIBP: the domain name and the key, to `/breacheddomain/`;
//! `/breaches`, the public breach catalogue, gets neither. HIBP answers only for domains its account has verified.
//! The answer holds aliases and breach names, never a password.

use std::collections::{BTreeMap, HashMap};
use std::time::Duration;

use limes_crypto::SecretBox;
use limes_db::leaks::{self, Leak};
use limes_db::lookalikes::{owned_roots, roots_cut_note};
use limes_jobs::{FailureKind, Job};
use limes_net::{FetchLimits, Resolve};
use serde::Deserialize;
use sqlx::PgPool;

use crate::BoxFuture;
use crate::error::PipelineError;
use crate::runner::{Env, JobControl};

const BASE_URL: &str = "https://haveibeenpwned.com/api/v3";
/// Between two domain searches: HIBP limits them per minute, by subscription.
const DOMAIN_PAUSE: Duration = Duration::from_secs(10);
const DEADLINE: Duration = Duration::from_secs(60);
/// The catalogue of all breaches is a few megabytes; a large domain's answer too.
const MAX_BODY_BYTES: usize = 16 * 1024 * 1024;
/// Records stored for one domain.
pub const MAX_RECORDS_PER_DOMAIN: usize = 20_000;
const MAX_NAME_CHARS: usize = 100;
const MAX_CLASSES: usize = 50;

pub struct HibpReply {
    pub status: u16,
    pub body: Vec<u8>,
}

/// One GET below the API's base address. `key` is `None` for the public catalogue. `None` when there is no answer.
pub trait HibpTransport: Send + Sync {
    fn get<'a>(&'a self, path: &'a str, key: Option<&'a str>) -> BoxFuture<'a, Option<HibpReply>>;
}

/// The guarded client, to the fixed address of the service.
pub struct GuardedHibp;

impl HibpTransport for GuardedHibp {
    fn get<'a>(&'a self, path: &'a str, key: Option<&'a str>) -> BoxFuture<'a, Option<HibpReply>> {
        Box::pin(async move {
            let limits = FetchLimits {
                deadline: DEADLINE,
                max_body_bytes: MAX_BODY_BYTES,
            };
            let headers: Vec<(&str, &str)> =
                key.map(|key| ("hibp-api-key", key)).into_iter().collect();
            let fetched = limes_net::pinned_get(&format!("{BASE_URL}{path}"), &limits, &headers)
                .await
                .ok()?;
            Some(HibpReply {
                status: fetched.status,
                body: fetched.body,
            })
        })
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Breach {
    name: String,
    #[serde(default)]
    breach_date: Option<String>,
    #[serde(default)]
    data_classes: Vec<String>,
}

fn is_clean(text: &str, max: usize) -> bool {
    !text.is_empty() && text.chars().count() <= max && !text.chars().any(char::is_control)
}

/// A real `YYYY-MM-DD` date: anything else would make the database refuse the whole answer.
fn is_date(text: &str) -> bool {
    let number = |range: std::ops::Range<usize>| {
        text.get(range)
            .filter(|part| part.bytes().all(|byte| byte.is_ascii_digit()))
            .and_then(|part| part.parse::<u32>().ok())
    };
    let (Some(year), Some(month), Some(day)) = (number(0..4), number(5..7), number(8..10)) else {
        return false;
    };
    let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let last = match month {
        2 if leap => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        1..=12 => 31,
        _ => return false,
    };
    text.len() == 10
        && year > 0
        && text.get(4..5) == Some("-")
        && text.get(7..8) == Some("-")
        && (1..=last).contains(&day)
}

/// Breach name to its date and data classes.
type Catalogue = HashMap<String, (Option<String>, Vec<String>)>;

/// The catalogue by breach name, keeping only what is stored.
fn catalogue(body: &[u8]) -> Option<Catalogue> {
    let breaches: Vec<Breach> = serde_json::from_slice(body).ok()?;
    Some(
        breaches
            .into_iter()
            .map(|breach| {
                let date = breach.breach_date.filter(|date| is_date(date));
                let classes = breach
                    .data_classes
                    .into_iter()
                    .filter(|class| is_clean(class, MAX_NAME_CHARS))
                    .take(MAX_CLASSES)
                    .collect();
                (breach.name, (date, classes))
            })
            .collect(),
    )
}

/// The records of one domain's answer, and whether all of it was kept.
fn records(aliases: BTreeMap<String, Vec<String>>, known: &Catalogue) -> (Vec<Leak>, bool) {
    let mut found = Vec::new();
    for (alias, names) in aliases {
        if !is_clean(&alias, 254) {
            continue;
        }
        for name in names {
            if !is_clean(&name, MAX_NAME_CHARS) {
                continue;
            }
            if found.len() == MAX_RECORDS_PER_DOMAIN {
                return (found, false);
            }
            let (breach_date, data_classes) = known.get(&name).cloned().unwrap_or_default();
            found.push(Leak {
                alias: alias.clone(),
                breach_name: name,
                breach_date,
                data_classes,
            });
        }
    }
    (found, true)
}

/// Checks every owned root of a switched-on project and returns the status shown on the page, `None` when the check
/// is off.
pub async fn check_project(
    pool: &PgPool,
    secrets: &SecretBox,
    transport: &dyn HibpTransport,
    project_id: i64,
    pause: Duration,
    control: &JobControl,
) -> Result<Option<String>, PipelineError> {
    let Some(sealed) = leaks::sealed_key(pool, project_id).await? else {
        return Ok(None);
    };
    let opened = secrets
        .decrypt(&sealed, &leaks::seal_context(project_id))
        .ok()
        .and_then(|bytes| std::str::from_utf8(&bytes).ok().map(str::to_owned));
    let Some(key) = opened.map(zeroize::Zeroizing::new) else {
        let status = "The stored API key cannot be opened. Enter it again.".to_owned();
        leaks::finish(pool, project_id, &status).await?;
        return Ok(Some(status));
    };
    let domains: Vec<String> = owned_roots(pool, project_id)
        .await?
        .into_iter()
        .map(|(_, domain)| domain)
        .collect();
    leaks::keep_domains(pool, project_id, &domains).await?;

    let mut known = None;
    let (mut checked, mut new) = (0, 0);
    let mut problems: Vec<String> = Vec::new();
    for (index, domain) in domains.iter().enumerate() {
        let waited = tokio::select! {
            biased;
            () = control.token.cancelled() => false,
            () = tokio::time::sleep(if index > 0 { pause } else { Duration::ZERO }) => true,
        };
        if !waited {
            problems.push("the check was stopped before every domain was asked".into());
            break;
        }
        // Switched off, or the key removed, while this ran.
        if leaks::sealed_key(pool, project_id).await?.is_none() {
            return Ok(None);
        }
        let path = format!("/breacheddomain/{domain}");
        let reply = tokio::select! {
            () = control.token.cancelled() => {
                problems.push("the check was stopped before every domain was asked".into());
                break;
            }
            reply = transport.get(&path, Some(key.as_str())) => reply,
        };
        let aliases: BTreeMap<String, Vec<String>> = match reply {
            Some(HibpReply { status: 200, body }) => match serde_json::from_slice(&body) {
                Ok(aliases) => aliases,
                Err(_) => {
                    problems.push(format!("{domain}: unreadable answer"));
                    continue;
                }
            },
            // Nothing known about this domain.
            Some(HibpReply { status: 404, .. }) => BTreeMap::new(),
            Some(HibpReply { status: 401, .. }) => {
                problems.push("HIBP refused the API key".into());
                break;
            }
            Some(HibpReply { status: 403, .. }) => {
                problems.push(format!(
                    "{domain}: refused, is it verified in your HIBP account?"
                ));
                continue;
            }
            Some(HibpReply { status: 429, .. }) => {
                problems.push(
                    "HIBP's rate limit was reached; the rest waits for the next check".into(),
                );
                break;
            }
            Some(HibpReply { status, .. }) => {
                problems.push(format!("{domain}: HIBP answered {status}"));
                continue;
            }
            None => {
                problems.push(format!("{domain}: no answer from HIBP"));
                continue;
            }
        };
        if known.is_none() && !aliases.is_empty() {
            known = match transport.get("/breaches", None).await {
                Some(HibpReply { status: 200, body }) => catalogue(&body),
                _ => None,
            };
            if known.is_none() {
                problems.push("the breach catalogue could not be read".into());
                break;
            }
        }
        let (found, complete) = records(aliases, known.as_ref().unwrap_or(&HashMap::new()));
        new += leaks::replace_domain(pool, project_id, domain, &found, complete).await?;
        checked += 1;
        if !complete {
            problems.push(format!(
                "{domain}: only the first {MAX_RECORDS_PER_DOMAIN} records are kept"
            ));
        }
    }
    if control.lease_was_lost() {
        return Ok(None);
    }
    let mut status = format!(
        "{checked} of {} domains checked, {new} new records.",
        domains.len()
    );
    if !problems.is_empty() {
        status.push_str(&format!(" {}.", problems.join("; ")));
    }
    if let Some(cut) = roots_cut_note(pool, project_id).await? {
        status.push_str(&format!(" {cut}"));
    }
    leaks::finish(pool, project_id, &status).await?;
    Ok(Some(status))
}

pub(crate) async fn run_hibp_job<R>(env: &Env<R>, job: &Job, control: &JobControl)
where
    R: Resolve + Send + Sync + 'static,
{
    let result = match &env.secrets {
        Some(secrets) => check_project(
            &env.pool,
            secrets,
            &GuardedHibp,
            job.project_id,
            DOMAIN_PAUSE,
            control,
        )
        .await
        .map_err(|error| error.to_string()),
        None => Err("this worker has no secret key".to_owned()),
    };
    if control.lease_was_lost() {
        return;
    }
    let ended = match result {
        Ok(_) => limes_jobs::complete(&env.pool, job.id, &env.worker_name).await,
        Err(error) => {
            tracing::warn!(job_id = job.id, %error, "the leaked credentials check failed");
            limes_jobs::fail(
                &env.pool,
                job.id,
                &env.worker_name,
                &error,
                FailureKind::Permanent,
            )
            .await
        }
    };
    if let Err(error) = ended {
        tracing::error!(job_id = job.id, %error, "could not record the end of a leak check");
    }
}
