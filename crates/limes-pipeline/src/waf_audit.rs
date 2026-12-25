//! The opt-in WAF audit (`waf.audit` jobs). For each web service of an authorised host it sends two normal requests
//! and one with [`limes_checks::waf::AUDIT_QUERY`], and, where something is in front of an owned host, asks the
//! project's owned addresses whether they answer for that name directly. Every gate is checked at run time, before
//! each service: the project switch, the asset's tier, the exclusion rules and the addresses the name resolves to.
//! Requests are sent one at a time with a pause between them.

use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use limes_checks::waf::{self, BlockOutcome, Reply, Verdict};
use limes_core::ip::is_public_ip;
use limes_core::scope_exclusion::{Cidr, is_excluded_address, is_excluded_host};
use limes_db::inventory::{self, WebFront};
use limes_db::{scans, scope_rules, waf_audit};
use limes_jobs::{FailureKind, Job};
use limes_net::{FetchLimits, Resolve, resolve_vetted};
use serde_json::{Value, json};
use sqlx::PgPool;

use crate::BoxFuture;
use crate::error::PipelineError;
use crate::runner::Env;

/// The pause before every request.
const REQUEST_PAUSE: Duration = Duration::from_secs(1);
const REQUEST_DEADLINE: Duration = Duration::from_secs(10);
/// Web services one audit looks at; those audited longest ago come first.
pub const MAX_SERVICES: usize = 50;
/// Owned addresses asked for one web service.
pub const MAX_ORIGIN_ADDRESSES: usize = 10;

/// Sends one GET to `address` for `url`; `None` when there is no answer (also a certificate that does not verify).
pub trait AuditTransport: Send + Sync {
    fn get<'a>(&'a self, url: &'a str, address: IpAddr) -> BoxFuture<'a, Option<Reply>>;
}

/// The guarded client.
pub struct GuardedAuditTransport;

impl AuditTransport for GuardedAuditTransport {
    fn get<'a>(&'a self, url: &'a str, address: IpAddr) -> BoxFuture<'a, Option<Reply>> {
        Box::pin(async move {
            let limits = FetchLimits {
                deadline: REQUEST_DEADLINE,
                ..FetchLimits::default()
            };
            let fetched = limes_net::pinned_get_at(url, address, &limits).await.ok()?;
            Some(Reply {
                status: fetched.status,
                body: fetched.body,
            })
        })
    }
}

pub(crate) async fn run_waf_audit_job<R>(env: &Env<R>, job: &Job)
where
    R: Resolve + Send + Sync + 'static,
{
    let result = audit_project(
        &env.pool,
        &env.resolver,
        &GuardedAuditTransport,
        job.project_id,
        REQUEST_PAUSE,
    )
    .await;
    let ended = match result {
        Ok(services) => {
            tracing::info!(job_id = job.id, services, "waf audit finished");
            limes_jobs::complete(&env.pool, job.id, &env.worker_name).await
        }
        Err(error) => {
            tracing::warn!(job_id = job.id, %error, "a waf audit failed");
            limes_jobs::fail(
                &env.pool,
                job.id,
                &env.worker_name,
                &error.to_string(),
                FailureKind::Permanent,
            )
            .await
        }
    };
    if let Err(error) = ended {
        tracing::error!(job_id = job.id, %error, "could not record the end of a waf audit");
    }
}

/// A host that passed the gates just now.
struct Gate {
    addresses: Vec<IpAddr>,
    /// Under an owned root and not on a hosting platform: only then is an origin looked for.
    owned: bool,
}

async fn gate<R: Resolve + Send + Sync>(
    pool: &PgPool,
    resolver: &R,
    project_id: i64,
    front: &WebFront,
) -> Result<Option<Gate>, PipelineError> {
    let mut connection = pool.acquire().await?;
    let Some(asset) = scans::find_scan_asset(&mut connection, project_id, front.asset_id).await?
    else {
        return Ok(None);
    };
    if !asset.is_actively_scannable() || !matches!(asset.kind.as_str(), "root_domain" | "hostname")
    {
        return Ok(None);
    }
    let rules = scope_rules::active_rules(&mut *connection, project_id).await?;
    if is_excluded_host(&rules, &asset.value) {
        return Ok(None);
    }
    let owned = !scans::is_web_only(&mut connection, project_id, &asset.value).await?;
    drop(connection);
    let Ok(addresses) = resolve_vetted(resolver, &asset.value).await else {
        return Ok(None);
    };
    let refused = addresses
        .iter()
        .any(|address| !is_public_ip(*address) || is_excluded_address(&rules, *address));
    Ok((!refused && !addresses.is_empty()).then_some(Gate { addresses, owned }))
}

/// Audits the web services of a project and returns how many were looked at. Does nothing while the switch is off.
pub async fn audit_project<R: Resolve + Send + Sync>(
    pool: &PgPool,
    resolver: &Arc<R>,
    transport: &dyn AuditTransport,
    project_id: i64,
    pause: Duration,
) -> Result<usize, PipelineError> {
    if !waf_audit::enabled(pool, project_id).await? {
        return Ok(0);
    }
    let done = waf_audit::results(pool, project_id).await?;
    let mut fronts = inventory::web_fronts(pool, project_id).await?;
    // Never audited first, then the oldest, so a large project is covered over several runs.
    fronts.sort_by_cached_key(|front| {
        done.iter()
            .find(|row| row.asset_id == front.asset_id && row.service == front.key)
            .map(|row| row.checked_at.clone())
    });
    let mut audited = 0;
    for front in fronts {
        if audited == MAX_SERVICES || !waf_audit::enabled(pool, project_id).await? {
            break;
        }
        let scheme = match front.key.split_once(':') {
            Some((scheme @ ("http" | "https"), _)) => scheme,
            _ => continue,
        };
        let Some(gate) = gate(pool, &**resolver, project_id, &front).await? else {
            continue;
        };
        audited += 1;
        let url = format!("{scheme}://{}:{}/", front.host, front.port);
        audit_service(pool, transport, project_id, &front, &url, &gate, pause).await?;
    }
    Ok(audited)
}

async fn send(
    transport: &dyn AuditTransport,
    url: &str,
    address: IpAddr,
    pause: Duration,
) -> Option<Reply> {
    tokio::time::sleep(pause).await;
    transport.get(url, address).await
}

async fn audit_service(
    pool: &PgPool,
    transport: &dyn AuditTransport,
    project_id: i64,
    front: &WebFront,
    url: &str,
    gate: &Gate,
    pause: Duration,
) -> Result<(), PipelineError> {
    let Some(&address) = gate.addresses.first() else {
        return Ok(());
    };
    let first = send(transport, url, address, pause).await;
    let second = match first {
        Some(_) => send(transport, url, address, pause).await,
        None => None,
    };
    let (Some(first), Some(second)) = (first, second) else {
        waf_audit::save(
            pool,
            project_id,
            front.asset_id,
            &front.key,
            &waf_audit::Outcome {
                outcome: BlockOutcome::Inconclusive.as_str(),
                note: "The service did not answer the normal requests",
                origins: &json!([]),
                origins_checked: 0,
                origins_total: 0,
            },
        )
        .await?;
        return Ok(());
    };
    let attack_url = format!("{url}?{}", waf::AUDIT_QUERY);
    // The test request is only sent where the answer can be read.
    let attack = if first.status == second.status && (200..300).contains(&first.status) {
        send(transport, &attack_url, address, pause).await
    } else {
        None
    };
    let (outcome, note) = waf::judge_block(&first, &second, attack.as_ref());

    let cnames = waf::cnames(front.cname_target.as_ref(), front.resolution.as_ref());
    let verdict = waf::assess(&front.http, &cnames).verdict;
    // With nothing in front there is nothing to go around.
    let fronted = outcome == BlockOutcome::Blocked
        || matches!(verdict, Verdict::Confirmed | Verdict::EdgeOnly);
    let search = if fronted && gate.owned && first.status == 200 {
        find_origins(
            pool,
            transport,
            project_id,
            (url, front.port),
            gate,
            &first,
            pause,
        )
        .await?
    } else {
        Origins::default()
    };
    waf_audit::save(
        pool,
        project_id,
        front.asset_id,
        &front.key,
        &waf_audit::Outcome {
            outcome: outcome.as_str(),
            note: &note,
            origins: &Value::Array(search.found),
            origins_checked: search.checked,
            origins_total: search.total,
        },
    )
    .await?;
    Ok(())
}

/// What the search for an origin found and how far it looked.
#[derive(Default)]
struct Origins {
    found: Vec<Value>,
    checked: i32,
    total: i32,
}

/// The owned addresses, other than the ones the name resolves to, that answer for it.
async fn find_origins(
    pool: &PgPool,
    transport: &dyn AuditTransport,
    project_id: i64,
    (url, port): (&str, i32),
    gate: &Gate,
    baseline: &Reply,
    pause: Duration,
) -> Result<Origins, PipelineError> {
    let rules = scope_rules::active_rules(pool, project_id).await?;
    // Addresses inside a network a person rejected or retired are left out, as in a scan of a larger network.
    let mut connection = pool.acquire().await?;
    let ruled_out: Result<Vec<Cidr>, _> = scans::ruled_out_addresses(&mut connection, project_id)
        .await?
        .iter()
        .map(|value| value.parse())
        .collect();
    drop(connection);
    // Without knowing what a person ruled out, no address is asked.
    let Ok(ruled_out) = ruled_out else {
        tracing::warn!(
            project_id,
            "a ruled-out address cannot be read: no origin is looked for"
        );
        return Ok(Origins::default());
    };
    let candidates: Vec<IpAddr> = waf_audit::owned_addresses(pool, project_id, port)
        .await?
        .iter()
        .filter_map(|value| value.parse().ok())
        .filter(|address| {
            is_public_ip(*address)
                && !gate.addresses.contains(address)
                && !is_excluded_address(&rules, *address)
                && !ruled_out.iter().any(|range| range.contains(*address))
        })
        .collect();
    let total = i32::try_from(candidates.len()).unwrap_or(i32::MAX);
    let mut checked = 0;
    let mut found = Vec::new();
    for address in candidates.into_iter().take(MAX_ORIGIN_ADDRESSES) {
        if !waf_audit::enabled(pool, project_id).await? {
            break;
        }
        checked += 1;
        let Some(reply) = send(transport, url, address, pause).await else {
            continue;
        };
        // An answer over https means the certificate verified for the name.
        let certificate = url.starts_with("https://");
        let content = reply.status == 200 && waf::same_page(&baseline.body, &reply.body);
        if let Some(confidence) = waf::origin_confidence(certificate, content) {
            found.push(json!({
                "address": address.to_string(),
                "confidence": confidence,
                "certificate": certificate,
                "content": content,
            }));
        }
    }
    Ok(Origins {
        found,
        checked,
        total,
    })
}
