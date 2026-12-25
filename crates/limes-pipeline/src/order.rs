//! The server side of a stage before any tool runs: the scope gate and everything read from the database, ending in a
//! serialisable [`WorkOrder`]. Stages that need no tool (`dns`, `checks`, a network stage with only edge addresses)
//! end here.

use crate::checks::{CheckContext, evaluate_checks};
use crate::error::PipelineError;
use crate::plan::{self, IdentityGroup, OobServer, PlanTargets};
use crate::runner::{Env, Finish, JobControl, JobInfo, Pending};
use crate::scope::{self, ScopeRefusal, VettedHost, VettedTargets};
use crate::sink::IdentityHeader;
use crate::stage::Stage;
use limes_core::scan_level::{ScanLevel, ScanProfile, ScanProtocol};
use limes_db::scans::{self, JobStatus, RunStatus};
use limes_jobs::FailureKind;
use limes_net::Resolve;
use limes_scanners::{Host, Hostname, IpAddress, PortSpec};
use serde::{Deserialize, Serialize};
use sqlx::PgPool;
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::net::IpAddr;

/// Everything the execution of one attempt of a stage job needs, and nothing that reaches the database. Identity
/// header values are in it: it goes only to the worker that runs the attempt and is never logged or stored.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct WorkOrder {
    pub project_id: i64,
    pub run_id: i64,
    pub scan_job_id: i64,
    pub queue_job_id: i64,
    /// Fences the results: only the attempt the queue currently runs may store anything.
    pub attempt: i32,
    pub stage: String,
    pub profile: OrderProfile,
    pub root: String,
    /// The root is an address or a network.
    pub is_address_root: bool,
    pub web_only: bool,
    pub hosts: Vec<OrderHost>,
    /// The names for nuclei's `dns` templates, which need no address.
    pub dns_names: Vec<String>,
    pub identity_groups: Vec<OrderIdentity>,
    pub service_urls: Vec<OrderUrl>,
    pub crawled_urls: Vec<OrderUrl>,
    pub unidentified_ports: Vec<(IpAddr, u16)>,
    pub web_ports: BTreeMap<String, Vec<u16>>,
    pub tls_ports: BTreeMap<String, Vec<u16>>,
    /// The ports the network stage saw open, for nuclei's network templates.
    #[serde(default)]
    pub open_ports: BTreeMap<String, Vec<u16>>,
    /// The project's out-of-band server. Never set in an order for a remote worker.
    #[serde(default)]
    pub oob: Option<OobServer>,
    pub groma_ports: String,
    pub nuclei_rate: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct OrderProfile {
    pub level: String,
    pub protocols: Vec<String>,
    pub tags: BTreeSet<String>,
    pub severities: BTreeSet<String>,
    pub timeout_hours: Option<u8>,
}

impl OrderProfile {
    pub fn of(profile: &ScanProfile) -> Self {
        Self {
            level: profile.level.as_str().to_owned(),
            protocols: profile
                .protocols
                .iter()
                .map(|protocol| protocol.as_str().to_owned())
                .collect(),
            tags: profile.tags.clone(),
            severities: profile.severities.clone(),
            timeout_hours: profile.timeout_hours,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct OrderHost {
    pub asset_id: i64,
    /// A DNS name, or the address itself in a run of an address or network.
    pub name: String,
    pub addresses: Vec<IpAddr>,
    pub partly_excluded: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct OrderIdentity {
    pub host_names: Vec<String>,
    pub headers: Vec<IdentityHeader>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct OrderUrl {
    pub asset_id: i64,
    pub url: String,
    pub denied: bool,
}

/// The order's values as the types the planner takes. Each is validated again: the order may have crossed a network.
impl WorkOrder {
    pub fn stage(&self) -> Result<Stage, PipelineError> {
        Stage::parse(&self.stage).ok_or(PipelineError::InvalidPayload)
    }

    pub fn profile(&self) -> Result<ScanProfile, PipelineError> {
        Ok(ScanProfile {
            level: ScanLevel::parse(&self.profile.level).ok_or(PipelineError::InvalidPayload)?,
            protocols: self
                .profile
                .protocols
                .iter()
                .map(|text| ScanProtocol::parse(text).ok_or(PipelineError::InvalidPayload))
                .collect::<Result<_, _>>()?,
            tags: self.profile.tags.clone(),
            severities: self.profile.severities.clone(),
            timeout_hours: self.profile.timeout_hours,
        })
    }

    pub fn targets(&self) -> Result<PlanTargets, PipelineError> {
        let hosts = self
            .hosts
            .iter()
            .map(|host| {
                Ok(VettedHost {
                    asset_id: host.asset_id,
                    name: host_of(&host.name)?,
                    addresses: host.addresses.clone(),
                    partly_excluded: host.partly_excluded,
                })
            })
            .collect::<Result<_, PipelineError>>()?;
        Ok(PlanTargets {
            root: self.root.clone(),
            is_address_root: self.is_address_root,
            web_only: self.web_only,
            hosts,
        })
    }

    pub fn dns_names(&self) -> Result<Vec<Hostname>, PipelineError> {
        self.dns_names.iter().map(|name| hostname(name)).collect()
    }

    pub fn identity_groups(&self) -> Result<Vec<IdentityGroup>, PipelineError> {
        self.identity_groups
            .iter()
            .map(|group| {
                Ok(IdentityGroup {
                    host_names: group
                        .host_names
                        .iter()
                        .map(|name| host_of(name))
                        .collect::<Result<_, _>>()?,
                    headers: group.headers.clone(),
                })
            })
            .collect()
    }

    pub fn groma_ports(&self) -> Result<PortSpec, PipelineError> {
        PortSpec::parse(&self.groma_ports).map_err(|_| PipelineError::InvalidTarget)
    }

    /// The values of the identity headers and the out-of-band token, which must never appear in output.
    pub fn secret_values(&self) -> BTreeSet<&str> {
        self.identity_groups
            .iter()
            .flat_map(|group| &group.headers)
            .filter(|header| header.is_secret)
            .map(|header| header.value.as_str())
            .chain(self.oob.as_ref().and_then(|server| server.token.as_deref()))
            .collect()
    }
}

fn host_of(name: &str) -> Result<Host, PipelineError> {
    match IpAddress::parse(name) {
        Ok(address) => Ok(Host::Address(address)),
        Err(_) => hostname(name).map(Host::Name),
    }
}

fn hostname(name: &str) -> Result<Hostname, PipelineError> {
    Hostname::parse(name).map_err(|_| PipelineError::InvalidTarget)
}

pub(crate) enum Prepared {
    /// The stage needs no tool, or was refused.
    Finished(Box<Finish>),
    Dispatch(Box<Dispatch>),
}

/// A work order, with what the server keeps to judge its results.
pub(crate) struct Dispatch {
    pub order: WorkOrder,
    pub targets: VettedTargets,
    pub dns_hosts: Vec<VettedHost>,
}

pub(crate) async fn prepare<R>(
    env: &Env<R>,
    info: &JobInfo,
    control: &JobControl,
) -> Result<Prepared, PipelineError>
where
    R: Resolve + Send + Sync + 'static,
{
    let finished = |finish| Ok(Prepared::Finished(Box::new(finish)));
    if !mark_started(env, info).await? {
        return finished(Finish::Cancelled {
            pending: Pending::empty(),
        });
    }
    let dns_targets = if info.stage == Stage::Nuclei
        && info.profile.run_protocols().contains(&ScanProtocol::Dns)
    {
        scope::dns_targets(&env.pool, &env.resolver, info.project_id, info.asset_id)
            .await
            .ok()
            .filter(|targets| !targets.hosts.is_empty())
    } else {
        None
    };
    let authorised = scope::authorise(
        &env.pool,
        &env.resolver,
        info.project_id,
        info.asset_id,
        info.stage,
    )
    .await;
    let targets = match (authorised, &dns_targets) {
        (Ok(targets), _) => targets,
        // No host has a usable address, but their names can still be asked about.
        (Err(ScopeRefusal::NoVettedTargets | ScopeRefusal::Excluded), Some(dns)) => VettedTargets {
            hosts: Vec::new(),
            ..dns.clone()
        },
        (Err(refusal), _) => {
            tracing::warn!(run_id = info.run_id, stage = info.stage.as_str(), %refusal, "job refused by the scope gate");
            return finished(Finish::failed(
                format!("scope_refused: {refusal}"),
                FailureKind::Permanent,
            ));
        }
    };
    let targets = if info.stage == Stage::Network {
        let cdn_asset_ids = load_cdn_asset_ids(env, info, &targets).await?;
        let without_edge = without_cdn_addresses(targets, &cdn_asset_ids);
        if without_edge.hosts.is_empty() {
            // Shared edge infrastructure is never port-scanned; with nothing else left the stage is done.
            return finished(Finish::Succeeded {
                pending: Pending::empty(),
                findings: Vec::new(),
                covered_asset_ids: Vec::new(),
                tested_asset_ids: Vec::new(),
                started_epoch: database_epoch(&env.pool).await?,
                nuclei: None,
                vigil: None,
                unchecked_ports: BTreeSet::new(),
                gated_completed: Vec::new(),
            });
        }
        without_edge
    } else {
        targets
    };
    // An address run after the port scan with nothing found on any address: no tool has anything to do.
    if targets.root.is_address_kind() && targets.hosts.is_empty() {
        return finished(Finish::Succeeded {
            pending: Pending::empty(),
            findings: Vec::new(),
            covered_asset_ids: Vec::new(),
            tested_asset_ids: Vec::new(),
            started_epoch: database_epoch(&env.pool).await?,
            nuclei: None,
            vigil: None,
            unchecked_ports: BTreeSet::new(),
            gated_completed: Vec::new(),
        });
    }
    if info.stage == Stage::Dns {
        return finished(run_dns(env, info, &targets, control).await?);
    }
    if info.stage == Stage::Checks {
        return finished(run_checks(env, info, &targets, control).await?);
    }
    let identity_groups = match identity_groups(env, info.project_id, &targets).await {
        Ok(groups) => groups,
        Err(error) => return finished(Finish::failed(error.to_string(), FailureKind::Transient)),
    };
    let (service_urls, crawled_urls) = load_urls(env, info, &targets).await?;
    let unidentified_ports = load_unidentified_ports(env, info, &targets).await?;
    let web_ports = load_web_ports(env, info, &targets).await?;
    let (tls_ports, open_ports) = load_service_ports(env, info, &targets).await?;
    let oob = oob_server(env, info).await;
    let dns_hosts = dns_targets.map(|targets| targets.hosts).unwrap_or_default();
    let order_url = |found: scans::StageUrl| OrderUrl {
        asset_id: found.asset_id,
        url: found.url,
        denied: found.denied,
    };
    let order = WorkOrder {
        project_id: info.project_id,
        run_id: info.run_id,
        scan_job_id: info.scan_job_id,
        queue_job_id: info.queue_job_id,
        attempt: info.attempt,
        stage: info.stage.as_str().to_owned(),
        profile: OrderProfile::of(&info.profile),
        root: targets.root.value.clone(),
        is_address_root: targets.root.is_address_kind(),
        web_only: targets.web_only,
        hosts: targets
            .hosts
            .iter()
            .map(|host| OrderHost {
                asset_id: host.asset_id,
                name: host.name.to_string(),
                addresses: host.addresses.clone(),
                partly_excluded: host.partly_excluded,
            })
            .collect(),
        dns_names: dns_hosts.iter().map(|host| host.name.to_string()).collect(),
        identity_groups: identity_groups
            .into_iter()
            .map(|group| OrderIdentity {
                host_names: group.host_names.iter().map(ToString::to_string).collect(),
                headers: group.headers,
            })
            .collect(),
        service_urls: service_urls.into_iter().map(order_url).collect(),
        crawled_urls: crawled_urls.into_iter().map(order_url).collect(),
        unidentified_ports: unidentified_ports
            .iter()
            .map(|found| (found.address, found.port))
            .collect(),
        web_ports,
        tls_ports,
        open_ports,
        oob,
        groma_ports: env.config.groma_ports.as_str().to_owned(),
        nuclei_rate: env.config.nuclei_rate,
    };
    Ok(Prepared::Dispatch(Box::new(Dispatch {
        order,
        targets,
        dns_hosts,
    })))
}

/// The dns stage: record lookups through the guarded resolver, no tool.
async fn run_dns<R>(
    env: &Env<R>,
    info: &JobInfo,
    targets: &VettedTargets,
    control: &JobControl,
) -> Result<Finish, PipelineError>
where
    R: Resolve + Send + Sync + 'static,
{
    if control.token.is_cancelled() {
        return Ok(Finish::Cancelled {
            pending: Pending::empty(),
        });
    }
    crate::dns_stage::run(
        &env.pool,
        &env.resolver,
        info.project_id,
        info.run_id,
        targets,
    )
    .await?;
    crate::references_stage::run(
        &env.pool,
        &env.resolver,
        env.pages.as_ref(),
        env.identity.as_ref(),
        info.project_id,
        targets,
    )
    .await?;
    Ok(Finish::Succeeded {
        pending: Pending::empty(),
        findings: Vec::new(),
        covered_asset_ids: Vec::new(),
        tested_asset_ids: Vec::new(),
        started_epoch: 0.0,
        nuclei: None,
        vigil: None,
        unchecked_ports: BTreeSet::new(),
        gated_completed: Vec::new(),
    })
}

/// The checks stage: no tool, only the stored facts of each vetted host, one transaction per host.
async fn run_checks<R>(
    env: &Env<R>,
    info: &JobInfo,
    targets: &VettedTargets,
    control: &JobControl,
) -> Result<Finish, PipelineError> {
    let context = CheckContext {
        run_id: Some(info.run_id),
        scan_job_id: Some(info.scan_job_id),
    };
    for host in &targets.hosts {
        if control.token.is_cancelled() {
            return Ok(if control.lease_was_lost() {
                Finish::LeaseLost
            } else if control.stop_was_requested() {
                Finish::Cancelled {
                    pending: Pending::empty(),
                }
            } else {
                Finish::failed("the worker is shutting down", FailureKind::Transient)
            });
        }
        evaluate_checks(&env.pool, info.project_id, host.asset_id, context).await?;
    }
    let touched: Vec<i64> = targets.hosts.iter().map(|host| host.asset_id).collect();
    let mut connection = env.pool.acquire().await?;
    limes_graph::enqueue_evaluate(
        &mut connection,
        info.project_id,
        &touched,
        Some(info.run_id),
    )
    .await?;
    Ok(Finish::Succeeded {
        pending: Pending::empty(),
        findings: Vec::new(),
        covered_asset_ids: Vec::new(),
        tested_asset_ids: Vec::new(),
        started_epoch: 0.0,
        nuclei: None,
        vigil: None,
        unchecked_ports: BTreeSet::new(),
        gated_completed: Vec::new(),
    })
}

pub(crate) async fn database_epoch(pool: &PgPool) -> Result<f64, PipelineError> {
    Ok(
        sqlx::query_scalar("SELECT extract(epoch FROM clock_timestamp())::float8")
            .fetch_one(pool)
            .await?,
    )
}

/// Moves the run and the stage job to `running` under the run lock. `false` means Stop won the race (or the run
/// is already over): the job must end cancelled without touching a target.
pub(crate) async fn mark_started<R>(env: &Env<R>, info: &JobInfo) -> Result<bool, PipelineError> {
    let mut transaction = env.pool.begin().await?;
    let run = scans::lock_run(&mut transaction, info.project_id, info.run_id).await?;
    match run.run_status() {
        RunStatus::Queued => {
            scans::set_run_status(
                &mut transaction,
                info.project_id,
                info.run_id,
                RunStatus::Running,
                None,
            )
            .await?;
        }
        RunStatus::Running => {}
        _ => return Ok(false),
    }
    scans::set_scan_job_status(
        &mut transaction,
        info.project_id,
        info.scan_job_id,
        JobStatus::Running,
        Some(info.attempt),
        None,
    )
    .await?;
    transaction.commit().await?;
    Ok(true)
}

/// Service names of the network scan that mean TLS from the first byte.
const TLS_SERVICES: &[&str] = &[
    "https",
    "https-alt",
    "ssl",
    "tls",
    "imaps",
    "pop3s",
    "smtps",
    "ldaps",
    "ftps",
    "ircs",
    "mqtts",
    "amqps",
];
const MAX_TLS_PORTS_PER_HOST: usize = 16;

/// Open TCP ports of the vetted hosts that no scanner identified, for the nmap fallback stage only.
/// Providers that host machines and are not an edge in front of them. Earlier versions stored them as `cdn` facts.
const CLOUD_PROVIDERS: &[&str] = &[
    "aws",
    "azure",
    "gabia",
    "hostway",
    "ktcloud",
    "navercloud",
    "nhncloud",
    "office365",
    "oracle",
];

async fn load_cdn_asset_ids<R>(
    env: &Env<R>,
    info: &JobInfo,
    targets: &VettedTargets,
) -> Result<HashSet<i64>, PipelineError> {
    let asset_ids: Vec<i64> = targets.hosts.iter().map(|host| host.asset_id).collect();
    // Also what the last probe recognised at a service: the dns stage runs first and may have just removed the
    // `cdn` fact of a host that left its CNAME but not the provider.
    let ids: Vec<i64> = sqlx::query_scalar(
        "SELECT DISTINCT asset_id FROM asset_facts
         WHERE project_id = $1 AND asset_id = ANY($2)
           AND ((kind = 'cdn' AND NOT (lower(key) = ANY($3)))
                OR (kind = 'http' AND key NOT LIKE 'url:%' AND value ->> 'cdn_type' IN ('cdn', 'waf')
                    AND NOT (lower(value ->> 'cdn_name') = ANY($3))))",
    )
    .bind(info.project_id)
    .bind(&asset_ids)
    .bind(CLOUD_PROVIDERS)
    .fetch_all(&env.pool)
    .await?;
    Ok(ids.into_iter().collect())
}

/// Drops every address that belongs to a host fronted by a CDN (even when another host shares it), then the
/// hosts left without an address.
fn without_cdn_addresses(
    mut targets: VettedTargets,
    cdn_asset_ids: &HashSet<i64>,
) -> VettedTargets {
    let edge_addresses: HashSet<IpAddr> = targets
        .hosts
        .iter()
        .filter(|host| cdn_asset_ids.contains(&host.asset_id))
        .flat_map(|host| host.addresses.iter().copied())
        .collect();
    for host in &mut targets.hosts {
        host.addresses
            .retain(|address| !edge_addresses.contains(address));
    }
    targets.hosts.retain(|host| !host.addresses.is_empty());
    targets
}

/// The open ports of this run that nmap should look at: those without a product or a version, and those it completed
/// before (to notice a change). A port groma fully identified is not probed again; one it did not probe on purpose, or
/// that is only known from an earlier run, is left out.
async fn load_unidentified_ports<R>(
    env: &Env<R>,
    info: &JobInfo,
    targets: &VettedTargets,
) -> Result<Vec<plan::UnidentifiedPort>, PipelineError> {
    if info.stage != Stage::NmapFallback {
        return Ok(Vec::new());
    }
    let asset_ids: Vec<i64> = targets.hosts.iter().map(|host| host.asset_id).collect();
    let rows: Vec<(Option<String>, String)> = sqlx::query_as(
        "SELECT DISTINCT value ->> 'address', key FROM asset_facts
         WHERE project_id = $1 AND asset_id = ANY($2) AND kind = 'ports' AND key LIKE 'tcp:%'
           AND (COALESCE(value ->> 'product', '') = '' OR COALESCE(value ->> 'version', '') = ''
                OR value ->> 'identified_by' = 'nmap')
           AND value ->> 'not_probed' IS DISTINCT FROM 'true'
           AND value ->> 'service' IS DISTINCT FROM 'mqtt'
           AND value ->> 'nmap_service' IS DISTINCT FROM 'mqtt'
           AND last_seen >= (SELECT created_at FROM scan_runs WHERE project_id = $1 AND id = $3)",
    )
    .bind(info.project_id)
    .bind(&asset_ids)
    .bind(info.run_id)
    .fetch_all(&env.pool)
    .await?;
    Ok(rows
        .into_iter()
        .filter_map(|(address, key)| {
            Some(plan::UnidentifiedPort {
                address: address?.parse().ok()?,
                port: key.strip_prefix("tcp:")?.parse().ok()?,
            })
        })
        .collect())
}

/// Services groma identifies that never speak HTTP. Anything else, unidentified ports included, is worth a probe.
const NON_HTTP_SERVICES: &[&str] = &[
    "amqp",
    "domain",
    "ftp",
    "imap",
    "imaps",
    "ldap",
    "ldaps",
    "memcached",
    "microsoft-ds",
    "mongodb",
    "mssql",
    "mysql",
    "netbios-ssn",
    "pop3",
    "pop3s",
    "postgres",
    "rdp",
    "redis",
    "smtp",
    "smtps",
    "snmp",
    "ssh",
    "telnet",
    "vnc",
    "zookeeper",
];
/// Ports of one host handed to httpx besides 80 and 443. A host that answers on every port must not turn one probe
/// into 65535; identified HTTP services come first, then the lowest ports.
const MAX_WEB_PORTS_PER_HOST: usize = 100;

/// The open TCP ports, for the probe stage, of each vetted host: without them a web service on 8080 or 8443 is never
/// seen. A port recorded on an address the host no longer resolves to is left out of the port-scan candidates, as is
/// one groma must not probe; the port of a web service already recorded for the host is always re-probed regardless,
/// ahead of the cap, whatever the host resolves to now. A web-only target gets none, since its ports may not be
/// scanned.
async fn load_web_ports<R>(
    env: &Env<R>,
    info: &JobInfo,
    targets: &VettedTargets,
) -> Result<BTreeMap<String, Vec<u16>>, PipelineError> {
    if info.stage != Stage::Probe || targets.web_only {
        return Ok(BTreeMap::new());
    }
    let asset_ids: Vec<i64> = targets.hosts.iter().map(|host| host.asset_id).collect();
    let rows: Vec<(i64, String, Option<String>, Option<String>)> = sqlx::query_as(
        "SELECT asset_id, key, value ->> 'address', value ->> 'service' FROM asset_facts
         WHERE project_id = $1 AND asset_id = ANY($2) AND kind = 'ports' AND key LIKE 'tcp:%'
           AND value ->> 'not_probed' IS DISTINCT FROM 'true'",
    )
    .bind(info.project_id)
    .bind(&asset_ids)
    .fetch_all(&env.pool)
    .await?;
    // A web service httpx already found for the host: re-probed whatever the host resolves to now, so changing DNS
    // answer never silently drops it and marks it fixed.
    let http_rows: Vec<(i64, String)> = sqlx::query_as(
        "SELECT asset_id, key FROM asset_facts
         WHERE project_id = $1 AND asset_id = ANY($2) AND kind = 'http'
           AND (key LIKE 'http:%' OR key LIKE 'https:%')",
    )
    .bind(info.project_id)
    .bind(&asset_ids)
    .fetch_all(&env.pool)
    .await?;
    let mut known_ports: BTreeMap<i64, BTreeSet<u16>> = BTreeMap::new();
    for (asset_id, key) in &http_rows {
        if let Some(port) = key
            .split_once(':')
            .and_then(|(_, port)| port.parse::<u16>().ok())
            && !matches!(port, 80 | 443)
        {
            known_ports.entry(*asset_id).or_default().insert(port);
        }
    }
    let mut web_ports = BTreeMap::new();
    for host in &targets.hosts {
        let known = known_ports.get(&host.asset_id);
        let mut candidates: Vec<(bool, u16)> = rows
            .iter()
            .filter(|(asset_id, _, address, _)| {
                *asset_id == host.asset_id
                    && address
                        .as_deref()
                        .and_then(|text| text.parse().ok())
                        .is_some_and(|address| host.addresses.contains(&address))
            })
            .filter_map(|(_, key, _, service)| {
                let port: u16 = key.strip_prefix("tcp:")?.parse().ok()?;
                let service = service.as_deref().unwrap_or_default();
                (!matches!(port, 80 | 443)
                    && !NON_HTTP_SERVICES.contains(&service)
                    && !known.is_some_and(|known| known.contains(&port)))
                .then_some((!service.starts_with("http"), port))
            })
            .collect();
        candidates.sort_unstable();
        let budget = MAX_WEB_PORTS_PER_HOST.saturating_sub(known.map_or(0, BTreeSet::len));
        candidates.truncate(budget);
        // A port of a stored http/https fact is always kept, ahead of the cap and whatever the host resolves to
        // now: it is not a port-scan candidate, so it never competes with them for the budget.
        let mut ports: Vec<u16> = known.into_iter().flatten().copied().collect();
        ports.extend(candidates.into_iter().map(|(_, port)| port));
        if !ports.is_empty() {
            web_ports.insert(host.name.to_string(), ports);
        }
    }
    Ok(web_ports)
}

/// The out-of-band server a maximum or custom run uses, if the project has one that is still usable. Any problem
/// means the run goes on without it: the templates that need a callback then do not run.
async fn oob_server<R>(env: &Env<R>, info: &JobInfo) -> Option<OobServer>
where
    R: Resolve + Send + Sync + 'static,
{
    if info.stage != Stage::Nuclei || !info.profile.level.takes_timeout() {
        return None;
    }
    let server = match env.identity.oob_server(info.project_id).await {
        Ok(server) => server?,
        Err(_) => {
            tracing::warn!(
                run_id = info.run_id,
                "the out-of-band server setting cannot be read"
            );
            return None;
        }
    };
    // Checked when it was saved; the name can point elsewhere by now. nuclei resolves it again on its own, so this
    // is no guard against a server that answers differently then (docs/security-model.md).
    let origin = limes_net::vet_oob_origin(&server.url)?;
    let url = limes_net::vet_url(&origin).ok()?;
    if let Some(name) = url.domain()
        && limes_net::resolve_vetted(env.resolver.as_ref(), name)
            .await
            .is_err()
    {
        tracing::warn!(
            run_id = info.run_id,
            "the out-of-band server is not at a public address"
        );
        return None;
    }
    Some(OobServer {
        url: origin,
        ..server
    })
}

/// Ports of the vetted hosts on which TLS was seen: a certificate the web probe read, or a port the network scan named
/// as a TLS service at an address the host still has. A port the network scan was told to leave alone never counts.
async fn load_service_ports<R>(
    env: &Env<R>,
    info: &JobInfo,
    targets: &VettedTargets,
) -> Result<(ServicePorts, ServicePorts), PipelineError> {
    if info.stage != Stage::Nuclei || targets.web_only {
        return Ok((BTreeMap::new(), BTreeMap::new()));
    }
    let asset_ids: Vec<i64> = targets.hosts.iter().map(|host| host.asset_id).collect();
    type Row = (i64, String, String, Option<String>, Option<String>, bool);
    let rows: Vec<Row> = sqlx::query_as(
        "SELECT asset_id, kind, key, value ->> 'address', value ->> 'service',
                COALESCE(value ->> 'not_probed' = 'true', false)
         FROM asset_facts
         WHERE project_id = $1 AND asset_id = ANY($2)
           AND (kind = 'tls' OR (kind = 'ports' AND key LIKE 'tcp:%'))",
    )
    .bind(info.project_id)
    .bind(&asset_ids)
    .fetch_all(&env.pool)
    .await?;
    let mut tls_ports = BTreeMap::new();
    let mut open_ports = BTreeMap::new();
    for host in &targets.hosts {
        let mut ports = BTreeSet::new();
        let mut open = BTreeSet::new();
        let mut left_alone = BTreeSet::new();
        for (asset_id, kind, key, address, service, not_probed) in &rows {
            let port = key.strip_prefix("tcp:").unwrap_or(key).parse::<u16>();
            let (true, Ok(port)) = (*asset_id == host.asset_id, port) else {
                continue;
            };
            let is_current = address
                .as_deref()
                .and_then(|text| text.parse().ok())
                .is_some_and(|address| host.addresses.contains(&address));
            if kind == "ports" && is_current && !*not_probed {
                open.insert(port);
            }
            if *not_probed {
                left_alone.insert(port);
            } else if kind == "tls"
                || (is_current && TLS_SERVICES.contains(&service.as_deref().unwrap_or_default()))
            {
                ports.insert(port);
            }
        }
        let ports: Vec<u16> = ports
            .difference(&left_alone)
            .copied()
            .take(MAX_TLS_PORTS_PER_HOST)
            .collect();
        if !ports.is_empty() {
            tls_ports.insert(host.name.to_string(), ports);
        }
        let open: Vec<u16> = open.difference(&left_alone).copied().collect();
        if !open.is_empty() {
            open_ports.insert(host.name.to_string(), open);
        }
    }
    Ok((tls_ports, open_ports))
}

type ServicePorts = BTreeMap<String, Vec<u16>>;

/// Probed service URLs and crawled URLs of the vetted hosts, for the stages that take URLs.
async fn load_urls<R>(
    env: &Env<R>,
    info: &JobInfo,
    targets: &VettedTargets,
) -> Result<(Vec<scans::StageUrl>, Vec<scans::StageUrl>), PipelineError> {
    if !matches!(info.stage, Stage::Nuclei | Stage::Crawl | Stage::Dast) {
        return Ok((Vec::new(), Vec::new()));
    }
    let asset_ids: Vec<i64> = targets.hosts.iter().map(|host| host.asset_id).collect();
    let mut connection = env.pool.acquire().await?;
    let all = scans::stage_urls(&mut connection, info.project_id, &asset_ids, true).await?;
    let services = scans::stage_urls(&mut connection, info.project_id, &asset_ids, false).await?;
    let service_keys: std::collections::HashSet<&str> =
        services.iter().map(|found| found.url.as_str()).collect();
    let crawled = all
        .into_iter()
        .filter(|found| !service_keys.contains(found.url.as_str()))
        .collect();
    Ok((services, crawled))
}

/// Splits the vetted hosts by the identity that applies to each, so a header meant for one host (an asset override)
/// is never sent to another. Hosts with the same identity share a group; with no hosts there is one empty group.
async fn identity_groups<R>(
    env: &Env<R>,
    project_id: i64,
    targets: &VettedTargets,
) -> Result<Vec<IdentityGroup>, crate::sink::IdentityError> {
    let mut groups: Vec<IdentityGroup> = Vec::new();
    for host in &targets.hosts {
        let headers = env.identity.headers(project_id, host.asset_id).await?;
        match groups.iter_mut().find(|group| group.headers == headers) {
            Some(group) => group.host_names.push(host.name.clone()),
            None => groups.push(IdentityGroup {
                host_names: vec![host.name.clone()],
                headers,
            }),
        }
    }
    if groups.is_empty() {
        groups.push(IdentityGroup::default());
    }
    Ok(groups)
}
