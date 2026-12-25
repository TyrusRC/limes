//! The scope gate, checked when a job is claimed for every stage (plan 5.5, invariant 14). It fails closed: the
//! job runs only against targets that passed, and any error refuses it.

use crate::stage::Stage;
use limes_core::ip::is_public_ip;
use limes_core::scope_exclusion::{ExclusionRule, is_excluded_address, is_excluded_host};
use limes_db::scans::{self, ScanAsset};
use limes_db::scope_rules;
use limes_net::{Resolve, resolve_vetted};
use limes_scanners::{Hostname, Scope};
use sqlx::PgPool;
use std::collections::{BTreeSet, HashSet};
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::task::JoinSet;

/// Hostnames resolved at the same time while vetting.
const RESOLVE_CONCURRENCY: usize = 32;
const DNS_TIMEOUT: Duration = Duration::from_secs(10);

/// Why a job was refused. Reasons are fixed strings, safe to store and show.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ScopeRefusal {
    #[error("asset not found in the project")]
    AssetMissing,
    #[error("the asset's scope tier does not allow scanning")]
    TierNotScannable,
    #[error("only domain and host assets can be scanned")]
    UnsupportedTarget,
    #[error("a host outside the owned root domains is only tested as a web site")]
    WebOnlyTarget,
    #[error("no target resolved to public addresses only")]
    NoVettedTargets,
    #[error("the asset or an address it resolves to is covered by a scope exclusion rule")]
    Excluded,
    #[error("the scope check could not be completed")]
    CheckFailed,
}

#[derive(Debug, Clone)]
pub struct VettedHost {
    pub asset_id: i64,
    pub name: Hostname,
    /// Empty for stages that only use DNS or third-party data.
    pub addresses: Vec<IpAddr>,
    /// Some of the host's addresses are excluded and were left out (port stages only). The host was not fully
    /// tested, so nothing on it may be removed or closed.
    pub partly_excluded: bool,
}

/// The targets a stage may touch, after the gate.
#[derive(Debug, Clone)]
pub struct VettedTargets {
    pub root: ScanAsset,
    /// The root is outside the owned roots: it is the only host, and names below it stay out of scope.
    pub web_only: bool,
    pub hosts: Vec<VettedHost>,
}

impl VettedTargets {
    /// Every vetted address once, in a stable order.
    pub fn addresses(&self) -> Vec<IpAddr> {
        let unique: BTreeSet<IpAddr> = self
            .hosts
            .iter()
            .flat_map(|host| host.addresses.iter().copied())
            .collect();
        unique.into_iter().collect()
    }

    /// What a scanner's output may name: these hosts with the names below them, or only the host itself when the run is
    /// limited to web testing.
    pub fn scope(&self, addresses: Vec<IpAddr>) -> Scope {
        if self.web_only {
            Scope::exact(self.names(), addresses)
        } else {
            Scope::new(self.names(), addresses)
        }
    }

    pub fn names(&self) -> Vec<Hostname> {
        self.hosts.iter().map(|host| host.name.clone()).collect()
    }
}

/// Applies the gate for `stage` to the run's root asset and the hostnames under it.
///
/// - Every stage: the asset must exist in the project and be actively scannable (owned tiers; `co_brand` only
///   with `active_authorized`; candidates and rejected never) and must be a domain or host.
/// - A root outside the owned roots (or on a shared hosting platform) is a target on its own, for web testing only:
///   the stages that scan ports or search for names are refused, and other names are not added.
/// - Active stages: each target hostname is resolved now and kept only when **every** answer is public; a lookup
///   failure drops the target. No target left means the job is refused.
/// - Exclusion rules outrank all of the above. An excluded root refuses the job; an excluded name is dropped. A
///   scanner given a name picks the address itself, so a host with any excluded address is dropped from those
///   stages; the port stages, which are given addresses, keep the rest and mark the host partly excluded.
///   The stages that only use DNS or third-party data look no address up here: whatever in them connects to a
///   host must check the address rules itself (see `references_stage`).
pub async fn authorise<R>(
    pool: &PgPool,
    resolver: &Arc<R>,
    project_id: i64,
    root_asset_id: i64,
    stage: Stage,
) -> Result<VettedTargets, ScopeRefusal>
where
    R: Resolve + Send + Sync + 'static,
{
    let (root, web_only, candidates, rules) =
        load_candidates(pool, project_id, root_asset_id).await?;
    if web_only && !stage.is_allowed_outside_roots() {
        return Err(ScopeRefusal::WebOnlyTarget);
    }
    if !stage.is_active() {
        let hosts = candidates
            .into_iter()
            .map(|(asset_id, name)| VettedHost {
                asset_id,
                name,
                addresses: Vec::new(),
                partly_excluded: false,
            })
            .collect();
        return Ok(VettedTargets {
            root,
            web_only,
            hosts,
        });
    }
    let (hosts, was_excluded) = vet_addresses(resolver, candidates, &rules, stage).await;
    if hosts.is_empty() {
        return Err(if was_excluded {
            ScopeRefusal::Excluded
        } else {
            ScopeRefusal::NoVettedTargets
        });
    }
    Ok(VettedTargets {
        root,
        web_only,
        hosts,
    })
}

/// The gate for one host asset and nothing under it: the same rules as [`authorise`], without resolving every name
/// below a root domain to look at one of them.
pub async fn authorise_asset<R>(
    pool: &PgPool,
    resolver: &Arc<R>,
    project_id: i64,
    asset_id: i64,
    stage: Stage,
) -> Result<VettedHost, ScopeRefusal>
where
    R: Resolve + Send + Sync + 'static,
{
    let (_, web_only, mut candidates, rules) = load_candidates(pool, project_id, asset_id).await?;
    if web_only && !stage.is_allowed_outside_roots() {
        return Err(ScopeRefusal::WebOnlyTarget);
    }
    candidates.retain(|(id, _)| *id == asset_id);
    let (mut hosts, was_excluded) = vet_addresses(resolver, candidates, &rules, stage).await;
    hosts.pop().ok_or(if was_excluded {
        ScopeRefusal::Excluded
    } else {
        ScopeRefusal::NoVettedTargets
    })
}

/// Applies the gate for an active stage again to `names`, which [`authorise`] let through earlier in the same job: a
/// job can outlast a DNS change or a decision about an asset. Returns the hosts that still pass, possibly none.
pub async fn reauthorise<R>(
    pool: &PgPool,
    resolver: &Arc<R>,
    project_id: i64,
    root_asset_id: i64,
    stage: Stage,
    names: &HashSet<String>,
) -> Result<Vec<VettedHost>, ScopeRefusal>
where
    R: Resolve + Send + Sync + 'static,
{
    let (_, _, mut candidates, rules) = load_candidates(pool, project_id, root_asset_id).await?;
    candidates.retain(|(_, name)| names.contains(name.as_str()));
    let (hosts, _) = vet_addresses(resolver, candidates, &rules, stage).await;
    Ok(hosts)
}

/// The names a `dns` query may be asked about: the tier and exclusion rules of the gate without its need for an
/// address, so that a dangling CNAME or a mail-only domain is looked at. A query only reaches the resolvers. A name
/// with an address inside an excluded range is left out. Nothing outside the owned roots.
pub async fn dns_targets<R>(
    pool: &PgPool,
    resolver: &Arc<R>,
    project_id: i64,
    root_asset_id: i64,
) -> Result<VettedTargets, ScopeRefusal>
where
    R: Resolve + Send + Sync + 'static,
{
    let (root, web_only, candidates, rules) =
        load_candidates(pool, project_id, root_asset_id).await?;
    let mut hosts = Vec::new();
    let mut pending = candidates.into_iter().filter(|_| !web_only);
    loop {
        let mut lookups = JoinSet::new();
        for (asset_id, name) in pending.by_ref().take(RESOLVE_CONCURRENCY) {
            let resolver = Arc::clone(resolver);
            lookups.spawn(async move {
                let answer =
                    tokio::time::timeout(DNS_TIMEOUT, resolver.lookup(name.as_str())).await;
                (asset_id, name, answer)
            });
        }
        if lookups.is_empty() {
            break;
        }
        while let Some(joined) = lookups.join_next().await {
            let Ok((asset_id, name, answer)) = joined else {
                continue;
            };
            let is_excluded = matches!(answer, Ok(Ok(addresses))
                if addresses.iter().any(|address| is_excluded_address(&rules, *address)));
            if !is_excluded {
                hosts.push(VettedHost {
                    asset_id,
                    name,
                    addresses: Vec::new(),
                    partly_excluded: false,
                });
            }
        }
    }
    hosts.sort_by_key(|host| host.asset_id);
    Ok(VettedTargets {
        root,
        web_only,
        hosts,
    })
}

async fn load_candidates(
    pool: &PgPool,
    project_id: i64,
    root_asset_id: i64,
) -> Result<(ScanAsset, bool, Vec<(i64, Hostname)>, Vec<ExclusionRule>), ScopeRefusal> {
    let mut connection = pool
        .acquire()
        .await
        .map_err(|_| ScopeRefusal::CheckFailed)?;
    let root = scans::find_scan_asset(&mut connection, project_id, root_asset_id)
        .await
        .map_err(|_| ScopeRefusal::CheckFailed)?
        .ok_or(ScopeRefusal::AssetMissing)?;
    if !root.is_actively_scannable() {
        return Err(ScopeRefusal::TierNotScannable);
    }
    if !matches!(root.kind.as_str(), "root_domain" | "hostname") {
        return Err(ScopeRefusal::UnsupportedTarget);
    }
    let rules = scope_rules::active_rules(&mut *connection, project_id)
        .await
        .map_err(|_| ScopeRefusal::CheckFailed)?;
    // An exclusion rule outranks even an explicitly authorised root: this must be refused before any further
    // check runs, not merely left with nothing under it.
    if is_excluded_host(&rules, &root.value) {
        return Err(ScopeRefusal::Excluded);
    }
    let web_only = scans::is_web_only(&mut connection, project_id, &root.value)
        .await
        .map_err(|_| ScopeRefusal::CheckFailed)?;
    let assets = scans::hostnames_under(&mut connection, project_id, &root.value)
        .await
        .map_err(|_| ScopeRefusal::CheckFailed)?;
    let hosts = assets
        .into_iter()
        .filter(ScanAsset::is_actively_scannable)
        .filter(|asset| !web_only || asset.id == root.id)
        .filter_map(|asset| {
            Hostname::parse(&asset.value)
                .ok()
                .map(|name| (asset.id, name))
        })
        .filter(|(_, name)| !is_excluded_host(&rules, name.as_str()))
        .collect();
    Ok((root, web_only, hosts, rules))
}

async fn vet_addresses<R>(
    resolver: &Arc<R>,
    candidates: Vec<(i64, Hostname)>,
    rules: &[ExclusionRule],
    stage: Stage,
) -> (Vec<VettedHost>, bool)
where
    R: Resolve + Send + Sync + 'static,
{
    let mut vetted = Vec::new();
    let mut was_excluded = false;
    let mut pending = candidates.into_iter();
    loop {
        let mut lookups = JoinSet::new();
        for (asset_id, name) in pending.by_ref().take(RESOLVE_CONCURRENCY) {
            let resolver = Arc::clone(resolver);
            lookups.spawn(async move {
                let answer = resolve_vetted(&*resolver, name.as_str()).await;
                (asset_id, name, answer)
            });
        }
        if lookups.is_empty() {
            return (vetted, was_excluded);
        }
        while let Some(joined) = lookups.join_next().await {
            // A panicked lookup drops its target, which is the closed outcome.
            let Ok((asset_id, name, Ok(addresses))) = joined else {
                continue;
            };
            // `resolve_vetted` already refuses a mixed answer; the second check keeps the rule local.
            if !addresses.iter().all(|address| is_public_ip(*address)) {
                continue;
            }
            // A CIDR exclusion outranks the root that led here, also when DNS only moves there after the root was
            // authorised.
            let found = addresses.len();
            let addresses: Vec<_> = addresses
                .into_iter()
                .filter(|address| !is_excluded_address(rules, *address))
                .collect();
            let partly_excluded = addresses.len() != found;
            if partly_excluded && (addresses.is_empty() || !stage.connects_by_address()) {
                was_excluded = true;
            } else if !addresses.is_empty() {
                vetted.push(VettedHost {
                    asset_id,
                    name,
                    addresses,
                    partly_excluded,
                });
            }
        }
        vetted.sort_by_key(|host| host.asset_id);
    }
}
