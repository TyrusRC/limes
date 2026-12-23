//! The scope gate, checked when a job is claimed for every stage (plan 5.5, invariant 14). It fails closed: the
//! job runs only against targets that passed, and any error refuses it.

use crate::stage::Stage;
use limes_core::ip::is_public_ip;
use limes_db::scans::{self, ScanAsset};
use limes_net::{Resolve, resolve_vetted};
use limes_scanners::{Hostname, Scope};
use sqlx::PgPool;
use std::collections::{BTreeSet, HashSet};
use std::net::IpAddr;
use std::sync::Arc;
use tokio::task::JoinSet;

/// Hostnames resolved at the same time while vetting.
const RESOLVE_CONCURRENCY: usize = 32;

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
    #[error("the scope check could not be completed")]
    CheckFailed,
}

#[derive(Debug, Clone)]
pub struct VettedHost {
    pub asset_id: i64,
    pub name: Hostname,
    /// Empty for stages that only use DNS or third-party data.
    pub addresses: Vec<IpAddr>,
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
    let (root, web_only, candidates) = load_candidates(pool, project_id, root_asset_id).await?;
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
            })
            .collect();
        return Ok(VettedTargets {
            root,
            web_only,
            hosts,
        });
    }
    let hosts = vet_addresses(resolver, candidates).await;
    if hosts.is_empty() {
        return Err(ScopeRefusal::NoVettedTargets);
    }
    Ok(VettedTargets {
        root,
        web_only,
        hosts,
    })
}

/// Applies the gate for an active stage again to `names`, which [`authorise`] let through earlier in the same job: a
/// job can outlast a DNS change or a decision about an asset. Returns the hosts that still pass, possibly none.
pub async fn reauthorise<R>(
    pool: &PgPool,
    resolver: &Arc<R>,
    project_id: i64,
    root_asset_id: i64,
    names: &HashSet<String>,
) -> Result<Vec<VettedHost>, ScopeRefusal>
where
    R: Resolve + Send + Sync + 'static,
{
    let (_, _, mut candidates) = load_candidates(pool, project_id, root_asset_id).await?;
    candidates.retain(|(_, name)| names.contains(name.as_str()));
    Ok(vet_addresses(resolver, candidates).await)
}

async fn load_candidates(
    pool: &PgPool,
    project_id: i64,
    root_asset_id: i64,
) -> Result<(ScanAsset, bool, Vec<(i64, Hostname)>), ScopeRefusal> {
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
        .collect();
    Ok((root, web_only, hosts))
}

async fn vet_addresses<R>(resolver: &Arc<R>, candidates: Vec<(i64, Hostname)>) -> Vec<VettedHost>
where
    R: Resolve + Send + Sync + 'static,
{
    let mut vetted = Vec::new();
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
            return vetted;
        }
        while let Some(joined) = lookups.join_next().await {
            // A panicked lookup drops its target, which is the closed outcome.
            let Ok((asset_id, name, Ok(addresses))) = joined else {
                continue;
            };
            // `resolve_vetted` already refuses a mixed answer; the second check keeps the rule local.
            if addresses.iter().all(|address| is_public_ip(*address)) {
                vetted.push(VettedHost {
                    asset_id,
                    name,
                    addresses,
                });
            }
        }
        vetted.sort_by_key(|host| host.asset_id);
    }
}
