//! The DNS watch: looks the owned hosts of one root up again, stores the records as `dns` facts through the same
//! code as the pipeline's `dns` stage, and turns what differs from the previous values into `dns_changed` events.
//! A CNAME whose target no longer exists is flagged with a `dns_dangling_cname` event (a takeover precondition).
//!
//! A lookup that fails leaves the host's earlier facts untouched, so an outage never looks like a change. The first
//! time a host is watched there is nothing to compare with, so it only produces the baseline (and the dangling
//! flag, which needs no history).

use super::MonitorConfig;
use crate::dns_stage::{self, Addresses, HostRecords};
use crate::error::PipelineError;
use crate::scope::{self, ScopeRefusal, VettedTargets};
use crate::stage::Stage;
use limes_db::assets;
use limes_db::monitoring::{self, DNS_KIND};
use limes_net::Resolve;
use serde_json::{Value, json};
use sqlx::{PgConnection, PgPool};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::Arc;
use std::time::Duration;
use tokio::task::JoinSet;

const SOURCE: &str = "dns-watch";
const ADDRESS_LOOKUP_CONCURRENCY: usize = 16;
const ADDRESS_LOOKUP_TIMEOUT: Duration = Duration::from_secs(5);
const CHANGED_EVENT: &str = "dns_changed";
const DANGLING_EVENT: &str = "dns_dangling_cname";
const CHANGED_SEVERITY: i16 = 1;
const DANGLING_SEVERITY: i16 = 3;

/// What one watch did.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct DnsOutcome {
    pub hosts: usize,
    pub changes: usize,
    pub dangling: usize,
    /// Monitoring of this root is switched off, or the root is not an owned, scannable root any more.
    pub skipped: bool,
}

/// The record types a person cares about, as comparable values: addresses, CNAME target, name servers, MX hosts.
/// Other parts of the same facts (SPF, DMARC, the `nxdomain` flag) are not DNS record changes.
fn watched(key: &str, value: &Value) -> Option<Value> {
    match key {
        "resolution" => Some(json!({
            "addresses": value.get("addresses").cloned().unwrap_or(Value::Null),
            "cnames": value.get("cnames").cloned().unwrap_or(Value::Null),
        })),
        "cname_target" => value.get("target").cloned(),
        "ns" => value.get("servers").cloned(),
        "email" => value.get("mx").cloned(),
        _ => None,
    }
}

fn label(key: &str) -> &'static str {
    match key {
        "resolution" => "A/AAAA records",
        "cname_target" => "CNAME",
        "ns" => "NS records",
        _ => "MX records",
    }
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct DnsChange {
    pub key: String,
    pub previous: Option<Value>,
    pub current: Option<Value>,
}

/// The watched records that differ between two snapshots of a host's `dns` facts. Nothing is reported when
/// `before` is empty: that is the baseline, not a change.
pub(crate) fn changes_between(
    before: &BTreeMap<String, Value>,
    after: &BTreeMap<String, Value>,
) -> Vec<DnsChange> {
    if before.is_empty() {
        return Vec::new();
    }
    let keys: BTreeSet<&String> = before.keys().chain(after.keys()).collect();
    keys.into_iter()
        .filter_map(|key| {
            let previous = before.get(key).and_then(|value| watched(key, value));
            let current = after.get(key).and_then(|value| watched(key, value));
            let relevant = previous.is_some() || current.is_some();
            (relevant && previous != current).then(|| DnsChange {
                key: key.clone(),
                previous,
                current,
            })
        })
        .collect()
}

/// The target of a CNAME that does not resolve and that was not already known to be dangling.
pub(crate) fn new_dangling_target(
    before: &BTreeMap<String, Value>,
    after: &BTreeMap<String, Value>,
) -> Option<String> {
    let dangling = |facts: &BTreeMap<String, Value>| -> Option<String> {
        let cname = facts.get("cname_target")?;
        (cname.get("nxdomain")?.as_bool()? && cname.get("target")?.is_string())
            .then(|| cname["target"].as_str().map(str::to_owned))
            .flatten()
    };
    let now = dangling(after)?;
    (dangling(before).as_ref() != Some(&now)).then_some(now)
}

async fn dns_snapshot(
    connection: &mut PgConnection,
    project_id: i64,
    asset_id: i64,
) -> Result<BTreeMap<String, Value>, PipelineError> {
    let rows: Vec<(String, Value)> = sqlx::query_as(
        "SELECT key, value FROM asset_facts WHERE project_id = $1 AND asset_id = $2 AND kind = 'dns'",
    )
    .bind(project_id)
    .bind(asset_id)
    .fetch_all(connection)
    .await?;
    Ok(rows.into_iter().collect())
}

/// The A and AAAA answers per host (sorted, unique). A host whose lookup failed is absent, which keeps its facts.
async fn lookup_addresses<R>(
    resolver: &Arc<R>,
    targets: &VettedTargets,
) -> HashMap<i64, Vec<String>>
where
    R: Resolve + Send + Sync + 'static,
{
    let mut answers = HashMap::new();
    let mut pending = targets.hosts.iter();
    loop {
        let mut lookups = JoinSet::new();
        for host in pending.by_ref().take(ADDRESS_LOOKUP_CONCURRENCY) {
            let resolver = Arc::clone(resolver);
            let (asset_id, name) = (host.asset_id, host.name.as_str().to_owned());
            lookups.spawn(async move {
                let answer =
                    tokio::time::timeout(ADDRESS_LOOKUP_TIMEOUT, resolver.lookup(&name)).await;
                (asset_id, answer)
            });
        }
        if lookups.is_empty() {
            return answers;
        }
        while let Some(joined) = lookups.join_next().await {
            if let Ok((asset_id, Ok(Ok(addresses)))) = joined {
                let unique: BTreeSet<String> = addresses.iter().map(ToString::to_string).collect();
                answers.insert(asset_id, unique.into_iter().collect());
            }
        }
    }
}

/// Compares the current DNS of every owned host under the root with the stored values. `Err` is a failure for the
/// queue to retry.
pub async fn watch_root<R>(
    pool: &PgPool,
    resolver: &Arc<R>,
    _config: &MonitorConfig,
    project_id: i64,
    root_asset_id: i64,
) -> Result<DnsOutcome, PipelineError>
where
    R: Resolve + Send + Sync + 'static,
{
    let mut outcome = DnsOutcome::default();
    if !monitoring::is_enabled(pool, project_id, root_asset_id, DNS_KIND).await? {
        outcome.skipped = true;
        return Ok(outcome);
    }
    // The scope gate: only owned, scannable hosts under the root. Looking names up sends no traffic to them.
    let targets =
        match scope::authorise(pool, resolver, project_id, root_asset_id, Stage::Dns).await {
            Ok(targets) => targets,
            Err(ScopeRefusal::CheckFailed) => return Err(PipelineError::ProviderUnavailable),
            Err(_) => {
                outcome.skipped = true;
                return Ok(outcome);
            }
        };
    let addresses = lookup_addresses(resolver, &targets).await;
    let reusable: HashMap<i64, Addresses> = addresses
        .iter()
        .map(|(asset_id, texts)| (*asset_id, Addresses::from_texts(texts)))
        .collect();
    let records = dns_stage::collect_all(resolver, &targets, &reusable).await;
    outcome.hosts = targets.hosts.len();
    let mut transaction = pool.begin().await?;
    for host in &records {
        let (changes, dangling) = store_and_compare(
            &mut transaction,
            project_id,
            host,
            addresses.get(&host.asset_id),
        )
        .await?;
        outcome.changes += changes;
        outcome.dangling += dangling;
    }
    transaction.commit().await?;
    Ok(outcome)
}

/// Stores one host's records and writes the events for what changed. Returns `(changes, dangling)`.
async fn store_and_compare(
    connection: &mut PgConnection,
    project_id: i64,
    host: &HostRecords,
    addresses: Option<&Vec<String>>,
) -> Result<(usize, usize), PipelineError> {
    let asset_id = host.asset_id;
    let before = dns_snapshot(connection, project_id, asset_id).await?;
    dns_stage::store(connection, project_id, host).await?;
    if let Some(addresses) = addresses {
        // The CNAME chain comes from the resolve stage; the watch keeps it and only refreshes the addresses.
        let cnames = before
            .get("resolution")
            .and_then(|fact| fact.get("cnames").cloned())
            .unwrap_or_else(|| json!([]));
        let value = json!({ "addresses": addresses, "cnames": cnames });
        assets::record_fact(
            connection,
            project_id,
            asset_id,
            "dns",
            "resolution",
            &value,
            SOURCE,
        )
        .await?;
    }
    let after = dns_snapshot(connection, project_id, asset_id).await?;
    let changes = changes_between(&before, &after);
    for change in &changes {
        let detail =
            json!({ "key": change.key, "previous": change.previous, "current": change.current });
        monitoring::record_event(
            connection,
            project_id,
            CHANGED_EVENT,
            asset_id,
            CHANGED_SEVERITY,
            &format!("{} changed", label(&change.key)),
            &detail,
        )
        .await?;
    }
    let mut dangling = 0;
    if let Some(target) = new_dangling_target(&before, &after) {
        dangling = 1;
        monitoring::record_event(
            connection,
            project_id,
            DANGLING_EVENT,
            asset_id,
            DANGLING_SEVERITY,
            "CNAME target does not exist",
            &json!({ "target": target }),
        )
        .await?;
    }
    Ok((changes.len(), dangling))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn facts(pairs: &[(&str, Value)]) -> BTreeMap<String, Value> {
        pairs
            .iter()
            .map(|(key, value)| ((*key).to_owned(), value.clone()))
            .collect()
    }

    #[test]
    fn a_first_look_is_a_baseline_and_reports_no_change() {
        let after = facts(&[(
            "resolution",
            json!({"addresses": ["1.1.1.1"], "cnames": []}),
        )]);
        assert!(changes_between(&BTreeMap::new(), &after).is_empty());
    }

    #[test]
    fn changed_added_and_removed_records_are_reported_and_other_parts_are_not() {
        let before = facts(&[
            (
                "resolution",
                json!({"addresses": ["1.1.1.1"], "cnames": []}),
            ),
            (
                "cname_target",
                json!({"target": "a.example.net", "nxdomain": false}),
            ),
            (
                "email",
                json!({"mx": ["mx1.example.com"], "spf": "v=spf1 -all"}),
            ),
        ]);
        let after = facts(&[
            (
                "resolution",
                json!({"addresses": ["2.2.2.2"], "cnames": []}),
            ),
            ("email", json!({"mx": ["mx1.example.com"], "spf": null})),
            ("ns", json!({"servers": ["ns1.example.com"]})),
        ]);
        let keys: Vec<String> = changes_between(&before, &after)
            .into_iter()
            .map(|change| change.key)
            .collect();
        assert_eq!(
            keys,
            ["cname_target", "ns", "resolution"],
            "SPF alone is not a record change"
        );
    }

    #[test]
    fn a_dangling_cname_is_flagged_once() {
        let dangling = facts(&[(
            "cname_target",
            json!({"target": "gone.example.net", "nxdomain": true}),
        )]);
        let fine = facts(&[(
            "cname_target",
            json!({"target": "gone.example.net", "nxdomain": false}),
        )]);
        assert_eq!(
            new_dangling_target(&BTreeMap::new(), &dangling).as_deref(),
            Some("gone.example.net")
        );
        assert_eq!(
            new_dangling_target(&fine, &dangling).as_deref(),
            Some("gone.example.net")
        );
        assert_eq!(new_dangling_target(&dangling, &dangling), None);
        assert_eq!(new_dangling_target(&dangling, &fine), None);
    }
}
