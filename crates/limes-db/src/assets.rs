//! Inventory repository. Every function takes the project id and filters on it, so an id from another project
//! can never be read or changed through here (the composite foreign keys enforce the same in the database).

use crate::{DbError, briefing::escape_like, scans};
use limes_core::asset::{self, AssetError, AssetKind};
use limes_core::scan_level::ScanProfile;
use limes_core::shared_hosting;
use serde_json::Value;
use sqlx::{PgConnection, PgPool};

/// Largest page a caller may ask for.
pub const MAX_PAGE_SIZE: i64 = 200;
/// Most current facts returned for one asset; a crawled site can have far more `url:` facts than anyone reads.
pub const MAX_FACT_ROWS: i64 = 2000;

#[derive(Debug, Clone, sqlx::FromRow)]
pub struct Asset {
    pub id: i64,
    pub kind: String,
    pub value: String,
    pub scope_tier: String,
    pub state: String,
    pub cadence_tier: String,
    pub scheduled_mode: String,
    pub next_scan_at: Option<String>,
    pub first_seen: String,
    pub last_seen: String,
}

/// What happened to a fact when a scanner reported it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FactChange {
    New,
    Changed,
    Unchanged,
}

#[derive(Debug, Clone, sqlx::FromRow)]
pub struct Fact {
    pub kind: String,
    pub key: String,
    pub value: Value,
    pub source: String,
}

#[derive(Debug, Clone, sqlx::FromRow)]
pub struct FactVersion {
    pub kind: String,
    pub key: String,
    pub value: Value,
    pub source: String,
}

/// The web layer validates with `limes_core::asset::normalise` first to show the reason; here a bad value is just
/// refused.
fn invalid(_: AssetError) -> DbError {
    DbError::Invalid
}

/// Adds an asset a person typed in. The value is normalised first; root domains are owned roots, hostnames are
/// owned when they sit under an owned root of the project and candidates otherwise, and addresses and networks the
/// person adds are owned. Adding the same asset twice returns the existing row.
pub async fn add_manual(
    pool: &PgPool,
    project_id: i64,
    kind: AssetKind,
    raw_value: &str,
    added_by: i64,
) -> Result<Asset, DbError> {
    Ok(
        add_target(pool, project_id, kind, raw_value, added_by, false)
            .await?
            .asset,
    )
}

/// What [`add_target`] did with a value.
#[derive(Debug, Clone)]
pub struct AddedTarget {
    pub asset: Asset,
    /// `false` when the asset was already in the inventory.
    pub created: bool,
    /// This call turned active testing on for a host outside the owned roots.
    pub testing_authorised: bool,
    /// Candidates that a new owned root covers and the project's option approved.
    pub auto_approved: Vec<i64>,
}

/// [`add_manual`], with the person's statement that they may test the asset. With `may_test`, a hostname outside the
/// owned roots becomes a `co_brand` asset with active testing on, also when it was a candidate or an unauthorised
/// `co_brand` asset before; a rejected asset stays rejected. For any other asset the statement changes nothing.
pub async fn add_target(
    pool: &PgPool,
    project_id: i64,
    kind: AssetKind,
    raw_value: &str,
    added_by: i64,
    may_test: bool,
) -> Result<AddedTarget, DbError> {
    let value = asset::normalise(kind, raw_value).map_err(invalid)?;
    let mut transaction = pool.begin().await?;
    let mut tier = match kind {
        AssetKind::RootDomain => "owned_root",
        AssetKind::Hostname => tier_for_hostname(&mut transaction, project_id, &value).await?,
        AssetKind::Ip | AssetKind::Cidr => "owned_host",
    };
    let authorises = may_test && tier == "candidate";
    if authorises {
        if shared_hosting::is_platform_domain(&value) {
            return Err(DbError::Invalid);
        }
        tier = "co_brand";
    }
    let (mut asset, created) =
        insert_asset(&mut transaction, project_id, kind, &value, tier, added_by).await?;
    let mut testing_authorised = authorises && created;
    if authorises && !created {
        let changed = sqlx::query(
            "UPDATE assets SET scope_tier = 'co_brand', active_authorized = true
             WHERE project_id = $1 AND id = $2
               AND (scope_tier = 'candidate' OR (scope_tier = 'co_brand' AND NOT active_authorized))",
        )
        .bind(project_id)
        .bind(asset.id)
        .execute(&mut *transaction)
        .await?;
        if changed.rows_affected() == 1 {
            testing_authorised = true;
            asset.scope_tier = tier.to_owned();
        }
    }
    if may_test && matches!(kind, AssetKind::Ip | AssetKind::Cidr) {
        let changed = sqlx::query(
            "UPDATE assets SET active_authorized = true
             WHERE project_id = $1 AND id = $2 AND scope_tier = 'owned_host' AND NOT active_authorized",
        )
        .bind(project_id)
        .bind(asset.id)
        .execute(&mut *transaction)
        .await?;
        testing_authorised = changed.rows_affected() == 1;
    }
    let auto_approved = if kind == AssetKind::RootDomain && created {
        approve_covered_candidates(&mut transaction, project_id).await?
    } else {
        Vec::new()
    };
    transaction.commit().await?;
    Ok(AddedTarget {
        asset,
        created,
        testing_authorised,
        auto_approved,
    })
}

/// When the project approves names under its owned roots automatically, makes the hostname candidates under one of
/// them owned hosts and returns their ids. Does nothing while the option is off.
async fn approve_covered_candidates(
    connection: &mut PgConnection,
    project_id: i64,
) -> Result<Vec<i64>, DbError> {
    Ok(sqlx::query_scalar(
        "UPDATE assets SET scope_tier = 'owned_host', active_authorized = true,
                decision_reason = 'Approved automatically: under an owned root domain'
         WHERE project_id = $1 AND scope_tier = 'candidate' AND kind = 'hostname'
           AND is_under_owned_root(project_id, value)
           AND (SELECT auto_approve_in_scope FROM projects WHERE id = $1)
         RETURNING id",
    )
    .bind(project_id)
    .fetch_all(connection)
    .await?)
}

/// Whether names under an owned root of the project are approved without review.
pub async fn auto_approval(pool: &PgPool, project_id: i64) -> Result<bool, DbError> {
    Ok(
        sqlx::query_scalar("SELECT auto_approve_in_scope FROM projects WHERE id = $1")
            .bind(project_id)
            .fetch_one(pool)
            .await?,
    )
}

/// Turns the automatic approval of names under an owned root on or off. Turning it on also approves the candidates
/// that already wait and are covered; their ids are returned.
pub async fn set_auto_approval(
    pool: &PgPool,
    project_id: i64,
    enabled: bool,
) -> Result<Vec<i64>, DbError> {
    let mut transaction = pool.begin().await?;
    sqlx::query("UPDATE projects SET auto_approve_in_scope = $2 WHERE id = $1")
        .bind(project_id)
        .bind(enabled)
        .execute(&mut *transaction)
        .await?;
    let approved = approve_covered_candidates(&mut transaction, project_id).await?;
    transaction.commit().await?;
    Ok(approved)
}

/// What [`add_candidate`] did with a value.
#[derive(Debug, Clone)]
pub struct CandidateOutcome {
    pub asset: Asset,
    /// `false` when the asset was already in the inventory (in whatever scope), which is left untouched.
    pub created: bool,
    /// The project's option approved the new asset because it is under an owned root.
    pub auto_approved: bool,
}

/// Adds an asset on behalf of a remote caller (API or MCP). The value gets the same validation as
/// [`add_manual`], but a new asset is a `candidate` that is not authorised for active testing: a person decides on it
/// in the review queue (plan section 7, item 19). The one exception is a hostname under an owned root in a project
/// whose admin turned automatic approval on. An asset that exists is returned as it is.
pub async fn add_candidate(
    pool: &PgPool,
    project_id: i64,
    kind: AssetKind,
    raw_value: &str,
    added_by: i64,
) -> Result<CandidateOutcome, DbError> {
    let value = asset::normalise(kind, raw_value).map_err(invalid)?;
    let mut transaction = pool.begin().await?;
    let approves: bool = kind == AssetKind::Hostname
        && sqlx::query_scalar(
            "SELECT auto_approve_in_scope AND is_under_owned_root(id, $2) FROM projects WHERE id = $1",
        )
        .bind(project_id)
        .bind(&value)
        .fetch_one(&mut *transaction)
        .await?;
    let tier = if approves { "owned_host" } else { "candidate" };
    let (asset, created) =
        insert_asset(&mut transaction, project_id, kind, &value, tier, added_by).await?;
    transaction.commit().await?;
    Ok(CandidateOutcome {
        asset,
        created,
        auto_approved: approves && created,
    })
}

/// Inserts the asset, or returns the existing row; the flag says which. Active testing is authorised only for
/// tiers other than `candidate`.
async fn insert_asset(
    connection: &mut PgConnection,
    project_id: i64,
    kind: AssetKind,
    value: &str,
    tier: &str,
    added_by: i64,
) -> Result<(Asset, bool), DbError> {
    // An address or network waits for a project admin's confirmation that it may be scanned.
    let authorised = tier != "candidate" && !matches!(kind, AssetKind::Ip | AssetKind::Cidr);
    let inserted: Option<Asset> = sqlx::query_as(
        "INSERT INTO assets (project_id, kind, value, scope_tier, active_authorized, added_by, cadence_tier)
         VALUES ($1, $2, $3, $4, $5, $6, CASE WHEN $2 IN ('ip', 'cidr') THEN 'off' ELSE 'standard' END)
         ON CONFLICT (project_id, kind, value) DO NOTHING
         RETURNING id, kind, value, scope_tier, state, cadence_tier, scheduled_mode, next_scan_at::text AS next_scan_at, first_seen::text AS first_seen, last_seen::text AS last_seen",
    )
    .bind(project_id)
    .bind(kind.as_str())
    .bind(value)
    .bind(tier)
    .bind(authorised)
    .bind(added_by)
    .fetch_optional(&mut *connection)
    .await?;
    if let Some(asset) = inserted {
        return Ok((asset, true));
    }
    // A person who declares an address that a network scan found makes it their own.
    if tier != "candidate" && kind == AssetKind::Ip {
        sqlx::query(
            "UPDATE assets SET derived_from_network = false, active_authorized = false, added_by = $3
             WHERE project_id = $1 AND kind = 'ip' AND value = $2 AND derived_from_network",
        )
        .bind(project_id)
        .bind(value)
        .bind(added_by)
        .execute(&mut *connection)
        .await?;
    }
    let existing = sqlx::query_as(
        "SELECT id, kind, value, scope_tier, state, cadence_tier, scheduled_mode, next_scan_at::text AS next_scan_at, first_seen::text AS first_seen, last_seen::text AS last_seen
         FROM assets WHERE project_id = $1 AND kind = $2 AND value = $3",
    )
    .bind(project_id)
    .bind(kind.as_str())
    .bind(value)
    .fetch_one(&mut *connection)
    .await?;
    Ok((existing, false))
}

/// The scope gate for names a scanner discovered: under an owned root means owned, anything else is a candidate
/// that a person has to accept.
async fn tier_for_hostname(
    connection: &mut PgConnection,
    project_id: i64,
    hostname: &str,
) -> Result<&'static str, DbError> {
    let roots: Vec<(String,)> = sqlx::query_as(
        "SELECT value FROM assets WHERE project_id = $1 AND kind = 'root_domain' AND scope_tier = 'owned_root'",
    )
    .bind(project_id)
    .fetch_all(connection)
    .await?;
    let owned = roots
        .iter()
        .any(|(root,)| asset::is_within_root(hostname, root));
    Ok(if owned { "owned_host" } else { "candidate" })
}

/// A hostname a scanner reported, after the scope gate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiscoveredHost {
    pub asset_id: i64,
    pub scope_tier: String,
    /// False when the asset already existed (its tier is never changed here).
    pub created: bool,
}

/// Records the names of a served certificate that fall under an owned root. Other names are left alone, since a
/// shared CDN certificate lists unrelated customers, and wildcards name no host. An asset that already exists is not
/// touched: being listed in a certificate does not show it is still there. Returns how many were new.
pub async fn record_certificate_names(
    connection: &mut PgConnection,
    project_id: i64,
    names: &[String],
) -> Result<u64, DbError> {
    if names.is_empty() {
        return Ok(0);
    }
    let roots: Vec<String> = sqlx::query_scalar(
        "SELECT value FROM assets WHERE project_id = $1 AND kind = 'root_domain' AND scope_tier = 'owned_root'",
    )
    .bind(project_id)
    .fetch_all(&mut *connection)
    .await?;
    let mut created = 0;
    for value in names
        .iter()
        .filter_map(|name| asset::normalise_hostname(name).ok())
    {
        if !roots.iter().any(|root| asset::is_within_root(&value, root)) {
            continue;
        }
        let known: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM assets WHERE project_id = $1 AND value = $2)",
        )
        .bind(project_id)
        .bind(&value)
        .fetch_one(&mut *connection)
        .await?;
        if !known {
            let found = record_discovered_host(connection, project_id, &value).await?;
            created += u64::from(found.created);
        }
    }
    Ok(created)
}

/// Records a hostname a scanner discovered, applying the scope gate: under an owned root of the project it becomes
/// `owned_host`, anything else a `candidate` that a person has to accept. A candidate is never `active_authorized`,
/// so discovery can never make something actively testable. An asset that already exists keeps its tier and only
/// has `last_seen` refreshed (a missing or stale one is active again). Runs in the caller's transaction.
pub async fn record_discovered_host(
    connection: &mut PgConnection,
    project_id: i64,
    hostname: &str,
) -> Result<DiscoveredHost, DbError> {
    let value = asset::normalise_hostname(hostname).map_err(invalid)?;
    let roots: Vec<(i64, String)> = sqlx::query_as(
        "SELECT id, value FROM assets WHERE project_id = $1 AND kind = 'root_domain' AND scope_tier = 'owned_root'",
    )
    .bind(project_id)
    .fetch_all(&mut *connection)
    .await?;
    // A scanner that lists the root domain itself reports the existing root asset, not a second hostname asset.
    if let Some((root_id, _)) = roots.iter().find(|(_, root)| *root == value) {
        let scope_tier: String = sqlx::query_scalar(
            "UPDATE assets SET last_seen = now() WHERE project_id = $1 AND id = $2 RETURNING scope_tier",
        )
        .bind(project_id)
        .bind(root_id)
        .fetch_one(&mut *connection)
        .await?;
        return Ok(DiscoveredHost {
            asset_id: *root_id,
            scope_tier,
            created: false,
        });
    }
    let owning_root = roots
        .iter()
        .filter(|(_, root)| asset::is_within_root(&value, root))
        .max_by_key(|(_, root)| root.len());
    let (tier, parent_id) = match owning_root {
        Some((root_id, _)) => ("owned_host", Some(*root_id)),
        None => ("candidate", None),
    };
    let inserted: Option<(i64, String)> = sqlx::query_as(
        "INSERT INTO assets (project_id, kind, value, parent_id, scope_tier, active_authorized)
         VALUES ($1, 'hostname', $2, $3, $4, $5)
         ON CONFLICT (project_id, kind, value) DO NOTHING
         RETURNING id, scope_tier",
    )
    .bind(project_id)
    .bind(&value)
    .bind(parent_id)
    .bind(tier)
    .bind(tier == "owned_host")
    .fetch_optional(&mut *connection)
    .await?;
    if let Some((asset_id, scope_tier)) = inserted {
        sqlx::query(
            "INSERT INTO change_events (project_id, kind, asset_id, title, detail)
             VALUES ($1, 'asset_discovered', $2, $3, jsonb_build_object('scope_tier', $4::text))",
        )
        .bind(project_id)
        .bind(asset_id)
        .bind(&value)
        .bind(&scope_tier)
        .execute(&mut *connection)
        .await?;
        return Ok(DiscoveredHost {
            asset_id,
            scope_tier,
            created: true,
        });
    }
    let (asset_id, scope_tier): (i64, String) = sqlx::query_as(
        "UPDATE assets SET last_seen = now(),
                state = CASE WHEN state IN ('missing', 'stale') THEN 'active' ELSE state END,
                missed_count = CASE WHEN state IN ('missing', 'stale') THEN 0 ELSE missed_count END
         WHERE project_id = $1 AND kind = 'hostname' AND value = $2
         RETURNING id, scope_tier",
    )
    .bind(project_id)
    .bind(&value)
    .fetch_one(connection)
    .await?;
    Ok(DiscoveredHost {
        asset_id,
        scope_tier,
        created: false,
    })
}

/// Records an address that a scan of an approved network found something on, and returns its asset. An existing asset
/// keeps its tier. `None` when no approved network of the project covers an address that is not an asset yet. Runs in
/// the caller's transaction.
pub async fn record_address(
    connection: &mut PgConnection,
    project_id: i64,
    address: std::net::IpAddr,
) -> Result<Option<(i64, bool)>, DbError> {
    let value = address.to_string();
    let known: Option<i64> = sqlx::query_scalar(
        "UPDATE assets SET last_seen = now(),
                state = CASE WHEN state IN ('missing', 'stale') THEN 'active' ELSE state END,
                missed_count = CASE WHEN state IN ('missing', 'stale') THEN 0 ELSE missed_count END
         WHERE project_id = $1 AND kind = 'ip' AND value = $2
         RETURNING id",
    )
    .bind(project_id)
    .bind(&value)
    .fetch_optional(&mut *connection)
    .await?;
    if let Some(id) = known {
        return Ok(Some((id, false)));
    }
    let network: Option<i64> = sqlx::query_scalar(
        "SELECT id FROM assets
         WHERE project_id = $1 AND kind = 'cidr' AND scope_tier = 'owned_host' AND active_authorized
           AND state <> 'retired'
           AND CASE WHEN kind = 'cidr' THEN $2::inet <<= value::inet ELSE false END
         ORDER BY id LIMIT 1",
    )
    .bind(project_id)
    .bind(&value)
    .fetch_optional(&mut *connection)
    .await?;
    let Some(network) = network else {
        return Ok(None);
    };
    let id: i64 = sqlx::query_scalar(
        "INSERT INTO assets (project_id, kind, value, parent_id, scope_tier, active_authorized, cadence_tier,
                             derived_from_network)
         VALUES ($1, 'ip', $2, $3, 'owned_host', true, 'off', true)
         ON CONFLICT (project_id, kind, value) DO UPDATE SET last_seen = now()
         RETURNING id",
    )
    .bind(project_id)
    .bind(&value)
    .bind(network)
    .fetch_one(&mut *connection)
    .await?;
    sqlx::query(
        "INSERT INTO change_events (project_id, kind, asset_id, title, detail)
         VALUES ($1, 'asset_discovered', $2, $3, jsonb_build_object('scope_tier', 'owned_host'))",
    )
    .bind(project_id)
    .bind(id)
    .bind(&value)
    .execute(connection)
    .await?;
    Ok(Some((id, true)))
}

/// Pages of assets of one project, oldest first, after `after_id` (keyset paging, stable while rows change).
pub async fn list(
    pool: &PgPool,
    project_id: i64,
    after_id: i64,
    limit: i64,
) -> Result<Vec<Asset>, DbError> {
    Ok(sqlx::query_as(
        "SELECT id, kind, value, scope_tier, state, cadence_tier, scheduled_mode, next_scan_at::text AS next_scan_at, first_seen::text AS first_seen, last_seen::text AS last_seen
         FROM assets WHERE project_id = $1 AND id > $2 ORDER BY id LIMIT $3",
    )
    .bind(project_id)
    .bind(after_id)
    .bind(limit.clamp(1, MAX_PAGE_SIZE))
    .fetch_all(pool)
    .await?)
}

/// Optional filters for [`list_filtered`]; all but `value_contains` ask for equality. The values are bound, never spliced into SQL.
#[derive(Debug, Clone, Default)]
pub struct AssetFilter {
    pub scope_tier: Option<String>,
    pub state: Option<String>,
    pub kind: Option<String>,
    /// Only assets carrying the tag with this name.
    pub tag: Option<String>,
    /// Part of the name or address, in any letter case and matched literally.
    pub value_contains: Option<String>,
    /// Only assets under this root domain or network.
    pub target_id: Option<i64>,
    /// Only assets that belong to this subsidiary.
    pub subsidiary_id: Option<i64>,
}

/// The conditions of an [`AssetFilter`], with the project as `$1` and the filter's values as `$2` to `$8`.
const FILTERED: &str = r"
    project_id = $1
      AND ($2::text IS NULL OR scope_tier = $2)
      AND ($3::text IS NULL OR state = $3)
      AND ($4::text IS NULL OR kind = $4)
      AND ($5::text IS NULL OR EXISTS (
           SELECT 1 FROM asset_tags link JOIN tags t ON t.project_id = link.project_id AND t.id = link.tag_id
           WHERE link.project_id = assets.project_id AND link.asset_id = assets.id AND t.name = $5))
      AND ($6::text IS NULL OR value ILIKE '%' || $6 || '%' ESCAPE '\')
      AND ($7::bigint IS NULL OR id IN (SELECT m.asset_id FROM target_assets($1, $7) m))
      AND ($8::bigint IS NULL OR id IN
           (SELECT m.asset_id FROM subsidiary_members($1) m WHERE m.subsidiary_id = $8))";

const ASSET_COLUMNS: &str = "id, kind, value, scope_tier, state, cadence_tier, scheduled_mode,
    next_scan_at::text AS next_scan_at, first_seen::text AS first_seen, last_seen::text AS last_seen";

/// The `ORDER BY` of a sort key over `assets`; `None` for the default order (by id) and for any unknown key.
fn asset_order(sort: &str) -> Option<String> {
    let order = match sort {
        "value" => "lower(value), id",
        "kind" => "kind, lower(value), id",
        "scope" => "scope_tier, lower(value), id",
        "state" => "state, lower(value), id",
        // The weakest first; assets without a score last.
        "score" => {
            "(SELECT s.score FROM asset_scores s WHERE s.asset_id = assets.id) ASC NULLS LAST, id"
        }
        "findings" => {
            return Some(format!(
                "(SELECT count(*) FROM findings f {lateral}
                  WHERE f.project_id = assets.project_id AND f.asset_id = assets.id
                    AND f.status IN ('open', 'regressed') AND active_waiver.kind IS NULL) DESC, id",
                lateral = crate::findings::waiver_lateral("now()")
            ));
        }
        "first_seen" => "assets.first_seen DESC, id DESC",
        "last_seen" => "assets.last_seen DESC, id",
        _ => return None,
    };
    Some(order.to_owned())
}

/// Like [`list`], with filters. An unknown filter value simply matches nothing.
pub async fn list_filtered(
    pool: &PgPool,
    project_id: i64,
    filter: &AssetFilter,
    after_id: i64,
    limit: i64,
) -> Result<Vec<Asset>, DbError> {
    list_sorted(pool, project_id, filter, "", after_id, limit).await
}

/// Like [`list_filtered`], in the order of `sort` (see the keys of the asset list; anything else is by id).
/// `after_id` is still the last row of the page before: its place in the whole project's order is where the next
/// page starts, also when that row no longer matches the filter. An id that is not in the project starts again at
/// the first row.
pub async fn list_sorted(
    pool: &PgPool,
    project_id: i64,
    filter: &AssetFilter,
    sort: &str,
    after_id: i64,
    limit: i64,
) -> Result<Vec<Asset>, DbError> {
    let sql = match asset_order(sort) {
        None => format!(
            "SELECT {ASSET_COLUMNS} FROM assets WHERE {FILTERED} AND id > $9 ORDER BY id LIMIT $10"
        ),
        Some(order) => format!(
            "WITH ranked AS (
                 SELECT id AS ranked_id, row_number() OVER (ORDER BY {order}) AS place
                 FROM assets WHERE project_id = $1
             )
             SELECT {ASSET_COLUMNS} FROM assets JOIN ranked ON ranked_id = id
             WHERE {FILTERED}
               AND place > COALESCE((SELECT place FROM ranked WHERE ranked_id = $9), 0)
             ORDER BY place LIMIT $10"
        ),
    };
    Ok(sqlx::query_as(sqlx::AssertSqlSafe(sql))
        .bind(project_id)
        .bind(filter.scope_tier.as_deref())
        .bind(filter.state.as_deref())
        .bind(filter.kind.as_deref())
        .bind(filter.tag.as_deref())
        .bind(filter.value_contains.as_deref().map(escape_like))
        .bind(filter.target_id)
        .bind(filter.subsidiary_id)
        .bind(after_id)
        .bind(limit.clamp(1, MAX_PAGE_SIZE))
        .fetch_all(pool)
        .await?)
}

/// How many assets [`list_filtered`] would return without a limit.
pub async fn count_filtered(
    pool: &PgPool,
    project_id: i64,
    filter: &AssetFilter,
) -> Result<i64, DbError> {
    let sql = format!("SELECT count(*) FROM assets WHERE {FILTERED}");
    Ok(sqlx::query_scalar(sqlx::AssertSqlSafe(sql))
        .bind(project_id)
        .bind(filter.scope_tier.as_deref())
        .bind(filter.state.as_deref())
        .bind(filter.kind.as_deref())
        .bind(filter.tag.as_deref())
        .bind(filter.value_contains.as_deref().map(escape_like))
        .bind(filter.target_id)
        .bind(filter.subsidiary_id)
        .fetch_one(pool)
        .await?)
}

/// The values of these assets of the project, by id (assets of other projects are never returned).
pub async fn values_by_id(
    pool: &PgPool,
    project_id: i64,
    asset_ids: &[i64],
) -> Result<std::collections::HashMap<i64, String>, DbError> {
    let rows: Vec<(i64, String)> =
        sqlx::query_as("SELECT id, value FROM assets WHERE project_id = $1 AND id = ANY($2)")
            .bind(project_id)
            .bind(asset_ids)
            .fetch_all(pool)
            .await?;
    Ok(rows.into_iter().collect())
}

/// A person's decision on a candidate asset.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CandidateDecision {
    /// Becomes `co_brand`: known and monitored, but never actively tested until someone authorises that.
    Accept,
    Reject,
}

/// Decides a candidate of this project and stores the reason. `false` when the asset is not a candidate (it does
/// not exist here, or was decided already), so a repeated click changes nothing.
pub async fn decide_candidate(
    pool: &PgPool,
    project_id: i64,
    asset_id: i64,
    decision: CandidateDecision,
    reason: &str,
) -> Result<bool, DbError> {
    let tier = match decision {
        CandidateDecision::Accept => "co_brand",
        CandidateDecision::Reject => "rejected",
    };
    let result = sqlx::query(
        "UPDATE assets SET scope_tier = $3, active_authorized = false, decision_reason = $4
         WHERE project_id = $1 AND id = $2 AND scope_tier = 'candidate'",
    )
    .bind(project_id)
    .bind(asset_id)
    .bind(tier)
    .bind(reason)
    .execute(pool)
    .await?;
    Ok(result.rows_affected() == 1)
}

/// `None` when the asset does not exist in this project, whatever project it may belong to.
pub async fn find(pool: &PgPool, project_id: i64, asset_id: i64) -> Result<Option<Asset>, DbError> {
    Ok(sqlx::query_as(
        "SELECT id, kind, value, scope_tier, state, cadence_tier, scheduled_mode, next_scan_at::text AS next_scan_at, first_seen::text AS first_seen, last_seen::text AS last_seen
         FROM assets WHERE project_id = $1 AND id = $2",
    )
    .bind(project_id)
    .bind(asset_id)
    .fetch_optional(pool)
    .await?)
}

/// Records one fact an observer saw. An unchanged value only refreshes `last_seen`; a new or changed value also
/// writes the previous value to the history and a change event, all in the caller's transaction.
pub async fn record_fact(
    connection: &mut PgConnection,
    project_id: i64,
    asset_id: i64,
    kind: &str,
    key: &str,
    value: &Value,
    source: &str,
) -> Result<FactChange, DbError> {
    let existing: Option<(Value, bool)> = sqlx::query_as(
        "SELECT value, value_hash = sha256(convert_to($4::jsonb::text, 'UTF8'))
         FROM asset_facts WHERE asset_id = $1 AND project_id = $2 AND kind = $3 AND key = $5
         FOR UPDATE",
    )
    .bind(asset_id)
    .bind(project_id)
    .bind(kind)
    .bind(value)
    .bind(key)
    .fetch_optional(&mut *connection)
    .await?;
    match existing {
        None => {
            sqlx::query(
                "INSERT INTO asset_facts (project_id, asset_id, kind, key, value, value_hash, source)
                 VALUES ($1, $2, $3, $4, $5, sha256(convert_to($5::jsonb::text, 'UTF8')), $6)",
            )
            .bind(project_id)
            .bind(asset_id)
            .bind(kind)
            .bind(key)
            .bind(value)
            .bind(source)
            .execute(&mut *connection)
            .await?;
            write_event(connection, project_id, asset_id, "fact_new", kind, key).await?;
            Ok(FactChange::New)
        }
        Some((_, true)) => {
            sqlx::query(
                "UPDATE asset_facts SET last_seen = now()
                 WHERE asset_id = $1 AND project_id = $2 AND kind = $3 AND key = $4",
            )
            .bind(asset_id)
            .bind(project_id)
            .bind(kind)
            .bind(key)
            .execute(connection)
            .await?;
            Ok(FactChange::Unchanged)
        }
        Some((_, false)) => {
            sqlx::query(
                "INSERT INTO asset_fact_history (project_id, asset_id, kind, key, value, valid_from, source)
                 SELECT project_id, asset_id, kind, key, value, last_seen, source FROM asset_facts
                 WHERE asset_id = $1 AND project_id = $2 AND kind = $3 AND key = $4",
            )
            .bind(asset_id)
            .bind(project_id)
            .bind(kind)
            .bind(key)
            .execute(&mut *connection)
            .await?;
            sqlx::query(
                "UPDATE asset_facts SET value = $5, value_hash = sha256(convert_to($5::jsonb::text, 'UTF8')),
                        source = $6, last_seen = now()
                 WHERE asset_id = $1 AND project_id = $2 AND kind = $3 AND key = $4",
            )
            .bind(asset_id)
            .bind(project_id)
            .bind(kind)
            .bind(key)
            .bind(value)
            .bind(source)
            .execute(&mut *connection)
            .await?;
            write_event(connection, project_id, asset_id, "fact_changed", kind, key).await?;
            Ok(FactChange::Changed)
        }
    }
}

/// Like [`record_fact`], but keeps the fact's current `source`: for a value another observer merges into a fact it
/// does not otherwise own (nuclei adding a technology to httpx's `http` fact, say), so the fact stays attributed to
/// whichever tool reported the rest of it. Never inserts: a fact that does not exist yet has nothing to merge into.
pub async fn merge_fact_value(
    connection: &mut PgConnection,
    project_id: i64,
    asset_id: i64,
    kind: &str,
    key: &str,
    value: &Value,
) -> Result<FactChange, DbError> {
    let existing: Option<(Value, bool)> = sqlx::query_as(
        "SELECT value, value_hash = sha256(convert_to($4::jsonb::text, 'UTF8'))
         FROM asset_facts WHERE asset_id = $1 AND project_id = $2 AND kind = $3 AND key = $5
         FOR UPDATE",
    )
    .bind(asset_id)
    .bind(project_id)
    .bind(kind)
    .bind(value)
    .bind(key)
    .fetch_optional(&mut *connection)
    .await?;
    match existing {
        None => Ok(FactChange::Unchanged),
        Some((_, true)) => {
            sqlx::query(
                "UPDATE asset_facts SET last_seen = now()
                 WHERE asset_id = $1 AND project_id = $2 AND kind = $3 AND key = $4",
            )
            .bind(asset_id)
            .bind(project_id)
            .bind(kind)
            .bind(key)
            .execute(connection)
            .await?;
            Ok(FactChange::Unchanged)
        }
        Some((_, false)) => {
            sqlx::query(
                "INSERT INTO asset_fact_history (project_id, asset_id, kind, key, value, valid_from, source)
                 SELECT project_id, asset_id, kind, key, value, last_seen, source FROM asset_facts
                 WHERE asset_id = $1 AND project_id = $2 AND kind = $3 AND key = $4",
            )
            .bind(asset_id)
            .bind(project_id)
            .bind(kind)
            .bind(key)
            .execute(&mut *connection)
            .await?;
            sqlx::query(
                "UPDATE asset_facts SET value = $5, value_hash = sha256(convert_to($5::jsonb::text, 'UTF8')),
                        last_seen = now()
                 WHERE asset_id = $1 AND project_id = $2 AND kind = $3 AND key = $4",
            )
            .bind(asset_id)
            .bind(project_id)
            .bind(kind)
            .bind(key)
            .bind(value)
            .execute(&mut *connection)
            .await?;
            write_event(connection, project_id, asset_id, "fact_changed", kind, key).await?;
            Ok(FactChange::Changed)
        }
    }
}

async fn write_event(
    connection: &mut PgConnection,
    project_id: i64,
    asset_id: i64,
    event_kind: &str,
    fact_kind: &str,
    key: &str,
) -> Result<(), DbError> {
    sqlx::query(
        "INSERT INTO change_events (project_id, kind, asset_id, title, detail)
         VALUES ($1, $2, $3, $4, jsonb_build_object('fact_kind', $5::text, 'key', $6::text))",
    )
    .bind(project_id)
    .bind(event_kind)
    .bind(asset_id)
    .bind(format!("{fact_kind} {key}"))
    .bind(fact_kind)
    .bind(key)
    .execute(connection)
    .await?;
    Ok(())
}

/// Current facts of an asset of this project, at most [`MAX_FACT_ROWS`].
pub async fn facts(pool: &PgPool, project_id: i64, asset_id: i64) -> Result<Vec<Fact>, DbError> {
    Ok(sqlx::query_as(
        "SELECT kind, key, value, source FROM asset_facts
         WHERE project_id = $1 AND asset_id = $2 ORDER BY kind, key LIMIT $3",
    )
    .bind(project_id)
    .bind(asset_id)
    .bind(MAX_FACT_ROWS)
    .fetch_all(pool)
    .await?)
}

/// Superseded values of an asset's facts, newest first.
pub async fn fact_history(
    pool: &PgPool,
    project_id: i64,
    asset_id: i64,
) -> Result<Vec<FactVersion>, DbError> {
    Ok(sqlx::query_as(
        "SELECT kind, key, value, source FROM asset_fact_history
         WHERE project_id = $1 AND asset_id = $2 ORDER BY valid_to DESC, id DESC LIMIT 500",
    )
    .bind(project_id)
    .bind(asset_id)
    .fetch_all(pool)
    .await?)
}

/// Removes the facts of these assets, of these kinds, that were not refreshed since `seen_since_epoch` (database
/// clock, epoch seconds). Crawled `url:` facts are never removed here. Each removed fact is written to the history
/// and a `fact_removed` change event. With `source`, only the `cdn` facts that source owns are removed, so a tool's cleanup
/// cannot take away what another stage established. Returns how many were removed. Runs in the caller's transaction.
///
/// `scanned_tcp_ports` is for a port scan, as merged `(low, high)` ranges: then only the `ports` facts of TCP ports in
/// them are removed (no UDP port is scanned), and `tech` facts (OS guesses, drawn from whatever ports answered) only
/// when every port was scanned or the scan reported a newer one for the asset.
pub async fn remove_unreported_facts(
    connection: &mut PgConnection,
    project_id: i64,
    asset_ids: &[i64],
    kinds: &[&str],
    source: Option<&str>,
    seen_since_epoch: f64,
    scanned_tcp_ports: Option<&[(u16, u16)]>,
) -> Result<u64, DbError> {
    let (lows, highs): (Option<Vec<i32>>, Option<Vec<i32>>) = scanned_tcp_ports
        .map(|ranges| {
            ranges
                .iter()
                .map(|&(low, high)| (i32::from(low), i32::from(high)))
                .unzip()
        })
        .unzip();
    let every_port = scanned_tcp_ports == Some(&[(1, u16::MAX)]);
    let removed: i64 = sqlx::query_scalar(
        "WITH gone AS (
             DELETE FROM asset_facts
             WHERE project_id = $1 AND asset_id = ANY($2) AND kind = ANY($3)
               AND key NOT LIKE 'url:%' AND last_seen < to_timestamp($4)
               AND ($5::text IS NULL OR kind <> 'cdn' OR source = $5)
               AND ($6::int[] IS NULL
                    OR (kind = 'ports' AND CASE WHEN key ~ '^tcp:[0-9]{1,5}$' THEN EXISTS (
                            SELECT 1 FROM unnest($6::int[], $7::int[]) AS scanned (low, high)
                            WHERE substr(key, 5)::int BETWEEN scanned.low AND scanned.high
                        ) ELSE false END)
                    OR (kind = 'tech' AND ($8 OR EXISTS (
                            SELECT 1 FROM asset_facts AS newer
                            WHERE newer.project_id = $1 AND newer.asset_id = asset_facts.asset_id
                              AND newer.kind = 'tech' AND newer.last_seen >= to_timestamp($4)
                        ))))
             RETURNING asset_id, kind, key, value, source, last_seen
         ), history AS (
             INSERT INTO asset_fact_history (project_id, asset_id, kind, key, value, valid_from, source)
             SELECT $1, asset_id, kind, key, value, last_seen, source FROM gone
         ), events AS (
             INSERT INTO change_events (project_id, kind, asset_id, title, detail)
             SELECT $1, 'fact_removed', asset_id, kind || ' ' || key,
                    jsonb_build_object('fact_kind', kind, 'key', key)
             FROM gone
         )
         SELECT count(*) FROM gone",
    )
    .bind(project_id)
    .bind(asset_ids)
    .bind(kinds)
    .bind(seen_since_epoch)
    .bind(source)
    .bind(lows)
    .bind(highs)
    .bind(every_port)
    .fetch_one(connection)
    .await?;
    Ok(u64::try_from(removed).unwrap_or(0))
}

/// Makes `source` the owner of the `cdn` facts it established itself (`keep`), and removes the other `cdn` facts it
/// owned before. A fact another tool also reports keeps being owned by `source`, so that tool's cleanup leaves it.
pub async fn own_cdn_facts(
    connection: &mut PgConnection,
    project_id: i64,
    asset_id: i64,
    source: &str,
    keep: Option<&str>,
) -> Result<(), DbError> {
    if let Some(key) = keep {
        sqlx::query(
            "UPDATE asset_facts SET source = $4
             WHERE project_id = $1 AND asset_id = $2 AND kind = 'cdn' AND key = $3",
        )
        .bind(project_id)
        .bind(asset_id)
        .bind(key)
        .bind(source)
        .execute(&mut *connection)
        .await?;
    }
    let stale: Vec<String> = sqlx::query_scalar(
        "SELECT key FROM asset_facts
         WHERE project_id = $1 AND asset_id = $2 AND kind = 'cdn' AND source = $3
           AND key IS DISTINCT FROM $4",
    )
    .bind(project_id)
    .bind(asset_id)
    .bind(source)
    .bind(keep)
    .fetch_all(&mut *connection)
    .await?;
    for key in stale {
        remove_fact(connection, project_id, asset_id, "cdn", &key).await?;
    }
    Ok(())
}

/// Removes one fact (history row and `fact_removed` event). `false` when there was no such fact.
pub async fn remove_fact(
    connection: &mut PgConnection,
    project_id: i64,
    asset_id: i64,
    kind: &str,
    key: &str,
) -> Result<bool, DbError> {
    let removed: i64 = sqlx::query_scalar(
        "WITH gone AS (
             DELETE FROM asset_facts WHERE project_id = $1 AND asset_id = $2 AND kind = $3 AND key = $4
             RETURNING asset_id, kind, key, value, source, last_seen
         ), history AS (
             INSERT INTO asset_fact_history (project_id, asset_id, kind, key, value, valid_from, source)
             SELECT $1, asset_id, kind, key, value, last_seen, source FROM gone
         ), events AS (
             INSERT INTO change_events (project_id, kind, asset_id, title, detail)
             SELECT $1, 'fact_removed', asset_id, kind || ' ' || key,
                    jsonb_build_object('fact_kind', kind, 'key', key)
             FROM gone
         )
         SELECT count(*) FROM gone",
    )
    .bind(project_id)
    .bind(asset_id)
    .bind(kind)
    .bind(key)
    .fetch_one(connection)
    .await?;
    Ok(removed > 0)
}

/// The cadence tiers a person may choose.
pub const CADENCE_TIERS: [&str; 4] = ["crown_jewel", "standard", "inactive", "off"];

/// Whether active testing is authorised for this asset of the project (`None` when it does not exist here).
pub async fn active_authorized(
    pool: &PgPool,
    project_id: i64,
    asset_id: i64,
) -> Result<Option<bool>, DbError> {
    Ok(
        sqlx::query_scalar(
            "SELECT active_authorized FROM assets WHERE project_id = $1 AND id = $2",
        )
        .bind(project_id)
        .bind(asset_id)
        .fetch_optional(pool)
        .await?,
    )
}

/// Authorises or revokes active testing of a `co_brand` asset or of an owned address or network. Anything else is left
/// alone and answers `false`: owned names are tested by definition, candidates and rejected assets never. Who may
/// authorise is the caller's to check (a project admin for addresses and networks).
pub async fn set_active_authorized(
    pool: &PgPool,
    project_id: i64,
    asset_id: i64,
    authorised: bool,
) -> Result<bool, DbError> {
    let result = sqlx::query(
        "UPDATE assets SET active_authorized = $3
         WHERE project_id = $1 AND id = $2
           AND zone_id IS NULL
           AND (scope_tier = 'co_brand' OR (kind IN ('ip', 'cidr') AND scope_tier = 'owned_host'))",
    )
    .bind(project_id)
    .bind(asset_id)
    .bind(authorised)
    .execute(pool)
    .await?;
    Ok(result.rows_affected() == 1)
}

/// Sets how often an asset is scanned. An unknown tier is `DbError::Invalid`; `false` when the asset is not in
/// this project. Changing the tier clears `next_scan_at` so the scheduler plans from the new interval.
pub async fn set_cadence_tier(
    pool: &PgPool,
    project_id: i64,
    asset_id: i64,
    tier: &str,
) -> Result<bool, DbError> {
    if !CADENCE_TIERS.contains(&tier) {
        return Err(DbError::Invalid);
    }
    let result = sqlx::query(
        "UPDATE assets SET cadence_tier = $3, next_scan_at = NULL WHERE project_id = $1 AND id = $2",
    )
    .bind(project_id)
    .bind(asset_id)
    .bind(tier)
    .execute(pool)
    .await?;
    Ok(result.rows_affected() == 1)
}

/// The run modes a root's own cadence scans may use; matches `scan_runs.mode`.
pub const SCHEDULED_MODES: [&str; 3] = ["asm", "full", "check"];

/// Sets the run mode an asset's own cadence scans use. An unknown mode is `DbError::Invalid`; `false` when the
/// asset is not in this project. Manual and event-triggered runs choose their own mode and are unaffected.
pub async fn set_scheduled_mode(
    pool: &PgPool,
    project_id: i64,
    asset_id: i64,
    mode: &str,
) -> Result<bool, DbError> {
    if !SCHEDULED_MODES.contains(&mode) {
        return Err(DbError::Invalid);
    }
    let result =
        sqlx::query("UPDATE assets SET scheduled_mode = $3 WHERE project_id = $1 AND id = $2")
            .bind(project_id)
            .bind(asset_id)
            .bind(mode)
            .execute(pool)
            .await?;
    Ok(result.rows_affected() == 1)
}

/// Sets how much an asset's own cadence scans look for; `false` when the asset is not in this project.
pub async fn set_scheduled_profile(
    pool: &PgPool,
    project_id: i64,
    asset_id: i64,
    profile: &ScanProfile,
) -> Result<bool, DbError> {
    let result = sqlx::query(
        "UPDATE assets SET scheduled_level = $3, scheduled_protocols = $4, scheduled_tags = $5,
                scheduled_severities = $6, scheduled_timeout_hours = $7
         WHERE project_id = $1 AND id = $2",
    )
    .bind(project_id)
    .bind(asset_id)
    .bind(profile.level.as_str())
    .bind(scans::protocol_names(profile))
    .bind(profile.tags.iter().cloned().collect::<Vec<_>>())
    .bind(profile.severities.iter().cloned().collect::<Vec<_>>())
    .bind(profile.timeout_hours.map(i16::from))
    .execute(pool)
    .await?;
    Ok(result.rows_affected() == 1)
}

pub async fn scheduled_profile(
    pool: &PgPool,
    project_id: i64,
    asset_id: i64,
) -> Result<ScanProfile, DbError> {
    let row: scans::ProfileRow = sqlx::query_as(
        "SELECT scheduled_level AS level, scheduled_protocols AS protocols, scheduled_tags AS tags,
                scheduled_severities AS severities, scheduled_timeout_hours AS timeout_hours
         FROM assets WHERE project_id = $1 AND id = $2",
    )
    .bind(project_id)
    .bind(asset_id)
    .fetch_optional(pool)
    .await?
    .ok_or(DbError::Invalid)?;
    row.profile()
}

/// What a bulk review does with candidates.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BulkDecision {
    /// Known and monitored (`co_brand`), never actively tested until someone authorises it.
    AcceptCoBrand,
    /// The person confirmed ownership: `owned_host`, which is actively scannable.
    AcceptOwned,
    Reject,
}

/// Decides the listed candidates of this project in one statement and returns the ids that were actually decided
/// (an id that is not a candidate here is skipped, so a repeated or forged id changes nothing).
pub async fn decide_candidates(
    pool: &PgPool,
    project_id: i64,
    asset_ids: &[i64],
    decision: BulkDecision,
    reason: &str,
) -> Result<Vec<i64>, DbError> {
    let (tier, authorised) = match decision {
        BulkDecision::AcceptCoBrand => ("co_brand", false),
        BulkDecision::AcceptOwned => ("owned_host", true),
        BulkDecision::Reject => ("rejected", false),
    };
    Ok(sqlx::query_scalar(
        "UPDATE assets SET scope_tier = $3, active_authorized = $4 AND kind NOT IN ('ip', 'cidr'),
                decision_reason = $5
         WHERE project_id = $1 AND id = ANY($2) AND scope_tier = 'candidate'
         RETURNING id",
    )
    .bind(project_id)
    .bind(asset_ids)
    .bind(tier)
    .bind(authorised)
    .bind(reason)
    .fetch_all(pool)
    .await?)
}
