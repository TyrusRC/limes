//! Read models of the Targets pages: the root domains and networks of a project, and what lies under each. "Under"
//! is the SQL function `target_members`, or `target_assets` for a single target; the `target` filter of the asset and
//! finding lists uses the latter.

use std::collections::HashMap;

use sqlx::PgPool;

use crate::{DbError, findings::waiver_lateral};

/// A root domain, network or declared address, with its newest run.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct Target {
    pub id: i64,
    pub kind: String,
    pub value: String,
    pub state: String,
    pub cadence_tier: String,
    pub next_scan_at: Option<String>,
    /// The scheduler starts scans of it: an active owned root domain, or an approved address or network, of a project
    /// that is not archived, with a cadence.
    pub is_scheduled: bool,
    /// Whether a scan of it can be started at all: an owned root domain, or an approved address or network of at most
    /// a /24 or /120.
    pub is_scannable: bool,
    /// When the newest run that ended with a result finished.
    pub last_scan_at: Option<String>,
    pub run_id: Option<i64>,
    pub run_status: Option<String>,
}

/// `$1` is the project.
const TARGETS: &str = "
    SELECT t.id, t.kind, t.value, t.state, t.cadence_tier, t.next_scan_at::text AS next_scan_at,
           (t.kind = 'root_domain' AND t.scope_tier = 'owned_root'
                   OR t.kind IN ('ip', 'cidr') AND t.scope_tier = 'owned_host' AND t.active_authorized)
               AND t.state = 'active' AND t.cadence_tier <> 'off'
               AND NOT EXISTS (SELECT 1 FROM projects p WHERE p.id = t.project_id AND p.archived_at IS NOT NULL)
               AS is_scheduled,
           t.kind = 'root_domain' AND t.scope_tier = 'owned_root'
               OR t.kind IN ('ip', 'cidr') AND t.scope_tier = 'owned_host' AND t.active_authorized
                  AND t.state <> 'retired'
                  AND CASE WHEN t.kind IN ('ip', 'cidr')
                      THEN masklen(t.value::inet) >= CASE family(t.value::inet) WHEN 4 THEN 24 ELSE 120 END
                      ELSE false END
               AS is_scannable,
           (SELECT r.finished_at::text FROM scan_runs r
            WHERE r.project_id = t.project_id AND r.root_asset_id = t.id AND r.status IN ('succeeded', 'partial')
            ORDER BY r.id DESC LIMIT 1) AS last_scan_at,
           newest.id AS run_id, newest.status AS run_status
    FROM assets t
    LEFT JOIN LATERAL (
        SELECT r.id, r.status FROM scan_runs r
        WHERE r.project_id = t.project_id AND r.root_asset_id = t.id
        ORDER BY r.id DESC LIMIT 1
    ) newest ON true
    WHERE t.project_id = $1 AND t.kind IN ('root_domain', 'ip', 'cidr') AND NOT t.derived_from_network AND t.scope_tier NOT IN ('candidate', 'rejected')";

/// One page of targets by name. `after_id` is the last target of the page before, or 0 for the first page. With a
/// subsidiary, only the roots that belong to it.
pub async fn list(
    pool: &PgPool,
    project_id: i64,
    subsidiary_id: Option<i64>,
    after_id: i64,
    limit: i64,
) -> Result<Vec<Target>, DbError> {
    let sql = format!(
        "{TARGETS} AND ($2 = 0 OR (t.value, t.id) >
             (SELECT a.value, a.id FROM assets a WHERE a.project_id = $1 AND a.id = $2))
           AND ($4::bigint IS NULL OR t.id IN
                (SELECT m.asset_id FROM subsidiary_members($1) m WHERE m.subsidiary_id = $4))
         ORDER BY t.value, t.id LIMIT $3"
    );
    Ok(sqlx::query_as(sqlx::AssertSqlSafe(sql))
        .bind(project_id)
        .bind(after_id)
        .bind(limit)
        .bind(subsidiary_id)
        .fetch_all(pool)
        .await?)
}

/// The target with this id; `None` for any other asset, also one of another project.
pub async fn find(pool: &PgPool, project_id: i64, id: i64) -> Result<Option<Target>, DbError> {
    let sql = format!("{TARGETS} AND t.id = $2");
    Ok(sqlx::query_as(sqlx::AssertSqlSafe(sql))
        .bind(project_id)
        .bind(id)
        .fetch_optional(pool)
        .await?)
}

/// The (target, asset) pairs behind the counts of these targets, as SQL reading `$1` (the project) and `$2` (`ids`).
/// A single target uses `target_assets`, which does not expand every name of the project.
pub(crate) fn members_of(ids: &[i64]) -> &'static str {
    if ids.len() == 1 {
        "(SELECT ($2::bigint[])[1] AS target_id, asset_id FROM target_assets($1, ($2::bigint[])[1]))"
    } else {
        "target_members($1)"
    }
}

/// What lies under one target.
#[derive(Debug, Clone, Copy, Default)]
pub struct Totals {
    pub assets: i64,
    /// Open findings by severity (index 0 is info), waived ones left out.
    pub severities: [i64; 5],
}

/// The totals of these targets, each counted in one pass over the project.
pub async fn totals(
    pool: &PgPool,
    project_id: i64,
    ids: &[i64],
) -> Result<HashMap<i64, Totals>, DbError> {
    let members = members_of(ids);
    let sql = format!(
        "SELECT target_id, count(*) FROM {members} m WHERE target_id = ANY($2) GROUP BY target_id"
    );
    let assets: Vec<(i64, i64)> = sqlx::query_as(sqlx::AssertSqlSafe(sql))
        .bind(project_id)
        .bind(ids)
        .fetch_all(pool)
        .await?;
    let sql = format!(
        "SELECT m.target_id, f.severity, count(*)
         FROM {members} m
         JOIN findings f ON f.project_id = $1 AND f.asset_id = m.asset_id AND f.status IN ('open', 'regressed')
         {lateral}
         WHERE m.target_id = ANY($2) AND active_waiver.kind IS NULL
         GROUP BY m.target_id, f.severity",
        lateral = waiver_lateral("now()")
    );
    let findings: Vec<(i64, i16, i64)> = sqlx::query_as(sqlx::AssertSqlSafe(sql))
        .bind(project_id)
        .bind(ids)
        .fetch_all(pool)
        .await?;
    let mut totals: HashMap<i64, Totals> = HashMap::new();
    for (id, count) in assets {
        totals.entry(id).or_default().assets = count;
    }
    for (id, severity, count) in findings {
        let slot = usize::try_from(severity)
            .ok()
            .and_then(|index| totals.entry(id).or_default().severities.get_mut(index));
        if let Some(slot) = slot {
            *slot = count;
        }
    }
    Ok(totals)
}

/// An issue with open findings under a target.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct TargetIssue {
    pub definition_id: String,
    pub title: String,
    pub worst_severity: i16,
    /// One of its findings has a CVE that is known to be exploited.
    pub is_exploited: bool,
    pub asset_count: i64,
}

/// The issues to fix first under a target: the most severe, then the actively exploited, then the most widespread.
pub async fn fix_first(
    pool: &PgPool,
    project_id: i64,
    id: i64,
    limit: i64,
) -> Result<Vec<TargetIssue>, DbError> {
    let sql = format!(
        "SELECT f.definition_id, d.title, max(f.severity) AS worst_severity,
                bool_or(EXISTS (SELECT 1 FROM finding_cves c JOIN cve_intel i ON i.cve = c.cve
                                WHERE c.project_id = f.project_id AND c.finding_id = f.id AND i.kev)) AS is_exploited,
                count(DISTINCT f.asset_id) AS asset_count
         FROM target_assets($1, $2) m
         JOIN findings f ON f.project_id = $1 AND f.asset_id = m.asset_id AND f.status IN ('open', 'regressed')
         JOIN finding_definitions d ON d.id = f.definition_id
         {lateral}
         WHERE active_waiver.kind IS NULL
         GROUP BY f.definition_id, d.title
         ORDER BY worst_severity DESC, is_exploited DESC, asset_count DESC, f.definition_id
         LIMIT $3",
        lateral = waiver_lateral("now()")
    );
    Ok(sqlx::query_as(sqlx::AssertSqlSafe(sql))
        .bind(project_id)
        .bind(id)
        .bind(limit)
        .fetch_all(pool)
        .await?)
}

/// Host names below a root domain that still wait for review. They are not counted under the target.
pub async fn candidates_below(pool: &PgPool, project_id: i64, id: i64) -> Result<i64, DbError> {
    Ok(sqlx::query_scalar(
        "SELECT count(*) FROM assets t
         JOIN assets a ON a.project_id = t.project_id AND a.kind = 'hostname' AND a.scope_tier = 'candidate'
                      AND right(a.value, length(t.value) + 1) = '.' || t.value
         WHERE t.project_id = $1 AND t.id = $2 AND t.kind = 'root_domain'",
    )
    .bind(project_id)
    .bind(id)
    .fetch_one(pool)
    .await?)
}
