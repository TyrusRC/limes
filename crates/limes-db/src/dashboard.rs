//! The read-only aggregates behind the project overview. Everything counts the inventory the project answers for:
//! candidates and rejected assets are left out, and so are waived findings.

use sqlx::PgPool;

use crate::{DbError, findings::waiver_lateral};

/// A host with open findings, for the "riskiest hosts" list.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct RiskyHost {
    pub asset_id: i64,
    pub value: String,
    /// `None` means the host has findings but not enough coverage for a score.
    pub score: Option<i16>,
    pub worst_severity: i16,
    pub open_findings: i64,
}

/// Hosts by worst open severity, then lowest score. Hosts without a score are kept: their findings are real.
pub async fn riskiest_hosts(
    pool: &PgPool,
    project_id: i64,
    limit: i64,
) -> Result<Vec<RiskyHost>, DbError> {
    let sql = format!(
        "SELECT a.id AS asset_id, a.value, s.score, max(f.severity) AS worst_severity, count(*) AS open_findings
         FROM findings f
         JOIN assets a ON a.project_id = f.project_id AND a.id = f.asset_id
         LEFT JOIN asset_scores s ON s.asset_id = a.id
         {lateral}
         WHERE f.project_id = $1 AND f.status IN ('open', 'regressed') AND active_waiver.kind IS NULL
         GROUP BY a.id, a.value, s.score
         ORDER BY max(f.severity) DESC, s.score ASC NULLS LAST, count(*) DESC, a.id
         LIMIT $2",
        lateral = waiver_lateral("now()")
    );
    Ok(sqlx::query_as(sqlx::AssertSqlSafe(sql))
        .bind(project_id)
        .bind(limit)
        .fetch_all(pool)
        .await?)
}

/// Open findings whose CVE is in the known-exploited catalogue.
pub async fn known_exploited(pool: &PgPool, project_id: i64) -> Result<i64, DbError> {
    let sql = format!(
        "SELECT count(*) FROM findings f {lateral}
         WHERE f.project_id = $1 AND f.status IN ('open', 'regressed') AND active_waiver.kind IS NULL
           AND EXISTS (SELECT 1 FROM finding_cves c JOIN cve_intel i ON i.cve = c.cve
                       WHERE c.project_id = f.project_id AND c.finding_id = f.id AND i.kev)",
        lateral = waiver_lateral("now()")
    );
    Ok(sqlx::query_scalar(sqlx::AssertSqlSafe(sql))
        .bind(project_id)
        .fetch_one(pool)
        .await?)
}

/// Work waiting on a person.
#[derive(Debug, Clone, Copy, Default, sqlx::FromRow)]
pub struct Waiting {
    pub candidates: i64,
    pub failed_runs: i64,
    pub overdue_requests: i64,
}

pub async fn waiting(pool: &PgPool, project_id: i64) -> Result<Waiting, DbError> {
    Ok(sqlx::query_as(
        "SELECT
            (SELECT count(*) FROM assets WHERE project_id = $1 AND scope_tier = 'candidate'
                AND state = 'active') AS candidates,
            (SELECT count(*) FROM scan_runs WHERE project_id = $1 AND status = 'failed'
                AND created_at > now() - interval '7 days') AS failed_runs,
            (SELECT count(*) FROM remediation_requests WHERE project_id = $1
                AND status IN ('open', 'in_progress') AND due_date < current_date) AS overdue_requests",
    )
    .bind(project_id)
    .fetch_one(pool)
    .await?)
}

/// What moved in the last seven days.
#[derive(Debug, Clone, Copy, Default, sqlx::FromRow)]
pub struct WeekChanges {
    pub new_assets: i64,
    pub new_findings: i64,
    pub regressed: i64,
    pub fixed: i64,
    pub dns_changes: i64,
}

pub async fn week_changes(pool: &PgPool, project_id: i64) -> Result<WeekChanges, DbError> {
    Ok(sqlx::query_as(
        "SELECT
            count(*) FILTER (WHERE kind = 'asset_discovered') AS new_assets,
            count(*) FILTER (WHERE kind = 'finding.new') AS new_findings,
            count(*) FILTER (WHERE kind = 'finding.regressed') AS regressed,
            (SELECT count(*) FROM findings WHERE project_id = $1
                AND fixed_at > now() - interval '7 days') AS fixed,
            count(*) FILTER (WHERE kind = 'dns_changed') AS dns_changes
         FROM change_events WHERE project_id = $1 AND created_at > now() - interval '7 days'",
    )
    .bind(project_id)
    .fetch_one(pool)
    .await?)
}

/// The number of hosts with each port open, most common first. The key is like `tcp:443`.
pub async fn open_ports(
    pool: &PgPool,
    project_id: i64,
    limit: i64,
) -> Result<Vec<(String, i64)>, DbError> {
    Ok(sqlx::query_as(
        "SELECT f.key, count(DISTINCT f.asset_id) AS hosts
         FROM asset_facts f
         JOIN assets a ON a.project_id = f.project_id AND a.id = f.asset_id
         WHERE f.project_id = $1 AND f.kind = 'ports' AND a.scope_tier NOT IN ('candidate', 'rejected')
           AND a.state <> 'retired'
         GROUP BY f.key ORDER BY hosts DESC, f.key LIMIT $2",
    )
    .bind(project_id)
    .bind(limit)
    .fetch_all(pool)
    .await?)
}

/// Certificates seen on probed services, by the time left. One per asset and port.
#[derive(Debug, Clone, Copy, Default, sqlx::FromRow)]
pub struct CertificateExpiry {
    pub expired: i64,
    pub within_30_days: i64,
    pub within_90_days: i64,
    pub later: i64,
}

pub async fn certificate_expiry(
    pool: &PgPool,
    project_id: i64,
) -> Result<CertificateExpiry, DbError> {
    Ok(sqlx::query_as(
        r"WITH certificates AS (
            SELECT CASE WHEN f.value ->> 'not_after' ~ '^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?Z$'
                             AND pg_input_is_valid(f.value ->> 'not_after', 'timestamptz')
                        THEN (f.value ->> 'not_after')::timestamptz END AS ends
            FROM asset_facts f
            JOIN assets a ON a.project_id = f.project_id AND a.id = f.asset_id
            WHERE f.project_id = $1 AND f.kind = 'tls' AND a.scope_tier NOT IN ('candidate', 'rejected')
              AND a.state <> 'retired'
        )
        SELECT
            count(*) FILTER (WHERE ends <= now()) AS expired,
            count(*) FILTER (WHERE ends > now() AND ends <= now() + interval '30 days') AS within_30_days,
            count(*) FILTER (WHERE ends > now() + interval '30 days'
                             AND ends <= now() + interval '90 days') AS within_90_days,
            count(*) FILTER (WHERE ends > now() + interval '90 days') AS later
        FROM certificates",
    )
    .bind(project_id)
    .fetch_one(pool)
    .await?)
}

/// How many assets each category was checked on (`assessed` only), and how many assets have a score row.
pub async fn assessed_per_category(
    pool: &PgPool,
    project_id: i64,
) -> Result<(Vec<(String, i64)>, i64, i64), DbError> {
    let categories = sqlx::query_as(
        "SELECT category, count(*) FROM asset_category_coverage
         WHERE project_id = $1 AND status = 'assessed' GROUP BY category",
    )
    .bind(project_id)
    .fetch_all(pool)
    .await?;
    let (scored, total): (i64, i64) =
        sqlx::query_as("SELECT count(score), count(*) FROM asset_scores WHERE project_id = $1")
            .bind(project_id)
            .fetch_one(pool)
            .await?;
    Ok((categories, scored, total))
}
