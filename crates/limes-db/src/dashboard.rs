//! The read-only aggregates behind the project overview. Everything counts the inventory the project answers for:
//! candidates and rejected assets are left out, and so are waived findings.

use std::collections::HashSet;

use sqlx::PgPool;

use crate::{DbError, findings::waiver_lateral, sla};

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

/// Open findings past their SLA due date (first seen plus the project's days-to-fix for the severity, or the
/// built-in default). A waived finding is never counted: its clock is paused while the waiver holds.
pub async fn overdue_findings(pool: &PgPool, project_id: i64) -> Result<i64, DbError> {
    let sql = format!(
        "SELECT count(*) FROM findings f
         LEFT JOIN sla_policies sp ON sp.project_id = f.project_id AND sp.severity = f.severity
         {lateral}
         WHERE f.project_id = $1 AND f.status IN ('open', 'regressed') AND active_waiver.kind IS NULL
           AND f.first_seen + make_interval(days => COALESCE(sp.days, {default_days})) < now()",
        lateral = waiver_lateral("now()"),
        default_days = sla::default_days_case("f.severity"),
    );
    Ok(sqlx::query_scalar(sqlx::AssertSqlSafe(sql))
        .bind(project_id)
        .fetch_one(pool)
        .await?)
}

/// How long it took to fix a finding, over the last `window_days` of fixes (`None` fields mean none in that
/// window). The last fix cycle only: `first_seen` resets when a finding is reopened.
#[derive(Debug, Clone, Copy, Default, sqlx::FromRow)]
pub struct TimeToFix {
    pub median_days: Option<f64>,
    pub average_days: Option<f64>,
    pub sample_size: i64,
}

pub async fn time_to_fix(
    pool: &PgPool,
    project_id: i64,
    window_days: i32,
) -> Result<TimeToFix, DbError> {
    Ok(sqlx::query_as(
        "SELECT percentile_cont(0.5) WITHIN GROUP (ORDER BY extract(epoch FROM fixed_at - first_seen) / 86400)
                AS median_days,
                avg(extract(epoch FROM fixed_at - first_seen) / 86400)::float8 AS average_days,
                count(*) AS sample_size
         FROM findings
         WHERE project_id = $1 AND status = 'fixed' AND fixed_at IS NOT NULL
           AND fixed_at > now() - make_interval(days => $2)",
    )
    .bind(project_id)
    .bind(window_days)
    .fetch_one(pool)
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

/// The issues (definition ids) behind the findings [`known_exploited`] counts.
pub async fn exploited_definitions(
    pool: &PgPool,
    project_id: i64,
) -> Result<HashSet<String>, DbError> {
    let sql = format!(
        "SELECT DISTINCT f.definition_id FROM findings f {lateral}
         WHERE f.project_id = $1 AND f.status IN ('open', 'regressed') AND active_waiver.kind IS NULL
           AND EXISTS (SELECT 1 FROM finding_cves c JOIN cve_intel i ON i.cve = c.cve
                       WHERE c.project_id = f.project_id AND c.finding_id = f.id AND i.kev)",
        lateral = waiver_lateral("now()")
    );
    let ids: Vec<String> = sqlx::query_scalar(sqlx::AssertSqlSafe(sql))
        .bind(project_id)
        .fetch_all(pool)
        .await?;
    Ok(ids.into_iter().collect())
}

/// Work waiting on a person.
#[derive(Debug, Clone, Copy, Default, sqlx::FromRow)]
pub struct Waiting {
    pub candidates: i64,
    pub overdue_requests: i64,
}

pub async fn waiting(pool: &PgPool, project_id: i64) -> Result<Waiting, DbError> {
    Ok(sqlx::query_as(
        "SELECT
            (SELECT count(*) FROM assets WHERE project_id = $1 AND scope_tier = 'candidate'
                AND state = 'active') AS candidates,
            (SELECT count(*) FROM remediation_requests WHERE project_id = $1
                AND status IN ('open', 'in_progress') AND due_date < current_date) AS overdue_requests",
    )
    .bind(project_id)
    .fetch_one(pool)
    .await?)
}

/// Days without a finished scan after which a scheduled target counts as stale.
const STALE_SCAN_DAYS: i32 = 30;

/// A scan target (what the scheduler would scan: an owned root, or a testable host outside the roots) that needs a
/// look.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct TargetProblem {
    pub asset_id: i64,
    pub value: String,
    /// Scheduled scans are switched off for it.
    pub is_unscheduled: bool,
    /// Scheduled, but no scan of it finished with a result in the last [`STALE_SCAN_DAYS`] days, and it is not new.
    /// The rarely scanned `inactive` tier is left out.
    pub is_stale: bool,
    /// The id of its newest finished run, when that run failed.
    pub failed_run_id: Option<i64>,
}

/// The targets with at least one problem, by name; only `asset_id` when given.
pub async fn target_problems(
    pool: &PgPool,
    project_id: i64,
    asset_id: Option<i64>,
) -> Result<Vec<TargetProblem>, DbError> {
    Ok(sqlx::query_as(
        "SELECT * FROM (
             SELECT a.id AS asset_id, a.value, a.cadence_tier = 'off' AS is_unscheduled,
                    a.cadence_tier IN ('crown_jewel', 'standard')
                        AND a.first_seen < now() - make_interval(days => $2)
                        AND NOT EXISTS (SELECT 1 FROM scan_runs r
                            WHERE r.project_id = a.project_id AND r.root_asset_id = a.id
                              AND r.status IN ('succeeded', 'partial')
                              AND r.finished_at > now() - make_interval(days => $2)) AS is_stale,
                    (SELECT CASE WHEN r.status = 'failed' THEN r.id END FROM scan_runs r
                     WHERE r.project_id = a.project_id AND r.root_asset_id = a.id
                       AND r.status IN ('succeeded', 'partial', 'failed')
                     ORDER BY r.id DESC LIMIT 1) AS failed_run_id
             FROM assets a
             WHERE a.project_id = $1 AND ($3::bigint IS NULL OR a.id = $3) AND a.state = 'active'
               AND ((a.kind = 'root_domain' AND a.scope_tier = 'owned_root')
                    OR (a.kind = 'hostname'
                        AND (a.scope_tier = 'owned_host' OR (a.scope_tier = 'co_brand' AND a.active_authorized))
                        AND NOT is_under_owned_root(a.project_id, a.value)))
         ) target
         WHERE is_unscheduled OR is_stale OR failed_run_id IS NOT NULL
         ORDER BY value",
    )
    .bind(project_id)
    .bind(STALE_SCAN_DAYS)
    .bind(asset_id)
    .fetch_all(pool)
    .await?)
}

/// The inventory and the open findings as they stood at the end of one week.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct WeekTotal {
    /// The Monday the week starts on, `YYYY-MM-DD`.
    pub week: String,
    pub assets: i64,
    pub findings: i64,
}

/// The last `weeks` weeks, oldest first, starting no earlier than the project's first asset. Worked out from the
/// first-seen and fixed dates of what is there now: retired, rejected, candidate and waived items are left out of
/// every week, and a finding that came back counts from when it came back.
pub async fn weekly_totals(
    pool: &PgPool,
    project_id: i64,
    weeks: i32,
) -> Result<Vec<WeekTotal>, DbError> {
    let sql = format!(
        "WITH counted AS (
             SELECT id, first_seen FROM assets
             WHERE project_id = $1 AND scope_tier NOT IN ('candidate', 'rejected') AND state <> 'retired'
         ), found AS (
             SELECT f.first_seen, f.status, f.fixed_at FROM findings f
             JOIN counted a ON a.id = f.asset_id
             {lateral}
             WHERE f.project_id = $1 AND f.status IN ('open', 'regressed', 'fixed') AND active_waiver.kind IS NULL
         ), week AS (
             SELECT generate_series(
                        greatest(date_trunc('week', now()) - make_interval(weeks => $2 - 1),
                                 date_trunc('week', min(first_seen))),
                        date_trunc('week', now()), interval '1 week') AS start
             FROM counted HAVING count(*) > 0
         )
         SELECT to_char(start, 'YYYY-MM-DD') AS week,
                (SELECT count(*) FROM counted c WHERE c.first_seen < start + interval '1 week') AS assets,
                (SELECT count(*) FROM found f WHERE f.first_seen < start + interval '1 week'
                    AND (f.status <> 'fixed' OR f.fixed_at >= start + interval '1 week')) AS findings
         FROM week ORDER BY start",
        lateral = waiver_lateral("now()")
    );
    Ok(sqlx::query_as(sqlx::AssertSqlSafe(sql))
        .bind(project_id)
        .bind(weeks)
        .fetch_all(pool)
        .await?)
}

/// What moved in the last seven days.
#[derive(Debug, Clone, Copy, Default, sqlx::FromRow)]
pub struct WeekChanges {
    pub new_assets: i64,
    pub new_findings: i64,
    /// Findings that came back and are still open; one that was fixed again is not counted.
    pub regressed: i64,
    pub fixed: i64,
    pub dns_changes: i64,
    /// The first scan is less than a week old, so most of these numbers are its first inventory and not a trend.
    pub is_first_week: bool,
}

pub async fn week_changes(pool: &PgPool, project_id: i64) -> Result<WeekChanges, DbError> {
    let sql = format!(
        "SELECT
            count(*) FILTER (WHERE kind = 'asset_discovered') AS new_assets,
            count(*) FILTER (WHERE kind = 'finding.new') AS new_findings,
            (SELECT count(*) FROM findings f {lateral} WHERE f.project_id = $1
                AND f.status = 'regressed' AND active_waiver.kind IS NULL
                AND EXISTS (SELECT 1 FROM change_events e
                            WHERE e.project_id = f.project_id AND e.finding_id = f.id AND e.kind = 'finding.regressed'
                              AND e.created_at > now() - interval '7 days')) AS regressed,
            (SELECT count(*) FROM findings WHERE project_id = $1
                AND fixed_at > now() - interval '7 days') AS fixed,
            count(*) FILTER (WHERE kind = 'dns_changed') AS dns_changes,
            COALESCE((SELECT min(created_at) > now() - interval '7 days' FROM scan_runs
                      WHERE project_id = $1), false) AS is_first_week
         FROM change_events WHERE project_id = $1 AND created_at > now() - interval '7 days'",
        lateral = waiver_lateral("now()")
    );
    Ok(sqlx::query_as(sqlx::AssertSqlSafe(sql))
        .bind(project_id)
        .fetch_one(pool)
        .await?)
}

/// Whether the project has any asset. Score rows appear only after a scoring run, so they cannot tell this.
pub async fn has_assets(pool: &PgPool, project_id: i64) -> Result<bool, DbError> {
    Ok(
        sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM assets WHERE project_id = $1)")
            .bind(project_id)
            .fetch_one(pool)
            .await?,
    )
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

/// How one asset stands, for the asset list.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct AssetRisk {
    pub asset_id: i64,
    /// `None` means the asset is not assessed.
    pub score: Option<i16>,
    pub grade: Option<String>,
    pub open_findings: i64,
    /// `None` without an open finding.
    pub worst_severity: Option<i16>,
}

/// The stored score and the open findings of these assets of the project.
pub async fn asset_risks(
    pool: &PgPool,
    project_id: i64,
    asset_ids: &[i64],
) -> Result<Vec<AssetRisk>, DbError> {
    let sql = format!(
        "SELECT a.id AS asset_id, s.score, s.grade, count(open.severity) AS open_findings,
                max(open.severity) AS worst_severity
         FROM assets a
         LEFT JOIN asset_scores s ON s.asset_id = a.id
         LEFT JOIN LATERAL (
             SELECT f.severity FROM findings f {lateral}
             WHERE f.project_id = a.project_id AND f.asset_id = a.id AND f.status IN ('open', 'regressed')
               AND active_waiver.kind IS NULL
         ) open ON true
         WHERE a.project_id = $1 AND a.id = ANY($2)
         GROUP BY a.id, s.score, s.grade",
        lateral = waiver_lateral("now()")
    );
    Ok(sqlx::query_as(sqlx::AssertSqlSafe(sql))
        .bind(project_id)
        .bind(asset_ids)
        .fetch_all(pool)
        .await?)
}

/// How one project stands, for the list of projects.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct ProjectSummary {
    pub project_id: i64,
    pub score: Option<i16>,
    pub grade: Option<String>,
    /// Open findings of high or critical severity.
    pub urgent_findings: i64,
    pub assets: i64,
    /// When the newest scan with a result ended.
    pub last_scan: Option<String>,
}

/// One row per project of `project_ids`. The caller has already checked that the user may see them.
pub async fn project_summaries(
    pool: &PgPool,
    project_ids: &[i64],
) -> Result<Vec<ProjectSummary>, DbError> {
    let sql = format!(
        "SELECT p.id AS project_id, latest.score, latest.grade,
                (SELECT count(*) FROM findings f {lateral}
                 WHERE f.project_id = p.id AND f.status IN ('open', 'regressed') AND f.severity >= 3
                   AND active_waiver.kind IS NULL) AS urgent_findings,
                (SELECT count(*) FROM assets a WHERE a.project_id = p.id
                    AND a.scope_tier NOT IN ('candidate', 'rejected')) AS assets,
                (SELECT max(r.finished_at)::text FROM scan_runs r
                 WHERE r.project_id = p.id AND r.status IN ('succeeded', 'partial')) AS last_scan
         FROM projects p
         LEFT JOIN LATERAL (
             SELECT score, grade FROM score_snapshots WHERE project_id = p.id ORDER BY date DESC LIMIT 1
         ) latest ON true
         WHERE p.id = ANY($1)",
        lateral = waiver_lateral("now()")
    );
    Ok(sqlx::query_as(sqlx::AssertSqlSafe(sql))
        .bind(project_ids)
        .fetch_all(pool)
        .await?)
}
