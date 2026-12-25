//! Reports: a stored snapshot of a project's posture (summary, top issues, asset counts, findings, waivers),
//! generated once per (project, period), plus the CSV exports. Snapshots carry titles and counts only, never
//! finding evidence.

use crate::DbError;
use crate::findings::{self, FindingFilter};
use crate::{
    assets::{self, AssetFilter},
    audit::{self, AuditFilter, AuditScope},
    manual_findings, overview,
};
use rust_xlsxwriter::Workbook;
use serde::{Deserialize, Serialize};
use sqlx::{PgConnection, PgPool, types::Json};
use std::collections::{BTreeMap, BTreeSet};

const REPORT_FINDINGS_SHOWN: i64 = 200;
const EXPORT_PAGE: i64 = 200;
pub(crate) const MAX_EXPORT_ROWS: usize = 20_000;
const MAX_CELL_CHARS: usize = 32_767;
const SEVERITY_NAMES: [&str; 5] = ["info", "low", "medium", "high", "critical"];
pub const REPORT_JOB_KIND: &str = "report.generate";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CategoryLine {
    pub category: String,
    pub score: Option<u16>,
    pub open_issues: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct IssueLine {
    pub title: String,
    pub category: String,
    pub worst_severity: String,
    pub finding_count: i64,
    pub asset_count: i64,
    /// Recorded by a person; absent in reports stored before this was kept.
    #[serde(default)]
    pub manual: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AssetCount {
    pub kind: String,
    pub state: String,
    pub count: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FindingLine {
    pub severity: String,
    pub title: String,
    pub asset: String,
    pub status: String,
    pub first_seen: String,
    /// Recorded by a person; absent in reports stored before manual findings existed.
    #[serde(default)]
    pub manual: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct WaiverLine {
    pub kind: String,
    pub scope: String,
    pub definition: String,
    pub expires_at: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Snapshot {
    pub project_name: String,
    pub period_key: String,
    pub score: Option<u16>,
    pub grade: Option<String>,
    pub coverage_percent: u16,
    pub open_issues: u32,
    /// Open manual findings of the whole project, which `open_issues` (from the score) leaves out.
    #[serde(default)]
    pub manual_open: i64,
    pub categories: Vec<CategoryLine>,
    pub top_issues: Vec<IssueLine>,
    pub assets: Vec<AssetCount>,
    /// Open findings per severity, index 0 = info to 4 = critical.
    pub severity_counts: [i64; 5],
    pub findings: Vec<FindingLine>,
    pub findings_total: i64,
    pub waivers: Vec<WaiverLine>,
}

/// What a report is limited to. The default is the whole project, which is all the schedules make. Stored on the
/// report record as `params`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ReportOptions {
    /// The asset the report is about, with every asset under it; `target` keeps its name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub asset_id: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
    /// Lowest severity listed, 0 (info) to 4 (critical).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_severity: Option<i16>,
    /// First and last day (`YYYY-MM-DD`, UTC, both included) on which a listed finding was first seen.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub from: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub to: Option<String>,
}

impl ReportOptions {
    pub fn is_whole_project(&self) -> bool {
        *self == Self::default()
    }

    /// The options in words; empty for the whole project.
    pub fn describe(&self) -> String {
        let mut parts = Vec::new();
        if let Some(target) = &self.target {
            parts.push(format!("target {target}"));
        }
        if let Some(severity) = self.min_severity {
            parts.push(format!("{} and above", severity_name(severity)));
        }
        match (&self.from, &self.to) {
            (Some(from), Some(to)) => parts.push(format!("first seen {from} to {to}")),
            (Some(from), None) => parts.push(format!("first seen from {from}")),
            (None, Some(to)) => parts.push(format!("first seen up to {to}")),
            (None, None) => {}
        }
        parts.join(", ")
    }
}

/// An asset of `$1` that is `$2` or lies under it.
const UNDER_TARGET: &str = "WITH RECURSIVE under (id) AS (
         SELECT a.id FROM assets a
         JOIN assets t ON t.project_id = $1 AND t.id = $2
         WHERE a.project_id = $1 AND (a.id = t.id OR right(a.value, length(t.value) + 1) = '.' || t.value)
         UNION
         SELECT a.id FROM assets a JOIN under u ON a.parent_id = u.id WHERE a.project_id = $1)";

/// The open findings a limited report lists, most severe first.
async fn limited_findings(
    pool: &PgPool,
    project_id: i64,
    options: &ReportOptions,
) -> Result<Vec<LimitedFinding>, DbError> {
    let sql = format!(
        "{UNDER_TARGET}
         SELECT f.severity, f.asset_id, a.value AS asset, f.definition_id, d.title, d.category, d.source, f.status,
                f.first_seen::text AS first_seen
         FROM findings f
         JOIN assets a ON a.project_id = f.project_id AND a.id = f.asset_id
         JOIN finding_definitions d ON d.id = f.definition_id
         {lateral}
         WHERE f.project_id = $1 AND f.status IN ('open', 'regressed') AND active_waiver.kind IS NULL
           AND ($2::bigint IS NULL OR f.asset_id IN (SELECT id FROM under))
           AND ($3::smallint IS NULL OR f.severity >= $3)
           AND ($4::date IS NULL OR f.first_seen >= $4::date::timestamp AT TIME ZONE 'UTC')
           AND ($5::date IS NULL OR f.first_seen < ($5::date + 1)::timestamp AT TIME ZONE 'UTC')
         ORDER BY f.severity DESC, f.id LIMIT $6",
        lateral = findings::waiver_lateral("now()")
    );
    Ok(sqlx::query_as(sqlx::AssertSqlSafe(sql))
        .bind(project_id)
        .bind(options.asset_id)
        .bind(options.min_severity)
        .bind(options.from.as_deref())
        .bind(options.to.as_deref())
        .bind(MAX_EXPORT_ROWS as i64)
        .fetch_all(pool)
        .await?)
}

#[derive(sqlx::FromRow)]
struct LimitedFinding {
    severity: i16,
    asset_id: i64,
    asset: String,
    definition_id: String,
    title: String,
    category: String,
    source: String,
    status: String,
    first_seen: String,
}

/// One definition of a limited report: title, category, worst severity, findings, their assets, and whether a
/// person recorded it.
type Group<'a> = (&'a str, &'a str, i16, i64, BTreeSet<i64>, bool);

/// Replaces the finding parts of a whole-project snapshot with those the options select. The score, the categories
/// and the waivers stay those of the whole project.
fn limit_snapshot(snapshot: &mut Snapshot, rows: Vec<LimitedFinding>) {
    let mut counts = [0i64; 5];
    let mut groups: BTreeMap<&str, Group<'_>> = BTreeMap::new();
    for row in &rows {
        if let Some(slot) = usize::try_from(row.severity)
            .ok()
            .and_then(|index| counts.get_mut(index))
        {
            *slot += 1;
        }
        let group = groups.entry(&row.definition_id).or_insert_with(|| {
            let manual = row.source == "manual";
            (
                &row.title,
                &row.category,
                row.severity,
                0,
                BTreeSet::new(),
                manual,
            )
        });
        group.2 = group.2.max(row.severity);
        group.3 += 1;
        group.4.insert(row.asset_id);
    }
    let mut groups: Vec<_> = groups.into_values().collect();
    groups.sort_by(|a, b| (b.2, b.3).cmp(&(a.2, a.3)).then(a.0.cmp(b.0)));
    snapshot.top_issues = groups
        .into_iter()
        .take(10)
        .map(
            |(title, category, severity, findings, assets, manual)| IssueLine {
                title: title.to_owned(),
                category: category.to_owned(),
                worst_severity: severity_name(severity).to_owned(),
                finding_count: findings,
                asset_count: assets.len() as i64,
                manual,
            },
        )
        .collect();
    snapshot.severity_counts = counts;
    snapshot.findings_total = counts.iter().sum();
    snapshot.findings = rows
        .into_iter()
        .take(REPORT_FINDINGS_SHOWN as usize)
        .map(|row| FindingLine {
            severity: severity_name(row.severity).to_owned(),
            title: row.title,
            asset: row.asset,
            status: row.status,
            first_seen: row.first_seen,
            manual: row.source == "manual",
        })
        .collect();
}

/// Reads the current state of the project into a snapshot.
pub async fn build_snapshot(
    pool: &PgPool,
    project_id: i64,
    period_key: &str,
) -> Result<Snapshot, DbError> {
    build_limited_snapshot(pool, project_id, period_key, &ReportOptions::default()).await
}

/// [`build_snapshot`] limited by `options`.
pub async fn build_limited_snapshot(
    pool: &PgPool,
    project_id: i64,
    period_key: &str,
    options: &ReportOptions,
) -> Result<Snapshot, DbError> {
    let name: String = sqlx::query_scalar("SELECT name FROM projects WHERE id = $1")
        .bind(project_id)
        .fetch_one(pool)
        .await?;
    let score = overview::current_score(pool, project_id).await?;
    let severity_counts = findings::severity_counts(pool, project_id).await?;
    let issues = findings::list_issue_groups(pool, project_id).await?;
    let asset_sql = format!(
        "{UNDER_TARGET}
         SELECT kind, state, count(*) FROM assets
         WHERE project_id = $1 AND ($2::bigint IS NULL OR id IN (SELECT id FROM under))
         GROUP BY kind, state ORDER BY kind, state"
    );
    let asset_rows: Vec<(String, String, i64)> = sqlx::query_as(sqlx::AssertSqlSafe(asset_sql))
        .bind(project_id)
        .bind(options.asset_id)
        .fetch_all(pool)
        .await?;
    let filter = FindingFilter {
        unresolved_only: true,
        ..FindingFilter::default()
    };
    let rows =
        findings::list_findings(pool, project_id, &filter, None, REPORT_FINDINGS_SHOWN).await?;
    let waivers: Vec<(String, String, String, Option<String>)> = sqlx::query_as(
        "SELECT w.kind, w.scope, d.title, w.expires_at::date::text
         FROM waivers w JOIN finding_definitions d ON d.id = w.definition_id
         WHERE w.project_id = $1 AND w.revoked_at IS NULL AND w.approved_at IS NOT NULL
           AND (w.expires_at IS NULL OR w.expires_at > now())
         ORDER BY w.id LIMIT 200",
    )
    .bind(project_id)
    .fetch_all(pool)
    .await?;
    let mut snapshot = Snapshot {
        project_name: name,
        period_key: period_key.to_owned(),
        score: score.score,
        grade: score.grade,
        coverage_percent: score.coverage_permille / 10,
        open_issues: score.open_issues,
        manual_open: manual_findings::open_count(pool, project_id).await?,
        categories: score
            .categories
            .into_iter()
            .map(|c| CategoryLine {
                category: c.category.to_owned(),
                score: c.score,
                open_issues: c.open_issues,
            })
            .collect(),
        top_issues: issues
            .into_iter()
            .take(10)
            .map(|i| IssueLine {
                title: i.title,
                category: i.category,
                worst_severity: severity_name(i.worst_severity).to_owned(),
                finding_count: i.finding_count,
                asset_count: i.asset_count,
                manual: i.manual,
            })
            .collect(),
        assets: asset_rows
            .into_iter()
            .map(|(kind, state, count)| AssetCount { kind, state, count })
            .collect(),
        severity_counts,
        findings_total: severity_counts.iter().sum(),
        findings: rows
            .into_iter()
            .map(|f| FindingLine {
                severity: severity_name(f.severity).to_owned(),
                title: f.definition_title,
                asset: f.asset_value,
                status: f.effective_status,
                first_seen: f.first_seen,
                manual: f.source == "manual",
            })
            .collect(),
        waivers: waivers
            .into_iter()
            .map(|(kind, scope, definition, expires_at)| WaiverLine {
                kind,
                scope,
                definition,
                expires_at,
            })
            .collect(),
    };
    if !options.is_whole_project() {
        let rows = limited_findings(pool, project_id, options).await?;
        limit_snapshot(&mut snapshot, rows);
    }
    Ok(snapshot)
}

pub fn severity_name(severity: i16) -> &'static str {
    usize::try_from(severity)
        .ok()
        .and_then(|index| SEVERITY_NAMES.get(index))
        .copied()
        .unwrap_or("unknown")
}

/// Stores the snapshot for (project, period). Idempotent: a second call for the same period keeps the first
/// report and returns its id. Returns `(id, created)`.
pub async fn store_report(
    pool: &PgPool,
    project_id: i64,
    period_key: &str,
    snapshot: &Snapshot,
    requested_by: Option<i64>,
) -> Result<(i64, bool), DbError> {
    let options = ReportOptions::default();
    store(
        pool,
        project_id,
        period_key,
        &options,
        snapshot,
        requested_by,
    )
    .await
}

async fn find_id(
    pool: &PgPool,
    project_id: i64,
    period_key: &str,
    options: &ReportOptions,
) -> Result<Option<i64>, DbError> {
    Ok(sqlx::query_scalar(
        "SELECT id FROM report_runs WHERE project_id = $1 AND period_key = $2 AND params = $3",
    )
    .bind(project_id)
    .bind(period_key)
    .bind(Json(options))
    .fetch_optional(pool)
    .await?)
}

async fn store(
    pool: &PgPool,
    project_id: i64,
    period_key: &str,
    options: &ReportOptions,
    snapshot: &Snapshot,
    requested_by: Option<i64>,
) -> Result<(i64, bool), DbError> {
    let json = serde_json::to_value(snapshot).map_err(|_| DbError::Invalid)?;
    let inserted: Option<i64> = sqlx::query_scalar(
        "INSERT INTO report_runs (project_id, period_key, snapshot, requested_by, params)
         VALUES ($1, $2, $3, $4, $5)
         ON CONFLICT (project_id, period_key, params) DO NOTHING RETURNING id",
    )
    .bind(project_id)
    .bind(period_key)
    .bind(&json)
    .bind(requested_by)
    .bind(Json(options))
    .fetch_optional(pool)
    .await?;
    if let Some(id) = inserted {
        return Ok((id, true));
    }
    let id = find_id(pool, project_id, period_key, options)
        .await?
        .ok_or(DbError::Invalid)?;
    Ok((id, false))
}

/// Builds and stores the report for a period (the body of the `report.generate` job).
pub async fn generate(
    pool: &PgPool,
    project_id: i64,
    period_key: &str,
    requested_by: Option<i64>,
) -> Result<(i64, bool), DbError> {
    let options = ReportOptions::default();
    generate_limited(pool, project_id, period_key, &options, requested_by).await
}

/// [`generate`] for a report limited by `options`.
pub async fn generate_limited(
    pool: &PgPool,
    project_id: i64,
    period_key: &str,
    options: &ReportOptions,
    requested_by: Option<i64>,
) -> Result<(i64, bool), DbError> {
    if let Some(id) = find_id(pool, project_id, period_key, options).await? {
        return Ok((id, false));
    }
    let snapshot = build_limited_snapshot(pool, project_id, period_key, options).await?;
    store(
        pool,
        project_id,
        period_key,
        options,
        &snapshot,
        requested_by,
    )
    .await
}

/// Queues `report.generate` for the period; one active job per (project, period).
pub async fn enqueue_generate(
    connection: &mut PgConnection,
    project_id: i64,
    period_key: &str,
    requested_by: Option<i64>,
) -> Result<(), DbError> {
    let options = ReportOptions::default();
    enqueue_limited(connection, project_id, period_key, &options, requested_by).await
}

/// [`enqueue_generate`] for a report limited by `options`; one active job per (project, period, options).
pub async fn enqueue_limited(
    connection: &mut PgConnection,
    project_id: i64,
    period_key: &str,
    options: &ReportOptions,
    requested_by: Option<i64>,
) -> Result<(), DbError> {
    sqlx::query(
        "WITH queued AS (
             INSERT INTO jobs (queue, kind, payload, project_id, max_attempts, dedupe_key)
             VALUES ('io', $2,
                     jsonb_build_object('period_key', $3::text, 'requested_by', $4::bigint, 'params', $5::jsonb),
                     $1, 3, 'report:' || $1 || ':' || $3 || ':' || md5($5::jsonb::text))
             ON CONFLICT (dedupe_key) WHERE dedupe_key IS NOT NULL AND status IN ('queued', 'running') DO NOTHING)
         SELECT pg_notify('limes_jobs', 'io')",
    )
    .bind(project_id)
    .bind(REPORT_JOB_KIND)
    .bind(period_key)
    .bind(requested_by)
    .bind(Json(options))
    .execute(connection)
    .await?;
    Ok(())
}

/// The period key of today for a manual report.
pub async fn today_key(pool: &PgPool) -> Result<String, DbError> {
    Ok(
        sqlx::query_scalar("SELECT 'day:' || to_char(now() AT TIME ZONE 'UTC', 'YYYY-MM-DD')")
            .fetch_one(pool)
            .await?,
    )
}

/// An asset a report can be limited to.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct ReportTarget {
    pub id: i64,
    pub value: String,
}

/// The root domains and hosts of the project, roots first.
pub async fn targets(pool: &PgPool, project_id: i64) -> Result<Vec<ReportTarget>, DbError> {
    Ok(sqlx::query_as(
        "SELECT id, value FROM assets
         WHERE project_id = $1 AND kind IN ('root_domain', 'hostname')
           AND scope_tier NOT IN ('candidate', 'rejected')
         ORDER BY kind <> 'root_domain', value LIMIT 500",
    )
    .bind(project_id)
    .fetch_all(pool)
    .await?)
}

#[derive(Debug, Clone, sqlx::FromRow)]
pub struct ReportRunRow {
    pub id: i64,
    pub period_key: String,
    pub generated_at: String,
    #[sqlx(rename = "params", json)]
    pub options: ReportOptions,
}

pub async fn list_runs(pool: &PgPool, project_id: i64) -> Result<Vec<ReportRunRow>, DbError> {
    Ok(sqlx::query_as(
        "SELECT id, period_key, generated_at::text AS generated_at, params FROM report_runs
         WHERE project_id = $1 ORDER BY id DESC LIMIT 100",
    )
    .bind(project_id)
    .fetch_all(pool)
    .await?)
}

pub async fn find_run(
    pool: &PgPool,
    project_id: i64,
    run_id: i64,
) -> Result<Option<(ReportRunRow, Snapshot)>, DbError> {
    let row: Option<(i64, String, String, serde_json::Value, Json<ReportOptions>)> = sqlx::query_as(
        "SELECT id, period_key, generated_at::text, snapshot, params FROM report_runs WHERE project_id = $1 AND id = $2",
    )
    .bind(project_id)
    .bind(run_id)
    .fetch_optional(pool)
    .await?;
    let Some((id, period_key, generated_at, json, Json(options))) = row else {
        return Ok(None);
    };
    let snapshot = serde_json::from_value(json).map_err(|_| DbError::Invalid)?;
    Ok(Some((
        ReportRunRow {
            id,
            period_key,
            generated_at,
            options,
        },
        snapshot,
    )))
}

/// Deletes a report (and the emails of its link), returning its period. A deleted weekly or monthly report is
/// remembered, so the schedule does not make it again.
pub async fn delete_run(
    pool: &PgPool,
    project_id: i64,
    run_id: i64,
) -> Result<Option<String>, DbError> {
    let mut transaction = pool.begin().await?;
    let row: Option<(String, Json<ReportOptions>)> = sqlx::query_as(
        "DELETE FROM report_runs WHERE project_id = $1 AND id = $2 RETURNING period_key, params",
    )
    .bind(project_id)
    .bind(run_id)
    .fetch_optional(&mut *transaction)
    .await?;
    let Some((period_key, Json(options))) = row else {
        return Ok(None);
    };
    let is_scheduled = period_key.starts_with("week:") || period_key.starts_with("month:");
    if is_scheduled && options.is_whole_project() {
        sqlx::query(
            "INSERT INTO report_dismissals (project_id, period_key) VALUES ($1, $2) ON CONFLICT DO NOTHING",
        )
        .bind(project_id)
        .bind(&period_key)
        .execute(&mut *transaction)
        .await?;
    }
    transaction.commit().await?;
    Ok(Some(period_key))
}

#[derive(Debug, Clone, sqlx::FromRow)]
pub struct Schedule {
    pub id: i64,
    pub cadence: String,
    pub enabled: bool,
    pub integration_id: Option<i64>,
    pub last_run_at: Option<String>,
}

pub async fn list_schedules(pool: &PgPool, project_id: i64) -> Result<Vec<Schedule>, DbError> {
    Ok(sqlx::query_as(
        "SELECT id, cadence, enabled, integration_id, last_run_at::text AS last_run_at
         FROM report_schedules WHERE project_id = $1 ORDER BY id",
    )
    .bind(project_id)
    .fetch_all(pool)
    .await?)
}

/// Creates (or replaces the email target of) the project's weekly or monthly schedule. The integration, when
/// given, must be an email one of this project.
pub async fn upsert_schedule(
    pool: &PgPool,
    project_id: i64,
    cadence: &str,
    integration_id: Option<i64>,
) -> Result<i64, DbError> {
    if let Some(integration) = integration_id {
        let is_email: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM alert_integrations WHERE project_id = $1 AND id = $2 AND kind = 'email')",
        )
        .bind(project_id)
        .bind(integration)
        .fetch_one(pool)
        .await?;
        if !is_email {
            return Err(DbError::Invalid);
        }
    }
    Ok(sqlx::query_scalar(
        "INSERT INTO report_schedules (project_id, cadence, integration_id) VALUES ($1, $2, $3)
         ON CONFLICT (project_id, cadence) DO UPDATE SET integration_id = EXCLUDED.integration_id, enabled = true
         RETURNING id",
    )
    .bind(project_id)
    .bind(cadence)
    .bind(integration_id)
    .fetch_one(pool)
    .await?)
}

pub async fn delete_schedule(
    pool: &PgPool,
    project_id: i64,
    schedule_id: i64,
) -> Result<bool, DbError> {
    let result = sqlx::query("DELETE FROM report_schedules WHERE project_id = $1 AND id = $2")
        .bind(project_id)
        .bind(schedule_id)
        .execute(pool)
        .await?;
    Ok(result.rows_affected() > 0)
}

/// Queues the report job of every enabled schedule whose current week or month has no report yet, and marks the
/// schedule run. Returns how many were queued. The job's period key makes a repeat harmless.
pub async fn enqueue_due_schedules(pool: &PgPool) -> Result<u64, DbError> {
    let mut transaction = pool.begin().await?;
    let due: Vec<(i64, i64, String, Option<i64>)> = sqlx::query_as(
        "SELECT s.id, s.project_id,
                CASE s.cadence WHEN 'weekly' THEN to_char(now() AT TIME ZONE 'UTC', '\"week:\"IYYY-\"W\"IW')
                               ELSE to_char(now() AT TIME ZONE 'UTC', '\"month:\"YYYY-MM') END AS period_key,
                s.integration_id
         FROM report_schedules s
         WHERE s.enabled
           AND NOT EXISTS (SELECT 1 FROM projects p WHERE p.id = s.project_id AND p.archived_at IS NOT NULL)
           AND NOT EXISTS (
             SELECT 1 FROM (
                 SELECT project_id, period_key FROM report_runs WHERE params = '{}'
                 UNION ALL SELECT project_id, period_key FROM report_dismissals) r
             WHERE r.project_id = s.project_id AND r.period_key =
                CASE s.cadence WHEN 'weekly' THEN to_char(now() AT TIME ZONE 'UTC', '\"week:\"IYYY-\"W\"IW')
                               ELSE to_char(now() AT TIME ZONE 'UTC', '\"month:\"YYYY-MM') END)
         FOR UPDATE OF s SKIP LOCKED",
    )
    .fetch_all(&mut *transaction)
    .await?;
    for (schedule_id, project_id, period_key, _) in &due {
        enqueue_generate(&mut transaction, *project_id, period_key, None).await?;
        sqlx::query("UPDATE report_schedules SET last_run_at = now() WHERE id = $1")
            .bind(schedule_id)
            .execute(&mut *transaction)
            .await?;
    }
    transaction.commit().await?;
    Ok(due.len() as u64)
}

/// Queues a link-only email delivery of a generated report for every scheduled email integration of the project
/// whose cadence matches the period. Idempotent through the (report, integration) unique key.
pub async fn enqueue_report_links(
    connection: &mut PgConnection,
    project_id: i64,
    run_id: i64,
    period_key: &str,
) -> Result<(), DbError> {
    let cadence = if period_key.starts_with("week:") {
        "weekly"
    } else if period_key.starts_with("month:") {
        "monthly"
    } else {
        return Ok(());
    };
    let ids: Vec<i64> = sqlx::query_scalar(
        "INSERT INTO deliveries (project_id, integration_id, kind, report_run_id)
         SELECT s.project_id, s.integration_id, 'report', $2 FROM report_schedules s
         WHERE s.project_id = $1 AND s.cadence = $3 AND s.enabled AND s.integration_id IS NOT NULL
         ON CONFLICT (report_run_id, integration_id) DO NOTHING RETURNING id",
    )
    .bind(project_id)
    .bind(run_id)
    .bind(cadence)
    .fetch_all(&mut *connection)
    .await?;
    for id in ids {
        crate::alerts::enqueue_delivery_job(connection, project_id, id, 0).await?;
    }
    Ok(())
}

/// A CSV cell safe to open in a spreadsheet: a leading `=`, `+`, `-`, `@`, tab or carriage return (also after
/// leading whitespace, which spreadsheets skip) would start a formula, so the cell gets an apostrophe in front; quoting follows RFC 4180.
pub fn csv_cell(text: &str) -> String {
    let needs_guard = text
        .trim_start()
        .starts_with(['=', '+', '-', '@', '\t', '\r']);
    let guarded = if needs_guard {
        format!("'{text}")
    } else {
        text.to_owned()
    };
    if guarded.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", guarded.replace('"', "\"\""))
    } else {
        guarded
    }
}

fn csv_line<S: AsRef<str>>(cells: &[S]) -> String {
    let mut line = cells
        .iter()
        .map(|cell| csv_cell(cell.as_ref()))
        .collect::<Vec<_>>()
        .join(",");
    line.push_str("\r\n");
    line
}

/// An export before it is written as CSV or XLSX.
pub(crate) struct Table {
    pub(crate) name: &'static str,
    pub(crate) header: &'static [&'static str],
    pub(crate) rows: Vec<Vec<String>>,
}

impl Table {
    pub(crate) fn csv(&self) -> String {
        let mut out = csv_line(self.header);
        for row in &self.rows {
            out.push_str(&csv_line(row));
        }
        out
    }

    /// One worksheet. Every cell is written as a string, which a spreadsheet never evaluates as a formula.
    fn xlsx(&self) -> Result<Vec<u8>, DbError> {
        let failed = |_| DbError::Export;
        let mut workbook = Workbook::new();
        let sheet = workbook.add_worksheet();
        sheet.set_name(self.name).map_err(failed)?;
        for (column, title) in (0u16..).zip(self.header) {
            sheet.write_string(0, column, *title).map_err(failed)?;
        }
        for (line, row) in (1u32..).zip(&self.rows) {
            for (column, cell) in (0u16..).zip(row) {
                // Excel refuses a cell longer than this.
                let cell: String = cell.chars().take(MAX_CELL_CHARS).collect();
                sheet.write_string(line, column, cell).map_err(failed)?;
            }
        }
        workbook.save_to_buffer().map_err(failed)
    }
}

/// All of the project's findings as CSV (no evidence), most severe first, capped.
pub async fn findings_csv(pool: &PgPool, project_id: i64) -> Result<String, DbError> {
    Ok(findings_table(pool, project_id).await?.csv())
}

/// The same rows as [`findings_csv`], as an Excel workbook.
pub async fn findings_xlsx(pool: &PgPool, project_id: i64) -> Result<Vec<u8>, DbError> {
    findings_table(pool, project_id).await?.xlsx()
}

/// The assets that pass the filter.
pub async fn assets_csv(
    pool: &PgPool,
    project_id: i64,
    filter: &AssetFilter,
) -> Result<String, DbError> {
    Ok(assets_table(pool, project_id, filter).await?.csv())
}

pub async fn assets_xlsx(pool: &PgPool, project_id: i64) -> Result<Vec<u8>, DbError> {
    assets_table(pool, project_id, &AssetFilter::default())
        .await?
        .xlsx()
}

/// The newest audit events of `scope` that pass the filter as CSV, capped. In project scope `client_ip` and `user_agent`
/// are empty for actors who are not members of the project.
pub async fn audit_csv(
    pool: &PgPool,
    scope: AuditScope,
    filter: &AuditFilter,
) -> Result<String, DbError> {
    let events = audit::list_events(pool, scope, filter, i64::MAX, MAX_EXPORT_ROWS as i64).await?;
    let table = Table {
        name: "Audit log",
        header: &[
            "id",
            "at_utc",
            "actor",
            "project",
            "action",
            "target",
            "client_ip",
            "user_agent",
            "detail",
        ],
        rows: events
            .into_iter()
            .map(|e| {
                vec![
                    e.id.to_string(),
                    e.at,
                    e.actor,
                    e.project,
                    e.action,
                    e.target,
                    e.client_ip,
                    e.user_agent,
                    e.detail,
                ]
            })
            .collect(),
    };
    Ok(table.csv())
}

async fn findings_table(pool: &PgPool, project_id: i64) -> Result<Table, DbError> {
    let header = &[
        "id",
        "severity",
        "status",
        "asset",
        "definition",
        "title",
        "category",
        "location",
        "first_seen",
        "last_seen",
        "source",
        "added_by",
    ];
    let mut rows = Vec::new();
    let mut cursor = None;
    while rows.len() < MAX_EXPORT_ROWS {
        let page = findings::list_findings(
            pool,
            project_id,
            &FindingFilter::default(),
            cursor,
            EXPORT_PAGE,
        )
        .await?;
        let Some(last) = page.last() else { break };
        cursor = Some(last.cursor());
        for f in &page {
            rows.push(vec![
                f.id.to_string(),
                severity_name(f.severity).to_owned(),
                f.effective_status.clone(),
                f.asset_value.clone(),
                f.definition_id.clone(),
                f.definition_title.clone(),
                f.category.clone(),
                f.location.clone(),
                f.first_seen.clone(),
                f.last_seen.clone(),
                f.source.clone(),
                f.author.clone().unwrap_or_default(),
            ]);
        }
        if (page.len() as i64) < EXPORT_PAGE {
            break;
        }
    }
    Ok(Table {
        name: "Findings",
        header,
        rows,
    })
}

async fn assets_table(
    pool: &PgPool,
    project_id: i64,
    filter: &AssetFilter,
) -> Result<Table, DbError> {
    let header = &[
        "id",
        "kind",
        "value",
        "scope_tier",
        "state",
        "first_seen",
        "last_seen",
        "tags",
        "auto_tags",
    ];
    let mut rows = Vec::new();
    let mut after = 0;
    while rows.len() < MAX_EXPORT_ROWS {
        let page = assets::list_filtered(pool, project_id, filter, after, EXPORT_PAGE).await?;
        let Some(last) = page.last() else { break };
        after = last.id;
        let ids: Vec<i64> = page.iter().map(|a| a.id).collect();
        // What people put there and what scans derived are kept apart.
        let tags: Vec<(i64, bool, String)> = sqlx::query_as(
            "SELECT a.asset_id, a.auto, string_agg(t.name, ' | ' ORDER BY t.name) FROM asset_tags a
             JOIN tags t ON t.project_id = a.project_id AND t.id = a.tag_id
             WHERE a.project_id = $1 AND a.asset_id = ANY($2) GROUP BY a.asset_id, a.auto",
        )
        .bind(project_id)
        .bind(&ids)
        .fetch_all(pool)
        .await?;
        let mut tags: std::collections::HashMap<(i64, bool), String> = tags
            .into_iter()
            .map(|(id, auto, names)| ((id, auto), names))
            .collect();
        for a in &page {
            rows.push(vec![
                a.id.to_string(),
                a.kind.clone(),
                a.value.clone(),
                a.scope_tier.clone(),
                a.state.clone(),
                a.first_seen.clone(),
                a.last_seen.clone(),
                tags.remove(&(a.id, false)).unwrap_or_default(),
                tags.remove(&(a.id, true)).unwrap_or_default(),
            ]);
        }
        if (page.len() as i64) < EXPORT_PAGE {
            break;
        }
    }
    Ok(Table {
        name: "Assets",
        header,
        rows,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formula_starters_get_an_apostrophe_and_quotes_are_doubled() {
        assert_eq!(csv_cell("=1+1"), "'=1+1");
        assert_eq!(csv_cell("+cmd"), "'+cmd");
        assert_eq!(csv_cell("-2"), "'-2");
        assert_eq!(csv_cell("@SUM(A1)"), "'@SUM(A1)");
        assert_eq!(csv_cell("a,b"), "\"a,b\"");
        assert_eq!(csv_cell("say \"hi\""), "\"say \"\"hi\"\"\"");
        assert_eq!(csv_cell("=a,b"), "\"'=a,b\"");
        assert_eq!(csv_cell(" =1+1"), "' =1+1");
        assert_eq!(csv_cell("  \u{a0}@SUM(A1)"), "'  \u{a0}@SUM(A1)");
        assert_eq!(csv_cell(" - 2"), "' - 2");
        assert_eq!(csv_cell(" plain"), " plain");
        assert_eq!(csv_cell("plain"), "plain");
    }
}
