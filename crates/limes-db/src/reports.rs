//! Reports: a stored snapshot of a project's posture (summary, top issues, asset counts, findings, waivers),
//! generated once per (project, period), plus the CSV exports. Snapshots carry titles and counts only, never
//! finding evidence.

use crate::DbError;
use crate::findings::{self, FindingFilter};
use crate::{
    assets::{self, AssetFilter},
    audit::{self, AuditFilter, AuditScope},
    overview,
};
use rust_xlsxwriter::Workbook;
use serde::{Deserialize, Serialize};
use sqlx::{PgConnection, PgPool};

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
    pub categories: Vec<CategoryLine>,
    pub top_issues: Vec<IssueLine>,
    pub assets: Vec<AssetCount>,
    /// Open findings per severity, index 0 = info to 4 = critical.
    pub severity_counts: [i64; 5],
    pub findings: Vec<FindingLine>,
    pub findings_total: i64,
    pub waivers: Vec<WaiverLine>,
}

/// Reads the current state of the project into a snapshot.
pub async fn build_snapshot(
    pool: &PgPool,
    project_id: i64,
    period_key: &str,
) -> Result<Snapshot, DbError> {
    let name: String = sqlx::query_scalar("SELECT name FROM projects WHERE id = $1")
        .bind(project_id)
        .fetch_one(pool)
        .await?;
    let score = overview::current_score(pool, project_id).await?;
    let severity_counts = findings::severity_counts(pool, project_id).await?;
    let issues = findings::list_issue_groups(pool, project_id).await?;
    let asset_rows: Vec<(String, String, i64)> = sqlx::query_as(
        "SELECT kind, state, count(*) FROM assets WHERE project_id = $1 GROUP BY kind, state ORDER BY kind, state",
    )
    .bind(project_id)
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
    Ok(Snapshot {
        project_name: name,
        period_key: period_key.to_owned(),
        score: score.score,
        grade: score.grade,
        coverage_percent: score.coverage_permille / 10,
        open_issues: score.open_issues,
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
    })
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
    let json = serde_json::to_value(snapshot).map_err(|_| DbError::Invalid)?;
    let inserted: Option<i64> = sqlx::query_scalar(
        "INSERT INTO report_runs (project_id, period_key, snapshot, requested_by) VALUES ($1, $2, $3, $4)
         ON CONFLICT (project_id, period_key) DO NOTHING RETURNING id",
    )
    .bind(project_id)
    .bind(period_key)
    .bind(&json)
    .bind(requested_by)
    .fetch_optional(pool)
    .await?;
    if let Some(id) = inserted {
        return Ok((id, true));
    }
    let id =
        sqlx::query_scalar("SELECT id FROM report_runs WHERE project_id = $1 AND period_key = $2")
            .bind(project_id)
            .bind(period_key)
            .fetch_one(pool)
            .await?;
    Ok((id, false))
}

/// Builds and stores the report for a period (the body of the `report.generate` job).
pub async fn generate(
    pool: &PgPool,
    project_id: i64,
    period_key: &str,
    requested_by: Option<i64>,
) -> Result<(i64, bool), DbError> {
    let existing: Option<i64> =
        sqlx::query_scalar("SELECT id FROM report_runs WHERE project_id = $1 AND period_key = $2")
            .bind(project_id)
            .bind(period_key)
            .fetch_optional(pool)
            .await?;
    if let Some(id) = existing {
        return Ok((id, false));
    }
    let snapshot = build_snapshot(pool, project_id, period_key).await?;
    store_report(pool, project_id, period_key, &snapshot, requested_by).await
}

/// Queues `report.generate` for the period; one active job per (project, period).
pub async fn enqueue_generate(
    connection: &mut PgConnection,
    project_id: i64,
    period_key: &str,
    requested_by: Option<i64>,
) -> Result<(), DbError> {
    sqlx::query(
        "WITH queued AS (
             INSERT INTO jobs (queue, kind, payload, project_id, max_attempts, dedupe_key)
             VALUES ('io', $2, jsonb_build_object('period_key', $3::text, 'requested_by', $4::bigint), $1, 3,
                     'report:' || $1 || ':' || $3)
             ON CONFLICT (dedupe_key) WHERE dedupe_key IS NOT NULL AND status IN ('queued', 'running') DO NOTHING)
         SELECT pg_notify('limes_jobs', 'io')",
    )
    .bind(project_id)
    .bind(REPORT_JOB_KIND)
    .bind(period_key)
    .bind(requested_by)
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

#[derive(Debug, Clone, sqlx::FromRow)]
pub struct ReportRunRow {
    pub id: i64,
    pub period_key: String,
    pub generated_at: String,
}

pub async fn list_runs(pool: &PgPool, project_id: i64) -> Result<Vec<ReportRunRow>, DbError> {
    Ok(sqlx::query_as(
        "SELECT id, period_key, generated_at::text AS generated_at FROM report_runs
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
    let row: Option<(i64, String, String, serde_json::Value)> = sqlx::query_as(
        "SELECT id, period_key, generated_at::text, snapshot FROM report_runs WHERE project_id = $1 AND id = $2",
    )
    .bind(project_id)
    .bind(run_id)
    .fetch_optional(pool)
    .await?;
    let Some((id, period_key, generated_at, json)) = row else {
        return Ok(None);
    };
    let snapshot = serde_json::from_value(json).map_err(|_| DbError::Invalid)?;
    Ok(Some((
        ReportRunRow {
            id,
            period_key,
            generated_at,
        },
        snapshot,
    )))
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
         WHERE s.enabled AND NOT EXISTS (
             SELECT 1 FROM report_runs r WHERE r.project_id = s.project_id AND r.period_key =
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

/// The newest audit events of `scope` that pass the filter as CSV, capped.
pub async fn audit_csv(
    pool: &PgPool,
    scope: AuditScope,
    filter: &AuditFilter,
) -> Result<String, DbError> {
    let events = audit::list_events(pool, scope, filter, i64::MAX, MAX_EXPORT_ROWS as i64).await?;
    let table = Table {
        name: "Audit log",
        header: &["id", "at_utc", "actor", "project", "action", "target"],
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
    ];
    let mut rows = Vec::new();
    let mut after = 0;
    while rows.len() < MAX_EXPORT_ROWS {
        let page = assets::list_filtered(pool, project_id, filter, after, EXPORT_PAGE).await?;
        let Some(last) = page.last() else { break };
        after = last.id;
        for a in &page {
            rows.push(vec![
                a.id.to_string(),
                a.kind.clone(),
                a.value.clone(),
                a.scope_tier.clone(),
                a.state.clone(),
                a.first_seen.clone(),
                a.last_seen.clone(),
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
