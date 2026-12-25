//! Storage of the opt-in WAF audit: the project switch, the queued job, what it may look at and what it found.

use limes_jobs::{NewJob, Queue};
use serde_json::Value;
use sqlx::PgPool;

use crate::{DbError, record_audit_event};

pub const WAF_AUDIT_KIND: &str = "waf.audit";
/// The shortest time between two audits of one project.
pub const MIN_MINUTES_BETWEEN_RUNS: i32 = 60;
const ENABLED_ACTION: &str = "waf_audit_enabled";
const DISABLED_ACTION: &str = "waf_audit_disabled";
const REQUESTED_ACTION: &str = "waf_audit_requested";

/// Whether the project's switch is on and the project is not archived. The worker asks again before each service.
pub async fn enabled(pool: &PgPool, project_id: i64) -> Result<bool, DbError> {
    Ok(sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM projects
                        WHERE id = $1 AND waf_audit_enabled AND archived_at IS NULL)",
    )
    .bind(project_id)
    .fetch_one(pool)
    .await?)
}

/// Turns the switch on or off, with the audit event in the same transaction.
pub async fn set_enabled(
    pool: &PgPool,
    project_id: i64,
    actor: i64,
    on: bool,
) -> Result<(), DbError> {
    let mut transaction = pool.begin().await?;
    sqlx::query("UPDATE projects SET waf_audit_enabled = $2 WHERE id = $1")
        .bind(project_id)
        .bind(on)
        .execute(&mut *transaction)
        .await?;
    let action = if on { ENABLED_ACTION } else { DISABLED_ACTION };
    record_audit_event(
        &mut *transaction,
        Some(actor),
        Some(project_id),
        action,
        &project_id.to_string(),
    )
    .await?;
    transaction.commit().await?;
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Request {
    Queued,
    /// The switch is off, or the project is archived.
    Off,
    /// The last audit was asked for less than [`MIN_MINUTES_BETWEEN_RUNS`] ago, or one is still running.
    TooSoon,
}

/// Queues one audit of the project. The job is tried once: a retry would send the requests again.
pub async fn request(pool: &PgPool, project_id: i64, actor: i64) -> Result<Request, DbError> {
    if !enabled(pool, project_id).await? {
        return Ok(Request::Off);
    }
    let mut transaction = pool.begin().await?;
    let claimed = sqlx::query(
        "UPDATE projects SET waf_audit_requested_at = now()
         WHERE id = $1 AND waf_audit_enabled AND archived_at IS NULL
           AND (waf_audit_requested_at IS NULL
                OR waf_audit_requested_at <= now() - make_interval(mins => $2))",
    )
    .bind(project_id)
    .bind(MIN_MINUTES_BETWEEN_RUNS)
    .execute(&mut *transaction)
    .await?;
    if claimed.rows_affected() == 0 {
        return Ok(Request::TooSoon);
    }
    let mut job = NewJob::new(Queue::Io, WAF_AUDIT_KIND, project_id);
    job.max_attempts = 1;
    job.payload = serde_json::json!({});
    job.dedupe_key = Some(format!("{WAF_AUDIT_KIND}:{project_id}"));
    if limes_jobs::enqueue(&mut *transaction, &job)
        .await
        .map_err(|limes_jobs::JobsError::Database(error)| error)?
        .is_none()
    {
        return Ok(Request::TooSoon);
    }
    record_audit_event(
        &mut *transaction,
        Some(actor),
        Some(project_id),
        REQUESTED_ACTION,
        &project_id.to_string(),
    )
    .await?;
    transaction.commit().await?;
    Ok(Request::Queued)
}

/// The addresses approved for scanning, by the rule of [`crate::scans::is_approved_address`]: owned, authorised for
/// testing, not retired and, when a network scan found it, still covered by an approved network.
/// Those a port scan found with `port` open come first.
pub async fn owned_addresses(
    pool: &PgPool,
    project_id: i64,
    port: i32,
) -> Result<Vec<String>, DbError> {
    Ok(sqlx::query_scalar(
        "SELECT a.value FROM assets a
         WHERE a.project_id = $1 AND a.kind = 'ip' AND a.scope_tier = 'owned_host'
           AND a.active_authorized AND a.state <> 'retired'
           AND (NOT a.derived_from_network OR EXISTS (
                SELECT 1 FROM assets n
                WHERE n.project_id = $1 AND n.kind = 'cidr' AND n.scope_tier = 'owned_host'
                  AND n.active_authorized AND n.state <> 'retired'
                  AND CASE WHEN n.kind = 'cidr' THEN a.value::inet <<= n.value::inet ELSE false END))
         ORDER BY EXISTS (SELECT 1 FROM asset_facts f WHERE f.project_id = $1 AND f.asset_id = a.id
                          AND f.kind = 'ports' AND f.key = 'tcp:' || $2::text) DESC, a.id
         LIMIT 500",
    )
    .bind(project_id)
    .bind(port)
    .fetch_all(pool)
    .await?)
}

/// What one audit of a service found.
pub struct Outcome<'a> {
    pub outcome: &'a str,
    pub note: &'a str,
    pub origins: &'a Value,
    /// Of the owned addresses that could have answered, how many were asked.
    pub origins_checked: i32,
    pub origins_total: i32,
}

/// Keeps the newest result of a service.
pub async fn save(
    pool: &PgPool,
    project_id: i64,
    asset_id: i64,
    service: &str,
    result: &Outcome<'_>,
) -> Result<(), DbError> {
    sqlx::query(
        "INSERT INTO waf_audits (project_id, asset_id, service, outcome, note, origins, origins_checked, origins_total)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
         ON CONFLICT (asset_id, service) DO UPDATE SET
            outcome = excluded.outcome, note = excluded.note, origins = excluded.origins,
            origins_checked = excluded.origins_checked, origins_total = excluded.origins_total, checked_at = now()",
    )
    .bind(project_id)
    .bind(asset_id)
    .bind(service)
    .bind(result.outcome)
    .bind(result.note)
    .bind(result.origins)
    .bind(result.origins_checked)
    .bind(result.origins_total)
    .execute(pool)
    .await?;
    Ok(())
}

#[derive(Debug, Clone, sqlx::FromRow)]
pub struct AuditResult {
    pub asset_id: i64,
    pub host: String,
    pub service: String,
    pub outcome: String,
    pub note: String,
    pub origins: Value,
    pub origins_checked: i32,
    pub origins_total: i32,
    pub checked_at: String,
}

/// The stored results of a project, by host and service.
pub async fn results(pool: &PgPool, project_id: i64) -> Result<Vec<AuditResult>, DbError> {
    Ok(sqlx::query_as(
        "SELECT w.asset_id, a.value AS host, w.service, w.outcome, w.note, w.origins, w.origins_checked, w.origins_total,
                to_char(w.checked_at AT TIME ZONE 'UTC', 'YYYY-MM-DD HH24:MI') AS checked_at
         FROM waf_audits w
         JOIN assets a ON a.project_id = w.project_id AND a.id = w.asset_id
         WHERE w.project_id = $1
         ORDER BY a.value, w.service LIMIT 1000",
    )
    .bind(project_id)
    .fetch_all(pool)
    .await?)
}
