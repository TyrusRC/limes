//! Leaked-credential records from Have I Been Pwned: the project's settings (with its sealed API key), the queued
//! job and the records. They are personal data: audit events and change events carry counts, never an address.

use limes_jobs::{NewJob, Queue};
use serde::Serialize;
use sqlx::PgPool;

use crate::{DbError, record_audit_event, record_audit_event_with_detail};

pub const HIBP_KIND: &str = "leaks.hibp";
pub const MIN_MINUTES_BETWEEN_RUNS: i32 = 60;
pub const SCHEDULE_MINUTES: i32 = 24 * 60;
/// Records shown on the page.
pub const MAX_SHOWN: i64 = 1000;
const EVENT_KIND: &str = "leaks_found";

/// The context the API key is sealed under: a value copied to another project does not open.
pub fn seal_context(project_id: i64) -> String {
    format!("leak_watch.sealed_key:{project_id}")
}

/// Without the key: only whether there is one.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct Settings {
    pub has_key: bool,
    pub enabled: bool,
    pub retention_days: i32,
    pub finished_at: Option<String>,
    pub last_status: Option<String>,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            has_key: false,
            enabled: false,
            retention_days: 90,
            finished_at: None,
            last_status: None,
        }
    }
}

pub async fn settings(pool: &PgPool, project_id: i64) -> Result<Settings, DbError> {
    Ok(sqlx::query_as(
        "SELECT sealed_key IS NOT NULL AS has_key, enabled, retention_days, last_status,
                to_char(finished_at AT TIME ZONE 'UTC', 'YYYY-MM-DD HH24:MI') AS finished_at
         FROM leak_watch WHERE project_id = $1",
    )
    .bind(project_id)
    .fetch_optional(pool)
    .await?
    .unwrap_or_default())
}

/// The sealed key of a switched-on, unarchived project; `None` otherwise. Only the worker reads it.
pub async fn sealed_key(pool: &PgPool, project_id: i64) -> Result<Option<String>, DbError> {
    Ok(sqlx::query_scalar(
        "SELECT w.sealed_key FROM leak_watch w JOIN projects p ON p.id = w.project_id
         WHERE w.project_id = $1 AND w.enabled AND p.archived_at IS NULL",
    )
    .bind(project_id)
    .fetch_optional(pool)
    .await?
    .flatten())
}

/// Saves the settings. `sealed_key` `None` keeps the stored one. [`DbError::Invalid`] when it would be switched on
/// without a key or the retention is out of range.
pub async fn save_settings(
    pool: &PgPool,
    project_id: i64,
    actor: i64,
    sealed_key: Option<&str>,
    enabled: bool,
    retention_days: i32,
) -> Result<(), DbError> {
    if !(7..=730).contains(&retention_days) {
        return Err(DbError::Invalid);
    }
    let mut transaction = pool.begin().await?;
    sqlx::query(
        "INSERT INTO leak_watch (project_id) VALUES ($1) ON CONFLICT (project_id) DO NOTHING",
    )
    .bind(project_id)
    .execute(&mut *transaction)
    .await?;
    let saved = sqlx::query(
        "UPDATE leak_watch SET sealed_key = COALESCE($2, sealed_key), enabled = $3, retention_days = $4
         WHERE project_id = $1 AND (NOT $3 OR COALESCE($2, sealed_key) IS NOT NULL)",
    )
    .bind(project_id)
    .bind(sealed_key)
    .bind(enabled)
    .bind(retention_days)
    .execute(&mut *transaction)
    .await?;
    if saved.rows_affected() == 0 {
        return Err(DbError::Invalid);
    }
    record_audit_event_with_detail(
        &mut *transaction,
        Some(actor),
        Some(project_id),
        "leak_watch_saved",
        &project_id.to_string(),
        &serde_json::json!({
            "enabled": enabled, "retention_days": retention_days, "key_changed": sealed_key.is_some(),
        }),
    )
    .await?;
    transaction.commit().await?;
    Ok(())
}

/// Forgets the key, switches the check off and deletes every record.
pub async fn delete_all(pool: &PgPool, project_id: i64, actor: i64) -> Result<(), DbError> {
    let mut transaction = pool.begin().await?;
    sqlx::query("UPDATE leak_watch SET sealed_key = NULL, enabled = false, last_status = NULL WHERE project_id = $1")
        .bind(project_id)
        .execute(&mut *transaction)
        .await?;
    let deleted = sqlx::query("DELETE FROM leaked_accounts WHERE project_id = $1")
        .bind(project_id)
        .execute(&mut *transaction)
        .await?
        .rows_affected();
    record_audit_event_with_detail(
        &mut *transaction,
        Some(actor),
        Some(project_id),
        "leaked_credentials_deleted",
        &project_id.to_string(),
        &serde_json::json!({ "records": deleted }),
    )
    .await?;
    transaction.commit().await?;
    Ok(())
}

/// Queues one check, as [`crate::lookalikes::request`] does for its job.
pub async fn request(
    pool: &PgPool,
    project_id: i64,
    actor: Option<i64>,
    min_minutes: i32,
) -> Result<bool, DbError> {
    let mut transaction = pool.begin().await?;
    let claimed = sqlx::query(
        "UPDATE leak_watch w SET requested_at = now()
         FROM projects p
         WHERE w.project_id = $1 AND p.id = w.project_id AND w.enabled AND p.archived_at IS NULL
           AND (w.requested_at IS NULL OR w.requested_at <= now() - make_interval(mins => $2))",
    )
    .bind(project_id)
    .bind(min_minutes)
    .execute(&mut *transaction)
    .await?;
    if claimed.rows_affected() == 0 {
        return Ok(false);
    }
    let mut job = NewJob::new(Queue::Io, HIBP_KIND, project_id);
    job.max_attempts = 1;
    job.payload = serde_json::json!({});
    job.dedupe_key = Some(format!("{HIBP_KIND}:{project_id}"));
    if limes_jobs::enqueue(&mut *transaction, &job)
        .await
        .map_err(|limes_jobs::JobsError::Database(error)| error)?
        .is_none()
    {
        return Ok(false);
    }
    if let Some(actor) = actor {
        record_audit_event(
            &mut *transaction,
            Some(actor),
            Some(project_id),
            "leak_watch_requested",
            &project_id.to_string(),
        )
        .await?;
    }
    transaction.commit().await?;
    Ok(true)
}

pub async fn enqueue_due(pool: &PgPool) -> Result<usize, DbError> {
    let due: Vec<i64> = sqlx::query_scalar(
        "SELECT w.project_id FROM leak_watch w JOIN projects p ON p.id = w.project_id
         WHERE w.enabled AND p.archived_at IS NULL
           AND (w.requested_at IS NULL OR w.requested_at <= now() - make_interval(mins => $1))
         ORDER BY w.requested_at NULLS FIRST LIMIT 20",
    )
    .bind(SCHEDULE_MINUTES)
    .fetch_all(pool)
    .await?;
    let mut queued = 0;
    for project_id in due {
        queued += usize::from(request(pool, project_id, None, SCHEDULE_MINUTES).await?);
    }
    Ok(queued)
}

/// One affected alias in one breach.
#[derive(Debug, Clone, Serialize)]
pub struct Leak {
    pub alias: String,
    pub breach_name: String,
    /// `YYYY-MM-DD`, or `None` when the catalogue has no date.
    pub breach_date: Option<String>,
    pub data_classes: Vec<String>,
}

/// Stores what HIBP says about one domain now. With `complete`, records it no longer reports are deleted. Returns
/// how many records are new; when there are any, the alert event is written in the same transaction. Nothing is
/// stored once the check is off, so an answer that arrives after [`delete_all`] does not bring records back.
pub async fn replace_domain(
    pool: &PgPool,
    project_id: i64,
    domain: &str,
    leaks: &[Leak],
    complete: bool,
) -> Result<i64, DbError> {
    let mut transaction = pool.begin().await?;
    let rows = serde_json::to_value(leaks).map_err(|_| DbError::Invalid)?;
    // The lock makes `delete_all`, which updates this row first, wait for this transaction or go before it.
    let on: Option<i64> = sqlx::query_scalar(
        "SELECT project_id FROM leak_watch WHERE project_id = $1 AND enabled FOR SHARE",
    )
    .bind(project_id)
    .fetch_optional(&mut *transaction)
    .await?;
    if on.is_none() {
        return Ok(0);
    }
    let new: i64 = sqlx::query_scalar(
        "WITH found AS (
             SELECT * FROM jsonb_to_recordset($3)
                 AS r(alias text, breach_name text, breach_date date, data_classes jsonb)),
         stored AS (
             INSERT INTO leaked_accounts (project_id, domain, alias, breach_name, breach_date, data_classes)
             SELECT DISTINCT ON (alias, breach_name) $1, $2, alias, breach_name, breach_date,
                    ARRAY(SELECT jsonb_array_elements_text(data_classes))
             FROM found
             ON CONFLICT (project_id, domain, alias, breach_name) DO UPDATE SET
                 breach_date = excluded.breach_date, data_classes = excluded.data_classes, last_seen_at = now()
             RETURNING (xmax = 0) AS is_new)
         SELECT count(*) FILTER (WHERE is_new) FROM stored",
    )
    .bind(project_id)
    .bind(domain)
    .bind(rows)
    .fetch_one(&mut *transaction)
    .await?;
    if complete {
        // Everything just stored or confirmed carries this transaction's time.
        sqlx::query("DELETE FROM leaked_accounts WHERE project_id = $1 AND domain = $2 AND last_seen_at < now()")
            .bind(project_id)
            .bind(domain)
            .execute(&mut *transaction)
            .await?;
    }
    if new > 0 {
        let title: String = format!("{new} new leaked-credential records for {domain}")
            .chars()
            .take(300)
            .collect();
        sqlx::query(
            "INSERT INTO change_events (project_id, kind, severity, title, detail)
             VALUES ($1, $2, 3, $3, jsonb_build_object('domain', $4::text, 'records', $5::bigint))",
        )
        .bind(project_id)
        .bind(EVENT_KIND)
        .bind(title)
        .bind(domain)
        .bind(new)
        .execute(&mut *transaction)
        .await?;
    }
    transaction.commit().await?;
    Ok(new)
}

/// Deletes the records of domains that are no longer owned roots of the project.
pub async fn keep_domains(
    pool: &PgPool,
    project_id: i64,
    domains: &[String],
) -> Result<(), DbError> {
    sqlx::query("DELETE FROM leaked_accounts WHERE project_id = $1 AND NOT domain = ANY($2)")
        .bind(project_id)
        .bind(domains)
        .execute(pool)
        .await?;
    Ok(())
}

pub async fn finish(pool: &PgPool, project_id: i64, status: &str) -> Result<(), DbError> {
    sqlx::query("UPDATE leak_watch SET finished_at = now(), last_status = left($2, 500) WHERE project_id = $1")
        .bind(project_id)
        .bind(status)
        .execute(pool)
        .await?;
    Ok(())
}

#[derive(Debug, Clone, sqlx::FromRow)]
pub struct Record {
    pub domain: String,
    pub alias: String,
    pub breach_name: String,
    pub breach_date: Option<String>,
    pub data_classes: Vec<String>,
    pub first_seen: String,
}

/// The records for the page, newest breach first, and how many there are. Reading them is audited.
pub async fn view(
    pool: &PgPool,
    project_id: i64,
    actor: i64,
) -> Result<(Vec<Record>, i64), DbError> {
    let total: i64 =
        sqlx::query_scalar("SELECT count(*) FROM leaked_accounts WHERE project_id = $1")
            .bind(project_id)
            .fetch_one(pool)
            .await?;
    if total == 0 {
        return Ok((Vec::new(), 0));
    }
    record_audit_event(
        pool,
        Some(actor),
        Some(project_id),
        "leaked_credentials_viewed",
        &project_id.to_string(),
    )
    .await?;
    let records = sqlx::query_as(
        "SELECT domain, alias, breach_name, breach_date::text AS breach_date, data_classes,
                to_char(first_seen_at AT TIME ZONE 'UTC', 'YYYY-MM-DD') AS first_seen
         FROM leaked_accounts WHERE project_id = $1
         ORDER BY breach_date DESC NULLS LAST, domain, alias, breach_name LIMIT $2",
    )
    .bind(project_id)
    .bind(MAX_SHOWN)
    .fetch_all(pool)
    .await?;
    Ok((records, total))
}
