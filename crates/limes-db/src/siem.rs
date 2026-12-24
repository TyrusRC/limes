//! SIEM export: the instance-wide destination, its outbox, and the event JSON.
//!
//! Events carry ids, names, severities and titles. Finding evidence, locations (URLs can hold tokens) and
//! `audit_events.detail` are never read.

use crate::DbError;
use serde_json::Value;
use sqlx::{PgConnection, PgExecutor, PgPool};

#[derive(Debug, Clone, sqlx::FromRow)]
pub struct Export {
    /// `hec` or `sentinel`.
    pub kind: String,
    pub config: Value,
    pub secret: Vec<u8>,
    pub failures: i32,
    pub last_error_code: Option<String>,
    /// UTC, to the second.
    pub last_sent_at: Option<String>,
    pub batch_size: i32,
    /// Events the receiver refused one by one.
    pub rejected: i64,
    /// Events removed unsent because the queue was over its limits.
    pub dropped: i64,
}

const SELECT_EXPORT: &str = "SELECT kind, config, secret, failures, last_error_code,
    to_char(last_sent_at AT TIME ZONE 'UTC', 'YYYY-MM-DD HH24:MI:SS') AS last_sent_at,
    batch_size, rejected, dropped FROM siem_export";

pub async fn get(executor: impl PgExecutor<'_>) -> Result<Option<Export>, DbError> {
    Ok(sqlx::query_as(SELECT_EXPORT)
        .fetch_optional(executor)
        .await?)
}

/// Creates or replaces the destination and makes it due at once. Waiting events are kept; when the export was off,
/// anything left in the queue by a write that raced the turning off is dropped.
pub async fn save(
    connection: &mut PgConnection,
    kind: &str,
    config: &Value,
    secret: &[u8],
) -> Result<(), DbError> {
    sqlx::query("DELETE FROM siem_outbox WHERE NOT EXISTS (SELECT 1 FROM siem_export)")
        .execute(&mut *connection)
        .await?;
    sqlx::query(
        "INSERT INTO siem_export (kind, config, secret) VALUES ($1, $2, $3)
         ON CONFLICT (id) DO UPDATE SET kind = excluded.kind, config = excluded.config,
             secret = excluded.secret, failures = 0, batch_size = DEFAULT, next_attempt_at = now(), last_error_code = NULL",
    )
    .bind(kind)
    .bind(config)
    .bind(secret)
    .execute(connection)
    .await?;
    Ok(())
}

/// Turns the export off and drops what was waiting; false when it was off.
pub async fn delete(connection: &mut PgConnection) -> Result<bool, DbError> {
    let result = sqlx::query("DELETE FROM siem_export")
        .execute(&mut *connection)
        .await?;
    sqlx::query("DELETE FROM siem_outbox")
        .execute(connection)
        .await?;
    Ok(result.rows_affected() == 1)
}

pub async fn pending(pool: &PgPool) -> Result<i64, DbError> {
    Ok(sqlx::query_scalar("SELECT count(*) FROM siem_outbox")
        .fetch_one(pool)
        .await?)
}

/// The destination, locked for one send, when it is due and no other worker holds it.
pub async fn lock_due(connection: &mut PgConnection) -> Result<Option<Export>, DbError> {
    let sql = format!("{SELECT_EXPORT} WHERE next_attempt_at <= now() FOR UPDATE SKIP LOCKED");
    Ok(sqlx::query_as(sqlx::AssertSqlSafe(sql))
        .fetch_optional(connection)
        .await?)
}

/// Removes the oldest rows beyond `max_rows` and those queued more than `max_age_seconds` ago, and counts them.
/// Does nothing while the export is off or a send holds the destination.
pub async fn trim(
    connection: &mut PgConnection,
    max_rows: i64,
    max_age_seconds: i32,
) -> Result<u64, DbError> {
    let is_locked = sqlx::query("SELECT 1 FROM siem_export FOR UPDATE SKIP LOCKED")
        .fetch_optional(&mut *connection)
        .await?
        .is_some();
    if !is_locked {
        return Ok(0);
    }
    let removed = sqlx::query(
        "DELETE FROM siem_outbox WHERE queued_at < now() - make_interval(secs => $1)
             OR id <= (SELECT max(id) FROM siem_outbox) - $2",
    )
    .bind(f64::from(max_age_seconds))
    .bind(max_rows)
    .execute(&mut *connection)
    .await?
    .rows_affected();
    if removed > 0 {
        sqlx::query("UPDATE siem_export SET dropped = dropped + $1")
            .bind(i64::try_from(removed).unwrap_or(i64::MAX))
            .execute(connection)
            .await?;
    }
    Ok(removed)
}

/// The oldest waiting rows: outbox id, event, and the event's time in epoch seconds.
pub async fn next_batch(
    connection: &mut PgConnection,
    limit: i64,
) -> Result<Vec<(i64, Value, f64)>, DbError> {
    Ok(sqlx::query_as(
        "SELECT id, event, extract(epoch FROM (event->>'time')::timestamptz)::float8
         FROM siem_outbox ORDER BY id LIMIT $1",
    )
    .bind(limit)
    .fetch_all(connection)
    .await?)
}

/// The receiver accepted the batch: forget these rows.
pub async fn mark_sent(connection: &mut PgConnection, ids: &[i64]) -> Result<(), DbError> {
    sqlx::query("DELETE FROM siem_outbox WHERE id = ANY($1)")
        .bind(ids)
        .execute(&mut *connection)
        .await?;
    sqlx::query(
        "UPDATE siem_export SET failures = 0, last_error_code = NULL, last_sent_at = now(),
             next_attempt_at = now(), batch_size = DEFAULT",
    )
    .execute(connection)
    .await?;
    Ok(())
}

/// Keeps the rows and waits `delay_seconds` before the next try.
pub async fn mark_failed(
    connection: &mut PgConnection,
    code: &str,
    delay_seconds: i32,
) -> Result<(), DbError> {
    sqlx::query(
        "UPDATE siem_export SET failures = least(failures, 1000000) + 1, last_error_code = $1,
             next_attempt_at = now() + make_interval(secs => $2)",
    )
    .bind(code)
    .bind(f64::from(delay_seconds))
    .execute(connection)
    .await?;
    Ok(())
}

/// The receiver refused a batch: try again at once with at most `batch_size` rows.
pub async fn mark_split(
    connection: &mut PgConnection,
    code: &str,
    batch_size: i32,
) -> Result<(), DbError> {
    sqlx::query(
        "UPDATE siem_export SET batch_size = $2, last_error_code = $1, next_attempt_at = now()",
    )
    .bind(code)
    .bind(batch_size)
    .execute(connection)
    .await?;
    Ok(())
}

/// The receiver refused this one row: remove and count it. The delay grows while nothing gets through, so a
/// destination that refuses everything loses rows slowly.
pub async fn mark_rejected(
    connection: &mut PgConnection,
    id: i64,
    code: &str,
    delay_seconds: i32,
) -> Result<(), DbError> {
    sqlx::query("DELETE FROM siem_outbox WHERE id = $1")
        .bind(id)
        .execute(&mut *connection)
        .await?;
    sqlx::query("UPDATE siem_export SET rejected = rejected + 1, batch_size = DEFAULT")
        .execute(&mut *connection)
        .await?;
    mark_failed(connection, code, delay_seconds).await
}

/// Audit events of every project with an id above `after`, oldest first, for the NDJSON export. Each object has
/// an `id`; the last one is the next `after`.
///
/// Ids are taken before commit, so a lower id can appear after a higher one. The short table lock waits for
/// writers in flight, after which no id at or below the newest one can still appear.
pub async fn audit_events_after(
    pool: &PgPool,
    after: i64,
    limit: i64,
) -> Result<Vec<Value>, DbError> {
    let mut transaction = pool.begin().await?;
    sqlx::query("SET LOCAL lock_timeout = '2s'")
        .execute(&mut *transaction)
        .await?;
    sqlx::query("LOCK TABLE audit_events IN SHARE MODE")
        .execute(&mut *transaction)
        .await?;
    let newest: i64 = sqlx::query_scalar("SELECT COALESCE(max(id), 0) FROM audit_events")
        .fetch_one(&mut *transaction)
        .await?;
    transaction.commit().await?;
    Ok(sqlx::query_scalar(
        "SELECT siem_audit_event(e) || jsonb_build_object('id', e.id) FROM audit_events e
         WHERE e.id > $1 AND e.id <= $2 ORDER BY e.id LIMIT $3",
    )
    .bind(after)
    .bind(newest)
    .bind(limit)
    .fetch_all(pool)
    .await?)
}
