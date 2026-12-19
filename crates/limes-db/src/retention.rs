//! Retention: deletes expired rows, class by class, in small batches.
//!
//! The periods are the plan's (section 4.2 and decision 8) except where noted. Each class is one statement that
//! deletes at most [`BATCH_SIZE`] rows chosen by age, repeated until a batch comes back short, so no statement holds
//! locks for long and a sweep that is interrupted or run twice does no harm. Rows are chosen by time alone: every
//! project's rows age by the same rule, and a cascade follows only the composite foreign keys of the row deleted.

use crate::DbError;
use sqlx::PgPool;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const SECONDS_PER_DAY: u64 = 86_400;

/// `finding_sightings` ("found again in run N"): plan 4.2.
pub const FINDING_SIGHTINGS_DAYS: u64 = 180;
/// `change_events` and, through the foreign keys, their notifications and deliveries: plan 4.2.
pub const CHANGE_EVENTS_DAYS: u64 = 400;
/// `command_logs`.
pub const COMMAND_LOGS_DAYS: u64 = 90;
/// The `mcp.*` and `api.*` call records of `audit_events`: plan 4.2. Access changes are never deleted.
pub const CALL_AUDIT_DAYS: u64 = 90;
/// Closed intervals of `asset_fact_history` (24 months): plan decision 8.
pub const FACT_HISTORY_DAYS: u64 = 730;
/// Deliveries that were sent. The plan sets no period; a month is enough to see what an integration received.
pub const SENT_DELIVERIES_DAYS: u64 = 30;
/// `report_runs`. The plan sets no period; they are kept as long as the events they summarise.
pub const REPORT_RUNS_DAYS: u64 = CHANGE_EVENTS_DAYS;

/// Rows per delete statement.
pub const BATCH_SIZE: i64 = 5_000;
/// Batches per class per sweep, so one class cannot keep a sweep busy forever; the rest waits for tomorrow.
const MAX_BATCHES_PER_CLASS: u32 = 2_000;

struct Class {
    name: &'static str,
    /// Rows older than this are deleted; `None` for sessions, which carry their own expiry.
    days: Option<u64>,
    /// `$1` is the cutoff (epoch seconds), `$2` the batch size.
    sql: &'static str,
}

const CLASSES: &[Class] = &[
    Class {
        name: "finding_sightings",
        days: Some(FINDING_SIGHTINGS_DAYS),
        sql: "DELETE FROM finding_sightings WHERE id IN (
                  SELECT id FROM finding_sightings WHERE seen_at < to_timestamp($1) ORDER BY seen_at LIMIT $2)",
    },
    Class {
        name: "change_events",
        days: Some(CHANGE_EVENTS_DAYS),
        sql: "DELETE FROM change_events WHERE id IN (
                  SELECT id FROM change_events WHERE created_at < to_timestamp($1) ORDER BY created_at LIMIT $2)",
    },
    Class {
        name: "command_logs",
        days: Some(COMMAND_LOGS_DAYS),
        sql: "DELETE FROM command_logs WHERE id IN (
                  SELECT id FROM command_logs WHERE started_at < to_timestamp($1) ORDER BY started_at LIMIT $2)",
    },
    Class {
        name: "call_audit",
        days: Some(CALL_AUDIT_DAYS),
        sql: "DELETE FROM audit_events WHERE id IN (
                  SELECT id FROM audit_events
                  WHERE (action LIKE 'mcp.%' OR action LIKE 'api.%') AND at < to_timestamp($1)
                  ORDER BY at LIMIT $2)",
    },
    Class {
        name: "asset_fact_history",
        days: Some(FACT_HISTORY_DAYS),
        sql: "DELETE FROM asset_fact_history WHERE id IN (
                  SELECT id FROM asset_fact_history WHERE valid_to < to_timestamp($1) ORDER BY valid_to LIMIT $2)",
    },
    Class {
        name: "sent_deliveries",
        days: Some(SENT_DELIVERIES_DAYS),
        sql: "DELETE FROM deliveries WHERE id IN (
                  SELECT id FROM deliveries WHERE status = 'sent' AND sent_at < to_timestamp($1)
                  ORDER BY sent_at LIMIT $2)",
    },
    Class {
        name: "report_runs",
        days: Some(REPORT_RUNS_DAYS),
        sql: "DELETE FROM report_runs WHERE id IN (
                  SELECT id FROM report_runs WHERE generated_at < to_timestamp($1) ORDER BY generated_at LIMIT $2)",
    },
    Class {
        name: "expired_sessions",
        days: None,
        sql: "DELETE FROM sessions WHERE id_hash IN (
                  SELECT id_hash FROM sessions WHERE expires_at < to_timestamp($1) LIMIT $2)",
    },
];

/// How many rows one sweep deleted from each class, in a fixed order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SweepReport {
    pub deleted: Vec<(&'static str, u64)>,
}

impl SweepReport {
    pub fn total(&self) -> u64 {
        self.deleted.iter().map(|(_, count)| count).sum()
    }
}

fn epoch_seconds(time: SystemTime) -> f64 {
    time.duration_since(UNIX_EPOCH)
        .unwrap_or(Duration::ZERO)
        .as_secs_f64()
}

/// Deletes every class's expired rows as of `now`.
pub async fn sweep(pool: &PgPool, now: SystemTime) -> Result<SweepReport, DbError> {
    let now_seconds = epoch_seconds(now);
    let mut deleted = Vec::with_capacity(CLASSES.len());
    for class in CLASSES {
        let cutoff = match class.days {
            Some(days) => now_seconds - (days * SECONDS_PER_DAY) as f64,
            None => now_seconds,
        };
        let mut total = 0_u64;
        for _ in 0..MAX_BATCHES_PER_CLASS {
            let removed = sqlx::query(class.sql)
                .bind(cutoff)
                .bind(BATCH_SIZE)
                .execute(pool)
                .await?
                .rows_affected();
            total += removed;
            if removed < BATCH_SIZE as u64 {
                break;
            }
        }
        deleted.push((class.name, total));
    }
    Ok(SweepReport { deleted })
}
