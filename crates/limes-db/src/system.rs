//! Instance-wide state for the global administrator: registered workers and the job queue. Job payloads are never
//! read.

use sqlx::PgPool;

use crate::DbError;

/// A worker heartbeats every 15 seconds; after this long without one it is shown as offline.
const OFFLINE_AFTER_SECONDS: i32 = 60;
const FAILED_JOBS_SHOWN: i64 = 50;
const ERROR_SHOWN_CHARS: i32 = 300;

#[derive(Debug, sqlx::FromRow)]
pub struct Worker {
    pub name: String,
    pub version: String,
    pub queues: String,
    pub slots: i32,
    pub online: bool,
    pub last_heartbeat: String,
}

#[derive(Debug, sqlx::FromRow)]
pub struct JobCount {
    pub queue: String,
    pub status: String,
    pub count: i64,
}

#[derive(Debug, sqlx::FromRow)]
pub struct FailedJob {
    pub id: i64,
    pub kind: String,
    pub status: String,
    pub project: String,
    pub attempts: i32,
    pub error: String,
    pub finished_at: String,
}

pub async fn workers(pool: &PgPool) -> Result<Vec<Worker>, DbError> {
    Ok(sqlx::query_as(
        "SELECT name, version, array_to_string(queues, ', ') AS queues, slots,
                last_heartbeat_at > now() - make_interval(secs => $1) AS online,
                to_char(last_heartbeat_at AT TIME ZONE 'UTC', 'YYYY-MM-DD HH24:MI:SS \"UTC\"') AS last_heartbeat
         FROM workers WHERE revoked_at IS NULL ORDER BY name",
    )
    .bind(f64::from(OFFLINE_AFTER_SECONDS))
    .fetch_all(pool)
    .await?)
}

/// Whether any worker is alive. Without one, scans, monitoring and reports only queue up.
pub async fn has_online_worker(pool: &PgPool) -> Result<bool, DbError> {
    Ok(sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM workers WHERE revoked_at IS NULL
                        AND last_heartbeat_at > now() - make_interval(secs => $1))",
    )
    .bind(f64::from(OFFLINE_AFTER_SECONDS))
    .fetch_one(pool)
    .await?)
}

pub async fn job_counts(pool: &PgPool) -> Result<Vec<JobCount>, DbError> {
    Ok(sqlx::query_as(
        "SELECT queue, status, count(*) AS count FROM jobs GROUP BY queue, status ORDER BY queue, status",
    )
    .fetch_all(pool)
    .await?)
}

/// The most recent jobs that ended in an error: `failed` at once, or `dead` after the last attempt.
pub async fn failed_jobs(pool: &PgPool) -> Result<Vec<FailedJob>, DbError> {
    Ok(sqlx::query_as(
        "SELECT j.id, j.kind, j.status, COALESCE(p.slug, '') AS project, j.attempts,
                left(COALESCE(j.last_error, ''), $1) AS error,
                COALESCE(to_char(j.finished_at AT TIME ZONE 'UTC', 'YYYY-MM-DD HH24:MI \"UTC\"'), '') AS finished_at
         FROM jobs j LEFT JOIN projects p ON p.id = j.project_id
         WHERE j.status IN ('failed', 'dead') ORDER BY j.id DESC LIMIT $2",
    )
    .bind(ERROR_SHOWN_CHARS)
    .bind(FAILED_JOBS_SHOWN)
    .fetch_all(pool)
    .await?)
}
