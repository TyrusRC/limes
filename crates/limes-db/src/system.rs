//! Instance-wide state for the global administrator: registered workers and the job queue. Job payloads are never
//! read.

use sqlx::PgPool;

use crate::DbError;

/// A worker heartbeats every 15 seconds; after this long without one it is shown as offline.
const OFFLINE_AFTER_SECONDS: i32 = 60;
const DEAD_JOBS_SHOWN: i64 = 50;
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
pub struct DeadJob {
    pub id: i64,
    pub kind: String,
    pub project: String,
    pub attempts: i32,
    pub error: String,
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

pub async fn job_counts(pool: &PgPool) -> Result<Vec<JobCount>, DbError> {
    Ok(sqlx::query_as(
        "SELECT queue, status, count(*) AS count FROM jobs GROUP BY queue, status ORDER BY queue, status",
    )
    .fetch_all(pool)
    .await?)
}

/// The most recent jobs that used up their attempts.
pub async fn dead_jobs(pool: &PgPool) -> Result<Vec<DeadJob>, DbError> {
    Ok(sqlx::query_as(
        "SELECT j.id, j.kind, COALESCE(p.slug, '') AS project, j.attempts,
                left(COALESCE(j.last_error, ''), $1) AS error
         FROM jobs j LEFT JOIN projects p ON p.id = j.project_id
         WHERE j.status = 'dead' ORDER BY j.id DESC LIMIT $2",
    )
    .bind(ERROR_SHOWN_CHARS)
    .bind(DEAD_JOBS_SHOWN)
    .fetch_all(pool)
    .await?)
}
