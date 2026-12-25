//! Instance-wide state for the global administrator: registered workers and the job queue. Job payloads are never
//! shown; only a retried delivery reads which delivery it sends.

use sqlx::{Connection, PgConnection, PgPool};

use crate::{DbError, scans::RETRY_MAX_AGE_DAYS};

/// A worker heartbeats every 15 seconds; after this long without one it is shown as offline.
const OFFLINE_AFTER_SECONDS: i32 = 60;
/// Two missed heartbeats: still counted as online elsewhere, but worth a look.
const STALE_AFTER_SECONDS: i32 = 30;
/// How far back a worker's failures are listed and counted.
pub const WORKER_FAILURE_DAYS: i32 = 7;
const WORKER_JOBS_SHOWN: i64 = 50;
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
    pub can_retry: bool,
}

/// What retrying a failed job needs to know.
#[derive(Debug, sqlx::FromRow)]
pub struct DeadJob {
    pub kind: String,
    pub project_id: i64,
    pub run_id: Option<i64>,
}

/// Jobs that can simply run again: each reads what it may still do from the database when it runs. Scan steps are
/// not among them; they are retried as a new run.
const REQUEUEABLE_KINDS: [&str; 6] = [
    "notify.deliver",
    "report.generate",
    "monitor.ct",
    "monitor.dns",
    "graph.evaluate_combinations",
    "retention.sweep",
];
/// A delivery older than this is given up on by the sender, so it is not offered again.
const DELIVERY_RETRY_HOURS: i32 = 24;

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

/// A worker with what it is doing now and what failed on it lately.
#[derive(Debug, sqlx::FromRow)]
pub struct WorkerStatus {
    pub id: i64,
    pub name: String,
    pub version: String,
    pub queues: String,
    pub slots: i32,
    /// `online`, `stale` or `offline`.
    pub state: String,
    pub last_heartbeat: String,
    pub registered_at: String,
    pub running: i64,
    pub failed: i64,
}

/// A job a worker runs or failed. No payload. `project` and `run_id` are empty unless the viewer may see the project,
/// and `error` is empty unless the viewer may see the project or the job belongs to the instance (`instance`).
#[derive(Debug, sqlx::FromRow)]
pub struct WorkerJob {
    pub id: i64,
    pub kind: String,
    pub status: String,
    pub project: String,
    pub instance: bool,
    pub run_id: Option<i64>,
    pub attempts: i32,
    pub error: String,
    pub at: String,
}

/// All workers, or only the one with `id`.
pub async fn worker_statuses(pool: &PgPool, id: Option<i64>) -> Result<Vec<WorkerStatus>, DbError> {
    Ok(sqlx::query_as(
        "SELECT w.id, w.name, w.version, array_to_string(w.queues, ', ') AS queues, w.slots,
                CASE WHEN w.last_heartbeat_at > now() - make_interval(secs => $1) THEN 'online'
                     WHEN w.last_heartbeat_at > now() - make_interval(secs => $2) THEN 'stale'
                     ELSE 'offline' END AS state,
                to_char(w.last_heartbeat_at AT TIME ZONE 'UTC', 'YYYY-MM-DD HH24:MI:SS \"UTC\"') AS last_heartbeat,
                to_char(w.registered_at AT TIME ZONE 'UTC', 'YYYY-MM-DD HH24:MI \"UTC\"') AS registered_at,
                (SELECT count(*) FROM jobs j WHERE j.status = 'running' AND j.worker_id = w.name) AS running,
                (SELECT count(*) FROM jobs j WHERE j.status IN ('failed', 'dead') AND j.claimed_by = w.name
                    AND j.finished_at > now() - make_interval(days => $3)) AS failed
         FROM workers w WHERE w.revoked_at IS NULL AND ($4::bigint IS NULL OR w.id = $4) ORDER BY w.name",
    )
    .bind(f64::from(STALE_AFTER_SECONDS))
    .bind(f64::from(OFFLINE_AFTER_SECONDS))
    .bind(WORKER_FAILURE_DAYS)
    .bind(id)
    .fetch_all(pool)
    .await?)
}

/// The jobs the worker holds now. `member` limits the projects named to those of that user; `None` names all.
pub async fn worker_running_jobs(
    pool: &PgPool,
    worker: &str,
    member: Option<i64>,
) -> Result<Vec<WorkerJob>, DbError> {
    Ok(sqlx::query_as(
        "SELECT j.id, j.kind, j.status, COALESCE(p.slug, '') AS project, j.project_id = 0 AS instance,
                CASE WHEN p.id IS NULL THEN NULL ELSE j.run_id END AS run_id, j.attempts, '' AS error,
                to_char(j.created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD HH24:MI \"UTC\"') AS at
         FROM jobs j
         LEFT JOIN projects p ON p.id = j.project_id AND ($2::bigint IS NULL OR EXISTS (
             SELECT 1 FROM project_members m WHERE m.project_id = p.id AND m.user_id = $2))
         WHERE j.status = 'running' AND j.worker_id = $1 ORDER BY j.id LIMIT $3",
    )
    .bind(worker)
    .bind(member)
    .bind(WORKER_JOBS_SHOWN)
    .fetch_all(pool)
    .await?)
}

/// The jobs last claimed by the worker that ended in an error in the last [`WORKER_FAILURE_DAYS`] days, newest first.
pub async fn worker_failed_jobs(
    pool: &PgPool,
    worker: &str,
    member: Option<i64>,
) -> Result<Vec<WorkerJob>, DbError> {
    Ok(sqlx::query_as(
        "SELECT j.id, j.kind, j.status, COALESCE(p.slug, '') AS project, j.project_id = 0 AS instance,
                CASE WHEN p.id IS NULL THEN NULL ELSE j.run_id END AS run_id, j.attempts,
                CASE WHEN $2::bigint IS NULL OR p.id IS NOT NULL OR j.project_id = 0
                     THEN left(COALESCE(j.last_error, ''), $5) ELSE '' END AS error,
                to_char(j.finished_at AT TIME ZONE 'UTC', 'YYYY-MM-DD HH24:MI \"UTC\"') AS at
         FROM jobs j
         LEFT JOIN projects p ON p.id = j.project_id AND ($2::bigint IS NULL OR EXISTS (
             SELECT 1 FROM project_members m WHERE m.project_id = p.id AND m.user_id = $2))
         WHERE j.status IN ('failed', 'dead') AND j.claimed_by = $1
           AND j.finished_at > now() - make_interval(days => $4)
         ORDER BY j.finished_at DESC, j.id DESC LIMIT $3",
    )
    .bind(worker)
    .bind(member)
    .bind(WORKER_JOBS_SHOWN)
    .bind(WORKER_FAILURE_DAYS)
    .bind(ERROR_SHOWN_CHARS)
    .fetch_all(pool)
    .await?)
}

/// Whether any worker of the instance is alive; remote ones only scan their zone. Without one, scans, monitoring and reports only queue up.
pub async fn has_online_worker(pool: &PgPool) -> Result<bool, DbError> {
    Ok(sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM workers WHERE revoked_at IS NULL AND kind = 'local'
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
                COALESCE(to_char(j.finished_at AT TIME ZONE 'UTC', 'YYYY-MM-DD HH24:MI \"UTC\"'), '') AS finished_at,
                COALESCE(j.kind = ANY($3) AND j.finished_at > now() - make_interval(days => $4), false)
                OR (j.kind LIKE 'stage.%' AND EXISTS (
                    SELECT 1 FROM scan_runs r WHERE r.project_id = j.project_id AND r.id = j.run_id
                        AND r.status IN ('failed', 'partial') AND r.root_asset_id IS NOT NULL
                        AND r.finished_at > now() - make_interval(days => $4)
                        AND EXISTS (SELECT 1 FROM scan_jobs s WHERE s.project_id = r.project_id
                                    AND s.run_id = r.id AND s.status = 'failed')
                        AND NOT EXISTS (SELECT 1 FROM scan_runs n WHERE n.project_id = r.project_id
                                        AND n.root_asset_id = r.root_asset_id AND n.id > r.id))) AS can_retry
         FROM jobs j LEFT JOIN projects p ON p.id = j.project_id
         WHERE j.status IN ('failed', 'dead') ORDER BY j.id DESC LIMIT $2",
    )
    .bind(ERROR_SHOWN_CHARS)
    .bind(FAILED_JOBS_SHOWN)
    .bind(&REQUEUEABLE_KINDS[..])
    .bind(RETRY_MAX_AGE_DAYS)
    .fetch_all(pool)
    .await?)
}

/// The job `id`, when it ended in an error.
pub async fn find_dead_job(pool: &PgPool, id: i64) -> Result<Option<DeadJob>, DbError> {
    Ok(sqlx::query_as(
        "SELECT kind, project_id, run_id FROM jobs WHERE id = $1 AND status IN ('failed', 'dead')",
    )
    .bind(id)
    .fetch_optional(pool)
    .await?)
}

/// Puts a failed job back in the queue with all its attempts. `false` when its kind cannot run again like this, the
/// job ended more than 7 days ago, the same work is already queued, or its delivery is sent, gone or too old. Nothing
/// changes then, also inside a transaction of the caller.
pub async fn requeue_job(connection: &mut PgConnection, id: i64) -> Result<bool, DbError> {
    let mut transaction = connection.begin().await?;
    let requeued: Option<(String, i64, Option<i64>)> = sqlx::query_as(
        "UPDATE jobs j SET status = 'queued', attempts = 0, run_at = now(), finished_at = NULL,
                cancel_requested = false, last_error = NULL, worker_id = NULL, lease_until = NULL
         WHERE id = $1 AND status IN ('failed', 'dead') AND kind = ANY($2)
           AND finished_at > now() - make_interval(days => $3)
           AND NOT EXISTS (SELECT 1 FROM jobs a WHERE a.dedupe_key = j.dedupe_key
                           AND a.status IN ('queued', 'running'))
         RETURNING kind, project_id, (payload ->> 'delivery_id')::bigint",
    )
    .bind(id)
    .bind(&REQUEUEABLE_KINDS[..])
    .bind(RETRY_MAX_AGE_DAYS)
    .fetch_optional(&mut *transaction)
    .await?;
    let Some((kind, project_id, delivery_id)) = requeued else {
        return Ok(false);
    };
    // The sender skips a delivery it gave up on, so that is reopened together with its job.
    if kind == "notify.deliver" {
        let reopened = sqlx::query(
            "UPDATE deliveries SET status = 'retrying', next_attempt_at = now()
             WHERE id = $1 AND project_id = $2 AND status <> 'sent'
               AND created_at > now() - make_interval(hours => $3)",
        )
        .bind(delivery_id)
        .bind(project_id)
        .bind(DELIVERY_RETRY_HOURS)
        .execute(&mut *transaction)
        .await?;
        if reopened.rows_affected() == 0 {
            return Ok(false);
        }
    }
    sqlx::query("SELECT pg_notify('limes_jobs', queue) FROM jobs WHERE id = $1")
        .bind(id)
        .execute(&mut *transaction)
        .await?;
    transaction.commit().await?;
    Ok(true)
}
