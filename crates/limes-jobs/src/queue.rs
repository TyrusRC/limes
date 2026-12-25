use crate::JobsError;
use sqlx::postgres::PgListener;
use sqlx::{PgExecutor, PgPool};

/// The channel workers LISTEN on; payload is the queue name.
pub const WAKE_UP_CHANNEL: &str = "limes_jobs";
const MAX_BACKOFF_SECONDS: i64 = 30 * 60;
const BASE_BACKOFF_SECONDS: i64 = 30;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Queue {
    Scan,
    Io,
    /// Scans of internal zones, claimed only on behalf of an enrolled remote worker.
    Remote,
}

impl Queue {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Scan => "scan",
            Self::Io => "io",
            Self::Remote => "remote",
        }
    }
}

#[derive(Debug, Clone)]
pub struct NewJob {
    pub queue: Queue,
    pub kind: String,
    pub payload: serde_json::Value,
    pub project_id: i64,
    pub run_id: Option<i64>,
    pub priority: i16,
    pub max_attempts: i32,
    pub dedupe_key: Option<String>,
    /// Do not run before this many seconds from now.
    pub delay_seconds: i32,
}

impl NewJob {
    pub fn new(queue: Queue, kind: &str, project_id: i64) -> Self {
        Self {
            queue,
            kind: kind.to_owned(),
            payload: serde_json::json!({}),
            project_id,
            run_id: None,
            priority: 0,
            max_attempts: 3,
            dedupe_key: None,
            delay_seconds: 0,
        }
    }
}

#[derive(Debug, Clone, sqlx::FromRow)]
pub struct Job {
    pub id: i64,
    pub queue: String,
    pub kind: String,
    pub payload: serde_json::Value,
    pub project_id: i64,
    pub run_id: Option<i64>,
    pub attempts: i32,
    pub max_attempts: i32,
}

#[derive(Debug, Clone)]
pub struct ClaimOptions {
    pub worker_id: String,
    pub batch: i64,
    pub lease_seconds: i32,
    /// At most this many running jobs per project in the queue (counting the ones claimed now).
    pub per_project_cap: i64,
}

/// Inserts a job and, in the same statement, schedules a wake-up that is delivered when the transaction commits.
/// Returns `None` when an active job with the same dedupe key already exists.
pub async fn enqueue(
    executor: impl PgExecutor<'_>,
    job: &NewJob,
) -> Result<Option<i64>, JobsError> {
    let id = sqlx::query_scalar(
        "WITH inserted AS (
             INSERT INTO jobs (queue, kind, payload, project_id, run_id, priority, max_attempts, dedupe_key, run_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, now() + make_interval(secs => $9))
             ON CONFLICT (dedupe_key) WHERE dedupe_key IS NOT NULL AND status IN ('queued', 'running') DO NOTHING
             RETURNING id)
         SELECT inserted.id FROM inserted, LATERAL (SELECT pg_notify($10, $1)) AS wake_up",
    )
    .bind(job.queue.as_str())
    .bind(&job.kind)
    .bind(&job.payload)
    .bind(job.project_id)
    .bind(job.run_id)
    .bind(job.priority)
    .bind(job.max_attempts)
    .bind(&job.dedupe_key)
    .bind(f64::from(job.delay_seconds))
    .bind(WAKE_UP_CHANNEL)
    .fetch_optional(executor)
    .await?;
    Ok(id)
}

/// Claims up to `options.batch` runnable jobs, highest priority first, never exceeding the per-project cap.
///
/// Claims on one queue are serialised by a transaction-level advisory lock so the cap is exact; a claim is a short
/// statement, so this costs nothing at our scale.
pub async fn claim(
    pool: &PgPool,
    queue: Queue,
    options: &ClaimOptions,
) -> Result<Vec<Job>, JobsError> {
    claim_kinds(pool, queue, &[], options).await
}

/// Like [`claim`], restricted to the given job kinds (all kinds when empty). A process that shares a queue with
/// another must name its kinds, or it takes, and fails, the other one's jobs.
pub async fn claim_kinds(
    pool: &PgPool,
    queue: Queue,
    kinds: &[&str],
    options: &ClaimOptions,
) -> Result<Vec<Job>, JobsError> {
    let mut transaction = pool.begin().await?;
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended('limes_jobs_claim:' || $1, 0))")
        .bind(queue.as_str())
        .execute(&mut *transaction)
        .await?;
    let jobs = sqlx::query_as::<_, Job>(
        "WITH running AS (
             SELECT project_id, count(*) AS active FROM jobs WHERE queue = $1 AND status = 'running' GROUP BY project_id),
         ranked AS (
             SELECT j.id, COALESCE(r.active, 0)
                          + row_number() OVER (PARTITION BY j.project_id ORDER BY j.priority DESC, j.run_at, j.id) AS position
             FROM jobs j LEFT JOIN running r USING (project_id)
             WHERE j.queue = $1 AND j.status = 'queued' AND j.run_at <= now()
               AND (cardinality($6::text[]) = 0 OR j.kind = ANY($6))),
         picked AS (
             SELECT j.id FROM jobs j JOIN ranked USING (id)
             WHERE ranked.position <= $2
             ORDER BY j.priority DESC, j.run_at, j.id
             LIMIT $3
             FOR UPDATE OF j SKIP LOCKED)
         UPDATE jobs SET status = 'running', worker_id = $4, claimed_by = $4, attempts = attempts + 1,
                         lease_until = now() + make_interval(secs => $5)
         FROM picked WHERE jobs.id = picked.id
         RETURNING jobs.id, jobs.queue, jobs.kind, jobs.payload, jobs.project_id, jobs.run_id, jobs.attempts, jobs.max_attempts",
    )
    .bind(queue.as_str())
    .bind(options.per_project_cap)
    .bind(options.batch)
    .bind(&options.worker_id)
    .bind(f64::from(options.lease_seconds))
    .bind(kinds)
    .fetch_all(&mut *transaction)
    .await?;
    transaction.commit().await?;
    Ok(jobs)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LeaseState {
    Extended,
    /// The lease was extended but Stop was requested: the worker should cancel the job.
    CancelRequested,
    /// The job is no longer this worker's (reaped, cancelled or finished): stop working on it.
    Lost,
}

pub async fn extend_lease(
    executor: impl PgExecutor<'_>,
    job_id: i64,
    worker_id: &str,
    lease_seconds: i32,
) -> Result<LeaseState, JobsError> {
    let cancel_requested: Option<bool> = sqlx::query_scalar(
        "UPDATE jobs SET lease_until = GREATEST(lease_until, now() + make_interval(secs => $3))
         WHERE id = $1 AND worker_id = $2 AND status = 'running' RETURNING cancel_requested",
    )
    .bind(job_id)
    .bind(worker_id)
    .bind(f64::from(lease_seconds))
    .fetch_optional(executor)
    .await?;
    Ok(match cancel_requested {
        None => LeaseState::Lost,
        Some(true) => LeaseState::CancelRequested,
        Some(false) => LeaseState::Extended,
    })
}

/// Marks a running job done. `false` means the worker no longer owned it.
pub async fn complete(
    executor: impl PgExecutor<'_>,
    job_id: i64,
    worker_id: &str,
) -> Result<bool, JobsError> {
    let result = sqlx::query(
        "UPDATE jobs SET status = 'done', lease_until = NULL, finished_at = now()
         WHERE id = $1 AND worker_id = $2 AND status = 'running'",
    )
    .bind(job_id)
    .bind(worker_id)
    .execute(executor)
    .await?;
    Ok(result.rows_affected() == 1)
}

/// Marks a running job cancelled because Stop was requested. `false` means the worker no longer owned it.
pub async fn mark_cancelled(
    executor: impl PgExecutor<'_>,
    job_id: i64,
    worker_id: &str,
) -> Result<bool, JobsError> {
    let result = sqlx::query(
        "UPDATE jobs SET status = 'cancelled', lease_until = NULL, finished_at = now()
         WHERE id = $1 AND worker_id = $2 AND status = 'running'",
    )
    .bind(job_id)
    .bind(worker_id)
    .execute(executor)
    .await?;
    Ok(result.rows_affected() == 1)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FailureKind {
    /// Retried with exponential backoff and jitter until `max_attempts`, then `dead`.
    Transient,
    /// Not retried: `failed`.
    Permanent,
}

pub async fn fail(
    executor: impl PgExecutor<'_>,
    job_id: i64,
    worker_id: &str,
    error: &str,
    kind: FailureKind,
) -> Result<bool, JobsError> {
    let retry = kind == FailureKind::Transient;
    let result = sqlx::query(
        "UPDATE jobs SET
             status = CASE WHEN NOT $4 THEN 'failed' WHEN attempts >= max_attempts THEN 'dead' ELSE 'queued' END,
             run_at = CASE WHEN $4 AND attempts < max_attempts
                           THEN now() + make_interval(secs => LEAST($6::float8, $5::float8 * power(2, attempts - 1))
                                                              * (0.5 + random() * 0.5))
                           ELSE run_at END,
             finished_at = CASE WHEN $4 AND attempts < max_attempts THEN NULL ELSE now() END,
             lease_until = NULL, worker_id = NULL, last_error = $3
         WHERE id = $1 AND worker_id = $2 AND status = 'running'",
    )
    .bind(job_id)
    .bind(worker_id)
    .bind(error)
    .bind(retry)
    .bind(BASE_BACKOFF_SECONDS as f64)
    .bind(MAX_BACKOFF_SECONDS as f64)
    .execute(executor)
    .await?;
    Ok(result.rows_affected() == 1)
}

/// Returns jobs whose lease expired to the queue (or to `dead` when out of attempts, `cancelled` when Stop was
/// requested). Returns how many were moved.
pub async fn reap(executor: impl PgExecutor<'_>) -> Result<u64, JobsError> {
    let result = sqlx::query(
        "UPDATE jobs SET
             status = CASE WHEN cancel_requested THEN 'cancelled' WHEN attempts >= max_attempts THEN 'dead' ELSE 'queued' END,
             finished_at = CASE WHEN cancel_requested OR attempts >= max_attempts THEN now() ELSE NULL END,
             lease_until = NULL, worker_id = NULL, last_error = 'lease expired'
         WHERE status = 'running' AND lease_until < now()",
    )
    .execute(executor)
    .await?;
    Ok(result.rows_affected())
}

/// Stop for one run: queued jobs are cancelled at once, running ones are flagged and learn of it at their next
/// lease extension. Returns `(cancelled, signalled)`.
pub async fn cancel_run(
    executor: impl PgExecutor<'_>,
    run_id: i64,
) -> Result<(i64, i64), JobsError> {
    let counts: (i64, i64) = sqlx::query_as(
        "WITH cancelled AS (
             UPDATE jobs SET status = 'cancelled', finished_at = now()
             WHERE run_id = $1 AND status = 'queued' RETURNING 1),
         signalled AS (
             UPDATE jobs SET cancel_requested = true
             WHERE run_id = $1 AND status = 'running' RETURNING 1)
         SELECT (SELECT count(*) FROM cancelled), (SELECT count(*) FROM signalled)",
    )
    .bind(run_id)
    .fetch_one(executor)
    .await?;
    Ok(counts)
}

/// A dedicated connection subscribed to the wake-up channel. Wait on `recv()`; also poll on a timer as a safety net.
pub async fn listen(pool: &PgPool) -> Result<PgListener, JobsError> {
    let mut listener = PgListener::connect_with(pool).await?;
    listener.listen(WAKE_UP_CHANNEL).await?;
    Ok(listener)
}
