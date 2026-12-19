//! The daily `retention.sweep` job: deletes expired rows (see `limes_db::retention`).

use crate::error::PipelineError;
use limes_jobs::{FailureKind, Job, NewJob, Queue};
use sqlx::PgPool;
use std::time::{Duration, SystemTime};

pub const RETENTION_JOB_KIND: &str = "retention.sweep";
/// The job belongs to no project; the queue needs a project id, so it carries this one.
const NO_PROJECT: i64 = 0;
const SWEEP_INTERVAL: Duration = Duration::from_secs(24 * 3600);
/// Low priority: housekeeping yields to scans and alert deliveries.
const JOB_PRIORITY: i16 = -10;
const MAX_ATTEMPTS: i32 = 3;
/// Serialises the "was one queued lately?" check across workers.
const ENQUEUE_LOCK: i64 = 0x6c69_6d65_7352_6574; // "limesRet"

pub(crate) fn is_retention_kind(kind: &str) -> bool {
    kind == RETENTION_JOB_KIND
}

/// Queues the sweep unless one was queued in the last 24 hours (done or not), so it runs about once a day however
/// many workers tick. Returns the job id when one was queued.
pub async fn enqueue_retention_sweep(pool: &PgPool) -> Result<Option<i64>, PipelineError> {
    let mut transaction = pool.begin().await?;
    sqlx::query("SELECT pg_advisory_xact_lock($1)")
        .bind(ENQUEUE_LOCK)
        .execute(&mut *transaction)
        .await?;
    let recent: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM jobs WHERE kind = $1 AND created_at > now() - make_interval(secs => $2))",
    )
    .bind(RETENTION_JOB_KIND)
    .bind(SWEEP_INTERVAL.as_secs_f64())
    .fetch_one(&mut *transaction)
    .await?;
    if recent {
        return Ok(None);
    }
    let mut job = NewJob::new(Queue::Io, RETENTION_JOB_KIND, NO_PROJECT);
    job.priority = JOB_PRIORITY;
    job.max_attempts = MAX_ATTEMPTS;
    job.dedupe_key = Some(RETENTION_JOB_KIND.to_owned());
    let id = limes_jobs::enqueue(&mut *transaction, &job).await?;
    transaction.commit().await?;
    Ok(id)
}

/// Runs one claimed sweep and completes or fails its queue row.
pub(crate) async fn run_retention_job(pool: &PgPool, worker_name: &str, job: &Job) {
    let outcome = match limes_db::retention::sweep(pool, SystemTime::now()).await {
        Ok(report) => {
            for (class, count) in &report.deleted {
                tracing::info!(class, count, "retention sweep");
            }
            tracing::info!(total = report.total(), "retention sweep finished");
            limes_jobs::complete(pool, job.id, worker_name)
                .await
                .map(|_| ())
        }
        Err(error) => {
            tracing::error!(job_id = job.id, %error, "retention sweep failed");
            limes_jobs::fail(
                pool,
                job.id,
                worker_name,
                "retention sweep failed",
                FailureKind::Transient,
            )
            .await
            .map(|_| ())
        }
    };
    if let Err(error) = outcome {
        tracing::error!(job_id = job.id, %error, "could not record the end of a retention job");
    }
}
