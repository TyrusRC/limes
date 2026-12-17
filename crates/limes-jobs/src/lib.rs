//! The Postgres job queue: leases, dedupe keys, per-project caps, cancel-by-run and transactional enqueue.
//!
//! Every function takes the pool or an open transaction, so enqueueing can share a transaction with the domain
//! change that causes it: if the transaction rolls back, the job never existed and no wake-up is sent.

mod queue;

pub use queue::{
    ClaimOptions, FailureKind, Job, LeaseState, NewJob, Queue, WAKE_UP_CHANNEL, cancel_run, claim,
    complete, enqueue, extend_lease, fail, listen, reap,
};

/// The migrations that create the queue's tables.
pub static MIGRATOR: sqlx::migrate::Migrator = sqlx::migrate!();

#[derive(Debug, thiserror::Error)]
pub enum JobsError {
    #[error("database error: {0}")]
    Database(#[from] sqlx::Error),
}
