//! The scan pipeline: the worker runtime that claims stage jobs, runs the scanner tools under `limes-exec`,
//! streams their output into the inventory in transactional batches, and moves a run from stage to stage.
//!
//! - Stages: discovery (subfinder), resolve (dnsx), network (groma, then optionally nmap for the services groma could not identify), probe (httpx), checks (pure checks over the
//!   stored facts, no tool), crawl (katana, gau), dast (vigil) and nuclei (CVE templates, on by default). `asm` = discovery, resolve, dns, network, probe, checks;
//!   `full` = asm + crawl, dast; both end with nuclei; `check` = probe, checks.
//! - Scope fails closed at claim time ([`scope`]): nothing active runs against an asset outside the scannable
//!   tiers or a host with a non-public address, and any error refuses the job.
//! - A job ends in one transaction that stores the last batch, completes the queue job, enqueues the next stage
//!   and finishes the run when nothing is left. Stop (`limes_db::scans::request_stop`) cancels queued jobs; the
//!   worker learns of it at the next lease heartbeat and `limes-exec` ends the tool's process group.
//! - Findings leave through the [`FindingSink`] trait. [`DatabaseFindingSink`] stores them (and recomputes scores
//!   when a run ends); [`LoggingFindingSink`] counts and drops them.

pub mod catalog;
mod checks;
mod config;
mod dns_stage;
mod error;
mod execute;
mod findings_sink;
mod identity;
mod ingest;
mod intake;
mod intel;
mod job_dirs;
pub mod leaks;
pub mod lookalikes;
pub mod monitor;
mod nuclei_stage;
mod observation_redaction;
mod order;
mod page_watch;
mod plan;
mod references_stage;
pub mod remote;
mod retention;
mod run;
mod runner;
mod scheduler;
pub mod scope;
mod screenshots;
mod sink;
mod stage;
mod stream;
pub mod tool_check;
pub mod vendor;
mod vigil_findings;
pub mod waf_audit;
mod worker;

pub use checks::{
    CheckContext, CheckOutcome, evaluate_checks, evaluate_in_transaction, seed_definition,
};
pub use config::{ConfigError, StageTimeouts, TOP_GROMA_PORTS, Tool, ToolPaths, WorkerConfig};
pub use error::PipelineError;
pub use findings_sink::DatabaseFindingSink;
pub use identity::DatabaseIdentity;
pub use ingest::BATCH_SIZE;
pub use intel::{FeedSource, SystemFeeds, sync_intel};
pub use plan::OobServer;
pub use retention::{RETENTION_JOB_KIND, enqueue_retention_sweep};
pub use run::{Retried, StagePayload, enqueue_stage, priority_for, retry_failed_step, start_run};
pub use runner::JobControl;
pub use scheduler::{
    SchedulerOptions, enqueue_due_monitoring, enqueue_due_scans, reap_expired_leases,
};
pub use screenshots::{Capture, SCREENSHOT_JOB_KIND, enqueue_due_screenshots};
pub use sink::{
    BoxFuture, FindingBatch, FindingSink, IdentityError, IdentityHeader, IdentityProvider,
    LoggingFindingSink, NoIdentity, NucleiCoverage, SinkError, VigilCoverage,
};
pub use stage::{
    OptionalStages, Reach, Stage, first_stage, first_stage_for, next_stage, next_stage_after,
    next_stage_for, stages_for, total_steps,
};
pub use worker::Worker;

use limes_net::SystemResolver;
use sqlx::postgres::PgPoolOptions;
use std::sync::Arc;
use tokio_util::sync::CancellationToken;

/// Connections beyond one per slot: the listener, the heartbeats and the housekeeping.
const EXTRA_CONNECTIONS: u32 = 6;

/// Runs a worker until SIGTERM or Ctrl-C, with the system resolver, the database scan identity and the database
/// finding sink. `secrets` opens the sealed identity headers; without it a project with secret headers fails its jobs.
pub async fn run_worker(
    config: WorkerConfig,
    secrets: Option<Arc<limes_crypto::SecretBox>>,
) -> Result<(), PipelineError> {
    let connections = u32::try_from(config.slots)
        .unwrap_or(u32::MAX)
        .saturating_mul(2)
        + EXTRA_CONNECTIONS;
    let pool = PgPoolOptions::new()
        .max_connections(connections)
        .connect(&config.database_url)
        .await?;
    let findings = Arc::new(DatabaseFindingSink::new(pool.clone()));
    let key_for_jobs = secrets.clone();
    let identity = Arc::new(DatabaseIdentity::new(pool.clone(), secrets));
    let mut worker = Worker::new(pool, config, SystemResolver, identity, findings)?;
    if let Some(secrets) = key_for_jobs {
        worker = worker.with_secrets(secrets);
    }
    let shutdown = CancellationToken::new();
    tokio::spawn(cancel_on_signal(shutdown.clone()));
    worker.run(shutdown).await
}

async fn cancel_on_signal(shutdown: CancellationToken) {
    use tokio::signal::unix::{SignalKind, signal};
    let terminate = signal(SignalKind::terminate());
    match terminate {
        Ok(mut terminate) => {
            tokio::select! {
                _ = terminate.recv() => {}
                _ = tokio::signal::ctrl_c() => {}
            }
        }
        Err(_) => {
            let _ = tokio::signal::ctrl_c().await;
        }
    }
    shutdown.cancel();
}

pub use references_stage::{PageProbe, SystemPageProbe};
