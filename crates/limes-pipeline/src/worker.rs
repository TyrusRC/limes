//! The worker loop: registers itself, claims jobs within its slots, keeps leases alive and shuts down gracefully.

use crate::config::{ToolPaths, WorkerConfig};
use crate::error::PipelineError;
use crate::job_dirs::{
    STALE_JOB_DIR_AGE, STALE_SCRATCH_AGE, sweep_stale_job_dirs, sweep_stale_scratch,
};
use crate::runner::{Env, JobControl, process_job};
use crate::scheduler::{SchedulerOptions, housekeeping_loop};
use crate::sink::{FindingSink, IdentityProvider};
use limes_db::monitoring;
use limes_db::scans;
use limes_jobs::{ClaimOptions, Job, LeaseState, Queue};
use limes_net::Resolve;
use sqlx::PgPool;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Semaphore;
use tokio::task::JoinSet;
use tokio::time::sleep;
use tokio_util::sync::CancellationToken;

const WORKER_KIND_QUEUES: &[&str] = &["scan", "io"];
const BACKOFF_AFTER_ERROR: Duration = Duration::from_secs(2);

pub struct Worker<R> {
    env: Arc<Env<R>>,
}

impl<R> Worker<R>
where
    R: Resolve + Send + Sync + 'static,
{
    pub fn new(
        pool: PgPool,
        config: WorkerConfig,
        resolver: R,
        identity: Arc<dyn IdentityProvider>,
        findings: Arc<dyn FindingSink>,
    ) -> Result<Self, PipelineError> {
        let tools = ToolPaths::new(&config.tools_dir)?;
        let worker_name = config.worker_name.clone();
        // A renderer container, where one is configured, is preferred over a browser on this host.
        let renderer = match (&config.renderer_url, &config.screenshot_browser) {
            (Some(url), _) => limes_render::client::RendererClient::new(url)
                .map(|client| Arc::new(client) as Arc<dyn crate::Capture>),
            (None, Some(browser)) => {
                tracing::warn!(
                    "screenshots run in a bubblewrap sandbox on this host, not in the renderer container \
                     (docs/security-model.md)"
                );
                // The sandboxed half of a capture is this same program.
                let helper = std::env::current_exe().ok();
                helper.map(|helper| {
                    Arc::new(limes_render::local::LocalRenderer::new(
                        browser.clone(),
                        helper,
                    )) as Arc<dyn crate::Capture>
                })
            }
            (None, None) => None,
        };
        Ok(Self {
            env: Arc::new(Env {
                pool,
                config: Arc::new(config),
                tools,
                resolver: Arc::new(resolver),
                identity,
                findings,
                pages: Arc::new(crate::SystemPageProbe),
                renderer,
                worker_name,
                secrets: None,
            }),
        })
    }

    /// Replaces how provider pages are read, so a test never reaches the network. Call before the worker runs.
    #[must_use]
    pub fn with_page_probe(mut self, pages: Arc<dyn crate::PageProbe>) -> Self {
        if let Some(env) = Arc::get_mut(&mut self.env) {
            env.pages = pages;
        }
        self
    }

    /// Replaces how screenshots are taken, so a test needs no renderer. Call before the worker runs.
    #[must_use]
    pub fn with_renderer(mut self, renderer: Arc<dyn crate::Capture>) -> Self {
        if let Some(env) = Arc::get_mut(&mut self.env) {
            env.renderer = Some(renderer);
        }
        self
    }

    /// The instance key, for jobs that use a project's sealed API key. Call before the worker runs.
    #[must_use]
    pub fn with_secrets(mut self, secrets: Arc<limes_crypto::SecretBox>) -> Self {
        if let Some(env) = Arc::get_mut(&mut self.env) {
            env.secrets = Some(secrets);
        }
        self
    }

    pub fn name(&self) -> &str {
        &self.env.worker_name
    }

    /// Upserts this worker's `workers` row.
    pub async fn register(&self) -> Result<(), PipelineError> {
        let queues: Vec<String> = WORKER_KIND_QUEUES
            .iter()
            .map(|name| (*name).to_owned())
            .collect();
        scans::register_worker(
            &self.env.pool,
            &self.env.worker_name,
            &queues,
            i32::try_from(self.env.config.slots).unwrap_or(i32::MAX),
            env!("CARGO_PKG_VERSION"),
        )
        .await?;
        Ok(())
    }

    /// Removes job directories a crashed worker left behind.
    async fn sweep_stale_job_dirs(&self) {
        let work_dir = self.env.config.work_dir.clone();
        let scratch_dir = work_dir.clone();
        let scratch = tokio::task::spawn_blocking(move || {
            sweep_stale_scratch(&scratch_dir, STALE_SCRATCH_AGE)
        })
        .await
        .unwrap_or(0);
        if scratch > 0 {
            tracing::info!(scratch, "removed stale secret scratch directories");
        }
        let swept =
            tokio::task::spawn_blocking(move || sweep_stale_job_dirs(&work_dir, STALE_JOB_DIR_AGE))
                .await
                .unwrap_or(0);
        if swept > 0 {
            tracing::info!(swept, "removed stale job directories");
        }
    }

    /// Claims up to `batch` jobs without running them. Used by tests.
    pub async fn claim_batch(&self, batch: i64) -> Result<Vec<Job>, PipelineError> {
        claim(&self.env, batch).await
    }

    /// Claims one job (if any is runnable) and runs it to its end on this task. Used by tests and one-shot tools.
    /// Returns whether a job was claimed.
    pub async fn claim_and_process_one(&self) -> Result<bool, PipelineError> {
        let jobs = claim(&self.env, 1).await?;
        let Some(job) = jobs.into_iter().next() else {
            return Ok(false);
        };
        run_claimed(Arc::clone(&self.env), job, CancellationToken::new()).await;
        Ok(true)
    }

    /// Runs until `shutdown` is cancelled: stops claiming, gives running jobs `shutdown_grace` to finish, then
    /// cancels them. A job cancelled that way goes back to the queue; a hard kill is covered by the lease.
    pub async fn run(&self, shutdown: CancellationToken) -> Result<(), PipelineError> {
        let env = &self.env;
        self.register().await?;
        self.sweep_stale_job_dirs().await;
        let hard_stop = CancellationToken::new();
        let slots = Arc::new(Semaphore::new(env.config.slots));
        let mut running: JoinSet<()> = JoinSet::new();
        let heartbeat = tokio::spawn(worker_heartbeat(
            env.pool.clone(),
            env.worker_name.clone(),
            env.config.heartbeat_interval,
            shutdown.clone(),
        ));
        let housekeeping = tokio::spawn(housekeeping_loop(
            env.pool.clone(),
            env.config.housekeeping_interval,
            SchedulerOptions {
                standard_interval_days: i64::from(env.config.scan_interval_days),
                continuous_scans: env.config.continuous_scans,
                screenshots: env.renderer.is_some(),
                monitor_jobs_per_project: env.config.monitor.jobs_per_project,
                ct_interval: env.config.monitor.ct_interval,
                dns_interval: env.config.monitor.dns_interval,
                ..SchedulerOptions::default()
            },
            shutdown.clone(),
        ));
        let intel = env
            .config
            .vuln_intel
            .then(|| tokio::spawn(intel_loop(env.pool.clone(), shutdown.clone())));
        let mut listener = limes_jobs::listen(&env.pool).await.ok();
        tracing::info!(worker = %env.worker_name, slots = env.config.slots, "worker started");

        while !shutdown.is_cancelled() {
            while running.try_join_next().is_some() {}
            let free = slots.available_permits();
            if free > 0 {
                match claim(env, i64::try_from(free).unwrap_or(i64::MAX)).await {
                    Ok(jobs) => {
                        for job in jobs {
                            let Ok(permit) = Arc::clone(&slots).try_acquire_owned() else {
                                break;
                            };
                            let env = Arc::clone(&self.env);
                            let hard_stop = hard_stop.clone();
                            running.spawn(async move {
                                run_claimed(env, job, hard_stop).await;
                                drop(permit);
                            });
                        }
                    }
                    Err(error) => {
                        tracing::error!(%error, "claiming jobs failed");
                        tokio::select! {
                            () = shutdown.cancelled() => break,
                            () = sleep(BACKOFF_AFTER_ERROR) => {}
                        }
                        continue;
                    }
                }
            }
            tokio::select! {
                () = shutdown.cancelled() => break,
                () = sleep(env.config.poll_interval) => {}
                () = wake_up(&mut listener) => {}
                () = job_finished(&mut running) => {}
            }
        }

        tracing::info!(worker = %env.worker_name, "shutting down; waiting for running jobs");
        let drained = tokio::time::timeout(env.config.shutdown_grace, async {
            while running.join_next().await.is_some() {}
        })
        .await;
        if drained.is_err() {
            hard_stop.cancel();
            while running.join_next().await.is_some() {}
        }
        heartbeat.abort();
        let _ = housekeeping.await;
        if let Some(intel) = intel {
            intel.abort();
        }
        Ok(())
    }
}

/// How often the worker looks whether exploit intelligence is due.
const INTEL_CHECK_INTERVAL: std::time::Duration = std::time::Duration::from_secs(15 * 60);

async fn intel_loop(pool: sqlx::PgPool, shutdown: CancellationToken) {
    while !shutdown.is_cancelled() {
        match crate::intel::sync_intel(&pool, &crate::intel::SystemFeeds).await {
            Ok(0) => {}
            Ok(cves) => tracing::info!(cves, "exploit intelligence updated"),
            Err(error) => tracing::warn!(%error, "updating exploit intelligence failed"),
        }
        tokio::select! {
            () = shutdown.cancelled() => break,
            () = sleep(INTEL_CHECK_INTERVAL) => {}
        }
    }
}

/// Claims up to `batch` jobs: scan stages first, then the monitor jobs of the `io` queue with what is left, and
/// last the long-running background checks, which always leave one slot for scans (unless there is only one).
async fn claim<R>(env: &Env<R>, batch: i64) -> Result<Vec<Job>, PipelineError> {
    let mut options = ClaimOptions {
        worker_id: env.worker_name.clone(),
        batch,
        lease_seconds: env.config.lease_seconds,
        per_project_cap: env.config.per_project_cap,
    };
    let mut jobs = limes_jobs::claim(&env.pool, Queue::Scan, &options).await?;
    let remaining = batch - i64::try_from(jobs.len()).unwrap_or(batch);
    if remaining > 0 {
        options.batch = remaining;
        options.per_project_cap = env.config.monitor.jobs_per_project;
        // Alert and report jobs on this queue belong to the notify worker.
        let mut kinds = vec![
            monitoring::CT_KIND,
            monitoring::DNS_KIND,
            crate::retention::RETENTION_JOB_KIND,
            limes_db::waf_audit::WAF_AUDIT_KIND,
        ];
        if env.renderer.is_some() {
            kinds.push(crate::screenshots::SCREENSHOT_JOB_KIND);
        }
        jobs.extend(limes_jobs::claim_kinds(&env.pool, Queue::Io, &kinds, &options).await?);
    }
    let remaining = batch - i64::try_from(jobs.len()).unwrap_or(batch);
    if remaining > 0 {
        let mut kinds = vec![
            limes_db::lookalikes::LOOKALIKE_KIND,
            limes_db::vendors::VENDOR_JOB_KIND,
        ];
        if env.secrets.is_some() {
            kinds.push(limes_db::leaks::HIBP_KIND);
        }
        let running: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM jobs WHERE status = 'running' AND worker_id = $1 AND kind = ANY($2)",
        )
        .bind(&env.worker_name)
        .bind(&kinds)
        .fetch_one(&env.pool)
        .await
        .map_err(limes_db::DbError::from)?;
        let slots = i64::try_from(env.config.slots).unwrap_or(i64::MAX);
        let room = (slots - 1).max(1) - running;
        if room > 0 {
            options.batch = remaining.min(room);
            options.per_project_cap = env.config.monitor.jobs_per_project;
            jobs.extend(limes_jobs::claim_kinds(&env.pool, Queue::Io, &kinds, &options).await?);
        }
    }
    Ok(jobs)
}

/// Runs a claimed job with its lease heartbeat.
async fn run_claimed<R>(env: Arc<Env<R>>, job: Job, hard_stop: CancellationToken)
where
    R: Resolve + Send + Sync + 'static,
{
    let control = JobControl::new(&hard_stop);
    // The guard also stops the heartbeat when this future is dropped, so a cancelled task cannot keep a lease alive.
    let _heartbeat = AbortOnDrop(tokio::spawn(job_heartbeat(
        env.pool.clone(),
        job.id,
        env.worker_name.clone(),
        env.config.lease_seconds,
        env.config.heartbeat_interval,
        control.clone(),
    )));
    process_job(&env, job, &control).await;
}

struct AbortOnDrop(tokio::task::JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Extends the lease and reads Stop back from the queue row (so a missed notification costs one interval).
async fn job_heartbeat(
    pool: PgPool,
    job_id: i64,
    worker_name: String,
    lease_seconds: i32,
    interval: Duration,
    control: JobControl,
) {
    loop {
        sleep(interval).await;
        match limes_jobs::extend_lease(&pool, job_id, &worker_name, lease_seconds).await {
            Ok(LeaseState::Extended) => {}
            Ok(LeaseState::CancelRequested) => control.request_stop(),
            Ok(LeaseState::Lost) => {
                control.lose_lease();
                return;
            }
            Err(error) => tracing::warn!(job_id, %error, "extending the lease failed; will retry"),
        }
    }
}

async fn worker_heartbeat(
    pool: PgPool,
    worker_name: String,
    interval: Duration,
    shutdown: CancellationToken,
) {
    loop {
        tokio::select! {
            () = shutdown.cancelled() => return,
            () = sleep(interval) => {}
        }
        if let Err(error) = scans::heartbeat_worker(&pool, &worker_name).await {
            tracing::warn!(%error, "worker heartbeat failed");
        }
    }
}

async fn wake_up(listener: &mut Option<sqlx::postgres::PgListener>) {
    match listener {
        Some(listener) => {
            if listener.recv().await.is_err() {
                sleep(BACKOFF_AFTER_ERROR).await;
            }
        }
        None => std::future::pending().await,
    }
}

async fn job_finished(running: &mut JoinSet<()>) {
    if running.is_empty() {
        std::future::pending::<()>().await;
    }
    running.join_next().await;
}
