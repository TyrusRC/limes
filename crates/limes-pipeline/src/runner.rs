//! Runs one claimed stage job from start to finish: [`crate::order`] gates it and builds a work order,
//! [`crate::execute`] runs the tools of the order, [`crate::intake`] stores what they report, and a single transaction
//! ends the job and enqueues its successor.

use crate::config::{ToolPaths, WorkerConfig};
use crate::error::PipelineError;
use crate::execute::{self, ExecEnv};
use crate::ingest::{IngestContext, Removal};
use crate::intake::{Fence, Intake};
use crate::job_dirs::remove_job_dir;
use crate::order::{self, Prepared};
use crate::run::{StagePayload, continue_after_nmap, enqueue_stage, priority_for, reach_of};
use crate::sink::{FindingBatch, FindingSink, IdentityProvider, NucleiCoverage, VigilCoverage};
use crate::stage::{OptionalStages, Stage, next_stage_for};
use limes_core::scan_level::ScanProfile;
use limes_db::gated;
use limes_db::scans::{self, JobStatus, RunMode, RunStatus};
use limes_jobs::{FailureKind, Job};
use limes_net::Resolve;
use limes_scanners::Observation;
use sqlx::PgPool;
use std::collections::{BTreeSet, HashMap};
use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use tokio_util::sync::CancellationToken;

/// Why a running job was told to stop.
#[derive(Clone)]
pub struct JobControl {
    pub token: CancellationToken,
    stop_requested: Arc<AtomicBool>,
    lease_lost: Arc<AtomicBool>,
}

impl JobControl {
    pub fn new(parent: &CancellationToken) -> Self {
        Self {
            token: parent.child_token(),
            stop_requested: Arc::new(AtomicBool::new(false)),
            lease_lost: Arc::new(AtomicBool::new(false)),
        }
    }

    /// Stop was requested for the run: cancel the tool.
    pub fn request_stop(&self) {
        self.stop_requested.store(true, Ordering::SeqCst);
        self.token.cancel();
    }

    /// The queue no longer considers this worker the owner: stop and write nothing more.
    pub fn lose_lease(&self) {
        self.lease_lost.store(true, Ordering::SeqCst);
        self.token.cancel();
    }

    pub(crate) fn stop_was_requested(&self) -> bool {
        self.stop_requested.load(Ordering::SeqCst)
    }

    pub(crate) fn lease_was_lost(&self) -> bool {
        self.lease_lost.load(Ordering::SeqCst)
    }
}

/// Everything a job needs from the worker.
pub(crate) struct Env<R> {
    pub pool: PgPool,
    pub config: Arc<WorkerConfig>,
    pub tools: ToolPaths,
    pub resolver: Arc<R>,
    pub identity: Arc<dyn IdentityProvider>,
    pub findings: Arc<dyn FindingSink>,
    pub pages: Arc<dyn crate::PageProbe>,
    /// `None` when no renderer is configured: screenshot jobs are then neither queued nor claimed.
    pub renderer: Option<Arc<dyn crate::Capture>>,
    pub worker_name: String,
    /// Opens a project's sealed API key; without it leaked-credential checks are not claimed.
    pub secrets: Option<Arc<limes_crypto::SecretBox>>,
}

pub(crate) struct JobInfo {
    pub project_id: i64,
    pub run_id: i64,
    pub scan_job_id: i64,
    pub asset_id: i64,
    pub stage: Stage,
    pub mode: RunMode,
    pub profile: ScanProfile,
    pub attempt: i32,
    pub queue_job_id: i64,
    /// The internal zone a remote worker scans; `None` for every job of the instance's own workers.
    pub zone_id: Option<i64>,
}

/// Observations parsed but not yet stored, with what is needed to store them.
pub(crate) struct Pending {
    pub source: &'static str,
    pub address_hosts: HashMap<IpAddr, Vec<String>>,
    pub observations: Vec<Observation>,
}

impl Pending {
    pub(crate) fn empty() -> Self {
        Self {
            source: "worker",
            address_hosts: HashMap::new(),
            observations: Vec::new(),
        }
    }
}

pub(crate) enum Finish {
    Succeeded {
        pending: Pending,
        findings: Vec<Observation>,
        covered_asset_ids: Vec<i64>,
        tested_asset_ids: Vec<i64>,
        /// Database clock (epoch seconds) from before the tool ran: a fact not touched since is no longer reported.
        started_epoch: f64,
        /// Only for the nuclei stage.
        nuclei: Option<NucleiCoverage>,
        /// Only for the DAST stage.
        vigil: Option<Box<VigilCoverage>>,
        /// Only for the network stage: see [`FindingBatch::unchecked_ports`].
        unchecked_ports: BTreeSet<(i64, u16)>,
        /// `(service, template id)` of the gated runs that gave a result.
        gated_completed: Vec<(String, &'static str)>,
    },
    Cancelled {
        pending: Pending,
    },
    Failed {
        error: String,
        kind: FailureKind,
        pending: Pending,
    },
    LeaseLost,
}

impl Finish {
    pub(crate) fn failed(error: impl Into<String>, kind: FailureKind) -> Self {
        Self::Failed {
            error: error.into(),
            kind,
            pending: Pending::empty(),
        }
    }
}

pub(crate) async fn process_job<R>(env: &Env<R>, job: Job, control: &JobControl)
where
    R: Resolve + Send + Sync + 'static,
{
    if crate::monitor::is_monitor_kind(&job.kind) {
        crate::monitor::run_monitor_job(env, &job).await;
        return;
    }
    if job.kind == limes_db::lookalikes::LOOKALIKE_KIND {
        crate::lookalikes::run_lookalike_job(env, &job, control).await;
        return;
    }
    if job.kind == limes_db::leaks::HIBP_KIND {
        crate::leaks::run_hibp_job(env, &job, control).await;
        return;
    }
    if job.kind == limes_db::vendors::VENDOR_JOB_KIND {
        crate::vendor::run_vendor_job(env, &job, control).await;
        return;
    }
    if job.kind == limes_db::waf_audit::WAF_AUDIT_KIND {
        crate::waf_audit::run_waf_audit_job(env, &job).await;
        return;
    }
    if crate::retention::is_retention_kind(&job.kind) {
        crate::retention::run_retention_job(&env.pool, &env.worker_name, &job).await;
        return;
    }
    if job.kind == crate::screenshots::SCREENSHOT_JOB_KIND
        && let Some(renderer) = &env.renderer
    {
        crate::screenshots::run_screenshot_job(env, renderer, &job).await;
        return;
    }
    if job.kind == limes_graph::EVALUATE_JOB_KIND {
        run_graph_job(env, &job).await;
        return;
    }
    let info = match job_info(env, &job).await {
        Ok(info) => info,
        Err(error) => {
            tracing::error!(job_id = job.id, %error, "refusing a job with an unusable payload");
            let outcome = limes_jobs::fail(
                &env.pool,
                job.id,
                &env.worker_name,
                "invalid job payload",
                FailureKind::Permanent,
            )
            .await;
            if let Err(error) = outcome {
                tracing::error!(job_id = job.id, %error, "could not fail the job");
            }
            return;
        }
    };
    let finish = match run_stage(env, &info, control).await {
        Ok(finish) => finish,
        Err(error) => Finish::failed(error.to_string(), failure_kind(&error)),
    };
    let keep_job_dir = env.config.keep_failed_jobs && matches!(finish, Finish::Failed { .. });
    if let Err(error) = finalize(env, &info, finish).await {
        // The lease will expire and the reaper requeues the job; nothing was half-applied.
        tracing::error!(job_id = job.id, %error, "could not record the end of a job");
    }
    if !keep_job_dir {
        remove_finished_job_dir(env, &info).await;
    }
}

/// The scratch directory (up to a stdout capture and the tool's own output) is useless once the job ended.
async fn remove_finished_job_dir<R>(env: &Env<R>, info: &JobInfo) {
    let dir = execute::job_dir(
        &env.config.work_dir,
        info.project_id,
        info.run_id,
        info.scan_job_id,
        info.attempt,
    );
    if tokio::task::spawn_blocking(move || remove_job_dir(&dir))
        .await
        .is_err()
    {
        tracing::warn!(
            job_id = info.queue_job_id,
            "job directory removal did not finish"
        );
    }
}

/// Edge derivation and combination rules for the assets a stage touched. A failure is transient: the next
/// attempt re-reads the current facts, so nothing is half-applied.
async fn run_graph_job<R>(env: &Env<R>, job: &Job) {
    let outcome = match limes_graph::run_evaluate_job(&env.pool, job).await {
        Ok(_) => limes_jobs::complete(&env.pool, job.id, &env.worker_name)
            .await
            .map(|_| ()),
        Err(error) => {
            tracing::warn!(job_id = job.id, %error, "graph evaluation failed");
            let kind = match error {
                limes_graph::GraphError::InvalidPayload => FailureKind::Permanent,
                _ => FailureKind::Transient,
            };
            limes_jobs::fail(
                &env.pool,
                job.id,
                &env.worker_name,
                "graph evaluation failed",
                kind,
            )
            .await
            .map(|_| ())
        }
    };
    if let Err(error) = outcome {
        tracing::error!(job_id = job.id, %error, "could not record the end of a graph job");
    }
}

pub(crate) fn failure_kind(error: &PipelineError) -> FailureKind {
    match error {
        PipelineError::ToolMissing(_)
        | PipelineError::TemplatesMissing
        | PipelineError::NothingSelected
        | PipelineError::InvalidPayload
        | PipelineError::InvalidTarget
        | PipelineError::ProviderRejected => FailureKind::Permanent,
        _ => FailureKind::Transient,
    }
}

pub(crate) async fn job_info<R>(env: &Env<R>, job: &Job) -> Result<JobInfo, PipelineError> {
    let payload: StagePayload =
        serde_json::from_value(job.payload.clone()).map_err(|_| PipelineError::InvalidPayload)?;
    let stage = Stage::parse(&payload.stage).ok_or(PipelineError::InvalidPayload)?;
    let run_id = job.run_id.ok_or(PipelineError::InvalidPayload)?;
    let run = scans::find_run(&env.pool, job.project_id, run_id)
        .await?
        .ok_or(PipelineError::InvalidPayload)?;
    let mode = RunMode::parse(&run.mode).ok_or(PipelineError::InvalidPayload)?;
    let profile = scans::run_profile(&env.pool, job.project_id, run_id).await?;
    Ok(JobInfo {
        project_id: job.project_id,
        run_id,
        scan_job_id: payload.scan_job_id,
        asset_id: payload.asset_id,
        stage,
        mode,
        profile,
        attempt: job.attempts,
        queue_job_id: job.id,
        zone_id: None,
    })
}

/// Order, execute, ingest. The same process plays all three parts; only the order and the raw reports pass between
/// the first and the second, so that the second can later run on an enrolled remote worker.
async fn run_stage<R>(
    env: &Env<R>,
    info: &JobInfo,
    control: &JobControl,
) -> Result<Finish, PipelineError>
where
    R: Resolve + Send + Sync + 'static,
{
    let dispatch = match order::prepare(env, info, control).await? {
        Prepared::Finished(finish) => return Ok(*finish),
        Prepared::Dispatch(dispatch) => dispatch,
    };
    let order = dispatch.order.clone();
    let mut intake = Intake::new(env, info, *dispatch).await?;
    let exec_env = ExecEnv {
        tools: env.tools.clone(),
        work_dir: env.config.work_dir.clone(),
        groma_cache_dir: env.config.groma_cache_dir.clone(),
        timeouts: env.config.timeouts,
    };
    let execution = execute::execute(&exec_env, &order, control, &mut intake).await?;
    intake.finish(execution).await
}

pub(crate) fn fence_of<R>(env: &Env<R>, info: &JobInfo) -> Fence {
    Fence {
        job_id: info.queue_job_id,
        worker: env.worker_name.clone(),
        attempt: info.attempt,
    }
}

// ---- ending a job ------------------------------------------------------------------------------------------

pub(crate) async fn finalize<R>(
    env: &Env<R>,
    info: &JobInfo,
    finish: Finish,
) -> Result<(), PipelineError> {
    match finish {
        Finish::LeaseLost => {
            tracing::warn!(
                job_id = info.queue_job_id,
                "lease lost; leaving the job to its new owner"
            );
            Ok(())
        }
        Finish::Cancelled { pending } => end_job(env, info, &pending, End::Cancelled).await,
        Finish::Failed {
            error,
            kind,
            pending,
        } => end_job(env, info, &pending, End::Failed { error, kind }).await,
        Finish::Succeeded {
            pending,
            findings,
            covered_asset_ids,
            tested_asset_ids,
            started_epoch,
            nuclei,
            vigil,
            unchecked_ports,
            gated_completed,
        } => {
            let removal = Removal {
                asset_ids: covered_asset_ids.clone(),
                started_epoch,
                scanned_ports: env.config.groma_ports.clone(),
            };
            let finding_tool = match info.stage {
                Stage::Dast => Some("vigil"),
                Stage::Nuclei => Some("nuclei"),
                Stage::Network => Some("groma"),
                _ => None,
            };
            if let Some(tool) = finding_tool {
                let batch = FindingBatch {
                    tool,
                    project_id: info.project_id,
                    run_id: info.run_id,
                    scan_job_id: info.scan_job_id,
                    observations: findings,
                    covered_asset_ids,
                    tested_asset_ids,
                    address_hosts: pending.address_hosts.clone(),
                    nuclei,
                    vigil: vigil.map(|coverage| *coverage),
                    unchecked_ports,
                    scanned_ports: (tool == "groma").then(|| env.config.groma_ports.clone()),
                };
                if !fence_of(env, info).holds_now(&env.pool).await? {
                    return Ok(());
                }
                if env.findings.submit(batch).await.is_err() {
                    let end = End::Failed {
                        error: "the findings sink failed".to_owned(),
                        kind: FailureKind::Transient,
                    };
                    return end_job(env, info, &Pending::empty(), end).await;
                }
            }
            if let Err(error) = complete_job(env, info, &pending, &removal, &gated_completed).await
            {
                tracing::error!(job_id = info.queue_job_id, %error, "the final batch failed");
                let end = End::Failed {
                    error: "storing the final batch failed".to_owned(),
                    kind: FailureKind::Transient,
                };
                return end_job(env, info, &Pending::empty(), end).await;
            }
            Ok(())
        }
    }
}

/// The last batch, the job's completion, the successor job and the run's end, in one transaction.
async fn complete_job<R>(
    env: &Env<R>,
    info: &JobInfo,
    pending: &Pending,
    removal: &Removal,
    gated_completed: &[(String, &str)],
) -> Result<(), PipelineError> {
    let mut transaction = env.pool.begin().await?;
    let run = scans::lock_run(&mut transaction, info.project_id, info.run_id).await?;
    if !fence_of(env, info).holds(&mut transaction).await? {
        return Ok(());
    }
    let context = IngestContext {
        project_id: info.project_id,
        zone_id: info.zone_id,
        source: pending.source,
        address_hosts: &pending.address_hosts,
    };
    crate::ingest::apply_batch(&mut transaction, &context, &pending.observations).await?;
    crate::ingest::remove_unreported(&mut transaction, info.project_id, info.stage, removal)
        .await?;
    if !limes_jobs::complete(&mut *transaction, info.queue_job_id, &env.worker_name).await? {
        // Another worker owns the job now; keep none of this attempt's last batch.
        return Ok(());
    }
    set_scan_job_final(&mut transaction, info, JobStatus::Succeeded, None).await?;
    gated::complete(
        &mut transaction,
        info.project_id,
        info.run_id,
        gated_completed,
    )
    .await?;
    let reach = reach_of(&mut transaction, info.project_id, info.asset_id).await?;
    if run.run_status() != RunStatus::Cancelling
        && let Some(next) = next_stage_for(
            info.mode,
            info.stage,
            OptionalStages {
                nmap_fallback: env.config.nmap,
                nuclei: env.config.nuclei,
            },
            reach,
        )
    {
        enqueue_stage(
            &mut transaction,
            info.project_id,
            info.run_id,
            info.asset_id,
            next,
            priority_for(&run.trigger),
        )
        .await?;
    }
    let finished =
        scans::finish_run_if_done(&mut transaction, info.project_id, info.run_id).await?;
    transaction.commit().await?;
    if finished.is_some() {
        announce_run_finished(env, info).await;
    }
    Ok(())
}

/// Tells the finding sink that the run ended. Its failure is logged only: the run's outcome is already stored.
async fn announce_run_finished<R>(env: &Env<R>, info: &JobInfo) {
    if env
        .findings
        .run_finished(info.project_id, info.run_id)
        .await
        .is_err()
    {
        tracing::error!(run_id = info.run_id, "the finished run could not be scored");
    }
}

enum End {
    Cancelled,
    Failed { error: String, kind: FailureKind },
}

/// Ends the job as cancelled or failed. Output the stage keeps on a stop or failure is stored first (in a
/// savepoint, so a bad batch cannot stop the job from ending). A failure on a run that is being stopped is a
/// cancellation. A transient failure with attempts left puts the job back in the queue.
async fn end_job<R>(
    env: &Env<R>,
    info: &JobInfo,
    pending: &Pending,
    end: End,
) -> Result<(), PipelineError> {
    let mut transaction = env.pool.begin().await?;
    let run = scans::lock_run(&mut transaction, info.project_id, info.run_id).await?;
    if !fence_of(env, info).holds(&mut transaction).await? {
        return Ok(());
    }
    let end = if run.run_status() == RunStatus::Cancelling {
        End::Cancelled
    } else {
        end
    };
    if info.stage.keeps_partial_output() && !pending.observations.is_empty() {
        let context = IngestContext {
            project_id: info.project_id,
            zone_id: info.zone_id,
            source: pending.source,
            address_hosts: &pending.address_hosts,
        };
        let mut savepoint = sqlx::Acquire::begin(&mut transaction).await?;
        match crate::ingest::apply_batch(&mut savepoint, &context, &pending.observations).await {
            Ok(_) => savepoint.commit().await?,
            Err(error) => {
                tracing::warn!(job_id = info.queue_job_id, %error, "dropping the unstored batch of an ended job");
                savepoint.rollback().await?;
            }
        }
    }
    match end {
        End::Cancelled => {
            if !limes_jobs::mark_cancelled(&mut *transaction, info.queue_job_id, &env.worker_name)
                .await?
            {
                return Ok(());
            }
            set_scan_job_final(&mut transaction, info, JobStatus::Cancelled, None).await?;
        }
        End::Failed { error, kind } => {
            let owned = limes_jobs::fail(
                &mut *transaction,
                info.queue_job_id,
                &env.worker_name,
                &error,
                kind,
            )
            .await?;
            if !owned {
                return Ok(());
            }
            let queue_status: String = sqlx::query_scalar("SELECT status FROM jobs WHERE id = $1")
                .bind(info.queue_job_id)
                .fetch_one(&mut *transaction)
                .await?;
            if queue_status == "queued" {
                scans::set_scan_job_status(
                    &mut transaction,
                    info.project_id,
                    info.scan_job_id,
                    JobStatus::Queued,
                    None,
                    Some(&error),
                )
                .await?;
            } else {
                set_scan_job_final(&mut transaction, info, JobStatus::Failed, Some(&error)).await?;
                if info.stage == Stage::NmapFallback {
                    continue_after_nmap(&mut transaction, info.project_id, info.run_id).await?;
                }
            }
        }
    }
    let finished =
        scans::finish_run_if_done(&mut transaction, info.project_id, info.run_id).await?;
    transaction.commit().await?;
    if finished.is_some() {
        announce_run_finished(env, info).await;
    }
    Ok(())
}

/// Sets a final status unless a stop request already ended the stage job.
async fn set_scan_job_final(
    connection: &mut sqlx::PgConnection,
    info: &JobInfo,
    status: JobStatus,
    error: Option<&str>,
) -> Result<(), PipelineError> {
    let current = scans::find_scan_job(connection, info.project_id, info.scan_job_id).await?;
    let already_ended = current
        .as_ref()
        .and_then(|job| JobStatus::parse(&job.status))
        .is_some_and(|status| {
            matches!(
                status,
                JobStatus::Succeeded | JobStatus::Failed | JobStatus::Cancelled
            )
        });
    if !already_ended {
        scans::set_scan_job_status(
            connection,
            info.project_id,
            info.scan_job_id,
            status,
            None,
            error,
        )
        .await?;
    }
    Ok(())
}
