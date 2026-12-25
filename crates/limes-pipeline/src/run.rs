//! Starting runs and enqueueing stage jobs. Both happen inside a caller's transaction, so a run, its first stage
//! job and its queue row appear together or not at all (the outbox rule of plan 4.4).

use crate::error::PipelineError;
use crate::stage::{OptionalStages, Reach, Stage, first_stage_for, next_stage_for};
use limes_db::scans::{self, RunMode, RunStatus, RunTrigger, ScanError, ZoneScans};
use limes_jobs::{NewJob, Queue};
use serde::{Deserialize, Serialize};
use sqlx::PgConnection;

const PRIORITY_PERSON: i16 = 10;
const PRIORITY_EVENT: i16 = 5;
const PRIORITY_CADENCE: i16 = 0;

/// The queue payload of a stage job. The `jobs` row names its domain record; everything else is read from the
/// database at claim time.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StagePayload {
    pub scan_job_id: i64,
    pub stage: String,
    pub asset_id: i64,
}

/// Cadence jobs yield to events, and events to people (plan 5.1).
pub fn priority_for(trigger: &str) -> i16 {
    match trigger {
        "manual" | "mcp" => PRIORITY_PERSON,
        "event" => PRIORITY_EVENT,
        _ => PRIORITY_CADENCE,
    }
}

/// What a retry queued.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Retried {
    pub run_id: i64,
    pub stage: Stage,
}

/// Retries the failed step of a finished run as a new run of the same target, type and level that starts at that
/// step and goes on from there; the finished run is never revived. The target passes the same rule as a new scan
/// (still approved, nothing in flight) here, and the worker's scope gate again before the step. `nmap_fallback`
/// works only on what `network` of its own run found, so it starts over at `network`.
pub async fn retry_failed_step(
    connection: &mut PgConnection,
    project_id: i64,
    run_id: i64,
    initiated_by: i64,
    zone_scans: ZoneScans,
) -> Result<Retried, PipelineError> {
    // Locked so that two retries of one run are decided one after the other.
    scans::lock_run(connection, project_id, run_id).await?;
    let step = scans::failed_step(connection, project_id, run_id)
        .await?
        .ok_or(ScanError::NotRetryable)?;
    let root =
        scans::ensure_can_start_run(connection, project_id, step.root_asset_id, zone_scans).await?;
    let (Some(mode), Some(mut stage)) = (RunMode::parse(&step.mode), Stage::parse(&step.stage))
    else {
        return Err(ScanError::NotRetryable.into());
    };
    if stage == Stage::NmapFallback {
        stage = Stage::Network;
    }
    let reach = reach_of(connection, project_id, root.id).await?;
    if !reach.allows(stage) {
        stage = next_stage_for(mode, stage, OptionalStages::default(), reach)
            .ok_or(ScanError::NotRetryable)?;
    }
    let profile = scans::run_profile(&mut *connection, project_id, run_id).await?;
    let new_run = scans::create_run(
        connection,
        project_id,
        Some(root.id),
        mode,
        RunTrigger::Manual,
        Some(initiated_by),
    )
    .await?;
    scans::set_run_profile(connection, project_id, new_run, &profile).await?;
    enqueue_stage(
        connection,
        project_id,
        new_run,
        root.id,
        stage,
        priority_for(RunTrigger::Manual.as_str()),
    )
    .await?;
    Ok(Retried {
        run_id: new_run,
        stage,
    })
}

/// Creates a run for `root_asset_id` and enqueues its first stage. Returns the run id. A run of a host outside the
/// owned roots starts at the first stage that is allowed there.
pub async fn start_run(
    connection: &mut PgConnection,
    project_id: i64,
    root_asset_id: i64,
    mode: RunMode,
    trigger: RunTrigger,
    initiated_by: Option<i64>,
) -> Result<i64, PipelineError> {
    let run_id = scans::create_run(
        connection,
        project_id,
        Some(root_asset_id),
        mode,
        trigger,
        initiated_by,
    )
    .await?;
    let reach = reach_of(connection, project_id, root_asset_id).await?;
    let first = first_stage_for(mode, reach);
    if !reach.allows(first) {
        return Err(ScanError::NotScannableRoot.into());
    }
    enqueue_stage(
        connection,
        project_id,
        run_id,
        root_asset_id,
        first,
        priority_for(trigger.as_str()),
    )
    .await?;
    Ok(run_id)
}

/// What a run of this asset may do. An asset that is gone counts as limited to web testing.
pub(crate) async fn reach_of(
    connection: &mut PgConnection,
    project_id: i64,
    root_asset_id: i64,
) -> Result<Reach, PipelineError> {
    let Some(root) = scans::find_scan_asset(connection, project_id, root_asset_id).await? else {
        return Ok(Reach::WebOnly);
    };
    if root.zone_id.is_some() {
        return Ok(Reach::Zone);
    }
    if root.is_address_kind() {
        return Ok(Reach::Addresses);
    }
    Ok(
        if scans::is_web_only(connection, project_id, &root.value).await? {
            Reach::WebOnly
        } else {
            Reach::Full
        },
    )
}

/// The kind of a zone's jobs, which names the zone: a worker claims by kind, so it is never handed another zone's.
pub(crate) fn zone_job_kind(zone_id: i64) -> String {
    format!("zone.scan:{zone_id}")
}

/// nmap only adds detail to what the network stage found, so a run whose nmap step failed for good goes on to the
/// next step. The failed step stays failed (the run ends `partial`, and nothing is closed on its account). Does
/// nothing for a run without such a step, one being stopped, or one that already went on.
pub(crate) async fn continue_after_nmap(
    connection: &mut PgConnection,
    project_id: i64,
    run_id: i64,
) -> Result<(), PipelineError> {
    let run = scans::lock_run(connection, project_id, run_id).await?;
    if run.run_status() == RunStatus::Cancelling {
        return Ok(());
    }
    let found: Option<(String, i64)> = sqlx::query_as(
        "SELECT r.mode, j.asset_id FROM scan_runs r
         JOIN scan_jobs j ON j.project_id = r.project_id AND j.run_id = r.id
         WHERE r.project_id = $1 AND r.id = $2 AND j.stage = 'nmap_fallback' AND j.status = 'failed'
           AND j.asset_id IS NOT NULL
           AND NOT EXISTS (SELECT 1 FROM scan_jobs n WHERE n.project_id = r.project_id AND n.run_id = r.id
                           AND n.id > j.id)",
    )
    .bind(project_id)
    .bind(run_id)
    .fetch_optional(&mut *connection)
    .await?;
    let Some((mode, asset_id)) = found else {
        return Ok(());
    };
    let Some(mode) = RunMode::parse(&mode) else {
        return Ok(());
    };
    let reach = reach_of(connection, project_id, asset_id).await?;
    // The stage right after nmap is the same whichever optional stages the worker runs.
    if let Some(next) = next_stage_for(mode, Stage::NmapFallback, OptionalStages::default(), reach)
    {
        let priority = priority_for(&run.trigger);
        enqueue_stage(connection, project_id, run_id, asset_id, next, priority).await?;
    }
    Ok(())
}

/// Adds the stage's domain record and its queue job.
pub async fn enqueue_stage(
    connection: &mut PgConnection,
    project_id: i64,
    run_id: i64,
    asset_id: i64,
    stage: Stage,
    priority: i16,
) -> Result<i64, PipelineError> {
    let scan_job_id = scans::add_scan_job(
        connection,
        project_id,
        run_id,
        Some(asset_id),
        stage.as_str(),
    )
    .await?;
    let payload = StagePayload {
        scan_job_id,
        stage: stage.as_str().to_owned(),
        asset_id,
    };
    // The only place that queues a stage, so work on a zone can reach no other queue. Should that ever change, the
    // scope gate of the instance's own workers still refuses an asset of a zone.
    let zone_id = scans::find_scan_asset(connection, project_id, asset_id)
        .await?
        .and_then(|asset| asset.zone_id);
    let mut job = match zone_id {
        Some(zone_id) => NewJob::new(Queue::Remote, &zone_job_kind(zone_id), project_id),
        None => NewJob::new(Queue::Scan, &stage.job_kind(), project_id),
    };
    job.run_id = Some(run_id);
    job.priority = priority;
    job.payload = serde_json::to_value(&payload).map_err(|_| PipelineError::InvalidPayload)?;
    job.dedupe_key = Some(format!("scan:{run_id}:{}", stage.as_str()));
    limes_jobs::enqueue(connection, &job).await?;
    Ok(scan_job_id)
}
