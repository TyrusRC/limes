//! Starting runs and enqueueing stage jobs. Both happen inside a caller's transaction, so a run, its first stage
//! job and its queue row appear together or not at all (the outbox rule of plan 4.4).

use crate::error::PipelineError;
use crate::stage::{Stage, first_stage_for};
use limes_db::scans::{self, RunMode, RunTrigger};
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
    let web_only = is_web_only(connection, project_id, root_asset_id).await?;
    enqueue_stage(
        connection,
        project_id,
        run_id,
        root_asset_id,
        first_stage_for(mode, web_only),
        priority_for(trigger.as_str()),
    )
    .await?;
    Ok(run_id)
}

/// Whether the run of this asset is limited to web testing. An asset that is gone counts as limited.
pub(crate) async fn is_web_only(
    connection: &mut PgConnection,
    project_id: i64,
    root_asset_id: i64,
) -> Result<bool, PipelineError> {
    match scans::find_scan_asset(connection, project_id, root_asset_id).await? {
        Some(root) => Ok(scans::is_web_only(connection, project_id, &root.value).await?),
        None => Ok(true),
    }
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
    let mut job = NewJob::new(Queue::Scan, &stage.job_kind(), project_id);
    job.run_id = Some(run_id);
    job.priority = priority;
    job.payload = serde_json::to_value(&payload).map_err(|_| PipelineError::InvalidPayload)?;
    job.dedupe_key = Some(format!("scan:{run_id}:{}", stage.as_str()));
    limes_jobs::enqueue(connection, &job).await?;
    Ok(scan_job_id)
}
