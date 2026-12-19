//! The two write operations: start and stop a scan. The caller has already passed the write keys (see
//! [`crate::engine::Engine`]); the validation is shared with the web form through `limes_db::scans`.

use limes_db::scans::{self, RunMode, ScanError};
use limes_pipeline::{PipelineError, start_run};
use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::{Value, json};

use crate::{engine::Surface, failure::ToolFailure, read::positive_id, scope::Scope};

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct StartScanParams {
    /// The project's slug.
    pub project: String,
    /// The root asset to scan; it must be an asset that may be actively scanned.
    pub asset_id: i64,
    /// asm (default), full or check.
    pub mode: Option<String>,
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct StopScanParams {
    /// The project's slug.
    pub project: String,
    pub run_id: i64,
}

const RUN_IN_FLIGHT: ToolFailure =
    ToolFailure::Invalid("a scan of this domain is already queued or running");

pub async fn start_scan(
    scope: &Scope,
    params: &StartScanParams,
    surface: Surface,
) -> Result<Value, ToolFailure> {
    let project_id = scope.project_id()?;
    let asset_id = positive_id(params.asset_id)?;
    let mode = match params.mode.as_deref() {
        None => RunMode::Asm,
        Some(text) => RunMode::parse(text).ok_or(ToolFailure::Invalid("unknown scan mode"))?,
    };
    let mut transaction = scope
        .pool
        .begin()
        .await
        .map_err(|_| ToolFailure::Internal)?;
    match scans::ensure_can_start_run(&mut transaction, project_id, asset_id).await {
        Ok(_) => {}
        Err(ScanError::NotFound) => return Err(ToolFailure::NotFound),
        Err(ScanError::NotScannableRoot) => {
            return Err(ToolFailure::Invalid(
                "a scan starts from an owned root domain",
            ));
        }
        Err(ScanError::RunInFlight) => return Err(RUN_IN_FLIGHT),
        Err(other) => return Err(other.into()),
    }
    let run_id = start_run(
        &mut transaction,
        project_id,
        asset_id,
        mode,
        surface.trigger(),
        Some(scope.caller.user_id),
    )
    .await
    .map_err(|error| match error {
        PipelineError::Scans(ScanError::RunInFlight) => RUN_IN_FLIGHT,
        _ => ToolFailure::Internal,
    })?;
    transaction
        .commit()
        .await
        .map_err(|_| ToolFailure::Internal)?;
    Ok(json!({
        "run_id": run_id, "status": "queued", "mode": mode.as_str(),
        "message": format!("Scan queued {}", surface.label()),
    }))
}

pub async fn stop_scan(
    scope: &Scope,
    params: &StopScanParams,
    surface: Surface,
) -> Result<Value, ToolFailure> {
    let run_id = positive_id(params.run_id)?;
    match scans::request_stop(&scope.pool, scope.project_id()?, run_id).await {
        Ok(summary) => Ok(json!({
            "run_id": run_id, "status": summary.status.as_str(),
            "message": format!("Stop requested {}", surface.label()),
        })),
        Err(ScanError::NotFound) => Err(ToolFailure::NotFound),
        Err(ScanError::IllegalTransition { .. }) => {
            Err(ToolFailure::Invalid("the run has already finished"))
        }
        Err(_) => Err(ToolFailure::Internal),
    }
}
