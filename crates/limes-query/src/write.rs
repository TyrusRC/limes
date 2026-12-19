//! The write operations: start and stop a scan, and add assets. The caller has already passed the write keys (see
//! [`crate::engine::Engine`]); the validation is shared with the web form through `limes_db::scans`.

use std::str::FromStr;

use limes_core::asset::AssetKind;
use limes_db::{
    DbError,
    assets::{self, CandidateOutcome},
    record_audit_event,
    scans::{self, RunMode, ScanError},
};
use limes_pipeline::{PipelineError, start_run};
use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::{Value, json};

use crate::{
    engine::Surface, failure::ToolFailure, output::clean_value, read::positive_id, scope::Scope,
};

/// Assets one `add_assets` call may carry.
pub const MAX_ASSETS_PER_CALL: usize = 50;
const ASSET_ADDED_ACTION: &str = "asset_added";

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

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct NewAssetItem {
    /// root_domain, hostname, ip or cidr.
    pub kind: String,
    /// The domain, host name, public IP address or public network.
    pub value: String,
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AddAssetsParams {
    /// The project's slug.
    pub project: String,
    /// One to 50 assets. New assets are always candidates: a person accepts them in the review queue before
    /// anything is actively tested.
    pub assets: Vec<NewAssetItem>,
}

/// Adds up to [`MAX_ASSETS_PER_CALL`] assets as candidates, validating each as the web form does. One bad item
/// never stops the others; each gets its own result. Every created asset is audited, and the call is audited by
/// the engine.
pub async fn add_assets(
    scope: &Scope,
    params: &AddAssetsParams,
    surface: Surface,
) -> Result<Value, ToolFailure> {
    if params.assets.is_empty() || params.assets.len() > MAX_ASSETS_PER_CALL {
        return Err(ToolFailure::Invalid("assets must hold 1 to 50 items"));
    }
    let project_id = scope.project_id()?;
    let mut results = Vec::with_capacity(params.assets.len());
    let mut counts = (0_u32, 0_u32, 0_u32);
    for (index, item) in params.assets.iter().enumerate() {
        match add_one(scope, project_id, item).await? {
            Ok(outcome) if outcome.created => {
                counts.0 += 1;
                record_audit_event(
                    &scope.pool,
                    Some(scope.caller.user_id),
                    Some(project_id),
                    ASSET_ADDED_ACTION,
                    &outcome.asset.id.to_string(),
                )
                .await
                .map_err(|_| ToolFailure::Internal)?;
                results.push(item_result(index, "created", Some(&outcome), None));
            }
            Ok(outcome) => {
                counts.1 += 1;
                results.push(item_result(index, "exists", Some(&outcome), None));
            }
            Err(reason) => {
                counts.2 += 1;
                results.push(item_result(index, "rejected", None, Some(reason)));
            }
        }
    }
    Ok(clean_value(&json!({
        "created": counts.0, "exists": counts.1, "rejected": counts.2,
        "results": results,
        "message": format!("Assets processed {}", surface.label()),
    })))
}

/// The outcome of one item: `Ok(Ok)` stored or found, `Ok(Err)` rejected with a fixed reason, `Err` a failure of
/// the call itself.
async fn add_one(
    scope: &Scope,
    project_id: i64,
    item: &NewAssetItem,
) -> Result<Result<CandidateOutcome, String>, ToolFailure> {
    if item.value.chars().any(char::is_control) {
        return Ok(Err("the value has a control character".to_owned()));
    }
    let kind = match AssetKind::from_str(&item.kind) {
        Ok(kind) => kind,
        Err(error) => return Ok(Err(error.to_string())),
    };
    if let Err(error) = limes_core::asset::normalise(kind, &item.value) {
        return Ok(Err(error.to_string()));
    }
    match assets::add_candidate(
        &scope.pool,
        project_id,
        kind,
        &item.value,
        scope.caller.user_id,
    )
    .await
    {
        Ok(outcome) => Ok(Ok(outcome)),
        Err(DbError::Invalid) => Ok(Err("the value could not be added".to_owned())),
        Err(_) => Err(ToolFailure::Internal),
    }
}

fn item_result(
    index: usize,
    status: &str,
    outcome: Option<&CandidateOutcome>,
    reason: Option<String>,
) -> Value {
    json!({
        "index": index, "status": status,
        "asset_id": outcome.map(|found| found.asset.id),
        "value": outcome.map(|found| found.asset.value.as_str()),
        "scope_tier": outcome.map(|found| found.asset.scope_tier.as_str()),
        "reason": reason,
    })
}
