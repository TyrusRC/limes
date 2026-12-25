//! The write operations: start and stop a scan, add assets and tag them. The caller has already passed the write keys (see
//! [`crate::engine::Engine`]); the validation is shared with the web form through `limes_db::scans`.

use limes_core::scan_level::ScanProfile;
use std::str::FromStr;

use limes_core::{asset::AssetKind, tag as tag_rules};
use limes_db::{
    DbError,
    assets::{self, CandidateOutcome},
    record_audit_event,
    scans::{self, RunMode, ScanError, ZoneScans},
    tags::{self, Assigned, Tag},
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
/// Assets one `tag_assets` call may name, and tags it may add or remove.
pub const MAX_TAGGED_ASSETS_PER_CALL: usize = 50;
pub const MAX_TAGS_PER_CALL: usize = 20;
const ASSET_ADDED_ACTION: &str = "asset_added";
const ASSET_AUTO_APPROVED_ACTION: &str = "asset_auto_approved";
const TAG_CREATED_ACTION: &str = "tag_created";
const ASSET_TAGGED_ACTION: &str = "asset_tagged";
const ASSET_UNTAGGED_ACTION: &str = "asset_untagged";

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct StartScanParams {
    /// The project's slug.
    pub project: String,
    /// The asset to scan: an owned root domain, or a host outside the root domains that may be actively tested (its
    /// web service only).
    pub asset_id: i64,
    /// asm (default), full or check.
    pub mode: Option<String>,
    /// light, standard (default), maximum or custom: how many of the vetted templates an asm or full run uses.
    pub level: Option<String>,
    /// Custom level only: http, dns, ssl or tcp. None means all.
    pub protocols: Option<Vec<String>>,
    /// Custom level only: critical, high, medium, low, info or unknown. None means all.
    pub severities: Option<Vec<String>>,
    /// Custom level only: template tags, any of which selects a template. None means all.
    pub tags: Option<Vec<String>>,
    /// Maximum and custom level only: time limit for each batch of five services, 1 to 24 hours.
    pub timeout_hours: Option<i64>,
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
    let profile = ScanProfile::parse(
        params.level.as_deref().unwrap_or("standard"),
        params.protocols.as_deref().unwrap_or_default(),
        params.tags.as_deref().unwrap_or_default(),
        params.severities.as_deref().unwrap_or_default(),
        params.timeout_hours,
    )
    .map_err(|_| {
        ToolFailure::Invalid("unknown scan level, protocol, severity, tag or time limit")
    })?;
    let mut transaction = scope
        .pool
        .begin()
        .await
        .map_err(|_| ToolFailure::Internal)?;
    let zone_scans = ZoneScans::of(scope.access()?.role, scope.remote_workers);
    match scans::ensure_can_start_run(&mut transaction, project_id, asset_id, zone_scans).await {
        Ok(_) => {}
        Err(ScanError::NotFound) => return Err(ToolFailure::NotFound),
        Err(ScanError::NotScannableRoot) => {
            return Err(ToolFailure::Invalid(
                "a scan starts from an owned root domain, an authorised host outside your root domains, or an approved public address or network of at most a /24 (IPv4) or /120 (IPv6)",
            ));
        }
        Err(ScanError::RunInFlight) => return Err(RUN_IN_FLIGHT),
        Err(ScanError::ZoneNeedsAdmin) => {
            return Err(ToolFailure::Invalid(
                "only a project admin starts scans of an internal zone",
            ));
        }
        Err(ScanError::ZonesOff) => {
            return Err(ToolFailure::Invalid(
                "remote workers are switched off on this server, so internal zones are not scanned",
            ));
        }
        Err(ScanError::ProjectArchived) => {
            return Err(ToolFailure::Invalid(
                "the project is archived, so it starts no scan",
            ));
        }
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
    scans::set_run_profile(&mut transaction, project_id, run_id, &profile).await?;
    transaction
        .commit()
        .await
        .map_err(|_| ToolFailure::Internal)?;
    Ok(json!({
        "run_id": run_id, "status": "queued", "mode": mode.as_str(), "level": profile.level.as_str(),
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
    /// One to 50 assets. New assets are candidates: a person accepts them in the review queue before anything is
    /// actively tested. Only when a project admin turned automatic approval on are host names under an owned root
    /// domain approved at once.
    pub assets: Vec<NewAssetItem>,
}

/// Adds up to [`MAX_ASSETS_PER_CALL`] assets for review (see [`assets::add_candidate`]), validating each as the web form does. One bad item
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
                let asset_id = outcome.asset.id.to_string();
                audit(scope, project_id, ASSET_ADDED_ACTION, &asset_id).await?;
                if outcome.auto_approved {
                    audit(scope, project_id, ASSET_AUTO_APPROVED_ACTION, &asset_id).await?;
                }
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

async fn audit(
    scope: &Scope,
    project_id: i64,
    action: &str,
    target: &str,
) -> Result<(), ToolFailure> {
    record_audit_event(
        &scope.pool,
        Some(scope.caller.user_id),
        Some(project_id),
        action,
        target,
    )
    .await
    .map_err(|_| ToolFailure::Internal)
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

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct TagAssetsParams {
    /// The project's slug.
    pub project: String,
    /// One to 50 asset ids.
    pub asset_ids: Vec<i64>,
    /// Tag names to put on every listed asset, at most 20. A tag that does not exist yet is created.
    #[serde(default)]
    pub add: Vec<String>,
    /// Tag names to take off every listed asset, at most 20.
    #[serde(default)]
    pub remove: Vec<String>,
}

fn tag_names(raw: &[String]) -> Result<Vec<String>, ToolFailure> {
    if raw.len() > MAX_TAGS_PER_CALL {
        return Err(ToolFailure::Invalid("at most 20 tags per list"));
    }
    let mut names = Vec::with_capacity(raw.len());
    for name in raw {
        let name = tag_rules::normalise(name)
            .map_err(|_| ToolFailure::Invalid("tag is not a valid tag name"))?;
        if !names.contains(&name) {
            names.push(name);
        }
    }
    Ok(names)
}

/// Adds and removes tags on up to [`MAX_TAGGED_ASSETS_PER_CALL`] assets of the project. An id that is not in the
/// project gets its own `not_found` result and stops nothing. Every change is audited, as in the web pages.
pub async fn tag_assets(
    scope: &Scope,
    params: &TagAssetsParams,
    surface: Surface,
) -> Result<Value, ToolFailure> {
    if params.asset_ids.is_empty() || params.asset_ids.len() > MAX_TAGGED_ASSETS_PER_CALL {
        return Err(ToolFailure::Invalid("asset_ids must hold 1 to 50 ids"));
    }
    for id in &params.asset_ids {
        positive_id(*id)?;
    }
    let add = tag_names(&params.add)?;
    let remove = tag_names(&params.remove)?;
    if add.is_empty() && remove.is_empty() {
        return Err(ToolFailure::Invalid(
            "name at least one tag to add or remove",
        ));
    }
    if add.iter().any(|name| remove.contains(name)) {
        return Err(ToolFailure::Invalid(
            "a tag cannot be both added and removed",
        ));
    }
    let project_id = scope.project_id()?;
    let known = assets::values_by_id(&scope.pool, project_id, &params.asset_ids).await?;
    let mut added_tags: Vec<Tag> = Vec::new();
    let mut removed_tags: Vec<Tag> = Vec::new();
    if !known.is_empty() {
        for name in &add {
            let made = match tags::create(&scope.pool, project_id, name, Some(scope.caller.user_id))
                .await
            {
                Ok(made) => made,
                Err(DbError::Invalid) => {
                    return Err(ToolFailure::Invalid(
                        "the project already has the most tags it may have",
                    ));
                }
                Err(_) => return Err(ToolFailure::Internal),
            };
            if made.is_new {
                audit(
                    scope,
                    project_id,
                    TAG_CREATED_ACTION,
                    &made.tag.id.to_string(),
                )
                .await?;
            }
            added_tags.push(made.tag);
        }
        for name in &remove {
            removed_tags.extend(tags::find_by_name(&scope.pool, project_id, name).await?);
        }
    }
    let mut results = Vec::with_capacity(params.asset_ids.len());
    for asset_id in &params.asset_ids {
        if !known.contains_key(asset_id) {
            results.push(json!({"asset_id": asset_id, "status": "not_found"}));
            continue;
        }
        let status = retag(scope, project_id, *asset_id, &added_tags, &removed_tags).await?;
        let held: Vec<String> = tags::for_asset(&scope.pool, project_id, *asset_id)
            .await?
            .into_iter()
            .map(|tag| tag.name)
            .collect();
        results.push(json!({"asset_id": asset_id, "status": status, "tags": held}));
    }
    Ok(clean_value(&json!({
        "results": results,
        "message": format!("Tags processed {}", surface.label()),
    })))
}

/// Changes the tags of one asset: `updated`, `unchanged`, or `too_many_tags` when at least one tag did not fit.
/// Removal comes first, so a tag can take the place of another.
async fn retag(
    scope: &Scope,
    project_id: i64,
    asset_id: i64,
    add: &[Tag],
    remove: &[Tag],
) -> Result<&'static str, ToolFailure> {
    let mut status = "unchanged";
    for tag in remove {
        if tags::unassign(&scope.pool, project_id, asset_id, tag.id).await? {
            let target = format!("{asset_id}:{}", tag.id);
            audit(scope, project_id, ASSET_UNTAGGED_ACTION, &target).await?;
            status = "updated";
        }
    }
    let user_id = Some(scope.caller.user_id);
    let mut is_full = false;
    for tag in add {
        match tags::assign(&scope.pool, project_id, asset_id, tag.id, user_id).await? {
            Assigned::Added => {
                let target = format!("{asset_id}:{}", tag.id);
                audit(scope, project_id, ASSET_TAGGED_ACTION, &target).await?;
                status = "updated";
            }
            Assigned::TooMany => is_full = true,
            Assigned::AlreadyThere | Assigned::Missing => {}
        }
    }
    Ok(if is_full { "too_many_tags" } else { status })
}
