//! The tool bodies. Each takes a [`Scope`] (the caller and, for project tools, the proof that the caller may see
//! the project) and bounded, validated parameters, and returns a cleaned JSON value. Every query below filters on
//! the project id of the scope, so an id that belongs to another project is simply not found.

use limes_core::{
    finding::{Severity, Status},
    role::Role,
};
use limes_db::{
    assets::{self, AssetFilter},
    briefing, findings, projects, scans, tags,
};
use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::{Value, json};

use crate::{
    failure::ToolFailure,
    output::{clean_evidence, clean_value},
    scope::Scope,
};

const DEFAULT_PAGE: u32 = 50;
const MAX_PAGE: u32 = 100;
/// Facts shown with one asset.
const MAX_FACTS: usize = 100;

pub(crate) fn page_size(limit: Option<u32>) -> Result<i64, ToolFailure> {
    match limit {
        None => Ok(i64::from(DEFAULT_PAGE)),
        Some(limit) if (1..=MAX_PAGE).contains(&limit) => Ok(i64::from(limit)),
        Some(_) => Err(ToolFailure::Invalid("limit must be between 1 and 100")),
    }
}

pub(crate) fn positive_id(id: i64) -> Result<i64, ToolFailure> {
    if id >= 1 {
        Ok(id)
    } else {
        Err(ToolFailure::Invalid("ids start at 1"))
    }
}

pub(crate) fn optional_cursor(id: Option<i64>) -> Result<Option<i64>, ToolFailure> {
    id.map(|id| {
        if id >= 0 {
            Ok(id)
        } else {
            Err(ToolFailure::Invalid("cursors are not negative"))
        }
    })
    .transpose()
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ProjectParams {
    /// The project's slug, as returned by list_projects.
    pub project: String,
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ListAssetsParams {
    /// The project's slug.
    pub project: String,
    /// Return assets with an id greater than this (the `next_after_id` of the previous page).
    pub after_id: Option<i64>,
    /// Only assets with this tag (a name such as `production`).
    pub tag: Option<String>,
    /// Page size, 1 to 100 (default 50).
    pub limit: Option<u32>,
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AssetParams {
    /// The project's slug.
    pub project: String,
    pub asset_id: i64,
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ListFindingsParams {
    /// The project's slug.
    pub project: String,
    /// One of open, fixed, waived, false_positive, regressed.
    pub status: Option<String>,
    /// One of info, low, medium, high, critical.
    pub min_severity: Option<String>,
    pub asset_id: Option<i64>,
    /// Cursor from the previous page: both `next_after_severity` and `next_after_id`.
    pub after_severity: Option<i16>,
    pub after_id: Option<i64>,
    /// Page size, 1 to 100 (default 50).
    pub limit: Option<u32>,
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct FindingParams {
    /// The project's slug.
    pub project: String,
    pub finding_id: i64,
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ListRunsParams {
    /// The project's slug.
    pub project: String,
    /// Return runs with an id below this (the `next_before_id` of the previous page).
    pub before_id: Option<i64>,
    /// Page size, 1 to 100 (default 50).
    pub limit: Option<u32>,
}

pub async fn list_projects(scope: &Scope) -> Result<Value, ToolFailure> {
    let caller = &scope.caller;
    let listed: Vec<(projects::Project, Option<Role>)> = if caller.is_global_admin {
        projects::list_all(&scope.pool)
            .await?
            .into_iter()
            .map(|project| (project, Some(Role::Admin)))
            .collect()
    } else {
        projects::list_with_roles_for_user(&scope.pool, caller.user_id).await?
    };
    let rows: Vec<Value> = listed
        .into_iter()
        .map(|(project, role)| {
            json!({
                "slug": project.slug,
                "name": project.name,
                "role": role.map(Role::as_str),
            })
        })
        .collect();
    Ok(clean_value(&json!({"projects": rows})))
}

pub async fn get_score(scope: &Scope) -> Result<Value, ToolFailure> {
    let snapshot = findings::latest_score_snapshot(&scope.pool, scope.project_id()?).await?;
    let manual_open =
        limes_db::manual_findings::open_count(&scope.pool, scope.project_id()?).await?;
    let data = match snapshot {
        None => json!({"score": null, "message": "no score has been computed yet"}),
        Some(snapshot) => json!({
            "date": snapshot.date,
            "model_version": snapshot.model_version,
            "score": snapshot.score,
            "raw_score": snapshot.raw_score,
            "grade": snapshot.grade,
            "coverage_permille": snapshot.coverage_permille,
            "unscored_assets": snapshot.unscored_assets,
            "open_issues": snapshot.open_issues,
            "open_manual_findings": manual_open,
            "categories": snapshot.categories,
        }),
    };
    Ok(clean_value(&data))
}

pub async fn list_assets(scope: &Scope, params: &ListAssetsParams) -> Result<Value, ToolFailure> {
    let limit = page_size(params.limit)?;
    let after = optional_cursor(params.after_id)?.unwrap_or(0);
    let project_id = scope.project_id()?;
    let tag = params
        .tag
        .as_deref()
        .map(limes_core::tag::normalise)
        .transpose()
        .map_err(|_| ToolFailure::Invalid("tag is not a valid tag name"))?;
    let filter = AssetFilter {
        tag,
        ..AssetFilter::default()
    };
    let rows = assets::list_filtered(&scope.pool, project_id, &filter, after, limit).await?;
    let ids: Vec<i64> = rows.iter().map(|asset| asset.id).collect();
    let mut tag_names = tags::names_for_assets(&scope.pool, project_id, &ids).await?;
    let next = (rows.len() as i64 == limit)
        .then(|| rows.last().map(|asset| asset.id))
        .flatten();
    let items: Vec<Value> = rows
        .into_iter()
        .map(|asset| {
            let tags = tag_names.remove(&asset.id).unwrap_or_default();
            json!({
                "id": asset.id, "kind": asset.kind, "value": asset.value, "scope_tier": asset.scope_tier,
                "state": asset.state, "cadence_tier": asset.cadence_tier, "tags": tags,
                "first_seen": asset.first_seen, "last_seen": asset.last_seen,
            })
        })
        .collect();
    Ok(clean_value(
        &json!({"assets": items, "next_after_id": next}),
    ))
}

/// Superseded fact values and open findings shown with one asset.
const MAX_HISTORY: usize = 20;
const MAX_ASSET_FINDINGS: i64 = 20;

pub async fn get_asset(scope: &Scope, params: &AssetParams) -> Result<Value, ToolFailure> {
    let project_id = scope.project_id()?;
    let asset_id = positive_id(params.asset_id)?;
    let asset = assets::find(&scope.pool, project_id, asset_id)
        .await?
        .ok_or(ToolFailure::NotFound)?;
    let facts = assets::facts(&scope.pool, project_id, asset_id).await?;
    let tag_names: Vec<String> = tags::for_asset(&scope.pool, project_id, asset_id)
        .await?
        .into_iter()
        .map(|tag| tag.name)
        .collect();
    let shown: Vec<Value> = facts
        .iter()
        .take(MAX_FACTS)
        .map(|fact| json!({"kind": fact.kind, "key": fact.key, "value": fact.value, "source": fact.source}))
        .collect();
    let history: Vec<Value> = assets::fact_history(&scope.pool, project_id, asset_id)
        .await?
        .into_iter()
        .take(MAX_HISTORY)
        .map(|fact| json!({"kind": fact.kind, "key": fact.key, "previous_value": fact.value, "source": fact.source}))
        .collect();
    let open_findings: Vec<Value> = briefing::asset_findings(
        &scope.pool,
        project_id,
        asset_id,
        MAX_ASSET_FINDINGS,
    )
    .await?
    .into_iter()
    .map(|finding| {
        json!({
            "id": finding.id, "title": finding.title, "severity": severity_name(finding.severity),
            "status": finding.status, "location": finding.location,
        })
    })
    .collect();
    Ok(clean_value(&json!({
        "id": asset.id, "kind": asset.kind, "value": asset.value, "scope_tier": asset.scope_tier,
        "state": asset.state, "cadence_tier": asset.cadence_tier, "tags": tag_names,
        "first_seen": asset.first_seen, "last_seen": asset.last_seen,
        "facts": shown, "facts_total": facts.len(),
        "history": history, "open_findings": open_findings,
    })))
}

pub async fn list_findings(
    scope: &Scope,
    params: &ListFindingsParams,
) -> Result<Value, ToolFailure> {
    let limit = page_size(params.limit)?;
    let status = params
        .status
        .as_deref()
        .map(str::parse::<Status>)
        .transpose()
        .map_err(|_| ToolFailure::Invalid("unknown status"))?;
    let min_severity = params
        .min_severity
        .as_deref()
        .map(str::parse::<Severity>)
        .transpose()
        .map_err(|_| ToolFailure::Invalid("unknown severity"))?;
    let asset_id = params.asset_id.map(positive_id).transpose()?;
    let after = match (params.after_severity, optional_cursor(params.after_id)?) {
        (None, None) => None,
        (Some(severity), Some(id)) if (0..=4).contains(&severity) => {
            Some(findings::FindingCursor { severity, id })
        }
        _ => {
            return Err(ToolFailure::Invalid(
                "send both after_severity (0 to 4) and after_id, or neither",
            ));
        }
    };
    let filter = findings::FindingFilter {
        status,
        min_severity,
        asset_id,
        ..findings::FindingFilter::default()
    };
    let rows =
        findings::list_findings(&scope.pool, scope.project_id()?, &filter, after, limit).await?;
    let next = (rows.len() as i64 == limit)
        .then(|| rows.last().map(findings::FindingRow::cursor))
        .flatten();
    let items: Vec<Value> = rows
        .iter()
        .map(|row| {
            json!({
                "id": row.id, "asset_id": row.asset_id, "definition_id": row.definition_id,
                "location": row.location, "severity": severity_name(row.severity),
                "confidence": row.confidence, "status": row.effective_status,
                "first_seen": row.first_seen, "last_seen": row.last_seen,
            })
        })
        .collect();
    Ok(clean_value(&json!({
        "findings": items,
        "next_after_severity": next.map(|cursor| cursor.severity),
        "next_after_id": next.map(|cursor| cursor.id),
    })))
}

pub(crate) fn severity_name(value: i16) -> &'static str {
    Severity::from_i16(value).map_or("unknown", Severity::as_str)
}

pub async fn get_finding(scope: &Scope, params: &FindingParams) -> Result<Value, ToolFailure> {
    let finding_id = positive_id(params.finding_id)?;
    let row = findings::get_finding(&scope.pool, scope.project_id()?, finding_id)
        .await?
        .ok_or(ToolFailure::NotFound)?;
    let mut data = clean_value(&json!({
        "id": row.id, "asset_id": row.asset_id, "definition_id": row.definition_id,
        "location": row.location, "severity": severity_name(row.severity),
        "confidence": row.confidence, "status": row.effective_status,
        "first_seen": row.first_seen, "last_seen": row.last_seen, "reopened_count": row.reopened_count,
        "title": row.title, "category": row.category, "description": row.description,
        "why_it_matters": row.why_it_matters, "remediation": row.remediation,
    }));
    // Evidence has its own, tighter cap on top of the common pipeline.
    data["evidence"] = clean_evidence(&row.evidence);
    Ok(data)
}

/// Stored run errors can carry tool output, so only this short class leaves through MCP.
pub(crate) const RUN_FAILED_CODE: &str = "run_failed";

pub async fn list_scan_runs(scope: &Scope, params: &ListRunsParams) -> Result<Value, ToolFailure> {
    let limit = page_size(params.limit)?;
    let before = optional_cursor(params.before_id)?.unwrap_or(i64::MAX);
    let rows = scans::list_runs(&scope.pool, scope.project_id()?, before, limit).await?;
    let next = (rows.len() as i64 == limit)
        .then(|| rows.last().map(|run| run.id))
        .flatten();
    let items: Vec<Value> = rows
        .into_iter()
        .map(|run| {
            json!({
                "id": run.id, "root_asset_id": run.root_asset_id, "mode": run.mode, "status": run.status,
                "trigger": run.trigger, "created_at": run.created_at, "started_at": run.started_at,
                "finished_at": run.finished_at, "error": run.error.as_deref().map(|_| RUN_FAILED_CODE),
            })
        })
        .collect();
    Ok(clean_value(&json!({"runs": items, "next_before_id": next})))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn page_sizes_and_ids_are_bounded() {
        assert_eq!(page_size(None), Ok(50));
        assert_eq!(page_size(Some(100)), Ok(100));
        assert!(page_size(Some(0)).is_err() && page_size(Some(101)).is_err());
        assert!(positive_id(0).is_err() && positive_id(-5).is_err() && positive_id(1).is_ok());
        assert!(optional_cursor(Some(-1)).is_err());
        assert_eq!(optional_cursor(None), Ok(None));
    }
}
