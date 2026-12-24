//! The context tools: a compact briefing of a whole project and of one asset, built so an agent can understand a
//! situation in one call instead of paging through lists. Everything is bounded (a fixed number of items per
//! section) and passes the output pipeline.

use limes_db::{assets, briefing, findings, overview, tags};
use limes_graph::blast_radius;
use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::{Value, json};

use crate::{
    failure::ToolFailure,
    feeds::{attack_path_json, checked_timestamp, event_json, request_json},
    output::clean_value,
    read::{AssetParams, positive_id, severity_name},
    scope::Scope,
};

const TOP_ISSUES: usize = 10;
const CHANGE_ITEMS: i64 = 10;
const REVIEW_ITEMS: i64 = 5;
const EVENT_ITEMS: i64 = 10;
const OVERDUE_ITEMS: i64 = 5;
const PATH_ITEMS: i64 = 5;
const BLAST_PATHS: usize = 3;
const BLAST_DEPTH: u8 = 2;
const BLAST_LABELS: usize = 8;
const ASSET_FACTS: usize = 40;
const ASSET_HISTORY: usize = 15;
const ASSET_FINDINGS: i64 = 20;
const ASSET_NEIGHBOURS: i64 = 30;
const SEVERITIES: [&str; 5] = ["info", "low", "medium", "high", "critical"];

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ContextParams {
    /// The project's slug.
    pub project: String,
    /// Optional time (RFC 3339 or a date). When given, the briefing lists the findings that are new or regressed
    /// since then.
    pub since: Option<String>,
}

pub async fn get_project(scope: &Scope) -> Result<Value, ToolFailure> {
    let access = scope.access()?;
    let counts = findings::severity_counts(&scope.pool, access.project.id).await?;
    Ok(clean_value(&json!({
        "slug": access.project.slug, "name": access.project.name, "your_role": access.role.as_str(),
        "open_findings_by_severity": severity_map(&counts),
    })))
}

fn severity_map(counts: &[i64; 5]) -> Value {
    let mut map = serde_json::Map::new();
    for (name, count) in SEVERITIES.iter().zip(counts).rev() {
        map.insert((*name).to_owned(), json!(count));
    }
    Value::Object(map)
}

/// The briefing. Sections that fail to load are not silently dropped: the whole call fails, so a briefing is
/// never partial without saying so.
pub async fn get_project_context(
    scope: &Scope,
    params: &ContextParams,
) -> Result<Value, ToolFailure> {
    let project_id = scope.project_id()?;
    let pool = &scope.pool;
    let since = checked_timestamp(scope, params.since.as_deref()).await?;

    let score = overview::current_score(pool, project_id).await?;
    let counts = findings::severity_counts(pool, project_id).await?;
    let by_status: serde_json::Map<String, Value> = briefing::status_counts(pool, project_id)
        .await?
        .into_iter()
        .map(|(status, count)| (status, json!(count)))
        .collect();
    let groups = findings::list_issue_groups(pool, project_id).await?;
    let mut top_issues = Vec::new();
    for group in groups.iter().take(TOP_ISSUES) {
        let text = findings::definition_text(pool, &group.definition_id).await?;
        top_issues.push(json!({
            "title": group.title, "category": group.category,
            "worst_severity": severity_name(group.worst_severity),
            "findings": group.finding_count, "assets": group.asset_count, "manual": group.manual,
            "why_it_matters": text.as_ref().map(|text| text.why_it_matters.as_str()),
            "remediation": text.as_ref().map(|text| text.remediation.as_str()),
        }));
    }
    let changes = match since {
        None => Value::Null,
        Some(since) => {
            let rows =
                briefing::findings_changed_since(pool, project_id, since, CHANGE_ITEMS * 2).await?;
            let to_json = |change: &str| -> Vec<Value> {
                rows.iter()
                    .filter(|row| row.change == change)
                    .map(|row| {
                        json!({
                            "finding_id": row.id, "asset": row.asset_value, "title": row.title,
                            "severity": severity_name(row.severity), "first_seen": row.first_seen,
                        })
                    })
                    .collect()
            };
            json!({"since": since, "new_findings": to_json("new"), "regressed_findings": to_json("regressed")})
        }
    };
    let paths = briefing::attack_paths_page(pool, project_id, true, 0, PATH_ITEMS).await?;
    let mut blast = Vec::new();
    for path in paths.iter().take(BLAST_PATHS) {
        match blast_radius(pool, project_id, path.asset_id, BLAST_DEPTH, &[], None).await {
            Ok(radius) => {
                let reached = radius.reached_asset_ids(path.asset_id);
                blast.push(json!({
                    "asset": path.asset_value, "reaches_assets": reached.len(),
                    "reaches_nodes": radius.nodes.len(), "truncated": radius.truncated,
                }));
            }
            Err(error) => {
                tracing::error!(%error, "blast radius failed while building a briefing");
                return Err(ToolFailure::Internal);
            }
        }
    }
    let (review_total, review) =
        briefing::assets_needing_review(pool, project_id, REVIEW_ITEMS).await?;
    let events =
        briefing::change_events_page(pool, project_id, None, None, i64::MAX, EVENT_ITEMS).await?;
    let overdue = limes_db::remediation::list_overdue(pool, project_id, OVERDUE_ITEMS).await?;
    let coverage = briefing::scan_coverage(pool, project_id).await?;
    let access = scope.access()?;

    Ok(clean_value(&json!({
        "project": {"slug": access.project.slug, "name": access.project.name, "your_role": access.role.as_str()},
        "score": {
            "score": score.score, "grade": score.grade, "model_version": score.model_version,
            "coverage_permille": score.coverage_permille, "unscored_assets": score.unscored_assets,
            "open_issues": score.open_issues,
            "open_manual_findings": limes_db::manual_findings::open_count(pool, project_id).await?,
        },
        "categories": score.categories.iter().map(|entry| json!({
            "category": entry.category, "score": entry.score, "open_issues": entry.open_issues,
        })).collect::<Vec<_>>(),
        "top_penalties": score.top_penalties.iter().map(|penalty| json!({
            "asset": penalty.asset_value, "issue": penalty.definition_title,
            "category": penalty.category, "points": penalty.points,
        })).collect::<Vec<_>>(),
        "findings": {"open_by_severity": severity_map(&counts), "by_status": by_status},
        "top_open_issues": top_issues,
        "changes_since": changes,
        "attack_paths": {
            "unresolved_shown": paths.iter().map(attack_path_json).collect::<Vec<_>>(),
            "blast_radius": blast,
        },
        "assets_needing_review": {
            "total": review_total,
            "sample": review.iter().map(|asset| json!({"id": asset.id, "kind": asset.kind, "value": asset.value})).collect::<Vec<_>>(),
        },
        "recent_changes": events.iter().map(event_json).collect::<Vec<_>>(),
        "overdue_remediation": overdue.iter().map(request_json).collect::<Vec<_>>(),
        "scan_coverage": {
            "active_owned_assets": coverage.active_assets, "scannable_roots": coverage.scannable_roots,
            "assets_due_for_scan": coverage.assets_due_for_scan, "runs_in_flight": coverage.runs_in_flight,
            "last_run_at": coverage.last_run_at, "last_successful_run_at": coverage.last_successful_run_at,
        },
        "note": "Each list shows the most relevant items only; use the list tools for the rest.",
    })))
}

pub async fn get_asset_context(scope: &Scope, params: &AssetParams) -> Result<Value, ToolFailure> {
    let project_id = scope.project_id()?;
    let pool = &scope.pool;
    let asset_id = positive_id(params.asset_id)?;
    let asset = assets::find(pool, project_id, asset_id)
        .await?
        .ok_or(ToolFailure::NotFound)?;
    let facts = assets::facts(pool, project_id, asset_id).await?;
    let tag_names: Vec<String> = tags::for_asset(pool, project_id, asset_id)
        .await?
        .into_iter()
        .map(|tag| tag.name)
        .collect();
    let history = assets::fact_history(pool, project_id, asset_id).await?;
    let open = briefing::asset_findings(pool, project_id, asset_id, ASSET_FINDINGS).await?;
    let neighbours =
        briefing::asset_neighbours(pool, project_id, asset_id, ASSET_NEIGHBOURS).await?;
    let radius = blast_radius(pool, project_id, asset_id, BLAST_DEPTH, &[], None)
        .await
        .map_err(|error| {
            tracing::error!(%error, "blast radius failed while building asset context");
            ToolFailure::Internal
        })?;
    let reached = radius.reached_asset_ids(asset_id);
    let reached_labels: Vec<&str> = radius
        .nodes
        .iter()
        .filter(|node| node.asset_id != Some(asset_id))
        .filter_map(|node| node.label.as_deref())
        .take(BLAST_LABELS)
        .collect();
    Ok(clean_value(&json!({
        "asset": {
            "id": asset.id, "kind": asset.kind, "value": asset.value, "scope_tier": asset.scope_tier,
            "state": asset.state, "cadence_tier": asset.cadence_tier, "tags": tag_names,
            "first_seen": asset.first_seen, "last_seen": asset.last_seen,
        },
        "facts": facts.iter().take(ASSET_FACTS).map(|fact| json!({
            "kind": fact.kind, "key": fact.key, "value": fact.value, "source": fact.source,
        })).collect::<Vec<_>>(),
        "facts_total": facts.len(),
        "history_highlights": history.iter().take(ASSET_HISTORY).map(|fact| json!({
            "kind": fact.kind, "key": fact.key, "previous_value": fact.value, "source": fact.source,
        })).collect::<Vec<_>>(),
        "open_findings": open.iter().map(|finding| json!({
            "id": finding.id, "title": finding.title, "severity": severity_name(finding.severity),
            "status": finding.status, "location": finding.location,
        })).collect::<Vec<_>>(),
        "graph_neighbours": neighbours.iter().map(|node| json!({
            "direction": node.direction, "relation": node.edge_kind, "confidence": node.confidence,
            "kind": node.node_kind, "asset_id": node.asset_id, "label": node.label,
        })).collect::<Vec<_>>(),
        "blast_radius": {
            "depth": BLAST_DEPTH, "reaches_assets": reached.len(), "reaches_nodes": radius.nodes.len(),
            "sample": reached_labels, "truncated": radius.truncated,
        },
    })))
}
