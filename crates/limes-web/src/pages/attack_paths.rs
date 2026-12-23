//! The data behind the lower half of the attack paths page: the combination findings with the path that made each
//! one match, and the blast radius of one chosen asset. Both are read-only and never touch the score.

use limes_db::{
    assets,
    briefing::{self, AttackPathRow},
};
use limes_graph::{MAX_DEPTH, PathView, attack_path_view, blast_radius};

use super::support::{choice, query_string, severity_label};
use crate::{AppState, error::AppError};

/// Paths shown per page; each one costs three small queries, so the page is shorter than the other lists.
const PATHS_PER_PAGE: i64 = 20;
const DEFAULT_DEPTH: u8 = 2;
pub(crate) const DEPTHS: [&str; 4] = ["1", "2", "3", "4"];

pub(crate) struct PathRow {
    pub(crate) row: AttackPathRow,
    pub(crate) severity: &'static str,
    pub(crate) view: Option<PathView>,
}

pub(crate) struct RadiusRow {
    pub(crate) hop: u8,
    pub(crate) via: String,
    pub(crate) kind: String,
    pub(crate) label: String,
    pub(crate) asset_id: Option<i64>,
    pub(crate) open_findings: i64,
    pub(crate) severity: &'static str,
}

pub(crate) struct Radius {
    pub(crate) asset_value: String,
    pub(crate) depth: u8,
    pub(crate) rows: Vec<RadiusRow>,
    pub(crate) truncated: bool,
}

/// The combination paths of one page and, for a chosen asset, its blast radius.
pub(crate) struct Paths {
    pub rows: Vec<PathRow>,
    pub next_query: Option<String>,
    pub selected_depth: String,
    pub radius: Option<Radius>,
}

pub(crate) async fn load(
    state: &AppState,
    project_id: i64,
    after: Option<i64>,
    asset: Option<i64>,
    depth: Option<&str>,
) -> Result<Paths, AppError> {
    let depth_choice = choice(depth, &DEPTHS)?;
    let depth: u8 = depth_choice
        .and_then(|text| text.parse().ok())
        .unwrap_or(DEFAULT_DEPTH)
        .min(MAX_DEPTH);
    let mut found = briefing::attack_paths_page(
        &state.pool,
        project_id,
        true,
        after.unwrap_or(0).max(0),
        PATHS_PER_PAGE + 1,
    )
    .await?;
    let has_more = found.len() > PATHS_PER_PAGE as usize;
    found.truncate(PATHS_PER_PAGE as usize);
    let next_query = match (has_more, found.last()) {
        (true, Some(last)) => Some(query_string(&[
            ("after", &last.finding_id.to_string()),
            ("asset", &asset.map(|id| id.to_string()).unwrap_or_default()),
            ("depth", depth_choice.unwrap_or_default()),
        ])),
        _ => None,
    };
    let mut rows = Vec::with_capacity(found.len());
    for row in found {
        let view = attack_path_view(&state.pool, project_id, row.finding_id, row.asset_id).await?;
        rows.push(PathRow {
            severity: severity_label(row.severity),
            view,
            row,
        });
    }
    let radius = match asset {
        Some(asset_id) => radius_of(state, project_id, asset_id, depth).await?,
        None => None,
    };
    Ok(Paths {
        rows,
        next_query,
        selected_depth: depth.to_string(),
        radius,
    })
}

/// The radius of an asset of this project; an id that is not one of its assets shows nothing.
async fn radius_of(
    state: &AppState,
    project_id: i64,
    asset_id: i64,
    depth: u8,
) -> Result<Option<Radius>, AppError> {
    let Some(asset) = assets::find(&state.pool, project_id, asset_id).await? else {
        return Ok(None);
    };
    let reached = blast_radius(&state.pool, project_id, asset_id, depth, &[], None).await?;
    let rows = reached
        .nodes
        .into_iter()
        .filter(|node| node.hop > 0)
        .map(|node| RadiusRow {
            hop: node.hop,
            via: node.via.unwrap_or_default(),
            kind: node.node_kind,
            label: node
                .label
                .unwrap_or_else(|| format!("node {}", node.node_id)),
            asset_id: node.asset_id,
            open_findings: node.open_findings,
            severity: node.worst_severity.map_or("", severity_label),
        })
        .collect();
    Ok(Some(Radius {
        asset_value: asset.value,
        depth,
        rows,
        truncated: reached.truncated,
    }))
}
