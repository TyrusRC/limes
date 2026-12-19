//! Attack paths: the combination findings with the path that made each one match, and the blast radius of one
//! chosen asset. Both are read-only views over the project's own graph; the numbers never touch the score.

use askama::Template;
use axum::{extract::State, http::StatusCode, response::Response};
use limes_db::{
    assets::{self, AssetFilter},
    briefing::{self, AttackPathRow},
};
use limes_graph::{MAX_DEPTH, PathView, attack_path_view, blast_radius};
use serde::Deserialize;

use super::support::{base_url, choice, query_string, severity_label};
use crate::{
    AppState,
    error::AppError,
    extract::AppQuery,
    policy::{Principal, ProjectScope},
    views::{self, Page, Section},
};

/// Paths shown per page; each one costs three small queries, so the page is shorter than the other lists.
const PATHS_PER_PAGE: i64 = 20;
/// Assets offered in the blast-radius picker.
const PICKER_ASSETS: i64 = 200;
const DEFAULT_DEPTH: u8 = 2;
const DEPTHS: [&str; 4] = ["1", "2", "3", "4"];

#[derive(Deserialize, Default)]
pub struct PathQuery {
    after: Option<i64>,
    asset: Option<i64>,
    depth: Option<String>,
}

struct PathRow {
    row: AttackPathRow,
    severity: &'static str,
    view: Option<PathView>,
}

struct RadiusRow {
    hop: u8,
    via: String,
    kind: String,
    label: String,
    asset_id: Option<i64>,
    open_findings: i64,
    severity: &'static str,
}

struct Radius {
    asset_value: String,
    depth: u8,
    rows: Vec<RadiusRow>,
    truncated: bool,
}

struct PickerAsset {
    id: i64,
    value: String,
}

#[derive(Template)]
#[template(path = "attack_paths.html")]
struct AttackPathsPage {
    page: Page,
    base: String,
    rows: Vec<PathRow>,
    next_query: Option<String>,
    picker: Vec<PickerAsset>,
    selected_asset: i64,
    depths: &'static [&'static str],
    selected_depth: String,
    radius: Option<Radius>,
}

pub async fn list(
    State(state): State<AppState>,
    principal: Principal,
    scope: ProjectScope,
    AppQuery(query): AppQuery<PathQuery>,
) -> Result<Response, AppError> {
    let project_id = scope.project().id;
    let depth_choice = choice(query.depth.as_deref(), &DEPTHS)?;
    let depth: u8 = depth_choice
        .and_then(|text| text.parse().ok())
        .unwrap_or(DEFAULT_DEPTH)
        .min(MAX_DEPTH);
    let mut found = briefing::attack_paths_page(
        &state.pool,
        project_id,
        true,
        query.after.unwrap_or(0).max(0),
        PATHS_PER_PAGE + 1,
    )
    .await?;
    let has_more = found.len() > PATHS_PER_PAGE as usize;
    found.truncate(PATHS_PER_PAGE as usize);
    let next_query = match (has_more, found.last()) {
        (true, Some(last)) => Some(query_string(&[
            ("after", &last.finding_id.to_string()),
            (
                "asset",
                &query.asset.map(|id| id.to_string()).unwrap_or_default(),
            ),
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
    let radius = match query.asset {
        Some(asset_id) => radius_of(&state, project_id, asset_id, depth).await?,
        None => None,
    };
    let picker = assets::list_filtered(
        &state.pool,
        project_id,
        &AssetFilter::default(),
        0,
        PICKER_ASSETS,
    )
    .await?
    .into_iter()
    .map(|asset| PickerAsset {
        id: asset.id,
        value: asset.value,
    })
    .collect();
    Ok(views::render(
        StatusCode::OK,
        &AttackPathsPage {
            page: principal.page_in(&scope, Section::AttackPaths),
            base: base_url(&scope),
            rows,
            next_query,
            picker,
            selected_asset: query.asset.unwrap_or(0),
            depths: &DEPTHS,
            selected_depth: depth.to_string(),
            radius,
        },
    ))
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
