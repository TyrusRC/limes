//! The project overview: current score, categories, history, top penalties, severity counts and coverage.

use axum::{extract::State, http::StatusCode, response::Response};
use limes_db::{
    findings,
    overview::{self, CategoryView, PenaltyView, SnapshotRow},
};

use super::support::{base_url, query_string};
use crate::{
    AppState,
    error::AppError,
    policy::{Principal, ProjectScope},
    views::{self, Page, Section},
};

const HISTORY_ROWS: i64 = 30;
const SEVERITY_ORDER: [(usize, &str); 5] = [
    (4, "critical"),
    (3, "high"),
    (2, "medium"),
    (1, "low"),
    (0, "info"),
];

pub struct SeverityCount {
    pub label: &'static str,
    pub count: i64,
    pub href: String,
}

#[derive(askama::Template)]
#[template(path = "overview.html")]
pub struct OverviewPage {
    page: Page,
    role: &'static str,
    score: Option<u16>,
    grade: Option<String>,
    coverage_percent: u16,
    unscored_assets: u32,
    open_issues: u32,
    categories: Vec<CategoryView>,
    penalties: Vec<PenaltyView>,
    severities: Vec<SeverityCount>,
    history: Vec<SnapshotRow>,
    base: String,
}

pub async fn show(
    State(state): State<AppState>,
    principal: Principal,
    scope: ProjectScope,
) -> Result<Response, AppError> {
    let project_id = scope.project().id;
    let score = overview::current_score(&state.pool, project_id).await?;
    let counts = findings::severity_counts(&state.pool, project_id).await?;
    let history = overview::snapshots(&state.pool, project_id, HISTORY_ROWS).await?;
    let base = base_url(&scope);
    let severities = SEVERITY_ORDER
        .iter()
        .map(|(index, label)| SeverityCount {
            label,
            count: counts[*index],
            href: format!(
                "{base}/findings?{}",
                query_string(&[("severity", label), ("status", "unresolved")])
            ),
        })
        .collect();
    Ok(views::render(
        StatusCode::OK,
        &OverviewPage {
            page: principal.page_in(&scope, Section::Overview),
            role: scope.role().as_str(),
            score: score.score,
            grade: score.grade,
            coverage_percent: score.coverage_permille / 10,
            unscored_assets: score.unscored_assets,
            open_issues: score.open_issues,
            categories: score.categories,
            penalties: score.top_penalties,
            severities,
            history,
            base,
        },
    ))
}
