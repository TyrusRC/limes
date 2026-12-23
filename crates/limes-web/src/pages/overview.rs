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

/// SVG points for the score history, oldest to the left, in a 1000 by 950 box.
pub struct Trend {
    line: String,
    area: String,
}

/// `newest_first` is the stored order. A line needs two assessed snapshots.
fn trend(newest_first: &[SnapshotRow]) -> Option<Trend> {
    let scores: Vec<i32> = newest_first
        .iter()
        .rev()
        .filter_map(|snapshot| snapshot.score.map(i32::from))
        .collect();
    let last = i32::try_from(scores.len()).ok()?.checked_sub(1)?;
    if last < 1 {
        return None;
    }
    let line = (0..)
        .zip(&scores)
        .map(|(index, score)| format!("{},{}", index * 1000 / last, 950 - score))
        .collect::<Vec<_>>()
        .join(" ");
    let area = format!("0,950 {line} 1000,950");
    Some(Trend { line, area })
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
    trend: Option<Trend>,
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
            trend: trend(&history),
            history,
            base,
        },
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn snapshot(score: Option<i16>) -> SnapshotRow {
        SnapshotRow {
            date: String::new(),
            score,
            grade: None,
            open_issues: 0,
            coverage_permille: 0,
        }
    }

    #[test]
    fn the_trend_runs_oldest_to_newest_and_skips_unassessed_snapshots() {
        let newest_first = [snapshot(Some(900)), snapshot(None), snapshot(Some(500))];
        let trend = trend(&newest_first).expect("two assessed snapshots draw a line");
        assert_eq!(trend.line, "0,450 1000,50");
        assert_eq!(trend.area, "0,950 0,450 1000,50 1000,950");
    }

    #[test]
    fn one_snapshot_draws_no_line() {
        assert!(trend(&[snapshot(Some(900))]).is_none());
        assert!(trend(&[]).is_none());
    }
}
