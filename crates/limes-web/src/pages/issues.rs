//! Issues: the open findings grouped by definition, worst first.

use askama::Template;
use axum::{extract::State, http::StatusCode, response::Response};
use limes_db::findings::{self, IssueGroup};

use super::support::{base_url, query_string, severity_label};
use crate::{
    AppState,
    error::AppError,
    policy::{Principal, ProjectScope},
    views::{self, Page, Section},
};

struct IssueRow {
    group: IssueGroup,
    severity: &'static str,
    href: String,
}

#[derive(Template)]
#[template(path = "issues.html")]
struct IssuesPage {
    page: Page,
    rows: Vec<IssueRow>,
}

pub async fn list(
    State(state): State<AppState>,
    principal: Principal,
    scope: ProjectScope,
) -> Result<Response, AppError> {
    let groups = findings::list_issue_groups(&state.pool, scope.project().id).await?;
    let base = base_url(&scope);
    let rows = groups
        .into_iter()
        .map(|group| IssueRow {
            severity: severity_label(group.worst_severity),
            href: format!(
                "{base}/findings?{}",
                query_string(&[
                    ("definition", &group.definition_id),
                    ("status", "unresolved")
                ])
            ),
            group,
        })
        .collect();
    Ok(views::render(
        StatusCode::OK,
        &IssuesPage {
            page: principal.page_in(&scope, Section::Issues),
            rows,
        },
    ))
}
