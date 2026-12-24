use std::collections::HashMap;

use axum::{extract::State, http::StatusCode, response::Response};
use limes_db::{
    dashboard::{self, ProjectSummary},
    projects::{self, Project},
};

use crate::{
    AppState,
    error::AppError,
    policy::Principal,
    views::{self, HomePage, ProjectCard, ProjectLink},
};

fn card(project: Project, summary: Option<ProjectSummary>) -> ProjectCard {
    let (score, grade, last_scan) = summary.as_ref().map_or((None, None, None), |known| {
        (known.score, known.grade.clone(), known.last_scan.clone())
    });
    ProjectCard {
        score,
        grade,
        last_scan,
        urgent_findings: summary.as_ref().map_or(0, |known| known.urgent_findings),
        assets: summary.as_ref().map_or(0, |known| known.assets),
        link: project.into(),
    }
}

/// The projects the user belongs to; global admins see all of them.
pub async fn index(
    State(state): State<AppState>,
    principal: Principal,
) -> Result<Response, AppError> {
    render_home(&state, &principal, StatusCode::OK, Vec::new(), "", "").await
}

pub async fn render_home(
    state: &AppState,
    principal: &Principal,
    status: StatusCode,
    errors: Vec<String>,
    name_value: &str,
    slug_value: &str,
) -> Result<Response, AppError> {
    let listed = if principal.is_global_admin() {
        projects::list_all(&state.pool).await?
    } else {
        projects::list_for_user(&state.pool, principal.user_id()).await?
    };
    let ids: Vec<i64> = listed.iter().map(|project| project.id).collect();
    let mut summaries: HashMap<i64, ProjectSummary> =
        dashboard::project_summaries(&state.pool, &ids)
            .await?
            .into_iter()
            .map(|summary| (summary.project_id, summary))
            .collect();
    let archived = projects::list_archived(
        &state.pool,
        principal.user_id(),
        principal.is_global_admin(),
    )
    .await?;
    Ok(views::render(
        status,
        &HomePage {
            page: principal.page().at("projects"),
            projects: listed
                .into_iter()
                .map(|project| {
                    let summary = summaries.remove(&project.id);
                    card(project, summary)
                })
                .collect(),
            archived: archived.into_iter().map(ProjectLink::from).collect(),
            is_global_admin: principal.is_global_admin(),
            errors,
            name_value: name_value.to_owned(),
            slug_value: slug_value.to_owned(),
        },
    ))
}
