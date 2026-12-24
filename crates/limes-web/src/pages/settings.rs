//! Project settings: rename, archive or restore, and delete. Admin only.

use askama::Template;
use axum::{extract::State, http::StatusCode, response::Response};
use limes_db::{projects, record_audit_event, scans};
use serde::Deserialize;

use super::support::base_url;
use crate::{
    AppState,
    error::AppError,
    extract::AppForm,
    flash::{self, Flash},
    policy::{Principal, ProjectScope},
    validation::clean_project_name,
    views::{self, Page, Section},
};

#[derive(Template)]
#[template(path = "settings.html")]
struct SettingsPage {
    page: Page,
    base: String,
    name: String,
    is_archived: bool,
    errors: Vec<String>,
}

fn render(
    principal: &Principal,
    scope: &ProjectScope,
    status: StatusCode,
    errors: Vec<String>,
) -> Response {
    views::render(
        status,
        &SettingsPage {
            page: principal.page_in(scope, Section::Settings),
            base: base_url(scope),
            name: scope.project().name.clone(),
            is_archived: scope.project().is_archived,
            errors,
        },
    )
}

pub async fn page(principal: Principal, scope: ProjectScope) -> Response {
    render(&principal, &scope, StatusCode::OK, Vec::new())
}

async fn audit(
    state: &AppState,
    principal: &Principal,
    scope: &ProjectScope,
    action: &str,
) -> Result<(), AppError> {
    record_audit_event(
        &state.pool,
        Some(principal.user_id()),
        Some(scope.project().id),
        action,
        &scope.project().slug,
    )
    .await?;
    Ok(())
}

fn back(state: &AppState, scope: &ProjectScope, notice: Flash) -> Response {
    flash::redirect(
        &format!("{}/settings", base_url(scope)),
        notice,
        state.config.cookie_secure,
    )
}

#[derive(Deserialize)]
pub struct NameForm {
    #[serde(default)]
    name: String,
}

pub async fn rename(
    State(state): State<AppState>,
    principal: Principal,
    scope: ProjectScope,
    AppForm(form): AppForm<NameForm>,
) -> Result<Response, AppError> {
    let Some(name) = clean_project_name(&form.name) else {
        return Ok(render(
            &principal,
            &scope,
            StatusCode::UNPROCESSABLE_ENTITY,
            vec!["Enter a project name of up to 200 characters.".to_owned()],
        ));
    };
    projects::rename(&state.pool, scope.project().id, name).await?;
    audit(&state, &principal, &scope, "project_renamed").await?;
    Ok(back(&state, &scope, Flash::ProjectRenamed))
}

/// Stops every run that has not ended. A run that ends in the meantime is left as it is.
async fn stop_runs(state: &AppState, project_id: i64) -> Result<(), AppError> {
    for run_id in scans::unfinished_runs(&state.pool, project_id).await? {
        if let Err(error) = scans::request_stop(&state.pool, project_id, run_id).await {
            tracing::warn!(%error, run_id, "could not stop a run of a project being closed");
        }
    }
    Ok(())
}

pub async fn archive(
    State(state): State<AppState>,
    principal: Principal,
    scope: ProjectScope,
) -> Result<Response, AppError> {
    projects::archive(&state.pool, scope.project(), principal.user_id()).await?;
    // Also when it was archived already, so that a stop that failed can be tried again.
    stop_runs(&state, scope.project().id).await?;
    Ok(back(&state, &scope, Flash::ProjectArchived))
}

pub async fn restore(
    State(state): State<AppState>,
    principal: Principal,
    scope: ProjectScope,
) -> Result<Response, AppError> {
    if projects::restore(&state.pool, scope.project().id).await? {
        audit(&state, &principal, &scope, "project_restored").await?;
    }
    Ok(back(&state, &scope, Flash::ProjectRestored))
}

#[derive(Deserialize)]
pub struct DeleteForm {
    #[serde(default)]
    confirm: String,
}

pub async fn delete(
    State(state): State<AppState>,
    principal: Principal,
    scope: ProjectScope,
    AppForm(form): AppForm<DeleteForm>,
) -> Result<Response, AppError> {
    if form.confirm.trim() != scope.project().name {
        return Ok(render(
            &principal,
            &scope,
            StatusCode::UNPROCESSABLE_ENTITY,
            vec!["The project was not deleted: the name typed did not match.".to_owned()],
        ));
    }
    stop_runs(&state, scope.project().id).await?;
    projects::delete(&state.pool, scope.project(), principal.user_id()).await?;
    Ok(flash::redirect(
        "/",
        Flash::ProjectDeleted,
        state.config.cookie_secure,
    ))
}
