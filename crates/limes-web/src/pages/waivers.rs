//! Waivers (accepted risk and false-positive decisions): the list of a project, one waiver and its notes.

use askama::Template;
use axum::{extract::State, http::StatusCode, response::Response};
use limes_core::role::Role;
use limes_db::{
    findings::{self, WaiverDetail},
    remediation::{self, MessageRow, NoteTarget},
};
use serde::Deserialize;

use super::support::{base_url, clean_body};
use crate::{
    AppState,
    error::AppError,
    extract::{AppForm, AppPath},
    filters,
    flash::{self, Flash},
    policy::{Principal, ProjectScope},
    views::{self, Page, Section},
};

#[derive(Deserialize)]
pub struct NoteForm {
    body: String,
}

/// How many waivers the list shows.
const LIST_LIMIT: i64 = 500;

#[derive(Template)]
#[template(path = "waivers.html")]
struct WaiversPage {
    page: Page,
    base: String,
    waivers: Vec<WaiverDetail>,
    limit: i64,
}

pub async fn list(
    State(state): State<AppState>,
    principal: Principal,
    scope: ProjectScope,
) -> Result<Response, AppError> {
    let waivers = findings::list_waivers(&state.pool, scope.project().id, LIST_LIMIT).await?;
    Ok(views::render(
        StatusCode::OK,
        &WaiversPage {
            page: principal.page_in(&scope, Section::Findings),
            base: base_url(&scope),
            waivers,
            limit: LIST_LIMIT,
        },
    ))
}

#[derive(Template)]
#[template(path = "waiver_detail.html")]
struct WaiverPage {
    page: Page,
    base: String,
    waiver: WaiverDetail,
    notes: Vec<MessageRow>,
    can_note: bool,
    errors: Vec<String>,
}

pub async fn show(
    State(state): State<AppState>,
    principal: Principal,
    scope: ProjectScope,
    AppPath((_, waiver_id)): AppPath<(String, i64)>,
) -> Result<Response, AppError> {
    render_detail(
        &state,
        &principal,
        &scope,
        waiver_id,
        StatusCode::OK,
        Vec::new(),
    )
    .await
}

async fn render_detail(
    state: &AppState,
    principal: &Principal,
    scope: &ProjectScope,
    waiver_id: i64,
    status: StatusCode,
    errors: Vec<String>,
) -> Result<Response, AppError> {
    let project_id = scope.project().id;
    let Some(waiver) = findings::find_waiver(&state.pool, project_id, waiver_id).await? else {
        return Ok(views::not_found(principal.page()));
    };
    let notes =
        remediation::list_notes(&state.pool, project_id, NoteTarget::Waiver(waiver_id)).await?;
    Ok(views::render(
        status,
        &WaiverPage {
            page: principal.page_in(scope, Section::Findings),
            base: base_url(scope),
            waiver,
            notes,
            can_note: scope.role().allows(Role::Standard),
            errors,
        },
    ))
}

pub async fn add_note(
    State(state): State<AppState>,
    principal: Principal,
    scope: ProjectScope,
    AppPath((_, waiver_id)): AppPath<(String, i64)>,
    AppForm(form): AppForm<NoteForm>,
) -> Result<Response, AppError> {
    let project_id = scope.project().id;
    if findings::find_waiver(&state.pool, project_id, waiver_id)
        .await?
        .is_none()
    {
        return Ok(views::not_found(principal.page()));
    }
    let Ok(body) = clean_body(&form.body) else {
        return render_detail(
            &state,
            &principal,
            &scope,
            waiver_id,
            StatusCode::UNPROCESSABLE_ENTITY,
            vec!["Write a note of 1 to 4000 characters.".to_owned()],
        )
        .await;
    };
    remediation::add_note(
        &state.pool,
        project_id,
        principal.user_id(),
        NoteTarget::Waiver(waiver_id),
        body,
    )
    .await?;
    Ok(flash::redirect(
        &format!("{}/findings/waivers/{waiver_id}", base_url(&scope)),
        Flash::NoteSaved,
        state.config.cookie_secure,
    ))
}
