//! Lookalike domains: names that resemble the project's root domains and exist in DNS. They belong to third parties,
//! so the page shows them as text and offers no action that would touch them.

use askama::Template;
use axum::{extract::State, http::StatusCode, response::Response};
use limes_core::role::Role;
use limes_db::lookalikes::{self, Lookalike, Watch};
use serde::Deserialize;

use super::support::base_url;
use crate::{
    AppState,
    error::AppError,
    extract::{AppForm, AppPath},
    flash::{self, Flash},
    policy::{Principal, ProjectScope},
    views::{self, Page, Section},
};

#[derive(Template)]
#[template(path = "lookalikes.html")]
struct LookalikesPage {
    page: Page,
    base: String,
    watch: Watch,
    rows: Vec<Lookalike>,
    can_manage: bool,
    can_triage: bool,
    states: [&'static str; 4],
}

pub async fn list(
    State(state): State<AppState>,
    principal: Principal,
    scope: ProjectScope,
) -> Result<Response, AppError> {
    let project_id = scope.project().id;
    Ok(views::render(
        StatusCode::OK,
        &LookalikesPage {
            page: principal.page_in(&scope, Section::Lookalikes),
            base: base_url(&scope),
            watch: lookalikes::watch(&state.pool, project_id).await?,
            rows: lookalikes::list(&state.pool, project_id).await?,
            can_manage: scope.role() >= Role::Admin,
            can_triage: scope.role() >= Role::Standard,
            states: lookalikes::STATES,
        },
    ))
}

fn back(state: &AppState, scope: &ProjectScope, notice: Flash) -> Response {
    flash::redirect(
        &format!("{}/lookalikes", base_url(scope)),
        notice,
        state.config.cookie_secure,
    )
}

#[derive(Deserialize, Default)]
#[serde(default)]
pub struct SwitchForm {
    enabled: String,
}

pub async fn save(
    State(state): State<AppState>,
    principal: Principal,
    scope: ProjectScope,
    AppForm(form): AppForm<SwitchForm>,
) -> Result<Response, AppError> {
    let on = form.enabled == "on";
    lookalikes::set_enabled(&state.pool, scope.project().id, principal.user_id(), on).await?;
    Ok(back(&state, &scope, Flash::LookalikeWatchSaved))
}

pub async fn run(
    State(state): State<AppState>,
    principal: Principal,
    scope: ProjectScope,
) -> Result<Response, AppError> {
    let queued = lookalikes::request(
        &state.pool,
        scope.project().id,
        Some(principal.user_id()),
        lookalikes::MIN_MINUTES_BETWEEN_RUNS,
    )
    .await?;
    let notice = if queued {
        Flash::BrandCheckQueued
    } else {
        Flash::BrandCheckNotQueued
    };
    Ok(back(&state, &scope, notice))
}

#[derive(Deserialize, Default)]
#[serde(default)]
pub struct StateForm {
    state: String,
}

pub async fn set_state(
    State(state): State<AppState>,
    principal: Principal,
    scope: ProjectScope,
    AppPath((_, lookalike_id)): AppPath<(String, i64)>,
    AppForm(form): AppForm<StateForm>,
) -> Result<Response, AppError> {
    let changed = lookalikes::set_state(
        &state.pool,
        scope.project().id,
        lookalike_id,
        &form.state,
        principal.user_id(),
    )
    .await?;
    let notice = if changed {
        Flash::LookalikeStateSaved
    } else {
        Flash::BrandNotSaved
    };
    Ok(back(&state, &scope, notice))
}
