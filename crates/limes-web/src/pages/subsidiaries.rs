//! Subsidiaries: the units of a project with what each holds, and assigning one to a root domain or network.

use askama::Template;
use axum::{extract::State, http::StatusCode, response::Response};
use limes_core::role::Role;
use limes_db::subsidiaries::{self, MAX_NAME_CHARS};
use serde::Deserialize;

use super::support::{base_url, severity_label};
use crate::{
    AppState,
    error::AppError,
    extract::{AppForm, AppPath},
    flash::{self, Flash},
    policy::{Principal, ProjectScope},
    views::{self, Page, Section},
};

struct Row {
    id: i64,
    name: String,
    roots: i64,
    assets: i64,
    open_findings: i64,
    /// Severities with open findings, worst first.
    severities: Vec<(&'static str, i64)>,
}

#[derive(Template)]
#[template(path = "subsidiaries.html")]
struct SubsidiariesPage {
    page: Page,
    base: String,
    rows: Vec<Row>,
    can_manage: bool,
    max_name_chars: usize,
    errors: Vec<String>,
}

async fn render(
    state: &AppState,
    principal: &Principal,
    scope: &ProjectScope,
    status: StatusCode,
    errors: Vec<String>,
) -> Result<Response, AppError> {
    let project_id = scope.project().id;
    let mut totals = subsidiaries::totals(&state.pool, project_id).await?;
    let rows = subsidiaries::list(&state.pool, project_id)
        .await?
        .into_iter()
        .map(|unit| {
            let totals = totals.remove(&unit.id).unwrap_or_default();
            Row {
                id: unit.id,
                name: unit.name,
                roots: totals.roots,
                assets: totals.assets,
                open_findings: totals.severities.iter().sum(),
                severities: (0..5_i16)
                    .rev()
                    .zip(totals.severities.iter().rev())
                    .filter(|(_, count)| **count > 0)
                    .map(|(severity, count)| (severity_label(severity), *count))
                    .collect(),
            }
        })
        .collect();
    Ok(views::render(
        status,
        &SubsidiariesPage {
            page: principal.page_in(scope, Section::Subsidiaries),
            base: base_url(scope),
            rows,
            can_manage: scope.role().allows(Role::Admin),
            max_name_chars: MAX_NAME_CHARS,
            errors,
        },
    ))
}

pub async fn list(
    State(state): State<AppState>,
    principal: Principal,
    scope: ProjectScope,
) -> Result<Response, AppError> {
    render(&state, &principal, &scope, StatusCode::OK, Vec::new()).await
}

#[derive(Deserialize)]
pub struct NewSubsidiary {
    name: String,
}

pub async fn create(
    State(state): State<AppState>,
    principal: Principal,
    scope: ProjectScope,
    AppForm(form): AppForm<NewSubsidiary>,
) -> Result<Response, AppError> {
    let name = form.name.trim();
    let problem = if name.is_empty()
        || name.chars().count() > MAX_NAME_CHARS
        || name.chars().any(char::is_control)
    {
        "Enter a name of 1 to 100 characters."
    } else if subsidiaries::create(&state.pool, scope.project().id, name, principal.user_id())
        .await?
    {
        return Ok(flash::redirect(
            &format!("{}/subsidiaries", base_url(&scope)),
            Flash::SubsidiarySaved,
            state.config.cookie_secure,
        ));
    } else {
        "There is a subsidiary of that name already."
    };
    render(
        &state,
        &principal,
        &scope,
        StatusCode::UNPROCESSABLE_ENTITY,
        vec![problem.to_owned()],
    )
    .await
}

pub async fn delete(
    State(state): State<AppState>,
    principal: Principal,
    scope: ProjectScope,
    AppPath((_, id)): AppPath<(String, i64)>,
) -> Result<Response, AppError> {
    // A repeated click finds nothing to delete and lands on the list all the same.
    subsidiaries::delete(&state.pool, scope.project().id, id, principal.user_id()).await?;
    Ok(flash::redirect(
        &format!("{}/subsidiaries", base_url(&scope)),
        Flash::SubsidiaryDeleted,
        state.config.cookie_secure,
    ))
}

#[derive(Deserialize)]
pub struct Assignment {
    /// Empty to take the assignment away.
    #[serde(default)]
    subsidiary_id: String,
}

pub async fn assign(
    State(state): State<AppState>,
    principal: Principal,
    scope: ProjectScope,
    AppPath((_, target_id)): AppPath<(String, i64)>,
    AppForm(form): AppForm<Assignment>,
) -> Result<Response, AppError> {
    let subsidiary_id = match form.subsidiary_id.as_str() {
        "" => None,
        text => Some(
            text.parse::<i64>()
                .map_err(|_| AppError::BadRequest(StatusCode::BAD_REQUEST))?,
        ),
    };
    let project_id = scope.project().id;
    let changed = subsidiaries::assign(
        &state.pool,
        project_id,
        target_id,
        subsidiary_id,
        principal.user_id(),
    )
    .await?;
    // Nothing changed: it is fine when the target already has that value, and not found for anything else.
    if !changed
        && (limes_db::targets::find(&state.pool, project_id, target_id)
            .await?
            .is_none()
            || subsidiaries::assigned(&state.pool, project_id, target_id).await? != subsidiary_id)
    {
        return Ok(views::not_found(principal.page()));
    }
    Ok(flash::redirect(
        &format!("{}/targets/{target_id}", base_url(&scope)),
        Flash::SubsidiarySaved,
        state.config.cookie_secure,
    ))
}
