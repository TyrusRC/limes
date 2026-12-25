//! Leaked credentials, from Have I Been Pwned's domain search. Project admins only: the records are personal data.
//! The API key goes one way: read from the form, sealed, stored. No view type has a field for it.

use askama::Template;
use axum::{extract::State, http::StatusCode, response::Response};
use limes_db::DbError;
use limes_db::leaks::{self, Record, Settings};
use serde::Deserialize;

use super::support::base_url;
use crate::{
    AppState,
    error::AppError,
    extract::AppForm,
    flash::{self, Flash},
    policy::{Principal, ProjectScope},
    views::{self, Page, Section},
};

#[derive(Template)]
#[template(path = "leaked_credentials.html")]
struct LeaksPage {
    page: Page,
    base: String,
    settings: Settings,
    records: Vec<Record>,
    total: i64,
    errors: Vec<String>,
}

/// Deliberately without `Debug`: it holds the key.
#[derive(Deserialize, Default)]
#[serde(default)]
pub struct LeakForm {
    api_key: String,
    enabled: String,
    retention_days: String,
}

async fn render(
    state: &AppState,
    principal: &Principal,
    scope: &ProjectScope,
    status: StatusCode,
    errors: Vec<String>,
) -> Result<Response, AppError> {
    let project_id = scope.project().id;
    let (records, total) = leaks::view(&state.pool, project_id, principal.user_id()).await?;
    Ok(views::render(
        status,
        &LeaksPage {
            page: principal.page_in(scope, Section::LeakedCredentials),
            base: base_url(scope),
            settings: leaks::settings(&state.pool, project_id).await?,
            records,
            total,
            errors,
        },
    ))
}

fn back(state: &AppState, scope: &ProjectScope, notice: Flash) -> Response {
    flash::redirect(
        &format!("{}/leaked-credentials", base_url(scope)),
        notice,
        state.config.cookie_secure,
    )
}

pub async fn page(
    State(state): State<AppState>,
    principal: Principal,
    scope: ProjectScope,
) -> Result<Response, AppError> {
    render(&state, &principal, &scope, StatusCode::OK, Vec::new()).await
}

pub async fn save(
    State(state): State<AppState>,
    principal: Principal,
    scope: ProjectScope,
    AppForm(form): AppForm<LeakForm>,
) -> Result<Response, AppError> {
    let project_id = scope.project().id;
    let refuse = async |message: &str| {
        render(
            &state,
            &principal,
            &scope,
            StatusCode::UNPROCESSABLE_ENTITY,
            vec![message.to_owned()],
        )
        .await
    };
    let key = form.api_key.trim();
    if !key.is_empty() && (key.len() != 32 || !key.bytes().all(|byte| byte.is_ascii_hexdigit())) {
        return refuse("A Have I Been Pwned API key is 32 hexadecimal characters.").await;
    }
    let sealed = match (key.is_empty(), &state.secrets) {
        (true, _) => None,
        (false, Some(secrets)) => Some(
            secrets
                .encrypt(key.as_bytes(), &leaks::seal_context(project_id))
                .map_err(|_| AppError::Internal)?,
        ),
        (false, None) => {
            return refuse("The server has no secret key, so the API key cannot be stored.").await;
        }
    };
    let saved = leaks::save_settings(
        &state.pool,
        project_id,
        principal.user_id(),
        sealed.as_deref(),
        form.enabled == "on",
        form.retention_days.trim().parse().unwrap_or(0),
    )
    .await;
    match saved {
        Ok(()) => Ok(back(&state, &scope, Flash::LeakSettingsSaved)),
        Err(DbError::Invalid) => {
            refuse("Turning it on needs an API key, and records are kept 7 to 730 days.").await
        }
        Err(error) => Err(error.into()),
    }
}

pub async fn run(
    State(state): State<AppState>,
    principal: Principal,
    scope: ProjectScope,
) -> Result<Response, AppError> {
    let queued = leaks::request(
        &state.pool,
        scope.project().id,
        Some(principal.user_id()),
        leaks::MIN_MINUTES_BETWEEN_RUNS,
    )
    .await?;
    let notice = if queued {
        Flash::BrandCheckQueued
    } else {
        Flash::BrandCheckNotQueued
    };
    Ok(back(&state, &scope, notice))
}

pub async fn delete(
    State(state): State<AppState>,
    principal: Principal,
    scope: ProjectScope,
) -> Result<Response, AppError> {
    leaks::delete_all(&state.pool, scope.project().id, principal.user_id()).await?;
    Ok(back(&state, &scope, Flash::LeakDataDeleted))
}
