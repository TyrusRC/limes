//! Project settings: rename, archive or restore, and delete. Admin only.

use askama::Template;
use axum::{extract::State, http::StatusCode, response::Response};
use limes_db::oob::{self, OobSetting};
use limes_db::{projects, record_audit_event, scans, screenshots};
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
    screenshots: bool,
    oob_url: String,
    has_oob_token: bool,
    can_seal: bool,
    errors: Vec<String>,
}

async fn render(
    state: &AppState,
    principal: &Principal,
    scope: &ProjectScope,
    status: StatusCode,
    errors: Vec<String>,
) -> Result<Response, AppError> {
    let oob = oob::get(&state.pool, scope.project().id).await?;
    Ok(views::render(
        status,
        &SettingsPage {
            page: principal.page_in(scope, Section::Settings),
            base: base_url(scope),
            name: scope.project().name.clone(),
            is_archived: scope.project().is_archived,
            screenshots: screenshots::setting(&state.pool, scope.project().id).await?,
            has_oob_token: oob
                .as_ref()
                .is_some_and(|setting| setting.sealed_token.is_some()),
            oob_url: oob.map(|setting| setting.url).unwrap_or_default(),
            can_seal: state.secrets.is_some(),
            errors,
        },
    ))
}

pub async fn page(
    State(state): State<AppState>,
    principal: Principal,
    scope: ProjectScope,
) -> Result<Response, AppError> {
    render(&state, &principal, &scope, StatusCode::OK, Vec::new()).await
}

#[derive(Deserialize)]
pub struct ScreenshotsForm {
    /// The checkbox: absent when unticked.
    enabled: Option<String>,
}

pub async fn set_screenshots(
    State(state): State<AppState>,
    principal: Principal,
    scope: ProjectScope,
    AppForm(form): AppForm<ScreenshotsForm>,
) -> Result<Response, AppError> {
    screenshots::set_enabled(
        &state.pool,
        scope.project().id,
        &scope.project().slug,
        principal.user_id(),
        form.enabled.is_some(),
    )
    .await?;
    Ok(back(&state, &scope, Flash::ScreenshotsSaved))
}

#[derive(Deserialize)]
pub struct OobForm {
    #[serde(default)]
    url: String,
    #[serde(default)]
    token: String,
}

const MAX_OOB_TOKEN_CHARS: usize = 200;

/// The server as stored: an `https` origin on a public host, or why not.
fn oob_url(raw: &str) -> Option<String> {
    let url = limes_net::vet_url(raw).ok()?;
    let is_origin = url.scheme() == "https"
        && url.path() == "/"
        && url.query().is_none()
        && url.fragment().is_none();
    let origin = url.as_str().trim_end_matches('/');
    (is_origin && origin.len() <= 300).then(|| origin.to_owned())
}

pub async fn set_oob(
    State(state): State<AppState>,
    principal: Principal,
    scope: ProjectScope,
    AppForm(form): AppForm<OobForm>,
) -> Result<Response, AppError> {
    let project_id = scope.project().id;
    let (raw, token) = (form.url.trim(), form.token.trim());
    let refused = |reason: &str| vec![reason.to_owned()];
    let setting = if raw.is_empty() {
        None
    } else {
        let Some(url) = oob_url(raw) else {
            let errors = refused(
                "Enter the server as https://host, with no path, on a public address. Nothing was saved.",
            );
            return render(
                &state,
                &principal,
                &scope,
                StatusCode::UNPROCESSABLE_ENTITY,
                errors,
            )
            .await;
        };
        let sealed_token = if token.is_empty() {
            // Kept for the same server only: a token must not follow a changed address.
            oob::get(&state.pool, project_id)
                .await?
                .filter(|stored| stored.url == url)
                .and_then(|stored| stored.sealed_token)
        } else {
            let is_plain = token.chars().count() <= MAX_OOB_TOKEN_CHARS
                && token.chars().all(|c| c.is_ascii_graphic());
            let sealed = state
                .secrets
                .as_ref()
                .filter(|_| is_plain)
                .and_then(|secrets| {
                    secrets
                        .encrypt(token.as_bytes(), &oob::seal_context(project_id))
                        .ok()
                });
            let Some(sealed) = sealed else {
                let errors = refused(
                    "The token cannot be stored: it is up to 200 characters without spaces, and needs the server's secret key. Nothing was saved.",
                );
                return render(
                    &state,
                    &principal,
                    &scope,
                    StatusCode::UNPROCESSABLE_ENTITY,
                    errors,
                )
                .await;
            };
            Some(sealed)
        };
        Some(OobSetting { url, sealed_token })
    };
    oob::set(
        &state.pool,
        project_id,
        principal.user_id(),
        setting.as_ref(),
    )
    .await?;
    Ok(back(&state, &scope, Flash::OobSaved))
}

#[cfg(test)]
mod tests {
    use super::oob_url;

    #[test]
    fn only_a_public_https_origin_is_a_server() {
        assert_eq!(
            oob_url("https://oob.example.com/").as_deref(),
            Some("https://oob.example.com")
        );
        for refused in [
            "http://oob.example.com",
            "https://127.0.0.1",
            "https://10.0.0.1",
            "https://oob.internal",
            "https://user:pw@oob.example.com",
            "https://oob.example.com/path",
            "https://oob.example.com?x=1",
            "oob.example.com",
        ] {
            assert_eq!(oob_url(refused), None, "{refused}");
        }
    }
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
        return render(
            &state,
            &principal,
            &scope,
            StatusCode::UNPROCESSABLE_ENTITY,
            vec!["Enter a project name of up to 200 characters.".to_owned()],
        )
        .await;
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
        return render(
            &state,
            &principal,
            &scope,
            StatusCode::UNPROCESSABLE_ENTITY,
            vec!["The project was not deleted: the name typed did not match.".to_owned()],
        )
        .await;
    }
    stop_runs(&state, scope.project().id).await?;
    projects::delete(&state.pool, scope.project(), principal.user_id()).await?;
    Ok(flash::redirect(
        "/",
        Flash::ProjectDeleted,
        state.config.cookie_secure,
    ))
}
