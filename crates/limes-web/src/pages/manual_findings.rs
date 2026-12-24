//! The form with which a person records a finding on an asset.

use askama::Template;
use axum::{extract::State, http::StatusCode, response::Response};
use limes_core::finding::Severity;
use limes_db::{
    DbError, assets,
    manual_findings::{self, ManualInput},
};
use serde::Deserialize;

use super::support::base_url;
use crate::{
    AppState,
    error::AppError,
    extract::{AppForm, AppPath},
    filters,
    flash::{self, Flash},
    policy::{Principal, ProjectScope},
    views::{self, Page, Section},
};

#[derive(Deserialize, Default)]
pub struct ManualForm {
    name: String,
    severity: String,
    description: String,
    remediation: String,
    location: String,
    cve: String,
    cwe: String,
    references: String,
    request: String,
    response: String,
}

#[derive(Template)]
#[template(path = "manual_finding.html")]
struct ManualPage {
    page: Page,
    base: String,
    asset_id: i64,
    asset: String,
    severities: Vec<&'static str>,
    draft: ManualForm,
    errors: Vec<String>,
}

async fn render(
    state: &AppState,
    principal: &Principal,
    scope: &ProjectScope,
    asset_id: i64,
    status: StatusCode,
    draft: ManualForm,
    errors: Vec<String>,
) -> Result<Response, AppError> {
    let Some(asset) = assets::find(&state.pool, scope.project().id, asset_id).await? else {
        return Ok(views::not_found(principal.page()));
    };
    Ok(views::render(
        status,
        &ManualPage {
            page: principal.page_in(scope, Section::Assets),
            base: base_url(scope),
            asset_id,
            asset: asset.value,
            severities: Severity::ALL.iter().rev().map(|s| s.as_str()).collect(),
            draft,
            errors,
        },
    ))
}

pub async fn form(
    State(state): State<AppState>,
    principal: Principal,
    scope: ProjectScope,
    AppPath((_, asset_id)): AppPath<(String, i64)>,
) -> Result<Response, AppError> {
    let draft = ManualForm {
        severity: Severity::Medium.as_str().to_owned(),
        ..ManualForm::default()
    };
    render(
        &state,
        &principal,
        &scope,
        asset_id,
        StatusCode::OK,
        draft,
        Vec::new(),
    )
    .await
}

pub async fn create(
    State(state): State<AppState>,
    principal: Principal,
    scope: ProjectScope,
    AppPath((_, asset_id)): AppPath<(String, i64)>,
    AppForm(form): AppForm<ManualForm>,
) -> Result<Response, AppError> {
    let project_id = scope.project().id;
    let checked = manual_findings::check(&ManualInput {
        name: &form.name,
        description: &form.description,
        remediation: &form.remediation,
        location: &form.location,
        cve: &form.cve,
        cwe: &form.cwe,
        references: &form.references,
        request: &form.request,
        response: &form.response,
    })
    .and_then(|input| {
        let severity: Severity = form.severity.parse().map_err(|_| "Choose a severity.")?;
        Ok((severity, input))
    });
    let (severity, input) = match checked {
        Ok(checked) => checked,
        Err(message) => {
            return render(
                &state,
                &principal,
                &scope,
                asset_id,
                StatusCode::UNPROCESSABLE_ENTITY,
                form,
                vec![message.to_owned()],
            )
            .await;
        }
    };
    let created = manual_findings::create(
        &state.pool,
        project_id,
        asset_id,
        principal.user_id(),
        severity,
        &input,
    )
    .await;
    let finding_id = match created {
        Ok(id) => id,
        Err(DbError::Invalid) => return Ok(views::not_found(principal.page())),
        Err(error) => return Err(error.into()),
    };
    Ok(flash::redirect(
        &format!("{}/findings/{finding_id}", base_url(&scope)),
        Flash::ManualFindingAdded,
        state.config.cookie_secure,
    ))
}
