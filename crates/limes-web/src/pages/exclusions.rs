//! Settings: scope exclusion rules, the hostnames and address ranges that are never tested. Admin only. The rules
//! are enforced by the scope gate of `limes-pipeline`, which reads them when each stage starts; this page only keeps
//! the list.

use askama::Template;
use axum::{
    extract::State,
    http::StatusCode,
    response::{IntoResponse, Redirect, Response},
};
use limes_db::{
    DbError, record_audit_event_with_detail,
    scope_rules::{self, MAX_REASON_LEN, ScopeRuleRow},
    vendors::{self, ExcludedDomain},
};
use serde::Deserialize;
use serde_json::json;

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
#[template(path = "exclusions.html")]
struct ExclusionsPage {
    page: Page,
    base: String,
    rules: Vec<ScopeRuleRow>,
    vendor_domains: Vec<ExcludedDomain>,
    max_reason: usize,
    match_kind: String,
    pattern: String,
    reason: String,
    errors: Vec<String>,
}

#[derive(Deserialize, Default)]
pub struct ExclusionForm {
    match_kind: String,
    pattern: String,
    reason: String,
}

async fn render(
    state: &AppState,
    principal: &Principal,
    scope: &ProjectScope,
    status: StatusCode,
    form: ExclusionForm,
    errors: Vec<String>,
) -> Result<Response, AppError> {
    Ok(views::render(
        status,
        &ExclusionsPage {
            page: principal.page_in(scope, Section::Exclusions),
            base: base_url(scope),
            rules: scope_rules::list_rules(&state.pool, scope.project().id).await?,
            vendor_domains: vendors::excluded_domains(&state.pool, scope.project().id).await?,
            max_reason: MAX_REASON_LEN,
            match_kind: form.match_kind,
            pattern: form.pattern,
            reason: form.reason,
            errors,
        },
    ))
}

fn back(state: &AppState, scope: &ProjectScope, notice: Flash) -> Response {
    flash::redirect(
        &format!("{}/exclusions", base_url(scope)),
        notice,
        state.config.cookie_secure,
    )
}

pub async fn page(
    State(state): State<AppState>,
    principal: Principal,
    scope: ProjectScope,
) -> Result<Response, AppError> {
    render(
        &state,
        &principal,
        &scope,
        StatusCode::OK,
        ExclusionForm::default(),
        Vec::new(),
    )
    .await
}

pub async fn add(
    State(state): State<AppState>,
    principal: Principal,
    scope: ProjectScope,
    AppForm(form): AppForm<ExclusionForm>,
) -> Result<Response, AppError> {
    let project_id = scope.project().id;
    // The rule and its audit event commit together, or neither does.
    let mut tx = state.pool.begin().await.map_err(DbError::from)?;
    let added = scope_rules::add_rule(
        &mut *tx,
        project_id,
        &form.match_kind,
        &form.pattern,
        Some(&form.reason),
        principal.user_id(),
    )
    .await;
    let refusal = match added {
        Ok(rule) => {
            record_audit_event_with_detail(
                &mut *tx,
                Some(principal.user_id()),
                Some(project_id),
                "scope_exclusion_added",
                &rule.pattern,
                &json!({"match_kind": rule.match_kind, "pattern": rule.pattern, "reason": rule.reason}),
            )
            .await?;
            tx.commit().await.map_err(DbError::from)?;
            return Ok(back(&state, &scope, Flash::ExclusionAdded));
        }
        Err(DbError::Conflict) => "That rule is already in the list.".to_owned(),
        Err(DbError::Invalid) => format!(
            "Enter a hostname such as admin.example.com or *.internal.example.com, or an address or range such as \
             192.0.2.0/24, matching the kind chosen. A reason is at most {MAX_REASON_LEN} characters on one line."
        ),
        Err(error) => return Err(error.into()),
    };
    render(
        &state,
        &principal,
        &scope,
        StatusCode::UNPROCESSABLE_ENTITY,
        form,
        vec![refusal],
    )
    .await
}

pub async fn remove(
    State(state): State<AppState>,
    principal: Principal,
    scope: ProjectScope,
    AppPath((_, exclusion_id)): AppPath<(String, i64)>,
) -> Result<Response, AppError> {
    let project_id = scope.project().id;
    let mut tx = state.pool.begin().await.map_err(DbError::from)?;
    let removed = scope_rules::remove_rule(&mut *tx, project_id, exclusion_id).await?;
    if let Some((pattern, match_kind, reason)) = removed {
        record_audit_event_with_detail(
            &mut *tx,
            Some(principal.user_id()),
            Some(project_id),
            "scope_exclusion_removed",
            &pattern,
            &json!({"match_kind": match_kind, "pattern": pattern, "reason": reason}),
        )
        .await?;
        tx.commit().await.map_err(DbError::from)?;
        return Ok(back(&state, &scope, Flash::ExclusionRemoved));
    }
    Ok(Redirect::to(&format!("{}/exclusions", base_url(&scope))).into_response())
}
