//! The audit log: who did what and when. A project admin reads the events of the project; a global administrator
//! also reads the instance log, with sign-ins, tokens and every project.

use askama::Template;
use axum::{extract::State, http::StatusCode, response::Response};
use limes_db::{
    audit::{self, AuditFilter, AuditRow, AuditScope},
    reports,
};
use serde::Deserialize;

use super::{
    remediation::parse_due_date,
    reports::csv_response,
    support::{PAGE_SIZE, base_url, clean_term, query_string},
};
use crate::{
    AppState,
    error::AppError,
    extract::AppQuery,
    filters,
    policy::{Principal, ProjectScope},
    views::{self, Page, Section},
};

const MAX_ACTOR_CHARS: usize = 150;
const MAX_ACTION_CHARS: usize = 100;

#[derive(Deserialize, Default)]
pub struct AuditQuery {
    actor: Option<String>,
    action: Option<String>,
    from: Option<String>,
    to: Option<String>,
    before: Option<i64>,
}

#[derive(Template)]
#[template(path = "audit.html")]
struct AuditPage {
    page: Page,
    /// The page's own address; the export is the same with `.csv`.
    path: String,
    is_instance: bool,
    rows: Vec<AuditRow>,
    actions: Vec<String>,
    actor: String,
    action: String,
    from: String,
    to: String,
    export_query: String,
    next_query: Option<String>,
}

fn parse_filter(query: &AuditQuery) -> Result<AuditFilter, AppError> {
    let term = |value: &Option<String>, max_chars| {
        clean_term(value.as_deref(), max_chars).map(|text| text.map(str::to_owned))
    };
    let day = |value: &Option<String>| {
        parse_due_date(value.as_deref().unwrap_or_default())
            .map_err(|_| AppError::BadRequest(StatusCode::BAD_REQUEST))
    };
    Ok(AuditFilter {
        actor: term(&query.actor, MAX_ACTOR_CHARS)?,
        action: term(&query.action, MAX_ACTION_CHARS)?,
        from: day(&query.from)?,
        to: day(&query.to)?,
    })
}

async fn render(
    state: &AppState,
    page: Page,
    path: String,
    scope: AuditScope,
    query: &AuditQuery,
) -> Result<Response, AppError> {
    let filter = parse_filter(query)?;
    let mut rows = audit::list_events(
        &state.pool,
        scope,
        &filter,
        query.before.unwrap_or(i64::MAX),
        PAGE_SIZE + 1,
    )
    .await?;
    let has_more = rows.len() > PAGE_SIZE as usize;
    rows.truncate(PAGE_SIZE as usize);
    let [actor, action, from, to] =
        [filter.actor, filter.action, filter.from, filter.to].map(Option::unwrap_or_default);
    let query_before = |before: &str| {
        query_string(&[
            ("actor", &actor),
            ("action", &action),
            ("from", &from),
            ("to", &to),
            ("before", before),
        ])
    };
    let export_query = query_before("");
    let next_query = rows
        .last()
        .filter(|_| has_more)
        .map(|last| query_before(&last.id.to_string()));
    let mut actions = audit::known_actions(&state.pool, scope).await?;
    if !action.is_empty() && !actions.contains(&action) {
        actions.push(action.clone());
    }
    Ok(views::render(
        StatusCode::OK,
        &AuditPage {
            page,
            path,
            is_instance: scope == AuditScope::Instance,
            rows,
            actions,
            actor,
            action,
            from,
            to,
            export_query,
            next_query,
        },
    ))
}

async fn export(
    state: &AppState,
    scope: AuditScope,
    query: &AuditQuery,
) -> Result<Response, AppError> {
    let filter = parse_filter(query)?;
    Ok(csv_response(
        "audit-log.csv",
        reports::audit_csv(&state.pool, scope, &filter).await?,
    ))
}

pub async fn project(
    State(state): State<AppState>,
    principal: Principal,
    scope: ProjectScope,
    AppQuery(query): AppQuery<AuditQuery>,
) -> Result<Response, AppError> {
    render(
        &state,
        principal.page_in(&scope, Section::Audit),
        format!("{}/audit", base_url(&scope)),
        AuditScope::Project(scope.project().id),
        &query,
    )
    .await
}

pub async fn project_csv(
    State(state): State<AppState>,
    scope: ProjectScope,
    AppQuery(query): AppQuery<AuditQuery>,
) -> Result<Response, AppError> {
    export(&state, AuditScope::Project(scope.project().id), &query).await
}

pub async fn instance(
    State(state): State<AppState>,
    principal: Principal,
    AppQuery(query): AppQuery<AuditQuery>,
) -> Result<Response, AppError> {
    render(
        &state,
        principal.page(),
        "/admin/audit".to_owned(),
        AuditScope::Instance,
        &query,
    )
    .await
}

pub async fn instance_csv(
    State(state): State<AppState>,
    AppQuery(query): AppQuery<AuditQuery>,
) -> Result<Response, AppError> {
    export(&state, AuditScope::Instance, &query).await
}
