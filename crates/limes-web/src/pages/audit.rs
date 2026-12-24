//! The audit log: who did what and when. A project admin reads the events of the project; a global administrator
//! also reads the instance log, with sign-ins, tokens and every project.

use std::collections::HashMap;

use askama::Template;
use axum::{
    extract::State,
    http::{StatusCode, header},
    response::{IntoResponse, Response},
};
use limes_db::{
    assets,
    audit::{self, AuditFilter, AuditRow, AuditScope},
    reports,
};
use serde::Deserialize;
use serde_json::Value;

use super::{
    remediation::parse_due_date,
    reports::csv_response,
    support::{PAGE_SIZE, SortColumn, Sorter, base_url, clean_term, query_string},
};
use crate::{
    AppState,
    error::AppError,
    extract::{AppPath, AppQuery},
    filters,
    policy::{Principal, ProjectScope},
    views::{self, Page, Section},
};

const MAX_ACTOR_CHARS: usize = 150;
const MAX_ACTION_CHARS: usize = 100;
const SORT_COLUMNS: [SortColumn; 5] = [
    ("at", "ascending"),
    ("actor", "ascending"),
    ("project", "ascending"),
    ("action", "ascending"),
    ("target", "ascending"),
];

#[derive(Deserialize, Default)]
pub struct AuditQuery {
    actor: Option<String>,
    action: Option<String>,
    from: Option<String>,
    to: Option<String>,
    before: Option<i64>,
    sort: Option<String>,
}

/// An event with its target in words, when the target is something with a page.
struct AuditEntry {
    event: AuditRow,
    target: Option<Target>,
}

struct Target {
    href: String,
    text: String,
    /// What the action chose, such as a scan type or a kind of decision.
    detail: String,
}

/// The number a target starts with and what follows the colon.
fn target_parts(target: &str) -> Option<(i64, &str)> {
    let (id, detail) = target.split_once(':').unwrap_or((target, ""));
    Some((id.parse().ok()?, detail))
}

/// The asset an event is about, by the actions that write an asset id as their target.
fn target_asset(event: &AuditRow) -> Option<i64> {
    let is_about_asset = matches!(
        event.action.as_str(),
        "asset_added"
            | "asset_auto_approved"
            | "asset_accepted"
            | "asset_accepted_owned"
            | "asset_rejected"
            | "asset_tagged"
            | "asset_untagged"
            | "active_testing_authorised"
            | "active_testing_revoked"
            | "cadence_changed"
            | "monitoring_enabled"
            | "monitoring_disabled"
    );
    is_about_asset
        .then(|| target_parts(&event.target))?
        .map(|(id, _)| id)
}

/// The page of what an event is about. In the instance log an asset keeps its number: names are of one project.
fn target(event: &AuditRow, base: &str, assets: &HashMap<i64, String>) -> Option<Target> {
    let (id, detail) = target_parts(&event.target)?;
    // A number, such as the id of a tag, says nothing here.
    let detail = if detail.parse::<i64>().is_ok() {
        ""
    } else {
        detail
    };
    if let Some(asset_id) = target_asset(event) {
        return Some(Target {
            href: format!("{base}/assets/{asset_id}"),
            text: assets.get(&asset_id)?.clone(),
            detail: detail.to_owned(),
        });
    }
    let (path, name) = match event.action.as_str() {
        "scan_started" | "scan_stop_requested" | "scan_step_retried" => ("scans", "Scan"),
        "finding_waived" | "finding_reopened" => ("findings", "Finding"),
        "remediation_created"
        | "remediation_updated"
        | "remediation_status"
        | "remediation_message"
        | "remediation_item_added"
        | "remediation_item_removed"
        | "remediation_auto_grouped" => ("remediation", "Request"),
        _ => return None,
    };
    Some(Target {
        href: format!("{base}/{path}/{id}"),
        text: format!("{name} {id}"),
        detail: detail.to_owned(),
    })
}

#[derive(Template)]
#[template(path = "audit.html")]
struct AuditPage {
    page: Page,
    /// The page's own address; the export is the same with `.csv`.
    path: String,
    is_instance: bool,
    rows: Vec<AuditEntry>,
    actions: Vec<String>,
    actor: String,
    action: String,
    from: String,
    to: String,
    export_query: String,
    sort: Sorter,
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
    let sort_key =
        super::support::choice(query.sort.as_deref(), &SORT_COLUMNS.map(|(key, _)| key))?
            .unwrap_or_default();
    let mut rows = audit::list_events_sorted(
        &state.pool,
        scope,
        &filter,
        sort_key,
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
            ("sort", sort_key),
            ("before", before),
        ])
    };
    let sort = Sorter::new(
        path.clone(),
        &SORT_COLUMNS,
        Some(sort_key),
        vec![
            ("actor", actor.clone()),
            ("action", action.clone()),
            ("from", from.clone()),
            ("to", to.clone()),
        ],
    )?;
    let assets = match scope {
        AuditScope::Project(project_id) => {
            let ids: Vec<i64> = rows.iter().filter_map(target_asset).collect();
            assets::values_by_id(&state.pool, project_id, &ids).await?
        }
        AuditScope::Instance => HashMap::new(),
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
            rows: rows
                .into_iter()
                .map(|event| {
                    let base = format!("/projects/{}", event.project);
                    AuditEntry {
                        target: (!event.project.is_empty())
                            .then(|| target(&event, &base, &assets))
                            .flatten(),
                        event,
                    }
                })
                .collect(),
            actions,
            actor,
            action,
            from,
            to,
            export_query,
            sort,
            next_query,
        },
    ))
}

#[derive(Template)]
#[template(path = "audit_event.html")]
struct AuditEventPage {
    page: Page,
    /// The list this event belongs to.
    list_path: String,
    event: AuditRow,
    /// The detail, one member to a row.
    changes: Vec<(String, String)>,
}

/// The members of a detail object as text: strings as they are, anything else as JSON.
fn changes(detail: &str) -> Vec<(String, String)> {
    let Ok(Value::Object(members)) = serde_json::from_str(detail) else {
        return Vec::new();
    };
    members
        .into_iter()
        .map(|(name, value)| {
            let text = match value {
                Value::String(text) => text,
                other => other.to_string(),
            };
            (name, text)
        })
        .collect()
}

async fn show(
    state: &AppState,
    page: Page,
    list_path: String,
    scope: AuditScope,
    id: i64,
) -> Result<Response, AppError> {
    let Some(event) = audit::find_event(&state.pool, scope, id).await? else {
        return Ok(views::not_found(page));
    };
    Ok(views::render(
        StatusCode::OK,
        &AuditEventPage {
            page,
            list_path,
            changes: changes(&event.detail),
            event,
        },
    ))
}

pub async fn project_event(
    State(state): State<AppState>,
    principal: Principal,
    scope: ProjectScope,
    AppPath((_, event_id)): AppPath<(String, i64)>,
) -> Result<Response, AppError> {
    show(
        &state,
        principal.page_in(&scope, Section::Audit),
        format!("{}/audit", base_url(&scope)),
        AuditScope::Project(scope.project().id),
        event_id,
    )
    .await
}

pub async fn instance_event(
    State(state): State<AppState>,
    principal: Principal,
    AppPath(event_id): AppPath<i64>,
) -> Result<Response, AppError> {
    show(
        &state,
        principal.page().at("audit"),
        "/admin/audit".to_owned(),
        AuditScope::Instance,
        event_id,
    )
    .await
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
        principal.page().at("audit"),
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

#[derive(Deserialize, Default)]
pub struct NdjsonQuery {
    after: Option<i64>,
    limit: Option<i64>,
}

/// Every audit event after a cursor, one JSON object per line, for a SIEM that pulls.
pub async fn instance_ndjson(
    State(state): State<AppState>,
    AppQuery(query): AppQuery<NdjsonQuery>,
) -> Result<Response, AppError> {
    let limit = query.limit.unwrap_or(1000).clamp(1, 10_000);
    let events =
        limes_db::siem::audit_events_after(&state.pool, query.after.unwrap_or(0), limit).await?;
    let body: String = events.iter().map(|event| format!("{event}\n")).collect();
    Ok((
        [
            (header::CONTENT_TYPE, "application/x-ndjson"),
            (header::CACHE_CONTROL, "no-store"),
        ],
        body,
    )
        .into_response())
}
