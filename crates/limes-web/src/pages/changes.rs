//! The change feed: everything recorded in `change_events`, newest first, with a filter by kind.

use askama::Template;
use axum::{extract::State, http::StatusCode, response::Response};
use limes_db::briefing::{self, ChangeEventRow};
use serde::Deserialize;

use super::support::{PAGE_SIZE, base_url, query_string, severity_label};
use crate::{
    AppState,
    error::AppError,
    extract::AppQuery,
    filters,
    policy::{Principal, ProjectScope},
    views::{self, Page, Section},
};

/// The longest event kind the database holds.
const MAX_KIND_CHARS: usize = 60;

#[derive(Deserialize, Default)]
pub struct ChangeQuery {
    kind: Option<String>,
    before: Option<i64>,
}

struct ChangeRow {
    created_at: String,
    kind: String,
    severity: &'static str,
    title: String,
    /// The asset's id and value, when the event is about one.
    asset: Option<(i64, String)>,
}

#[derive(Template)]
#[template(path = "changes.html")]
struct ChangesPage {
    page: Page,
    base: String,
    rows: Vec<ChangeRow>,
    kinds: Vec<String>,
    kind: String,
    next_query: Option<String>,
}

fn is_event_kind(kind: &str) -> bool {
    kind.len() <= MAX_KIND_CHARS
        && kind
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || b"_.".contains(&byte))
}

fn change_row(row: ChangeEventRow) -> ChangeRow {
    ChangeRow {
        created_at: row.created_at,
        kind: row.kind,
        severity: severity_label(row.severity),
        title: row.title,
        asset: row.asset_id.zip(row.asset_value),
    }
}

pub async fn list(
    State(state): State<AppState>,
    principal: Principal,
    scope: ProjectScope,
    AppQuery(query): AppQuery<ChangeQuery>,
) -> Result<Response, AppError> {
    let project_id = scope.project().id;
    let kind = query.kind.filter(|kind| !kind.is_empty());
    if kind.as_deref().is_some_and(|kind| !is_event_kind(kind)) {
        return Err(AppError::BadRequest(StatusCode::BAD_REQUEST));
    }
    let mut found = briefing::change_events_page(
        &state.pool,
        project_id,
        kind.as_deref(),
        None,
        query.before.unwrap_or(i64::MAX),
        PAGE_SIZE + 1,
    )
    .await?;
    let has_more = found.len() > PAGE_SIZE as usize;
    found.truncate(PAGE_SIZE as usize);
    let kind = kind.unwrap_or_default();
    let next_query = match (has_more, found.last()) {
        (true, Some(last)) => Some(query_string(&[
            ("kind", &kind),
            ("before", &last.id.to_string()),
        ])),
        _ => None,
    };
    let mut kinds = briefing::known_event_kinds(&state.pool, project_id).await?;
    if !kind.is_empty() && !kinds.contains(&kind) {
        kinds.push(kind.clone());
    }
    Ok(views::render(
        StatusCode::OK,
        &ChangesPage {
            page: principal.page_in(&scope, Section::Changes),
            base: base_url(&scope),
            rows: found.into_iter().map(change_row).collect(),
            kinds,
            kind,
            next_query,
        },
    ))
}
