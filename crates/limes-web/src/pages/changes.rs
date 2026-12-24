//! The change feed: everything recorded in `change_events`, newest first, with a filter by kind.

use std::collections::{BTreeSet, HashMap};

use askama::Template;
use axum::{extract::State, http::StatusCode, response::Response};
use limes_db::{
    briefing::{self, ChangeEventRow, FactValues},
    targets,
};
use serde::Deserialize;
use serde_json::{Map, Value};

use super::{
    assets::readable,
    support::{PAGE_SIZE, SortColumn, Sorter, base_url, query_string, severity_label, shorten},
};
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
const MAX_VALUES_SHOWN: usize = 4;
const MAX_VALUE_CHARS: usize = 160;
/// "Old and new value" is several fields, with no single value to order a row by.
const SORT_COLUMNS: [SortColumn; 4] = [
    ("at", "ascending"),
    ("severity", "descending"),
    ("title", "ascending"),
    ("asset", "ascending"),
];

#[derive(Deserialize, Default)]
pub struct ChangeQuery {
    kind: Option<String>,
    before: Option<i64>,
    sort: Option<String>,
    target: Option<i64>,
}

struct ChangeRow {
    created_at: String,
    kind: String,
    severity: &'static str,
    title: String,
    /// The asset's id and value, when the event is about one.
    asset: Option<(i64, String)>,
    /// What a fact was and became, at most [`MAX_VALUES_SHOWN`] fields.
    values: Vec<ValueChange>,
    more_values: usize,
}

struct ValueChange {
    /// The field; empty for a value without fields.
    name: String,
    before: Option<String>,
    after: Option<String>,
}

/// The fields that differ between two values of a fact.
fn value_changes(before: Option<&Value>, after: Option<&Value>) -> Vec<ValueChange> {
    let text = |value: &Value| shorten(&readable(value), MAX_VALUE_CHARS);
    let object = |value: Option<&Value>| match value {
        None => Some(Map::new()),
        Some(Value::Object(fields)) => Some(fields.clone()),
        Some(_) => None,
    };
    let (Some(old), Some(new)) = (object(before), object(after)) else {
        return vec![ValueChange {
            name: String::new(),
            before: before.map(text),
            after: after.map(text),
        }];
    };
    let names: BTreeSet<&String> = old.keys().chain(new.keys()).collect();
    names
        .into_iter()
        .filter(|name| old.get(*name) != new.get(*name))
        .map(|name| ValueChange {
            name: name.replace('_', " "),
            before: old.get(name).map(text),
            after: new.get(name).map(text),
        })
        .collect()
}

#[derive(Template)]
#[template(path = "changes.html")]
struct ChangesPage {
    page: Page,
    base: String,
    rows: Vec<ChangeRow>,
    kinds: Vec<String>,
    kind: String,
    /// The target the list is limited to, or empty.
    target: String,
    /// Its name, when it is one of this project.
    target_name: Option<String>,
    sort: Sorter,
    next_query: Option<String>,
}

fn is_event_kind(kind: &str) -> bool {
    kind.len() <= MAX_KIND_CHARS
        && kind
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || b"_.".contains(&byte))
}

fn change_row(row: ChangeEventRow, known: Option<&FactValues>) -> ChangeRow {
    let mut values = known.map_or_else(Vec::new, |known| {
        value_changes(known.before.as_ref(), known.after.as_ref())
    });
    let more_values = values.len().saturating_sub(MAX_VALUES_SHOWN);
    values.truncate(MAX_VALUES_SHOWN);
    ChangeRow {
        values,
        more_values,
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
    let base = base_url(&scope);
    let target = query.target.map_or_else(String::new, |id| id.to_string());
    let target_name = match query.target {
        Some(id) => targets::find(&state.pool, project_id, id)
            .await?
            .map(|target| target.value),
        None => None,
    };
    let sort = Sorter::new(
        format!("{base}/changes"),
        &SORT_COLUMNS,
        query.sort.as_deref(),
        vec![
            ("kind", kind.clone().unwrap_or_default()),
            ("target", target.clone()),
        ],
    )?;
    let mut found = briefing::change_events_sorted(
        &state.pool,
        project_id,
        kind.as_deref(),
        query.target,
        sort.current,
        query.before.unwrap_or(i64::MAX),
        PAGE_SIZE + 1,
    )
    .await?;
    let has_more = found.len() > PAGE_SIZE as usize;
    found.truncate(PAGE_SIZE as usize);
    let ids: Vec<i64> = found.iter().map(|row| row.id).collect();
    let values: HashMap<i64, FactValues> = briefing::fact_values(&state.pool, project_id, &ids)
        .await?
        .into_iter()
        .map(|values| (values.event_id, values))
        .collect();
    let kind = kind.unwrap_or_default();
    let next_query = match (has_more, found.last()) {
        (true, Some(last)) => Some(query_string(&[
            ("kind", &kind),
            ("target", &target),
            ("sort", sort.current),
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
            base,
            rows: found
                .into_iter()
                .map(|row| {
                    let known = values.get(&row.id);
                    change_row(row, known)
                })
                .collect(),
            kinds,
            kind,
            target,
            target_name,
            sort,
            next_query,
        },
    ))
}
