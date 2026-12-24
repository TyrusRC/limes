//! The project's in-app notifications and each member's read state.

use askama::Template;
use axum::{
    extract::State,
    http::StatusCode,
    response::{IntoResponse, Redirect, Response},
};
use limes_db::alerts;

use super::support::{SortColumn, SortQuery, Sorter, base_url, severity_label};
use crate::{
    AppState,
    error::AppError,
    extract::{AppPath, AppQuery},
    filters,
    flash::{self, Flash},
    policy::{Principal, ProjectScope},
    views::{self, Page, Section},
};

/// Sorting reorders the newest notifications the page shows; it does not reach older ones.
const SORT_COLUMNS: [SortColumn; 4] = [
    ("severity", "descending"),
    ("event", "ascending"),
    ("when", "ascending"),
    ("state", "ascending"),
];

pub struct NotificationRow {
    id: i64,
    title: String,
    severity: &'static str,
    kind: String,
    created_at: String,
    is_read: bool,
    link: Option<String>,
}

#[derive(Template)]
#[template(path = "notifications.html")]
struct NotificationsPage {
    page: Page,
    base: String,
    unread: usize,
    rows: Vec<NotificationRow>,
    sort: Sorter,
}

pub async fn list(
    State(state): State<AppState>,
    principal: Principal,
    scope: ProjectScope,
    AppQuery(query): AppQuery<SortQuery>,
) -> Result<Response, AppError> {
    let base = base_url(&scope);
    let sort = Sorter::new(
        format!("{base}/notifications"),
        &SORT_COLUMNS,
        query.sort.as_deref(),
        Vec::new(),
    )?;
    let mut severity_of = std::collections::HashMap::new();
    let mut rows: Vec<NotificationRow> =
        alerts::list_notifications(&state.pool, scope.project().id, principal.user_id())
            .await?
            .into_iter()
            .inspect(|n| {
                severity_of.insert(n.id, n.severity);
            })
            .map(|n| NotificationRow {
                link: match (n.finding_id, n.asset_id) {
                    (Some(id), _) => Some(format!("{base}/findings/{id}")),
                    (None, Some(id)) => Some(format!("{base}/assets/{id}")),
                    (None, None) => None,
                },
                id: n.id,
                title: n.title,
                severity: severity_label(n.severity),
                kind: n.kind,
                created_at: n.created_at,
                is_read: n.is_read,
            })
            .collect();
    match sort.current {
        "severity" => rows.sort_by_key(|row| std::cmp::Reverse(severity_of.get(&row.id).copied())),
        "event" => rows.sort_by_cached_key(|row| row.title.to_lowercase()),
        "when" => rows.reverse(),
        "state" => rows.sort_by_key(|row| row.is_read),
        _ => {}
    }
    Ok(views::render(
        StatusCode::OK,
        &NotificationsPage {
            page: principal.page_in(&scope, Section::Notifications),
            unread: rows.iter().filter(|r| !r.is_read).count(),
            base,
            rows,
            sort,
        },
    ))
}

pub async fn read_one(
    State(state): State<AppState>,
    principal: Principal,
    scope: ProjectScope,
    AppPath((_, notification_id)): AppPath<(String, i64)>,
) -> Result<Response, AppError> {
    alerts::mark_read(
        &state.pool,
        scope.project().id,
        principal.user_id(),
        notification_id,
    )
    .await?;
    Ok(Redirect::to(&format!("{}/notifications", base_url(&scope))).into_response())
}

pub async fn read_all(
    State(state): State<AppState>,
    principal: Principal,
    scope: ProjectScope,
) -> Result<Response, AppError> {
    alerts::mark_all_read(&state.pool, scope.project().id, principal.user_id()).await?;
    Ok(flash::redirect(
        &format!("{}/notifications", base_url(&scope)),
        Flash::NotificationsRead,
        state.config.cookie_secure,
    ))
}
