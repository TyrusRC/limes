//! The project's in-app notifications and each member's read state.

use askama::Template;
use axum::{
    extract::State,
    http::StatusCode,
    response::{IntoResponse, Redirect, Response},
};
use limes_db::alerts;

use super::support::{base_url, severity_label};
use crate::{
    AppState,
    error::AppError,
    extract::AppPath,
    filters,
    flash::{self, Flash},
    policy::{Principal, ProjectScope},
    views::{self, Page, Section},
};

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
}

pub async fn list(
    State(state): State<AppState>,
    principal: Principal,
    scope: ProjectScope,
) -> Result<Response, AppError> {
    let base = base_url(&scope);
    let rows: Vec<NotificationRow> =
        alerts::list_notifications(&state.pool, scope.project().id, principal.user_id())
            .await?
            .into_iter()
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
    Ok(views::render(
        StatusCode::OK,
        &NotificationsPage {
            page: principal.page_in(&scope, Section::Notifications),
            unread: rows.iter().filter(|r| !r.is_read).count(),
            base,
            rows,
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
