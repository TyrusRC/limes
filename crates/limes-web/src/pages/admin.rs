use axum::{extract::State, http::StatusCode, response::Response};
use limes_db::{system, users};

use crate::{
    AppState,
    error::AppError,
    policy::Principal,
    views::{self, AdminSystemPage, AdminUsersPage},
};

pub async fn users(
    State(state): State<AppState>,
    principal: Principal,
) -> Result<Response, AppError> {
    let users = users::list_all(&state.pool).await?;
    Ok(views::render(
        StatusCode::OK,
        &AdminUsersPage {
            page: principal.page(),
            users: users.into_iter().map(Into::into).collect(),
        },
    ))
}

pub async fn system(
    State(state): State<AppState>,
    principal: Principal,
) -> Result<Response, AppError> {
    Ok(views::render(
        StatusCode::OK,
        &AdminSystemPage {
            page: principal.page(),
            workers: system::workers(&state.pool).await?,
            counts: system::job_counts(&state.pool).await?,
            failed: system::failed_jobs(&state.pool).await?,
        },
    ))
}
