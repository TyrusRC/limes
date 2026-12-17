use axum::{extract::State, http::StatusCode, response::Response};
use limes_db::users;

use crate::{
    AppState,
    error::AppError,
    policy::Principal,
    views::{self, AdminUsersPage},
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
