use axum::{extract::State, http::StatusCode, response::Response};
use limes_db::system;

use crate::{
    AppState,
    error::AppError,
    policy::Principal,
    views::{self, AdminSystemPage},
};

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
