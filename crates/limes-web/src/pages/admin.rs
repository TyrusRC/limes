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
    let (online, offline) = system::workers(&state.pool)
        .await?
        .into_iter()
        .partition(|worker| worker.online);
    Ok(views::render(
        StatusCode::OK,
        &AdminSystemPage {
            page: principal.page().at("system"),
            online,
            offline,
            counts: system::job_counts(&state.pool).await?,
            failed: system::failed_jobs(&state.pool).await?,
        },
    ))
}
