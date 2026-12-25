//! Serves stored screenshots, to signed-in members of their project only.

use axum::{
    extract::State,
    http::header::{CACHE_CONTROL, CONTENT_DISPOSITION, CONTENT_TYPE, HeaderName},
    response::{IntoResponse, Response},
};
use limes_db::screenshots;

use crate::{
    AppState,
    error::AppError,
    extract::AppPath,
    policy::{Principal, ProjectScope},
    views,
};

const CROSS_ORIGIN_RESOURCE_POLICY: HeaderName =
    HeaderName::from_static("cross-origin-resource-policy");

/// The image was re-encoded by the worker before it was stored, so it is a plain PNG.
pub async fn show(
    State(state): State<AppState>,
    principal: Principal,
    scope: ProjectScope,
    AppPath((_, screenshot_id)): AppPath<(String, i64)>,
) -> Result<Response, AppError> {
    let Some(png) = screenshots::image(&state.pool, scope.project().id, screenshot_id).await?
    else {
        return Ok(views::not_found(principal.page()));
    };
    Ok((
        [
            (CONTENT_TYPE, "image/png"),
            (CACHE_CONTROL, "private, no-store"),
            (CONTENT_DISPOSITION, "inline; filename=\"screenshot.png\""),
            (CROSS_ORIGIN_RESOURCE_POLICY, "same-origin"),
        ],
        png,
    )
        .into_response())
}
