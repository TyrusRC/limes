use axum::{extract::State, http::StatusCode, response::Response};
use limes_db::projects;

use crate::{
    AppState,
    error::AppError,
    policy::Principal,
    views::{self, HomePage},
};

/// The projects the user belongs to; global admins see all of them.
pub async fn index(
    State(state): State<AppState>,
    principal: Principal,
) -> Result<Response, AppError> {
    render_home(&state, &principal, StatusCode::OK, Vec::new(), "", "").await
}

pub async fn render_home(
    state: &AppState,
    principal: &Principal,
    status: StatusCode,
    errors: Vec<String>,
    name_value: &str,
    slug_value: &str,
) -> Result<Response, AppError> {
    let listed = if principal.is_global_admin() {
        projects::list_all(&state.pool).await?
    } else {
        projects::list_for_user(&state.pool, principal.user_id()).await?
    };
    Ok(views::render(
        status,
        &HomePage {
            page: principal.page(),
            projects: listed.into_iter().map(Into::into).collect(),
            is_global_admin: principal.is_global_admin(),
            errors,
            name_value: name_value.to_owned(),
            slug_value: slug_value.to_owned(),
        },
    ))
}
