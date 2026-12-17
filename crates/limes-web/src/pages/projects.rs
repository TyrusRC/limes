use axum::{
    Form,
    extract::State,
    http::StatusCode,
    response::{IntoResponse, Redirect, Response},
};
use limes_core::role::Role;
use limes_db::{DbError, projects, record_audit_event};
use serde::Deserialize;

use super::home::render_home;
use crate::{
    AppState,
    error::AppError,
    policy::{Principal, ProjectScope},
    validation::{clean_project_name, is_valid_slug},
    views::{self, ProjectPage},
};

const PROJECT_CREATED_ACTION: &str = "project_created";

#[derive(Deserialize)]
pub struct NewProject {
    name: String,
    slug: String,
}

/// Any active user may create a project and becomes its admin.
pub async fn create(
    State(state): State<AppState>,
    principal: Principal,
    Form(form): Form<NewProject>,
) -> Result<Response, AppError> {
    let slug = form.slug.trim();
    let mut errors = Vec::new();
    let name = clean_project_name(&form.name);
    if name.is_none() {
        errors.push("Enter a project name of up to 200 characters.".to_owned());
    }
    if !is_valid_slug(slug) {
        errors.push(
            "The short name must use lower-case letters, digits and hyphens, start with a letter or digit, and have at most 63 characters."
                .to_owned(),
        );
    }
    let Some(name) = name.filter(|_| errors.is_empty()) else {
        return render_home(
            &state,
            &principal,
            StatusCode::UNPROCESSABLE_ENTITY,
            errors,
            &form.name,
            slug,
        )
        .await;
    };

    match projects::create(&state.pool, slug, name, principal.user_id()).await {
        Ok(project) => {
            record_audit_event(
                &state.pool,
                Some(principal.user_id()),
                Some(project.id),
                PROJECT_CREATED_ACTION,
                &project.slug,
            )
            .await?;
            Ok(Redirect::to(&format!("/projects/{}", project.slug)).into_response())
        }
        Err(DbError::Conflict) => {
            let errors = vec!["A project with this short name already exists.".to_owned()];
            render_home(&state, &principal, StatusCode::CONFLICT, errors, name, slug).await
        }
        Err(error) => Err(error.into()),
    }
}

pub async fn dashboard(principal: Principal, scope: ProjectScope) -> Response {
    views::render(
        StatusCode::OK,
        &ProjectPage {
            page: principal.page(),
            name: scope.project().name.clone(),
            slug: scope.project().slug.clone(),
            role: scope.role().as_str(),
            can_manage_members: scope.role().allows(Role::Admin),
        },
    )
}
