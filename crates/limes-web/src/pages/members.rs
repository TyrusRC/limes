//! Member management for a project admin: add by username, change role, remove. Removing or demoting the last
//! admin is refused by the database and shown as a message.

use axum::{
    extract::State,
    http::StatusCode,
    response::{IntoResponse, Redirect, Response},
};
use limes_db::{DbError, projects, record_audit_event_with_detail, users};
use serde::Deserialize;
use serde_json::json;

use crate::{
    AppState,
    error::AppError,
    extract::{AppForm, AppPath, AppQuery},
    pages::support::{SortColumn, SortQuery, Sorter},
    policy::{Principal, ProjectScope},
    validation::parse_role,
    views::{self, MemberRow, MembersPage, Section},
};

const MEMBER_ADDED_ACTION: &str = "project_member_added";
const MEMBER_ROLE_CHANGED_ACTION: &str = "project_member_role_changed";
const MEMBER_REMOVED_ACTION: &str = "project_member_removed";
const ROLES: [&str; 3] = ["read_only", "standard", "admin"];
const LAST_ADMIN_MESSAGE: &str =
    "A project must keep at least one admin. Make someone else an admin first.";
const UNKNOWN_ROLE_MESSAGE: &str = "Choose one of the listed roles.";
const SORT_COLUMNS: [SortColumn; 2] = [("user", "ascending"), ("role", "descending")];

#[derive(Deserialize)]
pub struct AddMember {
    username: String,
    role: String,
}

#[derive(Deserialize)]
pub struct ChangeRole {
    role: String,
}

pub async fn list(
    State(state): State<AppState>,
    principal: Principal,
    scope: ProjectScope,
    AppQuery(query): AppQuery<SortQuery>,
) -> Result<Response, AppError> {
    render_members(
        &state,
        &principal,
        &scope,
        (StatusCode::OK, query.sort.as_deref()),
        Vec::new(),
    )
    .await
}

async fn render_members(
    state: &AppState,
    principal: &Principal,
    scope: &ProjectScope,
    (status, sort): (StatusCode, Option<&str>),
    errors: Vec<String>,
) -> Result<Response, AppError> {
    let sort = Sorter::new(members_url(scope), &SORT_COLUMNS, sort, Vec::new())?;
    let members = projects::members(&state.pool, scope.project().id).await?;
    let mut rows: Vec<MemberRow> = members
        .into_iter()
        .filter_map(|member| {
            let role = parse_role(&member.role)?.as_str();
            Some(MemberRow::new(member, role))
        })
        .collect();
    // The list arrives by user name, which stays the order within a role.
    if sort.current == "role" {
        rows.sort_by_key(|row| ROLES.iter().rev().position(|role| *role == row.role));
    }
    Ok(views::render(
        status,
        &MembersPage {
            page: principal.page_in(scope, Section::Members),
            name: scope.project().name.clone(),
            slug: scope.project().slug.clone(),
            members: rows,
            sort,
            roles: ROLES,
            errors,
        },
    ))
}

fn members_url(scope: &ProjectScope) -> String {
    format!("/projects/{}/members", scope.project().slug)
}

async fn refuse(
    state: &AppState,
    principal: &Principal,
    scope: &ProjectScope,
    status: StatusCode,
    message: &str,
) -> Result<Response, AppError> {
    render_members(
        state,
        principal,
        scope,
        (status, None),
        vec![message.to_owned()],
    )
    .await
}

pub async fn add(
    State(state): State<AppState>,
    principal: Principal,
    scope: ProjectScope,
    AppForm(form): AppForm<AddMember>,
) -> Result<Response, AppError> {
    let Some(role) = parse_role(&form.role) else {
        return refuse(
            &state,
            &principal,
            &scope,
            StatusCode::UNPROCESSABLE_ENTITY,
            UNKNOWN_ROLE_MESSAGE,
        )
        .await;
    };
    let candidate = users::find_by_username(&state.pool, form.username.trim()).await?;
    let Some(user) = candidate.filter(|user| user.is_active) else {
        return refuse(
            &state,
            &principal,
            &scope,
            StatusCode::UNPROCESSABLE_ENTITY,
            "There is no active user with that username.",
        )
        .await;
    };
    let project_id = scope.project().id;
    if projects::role_in_project(&state.pool, project_id, user.id)
        .await?
        .is_some()
    {
        return refuse(
            &state,
            &principal,
            &scope,
            StatusCode::CONFLICT,
            "That user is already a member. Change their role in the table instead.",
        )
        .await;
    }
    projects::set_member_role(&state.pool, project_id, user.id, role).await?;
    record_audit_event_with_detail(
        &state.pool,
        Some(principal.user_id()),
        Some(project_id),
        MEMBER_ADDED_ACTION,
        &format!("{}:{}", user.username, role.as_str()),
        &json!({"user_id": user.id, "from": null, "to": role.as_str()}),
    )
    .await?;
    Ok(Redirect::to(&members_url(&scope)).into_response())
}

pub async fn change_role(
    State(state): State<AppState>,
    principal: Principal,
    scope: ProjectScope,
    AppPath((_, user_id)): AppPath<(String, i64)>,
    AppForm(form): AppForm<ChangeRole>,
) -> Result<Response, AppError> {
    let project_id = scope.project().id;
    let Some(role) = parse_role(&form.role) else {
        return refuse(
            &state,
            &principal,
            &scope,
            StatusCode::UNPROCESSABLE_ENTITY,
            UNKNOWN_ROLE_MESSAGE,
        )
        .await;
    };
    // `set_member_role` would add a stranger as a member, so the target must already belong to this project.
    let Some(previous) = projects::role_in_project(&state.pool, project_id, user_id).await? else {
        return Ok(views::not_found(principal.page()));
    };
    match projects::set_member_role(&state.pool, project_id, user_id, role).await {
        Ok(()) => {}
        Err(DbError::LastAdmin) => {
            return refuse(
                &state,
                &principal,
                &scope,
                StatusCode::CONFLICT,
                LAST_ADMIN_MESSAGE,
            )
            .await;
        }
        Err(error) => return Err(error.into()),
    }
    record_audit_event_with_detail(
        &state.pool,
        Some(principal.user_id()),
        Some(project_id),
        MEMBER_ROLE_CHANGED_ACTION,
        &format!("{user_id}:{}", role.as_str()),
        &json!({"user_id": user_id, "from": previous.as_str(), "to": role.as_str()}),
    )
    .await?;
    Ok(Redirect::to(&members_url(&scope)).into_response())
}

pub async fn remove(
    State(state): State<AppState>,
    principal: Principal,
    scope: ProjectScope,
    AppPath((_, user_id)): AppPath<(String, i64)>,
) -> Result<Response, AppError> {
    let project_id = scope.project().id;
    let previous = projects::role_in_project(&state.pool, project_id, user_id).await?;
    match projects::remove_member(&state.pool, project_id, user_id).await {
        // Removing someone who is no longer a member is a no-op, so a double click is harmless.
        Ok(false) => {}
        Ok(true) => {
            record_audit_event_with_detail(
                &state.pool,
                Some(principal.user_id()),
                Some(project_id),
                MEMBER_REMOVED_ACTION,
                &user_id.to_string(),
                &json!({"user_id": user_id, "from": previous.map(|role| role.as_str()), "to": null}),
            )
            .await?;
        }
        Err(DbError::LastAdmin) => {
            return refuse(
                &state,
                &principal,
                &scope,
                StatusCode::CONFLICT,
                LAST_ADMIN_MESSAGE,
            )
            .await;
        }
        Err(error) => return Err(error.into()),
    }
    Ok(Redirect::to(&members_url(&scope)).into_response())
}

#[cfg(test)]
mod tests {
    use super::*;
    use limes_core::role::Role;

    #[test]
    fn the_role_choices_are_exactly_the_known_roles() {
        let parsed: Vec<Role> = ROLES.iter().map(|name| name.parse().unwrap()).collect();
        assert_eq!(parsed, [Role::ReadOnly, Role::Standard, Role::Admin]);
    }
}
