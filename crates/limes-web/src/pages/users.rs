//! User administration for a global admin: create local accounts, hand out one-time password links, disable and
//! enable accounts, set the global role. No administrator ever chooses or sees a password.

use askama::Template;
use axum::{
    extract::State,
    http::{HeaderMap, StatusCode},
    response::Response,
};
use limes_auth::accounts::{self, AccountError, GlobalRole, IssuedLink};
use limes_db::users::{self, Account};
use serde::Deserialize;

use super::{PASSWORD_LINK_PATH, support::own_origin};
use crate::{
    AppState,
    error::AppError,
    extract::{AppForm, AppPath},
    filters,
    flash::{self, Flash},
    policy::Principal,
    views::{self, Page},
};

const USERS_URL: &str = "/admin/users";

struct UserRow {
    id: i64,
    username: String,
    email: String,
    display_name: String,
    role: String,
    status: &'static str,
    signs_in_with: &'static str,
    last_login: String,
    link_expires: Option<String>,
    is_self: bool,
    is_active: bool,
    can_have_link: bool,
    has_password: bool,
    is_admin_from_sso: bool,
    has_totp: bool,
    totp_failed_count: i32,
    totp_locked_until: Option<String>,
}

impl UserRow {
    fn new(account: Account, principal_id: i64, has_local_login: bool) -> Self {
        let role = if account.is_global_admin {
            GlobalRole::GlobalAdmin.as_str().to_owned()
        } else {
            account
                .global_role
                .unwrap_or_else(|| GlobalRole::User.as_str().to_owned())
        };
        Self {
            status: match (account.is_active, account.has_password || account.has_sso) {
                (false, _) => "disabled",
                (true, false) => "no_password_yet",
                (true, true) => "active",
            },
            signs_in_with: match (account.has_password, account.has_sso) {
                (true, true) => "Password, single sign-on",
                (true, false) => "Password",
                (false, true) => "Single sign-on",
                (false, false) => "Nothing yet",
            },
            can_have_link: has_local_login
                && account.is_active
                && (account.has_password || !account.has_sso),
            id: account.id,
            is_self: account.id == principal_id,
            username: account.username,
            email: account.email.unwrap_or_default(),
            display_name: account.display_name.unwrap_or_default(),
            role,
            last_login: account.last_login_at.unwrap_or_else(|| "never".to_owned()),
            link_expires: account.link_expires_at,
            is_active: account.is_active,
            has_password: account.has_password,
            has_totp: account.has_totp,
            totp_failed_count: account.totp_failed_count,
            totp_locked_until: account.totp_locked_until,
            is_admin_from_sso: account.global_admin_from_sso,
        }
    }
}

/// The just-created link, shown once.
struct NewLink {
    username: String,
    url: String,
    lifetime_hours: i32,
}

#[derive(Template)]
#[template(path = "admin_users.html")]
struct UsersPage {
    page: Page,
    users: Vec<UserRow>,
    roles: [&'static str; 3],
    errors: Vec<String>,
    new_link: Option<NewLink>,
    has_local_login: bool,
    username_value: String,
    email_value: String,
    role_value: String,
}

#[derive(Deserialize, Default)]
pub struct NewUser {
    username: String,
    #[serde(default)]
    email: String,
    role: String,
}

#[derive(Deserialize)]
pub struct ChangeRole {
    role: String,
}

async fn render(
    state: &AppState,
    principal: &Principal,
    status: StatusCode,
    errors: Vec<String>,
    new_link: Option<NewLink>,
    form: NewUser,
) -> Result<Response, AppError> {
    let has_local_login = state.has_local_login();
    let users = users::list_accounts(&state.pool)
        .await?
        .into_iter()
        .map(|account| UserRow::new(account, principal.user_id(), has_local_login))
        .collect();
    Ok(views::render(
        status,
        &UsersPage {
            page: principal.page().at("users"),
            users,
            roles: GlobalRole::OFFERED.map(GlobalRole::as_str),
            errors,
            new_link,
            has_local_login,
            username_value: form.username,
            email_value: form.email,
            role_value: form.role,
        },
    ))
}

fn explain(error: AccountError) -> Result<(StatusCode, &'static str), AppError> {
    let invalid = StatusCode::UNPROCESSABLE_ENTITY;
    let conflict = StatusCode::CONFLICT;
    Ok(match error {
        AccountError::InvalidUsername => (
            invalid,
            "The username must be 1 to 100 characters: letters, digits and _ . @ + -",
        ),
        AccountError::InvalidEmail => (invalid, "The email address is not valid."),
        AccountError::Taken => (
            conflict,
            "That username or email address is already in use.",
        ),
        AccountError::NotFound => (StatusCode::NOT_FOUND, "There is no such user."),
        AccountError::OwnAccount => (
            conflict,
            "You cannot do this to your own account. Ask another global administrator.",
        ),
        AccountError::LastGlobalAdmin => (
            conflict,
            "This is the last global administrator who can sign in. Make someone else one first.",
        ),
        AccountError::Disabled => (conflict, "The user is disabled. Enable the account first."),
        AccountError::SsoOnly => (
            conflict,
            "This user signs in through the identity provider and has no password here.",
        ),
        AccountError::Internal => return Err(AppError::Internal),
    })
}

async fn refuse(
    state: &AppState,
    principal: &Principal,
    error: AccountError,
    form: NewUser,
) -> Result<Response, AppError> {
    let (status, message) = explain(error)?;
    render(
        state,
        principal,
        status,
        vec![message.to_owned()],
        None,
        form,
    )
    .await
}

async fn show_link(
    state: &AppState,
    principal: &Principal,
    headers: &HeaderMap,
    link: IssuedLink,
) -> Result<Response, AppError> {
    let shown = NewLink {
        url: format!(
            "{}{PASSWORD_LINK_PATH}#{}",
            own_origin(state, headers),
            link.code
        ),
        username: link.username,
        lifetime_hours: link.lifetime_hours,
    };
    render(
        state,
        principal,
        StatusCode::OK,
        Vec::new(),
        Some(shown),
        NewUser::default(),
    )
    .await
}

pub async fn list(
    State(state): State<AppState>,
    principal: Principal,
) -> Result<Response, AppError> {
    render(
        &state,
        &principal,
        StatusCode::OK,
        Vec::new(),
        None,
        NewUser::default(),
    )
    .await
}

pub async fn create(
    State(state): State<AppState>,
    principal: Principal,
    headers: HeaderMap,
    AppForm(form): AppForm<NewUser>,
) -> Result<Response, AppError> {
    if !state.has_local_login() {
        return Err(AppError::Forbidden);
    }
    let Some(role) = GlobalRole::parse(&form.role) else {
        return Err(AppError::BadRequest(StatusCode::UNPROCESSABLE_ENTITY));
    };
    let email = Some(form.email.trim()).filter(|email| !email.is_empty());
    match accounts::create(
        &state.pool,
        principal.user_id(),
        form.username.trim(),
        email,
        role,
    )
    .await
    {
        Ok(link) => show_link(&state, &principal, &headers, link).await,
        Err(error) => refuse(&state, &principal, error, form).await,
    }
}

pub async fn issue_link(
    State(state): State<AppState>,
    principal: Principal,
    headers: HeaderMap,
    AppPath(user_id): AppPath<i64>,
) -> Result<Response, AppError> {
    if !state.has_local_login() {
        return Err(AppError::Forbidden);
    }
    match accounts::issue_link(&state.pool, principal.user_id(), user_id).await {
        Ok(link) => show_link(&state, &principal, &headers, link).await,
        Err(error) => refuse(&state, &principal, error, NewUser::default()).await,
    }
}

/// Back to the list with a notice, or the list with the reason why not.
async fn finish(
    state: &AppState,
    principal: &Principal,
    result: Result<(), AccountError>,
    done: Flash,
) -> Result<Response, AppError> {
    match result {
        Ok(()) => Ok(flash::redirect(USERS_URL, done, state.config.cookie_secure)),
        Err(error) => refuse(state, principal, error, NewUser::default()).await,
    }
}

pub async fn disable(
    State(state): State<AppState>,
    principal: Principal,
    AppPath(user_id): AppPath<i64>,
) -> Result<Response, AppError> {
    let result = accounts::disable(&state.pool, principal.user_id(), user_id).await;
    finish(&state, &principal, result, Flash::UserDisabled).await
}

pub async fn enable(
    State(state): State<AppState>,
    principal: Principal,
    AppPath(user_id): AppPath<i64>,
) -> Result<Response, AppError> {
    let result = accounts::enable(&state.pool, principal.user_id(), user_id).await;
    finish(&state, &principal, result, Flash::UserEnabled).await
}

pub async fn end_sessions(
    State(state): State<AppState>,
    principal: Principal,
    AppPath(user_id): AppPath<i64>,
) -> Result<Response, AppError> {
    let result = accounts::end_sessions(&state.pool, principal.user_id(), user_id).await;
    finish(&state, &principal, result, Flash::UserSignedOut).await
}

pub async fn reset_totp(
    State(state): State<AppState>,
    principal: Principal,
    AppPath(user_id): AppPath<i64>,
) -> Result<Response, AppError> {
    let result = accounts::reset_totp(&state.pool, principal.user_id(), user_id).await;
    finish(&state, &principal, result, Flash::TotpReset).await
}

pub async fn change_role(
    State(state): State<AppState>,
    principal: Principal,
    AppPath(user_id): AppPath<i64>,
    AppForm(form): AppForm<ChangeRole>,
) -> Result<Response, AppError> {
    let Some(role) = GlobalRole::parse(&form.role) else {
        return Err(AppError::BadRequest(StatusCode::UNPROCESSABLE_ENTITY));
    };
    let result = accounts::set_role(&state.pool, principal.user_id(), user_id, role).await;
    finish(&state, &principal, result, Flash::UserRoleChanged).await
}
