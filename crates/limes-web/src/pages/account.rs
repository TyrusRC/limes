//! The signed-in user's own account: change the password and end other sessions.

use std::net::SocketAddr;

use askama::Template;
use axum::{
    Extension,
    extract::{ConnectInfo, State},
    http::{HeaderMap, StatusCode, header},
    response::Response,
};
use limes_auth::{
    accounts::{self, SetPasswordError},
    password::MIN_PASSWORD_CHARS,
    session,
};
use limes_db::{sessions, users};
use serde::Deserialize;

use super::{ACCOUNT_URL, login::admit, support::password_problem};
use crate::{
    AppState,
    error::AppError,
    extract::AppForm,
    flash::{self, Flash},
    policy::Principal,
    session::{SessionContext, cookie_header},
    views::{self, Page},
};

#[derive(Template)]
#[template(path = "account.html")]
struct AccountPage {
    page: Page,
    username: String,
    email: Option<String>,
    has_password: bool,
    has_sso: bool,
    other_sessions: i64,
    min_chars: usize,
    errors: Vec<String>,
}

#[derive(Deserialize)]
pub struct ChangePassword {
    current: String,
    password: String,
    repeat: String,
}

async fn render(
    state: &AppState,
    principal: &Principal,
    context: &SessionContext,
    status: StatusCode,
    errors: Vec<String>,
) -> Result<Response, AppError> {
    let account = users::find_account(&state.pool, principal.user_id())
        .await?
        .ok_or(AppError::Internal)?;
    let other_sessions =
        sessions::count_others_for_user(&state.pool, principal.user_id(), &context.session.id_hash)
            .await?;
    Ok(views::render(
        status,
        &AccountPage {
            page: principal.page(),
            username: account.username,
            email: account.email,
            has_password: account.has_password && state.has_local_login(),
            has_sso: account.has_sso,
            other_sessions,
            min_chars: MIN_PASSWORD_CHARS,
            errors,
        },
    ))
}

pub async fn show(
    State(state): State<AppState>,
    principal: Principal,
    Extension(context): Extension<SessionContext>,
) -> Result<Response, AppError> {
    render(&state, &principal, &context, StatusCode::OK, Vec::new()).await
}

pub async fn change_password(
    State(state): State<AppState>,
    principal: Principal,
    Extension(context): Extension<SessionContext>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    AppForm(form): AppForm<ChangePassword>,
) -> Result<Response, AppError> {
    let ip = admit(&state, peer, &headers)?;
    let result = if !state.has_local_login() {
        return Err(AppError::Forbidden);
    } else if form.password != form.repeat {
        Err("The two new passwords are not the same.".to_owned())
    } else {
        match accounts::change_password(
            &state.pool,
            &state.throttle,
            ip,
            principal.user_id(),
            &context.session.id_hash,
            &form.current,
            &form.password,
        )
        .await
        {
            Ok(()) => Ok(()),
            Err(SetPasswordError::WrongPassword) => {
                Err("The current password is not correct.".to_owned())
            }
            Err(SetPasswordError::Password(error)) => Err(password_problem(&error)?),
            Err(SetPasswordError::Throttled) => {
                Err("Too many attempts. Wait a few minutes and try again.".to_owned())
            }
            Err(SetPasswordError::Internal | SetPasswordError::InvalidLink) => {
                return Err(AppError::Internal);
            }
        }
    };
    if let Err(message) = result {
        let status = StatusCode::UNPROCESSABLE_ENTITY;
        return render(&state, &principal, &context, status, vec![message]).await;
    }
    let is_secure = state.config.cookie_secure;
    let mut response = flash::redirect(ACCOUNT_URL, Flash::PasswordChanged, is_secure);
    // The session that changed the password gets a new id as well.
    if let Some((id, _)) =
        session::rotate(&state.pool, &context.id, Some(principal.user_id())).await?
    {
        let cookie = cookie_header(&session::set_cookie(is_secure, &id))?;
        response.headers_mut().append(header::SET_COOKIE, cookie);
    }
    Ok(response)
}

pub async fn end_other_sessions(
    State(state): State<AppState>,
    principal: Principal,
    Extension(context): Extension<SessionContext>,
) -> Result<Response, AppError> {
    accounts::end_other_sessions(&state.pool, principal.user_id(), &context.session.id_hash)
        .await?;
    Ok(flash::redirect(
        ACCOUNT_URL,
        Flash::OtherSessionsEnded,
        state.config.cookie_secure,
    ))
}
