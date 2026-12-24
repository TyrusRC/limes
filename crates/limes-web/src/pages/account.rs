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
    totp::{self, NewSecret, TotpError},
};
use limes_db::{
    sessions,
    totp::{self as totp_rows, TotpState},
    users,
};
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
    totp: TotpState,
    /// Two-step sign-in is not on and the server can seal its secret.
    can_start_totp: bool,
    /// Shown once, right after they were made.
    new_secret: Option<NewSecret>,
    new_codes: Option<Vec<String>>,
}

/// What a page shows once, besides the account itself.
#[derive(Default)]
struct Shown {
    errors: Vec<String>,
    new_secret: Option<NewSecret>,
    new_codes: Option<Vec<String>>,
}

impl Shown {
    fn error(message: impl Into<String>) -> Self {
        Self {
            errors: vec![message.into()],
            ..Self::default()
        }
    }
}

#[derive(Deserialize)]
pub struct PasswordForm {
    password: String,
}

#[derive(Deserialize)]
pub struct CodeForm {
    code: String,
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
    shown: Shown,
) -> Result<Response, AppError> {
    let account = users::find_account(&state.pool, principal.user_id())
        .await?
        .ok_or(AppError::Internal)?;
    let other_sessions =
        sessions::count_others_for_user(&state.pool, principal.user_id(), &context.session.id_hash)
            .await?;
    let totp = totp_rows::state(&state.pool, principal.user_id()).await?;
    Ok(views::render(
        status,
        &AccountPage {
            page: principal.page().at("account"),
            username: account.username,
            email: account.email,
            has_password: account.has_password && state.has_local_login(),
            has_sso: account.has_sso,
            other_sessions,
            min_chars: MIN_PASSWORD_CHARS,
            errors: shown.errors,
            can_start_totp: state.secrets.is_some() && !matches!(totp, TotpState::On { .. }),
            totp,
            new_secret: shown.new_secret,
            new_codes: shown.new_codes,
        },
    ))
}

pub async fn show(
    State(state): State<AppState>,
    principal: Principal,
    Extension(context): Extension<SessionContext>,
) -> Result<Response, AppError> {
    render(
        &state,
        &principal,
        &context,
        StatusCode::OK,
        Shown::default(),
    )
    .await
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
        return render(&state, &principal, &context, status, Shown::error(message)).await;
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

/// Two-step sign-in belongs to password sign-in, so its forms are refused where that is off.
fn admit_totp(
    state: &AppState,
    peer: SocketAddr,
    headers: &HeaderMap,
) -> Result<std::net::IpAddr, AppError> {
    let ip = admit(state, peer, headers)?;
    if state.has_local_login() {
        Ok(ip)
    } else {
        Err(AppError::Forbidden)
    }
}

/// The account page with what a two-step sign-in form led to, shown once.
async fn show_totp_result(
    state: &AppState,
    principal: &Principal,
    context: &SessionContext,
    result: Result<Shown, TotpError>,
) -> Result<Response, AppError> {
    let message = match result {
        Ok(shown) => return render(state, principal, context, StatusCode::OK, shown).await,
        Err(TotpError::WrongPassword) => "The password is not correct.",
        Err(TotpError::WrongCode) => {
            "The code is not correct. A code works only once, so wait for the next one if you just used it."
        }
        Err(TotpError::Throttled) => "Too many attempts. Wait a few minutes and try again.",
        Err(TotpError::Locked) => {
            "Too many wrong codes in a row, so codes from the app are refused for a while. Use a recovery code, or ask an administrator to reset two-step sign-in."
        }
        Err(TotpError::WrongState) => {
            "Two-step sign-in was changed in the meantime. Check its state below."
        }
        Err(TotpError::NoKey) => {
            "The server has no secret key, so two-step sign-in cannot be set up."
        }
        Err(TotpError::Internal) => return Err(AppError::Internal),
    };
    let status = StatusCode::UNPROCESSABLE_ENTITY;
    render(state, principal, context, status, Shown::error(message)).await
}

pub async fn start_totp(
    State(state): State<AppState>,
    principal: Principal,
    Extension(context): Extension<SessionContext>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    AppForm(form): AppForm<PasswordForm>,
) -> Result<Response, AppError> {
    let ip = admit_totp(&state, peer, &headers)?;
    let result = totp::start(
        &state.pool,
        &state.throttle,
        state.secrets.as_deref(),
        ip,
        principal.user_id(),
        &form.password,
    )
    .await
    .map(|secret| Shown {
        new_secret: Some(secret),
        ..Shown::default()
    });
    show_totp_result(&state, &principal, &context, result).await
}

pub async fn confirm_totp(
    State(state): State<AppState>,
    principal: Principal,
    Extension(context): Extension<SessionContext>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    AppForm(form): AppForm<CodeForm>,
) -> Result<Response, AppError> {
    let ip = admit_totp(&state, peer, &headers)?;
    let result = totp::confirm(
        &state.pool,
        &state.throttle,
        state.secrets.as_deref(),
        ip,
        principal.user_id(),
        &context.session.id_hash,
        &form.code,
    )
    .await
    .map(|codes| Shown {
        new_codes: Some(codes),
        ..Shown::default()
    });
    show_totp_result(&state, &principal, &context, result).await
}

pub async fn new_recovery_codes(
    State(state): State<AppState>,
    principal: Principal,
    Extension(context): Extension<SessionContext>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    AppForm(form): AppForm<CodeForm>,
) -> Result<Response, AppError> {
    let ip = admit_totp(&state, peer, &headers)?;
    let result = totp::new_recovery_codes(
        &state.pool,
        &state.throttle,
        state.secrets.as_deref(),
        ip,
        principal.user_id(),
        &form.code,
    )
    .await
    .map(|codes| Shown {
        new_codes: Some(codes),
        ..Shown::default()
    });
    show_totp_result(&state, &principal, &context, result).await
}

pub async fn disable_totp(
    State(state): State<AppState>,
    principal: Principal,
    Extension(context): Extension<SessionContext>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    AppForm(form): AppForm<CodeForm>,
) -> Result<Response, AppError> {
    let ip = admit_totp(&state, peer, &headers)?;
    let result = totp::disable(
        &state.pool,
        &state.throttle,
        state.secrets.as_deref(),
        ip,
        principal.user_id(),
        &form.code,
    )
    .await;
    match result {
        Ok(()) => Ok(flash::redirect(
            ACCOUNT_URL,
            Flash::TotpDisabled,
            state.config.cookie_secure,
        )),
        Err(error) => show_totp_result(&state, &principal, &context, Err(error)).await,
    }
}
