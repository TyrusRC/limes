//! Sign-in and sign-out. The login form is shown before any session exists, so its CSRF token is a short-lived
//! signed value rather than a session row (an anonymous visitor writes nothing to the database). The session is
//! created, or the visitor's current one rotated, only after the credentials check out, so no id seen before
//! sign-in is ever promoted.

use std::net::{IpAddr, SocketAddr};

use axum::{
    Extension,
    extract::{ConnectInfo, State},
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Redirect, Response},
};
use limes_auth::{
    client_ip::client_ip,
    login::{LoginError, authenticate},
    session, totp,
};
use serde::Deserialize;

use super::login_code;
use crate::{
    AppState,
    error::AppError,
    extract::{AppForm, AppQuery},
    session::{SessionContext, cookie_header, unix_now},
    validation::safe_next,
    views::{self, LoginPage, Page},
};

const X_REAL_IP: &str = "x-real-ip";
const INVALID_CREDENTIALS_MESSAGE: &str = "The username or password is not correct.";
const THROTTLED_MESSAGE: &str = "Too many sign-in attempts. Wait a few minutes and try again.";
pub(super) const HOME: &str = "/";

#[derive(Deserialize)]
pub struct NextParam {
    pub(super) next: Option<String>,
}

#[derive(Deserialize)]
pub struct LoginForm {
    username: String,
    password: String,
    next: Option<String>,
}

/// The same-site path to continue to, or the home page.
pub(super) fn destination(next: Option<&str>) -> &str {
    next.and_then(safe_next).unwrap_or(HOME)
}

/// The address to rate-limit, and the check itself: both login endpoints share one per-address budget.
pub(super) fn admit(
    state: &AppState,
    peer: SocketAddr,
    headers: &HeaderMap,
) -> Result<IpAddr, AppError> {
    let real_ip = headers.get(X_REAL_IP).and_then(|value| value.to_str().ok());
    let ip = client_ip(peer.ip(), real_ip, &state.config.trusted_proxies);
    if state.login_limiter.allow(ip) {
        Ok(ip)
    } else {
        Err(AppError::RateLimited)
    }
}

/// A signed CSRF token for a form shown before any session exists.
pub(super) fn form_token(state: &AppState) -> Result<String, AppError> {
    state
        .login_tokens
        .issue(unix_now())
        .map_err(|_| AppError::Internal)
}

pub(super) async fn form_page(
    state: &AppState,
    next: &str,
    errors: Vec<String>,
) -> Result<Response, AppError> {
    let csrf_token = form_token(state)?;
    let sso = state.active_sso().await?;
    Ok(views::render(
        if errors.is_empty() {
            StatusCode::OK
        } else {
            StatusCode::UNAUTHORIZED
        },
        &LoginPage {
            page: Page {
                csrf_token,
                ..Page::default()
            },
            next: next.to_owned(),
            errors,
            sso_label: sso.map(|sso| sso.label.clone()),
            local_login: state.has_local_login(),
        },
    ))
}

pub async fn form(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    session_context: Option<Extension<SessionContext>>,
    AppQuery(query): AppQuery<NextParam>,
) -> Result<Response, AppError> {
    admit(&state, peer, &headers)?;
    let next = destination(query.next.as_deref());
    if session_context
        .as_ref()
        .is_some_and(|Extension(context)| context.session.user_id.is_some())
    {
        return Ok(Redirect::to(next).into_response());
    }
    form_page(&state, next, Vec::new()).await
}

pub async fn submit(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    session_context: Option<Extension<SessionContext>>,
    AppForm(form): AppForm<LoginForm>,
) -> Result<Response, AppError> {
    let ip = admit(&state, peer, &headers)?;
    if !state.has_local_login() {
        return Err(AppError::Forbidden);
    }
    let next = destination(form.next.as_deref()).to_owned();

    let user = match authenticate(
        &state.pool,
        &state.throttle,
        ip,
        &form.username,
        &form.password,
    )
    .await
    {
        Ok(user) => user,
        Err(LoginError::InvalidCredentials) => {
            return form_page(&state, &next, vec![INVALID_CREDENTIALS_MESSAGE.to_owned()]).await;
        }
        Err(LoginError::Throttled) => {
            let mut response = form_page(&state, &next, vec![THROTTLED_MESSAGE.to_owned()]).await?;
            *response.status_mut() = StatusCode::TOO_MANY_REQUESTS;
            return Ok(response);
        }
        Err(LoginError::Internal) => return Err(AppError::Internal),
    };

    let current = session_context.map(|Extension(context)| context);
    if let Some(pending) = totp::pending_sign_in(&state.pool, user.id).await? {
        return login_code::ask(&state, current.as_ref(), &pending, &next).await;
    }
    sign_in_response(&state, current.as_ref(), user.id, &next).await
}

/// Signs the user in and goes to `next`. An existing live session (a different user still signed in here, or the one
/// that waited for a code) is rotated; otherwise a new one is made.
pub(super) async fn sign_in_response(
    state: &AppState,
    current: Option<&SessionContext>,
    user_id: i64,
    next: &str,
) -> Result<Response, AppError> {
    let current = current.map(|context| &context.id);
    let (id, _) = session::establish_login(&state.pool, current, user_id).await?;
    let cookie = cookie_header(&session::set_cookie(state.config.cookie_secure, &id))?;
    let mut response = Redirect::to(next).into_response();
    response.headers_mut().append(header::SET_COOKIE, cookie);
    Ok(response)
}

pub async fn logout(
    State(state): State<AppState>,
    Extension(context): Extension<SessionContext>,
) -> Result<Response, AppError> {
    session::end(&state.pool, &context.id).await?;
    let mut response = Redirect::to("/login").into_response();
    response.headers_mut().append(
        header::SET_COOKIE,
        cookie_header(&session::clear_cookie(state.config.cookie_secure))?,
    );
    Ok(response)
}
