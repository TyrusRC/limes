//! The second step of a password sign-in, for users with two-step sign-in on. The first step leaves an anonymous
//! session that names the user; only a right code turns it into a signed-in one, with a new id.

use std::net::SocketAddr;

use askama::Template;
use axum::{
    Extension,
    extract::{ConnectInfo, State},
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Redirect, Response},
};
use limes_auth::{
    session,
    totp::{self, PendingSignIn, TotpError},
};
use serde::Deserialize;
use serde_json::{Value, json};

use super::login::{HOME, admit, form_token, sign_in_response};
use crate::{
    AppState,
    error::AppError,
    extract::AppForm,
    session::{SessionContext, cookie_header, unix_now},
    validation::safe_next,
    views::{self, Page},
};

const PENDING_KEY: &str = "totp";
/// How long the first step counts.
const PENDING_LIFETIME_SECONDS: u64 = 5 * 60;

#[derive(Template)]
#[template(path = "login_code.html")]
struct LoginCodePage {
    page: Page,
    errors: Vec<String>,
}

#[derive(Deserialize)]
pub struct CodeForm {
    code: String,
}

/// Remembers the first step in a new anonymous session and asks for the code. A session the browser still had ends.
pub(super) async fn ask(
    state: &AppState,
    current: Option<&SessionContext>,
    pending: &PendingSignIn,
    next: &str,
) -> Result<Response, AppError> {
    if let Some(current) = current {
        session::end(&state.pool, &current.id).await?;
    }
    let (id, _) = session::start(&state.pool, None).await?;
    let value = json!({
        "user_id": pending.user_id,
        "password_mark": pending.password_mark,
        "expires": unix_now() + PENDING_LIFETIME_SECONDS,
        "next": next,
    });
    if !session::put_data(&state.pool, &id, PENDING_KEY, &value).await? {
        return Err(AppError::Internal);
    }
    let cookie = cookie_header(&session::set_cookie(state.config.cookie_secure, &id))?;
    let mut response = Redirect::to("/login/code").into_response();
    response.headers_mut().append(header::SET_COOKIE, cookie);
    Ok(response)
}

/// The first step this browser completed, with the page to go to, unless it is too old.
fn pending_in(context: Option<&SessionContext>) -> Option<(PendingSignIn, String)> {
    let context = context.filter(|context| context.session.user_id.is_none())?;
    let value: &Value = context.session.data.0.get(PENDING_KEY)?;
    if unix_now() >= value.get("expires")?.as_u64()? {
        return None;
    }
    let next = value.get("next")?.as_str().and_then(safe_next);
    Some((
        PendingSignIn {
            user_id: value.get("user_id")?.as_i64()?,
            password_mark: value.get("password_mark")?.as_str()?.to_owned(),
        },
        next.unwrap_or(HOME).to_owned(),
    ))
}

fn render(state: &AppState, status: StatusCode, errors: Vec<String>) -> Result<Response, AppError> {
    Ok(views::render(
        status,
        &LoginCodePage {
            page: Page {
                csrf_token: form_token(state)?,
                ..Page::default()
            },
            errors,
        },
    ))
}

fn start_again() -> Response {
    Redirect::to("/login").into_response()
}

pub async fn form(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    session_context: Option<Extension<SessionContext>>,
) -> Result<Response, AppError> {
    admit(&state, peer, &headers)?;
    let context = session_context.map(|Extension(context)| context);
    if pending_in(context.as_ref()).is_none() {
        return Ok(start_again());
    }
    render(&state, StatusCode::OK, Vec::new())
}

pub async fn submit(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    session_context: Option<Extension<SessionContext>>,
    AppForm(form): AppForm<CodeForm>,
) -> Result<Response, AppError> {
    let ip = admit(&state, peer, &headers)?;
    let context = session_context.map(|Extension(context)| context);
    let Some((pending, next)) = pending_in(context.as_ref()) else {
        return Ok(start_again());
    };
    if !state.has_local_login() {
        return Err(AppError::Forbidden);
    }
    let result = totp::finish_sign_in(
        &state.pool,
        &state.throttle,
        state.secrets.as_deref(),
        ip,
        &pending,
        &form.code,
    )
    .await;
    match result {
        Ok(user) => sign_in_response(&state, context.as_ref(), user.id, &next).await,
        Err(TotpError::WrongCode) => render(
            &state,
            StatusCode::UNAUTHORIZED,
            vec!["The code is not correct. A code works only once, so wait for the next one if you just used it.".to_owned()],
        ),
        Err(TotpError::Throttled) => render(
            &state,
            StatusCode::TOO_MANY_REQUESTS,
            vec!["Too many attempts. Wait a few minutes and try again.".to_owned()],
        ),
        Err(TotpError::Locked) => render(
            &state,
            StatusCode::TOO_MANY_REQUESTS,
            vec!["Too many wrong codes in a row, so codes from the app are refused for a while. Use a recovery code, or ask an administrator to reset two-step sign-in.".to_owned()],
        ),
        // The password changed, the account was disabled or two-step sign-in was reset in between.
        Err(TotpError::WrongState) => Ok(start_again()),
        Err(TotpError::WrongPassword | TotpError::NoKey | TotpError::Internal) => Err(AppError::Internal),
    }
}
