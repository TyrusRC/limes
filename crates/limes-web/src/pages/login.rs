//! Sign-in and sign-out. The login form lives in an anonymous session so it can carry a CSRF token; a successful
//! login rotates that session's id, so an id seen before sign-in (a planted one, say) is dead afterwards.

use std::net::SocketAddr;

use axum::{
    Extension, Form,
    extract::{ConnectInfo, Query, State},
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Redirect, Response},
};
use limes_auth::{
    client_ip::client_ip,
    login::{LoginError, authenticate},
    session,
};
use serde::Deserialize;

use crate::{
    AppState,
    error::AppError,
    session::{SessionContext, cookie_header},
    validation::safe_next,
    views::{self, LoginPage, Page},
};

const X_REAL_IP: &str = "x-real-ip";
const INVALID_CREDENTIALS_MESSAGE: &str = "The username or password is not correct.";
const THROTTLED_MESSAGE: &str = "Too many sign-in attempts. Wait a few minutes and try again.";
const HOME: &str = "/";

#[derive(Deserialize)]
pub struct NextParam {
    next: Option<String>,
}

#[derive(Deserialize)]
pub struct LoginForm {
    username: String,
    password: String,
    next: Option<String>,
}

/// The same-site path to continue to, or the home page.
fn destination(next: Option<&str>) -> &str {
    next.and_then(safe_next).unwrap_or(HOME)
}

pub async fn form(
    State(state): State<AppState>,
    session_context: Option<Extension<SessionContext>>,
    Query(query): Query<NextParam>,
) -> Result<Response, AppError> {
    let next = destination(query.next.as_deref());
    if session_context
        .as_ref()
        .is_some_and(|Extension(context)| context.session.user_id.is_some())
    {
        return Ok(Redirect::to(next).into_response());
    }

    let (csrf_token, new_cookie) = match session_context {
        Some(Extension(context)) => (context.session.csrf_token, None),
        None => {
            let (id, fresh) = session::start(&state.pool, None).await?;
            let cookie = cookie_header(&session::set_cookie(state.config.cookie_secure, &id))?;
            (fresh.csrf_token, Some(cookie))
        }
    };
    let mut response = views::render(
        StatusCode::OK,
        &LoginPage {
            page: Page {
                csrf_token,
                username: None,
            },
            next: next.to_owned(),
            errors: Vec::new(),
        },
    );
    if let Some(cookie) = new_cookie {
        response.headers_mut().append(header::SET_COOKIE, cookie);
    }
    Ok(response)
}

pub async fn submit(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    session_context: Option<Extension<SessionContext>>,
    Form(form): Form<LoginForm>,
) -> Result<Response, AppError> {
    // The CSRF middleware already required a live session; without one there is nothing to rotate.
    let Some(Extension(context)) = session_context else {
        return Err(AppError::Forbidden);
    };
    let real_ip = headers.get(X_REAL_IP).and_then(|value| value.to_str().ok());
    let ip = client_ip(peer.ip(), real_ip, &state.config.trusted_proxies);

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
            return Ok(login_failure(
                &context,
                form.next,
                StatusCode::UNAUTHORIZED,
                INVALID_CREDENTIALS_MESSAGE,
            ));
        }
        Err(LoginError::Throttled) => {
            return Ok(login_failure(
                &context,
                form.next,
                StatusCode::TOO_MANY_REQUESTS,
                THROTTLED_MESSAGE,
            ));
        }
        Err(LoginError::Internal) => return Err(AppError::Internal),
    };

    let (id, _) = session::establish_login(&state.pool, Some(&context.id), user.id).await?;
    let cookie = cookie_header(&session::set_cookie(state.config.cookie_secure, &id))?;
    let mut response = Redirect::to(destination(form.next.as_deref())).into_response();
    response.headers_mut().append(header::SET_COOKIE, cookie);
    Ok(response)
}

/// The form again with one generic message. The same text and status for every kind of wrong credentials.
fn login_failure(
    context: &SessionContext,
    next: Option<String>,
    status: StatusCode,
    message: &str,
) -> Response {
    views::render(
        status,
        &LoginPage {
            page: Page {
                csrf_token: context.session.csrf_token.clone(),
                username: None,
            },
            next: destination(next.as_deref()).to_owned(),
            errors: vec![message.to_owned()],
        },
    )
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
