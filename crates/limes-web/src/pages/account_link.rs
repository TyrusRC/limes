//! Setting a password with a one-time link from an administrator. The link's code is in the URL fragment, which the
//! browser keeps to itself; a script moves it into the form, and without scripts it can be pasted. Opening the page
//! never uses the link up, so a mail scanner that follows it does no harm.

use std::net::SocketAddr;

use askama::Template;
use axum::{
    extract::{ConnectInfo, State},
    http::{HeaderMap, StatusCode},
    response::Response,
};
use limes_auth::{
    accounts::{self, SetPasswordError},
    password::MIN_PASSWORD_CHARS,
};
use serde::Deserialize;

use super::{
    login::{admit, form_token},
    support::password_problem,
};
use crate::{
    AppState,
    error::AppError,
    extract::AppForm,
    views::{self, Page},
};

const INVALID_LINK_MESSAGE: &str = "This link does not work. It may have expired, been used or been replaced by a newer one. Ask your administrator for a new link.";
const BUSY_MESSAGE: &str = "The server is busy. Try again in a moment.";

#[derive(Template)]
#[template(path = "account_link.html")]
struct AccountLinkPage {
    page: Page,
    errors: Vec<String>,
    code: String,
    min_chars: usize,
}

#[derive(Deserialize)]
pub struct SetPassword {
    code: String,
    password: String,
    repeat: String,
}

fn render(
    state: &AppState,
    status: StatusCode,
    errors: Vec<String>,
    code: String,
) -> Result<Response, AppError> {
    if !state.has_local_login() {
        return Err(AppError::Forbidden);
    }
    Ok(views::render(
        status,
        &AccountLinkPage {
            page: Page {
                csrf_token: form_token(state)?,
                ..Page::default()
            },
            errors,
            code,
            min_chars: MIN_PASSWORD_CHARS,
        },
    ))
}

pub async fn form(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Result<Response, AppError> {
    admit(&state, peer, &headers)?;
    render(&state, StatusCode::OK, Vec::new(), String::new())
}

pub async fn submit(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    AppForm(form): AppForm<SetPassword>,
) -> Result<Response, AppError> {
    admit(&state, peer, &headers)?;
    if !state.has_local_login() {
        return Err(AppError::Forbidden);
    }
    let refuse = |status, message: String| render(&state, status, vec![message], form.code.clone());
    if form.password != form.repeat {
        return refuse(
            StatusCode::UNPROCESSABLE_ENTITY,
            "The two passwords are not the same.".to_owned(),
        );
    }
    match accounts::set_password_with_link(
        &state.pool,
        &state.throttle,
        form.code.trim(),
        &form.password,
    )
    .await
    {
        Ok(()) => Ok(views::message_page(
            StatusCode::OK,
            Page::anonymous(),
            "Password set",
            "You can now sign in with your username and the new password.",
        )),
        Err(SetPasswordError::InvalidLink) => refuse(
            StatusCode::UNPROCESSABLE_ENTITY,
            INVALID_LINK_MESSAGE.to_owned(),
        ),
        Err(SetPasswordError::Password(error)) => {
            refuse(StatusCode::UNPROCESSABLE_ENTITY, password_problem(&error)?)
        }
        Err(SetPasswordError::Throttled) => {
            refuse(StatusCode::TOO_MANY_REQUESTS, BUSY_MESSAGE.to_owned())
        }
        // `WrongPassword` belongs to changing a known password; a link never asks for one.
        Err(SetPasswordError::Internal | SetPasswordError::WrongPassword) => {
            Err(AppError::Internal)
        }
    }
}
