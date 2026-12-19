//! The signed-in user's API and MCP tokens: create (the secret is shown once, on the page that answers the
//! creation), list (never a secret or hash) and revoke. Every query is scoped to the caller's own user id.

use axum::{
    extract::State,
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Redirect, Response},
};
use limes_auth::api_tokens::{self, TOKEN_LIFETIMES_DAYS, TokenError, TokenScope};
use limes_db::api_tokens as token_rows;
use serde::Deserialize;

use crate::{
    AppState,
    error::AppError,
    extract::{AppForm, AppPath},
    policy::Principal,
    views::{self, NewTokenView, Snippet, TokenRow, TokensPage},
};

const TOKENS_URL: &str = "/settings/tokens";
const SCOPES: [&str; 2] = ["read", "read_write"];
const INVALID_NAME_MESSAGE: &str = "Give the token a name of 1 to 100 characters.";
const INVALID_CHOICE_MESSAGE: &str = "Choose one of the listed scopes and lifetimes.";
const TOO_MANY_MESSAGE: &str = "You have too many active tokens. Revoke one first.";

#[derive(Deserialize)]
pub struct CreateToken {
    name: String,
    scope: String,
    lifetime_days: String,
}

pub async fn list(
    State(state): State<AppState>,
    principal: Principal,
) -> Result<Response, AppError> {
    render(&state, &principal, StatusCode::OK, Vec::new(), None).await
}

async fn render(
    state: &AppState,
    principal: &Principal,
    status: StatusCode,
    errors: Vec<String>,
    new_token: Option<NewTokenView>,
) -> Result<Response, AppError> {
    let tokens = token_rows::list_for_user(&state.pool, principal.user_id())
        .await?
        .into_iter()
        .map(TokenRow::from)
        .collect();
    Ok(views::render(
        status,
        &TokensPage {
            page: principal.page(),
            tokens,
            errors,
            new_token,
            scopes: SCOPES,
            lifetimes: TOKEN_LIFETIMES_DAYS,
        },
    ))
}

/// The commands that connect Claude and `curl` to this server with the new token. The host is the one the request
/// came in on, which the host allow-list has already checked; the scheme follows the cookie setting, which is off
/// only for plain-HTTP loopback use.
fn connection_snippets(state: &AppState, headers: &HeaderMap, secret: &str) -> Vec<Snippet> {
    let scheme = if state.config.cookie_secure {
        "https"
    } else {
        "http"
    };
    let host = headers
        .get(header::HOST)
        .and_then(|value| value.to_str().ok())
        .unwrap_or("localhost");
    vec![
        Snippet {
            label: "Claude Code, over HTTP",
            command: format!(
                "claude mcp add --transport http limes {scheme}://{host}/mcp --header \"Authorization: Bearer {secret}\""
            ),
        },
        Snippet {
            label: "Claude Code, on the server host (stdio)",
            command: format!("claude mcp add limes --env LIMES_MCP_TOKEN={secret} -- limes mcp"),
        },
        Snippet {
            label: "curl, JSON API",
            command: format!(
                "curl -H \"Authorization: Bearer {secret}\" {scheme}://{host}/api/v1/projects"
            ),
        },
    ]
}

pub async fn create(
    State(state): State<AppState>,
    principal: Principal,
    headers: HeaderMap,
    AppForm(form): AppForm<CreateToken>,
) -> Result<Response, AppError> {
    let scope = TokenScope::parse(&form.scope);
    let lifetime_days = form.lifetime_days.parse::<i64>().ok();
    let (Some(scope), Some(lifetime_days)) = (scope, lifetime_days) else {
        return refuse(&state, &principal, INVALID_CHOICE_MESSAGE).await;
    };
    match api_tokens::create(
        &state.pool,
        principal.user_id(),
        &form.name,
        scope,
        lifetime_days,
    )
    .await
    {
        Ok(created) => {
            let shown = NewTokenView {
                name: created.summary.name.clone(),
                snippets: connection_snippets(&state, &headers, &created.secret),
                secret: created.secret,
            };
            render(&state, &principal, StatusCode::OK, Vec::new(), Some(shown)).await
        }
        Err(TokenError::InvalidName) => refuse(&state, &principal, INVALID_NAME_MESSAGE).await,
        Err(TokenError::InvalidLifetime) => {
            refuse(&state, &principal, INVALID_CHOICE_MESSAGE).await
        }
        Err(TokenError::TooManyTokens) => refuse(&state, &principal, TOO_MANY_MESSAGE).await,
        Err(TokenError::Internal) => Err(AppError::Internal),
    }
}

async fn refuse(
    state: &AppState,
    principal: &Principal,
    message: &str,
) -> Result<Response, AppError> {
    render(
        state,
        principal,
        StatusCode::UNPROCESSABLE_ENTITY,
        vec![message.to_owned()],
        None,
    )
    .await
}

/// Revokes the caller's own token. Someone else's token id behaves like an unknown one: the page is shown again
/// and nothing changes.
pub async fn revoke(
    State(state): State<AppState>,
    principal: Principal,
    AppPath(token_id): AppPath<i64>,
) -> Result<Response, AppError> {
    api_tokens::revoke(&state.pool, principal.user_id(), token_id).await?;
    Ok(Redirect::to(TOKENS_URL).into_response())
}
