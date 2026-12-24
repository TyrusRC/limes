//! OpenID Connect sign-in (authorization code with PKCE).
//!
//! `/login/oidc` asks the provider for an authorization URL, keeps the state, nonce and PKCE verifier in a new
//! anonymous session row (single use, ten minutes) and redirects the browser. `/login/oidc/callback` takes that
//! row's data out atomically, lets `limes-auth` verify the ID token, resolves the local account and rotates the
//! session. Every failure shows the same generic page; the reason code goes to the log and the audit log only.

use std::net::SocketAddr;

use axum::{
    Extension,
    extract::{ConnectInfo, State},
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Redirect, Response},
};
use limes_auth::{
    OidcError, StoredLogin,
    session::{self},
    sso::resolve_account,
};
use limes_db::{record_audit_event, users};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::{
    AppState,
    error::AppError,
    extract::AppQuery,
    pages::login::{HOME, NextParam, admit, destination, form_page},
    session::{SessionContext, cookie_header, unix_now},
    validation::safe_next,
};

/// How long the secrets kept for the callback stay valid.
const PENDING_LIFETIME_SECONDS: u64 = 10 * 60;
const PENDING_KEY: &str = "oidc";
const FAILURE_ACTION: &str = "sso_login_failure";
const GENERIC_FAILURE_MESSAGE: &str =
    "Single sign-on did not work. Try again, or ask an administrator.";
/// The provider's `code` and `state` are short; anything longer is not from a provider we asked.
const MAX_CODE_CHARS: usize = 2048;
const MAX_STATE_CHARS: usize = 256;

#[derive(Deserialize)]
pub struct CallbackParams {
    code: Option<String>,
    state: Option<String>,
    /// Present when the provider refused; its value is never shown or stored.
    error: Option<String>,
}

/// Fixed reason codes for logs and the audit log.
#[derive(Debug, Clone, Copy)]
enum Failure {
    NotConfigured,
    ProviderUnavailable,
    BadCallback,
    ProviderError,
    NoPendingLogin,
    PendingExpired,
    State,
    Token,
    Internal,
}

impl Failure {
    fn code(self) -> &'static str {
        match self {
            Self::NotConfigured => "not_configured",
            Self::ProviderUnavailable => "provider_unavailable",
            Self::BadCallback => "bad_callback",
            Self::ProviderError => "provider_error",
            Self::NoPendingLogin => "no_pending_login",
            Self::PendingExpired => "pending_expired",
            Self::State => "state_mismatch",
            Self::Token => "token_refused",
            Self::Internal => "internal",
        }
    }

    fn from_oidc(error: &OidcError) -> Self {
        match error {
            OidcError::StateMismatch => Self::State,
            OidcError::Discovery(_) | OidcError::Metadata(_) | OidcError::Keys(_) => {
                Self::ProviderUnavailable
            }
            _ => Self::Token,
        }
    }
}

/// The one failure answer. Nothing in it depends on the cause.
async fn fail(state: &AppState, failure: Failure) -> Result<Response, AppError> {
    tracing::warn!(reason = failure.code(), "single sign-on refused");
    // A refusal by account resolution has already been audited with its own reason.
    if !matches!(failure, Failure::Internal) {
        let _ = record_audit_event(&state.pool, None, None, FAILURE_ACTION, failure.code()).await;
    }
    let mut response = form_page(state, HOME, vec![GENERIC_FAILURE_MESSAGE.to_owned()]).await?;
    *response.status_mut() = StatusCode::UNAUTHORIZED;
    Ok(response)
}

/// Failure that account resolution already audited.
async fn already_audited(state: &AppState, reason: &'static str) -> Result<Response, AppError> {
    tracing::warn!(reason, "single sign-on refused");
    let mut response = form_page(state, HOME, vec![GENERIC_FAILURE_MESSAGE.to_owned()]).await?;
    *response.status_mut() = StatusCode::UNAUTHORIZED;
    Ok(response)
}

pub async fn start(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    session_context: Option<Extension<SessionContext>>,
    AppQuery(query): AppQuery<NextParam>,
) -> Result<Response, AppError> {
    admit(&state, peer, &headers)?;
    let Some(sso) = state.active_sso().await? else {
        return fail(&state, Failure::NotConfigured).await;
    };
    let next = destination(query.next.as_deref());
    if session_context
        .as_ref()
        .is_some_and(|Extension(context)| context.session.user_id.is_some())
    {
        return Ok(Redirect::to(next).into_response());
    }
    let (authorization_url, stored) = match sso.flow.begin().await {
        Ok(started) => started,
        Err(error) => return fail(&state, Failure::from_oidc(&error)).await,
    };
    let (id, _) = session::start(&state.pool, None).await?;
    let pending = json!({
        "state": stored.state,
        "nonce": stored.nonce,
        "pkce_verifier": stored.pkce_verifier,
        "expires": unix_now() + PENDING_LIFETIME_SECONDS,
        "next": next,
    });
    if !session::put_data(&state.pool, &id, PENDING_KEY, &pending).await? {
        return Err(AppError::Internal);
    }
    let cookie = cookie_header(&session::set_cookie(state.config.cookie_secure, &id))?;
    let mut response = Redirect::to(&authorization_url).into_response();
    response.headers_mut().append(header::SET_COOKIE, cookie);
    Ok(response)
}

/// What [`start`] stored, checked for shape and age.
struct Pending {
    login: StoredLogin,
    next: String,
}

fn read_pending(value: &Value) -> Result<Pending, Failure> {
    let text = |key: &str| value.get(key).and_then(Value::as_str).map(str::to_owned);
    let expires = value
        .get("expires")
        .and_then(Value::as_u64)
        .ok_or(Failure::Internal)?;
    if unix_now() >= expires {
        return Err(Failure::PendingExpired);
    }
    match (text("state"), text("nonce"), text("pkce_verifier")) {
        (Some(state), Some(nonce), Some(pkce_verifier)) => Ok(Pending {
            login: StoredLogin {
                state,
                nonce,
                pkce_verifier,
            },
            next: text("next").unwrap_or_else(|| HOME.to_owned()),
        }),
        _ => Err(Failure::Internal),
    }
}

pub async fn callback(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    session_context: Option<Extension<SessionContext>>,
    AppQuery(params): AppQuery<CallbackParams>,
) -> Result<Response, AppError> {
    admit(&state, peer, &headers)?;
    let Some(sso) = state.active_sso().await? else {
        return fail(&state, Failure::NotConfigured).await;
    };
    // The secrets are taken out first, so a callback cannot be replayed, whatever else is wrong with it.
    let Some(Extension(context)) = session_context else {
        return fail(&state, Failure::NoPendingLogin).await;
    };
    let Some(stored_value) = session::take_data(&state.pool, &context.id, PENDING_KEY).await?
    else {
        return fail(&state, Failure::NoPendingLogin).await;
    };
    let pending = match read_pending(&stored_value) {
        Ok(pending) => pending,
        Err(failure) => return fail(&state, failure).await,
    };
    if params.error.is_some() {
        return fail(&state, Failure::ProviderError).await;
    }
    let (Some(code), Some(returned_state)) = (params.code, params.state) else {
        return fail(&state, Failure::BadCallback).await;
    };
    if code.is_empty()
        || code.chars().count() > MAX_CODE_CHARS
        || returned_state.chars().count() > MAX_STATE_CHARS
    {
        return fail(&state, Failure::BadCallback).await;
    }

    let identity = match sso.flow.complete(pending.login, returned_state, code).await {
        Ok(identity) => identity,
        Err(error) => return fail(&state, Failure::from_oidc(&error)).await,
    };
    if sso.policy.groups.is_some() && identity.are_groups_omitted {
        tracing::warn!(
            "the identity provider left the groups out of the ID token, so this sign-in gives no rights from groups; limit which groups it sends"
        );
    }
    let user = match resolve_account(&state.pool, &sso.policy, &identity).await {
        Ok(user) => user,
        Err(denied) => return already_audited(&state, denied.code()).await,
    };
    users::record_login(&state.pool, user.id).await?;

    // The anonymous session that carried the login secrets is replaced, never promoted.
    let (id, _) = session::establish_login(&state.pool, Some(&context.id), user.id).await?;
    let cookie = cookie_header(&session::set_cookie(state.config.cookie_secure, &id))?;
    let next = safe_next(&pending.next).unwrap_or(HOME);
    let mut response = Redirect::to(next).into_response();
    response.headers_mut().append(header::SET_COOKIE, cookie);
    Ok(response)
}
