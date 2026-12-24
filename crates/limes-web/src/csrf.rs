//! CSRF middleware: every unsafe method must carry the session's synchronizer token (header `X-CSRF-Token` or form
//! field `csrf_token`), and a browser that declares itself cross-site is refused outright.

use std::sync::Arc;

use axum::{
    body::{self, Body},
    extract::{Request, State},
    http::{HeaderMap, StatusCode, header},
    middleware::Next,
    response::{IntoResponse, Response},
};
use limes_auth::csrf::{CSRF_FIELD, CSRF_HEADER, check_request};
use limes_crypto::LoginTokenSigner;

use crate::{
    error::AppError,
    pages::PASSWORD_LINK_PATH,
    session::{SessionContext, unix_now},
};

const SEC_FETCH_SITE: &str = "sec-fetch-site";
const ORIGIN: &str = "origin";
/// `Sec-Fetch-Site` values of requests the user's own page made (or typed in the address bar).
const SAME_SITE_FETCH_VALUES: [&str; 2] = ["same-origin", "none"];
const FORM_CONTENT_TYPE: &str = "application/x-www-form-urlencoded";

/// The routes whose token is not in a session: the sign-in forms and the form that sets a password with a one-time
/// link, both shown before any session exists.
const SESSIONLESS_FORMS: [&str; 3] = ["/login", "/login/code", PASSWORD_LINK_PATH];

#[derive(Clone)]
pub struct CsrfGuard {
    login_tokens: Arc<LoginTokenSigner>,
    /// `https` when the cookie is `Secure` (TLS in front), otherwise `http`.
    scheme: &'static str,
}

impl CsrfGuard {
    pub fn new(login_tokens: Arc<LoginTokenSigner>, is_secure: bool) -> Self {
        Self {
            login_tokens,
            scheme: if is_secure { "https" } else { "http" },
        }
    }

    /// A browser that declares itself cross-site is refused; an `Origin` must be exactly this server's own origin
    /// (scheme, host and port as the request's `Host` names them; the Host allow-list runs before this).
    fn is_same_origin(&self, headers: &HeaderMap) -> bool {
        let fetch_site_ok = headers.get(SEC_FETCH_SITE).is_none_or(|value| {
            SAME_SITE_FETCH_VALUES
                .iter()
                .any(|ok| value.as_bytes() == ok.as_bytes())
        });
        let origin_ok = headers.get(ORIGIN).is_none_or(|origin| {
            let own_host = headers
                .get(header::HOST)
                .and_then(|host| host.to_str().ok());
            match (origin.to_str().ok(), own_host) {
                (Some(origin), Some(host)) => {
                    origin.eq_ignore_ascii_case(&format!("{}://{host}", self.scheme))
                }
                _ => false,
            }
        });
        fetch_site_ok && origin_ok
    }
}

pub async fn require_csrf(
    State(guard): State<CsrfGuard>,
    request: Request,
    next: Next,
) -> Response {
    if !limes_auth::csrf::requires_csrf(request.method().as_str()) {
        return next.run(request).await;
    }
    if !guard.is_same_origin(request.headers()) {
        return AppError::Forbidden.into_response();
    }
    let is_sessionless = SESSIONLESS_FORMS.contains(&request.uri().path());
    let session_token = request
        .extensions()
        .get::<SessionContext>()
        .map(|context| context.session.csrf_token.clone());
    // These forms always use the signed form token, whatever cookie the browser holds; everything else needs the
    // session's token, so a request without a session is refused.
    if !is_sessionless && session_token.is_none() {
        return AppError::Forbidden.into_response();
    }

    let header_token = request
        .headers()
        .get(CSRF_HEADER)
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned);
    let (request, form_token) = if header_token
        .as_deref()
        .is_some_and(|token| !token.is_empty())
    {
        (request, None)
    } else {
        match form_token_of(request).await {
            Ok(pair) => pair,
            Err(response) => return response,
        }
    };

    let method = request.method().as_str().to_owned();
    let is_valid = if is_sessionless {
        let presented = header_token
            .as_deref()
            .filter(|token| !token.is_empty())
            .or(form_token.as_deref())
            .unwrap_or_default();
        guard.login_tokens.verify(presented, unix_now())
    } else {
        check_request(
            &method,
            session_token.as_deref().unwrap_or_default(),
            header_token.as_deref(),
            form_token.as_deref(),
        )
    };
    if is_valid {
        next.run(request).await
    } else {
        AppError::Forbidden.into_response()
    }
}

/// Reads the `csrf_token` field out of an urlencoded body and puts the body back for the handler. Other content
/// types have no form field, so they can only authenticate through the header.
async fn form_token_of(request: Request) -> Result<(Request, Option<String>), Response> {
    let is_form = request
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| value.starts_with(FORM_CONTENT_TYPE));
    if !is_form {
        return Ok((request, None));
    }
    let (parts, body) = request.into_parts();
    // The body is already capped by the body limit; this is the same cap again.
    let limit = crate::max_body_bytes(&parts.method, parts.uri.path());
    let bytes = body::to_bytes(body, limit)
        .await
        .map_err(|_| StatusCode::PAYLOAD_TOO_LARGE.into_response())?;
    let token = form_urlencoded::parse(&bytes)
        .find(|(name, _)| name == CSRF_FIELD)
        .map(|(_, value)| value.into_owned());
    Ok((Request::from_parts(parts, Body::from(bytes)), token))
}
