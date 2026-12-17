//! CSRF middleware: every unsafe method must carry the session's synchronizer token (header `X-CSRF-Token` or form
//! field `csrf_token`), and a browser that declares itself cross-site is refused outright.

use axum::{
    body::{self, Body},
    extract::{Request, State},
    http::{HeaderMap, StatusCode, header},
    middleware::Next,
    response::{IntoResponse, Response},
};
use limes_auth::csrf::{CSRF_FIELD, CSRF_HEADER, check_request};

use crate::{
    error::AppError,
    security::{AllowedHosts, host_of},
    session::SessionContext,
};

const SEC_FETCH_SITE: &str = "sec-fetch-site";
const ORIGIN: &str = "origin";
/// `Sec-Fetch-Site` values of requests the user's own page made (or typed in the address bar).
const SAME_SITE_FETCH_VALUES: [&str; 2] = ["same-origin", "none"];
const FORM_CONTENT_TYPE: &str = "application/x-www-form-urlencoded";

#[derive(Clone)]
pub struct CsrfGuard {
    allowed_hosts: AllowedHosts,
}

impl CsrfGuard {
    pub fn new(allowed_hosts: AllowedHosts) -> Self {
        Self { allowed_hosts }
    }

    fn is_same_site(&self, headers: &HeaderMap) -> bool {
        let fetch_site_ok = headers.get(SEC_FETCH_SITE).is_none_or(|value| {
            SAME_SITE_FETCH_VALUES
                .iter()
                .any(|ok| value.as_bytes() == ok.as_bytes())
        });
        let origin_ok = headers.get(ORIGIN).is_none_or(|value| {
            value
                .to_str()
                .ok()
                .and_then(|origin| origin.split_once("://"))
                .and_then(|(_, authority)| host_of(authority))
                .is_some_and(|host| self.allowed_hosts.contains(&host))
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
    if !guard.is_same_site(request.headers()) {
        return AppError::Forbidden.into_response();
    }
    let Some(session_token) = request
        .extensions()
        .get::<SessionContext>()
        .map(|context| context.session.csrf_token.clone())
    else {
        return AppError::Forbidden.into_response();
    };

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
    if check_request(
        &method,
        &session_token,
        header_token.as_deref(),
        form_token.as_deref(),
    ) {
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
    // The body is already capped by the body-limit layer; this limit is the same cap again.
    let bytes = body::to_bytes(body, crate::MAX_REQUEST_BODY_BYTES)
        .await
        .map_err(|_| StatusCode::PAYLOAD_TOO_LARGE.into_response())?;
    let token = form_urlencoded::parse(&bytes)
        .find(|(name, _)| name == CSRF_FIELD)
        .map(|(_, value)| value.into_owned());
    Ok((Request::from_parts(parts, Body::from(bytes)), token))
}
