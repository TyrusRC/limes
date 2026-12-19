//! The Streamable HTTP side: Host and Origin checks, bearer authentication, then rmcp at `/mcp`.
//!
//! Only `Authorization: Bearer` is accepted. A token that shows up in the URL is burned, because URLs end up in
//! proxy and browser logs. A malformed token is refused before any database work, every refusal is the same 401,
//! and websocket upgrades are refused.

use std::{net::SocketAddr, sync::Arc, time::Duration};

use axum::{
    Router,
    extract::{ConnectInfo, Request, State},
    http::{HeaderMap, StatusCode, header},
    middleware::{self, Next},
    response::{IntoResponse, Response},
};
use limes_auth::{
    KeyedRateLimiter,
    api_tokens::{VerifyError, burn_if_leaked},
    client_ip::{Cidr, client_ip},
};
use limes_crypto::find_api_token;
use rmcp::transport::streamable_http_server::{
    StreamableHttpServerConfig, StreamableHttpService, session::local::LocalSessionManager,
};
use tower_http::limit::RequestBodyLimitLayer;

use crate::server::{McpContext, McpServer};

/// Largest request body accepted on `/mcp`.
pub const MAX_BODY_BYTES: usize = 64 * 1024;
const MCP_PATH: &str = "/mcp";
const BEARER_SCHEME: &str = "bearer";
const X_REAL_IP: &str = "x-real-ip";
/// Requests one client address may send to `/mcp` per minute, counted before any token is looked at.
const REQUESTS_PER_MINUTE_PER_ADDRESS: usize = 300;
const ADDRESS_WINDOW: Duration = Duration::from_secs(60);

#[derive(Clone)]
struct Guard {
    context: McpContext,
    allowed_hosts: Arc<Vec<String>>,
    trusted_proxies: Arc<Vec<Cidr>>,
    address_limiter: Arc<KeyedRateLimiter>,
}

/// The router that serves `/mcp`. `allowed_hosts` are the host names (no port) the server answers to; it is the
/// same list as `LIMES_ALLOWED_HOSTS`. `trusted_proxies` decides when `X-Real-IP` is believed, as for the login
/// pages. The app must be served with connection info (`into_make_service_with_connect_info::<SocketAddr>()`).
pub fn router(
    context: McpContext,
    allowed_hosts: Vec<String>,
    trusted_proxies: Vec<Cidr>,
) -> Router {
    let server_context = context.clone();
    let service = StreamableHttpService::new(
        move || Ok(McpServer::for_http(server_context.clone())),
        Arc::new(LocalSessionManager::default()),
        // Stateless: no server-side session is kept, so a client cannot pile up sessions (the session count is
        // bounded at zero rather than per token); every request is authenticated on its own.
        StreamableHttpServerConfig::default()
            .with_legacy_session_mode(false)
            .with_allowed_hosts(allowed_hosts.clone()),
    );
    let guard = Guard {
        context,
        allowed_hosts: Arc::new(allowed_hosts),
        trusted_proxies: Arc::new(trusted_proxies),
        address_limiter: Arc::new(KeyedRateLimiter::new(
            REQUESTS_PER_MINUTE_PER_ADDRESS,
            ADDRESS_WINDOW,
        )),
    };
    Router::new()
        .route_service(MCP_PATH, service)
        .layer(middleware::from_fn_with_state(guard.clone(), authenticate))
        .layer(middleware::from_fn_with_state(guard, check_host_and_origin))
        .layer(RequestBodyLimitLayer::new(MAX_BODY_BYTES))
}

/// A host name without its port, lower-case.
fn host_name(authority: &str) -> String {
    let without_port = match authority.strip_prefix('[') {
        Some(rest) => rest.split(']').next().unwrap_or_default(),
        None => authority.split(':').next().unwrap_or_default(),
    };
    without_port.to_ascii_lowercase()
}

fn is_allowed(allowed: &[String], authority: &str) -> bool {
    let name = host_name(authority);
    allowed.iter().any(|host| host_name(host) == name)
}

async fn check_host_and_origin(
    State(guard): State<Guard>,
    request: Request,
    next: Next,
) -> Response {
    let headers = request.headers();
    let host_ok = headers
        .get(header::HOST)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|host| is_allowed(&guard.allowed_hosts, host));
    if !host_ok {
        return StatusCode::MISDIRECTED_REQUEST.into_response();
    }
    // Native MCP clients send no Origin; a browser page that does must come from one of our own hosts.
    if let Some(origin) = headers.get(header::ORIGIN) {
        let origin_ok = origin
            .to_str()
            .ok()
            .and_then(|origin| origin.split_once("://"))
            .is_some_and(|(_, authority)| is_allowed(&guard.allowed_hosts, authority));
        if !origin_ok {
            return StatusCode::FORBIDDEN.into_response();
        }
    }
    if headers.contains_key(header::UPGRADE) {
        return StatusCode::BAD_REQUEST.into_response();
    }
    next.run(request).await
}

fn unauthorized() -> Response {
    (
        StatusCode::UNAUTHORIZED,
        [(header::WWW_AUTHENTICATE, "Bearer")],
    )
        .into_response()
}

fn bearer_token(headers: &HeaderMap) -> Option<&str> {
    let value = headers.get(header::AUTHORIZATION)?.to_str().ok()?;
    let (scheme, token) = value.split_once(' ')?;
    scheme
        .eq_ignore_ascii_case(BEARER_SCHEME)
        .then_some(token.trim())
}

/// The per-address budget, spent before any token is parsed or looked up, so guessing ids costs the guesser.
fn admit_address(guard: &Guard, request: &Request) -> bool {
    let Some(ConnectInfo(peer)) = request.extensions().get::<ConnectInfo<SocketAddr>>() else {
        // Without a peer address there is nothing to count against: fail closed.
        return false;
    };
    let real_ip = request
        .headers()
        .get(X_REAL_IP)
        .and_then(|value| value.to_str().ok());
    let address = client_ip(peer.ip(), real_ip, &guard.trusted_proxies);
    guard.address_limiter.allow(&address.to_string())
}

async fn authenticate(State(guard): State<Guard>, mut request: Request, next: Next) -> Response {
    if !admit_address(&guard, &request) {
        return StatusCode::TOO_MANY_REQUESTS.into_response();
    }
    if let Some(leaked) = request.uri().query().and_then(find_api_token) {
        match burn_if_leaked(guard.context.pool(), leaked).await {
            Ok(true) => tracing::warn!("an MCP token was sent in the URL and has been burned"),
            Ok(false) => {}
            Err(error) => {
                tracing::error!(%error, "could not burn a token that was sent in the URL")
            }
        }
        return unauthorized();
    }
    let Some(token) = bearer_token(request.headers()) else {
        return unauthorized();
    };
    match guard
        .context
        .verifier()
        .verify(guard.context.pool(), token)
        .await
    {
        Ok(caller) => {
            request.extensions_mut().insert(caller);
            next.run(request).await
        }
        Err(VerifyError::Rejected(reason)) => {
            tracing::info!(reason = reason.code(), "MCP token refused");
            unauthorized()
        }
        Err(VerifyError::Throttled) => StatusCode::TOO_MANY_REQUESTS.into_response(),
        Err(VerifyError::Internal) => StatusCode::SERVICE_UNAVAILABLE.into_response(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hosts_compare_without_port_and_case() {
        let allowed = vec!["limes.example.com".to_owned(), "[::1]".to_owned()];
        assert!(is_allowed(&allowed, "LIMES.example.com:8443"));
        assert!(is_allowed(&allowed, "[::1]:8080"));
        assert!(!is_allowed(&allowed, "evil.example.com"));
        assert!(!is_allowed(&allowed, "limes.example.com.evil.com"));
        assert!(!is_allowed(&allowed, ""));
    }

    #[test]
    fn only_the_bearer_scheme_is_read() {
        let mut headers = HeaderMap::new();
        headers.insert(header::AUTHORIZATION, "Bearer abc".parse().unwrap());
        assert_eq!(bearer_token(&headers), Some("abc"));
        headers.insert(header::AUTHORIZATION, "bearer abc".parse().unwrap());
        assert_eq!(bearer_token(&headers), Some("abc"));
        headers.insert(header::AUTHORIZATION, "Basic abc".parse().unwrap());
        assert_eq!(bearer_token(&headers), None);
        headers.insert(header::AUTHORIZATION, "abc".parse().unwrap());
        assert_eq!(bearer_token(&headers), None);
    }
}
