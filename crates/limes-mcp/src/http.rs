//! The Streamable HTTP side: Host and Origin checks, bearer authentication, then rmcp at `/mcp`.
//!
//! Only `Authorization: Bearer` is accepted. A token that shows up in the URL is burned, because URLs end up in
//! proxy and browser logs. A malformed token is refused before any database work, every refusal is the same 401,
//! and websocket upgrades are refused.

use limes_auth::client_ip::{RequestOrigin, with_origin};
use std::{net::SocketAddr, sync::Arc};

use axum::{
    Router,
    extract::{ConnectInfo, Request, State},
    http::{HeaderMap, StatusCode, header},
    middleware::{self, Next},
    response::{IntoResponse, Response},
};
use limes_auth::{
    api_tokens::{VerifyError, burn_if_leaked},
    client_ip::{Cidr, client_ip, request_origin},
    request_guard,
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
const X_REAL_IP: &str = "x-real-ip";

#[derive(Clone)]
struct Guard {
    context: McpContext,
    allowed_hosts: Arc<Vec<String>>,
    trusted_proxies: Arc<Vec<Cidr>>,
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
    };
    Router::new()
        .route_service(MCP_PATH, service)
        .layer(middleware::from_fn_with_state(guard.clone(), authenticate))
        .layer(middleware::from_fn_with_state(guard, check_host_and_origin))
        .layer(RequestBodyLimitLayer::new(MAX_BODY_BYTES))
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
        .is_some_and(|host| request_guard::is_allowed_host(&guard.allowed_hosts, host));
    if !host_ok {
        return StatusCode::MISDIRECTED_REQUEST.into_response();
    }
    // Native MCP clients send no Origin; a browser page that does must come from one of our own hosts.
    if let Some(origin) = headers.get(header::ORIGIN) {
        let origin_ok = origin
            .to_str()
            .ok()
            .is_some_and(|origin| request_guard::is_allowed_origin(&guard.allowed_hosts, origin));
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
    request_guard::bearer_token(headers.get(header::AUTHORIZATION)?.to_str().ok()?)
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
    guard.context.address_limiter().allow(&address.to_string())
}

/// The request's address and `User-Agent` for the audit trail; `None` without a peer address.
fn origin_of(guard: &Guard, request: &Request) -> Option<RequestOrigin> {
    let ConnectInfo(peer) = request.extensions().get::<ConnectInfo<SocketAddr>>()?;
    let text = |name| request.headers().get(name)?.to_str().ok();
    // Lossy, so that an agent with bytes outside ASCII is still recorded.
    let agent = request
        .headers()
        .get(header::USER_AGENT)
        .map(|value| String::from_utf8_lossy(value.as_bytes()));
    Some(request_origin(
        peer.ip(),
        text(X_REAL_IP),
        agent.as_deref(),
        &guard.trusted_proxies,
    ))
}

async fn authenticate(State(guard): State<Guard>, request: Request, next: Next) -> Response {
    match origin_of(&guard, &request) {
        Some(origin) => {
            with_origin(
                origin.clone(),
                check_token(guard, Some(origin), request, next),
            )
            .await
        }
        None => check_token(guard, None, request, next).await,
    }
}

async fn check_token(
    guard: Guard,
    origin: Option<RequestOrigin>,
    mut request: Request,
    next: Next,
) -> Response {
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
        Ok(mut caller) => {
            caller.origin = origin;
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
