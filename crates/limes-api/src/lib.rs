//! The read-only JSON REST API under `/api/v1`, on the same server as the web pages and `/mcp`.
//!
//! * Authentication is a bearer API token only. A request that carries a cookie is refused, so there is no
//!   cookie session to forge and no CSRF surface. A token in the URL is burned, as on `/mcp`.
//! * Order of checks: host and origin, cookie refusal, per-address limit (before any token is looked at), token
//!   verification, per-token limits, project scoping (an unknown project and one you cannot see are both 404), the
//!   write keys for the write routes, then the operation, which is the same function an MCP tool runs.
//! * Every response is JSON, uncacheable, with the same untrusted-data envelope as MCP; every error is
//!   `{"error": {"code", "message"}}` with a fixed message.
//!
//! The route table in [`routes`] drives both the router and the OpenAPI document.

mod error;
mod openapi;
pub mod routes;

use limes_auth::client_ip::{RequestOrigin, with_origin};
use std::{collections::HashMap, net::SocketAddr, sync::Arc};

use axum::{
    Json, Router,
    body::to_bytes,
    extract::{ConnectInfo, RawPathParams, Request, State},
    http::{HeaderValue, Method as HttpMethod, StatusCode, header},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{any, get, post},
};
use limes_auth::{
    api_tokens::{VerifyError, burn_if_leaked},
    client_ip::{Cidr, client_ip, request_origin},
    request_guard,
};
use limes_crypto::find_api_token;
use limes_query::{Caller, Engine, LimitConfig, Shared, Surface, ToolFailure, output};
use serde_json::Value;
use sqlx::PgPool;

use crate::{
    error::ApiError,
    routes::{ID_PARAM, Input, Method, Route, SLUG_PARAM, route_table},
};

/// Largest request body: enough for 50 assets of the longest value.
pub const MAX_BODY_BYTES: usize = 16 * 1024;
/// Longest query string accepted.
const MAX_QUERY_BYTES: usize = 2048;
const X_REAL_IP: &str = "x-real-ip";
const JSON_CONTENT_TYPE: &str = "application/json";
const NOT_JSON: &str = "send the body as application/json";

/// What the API shares. Cheap to clone.
#[derive(Clone)]
pub struct ApiContext {
    engine: Engine,
    shared: Shared,
}

impl ApiContext {
    /// `writes_enabled` is the instance switch for the write routes (`LIMES_API_WRITES_ENABLED`).
    pub fn new(pool: PgPool, writes_enabled: bool) -> Self {
        Self::with_limits(pool, writes_enabled, LimitConfig::default())
    }

    pub fn with_limits(pool: PgPool, writes_enabled: bool, limits: LimitConfig) -> Self {
        Self::with_shared(pool, writes_enabled, Shared::new(limits))
    }

    /// Uses the limits, verifier and address limiter that the MCP router also uses, so a token has one budget
    /// across both interfaces.
    pub fn with_shared(pool: PgPool, writes_enabled: bool, shared: Shared) -> Self {
        Self {
            engine: Engine::with_limits(pool, writes_enabled, shared.limits.clone()),
            shared,
        }
    }
}

#[derive(Clone)]
struct ApiState {
    context: ApiContext,
    allowed_hosts: Arc<Vec<String>>,
    trusted_proxies: Arc<Vec<Cidr>>,
    openapi: Arc<Value>,
}

/// The routes of the API, for tests and for the documentation.
pub fn routes() -> Vec<Route> {
    route_table()
}

/// The router that serves `/api/v1/*`. `allowed_hosts` is `LIMES_ALLOWED_HOSTS`; `trusted_proxies` decides when
/// `X-Real-IP` is believed. The app must be served with connection info.
pub fn router(
    context: ApiContext,
    allowed_hosts: Vec<String>,
    trusted_proxies: Vec<Cidr>,
) -> Router {
    let table = route_table();
    let state = ApiState {
        context,
        allowed_hosts: Arc::new(allowed_hosts),
        trusted_proxies: Arc::new(trusted_proxies),
        openapi: Arc::new(openapi::document(&table)),
    };
    let mut router = Router::new();
    for route in table {
        let handler = move |State(state): State<ApiState>,
                            params: RawPathParams,
                            request: Request| async move {
            dispatch(state, route, params, request).await
        };
        router = router.route(
            route.path,
            match route.method {
                Method::Get => get(handler),
                Method::Post => post(handler),
            },
        );
    }
    router
        // Any other path below /api/ is a JSON 404, after authentication.
        .route("/api/{*rest}", any(|| async { ApiError::not_found() }))
        .layer(middleware::from_fn_with_state(state.clone(), authenticate))
        .layer(middleware::from_fn_with_state(state.clone(), audit_origin))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            check_host_and_origin,
        ))
        .layer(middleware::from_fn(finish_response))
        .with_state(state)
}

/// Marks every response as JSON that must not be cached or sniffed, and turns the framework's empty 405 into
/// the API's own error body.
async fn finish_response(request: Request, next: Next) -> Response {
    let mut response = next.run(request).await;
    if response.status() == StatusCode::METHOD_NOT_ALLOWED {
        let allow = response.headers().get(header::ALLOW).cloned();
        response = ApiError::new(
            StatusCode::METHOD_NOT_ALLOWED,
            "method_not_allowed",
            "method not allowed",
        )
        .into_response();
        if let Some(allow) = allow {
            response.headers_mut().insert(header::ALLOW, allow);
        }
    }
    let headers = response.headers_mut();
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static("default-src 'none'; frame-ancestors 'none'"),
    );
    response
}

/// The request's address and `User-Agent` for the audit trail; `None` without a peer address.
fn origin_of(state: &ApiState, request: &Request) -> Option<RequestOrigin> {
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
        &state.trusted_proxies,
    ))
}

/// Names the request's address and `User-Agent` in the audit events it records.
async fn audit_origin(State(state): State<ApiState>, request: Request, next: Next) -> Response {
    match origin_of(&state, &request) {
        Some(origin) => with_origin(origin, next.run(request)).await,
        None => next.run(request).await,
    }
}

async fn check_host_and_origin(
    State(state): State<ApiState>,
    request: Request,
    next: Next,
) -> Response {
    let headers = request.headers();
    let host_ok = headers
        .get(header::HOST)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|host| request_guard::is_allowed_host(&state.allowed_hosts, host));
    if !host_ok {
        return ApiError::new(StatusCode::MISDIRECTED_REQUEST, "bad_host", "unknown host")
            .into_response();
    }
    if let Some(origin) = headers.get(header::ORIGIN) {
        let origin_ok = origin
            .to_str()
            .ok()
            .is_some_and(|origin| request_guard::is_allowed_origin(&state.allowed_hosts, origin));
        if !origin_ok {
            return ApiError::new(StatusCode::FORBIDDEN, "bad_origin", "origin not allowed")
                .into_response();
        }
    }
    next.run(request).await
}

/// The per-address budget, spent before any token is parsed or looked up.
fn admit_address(state: &ApiState, request: &Request) -> bool {
    let Some(ConnectInfo(peer)) = request.extensions().get::<ConnectInfo<SocketAddr>>() else {
        // Without a peer address there is nothing to count against: fail closed.
        return false;
    };
    let real_ip = request
        .headers()
        .get(X_REAL_IP)
        .and_then(|value| value.to_str().ok());
    let address = client_ip(peer.ip(), real_ip, &state.trusted_proxies);
    state
        .context
        .shared
        .address_limiter
        .allow(&address.to_string())
}

async fn authenticate(State(state): State<ApiState>, mut request: Request, next: Next) -> Response {
    // No cookie is ever a credential here. Refusing the header outright means a browser that is signed in to the
    // web pages cannot be made to act on the API.
    if request.headers().contains_key(header::COOKIE) {
        return ApiError::new(
            StatusCode::UNAUTHORIZED,
            "cookies_not_accepted",
            "the API accepts bearer tokens only; send no cookies",
        )
        .into_response();
    }
    if !admit_address(&state, &request) {
        return ApiError::from(ToolFailure::RateLimited).into_response();
    }
    let pool = state.context.engine.pool();
    if let Some(leaked) = request.uri().query().and_then(find_api_token) {
        match burn_if_leaked(pool, leaked).await {
            Ok(true) => tracing::warn!("an API token was sent in the URL and has been burned"),
            Ok(false) => {}
            Err(error) => {
                tracing::error!(%error, "could not burn a token that was sent in the URL")
            }
        }
        return ApiError::unauthenticated().into_response();
    }
    let Some(token) = request
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(request_guard::bearer_token)
    else {
        return ApiError::unauthenticated().into_response();
    };
    match state.context.shared.verifier.verify(pool, token).await {
        Ok(caller) => {
            request.extensions_mut().insert(caller);
            next.run(request).await
        }
        Err(VerifyError::Rejected(reason)) => {
            tracing::info!(reason = reason.code(), "API token refused");
            ApiError::unauthenticated().into_response()
        }
        Err(VerifyError::Throttled) => ApiError::from(ToolFailure::RateLimited).into_response(),
        Err(VerifyError::Internal) => ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "unavailable",
            "try again later",
        )
        .into_response(),
    }
}

fn path_params(params: &RawPathParams) -> HashMap<String, String> {
    params
        .iter()
        .map(|(name, value)| (name.to_owned(), value.to_owned()))
        .collect()
}

/// A numeric path id, which must be at least 1. Anything else is a bad request.
fn parse_id(text: &str) -> Result<i64, ApiError> {
    text.parse::<i64>()
        .ok()
        .filter(|id| *id >= 1)
        .ok_or_else(|| ApiError::invalid("ids are whole numbers from 1"))
}

async fn read_body(request: Request) -> Result<Option<Value>, ApiError> {
    let is_json = request
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| {
            value
                .split(';')
                .next()
                .is_some_and(|essence| essence.trim().eq_ignore_ascii_case(JSON_CONTENT_TYPE))
        });
    let bytes = to_bytes(request.into_body(), MAX_BODY_BYTES)
        .await
        .map_err(|_| {
            ApiError::new(
                StatusCode::PAYLOAD_TOO_LARGE,
                "body_too_large",
                "the request body is too large",
            )
        })?;
    if bytes.is_empty() {
        return Ok(None);
    }
    if !is_json {
        return Err(ApiError::new(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "unsupported_media_type",
            NOT_JSON,
        ));
    }
    serde_json::from_slice(&bytes)
        .map(Some)
        .map_err(|_| ApiError::invalid("the body is not valid JSON"))
}

async fn dispatch(
    state: ApiState,
    route: Route,
    params: RawPathParams,
    request: Request,
) -> Response {
    match run_route(&state, route, params, request).await {
        Ok(response) => response,
        Err(error) => error.into_response(),
    }
}

async fn run_route(
    state: &ApiState,
    route: Route,
    params: RawPathParams,
    request: Request,
) -> Result<Response, ApiError> {
    let caller = request
        .extensions()
        .get::<Caller>()
        .cloned()
        .ok_or_else(ApiError::unauthenticated)?;
    let Some(run) = route.run else {
        // The OpenAPI document: not data, so no envelope.
        return Ok(Json(state.openapi.as_ref().clone()).into_response());
    };
    let query = request.uri().query().unwrap_or_default().to_owned();
    if query.len() > MAX_QUERY_BYTES {
        return Err(ApiError::invalid("the query string is too long"));
    }
    let path = path_params(&params);
    let slug = route
        .has_project()
        .then(|| path.get(SLUG_PARAM).cloned())
        .flatten();
    let id = match (route.id_field, path.get(ID_PARAM)) {
        (Some(_), Some(text)) => Some(parse_id(text)?),
        _ => None,
    };
    let is_post = request.method() == HttpMethod::POST;
    let body = if is_post {
        read_body(request).await?
    } else {
        None
    };
    let input = build_input(route, slug.as_deref(), id, &query, body)?;
    let data = state
        .context
        .engine
        .call(
            &caller,
            Surface::Api,
            route.operation,
            route.kind,
            slug.as_deref(),
            |scope| run(scope, input),
        )
        .await?;
    let (fitted, truncated) = output::fit_to_budget(&data, output::MAX_RESPONSE_BYTES);
    let status = if is_post && matches!(route.operation, "start_scan" | "add_assets") {
        StatusCode::CREATED
    } else {
        StatusCode::OK
    };
    Ok((status, Json(output::envelope_value(&fitted, truncated))).into_response())
}

/// The parameters of a call. The slug and the id come from the path (the slug is checked for shape before it is
/// put in a query string); a caller who also supplies them in the query or body is refused as a duplicate.
fn build_input(
    route: Route,
    slug: Option<&str>,
    id: Option<i64>,
    query: &str,
    body: Option<Value>,
) -> Result<Input, ApiError> {
    if let Some(slug) = slug
        && !limes_query::is_valid_slug(slug)
    {
        // A shape no project slug can have is answered like an unknown project.
        return Err(ApiError::not_found());
    }
    let mut pairs = String::new();
    if let Some(slug) = slug {
        pairs.push_str(&format!("project={slug}"));
    }
    if let (Some(field), Some(id)) = (route.id_field, id) {
        if !pairs.is_empty() {
            pairs.push('&');
        }
        pairs.push_str(&format!("{field}={id}"));
    }
    if route.method == Method::Get {
        if !query.is_empty() {
            if !pairs.is_empty() {
                pairs.push('&');
            }
            pairs.push_str(query);
        }
        return Ok(Input {
            form: pairs,
            json: None,
        });
    }
    // A write: the parameters come from the JSON body, and the path fills in the project and the id.
    let mut object = match body {
        None => serde_json::Map::new(),
        Some(Value::Object(object)) => object,
        Some(_) => return Err(ApiError::invalid("the body must be a JSON object")),
    };
    if !query.is_empty() {
        return Err(ApiError::invalid("this route takes no query string"));
    }
    if object.contains_key("project")
        || route
            .id_field
            .is_some_and(|field| object.contains_key(field))
    {
        return Err(ApiError::invalid("the project and id belong in the path"));
    }
    if let Some(slug) = slug {
        object.insert("project".to_owned(), Value::String(slug.to_owned()));
    }
    if let (Some(field), Some(id)) = (route.id_field, id) {
        object.insert(field.to_owned(), Value::from(id));
    }
    Ok(Input {
        form: String::new(),
        json: Some(Value::Object(object)),
    })
}
