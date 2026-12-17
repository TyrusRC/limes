//! Web layer of Limes: server-rendered Askama pages with htmx partials behind a strict security
//! middleware stack. This is the M0 spike skeleton: one placeholder page and one htmx fragment.

mod pages;
mod security;

use axum::{Router, middleware};
use tower_http::{limit::RequestBodyLimitLayer, services::ServeDir};

pub use security::CONTENT_SECURITY_POLICY;

/// Request bodies above this size are rejected before any handler runs.
const MAX_REQUEST_BODY_BYTES: usize = 64 * 1024;

/// Runtime settings of the web layer.
#[derive(Clone, Debug)]
pub struct WebConfig {
    /// Host names (no port, no wildcard) the server answers to; any other `Host` header is refused.
    pub allowed_hosts: Vec<String>,
}

/// Builds the full router: pages, fragments, static assets and the security layers.
pub fn router(config: WebConfig) -> Router {
    let static_dir = concat!(env!("CARGO_MANIFEST_DIR"), "/static");
    Router::new()
        .merge(pages::routes())
        .nest_service("/static", ServeDir::new(static_dir))
        .layer(RequestBodyLimitLayer::new(MAX_REQUEST_BODY_BYTES))
        .layer(middleware::from_fn_with_state(
            security::AllowedHosts::new(config.allowed_hosts),
            security::require_allowed_host,
        ))
        .layer(middleware::from_fn(security::add_security_headers))
}
