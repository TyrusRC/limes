//! Web layer of Limes: server-rendered Askama pages behind a strict security middleware stack, with sessions,
//! CSRF protection and a per-route authorization policy.
//!
//! Every route is registered through [`routing::PolicyRouter`], which refuses a route without a [`Policy`]; the
//! only way to obtain a [`ProjectScope`] is [`policy::authorize`]. See `docs/ARCHITECTURE-PLAN.md` section 7.

mod csrf;
mod error;
mod extract;
mod filters;
mod flash;
pub mod geo;
mod icons;
mod pages;
pub mod policy;
pub mod rate_limit;
pub mod routing;
mod security;
mod session;
mod sso_config;
mod static_files;
mod validation;
mod views;

use limes_auth::client_ip::{RequestOrigin, with_origin};
use std::{net::SocketAddr, sync::Arc, time::Duration};

use axum::{
    Router,
    body::Body,
    extract::{ConnectInfo, Request, State, rejection::ExtensionRejection},
    http::{Method, StatusCode, header},
    middleware::{self, Next},
    response::{IntoResponse, Response},
};
use http_body_util::Limited;
use limes_auth::{
    GuardedTransport,
    client_ip::{Cidr, request_origin},
    sso::{SsoConnector, SsoFlow, SsoPolicy},
    throttle::LoginThrottle,
};
use limes_crypto::LoginTokenSigner;
use sqlx::PgPool;
use tower_http::timeout::{RequestBodyTimeoutLayer, TimeoutLayer};

pub use policy::{Policy, Principal, ProjectScope};
pub use routing::RouteInfo;
pub use security::CONTENT_SECURITY_POLICY;
pub use sso_config::sso_setup;

/// Request bodies above this size are rejected before any handler runs.
const MAX_REQUEST_BODY_BYTES: usize = 64 * 1024;
/// The manual finding form is larger: all its fields full, URL-encoded, come to about 350 KiB.
const MAX_MANUAL_FINDING_BODY_BYTES: usize = 512 * 1024;
/// A request that has not been answered after this long is abandoned.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
/// A client that stalls this long while sending the body is dropped.
const BODY_READ_TIMEOUT: Duration = Duration::from_secs(10);

/// Runtime settings of the web layer.
#[derive(Clone, Debug)]
pub struct WebConfig {
    /// Host names (no port, no wildcard) the server answers to; any other `Host` header is refused.
    pub allowed_hosts: Vec<String>,
    /// Whether the session cookie is `Secure` and `__Host-` prefixed (and HSTS is sent). Off only for plain-HTTP
    /// loopback use; plain HTTP must never face a network.
    pub cookie_secure: bool,
    /// Reverse proxies whose `X-Real-IP` is believed when rate-limiting logins.
    pub trusted_proxies: Vec<Cidr>,
    /// Whether remote workers may connect (`LIMES_REMOTE_WORKERS`); without them internal zones cannot be set up or
    /// scanned.
    pub remote_workers: bool,
}

/// OpenID Connect sign-in as the web layer uses it: the provider, who may sign in through it, and whether the
/// password form stays available next to it.
#[derive(Clone)]
pub struct SsoSetup {
    pub flow: Arc<dyn SsoFlow>,
    pub policy: SsoPolicy,
    /// False hides and refuses the password form (`LIMES_LOCAL_LOGIN=false`).
    pub local_login: bool,
    /// The sign-in button says "Sign in with" and this.
    pub label: String,
}

/// The connection built from the saved provider, with the version of the row it came from.
type SsoCache = tokio::sync::Mutex<Option<(i64, Arc<SsoSetup>)>>;

/// Everything the handlers share. Cheap to clone.
#[derive(Clone)]
pub struct AppState {
    pub pool: PgPool,
    pub throttle: Arc<LoginThrottle>,
    pub config: Arc<WebConfig>,
    /// Signs the anonymous login form's CSRF tokens (no session row exists before login).
    pub login_tokens: Arc<LoginTokenSigner>,
    /// Per-address request limit for GET and POST `/login`.
    pub login_limiter: Arc<rate_limit::RequestRateLimiter>,
    /// Single sign-on from the environment; `None` when not configured. A provider saved in the web pages
    /// replaces it.
    pub sso: Option<Arc<SsoSetup>>,
    /// Reaches the identity provider of a saved configuration.
    pub(crate) connector: Arc<dyn SsoConnector>,
    pub(crate) sso_cache: Arc<SsoCache>,
    /// Seals integration secrets; without it, integrations that need a secret cannot be created.
    pub secrets: Option<Arc<limes_crypto::SecretBox>>,
    /// Empty unless the operator put database files on the server.
    pub geo: Arc<geo::GeoIp>,
}

impl AppState {
    pub fn new(pool: PgPool, config: WebConfig, login_tokens: LoginTokenSigner) -> Self {
        Self {
            pool,
            throttle: Arc::new(LoginThrottle::default()),
            config: Arc::new(config),
            login_tokens: Arc::new(login_tokens),
            login_limiter: Arc::new(rate_limit::RequestRateLimiter::new(
                rate_limit::LOGIN_REQUESTS_PER_WINDOW,
                rate_limit::LOGIN_REQUEST_WINDOW,
            )),
            sso: None,
            connector: Arc::new(GuardedTransport::new()),
            sso_cache: Arc::default(),
            secrets: None,
            geo: Arc::default(),
        }
    }

    /// Whether people can sign in with a password (`LIMES_LOCAL_LOGIN`).
    pub(crate) fn has_local_login(&self) -> bool {
        self.sso.as_ref().is_none_or(|sso| sso.local_login)
    }

    /// Turns on sealed storage of integration secrets.
    pub fn with_secrets(mut self, secrets: limes_crypto::SecretBox) -> Self {
        self.secrets = Some(Arc::new(secrets));
        self
    }

    /// Shows where addresses are, from the databases given.
    pub fn with_geoip(mut self, geo: geo::GeoIp) -> Self {
        self.geo = Arc::new(geo);
        self
    }

    /// Replaces how a saved provider is reached (tests use a provider inside the process).
    pub fn with_sso_connector(mut self, connector: impl SsoConnector + 'static) -> Self {
        self.connector = Arc::new(connector);
        self
    }

    /// Turns on single sign-on.
    pub fn with_sso(mut self, sso: SsoSetup) -> Self {
        self.sso = Some(Arc::new(sso));
        self
    }
}

/// The body size a request may have.
fn max_body_bytes(method: &Method, path: &str) -> usize {
    let segments: Vec<&str> = path.split('/').collect();
    match segments[..] {
        ["", "projects", _, "assets", _, "findings"] if method == Method::POST => {
            MAX_MANUAL_FINDING_BODY_BYTES
        }
        _ => MAX_REQUEST_BODY_BYTES,
    }
}

/// Refuses a body that declares more than [`max_body_bytes`], and stops reading one that turns out to be larger.
async fn limit_body(request: Request, next: Next) -> Response {
    let limit = max_body_bytes(request.method(), request.uri().path());
    let declared = request
        .headers()
        .get(header::CONTENT_LENGTH)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.parse::<usize>().ok());
    if declared.is_some_and(|length| length > limit) {
        return StatusCode::PAYLOAD_TOO_LARGE.into_response();
    }
    next.run(request.map(|body| Body::new(Limited::new(body, limit))))
        .await
}

/// The full router together with the table of its routes and their policies.
pub struct App {
    pub router: Router,
    pub routes: Vec<RouteInfo>,
}

/// Builds the full router: pages, static assets and the security layers.
pub fn router(state: AppState) -> Router {
    build(state).router
}

/// Like [`router`], but also returns the registered routes (used by the router-walk test).
pub fn build(state: AppState) -> App {
    let allowed_hosts = security::AllowedHosts::new(state.config.allowed_hosts.clone());
    let is_secure = state.config.cookie_secure;
    let (routes_router, routes) = pages::routes(routing::PolicyRouter::new(state.clone())).finish();
    let router = routes_router
        .layer(middleware::from_fn_with_state(
            csrf::CsrfGuard::new(state.login_tokens.clone(), is_secure),
            csrf::require_csrf,
        ))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            session::load_session,
        ))
        .layer(middleware::from_fn_with_state(state, audit_origin))
        .layer(RequestBodyTimeoutLayer::new(BODY_READ_TIMEOUT))
        .layer(middleware::from_fn(limit_body))
        .layer(TimeoutLayer::with_status_code(
            StatusCode::REQUEST_TIMEOUT,
            REQUEST_TIMEOUT,
        ))
        .layer(middleware::from_fn_with_state(
            allowed_hosts,
            security::require_allowed_host,
        ))
        .layer(middleware::from_fn_with_state(
            is_secure,
            security::add_security_headers,
        ));
    App { router, routes }
}

/// The address and `User-Agent` for the audit trail.
fn origin_of(state: &AppState, peer: SocketAddr, request: &Request) -> RequestOrigin {
    let text = |name: &str| request.headers().get(name)?.to_str().ok();
    // Lossy, so that an agent with bytes outside ASCII is still recorded.
    let agent = request
        .headers()
        .get("user-agent")
        .map(|value| String::from_utf8_lossy(value.as_bytes()));
    request_origin(
        peer.ip(),
        text("x-real-ip"),
        agent.as_deref(),
        &state.config.trusted_proxies,
    )
}

/// Names the request's address and `User-Agent` in the audit events it records.
async fn audit_origin(
    State(state): State<AppState>,
    peer: Result<ConnectInfo<SocketAddr>, ExtensionRejection>,
    request: Request,
    next: Next,
) -> Response {
    let Ok(ConnectInfo(peer)) = peer else {
        return next.run(request).await;
    };
    let origin = origin_of(&state, peer, &request);
    with_origin(origin, next.run(request)).await
}
