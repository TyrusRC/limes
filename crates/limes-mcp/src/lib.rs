//! Spike: rmcp's Streamable HTTP service mounted behind our own bearer-token authentication.
//!
//! The auth layer runs first and stores the caller's [`Principal`] in the request extensions. rmcp copies the
//! request `Parts` into the MCP request context, so a tool reads the principal from there and can only ever
//! see the projects bound to the token.

use std::sync::Arc;

use axum::{
    Router,
    extract::{Request, State},
    http::{StatusCode, header::AUTHORIZATION},
    middleware::{self, Next},
    response::{IntoResponse, Response},
};
use limes_crypto::{hash_token, token_matches};
use rmcp::{
    ErrorData, ServerHandler,
    handler::server::{router::tool::ToolRouter, tool::Extension},
    model::{ServerCapabilities, ServerConfig},
    tool, tool_handler, tool_router,
    transport::streamable_http_server::{
        StreamableHttpServerConfig, StreamableHttpService, session::local::LocalSessionManager,
    },
};
use serde::Serialize;
use tower_http::limit::RequestBodyLimitLayer;

/// Largest request body accepted on `/mcp`.
pub const MAX_BODY_BYTES: usize = 64 * 1024;

/// Who a bearer token belongs to: the projects it is bound to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Principal {
    pub project_ids: Vec<u32>,
}

pub trait TokenVerifier: Send + Sync + 'static {
    /// The principal for a presented token, or `None` if the token is unknown.
    fn verify(&self, presented: &str) -> Option<Principal>;
}

/// Verifier over stored token hashes (the database-backed one will have the same shape).
#[derive(Default)]
pub struct InMemoryVerifier {
    entries: Vec<(String, Principal)>,
}

impl InMemoryVerifier {
    pub fn with_token(mut self, token: &str, principal: Principal) -> Self {
        self.entries.push((hash_token(token), principal));
        self
    }
}

impl TokenVerifier for InMemoryVerifier {
    fn verify(&self, presented: &str) -> Option<Principal> {
        self.entries
            .iter()
            .find(|(stored_hash, _)| token_matches(presented, stored_hash))
            .map(|(_, principal)| principal.clone())
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct Project {
    pub id: u32,
    pub name: String,
}

#[derive(Clone)]
struct LimesServer {
    projects: Arc<Vec<Project>>,
    tool_router: ToolRouter<Self>,
}

#[tool_router]
impl LimesServer {
    fn new(projects: Arc<Vec<Project>>) -> Self {
        Self {
            projects,
            tool_router: Self::tool_router(),
        }
    }

    #[tool(description = "List the projects this token can access")]
    fn list_projects(
        &self,
        Extension(parts): Extension<http::request::Parts>,
    ) -> Result<String, ErrorData> {
        // Fail closed: without a principal (the auth layer was bypassed) nothing is returned.
        let principal = parts
            .extensions
            .get::<Principal>()
            .ok_or_else(|| ErrorData::internal_error("missing principal", None))?;
        let visible: Vec<&Project> = self
            .projects
            .iter()
            .filter(|project| principal.project_ids.contains(&project.id))
            .collect();
        serde_json::to_string(&visible)
            .map_err(|_| ErrorData::internal_error("encoding failed", None))
    }
}

#[tool_handler(router = self.tool_router)]
impl ServerHandler for LimesServer {
    fn get_info(&self) -> ServerConfig {
        ServerConfig::new(ServerCapabilities::builder().enable_tools().build())
    }
}

/// The router: body limit, then bearer authentication, then rmcp at `/mcp`.
pub fn router(verifier: Arc<dyn TokenVerifier>, projects: Vec<Project>) -> Router {
    let projects = Arc::new(projects);
    let mcp = StreamableHttpService::new(
        move || Ok(LimesServer::new(projects.clone())),
        Arc::new(LocalSessionManager::default()),
        StreamableHttpServerConfig::default(),
    );
    Router::new()
        .route_service("/mcp", mcp)
        .layer(middleware::from_fn_with_state(verifier, authenticate))
        .layer(RequestBodyLimitLayer::new(MAX_BODY_BYTES))
}

async fn authenticate(
    State(verifier): State<Arc<dyn TokenVerifier>>,
    mut request: Request,
    next: Next,
) -> Response {
    let principal = request
        .headers()
        .get(AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "))
        .and_then(|token| verifier.verify(token));
    let Some(principal) = principal else {
        return StatusCode::UNAUTHORIZED.into_response();
    };
    request.extensions_mut().insert(principal);
    next.run(request).await
}
