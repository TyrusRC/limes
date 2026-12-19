# Spike: rmcp behind our own authentication (M0 b)

Result: **GO.** `crates/limes-mcp` serves MCP over Streamable HTTP at `/mcp` behind our bearer-token layer, and the
tool handler sees only the data of the authenticated token. Five integration tests (`tests/mcp.rs`) pass.

## What worked
- rmcp **3.15.0** (features `server`, `macros`, `transport-streamable-http-server`; dev: `client` and
  `transport-streamable-http-client-reqwest`) with axum 0.8.9.
- `StreamableHttpService` is a tower `Service`, so `Router::route_service("/mcp", service)` mounts it and ordinary
  axum layers wrap it. Order used: `RequestBodyLimitLayer` (64 KiB, 413) then our `from_fn` bearer check (401), then rmcp.
  Rejected requests never reach rmcp.
- The auth layer verifies the token through a `TokenVerifier` trait (`limes_crypto::hash_token` / `token_matches`,
  constant-time) and inserts a `Principal` (bound project ids) into the request extensions.
- A real rmcp client (with `auth_header`) completes initialize and `tools/call` in the tests.

## How identity reaches tools
rmcp copies the HTTP `http::request::Parts` of every POST into the MCP request extensions. A `#[tool]` fn takes
`Extension(parts): Extension<http::request::Parts>` and reads `parts.extensions.get::<Principal>()`. No principal means
an error (fail closed). Filtering by the principal happens inside the tool, so the tool cannot be called unscoped.
The real tools should take a `ProjectScope` built from the principal, as in the plan's RBAC section.

## Pitfalls
- The macro-generated API moved in 3.x: the server info type is `ServerConfig` (not `ServerInfo`); `tool_router` and
  `tool_handler(router = self.tool_router)` need a `ToolRouter<Self>` field. Read the crate's `tests/` for working code.
- You must add the `http` crate yourself to name `Parts`; rmcp does not re-export it.
- Default `allowed_hosts` is loopback only (DNS-rebinding protection). A public deployment must set
  `with_allowed_hosts([...])` or every request from a real hostname is refused. Origin checks are off unless configured.
- rmcp has its own `with_max_request_body_bytes`; we rely on the tower limit in front so the limit also covers any
  non-MCP routes later.
- The factory closure runs per session (stateful mode) or per request (stateless), so a handler must be cheap to
  build and share state through `Arc`. Sessions live in `LocalSessionManager` (memory); a restart drops them, which
  is acceptable for read-only tools. The token is checked on every request, not only at `initialize`, so a revoked
  token stops working at once even inside an existing session.

## Follow-ups from the security review
- Redacting *known* secrets (stored credentials, API keys) from tool output waits for the identity store; until then
  only pattern-based cleaning of tool output applies.
- `list_scan_runs` returns the short class `run_failed` instead of the stored run error, which may hold tool output.
- The service runs rmcp statelessly (`legacy_session_mode = false`): no sessions are kept, so there is nothing to cap
  per token, and every request passes the per-address limit and the token check.
- `start_scan` and the web form share `limes_db::scans::ensure_can_start_run`: owned root domain only, one run in
  flight per root (also a partial unique index, migration 0032).

## Not covered by the spike
`limes mcp-stdio` (rmcp `transport-io`, no HTTP auth, runs as the token owner), audit logging of calls, rate
limiting, the database-backed verifier, `Host`/`Origin` configuration, and graceful shutdown with the cancellation token.

## Blockers
None found. Keep rmcp pinned (`=3.x` in the lockfile) and review its changelog on upgrade, since the SDK is young and
its API has changed between major versions.
