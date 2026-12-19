//! The MCP tool server: read tools for projects, scores, assets, findings and scan runs, and two write tools
//! (start and stop a scan), over stdio and Streamable HTTP.
//!
//! Every call is made by an API token (`limes-auth`), is scoped to the projects its user belongs to, is limited per
//! token, writes an audit event and passes its output through the pipeline in [`output`] (redaction, caps and an
//! `untrusted_text` marker). See `docs/ARCHITECTURE-PLAN.md` section 7, items 18 to 21.

mod failure;
mod http;
mod limits;
pub mod output;
mod server;
mod tools;

/// Who is calling: a verified token with its user and global role, read from the database for this call.
pub type Caller = limes_auth::api_tokens::VerifiedToken;

pub use http::{MAX_BODY_BYTES, router};
pub use limits::LimitConfig;
pub use server::{McpContext, StdioError, serve_io, serve_stdio};
