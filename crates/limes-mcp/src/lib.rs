//! The MCP tool server: read tools for projects, scores, assets, findings and scan runs, and write tools
//! (start and stop a scan, add and tag assets), over stdio and Streamable HTTP.
//!
//! Every call is made by an API token (`limes-auth`), is scoped to the projects its user belongs to, is limited per
//! token, writes an audit event and passes its output through the pipeline in [`output`] (redaction, caps and an
//! `untrusted_text` marker). See `docs/ARCHITECTURE-PLAN.md` section 7, items 18 to 21.

mod http;
mod server;

pub use limes_query::output;

/// Who is calling: a verified token with its user and global role, read from the database for this call.
pub type Caller = limes_query::Caller;

pub use http::{MAX_BODY_BYTES, router};
pub use limes_query::LimitConfig;
pub use server::{McpContext, StdioError, serve_io, serve_stdio};
