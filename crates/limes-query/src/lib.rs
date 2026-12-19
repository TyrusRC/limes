//! The shared query layer behind both machine interfaces (MCP tools and the REST API): who may see which
//! project, the read and write operations, the per-token limits, the audit step and the output pipeline.
//! Keeping it in one place means the two interfaces cannot drift apart on scoping, limits or redaction.
//! See `docs/ARCHITECTURE-PLAN.md` section 7, items 18 to 21.

pub mod briefing;
pub mod engine;
mod failure;
pub mod feeds;
pub mod limits;
pub mod output;
pub mod read;
pub mod scope;
pub mod shared;
pub mod write;

/// Who is calling: a verified token with its user and global role, read from the database for this call.
pub type Caller = limes_auth::api_tokens::VerifiedToken;

pub use engine::{Engine, Kind, Surface};
pub use failure::ToolFailure;
pub use limits::LimitConfig;
pub use scope::{ProjectAccess, Scope, is_valid_slug};
pub use shared::Shared;
