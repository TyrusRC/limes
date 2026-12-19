//! Why a tool call failed. The text a client sees is fixed per kind and never repeats input, so a failure cannot
//! be used to learn whether something exists in a project the caller cannot see.

use limes_db::{DbError, scans::ScanError};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ToolFailure {
    /// Unknown, or in a project the caller is not a member of. The two are indistinguishable.
    NotFound,
    /// A member, but this action is not permitted (role, token scope, global role or writes disabled).
    Forbidden,
    /// A parameter is out of range. The text is a fixed sentence.
    Invalid(&'static str),
    RateLimited,
    Unauthenticated,
    Internal,
}

impl ToolFailure {
    pub fn message(self) -> &'static str {
        match self {
            Self::NotFound => "not found",
            Self::Forbidden => "not permitted",
            Self::Invalid(message) => message,
            Self::RateLimited => "rate limit exceeded, try again later",
            Self::Unauthenticated => "authentication failed",
            Self::Internal => "internal error",
        }
    }

    /// The outcome word written to the audit log.
    pub fn code(self) -> &'static str {
        match self {
            Self::NotFound => "not_found",
            Self::Forbidden => "forbidden",
            Self::Invalid(_) => "invalid",
            Self::RateLimited => "rate_limited",
            Self::Unauthenticated => "unauthenticated",
            Self::Internal => "internal",
        }
    }
}

impl From<DbError> for ToolFailure {
    fn from(error: DbError) -> Self {
        tracing::error!(%error, "database error in an MCP tool");
        Self::Internal
    }
}

impl From<ScanError> for ToolFailure {
    fn from(error: ScanError) -> Self {
        tracing::error!(%error, "scan error in an MCP tool");
        Self::Internal
    }
}
