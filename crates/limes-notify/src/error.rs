/// Why a send failed: a short code that is safe to store and show, and whether another attempt may succeed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SendError {
    pub code: &'static str,
    pub is_retryable: bool,
    /// Set when the receiver asked us to wait: the delivery is postponed, not counted as an attempt.
    pub defer_seconds: Option<u32>,
}

impl SendError {
    pub const fn permanent(code: &'static str) -> Self {
        Self {
            code,
            is_retryable: false,
            defer_seconds: None,
        }
    }

    pub const fn transient(code: &'static str) -> Self {
        Self {
            code,
            is_retryable: true,
            defer_seconds: None,
        }
    }

    pub const fn rate_limited(seconds: u32) -> Self {
        Self {
            code: "http_429",
            is_retryable: true,
            defer_seconds: Some(seconds),
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum NotifyError {
    #[error(transparent)]
    Db(#[from] limes_db::DbError),
    #[error(transparent)]
    Jobs(#[from] limes_jobs::JobsError),
    #[error("database error: {0}")]
    Sql(#[from] sqlx::Error),
}
