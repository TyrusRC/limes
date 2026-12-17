//! Error types. Messages never echo the offending value: it is attacker-controlled.

/// A target value that failed validation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum TargetError {
    #[error("value is empty")]
    Empty,
    #[error("value is longer than {max} bytes")]
    TooLong { max: usize },
    #[error("value contains a forbidden character")]
    ForbiddenCharacter,
    #[error("value starts with '-'")]
    LeadingDash,
    #[error("value is not a valid {0}")]
    Invalid(&'static str),
}

/// Tool output that could not be turned into observations.
#[derive(Debug, thiserror::Error)]
pub enum ParseError {
    #[error("line is longer than {max} bytes")]
    LineTooLong { max: usize },
    #[error("document is larger than {max} bytes")]
    DocumentTooLarge { max: usize },
    #[error("malformed JSON: {0}")]
    Json(#[from] serde_json::Error),
    #[error("malformed XML: {0}")]
    Xml(String),
    #[error("field `{0}` has an unusable value")]
    InvalidValue(&'static str),
}
