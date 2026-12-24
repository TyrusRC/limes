use sqlx::error::DatabaseError;

const UNIQUE_VIOLATION: &str = "23505";
const CHECK_VIOLATION: &str = "23514";
const FOREIGN_KEY_VIOLATION: &str = "23503";
const RAISED_BY_TRIGGER: &str = "P0001";
const LOCK_NOT_AVAILABLE: &str = "55P03";

#[derive(Debug, thiserror::Error)]
pub enum DbError {
    /// A unique constraint refused the row (a username, email or slug already exists).
    #[error("already exists")]
    Conflict,
    /// A check or foreign key constraint refused the value (bad slug, too long, unknown parent...).
    #[error("invalid value")]
    Invalid,
    /// The change would leave a project without an admin.
    #[error("a project must keep at least one admin")]
    LastAdmin,
    /// The change would leave the instance without a global admin who can sign in.
    #[error("the last global admin cannot be disabled or demoted")]
    LastGlobalAdmin,
    /// A lock was not granted within `lock_timeout`; trying again later can work.
    #[error("busy, try again")]
    Busy,
    /// An export file could not be written.
    #[error("cannot write the export")]
    Export,
    #[error("database error: {0}")]
    Database(sqlx::Error),
}

impl From<sqlx::Error> for DbError {
    fn from(error: sqlx::Error) -> Self {
        let Some(database_error) = error.as_database_error() else {
            return Self::Database(error);
        };
        match database_error.code().as_deref() {
            Some(UNIQUE_VIOLATION) => Self::Conflict,
            Some(CHECK_VIOLATION | FOREIGN_KEY_VIOLATION) => Self::Invalid,
            Some(RAISED_BY_TRIGGER) if is_last_admin(database_error) => Self::LastAdmin,
            Some(RAISED_BY_TRIGGER) if database_error.message().contains("last global admin") => {
                Self::LastGlobalAdmin
            }
            Some(LOCK_NOT_AVAILABLE) => Self::Busy,
            _ => Self::Database(error),
        }
    }
}

fn is_last_admin(error: &dyn DatabaseError) -> bool {
    error.message().contains("at least one admin")
}
