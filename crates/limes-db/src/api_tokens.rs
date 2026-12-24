//! API and MCP tokens. Only the SHA-256 of a token is stored (see `limes_crypto::api_token`); the listing type
//! carries no hash at all, so a page or a tool cannot show one by accident.

use crate::DbError;
use sqlx::PgExecutor;

/// A token's row without its hash, for the owner's list.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct TokenSummary {
    pub id: i64,
    pub public_id: String,
    pub name: String,
    pub scope: String,
    pub created_at: String,
    pub expires_at: Option<String>,
    pub last_used_at: Option<String>,
    pub revoked_at: Option<String>,
    pub burned_at: Option<String>,
    /// Computed by the database clock, so every check uses the same time source.
    pub is_expired: bool,
}

impl TokenSummary {
    pub fn is_usable(&self) -> bool {
        self.revoked_at.is_none() && self.burned_at.is_none() && !self.is_expired
    }
}

/// What the bearer check needs: the stored hash and the state of the token.
#[derive(Clone, sqlx::FromRow)]
pub struct StoredToken {
    pub id: i64,
    pub public_id: String,
    pub user_id: i64,
    pub scope: String,
    pub sha256: Vec<u8>,
    pub is_revoked: bool,
    pub is_burned: bool,
    pub is_expired: bool,
}

impl std::fmt::Debug for StoredToken {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("StoredToken")
            .field("id", &self.id)
            .field("public_id", &self.public_id)
            .field("user_id", &self.user_id)
            .field("scope", &self.scope)
            .finish_non_exhaustive()
    }
}

macro_rules! summary_columns {
    () => {
        "id, public_id::text AS public_id, name, scope, created_at::text AS created_at,
         expires_at::text AS expires_at, last_used_at::text AS last_used_at,
         revoked_at::text AS revoked_at, burned_at::text AS burned_at,
         (expires_at IS NOT NULL AND expires_at <= now()) AS is_expired"
    };
}

/// Stores a new token that expires `lifetime_days` from now.
pub async fn create(
    executor: impl PgExecutor<'_>,
    user_id: i64,
    name: &str,
    public_id: &str,
    sha256: &[u8],
    scope: &str,
    lifetime_days: i64,
) -> Result<TokenSummary, DbError> {
    Ok(sqlx::query_as(concat!(
        "INSERT INTO api_tokens (user_id, name, public_id, sha256, scope, expires_at)
         VALUES ($1, $2, $3, $4, $5, now() + make_interval(days => $6::int))
         RETURNING ",
        summary_columns!()
    ))
    .bind(user_id)
    .bind(name)
    .bind(public_id)
    .bind(sha256)
    .bind(scope)
    .bind(lifetime_days as i32)
    .fetch_one(executor)
    .await?)
}

/// The tokens of one user, newest first.
pub async fn list_for_user(
    executor: impl PgExecutor<'_>,
    user_id: i64,
) -> Result<Vec<TokenSummary>, DbError> {
    Ok(sqlx::query_as(concat!(
        "SELECT ",
        summary_columns!(),
        " FROM api_tokens WHERE user_id = $1 ORDER BY id DESC"
    ))
    .bind(user_id)
    .fetch_all(executor)
    .await?)
}

/// How many tokens of the user are neither revoked, burned nor expired.
pub async fn count_usable(executor: impl PgExecutor<'_>, user_id: i64) -> Result<i64, DbError> {
    Ok(sqlx::query_scalar(
        "SELECT count(*) FROM api_tokens WHERE user_id = $1 AND revoked_at IS NULL AND burned_at IS NULL
         AND (expires_at IS NULL OR expires_at > now())",
    )
    .bind(user_id)
    .fetch_one(executor)
    .await?)
}

pub async fn find_by_public_id(
    executor: impl PgExecutor<'_>,
    public_id: &str,
) -> Result<Option<StoredToken>, DbError> {
    Ok(sqlx::query_as(
        "SELECT id, public_id::text AS public_id, user_id, scope, sha256,
                revoked_at IS NOT NULL AS is_revoked, burned_at IS NOT NULL AS is_burned,
                (expires_at IS NOT NULL AND expires_at <= now()) AS is_expired
         FROM api_tokens WHERE public_id = $1",
    )
    .bind(public_id)
    .fetch_optional(executor)
    .await?)
}

/// Revokes the user's own token; false when it is not theirs, unknown or already revoked.
pub async fn revoke(
    executor: impl PgExecutor<'_>,
    user_id: i64,
    token_id: i64,
) -> Result<bool, DbError> {
    let result = sqlx::query(
        "UPDATE api_tokens SET revoked_at = now() WHERE id = $1 AND user_id = $2 AND revoked_at IS NULL",
    )
    .bind(token_id)
    .bind(user_id)
    .execute(executor)
    .await?;
    Ok(result.rows_affected() == 1)
}

/// Revokes every token of the user that still works. Returns how many.
pub async fn revoke_all_for_user(
    executor: impl PgExecutor<'_>,
    user_id: i64,
) -> Result<u64, DbError> {
    let result = sqlx::query(
        "UPDATE api_tokens SET revoked_at = now() WHERE user_id = $1 AND revoked_at IS NULL",
    )
    .bind(user_id)
    .execute(executor)
    .await?;
    Ok(result.rows_affected())
}

/// Burns a token that is suspected to have leaked; false when it was already burned.
pub async fn burn(executor: impl PgExecutor<'_>, token_id: i64) -> Result<bool, DbError> {
    let result =
        sqlx::query("UPDATE api_tokens SET burned_at = now() WHERE id = $1 AND burned_at IS NULL")
            .bind(token_id)
            .execute(executor)
            .await?;
    Ok(result.rows_affected() == 1)
}

/// A token seen less often than this keeps its `last_used_at`, so busy tokens do not write on every call.
pub const LAST_USED_RESOLUTION_SECONDS: i64 = 60;

/// Records a use; writes at most once per [`LAST_USED_RESOLUTION_SECONDS`].
pub async fn touch_last_used(
    executor: impl PgExecutor<'_>,
    token_id: i64,
) -> Result<bool, DbError> {
    let result = sqlx::query(
        "UPDATE api_tokens SET last_used_at = now()
         WHERE id = $1 AND (last_used_at IS NULL OR last_used_at < now() - make_interval(secs => $2))",
    )
    .bind(token_id)
    .bind(LAST_USED_RESOLUTION_SECONDS as f64)
    .execute(executor)
    .await?;
    Ok(result.rows_affected() == 1)
}
