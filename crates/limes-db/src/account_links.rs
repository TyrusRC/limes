//! One-time links with which a person sets their own password. Only the SHA-256 of a link's code is stored.

use crate::DbError;
use sqlx::PgExecutor;

/// Stores the user's link, replacing an earlier one, which stops working.
pub async fn replace(
    executor: impl PgExecutor<'_>,
    user_id: i64,
    sha256: &[u8],
    lifetime_hours: i32,
) -> Result<(), DbError> {
    sqlx::query(
        "INSERT INTO account_links (user_id, sha256, expires_at)
         VALUES ($1, $2, now() + make_interval(hours => $3))
         ON CONFLICT (user_id) DO UPDATE
         SET sha256 = EXCLUDED.sha256, created_at = now(), expires_at = EXCLUDED.expires_at",
    )
    .bind(user_id)
    .bind(sha256)
    .bind(lifetime_hours)
    .execute(executor)
    .await?;
    Ok(())
}

/// True when the link exists, has not expired and belongs to an active user. It stays usable.
pub async fn is_valid(executor: impl PgExecutor<'_>, sha256: &[u8]) -> Result<bool, DbError> {
    Ok(sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM account_links l JOIN users u ON u.id = l.user_id
                        WHERE l.sha256 = $1 AND l.expires_at > now() AND u.is_active)",
    )
    .bind(sha256)
    .fetch_one(executor)
    .await?)
}

/// Uses the link up and returns its user, in one statement, so it works once even when two requests race.
pub async fn take(executor: impl PgExecutor<'_>, sha256: &[u8]) -> Result<Option<i64>, DbError> {
    Ok(sqlx::query_scalar(
        "DELETE FROM account_links l USING users u
         WHERE l.sha256 = $1 AND l.expires_at > now() AND u.id = l.user_id AND u.is_active
         RETURNING l.user_id",
    )
    .bind(sha256)
    .fetch_optional(executor)
    .await?)
}

pub async fn delete_for_user(executor: impl PgExecutor<'_>, user_id: i64) -> Result<(), DbError> {
    sqlx::query("DELETE FROM account_links WHERE user_id = $1")
        .bind(user_id)
        .execute(executor)
        .await?;
    Ok(())
}
