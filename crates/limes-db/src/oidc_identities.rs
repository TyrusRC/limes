//! Links between a local account and an identity at an OpenID Connect provider, keyed by (issuer, subject).

use crate::{DbError, users::User};
use sqlx::PgExecutor;

/// The account linked to this provider identity, if any.
pub async fn find_user(
    executor: impl PgExecutor<'_>,
    issuer: &str,
    subject: &str,
) -> Result<Option<User>, DbError> {
    Ok(sqlx::query_as(
        "SELECT u.id, u.username::text AS username, u.email::text AS email, u.password_hash, u.is_active, u.is_global_admin
         FROM oidc_identities i JOIN users u ON u.id = i.user_id
         WHERE i.issuer = $1 AND i.subject = $2",
    )
    .bind(issuer)
    .bind(subject)
    .fetch_optional(executor)
    .await?)
}

/// True when the account already has an identity at this provider (an account links one identity per issuer).
pub async fn has_link_for_issuer(
    executor: impl PgExecutor<'_>,
    user_id: i64,
    issuer: &str,
) -> Result<bool, DbError> {
    Ok(sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM oidc_identities WHERE user_id = $1 AND issuer = $2)",
    )
    .bind(user_id)
    .bind(issuer)
    .fetch_one(executor)
    .await?)
}

/// Links the identity to the account. `DbError::Conflict` when the identity or the account's slot at this issuer
/// is taken.
pub async fn link(
    executor: impl PgExecutor<'_>,
    user_id: i64,
    issuer: &str,
    subject: &str,
) -> Result<(), DbError> {
    sqlx::query("INSERT INTO oidc_identities (user_id, issuer, subject) VALUES ($1, $2, $3)")
        .bind(user_id)
        .bind(issuer)
        .bind(subject)
        .execute(executor)
        .await?;
    Ok(())
}
