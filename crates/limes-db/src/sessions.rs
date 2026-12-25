//! Server-side sessions, keyed by the SHA-256 of the random session id (the id itself is never stored).
//!
//! The idle timeout and the absolute lifetime are enforced here, in the queries that find a session, so no caller
//! can forget them.

use crate::DbError;
use sqlx::PgExecutor;
use sqlx::types::Json;

/// A session unused for this long is dead.
pub const IDLE_TIMEOUT_SECONDS: i64 = 12 * 60 * 60;
/// A session older than this is dead, however active.
pub const ABSOLUTE_LIFETIME_SECONDS: i64 = 7 * 24 * 60 * 60;

#[derive(Clone, sqlx::FromRow)]
pub struct Session {
    pub id_hash: Vec<u8>,
    /// `None` for an anonymous (pre-login) session.
    pub user_id: Option<i64>,
    pub csrf_token: String,
    pub data: Json<serde_json::Value>,
}

impl std::fmt::Debug for Session {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Session")
            .field("user_id", &self.user_id)
            .finish_non_exhaustive()
    }
}

/// The row filter that keeps only live sessions: not idle, not past its lifetime, and not owned by a deactivated
/// user. `$1` is the id hash, `$2` the idle timeout in seconds.
macro_rules! live {
    () => {
        "id_hash = $1 AND expires_at > now() AND last_seen_at > now() - make_interval(secs => $2)
         AND (user_id IS NULL
              OR EXISTS (SELECT 1 FROM users WHERE users.id = sessions.user_id AND users.is_active))"
    };
}

pub async fn create(
    executor: impl PgExecutor<'_>,
    id_hash: &[u8],
    user_id: Option<i64>,
    csrf_token: &str,
) -> Result<(), DbError> {
    sqlx::query(
        "INSERT INTO sessions (id_hash, user_id, csrf_token, expires_at)
         VALUES ($1, $2, $3, now() + make_interval(secs => $4))",
    )
    .bind(id_hash)
    .bind(user_id)
    .bind(csrf_token)
    .bind(ABSOLUTE_LIFETIME_SECONDS as f64)
    .execute(executor)
    .await?;
    Ok(())
}

/// The live session for this id hash, or `None` when it is unknown, idle too long or past its lifetime.
pub async fn load(
    executor: impl PgExecutor<'_>,
    id_hash: &[u8],
) -> Result<Option<Session>, DbError> {
    let session = sqlx::query_as(concat!(
        "SELECT id_hash, user_id, csrf_token, data FROM sessions WHERE ",
        live!()
    ))
    .bind(id_hash)
    .bind(IDLE_TIMEOUT_SECONDS as f64)
    .fetch_optional(executor)
    .await?;
    Ok(session)
}

/// Marks a live session as used now, which restarts its idle timeout. Returns false when it is no longer live.
pub async fn touch(executor: impl PgExecutor<'_>, id_hash: &[u8]) -> Result<bool, DbError> {
    let result = sqlx::query(concat!(
        "UPDATE sessions SET last_seen_at = now() WHERE ",
        live!()
    ))
    .bind(id_hash)
    .bind(IDLE_TIMEOUT_SECONDS as f64)
    .execute(executor)
    .await?;
    Ok(result.rows_affected() == 1)
}

/// Replaces the id and csrf token of a live session and sets its user, in one statement: the old row is deleted
/// and the new one inserted atomically. Used at login and on every privilege change, so an id an attacker planted
/// or saw earlier stops working. The creation time and expiry carry over, so rotating cannot extend the absolute
/// lifetime. The session data is kept only when the user stays the same (a new user starts with none, so
/// nothing a previous identity stored carries over). Returns false (and changes nothing) when the old session is not live.
pub async fn rotate(
    executor: impl PgExecutor<'_>,
    old_id_hash: &[u8],
    new_id_hash: &[u8],
    new_csrf_token: &str,
    user_id: Option<i64>,
) -> Result<bool, DbError> {
    let result = sqlx::query(concat!(
        "WITH old AS (DELETE FROM sessions WHERE ",
        live!(),
        " RETURNING user_id, data, created_at, expires_at)
         INSERT INTO sessions (id_hash, user_id, csrf_token, data, created_at, expires_at)
         SELECT $3, $4::bigint, $5,
                CASE WHEN user_id IS NOT DISTINCT FROM $4::bigint THEN data ELSE '{}'::jsonb END,
                created_at, expires_at
         FROM old"
    ))
    .bind(old_id_hash)
    .bind(IDLE_TIMEOUT_SECONDS as f64)
    .bind(new_id_hash)
    .bind(user_id)
    .bind(new_csrf_token)
    .execute(executor)
    .await?;
    Ok(result.rows_affected() == 1)
}

/// Stores `value` under `key` in the session's data, replacing any earlier value of that key. False when the
/// session is not live.
pub async fn put_data(
    executor: impl PgExecutor<'_>,
    id_hash: &[u8],
    key: &str,
    value: &serde_json::Value,
) -> Result<bool, DbError> {
    let result = sqlx::query(concat!(
        "UPDATE sessions SET data = jsonb_set(data, ARRAY[$3::text], $4::jsonb, true) WHERE ",
        live!()
    ))
    .bind(id_hash)
    .bind(IDLE_TIMEOUT_SECONDS as f64)
    .bind(key)
    .bind(value)
    .execute(executor)
    .await?;
    Ok(result.rows_affected() == 1)
}

/// Removes `key` from the session's data and returns what it held, in one statement, so a value can be used
/// only once even when two requests race. `None` when the session is not live or the key is absent.
pub async fn take_data(
    executor: impl PgExecutor<'_>,
    id_hash: &[u8],
    key: &str,
) -> Result<Option<serde_json::Value>, DbError> {
    let taken: Option<Option<Json<serde_json::Value>>> = sqlx::query_scalar(
        "WITH previous AS (
             SELECT id_hash, data -> $2::text AS taken FROM sessions
             WHERE id_hash = $1 AND expires_at > now() AND last_seen_at > now() - make_interval(secs => $3)
             FOR UPDATE)
         UPDATE sessions s SET data = s.data - $2::text
         FROM previous
         WHERE s.id_hash = previous.id_hash
         RETURNING previous.taken",
    )
    .bind(id_hash)
    .bind(key)
    .bind(IDLE_TIMEOUT_SECONDS as f64)
    .fetch_optional(executor)
    .await?;
    Ok(taken.flatten().map(|json| json.0))
}

pub async fn delete(executor: impl PgExecutor<'_>, id_hash: &[u8]) -> Result<(), DbError> {
    sqlx::query("DELETE FROM sessions WHERE id_hash = $1")
        .bind(id_hash)
        .execute(executor)
        .await?;
    Ok(())
}

/// Ends every session of a user (password change, deactivation, "log out everywhere"). Returns how many.
/// Also ends the anonymous session of a sign-in still waiting for its TOTP code: that session has no
/// `user_id` column, only `data->'totp'->>'user_id'`, so a plain `user_id` match would leave it alive.
pub async fn delete_all_for_user(
    executor: impl PgExecutor<'_>,
    user_id: i64,
) -> Result<u64, DbError> {
    let result = sqlx::query(
        "DELETE FROM sessions WHERE user_id = $1 OR data->'totp'->>'user_id' = $2::text",
    )
    .bind(user_id)
    .bind(user_id.to_string())
    .execute(executor)
    .await?;
    Ok(result.rows_affected())
}

/// Ends every session of the user except the one kept. Returns how many.
pub async fn delete_others_for_user(
    executor: impl PgExecutor<'_>,
    user_id: i64,
    keep_id_hash: &[u8],
) -> Result<u64, DbError> {
    let result = sqlx::query("DELETE FROM sessions WHERE user_id = $1 AND id_hash <> $2")
        .bind(user_id)
        .bind(keep_id_hash)
        .execute(executor)
        .await?;
    Ok(result.rows_affected())
}

/// How many other sessions of the user are still live.
pub async fn count_others_for_user(
    executor: impl PgExecutor<'_>,
    user_id: i64,
    keep_id_hash: &[u8],
) -> Result<i64, DbError> {
    Ok(sqlx::query_scalar(
        "SELECT count(*) FROM sessions WHERE user_id = $1 AND id_hash <> $2 AND expires_at > now()
         AND last_seen_at > now() - make_interval(secs => $3)",
    )
    .bind(user_id)
    .bind(keep_id_hash)
    .bind(IDLE_TIMEOUT_SECONDS as f64)
    .fetch_one(executor)
    .await?)
}

/// Removes sessions that can no longer be loaded. Returns how many. Meant for a periodic job.
pub async fn purge_expired(executor: impl PgExecutor<'_>) -> Result<u64, DbError> {
    let result = sqlx::query(
        "DELETE FROM sessions
         WHERE expires_at <= now() OR last_seen_at <= now() - make_interval(secs => $1)",
    )
    .bind(IDLE_TIMEOUT_SECONDS as f64)
    .execute(executor)
    .await?;
    Ok(result.rows_affected())
}
