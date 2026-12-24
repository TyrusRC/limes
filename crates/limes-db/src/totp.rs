//! Two-step sign-in: the sealed TOTP secret of a user and the hashes of their recovery codes.

use crate::DbError;
use sqlx::PgExecutor;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TotpState {
    Off,
    /// A secret was made but no code entered yet; sign-in does not ask for one.
    Unconfirmed,
    On {
        recovery_codes_left: i64,
    },
}

pub async fn state(executor: impl PgExecutor<'_>, user_id: i64) -> Result<TotpState, DbError> {
    let row: Option<(bool, i64)> = sqlx::query_as(
        "SELECT confirmed_at IS NOT NULL,
                (SELECT count(*) FROM totp_recovery_codes c WHERE c.user_id = t.user_id)
         FROM user_totp t WHERE user_id = $1",
    )
    .bind(user_id)
    .fetch_optional(executor)
    .await?;
    Ok(match row {
        None => TotpState::Off,
        Some((false, _)) => TotpState::Unconfirmed,
        Some((true, recovery_codes_left)) => TotpState::On {
            recovery_codes_left,
        },
    })
}

/// Stores a new unconfirmed secret, replacing another unconfirmed one. False when two-step sign-in is already on.
pub async fn put_unconfirmed(
    executor: impl PgExecutor<'_>,
    user_id: i64,
    sealed_secret: &str,
) -> Result<bool, DbError> {
    let result = sqlx::query(
        "INSERT INTO user_totp (user_id, secret) VALUES ($1, $2)
         ON CONFLICT (user_id) DO UPDATE SET secret = EXCLUDED.secret, created_at = now()
         WHERE user_totp.confirmed_at IS NULL",
    )
    .bind(user_id)
    .bind(sealed_secret)
    .execute(executor)
    .await?;
    Ok(result.rows_affected() == 1)
}

/// The sealed secret, of a confirmed or an unconfirmed row as asked.
pub async fn sealed_secret(
    executor: impl PgExecutor<'_>,
    user_id: i64,
    is_confirmed: bool,
) -> Result<Option<String>, DbError> {
    Ok(sqlx::query_scalar(
        "SELECT secret FROM user_totp WHERE user_id = $1 AND (confirmed_at IS NOT NULL) = $2",
    )
    .bind(user_id)
    .bind(is_confirmed)
    .fetch_optional(executor)
    .await?)
}

/// Records that the code of `step` was used, and confirms the secret. False when that code or a newer one was used
/// before, also when two requests race with the same code.
pub async fn use_step(
    executor: impl PgExecutor<'_>,
    user_id: i64,
    step: i64,
) -> Result<bool, DbError> {
    let result = sqlx::query(
        "UPDATE user_totp SET last_step = $2, confirmed_at = COALESCE(confirmed_at, now())
         WHERE user_id = $1 AND last_step < $2",
    )
    .bind(user_id)
    .bind(step)
    .execute(executor)
    .await?;
    Ok(result.rows_affected() == 1)
}

/// Locks the confirmed row for the rest of the transaction, so codes for one user are checked one after another, and
/// says whether app codes are refused now. `None` when two-step sign-in is off.
pub async fn lock_row(
    executor: impl PgExecutor<'_>,
    user_id: i64,
) -> Result<Option<bool>, DbError> {
    Ok(sqlx::query_scalar(
        "SELECT COALESCE(locked_until > now(), false) FROM user_totp
         WHERE user_id = $1 AND confirmed_at IS NOT NULL FOR UPDATE",
    )
    .bind(user_id)
    .fetch_optional(executor)
    .await?)
}

/// Wrong codes in a row before app codes are refused for a while.
pub const FAILURES_BEFORE_LOCK: i32 = 10;
const FIRST_LOCK_MINUTES: i32 = 15;
const LONGEST_LOCK_MINUTES: i32 = 24 * 60;

/// Counts a wrong code. From the [`FAILURES_BEFORE_LOCK`]th in a row on, app codes are refused for a time that doubles
/// with each further one, up to a day. Returns whether they are refused now.
pub async fn record_failure(executor: impl PgExecutor<'_>, user_id: i64) -> Result<bool, DbError> {
    Ok(sqlx::query_scalar(
        "UPDATE user_totp SET failed_count = failed_count + 1,
                locked_until = CASE WHEN failed_count + 1 >= $2
                    THEN now() + make_interval(mins => LEAST($3 * (1 << LEAST(failed_count + 1 - $2, 10)), $4))
                    ELSE NULL END
         WHERE user_id = $1
         RETURNING locked_until IS NOT NULL",
    )
    .bind(user_id)
    .bind(FAILURES_BEFORE_LOCK)
    .bind(FIRST_LOCK_MINUTES)
    .bind(LONGEST_LOCK_MINUTES)
    .fetch_one(executor)
    .await?)
}

pub async fn clear_failures(executor: impl PgExecutor<'_>, user_id: i64) -> Result<(), DbError> {
    sqlx::query("UPDATE user_totp SET failed_count = 0, locked_until = NULL WHERE user_id = $1")
        .bind(user_id)
        .execute(executor)
        .await?;
    Ok(())
}

pub async fn delete_recovery_codes(
    executor: impl PgExecutor<'_>,
    user_id: i64,
) -> Result<(), DbError> {
    sqlx::query("DELETE FROM totp_recovery_codes WHERE user_id = $1")
        .bind(user_id)
        .execute(executor)
        .await?;
    Ok(())
}

pub async fn add_recovery_code(
    executor: impl PgExecutor<'_>,
    user_id: i64,
    sha256: &[u8],
) -> Result<(), DbError> {
    sqlx::query("INSERT INTO totp_recovery_codes (user_id, sha256) VALUES ($1, $2)")
        .bind(user_id)
        .bind(sha256)
        .execute(executor)
        .await?;
    Ok(())
}

/// Uses a recovery code up; false when the user has no such code (any more).
pub async fn take_recovery_code(
    executor: impl PgExecutor<'_>,
    user_id: i64,
    sha256: &[u8],
) -> Result<bool, DbError> {
    let result = sqlx::query("DELETE FROM totp_recovery_codes WHERE user_id = $1 AND sha256 = $2")
        .bind(user_id)
        .bind(sha256)
        .execute(executor)
        .await?;
    Ok(result.rows_affected() == 1)
}

/// Turns two-step sign-in off and drops the recovery codes; false when it was not set up.
pub async fn delete(executor: impl PgExecutor<'_>, user_id: i64) -> Result<bool, DbError> {
    let result = sqlx::query("DELETE FROM user_totp WHERE user_id = $1")
        .bind(user_id)
        .execute(executor)
        .await?;
    Ok(result.rows_affected() == 1)
}
