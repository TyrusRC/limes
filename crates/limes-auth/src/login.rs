//! Local (username and password) login. Every way to fail looks the same to the caller: an unknown user, a wrong
//! password, an inactive account and an account without a local password all give [`LoginError::InvalidCredentials`]
//! after the same password-hashing work, so neither the response nor its timing says which one it was.

use crate::password::verify_password;
use crate::throttle::LoginThrottle;
use limes_db::users::{self, User};
use limes_db::{DbError, record_audit_event};
use sqlx::PgPool;
use std::net::IpAddr;

const LOGIN_SUCCESS_ACTION: &str = "login_success";
const LOGIN_FAILURE_ACTION: &str = "login_failure";
/// Attacker-controlled names are cut to this many characters before they reach the audit log.
const AUDITED_USERNAME_CHARS: usize = 100;
/// The `users` table refuses longer names, so there is nothing to look up.
const MAX_USERNAME_BYTES: usize = 150;

#[derive(Debug, thiserror::Error)]
pub enum LoginError {
    #[error("invalid username or password")]
    InvalidCredentials,
    #[error("too many failed login attempts")]
    Throttled,
    #[error("login could not be completed")]
    Internal,
}

impl From<DbError> for LoginError {
    fn from(_: DbError) -> Self {
        Self::Internal
    }
}

/// Checks the credentials and returns the user. The caller then starts a session with
/// [`crate::session::establish_login`].
pub async fn authenticate(
    pool: &PgPool,
    throttle: &LoginThrottle,
    ip: IpAddr,
    username: &str,
    password: &str,
) -> Result<User, LoginError> {
    throttle
        .check(ip, username)
        .map_err(|_| LoginError::Throttled)?;

    let user = find_user(pool, username).await?;
    let stored_hash = user.as_ref().and_then(|user| user.password_hash.clone());
    let password_matches = verify_off_the_async_threads(stored_hash, password).await?;

    match user {
        Some(user) if password_matches && user.is_active => {
            record_success(pool, throttle, &user).await?;
            Ok(user)
        }
        _ => {
            throttle.record_failure(ip, username);
            record_audit_event(
                pool,
                None,
                None,
                LOGIN_FAILURE_ACTION,
                &audited_username(username),
            )
            .await?;
            Err(LoginError::InvalidCredentials)
        }
    }
}

async fn find_user(pool: &PgPool, username: &str) -> Result<Option<User>, LoginError> {
    let can_exist = username.len() <= MAX_USERNAME_BYTES && !username.contains('\0');
    if !can_exist {
        return Ok(None);
    }
    Ok(users::find_by_username(pool, username).await?)
}

/// Argon2 takes tens of milliseconds of CPU, which must not block the async executor.
async fn verify_off_the_async_threads(
    stored_hash: Option<String>,
    password: &str,
) -> Result<bool, LoginError> {
    let password = password.to_owned();
    tokio::task::spawn_blocking(move || verify_password(stored_hash.as_deref(), &password))
        .await
        .map_err(|_| LoginError::Internal)
}

async fn record_success(
    pool: &PgPool,
    throttle: &LoginThrottle,
    user: &User,
) -> Result<(), LoginError> {
    let mut transaction = pool.begin().await.map_err(DbError::from)?;
    users::record_login(&mut *transaction, user.id).await?;
    record_audit_event(
        &mut *transaction,
        Some(user.id),
        None,
        LOGIN_SUCCESS_ACTION,
        &audited_username(&user.username),
    )
    .await?;
    transaction.commit().await.map_err(DbError::from)?;
    throttle.record_success(&user.username);
    Ok(())
}

/// The username as it may appear in the audit log: cut short, with control characters (NUL would be refused by
/// Postgres, newlines would forge log lines) replaced.
fn audited_username(username: &str) -> String {
    username
        .chars()
        .take(AUDITED_USERNAME_CHARS)
        .map(|character| {
            if character.is_control() {
                char::REPLACEMENT_CHARACTER
            } else {
                character
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn audited_names_are_truncated_and_cleaned() {
        assert_eq!(
            audited_username(&"a".repeat(500)).chars().count(),
            AUDITED_USERNAME_CHARS
        );
        assert_eq!(audited_username("a\0b\nc"), "a\u{fffd}b\u{fffd}c");
        assert_eq!(
            audited_username(&"é".repeat(150)).chars().count(),
            AUDITED_USERNAME_CHARS
        );
    }
}
