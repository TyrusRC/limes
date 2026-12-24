//! Local (username and password) login. Every way to fail looks the same to the caller: an unknown user, a wrong
//! password, an inactive account and an account without a local password all give [`LoginError::InvalidCredentials`]
//! after the same password-hashing work, so neither the response nor its timing says which one it was.

use crate::groups;
use crate::password::{hash_password, needs_rehash, verify_password};
use crate::throttle::LoginThrottle;
use limes_db::totp::{self, TotpState};
use limes_db::users::{self, User};
use limes_db::{DbError, record_audit_event};
use sqlx::{PgConnection, PgPool};
use std::net::IpAddr;
use tokio::sync::OwnedSemaphorePermit;

const LOGIN_SUCCESS_ACTION: &str = "login_success";
/// The password was right and a code is still needed, so this is not a sign-in yet.
const PASSWORD_ACCEPTED_ACTION: &str = "login_password_accepted";
const LOGIN_FAILURE_ACTION: &str = "login_failure";
/// Attacker-controlled names are cut to this many characters before they reach the audit log.
const AUDITED_USERNAME_CHARS: usize = 100;
const MAX_USERNAME_CHARS: usize = 100;
/// Stands in for an invalid username in the throttle: it is not a valid name, so it cannot collide with a real
/// account, yet such attempts are still counted per address.
const INVALID_USERNAME_THROTTLE_KEY: &str = "";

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

/// What the blocking password step found out.
pub(crate) struct PasswordCheck {
    pub(crate) matches: bool,
    /// A hash with the current parameters, when the stored one is outdated and the password matched.
    upgraded_hash: Option<String>,
}

/// Checks the credentials and returns the user. The caller then asks for a code when
/// [`crate::totp::pending_sign_in`] says so, and otherwise starts a session with
/// [`crate::session::establish_login`].
pub async fn authenticate(
    pool: &PgPool,
    throttle: &LoginThrottle,
    ip: IpAddr,
    username: &str,
    password: &str,
) -> Result<User, LoginError> {
    let is_valid_username = is_valid_username(username);
    let throttle_name = if is_valid_username {
        username
    } else {
        INVALID_USERNAME_THROTTLE_KEY
    };
    throttle
        .check(ip, throttle_name)
        .map_err(|_| LoginError::Throttled)?;
    let hashing_permit = throttle
        .try_acquire_hashing()
        .map_err(|_| LoginError::Throttled)?;

    // An invalid name is never looked up, but still goes through the same password work below.
    let user = if is_valid_username {
        users::find_by_username(pool, username).await?
    } else {
        None
    };
    let stored_hash = user.as_ref().and_then(|user| user.password_hash.clone());
    let check = check_password_off_the_async_threads(stored_hash, password, hashing_permit).await?;

    match user {
        Some(user) if check.matches && user.is_active => {
            record_success(pool, throttle, ip, &user, check.upgraded_hash.as_deref()).await?;
            Ok(user)
        }
        _ => {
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

/// Names the `users` table could hold: ASCII letters, digits and `_ . @ + -`, at most 100 characters.
pub fn is_valid_username(username: &str) -> bool {
    (1..=MAX_USERNAME_CHARS).contains(&username.len())
        && username
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"_.@+-".contains(&byte))
}

/// Argon2 takes tens of milliseconds of CPU and 19 MiB, so it runs on the blocking pool, and the permit moves
/// into the task so the concurrency limit covers the work itself even if the request is cancelled.
pub(crate) async fn check_password_off_the_async_threads(
    stored_hash: Option<String>,
    password: &str,
    hashing_permit: OwnedSemaphorePermit,
) -> Result<PasswordCheck, LoginError> {
    let password = password.to_owned();
    tokio::task::spawn_blocking(move || {
        let _permit = hashing_permit;
        let matches = verify_password(stored_hash.as_deref(), &password);
        let upgraded_hash = match stored_hash.as_deref() {
            Some(hash) if matches && needs_rehash(hash) => {
                Some(hash_password(&password).map_err(|_| LoginError::Internal)?)
            }
            _ => None,
        };
        Ok(PasswordCheck {
            matches,
            upgraded_hash,
        })
    })
    .await
    .map_err(|_| LoginError::Internal)?
}

/// Records a completed sign-in with a password, which ends rights that came from single sign-on groups.
pub(crate) async fn record_sign_in(
    connection: &mut PgConnection,
    user: &User,
) -> Result<(), DbError> {
    groups::withdraw_all(&mut *connection, user).await?;
    users::record_login(&mut *connection, user.id).await?;
    record_audit_event(
        connection,
        Some(user.id),
        None,
        LOGIN_SUCCESS_ACTION,
        &audited_username(&user.username),
    )
    .await
}

async fn record_success(
    pool: &PgPool,
    throttle: &LoginThrottle,
    ip: IpAddr,
    user: &User,
    upgraded_hash: Option<&str>,
) -> Result<(), LoginError> {
    let mut transaction = pool.begin().await.map_err(DbError::from)?;
    if let Some(hash) = upgraded_hash {
        users::set_password_hash(&mut *transaction, user.id, hash).await?;
    }
    if matches!(
        totp::state(&mut *transaction, user.id).await?,
        TotpState::On { .. }
    ) {
        record_audit_event(
            &mut *transaction,
            Some(user.id),
            None,
            PASSWORD_ACCEPTED_ACTION,
            &audited_username(&user.username),
        )
        .await?;
    } else {
        record_sign_in(&mut transaction, user).await?;
    }
    transaction.commit().await.map_err(DbError::from)?;
    throttle.record_success(ip, &user.username);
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

    #[test]
    fn only_account_shaped_names_are_valid() {
        let longest = "a".repeat(MAX_USERNAME_CHARS);
        for valid in ["alice", "A.b_c-d+e@f", longest.as_str()] {
            assert!(is_valid_username(valid), "{valid}");
        }
        let too_long = "a".repeat(MAX_USERNAME_CHARS + 1);
        for invalid in [
            "",
            "a b",
            "é",
            "a\0",
            "a\n",
            "a/b",
            "a'b",
            too_long.as_str(),
        ] {
            assert!(!is_valid_username(invalid), "{invalid:?}");
        }
    }
}
