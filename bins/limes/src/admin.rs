//! `limes admin ...`: account management from the command line, for bootstrapping and recovery.
//!
//! The password never travels through argv or the environment: it is read from a terminal prompt (no echo) or,
//! when stdin is not a terminal, from one line of stdin.

use std::io::{BufRead, IsTerminal};

use limes_auth::login::is_valid_username;
use limes_auth::password::{MIN_PASSWORD_CHARS, PasswordError, hash_new_password};
use limes_db::{DbError, account_links, api_tokens, record_audit_event, sessions, totp, users};
use sqlx::PgPool;

const USER_CREATED_ACTION: &str = "user_created";
const TOTP_RESET_ACTION: &str = "totp_reset";
const PASSWORD_RESET_ACTION: &str = "password_reset";

#[derive(Debug, thiserror::Error)]
pub enum AdminError {
    #[error("the username must be 1 to 100 characters: letters, digits and _ . @ + -")]
    InvalidUsername,
    #[error("a user with this name already exists")]
    UserExists,
    #[error("no user with this name exists")]
    UnknownUser,
    #[error("{0}")]
    Password(#[from] PasswordError),
    #[error("the two passwords do not match")]
    PasswordMismatch,
    #[error("could not read the password: {0}")]
    PasswordInput(std::io::Error),
    #[error("the password is empty or stdin was closed")]
    NoPassword,
    #[error("database error")]
    Database(DbError),
}

impl From<DbError> for AdminError {
    fn from(error: DbError) -> Self {
        match error {
            DbError::Conflict => Self::UserExists,
            DbError::Invalid => Self::InvalidUsername,
            other => Self::Database(other),
        }
    }
}

/// Reads the password from the terminal (asked twice, nothing echoed) or from one line of stdin.
pub fn read_password() -> Result<String, AdminError> {
    let stdin = std::io::stdin();
    if stdin.is_terminal() {
        let prompt = format!("Password (at least {MIN_PASSWORD_CHARS} characters): ");
        let first = rpassword::prompt_password(prompt).map_err(AdminError::PasswordInput)?;
        let second =
            rpassword::prompt_password("Repeat password: ").map_err(AdminError::PasswordInput)?;
        if first != second {
            return Err(AdminError::PasswordMismatch);
        }
        return Ok(first);
    }
    read_password_line(stdin.lock())
}

fn read_password_line(mut input: impl BufRead) -> Result<String, AdminError> {
    let mut line = String::new();
    input
        .read_line(&mut line)
        .map_err(AdminError::PasswordInput)?;
    let password = line.trim_end_matches(['\r', '\n']);
    if password.is_empty() {
        return Err(AdminError::NoPassword);
    }
    Ok(password.to_owned())
}

pub async fn create_user(
    pool: &PgPool,
    username: &str,
    password: &str,
    is_global_admin: bool,
) -> Result<(), AdminError> {
    if !is_valid_username(username) {
        return Err(AdminError::InvalidUsername);
    }
    let password_hash = hash_new_password(password)?;
    let new_user = users::NewUser {
        username,
        email: None,
        password_hash: Some(&password_hash),
        is_global_admin,
    };
    let mut transaction = pool.begin().await.map_err(DbError::from)?;
    let user = users::create(&mut *transaction, &new_user).await?;
    record_audit_event(
        &mut *transaction,
        None,
        None,
        USER_CREATED_ACTION,
        &user.username,
    )
    .await?;
    transaction.commit().await.map_err(DbError::from)?;
    Ok(())
}

/// Sets a new password, ends the user's sessions and revokes their API tokens, so nothing stolen survives the reset.
pub async fn reset_password(
    pool: &PgPool,
    username: &str,
    password: &str,
) -> Result<(), AdminError> {
    if !is_valid_username(username) {
        return Err(AdminError::UnknownUser);
    }
    let password_hash = hash_new_password(password)?;
    let mut transaction = pool.begin().await.map_err(DbError::from)?;
    let user = users::find_by_username(&mut *transaction, username)
        .await?
        .ok_or(AdminError::UnknownUser)?;
    users::set_password_hash(&mut *transaction, user.id, &password_hash).await?;
    sessions::delete_all_for_user(&mut *transaction, user.id).await?;
    api_tokens::revoke_all_for_user(&mut *transaction, user.id).await?;
    account_links::delete_for_user(&mut *transaction, user.id).await?;
    record_audit_event(
        &mut *transaction,
        None,
        None,
        PASSWORD_RESET_ACTION,
        &user.username,
    )
    .await?;
    transaction.commit().await.map_err(DbError::from)?;
    Ok(())
}

/// Turns two-step sign-in off and ends the user's sessions. The way back in when the only admin lost their device.
pub async fn reset_totp(pool: &PgPool, username: &str) -> Result<(), AdminError> {
    let mut transaction = pool.begin().await.map_err(DbError::from)?;
    let user = users::find_by_username(&mut *transaction, username)
        .await?
        .ok_or(AdminError::UnknownUser)?;
    totp::delete(&mut *transaction, user.id).await?;
    sessions::delete_all_for_user(&mut *transaction, user.id).await?;
    record_audit_event(
        &mut *transaction,
        None,
        None,
        TOTP_RESET_ACTION,
        &user.username,
    )
    .await?;
    transaction.commit().await.map_err(DbError::from)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use limes_auth::password::verify_password;

    const PASSWORD: &str = "a long enough passphrase";

    #[test]
    fn stdin_input_drops_only_the_line_ending() {
        assert_eq!(
            read_password_line(&b"secret pass phrase \r\n"[..]).unwrap(),
            "secret pass phrase "
        );
        assert!(matches!(
            read_password_line(&b"\n"[..]),
            Err(AdminError::NoPassword)
        ));
        assert!(matches!(
            read_password_line(&b""[..]),
            Err(AdminError::NoPassword)
        ));
    }

    #[sqlx::test(migrator = "limes_db::MIGRATOR")]
    async fn create_user_stores_an_argon2_hash_and_an_audit_event(pool: PgPool) {
        create_user(&pool, "Alice", PASSWORD, true).await.unwrap();
        let user = users::find_by_username(&pool, "alice")
            .await
            .unwrap()
            .unwrap();
        assert!(user.is_global_admin && user.is_active);
        let hash = user.password_hash.unwrap();
        assert!(hash.starts_with("$argon2id$"));
        assert!(verify_password(Some(&hash), PASSWORD));
        let events: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM audit_events WHERE action = 'user_created' AND target = 'Alice'",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(events, 1);
    }

    #[sqlx::test(migrator = "limes_db::MIGRATOR")]
    async fn create_user_refuses_bad_input_and_duplicates(pool: PgPool) {
        assert!(matches!(
            create_user(&pool, "a b", PASSWORD, false).await,
            Err(AdminError::InvalidUsername)
        ));
        assert!(matches!(
            create_user(&pool, "bob", "short", false).await,
            Err(AdminError::Password(PasswordError::TooShort))
        ));
        create_user(&pool, "bob", PASSWORD, false).await.unwrap();
        assert!(matches!(
            create_user(&pool, "BOB", PASSWORD, false).await,
            Err(AdminError::UserExists)
        ));
        let user = users::find_by_username(&pool, "bob")
            .await
            .unwrap()
            .unwrap();
        assert!(!user.is_global_admin);
    }

    #[sqlx::test(migrator = "limes_db::MIGRATOR")]
    async fn reset_password_replaces_the_hash_and_ends_sessions(pool: PgPool) {
        create_user(&pool, "carol", PASSWORD, false).await.unwrap();
        let user = users::find_by_username(&pool, "carol")
            .await
            .unwrap()
            .unwrap();
        sessions::create(&pool, &[7u8; 32], Some(user.id), "token")
            .await
            .unwrap();
        api_tokens::create(&pool, user.id, "ci", "abcdefgh", &[1u8; 32], "read", 30)
            .await
            .unwrap();

        reset_password(&pool, "carol", "another long passphrase")
            .await
            .unwrap();

        let user = users::find_by_username(&pool, "carol")
            .await
            .unwrap()
            .unwrap();
        let hash = user.password_hash.unwrap();
        assert!(verify_password(Some(&hash), "another long passphrase"));
        assert!(!verify_password(Some(&hash), PASSWORD));
        assert!(sessions::load(&pool, &[7u8; 32]).await.unwrap().is_none());
        assert_eq!(api_tokens::count_usable(&pool, user.id).await.unwrap(), 0);
        assert!(matches!(
            reset_password(&pool, "nobody", PASSWORD).await,
            Err(AdminError::UnknownUser)
        ));
        assert!(matches!(
            reset_password(&pool, "carol", "short").await,
            Err(AdminError::Password(PasswordError::TooShort))
        ));
    }

    #[sqlx::test(migrator = "limes_db::MIGRATOR")]
    async fn reset_totp_turns_it_off_and_ends_sessions(pool: PgPool) {
        create_user(&pool, "dora", PASSWORD, true).await.unwrap();
        let user = users::find_by_username(&pool, "dora")
            .await
            .unwrap()
            .unwrap();
        totp::put_unconfirmed(&pool, user.id, "sealed")
            .await
            .unwrap();
        assert!(totp::use_step(&pool, user.id, 1).await.unwrap());
        sessions::create(&pool, &[7u8; 32], Some(user.id), "token")
            .await
            .unwrap();

        reset_totp(&pool, "dora").await.unwrap();
        assert_eq!(
            totp::state(&pool, user.id).await.unwrap(),
            totp::TotpState::Off
        );
        assert!(sessions::load(&pool, &[7u8; 32]).await.unwrap().is_none());
        assert!(matches!(
            reset_totp(&pool, "nobody").await,
            Err(AdminError::UnknownUser)
        ));
    }
}
