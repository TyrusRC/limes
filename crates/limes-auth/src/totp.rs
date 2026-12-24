//! Two-step sign-in for local accounts: a TOTP code from an authenticator app, or a single-use recovery code, after
//! the password. Single sign-on is not affected; there the identity provider decides.
//!
//! The secret is sealed with the instance key and bound to its user. A code works once, and wrong codes are limited
//! per user and address apart from the password limits, so knowing the password does not reset them. Several wrong
//! codes in a row also lock app codes for the user, in the database, whatever address they come from.

use std::net::IpAddr;
use std::time::{SystemTime, UNIX_EPOCH};

use limes_crypto::{
    RandomFailed, SecretBox, TOTP_DIGITS, hash_token, hash_token_bytes, matching_totp_step,
    new_token, new_totp_secret, totp_secret_text,
};
use limes_db::totp::{self, TotpState};
use limes_db::users::{self, User};
use limes_db::{DbError, record_audit_event, sessions};
use sqlx::{PgConnection, PgPool};

use crate::accounts::{self, SetPasswordError};
use crate::throttle::LoginThrottle;

pub const RECOVERY_CODE_COUNT: usize = 10;
/// 80 random bits as hex, so a plain hash of a code is enough.
const RECOVERY_CODE_CHARS: usize = 20;
const RECOVERY_CODE_GROUP: usize = 5;

const ENABLED_ACTION: &str = "totp_enabled";
const DISABLED_ACTION: &str = "totp_disabled";
const CODES_REPLACED_ACTION: &str = "totp_recovery_codes_replaced";
const RECOVERY_USED_ACTION: &str = "totp_recovery_code_used";
const FAILURE_ACTION: &str = "totp_failure";
const LOCKED_ACTION: &str = "totp_locked";

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum TotpError {
    #[error("the password is not correct")]
    WrongPassword,
    #[error("the code is not correct")]
    WrongCode,
    #[error("too many attempts")]
    Throttled,
    /// Too many wrong codes in a row: only a recovery code works for now.
    #[error("codes from the app are refused for now")]
    Locked,
    /// Turning on what is on, or using what is off.
    #[error("two-step sign-in is not in the state this needs")]
    WrongState,
    /// The server has no key to seal or open the secret with.
    #[error("the instance secret key is not available")]
    NoKey,
    #[error("the request could not be completed")]
    Internal,
}

impl From<DbError> for TotpError {
    fn from(_: DbError) -> Self {
        Self::Internal
    }
}

impl From<sqlx::Error> for TotpError {
    fn from(_: sqlx::Error) -> Self {
        Self::Internal
    }
}

impl From<RandomFailed> for TotpError {
    fn from(_: RandomFailed) -> Self {
        Self::Internal
    }
}

/// A new secret to put into an authenticator app, shown once. `Debug` hides it.
pub struct NewSecret {
    pub text: String,
    /// `otpauth://` address that opens an authenticator app on the same device.
    pub uri: String,
}

impl std::fmt::Debug for NewSecret {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("NewSecret(..)")
    }
}

fn seal_context(user_id: i64) -> String {
    format!("user:{user_id}:totp")
}

/// Cannot be a username, so these attempts are counted apart from the password's.
fn throttle_key(user_id: i64) -> String {
    format!("totp:{user_id}")
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs())
}

/// Makes a secret after checking the password. Nothing changes at sign-in until [`confirm`] has seen a code.
pub async fn start(
    pool: &PgPool,
    throttle: &LoginThrottle,
    secrets: Option<&SecretBox>,
    ip: IpAddr,
    user_id: i64,
    password: &str,
) -> Result<NewSecret, TotpError> {
    let user = accounts::check_own_password(pool, throttle, ip, user_id, password)
        .await
        .map_err(|error| match error {
            SetPasswordError::WrongPassword => TotpError::WrongPassword,
            SetPasswordError::Throttled => TotpError::Throttled,
            _ => TotpError::Internal,
        })?;
    let secrets = secrets.ok_or(TotpError::NoKey)?;
    let secret = new_totp_secret()?;
    let sealed = secrets
        .encrypt(&secret, &seal_context(user_id))
        .map_err(|_| TotpError::Internal)?;
    if !totp::put_unconfirmed(pool, user_id, &sealed).await? {
        return Err(TotpError::WrongState);
    }
    let text = totp_secret_text(&secret);
    // A username only has characters that are allowed in this part of a URI.
    let uri = format!(
        "otpauth://totp/Limes:{}?secret={text}&issuer=Limes",
        user.username
    );
    Ok(NewSecret { text, uri })
}

/// True when `code` is right for the stored secret and was not used before. It is used up.
async fn use_totp_code(
    connection: &mut PgConnection,
    secrets: Option<&SecretBox>,
    user_id: i64,
    code: &str,
    is_confirmed: bool,
) -> Result<bool, TotpError> {
    let Some(sealed) = totp::sealed_secret(&mut *connection, user_id, is_confirmed).await? else {
        return Err(TotpError::WrongState);
    };
    let secret = secrets
        .ok_or(TotpError::NoKey)?
        .decrypt(&sealed, &seal_context(user_id))
        .map_err(|_| TotpError::Internal)?;
    let Some(step) = matching_totp_step(&secret, code, unix_now()) else {
        return Ok(false);
    };
    let step = i64::try_from(step).map_err(|_| TotpError::Internal)?;
    Ok(totp::use_step(connection, user_id, step).await?)
}

/// Checks a code from the app or a recovery code, and uses it up. It has a transaction of its own, which also counts
/// and audits a wrong code: no second connection is needed while the first is held, and codes for one user are
/// checked one after another, so parallel guesses cannot slip past the lock.
///
/// The lock is for app codes only. A recovery code cannot be guessed, so it stays the owner's way in while someone
/// else who knows the password keeps the lock closed.
async fn check_code(
    pool: &PgPool,
    throttle: &LoginThrottle,
    secrets: Option<&SecretBox>,
    ip: IpAddr,
    user_id: i64,
    typed: &str,
) -> Result<(), TotpError> {
    let key = throttle_key(user_id);
    throttle.check(ip, &key).map_err(|_| TotpError::Throttled)?;
    let code: String = typed
        .chars()
        .filter(|character| !character.is_whitespace() && *character != '-')
        .collect::<String>()
        .to_ascii_lowercase();
    let is_recovery_code = code.len() == RECOVERY_CODE_CHARS;

    let mut transaction = pool.begin().await?;
    let is_locked = totp::lock_row(&mut *transaction, user_id)
        .await?
        .ok_or(TotpError::WrongState)?;
    if is_locked && !is_recovery_code {
        return Err(TotpError::Locked);
    }
    let is_right = if is_recovery_code {
        totp::take_recovery_code(&mut *transaction, user_id, &hash_token_bytes(&code)).await?
    } else {
        code.len() == TOTP_DIGITS
            && use_totp_code(&mut transaction, secrets, user_id, &code, true).await?
    };
    if is_right {
        totp::clear_failures(&mut *transaction, user_id).await?;
        if is_recovery_code {
            record_audit_event(
                &mut *transaction,
                Some(user_id),
                None,
                RECOVERY_USED_ACTION,
                "",
            )
            .await?;
        }
        transaction.commit().await?;
        throttle.record_success(ip, &key);
        return Ok(());
    }
    record_audit_event(&mut *transaction, Some(user_id), None, FAILURE_ACTION, "").await?;
    if !is_recovery_code && totp::record_failure(&mut *transaction, user_id).await? {
        record_audit_event(&mut *transaction, Some(user_id), None, LOCKED_ACTION, "").await?;
    }
    transaction.commit().await?;
    Err(TotpError::WrongCode)
}

fn new_recovery_code() -> Result<String, RandomFailed> {
    let mut code = new_token()?;
    code.truncate(RECOVERY_CODE_CHARS);
    Ok(code)
}

/// `0123456789abcdef0123` as `01234-56789-abcde-f0123`.
fn grouped(code: &str) -> String {
    let characters: Vec<char> = code.chars().collect();
    characters
        .chunks(RECOVERY_CODE_GROUP)
        .map(|group| group.iter().collect::<String>())
        .collect::<Vec<_>>()
        .join("-")
}

async fn replace_recovery_codes(
    connection: &mut PgConnection,
    user_id: i64,
) -> Result<Vec<String>, TotpError> {
    totp::delete_recovery_codes(&mut *connection, user_id).await?;
    let mut codes = Vec::with_capacity(RECOVERY_CODE_COUNT);
    for _ in 0..RECOVERY_CODE_COUNT {
        let code = new_recovery_code()?;
        totp::add_recovery_code(&mut *connection, user_id, &hash_token_bytes(&code)).await?;
        codes.push(grouped(&code));
    }
    Ok(codes)
}

/// Turns two-step sign-in on once the user has entered a code from their app. Ends their other sessions and returns
/// the recovery codes, to be shown once.
pub async fn confirm(
    pool: &PgPool,
    throttle: &LoginThrottle,
    secrets: Option<&SecretBox>,
    ip: IpAddr,
    user_id: i64,
    session_id_hash: &[u8],
    code: &str,
) -> Result<Vec<String>, TotpError> {
    let key = throttle_key(user_id);
    throttle.check(ip, &key).map_err(|_| TotpError::Throttled)?;
    let mut transaction = pool.begin().await?;
    let code: String = code.split_whitespace().collect();
    if !use_totp_code(&mut transaction, secrets, user_id, &code, false).await? {
        return Err(TotpError::WrongCode);
    }
    throttle.record_success(ip, &key);
    let codes = replace_recovery_codes(&mut transaction, user_id).await?;
    sessions::delete_others_for_user(&mut *transaction, user_id, session_id_hash).await?;
    record_audit_event(&mut *transaction, Some(user_id), None, ENABLED_ACTION, "").await?;
    transaction.commit().await?;
    Ok(codes)
}

/// Replaces the recovery codes, after a code.
pub async fn new_recovery_codes(
    pool: &PgPool,
    throttle: &LoginThrottle,
    secrets: Option<&SecretBox>,
    ip: IpAddr,
    user_id: i64,
    code: &str,
) -> Result<Vec<String>, TotpError> {
    check_code(pool, throttle, secrets, ip, user_id, code).await?;
    let mut transaction = pool.begin().await?;
    let codes = replace_recovery_codes(&mut transaction, user_id).await?;
    record_audit_event(
        &mut *transaction,
        Some(user_id),
        None,
        CODES_REPLACED_ACTION,
        "",
    )
    .await?;
    transaction.commit().await?;
    Ok(codes)
}

/// Turns two-step sign-in off, after a code: a stolen session and the password are not enough.
pub async fn disable(
    pool: &PgPool,
    throttle: &LoginThrottle,
    secrets: Option<&SecretBox>,
    ip: IpAddr,
    user_id: i64,
    code: &str,
) -> Result<(), TotpError> {
    check_code(pool, throttle, secrets, ip, user_id, code).await?;
    let mut transaction = pool.begin().await?;
    totp::delete(&mut *transaction, user_id).await?;
    record_audit_event(&mut *transaction, Some(user_id), None, DISABLED_ACTION, "").await?;
    transaction.commit().await?;
    Ok(())
}

/// A sign-in whose password was right and that still needs a code. Kept server-side in an anonymous session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingSignIn {
    pub user_id: i64,
    /// Changes with the password, so a reset between the two steps voids the first one.
    pub password_mark: String,
}

fn password_mark(user: &User) -> String {
    hash_token(user.password_hash.as_deref().unwrap_or_default())
}

/// What [`finish_sign_in`] needs, when the user has two-step sign-in on; `None` when the password was enough.
pub async fn pending_sign_in(
    pool: &PgPool,
    user_id: i64,
) -> Result<Option<PendingSignIn>, DbError> {
    if !matches!(totp::state(pool, user_id).await?, TotpState::On { .. }) {
        return Ok(None);
    }
    // Read again: the sign-in may just have replaced an old hash.
    let user = users::find_by_id(pool, user_id).await?;
    Ok(user.map(|user| PendingSignIn {
        user_id,
        password_mark: password_mark(&user),
    }))
}

/// Checks the second step and records the sign-in. `WrongState` means the first step no longer counts.
pub async fn finish_sign_in(
    pool: &PgPool,
    throttle: &LoginThrottle,
    secrets: Option<&SecretBox>,
    ip: IpAddr,
    pending: &PendingSignIn,
    code: &str,
) -> Result<User, TotpError> {
    let user = users::find_by_id(pool, pending.user_id)
        .await?
        .filter(|user| user.is_active && password_mark(user) == pending.password_mark)
        .ok_or(TotpError::WrongState)?;
    check_code(pool, throttle, secrets, ip, user.id, code).await?;
    let mut transaction = pool.begin().await?;
    crate::login::record_sign_in(&mut transaction, &user).await?;
    transaction.commit().await?;
    Ok(user)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recovery_codes_are_grouped_and_unique() {
        assert_eq!(grouped("0123456789abcdef0123"), "01234-56789-abcde-f0123");
        let (first, second) = (new_recovery_code().unwrap(), new_recovery_code().unwrap());
        assert_eq!(first.len(), RECOVERY_CODE_CHARS);
        assert_ne!(first, second);
    }

    #[test]
    fn the_throttle_key_is_never_a_username() {
        assert!(!crate::login::is_valid_username(&throttle_key(7)));
    }
}
