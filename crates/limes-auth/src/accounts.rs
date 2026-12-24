//! Account administration by a global admin, and the one-time links with which people choose their own password.
//!
//! An admin never picks or sees a password. Creating an account, or resetting one, gives a link code that is shown
//! once, stored as a hash, works once and expires. Every change is audited in the transaction that makes it.

use limes_crypto::{RandomFailed, hash_token_bytes, new_token};
use limes_db::users::{self, Account, NewUser, User};
use limes_db::{
    DbError, account_links, api_tokens, record_audit_event, record_audit_event_with_detail,
    sessions, totp,
};
use serde_json::json;
use sqlx::{PgConnection, PgPool};
use std::net::IpAddr;

use crate::login::{check_password_off_the_async_threads, is_valid_username};
use crate::password::{PasswordError, hash_new_password};
use crate::sso::email_parts;
use crate::throttle::LoginThrottle;

/// How long an invitation and a password reset link work.
pub const INVITE_LIFETIME_HOURS: i32 = 72;
pub const RESET_LIFETIME_HOURS: i32 = 24;

const USER_CREATED_ACTION: &str = "user_created";
const USER_DISABLED_ACTION: &str = "user_disabled";
const USER_ENABLED_ACTION: &str = "user_enabled";
const ROLE_CHANGED_ACTION: &str = "user_global_role_changed";
const LINK_CREATED_ACTION: &str = "password_link_created";
const LINK_USED_ACTION: &str = "password_link_used";
const TOTP_RESET_ACTION: &str = "totp_reset";
const PASSWORD_CHANGED_ACTION: &str = "password_changed";
const PASSWORD_CHECK_FAILED_ACTION: &str = "own_password_check_failure";
const SESSIONS_ENDED_ACTION: &str = "other_sessions_ended";
const USER_SESSIONS_ENDED_ACTION: &str = "user_sessions_ended";

/// What an account may do across the whole instance.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GlobalRole {
    /// Nothing beyond the projects the user is a member of.
    User,
    /// As `User`, and the user's API and MCP tokens can never write.
    Auditor,
    /// Stored by earlier versions; gives nothing beyond `User`. Shown and kept, but not offered for other accounts.
    Pentester,
    GlobalAdmin,
}

impl GlobalRole {
    /// The roles an admin can choose.
    pub const OFFERED: [Self; 3] = [Self::User, Self::Auditor, Self::GlobalAdmin];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::User => "user",
            Self::Auditor => "auditor",
            Self::Pentester => "pentester",
            Self::GlobalAdmin => "global_admin",
        }
    }

    pub fn parse(text: &str) -> Option<Self> {
        Self::OFFERED
            .into_iter()
            .chain([Self::Pentester])
            .find(|role| role.as_str() == text)
    }

    fn stored_role(self) -> Option<&'static str> {
        match self {
            Self::Auditor | Self::Pentester => Some(self.as_str()),
            Self::User | Self::GlobalAdmin => None,
        }
    }
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum AccountError {
    #[error("the username is not valid")]
    InvalidUsername,
    #[error("the email address is not valid")]
    InvalidEmail,
    #[error("the username or email address is in use")]
    Taken,
    #[error("there is no such account")]
    NotFound,
    #[error("an admin cannot do this to their own account")]
    OwnAccount,
    #[error("the last global admin cannot be disabled or demoted")]
    LastGlobalAdmin,
    #[error("the account is disabled")]
    Disabled,
    #[error("the account signs in only through the identity provider")]
    SsoOnly,
    #[error("the change could not be made")]
    Internal,
}

impl From<DbError> for AccountError {
    fn from(error: DbError) -> Self {
        match error {
            DbError::Conflict => Self::Taken,
            DbError::LastGlobalAdmin => Self::LastGlobalAdmin,
            _ => Self::Internal,
        }
    }
}

impl From<sqlx::Error> for AccountError {
    fn from(error: sqlx::Error) -> Self {
        DbError::from(error).into()
    }
}

impl From<RandomFailed> for AccountError {
    fn from(_: RandomFailed) -> Self {
        Self::Internal
    }
}

/// A new one-time link: `code` is shown once. `Debug` hides it.
pub struct IssuedLink {
    pub username: String,
    pub code: String,
    pub lifetime_hours: i32,
}

impl std::fmt::Debug for IssuedLink {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("IssuedLink")
            .field("username", &self.username)
            .finish_non_exhaustive()
    }
}

async fn store_link(
    connection: &mut PgConnection,
    actor_id: i64,
    user_id: i64,
    username: String,
    lifetime_hours: i32,
) -> Result<IssuedLink, AccountError> {
    let code = new_token()?;
    account_links::replace(
        &mut *connection,
        user_id,
        &hash_token_bytes(&code),
        lifetime_hours,
    )
    .await?;
    record_audit_event(
        &mut *connection,
        Some(actor_id),
        None,
        LINK_CREATED_ACTION,
        &username,
    )
    .await?;
    Ok(IssuedLink {
        username,
        code,
        lifetime_hours,
    })
}

/// Creates a local account without a password and the link with which its owner sets one.
pub async fn create(
    pool: &PgPool,
    actor_id: i64,
    username: &str,
    email: Option<&str>,
    role: GlobalRole,
) -> Result<IssuedLink, AccountError> {
    if !is_valid_username(username) {
        return Err(AccountError::InvalidUsername);
    }
    if email.is_some_and(|email| email_parts(email).is_none()) {
        return Err(AccountError::InvalidEmail);
    }
    let mut transaction = pool.begin().await?;
    let user = users::create(
        &mut *transaction,
        &NewUser {
            username,
            email,
            password_hash: None,
            is_global_admin: false,
        },
    )
    .await?;
    record_audit_event(
        &mut *transaction,
        Some(actor_id),
        None,
        USER_CREATED_ACTION,
        &user.username,
    )
    .await?;
    if role != GlobalRole::User {
        apply_role(
            &mut transaction,
            actor_id,
            user.id,
            &user.username,
            None,
            role,
        )
        .await?;
    }
    let link = store_link(
        &mut transaction,
        actor_id,
        user.id,
        user.username,
        INVITE_LIFETIME_HOURS,
    )
    .await?;
    transaction.commit().await?;
    Ok(link)
}

/// The account an admin wants to change, which must not be their own.
async fn other_account(
    connection: &mut PgConnection,
    actor_id: i64,
    user_id: i64,
) -> Result<Account, AccountError> {
    if actor_id == user_id {
        return Err(AccountError::OwnAccount);
    }
    users::find_account(connection, user_id)
        .await?
        .ok_or(AccountError::NotFound)
}

/// Makes a new link for a local account; an earlier one stops working. The current password keeps working until
/// the link is used.
pub async fn issue_link(
    pool: &PgPool,
    actor_id: i64,
    user_id: i64,
) -> Result<IssuedLink, AccountError> {
    let mut transaction = pool.begin().await?;
    let account = other_account(&mut transaction, actor_id, user_id).await?;
    if !account.is_active {
        return Err(AccountError::Disabled);
    }
    if account.has_sso && !account.has_password {
        return Err(AccountError::SsoOnly);
    }
    let lifetime = if account.has_password {
        RESET_LIFETIME_HOURS
    } else {
        INVITE_LIFETIME_HOURS
    };
    let link = store_link(
        &mut transaction,
        actor_id,
        user_id,
        account.username,
        lifetime,
    )
    .await?;
    transaction.commit().await?;
    Ok(link)
}

/// Ends the user's sessions, revokes their API tokens and voids their unused link.
async fn end_access(connection: &mut PgConnection, user_id: i64) -> Result<(), DbError> {
    sessions::delete_all_for_user(&mut *connection, user_id).await?;
    api_tokens::revoke_all_for_user(&mut *connection, user_id).await?;
    account_links::delete_for_user(connection, user_id).await
}

/// Disables the account: its sessions end, its API tokens are revoked for good and its unused link stops working.
/// Disabling a disabled account changes nothing.
pub async fn disable(pool: &PgPool, actor_id: i64, user_id: i64) -> Result<(), AccountError> {
    let mut transaction = pool.begin().await?;
    let account = other_account(&mut transaction, actor_id, user_id).await?;
    if !users::set_active(&mut *transaction, user_id, false).await? {
        return Ok(());
    }
    end_access(&mut transaction, user_id).await?;
    record_audit_event(
        &mut *transaction,
        Some(actor_id),
        None,
        USER_DISABLED_ACTION,
        &account.username,
    )
    .await?;
    transaction.commit().await?;
    Ok(())
}

/// Lets a disabled account sign in again. Its old sessions, API tokens and link stay gone,
/// also when it was disabled in some other way than [`disable`].
pub async fn enable(pool: &PgPool, actor_id: i64, user_id: i64) -> Result<(), AccountError> {
    let mut transaction = pool.begin().await?;
    let account = other_account(&mut transaction, actor_id, user_id).await?;
    if !users::set_active(&mut *transaction, user_id, true).await? {
        return Ok(());
    }
    end_access(&mut transaction, user_id).await?;
    record_audit_event(
        &mut *transaction,
        Some(actor_id),
        None,
        USER_ENABLED_ACTION,
        &account.username,
    )
    .await?;
    transaction.commit().await?;
    Ok(())
}

/// Turns two-step sign-in off for a user who lost their device and recovery codes, and ends their sessions.
pub async fn reset_totp(pool: &PgPool, actor_id: i64, user_id: i64) -> Result<(), AccountError> {
    let mut transaction = pool.begin().await?;
    let account = other_account(&mut transaction, actor_id, user_id).await?;
    if !totp::delete(&mut *transaction, user_id).await? {
        return Ok(());
    }
    sessions::delete_all_for_user(&mut *transaction, user_id).await?;
    record_audit_event(
        &mut *transaction,
        Some(actor_id),
        None,
        TOTP_RESET_ACTION,
        &account.username,
    )
    .await?;
    transaction.commit().await?;
    Ok(())
}

/// Ends every session of another account. Its password, API tokens and unused link are not touched.
pub async fn end_sessions(pool: &PgPool, actor_id: i64, user_id: i64) -> Result<(), AccountError> {
    let mut transaction = pool.begin().await?;
    let account = other_account(&mut transaction, actor_id, user_id).await?;
    sessions::delete_all_for_user(&mut *transaction, user_id).await?;
    record_audit_event(
        &mut *transaction,
        Some(actor_id),
        None,
        USER_SESSIONS_ENDED_ACTION,
        &account.username,
    )
    .await?;
    transaction.commit().await?;
    Ok(())
}

async fn apply_role(
    connection: &mut PgConnection,
    actor_id: i64,
    user_id: i64,
    username: &str,
    previous: Option<&str>,
    role: GlobalRole,
) -> Result<bool, AccountError> {
    let is_changed = users::set_global_role(
        &mut *connection,
        user_id,
        role == GlobalRole::GlobalAdmin,
        role.stored_role(),
    )
    .await?;
    if is_changed {
        record_audit_event_with_detail(
            &mut *connection,
            Some(actor_id),
            None,
            ROLE_CHANGED_ACTION,
            &format!("{username}:{}", role.as_str()),
            &json!({"user_id": user_id, "from": previous, "to": role.as_str()}),
        )
        .await?;
    }
    Ok(is_changed)
}

/// Changes what the account may do across the instance. The user's sessions end, so the new rights start with a new
/// session, and an unused link is void: it was handed out for an account with other rights.
pub async fn set_role(
    pool: &PgPool,
    actor_id: i64,
    user_id: i64,
    role: GlobalRole,
) -> Result<(), AccountError> {
    let mut transaction = pool.begin().await?;
    let account = other_account(&mut transaction, actor_id, user_id).await?;
    let previous = if account.is_global_admin {
        Some(GlobalRole::GlobalAdmin.as_str())
    } else {
        Some(
            account
                .global_role
                .as_deref()
                .unwrap_or(GlobalRole::User.as_str()),
        )
    };
    if apply_role(
        &mut transaction,
        actor_id,
        user_id,
        &account.username,
        previous,
        role,
    )
    .await?
    {
        sessions::delete_all_for_user(&mut *transaction, user_id).await?;
        account_links::delete_for_user(&mut *transaction, user_id).await?;
    }
    transaction.commit().await?;
    Ok(())
}

#[derive(Debug, thiserror::Error)]
pub enum SetPasswordError {
    /// Unknown, used, replaced or expired, or its user is disabled: the caller learns nothing more.
    #[error("the link does not work")]
    InvalidLink,
    #[error("the current password is not correct")]
    WrongPassword,
    #[error(transparent)]
    Password(#[from] PasswordError),
    #[error("too many attempts")]
    Throttled,
    #[error("the password could not be set")]
    Internal,
}

impl From<DbError> for SetPasswordError {
    fn from(_: DbError) -> Self {
        Self::Internal
    }
}

impl From<sqlx::Error> for SetPasswordError {
    fn from(_: sqlx::Error) -> Self {
        Self::Internal
    }
}

/// Hashes a new password on the blocking pool, within the limit on concurrent hashes.
pub(crate) async fn hash_within_limit(
    throttle: &LoginThrottle,
    password: &str,
) -> Result<String, SetPasswordError> {
    let permit = throttle
        .try_acquire_hashing()
        .map_err(|_| SetPasswordError::Throttled)?;
    let password = password.to_owned();
    let hash = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        hash_new_password(&password)
    })
    .await
    .map_err(|_| SetPasswordError::Internal)??;
    Ok(hash)
}

/// Sets the password of the account the link belongs to, uses the link up and ends the user's sessions. When it
/// replaces a password, the user's API tokens are revoked too: whoever knew the old one may have made some. The link is
/// checked before the costly hashing, and a password that is refused does not use it up.
pub async fn set_password_with_link(
    pool: &PgPool,
    throttle: &LoginThrottle,
    code: &str,
    password: &str,
) -> Result<(), SetPasswordError> {
    let sha256 = hash_token_bytes(code);
    if !account_links::is_valid(pool, &sha256).await? {
        return Err(SetPasswordError::InvalidLink);
    }
    let password_hash = hash_within_limit(throttle, password).await?;
    let mut transaction = pool.begin().await?;
    let user_id = account_links::take(&mut *transaction, &sha256)
        .await?
        .ok_or(SetPasswordError::InvalidLink)?;
    let had_password = users::find_by_id(&mut *transaction, user_id)
        .await?
        .is_some_and(|user| user.password_hash.is_some());
    if had_password {
        api_tokens::revoke_all_for_user(&mut *transaction, user_id).await?;
    }
    users::set_password_hash(&mut *transaction, user_id, &password_hash).await?;
    sessions::delete_all_for_user(&mut *transaction, user_id).await?;
    record_audit_event(&mut *transaction, Some(user_id), None, LINK_USED_ACTION, "").await?;
    transaction.commit().await?;
    Ok(())
}

/// Checks the password of a signed-in user before something sensitive. A wrong one is audited and counts against the
/// same limits as a failed sign-in.
pub(crate) async fn check_own_password(
    pool: &PgPool,
    throttle: &LoginThrottle,
    ip: IpAddr,
    user_id: i64,
    current: &str,
) -> Result<User, SetPasswordError> {
    let user = users::find_by_id(pool, user_id)
        .await?
        .ok_or(SetPasswordError::Internal)?;
    throttle
        .check(ip, &user.username)
        .map_err(|_| SetPasswordError::Throttled)?;
    let permit = throttle
        .try_acquire_hashing()
        .map_err(|_| SetPasswordError::Throttled)?;
    let check = check_password_off_the_async_threads(user.password_hash.clone(), current, permit)
        .await
        .map_err(|_| SetPasswordError::Internal)?;
    if !check.matches {
        record_audit_event(pool, Some(user_id), None, PASSWORD_CHECK_FAILED_ACTION, "").await?;
        return Err(SetPasswordError::WrongPassword);
    }
    throttle.record_success(ip, &user.username);
    Ok(user)
}

/// Changes the user's own password after checking the current one, and ends their other sessions and any unused
/// link. A wrong current password counts against the same limits as a failed sign-in, so a stolen session cannot be
/// used to guess it.
pub async fn change_password(
    pool: &PgPool,
    throttle: &LoginThrottle,
    ip: IpAddr,
    user_id: i64,
    session_id_hash: &[u8],
    current: &str,
    new: &str,
) -> Result<(), SetPasswordError> {
    check_own_password(pool, throttle, ip, user_id, current).await?;
    let password_hash = hash_within_limit(throttle, new).await?;
    let mut transaction = pool.begin().await?;
    users::set_password_hash(&mut *transaction, user_id, &password_hash).await?;
    sessions::delete_others_for_user(&mut *transaction, user_id, session_id_hash).await?;
    account_links::delete_for_user(&mut *transaction, user_id).await?;
    record_audit_event(
        &mut *transaction,
        Some(user_id),
        None,
        PASSWORD_CHANGED_ACTION,
        "",
    )
    .await?;
    transaction.commit().await?;
    Ok(())
}

/// Ends the user's sessions other than the current one.
pub async fn end_other_sessions(
    pool: &PgPool,
    user_id: i64,
    session_id_hash: &[u8],
) -> Result<(), DbError> {
    let mut transaction = pool.begin().await?;
    let ended =
        sessions::delete_others_for_user(&mut *transaction, user_id, session_id_hash).await?;
    record_audit_event(
        &mut *transaction,
        Some(user_id),
        None,
        SESSIONS_ENDED_ACTION,
        &ended.to_string(),
    )
    .await?;
    transaction.commit().await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn global_roles_round_trip() {
        for role in [
            GlobalRole::User,
            GlobalRole::Auditor,
            GlobalRole::Pentester,
            GlobalRole::GlobalAdmin,
        ] {
            assert_eq!(GlobalRole::parse(role.as_str()), Some(role));
        }
        assert_eq!(GlobalRole::parse("root"), None);
    }
}
