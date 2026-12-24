use crate::DbError;
use sqlx::PgExecutor;

#[derive(Clone, sqlx::FromRow)]
pub struct User {
    pub id: i64,
    pub username: String,
    pub email: Option<String>,
    /// The argon2 PHC string. Never shown by `Debug`.
    pub password_hash: Option<String>,
    pub is_active: bool,
    pub is_global_admin: bool,
}

impl std::fmt::Debug for User {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("User")
            .field("id", &self.id)
            .field("username", &self.username)
            .field("is_active", &self.is_active)
            .field("is_global_admin", &self.is_global_admin)
            .finish_non_exhaustive()
    }
}

pub struct NewUser<'a> {
    pub username: &'a str,
    pub email: Option<&'a str>,
    pub password_hash: Option<&'a str>,
    pub is_global_admin: bool,
}

pub async fn create(
    executor: impl PgExecutor<'_>,
    new_user: &NewUser<'_>,
) -> Result<User, DbError> {
    let user = sqlx::query_as(
        "INSERT INTO users (username, email, password_hash, is_global_admin) VALUES ($1, $2, $3, $4)
         RETURNING id, username::text AS username, email::text AS email, password_hash, is_active, is_global_admin",
    )
    .bind(new_user.username)
    .bind(new_user.email)
    .bind(new_user.password_hash)
    .bind(new_user.is_global_admin)
    .fetch_one(executor)
    .await?;
    Ok(user)
}

/// Case-insensitive lookup (usernames are citext).
pub async fn find_by_username(
    executor: impl PgExecutor<'_>,
    username: &str,
) -> Result<Option<User>, DbError> {
    let user = sqlx::query_as(
        "SELECT id, username::text AS username, email::text AS email, password_hash, is_active, is_global_admin
         FROM users WHERE username = $1::citext",
    )
        .bind(username)
        .fetch_optional(executor)
        .await?;
    Ok(user)
}

pub async fn find_by_id(executor: impl PgExecutor<'_>, id: i64) -> Result<Option<User>, DbError> {
    let user = sqlx::query_as(
        "SELECT id, username::text AS username, email::text AS email, password_hash, is_active, is_global_admin
         FROM users WHERE id = $1",
    )
        .bind(id)
        .fetch_optional(executor)
        .await?;
    Ok(user)
}

pub async fn record_login(executor: impl PgExecutor<'_>, id: i64) -> Result<(), DbError> {
    sqlx::query("UPDATE users SET last_login_at = now() WHERE id = $1")
        .bind(id)
        .execute(executor)
        .await?;
    Ok(())
}

/// Replaces the stored password hash (for example with one made with newer parameters).
pub async fn set_password_hash(
    executor: impl PgExecutor<'_>,
    id: i64,
    password_hash: &str,
) -> Result<(), DbError> {
    sqlx::query("UPDATE users SET password_hash = $2 WHERE id = $1")
        .bind(id)
        .bind(password_hash)
        .execute(executor)
        .await?;
    Ok(())
}

/// An account as the global admin's user list shows it. It says whether there is a password, never its hash.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct Account {
    pub id: i64,
    pub username: String,
    pub email: Option<String>,
    /// From the identity provider, see [`set_display_name`].
    pub display_name: Option<String>,
    pub is_active: bool,
    pub is_global_admin: bool,
    pub global_role: Option<String>,
    /// The global admin right comes from the user's groups at the identity provider.
    pub global_admin_from_sso: bool,
    pub has_password: bool,
    /// Signs in through an OpenID Connect provider.
    pub has_sso: bool,
    /// Two-step sign-in is on.
    pub has_totp: bool,
    /// Wrong two-step codes in a row.
    pub totp_failed_count: i32,
    /// Until when codes from the app are refused, UTC, to the minute.
    pub totp_locked_until: Option<String>,
    /// UTC, to the minute.
    pub last_login_at: Option<String>,
    /// When the unused one-time link expires, UTC, to the minute.
    pub link_expires_at: Option<String>,
}

macro_rules! account_query {
    ($rest:literal) => {
        concat!(
            "SELECT u.id, u.username::text AS username, u.email::text AS email, u.display_name, u.is_active,
                    u.is_global_admin, u.global_role, u.global_admin_from_sso, u.password_hash IS NOT NULL AS has_password,
                    EXISTS (SELECT 1 FROM oidc_identities i WHERE i.user_id = u.id) AS has_sso,
                    t.user_id IS NOT NULL AS has_totp, COALESCE(t.failed_count, 0) AS totp_failed_count,
                    CASE WHEN t.locked_until > now()
                         THEN to_char(t.locked_until AT TIME ZONE 'UTC', 'YYYY-MM-DD HH24:MI') END AS totp_locked_until,
                    to_char(u.last_login_at AT TIME ZONE 'UTC', 'YYYY-MM-DD HH24:MI') AS last_login_at,
                    to_char(l.expires_at AT TIME ZONE 'UTC', 'YYYY-MM-DD HH24:MI') AS link_expires_at
             FROM users u LEFT JOIN account_links l ON l.user_id = u.id AND l.expires_at > now()
                          LEFT JOIN user_totp t ON t.user_id = u.id AND t.confirmed_at IS NOT NULL ",
            $rest
        )
    };
}

/// Every account, by username.
pub async fn list_accounts(executor: impl PgExecutor<'_>) -> Result<Vec<Account>, DbError> {
    Ok(sqlx::query_as(account_query!("ORDER BY u.username"))
        .fetch_all(executor)
        .await?)
}

pub async fn find_account(
    executor: impl PgExecutor<'_>,
    id: i64,
) -> Result<Option<Account>, DbError> {
    Ok(sqlx::query_as(account_query!("WHERE u.id = $1"))
        .bind(id)
        .fetch_optional(executor)
        .await?)
}

/// Enables or disables the account; false when it already was. Disabling the last global admin is refused.
pub async fn set_active(
    executor: impl PgExecutor<'_>,
    id: i64,
    is_active: bool,
) -> Result<bool, DbError> {
    let result = sqlx::query("UPDATE users SET is_active = $2 WHERE id = $1 AND is_active <> $2")
        .bind(id)
        .bind(is_active)
        .execute(executor)
        .await?;
    Ok(result.rows_affected() == 1)
}

/// Sets the account's rights over the instance by hand; false when nothing changed. Demoting the last global admin
/// is refused. The identity provider's groups no longer change what is set here, in either direction.
pub async fn set_global_role(
    executor: impl PgExecutor<'_>,
    id: i64,
    is_global_admin: bool,
    global_role: Option<&str>,
) -> Result<bool, DbError> {
    let result = sqlx::query(
        "UPDATE users SET is_global_admin = $2, global_role = $3, global_admin_from_sso = false,
                          global_role_by_hand = true
         WHERE id = $1 AND (is_global_admin, global_role, global_role_by_hand)
                           IS DISTINCT FROM ($2::boolean, $3::text, true)",
    )
    .bind(id)
    .bind(is_global_admin)
    .bind(global_role)
    .execute(executor)
    .await?;
    Ok(result.rows_affected() == 1)
}

/// Makes the user a global admin because of their groups at the identity provider; false when they already were one
/// or when a person set their global role.
pub async fn grant_admin_from_sso(executor: impl PgExecutor<'_>, id: i64) -> Result<bool, DbError> {
    let result = sqlx::query(
        "UPDATE users SET is_global_admin = true, global_admin_from_sso = true
         WHERE id = $1 AND NOT is_global_admin AND NOT global_role_by_hand",
    )
    .bind(id)
    .execute(executor)
    .await?;
    Ok(result.rows_affected() == 1)
}

/// Takes back [`grant_admin_from_sso`]; false when the user has no such grant. Refused for the last global admin.
pub async fn withdraw_admin_from_sso(
    executor: impl PgExecutor<'_>,
    id: i64,
) -> Result<bool, DbError> {
    let result = sqlx::query(
        "UPDATE users SET is_global_admin = false, global_admin_from_sso = false
         WHERE id = $1 AND is_global_admin AND global_admin_from_sso",
    )
    .bind(id)
    .execute(executor)
    .await?;
    Ok(result.rows_affected() == 1)
}

/// The name the identity provider gave at the last single sign-on. For display only, never to identify anyone.
pub async fn set_display_name(
    executor: impl PgExecutor<'_>,
    id: i64,
    name: &str,
) -> Result<(), DbError> {
    sqlx::query("UPDATE users SET display_name = $2 WHERE id = $1")
        .bind(id)
        .bind(name)
        .execute(executor)
        .await?;
    Ok(())
}

/// The account with this email (emails are citext, so the match ignores case).
pub async fn find_by_email(
    executor: impl PgExecutor<'_>,
    email: &str,
) -> Result<Option<User>, DbError> {
    let user = sqlx::query_as(
        "SELECT id, username::text AS username, email::text AS email, password_hash, is_active, is_global_admin
         FROM users WHERE email = $1::citext",
    )
    .bind(email)
    .fetch_optional(executor)
    .await?;
    Ok(user)
}

/// The account's global role (`pentester` or `auditor`), when it has one.
pub async fn global_role(
    executor: impl PgExecutor<'_>,
    id: i64,
) -> Result<Option<String>, DbError> {
    let role: Option<Option<String>> =
        sqlx::query_scalar("SELECT global_role FROM users WHERE id = $1")
            .bind(id)
            .fetch_optional(executor)
            .await?;
    Ok(role.flatten())
}
