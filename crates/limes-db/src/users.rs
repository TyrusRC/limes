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

/// Every account, by username (for the global admin's user list). Password hashes are not selected.
pub async fn list_all(executor: impl PgExecutor<'_>) -> Result<Vec<User>, DbError> {
    let users = sqlx::query_as(
        "SELECT id, username::text AS username, email::text AS email, NULL::text AS password_hash, is_active, is_global_admin
         FROM users ORDER BY username",
    )
    .fetch_all(executor)
    .await?;
    Ok(users)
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
