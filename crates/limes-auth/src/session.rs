//! Server-side sessions. The cookie carries only a random 256-bit id; the database stores its SHA-256, so a
//! database leak does not yield usable cookies. Idle and absolute timeouts are enforced by `limes_db::sessions`.
//!
//! The id is rotated at login and on every privilege change ([`rotate`], [`establish_login`]), and logging out
//! deletes the row ([`end`]).

use limes_crypto::{RandomFailed, hash_token_bytes, new_token};
use limes_db::{DbError, sessions};
use sqlx::PgPool;

pub use limes_db::sessions::{ABSOLUTE_LIFETIME_SECONDS, IDLE_TIMEOUT_SECONDS, Session};

const SECURE_COOKIE_NAME: &str = "__Host-limes_session";
const PLAIN_COOKIE_NAME: &str = "limes_session";
/// `new_token` output: 256 bits as lowercase hex.
const SESSION_ID_HEX_LEN: usize = 64;

#[derive(Debug, thiserror::Error)]
pub enum SessionError {
    #[error(transparent)]
    Database(#[from] DbError),
    #[error(transparent)]
    Random(#[from] RandomFailed),
}

/// The secret value of the session cookie. `Debug` never shows it.
#[derive(Clone, PartialEq, Eq)]
pub struct SessionId(String);

impl std::fmt::Debug for SessionId {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("SessionId(..)")
    }
}

impl SessionId {
    fn generate() -> Result<Self, RandomFailed> {
        new_token().map(Self)
    }

    /// Accepts a cookie value only if it has the exact shape of an id we issue; anything else is not a session.
    pub fn parse(cookie_value: &str) -> Option<Self> {
        let is_well_formed = cookie_value.len() == SESSION_ID_HEX_LEN
            && cookie_value
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte));
        is_well_formed.then(|| Self(cookie_value.to_owned()))
    }

    /// The value to put in the cookie.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    fn hash(&self) -> [u8; 32] {
        hash_token_bytes(&self.0)
    }
}

/// A session id with the freshly created session it belongs to.
fn issue(id: SessionId, user_id: Option<i64>, csrf_token: String) -> (SessionId, Session) {
    let session = Session {
        id_hash: id.hash().to_vec(),
        user_id,
        csrf_token,
        data: sqlx::types::Json(serde_json::json!({})),
    };
    (id, session)
}

/// Starts a session. `user_id` is `None` for an anonymous (pre-login) session, such as the one that holds the
/// login form's CSRF token.
pub async fn start(
    pool: &PgPool,
    user_id: Option<i64>,
) -> Result<(SessionId, Session), SessionError> {
    let id = SessionId::generate()?;
    let csrf_token = new_token()?;
    sessions::create(pool, &id.hash(), user_id, &csrf_token).await?;
    Ok(issue(id, user_id, csrf_token))
}

/// The live session for a cookie, with its idle timeout restarted; `None` when it is unknown, idle too long or
/// past its absolute lifetime.
pub async fn resume(pool: &PgPool, id: &SessionId) -> Result<Option<Session>, SessionError> {
    let Some(session) = sessions::load(pool, &id.hash()).await? else {
        return Ok(None);
    };
    let still_live = sessions::touch(pool, &id.hash()).await?;
    Ok(still_live.then_some(session))
}

/// Gives a live session a new id and csrf token and sets its user, deleting the old row in the same statement.
/// Call it on every privilege change. `None` when the old session is not live.
pub async fn rotate(
    pool: &PgPool,
    current: &SessionId,
    user_id: Option<i64>,
) -> Result<Option<(SessionId, Session)>, SessionError> {
    let new_id = SessionId::generate()?;
    let csrf_token = new_token()?;
    let rotated =
        sessions::rotate(pool, &current.hash(), &new_id.hash(), &csrf_token, user_id).await?;
    Ok(rotated.then(|| issue(new_id, user_id, csrf_token)))
}

/// The session to hand out after a successful login: the visitor's current session rotated (so a pre-login id
/// is never promoted), or a brand new one when there is no live session.
pub async fn establish_login(
    pool: &PgPool,
    current: Option<&SessionId>,
    user_id: i64,
) -> Result<(SessionId, Session), SessionError> {
    if let Some(current) = current
        && let Some(rotated) = rotate(pool, current, Some(user_id)).await?
    {
        return Ok(rotated);
    }
    start(pool, Some(user_id)).await
}

/// Keeps `value` under `key` in the session's data (used for state that must survive one redirect, such as the
/// OIDC login secrets). False when the session is not live.
pub async fn put_data(
    pool: &PgPool,
    id: &SessionId,
    key: &str,
    value: &serde_json::Value,
) -> Result<bool, SessionError> {
    Ok(sessions::put_data(pool, &id.hash(), key, value).await?)
}

/// Removes and returns what [`put_data`] stored. Atomic, so each value can be used once even when two requests
/// race.
pub async fn take_data(
    pool: &PgPool,
    id: &SessionId,
    key: &str,
) -> Result<Option<serde_json::Value>, SessionError> {
    Ok(sessions::take_data(pool, &id.hash(), key).await?)
}

/// Logout: deletes the session row.
pub async fn end(pool: &PgPool, id: &SessionId) -> Result<(), SessionError> {
    sessions::delete(pool, &id.hash()).await?;
    Ok(())
}

/// `__Host-limes_session` when `Secure` (the prefix makes browsers insist on Secure, Path=/ and no Domain),
/// plain `limes_session` otherwise.
pub fn cookie_name(secure: bool) -> &'static str {
    if secure {
        SECURE_COOKIE_NAME
    } else {
        PLAIN_COOKIE_NAME
    }
}

/// The `Set-Cookie` value that sends the session id: `HttpOnly`, `SameSite=Lax`, `Path=/`, no `Domain`, and
/// `Secure` when `secure`. `Max-Age` is the absolute lifetime.
pub fn set_cookie(secure: bool, id: &SessionId) -> String {
    cookie(secure, id.as_str(), ABSOLUTE_LIFETIME_SECONDS)
}

/// The `Set-Cookie` value that makes the browser drop the session cookie.
pub fn clear_cookie(secure: bool) -> String {
    cookie(secure, "", 0)
}

fn cookie(secure: bool, value: &str, max_age_seconds: i64) -> String {
    let secure_attribute = if secure { "; Secure" } else { "" };
    format!(
        "{}={value}; Max-Age={max_age_seconds}; Path=/; HttpOnly; SameSite=Lax{secure_attribute}",
        cookie_name(secure)
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ids_are_random_256_bit_hex_and_round_trip_through_parse() {
        let (first, second) = (
            SessionId::generate().unwrap(),
            SessionId::generate().unwrap(),
        );
        assert_ne!(first, second);
        assert_eq!(SessionId::parse(first.as_str()), Some(first));
    }

    #[test]
    fn malformed_cookie_values_are_not_sessions() {
        for value in [
            "",
            "abc",
            &"g".repeat(SESSION_ID_HEX_LEN),
            &"A".repeat(SESSION_ID_HEX_LEN),
            &"a".repeat(SESSION_ID_HEX_LEN + 1),
            &format!("{}\n", "a".repeat(SESSION_ID_HEX_LEN - 1)),
        ] {
            assert!(SessionId::parse(value).is_none(), "{value:?}");
        }
    }

    #[test]
    fn the_stored_hash_differs_from_the_id() {
        let id = SessionId::generate().unwrap();
        assert_eq!(id.hash().len(), 32);
        assert_ne!(id.hash().as_slice(), id.as_str().as_bytes());
    }

    #[test]
    fn debug_hides_the_id() {
        let id = SessionId::generate().unwrap();
        assert!(!format!("{id:?}").contains(id.as_str()));
    }

    #[test]
    fn the_secure_cookie_uses_the_host_prefix_and_the_secure_attribute() {
        let id = SessionId::generate().unwrap();
        let header = set_cookie(true, &id);
        assert!(header.starts_with(&format!("__Host-limes_session={}; ", id.as_str())));
        assert!(header.ends_with("; Path=/; HttpOnly; SameSite=Lax; Secure"));
        assert!(!header.contains("Domain"));
    }

    #[test]
    fn the_plain_cookie_has_no_prefix_and_no_secure_attribute() {
        let id = SessionId::generate().unwrap();
        let header = set_cookie(false, &id);
        assert!(header.starts_with("limes_session="));
        assert!(header.contains("HttpOnly") && header.contains("SameSite=Lax"));
        assert!(header.contains("Path=/"));
        assert!(!header.contains("Secure") && !header.contains("Domain"));
    }

    #[test]
    fn the_clear_cookie_expires_immediately() {
        assert_eq!(
            clear_cookie(true),
            "__Host-limes_session=; Max-Age=0; Path=/; HttpOnly; SameSite=Lax; Secure"
        );
    }
}
