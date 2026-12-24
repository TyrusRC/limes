//! API and MCP bearer tokens: creation (shown once), revocation, burning on a suspected leak, and the bearer
//! check used by every caller that accepts a token.
//!
//! A token is `lmk_<id>_<secret>`. Only the id and the SHA-256 of the whole token are stored. The check parses the
//! shape first (garbage never reaches the database), compares the hash in constant time, then re-reads the token's
//! state and the user on every call, so a revoked token or a deactivated user stops working immediately.

use std::time::Duration;

use limes_crypto::{RandomFailed, api_token_matches, new_api_token, parse_api_token};
use limes_db::{DbError, api_tokens, record_audit_event, request_origin::RequestOrigin, users};
use sqlx::PgPool;

use crate::key_limiter::KeyedRateLimiter;

/// Lifetimes the user may choose, in days.
pub const TOKEN_LIFETIMES_DAYS: [i64; 3] = [30, 90, 365];
/// Tokens a user may hold at once (not revoked, burned or expired).
pub const MAX_USABLE_TOKENS_PER_USER: i64 = 20;
pub const MAX_TOKEN_NAME_CHARS: usize = 100;
/// Verification attempts per token id and minute. Far above any client, low enough to blunt a flood on one id.
const VERIFICATIONS_PER_MINUTE: usize = 600;
/// A random public id can collide with an existing one; a few retries make a failure practically impossible.
const ID_COLLISION_RETRIES: usize = 3;

const CREATED_ACTION: &str = "api_token_created";
const REVOKED_ACTION: &str = "api_token_revoked";
const BURNED_ACTION: &str = "api_token_burned";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TokenScope {
    Read,
    ReadWrite,
}

impl TokenScope {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Read => "read",
            Self::ReadWrite => "read_write",
        }
    }

    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "read" => Some(Self::Read),
            "read_write" => Some(Self::ReadWrite),
            _ => None,
        }
    }

    pub fn allows_writes(self) -> bool {
        self == Self::ReadWrite
    }
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum TokenError {
    #[error("the token name is not valid")]
    InvalidName,
    #[error("the lifetime is not one of the allowed values")]
    InvalidLifetime,
    #[error("too many active tokens")]
    TooManyTokens,
    #[error("token could not be created")]
    Internal,
}

impl From<DbError> for TokenError {
    fn from(_: DbError) -> Self {
        Self::Internal
    }
}

impl From<RandomFailed> for TokenError {
    fn from(_: RandomFailed) -> Self {
        Self::Internal
    }
}

/// A new token: `secret` is what the user copies, once. `Debug` hides it.
pub struct CreatedToken {
    pub secret: String,
    pub summary: api_tokens::TokenSummary,
}

impl std::fmt::Debug for CreatedToken {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("CreatedToken")
            .field("summary", &self.summary)
            .finish_non_exhaustive()
    }
}

/// A name of 1 to 100 characters without control characters; surrounding spaces are dropped.
pub fn clean_token_name(name: &str) -> Option<&str> {
    let name = name.trim();
    let is_valid = (1..=MAX_TOKEN_NAME_CHARS).contains(&name.chars().count())
        && !name.chars().any(char::is_control);
    is_valid.then_some(name)
}

pub async fn create(
    pool: &PgPool,
    user_id: i64,
    name: &str,
    scope: TokenScope,
    lifetime_days: i64,
) -> Result<CreatedToken, TokenError> {
    let name = clean_token_name(name).ok_or(TokenError::InvalidName)?;
    if !TOKEN_LIFETIMES_DAYS.contains(&lifetime_days) {
        return Err(TokenError::InvalidLifetime);
    }
    if api_tokens::count_usable(pool, user_id).await? >= MAX_USABLE_TOKENS_PER_USER {
        return Err(TokenError::TooManyTokens);
    }
    for _ in 0..ID_COLLISION_RETRIES {
        let made = new_api_token()?;
        match api_tokens::create(
            pool,
            user_id,
            name,
            &made.public_id,
            &made.sha256,
            scope.as_str(),
            lifetime_days,
        )
        .await
        {
            Ok(summary) => {
                record_audit_event(pool, Some(user_id), None, CREATED_ACTION, &made.public_id)
                    .await?;
                return Ok(CreatedToken {
                    secret: made.token,
                    summary,
                });
            }
            Err(DbError::Conflict) => continue,
            Err(error) => return Err(error.into()),
        }
    }
    Err(TokenError::Internal)
}

/// Revokes one of the user's own tokens. False when it is not theirs or already revoked.
pub async fn revoke(pool: &PgPool, user_id: i64, token_id: i64) -> Result<bool, DbError> {
    let revoked = api_tokens::revoke(pool, user_id, token_id).await?;
    if revoked {
        record_audit_event(
            pool,
            Some(user_id),
            None,
            REVOKED_ACTION,
            &token_id.to_string(),
        )
        .await?;
    }
    Ok(revoked)
}

/// Why a presented token was refused. Callers answer every one of these the same way; the reason is for logs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Rejection {
    Malformed,
    Unknown,
    Mismatch,
    Revoked,
    Burned,
    Expired,
    UserInactive,
}

impl Rejection {
    pub fn code(self) -> &'static str {
        match self {
            Self::Malformed => "malformed",
            Self::Unknown => "unknown",
            Self::Mismatch => "mismatch",
            Self::Revoked => "revoked",
            Self::Burned => "burned",
            Self::Expired => "expired",
            Self::UserInactive => "user_inactive",
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum VerifyError {
    Rejected(Rejection),
    Throttled,
    Internal,
}

impl From<DbError> for VerifyError {
    fn from(_: DbError) -> Self {
        Self::Internal
    }
}

/// Who a valid token speaks for, as read from the database for this call.
#[derive(Debug, Clone)]
pub struct VerifiedToken {
    pub token_id: i64,
    pub public_id: String,
    pub scope: TokenScope,
    pub user_id: i64,
    pub username: String,
    pub is_global_admin: bool,
    /// `pentester`, `auditor` or none.
    pub global_role: Option<String>,
    /// Set by a server whose tool calls run outside the request's task, so their audit events still name it.
    pub origin: Option<RequestOrigin>,
}

/// Verifies bearer tokens. Holds the per-token attempt limiter.
pub struct TokenVerifier {
    limiter: KeyedRateLimiter,
}

impl Default for TokenVerifier {
    fn default() -> Self {
        Self {
            limiter: KeyedRateLimiter::new(VERIFICATIONS_PER_MINUTE, Duration::from_secs(60)),
        }
    }
}

impl TokenVerifier {
    pub async fn verify(
        &self,
        pool: &PgPool,
        presented: &str,
    ) -> Result<VerifiedToken, VerifyError> {
        let public_id =
            parse_api_token(presented).ok_or(VerifyError::Rejected(Rejection::Malformed))?;
        let stored = api_tokens::find_by_public_id(pool, public_id)
            .await?
            .ok_or(VerifyError::Rejected(Rejection::Unknown))?;
        // Only ids that exist enter the limiter, so random ids cannot fill its table or throttle a real token.
        if !self.limiter.allow(public_id) {
            return Err(VerifyError::Throttled);
        }
        if !api_token_matches(presented, &stored.sha256) {
            return Err(VerifyError::Rejected(Rejection::Mismatch));
        }
        let state_rejection = if stored.is_burned {
            Some(Rejection::Burned)
        } else if stored.is_revoked {
            Some(Rejection::Revoked)
        } else if stored.is_expired {
            Some(Rejection::Expired)
        } else {
            None
        };
        if let Some(rejection) = state_rejection {
            return Err(VerifyError::Rejected(rejection));
        }
        let user = users::find_by_id(pool, stored.user_id)
            .await?
            .filter(|user| user.is_active)
            .ok_or(VerifyError::Rejected(Rejection::UserInactive))?;
        let scope = TokenScope::parse(&stored.scope).ok_or(VerifyError::Internal)?;
        let global_role = users::global_role(pool, user.id).await?;
        // `last_used_at` is informational: a failed write must not turn a valid token away.
        let _ = api_tokens::touch_last_used(pool, stored.id).await;
        Ok(VerifiedToken {
            origin: None,
            token_id: stored.id,
            public_id: stored.public_id,
            scope,
            user_id: user.id,
            username: user.username,
            is_global_admin: user.is_global_admin,
            global_role,
        })
    }
}

/// Burns the token if `leaked` is a real, still unburned token (the whole value must match, so knowing a public id
/// is not enough to burn someone's token). Returns whether a token was burned.
pub async fn burn_if_leaked(pool: &PgPool, leaked: &str) -> Result<bool, DbError> {
    let Some(public_id) = parse_api_token(leaked) else {
        return Ok(false);
    };
    let Some(stored) = api_tokens::find_by_public_id(pool, public_id).await? else {
        return Ok(false);
    };
    if !api_token_matches(leaked, &stored.sha256) {
        return Ok(false);
    }
    let burned = api_tokens::burn(pool, stored.id).await?;
    if burned {
        record_audit_event(
            pool,
            Some(stored.user_id),
            None,
            BURNED_ACTION,
            &stored.public_id,
        )
        .await?;
    }
    Ok(burned)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_are_trimmed_and_bounded() {
        assert_eq!(clean_token_name("  ci  "), Some("ci"));
        assert_eq!(clean_token_name(" "), None);
        assert_eq!(clean_token_name("a\nb"), None);
        assert!(clean_token_name(&"x".repeat(100)).is_some());
        assert_eq!(clean_token_name(&"x".repeat(101)), None);
    }

    #[test]
    fn scopes_round_trip_and_only_read_write_writes() {
        for scope in [TokenScope::Read, TokenScope::ReadWrite] {
            assert_eq!(TokenScope::parse(scope.as_str()), Some(scope));
        }
        assert!(TokenScope::ReadWrite.allows_writes() && !TokenScope::Read.allows_writes());
        assert_eq!(TokenScope::parse("admin"), None);
    }
}
