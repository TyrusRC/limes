//! The scan identity of a project: the User-Agent and request headers the scanners send.
//!
//! Secret header values are SecretBox ciphertext. Nothing here returns a plaintext secret: the views carry the name,
//! that a value is set and, for long values, the last four characters. Only the worker's
//! [`load_effective`] reads the ciphertext back, and it opens it with the key the worker holds.

use crate::{DbError, scans};
use sqlx::{PgConnection, PgExecutor, PgPool};

/// Headers per scope (the project default, or one asset's overrides).
pub const MAX_HEADERS_PER_SCOPE: i64 = 20;
pub const MAX_HEADER_NAME_CHARS: usize = 64;
pub const MAX_PLAIN_VALUE_CHARS: usize = 2048;
pub const MAX_SECRET_VALUE_CHARS: usize = 4096;
/// A secret shorter than this would match ordinary text once the redactor is seeded with it.
pub const MIN_SECRET_VALUE_CHARS: usize = 8;
pub const MAX_USER_AGENT_CHARS: usize = 300;
/// A tail of the secret is shown only for values at least this long, so it reveals a negligible part of them.
pub const MIN_SECRET_CHARS_FOR_TAIL: usize = 32;
const TAIL_CHARS: usize = 4;

/// Names a header may never carry: they frame the request or change the connection, not the identity.
const FORBIDDEN_NAMES: &[&str] = &[
    "host",
    "content-length",
    "transfer-encoding",
    "connection",
    "upgrade",
    "te",
    "trailer",
    "expect",
    "proxy-authorization",
];

/// The context a header value is sealed under: it binds the ciphertext to one project and one row, so a value
/// copied to another row does not decrypt.
pub fn seal_context(project_id: i64, header_id: i64) -> String {
    format!("scan_identity_headers.sealed_value:{project_id}:{header_id}")
}

/// The last four characters of a long secret, for the "currently set" indicator; nothing for a short one.
pub fn tail_of(value: &str) -> Option<String> {
    let characters: Vec<char> = value.chars().collect();
    (characters.len() >= MIN_SECRET_CHARS_FOR_TAIL)
        .then(|| characters[characters.len() - TAIL_CHARS..].iter().collect())
}

/// Whether `name` is a header token (letters, digits and hyphens) that is not on the denylist.
pub fn is_valid_header_name(name: &str) -> bool {
    let is_token = !name.is_empty()
        && name.len() <= MAX_HEADER_NAME_CHARS
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-');
    is_token
        && !FORBIDDEN_NAMES
            .iter()
            .any(|forbidden| name.eq_ignore_ascii_case(forbidden))
}

/// Words that mark a header as carrying a credential. Such a header can only be stored sealed, so a page, log or
/// export never shows its value, whatever the operator chose in the form.
const CREDENTIAL_WORDS: &[&str] = &[
    "token", "secret", "key", "auth", "cookie", "password", "session",
];

/// Whether `name` must be a secret header: `Authorization`, `Proxy-Authorization`, `Cookie`, `X-Api-Key` and any
/// name containing a credential word.
pub fn requires_secret(name: &str) -> bool {
    let lowered = name.to_ascii_lowercase();
    CREDENTIAL_WORDS.iter().any(|word| lowered.contains(word))
}

fn is_clean_text(value: &str, max_chars: usize, min_chars: usize) -> bool {
    (min_chars..=max_chars).contains(&value.chars().count()) && !value.chars().any(char::is_control)
}

pub fn is_valid_user_agent(value: &str) -> bool {
    is_clean_text(value, MAX_USER_AGENT_CHARS, 1)
}

pub fn is_valid_plain_value(value: &str) -> bool {
    is_clean_text(value, MAX_PLAIN_VALUE_CHARS, 1)
}

pub fn is_valid_secret_value(value: &str) -> bool {
    is_clean_text(value, MAX_SECRET_VALUE_CHARS, MIN_SECRET_VALUE_CHARS)
}

/// What a page or an API may show about a header. A plain value is shown; a secret never is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeaderView {
    pub id: i64,
    pub name: String,
    pub is_secret: bool,
    /// Set for plain headers only.
    pub plain_value: Option<String>,
    /// Always true for a listed header: a row exists only while it holds a value.
    pub is_set: bool,
    pub last4: Option<String>,
}

impl HeaderView {
    fn from_row(row: HeaderViewRow) -> Self {
        Self {
            id: row.id,
            name: row.name,
            is_set: true,
            is_secret: row.is_secret,
            plain_value: row.plain_value,
            last4: row.value_last4,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct IdentityView {
    pub user_agent: Option<String>,
    pub headers: Vec<HeaderView>,
}

#[derive(sqlx::FromRow)]
struct HeaderViewRow {
    id: i64,
    name: String,
    is_secret: bool,
    plain_value: Option<String>,
    value_last4: Option<String>,
}

/// The project default identity, as a page may show it. Per-asset overrides are not part of it.
pub async fn project_view(pool: &PgPool, project_id: i64) -> Result<IdentityView, DbError> {
    let user_agent: Option<String> =
        sqlx::query_scalar("SELECT user_agent FROM scan_identity WHERE project_id = $1")
            .bind(project_id)
            .fetch_optional(pool)
            .await?
            .flatten();
    let rows: Vec<HeaderViewRow> = sqlx::query_as(
        "SELECT id, name, is_secret, plain_value, value_last4 FROM scan_identity_headers
         WHERE project_id = $1 AND asset_id IS NULL ORDER BY lower(name)",
    )
    .bind(project_id)
    .fetch_all(pool)
    .await?;
    Ok(IdentityView {
        user_agent,
        headers: rows.into_iter().map(HeaderView::from_row).collect(),
    })
}

/// The headers of one asset's override, as a page may show them. Empty when the asset is in another project.
pub async fn override_view(
    pool: &PgPool,
    project_id: i64,
    asset_id: i64,
) -> Result<Vec<HeaderView>, DbError> {
    let rows: Vec<HeaderViewRow> = sqlx::query_as(
        "SELECT id, name, is_secret, plain_value, value_last4 FROM scan_identity_headers
         WHERE project_id = $1 AND asset_id = $2 ORDER BY lower(name)",
    )
    .bind(project_id)
    .bind(asset_id)
    .fetch_all(pool)
    .await?;
    Ok(rows.into_iter().map(HeaderView::from_row).collect())
}

/// An asset that can carry an override.
#[derive(Debug, Clone, PartialEq, Eq, sqlx::FromRow)]
pub struct OverrideTarget {
    pub asset_id: i64,
    pub value: String,
    pub header_count: i64,
}

/// Assets that have overrides, then other domains and hosts that scans may test, up to `limit` in all.
pub async fn override_targets(
    pool: &PgPool,
    project_id: i64,
    limit: i64,
) -> Result<Vec<OverrideTarget>, DbError> {
    Ok(sqlx::query_as(
        "SELECT a.id AS asset_id, a.value, count(h.id) AS header_count
         FROM assets a LEFT JOIN scan_identity_headers h ON h.project_id = a.project_id AND h.asset_id = a.id
         WHERE a.project_id = $1 AND a.kind IN ('root_domain', 'hostname')
           AND (a.scope_tier IN ('owned_root', 'owned_host') OR (a.scope_tier = 'co_brand' AND a.active_authorized))
         GROUP BY a.id, a.value
         ORDER BY count(h.id) DESC, a.value LIMIT $2",
    )
    .bind(project_id)
    .bind(limit)
    .fetch_all(pool)
    .await?)
}

/// Sets or clears (`None`) the project's User-Agent.
pub async fn set_user_agent(
    executor: impl PgExecutor<'_>,
    project_id: i64,
    user_agent: Option<&str>,
    updated_by: i64,
) -> Result<(), DbError> {
    sqlx::query(
        "INSERT INTO scan_identity (project_id, user_agent, updated_by) VALUES ($1, $2, $3)
         ON CONFLICT (project_id) DO UPDATE
         SET user_agent = EXCLUDED.user_agent, updated_by = EXCLUDED.updated_by, updated_at = now()",
    )
    .bind(project_id)
    .bind(user_agent)
    .bind(updated_by)
    .execute(executor)
    .await?;
    Ok(())
}

/// The id of the header called `name` in the scope (`asset_id` `None` is the project default), if there is one.
pub async fn find_header_id(
    executor: impl PgExecutor<'_>,
    project_id: i64,
    asset_id: Option<i64>,
    name: &str,
) -> Result<Option<i64>, DbError> {
    Ok(sqlx::query_scalar(
        "SELECT id FROM scan_identity_headers
         WHERE project_id = $1 AND coalesce(asset_id, 0) = coalesce($2, 0) AND lower(name) = lower($3)",
    )
    .bind(project_id)
    .bind(asset_id)
    .bind(name)
    .fetch_optional(executor)
    .await?)
}

/// Reserves the id a new secret header will get, so the caller can seal its value under that id before the insert.
pub async fn reserve_header_id(executor: impl PgExecutor<'_>) -> Result<i64, DbError> {
    Ok(
        sqlx::query_scalar("SELECT nextval(pg_get_serial_sequence('scan_identity_headers', 'id'))")
            .fetch_one(executor)
            .await?,
    )
}

async fn ensure_room(
    connection: &mut PgConnection,
    project_id: i64,
    asset_id: Option<i64>,
    header_id: i64,
) -> Result<(), DbError> {
    let existing: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM scan_identity_headers
         WHERE project_id = $1 AND coalesce(asset_id, 0) = coalesce($2, 0) AND id <> $3",
    )
    .bind(project_id)
    .bind(asset_id)
    .bind(header_id)
    .fetch_one(connection)
    .await?;
    if existing >= MAX_HEADERS_PER_SCOPE {
        return Err(DbError::Invalid);
    }
    Ok(())
}

/// What a header holds. A secret arrives already sealed under [`seal_context`] for the header's id.
pub enum StoredValue<'a> {
    Plain(&'a str),
    Sealed {
        ciphertext: &'a [u8],
        last4: Option<&'a str>,
    },
}

/// Adds the header, or replaces the value of the one with that id. For a new secret, take the id from
/// [`reserve_header_id`] first. An id that belongs to another project is refused.
pub async fn put_header(
    connection: &mut PgConnection,
    project_id: i64,
    asset_id: Option<i64>,
    header_id: i64,
    name: &str,
    value: StoredValue<'_>,
    updated_by: i64,
) -> Result<(), DbError> {
    if !is_valid_header_name(name)
        || (matches!(value, StoredValue::Plain(_)) && requires_secret(name))
    {
        return Err(DbError::Invalid);
    }
    ensure_room(connection, project_id, asset_id, header_id).await?;
    let (is_secret, plain, sealed, last4) = match value {
        StoredValue::Plain(text) => (false, Some(text), None, None),
        StoredValue::Sealed { ciphertext, last4 } => (true, None, Some(ciphertext), last4),
    };
    let result = sqlx::query(
        "INSERT INTO scan_identity_headers
             (id, project_id, asset_id, name, is_secret, plain_value, sealed_value, value_last4, updated_by)
         OVERRIDING SYSTEM VALUE
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
         ON CONFLICT (id) DO UPDATE
         SET name = EXCLUDED.name, is_secret = EXCLUDED.is_secret, plain_value = EXCLUDED.plain_value,
             sealed_value = EXCLUDED.sealed_value, value_last4 = EXCLUDED.value_last4,
             updated_by = EXCLUDED.updated_by, updated_at = now()
         WHERE scan_identity_headers.project_id = EXCLUDED.project_id
           AND scan_identity_headers.asset_id IS NOT DISTINCT FROM EXCLUDED.asset_id",
    )
    .bind(header_id)
    .bind(project_id)
    .bind(asset_id)
    .bind(name)
    .bind(is_secret)
    .bind(plain)
    .bind(sealed)
    .bind(last4)
    .bind(updated_by)
    .execute(connection)
    .await?;
    if result.rows_affected() == 0 {
        return Err(DbError::Invalid);
    }
    Ok(())
}

/// Removes one header of the project (default or override). `false` when there is no such header in the project.
pub async fn delete_header(
    executor: impl PgExecutor<'_>,
    project_id: i64,
    header_id: i64,
) -> Result<bool, DbError> {
    let result = sqlx::query("DELETE FROM scan_identity_headers WHERE project_id = $1 AND id = $2")
        .bind(project_id)
        .bind(header_id)
        .execute(executor)
        .await?;
    Ok(result.rows_affected() > 0)
}

/// One stored header as the worker reads it: a plain value, or the ciphertext to open.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredHeader {
    pub id: i64,
    pub name: String,
    pub plain_value: Option<String>,
    pub sealed_value: Option<Vec<u8>>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EffectiveIdentity {
    pub user_agent: Option<String>,
    pub headers: Vec<StoredHeader>,
}

#[derive(sqlx::FromRow)]
struct EffectiveRow {
    id: i64,
    name: String,
    plain_value: Option<String>,
    sealed_value: Option<Vec<u8>>,
}

/// The identity to use for one asset: the project's headers, with the asset's own rows replacing the project's of
/// the same name. Used by the worker only; the ciphertext is opened there.
///
/// The project's secret headers are left out for a host outside the owned roots: they are credentials for the
/// project's own systems, and that host may be run by someone else. A secret set on the asset itself is used.
pub async fn load_effective(
    pool: &PgPool,
    project_id: i64,
    asset_id: i64,
) -> Result<EffectiveIdentity, DbError> {
    let user_agent: Option<String> =
        sqlx::query_scalar("SELECT user_agent FROM scan_identity WHERE project_id = $1")
            .bind(project_id)
            .fetch_optional(pool)
            .await?
            .flatten();
    let value: Option<String> =
        sqlx::query_scalar("SELECT value FROM assets WHERE project_id = $1 AND id = $2")
            .bind(project_id)
            .bind(asset_id)
            .fetch_optional(pool)
            .await?;
    let withholds_secrets = match value {
        Some(value) => {
            let mut connection = pool.acquire().await?;
            scans::is_web_only(&mut connection, project_id, &value).await?
        }
        None => true,
    };
    let rows: Vec<EffectiveRow> = sqlx::query_as(
        "SELECT DISTINCT ON (lower(name)) id, name, plain_value, sealed_value
         FROM scan_identity_headers
         WHERE project_id = $1 AND (asset_id = $2 OR (asset_id IS NULL AND NOT ($3 AND sealed_value IS NOT NULL)))
         ORDER BY lower(name), asset_id NULLS LAST",
    )
    .bind(project_id)
    .bind(asset_id)
    .bind(withholds_secrets)
    .fetch_all(pool)
    .await?;
    Ok(EffectiveIdentity {
        user_agent,
        headers: rows
            .into_iter()
            .map(|row| StoredHeader {
                id: row.id,
                name: row.name,
                plain_value: row.plain_value,
                sealed_value: row.sealed_value,
            })
            .collect(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn header_names_are_tokens_and_framing_headers_are_refused() {
        for good in ["X-Api-Key", "Authorization", "Cookie", "x1"] {
            assert!(is_valid_header_name(good), "{good}");
        }
        for bad in [
            "",
            "a b",
            "a:b",
            "A\r\nB",
            "Host",
            "content-LENGTH",
            "Transfer-Encoding",
            "é",
        ] {
            assert!(!is_valid_header_name(bad), "{bad:?}");
        }
        assert!(!is_valid_header_name(
            &"a".repeat(MAX_HEADER_NAME_CHARS + 1)
        ));
    }

    #[test]
    fn credential_names_must_be_secret() {
        for name in [
            "Authorization",
            "proxy-authorization",
            "Cookie",
            "X-Api-Key",
            "X-Auth-Thing",
            "My-Token",
            "X-Client-Secret",
            "X-Session-Id",
        ] {
            assert!(requires_secret(name), "{name}");
        }
        for name in ["X-Scan-Marker", "Accept-Language", "X-Team"] {
            assert!(!requires_secret(name), "{name}");
        }
    }

    #[test]
    fn values_refuse_control_characters_and_bad_lengths() {
        assert!(is_valid_plain_value("limes"));
        assert!(!is_valid_plain_value(""));
        assert!(!is_valid_plain_value("a\r\nX-Injected: 1"));
        assert!(!is_valid_secret_value("short"));
        assert!(is_valid_secret_value("long-enough-secret"));
        assert!(!is_valid_secret_value("long-enough\nsecret"));
        assert!(!is_valid_user_agent(&"u".repeat(MAX_USER_AGENT_CHARS + 1)));
    }

    #[test]
    fn a_tail_is_shown_only_for_long_values() {
        assert_eq!(tail_of(&"x".repeat(31)), None);
        assert_eq!(
            tail_of(&format!("{}wxyz", "x".repeat(28))).as_deref(),
            Some("wxyz")
        );
    }

    #[test]
    fn the_context_binds_project_and_row() {
        assert_ne!(seal_context(1, 2), seal_context(2, 2));
        assert_ne!(seal_context(1, 2), seal_context(1, 3));
    }
}
