//! The project's out-of-band server setting.

use sqlx::PgPool;

use crate::{DbError, record_audit_event};

const SET_ACTION: &str = "oob_server_set";
const REMOVED_ACTION: &str = "oob_server_removed";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OobSetting {
    pub url: String,
    pub sealed_token: Option<String>,
}

/// What the token is sealed to, so that it cannot be moved to another project.
pub fn seal_context(project_id: i64) -> String {
    format!("oob-token:{project_id}")
}

pub async fn get(pool: &PgPool, project_id: i64) -> Result<Option<OobSetting>, DbError> {
    let row: Option<(Option<String>, Option<String>)> =
        sqlx::query_as("SELECT oob_server_url, oob_token_sealed FROM projects WHERE id = $1")
            .bind(project_id)
            .fetch_optional(pool)
            .await?;
    Ok(row.and_then(|(url, sealed_token)| url.map(|url| OobSetting { url, sealed_token })))
}

/// Sets or, with `None`, removes the server, with the audit event in the same transaction. The token is not recorded.
pub async fn set(
    pool: &PgPool,
    project_id: i64,
    actor: i64,
    setting: Option<&OobSetting>,
) -> Result<(), DbError> {
    let mut transaction = pool.begin().await?;
    sqlx::query("UPDATE projects SET oob_server_url = $2, oob_token_sealed = $3 WHERE id = $1")
        .bind(project_id)
        .bind(setting.map(|setting| setting.url.as_str()))
        .bind(setting.and_then(|setting| setting.sealed_token.as_deref()))
        .execute(&mut *transaction)
        .await?;
    let (action, target) = match setting {
        Some(setting) => (SET_ACTION, setting.url.clone()),
        None => (REMOVED_ACTION, project_id.to_string()),
    };
    record_audit_event(
        &mut *transaction,
        Some(actor),
        Some(project_id),
        action,
        &target,
    )
    .await?;
    transaction.commit().await?;
    Ok(())
}
