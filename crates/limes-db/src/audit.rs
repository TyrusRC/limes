use crate::DbError;
use sqlx::PgExecutor;

/// Appends a security-relevant event. `detail` must not contain secrets or personal data beyond ids.
pub async fn record_audit_event(
    executor: impl PgExecutor<'_>,
    actor_user_id: Option<i64>,
    project_id: Option<i64>,
    action: &str,
    target: &str,
) -> Result<(), DbError> {
    sqlx::query("INSERT INTO audit_events (actor_user_id, project_id, action, target) VALUES ($1, $2, $3, $4)")
        .bind(actor_user_id)
        .bind(project_id)
        .bind(action)
        .bind(target)
        .execute(executor)
        .await?;
    Ok(())
}
