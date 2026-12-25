//! Storage of web service screenshots and of the project switch that allows them.

use sqlx::PgPool;

use crate::{DbError, record_audit_event};

pub const ENABLED_ACTION: &str = "screenshots_enabled";
pub const DISABLED_ACTION: &str = "screenshots_disabled";

/// Keys of the `http` fact that name a web service (`https:443`); the others describe single URLs.
const SERVICE_KEY: &str = "^https?:[0-9]{1,5}$";
/// A screenshot is renewed after this many days, a failed attempt repeated after this many hours.
const RENEW_DAYS: i32 = 7;
const RETRY_HOURS: i32 = 6;

/// Whether the project takes screenshots now: switched on and not archived.
pub async fn is_enabled(pool: &PgPool, project_id: i64) -> Result<bool, DbError> {
    Ok(sqlx::query_scalar(
        "SELECT screenshots_enabled AND archived_at IS NULL FROM projects WHERE id = $1",
    )
    .bind(project_id)
    .fetch_optional(pool)
    .await?
    .unwrap_or(false))
}

/// The switch itself, as the settings page shows it.
pub async fn setting(pool: &PgPool, project_id: i64) -> Result<bool, DbError> {
    Ok(
        sqlx::query_scalar("SELECT screenshots_enabled FROM projects WHERE id = $1")
            .bind(project_id)
            .fetch_one(pool)
            .await?,
    )
}

/// Turns the switch, with its audit event in the same transaction. Nothing is recorded when it was already so.
pub async fn set_enabled(
    pool: &PgPool,
    project_id: i64,
    slug: &str,
    actor: i64,
    enabled: bool,
) -> Result<(), DbError> {
    let mut transaction = pool.begin().await?;
    let changed = sqlx::query(
        "UPDATE projects SET screenshots_enabled = $2 WHERE id = $1 AND screenshots_enabled <> $2",
    )
    .bind(project_id)
    .bind(enabled)
    .execute(&mut *transaction)
    .await?
    .rows_affected()
        > 0;
    if changed {
        let action = if enabled {
            ENABLED_ACTION
        } else {
            DISABLED_ACTION
        };
        record_audit_event(
            &mut *transaction,
            Some(actor),
            Some(project_id),
            action,
            slug,
        )
        .await?;
    }
    transaction.commit().await?;
    Ok(())
}

/// `(project, asset)` of up to `limit` assets with a web service whose screenshot is missing or old. A first filter
/// only: the scope gate decides when the job runs.
pub async fn due(pool: &PgPool, limit: i64) -> Result<Vec<(i64, i64)>, DbError> {
    Ok(sqlx::query_as(
        "SELECT a.project_id, a.id FROM assets a JOIN projects p ON p.id = a.project_id
         WHERE p.screenshots_enabled AND p.archived_at IS NULL
           AND a.kind IN ('hostname', 'root_domain') AND a.scope_tier NOT IN ('candidate', 'rejected')
           AND EXISTS (
               SELECT 1 FROM asset_facts f
               WHERE f.project_id = a.project_id AND f.asset_id = a.id AND f.kind = 'http' AND f.key ~ $1
                 AND NOT EXISTS (
                     SELECT 1 FROM screenshots s WHERE s.asset_id = f.asset_id AND s.service = f.key
                       AND s.attempted_at > now() - CASE WHEN s.error IS NULL THEN make_interval(days => $2)
                                                         ELSE make_interval(hours => $3) END))
           AND NOT EXISTS (SELECT 1 FROM jobs j WHERE j.dedupe_key = 'screenshot:' || a.id
                           AND j.status IN ('queued', 'running'))
         ORDER BY a.id LIMIT $4",
    )
    .bind(SERVICE_KEY)
    .bind(RENEW_DAYS)
    .bind(RETRY_HOURS)
    .bind(limit)
    .fetch_all(pool)
    .await?)
}

/// The web services of an asset, as `scheme:port`, whose screenshot is missing or old: never tried first, then the
/// longest ago. The same rule as [`due`], so a job always makes progress on what queued it.
pub async fn stale_services(
    pool: &PgPool,
    project_id: i64,
    asset_id: i64,
    limit: i64,
) -> Result<Vec<String>, DbError> {
    Ok(sqlx::query_scalar(
        "SELECT f.key FROM asset_facts f
         LEFT JOIN screenshots s ON s.asset_id = f.asset_id AND s.service = f.key
         WHERE f.project_id = $1 AND f.asset_id = $2 AND f.kind = 'http' AND f.key ~ $3
           AND (s.id IS NULL OR s.attempted_at <= now() - CASE WHEN s.error IS NULL THEN make_interval(days => $5)
                                                               ELSE make_interval(hours => $6) END)
         ORDER BY s.attempted_at NULLS FIRST, f.key LIMIT $4",
    )
    .bind(project_id)
    .bind(asset_id)
    .bind(SERVICE_KEY)
    .bind(limit)
    .bind(RENEW_DAYS)
    .bind(RETRY_HOURS)
    .fetch_all(pool)
    .await?)
}

/// Stores a capture, replacing the earlier one. Nothing happens when the asset is not of this project.
pub async fn store(
    pool: &PgPool,
    project_id: i64,
    asset_id: i64,
    service: &str,
    png: &[u8],
    width: i32,
    height: i32,
) -> Result<(), DbError> {
    sqlx::query(
        "INSERT INTO screenshots (project_id, asset_id, service, png, width, height, captured_at)
         SELECT project_id, id, $3, $4, $5, $6, now() FROM assets WHERE project_id = $1 AND id = $2
         ON CONFLICT (asset_id, service) DO UPDATE SET png = excluded.png, width = excluded.width,
            height = excluded.height, captured_at = now(), attempted_at = now(), error = NULL",
    )
    .bind(project_id)
    .bind(asset_id)
    .bind(service)
    .bind(png)
    .bind(width)
    .bind(height)
    .execute(pool)
    .await?;
    Ok(())
}

/// Notes that an attempt failed, keeping the earlier image. `reason` is a fixed text of ours.
pub async fn record_failure(
    pool: &PgPool,
    project_id: i64,
    asset_id: i64,
    service: &str,
    reason: &str,
) -> Result<(), DbError> {
    sqlx::query(
        "INSERT INTO screenshots (project_id, asset_id, service, error)
         SELECT project_id, id, $3, $4 FROM assets WHERE project_id = $1 AND id = $2
         ON CONFLICT (asset_id, service) DO UPDATE SET attempted_at = now(), error = excluded.error",
    )
    .bind(project_id)
    .bind(asset_id)
    .bind(service)
    .bind(reason)
    .execute(pool)
    .await?;
    Ok(())
}

/// One stored screenshot, without its image.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct Listed {
    pub id: i64,
    pub asset_id: i64,
    /// `scheme:port`.
    pub service: String,
    pub has_image: bool,
    pub width: Option<i32>,
    pub height: Option<i32>,
    pub captured_at: Option<String>,
    pub error: Option<String>,
}

/// The screenshots of these assets whose web service is still there.
pub async fn for_assets(
    pool: &PgPool,
    project_id: i64,
    asset_ids: &[i64],
) -> Result<Vec<Listed>, DbError> {
    Ok(sqlx::query_as(
        "SELECT s.id, s.asset_id, s.service, s.png IS NOT NULL AS has_image, s.width, s.height,
                to_char(s.captured_at AT TIME ZONE 'UTC', 'YYYY-MM-DD HH24:MI \"UTC\"') AS captured_at, s.error
         FROM screenshots s
         WHERE s.project_id = $1 AND s.asset_id = ANY($2)
           AND EXISTS (SELECT 1 FROM asset_facts f WHERE f.project_id = s.project_id AND f.asset_id = s.asset_id
                       AND f.kind = 'http' AND f.key = s.service)
         ORDER BY s.asset_id, s.service",
    )
    .bind(project_id)
    .bind(asset_ids)
    .fetch_all(pool)
    .await?)
}

/// The image of one screenshot of this project.
pub async fn image(pool: &PgPool, project_id: i64, id: i64) -> Result<Option<Vec<u8>>, DbError> {
    Ok(sqlx::query_scalar::<_, Option<Vec<u8>>>(
        "SELECT png FROM screenshots WHERE project_id = $1 AND id = $2",
    )
    .bind(project_id)
    .bind(id)
    .fetch_optional(pool)
    .await?
    .flatten())
}
