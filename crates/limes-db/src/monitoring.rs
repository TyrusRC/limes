//! Monitoring repository: the recurring monitor schedules of root assets, Certificate Transparency sightings,
//! provider cursors and the shared budget and backoff of third-party feeds. Every project-owned function takes the
//! project id and filters on it; the composite foreign keys of migration 0070 enforce the same in the database.

use crate::DbError;
use serde_json::Value;
use sqlx::{PgConnection, PgPool};

pub const CT_KIND: &str = "monitor.ct";
pub const DNS_KIND: &str = "monitor.dns";
pub const MONITOR_KINDS: [&str; 2] = [CT_KIND, DNS_KIND];

/// Longest a provider is kept waiting after failures, however many there were.
const MAX_BACKOFF_SECONDS: i64 = 6 * 3600;
const BASE_BACKOFF_SECONDS: i64 = 60;
/// Failures after which the backoff stops growing (60 s * 2^10 is already past the cap).
const MAX_BACKOFF_EXPONENT: i32 = 10;
const MAX_STATUS_CHARS: usize = 100;
const MAX_TITLE_CHARS: usize = 300;
const MAX_ERROR_CHARS: i32 = 300;

/// A schedule row that is due, with how many monitor jobs its project already has queued or running.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct DueSchedule {
    pub id: i64,
    pub project_id: i64,
    pub asset_id: i64,
    pub kind: String,
    pub in_flight: i64,
}

/// Creates the missing schedule rows (enabled, due at `now_epoch`) of every active owned root. Existing rows, including ones a person
/// switched off, are left alone. Returns how many rows were created.
pub async fn ensure_schedules(
    connection: &mut PgConnection,
    now_epoch: f64,
) -> Result<u64, DbError> {
    let result = sqlx::query(
        "INSERT INTO schedules (project_id, asset_id, kind, next_run_at)
         SELECT a.project_id, a.id, k.kind, to_timestamp($2)
         FROM assets a CROSS JOIN unnest($1::text[]) AS k(kind)
         WHERE a.kind = 'root_domain' AND a.scope_tier = 'owned_root' AND a.state = 'active'
         ON CONFLICT (project_id, asset_id, kind) DO NOTHING",
    )
    .bind(MONITOR_KINDS.as_slice())
    .bind(now_epoch)
    .execute(connection)
    .await?;
    Ok(result.rows_affected())
}

/// Locks up to `limit` enabled schedules that are due for an active owned root, oldest first. The rows stay locked
/// until the caller's transaction ends, so two schedulers cannot claim the same one.
pub async fn claim_due(
    connection: &mut PgConnection,
    now_epoch: f64,
    limit: i64,
) -> Result<Vec<DueSchedule>, DbError> {
    Ok(sqlx::query_as(
        "SELECT s.id, s.project_id, s.asset_id, s.kind,
                (SELECT count(*) FROM jobs j
                 WHERE j.project_id = s.project_id AND j.kind = ANY($3::text[])
                   AND j.status IN ('queued', 'running')) AS in_flight
         FROM schedules s JOIN assets a ON a.project_id = s.project_id AND a.id = s.asset_id
         WHERE s.enabled AND s.next_run_at <= to_timestamp($1)
           AND a.kind = 'root_domain' AND a.scope_tier = 'owned_root' AND a.state = 'active'
           AND NOT EXISTS (SELECT 1 FROM projects p WHERE p.id = s.project_id AND p.archived_at IS NOT NULL)
         ORDER BY s.next_run_at, s.id
         LIMIT $2
         FOR UPDATE OF s SKIP LOCKED",
    )
    .bind(now_epoch)
    .bind(limit)
    .bind(MONITOR_KINDS.as_slice())
    .fetch_all(connection)
    .await?)
}

/// Marks a schedule as started now and plans its next run.
pub async fn advance(
    connection: &mut PgConnection,
    schedule_id: i64,
    now_epoch: f64,
    next_epoch: f64,
) -> Result<(), DbError> {
    sqlx::query(
        "UPDATE schedules SET last_run_at = to_timestamp($2), next_run_at = to_timestamp($3) WHERE id = $1",
    )
    .bind(schedule_id)
    .bind(now_epoch)
    .bind(next_epoch)
    .execute(connection)
    .await?;
    Ok(())
}

/// Switches monitoring of one owned root of the project on or off (both monitor kinds). `false` when the asset is
/// not an owned root of this project. Switching on makes the roots due at once.
pub async fn set_monitoring(
    connection: &mut PgConnection,
    project_id: i64,
    asset_id: i64,
    enabled: bool,
) -> Result<bool, DbError> {
    let result = sqlx::query(
        "INSERT INTO schedules (project_id, asset_id, kind, enabled)
         SELECT a.project_id, a.id, k.kind, $3
         FROM assets a CROSS JOIN unnest($4::text[]) AS k(kind)
         WHERE a.project_id = $1 AND a.id = $2 AND a.kind = 'root_domain' AND a.scope_tier = 'owned_root'
         ON CONFLICT (project_id, asset_id, kind)
         DO UPDATE SET enabled = EXCLUDED.enabled,
                       next_run_at = CASE WHEN EXCLUDED.enabled AND NOT schedules.enabled
                                          THEN now() ELSE schedules.next_run_at END",
    )
    .bind(project_id)
    .bind(asset_id)
    .bind(enabled)
    .bind(MONITOR_KINDS.as_slice())
    .execute(connection)
    .await?;
    Ok(result.rows_affected() > 0)
}

/// Whether the monitor of `kind` is switched on for the root. A root without a row is monitored (the default).
pub async fn is_enabled(
    pool: &PgPool,
    project_id: i64,
    asset_id: i64,
    kind: &str,
) -> Result<bool, DbError> {
    let enabled: Option<bool> = sqlx::query_scalar(
        "SELECT enabled FROM schedules WHERE project_id = $1 AND asset_id = $2 AND kind = $3",
    )
    .bind(project_id)
    .bind(asset_id)
    .bind(kind)
    .fetch_optional(pool)
    .await?;
    Ok(enabled.unwrap_or(true))
}

#[derive(Debug, Clone, sqlx::FromRow)]
pub struct RootMonitoring {
    pub asset_id: i64,
    pub value: String,
    pub enabled: bool,
    pub last_run_at: Option<String>,
}

/// How the newest job of one monitor of a root stands.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct MonitorResult {
    pub asset_id: i64,
    pub kind: String,
    /// The job status; `queued` also covers a retry after an error.
    pub status: String,
    pub error: Option<String>,
}

/// The owned roots of the project with their monitoring switch (on unless a row says off) and the last start.
pub async fn root_monitoring(
    pool: &PgPool,
    project_id: i64,
) -> Result<Vec<RootMonitoring>, DbError> {
    Ok(sqlx::query_as(
        "SELECT a.id AS asset_id, a.value,
                COALESCE(bool_and(s.enabled), true) AS enabled,
                max(s.last_run_at)::text AS last_run_at
         FROM assets a LEFT JOIN schedules s ON s.project_id = a.project_id AND s.asset_id = a.id
         WHERE a.project_id = $1 AND a.kind = 'root_domain' AND a.scope_tier = 'owned_root'
         GROUP BY a.id, a.value ORDER BY a.value LIMIT 200",
    )
    .bind(project_id)
    .fetch_all(pool)
    .await?)
}

/// The newest job of each monitor kind of every root in the project. A root whose monitor never started has none.
pub async fn last_results(pool: &PgPool, project_id: i64) -> Result<Vec<MonitorResult>, DbError> {
    Ok(sqlx::query_as(
        "SELECT DISTINCT ON (a.id, j.kind) a.id AS asset_id, j.kind, j.status, left(j.last_error, $3) AS error
         FROM jobs j JOIN assets a ON a.project_id = j.project_id AND a.id::text = j.payload ->> 'asset_id'
         WHERE j.project_id = $1 AND j.kind = ANY($2)
         ORDER BY a.id, j.kind, j.id DESC",
    )
    .bind(project_id)
    .bind(MONITOR_KINDS.as_slice())
    .bind(MAX_ERROR_CHARS)
    .fetch_all(pool)
    .await?)
}

/// Takes one request from the provider's hourly budget. `false` means wait: the budget is spent or the provider is
/// in backoff. The claim is one atomic statement, so the limit holds across every worker.
pub async fn claim_request(
    pool: &PgPool,
    provider: &str,
    requests_per_hour: i32,
) -> Result<bool, DbError> {
    sqlx::query("INSERT INTO feed_state (provider) VALUES ($1) ON CONFLICT (provider) DO NOTHING")
        .bind(provider)
        .execute(pool)
        .await?;
    let claimed: Option<i32> = sqlx::query_scalar(
        "UPDATE feed_state SET
             window_started_at = CASE WHEN window_started_at <= now() - interval '1 hour'
                                      THEN now() ELSE window_started_at END,
             requests_in_window = CASE WHEN window_started_at <= now() - interval '1 hour'
                                       THEN 1 ELSE requests_in_window + 1 END,
             updated_at = now()
         WHERE provider = $1
           AND (backoff_until IS NULL OR backoff_until <= now())
           AND (window_started_at <= now() - interval '1 hour' OR requests_in_window < $2)
         RETURNING requests_in_window",
    )
    .bind(provider)
    .bind(requests_per_hour)
    .fetch_optional(pool)
    .await?;
    Ok(claimed.is_some())
}

/// A good answer ends the backoff.
pub async fn record_feed_success(pool: &PgPool, provider: &str) -> Result<(), DbError> {
    sqlx::query(
        "UPDATE feed_state SET consecutive_failures = 0, backoff_until = NULL, last_status = 'ok', updated_at = now()
         WHERE provider = $1",
    )
    .bind(provider)
    .execute(pool)
    .await?;
    Ok(())
}

/// A failure (rate limit, server error, transport error) puts the provider in exponential backoff with jitter,
/// capped at six hours; a `Retry-After` from the provider is honoured when it asks for longer. `status` is a short fixed description, never a response body.
pub async fn record_feed_failure(
    pool: &PgPool,
    provider: &str,
    status: &str,
    retry_after_seconds: Option<u64>,
) -> Result<(), DbError> {
    let retry_after = retry_after_seconds.map_or(0.0, |seconds| {
        seconds.min(MAX_BACKOFF_SECONDS as u64) as f64
    });
    let status: String = status.chars().take(MAX_STATUS_CHARS).collect();
    sqlx::query(
        "UPDATE feed_state SET
             consecutive_failures = consecutive_failures + 1,
             backoff_until = now() + make_interval(secs => GREATEST($6::float8,
                 LEAST($2::float8, $3::float8 * power(2, LEAST(consecutive_failures, $4)))
                 * (0.75 + random() * 0.25))),
             last_status = $5, updated_at = now()
         WHERE provider = $1",
    )
    .bind(provider)
    .bind(MAX_BACKOFF_SECONDS as f64)
    .bind(BASE_BACKOFF_SECONDS as f64)
    .bind(MAX_BACKOFF_EXPONENT)
    .bind(status)
    .bind(retry_after)
    .execute(pool)
    .await?;
    Ok(())
}

#[derive(Debug, Clone, sqlx::FromRow)]
pub struct FeedState {
    pub requests_in_window: i32,
    pub consecutive_failures: i32,
    pub backoff_active: bool,
}

pub async fn feed_state(pool: &PgPool, provider: &str) -> Result<Option<FeedState>, DbError> {
    Ok(sqlx::query_as(
        "SELECT requests_in_window, consecutive_failures,
                COALESCE(backoff_until > now(), false) AS backoff_active
         FROM feed_state WHERE provider = $1",
    )
    .bind(provider)
    .fetch_optional(pool)
    .await?)
}

pub async fn cursor(
    connection: &mut PgConnection,
    project_id: i64,
    provider: &str,
    asset_id: i64,
) -> Result<Option<Value>, DbError> {
    Ok(sqlx::query_scalar(
        "SELECT cursor FROM provider_cursors WHERE project_id = $1 AND provider = $2 AND asset_id = $3",
    )
    .bind(project_id)
    .bind(provider)
    .bind(asset_id)
    .fetch_optional(connection)
    .await?)
}

pub async fn save_cursor(
    connection: &mut PgConnection,
    project_id: i64,
    provider: &str,
    asset_id: i64,
    cursor: &Value,
) -> Result<(), DbError> {
    sqlx::query(
        "INSERT INTO provider_cursors (project_id, provider, asset_id, cursor) VALUES ($1, $2, $3, $4)
         ON CONFLICT (project_id, provider, asset_id) DO UPDATE SET cursor = EXCLUDED.cursor, updated_at = now()",
    )
    .bind(project_id)
    .bind(provider)
    .bind(asset_id)
    .bind(cursor)
    .execute(connection)
    .await?;
    Ok(())
}

#[derive(Debug, Clone)]
pub struct NewSighting<'a> {
    pub asset_id: i64,
    pub tbs_sha256: &'a [u8],
    pub cert_sha256: Option<&'a [u8]>,
    pub names: &'a [String],
    pub other_names: i32,
    pub wildcard: bool,
    pub issuer: Option<&'a str>,
    pub not_before_epoch: Option<i64>,
    pub not_after_epoch: Option<i64>,
    pub source: &'a str,
}

/// Stores a sighting unless the project already has one for this certificate (same TBS hash). `None` means it was
/// already known.
pub async fn insert_sighting(
    connection: &mut PgConnection,
    project_id: i64,
    sighting: &NewSighting<'_>,
) -> Result<Option<i64>, DbError> {
    Ok(sqlx::query_scalar(
        "INSERT INTO cert_sightings
             (project_id, asset_id, tbs_sha256, cert_sha256, names, other_names, wildcard, issuer,
              not_before, not_after, source)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, to_timestamp($9::float8), to_timestamp($10::float8), $11)
         ON CONFLICT (project_id, tbs_sha256) DO NOTHING
         RETURNING id",
    )
    .bind(project_id)
    .bind(sighting.asset_id)
    .bind(sighting.tbs_sha256)
    .bind(sighting.cert_sha256)
    .bind(sighting.names)
    .bind(sighting.other_names)
    .bind(sighting.wildcard)
    .bind(sighting.issuer)
    .bind(sighting.not_before_epoch.map(|epoch| epoch as f64))
    .bind(sighting.not_after_epoch.map(|epoch| epoch as f64))
    .bind(sighting.source)
    .fetch_optional(connection)
    .await?)
}

#[derive(Debug, Clone, sqlx::FromRow)]
pub struct SightingRow {
    pub root: String,
    pub names: Vec<String>,
    pub other_names: i32,
    pub wildcard: bool,
    pub issuer: Option<String>,
    pub not_after: Option<String>,
    pub first_seen_at: String,
}

pub async fn recent_sightings(
    pool: &PgPool,
    project_id: i64,
    limit: i64,
) -> Result<Vec<SightingRow>, DbError> {
    Ok(sqlx::query_as(
        "SELECT a.value AS root, c.names, c.other_names, c.wildcard, c.issuer,
                c.not_after::text AS not_after, c.first_seen_at::text AS first_seen_at
         FROM cert_sightings c JOIN assets a ON a.project_id = c.project_id AND a.id = c.asset_id
         WHERE c.project_id = $1 ORDER BY c.first_seen_at DESC, c.id DESC LIMIT $2",
    )
    .bind(project_id)
    .bind(limit)
    .fetch_all(pool)
    .await?)
}

#[derive(Debug, Clone, sqlx::FromRow)]
pub struct DnsChangeRow {
    pub kind: String,
    pub host: Option<String>,
    pub title: String,
    pub created_at: String,
}

/// Recent DNS change events of the project (changed records and dangling CNAMEs), newest first.
pub async fn recent_dns_changes(
    pool: &PgPool,
    project_id: i64,
    limit: i64,
) -> Result<Vec<DnsChangeRow>, DbError> {
    Ok(sqlx::query_as(
        "SELECT e.kind, a.value AS host, e.title, e.created_at::text AS created_at
         FROM change_events e LEFT JOIN assets a ON a.project_id = e.project_id AND a.id = e.asset_id
         WHERE e.project_id = $1 AND e.kind IN ('dns_changed', 'dns_dangling_cname')
         ORDER BY e.created_at DESC, e.id DESC LIMIT $2",
    )
    .bind(project_id)
    .bind(limit)
    .fetch_all(pool)
    .await?)
}

/// Writes a monitoring change event (`ct_new_name`, `dns_changed`, `dns_dangling_cname`). The alerts work reads
/// these rows. `title` is cut to the column's limit.
pub async fn record_event(
    connection: &mut PgConnection,
    project_id: i64,
    kind: &str,
    asset_id: i64,
    severity: i16,
    title: &str,
    detail: &Value,
) -> Result<(), DbError> {
    let title: String = title.chars().take(MAX_TITLE_CHARS).collect();
    sqlx::query(
        "INSERT INTO change_events (project_id, kind, asset_id, severity, title, detail)
         VALUES ($1, $2, $3, $4, $5, $6)",
    )
    .bind(project_id)
    .bind(kind)
    .bind(asset_id)
    .bind(severity)
    .bind(title)
    .bind(detail)
    .execute(connection)
    .await?;
    Ok(())
}
