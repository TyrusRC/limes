//! Alert integrations, rules, in-app notifications and the delivery outbox.
//!
//! Secrets are stored as SecretBox ciphertext; nothing in this module can read one back into a view type. Only the
//! delivery worker calls [`integration_for_delivery`], which returns the ciphertext for it to open.

use crate::DbError;
use serde_json::Value;
use sqlx::{PgConnection, PgPool};

pub const MAX_INTEGRATIONS_PER_PROJECT: i64 = 50;
pub const MAX_RULES_PER_PROJECT: i64 = 100;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IntegrationKind {
    Webhook,
    Slack,
    Jira,
    Email,
}

impl IntegrationKind {
    pub const ALL: [Self; 4] = [Self::Webhook, Self::Slack, Self::Jira, Self::Email];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Webhook => "webhook",
            Self::Slack => "slack",
            Self::Jira => "jira",
            Self::Email => "email",
        }
    }

    pub fn parse(text: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|kind| kind.as_str() == text)
    }
}

/// What a page may show about an integration: whether a secret exists and its last four characters.
#[derive(Debug, Clone)]
pub struct Integration {
    pub id: i64,
    pub kind: String,
    pub name: String,
    pub config: Value,
    pub is_set: bool,
    pub secret_last4: Option<String>,
    pub created_at: String,
    pub last_delivery_status: Option<String>,
    pub last_error_code: Option<String>,
}

#[derive(sqlx::FromRow)]
struct IntegrationRow {
    id: i64,
    kind: String,
    name: String,
    config: Value,
    secret_last4: Option<String>,
    created_at: String,
    last_delivery_status: Option<String>,
    last_error_code: Option<String>,
}

impl From<IntegrationRow> for Integration {
    fn from(row: IntegrationRow) -> Self {
        Self {
            id: row.id,
            kind: row.kind,
            name: row.name,
            config: row.config,
            is_set: row.secret_last4.is_some(),
            secret_last4: row.secret_last4,
            created_at: row.created_at,
            last_delivery_status: row.last_delivery_status,
            last_error_code: row.last_error_code,
        }
    }
}

const INTEGRATION_COLUMNS: &str =
    "i.id, i.kind, i.name, i.config, i.secret_last4, i.created_at::text AS created_at,
        last.status AS last_delivery_status, last.last_error_code";
const LAST_DELIVERY_LATERAL: &str = "LEFT JOIN LATERAL (
        SELECT status, last_error_code FROM deliveries d
        WHERE d.integration_id = i.id ORDER BY d.created_at DESC, d.id DESC LIMIT 1) last ON true";

/// Creates an integration without its secret; the caller seals the secret with the new id in the same
/// transaction (`set_integration_secret`), so the ciphertext is bound to its row.
pub async fn create_integration(
    connection: &mut PgConnection,
    project_id: i64,
    kind: IntegrationKind,
    name: &str,
    config: &Value,
    created_by: i64,
) -> Result<i64, DbError> {
    let count: i64 =
        sqlx::query_scalar("SELECT count(*) FROM alert_integrations WHERE project_id = $1")
            .bind(project_id)
            .fetch_one(&mut *connection)
            .await?;
    if count >= MAX_INTEGRATIONS_PER_PROJECT {
        return Err(DbError::Invalid);
    }
    Ok(sqlx::query_scalar(
        "INSERT INTO alert_integrations (project_id, kind, name, config, created_by)
         VALUES ($1, $2, $3, $4, $5) RETURNING id",
    )
    .bind(project_id)
    .bind(kind.as_str())
    .bind(name)
    .bind(config)
    .bind(created_by)
    .fetch_one(connection)
    .await?)
}

pub async fn set_integration_secret(
    connection: &mut PgConnection,
    project_id: i64,
    integration_id: i64,
    ciphertext: &[u8],
    last4: &str,
) -> Result<(), DbError> {
    let result = sqlx::query(
        "UPDATE alert_integrations SET secret = $3, secret_last4 = $4 WHERE project_id = $1 AND id = $2",
    )
    .bind(project_id)
    .bind(integration_id)
    .bind(ciphertext)
    .bind(last4)
    .execute(connection)
    .await?;
    if result.rows_affected() == 0 {
        return Err(DbError::Invalid);
    }
    Ok(())
}

pub async fn list_integrations(
    pool: &PgPool,
    project_id: i64,
) -> Result<Vec<Integration>, DbError> {
    let sql = format!(
        "SELECT {INTEGRATION_COLUMNS} FROM alert_integrations i {LAST_DELIVERY_LATERAL}
         WHERE i.project_id = $1 ORDER BY i.name"
    );
    let rows: Vec<IntegrationRow> = sqlx::query_as(sqlx::AssertSqlSafe(sql))
        .bind(project_id)
        .fetch_all(pool)
        .await?;
    Ok(rows.into_iter().map(Integration::from).collect())
}

pub async fn find_integration(
    pool: &PgPool,
    project_id: i64,
    integration_id: i64,
) -> Result<Option<Integration>, DbError> {
    let sql = format!(
        "SELECT {INTEGRATION_COLUMNS} FROM alert_integrations i {LAST_DELIVERY_LATERAL}
         WHERE i.project_id = $1 AND i.id = $2"
    );
    let row: Option<IntegrationRow> = sqlx::query_as(sqlx::AssertSqlSafe(sql))
        .bind(project_id)
        .bind(integration_id)
        .fetch_optional(pool)
        .await?;
    Ok(row.map(Integration::from))
}

/// Deletes the integration; its rules and deliveries go with it. `false` when it is not in this project.
pub async fn delete_integration(
    pool: &PgPool,
    project_id: i64,
    integration_id: i64,
) -> Result<bool, DbError> {
    let result = sqlx::query("DELETE FROM alert_integrations WHERE project_id = $1 AND id = $2")
        .bind(project_id)
        .bind(integration_id)
        .execute(pool)
        .await?;
    Ok(result.rows_affected() > 0)
}

#[derive(Debug, Clone)]
pub struct Rule {
    pub id: i64,
    pub name: String,
    pub min_severity: i16,
    pub event_kinds: Vec<String>,
    pub integration_id: Option<i64>,
    pub integration_name: Option<String>,
    pub enabled: bool,
    pub digest_mode: String,
}

#[derive(sqlx::FromRow)]
struct RuleRow {
    id: i64,
    name: String,
    min_severity: i16,
    event_kinds: Vec<String>,
    integration_id: Option<i64>,
    integration_name: Option<String>,
    enabled: bool,
    digest_mode: String,
}

pub struct NewRule<'a> {
    pub name: &'a str,
    pub min_severity: i16,
    pub event_kinds: &'a [String],
    pub integration_id: Option<i64>,
    pub digest_mode: &'a str,
}

/// An integration of another project, a digest rule for the in-app channel and the like are `DbError::Invalid`
/// (the composite foreign key and the check constraint say so).
pub async fn create_rule(
    pool: &PgPool,
    project_id: i64,
    rule: &NewRule<'_>,
    created_by: i64,
) -> Result<i64, DbError> {
    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM alert_rules WHERE project_id = $1")
        .bind(project_id)
        .fetch_one(pool)
        .await?;
    if count >= MAX_RULES_PER_PROJECT {
        return Err(DbError::Invalid);
    }
    Ok(sqlx::query_scalar(
        "INSERT INTO alert_rules (project_id, name, min_severity, event_kinds, integration_id, digest_mode, created_by)
         VALUES ($1, $2, $3, $4, $5, $6, $7) RETURNING id",
    )
    .bind(project_id)
    .bind(rule.name)
    .bind(rule.min_severity)
    .bind(rule.event_kinds)
    .bind(rule.integration_id)
    .bind(rule.digest_mode)
    .bind(created_by)
    .fetch_one(pool)
    .await?)
}

pub async fn list_rules(pool: &PgPool, project_id: i64) -> Result<Vec<Rule>, DbError> {
    let rows: Vec<RuleRow> = sqlx::query_as(
        "SELECT r.id, r.name, r.min_severity, r.event_kinds, r.integration_id, i.name AS integration_name,
                r.enabled, r.digest_mode
         FROM alert_rules r
         LEFT JOIN alert_integrations i ON i.project_id = r.project_id AND i.id = r.integration_id
         WHERE r.project_id = $1 ORDER BY r.id",
    )
    .bind(project_id)
    .fetch_all(pool)
    .await?;
    Ok(rows
        .into_iter()
        .map(|row| Rule {
            id: row.id,
            name: row.name,
            min_severity: row.min_severity,
            event_kinds: row.event_kinds,
            integration_id: row.integration_id,
            integration_name: row.integration_name,
            enabled: row.enabled,
            digest_mode: row.digest_mode,
        })
        .collect())
}

pub async fn set_rule_enabled(
    pool: &PgPool,
    project_id: i64,
    rule_id: i64,
    enabled: bool,
) -> Result<bool, DbError> {
    let result =
        sqlx::query("UPDATE alert_rules SET enabled = $3 WHERE project_id = $1 AND id = $2")
            .bind(project_id)
            .bind(rule_id)
            .bind(enabled)
            .execute(pool)
            .await?;
    Ok(result.rows_affected() > 0)
}

pub async fn delete_rule(pool: &PgPool, project_id: i64, rule_id: i64) -> Result<bool, DbError> {
    let result = sqlx::query("DELETE FROM alert_rules WHERE project_id = $1 AND id = $2")
        .bind(project_id)
        .bind(rule_id)
        .execute(pool)
        .await?;
    Ok(result.rows_affected() > 0)
}

/// The distinct event kinds the project has produced, for the rule form.
pub async fn known_event_kinds(pool: &PgPool, project_id: i64) -> Result<Vec<String>, DbError> {
    Ok(sqlx::query_scalar(
        "SELECT DISTINCT kind FROM change_events WHERE project_id = $1 ORDER BY kind LIMIT 100",
    )
    .bind(project_id)
    .fetch_all(pool)
    .await?)
}

#[derive(Debug, Clone, sqlx::FromRow)]
pub struct Notification {
    pub id: i64,
    pub title: String,
    pub severity: i16,
    pub kind: String,
    pub asset_id: Option<i64>,
    pub finding_id: Option<i64>,
    pub created_at: String,
    pub is_read: bool,
}

const MAX_NOTIFICATIONS_SHOWN: i64 = 100;

pub async fn list_notifications(
    pool: &PgPool,
    project_id: i64,
    user_id: i64,
) -> Result<Vec<Notification>, DbError> {
    Ok(sqlx::query_as(
        "SELECT n.id, n.title, n.severity, e.kind, e.asset_id, e.finding_id, n.created_at::text AS created_at,
                (r.user_id IS NOT NULL) AS is_read
         FROM in_app_notifications n
         JOIN change_events e ON e.project_id = n.project_id AND e.id = n.event_id
         LEFT JOIN notification_reads r ON r.notification_id = n.id AND r.user_id = $2
         WHERE n.project_id = $1 ORDER BY n.id DESC LIMIT $3",
    )
    .bind(project_id)
    .bind(user_id)
    .bind(MAX_NOTIFICATIONS_SHOWN)
    .fetch_all(pool)
    .await?)
}

pub async fn unread_count(pool: &PgPool, project_id: i64, user_id: i64) -> Result<i64, DbError> {
    Ok(sqlx::query_scalar(
        "SELECT count(*) FROM in_app_notifications n
         WHERE n.project_id = $1
           AND NOT EXISTS (SELECT 1 FROM notification_reads r WHERE r.notification_id = n.id AND r.user_id = $2)",
    )
    .bind(project_id)
    .bind(user_id)
    .fetch_one(pool)
    .await?)
}

/// Marks one notification of this project read for this user. `false` when it is not in the project.
pub async fn mark_read(
    pool: &PgPool,
    project_id: i64,
    user_id: i64,
    notification_id: i64,
) -> Result<bool, DbError> {
    let exists: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM in_app_notifications WHERE project_id = $1 AND id = $2)",
    )
    .bind(project_id)
    .bind(notification_id)
    .fetch_one(pool)
    .await?;
    if !exists {
        return Ok(false);
    }
    sqlx::query(
        "INSERT INTO notification_reads (project_id, notification_id, user_id) VALUES ($1, $2, $3)
         ON CONFLICT DO NOTHING",
    )
    .bind(project_id)
    .bind(notification_id)
    .bind(user_id)
    .execute(pool)
    .await?;
    Ok(true)
}

pub async fn mark_all_read(pool: &PgPool, project_id: i64, user_id: i64) -> Result<u64, DbError> {
    let result = sqlx::query(
        "INSERT INTO notification_reads (project_id, notification_id, user_id)
         SELECT n.project_id, n.id, $2 FROM in_app_notifications n WHERE n.project_id = $1
         ON CONFLICT DO NOTHING",
    )
    .bind(project_id)
    .bind(user_id)
    .execute(pool)
    .await?;
    Ok(result.rows_affected())
}

/// Queues a test message for one integration of the project, delivered by the worker like any other.
/// `false` when the integration is not in this project.
pub async fn enqueue_test_delivery(
    connection: &mut PgConnection,
    project_id: i64,
    integration_id: i64,
) -> Result<bool, DbError> {
    let delivery_id: Option<i64> = sqlx::query_scalar(
        "INSERT INTO deliveries (project_id, integration_id, kind)
         SELECT project_id, id, 'test' FROM alert_integrations WHERE project_id = $1 AND id = $2
         RETURNING id",
    )
    .bind(project_id)
    .bind(integration_id)
    .fetch_optional(&mut *connection)
    .await?;
    let Some(delivery_id) = delivery_id else {
        return Ok(false);
    };
    enqueue_delivery_job(connection, project_id, delivery_id, 0).await?;
    Ok(true)
}

/// Queues the delivery job (one active job per delivery) and wakes the workers when the transaction commits.
pub async fn enqueue_delivery_job(
    connection: &mut PgConnection,
    project_id: i64,
    delivery_id: i64,
    delay_seconds: i32,
) -> Result<(), DbError> {
    sqlx::query(
        "WITH queued AS (
             INSERT INTO jobs (queue, kind, payload, project_id, max_attempts, dedupe_key, run_at)
             VALUES ('io', 'notify.deliver', jsonb_build_object('delivery_id', $2::bigint), $1, 3,
                     'notify.deliver:' || $2, now() + make_interval(secs => $3))
             ON CONFLICT (dedupe_key) WHERE dedupe_key IS NOT NULL AND status IN ('queued', 'running') DO NOTHING)
         SELECT pg_notify('limes_jobs', 'io')",
    )
    .bind(project_id)
    .bind(delivery_id)
    .bind(f64::from(delay_seconds))
    .execute(connection)
    .await?;
    Ok(())
}

/// A delivery as the worker needs it. The integration's ciphertext comes with it, so only the worker's code path
/// can open the secret.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct DeliveryWork {
    pub id: i64,
    pub project_id: i64,
    pub integration_id: i64,
    pub kind: String,
    pub status: String,
    pub attempts: i32,
    pub event_id: Option<i64>,
    pub report_run_id: Option<i64>,
    pub rule_id: Option<i64>,
    pub digest_from: Option<String>,
    pub digest_to: Option<String>,
    pub integration_kind: String,
    pub config: Value,
    pub secret: Option<Vec<u8>>,
}

pub async fn delivery_for_work(
    pool: &PgPool,
    delivery_id: i64,
) -> Result<Option<DeliveryWork>, DbError> {
    Ok(sqlx::query_as(
        "SELECT d.id, d.project_id, d.integration_id, d.kind, d.status, d.attempts, d.event_id, d.report_run_id,
                d.rule_id, d.digest_from::text AS digest_from, d.digest_to::text AS digest_to,
                i.kind AS integration_kind, i.config, i.secret
         FROM deliveries d
         JOIN alert_integrations i ON i.project_id = d.project_id AND i.id = d.integration_id
         WHERE d.id = $1",
    )
    .bind(delivery_id)
    .fetch_optional(pool)
    .await?)
}

pub async fn mark_delivery_sent(
    connection: &mut PgConnection,
    delivery_id: i64,
) -> Result<(), DbError> {
    sqlx::query(
        "UPDATE deliveries SET status = 'sent', attempts = attempts + 1, sent_at = now(), last_error_code = NULL
         WHERE id = $1",
    )
    .bind(delivery_id)
    .execute(connection)
    .await?;
    Ok(())
}

/// Records a failed attempt. `retry_in_seconds` of `None` gives up (status `failed`).
pub async fn mark_delivery_failed(
    connection: &mut PgConnection,
    delivery_id: i64,
    error_code: &str,
    retry_in_seconds: Option<i32>,
) -> Result<(), DbError> {
    sqlx::query(
        "UPDATE deliveries SET attempts = attempts + 1, last_error_code = $2,
             status = CASE WHEN $3::float8 IS NULL THEN 'failed' ELSE 'retrying' END,
             next_attempt_at = now() + make_interval(secs => COALESCE($3::float8, 0))
         WHERE id = $1",
    )
    .bind(delivery_id)
    .bind(error_code)
    .bind(retry_in_seconds.map(f64::from))
    .execute(connection)
    .await?;
    Ok(())
}

/// Postpones a delivery without counting an attempt (the per-integration send cap was reached).
pub async fn defer_delivery(
    connection: &mut PgConnection,
    delivery_id: i64,
    delay_seconds: i32,
) -> Result<(), DbError> {
    sqlx::query(
        "UPDATE deliveries SET status = 'retrying', last_error_code = 'rate_limited',
             next_attempt_at = now() + make_interval(secs => $2) WHERE id = $1",
    )
    .bind(delivery_id)
    .bind(f64::from(delay_seconds))
    .execute(connection)
    .await?;
    Ok(())
}

/// Messages sent through this integration in the last hour (the cap is checked against this).
pub async fn sent_in_last_hour(pool: &PgPool, integration_id: i64) -> Result<i64, DbError> {
    Ok(sqlx::query_scalar(
        "SELECT count(*) FROM deliveries WHERE integration_id = $1 AND status = 'sent'
           AND sent_at > now() - interval '1 hour'",
    )
    .bind(integration_id)
    .fetch_one(pool)
    .await?)
}

/// What the worker may put in a message about an event: ids, kind, severity, title and the project slug. The
/// `detail` column is deliberately not selected.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct EventSummary {
    pub id: i64,
    pub kind: String,
    pub severity: i16,
    pub title: String,
    pub asset_id: Option<i64>,
    pub finding_id: Option<i64>,
    pub created_at: String,
    pub project_slug: String,
}

pub async fn event_summary(
    pool: &PgPool,
    project_id: i64,
    event_id: i64,
) -> Result<Option<EventSummary>, DbError> {
    Ok(sqlx::query_as(
        "SELECT e.id, e.kind, e.severity, e.title, e.asset_id, e.finding_id,
                to_char(e.created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"') AS created_at,
                p.slug AS project_slug
         FROM change_events e JOIN projects p ON p.id = e.project_id
         WHERE e.project_id = $1 AND e.id = $2",
    )
    .bind(project_id)
    .bind(event_id)
    .fetch_optional(pool)
    .await?)
}

const MAX_DIGEST_EVENTS: i64 = 200;

/// The events a daily rule matches in `[from, to)`, newest first, capped. Also returns the total matched.
pub async fn digest_events(
    pool: &PgPool,
    project_id: i64,
    rule_id: i64,
    from: &str,
    to: &str,
) -> Result<(Vec<EventSummary>, i64), DbError> {
    let events = sqlx::query_as(
        "SELECT e.id, e.kind, e.severity, e.title, e.asset_id, e.finding_id,
                to_char(e.created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"') AS created_at,
                p.slug AS project_slug
         FROM alert_rules r
         JOIN change_events e ON e.project_id = r.project_id AND alert_rule_matches(r, e)
         JOIN projects p ON p.id = e.project_id
         WHERE r.project_id = $1 AND r.id = $2 AND e.created_at >= $3::timestamptz AND e.created_at < $4::timestamptz
         ORDER BY e.id DESC LIMIT $5",
    )
    .bind(project_id)
    .bind(rule_id)
    .bind(from)
    .bind(to)
    .bind(MAX_DIGEST_EVENTS)
    .fetch_all(pool)
    .await?;
    let total = sqlx::query_scalar(
        "SELECT count(*) FROM alert_rules r
         JOIN change_events e ON e.project_id = r.project_id AND alert_rule_matches(r, e)
         WHERE r.project_id = $1 AND r.id = $2 AND e.created_at >= $3::timestamptz AND e.created_at < $4::timestamptz",
    )
    .bind(project_id)
    .bind(rule_id)
    .bind(from)
    .bind(to)
    .fetch_one(pool)
    .await?;
    Ok((events, total))
}

/// Daily rules whose last digest is more than a day old: `(project_id, rule_id)`.
pub async fn rules_due_for_digest(pool: &PgPool) -> Result<Vec<(i64, i64)>, DbError> {
    Ok(sqlx::query_as(
        "SELECT project_id, id FROM alert_rules
         WHERE enabled AND digest_mode = 'daily' AND integration_id IS NOT NULL
           AND last_digest_at <= now() - interval '1 day'",
    )
    .fetch_all(pool)
    .await?)
}

/// Closes the digest window of a due rule: advances `last_digest_at` and, when events matched, creates the digest
/// delivery and its job, all in the caller's transaction. Returns the delivery id when one was created.
pub async fn close_digest_window(
    connection: &mut PgConnection,
    project_id: i64,
    rule_id: i64,
) -> Result<Option<i64>, DbError> {
    let window: Option<(String, String, i64)> = sqlx::query_as(
        "UPDATE alert_rules SET last_digest_at = now()
         FROM (SELECT id, last_digest_at FROM alert_rules
               WHERE project_id = $1 AND id = $2 AND enabled AND digest_mode = 'daily'
                 AND integration_id IS NOT NULL AND last_digest_at <= now() - interval '1 day'
               FOR UPDATE) old
         WHERE alert_rules.id = old.id
         RETURNING old.last_digest_at::text, alert_rules.last_digest_at::text, alert_rules.integration_id",
    )
    .bind(project_id)
    .bind(rule_id)
    .fetch_optional(&mut *connection)
    .await?;
    let Some((from, to, integration_id)) = window else {
        return Ok(None);
    };
    let has_events: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM alert_rules r
                        JOIN change_events e ON e.project_id = r.project_id AND alert_rule_matches(r, e)
                        WHERE r.project_id = $1 AND r.id = $2
                          AND e.created_at >= $3::timestamptz AND e.created_at < $4::timestamptz)",
    )
    .bind(project_id)
    .bind(rule_id)
    .bind(&from)
    .bind(&to)
    .fetch_one(&mut *connection)
    .await?;
    if !has_events {
        return Ok(None);
    }
    let delivery_id: i64 = sqlx::query_scalar(
        "INSERT INTO deliveries (project_id, integration_id, rule_id, kind, digest_from, digest_to)
         VALUES ($1, $2, $3, 'digest', $4::timestamptz, $5::timestamptz) RETURNING id",
    )
    .bind(project_id)
    .bind(integration_id)
    .bind(rule_id)
    .bind(&from)
    .bind(&to)
    .fetch_one(&mut *connection)
    .await?;
    enqueue_delivery_job(connection, project_id, delivery_id, 0).await?;
    Ok(Some(delivery_id))
}

/// Deliveries that are due but have no active job (a crash between commit and enqueue cannot happen, but a job
/// can end `dead`): queues one for each. Returns how many.
pub async fn requeue_orphaned_deliveries(pool: &PgPool) -> Result<u64, DbError> {
    let result = sqlx::query(
        "INSERT INTO jobs (queue, kind, payload, project_id, max_attempts, dedupe_key)
         SELECT 'io', 'notify.deliver', jsonb_build_object('delivery_id', d.id), d.project_id, 3,
                'notify.deliver:' || d.id
         FROM deliveries d
         WHERE d.status IN ('pending', 'retrying') AND d.next_attempt_at <= now() - interval '10 minutes'
         ON CONFLICT (dedupe_key) WHERE dedupe_key IS NOT NULL AND status IN ('queued', 'running') DO NOTHING",
    )
    .execute(pool)
    .await?;
    Ok(result.rows_affected())
}
