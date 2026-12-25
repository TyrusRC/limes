//! Alert integrations, rules, in-app notifications and the delivery outbox.
//!
//! Secrets are stored as SecretBox ciphertext; nothing in this module can read one back into a view type. Only the
//! delivery worker calls [`integration_for_delivery`], which returns the ciphertext for it to open.

use crate::DbError;
use serde_json::Value;
use sqlx::{PgConnection, PgPool};

pub const MAX_INTEGRATIONS_PER_PROJECT: i64 = 50;
pub const MAX_RULES_PER_PROJECT: i64 = 100;
/// Every kind of change event Limes writes, for choosing what a rule reacts to. A new kind belongs here, and its
/// wording in the web layer's `filters`.
pub const EVENT_KINDS: [&str; 16] = [
    "finding.new",
    "finding.regressed",
    "finding.fixed",
    "finding.waived",
    "finding.false_positive",
    "finding.reopened",
    "asset_discovered",
    "ct_new_name",
    "dns_changed",
    "dns_dangling_cname",
    "fact_new",
    "fact_changed",
    "fact_removed",
    "lookalike_found",
    "leaks_found",
    "vendor_change",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IntegrationKind {
    Webhook,
    Slack,
    Teams,
    Jira,
    Email,
    Github,
    Gitlab,
    AzureDevops,
}

impl IntegrationKind {
    pub const ALL: [Self; 8] = [
        Self::Webhook,
        Self::Slack,
        Self::Teams,
        Self::Jira,
        Self::Email,
        Self::Github,
        Self::Gitlab,
        Self::AzureDevops,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Webhook => "webhook",
            Self::Slack => "slack",
            Self::Teams => "teams",
            Self::Jira => "jira",
            Self::Email => "email",
            Self::Github => "github",
            Self::Gitlab => "gitlab",
            Self::AzureDevops => "azure_devops",
        }
    }

    pub fn parse(text: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|kind| kind.as_str() == text)
    }

    /// Opens an issue per new finding instead of sending messages.
    pub fn is_tracker(self) -> bool {
        matches!(self, Self::Github | Self::Gitlab | Self::AzureDevops)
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
    is_set: bool,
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
            is_set: row.is_set,
            secret_last4: row.secret_last4,
            created_at: row.created_at,
            last_delivery_status: row.last_delivery_status,
            last_error_code: row.last_error_code,
        }
    }
}

const INTEGRATION_COLUMNS: &str =
    "i.id, i.kind, i.name, i.config, i.secret IS NOT NULL AS is_set, i.secret_last4, i.created_at::text AS created_at,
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
    last4: Option<&str>,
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

/// An integration as the edit form needs it, locked until the caller's transaction ends.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct StoredIntegration {
    pub kind: String,
    pub name: String,
    pub config: Value,
    pub secret: Option<Vec<u8>>,
}

pub async fn integration_for_update(
    connection: &mut PgConnection,
    project_id: i64,
    integration_id: i64,
) -> Result<Option<StoredIntegration>, DbError> {
    Ok(sqlx::query_as(
        "SELECT kind, name, config, secret FROM alert_integrations WHERE project_id = $1 AND id = $2 FOR UPDATE",
    )
    .bind(project_id)
    .bind(integration_id)
    .fetch_optional(connection)
    .await?)
}

/// Changes the name and settings; the secret is changed with [`set_integration_secret`], or kept.
pub async fn update_integration(
    connection: &mut PgConnection,
    project_id: i64,
    integration_id: i64,
    name: &str,
    config: &Value,
) -> Result<(), DbError> {
    sqlx::query(
        "UPDATE alert_integrations SET name = $3, config = $4 WHERE project_id = $1 AND id = $2",
    )
    .bind(project_id)
    .bind(integration_id)
    .bind(name)
    .bind(config)
    .execute(connection)
    .await?;
    Ok(())
}

/// Records that an issue is about to be opened; does nothing if this tracker already has a row for the finding.
/// `true` when the row is new, so that no request can have been made for it yet.
pub async fn claim_finding_issue(
    pool: &PgPool,
    project_id: i64,
    integration_id: i64,
    finding_id: i64,
) -> Result<bool, DbError> {
    let result = sqlx::query(
        "INSERT INTO finding_issues (project_id, integration_id, finding_id) VALUES ($1, $2, $3)
         ON CONFLICT (integration_id, finding_id) DO NOTHING",
    )
    .bind(project_id)
    .bind(integration_id)
    .bind(finding_id)
    .execute(pool)
    .await?;
    Ok(result.rows_affected() == 1)
}

#[derive(Debug, Clone, sqlx::FromRow)]
pub struct IssueClaim {
    pub id: i64,
    pub reference: String,
    pub issue_url: Option<String>,
    /// An hour before the claim, to allow for the tracker's clock.
    pub since: String,
}

/// Locks the claim until the caller's transaction ends; `None` while another worker holds it.
pub async fn lock_finding_issue(
    connection: &mut PgConnection,
    integration_id: i64,
    finding_id: i64,
) -> Result<Option<IssueClaim>, DbError> {
    Ok(sqlx::query_as(
        "SELECT id, ref::text AS reference, issue_url,
                to_char((created_at - interval '1 hour') AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"') AS since
         FROM finding_issues WHERE integration_id = $1 AND finding_id = $2 FOR UPDATE SKIP LOCKED",
    )
    .bind(integration_id)
    .bind(finding_id)
    .fetch_optional(connection)
    .await?)
}

pub async fn set_issue_url(
    connection: &mut PgConnection,
    claim_id: i64,
    issue_url: &str,
) -> Result<(), DbError> {
    sqlx::query("UPDATE finding_issues SET issue_url = $2 WHERE id = $1")
        .bind(claim_id)
        .bind(issue_url)
        .execute(connection)
        .await?;
    Ok(())
}

/// The trackers that gave up opening an issue for a finding: the tracker's name and the error code.
pub async fn failed_finding_issues(
    pool: &PgPool,
    project_id: i64,
    finding_id: i64,
) -> Result<Vec<(String, Option<String>)>, DbError> {
    Ok(sqlx::query_as(
        "SELECT i.name, d.last_error_code
         FROM change_events e
         JOIN deliveries d ON d.project_id = e.project_id AND d.event_id = e.id AND d.status = 'failed'
         JOIN alert_integrations i ON i.project_id = d.project_id AND i.id = d.integration_id
         WHERE e.project_id = $1 AND e.finding_id = $2 AND i.kind IN ('github', 'gitlab', 'azure_devops')
           AND NOT EXISTS (SELECT 1 FROM finding_issues f
                           WHERE f.integration_id = i.id AND f.finding_id = e.finding_id
                             AND f.issue_url IS NOT NULL)
         ORDER BY d.id",
    )
    .bind(project_id)
    .bind(finding_id)
    .fetch_all(pool)
    .await?)
}

/// The addresses of the issues opened for a finding, oldest first.
pub async fn finding_issue_urls(
    pool: &PgPool,
    project_id: i64,
    finding_id: i64,
) -> Result<Vec<String>, DbError> {
    Ok(sqlx::query_scalar(
        "SELECT issue_url FROM finding_issues
         WHERE project_id = $1 AND finding_id = $2 AND issue_url IS NOT NULL ORDER BY id",
    )
    .bind(project_id)
    .bind(finding_id)
    .fetch_all(pool)
    .await?)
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
        "INSERT INTO alert_rules (project_id, name, min_severity, event_kinds, integration_id, digest_mode, created_by,
                                  start_event_id)
         VALUES ($1, $2, $3, $4, $5, $6, $7,
                 COALESCE((SELECT max(id) FROM change_events WHERE project_id = $1), 0)) RETURNING id",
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

/// Like [`unread_count`], but stops counting at `cap`, so the cost stays bounded however many are unread.
pub async fn unread_count_up_to(
    pool: &PgPool,
    project_id: i64,
    user_id: i64,
    cap: i64,
) -> Result<i64, DbError> {
    Ok(sqlx::query_scalar(
        "SELECT count(*) FROM (
             SELECT 1 FROM in_app_notifications n
             WHERE n.project_id = $1
               AND NOT EXISTS (SELECT 1 FROM notification_reads r WHERE r.notification_id = n.id AND r.user_id = $2)
             LIMIT $3
         ) AS unread",
    )
    .bind(project_id)
    .bind(user_id)
    .bind(cap)
    .fetch_one(pool)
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

/// Test messages per integration per hour.
pub const TEST_MESSAGES_PER_HOUR: i64 = 5;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TestQueued {
    Queued,
    /// The integration is not in this project.
    NotFound,
    RateLimited,
}

/// Queues a test message for one integration of the project, delivered by the worker like any other. At most
/// [`TEST_MESSAGES_PER_HOUR`] per integration, so the button cannot be used to flood a channel.
pub async fn enqueue_test_delivery(
    connection: &mut PgConnection,
    project_id: i64,
    integration_id: i64,
) -> Result<TestQueued, DbError> {
    let recent: Option<i64> = sqlx::query_scalar(
        "SELECT (SELECT count(*) FROM deliveries d WHERE d.integration_id = i.id AND d.kind = 'test'
                   AND d.created_at > now() - interval '1 hour')
         FROM alert_integrations i WHERE i.project_id = $1 AND i.id = $2 FOR UPDATE",
    )
    .bind(project_id)
    .bind(integration_id)
    .fetch_optional(&mut *connection)
    .await?;
    match recent {
        None => return Ok(TestQueued::NotFound),
        Some(count) if count >= TEST_MESSAGES_PER_HOUR => return Ok(TestQueued::RateLimited),
        Some(_) => {}
    }
    let delivery_id: i64 = sqlx::query_scalar(
        "INSERT INTO deliveries (project_id, integration_id, kind) VALUES ($1, $2, 'test') RETURNING id",
    )
    .bind(project_id)
    .bind(integration_id)
    .fetch_one(&mut *connection)
    .await?;
    enqueue_delivery_job(connection, project_id, delivery_id, 0).await?;
    Ok(TestQueued::Queued)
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
    pub age_seconds: i64,
}

pub async fn delivery_for_work(
    pool: &PgPool,
    delivery_id: i64,
) -> Result<Option<DeliveryWork>, DbError> {
    Ok(sqlx::query_as(
        "SELECT d.id, d.project_id, d.integration_id, d.kind, d.status, d.attempts, d.event_id, d.report_run_id,
                d.rule_id, d.digest_from::text AS digest_from, d.digest_to::text AS digest_to,
                i.kind AS integration_kind, i.config, i.secret,
                extract(epoch FROM now() - d.created_at)::bigint AS age_seconds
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

/// Postpones a delivery because of a rate limit. Our own send cap counts the postponement as an attempt; a limit
/// set by the receiver does not.
pub async fn defer_delivery(
    connection: &mut PgConnection,
    delivery_id: i64,
    delay_seconds: i32,
    counts_as_attempt: bool,
) -> Result<(), DbError> {
    sqlx::query(
        "UPDATE deliveries SET status = 'retrying', last_error_code = 'rate_limited',
             attempts = attempts + $3::boolean::int,
             next_attempt_at = now() + make_interval(secs => $2) WHERE id = $1",
    )
    .bind(delivery_id)
    .bind(f64::from(delay_seconds))
    .bind(counts_as_attempt)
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

/// How many deliveries of this integration are still waiting ahead of this one.
pub async fn backlog_position(
    pool: &PgPool,
    integration_id: i64,
    delivery_id: i64,
) -> Result<i64, DbError> {
    Ok(sqlx::query_scalar(
        "SELECT count(*) FROM deliveries
         WHERE integration_id = $1 AND id < $2 AND status IN ('pending', 'retrying')",
    )
    .bind(integration_id)
    .bind(delivery_id)
    .fetch_one(pool)
    .await?)
}

/// Seconds until the send that is `offset` places after the oldest of the last hour leaves the hourly window.
pub async fn seconds_until_send_slot(
    pool: &PgPool,
    integration_id: i64,
    offset: i64,
) -> Result<Option<i64>, DbError> {
    Ok(sqlx::query_scalar(
        "SELECT ceil(extract(epoch FROM sent_at + interval '1 hour' - now()))::bigint FROM deliveries
         WHERE integration_id = $1 AND status = 'sent' AND sent_at > now() - interval '1 hour'
         ORDER BY sent_at OFFSET $2 LIMIT 1",
    )
    .bind(integration_id)
    .bind(offset)
    .fetch_optional(pool)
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
const MAX_EVENTS_PER_DIGEST: i64 = 5000;
/// How long after the last digest a rule that overflowed its cap sends its collapsed digest.
pub const OVERFLOW_DIGEST_SECONDS: f64 = 600.0;
const DAILY_DIGEST_SECONDS: f64 = 86_400.0;

/// The events one digest delivery stands for (newest first, capped for display) and how many there are.
pub async fn digest_events(
    pool: &PgPool,
    project_id: i64,
    delivery_id: i64,
) -> Result<(Vec<EventSummary>, i64), DbError> {
    let events = sqlx::query_as(
        "SELECT e.id, e.kind, e.severity, e.title, e.asset_id, e.finding_id,
                to_char(e.created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"') AS created_at,
                p.slug AS project_slug
         FROM alert_rule_digested g
         JOIN change_events e ON e.project_id = g.project_id AND e.id = g.event_id
         JOIN projects p ON p.id = e.project_id
         WHERE g.project_id = $1 AND g.delivery_id = $2
         ORDER BY e.id DESC LIMIT $3",
    )
    .bind(project_id)
    .bind(delivery_id)
    .bind(MAX_DIGEST_EVENTS)
    .fetch_all(pool)
    .await?;
    let total = sqlx::query_scalar(
        "SELECT count(*) FROM alert_rule_digested WHERE project_id = $1 AND delivery_id = $2",
    )
    .bind(project_id)
    .bind(delivery_id)
    .fetch_one(pool)
    .await?;
    Ok((events, total))
}

const DUE_RULE_PREDICATE: &str = "enabled AND integration_id IS NOT NULL AND (
        (digest_mode = 'daily' AND last_digest_at <= now() - make_interval(secs => $1))
     OR (overflow_pending AND last_digest_at <= now() - make_interval(secs => $2)))";

/// Rules whose digest is due: daily rules a day after their last digest, and rules that overflowed a cap once
/// the overflow interval has passed. `(project_id, rule_id)`.
pub async fn rules_due_for_digest(pool: &PgPool) -> Result<Vec<(i64, i64)>, DbError> {
    let sql = format!("SELECT project_id, id FROM alert_rules WHERE {DUE_RULE_PREDICATE}");
    Ok(sqlx::query_as(sqlx::AssertSqlSafe(sql))
        .bind(DAILY_DIGEST_SECONDS)
        .bind(OVERFLOW_DIGEST_SECONDS)
        .fetch_all(pool)
        .await?)
}

/// Turns the rule's pending events into one digest delivery, in the caller's transaction. Pending means: matching,
/// newer than the rule, not digested before, and not already sent on their own. Selection is by event, not by time
/// window, so an event that committed late is simply pending at the next call. Returns the delivery id, or `None`
/// when the rule is not due or nothing is pending.
pub async fn close_digest_window(
    connection: &mut PgConnection,
    project_id: i64,
    rule_id: i64,
) -> Result<Option<i64>, DbError> {
    let sql = format!(
        "WITH previous AS (
             SELECT id, last_digest_at FROM alert_rules
             WHERE project_id = $3 AND id = $4 AND {DUE_RULE_PREDICATE}
             FOR UPDATE)
         UPDATE alert_rules SET overflow_pending = false, last_digest_at = now()
         FROM previous
         WHERE alert_rules.id = previous.id
         RETURNING previous.last_digest_at::text, alert_rules.last_digest_at::text, alert_rules.integration_id"
    );
    let window: Option<(String, String, i64)> = sqlx::query_as(sqlx::AssertSqlSafe(sql))
        .bind(DAILY_DIGEST_SECONDS)
        .bind(OVERFLOW_DIGEST_SECONDS)
        .bind(project_id)
        .bind(rule_id)
        .fetch_optional(&mut *connection)
        .await?;
    let Some((from, to, integration_id)) = window else {
        return Ok(None);
    };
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
    let marked = sqlx::query(
        "INSERT INTO alert_rule_digested (project_id, rule_id, event_id, delivery_id)
         SELECT r.project_id, r.id, e.id, $3
         FROM alert_rules r
         JOIN change_events e ON e.project_id = r.project_id AND e.id > r.start_event_id AND alert_rule_matches(r, e)
         WHERE r.project_id = $1 AND r.id = $2
           AND NOT EXISTS (SELECT 1 FROM alert_rule_digested g WHERE g.rule_id = r.id AND g.event_id = e.id)
           AND NOT EXISTS (SELECT 1 FROM deliveries d WHERE d.event_id = e.id AND d.integration_id = r.integration_id)
         ORDER BY e.id LIMIT $4",
    )
    .bind(project_id)
    .bind(rule_id)
    .bind(delivery_id)
    .bind(MAX_EVENTS_PER_DIGEST)
    .execute(&mut *connection)
    .await?
    .rows_affected();
    if marked == 0 {
        sqlx::query("DELETE FROM deliveries WHERE id = $1")
            .bind(delivery_id)
            .execute(&mut *connection)
            .await?;
        return Ok(None);
    }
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
