//! Remediation rules: findings that open or reopen are grouped into a request per rule.
//!
//! Grouping is all a rule does. It never changes a finding's status, and it never changes the status of a request:
//! resolving and verifying stay with people (and with scans, for findings).

use crate::{
    DbError,
    findings::waiver_lateral,
    record_audit_event,
    remediation::{MAX_ITEMS_PER_REQUEST, Priority, REQUEST_CREATED_ACTION},
};
use limes_core::finding::{Category, Severity};
use sqlx::{Connection, PgConnection, PgPool};

pub const MAX_RULES_PER_PROJECT: i64 = 50;
pub const MAX_RULE_NAME_CHARS: usize = 100;
pub const MAX_PATTERN_CHARS: usize = 200;

pub const RULE_CREATED_ACTION: &str = "remediation_rule_created";
pub const RULE_ENABLED_ACTION: &str = "remediation_rule_enabled";
pub const RULE_DISABLED_ACTION: &str = "remediation_rule_disabled";
pub const RULE_DELETED_ACTION: &str = "remediation_rule_deleted";
pub const AUTO_GROUPED_ACTION: &str = "remediation_auto_grouped";

#[derive(Debug, Clone)]
pub struct NewRule<'a> {
    pub name: &'a str,
    /// Matched against the whole definition id; `*` stands for any run of characters.
    pub definition_pattern: Option<&'a str>,
    pub min_severity: Option<Severity>,
    pub category: Option<Category>,
    pub tag_id: Option<i64>,
    pub priority: Priority,
}

#[derive(Debug, Clone, sqlx::FromRow)]
pub struct RuleRow {
    pub id: i64,
    pub name: String,
    pub definition_pattern: Option<String>,
    pub min_severity: Option<i16>,
    pub category: Option<String>,
    pub tag: Option<String>,
    pub priority: String,
    pub enabled: bool,
    pub request_id: Option<i64>,
}

pub async fn list_rules(pool: &PgPool, project_id: i64) -> Result<Vec<RuleRow>, DbError> {
    Ok(sqlx::query_as(
        "SELECT r.id, r.name, r.definition_pattern, r.min_severity, r.category, t.name AS tag, r.priority,
                r.enabled, r.request_id
         FROM remediation_rules r LEFT JOIN tags t ON t.project_id = r.project_id AND t.id = r.tag_id
         WHERE r.project_id = $1 ORDER BY r.id",
    )
    .bind(project_id)
    .fetch_all(pool)
    .await?)
}

/// Creates an enabled rule. `Invalid` when it has no criterion, the name is taken, the tag is not in the project,
/// or the project already has [`MAX_RULES_PER_PROJECT`] rules.
pub async fn create_rule(
    pool: &PgPool,
    project_id: i64,
    actor_id: i64,
    new: &NewRule<'_>,
) -> Result<i64, DbError> {
    if new.definition_pattern.is_none()
        && new.min_severity.is_none()
        && new.category.is_none()
        && new.tag_id.is_none()
    {
        return Err(DbError::Invalid);
    }
    let mut transaction = pool.begin().await?;
    let id: Option<i64> = sqlx::query_scalar(
        "INSERT INTO remediation_rules
            (project_id, name, definition_pattern, min_severity, category, tag_id, priority, created_by)
         SELECT $1, btrim($2), $3, $4, $5, $6, $7, $8
         WHERE (SELECT count(*) FROM remediation_rules WHERE project_id = $1) < $9
           AND ($6::bigint IS NULL OR EXISTS (SELECT 1 FROM tags WHERE project_id = $1 AND id = $6))
         ON CONFLICT (project_id, name) DO NOTHING RETURNING id",
    )
    .bind(project_id)
    .bind(new.name)
    .bind(new.definition_pattern)
    .bind(new.min_severity.map(Severity::as_i16))
    .bind(new.category.map(Category::as_str))
    .bind(new.tag_id)
    .bind(new.priority.as_str())
    .bind(actor_id)
    .bind(MAX_RULES_PER_PROJECT)
    .fetch_optional(&mut *transaction)
    .await?;
    let id = id.ok_or(DbError::Invalid)?;
    record_audit_event(
        &mut *transaction,
        Some(actor_id),
        Some(project_id),
        RULE_CREATED_ACTION,
        &id.to_string(),
    )
    .await?;
    transaction.commit().await?;
    Ok(id)
}

/// Enables a disabled rule and the other way round. `false` when the project has no such rule.
pub async fn toggle_rule(
    pool: &PgPool,
    project_id: i64,
    rule_id: i64,
    actor_id: i64,
) -> Result<bool, DbError> {
    let mut transaction = pool.begin().await?;
    let enabled: Option<bool> = sqlx::query_scalar(
        "UPDATE remediation_rules SET enabled = NOT enabled WHERE project_id = $1 AND id = $2 RETURNING enabled",
    )
    .bind(project_id)
    .bind(rule_id)
    .fetch_optional(&mut *transaction)
    .await?;
    let Some(enabled) = enabled else {
        return Ok(false);
    };
    record_audit_event(
        &mut *transaction,
        Some(actor_id),
        Some(project_id),
        if enabled {
            RULE_ENABLED_ACTION
        } else {
            RULE_DISABLED_ACTION
        },
        &rule_id.to_string(),
    )
    .await?;
    transaction.commit().await?;
    Ok(true)
}

/// Deletes a rule; the requests it made stay. `false` when the project has no such rule.
pub async fn delete_rule(
    pool: &PgPool,
    project_id: i64,
    rule_id: i64,
    actor_id: i64,
) -> Result<bool, DbError> {
    let mut transaction = pool.begin().await?;
    let deleted = sqlx::query("DELETE FROM remediation_rules WHERE project_id = $1 AND id = $2")
        .bind(project_id)
        .bind(rule_id)
        .execute(&mut *transaction)
        .await?
        .rows_affected();
    if deleted == 0 {
        return Ok(false);
    }
    record_audit_event(
        &mut *transaction,
        Some(actor_id),
        Some(project_id),
        RULE_DELETED_ACTION,
        &rule_id.to_string(),
    )
    .await?;
    transaction.commit().await?;
    Ok(true)
}

/// Adds each of these findings, when it is open and not waived, to the request of every enabled rule it matches.
/// Call it for findings that have just opened or reopened, inside the transaction that did so.
///
/// It takes a per-project advisory lock that lasts until commit, so call it once, after the last finding write:
/// a transaction that holds that lock and then waits for a finding row can deadlock with another one.
pub async fn apply_rules(
    connection: &mut PgConnection,
    project_id: i64,
    finding_ids: &[i64],
) -> Result<(), DbError> {
    if finding_ids.is_empty() {
        return Ok(());
    }
    let sql = format!(
        "SELECT r.id, f.id FROM remediation_rules r
         JOIN findings f ON f.project_id = r.project_id
         JOIN finding_definitions d ON d.id = f.definition_id
         {waivers}
         WHERE r.project_id = $1 AND r.enabled AND f.id = ANY($2)
           AND f.status IN ('open', 'regressed') AND active_waiver.kind IS NULL
           AND (r.definition_pattern IS NULL OR d.id LIKE replace(replace(replace(replace(
                   r.definition_pattern, '\\', '\\\\'), '%', '\\%'), '_', '\\_'), '*', '%'))
           AND (r.min_severity IS NULL OR f.severity >= r.min_severity)
           AND (r.category IS NULL OR d.category = r.category)
           AND (r.tag_id IS NULL OR EXISTS (SELECT 1 FROM asset_tags t
                   WHERE t.project_id = f.project_id AND t.asset_id = f.asset_id AND t.tag_id = r.tag_id))
         ORDER BY r.id, f.id",
        waivers = waiver_lateral("now()"),
    );
    let matches: Vec<(i64, i64)> = sqlx::query_as(sqlx::AssertSqlSafe(sql))
        .bind(project_id)
        .bind(finding_ids)
        .fetch_all(&mut *connection)
        .await?;
    if matches.is_empty() {
        return Ok(());
    }
    let mut transaction = connection.begin().await?;
    // One grouping at a time per project, so two writers cannot both create a request for the same rule.
    sqlx::query(
        "SELECT pg_advisory_xact_lock(hashtextextended('remediation_rules:' || $1::text, 0))",
    )
    .bind(project_id)
    .execute(&mut *transaction)
    .await?;
    for (rule_id, finding_id) in matches {
        group(&mut transaction, project_id, rule_id, finding_id).await?;
    }
    transaction.commit().await?;
    Ok(())
}

async fn group(
    connection: &mut PgConnection,
    project_id: i64,
    rule_id: i64,
    finding_id: i64,
) -> Result<(), DbError> {
    // Locks the request so that a person closing it at the same moment cannot receive the finding afterwards.
    let current: Option<i64> = sqlx::query_scalar(
        "SELECT q.id FROM remediation_requests q
         JOIN remediation_rules r ON r.project_id = q.project_id AND r.request_id = q.id
         WHERE r.project_id = $1 AND r.id = $2 AND q.status IN ('open', 'in_progress')
         FOR UPDATE OF q",
    )
    .bind(project_id)
    .bind(rule_id)
    .fetch_optional(&mut *connection)
    .await?;
    let current = match current {
        Some(request_id) => {
            let (has_it, count): (bool, i64) = sqlx::query_as(
                "SELECT COALESCE(bool_or(finding_id = $2), false), count(*) FROM remediation_items
                 WHERE request_id = $1",
            )
            .bind(request_id)
            .bind(finding_id)
            .fetch_one(&mut *connection)
            .await?;
            if has_it {
                return Ok(());
            }
            (count < MAX_ITEMS_PER_REQUEST as i64).then_some(request_id)
        }
        None => None,
    };
    let request_id = match current {
        Some(request_id) => request_id,
        None => {
            let created: Option<i64> = sqlx::query_scalar(
                "INSERT INTO remediation_requests (project_id, title, priority)
                 SELECT project_id, name, priority FROM remediation_rules WHERE project_id = $1 AND id = $2
                 RETURNING id",
            )
            .bind(project_id)
            .bind(rule_id)
            .fetch_optional(&mut *connection)
            .await?;
            // The rule was deleted in the meantime.
            let Some(request_id) = created else {
                return Ok(());
            };
            sqlx::query(
                "UPDATE remediation_rules SET request_id = $3 WHERE project_id = $1 AND id = $2",
            )
            .bind(project_id)
            .bind(rule_id)
            .bind(request_id)
            .execute(&mut *connection)
            .await?;
            record_audit_event(
                &mut *connection,
                None,
                Some(project_id),
                REQUEST_CREATED_ACTION,
                &format!("{request_id}:rule {rule_id}"),
            )
            .await?;
            request_id
        }
    };
    sqlx::query(
        "INSERT INTO remediation_items (project_id, request_id, finding_id) VALUES ($1, $2, $3)",
    )
    .bind(project_id)
    .bind(request_id)
    .bind(finding_id)
    .execute(&mut *connection)
    .await?;
    record_audit_event(
        &mut *connection,
        None,
        Some(project_id),
        AUTO_GROUPED_ACTION,
        &format!("{request_id}:finding {finding_id} by rule {rule_id}"),
    )
    .await?;
    Ok(())
}
