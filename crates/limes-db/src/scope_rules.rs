//! Scope exclusion rules (OASM backlog #10): per-project hostname and CIDR exclusions that the scope gate in
//! `limes-pipeline` (`scope::authorise`) checks ahead of, and in addition to, the tier/authorization check.

use limes_core::scope_exclusion::ExclusionRule;
use sqlx::{PgExecutor, PgPool};

use crate::DbError;

const MAX_PATTERN_LEN: usize = 253;
/// Longest reason the table accepts, in characters.
pub const MAX_REASON_LEN: usize = 500;

#[derive(Debug, Clone, sqlx::FromRow)]
pub struct ScopeRuleRow {
    pub id: i64,
    pub match_kind: String,
    pub pattern: String,
    pub reason: Option<String>,
    /// Empty when the user who added it has since been deleted.
    pub added_by: String,
    /// UTC, to the second.
    pub created_at: String,
}

/// Validates `pattern` for `match_kind` and stores the rule. `Err(DbError::Invalid)` for a pattern that does not
/// parse, `Err(DbError::Conflict)` when the same pattern is already excluded in this project.
pub async fn add_rule(
    executor: impl PgExecutor<'_>,
    project_id: i64,
    match_kind: &str,
    pattern: &str,
    reason: Option<&str>,
    added_by: i64,
) -> Result<ScopeRuleRow, DbError> {
    let rule = ExclusionRule::parse(match_kind, pattern).map_err(|_| DbError::Invalid)?;
    let canonical = rule.as_pattern();
    if canonical.len() > MAX_PATTERN_LEN {
        return Err(DbError::Invalid);
    }
    let reason = reason.map(str::trim).filter(|text| !text.is_empty());
    Ok(sqlx::query_as("INSERT INTO scope_rules (project_id, match_kind, pattern, reason, added_by)
         VALUES ($1, $2, $3, $4, $5)
         RETURNING id, match_kind, pattern, reason, (SELECT username::text FROM users WHERE id = $5) AS added_by,
                   to_char(created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD HH24:MI:SS') AS created_at")
    .bind(project_id)
    .bind(rule.match_kind())
    .bind(&canonical)
    .bind(reason)
    .bind(added_by)
    .fetch_one(executor)
    .await?)
}

pub async fn list_rules(pool: &PgPool, project_id: i64) -> Result<Vec<ScopeRuleRow>, DbError> {
    Ok(sqlx::query_as("SELECT r.id, r.match_kind, r.pattern, r.reason, COALESCE(u.username::text, '') AS added_by,
                to_char(r.created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD HH24:MI:SS') AS created_at
         FROM scope_rules r LEFT JOIN users u ON u.id = r.added_by
         WHERE r.project_id = $1 ORDER BY r.id")
    .bind(project_id)
    .fetch_all(pool)
    .await?)
}

/// Removes the rule from this project and returns its pattern, kind and reason; `None` when there is no such rule there.
pub async fn remove_rule(
    executor: impl PgExecutor<'_>,
    project_id: i64,
    rule_id: i64,
) -> Result<Option<(String, String, Option<String>)>, DbError> {
    Ok(sqlx::query_as(
        "DELETE FROM scope_rules WHERE project_id = $1 AND id = $2 RETURNING pattern, match_kind, reason",
    )
    .bind(project_id)
    .bind(rule_id)
    .fetch_optional(executor)
    .await?)
}

/// Every exclusion rule of the project, parsed and ready to match against hostnames and addresses. Used by the
/// scope gate. A stored row that no longer parses is an error, not skipped: scanning with a rule missing would test
/// what somebody said must not be tested.
pub async fn active_rules(
    executor: impl PgExecutor<'_>,
    project_id: i64,
) -> Result<Vec<ExclusionRule>, DbError> {
    let rows: Vec<(String, String)> =
        // Vendor domains, and everything below them, are excluded from every scan: a vendor is not ours to test.
        sqlx::query_as(
            "SELECT match_kind, pattern FROM scope_rules WHERE project_id = $1
             UNION ALL
             SELECT 'hostname', p.pattern FROM vendor_domains v,
                    LATERAL (VALUES (v.domain), ('*.' || v.domain)) AS p (pattern)
             WHERE v.project_id = $1",
        )
            .bind(project_id)
            .fetch_all(executor)
            .await?;
    rows.into_iter()
        .map(|(match_kind, pattern)| {
            ExclusionRule::parse(&match_kind, &pattern).map_err(|_| DbError::Invalid)
        })
        .collect()
}
