//! SLA policy: days-to-fix per severity, configurable per project. `due_at` is never stored; every reader computes
//! it from a finding's `first_seen` and the policy in force for its severity, so changing a policy retroactively
//! moves every finding's due date without a backfill. A waived finding's clock is paused by its callers (they
//! filter on the effective status), not by anything in this module.

use limes_core::finding::Severity;
use sqlx::PgPool;

use crate::DbError;

/// Days-to-fix for a severity until a project sets its own, indexed by [`Severity::as_i16`]: info, low, medium,
/// high, critical. A common convention (critical first, informational last) rather than a standard.
pub const DEFAULT_DAYS: [i32; 5] = [365, 180, 90, 30, 7];

pub const MIN_DAYS: i32 = 1;
pub const MAX_DAYS: i32 = 3650;

pub fn default_days(severity: Severity) -> i32 {
    DEFAULT_DAYS[severity.as_i16() as usize]
}

/// The SQL of a `CASE severity_expr ...` returning the built-in default, for a raw query that needs it alongside
/// a project's own rows (`severity_expr` is always fixed text from a call site, never caller input).
pub(crate) fn default_days_case(severity_expr: &str) -> String {
    format!(
        "CASE {severity_expr} \
         WHEN 4 THEN {critical} WHEN 3 THEN {high} WHEN 2 THEN {medium} WHEN 1 THEN {low} ELSE {info} END",
        critical = DEFAULT_DAYS[4],
        high = DEFAULT_DAYS[3],
        medium = DEFAULT_DAYS[2],
        low = DEFAULT_DAYS[1],
        info = DEFAULT_DAYS[0],
    )
}

/// One severity's days-to-fix, in force for a project.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Policy {
    pub severity: Severity,
    pub days: i32,
    /// `false` when `days` is only the built-in default: the project has not set this severity.
    pub is_custom: bool,
}

/// The policy in force for every severity of `project_id`, most severe first.
pub async fn effective(pool: &PgPool, project_id: i64) -> Result<Vec<Policy>, DbError> {
    let rows: Vec<(i16, i32)> =
        sqlx::query_as("SELECT severity, days FROM sla_policies WHERE project_id = $1")
            .bind(project_id)
            .fetch_all(pool)
            .await?;
    Ok(Severity::ALL
        .iter()
        .rev()
        .map(
            |&severity| match rows.iter().find(|(s, _)| *s == severity.as_i16()) {
                Some((_, days)) => Policy {
                    severity,
                    days: *days,
                    is_custom: true,
                },
                None => Policy {
                    severity,
                    days: default_days(severity),
                    is_custom: false,
                },
            },
        )
        .collect())
}

/// Sets `project_id`'s days-to-fix for `severity`; `days` must already be [`MIN_DAYS`] to [`MAX_DAYS`] (the
/// database also checks this).
pub async fn set(
    pool: &PgPool,
    project_id: i64,
    severity: Severity,
    days: i32,
) -> Result<(), DbError> {
    sqlx::query(
        "INSERT INTO sla_policies (project_id, severity, days) VALUES ($1, $2, $3)
         ON CONFLICT (project_id, severity) DO UPDATE SET days = excluded.days",
    )
    .bind(project_id)
    .bind(severity.as_i16())
    .bind(days)
    .execute(pool)
    .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_days_case_has_one_arm_per_severity() {
        let sql = default_days_case("f.severity");
        for days in DEFAULT_DAYS {
            assert!(sql.contains(&days.to_string()), "{sql}");
        }
    }
}
