//! Subsidiaries of a project and their assignment to root domains and networks. What lies under a root is computed
//! by the SQL function `subsidiary_members`. Every change is audited in its own transaction.

use std::collections::HashMap;

use sqlx::PgPool;

use crate::{DbError, findings::waiver_lateral, record_audit_event};

pub const MAX_NAME_CHARS: usize = 100;

#[derive(Debug, Clone, sqlx::FromRow)]
pub struct Subsidiary {
    pub id: i64,
    pub name: String,
}

/// The units of a project by name.
pub async fn list(pool: &PgPool, project_id: i64) -> Result<Vec<Subsidiary>, DbError> {
    Ok(sqlx::query_as(
        "SELECT id, name FROM subsidiaries WHERE project_id = $1 ORDER BY lower(name), id",
    )
    .bind(project_id)
    .fetch_all(pool)
    .await?)
}

/// Adds a unit; `false` when the project has one of that name already (in any letter case).
pub async fn create(
    pool: &PgPool,
    project_id: i64,
    name: &str,
    actor_user_id: i64,
) -> Result<bool, DbError> {
    let mut transaction = pool.begin().await?;
    let created = sqlx::query(
        "INSERT INTO subsidiaries (project_id, name) VALUES ($1, $2) ON CONFLICT DO NOTHING",
    )
    .bind(project_id)
    .bind(name)
    .execute(&mut *transaction)
    .await?
    .rows_affected()
        == 1;
    if created {
        record_audit_event(
            &mut *transaction,
            Some(actor_user_id),
            Some(project_id),
            "subsidiary_created",
            name,
        )
        .await?;
    }
    transaction.commit().await?;
    Ok(created)
}

/// Deletes a unit of this project; its roots become unassigned. `false` when there is no such unit.
pub async fn delete(
    pool: &PgPool,
    project_id: i64,
    id: i64,
    actor_user_id: i64,
) -> Result<bool, DbError> {
    let mut transaction = pool.begin().await?;
    let name: Option<String> = sqlx::query_scalar(
        "DELETE FROM subsidiaries WHERE project_id = $1 AND id = $2 RETURNING name",
    )
    .bind(project_id)
    .bind(id)
    .fetch_optional(&mut *transaction)
    .await?;
    if let Some(name) = &name {
        record_audit_event(
            &mut *transaction,
            Some(actor_user_id),
            Some(project_id),
            "subsidiary_deleted",
            name,
        )
        .await?;
    }
    transaction.commit().await?;
    Ok(name.is_some())
}

/// The unit assigned to this root itself, not one it inherits.
pub async fn assigned(
    pool: &PgPool,
    project_id: i64,
    root_id: i64,
) -> Result<Option<i64>, DbError> {
    Ok(
        sqlx::query_scalar("SELECT subsidiary_id FROM assets WHERE project_id = $1 AND id = $2")
            .bind(project_id)
            .bind(root_id)
            .fetch_optional(pool)
            .await?
            .flatten(),
    )
}

/// The unit an asset belongs to, directly or through the root above it.
pub async fn of_asset(
    pool: &PgPool,
    project_id: i64,
    asset_id: i64,
) -> Result<Option<Subsidiary>, DbError> {
    Ok(sqlx::query_as(
        "SELECT s.id, s.name FROM subsidiary_members($1) m
         JOIN subsidiaries s ON s.project_id = $1 AND s.id = m.subsidiary_id
         WHERE m.asset_id = $2",
    )
    .bind(project_id)
    .bind(asset_id)
    .fetch_optional(pool)
    .await?)
}

/// Assigns a unit of this project to a root domain or network, or takes it away with `None`. `false` when the asset
/// is not a root of this project, the unit is not of this project, or nothing would change.
pub async fn assign(
    pool: &PgPool,
    project_id: i64,
    root_id: i64,
    subsidiary_id: Option<i64>,
    actor_user_id: i64,
) -> Result<bool, DbError> {
    let mut transaction = pool.begin().await?;
    let root: Option<String> = sqlx::query_scalar(
        "UPDATE assets SET subsidiary_id = $3
         WHERE project_id = $1 AND id = $2 AND kind IN ('root_domain', 'cidr')
           AND scope_tier NOT IN ('candidate', 'rejected')
           AND subsidiary_id IS DISTINCT FROM $3
           AND ($3::bigint IS NULL OR EXISTS (SELECT 1 FROM subsidiaries s WHERE s.project_id = $1 AND s.id = $3))
         RETURNING value",
    )
    .bind(project_id)
    .bind(root_id)
    .bind(subsidiary_id)
    .fetch_optional(&mut *transaction)
    .await?;
    if let Some(value) = &root {
        let target = match subsidiary_id {
            Some(id) => format!("{value}: subsidiary {id}"),
            None => format!("{value}: none"),
        };
        record_audit_event(
            &mut *transaction,
            Some(actor_user_id),
            Some(project_id),
            "subsidiary_assigned",
            &target,
        )
        .await?;
    }
    transaction.commit().await?;
    Ok(root.is_some())
}

/// How one unit stands.
#[derive(Debug, Clone, Copy, Default)]
pub struct Totals {
    /// Roots the unit is assigned to.
    pub roots: i64,
    pub assets: i64,
    /// Open findings by severity (index 0 is info), waived ones left out.
    pub severities: [i64; 5],
}

/// The totals of every unit of the project that has a root.
pub async fn totals(pool: &PgPool, project_id: i64) -> Result<HashMap<i64, Totals>, DbError> {
    let roots: Vec<(i64, i64)> = sqlx::query_as(
        "SELECT subsidiary_id, count(*) FROM assets
         WHERE project_id = $1 AND subsidiary_id IS NOT NULL GROUP BY subsidiary_id",
    )
    .bind(project_id)
    .fetch_all(pool)
    .await?;
    let assets: Vec<(i64, i64)> = sqlx::query_as(
        "SELECT subsidiary_id, count(*) FROM subsidiary_members($1) GROUP BY subsidiary_id",
    )
    .bind(project_id)
    .fetch_all(pool)
    .await?;
    let sql = format!(
        "SELECT m.subsidiary_id, f.severity, count(*)
         FROM subsidiary_members($1) m
         JOIN findings f ON f.project_id = $1 AND f.asset_id = m.asset_id AND f.status IN ('open', 'regressed')
         {lateral}
         WHERE active_waiver.kind IS NULL
         GROUP BY m.subsidiary_id, f.severity",
        lateral = waiver_lateral("now()")
    );
    let findings: Vec<(i64, i16, i64)> = sqlx::query_as(sqlx::AssertSqlSafe(sql))
        .bind(project_id)
        .fetch_all(pool)
        .await?;
    let mut totals: HashMap<i64, Totals> = HashMap::new();
    for (id, count) in roots {
        totals.entry(id).or_default().roots = count;
    }
    for (id, count) in assets {
        totals.entry(id).or_default().assets = count;
    }
    for (id, severity, count) in findings {
        let slot = usize::try_from(severity)
            .ok()
            .and_then(|index| totals.entry(id).or_default().severities.get_mut(index));
        if let Some(slot) = slot {
            *slot = count;
        }
    }
    Ok(totals)
}
