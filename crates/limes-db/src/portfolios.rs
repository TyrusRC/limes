//! Portfolios: named groups of projects. Global administrators manage them; every read is limited to the projects
//! the caller can see, in the query itself, so names, rows and counts of other projects never leave the database.

use std::collections::HashMap;

use sqlx::PgPool;

use crate::{DbError, findings::waiver_lateral, record_audit_event};

pub const MAX_NAME_CHARS: usize = 100;

/// Whether the user (`$1`, global admin `$2`) sees the project aliased `p`. Archived projects are not listed.
const VISIBLE: &str = "p.archived_at IS NULL AND ($2 OR EXISTS
    (SELECT 1 FROM project_members m WHERE m.project_id = p.id AND m.user_id = $1))";

#[derive(Debug, Clone, sqlx::FromRow)]
pub struct Portfolio {
    pub id: i64,
    pub name: String,
    /// Member projects the caller can see.
    pub project_count: i64,
}

/// The portfolios the caller may know of: all for a global admin, else those with a project the caller can see.
pub async fn list(
    pool: &PgPool,
    user_id: i64,
    is_global_admin: bool,
) -> Result<Vec<Portfolio>, DbError> {
    let sql = format!(
        "SELECT f.id, f.name, count(p.id) AS project_count
         FROM portfolios f
         LEFT JOIN portfolio_projects l ON l.portfolio_id = f.id
         LEFT JOIN projects p ON p.id = l.project_id AND {VISIBLE}
         GROUP BY f.id, f.name
         HAVING $2 OR count(p.id) > 0
         ORDER BY lower(f.name), f.id"
    );
    Ok(sqlx::query_as(sqlx::AssertSqlSafe(sql))
        .bind(user_id)
        .bind(is_global_admin)
        .fetch_all(pool)
        .await?)
}

/// One portfolio under the rules of [`list`]; `None` is both "no such portfolio" and "nothing of it is yours".
pub async fn find(
    pool: &PgPool,
    user_id: i64,
    is_global_admin: bool,
    id: i64,
) -> Result<Option<Portfolio>, DbError> {
    Ok(list(pool, user_id, is_global_admin)
        .await?
        .into_iter()
        .find(|portfolio| portfolio.id == id))
}

#[derive(Debug, Clone, sqlx::FromRow)]
pub struct MemberProject {
    pub id: i64,
    pub slug: String,
    pub name: String,
    pub score: Option<i16>,
    pub grade: Option<String>,
    /// When the newest scan with a result ended.
    pub last_scan: Option<String>,
    /// Open findings by severity (index 0 is info), waived ones left out.
    #[sqlx(skip)]
    pub severities: [i64; 5],
}

/// The member projects the caller can see, by name.
pub async fn members(
    pool: &PgPool,
    user_id: i64,
    is_global_admin: bool,
    id: i64,
) -> Result<Vec<MemberProject>, DbError> {
    let sql = format!(
        "SELECT p.id, p.slug, p.name, latest.score, latest.grade,
                (SELECT max(r.finished_at)::text FROM scan_runs r
                 WHERE r.project_id = p.id AND r.status IN ('succeeded', 'partial')) AS last_scan
         FROM portfolio_projects l
         JOIN projects p ON p.id = l.project_id AND {VISIBLE}
         LEFT JOIN LATERAL (
             SELECT score, grade FROM score_snapshots WHERE project_id = p.id ORDER BY date DESC LIMIT 1
         ) latest ON true
         WHERE l.portfolio_id = $3
         ORDER BY p.name, p.slug"
    );
    let mut projects: Vec<MemberProject> = sqlx::query_as(sqlx::AssertSqlSafe(sql))
        .bind(user_id)
        .bind(is_global_admin)
        .bind(id)
        .fetch_all(pool)
        .await?;
    let ids: Vec<i64> = projects.iter().map(|project| project.id).collect();
    let sql = format!(
        "SELECT f.project_id, f.severity, count(*) FROM findings f
         {lateral}
         WHERE f.project_id = ANY($1) AND f.status IN ('open', 'regressed') AND active_waiver.kind IS NULL
         GROUP BY f.project_id, f.severity",
        lateral = waiver_lateral("now()")
    );
    let counts: Vec<(i64, i16, i64)> = sqlx::query_as(sqlx::AssertSqlSafe(sql))
        .bind(&ids)
        .fetch_all(pool)
        .await?;
    let mut by_project: HashMap<i64, [i64; 5]> = HashMap::new();
    for (project_id, severity, count) in counts {
        let slot = usize::try_from(severity)
            .ok()
            .and_then(|index| by_project.entry(project_id).or_default().get_mut(index));
        if let Some(slot) = slot {
            *slot = count;
        }
    }
    for project in &mut projects {
        project.severities = by_project.remove(&project.id).unwrap_or_default();
    }
    Ok(projects)
}

/// Adds a portfolio; `None` when one has that name already (in any letter case).
pub async fn create(pool: &PgPool, name: &str, actor_user_id: i64) -> Result<Option<i64>, DbError> {
    let mut transaction = pool.begin().await?;
    let id: Option<i64> = sqlx::query_scalar(
        "INSERT INTO portfolios (name) VALUES ($1) ON CONFLICT DO NOTHING RETURNING id",
    )
    .bind(name)
    .fetch_optional(&mut *transaction)
    .await?;
    if id.is_some() {
        record_audit_event(
            &mut *transaction,
            Some(actor_user_id),
            None,
            "portfolio_created",
            name,
        )
        .await?;
    }
    transaction.commit().await?;
    Ok(id)
}

/// Deletes a portfolio, not its projects. `false` when there is none with this id.
pub async fn delete(pool: &PgPool, id: i64, actor_user_id: i64) -> Result<bool, DbError> {
    let mut transaction = pool.begin().await?;
    let name: Option<String> =
        sqlx::query_scalar("DELETE FROM portfolios WHERE id = $1 RETURNING name")
            .bind(id)
            .fetch_optional(&mut *transaction)
            .await?;
    if let Some(name) = &name {
        record_audit_event(
            &mut *transaction,
            Some(actor_user_id),
            None,
            "portfolio_deleted",
            name,
        )
        .await?;
    }
    transaction.commit().await?;
    Ok(name.is_some())
}

/// Puts a project into a portfolio; `false` when either does not exist or it is in already.
pub async fn add_project(
    pool: &PgPool,
    id: i64,
    project_id: i64,
    actor_user_id: i64,
) -> Result<bool, DbError> {
    change_member(
        pool,
        "INSERT INTO portfolio_projects (portfolio_id, project_id)
         SELECT f.id, p.id FROM portfolios f, projects p WHERE f.id = $1 AND p.id = $2 AND p.archived_at IS NULL
         ON CONFLICT DO NOTHING",
        "portfolio_project_added",
        id,
        project_id,
        actor_user_id,
    )
    .await
}

/// Takes a project out of a portfolio; `false` when it was not in it.
pub async fn remove_project(
    pool: &PgPool,
    id: i64,
    project_id: i64,
    actor_user_id: i64,
) -> Result<bool, DbError> {
    change_member(
        pool,
        "DELETE FROM portfolio_projects WHERE portfolio_id = $1 AND project_id = $2",
        "portfolio_project_removed",
        id,
        project_id,
        actor_user_id,
    )
    .await
}

async fn change_member(
    pool: &PgPool,
    sql: &'static str,
    action: &str,
    id: i64,
    project_id: i64,
    actor_user_id: i64,
) -> Result<bool, DbError> {
    let mut transaction = pool.begin().await?;
    let changed = sqlx::query(sql)
        .bind(id)
        .bind(project_id)
        .execute(&mut *transaction)
        .await?
        .rows_affected()
        == 1;
    if changed {
        record_audit_event(
            &mut *transaction,
            Some(actor_user_id),
            None,
            action,
            &format!("portfolio {id}: project {project_id}"),
        )
        .await?;
    }
    transaction.commit().await?;
    Ok(changed)
}
