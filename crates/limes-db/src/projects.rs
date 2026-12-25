use crate::DbError;
use limes_core::role::Role;
use sqlx::{PgExecutor, PgPool};

#[derive(Debug, Clone, sqlx::FromRow)]
pub struct Project {
    pub id: i64,
    pub slug: String,
    pub name: String,
    /// Archived projects are left out of the lists and start no scan.
    pub is_archived: bool,
}

/// Creates a project and its first admin in one transaction, so a project never exists without an admin.
pub async fn create(
    pool: &PgPool,
    slug: &str,
    name: &str,
    first_admin_id: i64,
) -> Result<Project, DbError> {
    let mut transaction = pool.begin().await?;
    let project: Project = sqlx::query_as(
        "INSERT INTO projects (slug, name) VALUES ($1, $2) RETURNING id, slug, name, false AS is_archived",
    )
    .bind(slug)
    .bind(name)
    .fetch_one(&mut *transaction)
    .await?;
    sqlx::query("INSERT INTO project_members (project_id, user_id, role) VALUES ($1, $2, 'admin')")
        .bind(project.id)
        .bind(first_admin_id)
        .execute(&mut *transaction)
        .await?;
    transaction.commit().await?;
    Ok(project)
}

/// Adds the member, or changes the role of an existing one, by hand: the identity provider's groups no longer change
/// this membership, and an earlier removal is forgotten. Demoting the last admin is refused.
pub async fn set_member_role(
    executor: impl PgExecutor<'_>,
    project_id: i64,
    user_id: i64,
    role: Role,
) -> Result<(), DbError> {
    sqlx::query(
        "WITH readmitted AS (DELETE FROM project_sso_exclusions WHERE project_id = $1 AND user_id = $2)
         INSERT INTO project_members (project_id, user_id, role) VALUES ($1, $2, $3)
         ON CONFLICT (project_id, user_id) DO UPDATE SET role = EXCLUDED.role, from_sso = false",
    )
    .bind(project_id)
    .bind(user_id)
    .bind(role.as_str())
    .execute(executor)
    .await?;
    Ok(())
}

/// Gives the user a role because of their groups at the identity provider; false when nothing changed. A membership
/// set by hand is left alone, someone removed by hand is not added again, and demoting the last admin is refused.
pub async fn grant_role_from_sso(
    executor: impl PgExecutor<'_>,
    project_id: i64,
    user_id: i64,
    role: Role,
) -> Result<bool, DbError> {
    let result = sqlx::query(
        "INSERT INTO project_members (project_id, user_id, role, from_sso)
         SELECT $1, $2, $3, true
         WHERE NOT EXISTS (SELECT 1 FROM project_sso_exclusions WHERE project_id = $1 AND user_id = $2)
         ON CONFLICT (project_id, user_id) DO UPDATE SET role = EXCLUDED.role
         WHERE project_members.from_sso AND project_members.role <> EXCLUDED.role",
    )
    .bind(project_id)
    .bind(user_id)
    .bind(role.as_str())
    .execute(executor)
    .await?;
    Ok(result.rows_affected() == 1)
}

/// Id and slug of the projects the user belongs to because of their groups at the identity provider.
pub async fn sso_memberships(
    executor: impl PgExecutor<'_>,
    user_id: i64,
) -> Result<Vec<(i64, String)>, DbError> {
    Ok(sqlx::query_as(
        "SELECT p.id, p.slug FROM project_members m JOIN projects p ON p.id = m.project_id
         WHERE m.user_id = $1 AND m.from_sso ORDER BY p.id",
    )
    .bind(user_id)
    .fetch_all(executor)
    .await?)
}

/// Removes the member by hand, so the identity provider's groups do not add them again. Removing the last admin is
/// refused.
pub async fn remove_member(
    executor: impl PgExecutor<'_>,
    project_id: i64,
    user_id: i64,
) -> Result<bool, DbError> {
    let result = sqlx::query(
        "WITH removed AS (DELETE FROM project_members WHERE project_id = $1 AND user_id = $2
                          RETURNING project_id, user_id)
         INSERT INTO project_sso_exclusions (project_id, user_id) SELECT project_id, user_id FROM removed
         ON CONFLICT (project_id, user_id) DO UPDATE SET created_at = now()",
    )
    .bind(project_id)
    .bind(user_id)
    .execute(executor)
    .await?;
    Ok(result.rows_affected() == 1)
}

/// Takes back [`grant_role_from_sso`]; false when the user has no such membership. Removing the last admin is
/// refused.
pub async fn withdraw_role_from_sso(
    executor: impl PgExecutor<'_>,
    project_id: i64,
    user_id: i64,
) -> Result<bool, DbError> {
    let result = sqlx::query(
        "DELETE FROM project_members WHERE project_id = $1 AND user_id = $2 AND from_sso",
    )
    .bind(project_id)
    .bind(user_id)
    .execute(executor)
    .await?;
    Ok(result.rows_affected() == 1)
}

/// The user's role in the project with this slug, or `None` when the project does not exist or they are not a
/// member. Callers must treat both the same way (answer "not found").
pub async fn member_role(
    executor: impl PgExecutor<'_>,
    user_id: i64,
    slug: &str,
) -> Result<Option<Role>, DbError> {
    let role: Option<String> = sqlx::query_scalar(
        "SELECT m.role FROM project_members m JOIN projects p ON p.id = m.project_id
         WHERE m.user_id = $1 AND p.slug = $2",
    )
    .bind(user_id)
    .bind(slug)
    .fetch_optional(executor)
    .await?;
    // The CHECK constraint guarantees a known value; anything else is treated as no access.
    Ok(role.and_then(|text| text.parse().ok()))
}

/// Slugs of the projects the user belongs to, in name order.
pub async fn slugs_for_user(
    executor: impl PgExecutor<'_>,
    user_id: i64,
) -> Result<Vec<String>, DbError> {
    let slugs = sqlx::query_scalar(
        "SELECT p.slug FROM projects p JOIN project_members m ON m.project_id = p.id
         WHERE m.user_id = $1 ORDER BY p.name, p.slug",
    )
    .bind(user_id)
    .fetch_all(executor)
    .await?;
    Ok(slugs)
}

/// The slug of a project that exists.
pub async fn slug(pool: &PgPool, project_id: i64) -> Result<String, DbError> {
    Ok(
        sqlx::query_scalar("SELECT slug::text FROM projects WHERE id = $1")
            .bind(project_id)
            .fetch_one(pool)
            .await?,
    )
}

/// The project with this slug, if it exists.
pub async fn find_by_slug(
    executor: impl PgExecutor<'_>,
    slug: &str,
) -> Result<Option<Project>, DbError> {
    let project = sqlx::query_as("SELECT id, slug, name, archived_at IS NOT NULL AS is_archived FROM projects WHERE slug = $1")
        .bind(slug)
        .fetch_optional(executor)
        .await?;
    Ok(project)
}

/// The projects the user is a member of, in name order.
pub async fn list_for_user(
    executor: impl PgExecutor<'_>,
    user_id: i64,
) -> Result<Vec<Project>, DbError> {
    let projects = sqlx::query_as(
        "SELECT p.id, p.slug, p.name, false AS is_archived
         FROM projects p JOIN project_members m ON m.project_id = p.id
         WHERE m.user_id = $1 AND p.archived_at IS NULL ORDER BY p.name, p.slug",
    )
    .bind(user_id)
    .fetch_all(executor)
    .await?;
    Ok(projects)
}

/// The projects the user is a member of with their role in each, in name order (one query).
pub async fn list_with_roles_for_user(
    executor: impl PgExecutor<'_>,
    user_id: i64,
) -> Result<Vec<(Project, Option<Role>)>, DbError> {
    let rows: Vec<(i64, String, String, String)> = sqlx::query_as(
        "SELECT p.id, p.slug, p.name, m.role FROM projects p JOIN project_members m ON m.project_id = p.id
         WHERE m.user_id = $1 AND p.archived_at IS NULL ORDER BY p.name, p.slug",
    )
    .bind(user_id)
    .fetch_all(executor)
    .await?;
    Ok(rows
        .into_iter()
        .map(|(id, slug, name, role)| {
            (
                Project {
                    id,
                    slug,
                    name,
                    is_archived: false,
                },
                role.parse().ok(),
            )
        })
        .collect())
}

/// Every project that is not archived (for global admins), in name order.
pub async fn list_all(executor: impl PgExecutor<'_>) -> Result<Vec<Project>, DbError> {
    let projects = sqlx::query_as("SELECT id, slug, name, false AS is_archived FROM projects WHERE archived_at IS NULL ORDER BY name, slug",
    )
        .fetch_all(executor)
        .await?;
    Ok(projects)
}

#[derive(Debug, Clone, sqlx::FromRow)]
pub struct Member {
    pub user_id: i64,
    pub username: String,
    pub role: String,
}

/// The members of a project, by username.
pub async fn members(
    executor: impl PgExecutor<'_>,
    project_id: i64,
) -> Result<Vec<Member>, DbError> {
    let members = sqlx::query_as(
        "SELECT u.id AS user_id, u.username::text AS username, m.role
         FROM project_members m JOIN users u ON u.id = m.user_id
         WHERE m.project_id = $1 ORDER BY u.username",
    )
    .bind(project_id)
    .fetch_all(executor)
    .await?;
    Ok(members)
}

/// The role of one user in the project with this id, or `None` when they are not a member.
pub async fn role_in_project(
    executor: impl PgExecutor<'_>,
    project_id: i64,
    user_id: i64,
) -> Result<Option<Role>, DbError> {
    let role: Option<String> = sqlx::query_scalar(
        "SELECT role FROM project_members WHERE project_id = $1 AND user_id = $2",
    )
    .bind(project_id)
    .bind(user_id)
    .fetch_optional(executor)
    .await?;
    Ok(role.and_then(|text| text.parse().ok()))
}

/// The archived projects the user may restore: those they administer, or all of them for a global admin.
pub async fn list_archived(
    executor: impl PgExecutor<'_>,
    user_id: i64,
    is_global_admin: bool,
) -> Result<Vec<Project>, DbError> {
    Ok(sqlx::query_as(
        "SELECT p.id, p.slug, p.name, true AS is_archived FROM projects p
         WHERE p.archived_at IS NOT NULL
           AND ($2 OR EXISTS (SELECT 1 FROM project_members m
                              WHERE m.project_id = p.id AND m.user_id = $1 AND m.role = 'admin'))
         ORDER BY p.name, p.slug",
    )
    .bind(user_id)
    .bind(is_global_admin)
    .fetch_all(executor)
    .await?)
}

/// Changes the name. The slug stays, so links keep working.
pub async fn rename(
    executor: impl PgExecutor<'_>,
    project_id: i64,
    name: &str,
) -> Result<(), DbError> {
    sqlx::query("UPDATE projects SET name = $2 WHERE id = $1")
        .bind(project_id)
        .bind(name)
        .execute(executor)
        .await?;
    Ok(())
}

/// Archives the project and cancels its queued monitoring jobs and scheduled report jobs (those nobody asked for);
/// false when it was archived already. The audit event is written in the same transaction. Scan runs in flight are
/// stopped by the caller ([`crate::scans::request_stop`]).
pub async fn archive(
    pool: &PgPool,
    project: &Project,
    actor_user_id: i64,
) -> Result<bool, DbError> {
    let mut transaction = pool.begin().await?;
    let changed = sqlx::query(
        "UPDATE projects SET archived_at = now() WHERE id = $1 AND archived_at IS NULL",
    )
    .bind(project.id)
    .execute(&mut *transaction)
    .await?
    .rows_affected()
        == 1;
    sqlx::query(
        "UPDATE jobs SET status = 'cancelled', finished_at = now()
         WHERE project_id = $1 AND status = 'queued'
           AND (kind LIKE 'monitor.%' OR (kind = $2 AND payload ->> 'requested_by' IS NULL))",
    )
    .bind(project.id)
    .bind(crate::reports::REPORT_JOB_KIND)
    .execute(&mut *transaction)
    .await?;
    if changed {
        crate::record_audit_event(
            &mut *transaction,
            Some(actor_user_id),
            Some(project.id),
            "project_archived",
            &project.slug,
        )
        .await?;
    }
    transaction.commit().await?;
    Ok(changed)
}

/// Whether the project is archived; false when there is no such project.
pub async fn is_archived(executor: impl PgExecutor<'_>, project_id: i64) -> Result<bool, DbError> {
    Ok(sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM projects WHERE id = $1 AND archived_at IS NOT NULL)",
    )
    .bind(project_id)
    .fetch_one(executor)
    .await?)
}

/// Brings an archived project back; false when it was not archived.
pub async fn restore(executor: impl PgExecutor<'_>, project_id: i64) -> Result<bool, DbError> {
    let result = sqlx::query(
        "UPDATE projects SET archived_at = NULL WHERE id = $1 AND archived_at IS NOT NULL",
    )
    .bind(project_id)
    .execute(executor)
    .await?;
    Ok(result.rows_affected() == 1)
}

/// Deletes the project and, by cascade, everything in it. The audit event is written in the same transaction and
/// belongs to no project: it is part of the instance log. Events recorded earlier stay (the log is append-only).
pub async fn delete(pool: &PgPool, project: &Project, actor_user_id: i64) -> Result<bool, DbError> {
    let mut transaction = pool.begin().await?;
    // The queue has no foreign key to projects, so its rows do not cascade.
    // TODO: a job enqueued while this transaction runs is left behind without a project. A cascading foreign key on
    // jobs.project_id would close that, but needs a careful migration (existing orphan rows, locks on the queue).
    sqlx::query("DELETE FROM jobs WHERE project_id = $1")
        .bind(project.id)
        .execute(&mut *transaction)
        .await?;
    let deleted = sqlx::query("DELETE FROM projects WHERE id = $1")
        .bind(project.id)
        .execute(&mut *transaction)
        .await?
        .rows_affected()
        == 1;
    if deleted {
        crate::record_audit_event(
            &mut *transaction,
            Some(actor_user_id),
            None,
            "project_deleted",
            &project.slug,
        )
        .await?;
    }
    transaction.commit().await?;
    Ok(deleted)
}
