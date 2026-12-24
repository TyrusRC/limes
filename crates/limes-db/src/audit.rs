//! The audit trail: appending events and reading them back for administrators.

use crate::{DbError, request_origin};
use serde_json::Value;
use sqlx::{PgExecutor, PgPool};

/// Appends a security-relevant event, with the address and `User-Agent` of the current request when there is one
/// ([`request_origin`]). `target` must not contain secrets or personal data beyond ids and user names.
pub async fn record_audit_event(
    executor: impl PgExecutor<'_>,
    actor_user_id: Option<i64>,
    project_id: Option<i64>,
    action: &str,
    target: &str,
) -> Result<(), DbError> {
    let empty = Value::Object(serde_json::Map::new());
    record_audit_event_with_detail(executor, actor_user_id, project_id, action, target, &empty)
        .await
}

/// [`record_audit_event`] that also says what changed. `detail` must be an object and, because the event cannot be
/// removed, must never hold a secret, a stored address with a token in it, or an e-mail address.
pub async fn record_audit_event_with_detail(
    executor: impl PgExecutor<'_>,
    actor_user_id: Option<i64>,
    project_id: Option<i64>,
    action: &str,
    target: &str,
    detail: &Value,
) -> Result<(), DbError> {
    let origin = request_origin::current();
    sqlx::query(
        "INSERT INTO audit_events (actor_user_id, project_id, action, target, detail, client_ip, user_agent)
         VALUES ($1, $2, $3, $4, $5, $6::inet, $7)",
    )
    .bind(actor_user_id)
    .bind(project_id)
    .bind(action)
    .bind(target)
    .bind(detail)
    .bind(origin.as_ref().map(|origin| origin.client_ip().to_string()))
    .bind(origin.as_ref().and_then(|origin| origin.user_agent()))
    .execute(executor)
    .await?;
    Ok(())
}

/// Whose events to read. There is no default, so a caller cannot read every project by leaving something out.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuditScope {
    /// The events of one project.
    Project(i64),
    /// Every event: all projects, sign-ins and tokens. For global administrators only.
    Instance,
}

impl AuditScope {
    fn project_id(self) -> Option<i64> {
        match self {
            Self::Project(id) => Some(id),
            Self::Instance => None,
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct AuditFilter {
    /// The exact name of the user who acted, without regard to case.
    pub actor: Option<String>,
    pub action: Option<String>,
    /// First and last day, `YYYY-MM-DD`, in UTC. Both are included.
    pub from: Option<String>,
    pub to: Option<String>,
}

#[derive(Debug, Clone, sqlx::FromRow)]
pub struct AuditRow {
    pub id: i64,
    /// UTC, to the second.
    pub at: String,
    /// Empty when nobody was signed in or the user was deleted.
    pub actor: String,
    /// The project's slug; empty for events outside projects and for deleted projects.
    pub project: String,
    pub action: String,
    pub target: String,
    /// Empty for events written outside a request, for those recorded before these columns existed and, in project
    /// scope, when the actor is not a member of the project.
    pub client_ip: String,
    pub user_agent: String,
    /// What changed, as a JSON object; empty when the event has none.
    pub detail: String,
}

/// The columns of an [`AuditRow`] beside the target. `$1` is the project of the scope, NULL for the instance. A project's
/// admins see where its current members connected from, never the address or agent of anyone else (global admins,
/// removed members, deleted users).
const ORIGIN_AND_DETAIL: &str =
    "CASE WHEN $1::bigint IS NULL OR EXISTS (SELECT 1 FROM project_members m
            WHERE m.project_id = $1 AND m.user_id = e.actor_user_id)
        THEN COALESCE(host(e.client_ip), '') ELSE '' END AS client_ip,
    CASE WHEN $1::bigint IS NULL OR EXISTS (SELECT 1 FROM project_members m
            WHERE m.project_id = $1 AND m.user_id = e.actor_user_id)
        THEN COALESCE(e.user_agent, '') ELSE '' END AS user_agent,
    CASE WHEN e.detail = '{}' THEN '' ELSE e.detail::text END AS detail";

/// A failed sign-in stores the name that was typed, and people type passwords into that field, so it is only shown
/// (and only sorted by) when it is the name of a user.
const SHOWN_TARGET: &str = "CASE WHEN e.action = 'login_failure'
        AND NOT EXISTS (SELECT 1 FROM users known WHERE known.username = e.target::citext)
    THEN '(not a known user)' ELSE e.target END";

/// The `ORDER BY` of a sort key; `None` for the default (newest first) and for any unknown key.
fn audit_order(sort: &str) -> Option<String> {
    let column = match sort {
        "at" => return Some("e.at, e.id".to_owned()),
        "actor" => "lower(u.username::text) NULLS LAST",
        "project" => "p.slug NULLS LAST",
        "action" => "e.action",
        "target" => SHOWN_TARGET,
        _ => return None,
    };
    Some(format!("{column}, e.id DESC"))
}

/// The events of `scope`, newest first, with an id below `before`, at most `limit`.
pub async fn list_events(
    pool: &PgPool,
    scope: AuditScope,
    filter: &AuditFilter,
    before: i64,
    limit: i64,
) -> Result<Vec<AuditRow>, DbError> {
    list_events_sorted(pool, scope, filter, "", before, limit).await
}

/// Like [`list_events`], in the order of `sort`. In another order than the default, `cursor` is the last row of the
/// page before and the next page starts after its place; an id outside `scope` starts at the first row.
pub async fn list_events_sorted(
    pool: &PgPool,
    scope: AuditScope,
    filter: &AuditFilter,
    sort: &str,
    cursor: i64,
    limit: i64,
) -> Result<Vec<AuditRow>, DbError> {
    let (ranked, join, after, order) = match audit_order(sort) {
        None => (String::new(), "", "e.id < $2", "e.id DESC"),
        Some(order) => (
            format!(
                "WITH ranked AS (
                     SELECT e.id AS ranked_id, row_number() OVER (ORDER BY {order}) AS place
                     FROM audit_events e
                     LEFT JOIN users u ON u.id = e.actor_user_id
                     LEFT JOIN projects p ON p.id = e.project_id
                     WHERE ($1::bigint IS NULL OR e.project_id = $1)
                 )"
            ),
            "JOIN ranked r ON r.ranked_id = e.id",
            "r.place > COALESCE((SELECT place FROM ranked WHERE ranked_id = $2), 0)",
            "r.place",
        ),
    };
    let sql = format!(
        "{ranked}
         SELECT e.id, to_char(e.at AT TIME ZONE 'UTC', 'YYYY-MM-DD HH24:MI:SS') AS at,
                COALESCE(u.username::text, '') AS actor, COALESCE(p.slug, '') AS project, e.action,
                {SHOWN_TARGET} AS target, {ORIGIN_AND_DETAIL}
         FROM audit_events e
         {join}
         LEFT JOIN users u ON u.id = e.actor_user_id
         LEFT JOIN projects p ON p.id = e.project_id
         WHERE ($1::bigint IS NULL OR e.project_id = $1) AND {after}
           AND ($3::text IS NULL OR e.actor_user_id = (SELECT id FROM users WHERE username = $3::citext))
           AND ($4::text IS NULL OR e.action = $4)
           AND ($5::text IS NULL OR e.at >= $5::date::timestamp AT TIME ZONE 'UTC')
           AND ($6::text IS NULL OR e.at < ($6::date + 1)::timestamp AT TIME ZONE 'UTC')
         ORDER BY {order} LIMIT $7"
    );
    Ok(sqlx::query_as(sqlx::AssertSqlSafe(sql))
        .bind(scope.project_id())
        .bind(cursor)
        .bind(filter.actor.as_deref())
        .bind(filter.action.as_deref())
        .bind(filter.from.as_deref())
        .bind(filter.to.as_deref())
        .bind(limit)
        .fetch_all(pool)
        .await?)
}

/// One event of `scope`; `None` when there is no such event there.
pub async fn find_event(
    pool: &PgPool,
    scope: AuditScope,
    id: i64,
) -> Result<Option<AuditRow>, DbError> {
    let sql = format!(
        "SELECT e.id, to_char(e.at AT TIME ZONE 'UTC', 'YYYY-MM-DD HH24:MI:SS') AS at,
                COALESCE(u.username::text, '') AS actor, COALESCE(p.slug, '') AS project, e.action,
                {SHOWN_TARGET} AS target, {ORIGIN_AND_DETAIL}
         FROM audit_events e
         LEFT JOIN users u ON u.id = e.actor_user_id
         LEFT JOIN projects p ON p.id = e.project_id
         WHERE ($1::bigint IS NULL OR e.project_id = $1) AND e.id = $2"
    );
    Ok(sqlx::query_as(sqlx::AssertSqlSafe(sql))
        .bind(scope.project_id())
        .bind(id)
        .fetch_optional(pool)
        .await?)
}

/// The actions that occur in `scope`, for the filter.
pub async fn known_actions(pool: &PgPool, scope: AuditScope) -> Result<Vec<String>, DbError> {
    Ok(sqlx::query_scalar(
        "SELECT DISTINCT action FROM audit_events WHERE ($1::bigint IS NULL OR project_id = $1)
         ORDER BY action LIMIT 200",
    )
    .bind(scope.project_id())
    .fetch_all(pool)
    .await?)
}
