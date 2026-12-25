//! The lookalike-domain watch: its switch, the queued job and the names found. The names are third parties': nothing
//! here writes to `assets`.

use limes_jobs::{NewJob, Queue};
use sqlx::PgPool;

use crate::{DbError, record_audit_event, record_audit_event_with_detail};

pub const LOOKALIKE_KIND: &str = "brand.lookalikes";
/// The shortest time between two runs a person asks for.
pub const MIN_MINUTES_BETWEEN_RUNS: i32 = 60;
/// How often a switched-on project is looked at without being asked.
pub const SCHEDULE_MINUTES: i32 = 24 * 60;
/// Names kept for one project; further new ones are not stored.
pub const MAX_STORED: i64 = 2000;
pub const STATES: [&str; 4] = ["new", "watching", "dismissed", "reported"];
const EVENT_KIND: &str = "lookalike_found";

#[derive(Debug, Clone, Default, sqlx::FromRow)]
pub struct Watch {
    pub enabled: bool,
    pub next_offset: i32,
    pub finished_at: Option<String>,
    pub last_note: Option<String>,
}

pub async fn watch(pool: &PgPool, project_id: i64) -> Result<Watch, DbError> {
    Ok(sqlx::query_as(
        "SELECT enabled, next_offset, last_note,
                to_char(finished_at AT TIME ZONE 'UTC', 'YYYY-MM-DD HH24:MI') AS finished_at
         FROM lookalike_watch WHERE project_id = $1",
    )
    .bind(project_id)
    .fetch_optional(pool)
    .await?
    .unwrap_or_default())
}

/// Whether the switch is on and the project is not archived. The worker asks again during a run.
pub async fn enabled(pool: &PgPool, project_id: i64) -> Result<bool, DbError> {
    Ok(sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM lookalike_watch w JOIN projects p ON p.id = w.project_id
                        WHERE w.project_id = $1 AND w.enabled AND p.archived_at IS NULL)",
    )
    .bind(project_id)
    .fetch_one(pool)
    .await?)
}

/// Turns the switch on or off, with the audit event in the same transaction.
pub async fn set_enabled(
    pool: &PgPool,
    project_id: i64,
    actor: i64,
    on: bool,
) -> Result<(), DbError> {
    let mut transaction = pool.begin().await?;
    sqlx::query(
        "INSERT INTO lookalike_watch (project_id, enabled) VALUES ($1, $2)
         ON CONFLICT (project_id) DO UPDATE SET enabled = excluded.enabled",
    )
    .bind(project_id)
    .bind(on)
    .execute(&mut *transaction)
    .await?;
    let action = if on {
        "lookalike_watch_enabled"
    } else {
        "lookalike_watch_disabled"
    };
    record_audit_event(
        &mut *transaction,
        Some(actor),
        Some(project_id),
        action,
        &project_id.to_string(),
    )
    .await?;
    transaction.commit().await?;
    Ok(())
}

/// Queues one run when the switch is on and the last one was asked for at least `min_minutes` ago. `actor` is
/// `None` for the schedule, which leaves no audit event. `false` when nothing was queued.
pub async fn request(
    pool: &PgPool,
    project_id: i64,
    actor: Option<i64>,
    min_minutes: i32,
) -> Result<bool, DbError> {
    let mut transaction = pool.begin().await?;
    let claimed = sqlx::query(
        "UPDATE lookalike_watch w SET requested_at = now()
         FROM projects p
         WHERE w.project_id = $1 AND p.id = w.project_id AND w.enabled AND p.archived_at IS NULL
           AND (w.requested_at IS NULL OR w.requested_at <= now() - make_interval(mins => $2))",
    )
    .bind(project_id)
    .bind(min_minutes)
    .execute(&mut *transaction)
    .await?;
    if claimed.rows_affected() == 0 {
        return Ok(false);
    }
    let mut job = NewJob::new(Queue::Io, LOOKALIKE_KIND, project_id);
    job.max_attempts = 1;
    job.payload = serde_json::json!({});
    job.dedupe_key = Some(format!("{LOOKALIKE_KIND}:{project_id}"));
    if limes_jobs::enqueue(&mut *transaction, &job)
        .await
        .map_err(|limes_jobs::JobsError::Database(error)| error)?
        .is_none()
    {
        return Ok(false);
    }
    if let Some(actor) = actor {
        record_audit_event(
            &mut *transaction,
            Some(actor),
            Some(project_id),
            "lookalike_watch_requested",
            &project_id.to_string(),
        )
        .await?;
    }
    transaction.commit().await?;
    Ok(true)
}

/// The scheduled runs that are due. Returns how many were queued.
pub async fn enqueue_due(pool: &PgPool) -> Result<usize, DbError> {
    let due: Vec<i64> = sqlx::query_scalar(
        "SELECT w.project_id FROM lookalike_watch w JOIN projects p ON p.id = w.project_id
         WHERE w.enabled AND p.archived_at IS NULL
           AND (w.requested_at IS NULL OR w.requested_at <= now() - make_interval(mins => $1))
         ORDER BY w.requested_at NULLS FIRST LIMIT 20",
    )
    .bind(SCHEDULE_MINUTES)
    .fetch_all(pool)
    .await?;
    let mut queued = 0;
    for project_id in due {
        queued += usize::from(request(pool, project_id, None, SCHEDULE_MINUTES).await?);
    }
    Ok(queued)
}

/// Root domains of a project that the brand checks look at; further ones are left out, which the status says.
pub const MAX_ROOTS: i64 = 20;

const OWNED_ROOTS: &str = "FROM assets
     WHERE project_id = $1 AND kind = 'root_domain' AND scope_tier = 'owned_root' AND state = 'active'";

/// The sentence for a status when [`owned_roots`] left some roots out.
pub async fn roots_cut_note(pool: &PgPool, project_id: i64) -> Result<Option<String>, DbError> {
    let total: i64 = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        "SELECT count(*) {OWNED_ROOTS}"
    )))
    .bind(project_id)
    .fetch_one(pool)
    .await?;
    Ok((total > MAX_ROOTS)
        .then(|| format!("Only the first {MAX_ROOTS} of {total} root domains are checked.")))
}

/// The owned root domains of a project, the oldest [`MAX_ROOTS`] of them.
pub async fn owned_roots(pool: &PgPool, project_id: i64) -> Result<Vec<(i64, String)>, DbError> {
    Ok(sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT id, value {OWNED_ROOTS} ORDER BY id LIMIT {MAX_ROOTS}"
    )))
    .bind(project_id)
    .fetch_all(pool)
    .await?)
}

/// Of `domains`, those the inventory already holds, as a root, a host or a co-brand name of this project.
pub async fn in_inventory(
    pool: &PgPool,
    project_id: i64,
    domains: &[String],
) -> Result<Vec<String>, DbError> {
    Ok(sqlx::query_scalar(
        "SELECT value FROM assets WHERE project_id = $1 AND value = ANY($2)
           AND scope_tier IN ('owned_root', 'owned_host', 'co_brand')",
    )
    .bind(project_id)
    .bind(domains)
    .fetch_all(pool)
    .await?)
}

/// What a DNS look at one name said.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Presence {
    pub registered: bool,
    pub has_mail: bool,
    pub has_web: bool,
}

/// Stores a name that was looked up. An unregistered name that was never seen is not stored. Returns whether the
/// name is new, in which case the alert event was written in the same transaction.
pub async fn record(
    pool: &PgPool,
    project_id: i64,
    root: (i64, &str),
    domain: &str,
    technique: &str,
    presence: Presence,
) -> Result<bool, DbError> {
    let mut transaction = pool.begin().await?;
    let updated = sqlx::query(
        "UPDATE lookalike_domains SET registered = $3, has_mail = $4, has_web = $5, last_checked_at = now()
         WHERE project_id = $1 AND domain = $2",
    )
    .bind(project_id)
    .bind(domain)
    .bind(presence.registered)
    .bind(presence.has_mail)
    .bind(presence.has_web)
    .execute(&mut *transaction)
    .await?;
    if updated.rows_affected() > 0 || !presence.registered {
        transaction.commit().await?;
        return Ok(false);
    }
    let inserted = sqlx::query(
        "INSERT INTO lookalike_domains
             (project_id, root_asset_id, domain, technique, registered, has_mail, has_web)
         SELECT $1, $2, $3, $4, true, $5, $6
         WHERE (SELECT count(*) FROM lookalike_domains WHERE project_id = $1) < $7
         ON CONFLICT (project_id, domain) DO NOTHING",
    )
    .bind(project_id)
    .bind(root.0)
    .bind(domain)
    .bind(technique)
    .bind(presence.has_mail)
    .bind(presence.has_web)
    .bind(MAX_STORED)
    .execute(&mut *transaction)
    .await?;
    let is_new = inserted.rows_affected() > 0;
    if is_new {
        let title: String = format!(
            "Lookalike domain registered: {domain} (resembles {})",
            root.1
        )
        .chars()
        .take(300)
        .collect();
        sqlx::query(
            "INSERT INTO change_events (project_id, kind, asset_id, severity, title, detail)
             VALUES ($1, $2, $3, $4, $5, jsonb_build_object('domain', $6::text, 'technique', $7::text))",
        )
        .bind(project_id)
        .bind(EVENT_KIND)
        .bind(root.0)
        .bind(if presence.has_mail { 2_i16 } else { 1_i16 })
        .bind(title)
        .bind(domain)
        .bind(technique)
        .execute(&mut *transaction)
        .await?;
    }
    transaction.commit().await?;
    Ok(is_new)
}

#[derive(Debug, Clone, sqlx::FromRow)]
pub struct Lookalike {
    pub id: i64,
    pub root_asset_id: i64,
    pub root: String,
    pub domain: String,
    pub technique: String,
    pub registered: bool,
    pub has_mail: bool,
    pub has_web: bool,
    pub state: String,
    pub first_seen: String,
}

const SELECT: &str = "SELECT l.id, l.root_asset_id, a.value AS root, l.domain, l.technique, l.registered,
        l.has_mail, l.has_web, l.state, to_char(l.first_seen_at AT TIME ZONE 'UTC', 'YYYY-MM-DD') AS first_seen
    FROM lookalike_domains l JOIN assets a ON a.project_id = l.project_id AND a.id = l.root_asset_id
    WHERE l.project_id = $1";

/// Dismissed names come last; among the rest those that can receive mail come first.
pub async fn list(pool: &PgPool, project_id: i64) -> Result<Vec<Lookalike>, DbError> {
    Ok(sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "{SELECT} ORDER BY l.state = 'dismissed', NOT l.registered, NOT l.has_mail, l.first_seen_at DESC, l.domain
         LIMIT {MAX_STORED}"
    )))
    .bind(project_id)
    .fetch_all(pool)
    .await?)
}

/// The stored names looked at longest ago, to be checked again. Dismissed ones are left alone.
pub async fn stale(pool: &PgPool, project_id: i64, limit: i64) -> Result<Vec<Lookalike>, DbError> {
    Ok(sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "{SELECT} AND l.state <> 'dismissed' ORDER BY l.last_checked_at, l.id LIMIT $2"
    )))
    .bind(project_id)
    .bind(limit)
    .fetch_all(pool)
    .await?)
}

/// Marks a stored name as looked at when DNS gave no answer, keeping what was known.
pub async fn touch(pool: &PgPool, project_id: i64, domain: &str) -> Result<(), DbError> {
    sqlx::query(
        "UPDATE lookalike_domains SET last_checked_at = now() WHERE project_id = $1 AND domain = $2",
    )
    .bind(project_id)
    .bind(domain)
    .execute(pool)
    .await?;
    Ok(())
}

/// Records how a run ended and where the next one starts.
pub async fn finish(
    pool: &PgPool,
    project_id: i64,
    next_offset: i32,
    note: &str,
) -> Result<(), DbError> {
    sqlx::query(
        "UPDATE lookalike_watch SET finished_at = now(), next_offset = $2, last_note = left($3, 300)
         WHERE project_id = $1",
    )
    .bind(project_id)
    .bind(next_offset)
    .bind(note)
    .execute(pool)
    .await?;
    Ok(())
}

/// Changes what a person decided about a name. `false` when the project has no such name or `state` is unknown.
pub async fn set_state(
    pool: &PgPool,
    project_id: i64,
    lookalike_id: i64,
    state: &str,
    actor: i64,
) -> Result<bool, DbError> {
    if !STATES.contains(&state) {
        return Ok(false);
    }
    let mut transaction = pool.begin().await?;
    let domain: Option<String> = sqlx::query_scalar(
        "UPDATE lookalike_domains SET state = $3 WHERE project_id = $1 AND id = $2 RETURNING domain",
    )
    .bind(project_id)
    .bind(lookalike_id)
    .bind(state)
    .fetch_optional(&mut *transaction)
    .await?;
    let Some(domain) = domain else {
        return Ok(false);
    };
    record_audit_event_with_detail(
        &mut *transaction,
        Some(actor),
        Some(project_id),
        "lookalike_state_changed",
        &domain,
        &serde_json::json!({ "state": state }),
    )
    .await?;
    transaction.commit().await?;
    Ok(true)
}
