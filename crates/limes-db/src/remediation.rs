//! Remediation requests (findings someone must fix, with an owner, a due date and a message thread) and notes.
//!
//! Every function takes the project id and filters on it; the composite foreign keys of migration 0080 make the
//! database refuse a finding, member or parent from another project. Each change records an audit event in the same
//! transaction, so a change and its trail cannot separate.

use crate::{DbError, briefing::escape_like, record_audit_event};
use sqlx::PgPool;
use std::str::FromStr;

/// Largest page a caller may ask for.
pub const MAX_PAGE_SIZE: i64 = 200;
/// Most findings one request may hold.
pub const MAX_ITEMS_PER_REQUEST: usize = 200;
pub const MAX_TITLE_CHARS: usize = 200;
pub const MAX_OWNER_NAME_CHARS: usize = 100;
pub const MAX_BODY_CHARS: usize = 4000;

pub const REQUEST_CREATED_ACTION: &str = "remediation_created";
pub const REQUEST_UPDATED_ACTION: &str = "remediation_updated";
pub const REQUEST_STATUS_ACTION: &str = "remediation_status";
pub const REQUEST_MESSAGE_ACTION: &str = "remediation_message";
pub const NOTE_ADDED_ACTION: &str = "note_added";
pub const ITEM_ADDED_ACTION: &str = "remediation_item_added";
pub const ITEM_REMOVED_ACTION: &str = "remediation_item_removed";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Priority {
    Low,
    Medium,
    High,
    Urgent,
}

impl Priority {
    pub const ALL: [Self; 4] = [Self::Low, Self::Medium, Self::High, Self::Urgent];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::Urgent => "urgent",
        }
    }
}

impl FromStr for Priority {
    type Err = UnknownPriority;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        Self::ALL
            .into_iter()
            .find(|priority| priority.as_str() == value)
            .ok_or(UnknownPriority)
    }
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
#[error("unknown remediation priority")]
pub struct UnknownPriority;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RequestStatus {
    Open,
    InProgress,
    Resolved,
    Verified,
    WontFix,
}

impl RequestStatus {
    pub const ALL: [Self; 5] = [
        Self::Open,
        Self::InProgress,
        Self::Resolved,
        Self::Verified,
        Self::WontFix,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::InProgress => "in_progress",
            Self::Resolved => "resolved",
            Self::Verified => "verified",
            Self::WontFix => "wont_fix",
        }
    }

    /// The moves the status trigger of migration 0080 allows.
    pub fn can_move_to(self, next: Self) -> bool {
        matches!(
            (self, next),
            (
                Self::Open,
                Self::InProgress | Self::Resolved | Self::WontFix
            ) | (
                Self::InProgress,
                Self::Open | Self::Resolved | Self::WontFix
            ) | (
                Self::Resolved,
                Self::InProgress | Self::Verified | Self::WontFix
            ) | (Self::WontFix, Self::Open)
        )
    }

    /// Verifying and closing are decisions for a project admin; the caller enforces this.
    pub fn requires_admin(self) -> bool {
        matches!(self, Self::Verified | Self::WontFix)
    }

    /// True while the request still has work to do (and can be overdue).
    pub fn is_active(self) -> bool {
        matches!(self, Self::Open | Self::InProgress)
    }
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
#[error("unknown remediation status")]
pub struct UnknownStatus;

impl FromStr for RequestStatus {
    type Err = UnknownStatus;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        Self::ALL
            .into_iter()
            .find(|status| status.as_str() == value)
            .ok_or(UnknownStatus)
    }
}

/// Who owns a request: a project member, a free-text name, or nobody yet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Owner {
    Nobody,
    Member(i64),
    Named(String),
}

impl Owner {
    fn parts(&self) -> (Option<i64>, Option<&str>) {
        match self {
            Self::Nobody => (None, None),
            Self::Member(user_id) => (Some(*user_id), None),
            Self::Named(name) => (None, Some(name)),
        }
    }
}

#[derive(Debug, Clone)]
pub struct NewRequest<'a> {
    pub title: &'a str,
    pub owner: Owner,
    /// `YYYY-MM-DD`, validated by Postgres.
    pub due_date: Option<&'a str>,
}

/// Creates a request with these findings. `Invalid` when a finding is not in the project, the owner is not a
/// member, or the list is empty or too long.
pub async fn create_request(
    pool: &PgPool,
    project_id: i64,
    actor_id: i64,
    new: &NewRequest<'_>,
    finding_ids: &[i64],
) -> Result<i64, DbError> {
    let mut unique: Vec<i64> = finding_ids.to_vec();
    unique.sort_unstable();
    unique.dedup();
    if unique.is_empty() || unique.len() > MAX_ITEMS_PER_REQUEST {
        return Err(DbError::Invalid);
    }
    let (assignee, owner_name) = new.owner.parts();
    let mut transaction = pool.begin().await?;
    let request_id: i64 = sqlx::query_scalar(
        "INSERT INTO remediation_requests (project_id, title, assignee_user_id, owner_name, due_date, created_by)
         VALUES ($1, btrim($2), $3, btrim($4), $5::date, $6) RETURNING id",
    )
    .bind(project_id)
    .bind(new.title)
    .bind(assignee)
    .bind(owner_name)
    .bind(new.due_date)
    .bind(actor_id)
    .fetch_one(&mut *transaction)
    .await?;
    let added = sqlx::query(
        "INSERT INTO remediation_items (project_id, request_id, finding_id)
         SELECT project_id, $2, id FROM findings WHERE project_id = $1 AND id = ANY($3)",
    )
    .bind(project_id)
    .bind(request_id)
    .bind(&unique)
    .execute(&mut *transaction)
    .await?
    .rows_affected();
    if added != unique.len() as u64 {
        return Err(DbError::Invalid);
    }
    record_audit_event(
        &mut *transaction,
        Some(actor_id),
        Some(project_id),
        REQUEST_CREATED_ACTION,
        &format!("{request_id}:{}", unique.len()),
    )
    .await?;
    transaction.commit().await?;
    Ok(request_id)
}

#[derive(Debug, Clone, sqlx::FromRow)]
pub struct RequestRow {
    pub id: i64,
    pub title: String,
    pub status: String,
    pub priority: String,
    /// The member's username, the free-text owner, or empty.
    pub owner: String,
    pub assignee_user_id: Option<i64>,
    pub due_date: String,
    /// Still active and past its due date.
    pub is_overdue: bool,
    pub item_count: i64,
    pub fixed_count: i64,
    pub created_at: String,
}

impl RequestRow {
    /// Every linked finding is fixed but nobody has marked the request resolved or verified yet. Verification
    /// stays a person's action; this only says it is worth doing.
    pub fn is_ready_to_verify(&self) -> bool {
        self.item_count > 0
            && self.fixed_count == self.item_count
            && matches!(self.status.as_str(), "open" | "in_progress" | "resolved")
    }
}

const REQUEST_SELECT: &str = "SELECT r.id, r.title, r.status, r.priority,
        COALESCE(u.username::text, r.owner_name, '') AS owner, r.assignee_user_id,
        COALESCE(r.due_date::text, '') AS due_date,
        (r.status IN ('open', 'in_progress') AND r.due_date IS NOT NULL AND r.due_date < current_date) AS is_overdue,
        (SELECT count(*) FROM remediation_items i WHERE i.request_id = r.id) AS item_count,
        (SELECT count(*) FROM remediation_items i JOIN findings f ON f.project_id = i.project_id AND f.id = i.finding_id
          WHERE i.request_id = r.id AND f.status = 'fixed') AS fixed_count,
        r.created_at::text AS created_at
     FROM remediation_requests r LEFT JOIN users u ON u.id = r.assignee_user_id";

/// One page of requests, newest first, after the request id `after` (0 for the first page).
pub async fn list_requests(
    pool: &PgPool,
    project_id: i64,
    status: Option<RequestStatus>,
    after: i64,
    limit: i64,
) -> Result<Vec<RequestRow>, DbError> {
    let sql = select_with(
        "WHERE r.project_id = $1 AND ($2::text IS NULL OR r.status = $2) AND ($3 = 0 OR r.id < $3) ORDER BY r.id DESC LIMIT $4",
    );
    Ok(sqlx::query_as(sqlx::AssertSqlSafe(sql))
        .bind(project_id)
        .bind(status.map(RequestStatus::as_str))
        .bind(after)
        .bind(limit.clamp(1, MAX_PAGE_SIZE))
        .fetch_all(pool)
        .await?)
}

/// Like [`list_requests`], in the order of `sort`; anything unknown is the default, newest first. `after` is the
/// last row of the page before (0 for the first page), and the next page starts after that row's place.
pub async fn list_requests_sorted(
    pool: &PgPool,
    project_id: i64,
    status: Option<RequestStatus>,
    sort: &str,
    after: i64,
    limit: i64,
) -> Result<Vec<RequestRow>, DbError> {
    let order = match sort {
        "title" => "lower(r.title), r.id DESC",
        "status" => "r.status, r.id DESC",
        "priority" => {
            "array_position(ARRAY['urgent', 'high', 'medium', 'low'], r.priority), r.id DESC"
        }
        "owner" => "lower(COALESCE(u.username::text, r.owner_name)) NULLS LAST, r.id DESC",
        "due" => "r.due_date ASC NULLS LAST, r.id DESC",
        "fixed" => {
            "(SELECT count(*) FROM remediation_items i JOIN findings f
                  ON f.project_id = i.project_id AND f.id = i.finding_id
              WHERE i.request_id = r.id AND f.status = 'fixed') DESC, r.id DESC"
        }
        _ => return list_requests(pool, project_id, status, after, limit).await,
    };
    let sql = format!(
        "WITH ranked AS (
             SELECT r.id AS ranked_id, row_number() OVER (ORDER BY {order}) AS place
             FROM remediation_requests r LEFT JOIN users u ON u.id = r.assignee_user_id
             WHERE r.project_id = $1
         )
         {REQUEST_SELECT} JOIN ranked k ON k.ranked_id = r.id
         WHERE r.project_id = $1 AND ($2::text IS NULL OR r.status = $2)
           AND k.place > COALESCE((SELECT place FROM ranked WHERE ranked_id = $3), 0)
         ORDER BY k.place LIMIT $4"
    );
    Ok(sqlx::query_as(sqlx::AssertSqlSafe(sql))
        .bind(project_id)
        .bind(status.map(RequestStatus::as_str))
        .bind(after)
        .bind(limit.clamp(1, MAX_PAGE_SIZE))
        .fetch_all(pool)
        .await?)
}

/// Requests whose title or owner contains `term` (matched literally, without regard to case), newest first.
pub async fn search_requests(
    pool: &PgPool,
    project_id: i64,
    term: &str,
    limit: i64,
) -> Result<Vec<RequestRow>, DbError> {
    let sql = select_with(
        "WHERE r.project_id = $1
           AND (r.title ILIKE '%' || $2 || '%' ESCAPE '\\'
                OR COALESCE(u.username::text, r.owner_name, '') ILIKE '%' || $2 || '%' ESCAPE '\\')
         ORDER BY r.id DESC LIMIT $3",
    );
    Ok(sqlx::query_as(sqlx::AssertSqlSafe(sql))
        .bind(project_id)
        .bind(escape_like(term))
        .bind(limit.clamp(1, MAX_PAGE_SIZE))
        .fetch_all(pool)
        .await?)
}

/// Active requests past their due date, the most overdue first.
pub async fn list_overdue(
    pool: &PgPool,
    project_id: i64,
    limit: i64,
) -> Result<Vec<RequestRow>, DbError> {
    let sql = select_with(
        "WHERE r.project_id = $1 AND r.status IN ('open', 'in_progress') AND r.due_date IS NOT NULL
           AND r.due_date < current_date ORDER BY r.due_date, r.id LIMIT $2",
    );
    Ok(sqlx::query_as(sqlx::AssertSqlSafe(sql))
        .bind(project_id)
        .bind(limit.clamp(1, MAX_PAGE_SIZE))
        .fetch_all(pool)
        .await?)
}

pub async fn find_request(
    pool: &PgPool,
    project_id: i64,
    request_id: i64,
) -> Result<Option<RequestRow>, DbError> {
    let sql = select_with("WHERE r.project_id = $1 AND r.id = $2");
    Ok(sqlx::query_as(sqlx::AssertSqlSafe(sql))
        .bind(project_id)
        .bind(request_id)
        .fetch_optional(pool)
        .await?)
}

/// Joins a fixed tail (written in this file, never caller text) onto the shared select.
fn select_with(tail: &str) -> String {
    format!("{REQUEST_SELECT} {tail}")
}

#[derive(Debug, Clone, sqlx::FromRow)]
pub struct ItemRow {
    pub finding_id: i64,
    pub severity: i16,
    pub title: String,
    pub manual: bool,
    pub asset_value: String,
    pub location: String,
    /// The finding's stored lifecycle status (`fixed` is what makes a request ready to verify).
    pub status: String,
}

pub async fn list_items(
    pool: &PgPool,
    project_id: i64,
    request_id: i64,
) -> Result<Vec<ItemRow>, DbError> {
    Ok(sqlx::query_as(
        "SELECT f.id AS finding_id, f.severity, d.title, d.source = 'manual' AS manual, a.value AS asset_value,
                f.location, f.status
         FROM remediation_items i
         JOIN findings f ON f.project_id = i.project_id AND f.id = i.finding_id
         JOIN assets a ON a.project_id = f.project_id AND a.id = f.asset_id
         JOIN finding_definitions d ON d.id = f.definition_id
         WHERE i.project_id = $1 AND i.request_id = $2
         ORDER BY f.severity DESC, f.id",
    )
    .bind(project_id)
    .bind(request_id)
    .fetch_all(pool)
    .await?)
}

/// What recording a change to an existing request did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Change {
    Done,
    /// No such request in this project.
    NotFound,
    /// The status move is not allowed from the current status.
    IllegalTransition,
}

/// Moves the request to `next` when the transition table allows it. The caller decides who may ask for
/// [`RequestStatus::requires_admin`] moves.
pub async fn change_status(
    pool: &PgPool,
    project_id: i64,
    request_id: i64,
    actor_id: i64,
    next: RequestStatus,
) -> Result<Change, DbError> {
    let mut transaction = pool.begin().await?;
    let current: Option<String> = sqlx::query_scalar(
        "SELECT status FROM remediation_requests WHERE project_id = $1 AND id = $2 FOR UPDATE",
    )
    .bind(project_id)
    .bind(request_id)
    .fetch_optional(&mut *transaction)
    .await?;
    let Some(current) = current else {
        return Ok(Change::NotFound);
    };
    let is_legal = current
        .parse::<RequestStatus>()
        .is_ok_and(|from| from.can_move_to(next));
    if !is_legal {
        return Ok(Change::IllegalTransition);
    }
    sqlx::query("UPDATE remediation_requests SET status = $3 WHERE project_id = $1 AND id = $2")
        .bind(project_id)
        .bind(request_id)
        .bind(next.as_str())
        .execute(&mut *transaction)
        .await?;
    record_audit_event(
        &mut *transaction,
        Some(actor_id),
        Some(project_id),
        REQUEST_STATUS_ACTION,
        &format!("{request_id}:{current}->{}", next.as_str()),
    )
    .await?;
    transaction.commit().await?;
    Ok(Change::Done)
}

/// Changes the owner and due date. `Invalid` when the owner is not a member of the project.
pub async fn update_request(
    pool: &PgPool,
    project_id: i64,
    request_id: i64,
    actor_id: i64,
    owner: &Owner,
    due_date: Option<&str>,
) -> Result<Change, DbError> {
    let (assignee, owner_name) = owner.parts();
    let mut transaction = pool.begin().await?;
    let updated = sqlx::query(
        "UPDATE remediation_requests
         SET assignee_user_id = $3, owner_name = btrim($4), due_date = $5::date, updated_at = now()
         WHERE project_id = $1 AND id = $2",
    )
    .bind(project_id)
    .bind(request_id)
    .bind(assignee)
    .bind(owner_name)
    .bind(due_date)
    .execute(&mut *transaction)
    .await?
    .rows_affected();
    if updated == 0 {
        return Ok(Change::NotFound);
    }
    record_audit_event(
        &mut *transaction,
        Some(actor_id),
        Some(project_id),
        REQUEST_UPDATED_ACTION,
        &request_id.to_string(),
    )
    .await?;
    transaction.commit().await?;
    Ok(Change::Done)
}

pub async fn set_priority(
    pool: &PgPool,
    project_id: i64,
    request_id: i64,
    actor_id: i64,
    priority: Priority,
) -> Result<Change, DbError> {
    let mut transaction = pool.begin().await?;
    let updated = sqlx::query(
        "UPDATE remediation_requests SET priority = $3, updated_at = now() WHERE project_id = $1 AND id = $2",
    )
    .bind(project_id)
    .bind(request_id)
    .bind(priority.as_str())
    .execute(&mut *transaction)
    .await?
    .rows_affected();
    if updated == 0 {
        return Ok(Change::NotFound);
    }
    record_audit_event(
        &mut *transaction,
        Some(actor_id),
        Some(project_id),
        REQUEST_UPDATED_ACTION,
        &format!("{request_id}:priority {}", priority.as_str()),
    )
    .await?;
    transaction.commit().await?;
    Ok(Change::Done)
}

/// What adding or removing one finding did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ItemChange {
    Done,
    /// No such request in this project.
    NotFound,
    /// The request is resolved, verified or closed as won't fix: what it held is the record.
    Closed,
    /// The finding is not in this project (when adding) or not in this request (when removing).
    NoSuchFinding,
    AlreadyThere,
    /// The request holds [`MAX_ITEMS_PER_REQUEST`] findings.
    Full,
}

/// Adds or removes one finding by hand. Neither the finding's status nor the request's changes.
pub async fn set_item(
    pool: &PgPool,
    project_id: i64,
    request_id: i64,
    finding_id: i64,
    actor_id: i64,
    is_member: bool,
) -> Result<ItemChange, DbError> {
    let mut transaction = pool.begin().await?;
    let status: Option<String> = sqlx::query_scalar(
        "SELECT status FROM remediation_requests WHERE project_id = $1 AND id = $2 FOR UPDATE",
    )
    .bind(project_id)
    .bind(request_id)
    .fetch_optional(&mut *transaction)
    .await?;
    let Some(status) = status else {
        return Ok(ItemChange::NotFound);
    };
    if matches!(status.as_str(), "resolved" | "verified" | "wont_fix") {
        return Ok(ItemChange::Closed);
    }
    if is_member {
        let (exists, has_it, count): (bool, bool, i64) = sqlx::query_as(
            "SELECT EXISTS (SELECT 1 FROM findings WHERE project_id = $1 AND id = $3),
                    EXISTS (SELECT 1 FROM remediation_items WHERE request_id = $2 AND finding_id = $3),
                    (SELECT count(*) FROM remediation_items WHERE request_id = $2)",
        )
        .bind(project_id)
        .bind(request_id)
        .bind(finding_id)
        .fetch_one(&mut *transaction)
        .await?;
        if !exists {
            return Ok(ItemChange::NoSuchFinding);
        }
        if has_it {
            return Ok(ItemChange::AlreadyThere);
        }
        if count >= MAX_ITEMS_PER_REQUEST as i64 {
            return Ok(ItemChange::Full);
        }
        sqlx::query(
            "INSERT INTO remediation_items (project_id, request_id, finding_id) VALUES ($1, $2, $3)",
        )
        .bind(project_id)
        .bind(request_id)
        .bind(finding_id)
        .execute(&mut *transaction)
        .await?;
    } else {
        let removed = sqlx::query(
            "DELETE FROM remediation_items WHERE project_id = $1 AND request_id = $2 AND finding_id = $3",
        )
        .bind(project_id)
        .bind(request_id)
        .bind(finding_id)
        .execute(&mut *transaction)
        .await?
        .rows_affected();
        if removed == 0 {
            return Ok(ItemChange::NoSuchFinding);
        }
    }
    record_audit_event(
        &mut *transaction,
        Some(actor_id),
        Some(project_id),
        if is_member {
            ITEM_ADDED_ACTION
        } else {
            ITEM_REMOVED_ACTION
        },
        &format!("{request_id}:finding {finding_id}"),
    )
    .await?;
    transaction.commit().await?;
    Ok(ItemChange::Done)
}

/// Open or regressed findings that are not in the request yet, the most severe first: what a person can add.
pub async fn list_addable(
    pool: &PgPool,
    project_id: i64,
    request_id: i64,
) -> Result<Vec<ItemRow>, DbError> {
    Ok(sqlx::query_as(
        "SELECT f.id AS finding_id, f.severity, d.title, d.source = 'manual' AS manual, a.value AS asset_value,
                f.location, f.status
         FROM findings f
         JOIN assets a ON a.project_id = f.project_id AND a.id = f.asset_id
         JOIN finding_definitions d ON d.id = f.definition_id
         WHERE f.project_id = $1 AND f.status IN ('open', 'regressed')
           AND NOT EXISTS (SELECT 1 FROM remediation_items i WHERE i.request_id = $2 AND i.finding_id = f.id)
         ORDER BY f.severity DESC, f.id DESC LIMIT $3",
    )
    .bind(project_id)
    .bind(request_id)
    .bind(MAX_PAGE_SIZE)
    .fetch_all(pool)
    .await?)
}

#[derive(Debug, Clone, sqlx::FromRow)]
pub struct MessageRow {
    pub author: String,
    pub body: String,
    pub created_at: String,
}

pub async fn add_message(
    pool: &PgPool,
    project_id: i64,
    request_id: i64,
    author_id: i64,
    body: &str,
) -> Result<Change, DbError> {
    let mut transaction = pool.begin().await?;
    let exists: Option<i64> = sqlx::query_scalar(
        "SELECT id FROM remediation_requests WHERE project_id = $1 AND id = $2 FOR SHARE",
    )
    .bind(project_id)
    .bind(request_id)
    .fetch_optional(&mut *transaction)
    .await?;
    if exists.is_none() {
        return Ok(Change::NotFound);
    }
    sqlx::query(
        "INSERT INTO remediation_messages (project_id, request_id, author_id, body)
         VALUES ($1, $2, $3, btrim($4))",
    )
    .bind(project_id)
    .bind(request_id)
    .bind(author_id)
    .bind(body)
    .execute(&mut *transaction)
    .await?;
    record_audit_event(
        &mut *transaction,
        Some(author_id),
        Some(project_id),
        REQUEST_MESSAGE_ACTION,
        &request_id.to_string(),
    )
    .await?;
    transaction.commit().await?;
    Ok(Change::Done)
}

pub async fn list_messages(
    pool: &PgPool,
    project_id: i64,
    request_id: i64,
) -> Result<Vec<MessageRow>, DbError> {
    Ok(sqlx::query_as(
        "SELECT COALESCE(u.username::text, 'deleted user') AS author, m.body, m.created_at::text AS created_at
         FROM remediation_messages m LEFT JOIN users u ON u.id = m.author_id
         WHERE m.project_id = $1 AND m.request_id = $2 ORDER BY m.id",
    )
    .bind(project_id)
    .bind(request_id)
    .fetch_all(pool)
    .await?)
}

/// The one thing a note is attached to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NoteTarget {
    Finding(i64),
    Request(i64),
    Waiver(i64),
    Asset(i64),
}

impl NoteTarget {
    /// The four parent columns in table order, exactly one of them set.
    fn columns(self) -> [Option<i64>; 4] {
        match self {
            Self::Finding(id) => [Some(id), None, None, None],
            Self::Request(id) => [None, Some(id), None, None],
            Self::Waiver(id) => [None, None, Some(id), None],
            Self::Asset(id) => [None, None, None, Some(id)],
        }
    }

    fn label(self) -> String {
        match self {
            Self::Finding(id) => format!("finding:{id}"),
            Self::Request(id) => format!("remediation:{id}"),
            Self::Waiver(id) => format!("waiver:{id}"),
            Self::Asset(id) => format!("asset:{id}"),
        }
    }
}

/// Adds a note. `Invalid` when the parent is not in this project.
pub async fn add_note(
    pool: &PgPool,
    project_id: i64,
    author_id: i64,
    target: NoteTarget,
    body: &str,
) -> Result<(), DbError> {
    let [finding, request, waiver, asset] = target.columns();
    let mut transaction = pool.begin().await?;
    sqlx::query(
        "INSERT INTO notes (project_id, author_id, body, finding_id, remediation_id, waiver_id, asset_id)
         VALUES ($1, $2, btrim($3), $4, $5, $6, $7)",
    )
    .bind(project_id)
    .bind(author_id)
    .bind(body)
    .bind(finding)
    .bind(request)
    .bind(waiver)
    .bind(asset)
    .execute(&mut *transaction)
    .await?;
    record_audit_event(
        &mut *transaction,
        Some(author_id),
        Some(project_id),
        NOTE_ADDED_ACTION,
        &target.label(),
    )
    .await?;
    transaction.commit().await?;
    Ok(())
}

pub async fn list_notes(
    pool: &PgPool,
    project_id: i64,
    target: NoteTarget,
) -> Result<Vec<MessageRow>, DbError> {
    let [finding, request, waiver, asset] = target.columns();
    Ok(sqlx::query_as(
        "SELECT COALESCE(u.username::text, 'deleted user') AS author, n.body, n.created_at::text AS created_at
         FROM notes n LEFT JOIN users u ON u.id = n.author_id
         WHERE n.project_id = $1
           AND n.finding_id IS NOT DISTINCT FROM $2 AND n.remediation_id IS NOT DISTINCT FROM $3
           AND n.waiver_id IS NOT DISTINCT FROM $4 AND n.asset_id IS NOT DISTINCT FROM $5
         ORDER BY n.id",
    )
    .bind(project_id)
    .bind(finding)
    .bind(request)
    .bind(waiver)
    .bind(asset)
    .fetch_all(pool)
    .await?)
}
