//! Vendors: third parties watched from outside by passive means only. Nothing here reads or writes `assets`, and a
//! vendor domain is excluded from every scan (see [`crate::scope_rules::active_rules`]). Every change by a person is
//! audited in its own transaction.

use serde_json::Value;
use sqlx::{PgConnection, PgPool};

use crate::reports::Table;
use crate::{DbError, record_audit_event, record_audit_event_with_detail};

/// The job that looks at one vendor (`{"vendor_id": n}` on the `io` queue).
pub const VENDOR_JOB_KIND: &str = "vendor.observe";
pub const TIERS: [&str; 4] = ["critical", "high", "medium", "low"];
pub const MAX_DOMAINS: usize = 10;
pub const MAX_VENDORS: i64 = 500;
pub const MAX_QUESTIONNAIRES: i64 = 50;
/// Days between two automatic checks of a vendor.
const CHECK_INTERVAL_DAYS: i32 = 7;
/// Hours before a domain is looked at again, by anyone.
const VISIT_SPACING_HOURS: i32 = 20;
/// Checks kept per vendor domain.
const KEPT_CHECKS: i64 = 100;

#[derive(Debug, Clone, Default)]
pub struct VendorFields {
    pub name: String,
    pub owner: String,
    pub tier: String,
    pub services: String,
    pub notes: String,
}

#[derive(Debug, Clone, sqlx::FromRow)]
pub struct Vendor {
    pub id: i64,
    pub name: String,
    pub owner: String,
    pub tier: String,
    pub services: String,
    pub notes: String,
}

/// A vendor with the outcome of the latest check of each of its domains: the worst score and the signals read.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct VendorRow {
    pub id: i64,
    pub name: String,
    pub owner: String,
    pub tier: String,
    pub services: String,
    pub domains: String,
    pub score: Option<i16>,
    pub signals_read: i64,
    pub domains_checked: i64,
    /// UTC to the minute; empty when never checked.
    pub checked_at: String,
    pub open_questionnaires: i64,
}

#[derive(Debug, PartialEq, Eq)]
pub enum SaveOutcome {
    Saved(i64),
    NameTaken,
    /// Another vendor of the project lists this domain.
    DomainTaken(String),
    /// The domain is, holds or lies under a name this project owns or tests.
    Owned(String),
    TooMany,
    /// Domains are scan exclusions: only a project admin adds, changes or removes them.
    DomainsNeedAdmin,
    NotFound,
}

pub async fn checks_enabled(pool: &PgPool, project_id: i64) -> Result<bool, DbError> {
    Ok(
        sqlx::query_scalar("SELECT checks_enabled FROM vendor_settings WHERE project_id = $1")
            .bind(project_id)
            .fetch_optional(pool)
            .await?
            .unwrap_or(false),
    )
}

pub async fn set_checks_enabled(
    pool: &PgPool,
    project_id: i64,
    enabled: bool,
    actor_user_id: i64,
) -> Result<(), DbError> {
    let mut transaction = pool.begin().await?;
    sqlx::query(
        "INSERT INTO vendor_settings (project_id, checks_enabled) VALUES ($1, $2)
         ON CONFLICT (project_id) DO UPDATE SET checks_enabled = EXCLUDED.checks_enabled",
    )
    .bind(project_id)
    .bind(enabled)
    .execute(&mut *transaction)
    .await?;
    let action = if enabled {
        "vendor_checks_enabled"
    } else {
        "vendor_checks_disabled"
    };
    record_audit_event(
        &mut *transaction,
        Some(actor_user_id),
        Some(project_id),
        action,
        "vendors",
    )
    .await?;
    transaction.commit().await?;
    Ok(())
}

/// The first of `domains` that overlaps a name this project has declared its own or may test.
async fn owned_overlap(
    connection: &mut PgConnection,
    project_id: i64,
    domains: &[String],
) -> Result<Option<String>, DbError> {
    Ok(sqlx::query_scalar(
        "SELECT d.domain FROM unnest($2::text[]) AS d (domain)
         WHERE EXISTS (SELECT 1 FROM assets a
                       WHERE a.project_id = $1 AND a.kind IN ('root_domain', 'hostname')
                         AND a.scope_tier IN ('owned_root', 'owned_host', 'co_brand')
                         AND (a.value = d.domain
                              OR right(a.value, length(d.domain) + 1) = '.' || d.domain
                              OR right(d.domain, length(a.value) + 1) = '.' || a.value))
         LIMIT 1",
    )
    .bind(project_id)
    .bind(domains)
    .fetch_optional(connection)
    .await?)
}

/// Creates (`vendor_id` none) or replaces a vendor. `domains` are normalised hostnames. Without
/// `may_change_domains` (a project admin), a vendor keeps exactly the domains it has, so none can be created.
pub async fn save(
    pool: &PgPool,
    project_id: i64,
    vendor_id: Option<i64>,
    fields: &VendorFields,
    domains: &[String],
    actor_user_id: i64,
    may_change_domains: bool,
) -> Result<SaveOutcome, DbError> {
    let mut transaction = pool.begin().await?;
    // The lock keeps an admin's change of the domains from being undone by a save that was compared before it.
    let mut before: Vec<String> = Vec::new();
    if let Some(id) = vendor_id {
        let found: Option<i64> = sqlx::query_scalar(
            "SELECT id FROM vendors WHERE project_id = $1 AND id = $2 FOR UPDATE",
        )
        .bind(project_id)
        .bind(id)
        .fetch_optional(&mut *transaction)
        .await?;
        if found.is_none() {
            return Ok(SaveOutcome::NotFound);
        }
        before = domains_of(&mut transaction, project_id, id).await?;
    }
    let removed: Vec<&String> = before.iter().filter(|old| !domains.contains(old)).collect();
    let added = domains.iter().any(|new| !before.contains(new));
    if !may_change_domains && (added || !removed.is_empty()) {
        return Ok(SaveOutcome::DomainsNeedAdmin);
    }
    if let Some(domain) = owned_overlap(&mut transaction, project_id, domains).await? {
        return Ok(SaveOutcome::Owned(domain));
    }
    let name_taken: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM vendors WHERE project_id = $1 AND lower(name) = lower($2)
                        AND id IS DISTINCT FROM $3)",
    )
    .bind(project_id)
    .bind(&fields.name)
    .bind(vendor_id)
    .fetch_one(&mut *transaction)
    .await?;
    if name_taken {
        return Ok(SaveOutcome::NameTaken);
    }
    let taken: Option<String> = sqlx::query_scalar(
        "SELECT domain FROM vendor_domains WHERE project_id = $1 AND domain = ANY($2)
         AND vendor_id IS DISTINCT FROM $3 LIMIT 1",
    )
    .bind(project_id)
    .bind(domains)
    .bind(vendor_id)
    .fetch_optional(&mut *transaction)
    .await?;
    if let Some(domain) = taken {
        return Ok(SaveOutcome::DomainTaken(domain));
    }
    let id: i64 = match vendor_id {
        Some(id) => {
            let found: Option<i64> = sqlx::query_scalar(
                "UPDATE vendors SET name = $3, owner = $4, tier = $5, services = $6, notes = $7
                 WHERE project_id = $1 AND id = $2 RETURNING id",
            )
            .bind(project_id)
            .bind(id)
            .bind(&fields.name)
            .bind(&fields.owner)
            .bind(&fields.tier)
            .bind(&fields.services)
            .bind(&fields.notes)
            .fetch_optional(&mut *transaction)
            .await?;
            match found {
                Some(id) => id,
                None => return Ok(SaveOutcome::NotFound),
            }
        }
        None => {
            let count: i64 =
                sqlx::query_scalar("SELECT count(*) FROM vendors WHERE project_id = $1")
                    .bind(project_id)
                    .fetch_one(&mut *transaction)
                    .await?;
            if count >= MAX_VENDORS {
                return Ok(SaveOutcome::TooMany);
            }
            sqlx::query_scalar(
                "INSERT INTO vendors (project_id, name, owner, tier, services, notes)
                 VALUES ($1, $2, $3, $4, $5, $6) RETURNING id",
            )
            .bind(project_id)
            .bind(&fields.name)
            .bind(&fields.owner)
            .bind(&fields.tier)
            .bind(&fields.services)
            .bind(&fields.notes)
            .fetch_one(&mut *transaction)
            .await?
        }
    };
    sqlx::query(
        "DELETE FROM vendor_domains WHERE project_id = $1 AND vendor_id = $2 AND domain <> ALL($3)",
    )
    .bind(project_id)
    .bind(id)
    .bind(domains)
    .execute(&mut *transaction)
    .await?;
    sqlx::query(
        "INSERT INTO vendor_domains (project_id, vendor_id, domain)
         SELECT $1, $2, unnest($3::text[]) ON CONFLICT DO NOTHING",
    )
    .bind(project_id)
    .bind(id)
    .bind(domains)
    .execute(&mut *transaction)
    .await?;
    let action = if vendor_id.is_some() {
        "vendor_updated"
    } else {
        "vendor_created"
    };
    record_audit_event_with_detail(
        &mut *transaction,
        Some(actor_user_id),
        Some(project_id),
        action,
        &fields.name,
        &serde_json::json!({ "domains": domains, "removed": removed }),
    )
    .await?;
    transaction.commit().await?;
    Ok(SaveOutcome::Saved(id))
}

pub async fn delete(
    pool: &PgPool,
    project_id: i64,
    vendor_id: i64,
    actor_user_id: i64,
) -> Result<bool, DbError> {
    let mut transaction = pool.begin().await?;
    let domains = domains_of(&mut transaction, project_id, vendor_id).await?;
    let name: Option<String> =
        sqlx::query_scalar("DELETE FROM vendors WHERE project_id = $1 AND id = $2 RETURNING name")
            .bind(project_id)
            .bind(vendor_id)
            .fetch_optional(&mut *transaction)
            .await?;
    if let Some(name) = &name {
        record_audit_event_with_detail(
            &mut *transaction,
            Some(actor_user_id),
            Some(project_id),
            "vendor_deleted",
            name,
            &serde_json::json!({ "removed": domains }),
        )
        .await?;
    }
    transaction.commit().await?;
    Ok(name.is_some())
}

pub async fn find(
    pool: &PgPool,
    project_id: i64,
    vendor_id: i64,
) -> Result<Option<Vendor>, DbError> {
    Ok(sqlx::query_as(
        "SELECT id, name, owner, tier, services, notes FROM vendors WHERE project_id = $1 AND id = $2",
    )
    .bind(project_id)
    .bind(vendor_id)
    .fetch_optional(pool)
    .await?)
}

/// Every vendor of the project, most critical first.
pub async fn list(pool: &PgPool, project_id: i64) -> Result<Vec<VendorRow>, DbError> {
    Ok(sqlx::query_as(
        "SELECT v.id, v.name, v.owner, v.tier, v.services,
                COALESCE((SELECT string_agg(d.domain, ' ' ORDER BY d.domain) FROM vendor_domains d
                          WHERE d.project_id = v.project_id AND d.vendor_id = v.id), '') AS domains,
                min(c.score) AS score,
                COALESCE(sum(cardinality(c.signals_read)), 0)::bigint AS signals_read,
                count(c.id) AS domains_checked,
                COALESCE(to_char(max(c.checked_at) AT TIME ZONE 'UTC', 'YYYY-MM-DD HH24:MI'), '') AS checked_at,
                (SELECT count(*) FROM vendor_questionnaires q
                 WHERE q.project_id = v.project_id AND q.vendor_id = v.id AND q.completed_at IS NULL)
                    AS open_questionnaires
         FROM vendors v
         LEFT JOIN LATERAL (
             SELECT DISTINCT ON (k.domain) k.id, k.score, k.signals_read, k.checked_at
             FROM vendor_checks k
             JOIN vendor_domains d ON d.project_id = k.project_id AND d.vendor_id = k.vendor_id AND d.domain = k.domain
             WHERE k.project_id = v.project_id AND k.vendor_id = v.id
             ORDER BY k.domain, k.id DESC) c ON true
         WHERE v.project_id = $1
         GROUP BY v.project_id, v.id
         ORDER BY array_position(ARRAY['critical', 'high', 'medium', 'low'], v.tier), lower(v.name)",
    )
    .bind(project_id)
    .fetch_all(pool)
    .await?)
}

pub async fn domains(
    pool: &PgPool,
    project_id: i64,
    vendor_id: i64,
) -> Result<Vec<String>, DbError> {
    Ok(sqlx::query_scalar(
        "SELECT domain FROM vendor_domains WHERE project_id = $1 AND vendor_id = $2 ORDER BY domain",
    )
    .bind(project_id)
    .bind(vendor_id)
    .fetch_all(pool)
    .await?)
}

async fn domains_of(
    connection: &mut PgConnection,
    project_id: i64,
    vendor_id: i64,
) -> Result<Vec<String>, DbError> {
    Ok(sqlx::query_scalar(
        "SELECT domain FROM vendor_domains WHERE project_id = $1 AND vendor_id = $2 ORDER BY domain",
    )
    .bind(project_id)
    .bind(vendor_id)
    .fetch_all(connection)
    .await?)
}

/// A vendor domain as the Exclusions page lists it.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct ExcludedDomain {
    pub domain: String,
    pub vendor_id: i64,
    pub vendor: String,
}

/// Every vendor domain of the project: each is excluded from scans, with everything below it.
pub async fn excluded_domains(
    pool: &PgPool,
    project_id: i64,
) -> Result<Vec<ExcludedDomain>, DbError> {
    Ok(sqlx::query_as(
        "SELECT d.domain, v.id AS vendor_id, v.name AS vendor FROM vendor_domains d
         JOIN vendors v ON v.project_id = d.project_id AND v.id = d.vendor_id
         WHERE d.project_id = $1 ORDER BY d.domain",
    )
    .bind(project_id)
    .fetch_all(pool)
    .await?)
}

/// Whether any of these assets is an owned or accepted name at or below a vendor domain, which no scan tests.
pub async fn under_vendor_domain(
    pool: &PgPool,
    project_id: i64,
    asset_ids: &[i64],
) -> Result<bool, DbError> {
    Ok(sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM assets a JOIN vendor_domains d ON d.project_id = a.project_id
                 AND (a.value = d.domain OR right(a.value, length(d.domain) + 1) = '.' || d.domain)
             WHERE a.project_id = $1 AND a.id = ANY($2) AND a.kind IN ('root_domain', 'hostname')
               AND a.scope_tier IN ('owned_root', 'owned_host', 'co_brand'))",
    )
    .bind(project_id)
    .bind(asset_ids)
    .fetch_one(pool)
    .await?)
}

#[derive(Debug, Clone, sqlx::FromRow)]
pub struct CheckRow {
    pub domain: String,
    pub checked_at: String,
    pub score: Option<i16>,
    pub signals_read: Vec<String>,
    pub findings: Value,
}

/// The newest checks of a vendor, newest first.
pub async fn history(
    pool: &PgPool,
    project_id: i64,
    vendor_id: i64,
    limit: i64,
) -> Result<Vec<CheckRow>, DbError> {
    Ok(sqlx::query_as(
        "SELECT domain, to_char(checked_at AT TIME ZONE 'UTC', 'YYYY-MM-DD HH24:MI') AS checked_at, score,
                signals_read, findings
         FROM vendor_checks WHERE project_id = $1 AND vendor_id = $2 ORDER BY id DESC LIMIT $3",
    )
    .bind(project_id)
    .bind(vendor_id)
    .bind(limit)
    .fetch_all(pool)
    .await?)
}

#[derive(Debug, Clone, sqlx::FromRow)]
pub struct ChangeRow {
    pub at: String,
    pub title: String,
}

pub async fn changes(
    pool: &PgPool,
    project_id: i64,
    vendor_id: i64,
) -> Result<Vec<ChangeRow>, DbError> {
    Ok(sqlx::query_as(
        "SELECT to_char(created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD HH24:MI') AS at, title
         FROM change_events
         WHERE project_id = $1 AND kind = 'vendor_change' AND detail ->> 'vendor_id' = $2::text
         ORDER BY id DESC LIMIT 50",
    )
    .bind(project_id)
    .bind(vendor_id)
    .fetch_all(pool)
    .await?)
}

/// Queues a check of the vendor. `false` when checks are off or one is queued already.
pub async fn request_check(
    pool: &PgPool,
    project_id: i64,
    vendor_id: i64,
    actor_user_id: i64,
) -> Result<bool, DbError> {
    let mut transaction = pool.begin().await?;
    let queued = enqueue(&mut transaction, project_id, vendor_id).await?;
    if queued {
        record_audit_event(
            &mut *transaction,
            Some(actor_user_id),
            Some(project_id),
            "vendor_check_requested",
            &vendor_id.to_string(),
        )
        .await?;
    }
    transaction.commit().await?;
    Ok(queued)
}

async fn enqueue(
    connection: &mut PgConnection,
    project_id: i64,
    vendor_id: i64,
) -> Result<bool, DbError> {
    let inserted = sqlx::query(
        "INSERT INTO jobs (queue, kind, payload, project_id, max_attempts, dedupe_key)
         SELECT 'io', $3, jsonb_build_object('vendor_id', v.id), v.project_id, 3, $3 || ':' || v.id
         FROM vendors v
         JOIN vendor_settings s ON s.project_id = v.project_id AND s.checks_enabled
         JOIN projects p ON p.id = v.project_id AND p.archived_at IS NULL
         WHERE v.project_id = $1 AND v.id = $2
         ON CONFLICT (dedupe_key) WHERE dedupe_key IS NOT NULL AND status IN ('queued', 'running') DO NOTHING",
    )
    .bind(project_id)
    .bind(vendor_id)
    .bind(VENDOR_JOB_KIND)
    .execute(connection)
    .await?
    .rows_affected();
    Ok(inserted == 1)
}

/// Queues the vendors that are due, at most `limit`, and moves their schedule on. Returns how many.
pub async fn enqueue_due(pool: &PgPool, limit: i64) -> Result<u64, DbError> {
    let mut transaction = pool.begin().await?;
    let due: Vec<(i64, i64)> = sqlx::query_as(
        "SELECT v.project_id, v.id FROM vendors v
         JOIN vendor_settings s ON s.project_id = v.project_id AND s.checks_enabled
         JOIN projects p ON p.id = v.project_id AND p.archived_at IS NULL
         WHERE v.next_check_at IS NULL OR v.next_check_at <= now()
         ORDER BY v.next_check_at NULLS FIRST, v.id LIMIT $1 FOR UPDATE OF v SKIP LOCKED",
    )
    .bind(limit)
    .fetch_all(&mut *transaction)
    .await?;
    let mut queued = 0;
    for (project_id, vendor_id) in due {
        queued += u64::from(enqueue(&mut transaction, project_id, vendor_id).await?);
        sqlx::query(
            "UPDATE vendors SET next_check_at = now() + make_interval(days => $3)
             WHERE project_id = $1 AND id = $2",
        )
        .bind(project_id)
        .bind(vendor_id)
        .bind(CHECK_INTERVAL_DAYS)
        .execute(&mut *transaction)
        .await?;
    }
    transaction.commit().await?;
    Ok(queued)
}

/// Takes the day's visit of `domain`; `false` when somebody had it within the spacing.
pub async fn claim_visit(pool: &PgPool, domain: &str) -> Result<bool, DbError> {
    Ok(sqlx::query(
        "INSERT INTO vendor_domain_visits (domain, visited_at) VALUES ($1, now())
         ON CONFLICT (domain) DO UPDATE SET visited_at = now()
         WHERE vendor_domain_visits.visited_at < now() - make_interval(hours => $2)",
    )
    .bind(domain)
    .bind(VISIT_SPACING_HOURS)
    .execute(pool)
    .await?
    .rows_affected()
        == 1)
}

/// The day's visit of `domain` went to somebody else (another project lists it too): when this vendor has no recent
/// reading of it, try again tomorrow rather than next week, where the same order could starve it for good.
pub async fn retry_tomorrow(
    pool: &PgPool,
    project_id: i64,
    vendor_id: i64,
    domain: &str,
) -> Result<(), DbError> {
    sqlx::query(
        "UPDATE vendors SET next_check_at = LEAST(next_check_at, now() + interval '1 day')
         WHERE project_id = $1 AND id = $2 AND NOT EXISTS (
             SELECT 1 FROM vendor_checks WHERE project_id = $1 AND vendor_id = $2 AND domain = $3
             AND checked_at > now() - interval '6 days')",
    )
    .bind(project_id)
    .bind(vendor_id)
    .bind(domain)
    .execute(pool)
    .await?;
    Ok(())
}

/// What was last read for a domain, without a lock: enough to know where to go on in a feed.
pub async fn read_state(
    pool: &PgPool,
    project_id: i64,
    vendor_id: i64,
    domain: &str,
) -> Result<Option<Value>, DbError> {
    Ok(sqlx::query_scalar(
        "SELECT state FROM vendor_domains WHERE project_id = $1 AND vendor_id = $2 AND domain = $3",
    )
    .bind(project_id)
    .bind(vendor_id)
    .bind(domain)
    .fetch_optional(pool)
    .await?)
}

/// What was last read for a domain, locked for the transaction that records the next check. `None` when the domain
/// is no longer the vendor's.
pub async fn lock_state(
    connection: &mut PgConnection,
    project_id: i64,
    vendor_id: i64,
    domain: &str,
) -> Result<Option<Value>, DbError> {
    Ok(sqlx::query_scalar(
        "SELECT state FROM vendor_domains WHERE project_id = $1 AND vendor_id = $2 AND domain = $3 FOR UPDATE",
    )
    .bind(project_id)
    .bind(vendor_id)
    .bind(domain)
    .fetch_optional(connection)
    .await?)
}

pub struct NewCheck<'a> {
    pub domain: &'a str,
    pub score: Option<i16>,
    pub signals_read: &'a [String],
    pub observation: &'a Value,
    pub findings: &'a Value,
    pub state: &'a Value,
}

pub async fn record_check(
    connection: &mut PgConnection,
    project_id: i64,
    vendor_id: i64,
    check: &NewCheck<'_>,
) -> Result<(), DbError> {
    sqlx::query("UPDATE vendor_domains SET state = $3 WHERE project_id = $1 AND domain = $2")
        .bind(project_id)
        .bind(check.domain)
        .bind(check.state)
        .execute(&mut *connection)
        .await?;
    sqlx::query(
        "INSERT INTO vendor_checks (project_id, vendor_id, domain, score, signals_read, observation, findings)
         VALUES ($1, $2, $3, $4, $5, $6, $7)",
    )
    .bind(project_id)
    .bind(vendor_id)
    .bind(check.domain)
    .bind(check.score)
    .bind(check.signals_read)
    .bind(check.observation)
    .bind(check.findings)
    .execute(&mut *connection)
    .await?;
    sqlx::query(
        "DELETE FROM vendor_checks WHERE project_id = $1 AND vendor_id = $2 AND domain = $3 AND id <= (
             SELECT id FROM vendor_checks WHERE project_id = $1 AND vendor_id = $2 AND domain = $3
             ORDER BY id DESC OFFSET $4 LIMIT 1)",
    )
    .bind(project_id)
    .bind(vendor_id)
    .bind(check.domain)
    .bind(KEPT_CHECKS)
    .execute(connection)
    .await?;
    Ok(())
}

/// A change worth telling about: alert rules see it as the event kind `vendor_change`.
pub async fn record_change(
    connection: &mut PgConnection,
    project_id: i64,
    vendor_id: i64,
    domain: &str,
    severity: i16,
    title: &str,
) -> Result<(), DbError> {
    let title: String = title.chars().take(300).collect();
    sqlx::query(
        "INSERT INTO change_events (project_id, kind, severity, title, detail)
         VALUES ($1, 'vendor_change', $2, $3, jsonb_build_object('vendor_id', $4::bigint, 'domain', $5::text))",
    )
    .bind(project_id)
    .bind(severity)
    .bind(title)
    .bind(vendor_id)
    .bind(domain)
    .execute(connection)
    .await?;
    Ok(())
}

#[derive(Debug, Clone, sqlx::FromRow)]
pub struct Questionnaire {
    pub id: i64,
    pub reviewer: String,
    /// `YYYY-MM-DD`, or empty.
    pub due_on: String,
    /// Empty while open.
    pub completed_at: String,
    pub is_overdue: bool,
    pub answers: Value,
}

const QUESTIONNAIRE_COLUMNS: &str =
    "id, reviewer, COALESCE(to_char(due_on, 'YYYY-MM-DD'), '') AS due_on,
    COALESCE(to_char(completed_at AT TIME ZONE 'UTC', 'YYYY-MM-DD'), '') AS completed_at,
    COALESCE(completed_at IS NULL AND due_on < current_date, false) AS is_overdue, answers";

pub async fn questionnaires(
    pool: &PgPool,
    project_id: i64,
    vendor_id: i64,
) -> Result<Vec<Questionnaire>, DbError> {
    let sql = format!(
        "SELECT {QUESTIONNAIRE_COLUMNS} FROM vendor_questionnaires
         WHERE project_id = $1 AND vendor_id = $2 ORDER BY id DESC"
    );
    Ok(sqlx::query_as(sqlx::AssertSqlSafe(sql))
        .bind(project_id)
        .bind(vendor_id)
        .fetch_all(pool)
        .await?)
}

pub async fn questionnaire(
    pool: &PgPool,
    project_id: i64,
    vendor_id: i64,
    id: i64,
) -> Result<Option<Questionnaire>, DbError> {
    let sql = format!(
        "SELECT {QUESTIONNAIRE_COLUMNS} FROM vendor_questionnaires
         WHERE project_id = $1 AND vendor_id = $2 AND id = $3"
    );
    Ok(sqlx::query_as(sqlx::AssertSqlSafe(sql))
        .bind(project_id)
        .bind(vendor_id)
        .bind(id)
        .fetch_optional(pool)
        .await?)
}

/// Opens a questionnaire for a vendor. `None` when there is no such vendor or it has too many.
pub async fn create_questionnaire(
    pool: &PgPool,
    project_id: i64,
    vendor_id: i64,
    reviewer: &str,
    due_on: Option<&str>,
    actor_user_id: i64,
) -> Result<Option<i64>, DbError> {
    let mut transaction = pool.begin().await?;
    let id: Option<i64> = sqlx::query_scalar(
        "INSERT INTO vendor_questionnaires (project_id, vendor_id, reviewer, due_on)
         SELECT v.project_id, v.id, $3, $4::date FROM vendors v
         WHERE v.project_id = $1 AND v.id = $2
           AND (SELECT count(*) FROM vendor_questionnaires q WHERE q.project_id = $1 AND q.vendor_id = $2) < $5
         RETURNING id",
    )
    .bind(project_id)
    .bind(vendor_id)
    .bind(reviewer)
    .bind(due_on)
    .bind(MAX_QUESTIONNAIRES)
    .fetch_optional(&mut *transaction)
    .await?;
    if let Some(id) = id {
        record_audit_event(
            &mut *transaction,
            Some(actor_user_id),
            Some(project_id),
            "vendor_questionnaire_created",
            &id.to_string(),
        )
        .await?;
        transaction.commit().await?;
    }
    Ok(id)
}

pub struct QuestionnaireUpdate<'a> {
    pub reviewer: &'a str,
    pub due_on: Option<&'a str>,
    pub completed: bool,
    pub answers: &'a Value,
}

pub async fn save_questionnaire(
    pool: &PgPool,
    project_id: i64,
    vendor_id: i64,
    id: i64,
    update: &QuestionnaireUpdate<'_>,
    actor_user_id: i64,
) -> Result<bool, DbError> {
    let mut transaction = pool.begin().await?;
    let changed = sqlx::query(
        "UPDATE vendor_questionnaires SET reviewer = $4, due_on = $5::date, answers = $6,
                completed_at = CASE WHEN $7 THEN COALESCE(completed_at, now()) END
         WHERE project_id = $1 AND vendor_id = $2 AND id = $3",
    )
    .bind(project_id)
    .bind(vendor_id)
    .bind(id)
    .bind(update.reviewer)
    .bind(update.due_on)
    .bind(update.answers)
    .bind(update.completed)
    .execute(&mut *transaction)
    .await?
    .rows_affected()
        == 1;
    if changed {
        record_audit_event(
            &mut *transaction,
            Some(actor_user_id),
            Some(project_id),
            "vendor_questionnaire_saved",
            &id.to_string(),
        )
        .await?;
    }
    transaction.commit().await?;
    Ok(changed)
}

/// The vendor list as CSV. `signals_total` is how many signals a full check of one domain reads.
pub async fn csv(pool: &PgPool, project_id: i64, signals_total: usize) -> Result<String, DbError> {
    let rows = list(pool, project_id)
        .await?
        .into_iter()
        .map(|row| {
            let domain_count = row.domains.split_whitespace().count();
            vec![
                row.name,
                row.domains,
                row.owner,
                row.tier,
                row.services,
                row.score
                    .map_or_else(String::new, |score| score.to_string()),
                format!("{}/{}", row.signals_read, domain_count * signals_total),
                row.checked_at,
                row.open_questionnaires.to_string(),
            ]
        })
        .collect();
    let table = Table {
        name: "Vendors",
        header: &[
            "name",
            "domains",
            "owner",
            "tier",
            "services",
            "passive_outside_view_score",
            "signals_read",
            "checked_at_utc",
            "open_questionnaires",
        ],
        rows,
    };
    Ok(table.csv())
}
