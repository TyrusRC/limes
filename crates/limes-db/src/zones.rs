//! Internal zones, the approval of their networks, and the remote workers that scan them.
//!
//! The assets of a zone carry its id and are never authorised for the ordinary scans (a constraint of the table), so
//! only [`is_approved_network`] admits them, and only the gate for remote workers asks it.

use crate::DbError;
use limes_core::asset::normalise_zone_network;
use limes_crypto::{NewApiToken, api_token_matches, parse_enrolment_token, parse_worker_token};
use sqlx::{PgConnection, PgPool};
use std::net::IpAddr;

pub const MAX_NAME_LEN: usize = 80;
/// How long an approval of a network may last.
pub const MAX_APPROVAL_DAYS: i32 = 365;
pub const DEFAULT_APPROVAL_DAYS: i32 = 90;
/// How long an enrolment token can be used.
pub const ENROLMENT_MINUTES: i32 = 60;
/// Refused uses of one token are written to the audit log at most this often.
const REFUSAL_AUDIT_MINUTES: i32 = 60;
const ONLINE_SECONDS: i32 = 90;

/// One line of printable text, trimmed.
fn clean_name(raw: &str) -> Result<&str, DbError> {
    let name = raw.trim();
    let is_plain = !name.chars().any(char::is_control);
    if name.is_empty() || name.chars().count() > MAX_NAME_LEN || !is_plain {
        return Err(DbError::Invalid);
    }
    Ok(name)
}

#[derive(Debug, Clone, sqlx::FromRow)]
pub struct Zone {
    pub id: i64,
    pub project_id: i64,
    pub name: String,
    pub is_enabled: bool,
}

pub async fn create_zone(
    connection: &mut PgConnection,
    project_id: i64,
    name: &str,
    created_by: i64,
) -> Result<Zone, DbError> {
    Ok(sqlx::query_as(
        "INSERT INTO internal_zones (project_id, name, created_by) VALUES ($1, $2, $3)
         RETURNING id, project_id, name, true AS is_enabled",
    )
    .bind(project_id)
    .bind(clean_name(name)?)
    .bind(created_by)
    .fetch_one(connection)
    .await?)
}

/// Turns a zone on or off. Off, its workers get no work, nothing they send is accepted, and its unused enrolment tokens
/// end for good.
pub async fn set_zone_enabled(
    connection: &mut PgConnection,
    zone_id: i64,
    enabled: bool,
) -> Result<Option<Zone>, DbError> {
    let zone = sqlx::query_as(
        "UPDATE internal_zones SET disabled_at = CASE WHEN $2 THEN NULL ELSE COALESCE(disabled_at, now()) END
         WHERE id = $1 RETURNING id, project_id, name, disabled_at IS NULL AS is_enabled",
    )
    .bind(zone_id)
    .bind(enabled)
    .fetch_optional(&mut *connection)
    .await?;
    if !enabled {
        sqlx::query(
            "UPDATE worker_enrolments SET expires_at = now()
             WHERE zone_id = $1 AND used_at IS NULL AND expires_at > now()",
        )
        .bind(zone_id)
        .execute(connection)
        .await?;
    }
    Ok(zone)
}

pub async fn list_zones(pool: &PgPool, project_id: i64) -> Result<Vec<Zone>, DbError> {
    Ok(sqlx::query_as(
        "SELECT id, project_id, name, disabled_at IS NULL AS is_enabled FROM internal_zones
         WHERE project_id = $1 ORDER BY name",
    )
    .bind(project_id)
    .fetch_all(pool)
    .await?)
}

/// A network of a zone with its current approval.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct ZoneNetwork {
    pub id: i64,
    pub zone_id: i64,
    pub asset_id: i64,
    pub network: String,
    pub approved_by: String,
    pub expires_at: String,
    pub is_expired: bool,
}

pub async fn list_networks(pool: &PgPool, project_id: i64) -> Result<Vec<ZoneNetwork>, DbError> {
    Ok(sqlx::query_as(
        "SELECT n.id, n.zone_id, n.asset_id, a.value AS network, COALESCE(u.username::text, '') AS approved_by,
                to_char(n.expires_at AT TIME ZONE 'UTC', 'YYYY-MM-DD HH24:MI \"UTC\"') AS expires_at,
                n.expires_at <= now() AS is_expired
         FROM zone_networks n JOIN assets a ON a.project_id = n.project_id AND a.id = n.asset_id
         LEFT JOIN users u ON u.id = n.approved_by
         WHERE n.project_id = $1 AND n.revoked_at IS NULL ORDER BY a.value::inet",
    )
    .bind(project_id)
    .fetch_all(pool)
    .await?)
}

/// Approves a private network of the zone for scanning until `days` from now and returns its canonical text; the same
/// network again renews the approval. `Invalid` for a network that may never be scanned or a zone that is not the
/// project's, `Conflict` when the network overlaps another one of the project: an address means one machine in a
/// project.
pub async fn approve_network(
    connection: &mut PgConnection,
    project_id: i64,
    zone_id: i64,
    network: &str,
    days: i32,
    approved_by: i64,
) -> Result<String, DbError> {
    let value = normalise_zone_network(network).map_err(|_| DbError::Invalid)?;
    if !(1..=MAX_APPROVAL_DAYS).contains(&days) {
        return Err(DbError::Invalid);
    }
    // Locking every zone of the project decides two approvals one after the other, so neither misses the other.
    let zones: Vec<i64> = sqlx::query_scalar(
        "SELECT id FROM internal_zones WHERE project_id = $1 ORDER BY id FOR UPDATE",
    )
    .bind(project_id)
    .fetch_all(&mut *connection)
    .await?;
    if !zones.contains(&zone_id) {
        return Err(DbError::Invalid);
    }
    let overlaps: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM zone_networks n JOIN assets a ON a.id = n.asset_id
         WHERE n.project_id = $1 AND n.revoked_at IS NULL AND a.value::inet && $2::inet
           AND NOT (a.value = $2 AND n.zone_id = $3))",
    )
    .bind(project_id)
    .bind(&value)
    .bind(zone_id)
    .fetch_one(&mut *connection)
    .await?;
    if overlaps {
        return Err(DbError::Conflict);
    }
    let asset_id: Option<i64> = sqlx::query_scalar(
        "INSERT INTO assets (project_id, kind, value, scope_tier, active_authorized, added_by, cadence_tier, zone_id)
         VALUES ($1, 'cidr', $2, 'owned_host', false, $3, 'off', $4)
         ON CONFLICT (project_id, kind, value) DO UPDATE SET last_seen = now() WHERE assets.zone_id = $4
         RETURNING id",
    )
    .bind(project_id)
    .bind(&value)
    .bind(approved_by)
    .bind(zone_id)
    .fetch_optional(&mut *connection)
    .await?;
    // Known from another zone, with what was found there.
    let asset_id = asset_id.ok_or(DbError::Conflict)?;
    sqlx::query(
        "UPDATE zone_networks SET revoked_at = now() WHERE asset_id = $1 AND revoked_at IS NULL",
    )
    .bind(asset_id)
    .execute(&mut *connection)
    .await?;
    sqlx::query(
        "INSERT INTO zone_networks (project_id, zone_id, asset_id, approved_by, expires_at)
         VALUES ($1, $2, $3, $4, now() + make_interval(days => $5))",
    )
    .bind(project_id)
    .bind(zone_id)
    .bind(asset_id)
    .bind(approved_by)
    .bind(days)
    .execute(connection)
    .await?;
    Ok(value)
}

/// Withdraws the approval; returns the network. A running scan of it is told to stop at its next heartbeat.
pub async fn revoke_network(
    connection: &mut PgConnection,
    project_id: i64,
    zone_id: i64,
    network_id: i64,
) -> Result<Option<String>, DbError> {
    Ok(sqlx::query_scalar(
        "UPDATE zone_networks n SET revoked_at = now() FROM assets a
         WHERE n.project_id = $1 AND n.zone_id = $2 AND n.id = $3 AND n.revoked_at IS NULL AND a.id = n.asset_id
         RETURNING a.value",
    )
    .bind(project_id)
    .bind(zone_id)
    .bind(network_id)
    .fetch_optional(connection)
    .await?)
}

/// Whether the asset is a network of an enabled zone with an approval in force, read at the time of use.
pub async fn is_approved_network(
    connection: &mut PgConnection,
    project_id: i64,
    asset_id: i64,
) -> Result<bool, DbError> {
    Ok(sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM zone_networks n
         JOIN assets a ON a.project_id = n.project_id AND a.id = n.asset_id AND a.zone_id = n.zone_id
         JOIN internal_zones z ON z.id = n.zone_id
         JOIN projects p ON p.id = n.project_id
         WHERE n.project_id = $1 AND n.asset_id = $2 AND n.revoked_at IS NULL AND n.expires_at > now()
           AND a.kind = 'cidr' AND a.scope_tier = 'owned_host' AND a.state <> 'retired'
           AND z.disabled_at IS NULL AND p.archived_at IS NULL)",
    )
    .bind(project_id)
    .bind(asset_id)
    .fetch_one(connection)
    .await?)
}

/// Records an address on which a scan of an approved network of the zone found something, and returns its asset and
/// whether it is new. `None` when no such network covers it or the address belongs to something else.
pub async fn record_address(
    connection: &mut PgConnection,
    project_id: i64,
    zone_id: i64,
    address: IpAddr,
) -> Result<Option<(i64, bool)>, DbError> {
    let value = address.to_string();
    let found: Option<(i64, bool)> = sqlx::query_as(
        "INSERT INTO assets (project_id, kind, value, parent_id, scope_tier, active_authorized, cadence_tier,
                             derived_from_network, zone_id)
         SELECT $1, 'ip', $3, a.id, 'owned_host', false, 'off', true, $2
         FROM zone_networks n JOIN assets a ON a.project_id = n.project_id AND a.id = n.asset_id
         WHERE n.project_id = $1 AND n.zone_id = $2 AND n.revoked_at IS NULL AND n.expires_at > now()
           AND $3::inet <<= a.value::inet
         LIMIT 1
         ON CONFLICT (project_id, kind, value) DO UPDATE SET last_seen = now(),
             state = CASE WHEN assets.state IN ('missing', 'stale') THEN 'active' ELSE assets.state END,
             missed_count = CASE WHEN assets.state IN ('missing', 'stale') THEN 0 ELSE assets.missed_count END
             WHERE assets.zone_id = $2
         RETURNING id, xmax = 0",
    )
    .bind(project_id)
    .bind(zone_id)
    .bind(&value)
    .fetch_optional(&mut *connection)
    .await?;
    if let Some((id, true)) = found {
        sqlx::query(
            "INSERT INTO change_events (project_id, kind, asset_id, title, detail)
             VALUES ($1, 'asset_discovered', $2, $3, jsonb_build_object('scope_tier', 'owned_host'))",
        )
        .bind(project_id)
        .bind(id)
        .bind(&value)
        .execute(connection)
        .await?;
    }
    Ok(found)
}

// ---- remote workers ------------------------------------------------------------------------------------------

/// Stores a one-time enrolment token of the zone, valid for [`ENROLMENT_MINUTES`]. `Invalid` when the zone is off or
/// does not exist.
pub async fn create_enrolment(
    connection: &mut PgConnection,
    zone_id: i64,
    label: &str,
    token: &NewApiToken,
    created_by: i64,
) -> Result<Zone, DbError> {
    let zone: Zone = sqlx::query_as(
        "SELECT id, project_id, name, true AS is_enabled FROM internal_zones
         WHERE id = $1 AND disabled_at IS NULL",
    )
    .bind(zone_id)
    .fetch_optional(&mut *connection)
    .await?
    .ok_or(DbError::Invalid)?;
    sqlx::query(
        "INSERT INTO worker_enrolments (zone_id, public_id, sha256, label, created_by, expires_at)
         VALUES ($1, $2, $3, $4, $5, now() + make_interval(mins => $6))",
    )
    .bind(zone_id)
    .bind(&token.public_id)
    .bind(token.sha256.as_slice())
    .bind(clean_name(label)?)
    .bind(created_by)
    .bind(ENROLMENT_MINUTES)
    .execute(connection)
    .await?;
    Ok(zone)
}

#[derive(Debug, Clone, sqlx::FromRow)]
pub struct Enrolled {
    pub worker_id: i64,
    pub name: String,
    pub label: String,
    pub project_id: i64,
}

/// A genuine token that can no longer be used was presented. After `used`, somebody else has or had the token; `expired`
/// and `zone_off` can as well be the right operator who came too late.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RefusedToken {
    pub project_id: i64,
    pub label: String,
    /// `used`, `expired` (which includes revoked) or `zone_off`.
    pub reason: &'static str,
}

#[derive(Debug, Clone)]
pub enum Enrolment {
    Enrolled(Enrolled),
    /// The caller must not tell the client why. With a token, the refusal belongs in the audit log; a repeated one
    /// within [`REFUSAL_AUDIT_MINUTES`] comes without, so that nobody can flood the log.
    Refused(Option<RefusedToken>),
}

impl Enrolment {
    pub fn enrolled(self) -> Option<Enrolled> {
        match self {
            Self::Enrolled(enrolled) => Some(enrolled),
            Self::Refused(_) => None,
        }
    }
}

#[derive(sqlx::FromRow)]
struct StoredEnrolment {
    id: i64,
    sha256: Vec<u8>,
    zone_id: i64,
    label: String,
    project_id: i64,
    is_used: bool,
    is_expired: bool,
    is_zone_off: bool,
    was_refused_lately: bool,
}

/// Uses an enrolment token up and creates its worker, which still waits for approval. The caller commits in either
/// case.
pub async fn enrol(
    connection: &mut PgConnection,
    presented: &str,
    credential: &NewApiToken,
    version: &str,
) -> Result<Enrolment, DbError> {
    let Some(public_id) = parse_enrolment_token(presented) else {
        return Ok(Enrolment::Refused(None));
    };
    // The row lock makes the second of two simultaneous uses see `used_at`.
    let found: Option<StoredEnrolment> = sqlx::query_as(
        "SELECT e.id, e.sha256, e.zone_id, e.label, z.project_id, e.used_at IS NOT NULL AS is_used,
                e.expires_at <= now() AS is_expired, z.disabled_at IS NOT NULL AS is_zone_off,
                COALESCE(e.refused_at > now() - make_interval(mins => $2), false) AS was_refused_lately
         FROM worker_enrolments e JOIN internal_zones z ON z.id = e.zone_id
         WHERE e.public_id = $1 FOR UPDATE OF e",
    )
    .bind(public_id)
    .bind(REFUSAL_AUDIT_MINUTES)
    .fetch_optional(&mut *connection)
    .await?;
    let Some(found) = found.filter(|found| api_token_matches(presented, &found.sha256)) else {
        return Ok(Enrolment::Refused(None));
    };
    let reason = if found.is_used {
        Some("used")
    } else if found.is_zone_off {
        Some("zone_off")
    } else if found.is_expired {
        Some("expired")
    } else {
        None
    };
    if let Some(reason) = reason {
        if found.was_refused_lately {
            return Ok(Enrolment::Refused(None));
        }
        sqlx::query("UPDATE worker_enrolments SET refused_at = now() WHERE id = $1")
            .bind(found.id)
            .execute(connection)
            .await?;
        return Ok(Enrolment::Refused(Some(RefusedToken {
            project_id: found.project_id,
            label: found.label,
            reason,
        })));
    }
    sqlx::query("UPDATE worker_enrolments SET used_at = now() WHERE id = $1")
        .bind(found.id)
        .execute(&mut *connection)
        .await?;
    let enrolled = sqlx::query_as(
        "INSERT INTO workers (name, kind, queues, slots, version, token_public_id, token_sha256, zone_id, label)
         VALUES ('remote:' || $1, 'remote', ARRAY['remote'], 1, $2, $1, $3, $4, $5)
         RETURNING id AS worker_id, name, label, $6 AS project_id",
    )
    .bind(&credential.public_id)
    .bind(version)
    .bind(credential.sha256.as_slice())
    .bind(found.zone_id)
    .bind(found.label)
    .bind(found.project_id)
    .fetch_one(connection)
    .await?;
    Ok(Enrolment::Enrolled(enrolled))
}

/// An enrolment token that can still be used.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct OpenEnrolment {
    pub id: i64,
    pub zone_id: i64,
    pub label: String,
    pub expires_at: String,
}

pub async fn list_open_enrolments(
    pool: &PgPool,
    project_id: i64,
) -> Result<Vec<OpenEnrolment>, DbError> {
    Ok(sqlx::query_as(
        "SELECT e.id, e.zone_id, e.label,
                to_char(e.expires_at AT TIME ZONE 'UTC', 'YYYY-MM-DD HH24:MI \"UTC\"') AS expires_at
         FROM worker_enrolments e JOIN internal_zones z ON z.id = e.zone_id
         WHERE z.project_id = $1 AND e.used_at IS NULL AND e.expires_at > now() ORDER BY e.id",
    )
    .bind(project_id)
    .fetch_all(pool)
    .await?)
}

/// Ends a token that nobody used yet; returns its project and label.
pub async fn revoke_enrolment(
    connection: &mut PgConnection,
    enrolment_id: i64,
) -> Result<Decided, DbError> {
    Ok(sqlx::query_as(
        "UPDATE worker_enrolments e SET expires_at = now() FROM internal_zones z
         WHERE e.id = $1 AND e.used_at IS NULL AND e.expires_at > now() AND z.id = e.zone_id
         RETURNING z.project_id, e.label",
    )
    .bind(enrolment_id)
    .fetch_optional(connection)
    .await?)
}

/// The remote worker behind a request.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct RemoteWorker {
    pub id: i64,
    /// Its name in the queue.
    pub name: String,
    pub zone_id: i64,
    pub project_id: i64,
    pub is_approved: bool,
}

/// The worker a credential belongs to, now: not revoked, of an enabled zone of a project that is not archived. Also
/// notes that it was seen.
pub async fn authenticate_worker(
    pool: &PgPool,
    presented: &str,
) -> Result<Option<RemoteWorker>, DbError> {
    let Some(public_id) = parse_worker_token(presented) else {
        return Ok(None);
    };
    let stored: Option<(i64, Vec<u8>)> = sqlx::query_as(
        "SELECT id, token_sha256 FROM workers WHERE token_public_id = $1 AND kind = 'remote' AND revoked_at IS NULL",
    )
    .bind(public_id)
    .fetch_optional(pool)
    .await?;
    let Some((worker_id, _)) = stored.filter(|(_, sha256)| api_token_matches(presented, sha256))
    else {
        return Ok(None);
    };
    Ok(sqlx::query_as(
        "UPDATE workers w SET last_heartbeat_at = now() FROM internal_zones z, projects p
         WHERE w.id = $1 AND w.revoked_at IS NULL AND z.id = w.zone_id AND z.disabled_at IS NULL
           AND p.id = z.project_id AND p.archived_at IS NULL
         RETURNING w.id, w.name, z.id AS zone_id, z.project_id, w.approved_at IS NOT NULL AS is_approved",
    )
    .bind(worker_id)
    .fetch_optional(pool)
    .await?)
}

/// A remote worker as the zone page lists it.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct ZoneWorker {
    pub id: i64,
    pub zone_id: i64,
    pub name: String,
    pub label: String,
    pub version: String,
    pub last_seen: String,
    pub is_online: bool,
    pub is_approved: bool,
}

pub async fn list_workers(pool: &PgPool, project_id: i64) -> Result<Vec<ZoneWorker>, DbError> {
    Ok(sqlx::query_as(
        "SELECT w.id, w.zone_id, w.name, w.label, w.version,
                to_char(w.last_heartbeat_at AT TIME ZONE 'UTC', 'YYYY-MM-DD HH24:MI:SS \"UTC\"') AS last_seen,
                w.last_heartbeat_at > now() - make_interval(secs => $2) AS is_online,
                w.approved_at IS NOT NULL AS is_approved
         FROM workers w JOIN internal_zones z ON z.id = w.zone_id
         WHERE z.project_id = $1 AND w.kind = 'remote' AND w.revoked_at IS NULL ORDER BY w.label, w.id",
    )
    .bind(project_id)
    .bind(f64::from(ONLINE_SECONDS))
    .fetch_all(pool)
    .await?)
}

/// `(project id, name)` of the worker or token that a decision changed.
type Decided = Option<(i64, String)>;

pub async fn approve_worker(
    connection: &mut PgConnection,
    worker_id: i64,
    approved_by: i64,
) -> Result<Decided, DbError> {
    Ok(sqlx::query_as(
        "UPDATE workers w SET approved_at = now(), approved_by = $2 FROM internal_zones z
         WHERE w.id = $1 AND w.kind = 'remote' AND w.revoked_at IS NULL AND w.approved_at IS NULL AND z.id = w.zone_id
         RETURNING z.project_id, w.name",
    )
    .bind(worker_id)
    .bind(approved_by)
    .fetch_optional(connection)
    .await?)
}

/// Ends a worker's credential for good. The lease of what it is running ends as well, so that the next reaping gives the
/// job to another worker.
pub async fn revoke_worker(
    connection: &mut PgConnection,
    worker_id: i64,
) -> Result<Decided, DbError> {
    let decided: Decided = sqlx::query_as(
        "UPDATE workers w SET revoked_at = now() FROM internal_zones z
         WHERE w.id = $1 AND w.kind = 'remote' AND w.revoked_at IS NULL AND z.id = w.zone_id
         RETURNING z.project_id, w.name",
    )
    .bind(worker_id)
    .fetch_optional(&mut *connection)
    .await?;
    if let Some((_, name)) = &decided {
        sqlx::query(
            "UPDATE jobs SET lease_until = now()
             WHERE queue = 'remote' AND worker_id = $1 AND status = 'running'",
        )
        .bind(name)
        .execute(connection)
        .await?;
    }
    Ok(decided)
}

// ---- executions ----------------------------------------------------------------------------------------------

/// What one attempt of a job was asked to do.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct Execution {
    pub addresses: Vec<String>,
    pub ports: String,
    pub started_epoch: f64,
    pub cancel_requested: bool,
    /// The attempt has run longer than any scan may.
    pub is_overdue: bool,
}

pub async fn record_execution(
    pool: &PgPool,
    job_id: i64,
    attempt: i32,
    worker_id: i64,
    addresses: &[String],
    ports: &str,
) -> Result<(), DbError> {
    sqlx::query(
        "INSERT INTO remote_executions (job_id, attempt, worker_id, addresses, ports, started_epoch)
         VALUES ($1, $2, $3, $4, $5, extract(epoch FROM clock_timestamp())::float8)",
    )
    .bind(job_id)
    .bind(attempt)
    .bind(worker_id)
    .bind(addresses)
    .bind(ports)
    .execute(pool)
    .await?;
    Ok(())
}

/// The execution, when this worker still owns this attempt of a job of its own project and has not reported yet. A worker
/// revoked or a zone turned off since the request was authenticated finds nothing.
pub async fn find_execution(
    pool: &PgPool,
    worker: &RemoteWorker,
    job_id: i64,
    attempt: i32,
    max_hours: i32,
) -> Result<Option<Execution>, DbError> {
    Ok(sqlx::query_as(
        "SELECT e.addresses, e.ports, e.started_epoch, j.cancel_requested,
                e.created_at < now() - make_interval(hours => $6) AS is_overdue
         FROM remote_executions e JOIN jobs j ON j.id = e.job_id
         JOIN workers w ON w.id = e.worker_id AND w.revoked_at IS NULL AND w.approved_at IS NOT NULL
         JOIN internal_zones z ON z.id = w.zone_id AND z.disabled_at IS NULL
         WHERE e.job_id = $1 AND e.attempt = $2 AND e.worker_id = $3 AND e.reported_at IS NULL
           AND j.queue = 'remote' AND j.status = 'running' AND j.worker_id = $4 AND j.attempts = $2
           AND j.project_id = $5",
    )
    .bind(job_id)
    .bind(attempt)
    .bind(worker.id)
    .bind(&worker.name)
    .bind(worker.project_id)
    .bind(max_hours)
    .fetch_optional(pool)
    .await?)
}

/// Counts one more start of sending a result; `false` once the attempt had `max_starts` of them.
pub async fn count_report_start(
    pool: &PgPool,
    job_id: i64,
    attempt: i32,
    max_starts: i32,
) -> Result<bool, DbError> {
    let counted = sqlx::query(
        "UPDATE remote_executions SET report_starts = report_starts + 1
         WHERE job_id = $1 AND attempt = $2 AND report_starts < $3",
    )
    .bind(job_id)
    .bind(attempt)
    .bind(max_starts)
    .execute(pool)
    .await?;
    Ok(counted.rows_affected() == 1)
}

/// Takes the right to report the attempt; `false` when a result was already accepted.
pub async fn take_report(pool: &PgPool, job_id: i64, attempt: i32) -> Result<bool, DbError> {
    let taken = sqlx::query(
        "UPDATE remote_executions SET reported_at = now()
         WHERE job_id = $1 AND attempt = $2 AND reported_at IS NULL",
    )
    .bind(job_id)
    .bind(attempt)
    .execute(pool)
    .await?;
    Ok(taken.rows_affected() == 1)
}

/// Runs of the zone that have not ended, for stopping them when the zone is turned off.
pub async fn unfinished_runs(pool: &PgPool, zone_id: i64) -> Result<Vec<i64>, DbError> {
    Ok(sqlx::query_scalar(
        "SELECT r.id FROM scan_runs r JOIN assets a ON a.id = r.root_asset_id
         WHERE a.zone_id = $1 AND r.status IN ('queued', 'running') ORDER BY r.id",
    )
    .bind(zone_id)
    .fetch_all(pool)
    .await?)
}
