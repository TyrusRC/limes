//! Scan repository: runs, their per-stage jobs, command logs and the worker registry.
//!
//! Every function takes the project id and filters on it. Status changes go through a transition table, so a
//! finished run can never be revived and a stop request can never be undone.

use crate::{DbError, zones};
use limes_core::role::Role;
use limes_core::scan_level::{ScanProfile, ScanProtocol};
use limes_core::shared_hosting;
use limes_jobs::JobsError;
use sqlx::{PgConnection, PgExecutor, PgPool};

/// Largest page of runs a caller may ask for.
pub const MAX_RUN_PAGE_SIZE: i64 = 200;
/// Most hostnames a single stage may load as its targets.
pub const MAX_STAGE_HOSTS: i64 = 5000;
/// Most URLs a single stage may load as its targets.
pub const MAX_STAGE_URLS: i64 = 10_000;
const STOP_NOTIFY_CHANNEL: &str = "limes_cancel";
const MAX_ERROR_CHARS: usize = 500;

#[derive(Debug, thiserror::Error)]
pub enum ScanError {
    #[error("not found")]
    NotFound,
    #[error("cannot change status from {from} to {to}")]
    IllegalTransition {
        from: &'static str,
        to: &'static str,
    },
    /// The asset is neither an owned root domain nor a host outside them that may be tested.
    #[error(
        "a scan starts from an owned root domain or an authorised host outside your root domains"
    )]
    NotScannableRoot,
    /// A run of this root is already queued, running or stopping.
    #[error("a run of this root is already in flight")]
    RunInFlight,
    #[error("the project is archived, so it starts no scan")]
    ProjectArchived,
    #[error("only a project admin starts scans of an internal zone")]
    ZoneNeedsAdmin,
    #[error("remote workers are switched off on this server, so internal zones are not scanned")]
    ZonesOff,
    /// The run has no failed step, or a newer run of its target made it stale.
    #[error("this run has no failed step that can be retried")]
    NotRetryable,
    #[error(transparent)]
    Db(#[from] DbError),
    #[error(transparent)]
    Jobs(#[from] JobsError),
}

impl From<sqlx::Error> for ScanError {
    fn from(error: sqlx::Error) -> Self {
        Self::Db(DbError::from(error))
    }
}

/// Whether a request may start scans of internal zones. Every way to start or repeat a run has to say.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ZoneScans {
    Allowed,
    NeedsAdmin,
    /// Remote workers are switched off on this server.
    Off,
}

impl ZoneScans {
    pub fn of(role: Role, remote_workers: bool) -> Self {
        if !remote_workers {
            Self::Off
        } else if role.allows(Role::Admin) {
            Self::Allowed
        } else {
            Self::NeedsAdmin
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RunMode {
    Asm,
    Full,
    Check,
}

impl RunMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Asm => "asm",
            Self::Full => "full",
            Self::Check => "check",
        }
    }

    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "asm" => Some(Self::Asm),
            "full" => Some(Self::Full),
            "check" => Some(Self::Check),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RunTrigger {
    Manual,
    Cadence,
    Event,
    Mcp,
    Api,
}

impl RunTrigger {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Manual => "manual",
            Self::Cadence => "cadence",
            Self::Event => "event",
            Self::Mcp => "mcp",
            Self::Api => "api",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RunStatus {
    Queued,
    Running,
    Cancelling,
    Cancelled,
    Succeeded,
    Partial,
    Failed,
}

impl RunStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Queued => "queued",
            Self::Running => "running",
            Self::Cancelling => "cancelling",
            Self::Cancelled => "cancelled",
            Self::Succeeded => "succeeded",
            Self::Partial => "partial",
            Self::Failed => "failed",
        }
    }

    pub fn parse(text: &str) -> Option<Self> {
        [
            Self::Queued,
            Self::Running,
            Self::Cancelling,
            Self::Cancelled,
            Self::Succeeded,
            Self::Partial,
            Self::Failed,
        ]
        .into_iter()
        .find(|status| status.as_str() == text)
    }

    pub fn is_terminal(self) -> bool {
        matches!(
            self,
            Self::Cancelled | Self::Succeeded | Self::Partial | Self::Failed
        )
    }

    /// The transition table of a run.
    pub fn can_become(self, next: Self) -> bool {
        use RunStatus::{Cancelled, Cancelling, Failed, Partial, Queued, Running, Succeeded};
        matches!(
            (self, next),
            (Queued, Running | Cancelling | Cancelled | Failed)
                | (Running, Cancelling | Succeeded | Partial | Failed)
                | (Cancelling, Cancelled)
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JobStatus {
    Queued,
    Running,
    Succeeded,
    Failed,
    Cancelled,
}

impl JobStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Queued => "queued",
            Self::Running => "running",
            Self::Succeeded => "succeeded",
            Self::Failed => "failed",
            Self::Cancelled => "cancelled",
        }
    }

    pub fn parse(text: &str) -> Option<Self> {
        [
            Self::Queued,
            Self::Running,
            Self::Succeeded,
            Self::Failed,
            Self::Cancelled,
        ]
        .into_iter()
        .find(|status| status.as_str() == text)
    }

    /// The transition table of a job. `Running -> Running` is a re-claim after a crash; `Running -> Queued` is a
    /// retry.
    pub fn can_become(self, next: Self) -> bool {
        use JobStatus::{Cancelled, Failed, Queued, Running, Succeeded};
        matches!(
            (self, next),
            (Queued, Running | Cancelled | Failed)
                | (Running, Running | Queued | Succeeded | Failed | Cancelled)
        )
    }
}

#[derive(Debug, Clone, sqlx::FromRow)]
pub struct Run {
    pub id: i64,
    pub root_asset_id: Option<i64>,
    pub mode: String,
    pub scan_level: String,
    pub status: String,
    pub trigger: String,
    pub created_at: String,
    pub started_at: Option<String>,
    pub finished_at: Option<String>,
    pub error: Option<String>,
}

impl Run {
    /// The status column holds only values the check constraint allows; anything else counts as failed.
    pub fn run_status(&self) -> RunStatus {
        RunStatus::parse(&self.status).unwrap_or(RunStatus::Failed)
    }
}

/// sqlx only accepts literal SQL, so the column lists are macros that `concat!` into each statement.
macro_rules! run_columns {
    () => {
        "id, root_asset_id, mode, scan_level, status, trigger, created_at::text AS created_at,
         started_at::text AS started_at, finished_at::text AS finished_at, error"
    };
}

#[derive(Debug, Clone, sqlx::FromRow)]
pub struct ScanJob {
    pub id: i64,
    pub run_id: i64,
    pub asset_id: Option<i64>,
    pub stage: String,
    pub status: String,
    pub attempt: i32,
    pub error: Option<String>,
}

macro_rules! job_columns {
    () => {
        "id, run_id, asset_id, stage, status, attempt, error"
    };
}

#[derive(Debug, Clone)]
pub struct CommandLog {
    /// Already redacted by the caller.
    pub argv_redacted: Vec<String>,
    pub exit_code: Option<i32>,
    pub duration_ms: i64,
    pub timed_out: bool,
    pub cancelled: bool,
    pub tail: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StopSummary {
    pub cancelled_jobs: i64,
    pub signalled_jobs: i64,
    pub status: RunStatus,
}

fn short_error(error: &str) -> String {
    error.chars().take(MAX_ERROR_CHARS).collect()
}

/// Creates a queued run. The root asset, when given, must belong to the project (a composite foreign key).
pub async fn create_run(
    connection: &mut PgConnection,
    project_id: i64,
    root_asset_id: Option<i64>,
    mode: RunMode,
    trigger: RunTrigger,
    initiated_by: Option<i64>,
) -> Result<i64, ScanError> {
    // The lock makes archiving wait for this run to be committed, so it sees the run and stops it.
    sqlx::query_scalar(
        "INSERT INTO scan_runs (project_id, root_asset_id, mode, trigger, initiated_by)
         SELECT id, $2, $3, $4, $5 FROM projects WHERE id = $1 AND archived_at IS NULL FOR SHARE
         RETURNING id",
    )
    .bind(project_id)
    .bind(root_asset_id)
    .bind(mode.as_str())
    .bind(trigger.as_str())
    .bind(initiated_by)
    .fetch_optional(connection)
    .await
    .map_err(|error| match DbError::from(error) {
        DbError::Conflict => ScanError::RunInFlight,
        other => ScanError::Db(other),
    })?
    .ok_or(ScanError::ProjectArchived)
}

/// The runs of the project that have not ended.
pub async fn unfinished_runs(pool: &PgPool, project_id: i64) -> Result<Vec<i64>, DbError> {
    Ok(sqlx::query_scalar(
        "SELECT id FROM scan_runs WHERE project_id = $1 AND status IN ('queued', 'running')",
    )
    .bind(project_id)
    .fetch_all(pool)
    .await?)
}

/// The columns of a stored [`ScanProfile`].
#[derive(sqlx::FromRow)]
pub(crate) struct ProfileRow {
    pub level: String,
    pub protocols: Vec<String>,
    pub tags: Vec<String>,
    pub severities: Vec<String>,
    pub timeout_hours: Option<i16>,
}

impl ProfileRow {
    /// The check constraints allow only known levels; a row that still does not parse is refused.
    pub(crate) fn profile(&self) -> Result<ScanProfile, DbError> {
        ScanProfile::parse(
            &self.level,
            &self.protocols,
            &self.tags,
            &self.severities,
            self.timeout_hours.map(i64::from),
        )
        .map_err(|_| DbError::Invalid)
    }
}

pub(crate) fn protocol_names(profile: &ScanProfile) -> Vec<&'static str> {
    profile
        .protocols
        .iter()
        .copied()
        .map(ScanProtocol::as_str)
        .collect()
}

/// Sets how much a run looks for. Call it in the transaction that created the run: without it the run is standard.
pub async fn set_run_profile(
    connection: &mut PgConnection,
    project_id: i64,
    run_id: i64,
    profile: &ScanProfile,
) -> Result<(), ScanError> {
    sqlx::query(
        "UPDATE scan_runs SET scan_level = $3, scan_protocols = $4, scan_tags = $5, scan_severities = $6,
                scan_timeout_hours = $7
         WHERE project_id = $1 AND id = $2",
    )
    .bind(project_id)
    .bind(run_id)
    .bind(profile.level.as_str())
    .bind(protocol_names(profile))
    .bind(profile.tags.iter().cloned().collect::<Vec<_>>())
    .bind(profile.severities.iter().cloned().collect::<Vec<_>>())
    .bind(profile.timeout_hours.map(i16::from))
    .execute(connection)
    .await?;
    Ok(())
}

pub async fn run_profile(
    executor: impl PgExecutor<'_>,
    project_id: i64,
    run_id: i64,
) -> Result<ScanProfile, ScanError> {
    let row: ProfileRow = sqlx::query_as(
        "SELECT scan_level AS level, scan_protocols AS protocols, scan_tags AS tags,
                scan_severities AS severities, scan_timeout_hours AS timeout_hours
         FROM scan_runs WHERE project_id = $1 AND id = $2",
    )
    .bind(project_id)
    .bind(run_id)
    .fetch_optional(executor)
    .await?
    .ok_or(ScanError::NotFound)?;
    Ok(row.profile()?)
}

/// Adds the domain record of one stage job. A run has at most one job per stage.
pub async fn add_scan_job(
    connection: &mut PgConnection,
    project_id: i64,
    run_id: i64,
    asset_id: Option<i64>,
    stage: &str,
) -> Result<i64, ScanError> {
    Ok(sqlx::query_scalar(
        "INSERT INTO scan_jobs (project_id, run_id, asset_id, stage) VALUES ($1, $2, $3, $4) RETURNING id",
    )
    .bind(project_id)
    .bind(run_id)
    .bind(asset_id)
    .bind(stage)
    .fetch_one(connection)
    .await?)
}

/// Reads a run and locks it for the rest of the transaction, which serialises stop requests with job completion.
pub async fn lock_run(
    connection: &mut PgConnection,
    project_id: i64,
    run_id: i64,
) -> Result<Run, ScanError> {
    sqlx::query_as(concat!(
        "SELECT ",
        run_columns!(),
        " FROM scan_runs WHERE project_id = $1 AND id = $2 FOR UPDATE"
    ))
    .bind(project_id)
    .bind(run_id)
    .fetch_optional(connection)
    .await?
    .ok_or(ScanError::NotFound)
}

pub async fn find_run(
    pool: &PgPool,
    project_id: i64,
    run_id: i64,
) -> Result<Option<Run>, ScanError> {
    Ok(sqlx::query_as(concat!(
        "SELECT ",
        run_columns!(),
        " FROM scan_runs WHERE project_id = $1 AND id = $2"
    ))
    .bind(project_id)
    .bind(run_id)
    .fetch_optional(pool)
    .await?)
}

/// Newest runs first; pass the last id of the previous page as `before_id` (`i64::MAX` for the first page).
pub async fn list_runs(
    pool: &PgPool,
    project_id: i64,
    before_id: i64,
    limit: i64,
) -> Result<Vec<Run>, ScanError> {
    Ok(sqlx::query_as(concat!(
        "SELECT ",
        run_columns!(),
        " FROM scan_runs WHERE project_id = $1 AND id < $2 ORDER BY id DESC LIMIT $3"
    ))
    .bind(project_id)
    .bind(before_id)
    .bind(limit.clamp(1, MAX_RUN_PAGE_SIZE))
    .fetch_all(pool)
    .await?)
}

/// The newest runs of one target.
pub async fn list_target_runs(
    pool: &PgPool,
    project_id: i64,
    root_asset_id: i64,
    limit: i64,
) -> Result<Vec<Run>, ScanError> {
    Ok(sqlx::query_as(concat!(
        "SELECT ",
        run_columns!(),
        " FROM scan_runs WHERE project_id = $1 AND root_asset_id = $2 ORDER BY id DESC LIMIT $3"
    ))
    .bind(project_id)
    .bind(root_asset_id)
    .bind(limit.clamp(1, MAX_RUN_PAGE_SIZE))
    .fetch_all(pool)
    .await?)
}

/// What the run history is narrowed to; an unset field matches every run. The values are bound, never spliced.
#[derive(Debug, Clone, Default)]
pub struct RunFilter {
    pub mode: Option<String>,
    pub status: Option<String>,
    /// First and last day (`YYYY-MM-DD`, UTC, both included) a run was created on.
    pub from: Option<String>,
    pub to: Option<String>,
}

/// Like [`list_runs`], narrowed by `filter` and in the order of `sort`; anything unknown is the default, newest
/// first. `cursor` is the last run of the page before (`i64::MAX` for the first page), and the next page starts
/// after that run's place among all runs, so a run that stopped matching the filter does not reset the pages.
pub async fn list_runs_sorted(
    pool: &PgPool,
    project_id: i64,
    filter: &RunFilter,
    sort: &str,
    cursor: i64,
    limit: i64,
) -> Result<Vec<Run>, ScanError> {
    let order = match sort {
        "run" => "r.id",
        "target" => "lower(a.value) NULLS LAST, r.id DESC",
        "mode" => "r.mode, r.id DESC",
        "status" => "r.status, r.id DESC",
        "finished" => "r.finished_at DESC NULLS LAST, r.id DESC",
        _ => "r.id DESC",
    };
    let sql = format!(
        "WITH ranked AS (
             SELECT r.id AS ranked_id, row_number() OVER (ORDER BY {order}) AS place
             FROM scan_runs r LEFT JOIN assets a ON a.project_id = r.project_id AND a.id = r.root_asset_id
             WHERE r.project_id = $1
         )
         SELECT {columns} FROM scan_runs JOIN ranked ON ranked_id = id
         WHERE project_id = $1 AND place > COALESCE((SELECT place FROM ranked WHERE ranked_id = $2), 0)
           AND ($4::text IS NULL OR mode = $4)
           AND ($5::text IS NULL OR status = $5)
           AND ($6::text IS NULL OR scan_runs.created_at >= $6::date::timestamp AT TIME ZONE 'UTC')
           AND ($7::text IS NULL OR scan_runs.created_at < ($7::date + 1)::timestamp AT TIME ZONE 'UTC')
         ORDER BY place LIMIT $3",
        columns = run_columns!()
    );
    Ok(sqlx::query_as(sqlx::AssertSqlSafe(sql))
        .bind(project_id)
        .bind(cursor)
        .bind(limit.clamp(1, MAX_RUN_PAGE_SIZE))
        .bind(&filter.mode)
        .bind(&filter.status)
        .bind(&filter.from)
        .bind(&filter.to)
        .fetch_all(pool)
        .await?)
}

/// A run or job that ended longer ago than this cannot be retried.
pub(crate) const RETRY_MAX_AGE_DAYS: i32 = 7;

/// The failed step of a finished run that can be run again, by stage name.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct FailedStep {
    pub root_asset_id: i64,
    pub mode: String,
    pub stage: String,
}

/// The step to retry of `run_id`: the run ended `failed` or `partial`, still has its target, has a failed step, ended
/// at most 7 days ago, and no later run of the same target exists (that one has replaced it).
pub async fn failed_step(
    connection: &mut PgConnection,
    project_id: i64,
    run_id: i64,
) -> Result<Option<FailedStep>, ScanError> {
    Ok(sqlx::query_as(
        "SELECT r.root_asset_id, r.mode, j.stage
         FROM scan_runs r JOIN scan_jobs j ON j.project_id = r.project_id AND j.run_id = r.id AND j.status = 'failed'
         WHERE r.project_id = $1 AND r.id = $2 AND r.status IN ('failed', 'partial') AND r.root_asset_id IS NOT NULL
           AND r.finished_at > now() - make_interval(days => $3)
           AND NOT EXISTS (SELECT 1 FROM scan_runs n WHERE n.project_id = r.project_id
                           AND n.root_asset_id = r.root_asset_id AND n.id > r.id)
         ORDER BY j.id LIMIT 1",
    )
    .bind(project_id)
    .bind(run_id)
    .bind(RETRY_MAX_AGE_DAYS)
    .fetch_optional(connection)
    .await?)
}

/// Moves a run to `next`, refusing a transition the table does not allow. Sets `started_at` on the first
/// `running` and `finished_at` on a terminal status.
pub async fn set_run_status(
    connection: &mut PgConnection,
    project_id: i64,
    run_id: i64,
    next: RunStatus,
    error: Option<&str>,
) -> Result<(), ScanError> {
    let run = lock_run(connection, project_id, run_id).await?;
    let current = run.run_status();
    if !current.can_become(next) {
        return Err(ScanError::IllegalTransition {
            from: current.as_str(),
            to: next.as_str(),
        });
    }
    sqlx::query(
        "UPDATE scan_runs SET status = $3,
                started_at = CASE WHEN $3 = 'running' THEN COALESCE(started_at, now()) ELSE started_at END,
                finished_at = CASE WHEN $4 THEN now() ELSE finished_at END,
                error = COALESCE($5, error)
         WHERE project_id = $1 AND id = $2",
    )
    .bind(project_id)
    .bind(run_id)
    .bind(next.as_str())
    .bind(next.is_terminal())
    .bind(error.map(short_error))
    .execute(connection)
    .await?;
    Ok(())
}

pub async fn find_scan_job(
    connection: &mut PgConnection,
    project_id: i64,
    scan_job_id: i64,
) -> Result<Option<ScanJob>, ScanError> {
    Ok(sqlx::query_as(concat!(
        "SELECT ",
        job_columns!(),
        " FROM scan_jobs WHERE project_id = $1 AND id = $2"
    ))
    .bind(project_id)
    .bind(scan_job_id)
    .fetch_optional(connection)
    .await?)
}

pub async fn list_scan_jobs(
    pool: &PgPool,
    project_id: i64,
    run_id: i64,
) -> Result<Vec<ScanJob>, ScanError> {
    Ok(sqlx::query_as(concat!(
        "SELECT ",
        job_columns!(),
        " FROM scan_jobs WHERE project_id = $1 AND run_id = $2 ORDER BY id"
    ))
    .bind(project_id)
    .bind(run_id)
    .fetch_all(pool)
    .await?)
}

/// Moves a stage job to `next`, refusing a transition the table does not allow. `attempt` is the queue's attempt
/// counter, recorded when the job starts.
pub async fn set_scan_job_status(
    connection: &mut PgConnection,
    project_id: i64,
    scan_job_id: i64,
    next: JobStatus,
    attempt: Option<i32>,
    error: Option<&str>,
) -> Result<(), ScanError> {
    let current: Option<String> = sqlx::query_scalar(
        "SELECT status FROM scan_jobs WHERE project_id = $1 AND id = $2 FOR UPDATE",
    )
    .bind(project_id)
    .bind(scan_job_id)
    .fetch_optional(&mut *connection)
    .await?;
    let current = current
        .as_deref()
        .and_then(JobStatus::parse)
        .ok_or(ScanError::NotFound)?;
    if !current.can_become(next) {
        return Err(ScanError::IllegalTransition {
            from: current.as_str(),
            to: next.as_str(),
        });
    }
    let is_final = matches!(
        next,
        JobStatus::Succeeded | JobStatus::Failed | JobStatus::Cancelled
    );
    sqlx::query(
        "UPDATE scan_jobs SET status = $3, attempt = COALESCE($4, attempt),
                started_at = CASE WHEN $3 = 'running' THEN COALESCE(started_at, now()) ELSE started_at END,
                finished_at = CASE WHEN $5 THEN now() WHEN $3 = 'queued' THEN NULL ELSE finished_at END,
                error = $6
         WHERE project_id = $1 AND id = $2",
    )
    .bind(project_id)
    .bind(scan_job_id)
    .bind(next.as_str())
    .bind(attempt)
    .bind(is_final)
    .bind(error.map(short_error))
    .execute(connection)
    .await?;
    Ok(())
}

pub async fn set_scan_job_output_dir(
    connection: &mut PgConnection,
    project_id: i64,
    scan_job_id: i64,
    output_dir: &str,
) -> Result<(), ScanError> {
    sqlx::query("UPDATE scan_jobs SET output_dir = $3 WHERE project_id = $1 AND id = $2")
        .bind(project_id)
        .bind(scan_job_id)
        .bind(output_dir)
        .execute(connection)
        .await?;
    Ok(())
}

/// Stores one tool invocation. `argv_redacted` must already have its secrets removed.
pub async fn record_command_log(
    connection: &mut PgConnection,
    project_id: i64,
    scan_job_id: i64,
    log: &CommandLog,
) -> Result<(), ScanError> {
    sqlx::query(
        "INSERT INTO command_logs (project_id, scan_job_id, argv_redacted, exit_code, duration_ms, timed_out,
                                   cancelled, tail, started_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, now() - make_interval(secs => $5::float8 / 1000.0))",
    )
    .bind(project_id)
    .bind(scan_job_id)
    .bind(&log.argv_redacted)
    .bind(log.exit_code)
    .bind(log.duration_ms.max(0))
    .bind(log.timed_out)
    .bind(log.cancelled)
    .bind(&log.tail)
    .execute(connection)
    .await?;
    Ok(())
}

/// Stop for one run, in one transaction: the run becomes `cancelling`, queued jobs are cancelled through the
/// queue (running ones are flagged and learn of it at their next lease extension) and the run ends `cancelled` at
/// once when nothing is running. Stopping a run that is already stopping is a no-op; a finished run is refused.
pub async fn request_stop(
    pool: &PgPool,
    project_id: i64,
    run_id: i64,
) -> Result<StopSummary, ScanError> {
    let mut transaction = pool.begin().await?;
    let run = lock_run(&mut transaction, project_id, run_id).await?;
    if run.run_status() != RunStatus::Cancelling {
        set_run_status(
            &mut transaction,
            project_id,
            run_id,
            RunStatus::Cancelling,
            None,
        )
        .await?;
    }
    let (cancelled_jobs, signalled_jobs) =
        limes_jobs::cancel_run(&mut *transaction, run_id).await?;
    sqlx::query(
        "UPDATE scan_jobs SET status = 'cancelled', finished_at = now()
         WHERE project_id = $1 AND run_id = $2 AND status = 'queued'",
    )
    .bind(project_id)
    .bind(run_id)
    .execute(&mut *transaction)
    .await?;
    sqlx::query("SELECT pg_notify($1, $2)")
        .bind(STOP_NOTIFY_CHANNEL)
        .bind(run_id.to_string())
        .execute(&mut *transaction)
        .await?;
    let status = finish_run_if_done(&mut transaction, project_id, run_id)
        .await?
        .unwrap_or(RunStatus::Cancelling);
    transaction.commit().await?;
    Ok(StopSummary {
        cancelled_jobs,
        signalled_jobs,
        status,
    })
}

/// Ends the run when none of its jobs is queued or running: `cancelled` after a stop request, otherwise
/// `succeeded` (all jobs succeeded), `partial` (some did) or `failed` (none did). Returns the new status, or
/// `None` when the run is already finished or still has work.
pub async fn finish_run_if_done(
    connection: &mut PgConnection,
    project_id: i64,
    run_id: i64,
) -> Result<Option<RunStatus>, ScanError> {
    let run = lock_run(connection, project_id, run_id).await?;
    let current = run.run_status();
    if current.is_terminal() {
        return Ok(None);
    }
    let (active, succeeded, failed): (i64, i64, i64) = sqlx::query_as(
        "SELECT count(*) FILTER (WHERE status IN ('queued', 'running')),
                count(*) FILTER (WHERE status = 'succeeded'),
                count(*) FILTER (WHERE status = 'failed')
         FROM scan_jobs WHERE project_id = $1 AND run_id = $2",
    )
    .bind(project_id)
    .bind(run_id)
    .fetch_one(&mut *connection)
    .await?;
    if active > 0 {
        return Ok(None);
    }
    let (outcome, error) = if current == RunStatus::Cancelling {
        (RunStatus::Cancelled, None)
    } else if failed == 0
        && succeeded > 0
        && run_has_no_cancelled_jobs(connection, project_id, run_id).await?
    {
        (RunStatus::Succeeded, None)
    } else if succeeded > 0 {
        (
            RunStatus::Partial,
            first_failure(connection, project_id, run_id).await?,
        )
    } else {
        (
            RunStatus::Failed,
            first_failure(connection, project_id, run_id).await?,
        )
    };
    if current == RunStatus::Queued && matches!(outcome, RunStatus::Succeeded | RunStatus::Partial)
    {
        set_run_status(connection, project_id, run_id, RunStatus::Running, None).await?;
    }
    set_run_status(connection, project_id, run_id, outcome, error.as_deref()).await?;
    Ok(Some(outcome))
}

async fn run_has_no_cancelled_jobs(
    connection: &mut PgConnection,
    project_id: i64,
    run_id: i64,
) -> Result<bool, ScanError> {
    let cancelled: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM scan_jobs WHERE project_id = $1 AND run_id = $2 AND status = 'cancelled'",
    )
    .bind(project_id)
    .bind(run_id)
    .fetch_one(connection)
    .await?;
    Ok(cancelled == 0)
}

async fn first_failure(
    connection: &mut PgConnection,
    project_id: i64,
    run_id: i64,
) -> Result<Option<String>, ScanError> {
    Ok(sqlx::query_scalar(
        "SELECT error FROM scan_jobs WHERE project_id = $1 AND run_id = $2 AND status = 'failed' AND error IS NOT NULL
         ORDER BY id LIMIT 1",
    )
    .bind(project_id)
    .bind(run_id)
    .fetch_optional(connection)
    .await?
    .flatten())
}

/// Aligns stage jobs with their queue rows after the reaper ran: a queue job that went back to `queued` (lease
/// expired, attempts left) makes its stage job `queued` again; `dead` and `cancelled` queue jobs end the stage job
/// as `failed` / `cancelled`. Returns the affected `(project_id, run_id)` pairs so the caller can finish runs.
pub async fn reconcile_scan_jobs(
    connection: &mut PgConnection,
) -> Result<Vec<(i64, i64)>, ScanError> {
    Ok(sqlx::query_as(
        "UPDATE scan_jobs s SET
             status = CASE j.status WHEN 'queued' THEN 'queued' WHEN 'dead' THEN 'failed' ELSE 'cancelled' END,
             finished_at = CASE WHEN j.status = 'queued' THEN NULL ELSE now() END,
             error = CASE j.status WHEN 'dead' THEN 'lost: lease expired too often' ELSE s.error END
         FROM jobs j
         WHERE j.run_id = s.run_id AND j.project_id = s.project_id
           AND (j.payload ->> 'scan_job_id')::bigint = s.id
           AND ((s.status = 'running' AND j.status IN ('queued', 'dead', 'cancelled'))
                OR (s.status = 'queued' AND j.status IN ('dead', 'cancelled')))
         RETURNING s.project_id, s.run_id",
    )
    .fetch_all(connection)
    .await?)
}

/// Registers (or re-registers) a worker by name and returns its id.
pub async fn register_worker(
    pool: &PgPool,
    name: &str,
    queues: &[String],
    slots: i32,
    version: &str,
) -> Result<i64, ScanError> {
    Ok(sqlx::query_scalar(
        "INSERT INTO workers (name, queues, slots, version) VALUES ($1, $2, $3, $4)
         ON CONFLICT (name) DO UPDATE SET queues = $2, slots = $3, version = $4,
             last_heartbeat_at = now(), revoked_at = NULL
         WHERE workers.kind = 'local'
         RETURNING id",
    )
    .bind(name)
    .bind(queues)
    .bind(slots)
    .bind(version)
    .fetch_one(pool)
    .await?)
}

pub async fn heartbeat_worker(pool: &PgPool, name: &str) -> Result<(), ScanError> {
    sqlx::query("UPDATE workers SET last_heartbeat_at = now() WHERE name = $1")
        .bind(name)
        .execute(pool)
        .await?;
    Ok(())
}

/// The inventory facts a stage needs to decide what it may touch.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct ScanAsset {
    pub id: i64,
    pub kind: String,
    pub value: String,
    pub scope_tier: String,
    pub active_authorized: bool,
    pub state: String,
    /// The internal zone a private address or network belongs to. Only a remote worker of the zone scans it.
    pub zone_id: Option<i64>,
}

impl ScanAsset {
    /// The tier rule for active testing: owned tiers always, `co_brand` only when explicitly authorised, candidates
    /// and rejected assets never; retired assets are not scanned either, nor is the domain of a hosting platform.
    pub fn is_actively_scannable(&self) -> bool {
        let tier_allows = match self.scope_tier.as_str() {
            "owned_root" | "owned_host" => true,
            "co_brand" => self.active_authorized,
            _ => false,
        };
        tier_allows && self.state != "retired" && !shared_hosting::is_platform_domain(&self.value)
    }
}

macro_rules! scan_asset_columns {
    () => {
        "id, kind, value, scope_tier, active_authorized, state, zone_id"
    };
}

impl ScanAsset {
    /// A single address or a network, scanned by address and never by name.
    pub fn is_address_kind(&self) -> bool {
        matches!(self.kind.as_str(), "ip" | "cidr")
    }
}

/// The approval rule for scanning an address or network, read at the time of use: an active `owned_host` that is
/// authorised for testing and that a person declared. An address a network scan found counts only while an approved
/// network of the project covers it.
pub async fn is_approved_address(
    connection: &mut PgConnection,
    project_id: i64,
    asset_id: i64,
) -> Result<bool, DbError> {
    Ok(sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM assets a
         WHERE a.project_id = $1 AND a.id = $2 AND a.kind IN ('ip', 'cidr') AND a.scope_tier = 'owned_host'
           AND a.zone_id IS NULL AND a.active_authorized AND a.state <> 'retired'
           AND (NOT a.derived_from_network OR EXISTS (
                SELECT 1 FROM assets n
                WHERE n.project_id = $1 AND n.kind = 'cidr' AND n.scope_tier = 'owned_host'
                  AND n.active_authorized AND n.state <> 'retired'
                  AND CASE WHEN n.kind = 'cidr' AND a.kind = 'ip' THEN a.value::inet <<= n.value::inet
                      ELSE false END)))",
    )
    .bind(project_id)
    .bind(asset_id)
    .fetch_one(connection)
    .await?)
}

/// Addresses and networks of the project that a person ruled out (rejected, retired, or monitored without testing).
/// A scan of a larger network leaves them out.
pub async fn ruled_out_addresses(
    connection: &mut PgConnection,
    project_id: i64,
) -> Result<Vec<String>, DbError> {
    Ok(sqlx::query_scalar(
        "SELECT value FROM assets
         WHERE project_id = $1 AND kind IN ('ip', 'cidr')
           AND (scope_tier = 'rejected' OR state = 'retired' OR (scope_tier = 'co_brand' AND NOT active_authorized))",
    )
    .bind(project_id)
    .fetch_all(connection)
    .await?)
}

/// The `ip` assets among `addresses`, as (value, id).
pub async fn address_asset_ids(
    connection: &mut PgConnection,
    project_id: i64,
    addresses: &[String],
) -> Result<Vec<(String, i64)>, DbError> {
    Ok(sqlx::query_as(
        "SELECT value, id FROM assets WHERE project_id = $1 AND kind = 'ip' AND value = ANY($2)",
    )
    .bind(project_id)
    .bind(addresses)
    .fetch_all(connection)
    .await?)
}

/// Declared addresses and networks that can be scanned as they are, by value.
pub async fn address_targets(
    pool: &PgPool,
    project_id: i64,
    limit: i64,
) -> Result<Vec<ScanAsset>, ScanError> {
    let assets: Vec<ScanAsset> = sqlx::query_as(concat!(
        "SELECT ",
        scan_asset_columns!(),
        " FROM assets
         WHERE project_id = $1 AND kind IN ('ip', 'cidr') AND scope_tier = 'owned_host' AND active_authorized
           AND state <> 'retired' AND NOT derived_from_network
         ORDER BY value LIMIT $2"
    ))
    .bind(project_id)
    .bind(limit)
    .fetch_all(pool)
    .await?;
    Ok(assets
        .into_iter()
        .filter(|asset| limes_core::asset::scan_addresses(&asset.value).is_ok())
        .collect())
}

/// Whether scans may only test the web service of this name. That holds for every name outside the owned roots of the
/// project, and for names on a shared hosting platform even when an old root covers them: the addresses behind them
/// belong to someone else, so there is no port scan, and neither is there a search for names below them.
pub async fn is_web_only(
    connection: &mut PgConnection,
    project_id: i64,
    value: &str,
) -> Result<bool, DbError> {
    if shared_hosting::is_on_platform(value) {
        return Ok(true);
    }
    Ok(
        !sqlx::query_scalar::<_, bool>("SELECT is_under_owned_root($1, $2)")
            .bind(project_id)
            .bind(value)
            .fetch_one(connection)
            .await?,
    )
}

/// Hosts outside the owned roots that may be actively tested, each scanned on its own, by name.
pub async fn standalone_targets(
    pool: &PgPool,
    project_id: i64,
    limit: i64,
) -> Result<Vec<ScanAsset>, ScanError> {
    let assets: Vec<ScanAsset> = sqlx::query_as(concat!(
        "SELECT ",
        scan_asset_columns!(),
        " FROM assets
         WHERE project_id = $1 AND kind = 'hostname' AND state <> 'retired'
           AND (scope_tier = 'owned_host' OR (scope_tier = 'co_brand' AND active_authorized))
           AND NOT is_under_owned_root(project_id, value)
         ORDER BY value LIMIT $2"
    ))
    .bind(project_id)
    .bind(limit)
    .fetch_all(pool)
    .await?;
    Ok(assets
        .into_iter()
        .filter(ScanAsset::is_actively_scannable)
        .collect())
}

pub async fn find_scan_asset(
    connection: &mut PgConnection,
    project_id: i64,
    asset_id: i64,
) -> Result<Option<ScanAsset>, ScanError> {
    Ok(sqlx::query_as(concat!(
        "SELECT ",
        scan_asset_columns!(),
        " FROM assets WHERE project_id = $1 AND id = $2"
    ))
    .bind(project_id)
    .bind(asset_id)
    .fetch_optional(connection)
    .await?)
}

/// Hostname assets equal to or under `root_value`, newest state first, capped at [`MAX_STAGE_HOSTS`]. The caller
/// still applies [`ScanAsset::is_actively_scannable`].
pub async fn hostnames_under(
    connection: &mut PgConnection,
    project_id: i64,
    root_value: &str,
) -> Result<Vec<ScanAsset>, ScanError> {
    Ok(sqlx::query_as(concat!(
        "SELECT ",
        scan_asset_columns!(),
        " FROM assets
         WHERE project_id = $1 AND kind IN ('root_domain', 'hostname')
           AND (value = $2 OR right(value, length($2) + 1) = '.' || $2)
         ORDER BY id LIMIT $3"
    ))
    .bind(project_id)
    .bind(root_value)
    .bind(MAX_STAGE_HOSTS)
    .fetch_all(connection)
    .await?)
}

/// A URL a stage may hand to a scanner, with the hostname asset it belongs to.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct StageUrl {
    pub asset_id: i64,
    pub url: String,
    /// The last answer was 401, 403 or 429: the server refuses the scanner, so it shows nothing of what is behind.
    pub denied: bool,
}

/// URLs recorded as facts of the given assets: probed services (`http` facts keyed `scheme:port`) and, when
/// `include_crawled` is set, crawler finds (`http` facts keyed `url:...`).
pub async fn stage_urls(
    connection: &mut PgConnection,
    project_id: i64,
    asset_ids: &[i64],
    include_crawled: bool,
) -> Result<Vec<StageUrl>, ScanError> {
    Ok(sqlx::query_as(
        "SELECT asset_id, value ->> 'url' AS url,
                COALESCE(value ->> 'status' IN ('401', '403', '429'), false) AS denied
         FROM asset_facts
         WHERE project_id = $1 AND asset_id = ANY($2) AND kind = 'http' AND value ? 'url'
           AND ($3 OR key NOT LIKE 'url:%')
         ORDER BY id LIMIT $4",
    )
    .bind(project_id)
    .bind(asset_ids)
    .bind(include_crawled)
    .bind(MAX_STAGE_URLS)
    .fetch_all(connection)
    .await?)
}

/// A tool invocation as shown on the run page. The arguments were redacted before they were stored.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct CommandLogRow {
    pub scan_job_id: i64,
    pub argv_redacted: Vec<String>,
    pub exit_code: Option<i32>,
    pub duration_ms: i64,
    pub timed_out: bool,
    pub cancelled: bool,
    pub tail: String,
}

/// Every command log of a run of this project, in the order the tools ran.
pub async fn list_command_logs(
    pool: &PgPool,
    project_id: i64,
    run_id: i64,
) -> Result<Vec<CommandLogRow>, ScanError> {
    Ok(sqlx::query_as(
        "SELECT c.scan_job_id, c.argv_redacted, c.exit_code, c.duration_ms, c.timed_out, c.cancelled, c.tail
         FROM command_logs c JOIN scan_jobs j ON j.project_id = c.project_id AND j.id = c.scan_job_id
         WHERE c.project_id = $1 AND j.run_id = $2 ORDER BY c.id LIMIT 500",
    )
    .bind(project_id)
    .bind(run_id)
    .fetch_all(pool)
    .await?)
}

/// The one rule for starting a scan, shared by the web form, the API and MCP: the asset must be an owned root domain,
/// a host outside the owned roots that may be actively tested, an approved public address or network (at most a /24
/// or /120), or an approved network of an internal zone, with no run in flight. The unique index
/// `scan_runs_one_active_per_root` backs the check against a racing start.
pub async fn ensure_can_start_run(
    connection: &mut PgConnection,
    project_id: i64,
    root_asset_id: i64,
    zone_scans: ZoneScans,
) -> Result<ScanAsset, ScanError> {
    let is_archived: bool =
        sqlx::query_scalar("SELECT archived_at IS NOT NULL FROM projects WHERE id = $1")
            .bind(project_id)
            .fetch_one(&mut *connection)
            .await?;
    if is_archived {
        return Err(ScanError::ProjectArchived);
    }
    let root = find_scan_asset(connection, project_id, root_asset_id)
        .await?
        .ok_or(ScanError::NotFound)?;
    if root.zone_id.is_some() {
        match zone_scans {
            ZoneScans::Allowed => {}
            ZoneScans::NeedsAdmin => return Err(ScanError::ZoneNeedsAdmin),
            ZoneScans::Off => return Err(ScanError::ZonesOff),
        }
    }
    let is_owned_root = root.kind == "root_domain" && root.scope_tier == "owned_root";
    let is_address = root.is_address_kind()
        && limes_core::asset::scan_addresses(&root.value).is_ok()
        && is_approved_address(connection, project_id, root.id).await?;
    let is_zone_network = root.zone_id.is_some()
        && zones::is_approved_network(connection, project_id, root.id).await?;
    let is_standalone = !is_owned_root
        && root.kind == "hostname"
        && root.is_actively_scannable()
        && is_web_only(connection, project_id, &root.value).await?;
    if !is_owned_root && !is_standalone && !is_address && !is_zone_network {
        return Err(ScanError::NotScannableRoot);
    }
    let in_flight: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM scan_runs WHERE project_id = $1 AND root_asset_id = $2
                        AND status IN ('queued', 'running', 'cancelling'))",
    )
    .bind(project_id)
    .bind(root_asset_id)
    .fetch_one(connection)
    .await?;
    if in_flight {
        return Err(ScanError::RunInFlight);
    }
    Ok(root)
}
