//! Scheduling and housekeeping: due scans from the asset cadence, and the reaper of expired leases.

use crate::error::PipelineError;
use crate::run::{continue_after_nmap, start_run};
use limes_db::assets;
use limes_db::monitoring::{self, CT_KIND};
use limes_db::scans::{self, RunMode, RunTrigger, ScanError};
use limes_jobs::{NewJob, Queue};
use sqlx::PgPool;
use std::collections::{BTreeSet, HashMap};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const SECONDS_PER_DAY: i64 = 24 * 3600;
const CROWN_JEWEL_INTERVAL_DAYS: i64 = 1;
pub(crate) const STANDARD_INTERVAL_DAYS: i64 = 7;
const INACTIVE_INTERVAL_DAYS: i64 = 30;

#[derive(Debug, Clone, Copy)]
pub struct SchedulerOptions {
    /// Most runs one tick creates.
    pub max_new_runs: i64,
    /// A project with this many runs queued, running or stopping gets no new automatic run.
    pub per_project_runs_in_flight: i64,
    /// The `LIMES_CONTINUOUS_SCANS` kill switch: false makes every tick a no-op.
    pub continuous_scans: bool,
    /// Days between scans of a `standard` root (`LIMES_SCAN_INTERVAL_DAYS`).
    pub standard_interval_days: i64,
    /// Most monitor jobs one tick enqueues.
    pub max_monitor_jobs: i64,
    /// A project with this many monitor jobs queued or running gets no new one.
    pub monitor_jobs_per_project: i64,
    pub ct_interval: Duration,
    pub dns_interval: Duration,
    /// Queue due screenshots: only a worker with a renderer does.
    pub screenshots: bool,
}

impl Default for SchedulerOptions {
    fn default() -> Self {
        Self {
            max_new_runs: 20,
            per_project_runs_in_flight: 4,
            continuous_scans: true,
            screenshots: false,
            standard_interval_days: STANDARD_INTERVAL_DAYS,
            max_monitor_jobs: 50,
            monitor_jobs_per_project: 2,
            ct_interval: Duration::from_secs(6 * 3600),
            dns_interval: Duration::from_secs(24 * 3600),
        }
    }
}

/// Vendor checks queued per tick: they are infrequent on purpose.
const MAX_VENDOR_JOBS_PER_TICK: i64 = 5;

/// Seconds between scans of a root, by cadence tier; `None` for `off`.
fn interval_seconds(cadence_tier: &str, standard_days: i64) -> Option<i64> {
    let days = match cadence_tier {
        "crown_jewel" => CROWN_JEWEL_INTERVAL_DAYS,
        "standard" => standard_days,
        "inactive" => INACTIVE_INTERVAL_DAYS,
        _ => return None,
    };
    Some(days * SECONDS_PER_DAY)
}

/// Monitor jobs are cadence work: they use the `io` queue and the lowest priority.
const MONITOR_JOB_PRIORITY: i16 = 0;
const MONITOR_MAX_ATTEMPTS: i32 = 5;

fn epoch_seconds(time: SystemTime) -> f64 {
    time.duration_since(UNIX_EPOCH)
        .map_or(0.0, |elapsed| elapsed.as_secs_f64())
}

#[derive(sqlx::FromRow)]
struct DueRoot {
    project_id: i64,
    id: i64,
    cadence_tier: String,
    scheduled_mode: String,
    in_flight: i64,
}

/// Creates a run, in the root's own `scheduled_mode` (`asm` unless a root opted into `full` or `check`), for every
/// owned root, every approved address or network whose schedule a person turned on, and every host outside the owned
/// roots that may be tested, whose `next_scan_at` has passed (or was
/// never set), oldest first,
/// skipping roots with a run in flight and projects at their in-flight cap, and moves `next_scan_at` forward by
/// the cadence tier. "Due" is measured from the start of the run, as in the old scheduler. Cadence runs use the
/// lowest priority, so people and events go first. A project offers at most as many targets as it may have runs in
/// flight, so one with hundreds of due hosts cannot keep the others waiting. Returns the new run ids.
pub async fn enqueue_due_scans(
    pool: &PgPool,
    now: SystemTime,
    options: &SchedulerOptions,
) -> Result<Vec<i64>, PipelineError> {
    if !options.continuous_scans {
        return Ok(Vec::new());
    }
    let now_seconds = epoch_seconds(now);
    let mut transaction = pool.begin().await?;
    let due: Vec<DueRoot> = sqlx::query_as(
        "SELECT a.project_id, a.id, a.cadence_tier, a.scheduled_mode,
                (SELECT count(*) FROM scan_runs r
                 WHERE r.project_id = a.project_id AND r.status IN ('queued', 'running', 'cancelling')) AS in_flight
         FROM assets a
         WHERE a.id IN (
             SELECT id FROM (
                 SELECT t.id, row_number() OVER (PARTITION BY t.project_id
                                                 ORDER BY t.next_scan_at NULLS FIRST, t.kind = 'hostname', t.id) AS place
                 FROM assets t
                 WHERE t.state = 'active' AND t.cadence_tier <> 'off'
                   AND NOT EXISTS (SELECT 1 FROM projects p WHERE p.id = t.project_id AND p.archived_at IS NOT NULL)
                   AND (t.next_scan_at IS NULL OR t.next_scan_at <= to_timestamp($1))
                   AND ((t.kind = 'root_domain' AND t.scope_tier = 'owned_root')
                        OR (t.kind IN ('ip', 'cidr') AND t.scope_tier = 'owned_host' AND t.active_authorized
                            AND CASE WHEN t.kind IN ('ip', 'cidr')
                                THEN masklen(t.value::inet) >= CASE family(t.value::inet) WHEN 4 THEN 24 ELSE 120 END
                                ELSE false END)
                        OR (t.kind = 'hostname'
                            AND (t.scope_tier = 'owned_host' OR (t.scope_tier = 'co_brand' AND t.active_authorized))
                            AND NOT is_under_owned_root(t.project_id, t.value)))
                   AND NOT EXISTS (SELECT 1 FROM scan_runs r
                                   WHERE r.root_asset_id = t.id AND r.status IN ('queued', 'running', 'cancelling'))
                   AND (SELECT count(*) FROM scan_runs r
                        WHERE r.project_id = t.project_id AND r.status IN ('queued', 'running', 'cancelling')) < $3
             ) due WHERE place <= $3)
         ORDER BY a.next_scan_at NULLS FIRST, a.kind = 'hostname', a.id
         LIMIT $2
         FOR UPDATE OF a SKIP LOCKED",
    )
    .bind(now_seconds)
    .bind(options.max_new_runs)
    .bind(options.per_project_runs_in_flight)
    .fetch_all(&mut *transaction)
    .await?;
    let mut created_per_project: HashMap<i64, i64> = HashMap::new();
    let mut run_ids = Vec::new();
    for root in due {
        let created = created_per_project.entry(root.project_id).or_default();
        if root.in_flight + *created >= options.per_project_runs_in_flight {
            continue;
        }
        let Some(interval) = interval_seconds(&root.cadence_tier, options.standard_interval_days)
        else {
            continue;
        };
        let started = start_run(
            &mut transaction,
            root.project_id,
            root.id,
            RunMode::parse(&root.scheduled_mode).unwrap_or(RunMode::Asm),
            RunTrigger::Cadence,
            None,
        )
        .await;
        let run_id = match started {
            Ok(run_id) => run_id,
            // Archived after the due list was read; the other projects are still scheduled.
            Err(PipelineError::Scans(ScanError::ProjectArchived)) => continue,
            Err(error) => return Err(error),
        };
        // A schedule that cannot be read scans as standard rather than not at all.
        // TODO: this also turns a database read error into a standard scan, which can be more than a light or custom
        // schedule asked for. Telling the two apart needs testing with the surrounding transaction.
        let profile = assets::scheduled_profile(pool, root.project_id, root.id)
            .await
            .unwrap_or_default();
        scans::set_run_profile(&mut transaction, root.project_id, run_id, &profile).await?;
        sqlx::query(
            "UPDATE assets SET next_scan_at = to_timestamp($3) WHERE project_id = $1 AND id = $2",
        )
        .bind(root.project_id)
        .bind(root.id)
        .bind(now_seconds + interval as f64)
        .execute(&mut *transaction)
        .await?;
        *created += 1;
        run_ids.push(run_id);
    }
    transaction.commit().await?;
    Ok(run_ids)
}

/// Enqueues the recurring monitor jobs (`monitor.ct`, `monitor.dns`) that are due, one per owned root and kind,
/// and moves each schedule forward by its configured interval. A job per root and kind is idempotent through its
/// dedupe key; a project at its cap keeps its due schedules for the next tick. Returns the new job ids.
pub async fn enqueue_due_monitoring(
    pool: &PgPool,
    now: SystemTime,
    options: &SchedulerOptions,
) -> Result<Vec<i64>, PipelineError> {
    if !options.continuous_scans {
        return Ok(Vec::new());
    }
    let now_seconds = epoch_seconds(now);
    let mut transaction = pool.begin().await?;
    monitoring::ensure_schedules(&mut transaction, now_seconds).await?;
    let due =
        monitoring::claim_due(&mut transaction, now_seconds, options.max_monitor_jobs).await?;
    let mut created_per_project: HashMap<i64, i64> = HashMap::new();
    let mut job_ids = Vec::new();
    for schedule in due {
        let created = created_per_project.entry(schedule.project_id).or_default();
        if schedule.in_flight + *created >= options.monitor_jobs_per_project {
            continue;
        }
        let interval = if schedule.kind == CT_KIND {
            options.ct_interval
        } else {
            options.dns_interval
        };
        let mut job = NewJob::new(Queue::Io, &schedule.kind, schedule.project_id);
        job.priority = MONITOR_JOB_PRIORITY;
        job.max_attempts = MONITOR_MAX_ATTEMPTS;
        job.payload = serde_json::json!({ "asset_id": schedule.asset_id });
        job.dedupe_key = Some(format!("{}:{}", schedule.kind, schedule.asset_id));
        if let Some(job_id) = limes_jobs::enqueue(&mut *transaction, &job).await? {
            *created += 1;
            job_ids.push(job_id);
        }
        monitoring::advance(
            &mut transaction,
            schedule.id,
            now_seconds,
            now_seconds + interval.as_secs_f64(),
        )
        .await?;
    }
    transaction.commit().await?;
    Ok(job_ids)
}

/// Returns jobs with an expired lease to the queue (or to `dead`), aligns their stage jobs and finishes runs that
/// ended that way. Returns how many queue jobs the reaper moved.
pub async fn reap_expired_leases(pool: &PgPool) -> Result<u64, PipelineError> {
    let moved = limes_jobs::reap(pool).await?;
    let mut transaction = pool.begin().await?;
    let touched: BTreeSet<(i64, i64)> = scans::reconcile_scan_jobs(&mut transaction)
        .await?
        .into_iter()
        .collect();
    let mut finished_projects = BTreeSet::new();
    for (project_id, run_id) in touched {
        continue_after_nmap(&mut transaction, project_id, run_id).await?;
        if scans::finish_run_if_done(&mut transaction, project_id, run_id)
            .await?
            .is_some()
        {
            finished_projects.insert(project_id);
        }
    }
    transaction.commit().await?;
    // A run that ended because its jobs were reaped changes what the score may rest on; a failure is logged and
    // retried by the next run that ends, as for the worker's own run end.
    for project_id in finished_projects {
        if let Err(error) = limes_db::findings::recompute_project_scores(pool, project_id).await {
            tracing::error!(%error, project_id, "recomputing scores after a reaped run failed");
        }
    }
    Ok(moved)
}

/// Runs the reaper and the scheduler every `interval` until `shutdown` is cancelled.
pub(crate) async fn housekeeping_loop(
    pool: PgPool,
    interval: Duration,
    options: SchedulerOptions,
    shutdown: tokio_util::sync::CancellationToken,
) {
    loop {
        if let Err(error) = reap_expired_leases(&pool).await {
            tracing::error!(%error, "reaping expired leases failed");
        }
        match enqueue_due_scans(&pool, SystemTime::now(), &options).await {
            Ok(runs) if !runs.is_empty() => {
                tracing::info!(runs = runs.len(), "started due scans");
            }
            Ok(_) => {}
            Err(error) => tracing::error!(%error, "scheduling due scans failed"),
        }
        match enqueue_due_monitoring(&pool, SystemTime::now(), &options).await {
            Ok(jobs) if !jobs.is_empty() => {
                tracing::info!(jobs = jobs.len(), "queued due monitor jobs");
            }
            Ok(_) => {}
            Err(error) => tracing::error!(%error, "scheduling monitor jobs failed"),
        }
        if options.continuous_scans {
            match limes_db::vendors::enqueue_due(&pool, MAX_VENDOR_JOBS_PER_TICK).await {
                Ok(0) => {}
                Ok(jobs) => tracing::info!(jobs, "queued due vendor checks"),
                Err(error) => tracing::error!(%error, "scheduling vendor checks failed"),
            }
        }
        if options.screenshots && options.continuous_scans {
            match crate::screenshots::enqueue_due_screenshots(&pool).await {
                Ok(jobs) if !jobs.is_empty() => {
                    tracing::info!(jobs = jobs.len(), "queued due screenshots");
                }
                Ok(_) => {}
                Err(error) => tracing::error!(%error, "scheduling screenshots failed"),
            }
        }
        if options.continuous_scans {
            if let Err(error) = limes_db::lookalikes::enqueue_due(&pool).await {
                tracing::error!(%error, "scheduling the lookalike watch failed");
            }
            if let Err(error) = limes_db::leaks::enqueue_due(&pool).await {
                tracing::error!(%error, "scheduling leaked-credential checks failed");
            }
        }
        match crate::retention::enqueue_retention_sweep(&pool).await {
            Ok(Some(job_id)) => tracing::info!(job_id, "queued the retention sweep"),
            Ok(None) => {}
            Err(error) => tracing::error!(%error, "scheduling the retention sweep failed"),
        }
        tokio::select! {
            () = shutdown.cancelled() => return,
            () = tokio::time::sleep(interval) => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cadence_tiers_map_to_intervals() {
        assert_eq!(interval_seconds("crown_jewel", 7), Some(86_400));
        assert_eq!(interval_seconds("standard", 7), Some(7 * 86_400));
        assert_eq!(interval_seconds("inactive", 7), Some(30 * 86_400));
        assert_eq!(interval_seconds("off", 7), None);
    }

    #[test]
    fn an_unrecognised_scheduled_mode_falls_back_to_asm() {
        assert_eq!(RunMode::parse("asm").unwrap_or(RunMode::Asm), RunMode::Asm);
        assert_eq!(
            RunMode::parse("full").unwrap_or(RunMode::Asm),
            RunMode::Full
        );
        assert_eq!(
            RunMode::parse("bogus").unwrap_or(RunMode::Asm),
            RunMode::Asm
        );
    }
}
