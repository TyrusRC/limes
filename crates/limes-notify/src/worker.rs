//! The delivery worker: claims `notify.deliver` jobs from the io queue, sends through the channel and records the
//! outcome on the outbox row.

use crate::channels::{Attempt, send};
use crate::message::{Item, Message};
use crate::secrets::secret_context;
use crate::tracker::{NewIssue, open_issue};
use crate::transport::{HttpTransport, MailTransport};
use crate::{NotifyError, SendError};
use limes_core::finding::Severity;
use limes_crypto::SecretBox;
use limes_db::alerts::{self, DeliveryWork, EventSummary, IntegrationKind};
use limes_jobs::{ClaimOptions, FailureKind, Job, Queue};
use sqlx::{PgConnection, PgPool};
use std::sync::Arc;
use std::time::Duration;
use tokio_util::sync::CancellationToken;

pub const DELIVER_JOB_KIND: &str = "notify.deliver";
const LEASE_SECONDS: i32 = 120;
/// One job per claim: a job's lease starts when it is claimed, so a batch could outlive the lease of its last job.
const CLAIM_BATCH: i64 = 1;
/// The `io` queue is shared with the scan worker's monitor jobs.
const JOB_KINDS: [&str; 2] = [DELIVER_JOB_KIND, limes_db::reports::REPORT_JOB_KIND];
const PER_PROJECT_CAP: i64 = 4;
const POLL_INTERVAL: Duration = Duration::from_secs(5);
const TICK_INTERVAL: Duration = Duration::from_secs(60);
const RETRY_BASE_SECONDS: i32 = 30;
const RETRY_MAX_SECONDS: i32 = 30 * 60;
const CAP_DEFER_SECONDS: i32 = 5 * 60;
const MIN_DEFER_SECONDS: i64 = 60;
/// A delivery that has not gone out after this long (caps, outages) is given up on, not retried forever.
const MAX_DELIVERY_AGE_SECONDS: i64 = 24 * 60 * 60;
/// Messages per integration per hour; the rest wait (invariant 16: sends are capped per channel).
pub const DEFAULT_HOURLY_CAP: i64 = 60;

#[derive(Clone)]
pub struct Deps {
    pub pool: PgPool,
    pub secrets: Arc<SecretBox>,
    pub http: Arc<dyn HttpTransport>,
    pub mail: Arc<dyn MailTransport>,
    /// The site's public address for links (`LIMES_PUBLIC_URL`); messages carry no links without it.
    pub public_url: Option<String>,
    pub hourly_cap: i64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    Sent,
    /// Already sent or gone: nothing to do.
    Skipped,
    Retry(&'static str),
    Failed(&'static str),
    /// A rate limit, ours or the receiver's: try again after this many seconds.
    Deferred(i32),
}

fn link(public_url: Option<&str>, slug: &str, path: &str) -> Option<String> {
    public_url.map(|base| format!("{}/projects/{slug}{path}", base.trim_end_matches('/')))
}

fn item(public_url: Option<&str>, event: &EventSummary) -> Item {
    let target = match (event.finding_id, event.asset_id) {
        (Some(id), _) => Some(format!("/findings/{id}")),
        (None, Some(id)) => Some(format!("/assets/{id}")),
        (None, None) => None,
    };
    Item {
        event_kind: event.kind.clone(),
        severity: Severity::from_i16(event.severity).map_or("unknown", Severity::as_str),
        title: event.title.clone(),
        link: target.and_then(|path| link(public_url, &event.project_slug, &path)),
        asset_id: event.asset_id,
        finding_id: event.finding_id,
        created_at: event.created_at.clone(),
    }
}

async fn project_slug(pool: &PgPool, project_id: i64) -> Result<String, NotifyError> {
    Ok(
        sqlx::query_scalar("SELECT slug FROM projects WHERE id = $1")
            .bind(project_id)
            .fetch_one(pool)
            .await?,
    )
}

async fn build_message(deps: &Deps, work: &DeliveryWork) -> Result<Option<Message>, NotifyError> {
    let public_url = deps.public_url.as_deref();
    let project_id = work.project_id;
    Ok(match work.kind.as_str() {
        "event" => {
            let Some(event_id) = work.event_id else {
                return Ok(None);
            };
            let Some(event) = alerts::event_summary(&deps.pool, project_id, event_id).await? else {
                return Ok(None);
            };
            Some(Message {
                kind: "event",
                project: event.project_slug.clone(),
                summary: event.title.clone(),
                items: vec![item(public_url, &event)],
                total: 1,
                link: None,
            })
        }
        "digest" => {
            let (events, total) = alerts::digest_events(&deps.pool, project_id, work.id).await?;
            let slug = project_slug(&deps.pool, project_id).await?;
            Some(Message {
                kind: "digest",
                summary: if total == 1 {
                    "1 event in this digest".to_owned()
                } else {
                    format!("{total} events in this digest")
                },
                items: events.iter().map(|event| item(public_url, event)).collect(),
                total,
                project: slug,
                link: None,
            })
        }
        "test" => {
            let slug = project_slug(&deps.pool, project_id).await?;
            Some(Message {
                kind: "test",
                summary: "Test message from Limes".to_owned(),
                items: Vec::new(),
                total: 0,
                link: None,
                project: slug,
            })
        }
        "report" => {
            let Some(run_id) = work.report_run_id else {
                return Ok(None);
            };
            let slug = project_slug(&deps.pool, project_id).await?;
            Some(Message {
                kind: "report",
                summary: "A new report is ready".to_owned(),
                items: Vec::new(),
                total: 0,
                link: link(public_url, &slug, &format!("/reports/{run_id}")),
                project: slug,
            })
        }
        _ => None,
    })
}

fn retry_delay(attempts: i32) -> i32 {
    let exponent = u32::try_from(attempts.clamp(0, 10)).unwrap_or(10);
    RETRY_BASE_SECONDS
        .saturating_mul(2i32.saturating_pow(exponent))
        .min(RETRY_MAX_SECONDS)
}

/// Spreads a backlog over the hours it needs, so each waiting delivery wakes about once rather than every few
/// minutes: `first` is the wait of the head of the queue, and every full cap ahead of this one adds an hour.
async fn backlog_delay(
    deps: &Deps,
    work: &DeliveryWork,
    first: Option<i64>,
) -> Result<i32, NotifyError> {
    let cap = deps.hourly_cap.max(1);
    let position = alerts::backlog_position(&deps.pool, work.integration_id, work.id).await?;
    let first = match first {
        Some(seconds) => seconds,
        None => alerts::seconds_until_send_slot(&deps.pool, work.integration_id, position % cap)
            .await?
            .map_or(i64::from(CAP_DEFER_SECONDS), |seconds| {
                seconds.max(MIN_DEFER_SECONDS)
            }),
    };
    let delay = first
        .saturating_add((position / cap).saturating_mul(60 * 60))
        .min(MAX_DELIVERY_AGE_SECONDS);
    Ok(i32::try_from(delay).unwrap_or(CAP_DEFER_SECONDS))
}

async fn record_failure(
    deps: &Deps,
    connection: &mut PgConnection,
    work: &DeliveryWork,
    error: SendError,
    is_last_attempt: bool,
) -> Result<Outcome, NotifyError> {
    if let Some(seconds) = error.defer_seconds {
        let delay = backlog_delay(deps, work, Some(i64::from(seconds))).await?;
        alerts::defer_delivery(connection, work.id, delay, false).await?;
        return Ok(Outcome::Deferred(delay));
    }
    if error.is_retryable && !is_last_attempt {
        alerts::mark_delivery_failed(
            connection,
            work.id,
            error.code,
            Some(retry_delay(work.attempts)),
        )
        .await?;
        Ok(Outcome::Retry(error.code))
    } else {
        alerts::mark_delivery_failed(connection, work.id, error.code, None).await?;
        Ok(Outcome::Failed(error.code))
    }
}

/// Sends one delivery. `is_last_attempt` turns a retryable failure into a final one.
///
/// The delivery row stays locked from before the send until its outcome is stored, so two workers can never send
/// the same delivery: the second one skips a row that is locked, and a row already `sent` is never sent again.
pub async fn deliver(
    deps: &Deps,
    delivery_id: i64,
    is_last_attempt: bool,
) -> Result<Outcome, NotifyError> {
    let mut transaction = deps.pool.begin().await?;
    let locked: Option<String> =
        sqlx::query_scalar("SELECT status FROM deliveries WHERE id = $1 FOR UPDATE SKIP LOCKED")
            .bind(delivery_id)
            .fetch_optional(&mut *transaction)
            .await?;
    if !matches!(locked.as_deref(), Some("pending" | "retrying")) {
        return Ok(Outcome::Skipped);
    }
    let outcome = deliver_locked(deps, &mut transaction, delivery_id, is_last_attempt).await?;
    transaction.commit().await?;
    Ok(outcome)
}

fn unix_now() -> i64 {
    i64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |elapsed| elapsed.as_secs()),
    )
    .unwrap_or(i64::MAX)
}

async fn deliver_locked(
    deps: &Deps,
    transaction: &mut PgConnection,
    delivery_id: i64,
    is_last_attempt: bool,
) -> Result<Outcome, NotifyError> {
    let Some(work) = alerts::delivery_for_work(&deps.pool, delivery_id).await? else {
        return Ok(Outcome::Skipped);
    };
    if work.age_seconds > MAX_DELIVERY_AGE_SECONDS {
        let expired = SendError::permanent("expired");
        return record_failure(deps, transaction, &work, expired, true).await;
    }
    if alerts::sent_in_last_hour(&deps.pool, work.integration_id).await? >= deps.hourly_cap {
        let delay = backlog_delay(deps, &work, None).await?;
        alerts::defer_delivery(transaction, work.id, delay, true).await?;
        return Ok(Outcome::Deferred(delay));
    }
    let Some(kind) = IntegrationKind::parse(&work.integration_kind) else {
        return record_failure(
            deps,
            transaction,
            &work,
            SendError::permanent("not_configured"),
            true,
        )
        .await;
    };
    // A secret that fails to open is an error, never "no secret" (invariant 16).
    let secret = match &work.secret {
        None => None,
        Some(sealed) => {
            let opened = std::str::from_utf8(sealed).ok().and_then(|text| {
                deps.secrets
                    .decrypt(text, &secret_context(work.project_id, work.integration_id))
                    .ok()
            });
            let text = opened.and_then(|bytes| String::from_utf8(bytes.to_vec()).ok());
            let Some(text) = text else {
                return record_failure(
                    deps,
                    transaction,
                    &work,
                    SendError::permanent("secret_unreadable"),
                    true,
                )
                .await;
            };
            Some(text)
        }
    };
    if kind.is_tracker() && work.kind != "test" {
        let token = secret.as_deref().unwrap_or_default();
        return deliver_issue(deps, transaction, &work, kind, token, is_last_attempt).await;
    }
    let Some(message) = build_message(deps, &work).await? else {
        // The event was removed, or the row is malformed: nothing to say.
        alerts::mark_delivery_failed(transaction, work.id, "event_gone", None).await?;
        return Ok(Outcome::Failed("event_gone"));
    };
    let attempt = Attempt {
        delivery_id: work.id,
        unix_seconds: unix_now(),
    };
    match send(
        kind,
        &work.config,
        secret.as_deref(),
        &message,
        attempt,
        deps.http.as_ref(),
        deps.mail.as_ref(),
    )
    .await
    {
        Ok(()) => {
            alerts::mark_delivery_sent(transaction, work.id).await?;
            Ok(Outcome::Sent)
        }
        Err(error) => record_failure(deps, transaction, &work, error, is_last_attempt).await,
    }
}

/// Opens the issue of a new finding in a tracker, once per finding however often it is tried.
async fn deliver_issue(
    deps: &Deps,
    transaction: &mut PgConnection,
    work: &DeliveryWork,
    kind: IntegrationKind,
    token: &str,
    is_last_attempt: bool,
) -> Result<Outcome, NotifyError> {
    let event = match work.event_id {
        Some(id) => alerts::event_summary(&deps.pool, work.project_id, id).await?,
        None => None,
    };
    let Some((event, finding_id)) = event.and_then(|e| e.finding_id.map(|id| (e, id))) else {
        alerts::mark_delivery_failed(transaction, work.id, "event_gone", None).await?;
        return Ok(Outcome::Failed("event_gone"));
    };
    // Committed at once, so the reference survives a crash after the tracker has the issue.
    let is_first_attempt =
        alerts::claim_finding_issue(&deps.pool, work.project_id, work.integration_id, finding_id)
            .await?;
    let Some(claim) =
        alerts::lock_finding_issue(transaction, work.integration_id, finding_id).await?
    else {
        let busy = SendError::transient("issue_busy");
        return record_failure(deps, transaction, work, busy, is_last_attempt).await;
    };
    if claim.issue_url.is_none() {
        let item = item(deps.public_url.as_deref(), &event);
        let issue = NewIssue {
            title: &item.title,
            severity: item.severity,
            link: item.link.as_deref(),
            reference: &claim.reference,
            since: &claim.since,
            is_first_attempt,
        };
        match open_issue(kind, &work.config, token, &issue, deps.http.as_ref()).await {
            Ok(url) => alerts::set_issue_url(transaction, claim.id, &url).await?,
            Err(error) => {
                return record_failure(deps, transaction, work, error, is_last_attempt).await;
            }
        }
    }
    alerts::mark_delivery_sent(transaction, work.id).await?;
    Ok(Outcome::Sent)
}

async fn process_job(deps: &Deps, job: &Job, worker_id: &str) -> Result<(), NotifyError> {
    let pool = &deps.pool;
    if job.kind == limes_db::reports::REPORT_JOB_KIND {
        return process_report_job(deps, job, worker_id).await;
    }
    let delivery_id = (job.kind == DELIVER_JOB_KIND)
        .then(|| {
            job.payload
                .get("delivery_id")
                .and_then(serde_json::Value::as_i64)
        })
        .flatten();
    let Some(delivery_id) = delivery_id else {
        limes_jobs::fail(
            pool,
            job.id,
            worker_id,
            "unknown_job",
            FailureKind::Permanent,
        )
        .await?;
        return Ok(());
    };
    match deliver(deps, delivery_id, job.attempts >= job.max_attempts).await? {
        Outcome::Sent | Outcome::Skipped => {
            limes_jobs::complete(pool, job.id, worker_id).await?;
        }
        Outcome::Retry(code) => {
            limes_jobs::fail(pool, job.id, worker_id, code, FailureKind::Transient).await?;
        }
        Outcome::Failed(code) => {
            limes_jobs::fail(pool, job.id, worker_id, code, FailureKind::Permanent).await?;
        }
        Outcome::Deferred(delay) => {
            limes_jobs::complete(pool, job.id, worker_id).await?;
            let mut connection = pool.acquire().await?;
            alerts::enqueue_delivery_job(&mut connection, job.project_id, delivery_id, delay)
                .await?;
        }
    }
    Ok(())
}

/// `report.generate`: stores the report for the period (once) and queues link-only emails for scheduled targets.
async fn process_report_job(deps: &Deps, job: &Job, worker_id: &str) -> Result<(), NotifyError> {
    let pool = &deps.pool;
    let Some(period_key) = job
        .payload
        .get("period_key")
        .and_then(serde_json::Value::as_str)
    else {
        limes_jobs::fail(
            pool,
            job.id,
            worker_id,
            "bad_payload",
            FailureKind::Permanent,
        )
        .await?;
        return Ok(());
    };
    let requested_by = job
        .payload
        .get("requested_by")
        .and_then(serde_json::Value::as_i64);
    // A job queued without options is for the whole project; options that cannot be read must not widen a report.
    let options = match job.payload.get("params") {
        None => Ok(limes_db::reports::ReportOptions::default()),
        Some(params) => serde_json::from_value::<limes_db::reports::ReportOptions>(params.clone()),
    };
    let Ok(options) = options else {
        limes_jobs::fail(
            pool,
            job.id,
            worker_id,
            "bad_payload",
            FailureKind::Permanent,
        )
        .await?;
        return Ok(());
    };
    // An archived project makes no scheduled report. One a person asked for is still made.
    if requested_by.is_none() && limes_db::projects::is_archived(pool, job.project_id).await? {
        limes_jobs::complete(pool, job.id, worker_id).await?;
        return Ok(());
    }
    let generated = limes_db::reports::generate_limited(
        pool,
        job.project_id,
        period_key,
        &options,
        requested_by,
    )
    .await;
    match generated {
        Ok((run_id, _)) => {
            // Only the report of the whole project goes to a schedule's recipients.
            if options.is_whole_project() {
                let mut connection = pool.acquire().await?;
                limes_db::reports::enqueue_report_links(
                    &mut connection,
                    job.project_id,
                    run_id,
                    period_key,
                )
                .await?;
            }
            limes_jobs::complete(pool, job.id, worker_id).await?;
        }
        Err(error) => {
            tracing::error!(%error, "report generation failed");
            limes_jobs::fail(
                pool,
                job.id,
                worker_id,
                "report_failed",
                FailureKind::Transient,
            )
            .await?;
        }
    }
    Ok(())
}

fn claim_options(worker_id: &str, batch: i64) -> ClaimOptions {
    ClaimOptions {
        worker_id: worker_id.to_owned(),
        batch,
        lease_seconds: LEASE_SECONDS,
        per_project_cap: PER_PROJECT_CAP,
    }
}

/// Claims and runs one job; `false` when none was runnable. For tests and one-shot tools.
pub async fn process_one(deps: &Deps, worker_id: &str) -> Result<bool, NotifyError> {
    let jobs = limes_jobs::claim_kinds(
        &deps.pool,
        Queue::Io,
        &JOB_KINDS,
        &claim_options(worker_id, 1),
    )
    .await?;
    let Some(job) = jobs.first() else {
        return Ok(false);
    };
    process_job(deps, job, worker_id).await?;
    Ok(true)
}

/// Opens the daily-digest windows that are due and re-queues deliveries whose job died. Returns the digests made.
pub async fn digest_tick(pool: &PgPool) -> Result<usize, NotifyError> {
    let mut made = 0;
    for (project_id, rule_id) in alerts::rules_due_for_digest(pool).await? {
        let mut transaction = pool.begin().await?;
        if alerts::close_digest_window(&mut transaction, project_id, rule_id)
            .await?
            .is_some()
        {
            made += 1;
        }
        transaction.commit().await?;
    }
    alerts::requeue_orphaned_deliveries(pool).await?;
    limes_db::reports::enqueue_due_schedules(pool).await?;
    Ok(made)
}

/// Runs until `shutdown`: alert delivery and, beside it, the SIEM export.
pub async fn run(deps: Deps, worker_id: String, shutdown: CancellationToken) {
    tokio::join!(
        run_deliveries(&deps, worker_id, &shutdown),
        run_siem(&deps, &shutdown),
    );
}

async fn run_siem(deps: &Deps, shutdown: &CancellationToken) {
    while !shutdown.is_cancelled() {
        match crate::siem_tick(deps).await {
            Ok(true) => continue,
            Ok(false) => {}
            Err(error) => tracing::error!(%error, "SIEM export failed"),
        }
        tokio::select! {
            () = shutdown.cancelled() => break,
            () = tokio::time::sleep(POLL_INTERVAL) => {}
        }
    }
}

/// Delivers jobs as they arrive and ticks the digests once a minute.
async fn run_deliveries(deps: &Deps, worker_id: String, shutdown: &CancellationToken) {
    let mut listener = limes_jobs::listen(&deps.pool).await.ok();
    let mut last_tick = tokio::time::Instant::now() - TICK_INTERVAL;
    while !shutdown.is_cancelled() {
        if last_tick.elapsed() >= TICK_INTERVAL {
            if let Err(error) = digest_tick(&deps.pool).await {
                tracing::error!(%error, "alert digest tick failed");
            }
            last_tick = tokio::time::Instant::now();
        }
        match limes_jobs::claim_kinds(
            &deps.pool,
            Queue::Io,
            &JOB_KINDS,
            &claim_options(&worker_id, CLAIM_BATCH),
        )
        .await
        {
            Ok(jobs) => {
                for job in &jobs {
                    if let Err(error) = process_job(deps, job, &worker_id).await {
                        tracing::error!(job_id = job.id, %error, "alert job failed");
                    }
                }
                if !jobs.is_empty() {
                    continue;
                }
            }
            Err(error) => tracing::error!(%error, "claiming alert jobs failed"),
        }
        tokio::select! {
            () = shutdown.cancelled() => break,
            () = tokio::time::sleep(POLL_INTERVAL) => {}
            () = async { match listener.as_mut() {
                Some(listener) => { let _ = listener.recv().await; }
                None => std::future::pending().await,
            } } => {}
        }
    }
}
