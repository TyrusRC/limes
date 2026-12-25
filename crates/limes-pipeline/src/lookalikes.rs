//! The `brand.lookalikes` job: which names resembling a project's roots exist. It asks the resolver for NS, A and MX
//! records and nothing else. The names belong to third parties: this module has no HTTP client, no scanner and no
//! way to add an asset, so nothing found here can be contacted or scanned.

use std::time::Duration;

use limes_core::lookalike;
use limes_db::lookalikes::{self, Presence};
use limes_jobs::{FailureKind, Job};
use limes_net::{RecordAnswer, RecordKind, Resolve};
use sqlx::PgPool;
use tokio::time::Instant;

use crate::error::PipelineError;
use crate::runner::{Env, JobControl};

/// The pause before each name: at most five names a second.
const NAME_PAUSE: Duration = Duration::from_millis(200);
/// Generated names looked up in one run; the next run goes on from there.
pub const MAX_NEW_PER_RUN: usize = 500;
/// Stored names looked at again in one run.
pub const MAX_RECHECKS_PER_RUN: i64 = 300;
/// The switch is read again after this many names.
const SWITCH_CHECK_EVERY: usize = 25;
/// A run stops after this long and the next one goes on from there: it holds a worker slot.
const RUN_DEADLINE: Duration = Duration::from_secs(10 * 60);
/// This many names in a row without a DNS answer end the run: the resolver is not working.
pub const MAX_CONSECUTIVE_FAILURES: usize = 20;

/// How fast and how long one run goes.
#[derive(Debug, Clone, Copy)]
pub struct WatchLimits {
    pub pause: Duration,
    pub deadline: Duration,
}

impl Default for WatchLimits {
    fn default() -> Self {
        Self {
            pause: NAME_PAUSE,
            deadline: RUN_DEADLINE,
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct WatchOutcome {
    pub looked_up: usize,
    pub found: usize,
    pub failed: usize,
}

/// `None` when the resolver could not answer: an outage must not read as "not registered".
async fn presence<R: Resolve>(resolver: &R, domain: &str) -> Option<Presence> {
    if resolver.records(domain, RecordKind::Ns).await.ok()? == RecordAnswer::NxDomain {
        return Some(Presence {
            registered: false,
            has_mail: false,
            has_web: false,
        });
    }
    let web = resolver.records(domain, RecordKind::Address).await.ok()?;
    let mail = resolver.records(domain, RecordKind::Mx).await.ok()?;
    Some(Presence {
        registered: true,
        // A null MX (`.`) says the name takes no mail.
        has_mail: matches!(mail, RecordAnswer::Records(hosts) if hosts.iter().any(|host| !host.is_empty())),
        has_web: matches!(web, RecordAnswer::Records(_)),
    })
}

struct Target {
    root: (i64, String),
    domain: String,
    technique: String,
    /// The place among the generated names; `None` for a stored name that is looked at again.
    generated: Option<usize>,
}

/// Runs one round of the watch for a project. Does nothing while the switch is off.
pub async fn watch_project<R: Resolve>(
    pool: &PgPool,
    resolver: &R,
    project_id: i64,
    limits: WatchLimits,
    control: &JobControl,
) -> Result<WatchOutcome, PipelineError> {
    let mut outcome = WatchOutcome::default();
    if !lookalikes::enabled(pool, project_id).await? {
        return Ok(outcome);
    }
    let roots = lookalikes::owned_roots(pool, project_id).await?;
    let generated: Vec<Target> = roots
        .iter()
        .flat_map(|root| {
            lookalike::candidates(&root.1)
                .into_iter()
                .map(move |candidate| Target {
                    root: root.clone(),
                    domain: candidate.domain,
                    technique: candidate.technique.as_str().to_owned(),
                    generated: None,
                })
        })
        .enumerate()
        .map(|(index, target)| Target {
            generated: Some(index),
            ..target
        })
        .collect();
    let start = usize::try_from(lookalikes::watch(pool, project_id).await?.next_offset)
        .unwrap_or(0)
        .min(generated.len());
    let start = if start == generated.len() { 0 } else { start };
    let end = generated.len().min(start + MAX_NEW_PER_RUN);

    let stale = lookalikes::stale(pool, project_id, MAX_RECHECKS_PER_RUN).await?;
    let mut targets: Vec<Target> = stale
        .into_iter()
        .map(|row| Target {
            root: (row.root_asset_id, row.root),
            domain: row.domain,
            technique: row.technique,
            generated: None,
        })
        .collect();
    let rechecked: std::collections::HashSet<String> =
        targets.iter().map(|target| target.domain.clone()).collect();
    let total = generated.len();
    targets.extend(
        generated
            .into_iter()
            .skip(start)
            .take(end - start)
            .filter(|target| !rechecked.contains(&target.domain)),
    );
    // Another root of the project, or a host it owns, is not somebody else's lookalike.
    let names: Vec<String> = targets.iter().map(|target| target.domain.clone()).collect();
    let ours = lookalikes::in_inventory(pool, project_id, &names).await?;
    targets.retain(|target| !ours.contains(&target.domain));

    let deadline = Instant::now() + limits.deadline;
    let mut stopped: Option<(usize, &str)> = None;
    let mut failures_in_a_row = 0;
    for (index, target) in targets.iter().enumerate() {
        let reason = if control.token.is_cancelled() {
            Some("the worker was stopping")
        } else if Instant::now() >= deadline {
            Some("the time limit of a run was reached")
        } else if failures_in_a_row >= MAX_CONSECUTIVE_FAILURES {
            Some("DNS kept failing")
        } else {
            None
        };
        if let Some(reason) = reason {
            stopped = Some((index, reason));
            break;
        }
        if index % SWITCH_CHECK_EVERY == 0 && !lookalikes::enabled(pool, project_id).await? {
            return Ok(outcome);
        }
        let answer = tokio::select! {
            () = control.token.cancelled() => {
                stopped = Some((index, "the worker was stopping"));
                break;
            }
            answer = async {
                tokio::time::sleep(limits.pause).await;
                presence(resolver, &target.domain).await
            } => answer,
        };
        outcome.looked_up += 1;
        let Some(presence) = answer else {
            outcome.failed += 1;
            failures_in_a_row += 1;
            // A stored name that keeps failing goes to the back, or it would end every run.
            if target.generated.is_none() {
                lookalikes::touch(pool, project_id, &target.domain).await?;
            }
            continue;
        };
        failures_in_a_row = 0;
        let root = (target.root.0, target.root.1.as_str());
        let is_new = lookalikes::record(
            pool,
            project_id,
            root,
            &target.domain,
            &target.technique,
            presence,
        )
        .await?;
        outcome.found += usize::from(is_new);
    }
    if control.lease_was_lost() {
        return Ok(outcome);
    }
    // The first generated name not reached is where the next run starts.
    let reached = stopped.map_or(end, |(index, _)| {
        targets[index..]
            .iter()
            .find_map(|target| target.generated)
            .unwrap_or(end)
    });
    let mut note = format!(
        "{} names looked up, {} new, {} without a DNS answer; {reached} of {total} generated names covered in this round.",
        outcome.looked_up, outcome.found, outcome.failed
    );
    if let Some((_, reason)) = stopped {
        note.push_str(&format!(" Stopped early: {reason}."));
    }
    if let Some(cut) = lookalikes::roots_cut_note(pool, project_id).await? {
        note.push_str(&format!(" {cut}"));
    }
    lookalikes::finish(pool, project_id, i32::try_from(reached).unwrap_or(0), &note).await?;
    Ok(outcome)
}

pub(crate) async fn run_lookalike_job<R>(env: &Env<R>, job: &Job, control: &JobControl)
where
    R: Resolve + Send + Sync + 'static,
{
    let result = watch_project(
        &env.pool,
        env.resolver.as_ref(),
        job.project_id,
        WatchLimits::default(),
        control,
    )
    .await;
    if control.lease_was_lost() {
        return;
    }
    let ended = match result {
        Ok(outcome) => {
            tracing::info!(job_id = job.id, ?outcome, "lookalike watch finished");
            limes_jobs::complete(&env.pool, job.id, &env.worker_name).await
        }
        Err(error) => {
            tracing::warn!(job_id = job.id, %error, "the lookalike watch failed");
            limes_jobs::fail(
                &env.pool,
                job.id,
                &env.worker_name,
                &error.to_string(),
                FailureKind::Permanent,
            )
            .await
        }
    };
    if let Err(error) = ended {
        tracing::error!(job_id = job.id, %error, "could not record the end of a lookalike watch");
    }
}
