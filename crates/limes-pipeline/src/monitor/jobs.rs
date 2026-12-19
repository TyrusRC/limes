//! Runs a claimed monitor job and records how it ended.

use super::{GuardedCertSpotter, MonitorPayload, ct, dns};
use crate::error::PipelineError;
use crate::runner::{Env, failure_kind};
use limes_db::monitoring::{CT_KIND, DNS_KIND};
use limes_jobs::{FailureKind, Job};
use limes_net::Resolve;

pub(crate) fn is_monitor_kind(kind: &str) -> bool {
    kind == CT_KIND || kind == DNS_KIND
}

pub(crate) async fn run_monitor_job<R>(env: &Env<R>, job: &Job)
where
    R: Resolve + Send + Sync + 'static,
{
    let result = dispatch(env, job).await;
    let ended = match result {
        Ok(()) => limes_jobs::complete(&env.pool, job.id, &env.worker_name).await,
        Err(error) => {
            tracing::warn!(job_id = job.id, kind = %job.kind, %error, "a monitor job failed");
            let kind = match error {
                PipelineError::InvalidPayload => FailureKind::Permanent,
                ref other => failure_kind(other),
            };
            limes_jobs::fail(
                &env.pool,
                job.id,
                &env.worker_name,
                &error.to_string(),
                kind,
            )
            .await
        }
    };
    if let Err(error) = ended {
        tracing::error!(job_id = job.id, %error, "could not record the end of a monitor job");
    }
}

async fn dispatch<R>(env: &Env<R>, job: &Job) -> Result<(), PipelineError>
where
    R: Resolve + Send + Sync + 'static,
{
    let payload: MonitorPayload =
        serde_json::from_value(job.payload.clone()).map_err(|_| PipelineError::InvalidPayload)?;
    let config = &env.config.monitor;
    if job.kind == CT_KIND {
        let outcome = ct::poll_root(
            &env.pool,
            &GuardedCertSpotter,
            config,
            job.project_id,
            payload.asset_id,
        )
        .await?;
        tracing::info!(
            job_id = job.id,
            ?outcome,
            "certificate transparency poll finished"
        );
    } else {
        let outcome = dns::watch_root(
            &env.pool,
            &env.resolver,
            config,
            job.project_id,
            payload.asset_id,
        )
        .await?;
        tracing::info!(job_id = job.id, ?outcome, "dns watch finished");
    }
    Ok(())
}
