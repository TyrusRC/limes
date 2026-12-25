//! The `screenshot.capture` job: one asset, one picture of each of its web services. The scope gate is applied when
//! the job runs, and the only URLs sent to the renderer are built from the asset's own name and the scheme and port of
//! its probed services, never from anything a server said.

use std::future::Future;
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::Arc;

use limes_db::screenshots;
use limes_jobs::{FailureKind, Job, NewJob, Queue};
use limes_net::Resolve;
use limes_render::client::{CaptureError, RendererClient};
use limes_render::image;
use limes_render::local::LocalRenderer;
use sqlx::PgPool;

use crate::error::PipelineError;
use crate::runner::Env;
use crate::scope;
use crate::stage::Stage;

pub const SCREENSHOT_JOB_KIND: &str = "screenshot.capture";
/// Below scans and alert deliveries.
const JOB_PRIORITY: i16 = -5;
const MAX_ATTEMPTS: i32 = 3;
/// Jobs queued per housekeeping tick, over all projects.
const JOBS_PER_TICK: i64 = 20;
const SERVICES_PER_ASSET: i64 = 8;

/// Takes the picture; a trait so tests need no browser.
pub trait Capture: Send + Sync {
    fn capture<'a>(
        &'a self,
        url: &'a str,
        addresses: &'a [IpAddr],
    ) -> Pin<Box<dyn Future<Output = Result<Vec<u8>, CaptureError>> + Send + 'a>>;
}

impl Capture for RendererClient {
    fn capture<'a>(
        &'a self,
        url: &'a str,
        addresses: &'a [IpAddr],
    ) -> Pin<Box<dyn Future<Output = Result<Vec<u8>, CaptureError>> + Send + 'a>> {
        Box::pin(RendererClient::capture(self, url, addresses))
    }
}

impl Capture for LocalRenderer {
    fn capture<'a>(
        &'a self,
        url: &'a str,
        addresses: &'a [IpAddr],
    ) -> Pin<Box<dyn Future<Output = Result<Vec<u8>, CaptureError>> + Send + 'a>> {
        Box::pin(LocalRenderer::capture(self, url, addresses))
    }
}

/// Queues a job for each asset of a project that has screenshots on and one missing or old. Returns the job ids.
pub async fn enqueue_due_screenshots(pool: &PgPool) -> Result<Vec<i64>, PipelineError> {
    let mut ids = Vec::new();
    for (project_id, asset_id) in screenshots::due(pool, JOBS_PER_TICK).await? {
        let mut job = NewJob::new(Queue::Io, SCREENSHOT_JOB_KIND, project_id);
        job.priority = JOB_PRIORITY;
        job.max_attempts = MAX_ATTEMPTS;
        job.payload = serde_json::json!({ "asset_id": asset_id });
        job.dedupe_key = Some(format!("screenshot:{asset_id}"));
        ids.extend(limes_jobs::enqueue(pool, &job).await?);
    }
    Ok(ids)
}

/// Runs one claimed job and completes or fails its queue row.
pub(crate) async fn run_screenshot_job<R>(env: &Env<R>, renderer: &Arc<dyn Capture>, job: &Job)
where
    R: Resolve + Send + Sync + 'static,
{
    let ended = match capture_asset(env, renderer.as_ref(), job).await {
        Ok(()) => limes_jobs::complete(&env.pool, job.id, &env.worker_name).await,
        Err(error) => {
            tracing::warn!(job_id = job.id, %error, "a screenshot job failed");
            let kind = match error {
                PipelineError::InvalidPayload => FailureKind::Permanent,
                _ => FailureKind::Transient,
            };
            limes_jobs::fail(
                &env.pool,
                job.id,
                &env.worker_name,
                "screenshot job failed",
                kind,
            )
            .await
        }
    };
    if let Err(error) = ended {
        tracing::error!(job_id = job.id, %error, "could not record the end of a screenshot job");
    }
}

async fn capture_asset<R>(
    env: &Env<R>,
    renderer: &dyn Capture,
    job: &Job,
) -> Result<(), PipelineError>
where
    R: Resolve + Send + Sync + 'static,
{
    let asset_id = job
        .payload
        .get("asset_id")
        .and_then(serde_json::Value::as_i64)
        .ok_or(PipelineError::InvalidPayload)?;
    let project_id = job.project_id;
    for service in
        screenshots::stale_services(&env.pool, project_id, asset_id, SERVICES_PER_ASSET).await?
    {
        // Asked before each page: the switch, the asset's approval, the rules and DNS can all change during a job.
        if !screenshots::is_enabled(&env.pool, project_id).await? {
            return Ok(());
        }
        let host =
            scope::authorise_asset(&env.pool, &env.resolver, project_id, asset_id, Stage::Probe)
                .await;
        let Some((scheme, port)) = service.split_once(':') else {
            continue;
        };
        let outcome = match host {
            Ok(host) => {
                let url = format!("{scheme}://{}:{port}/", host.name);
                match renderer.capture(&url, &host.addresses).await {
                    Ok(bytes) => image::reencode(&bytes).map_err(|_| "the image was refused"),
                    Err(CaptureError::PageFailed) => Err("the page could not be loaded"),
                    Err(CaptureError::Unavailable) => Err("the renderer did not answer"),
                }
            }
            Err(_) => Err("the scope gate refused the host"),
        };
        match outcome {
            Ok(shot) => {
                screenshots::store(
                    &env.pool,
                    project_id,
                    asset_id,
                    &service,
                    &shot.png,
                    i32::try_from(shot.width).unwrap_or(1),
                    i32::try_from(shot.height).unwrap_or(1),
                )
                .await?;
            }
            Err(reason) => {
                screenshots::record_failure(&env.pool, project_id, asset_id, &service, reason)
                    .await?;
            }
        }
    }
    Ok(())
}
