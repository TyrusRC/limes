use axum::{extract::State, http::StatusCode, response::Response};
use limes_core::role::Role;
use limes_db::{record_audit_event, system};

use super::scans;
use crate::{
    AppState,
    error::AppError,
    extract::AppPath,
    flash::{self, Flash},
    policy::Principal,
    views::{self, AdminSystemPage},
};

pub async fn system(
    State(state): State<AppState>,
    principal: Principal,
) -> Result<Response, AppError> {
    let (online, offline) = system::workers(&state.pool)
        .await?
        .into_iter()
        .partition(|worker| worker.online);
    Ok(views::render(
        StatusCode::OK,
        &AdminSystemPage {
            page: principal.page().at("system"),
            online,
            offline,
            counts: system::job_counts(&state.pool).await?,
            failed: system::failed_jobs(&state.pool).await?,
        },
    ))
}

const JOB_RETRIED_ACTION: &str = "job_retried";

/// Scans of internal zones, which are steps of a run like the `stage.` jobs.
const ZONE_JOB_PREFIX: &str = "zone.scan:";

/// Retries a failed job. A scan step goes the way of the run page, with every check of a new scan; the other jobs
/// check what they may do when they run.
pub async fn retry_job(
    State(state): State<AppState>,
    principal: Principal,
    AppPath(job_id): AppPath<i64>,
) -> Result<Response, AppError> {
    let notice = match system::find_dead_job(&state.pool, job_id).await? {
        None => Flash::JobNotRetried,
        Some(job) if job.kind.starts_with("stage.") || job.kind.starts_with(ZONE_JOB_PREFIX) => {
            match job.run_id {
                None => Flash::JobNotRetried,
                Some(run_id) => {
                    match scans::retry_step(
                        &state,
                        job.project_id,
                        run_id,
                        principal.user_id(),
                        Role::Admin,
                    )
                    .await?
                    {
                        Ok(_) => Flash::StepRetried,
                        Err(refusal) => scans::retry_refusal(refusal)?,
                    }
                }
            }
        }
        Some(job) => {
            let mut transaction = state.pool.begin().await.map_err(limes_db::DbError::from)?;
            if system::requeue_job(&mut transaction, job_id).await? {
                record_audit_event(
                    &mut *transaction,
                    Some(principal.user_id()),
                    // Housekeeping jobs belong to no project.
                    Some(job.project_id).filter(|id| *id > 0),
                    JOB_RETRIED_ACTION,
                    &format!("{job_id}:{}", job.kind),
                )
                .await?;
                transaction
                    .commit()
                    .await
                    .map_err(limes_db::DbError::from)?;
                Flash::JobRequeued
            } else {
                Flash::JobNotRetried
            }
        }
    };
    Ok(flash::redirect(
        "/admin/system",
        notice,
        state.config.cookie_secure,
    ))
}
