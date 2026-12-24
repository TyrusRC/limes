//! Read-only instance pages for global admins and auditors: the workers and the scan tools of this build.

use askama::Template;
use axum::{extract::State, http::StatusCode, response::Response};
use limes_db::system::{self, WorkerJob, WorkerStatus};
use limes_pipeline::catalog::{self, ShippedTool, TemplateBundle};

use crate::{
    AppState,
    error::AppError,
    extract::AppPath,
    filters,
    policy::Principal,
    views::{self, Page},
};

#[derive(Template)]
#[template(path = "admin_workers.html")]
struct WorkersPage {
    page: Page,
    workers: Vec<WorkerStatus>,
    failure_days: i32,
}

#[derive(Template)]
#[template(path = "admin_worker.html")]
struct WorkerPage {
    page: Page,
    worker: WorkerStatus,
    running: Vec<WorkerJob>,
    failed: Vec<WorkerJob>,
    failure_days: i32,
}

#[derive(Template)]
#[template(path = "admin_tools.html")]
struct ToolsPage {
    page: Page,
    tools: Vec<ShippedTool>,
    bundles: Vec<TemplateBundle>,
}

pub async fn list(
    State(state): State<AppState>,
    principal: Principal,
) -> Result<Response, AppError> {
    Ok(views::render(
        StatusCode::OK,
        &WorkersPage {
            page: principal.page().at("workers"),
            workers: system::worker_statuses(&state.pool, None).await?,
            failure_days: system::WORKER_FAILURE_DAYS,
        },
    ))
}

pub async fn show(
    State(state): State<AppState>,
    principal: Principal,
    AppPath(worker_id): AppPath<i64>,
) -> Result<Response, AppError> {
    let page = principal.page().at("workers");
    let Some(worker) = system::worker_statuses(&state.pool, Some(worker_id))
        .await?
        .pop()
    else {
        return Ok(views::not_found(page));
    };
    let member = principal.member_filter();
    Ok(views::render(
        StatusCode::OK,
        &WorkerPage {
            page,
            running: system::worker_running_jobs(&state.pool, &worker.name, member).await?,
            failed: system::worker_failed_jobs(&state.pool, &worker.name, member).await?,
            worker,
            failure_days: system::WORKER_FAILURE_DAYS,
        },
    ))
}

pub async fn tools(principal: Principal) -> Result<Response, AppError> {
    Ok(views::render(
        StatusCode::OK,
        &ToolsPage {
            page: principal.page().at("tools"),
            tools: catalog::shipped_tools(),
            bundles: catalog::template_bundles(),
        },
    ))
}
