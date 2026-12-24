//! Scans: starting a run, the run list, a run with its stage jobs and redacted command logs, and Stop.
//!
//! The run page refreshes its status fragment every few seconds while the run is active; the fragment of a
//! finished run carries no polling attributes, so the polling stops by itself.

use std::collections::HashMap;

use askama::Template;
use axum::{extract::State, http::StatusCode, response::Response};
use limes_core::role::Role;
use limes_core::scan_level::ScanProfile;
use limes_db::{
    assets::{self, AssetFilter},
    record_audit_event,
    scans::{self, CommandLogRow, RunMode, RunStatus, RunTrigger, ScanError},
};
use limes_pipeline::{PipelineError, start_run};
use serde::Deserialize;

use super::scan_level::{LevelFields, LevelView};
use super::support::{PAGE_SIZE, SortColumn, Sorter, base_url, query_string};
use crate::{
    AppState,
    error::AppError,
    extract::{AppForm, AppPath, AppQuery},
    filters,
    flash::{self, Flash},
    policy::{Principal, ProjectScope},
    views::{self, Page, Section},
};

const SCAN_STARTED_ACTION: &str = "scan_started";
const SCAN_STOP_REQUESTED_ACTION: &str = "scan_stop_requested";
const MODES: [&str; 3] = ["asm", "full", "check"];
const POLL_SECONDS: u8 = 3;
const SORT_COLUMNS: [SortColumn; 5] = [
    ("run", "ascending"),
    ("target", "ascending"),
    ("mode", "ascending"),
    ("status", "ascending"),
    ("finished", "descending"),
];
/// Hosts outside the owned roots offered in the form.
const MAX_STANDALONE_TARGETS: i64 = 500;

#[derive(Deserialize, Default)]
pub struct RunQuery {
    before: Option<i64>,
    /// The target the form starts with, for links such as "Scan now".
    asset: Option<i64>,
    /// The scan type the form starts with, for links such as "Re-check this asset".
    mode: Option<String>,
    sort: Option<String>,
}

#[derive(Deserialize)]
pub struct NewRun {
    asset_id: i64,
    mode: String,
    #[serde(flatten)]
    level: LevelFields,
}

struct RunRow {
    id: i64,
    mode: String,
    status: String,
    root: String,
    created_at: String,
    finished_at: String,
}

struct RootChoice {
    id: i64,
    value: String,
}

#[derive(Template)]
#[template(path = "scans.html")]
struct ScansPage {
    page: Page,
    base: String,
    runs: Vec<RunRow>,
    roots: Vec<RootChoice>,
    /// Hosts outside the owned roots that may be tested.
    hosts: Vec<RootChoice>,
    modes: &'static [&'static str],
    sort: Sorter,
    next_query: Option<String>,
    can_act: bool,
    /// The id of the target the form starts with; 0 for the first one.
    selected: i64,
    /// The scan type the form starts with; empty for the first one.
    selected_mode: String,
    level: LevelView,
    errors: Vec<String>,
}

struct CommandView {
    argv: String,
    exit: String,
    duration_ms: i64,
    timed_out: bool,
    cancelled: bool,
    tail: String,
}

struct JobView {
    stage: String,
    status: String,
    attempt: i32,
    error: String,
    commands: Vec<CommandView>,
}

/// The part of the run page that changes while the run works.
#[derive(Template)]
#[template(path = "_run_status.html")]
struct RunStatusFragment {
    base: String,
    run_id: i64,
    mode: String,
    level: String,
    status: String,
    root: String,
    error: String,
    started_at: String,
    finished_at: String,
    jobs: Vec<JobView>,
    is_active: bool,
    can_stop: bool,
    poll_seconds: u8,
}

/// The run page: the layout of a project page around the status fragment, whose fields the template reads
/// through `Deref`.
#[derive(Template)]
#[template(path = "run_detail.html")]
struct RunPage {
    page: Page,
    /// Not named `status`: the included fragment reads `status`, which must reach the text through `Deref`.
    run: RunStatusFragment,
}

impl std::ops::Deref for RunPage {
    type Target = RunStatusFragment;

    fn deref(&self) -> &Self::Target {
        &self.run
    }
}

async fn root_values(
    state: &AppState,
    project_id: i64,
    ids: impl Iterator<Item = i64>,
) -> Result<HashMap<i64, String>, AppError> {
    let ids: Vec<i64> = ids.collect();
    Ok(assets::values_by_id(&state.pool, project_id, &ids).await?)
}

pub async fn list(
    State(state): State<AppState>,
    principal: Principal,
    scope: ProjectScope,
    AppQuery(query): AppQuery<RunQuery>,
) -> Result<Response, AppError> {
    render_list(
        &state,
        &principal,
        &scope,
        StatusCode::OK,
        Vec::new(),
        &query,
        LevelView::of(&ScanProfile::default()),
    )
    .await
}

async fn render_list(
    state: &AppState,
    principal: &Principal,
    scope: &ProjectScope,
    status: StatusCode,
    errors: Vec<String>,
    query: &RunQuery,
    level: LevelView,
) -> Result<Response, AppError> {
    let project_id = scope.project().id;
    let sort = Sorter::new(
        format!("{}/scans", base_url(scope)),
        &SORT_COLUMNS,
        query.sort.as_deref(),
        Vec::new(),
    )?;
    let mut runs = scans::list_runs_sorted(
        &state.pool,
        project_id,
        sort.current,
        query.before.unwrap_or(i64::MAX),
        PAGE_SIZE + 1,
    )
    .await
    .map_err(scan_failure)?;
    let has_more = runs.len() > PAGE_SIZE as usize;
    runs.truncate(PAGE_SIZE as usize);
    let next_query = match (has_more, runs.last()) {
        (true, Some(last)) => Some(query_string(&[
            ("sort", sort.current),
            ("before", &last.id.to_string()),
        ])),
        _ => None,
    };
    let values = root_values(
        state,
        project_id,
        runs.iter().filter_map(|run| run.root_asset_id),
    )
    .await?;
    let rows = runs
        .into_iter()
        .map(|run| RunRow {
            root: run
                .root_asset_id
                .and_then(|id| values.get(&id).cloned())
                .unwrap_or_default(),
            id: run.id,
            mode: run.mode,
            status: run.status,
            created_at: run.created_at,
            finished_at: run.finished_at.unwrap_or_default(),
        })
        .collect();
    let root_filter = AssetFilter {
        scope_tier: Some("owned_root".to_owned()),
        kind: Some("root_domain".to_owned()),
        ..AssetFilter::default()
    };
    let roots = assets::list_filtered(&state.pool, project_id, &root_filter, 0, 200)
        .await?
        .into_iter()
        .map(|asset| RootChoice {
            id: asset.id,
            value: asset.value,
        })
        .collect();
    let hosts = scans::standalone_targets(&state.pool, project_id, MAX_STANDALONE_TARGETS)
        .await
        .map_err(scan_failure)?
        .into_iter()
        .map(|asset| RootChoice {
            id: asset.id,
            value: asset.value,
        })
        .collect();
    Ok(views::render(
        status,
        &ScansPage {
            page: principal.page_in(scope, Section::Scans),
            base: base_url(scope),
            runs: rows,
            roots,
            hosts,
            modes: &MODES,
            sort,
            next_query,
            selected: query.asset.unwrap_or(0),
            selected_mode: query
                .mode
                .as_deref()
                .filter(|mode| MODES.contains(mode))
                .unwrap_or_default()
                .to_owned(),
            level,
            can_act: scope.role().allows(Role::Standard),
            errors,
        },
    ))
}

const RUN_IN_FLIGHT: &str =
    "A scan of this domain is already queued or running. Wait for it to finish or stop it.";

fn scan_failure(error: ScanError) -> AppError {
    match error {
        ScanError::Db(error) => error.into(),
        other => {
            tracing::error!(%other, "scan repository error while handling a request");
            AppError::Internal
        }
    }
}

pub async fn start(
    State(state): State<AppState>,
    principal: Principal,
    scope: ProjectScope,
    AppForm(form): AppForm<NewRun>,
) -> Result<Response, AppError> {
    let project_id = scope.project().id;
    let no_query = RunQuery::default();
    let refuse = |status: StatusCode, message: &str| {
        render_list(
            &state,
            &principal,
            &scope,
            status,
            vec![message.to_owned()],
            &no_query,
            form.level.view(),
        )
    };
    let Some(mode) = RunMode::parse(&form.mode) else {
        return refuse(
            StatusCode::UNPROCESSABLE_ENTITY,
            "Choose one of the listed scan types.",
        )
        .await;
    };
    let profile = match form.level.profile() {
        Ok(profile) => profile,
        Err(error) => {
            return refuse(StatusCode::UNPROCESSABLE_ENTITY, &error.to_string()).await;
        }
    };
    let mut transaction = state.pool.begin().await.map_err(limes_db::DbError::from)?;
    let root = match scans::ensure_can_start_run(&mut transaction, project_id, form.asset_id).await
    {
        Ok(root) => root,
        Err(ScanError::NotFound) => return Ok(views::not_found(principal.page())),
        Err(ScanError::NotScannableRoot) => {
            return refuse(
                StatusCode::UNPROCESSABLE_ENTITY,
                "A scan starts from an owned root domain or an authorised host outside your root domains.",
            )
            .await;
        }
        Err(ScanError::RunInFlight) => return refuse(StatusCode::CONFLICT, RUN_IN_FLIGHT).await,
        Err(ScanError::ProjectArchived) => {
            return refuse(
                StatusCode::CONFLICT,
                "This project is archived. Restore it to start a scan.",
            )
            .await;
        }
        Err(other) => return Err(scan_failure(other)),
    };
    let started = start_run(
        &mut transaction,
        project_id,
        root.id,
        mode,
        RunTrigger::Manual,
        Some(principal.user_id()),
    )
    .await;
    let run_id = match started {
        Ok(run_id) => run_id,
        Err(PipelineError::Scans(ScanError::RunInFlight)) => {
            return refuse(StatusCode::CONFLICT, RUN_IN_FLIGHT).await;
        }
        Err(error) => {
            tracing::error!(%error, "starting a run failed");
            return Err(AppError::Internal);
        }
    };
    scans::set_run_profile(&mut transaction, project_id, run_id, &profile)
        .await
        .map_err(scan_failure)?;
    transaction
        .commit()
        .await
        .map_err(limes_db::DbError::from)?;
    record_audit_event(
        &state.pool,
        Some(principal.user_id()),
        Some(project_id),
        SCAN_STARTED_ACTION,
        &format!("{run_id}:{}", mode.as_str()),
    )
    .await?;
    Ok(flash::redirect(
        &format!("{}/scans/{run_id}", base_url(&scope)),
        Flash::RunStarted,
        state.config.cookie_secure,
    ))
}

fn command_view(log: CommandLogRow) -> CommandView {
    CommandView {
        argv: log.argv_redacted.join(" "),
        exit: log
            .exit_code
            .map_or_else(|| "none".to_owned(), |code| code.to_string()),
        duration_ms: log.duration_ms,
        timed_out: log.timed_out,
        cancelled: log.cancelled,
        tail: log.tail,
    }
}

/// `None` when the run is not in this project.
async fn load_status(
    state: &AppState,
    scope: &ProjectScope,
    run_id: i64,
) -> Result<Option<RunStatusFragment>, AppError> {
    let project_id = scope.project().id;
    let Some(run) = scans::find_run(&state.pool, project_id, run_id)
        .await
        .map_err(scan_failure)?
    else {
        return Ok(None);
    };
    let jobs = scans::list_scan_jobs(&state.pool, project_id, run_id)
        .await
        .map_err(scan_failure)?;
    let logs = scans::list_command_logs(&state.pool, project_id, run_id)
        .await
        .map_err(scan_failure)?;
    let mut logs_by_job: HashMap<i64, Vec<CommandView>> = HashMap::new();
    for log in logs {
        logs_by_job
            .entry(log.scan_job_id)
            .or_default()
            .push(command_view(log));
    }
    let root = root_values(state, project_id, run.root_asset_id.into_iter()).await?;
    let is_active = !run.run_status().is_terminal();
    Ok(Some(RunStatusFragment {
        base: base_url(scope),
        run_id,
        mode: run.mode.clone(),
        level: run.scan_level.clone(),
        root: run
            .root_asset_id
            .and_then(|id| root.get(&id).cloned())
            .unwrap_or_default(),
        error: run.error.clone().unwrap_or_default(),
        started_at: run.started_at.clone().unwrap_or_default(),
        finished_at: run.finished_at.clone().unwrap_or_default(),
        can_stop: is_active
            && run.run_status() != RunStatus::Cancelling
            && scope.role().allows(Role::Standard),
        is_active,
        status: run.status,
        jobs: jobs
            .into_iter()
            .map(|job| JobView {
                commands: logs_by_job.remove(&job.id).unwrap_or_default(),
                stage: job.stage,
                status: job.status,
                attempt: job.attempt,
                error: job.error.unwrap_or_default(),
            })
            .collect(),
        poll_seconds: POLL_SECONDS,
    }))
}

pub async fn show(
    State(state): State<AppState>,
    principal: Principal,
    scope: ProjectScope,
    AppPath((_, run_id)): AppPath<(String, i64)>,
) -> Result<Response, AppError> {
    let Some(status) = load_status(&state, &scope, run_id).await? else {
        return Ok(views::not_found(principal.page()));
    };
    Ok(views::render(
        StatusCode::OK,
        &RunPage {
            page: principal.page_in(&scope, Section::Scans),
            run: status,
        },
    ))
}

/// The htmx fragment the run page polls.
pub async fn status(
    State(state): State<AppState>,
    principal: Principal,
    scope: ProjectScope,
    AppPath((_, run_id)): AppPath<(String, i64)>,
) -> Result<Response, AppError> {
    let Some(fragment) = load_status(&state, &scope, run_id).await? else {
        return Ok(views::not_found(principal.page()));
    };
    Ok(views::render(StatusCode::OK, &fragment))
}

pub async fn stop(
    State(state): State<AppState>,
    principal: Principal,
    scope: ProjectScope,
    AppPath((_, run_id)): AppPath<(String, i64)>,
) -> Result<Response, AppError> {
    let project_id = scope.project().id;
    let target = format!("{}/scans/{run_id}", base_url(&scope));
    let secure = state.config.cookie_secure;
    match scans::request_stop(&state.pool, project_id, run_id).await {
        Ok(_) => {
            record_audit_event(
                &state.pool,
                Some(principal.user_id()),
                Some(project_id),
                SCAN_STOP_REQUESTED_ACTION,
                &run_id.to_string(),
            )
            .await?;
            Ok(flash::redirect(&target, Flash::RunStopping, secure))
        }
        Err(ScanError::NotFound) => Ok(views::not_found(principal.page())),
        Err(ScanError::IllegalTransition { .. }) => {
            Ok(flash::redirect(&target, Flash::RunAlreadyFinished, secure))
        }
        Err(error) => Err(scan_failure(error)),
    }
}
