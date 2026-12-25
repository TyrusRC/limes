//! Scans: starting a run, the filtered run list, a run with its progress, stage jobs and redacted command logs, Stop
//! and the retry of a failed step.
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
    gated, record_audit_event,
    scans::{
        self, CommandLogRow, RunFilter, RunMode, RunStatus, RunTrigger, ScanError, ScanJob,
        ZoneScans,
    },
};
use limes_pipeline::{PipelineError, Reach, Stage, retry_failed_step, start_run, total_steps};
use serde::Deserialize;

use super::remediation::parse_due_date;
use super::scan_level::{LevelFields, LevelView};
use super::support::{PAGE_SIZE, SortColumn, Sorter, base_url, choice, query_string};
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
const STATUSES: [&str; 7] = [
    "queued",
    "running",
    "cancelling",
    "succeeded",
    "partial",
    "failed",
    "cancelled",
];
const SCAN_STEP_RETRIED_ACTION: &str = "scan_step_retried";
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
    // The history filters. Not `mode`: that one preselects the form.
    run_type: Option<String>,
    status: Option<String>,
    from: Option<String>,
    to: Option<String>,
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
    /// Only while the run is active.
    progress: Option<Progress>,
}

/// How many steps of a run have ended.
#[derive(Clone, Copy)]
struct Progress {
    done: usize,
    total: usize,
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
    /// Declared public addresses and networks small enough to scan.
    networks: Vec<RootChoice>,
    modes: &'static [&'static str],
    statuses: &'static [&'static str],
    filter_type: String,
    filter_status: String,
    from: String,
    to: String,
    is_filtered: bool,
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
    /// Checks with side effects this run left out: service and template id.
    skipped: Vec<(String, String)>,
    /// Checks with side effects the ended run tried without getting a result.
    unknown: Vec<(String, String)>,
    is_active: bool,
    can_stop: bool,
    poll_seconds: u8,
    progress: Option<Progress>,
    /// The stage a retry would run again; empty when there is none or the caller may not.
    retry_stage: String,
    csrf_token: String,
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

/// `None` for a finished run or one without a planned step.
async fn progress(
    state: &AppState,
    project_id: i64,
    run: &scans::Run,
    root: &str,
    jobs: &[ScanJob],
) -> Result<Option<Progress>, AppError> {
    if run.run_status().is_terminal() {
        return Ok(None);
    }
    let (Some(mode), Some(last)) = (
        RunMode::parse(&run.mode),
        jobs.last().and_then(|job| Stage::parse(&job.stage)),
    ) else {
        return Ok(None);
    };
    let mut connection = state
        .pool
        .acquire()
        .await
        .map_err(limes_db::DbError::from)?;
    // The root of an address run is shown as the address or network itself.
    let address = root.split('/').next().and_then(|text| text.parse().ok());
    let reach = if let Some(address) = address {
        if limes_core::ip::is_zone_target(address) {
            Reach::Zone
        } else {
            Reach::Addresses
        }
    } else if scans::is_web_only(&mut connection, project_id, root).await? {
        Reach::WebOnly
    } else {
        Reach::Full
    };
    Ok(Some(Progress {
        done: jobs
            .iter()
            .filter(|job| !matches!(job.status.as_str(), "queued" | "running"))
            .count(),
        total: total_steps(mode, reach, jobs.len(), last),
    }))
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
    let allowed = |value: &Option<String>, list: &[&str]| {
        choice(value.as_deref(), list).map(|chosen| chosen.map(str::to_owned))
    };
    let day = |value: &Option<String>| {
        parse_due_date(value.as_deref().unwrap_or_default())
            .map_err(|_| AppError::BadRequest(StatusCode::BAD_REQUEST))
    };
    let filter = RunFilter {
        mode: allowed(&query.run_type, &MODES)?,
        status: allowed(&query.status, &STATUSES)?,
        from: day(&query.from)?,
        to: day(&query.to)?,
    };
    let is_filtered = filter.mode.is_some()
        || filter.status.is_some()
        || filter.from.is_some()
        || filter.to.is_some();
    let [filter_type, filter_status, from, to] =
        [&filter.mode, &filter.status, &filter.from, &filter.to]
            .map(|value| value.clone().unwrap_or_default());
    let sort = Sorter::new(
        format!("{}/scans", base_url(scope)),
        &SORT_COLUMNS,
        query.sort.as_deref(),
        vec![
            ("run_type", filter_type.clone()),
            ("status", filter_status.clone()),
            ("from", from.clone()),
            ("to", to.clone()),
        ],
    )?;
    let mut runs = scans::list_runs_sorted(
        &state.pool,
        project_id,
        &filter,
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
            ("run_type", &filter_type),
            ("status", &filter_status),
            ("from", &from),
            ("to", &to),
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
    let mut rows = Vec::with_capacity(runs.len());
    for run in runs {
        let root = run
            .root_asset_id
            .and_then(|id| values.get(&id).cloned())
            .unwrap_or_default();
        let progress = if run.run_status().is_terminal() {
            None
        } else {
            let jobs = scans::list_scan_jobs(&state.pool, project_id, run.id)
                .await
                .map_err(scan_failure)?;
            progress(state, project_id, &run, &root, &jobs).await?
        };
        rows.push(RunRow {
            root,
            progress,
            id: run.id,
            mode: run.mode,
            status: run.status,
            created_at: run.created_at,
            finished_at: run.finished_at.unwrap_or_default(),
        });
    }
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
    let networks = scans::address_targets(&state.pool, project_id, MAX_STANDALONE_TARGETS)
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
            networks,
            modes: &MODES,
            statuses: &STATUSES,
            filter_type,
            filter_status,
            from,
            to,
            is_filtered,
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

pub(super) fn scan_failure(error: ScanError) -> AppError {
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
    let zone_scans = ZoneScans::of(scope.role(), state.config.remote_workers);
    let root = match scans::ensure_can_start_run(
        &mut transaction,
        project_id,
        form.asset_id,
        zone_scans,
    )
    .await
    {
        Ok(root) => root,
        Err(ScanError::NotFound) => return Ok(views::not_found(principal.page())),
        Err(ScanError::NotScannableRoot) => {
            return refuse(
                StatusCode::UNPROCESSABLE_ENTITY,
                "A scan starts from an owned root domain, an authorised host outside your root domains, or an approved public address or network of at most a /24 (IPv4) or /120 (IPv6).",
            )
            .await;
        }
        Err(ScanError::RunInFlight) => return refuse(StatusCode::CONFLICT, RUN_IN_FLIGHT).await,
        Err(ScanError::ZoneNeedsAdmin) => {
            return refuse(
                StatusCode::FORBIDDEN,
                "Only a project admin starts scans of an internal zone.",
            )
            .await;
        }
        Err(ScanError::ZonesOff) => {
            return refuse(
                StatusCode::CONFLICT,
                "Remote workers are switched off on this server, so internal zones are not scanned.",
            )
            .await;
        }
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
    principal: &Principal,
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
    let root = run
        .root_asset_id
        .and_then(|id| root.get(&id).cloned())
        .unwrap_or_default();
    let progress = progress(state, project_id, &run, &root, &jobs).await?;
    let retry_stage = if !is_active && scope.role().allows(Role::Standard) {
        let mut connection = state
            .pool
            .acquire()
            .await
            .map_err(limes_db::DbError::from)?;
        scans::failed_step(&mut connection, project_id, run_id)
            .await
            .map_err(scan_failure)?
            .map(|step| step.stage)
            .unwrap_or_default()
    } else {
        String::new()
    };
    let skipped = gated::skipped(&state.pool, project_id, run_id).await?;
    let unknown = if is_active {
        Vec::new()
    } else {
        gated::unknown(&state.pool, project_id, run_id).await?
    };
    Ok(Some(RunStatusFragment {
        skipped,
        unknown,
        progress,
        retry_stage,
        csrf_token: principal.page().csrf_token,
        base: base_url(scope),
        run_id,
        mode: run.mode.clone(),
        level: run.scan_level.clone(),
        root,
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
    let Some(status) = load_status(&state, &principal, &scope, run_id).await? else {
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
    let Some(fragment) = load_status(&state, &principal, &scope, run_id).await? else {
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

/// Runs the failed step of a finished run again, as a new run.
pub async fn retry(
    State(state): State<AppState>,
    principal: Principal,
    scope: ProjectScope,
    AppPath((_, run_id)): AppPath<(String, i64)>,
) -> Result<Response, AppError> {
    let project_id = scope.project().id;
    let secure = state.config.cookie_secure;
    let old_run = format!("{}/scans/{run_id}", base_url(&scope));
    match retry_step(
        &state,
        project_id,
        run_id,
        principal.user_id(),
        scope.role(),
    )
    .await?
    {
        Ok(new_run) => Ok(flash::redirect(
            &format!("{}/scans/{new_run}", base_url(&scope)),
            Flash::StepRetried,
            secure,
        )),
        Err(ScanError::NotFound) => Ok(views::not_found(principal.page())),
        Err(refusal) => Ok(flash::redirect(&old_run, retry_refusal(refusal)?, secure)),
    }
}

/// The retry shared with the system page: queues it and records it. The inner error is why nothing was queued.
pub(super) async fn retry_step(
    state: &AppState,
    project_id: i64,
    run_id: i64,
    user_id: i64,
    role: Role,
) -> Result<Result<i64, ScanError>, AppError> {
    let zone_scans = ZoneScans::of(role, state.config.remote_workers);
    let mut transaction = state.pool.begin().await.map_err(limes_db::DbError::from)?;
    let retried =
        match retry_failed_step(&mut transaction, project_id, run_id, user_id, zone_scans).await {
            Ok(retried) => retried,
            Err(PipelineError::Scans(refusal)) => return Ok(Err(refusal)),
            Err(error) => {
                tracing::error!(%error, "retrying a step failed");
                return Err(AppError::Internal);
            }
        };
    record_audit_event(
        &mut *transaction,
        Some(user_id),
        Some(project_id),
        SCAN_STEP_RETRIED_ACTION,
        &format!(
            "{}:{} of run {run_id}",
            retried.run_id,
            retried.stage.as_str()
        ),
    )
    .await?;
    transaction
        .commit()
        .await
        .map_err(limes_db::DbError::from)?;
    Ok(Ok(retried.run_id))
}

/// The notice for a refused retry; a database failure stays an error.
pub(super) fn retry_refusal(refusal: ScanError) -> Result<Flash, AppError> {
    match refusal {
        ScanError::NotRetryable | ScanError::NotFound => Ok(Flash::RetryNotPossible),
        ScanError::NotScannableRoot => Ok(Flash::RetryNotApproved),
        ScanError::RunInFlight => Ok(Flash::RetryInFlight),
        ScanError::ZoneNeedsAdmin => Ok(Flash::ZoneScanNeedsAdmin),
        ScanError::ZonesOff => Ok(Flash::RemoteWorkersOff),
        other => Err(scan_failure(other)),
    }
}
