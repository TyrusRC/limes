//! Reports: generated snapshots shown as a print-friendly page (browser print to PDF), CSV exports, and the
//! weekly or monthly schedule. Generation runs as a job keyed by (project, period).

use askama::Template;
use axum::{
    extract::State,
    http::{HeaderValue, StatusCode, header},
    response::{IntoResponse, Redirect, Response},
};
use limes_db::{
    DbError, alerts, record_audit_event,
    reports::{self, ReportOptions, ReportRunRow, ReportTarget, Snapshot},
};
use serde::Deserialize;

use super::{
    assets::AssetQuery,
    support::{SortColumn, SortQuery, Sorter, base_url, choice},
};
use crate::{
    AppState,
    error::AppError,
    extract::{AppForm, AppPath, AppQuery},
    filters,
    flash::{self, Flash},
    policy::{Principal, ProjectScope},
    views::{self, Page, Section},
};

const CADENCES: [&str; 2] = ["weekly", "monthly"];
const SEVERITY_ORDER: [(usize, &str); 5] = [
    (4, "critical"),
    (3, "high"),
    (2, "medium"),
    (1, "low"),
    (0, "info"),
];

const RUN_SORT_COLUMNS: [SortColumn; 2] = [("period", "ascending"), ("generated", "ascending")];
const SCHEDULE_SORT_COLUMNS: [SortColumn; 3] = [
    ("cadence", "ascending"),
    ("target", "ascending"),
    ("last_run", "descending"),
];
const REPORT_SORT_COLUMNS: [SortColumn; 5] = [
    ("severity", "descending"),
    ("title", "ascending"),
    ("asset", "ascending"),
    ("status", "ascending"),
    ("first_seen", "ascending"),
];

pub struct ScheduleRow {
    id: i64,
    cadence: String,
    target: String,
    last_run: String,
}

pub struct EmailChoice {
    id: i64,
    name: String,
}

#[derive(Template)]
#[template(path = "reports.html")]
struct ReportsPage {
    page: Page,
    base: String,
    runs: Vec<ReportRunRow>,
    schedules: Vec<ScheduleRow>,
    emails: Vec<EmailChoice>,
    /// What a custom report can be about.
    targets: Vec<ReportTarget>,
    can_manage: bool,
    can_generate: bool,
    sort: Sorter,
    schedule_sort: Sorter,
    errors: Vec<String>,
}

/// The orders of the two tables of the list page, each under its own parameter.
#[derive(Deserialize, Default)]
pub struct ListQuery {
    sort: Option<String>,
    schedule_sort: Option<String>,
}

async fn render_list(
    state: &AppState,
    principal: &Principal,
    scope: &ProjectScope,
    (status, query): (StatusCode, &ListQuery),
    errors: Vec<String>,
) -> Result<Response, AppError> {
    let project_id = scope.project().id;
    let path = format!("{}/reports", base_url(scope));
    let kept = |name: &'static str, value: &Option<String>| {
        vec![(name, value.clone().unwrap_or_default())]
    };
    let sort = Sorter::new(
        path.clone(),
        &RUN_SORT_COLUMNS,
        query.sort.as_deref(),
        kept("schedule_sort", &query.schedule_sort),
    )?;
    let schedule_sort = Sorter::named(
        "schedule_sort",
        path,
        &SCHEDULE_SORT_COLUMNS,
        query.schedule_sort.as_deref(),
        kept("sort", &query.sort),
    )?;
    let can_manage = scope.role().allows(limes_core::role::Role::Admin);
    let integrations = if can_manage {
        alerts::list_integrations(&state.pool, project_id).await?
    } else {
        Vec::new()
    };
    let mut schedules: Vec<ScheduleRow> = reports::list_schedules(&state.pool, project_id)
        .await?
        .into_iter()
        .map(|s| ScheduleRow {
            target: integrations
                .iter()
                .find(|i| Some(i.id) == s.integration_id)
                .map_or_else(|| "none".to_owned(), |i| i.name.clone()),
            id: s.id,
            cadence: s.cadence,
            last_run: s.last_run_at.unwrap_or_else(|| "never".to_owned()),
        })
        .collect();
    match schedule_sort.current {
        "cadence" => schedules.sort_by(|a, b| a.cadence.cmp(&b.cadence)),
        "target" => schedules.sort_by_cached_key(|row| row.target.to_lowercase()),
        // "never" is no date and comes last.
        "last_run" => schedules.sort_by_cached_key(|row| {
            std::cmp::Reverse((row.last_run != "never").then(|| row.last_run.clone()))
        }),
        _ => {}
    }
    let can_generate = scope.role().allows(limes_core::role::Role::Standard);
    let targets = if can_generate {
        reports::targets(&state.pool, project_id).await?
    } else {
        Vec::new()
    };
    let mut runs = reports::list_runs(&state.pool, project_id).await?;
    match sort.current {
        "period" => runs.sort_by(|a, b| a.period_key.cmp(&b.period_key)),
        "generated" => runs.sort_by(|a, b| a.generated_at.cmp(&b.generated_at)),
        _ => {}
    }
    Ok(views::render(
        status,
        &ReportsPage {
            page: principal.page_in(scope, Section::Reports),
            base: base_url(scope),
            runs,
            sort,
            schedule_sort,
            schedules,
            emails: integrations
                .into_iter()
                .filter(|i| i.kind == "email")
                .map(|i| EmailChoice {
                    id: i.id,
                    name: i.name,
                })
                .collect(),
            can_manage,
            can_generate,
            targets,
            errors,
        },
    ))
}

pub async fn list(
    State(state): State<AppState>,
    principal: Principal,
    scope: ProjectScope,
    AppQuery(query): AppQuery<ListQuery>,
) -> Result<Response, AppError> {
    render_list(
        &state,
        &principal,
        &scope,
        (StatusCode::OK, &query),
        Vec::new(),
    )
    .await
}

/// The options of a report as typed; every field may be left empty.
#[derive(Deserialize)]
pub struct GenerateForm {
    #[serde(default)]
    target: String,
    #[serde(default)]
    min_severity: String,
    #[serde(default)]
    from: String,
    #[serde(default)]
    to: String,
}

/// A real calendar day written `YYYY-MM-DD`; empty is no limit.
fn day(text: &str) -> Result<Option<String>, ()> {
    let text = text.trim();
    if text.is_empty() {
        return Ok(None);
    }
    let parts: Vec<&str> = text.split('-').collect();
    let [year, month, day] = parts.as_slice() else {
        return Err(());
    };
    let digits = |part: &str, length: usize| {
        (part.len() == length && part.bytes().all(|b| b.is_ascii_digit()))
            .then(|| part.parse::<u32>().ok())
            .flatten()
            .ok_or(())
    };
    let (year, month, day) = (digits(year, 4)?, digits(month, 2)?, digits(day, 2)?);
    let is_leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let last = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => 28 + u32::from(is_leap),
        _ => return Err(()),
    };
    if year == 0 || !(1..=last).contains(&day) {
        return Err(());
    }
    Ok(Some(text.to_owned()))
}

async fn options_from(
    state: &AppState,
    project_id: i64,
    form: &GenerateForm,
) -> Result<Result<ReportOptions, &'static str>, AppError> {
    let mut options = ReportOptions::default();
    if !form.target.is_empty() {
        let target = reports::targets(&state.pool, project_id)
            .await?
            .into_iter()
            .find(|target| target.id.to_string() == form.target);
        let Some(target) = target else {
            return Ok(Err("Choose a target from the list."));
        };
        options.asset_id = Some(target.id);
        options.target = Some(target.value);
    }
    if !form.min_severity.is_empty() {
        let severity = SEVERITY_ORDER
            .iter()
            .find(|(_, label)| *label == form.min_severity);
        let Some((severity, _)) = severity else {
            return Ok(Err("Choose a severity from the list."));
        };
        // Everything from info up is no limit.
        options.min_severity = i16::try_from(*severity).ok().filter(|level| *level > 0);
    }
    let (Ok(from), Ok(to)) = (day(&form.from), day(&form.to)) else {
        return Ok(Err("Enter dates as YYYY-MM-DD."));
    };
    if from.as_ref().zip(to.as_ref()).is_some_and(|(a, b)| a > b) {
        return Ok(Err("The first day must not be after the last."));
    }
    options.from = from;
    options.to = to;
    Ok(Ok(options))
}

pub async fn generate(
    State(state): State<AppState>,
    principal: Principal,
    scope: ProjectScope,
    AppForm(form): AppForm<GenerateForm>,
) -> Result<Response, AppError> {
    let options = match options_from(&state, scope.project().id, &form).await? {
        Ok(options) => options,
        Err(message) => {
            return render_list(
                &state,
                &principal,
                &scope,
                (StatusCode::UNPROCESSABLE_ENTITY, &ListQuery::default()),
                vec![message.to_owned()],
            )
            .await;
        }
    };
    let period = reports::today_key(&state.pool).await?;
    let mut transaction = state.pool.begin().await.map_err(DbError::from)?;
    reports::enqueue_limited(
        &mut transaction,
        scope.project().id,
        &period,
        &options,
        Some(principal.user_id()),
    )
    .await?;
    transaction.commit().await.map_err(DbError::from)?;
    record_audit_event(
        &state.pool,
        Some(principal.user_id()),
        Some(scope.project().id),
        "report_requested",
        &period,
    )
    .await?;
    Ok(flash::redirect(
        &format!("{}/reports", base_url(&scope)),
        Flash::ReportQueued,
        state.config.cookie_secure,
    ))
}

pub async fn delete(
    State(state): State<AppState>,
    principal: Principal,
    scope: ProjectScope,
    AppPath((_, report_id)): AppPath<(String, i64)>,
) -> Result<Response, AppError> {
    let project_id = scope.project().id;
    let target = format!("{}/reports", base_url(&scope));
    // Like a schedule: a report that is gone already is not an error.
    let Some(period) = reports::delete_run(&state.pool, project_id, report_id).await? else {
        return Ok(Redirect::to(&target).into_response());
    };
    record_audit_event(
        &state.pool,
        Some(principal.user_id()),
        Some(project_id),
        "report_deleted",
        &period,
    )
    .await?;
    Ok(flash::redirect(
        &target,
        Flash::ReportDeleted,
        state.config.cookie_secure,
    ))
}

pub struct SeverityRow {
    label: &'static str,
    count: i64,
}

#[derive(Template)]
#[template(path = "report.html")]
struct ReportPage {
    page: Page,
    base: String,
    run: ReportRunRow,
    snapshot: Snapshot,
    severities: Vec<SeverityRow>,
    sort: Sorter,
}

pub async fn show(
    State(state): State<AppState>,
    principal: Principal,
    scope: ProjectScope,
    AppPath((_, report_id)): AppPath<(String, i64)>,
    AppQuery(query): AppQuery<SortQuery>,
) -> Result<Response, AppError> {
    let sort = Sorter::new(
        format!("{}/reports/{report_id}", base_url(&scope)),
        &REPORT_SORT_COLUMNS,
        query.sort.as_deref(),
        Vec::new(),
    )?;
    let Some((run, mut snapshot)) =
        reports::find_run(&state.pool, scope.project().id, report_id).await?
    else {
        return Ok(views::not_found(
            principal.page_in(&scope, Section::Reports),
        ));
    };
    // The findings the snapshot holds; a long list was cut when the report was made, whatever the order.
    let rank = |severity: &str| {
        SEVERITY_ORDER
            .iter()
            .position(|(_, label)| *label == severity)
    };
    match sort.current {
        "severity" => snapshot.findings.sort_by_key(|f| rank(&f.severity)),
        "title" => snapshot
            .findings
            .sort_by_cached_key(|f| f.title.to_lowercase()),
        "asset" => snapshot
            .findings
            .sort_by_cached_key(|f| f.asset.to_lowercase()),
        "status" => snapshot.findings.sort_by(|a, b| a.status.cmp(&b.status)),
        "first_seen" => snapshot
            .findings
            .sort_by(|a, b| a.first_seen.cmp(&b.first_seen)),
        _ => {}
    }
    let severities = SEVERITY_ORDER
        .iter()
        .map(|(index, label)| SeverityRow {
            label,
            count: snapshot.severity_counts[*index],
        })
        .collect();
    Ok(views::render(
        StatusCode::OK,
        &ReportPage {
            page: principal.page_in(&scope, Section::Reports),
            base: base_url(&scope),
            run,
            snapshot,
            severities,
            sort,
        },
    ))
}

pub(super) fn csv_response(file_name: &'static str, body: String) -> Response {
    download("text/csv; charset=utf-8", file_name, body.into_response())
}

fn download(
    content_type: &'static str,
    file_name: &'static str,
    mut response: Response,
) -> Response {
    let headers = response.headers_mut();
    headers.insert(header::CONTENT_TYPE, HeaderValue::from_static(content_type));
    headers.insert(
        header::CONTENT_DISPOSITION,
        HeaderValue::from_str(&format!("attachment; filename=\"{file_name}\""))
            .unwrap_or(HeaderValue::from_static("attachment")),
    );
    response
}

pub async fn findings_csv(
    State(state): State<AppState>,
    scope: ProjectScope,
) -> Result<Response, AppError> {
    Ok(csv_response(
        "findings.csv",
        reports::findings_csv(&state.pool, scope.project().id).await?,
    ))
}

/// The assets the list's filters select; without a query, all of them.
pub async fn assets_csv(
    State(state): State<AppState>,
    scope: ProjectScope,
    AppQuery(query): AppQuery<AssetQuery>,
) -> Result<Response, AppError> {
    let filter = query.filter()?;
    Ok(csv_response(
        "assets.csv",
        reports::assets_csv(&state.pool, scope.project().id, &filter).await?,
    ))
}

const XLSX_TYPE: &str = "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet";

fn xlsx_response(file_name: &'static str, body: Vec<u8>) -> Response {
    download(XLSX_TYPE, file_name, body.into_response())
}

pub async fn findings_xlsx(
    State(state): State<AppState>,
    scope: ProjectScope,
) -> Result<Response, AppError> {
    Ok(xlsx_response(
        "findings.xlsx",
        reports::findings_xlsx(&state.pool, scope.project().id).await?,
    ))
}

pub async fn assets_xlsx(
    State(state): State<AppState>,
    scope: ProjectScope,
) -> Result<Response, AppError> {
    Ok(xlsx_response(
        "assets.xlsx",
        reports::assets_xlsx(&state.pool, scope.project().id).await?,
    ))
}

#[derive(Deserialize)]
pub struct ScheduleForm {
    cadence: String,
    #[serde(default)]
    integration_id: String,
}

pub async fn save_schedule(
    State(state): State<AppState>,
    principal: Principal,
    scope: ProjectScope,
    AppForm(form): AppForm<ScheduleForm>,
) -> Result<Response, AppError> {
    let no_query = ListQuery::default();
    let refuse = |message: &str| {
        render_list(
            &state,
            &principal,
            &scope,
            (StatusCode::UNPROCESSABLE_ENTITY, &no_query),
            vec![message.to_owned()],
        )
    };
    let Ok(Some(cadence)) = choice(Some(form.cadence.as_str()), &CADENCES) else {
        return refuse("Choose weekly or monthly.").await;
    };
    let integration_id = match form.integration_id.trim() {
        "" => None,
        text => match text.parse::<i64>() {
            Ok(id) => Some(id),
            Err(_) => return refuse("Choose an email integration from the list.").await,
        },
    };
    match reports::upsert_schedule(&state.pool, scope.project().id, cadence, integration_id).await {
        Ok(_) => {}
        Err(DbError::Invalid) => {
            return refuse("The link can only be sent to an email integration of this project.")
                .await;
        }
        Err(error) => return Err(error.into()),
    }
    Ok(flash::redirect(
        &format!("{}/reports", base_url(&scope)),
        Flash::ScheduleSaved,
        state.config.cookie_secure,
    ))
}

pub async fn delete_schedule(
    State(state): State<AppState>,
    scope: ProjectScope,
    AppPath((_, schedule_id)): AppPath<(String, i64)>,
) -> Result<Response, AppError> {
    let target = format!("{}/reports", base_url(&scope));
    if reports::delete_schedule(&state.pool, scope.project().id, schedule_id).await? {
        return Ok(flash::redirect(
            &target,
            Flash::ScheduleDeleted,
            state.config.cookie_secure,
        ));
    }
    Ok(Redirect::to(&target).into_response())
}
