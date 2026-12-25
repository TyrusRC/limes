//! Internal zones: private networks scanned by a remote worker inside them. A project admin approves networks for a
//! limited time; only a global administrator creates zones and decides which machines are their workers. The gate that
//! enforces both is `limes_pipeline::remote`; this page only keeps the records.

use askama::Template;
use axum::{
    extract::State,
    http::StatusCode,
    response::{IntoResponse, Redirect, Response},
};
use limes_db::{
    DbError, projects, record_audit_event_with_detail, scans,
    zones::{self, DEFAULT_APPROVAL_DAYS, ENROLMENT_MINUTES, MAX_APPROVAL_DAYS, MAX_NAME_LEN},
};
use serde::Deserialize;
use serde_json::json;

use super::support::base_url;
use crate::{
    AppState,
    error::AppError,
    extract::{AppForm, AppPath},
    flash::{self, Flash},
    policy::{Principal, ProjectScope},
    views::{self, Page, Section},
};

struct ZoneView {
    zone: zones::Zone,
    networks: Vec<zones::ZoneNetwork>,
    workers: Vec<zones::ZoneWorker>,
    enrolments: Vec<zones::OpenEnrolment>,
}

#[derive(Template)]
#[template(path = "zones.html")]
struct ZonesPage {
    page: Page,
    base: String,
    slug: String,
    zones: Vec<ZoneView>,
    max_name: usize,
    max_days: i32,
    default_days: i32,
    is_off: bool,
    errors: Vec<String>,
}

#[derive(Template)]
#[template(path = "zone_enrolment.html")]
struct EnrolmentPage {
    page: Page,
    zone: String,
    label: String,
    token: String,
    minutes: i32,
    back: String,
}

pub async fn page(
    State(state): State<AppState>,
    principal: Principal,
    scope: ProjectScope,
) -> Result<Response, AppError> {
    render(&state, &principal, &scope, StatusCode::OK, Vec::new()).await
}

async fn render(
    state: &AppState,
    principal: &Principal,
    scope: &ProjectScope,
    status: StatusCode,
    errors: Vec<String>,
) -> Result<Response, AppError> {
    let project_id = scope.project().id;
    let networks = zones::list_networks(&state.pool, project_id).await?;
    let workers = zones::list_workers(&state.pool, project_id).await?;
    let enrolments = zones::list_open_enrolments(&state.pool, project_id).await?;
    let zones = zones::list_zones(&state.pool, project_id)
        .await?
        .into_iter()
        .map(|zone| ZoneView {
            networks: networks
                .iter()
                .filter(|network| network.zone_id == zone.id)
                .cloned()
                .collect(),
            workers: workers
                .iter()
                .filter(|worker| worker.zone_id == zone.id)
                .cloned()
                .collect(),
            enrolments: enrolments
                .iter()
                .filter(|enrolment| enrolment.zone_id == zone.id)
                .cloned()
                .collect(),
            zone,
        })
        .collect();
    Ok(views::render(
        status,
        &ZonesPage {
            page: principal.page_in(scope, Section::Zones),
            base: base_url(scope),
            slug: scope.project().slug.clone(),
            zones,
            max_name: MAX_NAME_LEN,
            max_days: MAX_APPROVAL_DAYS,
            default_days: DEFAULT_APPROVAL_DAYS,
            is_off: !state.config.remote_workers,
            errors,
        },
    ))
}

#[derive(Deserialize)]
pub struct NetworkForm {
    network: String,
    days: String,
}

pub async fn approve_network(
    State(state): State<AppState>,
    principal: Principal,
    scope: ProjectScope,
    AppPath((_, zone_id)): AppPath<(String, i64)>,
    AppForm(form): AppForm<NetworkForm>,
) -> Result<Response, AppError> {
    if let Some(refusal) = switched_off(&state, &principal) {
        return Ok(refusal);
    }
    let project_id = scope.project().id;
    let days = form.days.trim().parse().unwrap_or(0);
    let mut tx = state.pool.begin().await.map_err(DbError::from)?;
    let approved = zones::approve_network(
        &mut tx,
        project_id,
        zone_id,
        &form.network,
        days,
        principal.user_id(),
    )
    .await;
    let refusal = match approved {
        Ok(network) => {
            record_audit_event_with_detail(
                &mut *tx,
                Some(principal.user_id()),
                Some(project_id),
                "zone_network_approved",
                &network,
                &json!({"zone_id": zone_id, "days": days}),
            )
            .await?;
            tx.commit().await.map_err(DbError::from)?;
            let to = format!("{}/zones", base_url(&scope));
            return Ok(notice(&state, &to, Flash::ZoneNetworkApproved));
        }
        Err(DbError::Conflict) => {
            "That network overlaps one that is approved already, or belongs to another zone."
                .to_owned()
        }
        Err(DbError::Invalid) => format!(
            "Enter a private network of at most a /22 (IPv4) or /118 (IPv6), such as 10.1.0.0/24, and 1 to \
             {MAX_APPROVAL_DAYS} days."
        ),
        Err(error) => return Err(error.into()),
    };
    drop(tx);
    render(
        &state,
        &principal,
        &scope,
        StatusCode::UNPROCESSABLE_ENTITY,
        vec![refusal],
    )
    .await
}

pub async fn revoke_network(
    State(state): State<AppState>,
    principal: Principal,
    scope: ProjectScope,
    AppPath((_, zone_id, network_id)): AppPath<(String, i64, i64)>,
) -> Result<Response, AppError> {
    let project_id = scope.project().id;
    let to = format!("{}/zones", base_url(&scope));
    let mut tx = state.pool.begin().await.map_err(DbError::from)?;
    let Some(network) = zones::revoke_network(&mut tx, project_id, zone_id, network_id).await?
    else {
        return Ok(Redirect::to(&to).into_response());
    };
    record_audit_event_with_detail(
        &mut *tx,
        Some(principal.user_id()),
        Some(project_id),
        "zone_network_revoked",
        &network,
        &json!({"zone_id": zone_id}),
    )
    .await?;
    tx.commit().await.map_err(DbError::from)?;
    Ok(notice(&state, &to, Flash::ZoneNetworkRevoked))
}

// ---- global administrators -----------------------------------------------------------------------------------

fn notice(state: &AppState, to: &str, flash: Flash) -> Response {
    flash::redirect(to, flash, state.config.cookie_secure)
}

/// The zones page of the project, by the slug the database has for it.
async fn zones_page(state: &AppState, project_id: i64) -> Result<String, AppError> {
    let slug = projects::slug(&state.pool, project_id).await?;
    Ok(format!("/projects/{slug}/zones"))
}

/// The refusal while remote workers are off: nothing may be prepared that would start to work unnoticed once they are
/// on. What takes permission away stays possible.
fn switched_off(state: &AppState, principal: &Principal) -> Option<Response> {
    (!state.config.remote_workers).then(|| {
        views::message_page(
            StatusCode::CONFLICT,
            principal.page(),
            "Remote workers are switched off",
            "Internal zones can be set up and scanned only while remote workers are on for this server \
             (LIMES_REMOTE_WORKERS).",
        )
    })
}

fn refused(principal: &Principal, text: &str) -> Response {
    views::message_page(
        StatusCode::UNPROCESSABLE_ENTITY,
        principal.page(),
        "Not saved",
        text,
    )
}

#[derive(Deserialize)]
pub struct ZoneForm {
    project: String,
    name: String,
}

pub async fn create(
    State(state): State<AppState>,
    principal: Principal,
    AppForm(form): AppForm<ZoneForm>,
) -> Result<Response, AppError> {
    if let Some(refusal) = switched_off(&state, &principal) {
        return Ok(refusal);
    }
    let Some(project) = projects::find_by_slug(&state.pool, &form.project).await? else {
        return Ok(views::not_found(principal.page()));
    };
    let mut tx = state.pool.begin().await.map_err(DbError::from)?;
    let zone = match zones::create_zone(&mut tx, project.id, &form.name, principal.user_id()).await
    {
        Ok(zone) => zone,
        Err(DbError::Conflict) => {
            return Ok(refused(&principal, "The project has a zone of this name."));
        }
        Err(DbError::Invalid) => {
            return Ok(refused(
                &principal,
                &format!("Give the zone a name of 1 to {MAX_NAME_LEN} characters."),
            ));
        }
        Err(error) => return Err(error.into()),
    };
    record_audit_event_with_detail(
        &mut *tx,
        Some(principal.user_id()),
        Some(project.id),
        "zone_created",
        &zone.name,
        &json!({"zone_id": zone.id}),
    )
    .await?;
    tx.commit().await.map_err(DbError::from)?;
    let to = zones_page(&state, project.id).await?;
    Ok(notice(&state, &to, Flash::ZoneSaved))
}

#[derive(Deserialize)]
pub struct StateForm {
    enabled: bool,
}

pub async fn set_state(
    State(state): State<AppState>,
    principal: Principal,
    AppPath(zone_id): AppPath<i64>,
    AppForm(form): AppForm<StateForm>,
) -> Result<Response, AppError> {
    if form.enabled
        && let Some(refusal) = switched_off(&state, &principal)
    {
        return Ok(refusal);
    }
    let mut tx = state.pool.begin().await.map_err(DbError::from)?;
    let Some(zone) = zones::set_zone_enabled(&mut tx, zone_id, form.enabled).await? else {
        return Ok(views::not_found(principal.page()));
    };
    let action = if zone.is_enabled {
        "zone_enabled"
    } else {
        "zone_disabled"
    };
    record_audit_event_with_detail(
        &mut *tx,
        Some(principal.user_id()),
        Some(zone.project_id),
        action,
        &zone.name,
        &json!({"zone_id": zone.id}),
    )
    .await?;
    tx.commit().await.map_err(DbError::from)?;
    if !zone.is_enabled {
        // Nothing of the zone is accepted from here on; this only ends its runs instead of leaving them waiting.
        for run_id in zones::unfinished_runs(&state.pool, zone.id).await? {
            if let Err(error) = scans::request_stop(&state.pool, zone.project_id, run_id).await {
                tracing::warn!(run_id, %error, "a run of a disabled zone could not be stopped");
            }
        }
    }
    let to = zones_page(&state, zone.project_id).await?;
    Ok(notice(&state, &to, Flash::ZoneSaved))
}

#[derive(Deserialize)]
pub struct EnrolmentForm {
    label: String,
}

/// Creates a one-time token and shows it on this answer only.
pub async fn create_enrolment(
    State(state): State<AppState>,
    principal: Principal,
    AppPath(zone_id): AppPath<i64>,
    AppForm(form): AppForm<EnrolmentForm>,
) -> Result<Response, AppError> {
    if let Some(refusal) = switched_off(&state, &principal) {
        return Ok(refusal);
    }
    let token = limes_crypto::new_enrolment_token().map_err(|_| AppError::Internal)?;
    let label = form.label.trim();
    let mut tx = state.pool.begin().await.map_err(DbError::from)?;
    let zone = match zones::create_enrolment(&mut tx, zone_id, label, &token, principal.user_id())
        .await
    {
        Ok(zone) => zone,
        Err(DbError::Invalid) => {
            return Ok(refused(
                &principal,
                &format!(
                    "Give the worker a name of 1 to {MAX_NAME_LEN} characters. The zone must be on."
                ),
            ));
        }
        Err(error) => return Err(error.into()),
    };
    record_audit_event_with_detail(
        &mut *tx,
        Some(principal.user_id()),
        Some(zone.project_id),
        "remote_worker_token_created",
        label,
        &json!({"zone_id": zone.id}),
    )
    .await?;
    tx.commit().await.map_err(DbError::from)?;
    Ok(views::render(
        StatusCode::OK,
        &EnrolmentPage {
            page: principal.page(),
            zone: zone.name,
            label: label.to_owned(),
            token: token.token,
            minutes: ENROLMENT_MINUTES,
            back: zones_page(&state, zone.project_id).await?,
        },
    ))
}

pub async fn revoke_enrolment(
    State(state): State<AppState>,
    principal: Principal,
    AppPath(enrolment_id): AppPath<i64>,
) -> Result<Response, AppError> {
    let mut tx = state.pool.begin().await.map_err(DbError::from)?;
    let decided = zones::revoke_enrolment(&mut tx, enrolment_id).await?;
    finish_decision(
        &state,
        &principal,
        tx,
        decided,
        "remote_worker_token_revoked",
        Flash::EnrolmentRevoked,
    )
    .await
}

pub async fn approve_worker(
    State(state): State<AppState>,
    principal: Principal,
    AppPath(worker_id): AppPath<i64>,
) -> Result<Response, AppError> {
    if let Some(refusal) = switched_off(&state, &principal) {
        return Ok(refusal);
    }
    let mut tx = state.pool.begin().await.map_err(DbError::from)?;
    let decided = zones::approve_worker(&mut tx, worker_id, principal.user_id()).await?;
    finish_decision(
        &state,
        &principal,
        tx,
        decided,
        "remote_worker_approved",
        Flash::RemoteWorkerApproved,
    )
    .await
}

pub async fn revoke_worker(
    State(state): State<AppState>,
    principal: Principal,
    AppPath(worker_id): AppPath<i64>,
) -> Result<Response, AppError> {
    let mut tx = state.pool.begin().await.map_err(DbError::from)?;
    let decided = zones::revoke_worker(&mut tx, worker_id).await?;
    finish_decision(
        &state,
        &principal,
        tx,
        decided,
        "remote_worker_revoked",
        Flash::RemoteWorkerRevoked,
    )
    .await
}

async fn finish_decision(
    state: &AppState,
    principal: &Principal,
    mut tx: sqlx::Transaction<'_, sqlx::Postgres>,
    decided: Option<(i64, String)>,
    action: &str,
    flash: Flash,
) -> Result<Response, AppError> {
    let Some((project_id, name)) = decided else {
        return Ok(views::not_found(principal.page()));
    };
    record_audit_event_with_detail(
        &mut *tx,
        Some(principal.user_id()),
        Some(project_id),
        action,
        &name,
        &json!({}),
    )
    .await?;
    tx.commit().await.map_err(DbError::from)?;
    let to = zones_page(state, project_id).await?;
    Ok(notice(state, &to, flash))
}
