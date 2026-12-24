//! Monitoring: the recent Certificate Transparency sightings and DNS changes of the project, and the on/off switch
//! of monitoring per owned root. Everyone in the project can read the page; the switch needs the standard role.

use askama::Template;
use axum::{extract::State, http::StatusCode, response::Response};
use limes_core::role::Role;
use limes_db::{
    monitoring::{self, CT_KIND, DnsChangeRow, MonitorResult, SightingRow},
    record_audit_event,
};
use serde::Deserialize;

use super::support::{base_url, choice, shorten};
use crate::{
    AppState,
    error::AppError,
    extract::{AppForm, AppPath},
    filters::{self, problem_text},
    flash::{self, Flash},
    policy::{Principal, ProjectScope},
    views::{self, Page, Section},
};

const MONITORING_ENABLED_ACTION: &str = "monitoring_enabled";
const MONITORING_DISABLED_ACTION: &str = "monitoring_disabled";
const SWITCH_VALUES: [&str; 2] = ["on", "off"];
const RECENT_ROWS: i64 = 50;
const MAX_NAMES_SHOWN_CHARS: usize = 300;

#[derive(Deserialize)]
pub struct ToggleForm {
    /// `on` or `off`.
    enabled: String,
}

struct Root {
    asset_id: i64,
    value: String,
    enabled: bool,
    last_run_at: Option<String>,
    results: Vec<RootResult>,
}

struct RootResult {
    monitor: &'static str,
    text: String,
    is_failure: bool,
}

struct Sighting {
    root: String,
    names: String,
    other_names: i32,
    wildcard: bool,
    issuer: String,
    first_seen_at: String,
}

struct DnsChange {
    host: String,
    what: String,
    is_dangling: bool,
    created_at: String,
}

#[derive(Template)]
#[template(path = "monitoring.html")]
struct MonitoringPage {
    page: Page,
    base: String,
    roots: Vec<Root>,
    /// The newest certificate check of some root failed, so an empty list proves nothing.
    certificates_failed: bool,
    sightings: Vec<Sighting>,
    dns_changes: Vec<DnsChange>,
    can_manage: bool,
}

fn root_result(result: &MonitorResult) -> RootResult {
    let error = problem_text(result.error.as_deref().unwrap_or("no reason recorded"));
    let (text, is_failure) = match result.status.as_str() {
        "done" => ("worked".to_owned(), false),
        "failed" | "dead" => (format!("failed ({error})"), true),
        "running" => ("running".to_owned(), false),
        "cancelled" => ("cancelled".to_owned(), false),
        _ if result.error.is_some() => (format!("failed ({error}), will be tried again"), true),
        _ => ("waiting for a worker".to_owned(), false),
    };
    RootResult {
        monitor: if result.kind == CT_KIND {
            "Certificates"
        } else {
            "DNS"
        },
        text,
        is_failure,
    }
}

fn sighting_row(row: SightingRow) -> Sighting {
    Sighting {
        root: row.root,
        names: shorten(&row.names.join(", "), MAX_NAMES_SHOWN_CHARS),
        other_names: row.other_names,
        wildcard: row.wildcard,
        issuer: row.issuer.unwrap_or_default(),
        first_seen_at: row.first_seen_at,
    }
}

fn dns_change_row(row: DnsChangeRow) -> DnsChange {
    DnsChange {
        host: row.host.unwrap_or_default(),
        is_dangling: row.kind == "dns_dangling_cname",
        what: row.title,
        created_at: row.created_at,
    }
}

pub async fn show(
    State(state): State<AppState>,
    principal: Principal,
    scope: ProjectScope,
) -> Result<Response, AppError> {
    let project_id = scope.project().id;
    let results = monitoring::last_results(&state.pool, project_id).await?;
    let certificates_failed = results
        .iter()
        .any(|result| result.kind == CT_KIND && root_result(result).is_failure);
    let roots = monitoring::root_monitoring(&state.pool, project_id)
        .await?
        .into_iter()
        .map(|root| Root {
            results: results
                .iter()
                .filter(|result| result.asset_id == root.asset_id)
                .map(root_result)
                .collect(),
            asset_id: root.asset_id,
            value: root.value,
            enabled: root.enabled,
            last_run_at: root.last_run_at,
        })
        .collect();
    let sightings = monitoring::recent_sightings(&state.pool, project_id, RECENT_ROWS).await?;
    let dns_changes = monitoring::recent_dns_changes(&state.pool, project_id, RECENT_ROWS).await?;
    Ok(views::render(
        StatusCode::OK,
        &MonitoringPage {
            page: principal.page_in(&scope, Section::Monitoring),
            base: base_url(&scope),
            roots,
            certificates_failed,
            sightings: sightings.into_iter().map(sighting_row).collect(),
            dns_changes: dns_changes.into_iter().map(dns_change_row).collect(),
            can_manage: scope.role().allows(Role::Standard),
        },
    ))
}

/// Switches monitoring of one owned root on or off. Anything that is not an owned root of this project is a 404.
pub async fn toggle(
    State(state): State<AppState>,
    principal: Principal,
    scope: ProjectScope,
    AppPath((_, asset_id)): AppPath<(String, i64)>,
    AppForm(form): AppForm<ToggleForm>,
) -> Result<Response, AppError> {
    let project_id = scope.project().id;
    let switch = choice(Some(form.enabled.as_str()), &SWITCH_VALUES)?
        .ok_or(AppError::BadRequest(StatusCode::BAD_REQUEST))?;
    let enabled = switch == "on";
    let mut connection = state
        .pool
        .acquire()
        .await
        .map_err(limes_db::DbError::from)?;
    if !monitoring::set_monitoring(&mut connection, project_id, asset_id, enabled).await? {
        return Ok(views::not_found(principal.page()));
    }
    let action = if enabled {
        MONITORING_ENABLED_ACTION
    } else {
        MONITORING_DISABLED_ACTION
    };
    record_audit_event(
        &state.pool,
        Some(principal.user_id()),
        Some(project_id),
        action,
        &asset_id.to_string(),
    )
    .await?;
    Ok(flash::redirect(
        &format!("{}/monitoring", base_url(&scope)),
        Flash::MonitoringSaved,
        state.config.cookie_secure,
    ))
}
