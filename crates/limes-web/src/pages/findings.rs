//! Findings: the filtered list, the finding page with its evidence, waiving (accepted risk, false positive) with a
//! justification and an expiry, and reopening.

use std::time::{SystemTime, UNIX_EPOCH};

use askama::Template;
use axum::{extract::State, http::StatusCode, response::Response};
use limes_core::{
    finding::{Category, Severity, WaiverKind},
    role::Role,
};
use limes_db::{
    DbError,
    findings::{
        self, ActiveWaiver, DefinitionText, FindingFilter, FindingRow, NewWaiver, WaiverScope,
    },
    projects::{self, Member},
    record_audit_event,
    remediation::{self, MessageRow, NoteTarget},
};
use serde::Deserialize;

use super::support::{
    PAGE_SIZE, base_url, choice, clean_body, query_string, severity_label, shorten,
};
use crate::{
    AppState,
    error::AppError,
    extract::{AppForm, AppPath, AppQuery},
    flash::{self, Flash},
    policy::{Principal, ProjectScope},
    views::{self, Page, Section},
};

const FINDING_WAIVED_ACTION: &str = "finding_waived";
const FINDING_REOPENED_ACTION: &str = "finding_reopened";
const STATUSES: [&str; 6] = [
    "unresolved",
    "open",
    "regressed",
    "waived",
    "false_positive",
    "fixed",
];
const EXPIRY_CHOICES_DAYS: [u32; 4] = [30, 90, 180, 365];
const MAX_JUSTIFICATION_CHARS: usize = 2000;
const MAX_DEFINITION_ID_CHARS: usize = 200;
const MAX_EVIDENCE_VALUE_CHARS: usize = 5000;
const SECONDS_PER_DAY: i64 = 24 * 60 * 60;

#[derive(Deserialize, Default)]
pub struct FindingQuery {
    severity: Option<String>,
    status: Option<String>,
    category: Option<String>,
    definition: Option<String>,
    after_severity: Option<i16>,
    after_id: Option<i64>,
}

#[derive(Deserialize)]
pub struct WaiverForm {
    kind: String,
    justification: String,
    expires_days: String,
}

#[derive(Deserialize)]
pub struct NoteForm {
    body: String,
}

#[derive(Default)]
struct Filters {
    severity: String,
    status: String,
    category: String,
    definition: String,
}

struct FindingListRow {
    id: i64,
    severity: &'static str,
    title: String,
    category: String,
    asset: String,
    location: String,
    status: String,
    last_seen: String,
}

#[derive(Template)]
#[template(path = "findings.html")]
struct FindingsPage {
    page: Page,
    base: String,
    rows: Vec<FindingListRow>,
    filters: Filters,
    severities: Vec<&'static str>,
    statuses: &'static [&'static str],
    categories: Vec<&'static str>,
    next_query: Option<String>,
    can_request: bool,
    members: Vec<Member>,
    errors: Vec<String>,
}

struct EvidenceRow {
    key: String,
    value: String,
}

struct WaiverView {
    id: i64,
    kind: String,
    scope: String,
    justification: String,
    expires_at: String,
}

#[derive(Template)]
#[template(path = "finding_detail.html")]
struct FindingPage {
    page: Page,
    base: String,
    finding: FindingRow,
    severity: &'static str,
    text: Option<DefinitionText>,
    evidence: Vec<EvidenceRow>,
    waivers: Vec<WaiverView>,
    can_waive: bool,
    can_reopen: bool,
    expiry_choices: &'static [u32],
    notes: Vec<MessageRow>,
    can_note: bool,
    has_attack_path: bool,
    errors: Vec<String>,
}

fn all_severities() -> Vec<&'static str> {
    Severity::ALL.iter().rev().map(|s| s.as_str()).collect()
}

fn all_categories() -> Vec<&'static str> {
    Category::ALL.iter().map(|c| c.as_str()).collect()
}

pub async fn list(
    State(state): State<AppState>,
    principal: Principal,
    scope: ProjectScope,
    AppQuery(query): AppQuery<FindingQuery>,
) -> Result<Response, AppError> {
    let severity_names = all_severities();
    let category_names = all_categories();
    let severity = choice(query.severity.as_deref(), &severity_names)?;
    let category = choice(query.category.as_deref(), &category_names)?;
    // The list opens on what still needs work; "all" shows the rest too.
    let requested = query.status.as_deref().unwrap_or("unresolved");
    let status = choice(Some(requested).filter(|text| *text != "all"), &STATUSES)?;
    let definition = query
        .definition
        .as_deref()
        .filter(|text| !text.is_empty() && text.chars().count() <= MAX_DEFINITION_ID_CHARS);
    let filter = FindingFilter {
        severity: severity.and_then(|text| text.parse().ok()),
        category: category.and_then(|text| text.parse().ok()),
        definition_id: definition.map(str::to_owned),
        unresolved_only: status == Some("unresolved"),
        status: status
            .filter(|text| *text != "unresolved")
            .and_then(|text| text.parse().ok()),
        ..FindingFilter::default()
    };
    let after = match (query.after_severity, query.after_id) {
        (Some(severity), Some(id)) => Some(findings::FindingCursor { severity, id }),
        _ => None,
    };
    let mut found = findings::list_findings(
        &state.pool,
        scope.project().id,
        &filter,
        after,
        PAGE_SIZE + 1,
    )
    .await?;
    let has_more = found.len() > PAGE_SIZE as usize;
    found.truncate(PAGE_SIZE as usize);
    let next_query = match (has_more, found.last()) {
        (true, Some(last)) => Some(query_string(&[
            ("severity", severity.unwrap_or_default()),
            ("status", requested),
            ("category", category.unwrap_or_default()),
            ("definition", definition.unwrap_or_default()),
            ("after_severity", &last.severity.to_string()),
            ("after_id", &last.id.to_string()),
        ])),
        _ => None,
    };
    let rows = found
        .into_iter()
        .map(|row| FindingListRow {
            id: row.id,
            severity: severity_label(row.severity),
            title: row.definition_title,
            category: row.category,
            asset: row.asset_value,
            location: shorten(&row.location, 120),
            status: row.effective_status,
            last_seen: row.last_seen.chars().take(10).collect(),
        })
        .collect();
    let can_request = scope.role().allows(Role::Standard);
    let members = if can_request {
        projects::members(&state.pool, scope.project().id).await?
    } else {
        Vec::new()
    };
    Ok(views::render(
        StatusCode::OK,
        &FindingsPage {
            page: principal.page_in(&scope, Section::Findings),
            base: base_url(&scope),
            rows,
            filters: Filters {
                severity: severity.unwrap_or_default().to_owned(),
                status: requested.to_owned(),
                category: category.unwrap_or_default().to_owned(),
                definition: definition.unwrap_or_default().to_owned(),
            },
            severities: severity_names,
            statuses: &STATUSES,
            categories: category_names,
            next_query,
            can_request,
            members,
            errors: Vec::new(),
        },
    ))
}

/// The evidence object as rows of text. Every value is cut, and the template escapes it.
fn evidence_rows(evidence: &serde_json::Value) -> Vec<EvidenceRow> {
    let text = |value: &serde_json::Value| match value {
        serde_json::Value::String(text) => shorten(text, MAX_EVIDENCE_VALUE_CHARS),
        other => shorten(&other.to_string(), MAX_EVIDENCE_VALUE_CHARS),
    };
    match evidence {
        serde_json::Value::Object(map) => map
            .iter()
            .map(|(key, value)| EvidenceRow {
                key: key.clone(),
                value: text(value),
            })
            .collect(),
        serde_json::Value::Null => Vec::new(),
        other => vec![EvidenceRow {
            key: "evidence".to_owned(),
            value: text(other),
        }],
    }
}

fn waiver_view(waiver: ActiveWaiver) -> WaiverView {
    WaiverView {
        id: waiver.id,
        kind: waiver.kind,
        scope: waiver.scope,
        justification: waiver.justification,
        expires_at: waiver.expires_at.unwrap_or_default(),
    }
}

pub async fn show(
    State(state): State<AppState>,
    principal: Principal,
    scope: ProjectScope,
    AppPath((_, finding_id)): AppPath<(String, i64)>,
) -> Result<Response, AppError> {
    render_detail(
        &state,
        &principal,
        &scope,
        finding_id,
        StatusCode::OK,
        Vec::new(),
    )
    .await
}

async fn find_row(
    state: &AppState,
    scope: &ProjectScope,
    finding_id: i64,
) -> Result<Option<FindingRow>, AppError> {
    let filter = FindingFilter {
        finding_id: Some(finding_id),
        ..FindingFilter::default()
    };
    let rows = findings::list_findings(&state.pool, scope.project().id, &filter, None, 1).await?;
    Ok(rows.into_iter().next())
}

async fn render_detail(
    state: &AppState,
    principal: &Principal,
    scope: &ProjectScope,
    finding_id: i64,
    status: StatusCode,
    errors: Vec<String>,
) -> Result<Response, AppError> {
    let Some(finding) = find_row(state, scope, finding_id).await? else {
        return Ok(views::not_found(principal.page()));
    };
    let text = findings::definition_text(&state.pool, &finding.definition_id).await?;
    let waivers =
        findings::active_waivers_for_finding(&state.pool, scope.project().id, finding_id).await?;
    let can_act = scope.role().allows(Role::Standard);
    let notes = remediation::list_notes(
        &state.pool,
        scope.project().id,
        NoteTarget::Finding(finding_id),
    )
    .await?;
    let has_attack_path = limes_graph::attack_path_view(
        &state.pool,
        scope.project().id,
        finding_id,
        finding.asset_id,
    )
    .await?
    .is_some();
    let is_unresolved = matches!(finding.effective_status.as_str(), "open" | "regressed");
    Ok(views::render(
        status,
        &FindingPage {
            page: principal.page_in(scope, Section::Findings),
            base: base_url(scope),
            severity: severity_label(finding.severity),
            evidence: evidence_rows(&finding.evidence),
            can_waive: can_act && is_unresolved,
            can_reopen: can_act && waivers.iter().any(|waiver| waiver.scope == "finding"),
            waivers: waivers.into_iter().map(waiver_view).collect(),
            expiry_choices: &EXPIRY_CHOICES_DAYS,
            notes,
            can_note: can_act,
            has_attack_path,
            text,
            finding,
            errors,
        },
    ))
}

fn unix_now() -> i64 {
    i64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |elapsed| elapsed.as_secs()),
    )
    .unwrap_or(i64::MAX)
}

pub async fn waive(
    State(state): State<AppState>,
    principal: Principal,
    scope: ProjectScope,
    AppPath((_, finding_id)): AppPath<(String, i64)>,
    AppForm(form): AppForm<WaiverForm>,
) -> Result<Response, AppError> {
    let Some(finding) = find_row(&state, &scope, finding_id).await? else {
        return Ok(views::not_found(principal.page()));
    };
    let refuse = |status: StatusCode, message: &str| {
        render_detail(
            &state,
            &principal,
            &scope,
            finding_id,
            status,
            vec![message.to_owned()],
        )
    };
    let kind: WaiverKind = match form.kind.parse() {
        Ok(kind) => kind,
        Err(_) => {
            return refuse(
                StatusCode::UNPROCESSABLE_ENTITY,
                "Choose accepted risk or false positive.",
            )
            .await;
        }
    };
    let justification = form.justification.trim();
    let length = justification.chars().count();
    if length == 0 || length > MAX_JUSTIFICATION_CHARS {
        return refuse(
            StatusCode::UNPROCESSABLE_ENTITY,
            "Explain the decision in 1 to 2000 characters.",
        )
        .await;
    }
    let Some(days) = form
        .expires_days
        .parse::<u32>()
        .ok()
        .filter(|days| EXPIRY_CHOICES_DAYS.contains(days))
    else {
        return refuse(
            StatusCode::UNPROCESSABLE_ENTITY,
            "Choose when the decision expires.",
        )
        .await;
    };
    if !matches!(finding.effective_status.as_str(), "open" | "regressed") {
        return refuse(
            StatusCode::CONFLICT,
            "Only an open finding can be waived. Reopen it first if a decision already covers it.",
        )
        .await;
    }
    let project_id = scope.project().id;
    let created = findings::create_waiver(
        &state.pool,
        project_id,
        &NewWaiver {
            kind,
            scope: WaiverScope::Finding(finding_id),
            justification,
            actor_id: principal.user_id(),
            expires_at: unix_now() + i64::from(days) * SECONDS_PER_DAY,
        },
    )
    .await;
    match created {
        Ok(_) => {}
        Err(DbError::Invalid) => {
            return refuse(
                StatusCode::UNPROCESSABLE_ENTITY,
                "The decision could not be saved.",
            )
            .await;
        }
        Err(error) => return Err(error.into()),
    }
    record_audit_event(
        &state.pool,
        Some(principal.user_id()),
        Some(project_id),
        FINDING_WAIVED_ACTION,
        &format!("{finding_id}:{}", kind.as_str()),
    )
    .await?;
    findings::recompute_project_scores(&state.pool, project_id).await?;
    Ok(flash::redirect(
        &format!("{}/findings/{finding_id}", base_url(&scope)),
        Flash::FindingWaived,
        state.config.cookie_secure,
    ))
}

pub async fn reopen(
    State(state): State<AppState>,
    principal: Principal,
    scope: ProjectScope,
    AppPath((_, finding_id)): AppPath<(String, i64)>,
) -> Result<Response, AppError> {
    if find_row(&state, &scope, finding_id).await?.is_none() {
        return Ok(views::not_found(principal.page()));
    }
    let project_id = scope.project().id;
    let revoked =
        findings::reopen_finding(&state.pool, project_id, finding_id, principal.user_id()).await?;
    let notice = if revoked > 0 {
        findings::recompute_project_scores(&state.pool, project_id).await?;
        record_audit_event(
            &state.pool,
            Some(principal.user_id()),
            Some(project_id),
            FINDING_REOPENED_ACTION,
            &finding_id.to_string(),
        )
        .await?;
        Flash::FindingReopened
    } else {
        Flash::NothingToReopen
    };
    Ok(flash::redirect(
        &format!("{}/findings/{finding_id}", base_url(&scope)),
        notice,
        state.config.cookie_secure,
    ))
}

pub async fn add_note(
    State(state): State<AppState>,
    principal: Principal,
    scope: ProjectScope,
    AppPath((_, finding_id)): AppPath<(String, i64)>,
    AppForm(form): AppForm<NoteForm>,
) -> Result<Response, AppError> {
    if find_row(&state, &scope, finding_id).await?.is_none() {
        return Ok(views::not_found(principal.page()));
    }
    let Ok(body) = clean_body(&form.body) else {
        return render_detail(
            &state,
            &principal,
            &scope,
            finding_id,
            StatusCode::UNPROCESSABLE_ENTITY,
            vec!["Write a note of 1 to 4000 characters.".to_owned()],
        )
        .await;
    };
    remediation::add_note(
        &state.pool,
        scope.project().id,
        principal.user_id(),
        NoteTarget::Finding(finding_id),
        body,
    )
    .await?;
    Ok(flash::redirect(
        &format!("{}/findings/{finding_id}", base_url(&scope)),
        Flash::NoteSaved,
        state.config.cookie_secure,
    ))
}
