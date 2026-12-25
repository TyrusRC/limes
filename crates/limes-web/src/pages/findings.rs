//! One finding: its page with the evidence, waiving (accepted risk, false positive) with a
//! justification and an expiry, and reopening.

use askama::Template;
use axum::{extract::State, http::StatusCode, response::Response};
use limes_core::finding::PAGE_CHANGED_DEFINITION;
use limes_core::role::Role;
use limes_db::page_watch::{self, AcceptOutcome};
use limes_db::{
    DbError,
    findings::{
        self, ActiveWaiver, ClaimOutcome, DefinitionText, FINDING_FIX_CLAIMED_ACTION,
        FINDING_WAIVED_ACTION, FindingEvent, FindingFilter, FindingRow, NewWaiver, WaiverScope,
    },
    intel,
    manual_findings::{self, ManualDetail},
    projects::{self, Member},
    record_audit_event, record_audit_event_with_detail,
    remediation::{self, MessageRow, NoteTarget},
};
use serde::Deserialize;
use serde_json::json;

use super::support::{
    Decision, EXPIRY_CHOICES_DAYS, PAGE_CHANGED_NOT_WAIVABLE, base_url, clean_body, cvss_text,
    epss_text, parse_decision, severity_label, shorten,
};
use crate::{
    AppState,
    error::AppError,
    extract::{AppForm, AppPath},
    filters,
    flash::{self, Flash},
    policy::{Principal, ProjectScope},
    views::{self, Page, Section},
};

/// The form allows 200 characters; the ellipsis is one of them.
const MAX_REQUEST_TITLE_CHARS: usize = 199;
const FINDING_REOPENED_ACTION: &str = "finding_reopened";
const MAX_EVIDENCE_VALUE_CHARS: usize = 5000;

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

#[derive(Deserialize)]
pub struct ClaimForm {
    note: String,
}

#[derive(Deserialize)]
pub struct ResolveForm {
    note: String,
}

#[derive(Deserialize)]
pub struct AcceptPageForm {
    /// The fingerprint of the page the person was shown.
    seen: u64,
}

struct CveView {
    cve: String,
    kev: bool,
    kev_added: Option<String>,
    epss: Option<String>,
    cvss: Option<String>,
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
    cves: Vec<CveView>,
    evidence: Vec<EvidenceRow>,
    waivers: Vec<WaiverView>,
    /// For the request form; empty for readers.
    members: Vec<Member>,
    request_title: String,
    can_waive: bool,
    can_reopen: bool,
    expiry_choices: &'static [u32],
    notes: Vec<MessageRow>,
    can_note: bool,
    has_attack_path: bool,
    timeline: Vec<FindingEvent>,
    claims: Vec<MessageRow>,
    can_claim_fix: bool,
    /// Set for a finding a person recorded.
    manual: Option<ManualDetail>,
    /// The CWE ids of a manual finding, which no CVE table shows.
    text_cwe: Option<String>,
    resolutions: Vec<MessageRow>,
    can_resolve: bool,
    /// The asset a "Re-check" link should pre-select on the scans page; `None` hides the link.
    recheck_asset_id: Option<i64>,
    /// The page a "page was replaced" finding would accept; `None` hides the button.
    accept_page: Option<u64>,
    /// Issues opened for this finding in GitHub, GitLab or Azure DevOps.
    issues: Vec<String>,
    /// Trackers that gave up opening an issue, with the error code.
    failed_issues: Vec<(String, Option<String>)>,
    errors: Vec<String>,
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
    let cves = intel::finding_cves(&state.pool, scope.project().id, finding_id)
        .await?
        .into_iter()
        .map(|row| CveView {
            cve: row.cve,
            kev: row.kev,
            kev_added: row.kev_added,
            epss: row.epss.map(epss_text),
            cvss: row.cvss.map(cvss_text),
        })
        .collect();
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
    let timeline = findings::finding_timeline(&state.pool, scope.project().id, finding_id).await?;
    let claims = findings::list_claims(&state.pool, scope.project().id, finding_id).await?;
    let is_manual = finding.source == "manual";
    let by_gated_template =
        limes_db::gated::produced(&state.pool, scope.project().id, finding_id).await?;
    // No scan proves these fixed, so no re-check or claim is offered.
    let needs_person = is_manual || by_gated_template;
    let recheck_asset_id = if needs_person {
        None
    } else {
        findings::recheck_target(&state.pool, scope.project().id, finding.asset_id).await?
    };
    let manual = if is_manual {
        manual_findings::detail(&state.pool, scope.project().id, &finding.definition_id).await?
    } else {
        None
    };
    let resolutions =
        manual_findings::resolutions(&state.pool, scope.project().id, finding_id).await?;
    let is_unresolved = matches!(finding.effective_status.as_str(), "open" | "regressed");
    let accept_page = if can_act && is_unresolved {
        page_watch::pending(&state.pool, scope.project().id, finding_id).await?
    } else {
        None
    };
    Ok(views::render(
        status,
        &FindingPage {
            page: principal.page_in(scope, Section::Findings),
            base: base_url(scope),
            severity: severity_label(finding.severity),
            cves,
            evidence: evidence_rows(&finding.evidence),
            members: if can_act {
                projects::members(&state.pool, scope.project().id).await?
            } else {
                Vec::new()
            },
            request_title: shorten(
                &format!(
                    "Fix: {} on {}",
                    finding.definition_title, finding.asset_value
                ),
                MAX_REQUEST_TITLE_CHARS,
            ),
            can_waive: can_act && is_unresolved,
            can_reopen: can_act
                && (waivers.iter().any(|waiver| waiver.scope == "finding")
                    || (is_manual && finding.status == "fixed")),
            waivers: waivers.into_iter().map(waiver_view).collect(),
            expiry_choices: &EXPIRY_CHOICES_DAYS,
            notes,
            can_note: can_act,
            has_attack_path,
            timeline,
            claims,
            can_claim_fix: can_act && is_unresolved && !needs_person,
            text_cwe: text
                .as_ref()
                .filter(|text| is_manual && !text.cwe.is_empty())
                .map(|text| text.cwe.join(", ")),
            manual,
            resolutions,
            // A waived finding can still be resolved: the stored status is what counts.
            can_resolve: can_act
                && needs_person
                && matches!(finding.status.as_str(), "open" | "regressed"),
            recheck_asset_id,
            accept_page,
            issues: limes_db::alerts::finding_issue_urls(
                &state.pool,
                scope.project().id,
                finding_id,
            )
            .await?,
            failed_issues: limes_db::alerts::failed_finding_issues(
                &state.pool,
                scope.project().id,
                finding_id,
            )
            .await?,
            text,
            finding,
            errors,
        },
    ))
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
    let Decision {
        kind,
        justification,
        expires_at,
    } = match parse_decision(&form.kind, &form.justification, &form.expires_days) {
        Ok(decision) => decision,
        Err(message) => return refuse(StatusCode::UNPROCESSABLE_ENTITY, message).await,
    };
    if !matches!(finding.effective_status.as_str(), "open" | "regressed") {
        return refuse(
            StatusCode::CONFLICT,
            "Only an open finding can be waived. Reopen it first if a decision already covers it.",
        )
        .await;
    }
    if finding.definition_id == PAGE_CHANGED_DEFINITION {
        return refuse(StatusCode::UNPROCESSABLE_ENTITY, PAGE_CHANGED_NOT_WAIVABLE).await;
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
            expires_at,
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
    record_audit_event_with_detail(
        &state.pool,
        Some(principal.user_id()),
        Some(project_id),
        FINDING_WAIVED_ACTION,
        &format!("{finding_id}:{}", kind.as_str()),
        &json!({"kind": kind.as_str(), "justification": justification, "expires_at_unix": expires_at}),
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
    // The manual finding first: it records the timeline event, so revoking its waiver must not record another.
    let resolved =
        manual_findings::reopen(&state.pool, project_id, finding_id, principal.user_id()).await?;
    let revoked = findings::revoke_finding_waivers(
        &state.pool,
        project_id,
        finding_id,
        principal.user_id(),
        !resolved,
    )
    .await?;
    let notice = if revoked > 0 || resolved {
        findings::recompute_project_scores(&state.pool, project_id).await?;
        record_audit_event_with_detail(
            &state.pool,
            Some(principal.user_id()),
            Some(project_id),
            FINDING_REOPENED_ACTION,
            &finding_id.to_string(),
            &json!({"revoked_waivers": revoked, "reopened_manual_finding": resolved}),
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

/// Records a claim that this finding is fixed. This never flips `findings.status` by itself: only a `check`-mode
/// re-scan that no longer sees the finding does that, through [`findings::mark_fixed_if_covered`] and its
/// siblings. The claim is just the record; the person still has to queue (or wait for) the re-check that proves it.
pub async fn claim_fix(
    State(state): State<AppState>,
    principal: Principal,
    scope: ProjectScope,
    AppPath((_, finding_id)): AppPath<(String, i64)>,
    AppForm(form): AppForm<ClaimForm>,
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
    if !matches!(finding.effective_status.as_str(), "open" | "regressed") {
        return refuse(
            StatusCode::CONFLICT,
            "Only an open finding can be claimed fixed. Reopen it first if a decision already covers it.",
        )
        .await;
    }
    if finding.source == "manual"
        || limes_db::gated::produced(&state.pool, scope.project().id, finding_id).await?
    {
        return refuse(
            StatusCode::CONFLICT,
            "No scan can prove this finding fixed. Resolve it with a note instead.",
        )
        .await;
    }
    let Ok(note) = clean_body(&form.note) else {
        return refuse(
            StatusCode::UNPROCESSABLE_ENTITY,
            "Describe the fix in 1 to 4000 characters.",
        )
        .await;
    };
    let project_id = scope.project().id;
    match findings::claim_fix(
        &state.pool,
        project_id,
        finding_id,
        principal.user_id(),
        note,
    )
    .await?
    {
        ClaimOutcome::Recorded => {}
        ClaimOutcome::NotFound => return Ok(views::not_found(principal.page())),
        ClaimOutcome::NotOpen => {
            return refuse(
                StatusCode::CONFLICT,
                "Only an open finding can be claimed fixed.",
            )
            .await;
        }
    }
    record_audit_event(
        &state.pool,
        Some(principal.user_id()),
        Some(project_id),
        FINDING_FIX_CLAIMED_ACTION,
        &finding_id.to_string(),
    )
    .await?;
    Ok(flash::redirect(
        &format!("{}/findings/{finding_id}", base_url(&scope)),
        Flash::FixClaimed,
        state.config.cookie_secure,
    ))
}

/// Closes a manual finding, or one of a gated template, with a note; the only way one is marked fixed.
pub async fn resolve(
    State(state): State<AppState>,
    principal: Principal,
    scope: ProjectScope,
    AppPath((_, finding_id)): AppPath<(String, i64)>,
    AppForm(form): AppForm<ResolveForm>,
) -> Result<Response, AppError> {
    if find_row(&state, &scope, finding_id).await?.is_none() {
        return Ok(views::not_found(principal.page()));
    }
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
    let Ok(note) = clean_body(&form.note) else {
        return refuse(
            StatusCode::UNPROCESSABLE_ENTITY,
            "Write a note of 1 to 4000 characters.",
        )
        .await;
    };
    let resolved = manual_findings::resolve(
        &state.pool,
        scope.project().id,
        finding_id,
        principal.user_id(),
        note,
    )
    .await?;
    if !resolved {
        return refuse(
            StatusCode::CONFLICT,
            "Only an open manual finding can be resolved.",
        )
        .await;
    }
    Ok(flash::redirect(
        &format!("{}/findings/{finding_id}", base_url(&scope)),
        Flash::ManualFindingResolved,
        state.config.cookie_secure,
    ))
}

/// Makes the changed page the accepted one, which closes the "page was replaced" finding.
pub async fn accept_page(
    State(state): State<AppState>,
    principal: Principal,
    scope: ProjectScope,
    AppPath((_, finding_id)): AppPath<(String, i64)>,
    AppForm(form): AppForm<AcceptPageForm>,
) -> Result<Response, AppError> {
    if find_row(&state, &scope, finding_id).await?.is_none() {
        return Ok(views::not_found(principal.page()));
    }
    let project_id = scope.project().id;
    let refusal = match page_watch::accept(
        &state.pool,
        project_id,
        finding_id,
        principal.user_id(),
        form.seen,
    )
    .await?
    {
        AcceptOutcome::Accepted => None,
        AcceptOutcome::NothingToAccept => Some("This finding has no new page to accept."),
        AcceptOutcome::Changed => Some(
            "The page changed again since you looked. Check the new version before accepting it.",
        ),
        AcceptOutcome::NotOpen => Some("This finding is already closed."),
    };
    if let Some(message) = refusal {
        return render_detail(
            &state,
            &principal,
            &scope,
            finding_id,
            StatusCode::CONFLICT,
            vec![message.to_owned()],
        )
        .await;
    }
    findings::recompute_project_scores(&state.pool, project_id).await?;
    Ok(flash::redirect(
        &format!("{}/findings/{finding_id}", base_url(&scope)),
        Flash::PageAccepted,
        state.config.cookie_secure,
    ))
}
