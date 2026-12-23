//! Issues: the open findings grouped by definition, worst first.

use std::time::{SystemTime, UNIX_EPOCH};

use askama::Template;
use axum::{extract::State, http::StatusCode, response::Response};
use limes_core::{finding::WaiverKind, role::Role};
use limes_db::{
    DbError,
    findings::{self, IssueGroup, NewWaiver, WaiverScope},
    overview, record_audit_event,
};
use serde::Deserialize;

use super::support::{base_url, query_string, severity_label};
use crate::{
    AppState,
    error::AppError,
    extract::AppForm,
    flash::{self, Flash},
    policy::{Principal, ProjectScope},
    views::{self, Page, Section},
};

const ISSUE_WAIVED_ACTION: &str = "issue_waived";
const EXPIRY_CHOICES_DAYS: [u32; 4] = [30, 90, 180, 365];
const MAX_JUSTIFICATION_CHARS: usize = 2000;
const MAX_DEFINITION_ID_CHARS: usize = 200;
const SECONDS_PER_DAY: i64 = 24 * 60 * 60;

#[derive(Deserialize)]
pub struct IssueWaiverForm {
    definition_id: String,
    kind: String,
    justification: String,
    expires_days: String,
}

struct IssueRow {
    group: IssueGroup,
    severity: &'static str,
    href: String,
    /// What fixing this issue everywhere gives back; `None` when the project is not assessed.
    gain: Option<overview::IssueGain>,
}

/// One of the issues worth fixing first.
struct FixFirst {
    title: String,
    href: String,
    gain: overview::IssueGain,
    asset_count: i64,
}

const FIX_FIRST_COUNT: usize = 3;

#[derive(Template)]
#[template(path = "issues.html")]
struct IssuesPage {
    page: Page,
    base: String,
    rows: Vec<IssueRow>,
    fix_first: Vec<FixFirst>,
    can_waive: bool,
    expiry_choices: &'static [u32],
    errors: Vec<String>,
}

pub async fn list(
    State(state): State<AppState>,
    principal: Principal,
    scope: ProjectScope,
) -> Result<Response, AppError> {
    render_list(&state, &principal, &scope, StatusCode::OK, Vec::new()).await
}

async fn render_list(
    state: &AppState,
    principal: &Principal,
    scope: &ProjectScope,
    status: StatusCode,
    errors: Vec<String>,
) -> Result<Response, AppError> {
    let groups = findings::list_issue_groups(&state.pool, scope.project().id).await?;
    let gains = overview::issue_gains(&state.pool, scope.project().id).await?;
    let base = base_url(scope);
    let rows: Vec<IssueRow> = groups
        .into_iter()
        .map(|group| IssueRow {
            severity: severity_label(group.worst_severity),
            href: format!(
                "{base}/findings?{}",
                query_string(&[
                    ("definition", &group.definition_id),
                    ("status", "unresolved")
                ])
            ),
            gain: gains.get(&group.definition_id).copied(),
            group,
        })
        .collect();
    let mut fix_first: Vec<FixFirst> = rows
        .iter()
        .filter_map(|row| {
            let gain = row.gain.filter(|gain| gain.assets > 0)?;
            Some(FixFirst {
                title: row.group.title.clone(),
                href: row.href.clone(),
                gain,
                asset_count: row.group.asset_count,
            })
        })
        .collect();
    // Stable, so equal gains keep the worst-first order of the table.
    fix_first.sort_by_key(|item| std::cmp::Reverse((item.gain.project, item.gain.assets)));
    fix_first.truncate(FIX_FIRST_COUNT);
    Ok(views::render(
        status,
        &IssuesPage {
            page: principal.page_in(scope, Section::Issues),
            base,
            rows,
            fix_first,
            can_waive: scope.role().allows(Role::Standard),
            expiry_choices: &EXPIRY_CHOICES_DAYS,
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

/// Waives one issue (a definition) on every asset of the project. The decision always expires, is audited and
/// rescores the project.
pub async fn waive(
    State(state): State<AppState>,
    principal: Principal,
    scope: ProjectScope,
    AppForm(form): AppForm<IssueWaiverForm>,
) -> Result<Response, AppError> {
    let refuse = |status: StatusCode, message: &str| {
        render_list(&state, &principal, &scope, status, vec![message.to_owned()])
    };
    let Ok(kind) = form.kind.parse::<WaiverKind>() else {
        return refuse(
            StatusCode::UNPROCESSABLE_ENTITY,
            "Choose accepted risk or false positive.",
        )
        .await;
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
    let project_id = scope.project().id;
    let definition_id = form.definition_id.trim();
    let is_listed = definition_id.chars().count() <= MAX_DEFINITION_ID_CHARS
        && findings::has_unresolved_finding_of_definition(&state.pool, project_id, definition_id)
            .await?;
    if !is_listed {
        return refuse(
            StatusCode::UNPROCESSABLE_ENTITY,
            "That issue is not open in this project.",
        )
        .await;
    }
    let created = findings::create_waiver(
        &state.pool,
        project_id,
        &NewWaiver {
            kind,
            scope: WaiverScope::DefinitionAllAssets(definition_id.to_owned()),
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
        ISSUE_WAIVED_ACTION,
        &format!("{definition_id}:{}", kind.as_str()),
    )
    .await?;
    findings::recompute_project_scores(&state.pool, project_id).await?;
    Ok(flash::redirect(
        &format!("{}/issues", base_url(&scope)),
        Flash::IssueWaived,
        state.config.cookie_secure,
    ))
}
