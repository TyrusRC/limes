//! Settings: the SLA policy, days-to-fix per severity. Admin only, like the other settings pages.
//!
//! A finding's due date is never stored: every reader computes `first_seen + policy.days` for its severity, so
//! saving a new policy here moves every finding's due date immediately, including ones already overdue, without a
//! backfill (see [`limes_db::sla`] and `findings::selected_findings`). A waived finding's SLA clock is paused, not
//! here but at every place that reads `due_at`: they all gate it on the effective status, open or regressed.

use askama::Template;
use axum::{extract::State, http::StatusCode, response::Response};
use limes_core::finding::Severity;
use limes_db::{
    dashboard, record_audit_event,
    sla::{self, MAX_DAYS, MIN_DAYS},
};
use serde::Deserialize;

use super::support::{base_url, severity_label};
use crate::{
    AppState,
    error::AppError,
    extract::AppForm,
    flash::{self, Flash},
    policy::{Principal, ProjectScope},
    views::{self, Page, Section},
};

/// How far back the time-to-fix stat looks.
const TIME_TO_FIX_WINDOW_DAYS: i32 = 90;

fn field_name(severity: Severity) -> &'static str {
    match severity {
        Severity::Critical => "days_critical",
        Severity::High => "days_high",
        Severity::Medium => "days_medium",
        Severity::Low => "days_low",
        Severity::Info => "days_info",
    }
}

struct PolicyRow {
    severity: &'static str,
    field: &'static str,
    days: i32,
    is_custom: bool,
}

fn policy_rows(policies: &[sla::Policy]) -> Vec<PolicyRow> {
    policies
        .iter()
        .map(|policy| PolicyRow {
            severity: severity_label(policy.severity.as_i16()),
            field: field_name(policy.severity),
            days: policy.days,
            is_custom: policy.is_custom,
        })
        .collect()
}

#[derive(Template)]
#[template(path = "sla.html")]
struct SlaPage {
    page: Page,
    base: String,
    rows: Vec<PolicyRow>,
    min_days: i32,
    max_days: i32,
    /// A sentence fragment: "a median of 7 days (9 on average)", built here so the template need not do the
    /// singular/plural arithmetic itself.
    fix_time: Option<String>,
    sample_count: String,
    window_days: i32,
    errors: Vec<String>,
}

fn days_text(days: i64) -> String {
    format!("{days} day{}", if days == 1 { "" } else { "s" })
}

async fn render(
    state: &AppState,
    principal: &Principal,
    scope: &ProjectScope,
    status: StatusCode,
    errors: Vec<String>,
) -> Result<Response, AppError> {
    let project_id = scope.project().id;
    let policies = sla::effective(&state.pool, project_id).await?;
    let fix_stats =
        dashboard::time_to_fix(&state.pool, project_id, TIME_TO_FIX_WINDOW_DAYS).await?;
    let fix_time = fix_stats.median_days.map(|median| {
        let median = days_text(median.round() as i64);
        match fix_stats.average_days {
            Some(average) => format!(
                "a median of {median} ({} on average)",
                days_text(average.round() as i64)
            ),
            None => format!("a median of {median}"),
        }
    });
    Ok(views::render(
        status,
        &SlaPage {
            page: principal.page_in(scope, Section::Sla),
            base: base_url(scope),
            rows: policy_rows(&policies),
            min_days: MIN_DAYS,
            max_days: MAX_DAYS,
            fix_time,
            sample_count: format!(
                "{} finding{}",
                fix_stats.sample_size,
                if fix_stats.sample_size == 1 { "" } else { "s" }
            ),
            window_days: TIME_TO_FIX_WINDOW_DAYS,
            errors,
        },
    ))
}

pub async fn page(
    State(state): State<AppState>,
    principal: Principal,
    scope: ProjectScope,
) -> Result<Response, AppError> {
    render(&state, &principal, &scope, StatusCode::OK, Vec::new()).await
}

#[derive(Deserialize)]
pub struct SlaForm {
    days_critical: String,
    days_high: String,
    days_medium: String,
    days_low: String,
    days_info: String,
}

impl SlaForm {
    fn days_for(&self, severity: Severity) -> &str {
        match severity {
            Severity::Critical => &self.days_critical,
            Severity::High => &self.days_high,
            Severity::Medium => &self.days_medium,
            Severity::Low => &self.days_low,
            Severity::Info => &self.days_info,
        }
    }
}

pub async fn save(
    State(state): State<AppState>,
    principal: Principal,
    scope: ProjectScope,
    AppForm(form): AppForm<SlaForm>,
) -> Result<Response, AppError> {
    let mut parsed = Vec::with_capacity(Severity::ALL.len());
    let mut errors = Vec::new();
    for &severity in Severity::ALL {
        match form.days_for(severity).trim().parse::<i32>() {
            Ok(days) if (MIN_DAYS..=MAX_DAYS).contains(&days) => parsed.push((severity, days)),
            _ => errors.push(format!(
                "{} days-to-fix must be a whole number from {MIN_DAYS} to {MAX_DAYS}.",
                severity_label(severity.as_i16())
            )),
        }
    }
    if !errors.is_empty() {
        return render(
            &state,
            &principal,
            &scope,
            StatusCode::UNPROCESSABLE_ENTITY,
            errors,
        )
        .await;
    }
    let project_id = scope.project().id;
    for (severity, days) in parsed {
        sla::set(&state.pool, project_id, severity, days).await?;
    }
    record_audit_event(
        &state.pool,
        Some(principal.user_id()),
        Some(project_id),
        "sla_policy_saved",
        "saved",
    )
    .await?;
    Ok(flash::redirect(
        &format!("{}/sla", base_url(&scope)),
        Flash::SlaSaved,
        state.config.cookie_secure,
    ))
}
