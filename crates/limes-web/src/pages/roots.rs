//! The Targets pages: the root domains and networks of a project, and everything about one of them.

use askama::Template;
use axum::{extract::State, http::StatusCode, response::Response};
use limes_core::role::Role;
use limes_db::{
    briefing, dashboard,
    findings::{self, FindingFilter},
    inventory, scans,
    subsidiaries::{self, Subsidiary},
    targets::{self, Target, Totals},
};
use serde::Deserialize;

use super::support::{PAGE_SIZE, base_url, query_string, severity_label};
use crate::{
    AppState,
    error::AppError,
    extract::{AppPath, AppQuery},
    filters,
    policy::{Principal, ProjectScope},
    views::{self, Page, Section},
};

const RUN_ROWS: i64 = 5;
const FIX_ROWS: i64 = 8;
const CHANGE_ROWS: i64 = 8;

#[derive(Deserialize, Default)]
pub struct TargetQuery {
    after: Option<i64>,
    /// Only the targets of this subsidiary.
    subsidiary: Option<i64>,
}

struct SeverityLink {
    label: &'static str,
    count: i64,
}

/// The severities that have open findings, worst first.
fn severities(totals: &Totals) -> Vec<SeverityLink> {
    (0..5_i16)
        .rev()
        .zip(totals.severities.iter().rev())
        .filter(|(_, count)| **count > 0)
        .map(|(severity, count)| SeverityLink {
            label: severity_label(severity),
            count: *count,
        })
        .collect()
}

struct TargetRow {
    target: Target,
    assets: i64,
    services: i64,
    open_findings: i64,
    severities: Vec<SeverityLink>,
}

#[derive(Template)]
#[template(path = "targets.html")]
struct TargetsPage {
    page: Page,
    base: String,
    rows: Vec<TargetRow>,
    is_first_page: bool,
    next_query: Option<String>,
    can_act: bool,
    subsidiaries: Vec<Subsidiary>,
    /// The subsidiary the list is limited to.
    subsidiary: Option<i64>,
}

pub async fn list(
    State(state): State<AppState>,
    principal: Principal,
    scope: ProjectScope,
    AppQuery(query): AppQuery<TargetQuery>,
) -> Result<Response, AppError> {
    let project_id = scope.project().id;
    let after = query.after.unwrap_or(0).max(0);
    let mut found = targets::list(
        &state.pool,
        project_id,
        query.subsidiary,
        after,
        PAGE_SIZE + 1,
    )
    .await?;
    let has_more = found.len() > PAGE_SIZE as usize;
    found.truncate(PAGE_SIZE as usize);
    let next_query = found.last().filter(|_| has_more).map(|last| {
        let subsidiary = query
            .subsidiary
            .map_or_else(String::new, |id| id.to_string());
        query_string(&[("subsidiary", &subsidiary), ("after", &last.id.to_string())])
    });
    let ids: Vec<i64> = found.iter().map(|target| target.id).collect();
    let totals = targets::totals(&state.pool, project_id, &ids).await?;
    let services = inventory::services_per_target(&state.pool, project_id, &ids).await?;
    let rows = found
        .into_iter()
        .map(|target| {
            let totals = totals.get(&target.id).copied().unwrap_or_default();
            TargetRow {
                assets: totals.assets,
                services: services.get(&target.id).copied().unwrap_or(0),
                open_findings: totals.severities.iter().sum(),
                severities: severities(&totals),
                target,
            }
        })
        .collect();
    Ok(views::render(
        StatusCode::OK,
        &TargetsPage {
            page: principal.page_in(&scope, Section::Targets),
            base: base_url(&scope),
            rows,
            is_first_page: after == 0,
            next_query,
            subsidiaries: subsidiaries::list(&state.pool, project_id).await?,
            subsidiary: query.subsidiary,
            can_act: scope.role().allows(Role::Standard),
        },
    ))
}

struct Attention {
    text: String,
    href: String,
}

struct FixRow {
    title: String,
    severity: &'static str,
    is_exploited: bool,
    assets: i64,
    href: String,
}

struct RunRow {
    id: i64,
    mode: String,
    status: String,
    created_at: String,
    finished_at: Option<String>,
}

struct Change {
    title: String,
    severity: &'static str,
    created_at: String,
    asset: Option<(i64, String)>,
}

#[derive(Template)]
#[template(path = "target_detail.html")]
struct TargetPage {
    page: Page,
    base: String,
    target: Target,
    assets: i64,
    services: i64,
    open_findings: i64,
    severities: Vec<SeverityLink>,
    /// A run of the target is queued, running or being stopped.
    is_running: bool,
    runs: Vec<RunRow>,
    attention: Vec<Attention>,
    fixes: Vec<FixRow>,
    changes: Vec<Change>,
    can_act: bool,
    subsidiaries: Vec<Subsidiary>,
    /// Assigned to this target itself.
    assigned: Option<i64>,
    /// The name of the unit it belongs to, its own or inherited.
    unit: Option<String>,
    can_manage: bool,
}

async fn attention(
    state: &AppState,
    project_id: i64,
    target: &Target,
    base: &str,
) -> Result<Vec<Attention>, AppError> {
    let mut items = Vec::new();
    let asset_page = format!("{base}/assets/{}#scanning", target.id);
    let problem = dashboard::target_problems(&state.pool, project_id, Some(target.id))
        .await?
        .pop();
    if let Some(problem) = problem {
        if let Some(run) = problem.failed_run_id {
            items.push(Attention {
                text: "The last scan failed".to_owned(),
                href: format!("{base}/scans/{run}"),
            });
        }
        if problem.is_unscheduled {
            items.push(Attention {
                text: "No scan is scheduled".to_owned(),
                href: asset_page.clone(),
            });
        }
        if problem.is_stale {
            items.push(Attention {
                text: "Not scanned in 30 days".to_owned(),
                href: asset_page,
            });
        }
    }
    let unresolved = || FindingFilter {
        target_id: Some(target.id),
        unresolved_only: true,
        ..FindingFilter::default()
    };
    let linked = |key: &str, value: &str| {
        format!(
            "{base}/findings?{}",
            query_string(&[("target", &target.id.to_string()), (key, value)])
        )
    };
    let counted = [
        (
            "Findings with an actively exploited CVE",
            FindingFilter {
                kev_only: true,
                ..unresolved()
            },
            linked("exploitation", "kev"),
        ),
        (
            "Findings past their SLA due date",
            FindingFilter {
                overdue_only: true,
                ..unresolved()
            },
            linked("overdue", "yes"),
        ),
    ];
    for (label, filter, href) in counted {
        let count = findings::count_findings(&state.pool, project_id, &filter).await?;
        if count > 0 {
            items.push(Attention {
                text: format!("{label}: {count}"),
                href,
            });
        }
    }
    let candidates = targets::candidates_below(&state.pool, project_id, target.id).await?;
    if candidates > 0 {
        items.push(Attention {
            text: format!("Names below it waiting for review: {candidates}"),
            href: format!("{base}/review"),
        });
    }
    Ok(items)
}

pub async fn show(
    State(state): State<AppState>,
    principal: Principal,
    scope: ProjectScope,
    AppPath((_, target_id)): AppPath<(String, i64)>,
) -> Result<Response, AppError> {
    let project_id = scope.project().id;
    let pool = &state.pool;
    let Some(target) = targets::find(pool, project_id, target_id).await? else {
        return Ok(views::not_found(principal.page()));
    };
    let ids = [target.id];
    let totals = targets::totals(pool, project_id, &ids)
        .await?
        .remove(&target.id)
        .unwrap_or_default();
    let services = inventory::services_per_target(pool, project_id, &ids)
        .await?
        .remove(&target.id)
        .unwrap_or(0);
    let base = base_url(&scope);
    let runs = scans::list_target_runs(pool, project_id, target.id, RUN_ROWS)
        .await
        .map_err(super::scans::scan_failure)?;
    let is_running = runs.iter().any(|run| !run.run_status().is_terminal());
    let fixes = targets::fix_first(pool, project_id, target.id, FIX_ROWS)
        .await?
        .into_iter()
        .map(|issue| FixRow {
            href: format!(
                "{base}/findings?{}",
                query_string(&[
                    ("target", &target.id.to_string()),
                    ("definition", &issue.definition_id)
                ])
            ),
            severity: severity_label(issue.worst_severity),
            is_exploited: issue.is_exploited,
            assets: issue.asset_count,
            title: issue.title,
        })
        .collect();
    let changes = briefing::target_change_events(pool, project_id, target.id, CHANGE_ROWS)
        .await?
        .into_iter()
        .map(|event| Change {
            severity: severity_label(event.severity),
            title: event.title,
            created_at: event.created_at,
            asset: event.asset_id.zip(event.asset_value),
        })
        .collect();
    let attention = attention(&state, project_id, &target, &base).await?;
    let subsidiaries = subsidiaries::list(pool, project_id).await?;
    let assigned = subsidiaries::assigned(pool, project_id, target.id).await?;
    // Membership expands the whole project, so only ask when the project has units.
    let unit = if subsidiaries.is_empty() {
        None
    } else {
        subsidiaries::of_asset(pool, project_id, target.id).await?
    };
    Ok(views::render(
        StatusCode::OK,
        &TargetPage {
            page: principal.page_in(&scope, Section::Targets),
            assets: totals.assets,
            services,
            open_findings: totals.severities.iter().sum(),
            severities: severities(&totals),
            is_running,
            runs: runs
                .into_iter()
                .map(|run| RunRow {
                    id: run.id,
                    mode: run.mode,
                    status: run.status,
                    created_at: run.created_at,
                    finished_at: run.finished_at,
                })
                .collect(),
            attention,
            subsidiaries,
            assigned,
            unit: unit.map(|unit| unit.name),
            can_manage: scope.role().allows(Role::Admin),
            fixes,
            changes,
            can_act: scope.role().allows(Role::Standard),
            base,
            target,
        },
    ))
}
