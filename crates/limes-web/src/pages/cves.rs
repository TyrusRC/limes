//! Findings by CVE: the CVEs with open findings, the ones being exploited first.

use askama::Template;
use axum::{extract::State, http::StatusCode, response::Response};
use limes_db::intel::{self, ProjectCve};

use super::support::{base_url, query_string};
use crate::{
    AppState,
    error::AppError,
    policy::{Principal, ProjectScope},
    views::{self, Page, Section},
};

/// EPSS from which a CVE counts as likely to be exploited; the attack path rules use the same line.
const LIKELY_EPSS: f32 = 0.1;

struct CveRow {
    cve: ProjectCve,
    /// EPSS as a percentage, `None` when the feed has no score.
    epss: Option<String>,
    cvss: Option<String>,
    href: String,
}

#[derive(Template)]
#[template(path = "finding_cves.html")]
struct CvesPage {
    page: Page,
    base: String,
    rows: Vec<CveRow>,
    exploited: usize,
    likely: usize,
}

pub async fn list(
    State(state): State<AppState>,
    principal: Principal,
    scope: ProjectScope,
) -> Result<Response, AppError> {
    let cves = intel::list_project_cves(&state.pool, scope.project().id).await?;
    let base = base_url(&scope);
    let exploited = cves.iter().filter(|cve| cve.kev).count();
    let likely = cves
        .iter()
        .filter(|cve| !cve.kev && cve.epss.is_some_and(|epss| epss >= LIKELY_EPSS))
        .count();
    let rows = cves
        .into_iter()
        .map(|cve| CveRow {
            epss: cve.epss.map(|epss| format!("{:.1}%", epss * 100.0)),
            cvss: cve.cvss.map(|cvss| format!("{cvss:.1}")),
            href: format!(
                "{base}/findings?{}",
                query_string(&[("definition", &cve.definition_id), ("status", "unresolved")])
            ),
            cve,
        })
        .collect();
    Ok(views::render(
        StatusCode::OK,
        &CvesPage {
            page: principal.page_in(&scope, Section::Findings),
            base,
            rows,
            exploited,
            likely,
        },
    ))
}
