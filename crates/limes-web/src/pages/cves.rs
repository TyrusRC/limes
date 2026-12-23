//! Findings by CVE: the CVEs with open findings, the ones being exploited first.

use askama::Template;
use axum::{extract::State, http::StatusCode, response::Response};
use limes_db::intel::{self, ProjectCve};

use super::support::{LIKELY_EPSS, base_url, cvss_text, epss_text, query_string};
use crate::{
    AppState,
    error::AppError,
    policy::{Principal, ProjectScope},
    views::{self, Page, Section},
};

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
            epss: cve.epss.map(epss_text),
            cvss: cve.cvss.map(cvss_text),
            href: format!(
                "{base}/findings?{}",
                query_string(&[("cve", &cve.cve), ("status", "unresolved")])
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
