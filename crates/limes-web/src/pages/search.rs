//! Search inside one project: assets, findings and remediation requests that contain a text.

use askama::Template;
use axum::{extract::State, http::StatusCode, response::Response};
use limes_core::finding::Severity;
use limes_db::{
    briefing::{self, AssetHit},
    findings::{self, FindingFilter},
    remediation::{self, RequestRow},
};
use serde::Deserialize;

use super::{
    finding_list::MAX_TEXT_CHARS,
    support::{base_url, choice, clean_term, query_string, severity_label, shorten},
};
use crate::{
    AppState,
    error::AppError,
    extract::AppQuery,
    filters,
    policy::{Principal, ProjectScope},
    views::{self, Page, Section},
};

/// A shorter text matches almost everything.
const MIN_TERM_CHARS: usize = 2;
/// How many matches of each kind the page shows.
const HITS_SHOWN: i64 = 20;
const MAX_LOCATION_CHARS: usize = 120;

#[derive(Deserialize, Default)]
pub struct SearchQuery {
    q: Option<String>,
    severity: Option<String>,
}

/// A severity the findings results can be narrowed to, and whether it is the one in effect.
struct SeverityOption {
    value: &'static str,
    is_selected: bool,
}

fn severities() -> Vec<&'static str> {
    Severity::ALL.iter().rev().map(|s| s.as_str()).collect()
}

fn severity_options(selected: &str) -> Vec<SeverityOption> {
    severities()
        .into_iter()
        .map(|value| SeverityOption {
            value,
            is_selected: value == selected,
        })
        .collect()
}

struct FindingHit {
    id: i64,
    severity: &'static str,
    title: String,
    manual: bool,
    asset: String,
    location: String,
    status: String,
}

struct Hits {
    assets: Vec<AssetHit>,
    findings: Vec<FindingHit>,
    requests: Vec<RequestRow>,
    /// The findings list with the same text, whatever the status.
    findings_query: String,
    /// The inventory views with the same text.
    inventory_query: String,
}

#[derive(Template)]
#[template(path = "search.html")]
struct SearchPage {
    page: Page,
    base: String,
    term: String,
    severity: String,
    severity_options: Vec<SeverityOption>,
    /// `None` until there is a text long enough to look for.
    hits: Option<Hits>,
    limit: usize,
}

pub async fn show(
    State(state): State<AppState>,
    principal: Principal,
    scope: ProjectScope,
    AppQuery(query): AppQuery<SearchQuery>,
) -> Result<Response, AppError> {
    let term = clean_term(query.q.as_deref(), MAX_TEXT_CHARS)?.unwrap_or_default();
    let severity = choice(query.severity.as_deref(), &severities())?
        .unwrap_or_default()
        .to_owned();
    let hits = if term.chars().count() < MIN_TERM_CHARS {
        None
    } else {
        Some(find(&state, scope.project().id, term, &severity).await?)
    };
    Ok(views::render(
        StatusCode::OK,
        &SearchPage {
            page: principal.page_in(&scope, Section::Search),
            base: base_url(&scope),
            term: term.to_owned(),
            severity_options: severity_options(&severity),
            severity,
            hits,
            limit: HITS_SHOWN as usize,
        },
    ))
}

async fn find(
    state: &AppState,
    project_id: i64,
    term: &str,
    severity: &str,
) -> Result<Hits, AppError> {
    let filter = FindingFilter {
        text: Some(term.to_owned()),
        severity: severity.parse().ok(),
        ..FindingFilter::default()
    };
    let findings = findings::list_findings(&state.pool, project_id, &filter, None, HITS_SHOWN)
        .await?
        .into_iter()
        .map(|row| FindingHit {
            id: row.id,
            severity: severity_label(row.severity),
            title: row.definition_title,
            manual: row.source == "manual",
            asset: row.asset_value,
            location: shorten(&row.location, MAX_LOCATION_CHARS),
            status: row.effective_status,
        })
        .collect();
    Ok(Hits {
        assets: briefing::search_assets(&state.pool, project_id, term, HITS_SHOWN).await?,
        findings,
        requests: remediation::search_requests(&state.pool, project_id, term, HITS_SHOWN).await?,
        findings_query: query_string(&[("status", "all"), ("q", term), ("severity", severity)]),
        inventory_query: query_string(&[("q", term)]),
    })
}
