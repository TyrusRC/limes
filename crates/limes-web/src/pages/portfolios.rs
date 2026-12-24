//! Portfolios: groups of projects with how each member stands. Any signed-in user reads what they can see; only a
//! global admin changes them.

use askama::Template;
use axum::{extract::State, http::StatusCode, response::Response};
use limes_db::{
    portfolios::{self, MAX_NAME_CHARS, MemberProject, Portfolio},
    projects,
};
use serde::Deserialize;

use super::support::severity_label;
use crate::{
    AppState,
    error::AppError,
    extract::{AppForm, AppPath},
    filters,
    flash::{self, Flash},
    policy::Principal,
    views::{self, Page},
};

const PORTFOLIOS_URL: &str = "/portfolios";

/// Severities with open findings, worst first.
fn severities(counts: &[i64; 5]) -> Vec<(&'static str, i64)> {
    (0..5_i16)
        .rev()
        .zip(counts.iter().rev())
        .filter(|(_, count)| **count > 0)
        .map(|(severity, count)| (severity_label(severity), *count))
        .collect()
}

#[derive(Template)]
#[template(path = "portfolios.html")]
struct PortfoliosPage {
    page: Page,
    portfolios: Vec<Portfolio>,
    can_manage: bool,
    max_name_chars: usize,
    errors: Vec<String>,
}

struct Row {
    project: MemberProject,
    open_findings: i64,
    severities: Vec<(&'static str, i64)>,
}

struct Choice {
    id: i64,
    name: String,
}

#[derive(Template)]
#[template(path = "portfolio_detail.html")]
struct PortfolioPage {
    page: Page,
    portfolio: Portfolio,
    rows: Vec<Row>,
    /// Over the rows shown, so projects the reader cannot see never add to it.
    total_findings: i64,
    totals: Vec<(&'static str, i64)>,
    can_manage: bool,
    /// Projects that can still be added; only filled for a global admin.
    choices: Vec<Choice>,
}

async fn render_list(
    state: &AppState,
    principal: &Principal,
    status: StatusCode,
    errors: Vec<String>,
) -> Result<Response, AppError> {
    Ok(views::render(
        status,
        &PortfoliosPage {
            page: principal.page().at("portfolios"),
            portfolios: portfolios::list(
                &state.pool,
                principal.user_id(),
                principal.is_global_admin(),
            )
            .await?,
            can_manage: principal.is_global_admin(),
            max_name_chars: MAX_NAME_CHARS,
            errors,
        },
    ))
}

pub async fn list(
    State(state): State<AppState>,
    principal: Principal,
) -> Result<Response, AppError> {
    render_list(&state, &principal, StatusCode::OK, Vec::new()).await
}

pub async fn show(
    State(state): State<AppState>,
    principal: Principal,
    AppPath(id): AppPath<i64>,
) -> Result<Response, AppError> {
    let (user_id, is_global_admin) = (principal.user_id(), principal.is_global_admin());
    let Some(portfolio) = portfolios::find(&state.pool, user_id, is_global_admin, id).await? else {
        return Ok(views::not_found(principal.page()));
    };
    let members = portfolios::members(&state.pool, user_id, is_global_admin, id).await?;
    let mut counts = [0_i64; 5];
    for project in &members {
        for (total, count) in counts.iter_mut().zip(project.severities) {
            *total += count;
        }
    }
    let choices = if is_global_admin {
        projects::list_all(&state.pool)
            .await?
            .into_iter()
            .filter(|project| members.iter().all(|member| member.id != project.id))
            .map(|project| Choice {
                id: project.id,
                name: project.name,
            })
            .collect()
    } else {
        Vec::new()
    };
    Ok(views::render(
        StatusCode::OK,
        &PortfolioPage {
            page: principal.page().at("portfolios"),
            portfolio,
            total_findings: counts.iter().sum(),
            totals: severities(&counts),
            rows: members
                .into_iter()
                .map(|project| Row {
                    open_findings: project.severities.iter().sum(),
                    severities: severities(&project.severities),
                    project,
                })
                .collect(),
            can_manage: is_global_admin,
            choices,
        },
    ))
}

#[derive(Deserialize)]
pub struct NewPortfolio {
    name: String,
}

pub async fn create(
    State(state): State<AppState>,
    principal: Principal,
    AppForm(form): AppForm<NewPortfolio>,
) -> Result<Response, AppError> {
    let name = form.name.trim();
    let problem = if name.is_empty()
        || name.chars().count() > MAX_NAME_CHARS
        || name.chars().any(char::is_control)
    {
        "Enter a name of 1 to 100 characters."
    } else if let Some(id) = portfolios::create(&state.pool, name, principal.user_id()).await? {
        return Ok(flash::redirect(
            &format!("{PORTFOLIOS_URL}/{id}"),
            Flash::PortfolioSaved,
            state.config.cookie_secure,
        ));
    } else {
        "There is a portfolio of that name already."
    };
    render_list(
        &state,
        &principal,
        StatusCode::UNPROCESSABLE_ENTITY,
        vec![problem.to_owned()],
    )
    .await
}

pub async fn delete(
    State(state): State<AppState>,
    principal: Principal,
    AppPath(id): AppPath<i64>,
) -> Result<Response, AppError> {
    // A repeated click changes nothing and lands on the same page, here and for members below.
    portfolios::delete(&state.pool, id, principal.user_id()).await?;
    Ok(flash::redirect(
        PORTFOLIOS_URL,
        Flash::PortfolioDeleted,
        state.config.cookie_secure,
    ))
}

#[derive(Deserialize)]
pub struct NewMember {
    project_id: i64,
}

pub async fn add_project(
    State(state): State<AppState>,
    principal: Principal,
    AppPath(id): AppPath<i64>,
    AppForm(form): AppForm<NewMember>,
) -> Result<Response, AppError> {
    portfolios::add_project(&state.pool, id, form.project_id, principal.user_id()).await?;
    Ok(flash::redirect(
        &format!("{PORTFOLIOS_URL}/{id}"),
        Flash::PortfolioSaved,
        state.config.cookie_secure,
    ))
}

pub async fn remove_project(
    State(state): State<AppState>,
    principal: Principal,
    AppPath((id, project_id)): AppPath<(i64, i64)>,
) -> Result<Response, AppError> {
    portfolios::remove_project(&state.pool, id, project_id, principal.user_id()).await?;
    Ok(flash::redirect(
        &format!("{PORTFOLIOS_URL}/{id}"),
        Flash::PortfolioSaved,
        state.config.cookie_secure,
    ))
}
