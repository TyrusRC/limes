//! Settings: remediation rules, which group findings into requests as they open. Admin only. A rule only groups:
//! it never changes the status of a finding or of a request.

use askama::Template;
use axum::{
    extract::State,
    http::StatusCode,
    response::{IntoResponse, Redirect, Response},
};
use limes_core::finding::{Category, Severity};
use limes_db::{
    DbError,
    remediation::Priority,
    remediation_rules::{self, MAX_PATTERN_CHARS, MAX_RULE_NAME_CHARS, NewRule, RuleRow},
    tags,
};
use serde::Deserialize;

use super::support::{base_url, severity_label};
use crate::{
    AppState,
    error::AppError,
    extract::{AppForm, AppPath},
    filters,
    flash::{self, Flash},
    policy::{Principal, ProjectScope},
    views::{self, Page, Section},
};

struct RuleView {
    id: i64,
    name: String,
    matches: String,
    priority: String,
    is_enabled: bool,
    request_id: Option<i64>,
}

/// The criteria of a rule in one sentence fragment; every one of them has to hold.
fn describe(rule: &RuleRow) -> String {
    let mut parts = Vec::new();
    if let Some(pattern) = &rule.definition_pattern {
        parts.push(format!("definition {pattern}"));
    }
    if let Some(severity) = rule.min_severity {
        parts.push(format!("severity {} or higher", severity_label(severity)));
    }
    if let Some(category) = &rule.category {
        parts.push(format!("category {category}"));
    }
    if let Some(tag) = &rule.tag {
        parts.push(format!("asset tagged {tag}"));
    }
    parts.join(" and ")
}

#[derive(Template)]
#[template(path = "remediation_rules.html")]
struct RulesPage {
    page: Page,
    base: String,
    rules: Vec<RuleView>,
    categories: Vec<&'static str>,
    priorities: Vec<&'static str>,
    tags: Vec<(i64, String)>,
    errors: Vec<String>,
}

async fn render(
    state: &AppState,
    principal: &Principal,
    scope: &ProjectScope,
    status: StatusCode,
    errors: Vec<String>,
) -> Result<Response, AppError> {
    let project_id = scope.project().id;
    let rules = remediation_rules::list_rules(&state.pool, project_id)
        .await?
        .into_iter()
        .map(|rule| RuleView {
            matches: describe(&rule),
            id: rule.id,
            name: rule.name,
            priority: rule.priority,
            is_enabled: rule.enabled,
            request_id: rule.request_id,
        })
        .collect();
    let tags = tags::list(&state.pool, project_id)
        .await?
        .into_iter()
        .map(|tag| (tag.id, tag.name))
        .collect();
    Ok(views::render(
        status,
        &RulesPage {
            page: principal.page_in(scope, Section::RemediationRules),
            base: base_url(scope),
            rules,
            categories: Category::ALL.iter().map(|c| c.as_str()).collect(),
            priorities: Priority::ALL.iter().map(|p| p.as_str()).collect(),
            tags,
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
pub struct RuleForm {
    name: String,
    #[serde(default)]
    definition_pattern: String,
    #[serde(default)]
    min_severity: String,
    #[serde(default)]
    category: String,
    #[serde(default)]
    tag_id: String,
    priority: String,
}

/// The rule a form describes, or what is wrong with it.
fn parse_rule(form: &RuleForm) -> Result<NewRule<'_>, &'static str> {
    let name = form.name.trim();
    if name.is_empty()
        || name.chars().count() > MAX_RULE_NAME_CHARS
        || name.chars().any(char::is_control)
    {
        return Err("Give the rule a name of 1 to 100 characters.");
    }
    let pattern = form.definition_pattern.trim();
    if pattern.chars().count() > MAX_PATTERN_CHARS || pattern.chars().any(char::is_control) {
        return Err("Keep the definition pattern to 200 characters.");
    }
    let min_severity = match form.min_severity.as_str() {
        "" => None,
        value => Some(
            value
                .parse::<i16>()
                .ok()
                .and_then(|value| Severity::from_i16(value).ok())
                .ok_or("Choose a severity from the list.")?,
        ),
    };
    let category = match form.category.as_str() {
        "" => None,
        value => Some(
            value
                .parse::<Category>()
                .map_err(|_| "Choose a category from the list.")?,
        ),
    };
    let tag_id = match form.tag_id.as_str() {
        "" => None,
        value => Some(value.parse().map_err(|_| "Choose a tag from the list.")?),
    };
    let priority = form
        .priority
        .parse()
        .map_err(|_| "Choose a priority from the list.")?;
    if pattern.is_empty() && min_severity.is_none() && category.is_none() && tag_id.is_none() {
        return Err("Set at least one of definition pattern, severity, category or tag.");
    }
    Ok(NewRule {
        name,
        definition_pattern: (!pattern.is_empty()).then_some(pattern),
        min_severity,
        category,
        tag_id,
        priority,
    })
}

pub async fn create(
    State(state): State<AppState>,
    principal: Principal,
    scope: ProjectScope,
    AppForm(form): AppForm<RuleForm>,
) -> Result<Response, AppError> {
    let refused = |message: &str| {
        render(
            &state,
            &principal,
            &scope,
            StatusCode::UNPROCESSABLE_ENTITY,
            vec![message.to_owned()],
        )
    };
    let rule = match parse_rule(&form) {
        Ok(rule) => rule,
        Err(message) => return refused(message).await,
    };
    let created =
        remediation_rules::create_rule(&state.pool, scope.project().id, principal.user_id(), &rule)
            .await;
    match created {
        Ok(_) => Ok(flash::redirect(
            &format!("{}/remediation-rules", base_url(&scope)),
            Flash::RemediationRuleSaved,
            state.config.cookie_secure,
        )),
        Err(DbError::Invalid) => {
            refused("The rule could not be saved. Use a name no other rule has, a tag of this project, and at most 50 rules.")
                .await
        }
        Err(error) => Err(error.into()),
    }
}

pub async fn toggle(
    State(state): State<AppState>,
    principal: Principal,
    scope: ProjectScope,
    AppPath((_, rule_id)): AppPath<(String, i64)>,
) -> Result<Response, AppError> {
    let target = format!("{}/remediation-rules", base_url(&scope));
    let found = remediation_rules::toggle_rule(
        &state.pool,
        scope.project().id,
        rule_id,
        principal.user_id(),
    )
    .await?;
    Ok(if found {
        flash::redirect(
            &target,
            Flash::RemediationRuleChanged,
            state.config.cookie_secure,
        )
    } else {
        Redirect::to(&target).into_response()
    })
}

pub async fn delete(
    State(state): State<AppState>,
    principal: Principal,
    scope: ProjectScope,
    AppPath((_, rule_id)): AppPath<(String, i64)>,
) -> Result<Response, AppError> {
    let target = format!("{}/remediation-rules", base_url(&scope));
    let found = remediation_rules::delete_rule(
        &state.pool,
        scope.project().id,
        rule_id,
        principal.user_id(),
    )
    .await?;
    Ok(if found {
        flash::redirect(
            &target,
            Flash::RemediationRuleDeleted,
            state.config.cookie_secure,
        )
    } else {
        Redirect::to(&target).into_response()
    })
}
