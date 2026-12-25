//! Vendors: third parties watched from outside by passive means, and the questionnaires about them.

use askama::Template;
use axum::{extract::State, http::StatusCode, response::Response};
use limes_core::role::Role;
use limes_db::vendors::{self, QuestionnaireUpdate, SaveOutcome, TIERS, VendorFields};
use limes_pipeline::vendor::{SIGNALS, VendorDomain};
use serde::Deserialize;
use serde_json::{Value, json};
use std::collections::HashMap;

use super::{reports::csv_response, support::base_url};
use crate::{
    AppState,
    error::AppError,
    extract::{AppForm, AppPath},
    flash::{self, Flash},
    policy::{Principal, ProjectScope},
    views::{self, Page, Section},
};

/// Our own questions, asked of the reviewer about the vendor.
const QUESTIONS: [(&str, &str); 10] = [
    (
        "data",
        "Which of our data does the vendor hold or reach, and where is it kept?",
    ),
    (
        "access",
        "Who at the vendor can get at our data or systems, and how is that access removed?",
    ),
    (
        "signin",
        "Is a second sign-in factor required for the vendor's staff and offered for our users?",
    ),
    (
        "encryption",
        "How is our data protected in transit and at rest, and who holds the keys?",
    ),
    (
        "incidents",
        "How and how quickly will the vendor tell us about a security incident?",
    ),
    (
        "recovery",
        "What is restored first after an outage, how fast, and when was that last tried?",
    ),
    (
        "subcontractors",
        "Which other companies does the vendor pass our data to, and are we told of changes?",
    ),
    (
        "testing",
        "Who last tested the vendor's service for weaknesses, when, and what is still open?",
    ),
    (
        "assurance",
        "What independent audit or certificate covers the service we use, and until when?",
    ),
    (
        "exit",
        "How do we get our data back and have it deleted when the contract ends?",
    ),
];
const MAX_ANSWER_CHARS: usize = 2000;
const MAX_URL_CHARS: usize = 500;
const HISTORY_ROWS: i64 = 30;

#[derive(Template)]
#[template(path = "vendors.html")]
struct VendorsPage {
    page: Page,
    base: String,
    rows: Vec<vendors::VendorRow>,
    checks_enabled: bool,
    can_admin: bool,
    tiers: [&'static str; 4],
    signals: usize,
    form: VendorForm,
    errors: Vec<String>,
}

struct Finding {
    severity: &'static str,
    title: String,
}

struct DomainCheck {
    domain: String,
    checked_at: String,
    score: Option<i16>,
    read: usize,
    unread: String,
    findings: Vec<Finding>,
}

#[derive(Template)]
#[template(path = "vendor_detail.html")]
struct VendorPage {
    page: Page,
    base: String,
    vendor: vendors::Vendor,
    latest: Vec<DomainCheck>,
    history: Vec<DomainCheck>,
    changes: Vec<vendors::ChangeRow>,
    questionnaires: Vec<vendors::Questionnaire>,
    checks_enabled: bool,
    can_edit: bool,
    can_admin: bool,
    tiers: [&'static str; 4],
    signals: usize,
    form: VendorForm,
    errors: Vec<String>,
}

struct Question {
    key: &'static str,
    text: &'static str,
    answer: String,
    evidence: String,
    /// Only a checked address becomes a link: a refused one is shown again in its field.
    linked: bool,
}

#[derive(Template)]
#[template(path = "vendor_questionnaire.html")]
struct QuestionnairePage {
    page: Page,
    base: String,
    vendor: vendors::Vendor,
    questionnaire: vendors::Questionnaire,
    questions: Vec<Question>,
    can_edit: bool,
    completed: bool,
    errors: Vec<String>,
}

#[derive(Deserialize, Default, Clone)]
pub struct VendorForm {
    #[serde(default)]
    name: String,
    #[serde(default)]
    domains: String,
    #[serde(default)]
    owner: String,
    #[serde(default)]
    tier: String,
    #[serde(default)]
    services: String,
    #[serde(default)]
    notes: String,
}

impl VendorForm {
    fn parse(&self) -> Result<(VendorFields, Vec<String>), String> {
        let line = |text: &str, max: usize| {
            let text = text.trim();
            (text.chars().count() <= max && !text.chars().any(char::is_control))
                .then(|| text.to_owned())
        };
        let name = line(&self.name, 100)
            .filter(|name| !name.is_empty())
            .ok_or("Enter a name of 1 to 100 characters.")?;
        let owner = line(&self.owner, 100).ok_or("An owner is at most 100 characters.")?;
        let tier = TIERS
            .iter()
            .find(|tier| **tier == self.tier)
            .ok_or("Choose a criticality tier.")?;
        // A browser sends CRLF, but counts a line break as one character.
        let services = self.services.replace("\r\n", "\n");
        let services = services.trim();
        let notes = self.notes.replace("\r\n", "\n");
        let notes = notes.trim();
        if services.chars().count() > 1000 || notes.chars().count() > 4000 {
            return Err("Services are at most 1000 characters and notes 4000.".into());
        }
        let mut domains = Vec::new();
        for raw in self.domains.split(|c: char| c.is_whitespace() || c == ',') {
            if raw.is_empty() {
                continue;
            }
            let domain = VendorDomain::parse(raw)
                .ok_or("Enter domain names such as vendor.example, one per line.")?;
            if !domains.iter().any(|known| known == domain.as_str()) {
                domains.push(domain.as_str().to_owned());
            }
        }
        if domains.is_empty() || domains.len() > vendors::MAX_DOMAINS {
            return Err("Enter 1 to 10 domain names.".into());
        }
        let fields = VendorFields {
            name,
            owner,
            tier: (*tier).to_owned(),
            services: services.to_owned(),
            notes: notes.to_owned(),
        };
        Ok((fields, domains))
    }
}

fn refusal(outcome: &SaveOutcome) -> String {
    match outcome {
        SaveOutcome::NameTaken => "There is a vendor of that name already.".into(),
        SaveOutcome::DomainTaken(domain) => format!("Another vendor lists {domain}."),
        SaveOutcome::Owned(domain) => format!(
            "{domain} is, or overlaps, a name this project owns or tests. A vendor is someone else's."
        ),
        SaveOutcome::TooMany => "This project has as many vendors as it can hold.".into(),
        SaveOutcome::Saved(_) | SaveOutcome::DomainsNeedAdmin | SaveOutcome::NotFound => {
            String::new()
        }
    }
}

async fn render_list(
    state: &AppState,
    principal: &Principal,
    scope: &ProjectScope,
    status: StatusCode,
    form: VendorForm,
    errors: Vec<String>,
) -> Result<Response, AppError> {
    let project_id = scope.project().id;
    Ok(views::render(
        status,
        &VendorsPage {
            page: principal.page_in(scope, Section::Vendors),
            base: base_url(scope),
            rows: vendors::list(&state.pool, project_id).await?,
            checks_enabled: vendors::checks_enabled(&state.pool, project_id).await?,
            can_admin: scope.role().allows(Role::Admin),
            tiers: TIERS,
            signals: SIGNALS.len(),
            form,
            errors,
        },
    ))
}

pub async fn list(
    State(state): State<AppState>,
    principal: Principal,
    scope: ProjectScope,
) -> Result<Response, AppError> {
    let form = VendorForm {
        tier: "medium".into(),
        ..VendorForm::default()
    };
    render_list(&state, &principal, &scope, StatusCode::OK, form, Vec::new()).await
}

fn to_vendor(state: &AppState, scope: &ProjectScope, id: i64, notice: Flash) -> Response {
    flash::redirect(
        &format!("{}/vendors/{id}", base_url(scope)),
        notice,
        state.config.cookie_secure,
    )
}

pub async fn create(
    State(state): State<AppState>,
    principal: Principal,
    scope: ProjectScope,
    AppForm(form): AppForm<VendorForm>,
) -> Result<Response, AppError> {
    let problem = match form.parse() {
        Ok((fields, domains)) => {
            match vendors::save(
                &state.pool,
                scope.project().id,
                None,
                &fields,
                &domains,
                principal.user_id(),
                scope.role().allows(Role::Admin),
            )
            .await?
            {
                SaveOutcome::Saved(id) => {
                    return Ok(to_vendor(&state, &scope, id, Flash::VendorSaved));
                }
                outcome => refusal(&outcome),
            }
        }
        Err(problem) => problem,
    };
    let status = StatusCode::UNPROCESSABLE_ENTITY;
    render_list(&state, &principal, &scope, status, form, vec![problem]).await
}

#[derive(Deserialize)]
pub struct Settings {
    /// A checkbox: present when ticked.
    enabled: Option<String>,
}

pub async fn settings(
    State(state): State<AppState>,
    principal: Principal,
    scope: ProjectScope,
    AppForm(form): AppForm<Settings>,
) -> Result<Response, AppError> {
    vendors::set_checks_enabled(
        &state.pool,
        scope.project().id,
        form.enabled.is_some(),
        principal.user_id(),
    )
    .await?;
    Ok(flash::redirect(
        &format!("{}/vendors", base_url(&scope)),
        Flash::VendorSaved,
        state.config.cookie_secure,
    ))
}

pub async fn export(
    State(state): State<AppState>,
    scope: ProjectScope,
) -> Result<Response, AppError> {
    Ok(csv_response(
        "vendors.csv",
        vendors::csv(&state.pool, scope.project().id, SIGNALS.len()).await?,
    ))
}

fn domain_check(row: vendors::CheckRow) -> DomainCheck {
    let unread: Vec<&str> = SIGNALS
        .into_iter()
        .filter(|signal| !row.signals_read.iter().any(|read| read == signal))
        .collect();
    let findings = row
        .findings
        .as_array()
        .into_iter()
        .flatten()
        .map(|finding| Finding {
            severity: super::support::severity_label(
                finding["severity"]
                    .as_i64()
                    .and_then(|severity| i16::try_from(severity).ok())
                    .unwrap_or(0),
            ),
            title: finding["title"].as_str().unwrap_or_default().to_owned(),
        })
        .collect();
    DomainCheck {
        domain: row.domain,
        checked_at: row.checked_at,
        score: row.score,
        read: row.signals_read.len(),
        unread: unread.join(", "),
        findings,
    }
}

async fn render_vendor(
    state: &AppState,
    principal: &Principal,
    scope: &ProjectScope,
    vendor_id: i64,
    status: StatusCode,
    form: Option<VendorForm>,
    errors: Vec<String>,
) -> Result<Response, AppError> {
    let project_id = scope.project().id;
    let Some(vendor) = vendors::find(&state.pool, project_id, vendor_id).await? else {
        return Ok(views::not_found(principal.page()));
    };
    let domains = vendors::domains(&state.pool, project_id, vendor_id).await?;
    let form = form.unwrap_or_else(|| VendorForm {
        name: vendor.name.clone(),
        domains: domains.join("\n"),
        owner: vendor.owner.clone(),
        tier: vendor.tier.clone(),
        services: vendor.services.clone(),
        notes: vendor.notes.clone(),
    });
    let history: Vec<DomainCheck> =
        vendors::history(&state.pool, project_id, vendor_id, HISTORY_ROWS)
            .await?
            .into_iter()
            .map(domain_check)
            .collect();
    let mut latest = Vec::new();
    for domain in &domains {
        // History is newest first.
        if let Some(check) = history.iter().find(|check| &check.domain == domain) {
            latest.push(DomainCheck {
                domain: check.domain.clone(),
                checked_at: check.checked_at.clone(),
                score: check.score,
                read: check.read,
                unread: check.unread.clone(),
                findings: check
                    .findings
                    .iter()
                    .map(|finding| Finding {
                        severity: finding.severity,
                        title: finding.title.clone(),
                    })
                    .collect(),
            });
        }
    }
    Ok(views::render(
        status,
        &VendorPage {
            page: principal.page_in(scope, Section::Vendors),
            base: base_url(scope),
            latest,
            history,
            changes: vendors::changes(&state.pool, project_id, vendor_id).await?,
            questionnaires: vendors::questionnaires(&state.pool, project_id, vendor_id).await?,
            checks_enabled: vendors::checks_enabled(&state.pool, project_id).await?,
            can_edit: scope.role().allows(Role::Standard),
            can_admin: scope.role().allows(Role::Admin),
            tiers: TIERS,
            signals: SIGNALS.len(),
            vendor,
            form,
            errors,
        },
    ))
}

pub async fn show(
    State(state): State<AppState>,
    principal: Principal,
    scope: ProjectScope,
    AppPath((_, id)): AppPath<(String, i64)>,
) -> Result<Response, AppError> {
    render_vendor(
        &state,
        &principal,
        &scope,
        id,
        StatusCode::OK,
        None,
        Vec::new(),
    )
    .await
}

pub async fn update(
    State(state): State<AppState>,
    principal: Principal,
    scope: ProjectScope,
    AppPath((_, id)): AppPath<(String, i64)>,
    AppForm(form): AppForm<VendorForm>,
) -> Result<Response, AppError> {
    let problem = match form.parse() {
        Ok((fields, domains)) => {
            match vendors::save(
                &state.pool,
                scope.project().id,
                Some(id),
                &fields,
                &domains,
                principal.user_id(),
                scope.role().allows(Role::Admin),
            )
            .await?
            {
                SaveOutcome::Saved(id) => {
                    return Ok(to_vendor(&state, &scope, id, Flash::VendorSaved));
                }
                SaveOutcome::NotFound => return Ok(views::not_found(principal.page())),
                SaveOutcome::DomainsNeedAdmin => return Err(AppError::Forbidden),
                outcome => refusal(&outcome),
            }
        }
        Err(problem) => problem,
    };
    let status = StatusCode::UNPROCESSABLE_ENTITY;
    render_vendor(
        &state,
        &principal,
        &scope,
        id,
        status,
        Some(form),
        vec![problem],
    )
    .await
}

pub async fn delete(
    State(state): State<AppState>,
    principal: Principal,
    scope: ProjectScope,
    AppPath((_, id)): AppPath<(String, i64)>,
) -> Result<Response, AppError> {
    vendors::delete(&state.pool, scope.project().id, id, principal.user_id()).await?;
    Ok(flash::redirect(
        &format!("{}/vendors", base_url(&scope)),
        Flash::VendorDeleted,
        state.config.cookie_secure,
    ))
}

pub async fn check(
    State(state): State<AppState>,
    principal: Principal,
    scope: ProjectScope,
    AppPath((_, id)): AppPath<(String, i64)>,
) -> Result<Response, AppError> {
    let queued =
        vendors::request_check(&state.pool, scope.project().id, id, principal.user_id()).await?;
    let notice = if queued {
        Flash::VendorCheckQueued
    } else {
        Flash::VendorCheckNotQueued
    };
    Ok(to_vendor(&state, &scope, id, notice))
}

/// `Ok(None)` for no date; only `YYYY-MM-DD` of a day that can exist.
fn due_date(text: &str) -> Result<Option<&str>, ()> {
    let text = text.trim();
    if text.is_empty() {
        return Ok(None);
    }
    let parts: Vec<&str> = text.split('-').collect();
    let number = |part: &str, length: usize| {
        (part.len() == length && part.bytes().all(|byte| byte.is_ascii_digit()))
            .then(|| part.parse::<u32>().ok())
            .flatten()
    };
    let [year, month, day] = parts[..] else {
        return Err(());
    };
    let (Some(year), Some(month), Some(day)) = (number(year, 4), number(month, 2), number(day, 2))
    else {
        return Err(());
    };
    let is_leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let days = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if is_leap => 29,
        2 => 28,
        _ => return Err(()),
    };
    (year >= 2000 && (1..=days).contains(&day))
        .then_some(Some(text))
        .ok_or(())
}

/// Only an http(s) address without spaces becomes a link; it is never fetched.
fn is_link(url: &str) -> bool {
    url.chars().count() <= MAX_URL_CHARS
        && (url.starts_with("https://") || url.starts_with("http://"))
        && !url.chars().any(|c| c.is_control() || c.is_whitespace())
}

#[derive(Deserialize)]
pub struct NewQuestionnaire {
    #[serde(default)]
    reviewer: String,
    #[serde(default)]
    due_on: String,
}

pub async fn create_questionnaire(
    State(state): State<AppState>,
    principal: Principal,
    scope: ProjectScope,
    AppPath((_, id)): AppPath<(String, i64)>,
    AppForm(form): AppForm<NewQuestionnaire>,
) -> Result<Response, AppError> {
    let reviewer = form.reviewer.trim();
    let due = due_date(&form.due_on);
    let (Ok(due), true) = (due, reviewer.chars().count() <= 100) else {
        let status = StatusCode::UNPROCESSABLE_ENTITY;
        let errors = vec!["Enter a reviewer of at most 100 characters and a date.".to_owned()];
        return render_vendor(&state, &principal, &scope, id, status, None, errors).await;
    };
    let created = vendors::create_questionnaire(
        &state.pool,
        scope.project().id,
        id,
        reviewer,
        due,
        principal.user_id(),
    )
    .await?;
    let Some(questionnaire_id) = created else {
        return Ok(views::not_found(principal.page()));
    };
    Ok(flash::redirect(
        &format!(
            "{}/vendors/{id}/questionnaires/{questionnaire_id}",
            base_url(&scope)
        ),
        Flash::VendorSaved,
        state.config.cookie_secure,
    ))
}

async fn render_questionnaire(
    state: &AppState,
    principal: &Principal,
    scope: &ProjectScope,
    (vendor_id, id): (i64, i64),
    status: StatusCode,
    submitted: Option<&HashMap<String, String>>,
    errors: Vec<String>,
) -> Result<Response, AppError> {
    let project_id = scope.project().id;
    let vendor = vendors::find(&state.pool, project_id, vendor_id).await?;
    let questionnaire = vendors::questionnaire(&state.pool, project_id, vendor_id, id).await?;
    let (Some(vendor), Some(mut questionnaire)) = (vendor, questionnaire) else {
        return Ok(views::not_found(principal.page()));
    };
    let mut completed = !questionnaire.completed_at.is_empty();
    if let Some(form) = submitted {
        let field = |name: &str| form.get(name).cloned().unwrap_or_default();
        questionnaire.reviewer = field("reviewer");
        questionnaire.due_on = field("due_on");
        completed = form.contains_key("completed");
    }
    let text = |key: &str, field: &str| match submitted {
        Some(form) => form
            .get(&format!("{field}_{key}"))
            .cloned()
            .unwrap_or_default(),
        None => questionnaire.answers[key][field]
            .as_str()
            .unwrap_or_default()
            .to_owned(),
    };
    let questions = QUESTIONS
        .iter()
        .map(|(key, question)| Question {
            key,
            text: question,
            answer: text(key, "answer"),
            evidence: text(key, "evidence"),
            linked: is_link(&text(key, "evidence")),
        })
        .collect();
    Ok(views::render(
        status,
        &QuestionnairePage {
            page: principal.page_in(scope, Section::Vendors),
            base: base_url(scope),
            vendor,
            questionnaire,
            questions,
            can_edit: scope.role().allows(Role::Standard),
            completed,
            errors,
        },
    ))
}

pub async fn show_questionnaire(
    State(state): State<AppState>,
    principal: Principal,
    scope: ProjectScope,
    AppPath((_, vendor_id, id)): AppPath<(String, i64, i64)>,
) -> Result<Response, AppError> {
    let ids = (vendor_id, id);
    render_questionnaire(
        &state,
        &principal,
        &scope,
        ids,
        StatusCode::OK,
        None,
        Vec::new(),
    )
    .await
}

pub async fn save_questionnaire(
    State(state): State<AppState>,
    principal: Principal,
    scope: ProjectScope,
    AppPath((_, vendor_id, id)): AppPath<(String, i64, i64)>,
    AppForm(form): AppForm<HashMap<String, String>>,
) -> Result<Response, AppError> {
    // A browser sends CRLF, but counts a line break as one character.
    let lines: HashMap<String, String> = form
        .iter()
        .map(|(name, value)| (name.clone(), value.replace("\r\n", "\n")))
        .collect();
    let field = |name: &str| lines.get(name).map_or("", |value| value.trim());
    let mut answers = serde_json::Map::new();
    let mut problem = None;
    for (key, _) in QUESTIONS {
        let answer = field(&format!("answer_{key}"));
        let evidence = field(&format!("evidence_{key}"));
        if answer.chars().count() > MAX_ANSWER_CHARS {
            problem = Some("An answer is at most 2000 characters.");
        }
        if !evidence.is_empty() && !is_link(evidence) {
            problem =
                Some("An evidence link is an http or https address of at most 500 characters.");
        }
        answers.insert(
            key.to_owned(),
            json!({ "answer": answer, "evidence": evidence }),
        );
    }
    let reviewer = field("reviewer");
    let due = due_date(field("due_on"));
    if reviewer.chars().count() > 100 || due.is_err() {
        problem = Some("Enter a reviewer of at most 100 characters and a date.");
    }
    if let Some(problem) = problem {
        let status = StatusCode::UNPROCESSABLE_ENTITY;
        let errors = vec![problem.to_owned()];
        return render_questionnaire(
            &state,
            &principal,
            &scope,
            (vendor_id, id),
            status,
            Some(&form),
            errors,
        )
        .await;
    }
    let answers = Value::Object(answers);
    let update = QuestionnaireUpdate {
        reviewer,
        due_on: due.unwrap_or_default(),
        completed: form.contains_key("completed"),
        answers: &answers,
    };
    let saved = vendors::save_questionnaire(
        &state.pool,
        scope.project().id,
        vendor_id,
        id,
        &update,
        principal.user_id(),
    )
    .await?;
    if !saved {
        return Ok(views::not_found(principal.page()));
    }
    Ok(flash::redirect(
        &format!(
            "{}/vendors/{vendor_id}/questionnaires/{id}",
            base_url(&scope)
        ),
        Flash::VendorSaved,
        state.config.cookie_secure,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dates_and_links_are_checked() {
        assert_eq!(due_date(""), Ok(None));
        assert_eq!(due_date("2028-02-29"), Ok(Some("2028-02-29")));
        for bad in [
            "2027-02-29",
            "2027-13-01",
            "tomorrow",
            "2027-1-1",
            "+027-01-01",
        ] {
            assert_eq!(due_date(bad), Err(()), "{bad}");
        }
        assert!(is_link("https://files.example/report.pdf"));
        for bad in [
            "javascript:alert(1)",
            "data:text/html,x",
            "//x",
            "https://a b",
        ] {
            assert!(!is_link(bad), "{bad}");
        }
    }
}
