//! Settings: alert integrations (where messages go) and alert rules (which events go where). Admin only.
//! Secrets are sealed on the way in and never rendered: the page shows "set" and the last four characters.

use askama::Template;
use axum::{
    extract::State,
    http::StatusCode,
    response::{IntoResponse, Redirect, Response},
};
use limes_db::{
    DbError,
    alerts::{self, EVENT_KINDS, IntegrationKind, NewRule},
    record_audit_event, record_audit_event_with_detail,
};
use serde::Deserialize;
use serde_json::{Value, json};

use super::support::{SortColumn, SortQuery, Sorter, base_url, choice, severity_label};
use crate::{
    AppState,
    error::AppError,
    extract::{AppForm, AppPath, AppQuery},
    filters,
    flash::{self, Flash},
    policy::{Principal, ProjectScope},
    views::{self, Page, Section},
};

const MAX_NAME_CHARS: usize = 100;
const SEVERITIES: [&str; 5] = ["0", "1", "2", "3", "4"];
const DIGEST_MODES: [&str; 2] = ["immediate", "daily"];
/// "Secret" only says whether one is set, so it is not sortable.
const INTEGRATION_SORT_COLUMNS: [SortColumn; 3] = [
    ("name", "ascending"),
    ("target", "ascending"),
    ("delivery", "ascending"),
];
const RULE_SORT_COLUMNS: [SortColumn; 6] = [
    ("name", "ascending"),
    ("severity", "descending"),
    ("events", "ascending"),
    ("destination", "ascending"),
    ("delivery", "ascending"),
    ("status", "descending"),
];

pub struct IntegrationRow {
    id: i64,
    kind: String,
    name: String,
    target: String,
    is_set: bool,
    last4: String,
    last_status: String,
    last_error: String,
}

#[derive(Template)]
#[template(path = "integrations.html")]
struct IntegrationsPage {
    page: Page,
    base: String,
    integrations: Vec<IntegrationRow>,
    /// Every kind with a line about it.
    kinds: Vec<(&'static str, &'static str)>,
    /// The kind the form is for; empty shows no form.
    kind: &'static str,
    name_value: String,
    url_value: String,
    project_key_value: String,
    issue_type_value: String,
    recipients_value: String,
    repository_value: String,
    project_value: String,
    area_path_value: String,
    /// The integration being edited; 0 when the form adds one.
    editing: i64,
    /// Where an edited webhook sends now (its full URL is never shown).
    current_host: String,
    sort: Sorter,
    errors: Vec<String>,
}

fn kind_hint(kind: IntegrationKind) -> &'static str {
    match kind {
        IntegrationKind::Teams => "A message in a channel, through a workflow webhook",
        IntegrationKind::Slack => "A message in a channel, through an incoming webhook",
        IntegrationKind::Email => "A mail to one or more addresses",
        IntegrationKind::Jira => "An issue in a project",
        IntegrationKind::Webhook => "A signed JSON request to your own endpoint",
        IntegrationKind::Github => "A GitHub issue for each new finding",
        IntegrationKind::Gitlab => "A GitLab issue for each new finding",
        IntegrationKind::AzureDevops => "An Azure DevOps work item for each new finding",
    }
}

/// The form of the page: its kind and the text to show again after a refusal. The secret is never shown again.
#[derive(Default)]
struct Draft {
    kind: Option<IntegrationKind>,
    name: String,
    url: String,
    project_key: String,
    issue_type: String,
    recipients: String,
    repository: String,
    project: String,
    area_path: String,
    editing: i64,
    current_host: String,
}

/// A short, non-secret description of where an integration sends: a host, a Jira site or the recipients.
fn target_of(kind: &str, config: &Value) -> String {
    let text = |key: &str| config.get(key).and_then(Value::as_str).unwrap_or_default();
    match kind {
        "webhook" => text("host").to_owned(),
        "jira" => format!("{} ({})", host_of(text("base_url")), text("project_key")),
        "github" | "gitlab" => format!("{}/{}", host_of(text("base_url")), text("repository")),
        "azure_devops" => format!(
            "{}/{}",
            text("base_url").trim_start_matches("https://"),
            text("project")
        ),
        "email" => config
            .get("recipients")
            .and_then(Value::as_array)
            .map(|list| {
                list.iter()
                    .filter_map(Value::as_str)
                    .collect::<Vec<_>>()
                    .join(", ")
            })
            .unwrap_or_default(),
        "teams" => "Teams workflow".to_owned(),
        _ => "hooks.slack.com".to_owned(),
    }
}

fn host_of(url: &str) -> String {
    url.split("://")
        .nth(1)
        .and_then(|rest| rest.split(['/', '?', '#']).next())
        .unwrap_or_default()
        .to_owned()
}

async fn render_integrations(
    state: &AppState,
    principal: &Principal,
    scope: &ProjectScope,
    (status, sort): (StatusCode, Option<&str>),
    draft: Draft,
    errors: Vec<String>,
) -> Result<Response, AppError> {
    let base = base_url(scope);
    let sort = Sorter::new(
        format!("{base}/integrations"),
        &INTEGRATION_SORT_COLUMNS,
        sort,
        vec![(
            "kind",
            draft.kind.map_or("", IntegrationKind::as_str).to_owned(),
        )],
    )?;
    let mut rows: Vec<IntegrationRow> = alerts::list_integrations(&state.pool, scope.project().id)
        .await?
        .into_iter()
        .map(|i| IntegrationRow {
            target: target_of(&i.kind, &i.config),
            id: i.id,
            kind: i.kind,
            name: i.name,
            is_set: i.is_set,
            last4: i.secret_last4.unwrap_or_default(),
            last_status: i.last_delivery_status.unwrap_or_default(),
            last_error: i.last_error_code.unwrap_or_default(),
        })
        .collect();
    match sort.current {
        "name" => rows.sort_by_cached_key(|row| row.name.to_lowercase()),
        "target" => rows.sort_by_cached_key(|row| row.target.to_lowercase()),
        "delivery" => rows.sort_by(|a, b| a.last_status.cmp(&b.last_status)),
        _ => {}
    }
    Ok(views::render(
        status,
        &IntegrationsPage {
            page: principal.page_in(scope, Section::Integrations),
            base,
            sort,
            integrations: rows,
            kinds: IntegrationKind::ALL
                .iter()
                .map(|kind| (kind.as_str(), kind_hint(*kind)))
                .collect(),
            kind: draft.kind.map_or("", IntegrationKind::as_str),
            name_value: draft.name,
            url_value: draft.url,
            project_key_value: draft.project_key,
            issue_type_value: draft.issue_type,
            recipients_value: draft.recipients,
            repository_value: draft.repository,
            project_value: draft.project,
            area_path_value: draft.area_path,
            editing: draft.editing,
            current_host: draft.current_host,
            errors,
        },
    ))
}

pub async fn integrations(
    State(state): State<AppState>,
    principal: Principal,
    scope: ProjectScope,
    AppQuery(query): AppQuery<IntegrationQuery>,
) -> Result<Response, AppError> {
    let kind = match query.kind.as_deref() {
        None | Some("") => None,
        Some(text) => Some(
            IntegrationKind::parse(text).ok_or(AppError::BadRequest(StatusCode::BAD_REQUEST))?,
        ),
    };
    let draft = Draft {
        kind,
        ..Draft::default()
    };
    render_integrations(
        &state,
        &principal,
        &scope,
        (StatusCode::OK, query.sort.as_deref()),
        draft,
        Vec::new(),
    )
    .await
}

#[derive(Deserialize, Default)]
pub struct IntegrationQuery {
    /// Shows the form for this kind.
    kind: Option<String>,
    sort: Option<String>,
}

#[derive(Deserialize)]
pub struct NewIntegration {
    kind: String,
    name: String,
    #[serde(default)]
    url: String,
    #[serde(default)]
    project_key: String,
    #[serde(default)]
    issue_type: String,
    #[serde(default)]
    recipients: String,
    #[serde(default)]
    repository: String,
    #[serde(default)]
    project: String,
    #[serde(default)]
    area_path: String,
    #[serde(default)]
    secret: String,
}

/// The settings of the form as [`limes_notify::validate_config`] reads them.
fn raw_config(kind: IntegrationKind, form: &NewIntegration) -> Value {
    match kind {
        IntegrationKind::Webhook => json!({ "url": form.url }),
        IntegrationKind::Slack | IntegrationKind::Teams => json!({}),
        IntegrationKind::Jira => {
            json!({ "base_url": form.url, "project_key": form.project_key.trim(), "issue_type": form.issue_type })
        }
        IntegrationKind::Email => {
            let list: Vec<&str> = form
                .recipients
                .split(',')
                .map(str::trim)
                .filter(|r| !r.is_empty())
                .collect();
            json!({ "recipients": list })
        }
        IntegrationKind::Github | IntegrationKind::Gitlab => {
            json!({ "base_url": form.url, "repository": form.repository })
        }
        IntegrationKind::AzureDevops => json!({
            "base_url": form.url,
            "project": form.project,
            "work_item_type": form.issue_type,
            "area_path": form.area_path,
        }),
    }
}

/// The draft that shows a submitted form again, without its secret.
fn submitted(kind: Option<IntegrationKind>, form: &NewIntegration) -> Draft {
    Draft {
        kind,
        name: form.name.clone(),
        url: form.url.clone(),
        project_key: form.project_key.clone(),
        issue_type: form.issue_type.clone(),
        recipients: form.recipients.clone(),
        repository: form.repository.clone(),
        project: form.project.clone(),
        area_path: form.area_path.clone(),
        ..Draft::default()
    }
}

fn clean_name(name: &str) -> Option<&str> {
    let name = name.trim();
    let is_valid =
        (1..=MAX_NAME_CHARS).contains(&name.chars().count()) && !name.chars().any(char::is_control);
    is_valid.then_some(name)
}

pub async fn create_integration(
    State(state): State<AppState>,
    principal: Principal,
    scope: ProjectScope,
    AppForm(form): AppForm<NewIntegration>,
) -> Result<Response, AppError> {
    let problem = |message: &str| vec![message.to_owned()];
    let refuse = |errors: Vec<String>| {
        render_integrations(
            &state,
            &principal,
            &scope,
            (StatusCode::UNPROCESSABLE_ENTITY, None),
            submitted(IntegrationKind::parse(&form.kind), &form),
            errors,
        )
    };
    let Some(kind) = IntegrationKind::parse(&form.kind) else {
        return refuse(problem("Choose one of the listed kinds.")).await;
    };
    let Some(name) = clean_name(&form.name) else {
        return refuse(problem(
            "Give the integration a name of up to 100 characters.",
        ))
        .await;
    };
    let config = match limes_notify::validate_config(kind, &raw_config(kind, &form)) {
        Ok(config) => config,
        Err(message) => return refuse(problem(message)).await,
    };
    let secret = Some(form.secret.trim()).filter(|s| !s.is_empty());
    if let Err(message) = limes_notify::validate_secret(kind, secret) {
        return refuse(problem(message)).await;
    }
    // What is stored in the plain config, what is sealed, and which text may show its tail (only a long signing
    // secret does; capability URLs and API tokens never do).
    let (config, sealed_text, tail_source) = match (kind, secret) {
        (IntegrationKind::Webhook, Some(signing)) => {
            match limes_notify::webhook_storage(&config, signing) {
                Ok((plain, sealed)) => (plain, Some(sealed), Some(signing)),
                Err(message) => return refuse(problem(message)).await,
            }
        }
        (_, secret) => (config, secret.map(str::to_owned), None),
    };
    if sealed_text.is_some() && state.secrets.is_none() {
        tracing::error!("an integration secret was submitted but no secret box is configured");
        return Err(AppError::Internal);
    }
    let project_id = scope.project().id;
    let mut transaction = state.pool.begin().await.map_err(DbError::from)?;
    let created = alerts::create_integration(
        &mut transaction,
        project_id,
        kind,
        name,
        &config,
        principal.user_id(),
    )
    .await;
    let id = match created {
        Ok(id) => id,
        Err(DbError::Conflict) => {
            return refuse(problem("An integration with that name already exists.")).await;
        }
        Err(DbError::Invalid) => {
            return refuse(problem("This project has reached its integration limit.")).await;
        }
        Err(error) => return Err(error.into()),
    };
    if let (Some(text), Some(secrets)) = (sealed_text.as_deref(), state.secrets.as_ref()) {
        let (sealed, tail) = limes_notify::seal_secret(secrets, project_id, id, text, tail_source)
            .map_err(|error| {
                tracing::error!(%error, "sealing an integration secret failed");
                AppError::Internal
            })?;
        alerts::set_integration_secret(&mut transaction, project_id, id, &sealed, tail.as_deref())
            .await?;
    }
    transaction.commit().await.map_err(DbError::from)?;
    record_audit_event_with_detail(
        &state.pool,
        Some(principal.user_id()),
        Some(project_id),
        "alert_integration_created",
        &format!("{id}:{}", kind.as_str()),
        &json!({"name": name, "kind": kind.as_str()}),
    )
    .await?;
    Ok(flash::redirect(
        &format!("{}/integrations", base_url(&scope)),
        Flash::IntegrationSaved,
        state.config.cookie_secure,
    ))
}

/// The form to change an integration, filled with everything but its secret.
pub async fn edit_integration(
    State(state): State<AppState>,
    principal: Principal,
    scope: ProjectScope,
    AppPath((_, integration_id)): AppPath<(String, i64)>,
) -> Result<Response, AppError> {
    let found = alerts::list_integrations(&state.pool, scope.project().id)
        .await?
        .into_iter()
        .find(|i| i.id == integration_id);
    let Some((found, kind)) =
        found.and_then(|i| IntegrationKind::parse(&i.kind).map(|kind| (i, kind)))
    else {
        return Ok(views::not_found(principal.page()));
    };
    let text = |key: &str| {
        found
            .config
            .get(key)
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned()
    };
    let draft = Draft {
        kind: Some(kind),
        name: found.name.clone(),
        url: text("base_url"),
        project_key: text("project_key"),
        issue_type: if kind == IntegrationKind::AzureDevops {
            text("work_item_type")
        } else {
            text("issue_type")
        },
        project: text("project"),
        area_path: text("area_path"),
        recipients: if kind == IntegrationKind::Email {
            target_of(&found.kind, &found.config)
        } else {
            String::new()
        },
        repository: text("repository"),
        editing: integration_id,
        current_host: text("host"),
    };
    render_integrations(
        &state,
        &principal,
        &scope,
        (StatusCode::OK, None),
        draft,
        Vec::new(),
    )
    .await
}

/// Where the stored secret is sent: changing it asks for the secret again.
fn destination(config: &Value) -> [Option<&Value>; 4] {
    ["base_url", "project_key", "repository", "project"].map(|key| config.get(key))
}

/// What an edit stores: the plain settings and, when it changes, the text to seal with the text for its tail.
struct Change {
    config: Value,
    secret: Option<(String, Option<String>)>,
    /// Messages go somewhere else from now on.
    is_moved: bool,
}

fn plan_change(
    kind: IntegrationKind,
    stored: &alerts::StoredIntegration,
    form: &NewIntegration,
    open: impl Fn() -> Option<Value>,
) -> Result<Change, &'static str> {
    let secret = Some(form.secret.trim()).filter(|s| !s.is_empty());
    let keep = Change {
        config: stored.config.clone(),
        secret: None,
        is_moved: false,
    };
    if kind == IntegrationKind::Webhook {
        let url = Some(form.url.trim()).filter(|u| !u.is_empty());
        if url.is_none() && secret.is_none() {
            return Ok(keep);
        }
        // The URL and the signing secret are sealed together, so the one not typed is read back.
        let old = open();
        let old = |key: &str| {
            old.as_ref()
                .and_then(|v| v.get(key))
                .and_then(Value::as_str)
        };
        let url = url
            .or_else(|| old("url"))
            .ok_or("Enter the endpoint URL.")?;
        let is_moved = old("url") != Some(url);
        if secret.is_none() {
            // The same URL typed again changes nothing.
            return if is_moved {
                Err("Enter the signing secret again: the endpoint changes.")
            } else {
                Ok(keep)
            };
        }
        let signing = secret
            .or_else(|| old("signing_secret"))
            .ok_or("Enter the signing secret.")?;
        let config = limes_notify::validate_config(kind, &json!({ "url": url }))?;
        limes_notify::validate_secret(kind, Some(signing))?;
        let (config, sealed) = limes_notify::webhook_storage(&config, signing)?;
        return Ok(Change {
            config,
            secret: Some((sealed, Some(signing.to_owned()))),
            is_moved,
        });
    }
    let config = limes_notify::validate_config(kind, &raw_config(kind, form))?;
    let is_moved = destination(&config) != destination(&stored.config)
        || config.get("recipients") != stored.config.get("recipients");
    if secret.is_none() {
        if destination(&config) != destination(&stored.config) {
            return Err("Enter the secret again: the destination changes.");
        }
        return Ok(Change {
            config,
            secret: None,
            is_moved,
        });
    }
    limes_notify::validate_secret(kind, secret)?;
    Ok(Change {
        config,
        secret: secret.map(|text| (text.to_owned(), None)),
        is_moved,
    })
}

pub async fn update_integration(
    State(state): State<AppState>,
    principal: Principal,
    scope: ProjectScope,
    AppPath((_, integration_id)): AppPath<(String, i64)>,
    AppForm(form): AppForm<NewIntegration>,
) -> Result<Response, AppError> {
    let project_id = scope.project().id;
    let mut transaction = state.pool.begin().await.map_err(DbError::from)?;
    let stored =
        alerts::integration_for_update(&mut transaction, project_id, integration_id).await?;
    let Some((stored, kind)) =
        stored.and_then(|s| IntegrationKind::parse(&s.kind).map(|kind| (s, kind)))
    else {
        return Ok(views::not_found(principal.page()));
    };
    let refuse = |message: &str| {
        let mut draft = submitted(Some(kind), &form);
        draft.editing = integration_id;
        if kind == IntegrationKind::Webhook {
            draft.current_host = target_of(&stored.kind, &stored.config);
        }
        render_integrations(
            &state,
            &principal,
            &scope,
            (StatusCode::UNPROCESSABLE_ENTITY, None),
            draft,
            vec![message.to_owned()],
        )
    };
    let Some(name) = clean_name(&form.name) else {
        drop(transaction);
        return refuse("Give the integration a name of up to 100 characters.").await;
    };
    let open = || {
        let sealed = std::str::from_utf8(stored.secret.as_deref()?).ok()?;
        let bytes = state
            .secrets
            .as_ref()?
            .decrypt(
                sealed,
                &limes_notify::secret_context(project_id, integration_id),
            )
            .ok()?;
        serde_json::from_slice(&bytes).ok()
    };
    let change = match plan_change(kind, &stored, &form, open) {
        Ok(change) => change,
        Err(message) => {
            drop(transaction);
            return refuse(message).await;
        }
    };
    match alerts::update_integration(
        &mut transaction,
        project_id,
        integration_id,
        name,
        &change.config,
    )
    .await
    {
        Ok(()) => {}
        Err(DbError::Conflict) => {
            drop(transaction);
            return refuse("An integration with that name already exists.").await;
        }
        Err(error) => return Err(error.into()),
    }
    if let Some((text, tail_source)) = &change.secret {
        let Some(secrets) = state.secrets.as_ref() else {
            tracing::error!("an integration secret was submitted but no secret box is configured");
            return Err(AppError::Internal);
        };
        let (sealed, tail) = limes_notify::seal_secret(
            secrets,
            project_id,
            integration_id,
            text,
            tail_source.as_deref(),
        )
        .map_err(|error| {
            tracing::error!(%error, "sealing an integration secret failed");
            AppError::Internal
        })?;
        alerts::set_integration_secret(
            &mut transaction,
            project_id,
            integration_id,
            &sealed,
            tail.as_deref(),
        )
        .await?;
    }
    // What changed, never the address or the secret themselves.
    let moved = if change.is_moved { ":destination" } else { "" };
    let changed = if change.secret.is_some() {
        ":secret"
    } else {
        ""
    };
    record_audit_event_with_detail(
        &mut *transaction,
        Some(principal.user_id()),
        Some(project_id),
        "alert_integration_updated",
        &format!("{integration_id}:{}{moved}{changed}", kind.as_str()),
        &json!({
            "kind": kind.as_str(),
            "name": {"from": stored.name, "to": name},
            "destination_changed": change.is_moved,
            "secret_changed": change.secret.is_some(),
        }),
    )
    .await?;
    transaction.commit().await.map_err(DbError::from)?;
    Ok(flash::redirect(
        &format!("{}/integrations", base_url(&scope)),
        Flash::IntegrationSaved,
        state.config.cookie_secure,
    ))
}

pub async fn test_integration(
    State(state): State<AppState>,
    scope: ProjectScope,
    AppPath((_, integration_id)): AppPath<(String, i64)>,
) -> Result<Response, AppError> {
    let mut transaction = state.pool.begin().await.map_err(DbError::from)?;
    let outcome =
        alerts::enqueue_test_delivery(&mut transaction, scope.project().id, integration_id).await?;
    transaction.commit().await.map_err(DbError::from)?;
    let target = format!("{}/integrations", base_url(&scope));
    let secure = state.config.cookie_secure;
    Ok(match outcome {
        alerts::TestQueued::Queued => flash::redirect(&target, Flash::TestQueued, secure),
        alerts::TestQueued::RateLimited => flash::redirect(&target, Flash::TestRateLimited, secure),
        alerts::TestQueued::NotFound => Redirect::to(&target).into_response(),
    })
}

pub async fn delete_integration(
    State(state): State<AppState>,
    principal: Principal,
    scope: ProjectScope,
    AppPath((_, integration_id)): AppPath<(String, i64)>,
) -> Result<Response, AppError> {
    let project_id = scope.project().id;
    let target = format!("{}/integrations", base_url(&scope));
    if alerts::delete_integration(&state.pool, project_id, integration_id).await? {
        record_audit_event(
            &state.pool,
            Some(principal.user_id()),
            Some(project_id),
            "alert_integration_deleted",
            &integration_id.to_string(),
        )
        .await?;
        return Ok(flash::redirect(
            &target,
            Flash::IntegrationDeleted,
            state.config.cookie_secure,
        ));
    }
    Ok(Redirect::to(&target).into_response())
}

pub struct RuleRow {
    id: i64,
    name: String,
    min_severity: &'static str,
    kinds: String,
    destination: String,
    digest: String,
    is_enabled: bool,
}

pub struct IntegrationChoice {
    id: i64,
    name: String,
}

#[derive(Template)]
#[template(path = "alert_rules.html")]
struct RulesPage {
    page: Page,
    base: String,
    rules: Vec<RuleRow>,
    integrations: Vec<IntegrationChoice>,
    event_kinds: &'static [&'static str],
    sort: Sorter,
    errors: Vec<String>,
}

async fn render_rules(
    state: &AppState,
    principal: &Principal,
    scope: &ProjectScope,
    (status, sort): (StatusCode, Option<&str>),
    errors: Vec<String>,
) -> Result<Response, AppError> {
    let project_id = scope.project().id;
    let base = base_url(scope);
    let sort = Sorter::new(
        format!("{base}/alert-rules"),
        &RULE_SORT_COLUMNS,
        sort,
        Vec::new(),
    )?;
    let mut found = alerts::list_rules(&state.pool, project_id).await?;
    if sort.current == "severity" {
        found.sort_by_key(|rule| std::cmp::Reverse(rule.min_severity));
    }
    let mut rules: Vec<RuleRow> = found
        .into_iter()
        .map(|r| RuleRow {
            id: r.id,
            name: r.name,
            min_severity: severity_label(r.min_severity),
            kinds: kinds_text(&r.event_kinds),
            destination: r
                .integration_name
                .unwrap_or_else(|| "In-app notifications".to_owned()),
            digest: r.digest_mode,
            is_enabled: r.enabled,
        })
        .collect();
    match sort.current {
        "name" => rules.sort_by_cached_key(|rule| rule.name.to_lowercase()),
        "events" => rules.sort_by_cached_key(|rule| rule.kinds.to_lowercase()),
        "destination" => rules.sort_by_cached_key(|rule| rule.destination.to_lowercase()),
        "delivery" => rules.sort_by(|a, b| a.digest.cmp(&b.digest)),
        "status" => rules.sort_by_key(|rule| !rule.is_enabled),
        _ => {}
    }
    let integrations = alerts::list_integrations(&state.pool, project_id)
        .await?
        .into_iter()
        .map(|i| IntegrationChoice {
            id: i.id,
            name: i.name,
        })
        .collect();
    Ok(views::render(
        status,
        &RulesPage {
            page: principal.page_in(scope, Section::AlertRules),
            base,
            sort,
            rules,
            integrations,
            event_kinds: &EVENT_KINDS,
            errors,
        },
    ))
}

pub async fn rules(
    State(state): State<AppState>,
    principal: Principal,
    scope: ProjectScope,
    AppQuery(query): AppQuery<SortQuery>,
) -> Result<Response, AppError> {
    render_rules(
        &state,
        &principal,
        &scope,
        (StatusCode::OK, query.sort.as_deref()),
        Vec::new(),
    )
    .await
}

#[derive(Default)]
struct NewRuleForm {
    name: String,
    min_severity: String,
    event_kinds: Vec<String>,
    integration_id: String,
    digest_mode: String,
}

impl NewRuleForm {
    /// Read from the pairs of the form, because `event_kinds` repeats: one per ticked box.
    fn read(pairs: Vec<(String, String)>) -> Self {
        let mut form = Self::default();
        for (name, value) in pairs {
            match name.as_str() {
                "name" => form.name = value,
                "min_severity" => form.min_severity = value,
                "event_kinds" => form.event_kinds.push(value),
                "integration_id" => form.integration_id = value,
                "digest_mode" => form.digest_mode = value,
                _ => {}
            }
        }
        form
    }
}

/// What a rule reacts to, in words. A kind that Limes does not write is named, because such a rule stays silent.
fn kinds_text(kinds: &[String]) -> String {
    if kinds.is_empty() {
        return "All".to_owned();
    }
    let texts: Vec<String> = kinds
        .iter()
        .map(|kind| {
            if EVENT_KINDS.contains(&kind.as_str()) {
                filters::words(kind)
            } else {
                format!("{kind} (unknown, never matches)")
            }
        })
        .collect();
    texts.join(", ")
}

async fn audit_rule(
    state: &AppState,
    principal: &Principal,
    project_id: i64,
    action: &str,
    rule_id: i64,
) -> Result<(), AppError> {
    record_audit_event(
        &state.pool,
        Some(principal.user_id()),
        Some(project_id),
        action,
        &rule_id.to_string(),
    )
    .await?;
    Ok(())
}

pub async fn create_rule(
    State(state): State<AppState>,
    principal: Principal,
    scope: ProjectScope,
    AppForm(pairs): AppForm<Vec<(String, String)>>,
) -> Result<Response, AppError> {
    let form = NewRuleForm::read(pairs);
    let refuse = |message: &str| {
        render_rules(
            &state,
            &principal,
            &scope,
            (StatusCode::UNPROCESSABLE_ENTITY, None),
            vec![message.to_owned()],
        )
    };
    let Some(name) = clean_name(&form.name) else {
        return refuse("Give the rule a name of up to 100 characters.").await;
    };
    let Ok(Some(min_severity)) = choice(Some(form.min_severity.as_str()), &SEVERITIES) else {
        return refuse("Choose a minimum severity from the list.").await;
    };
    let Ok(digest_mode) = choice(Some(form.digest_mode.as_str()), &DIGEST_MODES) else {
        return refuse("Choose immediate or daily.").await;
    };
    let digest_mode = digest_mode.unwrap_or("immediate");
    let is_known = |kind: &String| EVENT_KINDS.contains(&kind.as_str());
    if !form.event_kinds.iter().all(is_known) {
        return refuse("Choose the events from the list.").await;
    }
    let kinds: Vec<String> = EVENT_KINDS
        .iter()
        .filter(|kind| form.event_kinds.iter().any(|chosen| chosen == *kind))
        .map(|kind| (*kind).to_owned())
        .collect();
    let integration_id = match form.integration_id.trim() {
        "" => None,
        text => match text.parse::<i64>() {
            Ok(id) => Some(id),
            Err(_) => return refuse("Choose a destination from the list.").await,
        },
    };
    if integration_id.is_none() && digest_mode == "daily" {
        return refuse("A daily digest needs an integration; in-app notifications are immediate.")
            .await;
    }
    if digest_mode == "daily" {
        let is_tracker = alerts::list_integrations(&state.pool, scope.project().id)
            .await?
            .iter()
            .any(|i| {
                Some(i.id) == integration_id
                    && IntegrationKind::parse(&i.kind).is_some_and(IntegrationKind::is_tracker)
            });
        if is_tracker {
            return refuse("Issue trackers open one issue per finding: choose immediate.").await;
        }
    }
    let rule = NewRule {
        name,
        min_severity: min_severity.parse().unwrap_or(0),
        event_kinds: &kinds,
        integration_id,
        digest_mode,
    };
    let project_id = scope.project().id;
    match alerts::create_rule(&state.pool, project_id, &rule, principal.user_id()).await {
        Ok(rule_id) => {
            audit_rule(
                &state,
                &principal,
                project_id,
                "alert_rule_created",
                rule_id,
            )
            .await?;
        }
        Err(DbError::Invalid) => {
            return refuse(
                "That destination does not exist in this project, or the rule limit is reached.",
            )
            .await;
        }
        Err(error) => return Err(error.into()),
    }
    Ok(flash::redirect(
        &format!("{}/alert-rules", base_url(&scope)),
        Flash::RuleSaved,
        state.config.cookie_secure,
    ))
}

pub async fn toggle_rule(
    State(state): State<AppState>,
    principal: Principal,
    scope: ProjectScope,
    AppPath((_, rule_id)): AppPath<(String, i64)>,
) -> Result<Response, AppError> {
    let project_id = scope.project().id;
    let target = format!("{}/alert-rules", base_url(&scope));
    let current = alerts::list_rules(&state.pool, project_id)
        .await?
        .into_iter()
        .find(|r| r.id == rule_id);
    let Some(current) = current else {
        return Ok(Redirect::to(&target).into_response());
    };
    if alerts::set_rule_enabled(&state.pool, project_id, rule_id, !current.enabled).await? {
        let action = if current.enabled {
            "alert_rule_disabled"
        } else {
            "alert_rule_enabled"
        };
        audit_rule(&state, &principal, project_id, action, rule_id).await?;
    }
    Ok(flash::redirect(
        &target,
        Flash::RuleChanged,
        state.config.cookie_secure,
    ))
}

pub async fn delete_rule(
    State(state): State<AppState>,
    principal: Principal,
    scope: ProjectScope,
    AppPath((_, rule_id)): AppPath<(String, i64)>,
) -> Result<Response, AppError> {
    let target = format!("{}/alert-rules", base_url(&scope));
    let project_id = scope.project().id;
    if alerts::delete_rule(&state.pool, project_id, rule_id).await? {
        audit_rule(
            &state,
            &principal,
            project_id,
            "alert_rule_deleted",
            rule_id,
        )
        .await?;
        return Ok(flash::redirect(
            &target,
            Flash::RuleDeleted,
            state.config.cookie_secure,
        ));
    }
    Ok(Redirect::to(&target).into_response())
}
