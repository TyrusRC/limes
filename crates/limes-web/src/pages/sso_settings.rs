//! Administration: the single sign-on provider. Global administrators only.
//!
//! The client secret goes one way: it is read from the form, sealed, and stored. No view type has a field for it,
//! so no page can show it, and it is in no audit event or log line.

use askama::Template;
use axum::{
    extract::State,
    http::{HeaderMap, StatusCode, header},
    response::Response,
};
use limes_auth::{OidcError, OidcSettings, ProviderEndpoints};
use limes_config::{CALLBACK_PATH, ConfigError};
use limes_db::{
    oidc_providers::{self, Provider},
    record_audit_event, record_audit_event_with_detail,
};
use secrecy::{ExposeSecret, SecretString};
use serde::Deserialize;
use serde_json::json;

use crate::{
    AppState,
    error::AppError,
    extract::AppForm,
    flash::{self, Flash},
    policy::Principal,
    sso_config::{SECRET_CONTEXT, claims_of, config_of},
    views::{self, Page},
};

const PAGE_URL: &str = "/admin/sso";
const DEFAULT_LABEL: &str = "single sign-on";
const DEFAULT_SCOPES: &str = "email profile";
const MAX_LABEL_CHARS: usize = 100;
const MAX_SECRET_CHARS: usize = 1024;
const MAX_CLAIM_CHARS: usize = 200;
const MAX_LIST_CHARS: usize = 2000;
/// The longest target an audit event takes.
const MAX_AUDIT_TARGET_CHARS: usize = 300;

/// The form's text fields and checkboxes. Deliberately without `Debug`: it holds the secret.
#[derive(Deserialize, Default)]
#[serde(default)]
pub struct ProviderForm {
    enabled: Option<String>,
    display_name: String,
    issuer_url: String,
    client_id: String,
    client_secret: String,
    remove_secret: Option<String>,
    redirect_url: String,
    scopes: String,
    email_claim: String,
    name_claim: String,
    groups_claim: String,
    trust_email_claim: Option<String>,
    admin_groups: String,
    project_groups: String,
    allowed_email_domains: String,
    link_by_email: Option<String>,
    auto_provision: Option<String>,
    /// Set by a re-rendered page after a secret was typed: pages never echo it, so it has to be typed again.
    secret_pending: Option<String>,
}

impl ProviderForm {
    /// A secret was typed, now or before the page was re-rendered.
    fn secret_pending(&self) -> bool {
        self.secret_pending.is_some() || !self.client_secret.trim().is_empty()
    }

    /// The settings as they would be stored, without the secret and the endpoints.
    fn provider(&self) -> Provider {
        let text = |value: &str| value.trim().to_owned();
        Provider {
            version: 0,
            enabled: self.enabled.is_some(),
            display_name: text(&self.display_name),
            issuer_url: text(&self.issuer_url),
            client_id: text(&self.client_id),
            client_secret_sealed: None,
            redirect_url: text(&self.redirect_url),
            scopes: text(&self.scopes),
            email_claim: text(&self.email_claim),
            name_claim: text(&self.name_claim),
            groups_claim: text(&self.groups_claim),
            trust_email_claim: self.trust_email_claim.is_some(),
            admin_groups: text(&self.admin_groups),
            project_groups: text(&self.project_groups),
            allowed_email_domains: text(&self.allowed_email_domains),
            link_by_email: self.link_by_email.is_some(),
            auto_provision: self.auto_provision.is_some(),
            authorization_endpoint: String::new(),
            token_endpoint: String::new(),
            jwks_uri: String::new(),
            userinfo_endpoint: None,
        }
    }
}

#[derive(Template)]
#[template(path = "admin_sso.html")]
struct SsoPage {
    page: Page,
    fields: Provider,
    /// A provider is saved here, so the environment settings are not used.
    is_saved: bool,
    has_secret: bool,
    has_environment: bool,
    has_local_login: bool,
    secret_pending: bool,
    endpoints: Option<ProviderEndpoints>,
    errors: Vec<String>,
}

/// What a new provider starts with; the redirect URL is this server's own, as the browser names it.
fn blank(state: &AppState, headers: &HeaderMap) -> Provider {
    let scheme = if state.config.cookie_secure {
        "https"
    } else {
        "http"
    };
    let host = headers
        .get(header::HOST)
        .and_then(|host| host.to_str().ok())
        .unwrap_or_default();
    Provider {
        display_name: DEFAULT_LABEL.to_owned(),
        redirect_url: format!("{scheme}://{host}{CALLBACK_PATH}"),
        scopes: DEFAULT_SCOPES.to_owned(),
        ..ProviderForm::default().provider()
    }
}

fn endpoints_of(provider: &Provider) -> ProviderEndpoints {
    ProviderEndpoints {
        authorization: provider.authorization_endpoint.clone(),
        token: provider.token_endpoint.clone(),
        jwks: provider.jwks_uri.clone(),
        userinfo: provider.userinfo_endpoint.clone(),
    }
}

/// The page with `entered` (what the administrator typed) or else what is saved.
async fn render(
    state: &AppState,
    principal: &Principal,
    headers: &HeaderMap,
    status: StatusCode,
    entered: Option<&ProviderForm>,
    discovered: Option<ProviderEndpoints>,
    errors: Vec<String>,
) -> Result<Response, AppError> {
    let saved = oidc_providers::get(&state.pool).await?;
    let is_saved = saved.is_some();
    let has_secret = saved
        .as_ref()
        .is_some_and(|provider| provider.client_secret_sealed.is_some());
    let endpoints = discovered.or_else(|| saved.as_ref().map(endpoints_of));
    let mut fields = entered
        .map(ProviderForm::provider)
        .or(saved)
        .unwrap_or_else(|| blank(state, headers));
    fields.client_secret_sealed = None;
    Ok(views::render(
        status,
        &SsoPage {
            page: principal.page().at("sso"),
            fields,
            is_saved,
            has_secret,
            has_environment: state.sso.is_some(),
            has_local_login: state.has_local_login(),
            secret_pending: entered.is_some_and(ProviderForm::secret_pending),
            endpoints,
            errors,
        },
    ))
}

pub async fn show(
    State(state): State<AppState>,
    principal: Principal,
    headers: HeaderMap,
) -> Result<Response, AppError> {
    render(
        &state,
        &principal,
        &headers,
        StatusCode::OK,
        None,
        None,
        Vec::new(),
    )
    .await
}

/// The form field behind a setting's variable name.
fn field_label(variable: &str) -> &'static str {
    match variable {
        "LIMES_OIDC_ISSUER" => "Issuer URL",
        "LIMES_OIDC_CLIENT_ID" => "Client ID",
        "LIMES_OIDC_REDIRECT_URL" => "Redirect URL",
        "LIMES_OIDC_EXTRA_SCOPES" => "Scopes",
        "LIMES_OIDC_GROUPS_CLAIM" => "Groups claim",
        "LIMES_OIDC_ADMIN_GROUPS" => "Global admin groups",
        "LIMES_OIDC_PROJECT_GROUPS" => "Project groups",
        "LIMES_OIDC_ALLOWED_EMAIL_DOMAINS" => "Allowed email domains",
        _ => "Client secret",
    }
}

fn config_message(error: &ConfigError) -> String {
    match error {
        ConfigError::Missing("LIMES_OIDC_GROUPS_CLAIM") => {
            "Groups claim is required when groups are mapped.".to_owned()
        }
        ConfigError::Missing(name) => format!("{} is required.", field_label(name)),
        ConfigError::Invalid("LIMES_OIDC_GROUPS_CLAIM", reason) if reason.starts_with("needs") => {
            "A groups claim needs global admin groups or project groups.".to_owned()
        }
        ConfigError::Invalid(name, reason) => {
            format!("{} is not valid: {reason}.", field_label(name))
        }
        ConfigError::Placeholder(name) => {
            format!("{} is a placeholder value.", field_label(name))
        }
    }
}

/// Fixed texts only: nothing the provider sent is echoed.
fn discovery_message(error: &OidcError) -> String {
    match error {
        OidcError::Discovery(_) => "Discovery failed: the issuer did not answer with a usable \
             .well-known/openid-configuration document. It must be reachable over https at a public address, and \
             its \"issuer\" must be exactly the URL entered here."
            .to_owned(),
        other => format!("Discovery failed: {other}."),
    }
}

/// The length limits the loader of the environment settings does not have.
fn length_errors(provider: &Provider, secret: &str) -> Vec<String> {
    let mut errors = Vec::new();
    let label = &provider.display_name;
    if label.is_empty()
        || label.chars().count() > MAX_LABEL_CHARS
        || label.chars().any(char::is_control)
    {
        errors.push(format!(
            "Display name must have 1 to {MAX_LABEL_CHARS} characters."
        ));
    }
    if secret.chars().count() > MAX_SECRET_CHARS {
        errors.push(format!(
            "Client secret may have at most {MAX_SECRET_CHARS} characters."
        ));
    }
    for (name, claim) in [
        ("Email claim", &provider.email_claim),
        ("Name claim", &provider.name_claim),
    ] {
        if claim.chars().count() > MAX_CLAIM_CHARS || claim.chars().any(char::is_control) {
            errors.push(format!("{name} is too long or has control characters."));
        }
    }
    for (name, list) in [
        ("Scopes", &provider.scopes),
        ("Global admin groups", &provider.admin_groups),
        ("Project groups", &provider.project_groups),
        ("Allowed email domains", &provider.allowed_email_domains),
    ] {
        let limit = if name == "Scopes" {
            1000
        } else {
            MAX_LIST_CHARS
        };
        if list.chars().count() > limit {
            errors.push(format!("{name} may have at most {limit} characters."));
        }
    }
    errors
}

/// Discovery for the settings typed so far. The secret is not part of it.
fn discovery_settings(provider: &Provider) -> OidcSettings {
    OidcSettings {
        issuer: provider.issuer_url.clone(),
        client_id: provider.client_id.clone(),
        client_secret: None,
        redirect_url: provider.redirect_url.clone(),
        extra_scopes: Vec::new(),
        groups_claim: None,
        claims: claims_of(provider),
    }
}

/// Shows what the issuer publishes, without saving anything.
pub async fn discover(
    State(state): State<AppState>,
    principal: Principal,
    headers: HeaderMap,
    AppForm(form): AppForm<ProviderForm>,
) -> Result<Response, AppError> {
    let entered = form.provider();
    // Only the issuer matters here; the other two get values that pass the checks.
    let mut probe = blank(&state, &headers);
    probe.issuer_url.clone_from(&entered.issuer_url);
    probe.client_id = "discovery".to_owned();
    probe.redirect_url = format!("https://localhost{CALLBACK_PATH}");
    let result = match config_of(&probe, None) {
        Err(error) => Err(config_message(&error)),
        Ok(_) => state
            .connector
            .discover(discovery_settings(&probe))
            .await
            .map_err(|error| discovery_message(&error)),
    };
    let (status, endpoints, errors) = match result {
        Ok(endpoints) => (StatusCode::OK, Some(endpoints), Vec::new()),
        Err(error) => (StatusCode::UNPROCESSABLE_ENTITY, None, vec![error]),
    };
    render(
        &state,
        &principal,
        &headers,
        status,
        Some(&form),
        endpoints,
        errors,
    )
    .await
}

/// What the audit event says about a save.
struct Changes {
    secret: &'static str,
    /// Names of the changed settings that decide who gets access. Never values.
    fields: Vec<&'static str>,
}

/// Against the saved provider, or against an empty one when this is the first save.
fn access_changes(saved: Option<&Provider>, new: &Provider) -> Vec<&'static str> {
    let empty = ProviderForm::default().provider();
    let old = saved.unwrap_or(&empty);
    [
        ("client_id", old.client_id != new.client_id),
        ("admin_groups", old.admin_groups != new.admin_groups),
        ("project_groups", old.project_groups != new.project_groups),
        ("auto_provision", old.auto_provision != new.auto_provision),
        ("link_by_email", old.link_by_email != new.link_by_email),
        (
            "allowed_domains",
            old.allowed_email_domains != new.allowed_email_domains,
        ),
    ]
    .into_iter()
    .filter_map(|(name, changed)| changed.then_some(name))
    .collect()
}

/// Checks the form and the provider, and returns what to store with what changed.
async fn check(
    state: &AppState,
    form: &ProviderForm,
) -> Result<Result<(Provider, Changes), Vec<String>>, AppError> {
    let mut provider = form.provider();
    let typed = form.client_secret.trim();
    let mut errors = length_errors(&provider, typed);
    let secret = (!typed.is_empty()).then(|| SecretString::from(typed.to_owned()));
    let saved = oidc_providers::get(&state.pool).await?;
    let kept = saved
        .as_ref()
        .and_then(|saved| saved.client_secret_sealed.clone());

    let change = if secret.is_some() {
        "secret set"
    } else if kept.is_none() && form.secret_pending.is_some() {
        // Without this a typed secret lost in a re-render would silently make a public client.
        errors.push(
            "Enter the client secret again: it is never sent back to the page. For a public client, reload the \
             page first."
                .to_owned(),
        );
        "no secret"
    } else if form.remove_secret.is_some() || kept.is_none() {
        if kept.is_some() {
            "secret removed"
        } else {
            "no secret"
        }
    } else {
        // Otherwise whoever changes the issuer would have the stored secret sent to a server of their choice.
        if saved.as_ref().is_some_and(|saved| {
            saved.issuer_url != provider.issuer_url || saved.client_id != provider.client_id
        }) {
            errors.push(
                "Enter the client secret again: the stored one is only used with the same issuer URL and client ID."
                    .to_owned(),
            );
        }
        provider.client_secret_sealed = kept;
        "secret kept"
    };
    if !provider.enabled && !state.has_local_login() {
        errors.push(
            "Single sign-on cannot be turned off while password sign-in is off: nobody could sign in."
                .to_owned(),
        );
    }
    if let Err(error) = config_of(&provider, secret.as_ref()) {
        errors.push(config_message(&error));
    }
    if !errors.is_empty() {
        return Ok(Err(errors));
    }

    match state
        .connector
        .discover(discovery_settings(&provider))
        .await
    {
        Ok(endpoints) => {
            provider.authorization_endpoint = endpoints.authorization;
            provider.token_endpoint = endpoints.token;
            provider.jwks_uri = endpoints.jwks;
            provider.userinfo_endpoint = endpoints.userinfo;
        }
        Err(error) => return Ok(Err(vec![discovery_message(&error)])),
    }
    if let Some(secret) = secret {
        let secrets = state.secrets.as_ref().ok_or(AppError::Internal)?;
        let sealed = secrets
            .encrypt(secret.expose_secret().as_bytes(), SECRET_CONTEXT)
            .map_err(|_| AppError::Internal)?;
        provider.client_secret_sealed = Some(sealed);
    }
    let changes = Changes {
        secret: change,
        fields: access_changes(saved.as_ref(), &provider),
    };
    Ok(Ok((provider, changes)))
}

pub async fn save(
    State(state): State<AppState>,
    principal: Principal,
    headers: HeaderMap,
    AppForm(form): AppForm<ProviderForm>,
) -> Result<Response, AppError> {
    let (provider, changes) = match check(&state, &form).await? {
        Ok(checked) => checked,
        Err(errors) => {
            return render(
                &state,
                &principal,
                &headers,
                StatusCode::UNPROCESSABLE_ENTITY,
                Some(&form),
                None,
                errors,
            )
            .await;
        }
    };
    let status = if provider.enabled {
        "enabled"
    } else {
        "disabled"
    };
    let fields = if changes.fields.is_empty() {
        "none".to_owned()
    } else {
        changes.fields.join(" ")
    };
    // The issuer goes last: it is the part that may be cut off.
    let target: String = format!(
        "{status}, {}, changed: {fields}, {}",
        changes.secret, provider.issuer_url
    )
    .chars()
    .take(MAX_AUDIT_TARGET_CHARS)
    .collect();
    let mut transaction = state.pool.begin().await.map_err(limes_db::DbError::from)?;
    oidc_providers::save(&mut *transaction, &provider).await?;
    record_audit_event_with_detail(
        &mut *transaction,
        Some(principal.user_id()),
        None,
        "sso_provider_saved",
        &target,
        &json!({
            "enabled": provider.enabled,
            "issuer": provider.issuer_url,
            "client_secret": changes.secret,
            "changed": changes.fields,
            "auto_provision": provider.auto_provision,
            "link_by_email": provider.link_by_email,
            "allowed_email_domains": provider.allowed_email_domains,
            "admin_groups": provider.admin_groups,
            "project_groups": provider.project_groups,
        }),
    )
    .await?;
    transaction
        .commit()
        .await
        .map_err(limes_db::DbError::from)?;
    Ok(flash::redirect(
        PAGE_URL,
        Flash::SsoSaved,
        state.config.cookie_secure,
    ))
}

/// Forgets the saved provider and its secret; the environment settings apply again.
pub async fn remove(
    State(state): State<AppState>,
    principal: Principal,
) -> Result<Response, AppError> {
    let mut transaction = state.pool.begin().await.map_err(limes_db::DbError::from)?;
    if oidc_providers::delete(&mut *transaction).await? {
        record_audit_event(
            &mut *transaction,
            Some(principal.user_id()),
            None,
            "sso_provider_removed",
            "removed",
        )
        .await?;
    }
    transaction
        .commit()
        .await
        .map_err(limes_db::DbError::from)?;
    Ok(flash::redirect(
        PAGE_URL,
        Flash::SsoRemoved,
        state.config.cookie_secure,
    ))
}
