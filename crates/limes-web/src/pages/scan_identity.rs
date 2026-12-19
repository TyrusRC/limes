//! Settings: the scan identity (invariant 15). The User-Agent and plain headers are shown; a secret header value is
//! sealed on the way in and never rendered again: the page shows its name, that it is set and, for long values,
//! the last four characters. Admin only.

use askama::Template;
use axum::{
    extract::State,
    http::StatusCode,
    response::{IntoResponse, Redirect, Response},
};
use limes_db::{
    DbError, record_audit_event,
    scan_identity::{self, StoredValue},
};
use serde::Deserialize;

use super::support::base_url;
use crate::{
    AppState,
    error::AppError,
    extract::{AppForm, AppPath, AppQuery},
    flash::{self, Flash},
    policy::{Principal, ProjectScope},
    views::{self, Page, Section},
};

const KIND_PLAIN: &str = "plain";
const KIND_SECRET: &str = "secret";
/// Assets offered on the page, those with overrides first.
const MAX_OVERRIDE_TARGETS: i64 = 500;
const USER_AGENT_HEADER: &str = "User-Agent";

struct PlainRow {
    id: i64,
    name: String,
    value: String,
}

struct OverrideRow {
    asset_id: i64,
    value: String,
    header_count: i64,
}

struct SecretRow {
    id: i64,
    name: String,
    last4: String,
}

#[derive(Template)]
#[template(path = "scan_identity.html")]
struct IdentityPage {
    page: Page,
    base: String,
    user_agent: String,
    plain: Vec<PlainRow>,
    secret: Vec<SecretRow>,
    targets: Vec<OverrideRow>,
    can_seal: bool,
    errors: Vec<String>,
}

async fn render(
    state: &AppState,
    principal: &Principal,
    scope: &ProjectScope,
    status: StatusCode,
    errors: Vec<String>,
) -> Result<Response, AppError> {
    let view = scan_identity::project_view(&state.pool, scope.project().id).await?;
    let (plain, secret) = split_rows(view.headers);
    let targets =
        scan_identity::override_targets(&state.pool, scope.project().id, MAX_OVERRIDE_TARGETS)
            .await?
            .into_iter()
            .map(|target| OverrideRow {
                asset_id: target.asset_id,
                value: target.value,
                header_count: target.header_count,
            })
            .collect();
    Ok(views::render(
        status,
        &IdentityPage {
            page: principal.page_in(scope, Section::ScanIdentity),
            base: base_url(scope),
            user_agent: view.user_agent.unwrap_or_default(),
            plain,
            secret,
            targets,
            can_seal: state.secrets.is_some(),
            errors,
        },
    ))
}

fn split_rows(headers: Vec<scan_identity::HeaderView>) -> (Vec<PlainRow>, Vec<SecretRow>) {
    let mut plain = Vec::new();
    let mut secret = Vec::new();
    for header in headers {
        match header.plain_value {
            Some(value) => plain.push(PlainRow {
                id: header.id,
                name: header.name,
                value,
            }),
            None => secret.push(SecretRow {
                id: header.id,
                name: header.name,
                last4: header.last4.unwrap_or_default(),
            }),
        }
    }
    (plain, secret)
}

pub async fn page(
    State(state): State<AppState>,
    principal: Principal,
    scope: ProjectScope,
) -> Result<Response, AppError> {
    render(&state, &principal, &scope, StatusCode::OK, Vec::new()).await
}

#[derive(Deserialize)]
pub struct UserAgentForm {
    #[serde(default)]
    user_agent: String,
}

pub async fn save_user_agent(
    State(state): State<AppState>,
    principal: Principal,
    scope: ProjectScope,
    AppForm(form): AppForm<UserAgentForm>,
) -> Result<Response, AppError> {
    let user_agent = Some(form.user_agent.trim()).filter(|text| !text.is_empty());
    if user_agent.is_some_and(|text| !scan_identity::is_valid_user_agent(text)) {
        return render(
            &state,
            &principal,
            &scope,
            StatusCode::UNPROCESSABLE_ENTITY,
            vec![format!(
                "The User-Agent must be 1 to {} characters without control characters.",
                scan_identity::MAX_USER_AGENT_CHARS
            )],
        )
        .await;
    }
    let project_id = scope.project().id;
    scan_identity::set_user_agent(&state.pool, project_id, user_agent, principal.user_id()).await?;
    record_audit_event(
        &state.pool,
        Some(principal.user_id()),
        Some(project_id),
        "scan_identity_user_agent_set",
        if user_agent.is_some() {
            "set"
        } else {
            "cleared"
        },
    )
    .await?;
    Ok(saved(&state, &scope, Flash::IdentitySaved))
}

fn saved(state: &AppState, scope: &ProjectScope, notice: Flash) -> Response {
    flash::redirect(
        &format!("{}/scan-identity", base_url(scope)),
        notice,
        state.config.cookie_secure,
    )
}

#[derive(Deserialize)]
pub struct HeaderForm {
    name: String,
    kind: String,
    #[serde(default)]
    value: String,
}

/// What the form asked for, checked: the value is the secret itself for a secret header, so it is never echoed.
fn check_header(form: &HeaderForm, can_seal: bool) -> Result<(&str, bool), String> {
    let name = form.name.trim();
    if name.eq_ignore_ascii_case(USER_AGENT_HEADER) {
        return Err("Set the User-Agent in its own field.".to_owned());
    }
    if !scan_identity::is_valid_header_name(name) {
        return Err(
            "The header name may only use letters, digits and hyphens, and may not frame the request (Host, Content-Length...)."
                .to_owned(),
        );
    }
    match form.kind.as_str() {
        KIND_PLAIN if scan_identity::requires_secret(name) => Err(
            "A header that carries a credential (Authorization, Cookie, API keys, tokens...) must be saved as a secret."
                .to_owned(),
        ),
        KIND_PLAIN if scan_identity::is_valid_plain_value(&form.value) => Ok((name, false)),
        KIND_PLAIN => Err(format!(
            "A plain value must be 1 to {} characters without control characters.",
            scan_identity::MAX_PLAIN_VALUE_CHARS
        )),
        KIND_SECRET if !can_seal => Err(
            "Secret headers are unavailable: this instance has no usable secret key.".to_owned(),
        ),
        KIND_SECRET if scan_identity::is_valid_secret_value(&form.value) => Ok((name, true)),
        KIND_SECRET => Err(format!(
            "A secret value must be {} to {} characters without control characters.",
            scan_identity::MIN_SECRET_VALUE_CHARS,
            scan_identity::MAX_SECRET_VALUE_CHARS
        )),
        _ => Err("Choose plain or secret.".to_owned()),
    }
}

pub async fn save_header(
    State(state): State<AppState>,
    principal: Principal,
    scope: ProjectScope,
    AppForm(form): AppForm<HeaderForm>,
) -> Result<Response, AppError> {
    match store_header(&state, &principal, scope.project().id, None, &form).await? {
        Ok(()) => Ok(saved(&state, &scope, Flash::IdentitySaved)),
        Err(message) => {
            render(
                &state,
                &principal,
                &scope,
                StatusCode::UNPROCESSABLE_ENTITY,
                vec![message],
            )
            .await
        }
    }
}

/// Validates, seals and stores one header of the project (`asset_id` `None`) or of one asset's override, and
/// records the audit event. The inner `Err` is a message for the form; the value is never part of it.
async fn store_header(
    state: &AppState,
    principal: &Principal,
    project_id: i64,
    asset_id: Option<i64>,
    form: &HeaderForm,
) -> Result<Result<(), String>, AppError> {
    let (name, is_secret) = match check_header(form, state.secrets.is_some()) {
        Ok(checked) => checked,
        Err(message) => return Ok(Err(message)),
    };
    let mut transaction = state.pool.begin().await.map_err(DbError::from)?;
    let id =
        match scan_identity::find_header_id(&mut *transaction, project_id, asset_id, name).await? {
            Some(id) => id,
            None => scan_identity::reserve_header_id(&mut *transaction).await?,
        };
    let stored = match (is_secret, state.secrets.as_ref()) {
        (true, Some(secrets)) => {
            let sealed = secrets
                .encrypt(
                    form.value.as_bytes(),
                    &scan_identity::seal_context(project_id, id),
                )
                .map_err(|error| {
                    tracing::error!(%error, "sealing a scan identity header failed");
                    AppError::Internal
                })?
                .into_bytes();
            Some((sealed, scan_identity::tail_of(&form.value)))
        }
        _ => None,
    };
    let value = match &stored {
        Some((ciphertext, last4)) => StoredValue::Sealed {
            ciphertext,
            last4: last4.as_deref(),
        },
        None => StoredValue::Plain(&form.value),
    };
    let result = scan_identity::put_header(
        &mut transaction,
        project_id,
        asset_id,
        id,
        name,
        value,
        principal.user_id(),
    )
    .await;
    match result {
        Ok(()) => {}
        Err(DbError::Invalid) => {
            return Ok(Err(format!(
                "At most {} headers can be set here.",
                scan_identity::MAX_HEADERS_PER_SCOPE
            )));
        }
        Err(error) => return Err(error.into()),
    }
    transaction.commit().await.map_err(DbError::from)?;
    // Only the name is recorded: the value must never reach the audit trail.
    let target = match asset_id {
        Some(asset_id) => format!("asset {asset_id}: {name}"),
        None => name.to_owned(),
    };
    record_audit_event(
        &state.pool,
        Some(principal.user_id()),
        Some(project_id),
        match (asset_id.is_some(), is_secret) {
            (false, true) => "scan_identity_secret_header_set",
            (false, false) => "scan_identity_header_set",
            (true, true) => "scan_identity_override_secret_header_set",
            (true, false) => "scan_identity_override_header_set",
        },
        &target,
    )
    .await?;
    Ok(Ok(()))
}

#[derive(Template)]
#[template(path = "scan_identity_override.html")]
struct OverridePage {
    page: Page,
    base: String,
    asset_id: i64,
    asset_value: String,
    plain: Vec<PlainRow>,
    secret: Vec<SecretRow>,
    can_seal: bool,
    errors: Vec<String>,
}

#[derive(Deserialize)]
pub struct OverrideQuery {
    asset_id: i64,
}

async fn render_override(
    state: &AppState,
    principal: &Principal,
    scope: &ProjectScope,
    asset_id: i64,
    status: StatusCode,
    errors: Vec<String>,
) -> Result<Response, AppError> {
    let project_id = scope.project().id;
    let Some(asset) = limes_db::assets::find(&state.pool, project_id, asset_id).await? else {
        return Ok(views::not_found(principal.page()));
    };
    let (plain, secret) =
        split_rows(scan_identity::override_view(&state.pool, project_id, asset_id).await?);
    Ok(views::render(
        status,
        &OverridePage {
            page: principal.page_in(scope, Section::ScanIdentity),
            base: base_url(scope),
            asset_id,
            asset_value: asset.value,
            plain,
            secret,
            can_seal: state.secrets.is_some(),
            errors,
        },
    ))
}

pub async fn override_page(
    State(state): State<AppState>,
    principal: Principal,
    scope: ProjectScope,
    AppQuery(query): AppQuery<OverrideQuery>,
) -> Result<Response, AppError> {
    render_override(
        &state,
        &principal,
        &scope,
        query.asset_id,
        StatusCode::OK,
        Vec::new(),
    )
    .await
}

#[derive(Deserialize)]
pub struct OverrideHeaderForm {
    asset_id: i64,
    name: String,
    kind: String,
    #[serde(default)]
    value: String,
}

pub async fn save_override_header(
    State(state): State<AppState>,
    principal: Principal,
    scope: ProjectScope,
    AppForm(form): AppForm<OverrideHeaderForm>,
) -> Result<Response, AppError> {
    let project_id = scope.project().id;
    if limes_db::assets::find(&state.pool, project_id, form.asset_id)
        .await?
        .is_none()
    {
        return Ok(views::not_found(principal.page()));
    }
    let header = HeaderForm {
        name: form.name,
        kind: form.kind,
        value: form.value,
    };
    match store_header(&state, &principal, project_id, Some(form.asset_id), &header).await? {
        Ok(()) => Ok(override_saved(
            &state,
            &scope,
            form.asset_id,
            Flash::IdentitySaved,
        )),
        Err(message) => {
            render_override(
                &state,
                &principal,
                &scope,
                form.asset_id,
                StatusCode::UNPROCESSABLE_ENTITY,
                vec![message],
            )
            .await
        }
    }
}

fn override_saved(
    state: &AppState,
    scope: &ProjectScope,
    asset_id: i64,
    notice: Flash,
) -> Response {
    flash::redirect(
        &format!(
            "{}/scan-identity/override?asset_id={asset_id}",
            base_url(scope)
        ),
        notice,
        state.config.cookie_secure,
    )
}

#[derive(Deserialize)]
pub struct OverrideDeleteForm {
    asset_id: i64,
}

pub async fn delete_override_header(
    State(state): State<AppState>,
    principal: Principal,
    scope: ProjectScope,
    AppPath((_, header_id)): AppPath<(String, i64)>,
    AppForm(form): AppForm<OverrideDeleteForm>,
) -> Result<Response, AppError> {
    let project_id = scope.project().id;
    if scan_identity::delete_header(&state.pool, project_id, header_id).await? {
        record_audit_event(
            &state.pool,
            Some(principal.user_id()),
            Some(project_id),
            "scan_identity_override_header_removed",
            &header_id.to_string(),
        )
        .await?;
        return Ok(override_saved(
            &state,
            &scope,
            form.asset_id,
            Flash::IdentityHeaderDeleted,
        ));
    }
    Ok(Redirect::to(&format!("{}/scan-identity", base_url(&scope))).into_response())
}

pub async fn delete_header(
    State(state): State<AppState>,
    principal: Principal,
    scope: ProjectScope,
    AppPath((_, header_id)): AppPath<(String, i64)>,
) -> Result<Response, AppError> {
    let project_id = scope.project().id;
    if scan_identity::delete_header(&state.pool, project_id, header_id).await? {
        record_audit_event(
            &state.pool,
            Some(principal.user_id()),
            Some(project_id),
            "scan_identity_header_removed",
            &header_id.to_string(),
        )
        .await?;
        return Ok(saved(&state, &scope, Flash::IdentityHeaderDeleted));
    }
    Ok(Redirect::to(&format!("{}/scan-identity", base_url(&scope))).into_response())
}
