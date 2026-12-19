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
    extract::{AppForm, AppPath},
    flash::{self, Flash},
    policy::{Principal, ProjectScope},
    views::{self, Page, Section},
};

const KIND_PLAIN: &str = "plain";
const KIND_SECRET: &str = "secret";
const USER_AGENT_HEADER: &str = "User-Agent";

struct PlainRow {
    id: i64,
    name: String,
    value: String,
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
    let mut plain = Vec::new();
    let mut secret = Vec::new();
    for header in view.headers {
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
    Ok(views::render(
        status,
        &IdentityPage {
            page: principal.page_in(scope, Section::ScanIdentity),
            base: base_url(scope),
            user_agent: view.user_agent.unwrap_or_default(),
            plain,
            secret,
            can_seal: state.secrets.is_some(),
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
    let refuse = |message: String| {
        render(
            &state,
            &principal,
            &scope,
            StatusCode::UNPROCESSABLE_ENTITY,
            vec![message],
        )
    };
    let (name, is_secret) = match check_header(&form, state.secrets.is_some()) {
        Ok(checked) => checked,
        Err(message) => return refuse(message).await,
    };
    let project_id = scope.project().id;
    let mut transaction = state.pool.begin().await.map_err(DbError::from)?;
    let id = match scan_identity::find_header_id(&mut *transaction, project_id, None, name).await? {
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
        None,
        id,
        name,
        value,
        principal.user_id(),
    )
    .await;
    match result {
        Ok(()) => {}
        Err(DbError::Invalid) => {
            return refuse(format!(
                "A project can have at most {} headers.",
                scan_identity::MAX_HEADERS_PER_SCOPE
            ))
            .await;
        }
        Err(error) => return Err(error.into()),
    }
    transaction.commit().await.map_err(DbError::from)?;
    // Only the name is recorded: the value must never reach the audit trail.
    record_audit_event(
        &state.pool,
        Some(principal.user_id()),
        Some(project_id),
        if is_secret {
            "scan_identity_secret_header_set"
        } else {
            "scan_identity_header_set"
        },
        name,
    )
    .await?;
    Ok(saved(&state, &scope, Flash::IdentitySaved))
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
