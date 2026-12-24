//! Administration: the SIEM export destination. Global administrators only.
//!
//! The token or client secret goes one way: it is read from the form, sealed, and stored. No view type has a field
//! for it, and it is in no audit event or log line.

use askama::Template;
use axum::{extract::State, http::StatusCode, response::Response};
use limes_db::{record_audit_event, siem};
use limes_notify::{SIEM_SECRET_CONTEXT, validate_siem_config, validate_siem_secret};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::{
    AppState,
    error::AppError,
    extract::AppForm,
    flash::{self, Flash},
    policy::Principal,
    views::{self, Page},
};

const PAGE_URL: &str = "/admin/siem";

/// Deliberately without `Debug`: it holds the secret.
#[derive(Deserialize, Default)]
#[serde(default)]
pub struct SiemForm {
    kind: String,
    url: String,
    endpoint: String,
    tenant_id: String,
    client_id: String,
    dcr_id: String,
    stream: String,
    secret: String,
}

#[derive(Template)]
#[template(path = "admin_siem.html")]
struct SiemPage {
    page: Page,
    /// The fields shown; the secret is always empty.
    fields: SiemForm,
    is_saved: bool,
    pending: i64,
    last_sent_at: String,
    last_error: String,
    rejected: i64,
    dropped: i64,
    errors: Vec<String>,
}

async fn render(
    state: &AppState,
    principal: &Principal,
    status: StatusCode,
    entered: Option<SiemForm>,
    errors: Vec<String>,
) -> Result<Response, AppError> {
    let saved = siem::get(&state.pool).await?;
    let mut fields = entered.unwrap_or_else(|| {
        let text = |key: &str| {
            saved
                .as_ref()
                .and_then(|export| export.config.get(key))
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned()
        };
        SiemForm {
            kind: saved
                .as_ref()
                .map_or_else(|| "hec".to_owned(), |export| export.kind.clone()),
            url: text("url"),
            endpoint: text("endpoint"),
            tenant_id: text("tenant_id"),
            client_id: text("client_id"),
            dcr_id: text("dcr_id"),
            stream: text("stream"),
            secret: String::new(),
        }
    });
    fields.secret.clear();
    Ok(views::render(
        status,
        &SiemPage {
            page: principal.page().at("siem"),
            fields,
            is_saved: saved.is_some(),
            pending: siem::pending(&state.pool).await?,
            last_sent_at: saved
                .as_ref()
                .and_then(|export| export.last_sent_at.clone())
                .unwrap_or_default(),
            rejected: saved.as_ref().map_or(0, |export| export.rejected),
            dropped: saved.as_ref().map_or(0, |export| export.dropped),
            last_error: saved
                .and_then(|export| export.last_error_code)
                .unwrap_or_default(),
            errors,
        },
    ))
}

pub async fn show(
    State(state): State<AppState>,
    principal: Principal,
) -> Result<Response, AppError> {
    render(&state, &principal, StatusCode::OK, None, Vec::new()).await
}

pub async fn save(
    State(state): State<AppState>,
    principal: Principal,
    AppForm(form): AppForm<SiemForm>,
) -> Result<Response, AppError> {
    let entered = json!({
        "url": form.url, "endpoint": form.endpoint, "tenant_id": form.tenant_id,
        "client_id": form.client_id, "dcr_id": form.dcr_id, "stream": form.stream,
    });
    // The secret is asked for on every save, so a stored one can never be redirected to another destination.
    let secret = form.secret.trim().to_owned();
    let checked = validate_siem_config(&form.kind, &entered)
        .and_then(|config| validate_siem_secret(&secret).map(|()| config));
    let checked = match (&state.secrets, checked) {
        (None, _) => Err("The server has no secret key, so the secret cannot be stored."),
        (Some(secrets), Ok(config)) => Ok((secrets, config)),
        (Some(_), Err(error)) => Err(error),
    };
    let (secrets, config) = match checked {
        Ok(checked) => checked,
        Err(error) => {
            return render(
                &state,
                &principal,
                StatusCode::UNPROCESSABLE_ENTITY,
                Some(form),
                vec![error.to_owned()],
            )
            .await;
        }
    };
    let sealed = secrets
        .encrypt(secret.as_bytes(), SIEM_SECRET_CONTEXT)
        .map_err(|_| AppError::Internal)?;
    let destination = config
        .get("url")
        .or_else(|| config.get("endpoint"))
        .and_then(Value::as_str)
        // Already validated: https, so the third part is the host and port.
        .and_then(|url| url.split(['/', '?', '#']).nth(2))
        .unwrap_or_default();
    let target: String = format!("{}, {destination}", form.kind)
        .chars()
        .take(300)
        .collect();
    let mut transaction = state.pool.begin().await.map_err(limes_db::DbError::from)?;
    siem::save(&mut transaction, &form.kind, &config, sealed.as_bytes()).await?;
    // Written after the settings, so this event is the first one exported.
    record_audit_event(
        &mut *transaction,
        Some(principal.user_id()),
        None,
        "siem_export_saved",
        &target,
    )
    .await?;
    transaction
        .commit()
        .await
        .map_err(limes_db::DbError::from)?;
    Ok(flash::redirect(
        PAGE_URL,
        Flash::SiemSaved,
        state.config.cookie_secure,
    ))
}

/// Forgets the destination, its secret and the waiting events.
pub async fn remove(
    State(state): State<AppState>,
    principal: Principal,
) -> Result<Response, AppError> {
    let mut transaction = state.pool.begin().await.map_err(limes_db::DbError::from)?;
    if siem::delete(&mut transaction).await? {
        record_audit_event(
            &mut *transaction,
            Some(principal.user_id()),
            None,
            "siem_export_removed",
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
        Flash::SiemRemoved,
        state.config.cookie_secure,
    ))
}
