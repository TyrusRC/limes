//! The review queue: candidate assets (found outside the owned domains) with bulk accept and reject. Accepting
//! makes an asset a monitored `co_brand` asset; it only becomes an owned host when the person ticks the ownership
//! confirmation. Every decided asset gets its own audit event.

use askama::Template;
use axum::{body::Bytes, extract::State, http::StatusCode, response::Response};
use limes_core::role::Role;
use limes_db::{
    assets::{self, Asset, AssetFilter, BulkDecision},
    record_audit_event, vendors,
};

use super::{
    support::{PAGE_SIZE, SortColumn, Sorter, base_url, choice, query_string},
    targets::{ASSET_AUTO_APPROVED_ACTION, Adder},
};
use crate::{
    AppState,
    error::AppError,
    extract::{AppForm, AppQuery},
    filters,
    flash::{self, Flash},
    policy::{Principal, ProjectScope},
    views::{self, Page, Section},
};
use serde::Deserialize;

const MAX_BULK_ASSETS: usize = 200;
const MAX_REASON_CHARS: usize = 500;
const SORT_COLUMNS: [SortColumn; 3] = [
    ("value", "ascending"),
    ("kind", "ascending"),
    ("first_seen", "descending"),
];
const ASSET_ACCEPTED_ACTION: &str = "asset_accepted";
const ASSET_ACCEPTED_OWNED_ACTION: &str = "asset_accepted_owned";
const ASSET_REJECTED_ACTION: &str = "asset_rejected";
const AUTO_APPROVAL_ENABLED_ACTION: &str = "auto_approval_enabled";
const AUTO_APPROVAL_DISABLED_ACTION: &str = "auto_approval_disabled";

#[derive(Deserialize)]
pub struct AutoApprovalForm {
    /// `on` or `off`.
    enabled: String,
}

#[derive(Deserialize, Default)]
pub struct ReviewQuery {
    after: Option<i64>,
    sort: Option<String>,
}

#[derive(Template)]
#[template(path = "review.html")]
struct ReviewPage {
    page: Page,
    base: String,
    rows: Vec<Asset>,
    sort: Sorter,
    next_query: Option<String>,
    can_act: bool,
    auto_approval: bool,
    can_manage: bool,
    errors: Vec<String>,
}

pub async fn list(
    State(state): State<AppState>,
    principal: Principal,
    scope: ProjectScope,
    AppQuery(query): AppQuery<ReviewQuery>,
) -> Result<Response, AppError> {
    render(
        &state,
        &principal,
        &scope,
        StatusCode::OK,
        (query.after.unwrap_or(0).max(0), query.sort.as_deref()),
        Vec::new(),
    )
    .await
}

async fn render(
    state: &AppState,
    principal: &Principal,
    scope: &ProjectScope,
    status: StatusCode,
    (after, sort): (i64, Option<&str>),
    errors: Vec<String>,
) -> Result<Response, AppError> {
    let base = base_url(scope);
    let sort = Sorter::new(format!("{base}/review"), &SORT_COLUMNS, sort, Vec::new())?;
    let filter = AssetFilter {
        scope_tier: Some("candidate".to_owned()),
        ..AssetFilter::default()
    };
    let mut rows = assets::list_sorted(
        &state.pool,
        scope.project().id,
        &filter,
        sort.current,
        after,
        PAGE_SIZE + 1,
    )
    .await?;
    let has_more = rows.len() > PAGE_SIZE as usize;
    rows.truncate(PAGE_SIZE as usize);
    let next_query = match (has_more, rows.last()) {
        (true, Some(last)) => Some(query_string(&[
            ("sort", sort.current),
            ("after", &last.id.to_string()),
        ])),
        _ => None,
    };
    Ok(views::render(
        status,
        &ReviewPage {
            page: principal.page_in(scope, Section::Review),
            base,
            rows,
            sort,
            next_query,
            can_act: scope.role().allows(Role::Standard),
            auto_approval: assets::auto_approval(&state.pool, scope.project().id).await?,
            can_manage: scope.role().allows(Role::Admin),
            errors,
        },
    ))
}

/// What the form said, read from the raw urlencoded body because `asset_id` repeats.
struct BulkForm {
    asset_ids: Vec<i64>,
    decision: String,
    confirm_ownership: bool,
    reason: String,
}

fn parse_form(body: &[u8]) -> Result<BulkForm, AppError> {
    let bad = || AppError::BadRequest(StatusCode::BAD_REQUEST);
    let mut form = BulkForm {
        asset_ids: Vec::new(),
        decision: String::new(),
        confirm_ownership: false,
        reason: String::new(),
    };
    for (name, value) in form_urlencoded::parse(body) {
        match name.as_ref() {
            "asset_id" => {
                if form.asset_ids.len() >= MAX_BULK_ASSETS {
                    return Err(bad());
                }
                form.asset_ids.push(value.parse().map_err(|_| bad())?);
            }
            "decision" => form.decision = value.into_owned(),
            "confirm_ownership" => form.confirm_ownership = true,
            "reason" => form.reason = value.into_owned(),
            _ => {}
        }
    }
    Ok(form)
}

pub async fn decide(
    State(state): State<AppState>,
    principal: Principal,
    scope: ProjectScope,
    body: Bytes,
) -> Result<Response, AppError> {
    let form = parse_form(&body)?;
    let refuse = |message: &str| {
        render(
            &state,
            &principal,
            &scope,
            StatusCode::UNPROCESSABLE_ENTITY,
            (0, None),
            vec![message.to_owned()],
        )
    };
    let reason = form.reason.trim();
    if reason.chars().count() > MAX_REASON_CHARS || reason.chars().any(char::is_control) {
        return refuse("Keep the reason to 500 characters, without control characters.").await;
    }
    if form.asset_ids.is_empty() {
        return refuse("Select at least one asset.").await;
    }
    let (decision, action) = match (form.decision.as_str(), form.confirm_ownership) {
        ("accept", true) => (BulkDecision::AcceptOwned, ASSET_ACCEPTED_OWNED_ACTION),
        ("accept", false) => (BulkDecision::AcceptCoBrand, ASSET_ACCEPTED_ACTION),
        ("reject", _) => (BulkDecision::Reject, ASSET_REJECTED_ACTION),
        _ => return Err(AppError::BadRequest(StatusCode::BAD_REQUEST)),
    };
    let project_id = scope.project().id;
    let decided =
        assets::decide_candidates(&state.pool, project_id, &form.asset_ids, decision, reason)
            .await?;
    for asset_id in &decided {
        record_audit_event(
            &state.pool,
            Some(principal.user_id()),
            Some(project_id),
            action,
            &asset_id.to_string(),
        )
        .await?;
    }
    Ok(flash::redirect(
        &format!("{}/review", base_url(&scope)),
        if vendors::under_vendor_domain(&state.pool, project_id, &decided).await? {
            Flash::AssetUnderVendor
        } else if decided.is_empty() {
            Flash::AssetNotACandidate
        } else {
            Flash::ReviewSaved
        },
        state.config.cookie_secure,
    ))
}

/// Turns the automatic approval of host names under an owned root domain on or off (project admins only). Every
/// candidate it approves gets its own audit event.
pub async fn set_auto_approval(
    State(state): State<AppState>,
    principal: Principal,
    scope: ProjectScope,
    AppForm(form): AppForm<AutoApprovalForm>,
) -> Result<Response, AppError> {
    let project_id = scope.project().id;
    let enabled = choice(Some(form.enabled.as_str()), &["on", "off"])?
        .ok_or(AppError::BadRequest(StatusCode::BAD_REQUEST))?
        == "on";
    let approved = assets::set_auto_approval(&state.pool, project_id, enabled).await?;
    let adder = Adder {
        state: &state,
        user_id: principal.user_id(),
        project_id,
        is_admin: scope.role().allows(limes_core::role::Role::Admin),
    };
    let action = if enabled {
        AUTO_APPROVAL_ENABLED_ACTION
    } else {
        AUTO_APPROVAL_DISABLED_ACTION
    };
    adder.audit(action, &project_id.to_string()).await?;
    for asset_id in &approved {
        adder
            .audit(ASSET_AUTO_APPROVED_ACTION, &asset_id.to_string())
            .await?;
    }
    Ok(flash::redirect(
        &format!("{}/review", base_url(&scope)),
        Flash::AutoApprovalSaved,
        state.config.cookie_secure,
    ))
}
