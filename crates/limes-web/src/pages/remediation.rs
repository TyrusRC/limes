//! Remediation: requests built from selected findings, their detail page with items and messages, owner and due
//! date changes, and status moves. Verifying and closing a request are admin decisions; a request whose findings
//! are all fixed only shows a "ready to verify" hint, a person still does the verifying.

use askama::Template;
use axum::{body::Bytes, extract::State, http::StatusCode, response::Response};
use limes_core::role::Role;
use limes_db::{
    DbError,
    projects::{self, Member},
    remediation::{
        self, Change, ItemChange, ItemRow, MAX_ITEMS_PER_REQUEST, MAX_OWNER_NAME_CHARS,
        MAX_TITLE_CHARS, MessageRow, NewRequest, NoteTarget, Owner, Priority, RequestRow,
        RequestStatus,
    },
};
use serde::Deserialize;

use super::support::{
    PAGE_SIZE, SortColumn, Sorter, base_url, choice, clean_body, query_string, severity_label,
    shorten,
};
use crate::{
    AppState,
    error::AppError,
    extract::{AppForm, AppPath, AppQuery},
    filters,
    flash::{self, Flash},
    policy::{Principal, ProjectScope},
    views::{self, Page, Section},
};

const MAX_LOCATION_CHARS: usize = 120;
const SORT_COLUMNS: [SortColumn; 6] = [
    ("title", "ascending"),
    ("priority", "descending"),
    ("status", "ascending"),
    ("owner", "ascending"),
    ("due", "ascending"),
    ("fixed", "descending"),
];

#[derive(Deserialize, Default)]
pub struct RequestQuery {
    status: Option<String>,
    after: Option<i64>,
    sort: Option<String>,
}

#[derive(Deserialize)]
pub struct MessageForm {
    body: String,
}

#[derive(Deserialize)]
pub struct StatusForm {
    status: String,
}

#[derive(Deserialize)]
pub struct OwnerForm {
    #[serde(default)]
    assignee: String,
    #[serde(default)]
    owner_name: String,
    #[serde(default)]
    due_date: String,
}

#[derive(Deserialize)]
pub struct PriorityForm {
    priority: String,
}

#[derive(Deserialize)]
pub struct FindingForm {
    finding_id: i64,
}

struct StatusChoice {
    value: &'static str,
    label: &'static str,
}

struct MemberChoice {
    user_id: i64,
    username: String,
    is_selected: bool,
}

struct ItemView {
    finding_id: i64,
    severity: &'static str,
    title: String,
    manual: bool,
    asset: String,
    location: String,
    status: String,
}

impl From<ItemRow> for ItemView {
    fn from(item: ItemRow) -> Self {
        Self {
            finding_id: item.finding_id,
            severity: severity_label(item.severity),
            title: item.title,
            manual: item.manual,
            asset: item.asset_value,
            location: shorten(&item.location, MAX_LOCATION_CHARS),
            status: item.status,
        }
    }
}

#[derive(Template)]
#[template(path = "remediation.html")]
struct RequestsPage {
    page: Page,
    base: String,
    rows: Vec<RequestRow>,
    status_filter: String,
    statuses: Vec<&'static str>,
    sort: Sorter,
    next_query: Option<String>,
    errors: Vec<String>,
}

#[derive(Template)]
#[template(path = "remediation_detail.html")]
struct RequestPage {
    page: Page,
    base: String,
    request: RequestRow,
    is_ready_to_verify: bool,
    items: Vec<ItemView>,
    /// Findings a person can add; empty when the request is closed or the viewer may not change it.
    addable: Vec<ItemView>,
    can_edit_items: bool,
    priorities: Vec<&'static str>,
    messages: Vec<MessageRow>,
    notes: Vec<MessageRow>,
    members: Vec<MemberChoice>,
    status_choices: Vec<StatusChoice>,
    can_act: bool,
    errors: Vec<String>,
}

fn status_names() -> Vec<&'static str> {
    RequestStatus::ALL.iter().map(|s| s.as_str()).collect()
}

fn status_label(status: RequestStatus) -> &'static str {
    match status {
        RequestStatus::Open => "Reopen",
        RequestStatus::InProgress => "Mark in progress",
        RequestStatus::Resolved => "Mark resolved",
        RequestStatus::Verified => "Verify (admin)",
        RequestStatus::WontFix => "Close as won't fix (admin)",
    }
}

pub async fn list(
    State(state): State<AppState>,
    principal: Principal,
    scope: ProjectScope,
    AppQuery(query): AppQuery<RequestQuery>,
) -> Result<Response, AppError> {
    let names = status_names();
    let status = choice(query.status.as_deref(), &names)?;
    render_list(
        &state,
        &principal,
        &scope,
        StatusCode::OK,
        status,
        (query.after.unwrap_or(0).max(0), query.sort.as_deref()),
        Vec::new(),
    )
    .await
}

async fn render_list(
    state: &AppState,
    principal: &Principal,
    scope: &ProjectScope,
    http_status: StatusCode,
    status: Option<&str>,
    (after, sort): (i64, Option<&str>),
    errors: Vec<String>,
) -> Result<Response, AppError> {
    let base = base_url(scope);
    let sort = Sorter::new(
        format!("{base}/remediation"),
        &SORT_COLUMNS,
        sort,
        vec![("status", status.unwrap_or_default().to_owned())],
    )?;
    let mut rows = remediation::list_requests_sorted(
        &state.pool,
        scope.project().id,
        status.and_then(|text| text.parse().ok()),
        sort.current,
        after,
        PAGE_SIZE + 1,
    )
    .await?;
    let has_more = rows.len() > PAGE_SIZE as usize;
    rows.truncate(PAGE_SIZE as usize);
    let next_query = match (has_more, rows.last()) {
        (true, Some(last)) => Some(query_string(&[
            ("status", status.unwrap_or_default()),
            ("sort", sort.current),
            ("after", &last.id.to_string()),
        ])),
        _ => None,
    };
    Ok(views::render(
        http_status,
        &RequestsPage {
            page: principal.page_in(scope, Section::Remediation),
            base,
            rows,
            sort,
            status_filter: status.unwrap_or_default().to_owned(),
            statuses: status_names(),
            next_query,
            errors,
        },
    ))
}

/// What the create form said, read from the raw body because `finding_id` repeats.
#[derive(Default)]
struct CreateForm {
    finding_ids: Vec<i64>,
    title: String,
    assignee: String,
    owner_name: String,
    due_date: String,
}

fn parse_create_form(body: &[u8]) -> Result<CreateForm, AppError> {
    let bad = || AppError::BadRequest(StatusCode::BAD_REQUEST);
    let mut form = CreateForm::default();
    for (name, value) in form_urlencoded::parse(body) {
        match name.as_ref() {
            "finding_id" => {
                if form.finding_ids.len() >= MAX_ITEMS_PER_REQUEST {
                    return Err(bad());
                }
                form.finding_ids.push(value.parse().map_err(|_| bad())?);
            }
            "title" => form.title = value.into_owned(),
            "assignee" => form.assignee = value.into_owned(),
            "owner_name" => form.owner_name = value.into_owned(),
            "due_date" => form.due_date = value.into_owned(),
            _ => {}
        }
    }
    Ok(form)
}

/// `YYYY-MM-DD` as a real calendar date (empty means "no due date").
pub(super) fn parse_due_date(text: &str) -> Result<Option<String>, &'static str> {
    const PROBLEM: &str = "Enter the due date as YYYY-MM-DD, or leave it empty.";
    let text = text.trim();
    if text.is_empty() {
        return Ok(None);
    }
    let parts: Vec<&str> = text.split('-').collect();
    let [year, month, day] = parts.as_slice() else {
        return Err(PROBLEM);
    };
    let is_digits = |part: &str, length: usize| {
        part.len() == length && part.bytes().all(|byte| byte.is_ascii_digit())
    };
    if !is_digits(year, 4) || !is_digits(month, 2) || !is_digits(day, 2) {
        return Err(PROBLEM);
    }
    let (year, month, day): (u32, u32, u32) = (
        year.parse().map_err(|_| PROBLEM)?,
        month.parse().map_err(|_| PROBLEM)?,
        day.parse().map_err(|_| PROBLEM)?,
    );
    let is_leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let days_in_month = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if is_leap => 29,
        2 => 28,
        _ => return Err(PROBLEM),
    };
    if !(2000..=2200).contains(&year) || day == 0 || day > days_in_month {
        return Err(PROBLEM);
    }
    Ok(Some(text.to_owned()))
}

/// The owner a form names: a member id, a free-text name, or nobody; naming both is refused.
fn parse_owner(assignee: &str, owner_name: &str) -> Result<Owner, &'static str> {
    let owner_name = owner_name.trim();
    let assignee = assignee.trim();
    if !assignee.is_empty() && !owner_name.is_empty() {
        return Err("Choose a project member or type a name, not both.");
    }
    if owner_name.chars().count() > MAX_OWNER_NAME_CHARS || owner_name.chars().any(char::is_control)
    {
        return Err("Keep the owner name to 100 characters, without control characters.");
    }
    if !owner_name.is_empty() {
        return Ok(Owner::Named(owner_name.to_owned()));
    }
    if assignee.is_empty() {
        return Ok(Owner::Nobody);
    }
    assignee
        .parse()
        .map(Owner::Member)
        .map_err(|_| "Choose a project member from the list.")
}

pub async fn create(
    State(state): State<AppState>,
    principal: Principal,
    scope: ProjectScope,
    body: Bytes,
) -> Result<Response, AppError> {
    let form = parse_create_form(&body)?;
    let refuse = |message: &str| {
        render_list(
            &state,
            &principal,
            &scope,
            StatusCode::UNPROCESSABLE_ENTITY,
            None,
            (0, None),
            vec![message.to_owned()],
        )
    };
    let title = form.title.trim();
    if title.is_empty()
        || title.chars().count() > MAX_TITLE_CHARS
        || title.chars().any(char::is_control)
    {
        return refuse("Give the request a title of 1 to 200 characters.").await;
    }
    if form.finding_ids.is_empty() {
        return refuse("Select at least one finding.").await;
    }
    let owner = match parse_owner(&form.assignee, &form.owner_name) {
        Ok(owner) => owner,
        Err(message) => return refuse(message).await,
    };
    let due_date = match parse_due_date(&form.due_date) {
        Ok(due_date) => due_date,
        Err(message) => return refuse(message).await,
    };
    let project_id = scope.project().id;
    let created = remediation::create_request(
        &state.pool,
        project_id,
        principal.user_id(),
        &NewRequest {
            title,
            owner,
            due_date: due_date.as_deref(),
        },
        &form.finding_ids,
    )
    .await;
    let request_id = match created {
        Ok(id) => id,
        Err(DbError::Invalid) => {
            return refuse(
                "The request could not be saved. Check that the findings belong to this project and the owner is a member.",
            )
            .await;
        }
        Err(error) => return Err(error.into()),
    };
    Ok(flash::redirect(
        &format!("{}/remediation/{request_id}", base_url(&scope)),
        Flash::RemediationCreated,
        state.config.cookie_secure,
    ))
}

pub async fn show(
    State(state): State<AppState>,
    principal: Principal,
    scope: ProjectScope,
    AppPath((_, request_id)): AppPath<(String, i64)>,
) -> Result<Response, AppError> {
    render_detail(
        &state,
        &principal,
        &scope,
        request_id,
        StatusCode::OK,
        Vec::new(),
    )
    .await
}

async fn render_detail(
    state: &AppState,
    principal: &Principal,
    scope: &ProjectScope,
    request_id: i64,
    http_status: StatusCode,
    errors: Vec<String>,
) -> Result<Response, AppError> {
    let project_id = scope.project().id;
    let Some(request) = remediation::find_request(&state.pool, project_id, request_id).await?
    else {
        return Ok(views::not_found(principal.page()));
    };
    let can_act = scope.role().allows(Role::Standard);
    let is_admin = scope.role().allows(Role::Admin);
    let current: RequestStatus = request.status.parse().unwrap_or(RequestStatus::Open);
    let status_choices = RequestStatus::ALL
        .into_iter()
        .filter(|next| current.can_move_to(*next) && (is_admin || !next.requires_admin()))
        .map(|next| StatusChoice {
            value: next.as_str(),
            label: status_label(next),
        })
        .collect();
    let items = remediation::list_items(&state.pool, project_id, request_id).await?;
    let messages = remediation::list_messages(&state.pool, project_id, request_id).await?;
    let notes =
        remediation::list_notes(&state.pool, project_id, NoteTarget::Request(request_id)).await?;
    let can_edit_items = can_act
        && !matches!(
            current,
            RequestStatus::Resolved | RequestStatus::Verified | RequestStatus::WontFix
        );
    let addable = if can_edit_items {
        remediation::list_addable(&state.pool, project_id, request_id).await?
    } else {
        Vec::new()
    };
    let members = if can_act {
        projects::members(&state.pool, project_id).await?
    } else {
        Vec::new()
    };
    let members = members
        .into_iter()
        .map(|member: Member| MemberChoice {
            is_selected: request.assignee_user_id == Some(member.user_id),
            user_id: member.user_id,
            username: member.username,
        })
        .collect();
    Ok(views::render(
        http_status,
        &RequestPage {
            page: principal.page_in(scope, Section::Remediation),
            base: base_url(scope),
            is_ready_to_verify: request.is_ready_to_verify(),
            request,
            items: items.into_iter().map(ItemView::from).collect(),
            addable: addable.into_iter().map(ItemView::from).collect(),
            can_edit_items,
            priorities: Priority::ALL.iter().map(|p| p.as_str()).collect(),
            messages,
            notes,
            members,
            status_choices,
            can_act,
            errors,
        },
    ))
}

pub async fn add_message(
    State(state): State<AppState>,
    principal: Principal,
    scope: ProjectScope,
    AppPath((_, request_id)): AppPath<(String, i64)>,
    AppForm(form): AppForm<MessageForm>,
) -> Result<Response, AppError> {
    let Ok(body) = clean_body(&form.body) else {
        return render_detail(
            &state,
            &principal,
            &scope,
            request_id,
            StatusCode::UNPROCESSABLE_ENTITY,
            vec!["Write a message of 1 to 4000 characters.".to_owned()],
        )
        .await;
    };
    let posted = remediation::add_message(
        &state.pool,
        scope.project().id,
        request_id,
        principal.user_id(),
        body,
    )
    .await?;
    finish(
        &state,
        &principal,
        &scope,
        request_id,
        posted,
        Flash::MessagePosted,
    )
}

pub async fn add_note(
    State(state): State<AppState>,
    principal: Principal,
    scope: ProjectScope,
    AppPath((_, request_id)): AppPath<(String, i64)>,
    AppForm(form): AppForm<MessageForm>,
) -> Result<Response, AppError> {
    let project_id = scope.project().id;
    if remediation::find_request(&state.pool, project_id, request_id)
        .await?
        .is_none()
    {
        return Ok(views::not_found(principal.page()));
    }
    let Ok(body) = clean_body(&form.body) else {
        return render_detail(
            &state,
            &principal,
            &scope,
            request_id,
            StatusCode::UNPROCESSABLE_ENTITY,
            vec!["Write a note of 1 to 4000 characters.".to_owned()],
        )
        .await;
    };
    remediation::add_note(
        &state.pool,
        project_id,
        principal.user_id(),
        NoteTarget::Request(request_id),
        body,
    )
    .await?;
    finish(
        &state,
        &principal,
        &scope,
        request_id,
        Change::Done,
        Flash::NoteSaved,
    )
}

pub async fn change_status(
    State(state): State<AppState>,
    principal: Principal,
    scope: ProjectScope,
    AppPath((_, request_id)): AppPath<(String, i64)>,
    AppForm(form): AppForm<StatusForm>,
) -> Result<Response, AppError> {
    let Ok(next) = form.status.parse::<RequestStatus>() else {
        return Err(AppError::BadRequest(StatusCode::BAD_REQUEST));
    };
    let project_id = scope.project().id;
    if remediation::find_request(&state.pool, project_id, request_id)
        .await?
        .is_none()
    {
        return Ok(views::not_found(principal.page()));
    }
    if next.requires_admin() && !scope.role().allows(Role::Admin) {
        return Ok(views::forbidden(principal.page()));
    }
    let changed = remediation::change_status(
        &state.pool,
        project_id,
        request_id,
        principal.user_id(),
        next,
    )
    .await?;
    if changed == Change::IllegalTransition {
        return render_detail(
            &state,
            &principal,
            &scope,
            request_id,
            StatusCode::CONFLICT,
            vec!["The request cannot move to that status from where it is.".to_owned()],
        )
        .await;
    }
    finish(
        &state,
        &principal,
        &scope,
        request_id,
        changed,
        Flash::RemediationStatusChanged,
    )
}

pub async fn update(
    State(state): State<AppState>,
    principal: Principal,
    scope: ProjectScope,
    AppPath((_, request_id)): AppPath<(String, i64)>,
    AppForm(form): AppForm<OwnerForm>,
) -> Result<Response, AppError> {
    let refuse = |message: &str| {
        render_detail(
            &state,
            &principal,
            &scope,
            request_id,
            StatusCode::UNPROCESSABLE_ENTITY,
            vec![message.to_owned()],
        )
    };
    let owner = match parse_owner(&form.assignee, &form.owner_name) {
        Ok(owner) => owner,
        Err(message) => return refuse(message).await,
    };
    let due_date = match parse_due_date(&form.due_date) {
        Ok(due_date) => due_date,
        Err(message) => return refuse(message).await,
    };
    let updated = remediation::update_request(
        &state.pool,
        scope.project().id,
        request_id,
        principal.user_id(),
        &owner,
        due_date.as_deref(),
    )
    .await;
    match updated {
        Ok(changed) => finish(
            &state,
            &principal,
            &scope,
            request_id,
            changed,
            Flash::RemediationUpdated,
        ),
        Err(DbError::Invalid) => refuse("The owner must be a member of this project.").await,
        Err(error) => Err(error.into()),
    }
}

pub async fn set_priority(
    State(state): State<AppState>,
    principal: Principal,
    scope: ProjectScope,
    AppPath((_, request_id)): AppPath<(String, i64)>,
    AppForm(form): AppForm<PriorityForm>,
) -> Result<Response, AppError> {
    let Ok(priority) = form.priority.parse::<Priority>() else {
        return Err(AppError::BadRequest(StatusCode::BAD_REQUEST));
    };
    let changed = remediation::set_priority(
        &state.pool,
        scope.project().id,
        request_id,
        principal.user_id(),
        priority,
    )
    .await?;
    finish(
        &state,
        &principal,
        &scope,
        request_id,
        changed,
        Flash::RemediationPrioritySaved,
    )
}

pub async fn add_finding(
    State(state): State<AppState>,
    principal: Principal,
    scope: ProjectScope,
    AppPath((_, request_id)): AppPath<(String, i64)>,
    AppForm(form): AppForm<FindingForm>,
) -> Result<Response, AppError> {
    set_item(
        &state,
        &principal,
        &scope,
        request_id,
        form.finding_id,
        true,
    )
    .await
}

pub async fn remove_finding(
    State(state): State<AppState>,
    principal: Principal,
    scope: ProjectScope,
    AppPath((_, request_id, finding_id)): AppPath<(String, i64, i64)>,
) -> Result<Response, AppError> {
    set_item(&state, &principal, &scope, request_id, finding_id, false).await
}

async fn set_item(
    state: &AppState,
    principal: &Principal,
    scope: &ProjectScope,
    request_id: i64,
    finding_id: i64,
    is_member: bool,
) -> Result<Response, AppError> {
    let changed = remediation::set_item(
        &state.pool,
        scope.project().id,
        request_id,
        finding_id,
        principal.user_id(),
        is_member,
    )
    .await?;
    let problem = match changed {
        ItemChange::Done => {
            let notice = if is_member {
                Flash::FindingAddedToRequest
            } else {
                Flash::FindingRemovedFromRequest
            };
            return finish(state, principal, scope, request_id, Change::Done, notice);
        }
        ItemChange::NotFound => return Ok(views::not_found(principal.page())),
        ItemChange::Closed => "A resolved, verified or closed request keeps the findings it has.",
        ItemChange::NoSuchFinding if is_member => "That finding is not in this project.",
        ItemChange::NoSuchFinding => "That finding is not in this request.",
        ItemChange::AlreadyThere => "That finding is already in this request.",
        ItemChange::Full => "A request holds at most 200 findings.",
    };
    render_detail(
        state,
        principal,
        scope,
        request_id,
        StatusCode::UNPROCESSABLE_ENTITY,
        vec![problem.to_owned()],
    )
    .await
}

/// The answer after a change: back to the request, or 404 when it is not in this project.
fn finish(
    state: &AppState,
    principal: &Principal,
    scope: &ProjectScope,
    request_id: i64,
    change: Change,
    notice: Flash,
) -> Result<Response, AppError> {
    match change {
        Change::NotFound => Ok(views::not_found(principal.page())),
        Change::Done | Change::IllegalTransition => Ok(flash::redirect(
            &format!("{}/remediation/{request_id}", base_url(scope)),
            notice,
            state.config.cookie_secure,
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn due_dates_are_real_calendar_dates() {
        assert_eq!(parse_due_date("").unwrap(), None);
        assert_eq!(
            parse_due_date(" 2030-02-28 ").unwrap().as_deref(),
            Some("2030-02-28")
        );
        assert!(parse_due_date("2024-02-29").is_ok());
        for bad in [
            "2023-02-29",
            "2030-13-01",
            "2030-00-10",
            "2030-1-1",
            "30-01-01",
            "2030/01/01",
            "2030-01-32",
            "1999-01-01",
            "x",
        ] {
            assert!(parse_due_date(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn an_owner_is_a_member_or_a_name_but_not_both() {
        assert_eq!(parse_owner("", "").unwrap(), Owner::Nobody);
        assert_eq!(parse_owner("7", "").unwrap(), Owner::Member(7));
        assert_eq!(
            parse_owner("", " Vendor team ").unwrap(),
            Owner::Named("Vendor team".to_owned())
        );
        assert!(parse_owner("7", "x").is_err());
        assert!(parse_owner("seven", "").is_err());
        assert!(parse_owner("", &"x".repeat(101)).is_err());
    }
}
