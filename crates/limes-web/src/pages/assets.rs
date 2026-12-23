//! Assets: the filtered list, adding an asset, the asset page and the decision on candidate assets.

use askama::Template;
use axum::{
    extract::State,
    http::StatusCode,
    response::{IntoResponse, Response},
};
use limes_core::{
    asset::{self, AssetError, AssetKind},
    tag::{self as tag_rules, TagError},
};
use limes_db::{
    DbError,
    assets::{self, Asset, AssetFilter, CandidateDecision, FactVersion},
    findings::{self, FindingFilter, FindingRow},
    record_audit_event,
    remediation::{self, MessageRow, NoteTarget},
    tags::{self, Assigned, Tag, TagCount},
};
use serde::Deserialize;
use serde_json::Value;

use super::{
    support::{
        PAGE_SIZE, base_url, choice, clean_body, clean_term, query_string, severity_label, shorten,
    },
    targets::{Adder, URL_MESSAGE},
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

const ASSET_ACCEPTED_ACTION: &str = "asset_accepted";
const ASSET_REJECTED_ACTION: &str = "asset_rejected";
const ACTIVE_TESTING_AUTHORISED_ACTION: &str = "active_testing_authorised";
const ACTIVE_TESTING_REVOKED_ACTION: &str = "active_testing_revoked";
const CADENCE_CHANGED_ACTION: &str = "cadence_changed";
pub(super) const TAG_CREATED_ACTION: &str = "tag_created";
pub(super) const ASSET_TAGGED_ACTION: &str = "asset_tagged";
const ASSET_UNTAGGED_ACTION: &str = "asset_untagged";
const SCOPES: [&str; 5] = [
    "owned_root",
    "owned_host",
    "co_brand",
    "candidate",
    "rejected",
];
const STATES: [&str; 4] = ["active", "missing", "stale", "retired"];
const KINDS: [&str; 4] = ["root_domain", "hostname", "ip", "cidr"];
/// The longest host name.
const MAX_NAME_CHARS: usize = 253;
const MAX_REASON_CHARS: usize = 500;
const MAX_FACT_VALUE_CHARS: usize = 500;
const MAX_FINDINGS_SHOWN: i64 = 50;

#[derive(Deserialize, Default)]
pub struct AssetQuery {
    scope: Option<String>,
    state: Option<String>,
    kind: Option<String>,
    tag: Option<String>,
    q: Option<String>,
    after: Option<i64>,
}

impl AssetQuery {
    /// The checked filters; a value the page does not offer is a bad request.
    pub(super) fn filter(&self) -> Result<AssetFilter, AppError> {
        let one_of = |value: &Option<String>, allowed: &[&str]| {
            choice(value.as_deref(), allowed).map(|found| found.map(str::to_owned))
        };
        let tag = match self.tag.as_deref() {
            None | Some("") => None,
            Some(name) => Some(
                tag_rules::normalise(name)
                    .map_err(|_| AppError::BadRequest(StatusCode::BAD_REQUEST))?,
            ),
        };
        Ok(AssetFilter {
            scope_tier: one_of(&self.scope, &SCOPES)?,
            state: one_of(&self.state, &STATES)?,
            kind: one_of(&self.kind, &KINDS)?,
            tag,
            value_contains: clean_term(self.q.as_deref(), MAX_NAME_CHARS)?.map(str::to_owned),
        })
    }
}

#[derive(Deserialize)]
pub struct NewAsset {
    kind: String,
    value: String,
    #[serde(default)]
    category: String,
    /// The checkbox: present (any value) when the person states that they may test the asset.
    authorised: Option<String>,
}

#[derive(Deserialize)]
pub struct NewTag {
    name: String,
}

#[derive(Deserialize)]
pub struct TagChoice {
    tag_id: i64,
}

#[derive(Deserialize, Default)]
pub struct ActiveTestingForm {
    /// `authorise` or `revoke`.
    action: String,
    /// The checkbox: present (any value) when the person confirms they may authorise testing.
    confirm: Option<String>,
}

#[derive(Deserialize)]
pub struct NoteForm {
    body: String,
}

#[derive(Deserialize)]
pub struct CadenceForm {
    tier: String,
}

#[derive(Deserialize, Default)]
pub struct Decision {
    #[serde(default)]
    reason: String,
}

#[derive(Default)]
struct Filters {
    scope: String,
    state: String,
    kind: String,
    tag: String,
    q: String,
}

struct AssetRow {
    asset: Asset,
    is_candidate: bool,
    tags: Vec<String>,
}

#[derive(Template)]
#[template(path = "assets.html")]
struct AssetsPage {
    page: Page,
    base: String,
    rows: Vec<AssetRow>,
    filters: Filters,
    scopes: &'static [&'static str],
    states: &'static [&'static str],
    kinds: &'static [&'static str],
    tags: Vec<TagCount>,
    /// How many assets the filters select, on all pages.
    total: i64,
    /// These filters without the position, for the first page and the export; may be empty.
    filter_query: String,
    is_first_page: bool,
    next_query: Option<String>,
    can_act: bool,
    errors: Vec<String>,
    form_kind: String,
    form_value: String,
}

struct FactRow {
    kind: String,
    key: String,
    value: String,
    source: String,
}

struct AssetFinding {
    id: i64,
    severity: &'static str,
    title: String,
    location: String,
}

#[derive(Template)]
#[template(path = "asset_detail.html")]
struct AssetPage {
    page: Page,
    base: String,
    asset: Asset,
    facts: Vec<FactRow>,
    history: Vec<FactRow>,
    findings: Vec<AssetFinding>,
    can_decide: bool,
    can_manage: bool,
    is_co_brand: bool,
    is_active_authorized: bool,
    /// A host outside the owned roots, which scans only test as a web site.
    is_web_only: bool,
    cadence_tiers: &'static [&'static str],
    notes: Vec<MessageRow>,
    tags: Vec<Tag>,
    addable_tags: Vec<Tag>,
    errors: Vec<String>,
}

pub(super) fn tag_error_message(error: &TagError) -> String {
    match error {
        TagError::Empty => "Enter a tag name.".to_owned(),
        TagError::TooLong => format!(
            "That tag name is too long (at most {} characters).",
            tag_rules::MAX_TAG_LEN
        ),
        TagError::BadCharacter => {
            "Use letters, digits, dashes and underscores, starting with a letter or digit."
                .to_owned()
        }
    }
}

pub(super) fn asset_error_message(error: &AssetError) -> String {
    match error {
        AssetError::UnknownKind => "Choose one of the listed kinds.".to_owned(),
        AssetError::Empty => "Enter a value.".to_owned(),
        AssetError::TooLong => "That value is too long (at most 253 characters).".to_owned(),
        AssetError::Wildcard => {
            "Wildcards are not assets. Enter the name itself, such as example.com.".to_owned()
        }
        AssetError::InvalidName(reason) => format!("That is not a valid name: {reason}."),
        AssetError::NotRegistrableDomain => {
            "Enter a registrable domain such as example.com, not a public suffix.".to_owned()
        }
        AssetError::SharedHosting => {
            "That is a name on a shared hosting platform, which cannot be a root domain. Add the name of your own app as a hostname instead."
                .to_owned()
        }
        AssetError::NotPublicAddress => {
            "That address is not public. Private, loopback and reserved addresses cannot be added."
                .to_owned()
        }
        AssetError::InvalidAddress(reason) => {
            format!("That is not a valid address or network: {reason}.")
        }
    }
}

pub async fn list(
    State(state): State<AppState>,
    principal: Principal,
    scope: ProjectScope,
    AppQuery(query): AppQuery<AssetQuery>,
) -> Result<Response, AppError> {
    render_list(
        &state,
        &principal,
        &scope,
        StatusCode::OK,
        &query,
        Vec::new(),
        ("", ""),
    )
    .await
}

async fn render_list(
    state: &AppState,
    principal: &Principal,
    scope: &ProjectScope,
    status: StatusCode,
    query: &AssetQuery,
    errors: Vec<String>,
    (form_kind, form_value): (&str, &str),
) -> Result<Response, AppError> {
    let filter = query.filter()?;
    let after = query.after.unwrap_or(0).max(0);
    let mut found = assets::list_filtered(
        &state.pool,
        scope.project().id,
        &filter,
        after,
        PAGE_SIZE + 1,
    )
    .await?;
    let has_more = found.len() > PAGE_SIZE as usize;
    found.truncate(PAGE_SIZE as usize);
    let total = assets::count_filtered(&state.pool, scope.project().id, &filter).await?;
    let filters = Filters {
        scope: filter.scope_tier.unwrap_or_default(),
        state: filter.state.unwrap_or_default(),
        kind: filter.kind.unwrap_or_default(),
        tag: filter.tag.unwrap_or_default(),
        q: filter.value_contains.unwrap_or_default(),
    };
    let query_after = |after: &str| {
        query_string(&[
            ("scope", &filters.scope),
            ("state", &filters.state),
            ("kind", &filters.kind),
            ("tag", &filters.tag),
            ("q", &filters.q),
            ("after", after),
        ])
    };
    let filter_query = query_after("");
    let next_query = found
        .last()
        .filter(|_| has_more)
        .map(|last| query_after(&last.id.to_string()));
    let ids: Vec<i64> = found.iter().map(|asset| asset.id).collect();
    let mut tag_names = tags::names_for_assets(&state.pool, scope.project().id, &ids).await?;
    let rows = found
        .into_iter()
        .map(|asset| AssetRow {
            is_candidate: asset.scope_tier == "candidate",
            tags: tag_names.remove(&asset.id).unwrap_or_default(),
            asset,
        })
        .collect();
    Ok(views::render(
        status,
        &AssetsPage {
            page: principal.page_in(scope, Section::Assets),
            base: base_url(scope),
            rows,
            filters,
            scopes: &SCOPES,
            states: &STATES,
            kinds: &KINDS,
            tags: tags::list(&state.pool, scope.project().id).await?,
            total,
            filter_query,
            is_first_page: after == 0,
            next_query,
            can_act: scope.role().allows(limes_core::role::Role::Standard),
            errors,
            form_kind: form_kind.to_owned(),
            form_value: form_value.to_owned(),
        },
    ))
}

pub async fn add(
    State(state): State<AppState>,
    principal: Principal,
    scope: ProjectScope,
    AppForm(form): AppForm<NewAsset>,
) -> Result<Response, AppError> {
    let no_query = AssetQuery::default();
    let refuse = |errors: Vec<String>| {
        render_list(
            &state,
            &principal,
            &scope,
            StatusCode::UNPROCESSABLE_ENTITY,
            &no_query,
            errors,
            (&form.kind, &form.value),
        )
    };
    let kind: AssetKind = match form.kind.parse() {
        Ok(kind) => kind,
        Err(error) => return refuse(vec![asset_error_message(&error)]).await,
    };
    if form.value.contains("://") {
        return refuse(vec![URL_MESSAGE.to_owned()]).await;
    }
    // Shown to the person before anything is stored; the repository normalises again.
    if let Err(error) = asset::normalise(kind, &form.value) {
        return refuse(vec![asset_error_message(&error)]).await;
    }
    let adder = Adder {
        state: &state,
        user_id: principal.user_id(),
        project_id: scope.project().id,
    };
    let category = match adder.category(&form.category).await? {
        Ok(category) => category,
        Err(message) => return refuse(vec![message]).await,
    };
    let may_test = form.authorised.is_some();
    let outcome = match adder
        .add(kind, &form.value, may_test, category.as_ref())
        .await?
    {
        Ok(outcome) => outcome,
        Err(message) => return refuse(vec![message]).await,
    };
    if outcome.is_tag_missing {
        return refuse(vec![
            "The asset was saved without the category: it already has the most tags it may have."
                .to_owned(),
        ])
        .await;
    }
    if may_test && outcome.added.asset.scope_tier == "rejected" {
        return refuse(vec![
            "This asset was rejected earlier, so testing was not authorised.".to_owned(),
        ])
        .await;
    }
    Ok(flash::redirect(
        &format!("{}/assets", base_url(&scope)),
        if outcome.added.created || outcome.added.testing_authorised {
            Flash::AssetSaved
        } else {
            Flash::AssetKnown
        },
        state.config.cookie_secure,
    ))
}

/// A fact in words: a list as `a, b` and an object as `name: value; name: value`, without quotes and braces.
fn readable(value: &Value) -> String {
    match value {
        Value::Null => "none".to_owned(),
        Value::Bool(true) => "yes".to_owned(),
        Value::Bool(false) => "no".to_owned(),
        Value::Number(number) => number.to_string(),
        Value::String(text) => text.clone(),
        Value::Array(items) if items.is_empty() => "none".to_owned(),
        Value::Array(items) => items.iter().map(nested).collect::<Vec<_>>().join(", "),
        Value::Object(fields) => fields
            .iter()
            .map(|(name, value)| format!("{}: {}", name.replace('_', " "), nested(value)))
            .collect::<Vec<_>>()
            .join("; "),
    }
}

/// A value inside another one; an object gets brackets, so that its fields stay together.
fn nested(value: &Value) -> String {
    if value.is_object() {
        format!("({})", readable(value))
    } else {
        readable(value)
    }
}

fn fact_text(value: &Value) -> String {
    shorten(&readable(value), MAX_FACT_VALUE_CHARS)
}

pub async fn show(
    State(state): State<AppState>,
    principal: Principal,
    scope: ProjectScope,
    AppPath((_, asset_id)): AppPath<(String, i64)>,
) -> Result<Response, AppError> {
    render_detail(
        &state,
        &principal,
        &scope,
        asset_id,
        StatusCode::OK,
        Vec::new(),
    )
    .await
}

async fn render_detail(
    state: &AppState,
    principal: &Principal,
    scope: &ProjectScope,
    asset_id: i64,
    status: StatusCode,
    errors: Vec<String>,
) -> Result<Response, AppError> {
    let project_id = scope.project().id;
    let Some(asset) = assets::find(&state.pool, project_id, asset_id).await? else {
        return Ok(views::not_found(principal.page()));
    };
    let is_active_authorized = assets::active_authorized(&state.pool, project_id, asset_id)
        .await?
        .unwrap_or(false);
    let is_web_only = asset.kind == "hostname" && {
        let mut connection = state.pool.acquire().await.map_err(DbError::from)?;
        limes_db::scans::is_web_only(&mut connection, project_id, &asset.value).await?
    };
    let facts = assets::facts(&state.pool, project_id, asset_id).await?;
    let history = assets::fact_history(&state.pool, project_id, asset_id).await?;
    let filter = FindingFilter {
        asset_id: Some(asset_id),
        unresolved_only: true,
        ..FindingFilter::default()
    };
    let open =
        findings::list_findings(&state.pool, project_id, &filter, None, MAX_FINDINGS_SHOWN).await?;
    let notes =
        remediation::list_notes(&state.pool, project_id, NoteTarget::Asset(asset_id)).await?;
    let asset_tags = tags::for_asset(&state.pool, project_id, asset_id).await?;
    let addable_tags = tags::list(&state.pool, project_id)
        .await?
        .into_iter()
        .filter(|tag| asset_tags.iter().all(|held| held.id != tag.id))
        .map(|tag| Tag {
            id: tag.id,
            name: tag.name,
        })
        .collect();
    let version_row = |version: FactVersion| FactRow {
        value: fact_text(&version.value),
        kind: version.kind,
        key: version.key,
        source: version.source,
    };
    Ok(views::render(
        status,
        &AssetPage {
            page: principal.page_in(scope, Section::Assets),
            base: base_url(scope),
            can_manage: scope.role().allows(limes_core::role::Role::Standard),
            is_co_brand: asset.scope_tier == "co_brand",
            is_active_authorized,
            is_web_only,
            cadence_tiers: &assets::CADENCE_TIERS,
            can_decide: asset.scope_tier == "candidate"
                && scope.role().allows(limes_core::role::Role::Standard),
            facts: facts
                .into_iter()
                .map(|fact| FactRow {
                    value: fact_text(&fact.value),
                    kind: fact.kind,
                    key: fact.key,
                    source: fact.source,
                })
                .collect(),
            history: history.into_iter().map(version_row).collect(),
            notes,
            tags: asset_tags,
            addable_tags,
            findings: open.into_iter().map(asset_finding).collect(),
            asset,
            errors,
        },
    ))
}

fn asset_finding(row: FindingRow) -> AssetFinding {
    AssetFinding {
        id: row.id,
        severity: severity_label(row.severity),
        title: row.definition_title,
        location: row.location,
    }
}

pub async fn accept(
    state: State<AppState>,
    principal: Principal,
    scope: ProjectScope,
    path: AppPath<(String, i64)>,
    form: AppForm<Decision>,
) -> Result<Response, AppError> {
    decide(
        state,
        principal,
        scope,
        path,
        form,
        CandidateDecision::Accept,
    )
    .await
}

pub async fn reject(
    state: State<AppState>,
    principal: Principal,
    scope: ProjectScope,
    path: AppPath<(String, i64)>,
    form: AppForm<Decision>,
) -> Result<Response, AppError> {
    decide(
        state,
        principal,
        scope,
        path,
        form,
        CandidateDecision::Reject,
    )
    .await
}

async fn decide(
    State(state): State<AppState>,
    principal: Principal,
    scope: ProjectScope,
    AppPath((_, asset_id)): AppPath<(String, i64)>,
    AppForm(form): AppForm<Decision>,
    decision: CandidateDecision,
) -> Result<Response, AppError> {
    let project_id = scope.project().id;
    if assets::find(&state.pool, project_id, asset_id)
        .await?
        .is_none()
    {
        return Ok(views::not_found(principal.page()));
    }
    let reason = form.reason.trim();
    if reason.chars().count() > MAX_REASON_CHARS || reason.chars().any(char::is_control) {
        let errors = vec![format!(
            "Keep the reason to {MAX_REASON_CHARS} characters, without control characters."
        )];
        return render_detail(
            &state,
            &principal,
            &scope,
            asset_id,
            StatusCode::UNPROCESSABLE_ENTITY,
            errors,
        )
        .await;
    }
    let decided =
        assets::decide_candidate(&state.pool, project_id, asset_id, decision, reason).await?;
    let (action, notice) = match (decided, decision) {
        (false, _) => (None, Flash::AssetNotACandidate),
        (true, CandidateDecision::Accept) => (Some(ASSET_ACCEPTED_ACTION), Flash::AssetAccepted),
        (true, CandidateDecision::Reject) => (Some(ASSET_REJECTED_ACTION), Flash::AssetRejected),
    };
    if let Some(action) = action {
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
        &format!("{}/assets/{asset_id}", base_url(&scope)),
        notice,
        state.config.cookie_secure,
    )
    .into_response())
}

/// Authorises or revokes active testing of a co-brand asset. Authorising needs the confirmation checkbox, because
/// it lets scans send traffic to something the project does not own.
pub async fn active_testing(
    State(state): State<AppState>,
    principal: Principal,
    scope: ProjectScope,
    AppPath((_, asset_id)): AppPath<(String, i64)>,
    AppForm(form): AppForm<ActiveTestingForm>,
) -> Result<Response, AppError> {
    let project_id = scope.project().id;
    if assets::find(&state.pool, project_id, asset_id)
        .await?
        .is_none()
    {
        return Ok(views::not_found(principal.page()));
    }
    let authorise = match form.action.as_str() {
        "authorise" => true,
        "revoke" => false,
        _ => return Err(AppError::BadRequest(StatusCode::BAD_REQUEST)),
    };
    if authorise && form.confirm.is_none() {
        let errors = vec!["Confirm that you are allowed to test this asset.".to_owned()];
        return render_detail(
            &state,
            &principal,
            &scope,
            asset_id,
            StatusCode::UNPROCESSABLE_ENTITY,
            errors,
        )
        .await;
    }
    let changed =
        assets::set_active_authorized(&state.pool, project_id, asset_id, authorise).await?;
    let (action, notice) = match (changed, authorise) {
        (false, _) => (None, Flash::NotCoBrand),
        (true, true) => (
            Some(ACTIVE_TESTING_AUTHORISED_ACTION),
            Flash::ActiveTestingAuthorised,
        ),
        (true, false) => (
            Some(ACTIVE_TESTING_REVOKED_ACTION),
            Flash::ActiveTestingRevoked,
        ),
    };
    if let Some(action) = action {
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
        &format!("{}/assets/{asset_id}", base_url(&scope)),
        notice,
        state.config.cookie_secure,
    ))
}

/// Sets the scan cadence tier of one asset.
pub async fn cadence(
    State(state): State<AppState>,
    principal: Principal,
    scope: ProjectScope,
    AppPath((_, asset_id)): AppPath<(String, i64)>,
    AppForm(form): AppForm<CadenceForm>,
) -> Result<Response, AppError> {
    let project_id = scope.project().id;
    let tier = choice(Some(form.tier.as_str()), &assets::CADENCE_TIERS)?
        .ok_or(AppError::BadRequest(StatusCode::BAD_REQUEST))?;
    if !assets::set_cadence_tier(&state.pool, project_id, asset_id, tier).await? {
        return Ok(views::not_found(principal.page()));
    }
    record_audit_event(
        &state.pool,
        Some(principal.user_id()),
        Some(project_id),
        CADENCE_CHANGED_ACTION,
        &format!("{asset_id}:{tier}"),
    )
    .await?;
    Ok(flash::redirect(
        &format!("{}/assets/{asset_id}", base_url(&scope)),
        Flash::CadenceSaved,
        state.config.cookie_secure,
    ))
}

pub async fn add_note(
    State(state): State<AppState>,
    principal: Principal,
    scope: ProjectScope,
    AppPath((_, asset_id)): AppPath<(String, i64)>,
    AppForm(form): AppForm<NoteForm>,
) -> Result<Response, AppError> {
    let project_id = scope.project().id;
    if assets::find(&state.pool, project_id, asset_id)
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
            asset_id,
            StatusCode::UNPROCESSABLE_ENTITY,
            vec!["Write a note of 1 to 4000 characters.".to_owned()],
        )
        .await;
    };
    remediation::add_note(
        &state.pool,
        project_id,
        principal.user_id(),
        NoteTarget::Asset(asset_id),
        body,
    )
    .await?;
    Ok(flash::redirect(
        &format!("{}/assets/{asset_id}", base_url(&scope)),
        Flash::NoteSaved,
        state.config.cookie_secure,
    ))
}

/// Creates a tag (or finds the one with that name). Tags only matter once they are on an asset.
pub async fn create_tag(
    State(state): State<AppState>,
    principal: Principal,
    scope: ProjectScope,
    AppForm(form): AppForm<NewTag>,
) -> Result<Response, AppError> {
    let project_id = scope.project().id;
    let name = match tag_rules::normalise(&form.name) {
        Ok(name) => name,
        Err(error) => {
            return render_list(
                &state,
                &principal,
                &scope,
                StatusCode::UNPROCESSABLE_ENTITY,
                &AssetQuery::default(),
                vec![tag_error_message(&error)],
                ("", ""),
            )
            .await;
        }
    };
    let created =
        match tags::create(&state.pool, project_id, &name, Some(principal.user_id())).await {
            Ok(created) => created,
            Err(DbError::Invalid) => {
                return render_list(
                    &state,
                    &principal,
                    &scope,
                    StatusCode::UNPROCESSABLE_ENTITY,
                    &AssetQuery::default(),
                    vec![format!(
                        "A project can have at most {} tags.",
                        tag_rules::MAX_TAGS_PER_PROJECT
                    )],
                    ("", ""),
                )
                .await;
            }
            Err(error) => return Err(error.into()),
        };
    if created.is_new {
        record_audit_event(
            &state.pool,
            Some(principal.user_id()),
            Some(project_id),
            TAG_CREATED_ACTION,
            &created.tag.id.to_string(),
        )
        .await?;
    }
    Ok(flash::redirect(
        &format!("{}/assets", base_url(&scope)),
        Flash::TagSaved,
        state.config.cookie_secure,
    ))
}

pub async fn add_tag(
    State(state): State<AppState>,
    principal: Principal,
    scope: ProjectScope,
    AppPath((_, asset_id)): AppPath<(String, i64)>,
    AppForm(form): AppForm<TagChoice>,
) -> Result<Response, AppError> {
    let project_id = scope.project().id;
    let outcome = tags::assign(
        &state.pool,
        project_id,
        asset_id,
        form.tag_id,
        Some(principal.user_id()),
    )
    .await?;
    let notice = match outcome {
        Assigned::Missing => return Ok(views::not_found(principal.page())),
        Assigned::Added => {
            record_audit_event(
                &state.pool,
                Some(principal.user_id()),
                Some(project_id),
                ASSET_TAGGED_ACTION,
                &format!("{asset_id}:{}", form.tag_id),
            )
            .await?;
            Flash::TagApplied
        }
        Assigned::AlreadyThere | Assigned::TooMany => Flash::TagNotApplied,
    };
    Ok(flash::redirect(
        &format!("{}/assets/{asset_id}", base_url(&scope)),
        notice,
        state.config.cookie_secure,
    ))
}

pub async fn remove_tag(
    State(state): State<AppState>,
    principal: Principal,
    scope: ProjectScope,
    AppPath((_, asset_id, tag_id)): AppPath<(String, i64, i64)>,
) -> Result<Response, AppError> {
    let project_id = scope.project().id;
    if assets::find(&state.pool, project_id, asset_id)
        .await?
        .is_none()
    {
        return Ok(views::not_found(principal.page()));
    }
    // Removing a tag that is not there is not an error: a repeated click changes nothing and is not audited.
    if tags::unassign(&state.pool, project_id, asset_id, tag_id).await? {
        record_audit_event(
            &state.pool,
            Some(principal.user_id()),
            Some(project_id),
            ASSET_UNTAGGED_ACTION,
            &format!("{asset_id}:{tag_id}"),
        )
        .await?;
    }
    Ok(flash::redirect(
        &format!("{}/assets/{asset_id}", base_url(&scope)),
        Flash::TagRemoved,
        state.config.cookie_secure,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn facts_read_as_text() {
        let fact = serde_json::json!({
            "status": 200, "self_signed": false, "a": ["192.0.2.1", "192.0.2.2"], "aaaa": [],
            "tls": {"not_after": null},
        });
        assert_eq!(
            fact_text(&fact),
            "a: 192.0.2.1, 192.0.2.2; aaaa: none; self signed: no; status: 200; tls: (not after: none)"
        );
        assert_eq!(fact_text(&Value::from("nginx")), "nginx");
    }
}
