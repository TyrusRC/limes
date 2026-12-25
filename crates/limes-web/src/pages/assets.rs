//! Assets: the filtered list, adding an asset, the asset page and the decision on candidate assets.

use std::collections::HashMap;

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
use limes_db::screenshots;
use limes_db::{
    DbError,
    assets::{self, Asset, AssetFilter, CandidateDecision, Fact, FactVersion},
    dashboard::{self, AssetRisk},
    findings::{self, FindingFilter, FindingRow},
    overview::{self, IssueGain},
    record_audit_event,
    remediation::{self, MessageRow, NoteTarget},
    subsidiaries::{self, Subsidiary},
    tags::{self, Assigned, Tag, TagCount},
    targets, vendors,
};
use serde::Deserialize;
use serde_json::Value;

use super::{
    scan_level::{LevelFields, LevelView},
    support::{
        PAGE_SIZE, SortColumn, Sorter, base_url, choice, clean_body, clean_term, query_string,
        severity_label, shorten,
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
/// The sortable columns; "Tags" is a list of pills with no single value to order a row by.
const SORT_COLUMNS: [SortColumn; 6] = [
    ("value", "ascending"),
    ("scope", "ascending"),
    ("state", "ascending"),
    ("score", "ascending"),
    ("findings", "descending"),
    ("last_seen", "descending"),
];
/// The longest host name.
const MAX_NAME_CHARS: usize = 253;
const MAX_REASON_CHARS: usize = 500;
const MAX_FACT_VALUE_CHARS: usize = 500;
const MAX_FINDINGS_SHOWN: i64 = 50;
/// Addresses or technologies named in the short summary of an asset.
const MAX_GLANCE_ITEMS: usize = 6;

#[derive(Deserialize, Default)]
pub struct AssetQuery {
    scope: Option<String>,
    state: Option<String>,
    kind: Option<String>,
    tag: Option<String>,
    q: Option<String>,
    /// A root domain or network: only what lies under it.
    target: Option<i64>,
    subsidiary: Option<i64>,
    after: Option<i64>,
    sort: Option<String>,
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
            target_id: self.target,
            subsidiary_id: self.subsidiary,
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
    mode: String,
    #[serde(flatten)]
    level: LevelFields,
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
    /// Empty without a target filter.
    target: String,
    /// Empty without a subsidiary filter.
    subsidiary: String,
}

struct AssetRow {
    asset: Asset,
    is_candidate: bool,
    tags: Vec<String>,
    score: Option<i16>,
    open_findings: i64,
    worst: Option<&'static str>,
}

#[derive(Template)]
#[template(path = "assets.html")]
struct AssetsPage {
    page: Page,
    base: String,
    rows: Vec<AssetRow>,
    /// Columns that would be empty on every row are left out.
    has_tags: bool,
    has_candidates: bool,
    /// One of the filters behind "More filters" is set.
    has_more_filters: bool,
    is_filtered: bool,
    filters: Filters,
    /// The name of the target the list is limited to, when it is one of this project.
    target_name: Option<String>,
    subsidiaries: Vec<Subsidiary>,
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
    sort: Sorter,
    can_act: bool,
    errors: Vec<String>,
    form_kind: String,
    form_value: String,
}

struct FactRow {
    kind: String,
    key: String,
    /// The fields of the value in words; a value without fields is one entry without a name.
    values: Vec<(String, String)>,
    source: String,
}

struct AssetFinding {
    id: i64,
    severity: &'static str,
    title: String,
    category: String,
    location: String,
    first_seen: String,
    kev: bool,
    /// Points this asset and the rating gain when the finding's issue is fixed here.
    asset_gain: u32,
    project_gain: u16,
    is_manual: bool,
}

struct BestFix {
    title: String,
    asset_gain: u32,
    project_gain: u16,
}

#[derive(Template)]
#[template(path = "asset_detail.html")]
struct AssetPage {
    screenshots: Vec<screenshots::Listed>,
    page: Page,
    base: String,
    asset: Asset,
    facts: Vec<FactRow>,
    history: Vec<FactRow>,
    /// The worst open findings, at most [`MAX_FINDINGS_SHOWN`].
    findings: Vec<AssetFinding>,
    shown_findings: i64,
    open_total: i64,
    /// Open findings by severity, worst first.
    severities: Vec<(&'static str, i64)>,
    /// The filter that lists all findings of the asset.
    findings_query: String,
    /// The asset is part of the rating; its score can still be missing.
    is_rated: bool,
    score: Option<u16>,
    grade: Option<String>,
    coverage_percent: i32,
    /// The score with everything fixed, and how much more that is.
    after_fixes: Option<(u16, u16)>,
    /// The finding whose fix alone gives this asset the most.
    best_fix: Option<BestFix>,
    glance: Vec<Glance>,
    can_scan: bool,
    can_decide: bool,
    can_manage: bool,
    /// Active testing of this asset is a person's to authorise and revoke.
    has_testing_switch: bool,
    may_authorise: bool,
    is_active_authorized: bool,
    /// A host outside the owned roots, which scans only test as a web site.
    is_web_only: bool,
    cadence_tiers: &'static [&'static str],
    scheduled_modes: &'static [&'static str],
    level: LevelView,
    notes: Vec<MessageRow>,
    tags: Vec<Tag>,
    addable_tags: Vec<Tag>,
    errors: Vec<String>,
}

/// The icon of an asset kind.
fn kind_icon(kind: &str) -> &'static str {
    match kind {
        "root_domain" => "globe",
        "cidr" => "network",
        "ip" => "map-pin",
        _ => "server",
    }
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
        AssetError::NotInternalAddress => {
            "That is not a private address or network.".to_owned()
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
    // An unknown key is a bad request before anything is read.
    let sort_key =
        choice(query.sort.as_deref(), &SORT_COLUMNS.map(|(key, _)| key))?.unwrap_or_default();
    let mut found = assets::list_sorted(
        &state.pool,
        scope.project().id,
        &filter,
        sort_key,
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
        target: filter
            .target_id
            .map_or_else(String::new, |id| id.to_string()),
        subsidiary: filter
            .subsidiary_id
            .map_or_else(String::new, |id| id.to_string()),
    };
    let target_name = match filter.target_id {
        Some(id) => targets::find(&state.pool, scope.project().id, id)
            .await?
            .map(|target| target.value),
        None => None,
    };
    let query_after = |after: &str| {
        query_string(&[
            ("scope", &filters.scope),
            ("state", &filters.state),
            ("kind", &filters.kind),
            ("tag", &filters.tag),
            ("q", &filters.q),
            ("target", &filters.target),
            ("subsidiary", &filters.subsidiary),
            ("sort", sort_key),
            ("after", after),
        ])
    };
    let sort = Sorter::new(
        format!("{}/assets", base_url(scope)),
        &SORT_COLUMNS,
        Some(sort_key),
        vec![
            ("scope", filters.scope.clone()),
            ("state", filters.state.clone()),
            ("kind", filters.kind.clone()),
            ("tag", filters.tag.clone()),
            ("q", filters.q.clone()),
            ("target", filters.target.clone()),
            ("subsidiary", filters.subsidiary.clone()),
        ],
    )?;
    let filter_query = query_after("");
    let next_query = found
        .last()
        .filter(|_| has_more)
        .map(|last| query_after(&last.id.to_string()));
    let ids: Vec<i64> = found.iter().map(|asset| asset.id).collect();
    let risks: HashMap<i64, AssetRisk> =
        dashboard::asset_risks(&state.pool, scope.project().id, &ids)
            .await?
            .into_iter()
            .map(|risk| (risk.asset_id, risk))
            .collect();
    let mut tag_names = tags::names_for_assets(&state.pool, scope.project().id, &ids).await?;
    let rows = found
        .into_iter()
        .map(|asset| {
            let risk = risks.get(&asset.id);
            AssetRow {
                score: risk.and_then(|risk| risk.score),
                open_findings: risk.map_or(0, |risk| risk.open_findings),
                worst: risk
                    .and_then(|risk| risk.worst_severity)
                    .map(severity_label),
                is_candidate: asset.scope_tier == "candidate",
                tags: tag_names.remove(&asset.id).unwrap_or_default(),
                asset,
            }
        })
        .collect::<Vec<_>>();
    Ok(views::render(
        status,
        &AssetsPage {
            page: principal.page_in(scope, Section::Assets),
            base: base_url(scope),
            has_tags: rows.iter().any(|row| !row.tags.is_empty()),
            has_candidates: rows.iter().any(|row| row.is_candidate),
            has_more_filters: !filters.state.is_empty() || !filters.tag.is_empty(),
            is_filtered: !(filters.scope.is_empty()
                && filters.state.is_empty()
                && filters.kind.is_empty()
                && filters.tag.is_empty()
                && filters.q.is_empty()
                && filters.target.is_empty()
                && filters.subsidiary.is_empty()),
            rows,
            filters,
            target_name,
            subsidiaries: subsidiaries::list(&state.pool, scope.project().id).await?,
            scopes: &SCOPES,
            states: &STATES,
            kinds: &KINDS,
            tags: tags::list(&state.pool, scope.project().id).await?,
            total,
            filter_query,
            is_first_page: after == 0,
            next_query,
            sort,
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
        is_admin: scope.role().allows(limes_core::role::Role::Admin),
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
        if outcome.is_under_vendor {
            Flash::AssetUnderVendor
        } else if outcome.added.created || outcome.added.testing_authorised {
            Flash::AssetSaved
        } else {
            Flash::AssetKnown
        },
        state.config.cookie_secure,
    ))
}

/// A fact in words: a list as `a, b` and an object as `name: value; name: value`, without quotes and braces.
pub(super) fn readable(value: &Value) -> String {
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

fn fact_values(value: &Value) -> Vec<(String, String)> {
    let text = |value: &Value| shorten(&readable(value), MAX_FACT_VALUE_CHARS);
    match value {
        Value::Object(fields) if !fields.is_empty() => fields
            .iter()
            .map(|(name, value)| (name.replace('_', " "), text(value)))
            .collect(),
        other => vec![(String::new(), text(other))],
    }
}

/// One line of the short summary of an asset. Technologies are kept apart, so each gets its icon; `text` then only
/// says how many are not named.
struct Glance {
    label: &'static str,
    technologies: Vec<String>,
    text: String,
}

/// What people ask first about a host: where it is, what it runs and how long its certificate lasts.
fn glance(facts: &[Fact]) -> Vec<Glance> {
    let texts = |value: Option<&Value>| -> Vec<String> {
        match value {
            Some(Value::String(text)) => vec![text.clone()],
            Some(Value::Array(items)) => items
                .iter()
                .filter_map(|item| item.as_str().map(str::to_owned))
                .collect(),
            _ => Vec::new(),
        }
    };
    let collect = |kind: &str, fields: &[&str]| {
        let mut found: Vec<String> = Vec::new();
        for text in facts
            .iter()
            .filter(|fact| fact.kind == kind)
            .flat_map(|fact| fields.iter().flat_map(|field| texts(fact.value.get(field))))
        {
            if !text.is_empty() && !found.contains(&text) {
                found.push(text);
            }
        }
        found
    };
    let more = |count: usize| match count.saturating_sub(MAX_GLANCE_ITEMS) {
        0 => String::new(),
        more => format!("and {more} more"),
    };
    let listed = |mut items: Vec<String>| {
        let rest = more(items.len());
        items.truncate(MAX_GLANCE_ITEMS);
        match rest.as_str() {
            "" => items.join(", "),
            rest => format!("{} {rest}", items.join(", ")),
        }
    };
    let text = |label, text| Glance {
        label,
        technologies: Vec::new(),
        text,
    };
    let technologies = |label, field| {
        let mut names = collect("http", &[field]);
        let text = more(names.len());
        names.truncate(MAX_GLANCE_ITEMS);
        Glance {
            label,
            technologies: names,
            text,
        }
    };
    let first_end = collect("tls", &["not_after"]).into_iter().min();
    [
        text(
            "Addresses",
            listed(collect("dns", &["addresses", "a", "aaaa"])),
        ),
        technologies("Web server", "webserver"),
        technologies("Technologies", "technologies"),
        text(
            "Certificate until",
            first_end.map_or_else(String::new, |end| end.chars().take(10).collect()),
        ),
    ]
    .into_iter()
    .filter(|item| !item.text.is_empty() || !item.technologies.is_empty())
    .collect()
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
    let screenshots = screenshots::for_assets(&state.pool, project_id, &[asset_id]).await?;
    let filter = FindingFilter {
        asset_id: Some(asset_id),
        unresolved_only: true,
        ..FindingFilter::default()
    };
    let open =
        findings::list_findings(&state.pool, project_id, &filter, None, MAX_FINDINGS_SHOWN).await?;
    let counts = findings::asset_severity_counts(&state.pool, project_id, asset_id).await?;
    let rating = overview::asset_rating(&state.pool, project_id, asset_id).await?;
    let gains = rating.as_ref().map(|known| &known.fixes);
    let findings: Vec<AssetFinding> = open
        .into_iter()
        .map(|row| {
            let gain = gains.and_then(|gains| gains.get(&row.definition_id).copied());
            asset_finding(row, gain)
        })
        .collect();
    let can_scan = scope.role().allows(limes_core::role::Role::Standard)
        && ((asset.scope_tier == "owned_root" && asset.kind == "root_domain")
            || (is_web_only && (is_active_authorized || asset.scope_tier == "owned_host"))
            || (matches!(asset.kind.as_str(), "ip" | "cidr")
                && asset.scope_tier == "owned_host"
                && is_active_authorized
                && limes_core::asset::scan_addresses(&asset.value).is_ok()));
    let notes =
        remediation::list_notes(&state.pool, project_id, NoteTarget::Asset(asset_id)).await?;
    let asset_tags = tags::for_asset(&state.pool, project_id, asset_id).await?;
    let addable_tags = tags::list(&state.pool, project_id)
        .await?
        .into_iter()
        // A scan's tag stays on offer: adding it makes it the person's.
        .filter(|tag| asset_tags.iter().all(|held| held.auto || held.id != tag.id))
        .map(|tag| Tag {
            id: tag.id,
            name: tag.name,
            auto: false,
        })
        .collect();
    let version_row = |version: FactVersion| FactRow {
        values: fact_values(&version.value),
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
            has_testing_switch: asset.scope_tier == "co_brand"
                || (matches!(asset.kind.as_str(), "ip" | "cidr")
                    && asset.scope_tier == "owned_host"),
            may_authorise: !matches!(asset.kind.as_str(), "ip" | "cidr")
                || scope.role().allows(limes_core::role::Role::Admin),
            is_active_authorized,
            is_web_only,
            cadence_tiers: &assets::CADENCE_TIERS,
            scheduled_modes: &assets::SCHEDULED_MODES,
            level: LevelView::of(
                &assets::scheduled_profile(&state.pool, project_id, asset_id).await?,
            ),
            can_decide: asset.scope_tier == "candidate"
                && scope.role().allows(limes_core::role::Role::Standard),
            glance: glance(&facts),
            facts: facts
                .into_iter()
                .map(|fact| FactRow {
                    values: fact_values(&fact.value),
                    kind: fact.kind,
                    key: fact.key,
                    source: fact.source,
                })
                .collect(),
            history: history.into_iter().map(version_row).collect(),
            screenshots,
            notes,
            tags: asset_tags,
            addable_tags,
            can_scan,
            shown_findings: MAX_FINDINGS_SHOWN,
            open_total: counts.iter().sum(),
            severities: (0..5)
                .rev()
                .map(|severity| (severity_label(severity), counts[severity as usize]))
                .collect(),
            findings_query: query_string(&[("asset", &asset.value)]),
            after_fixes: rating.as_ref().and_then(|known| {
                let after = known.score_if_all_fixed?;
                Some((after, after.saturating_sub(known.score?)))
            }),
            best_fix: findings
                .iter()
                .rev()
                .max_by_key(|finding| (finding.asset_gain, finding.project_gain))
                .filter(|finding| finding.asset_gain > 0)
                .map(|finding| BestFix {
                    title: finding.title.clone(),
                    asset_gain: finding.asset_gain,
                    project_gain: finding.project_gain,
                }),
            findings,
            is_rated: rating.is_some(),
            score: rating.as_ref().and_then(|known| known.score),
            coverage_percent: rating
                .as_ref()
                .map_or(0, |known| i32::from(known.coverage_permille) / 10),
            grade: rating.and_then(|known| known.grade),
            asset,
            errors,
        },
    ))
}

fn asset_finding(row: FindingRow, gain: Option<IssueGain>) -> AssetFinding {
    AssetFinding {
        asset_gain: gain.map_or(0, |gain| gain.assets),
        project_gain: gain.map_or(0, |gain| gain.project),
        category: row.category,
        first_seen: row.first_seen,
        kev: row.kev,
        id: row.id,
        severity: severity_label(row.severity),
        title: row.definition_title,
        is_manual: row.source == "manual",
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
    let is_under_vendor =
        decided && vendors::under_vendor_domain(&state.pool, project_id, &[asset_id]).await?;
    let (action, notice) = match (decided, decision) {
        (false, _) => (None, Flash::AssetNotACandidate),
        (true, CandidateDecision::Accept) => (
            Some(ASSET_ACCEPTED_ACTION),
            if is_under_vendor {
                Flash::AssetUnderVendor
            } else {
                Flash::AssetAccepted
            },
        ),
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
    let is_address = assets::find(&state.pool, project_id, asset_id)
        .await?
        .is_some_and(|asset| matches!(asset.kind.as_str(), "ip" | "cidr"));
    if authorise && is_address && !scope.role().allows(limes_core::role::Role::Admin) {
        return Ok(views::forbidden(principal.page()));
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
    let mode = choice(Some(form.mode.as_str()), &assets::SCHEDULED_MODES)?
        .ok_or(AppError::BadRequest(StatusCode::BAD_REQUEST))?;
    let profile = form
        .level
        .profile()
        .map_err(|_| AppError::BadRequest(StatusCode::UNPROCESSABLE_ENTITY))?;
    if !assets::set_cadence_tier(&state.pool, project_id, asset_id, tier).await? {
        return Ok(views::not_found(principal.page()));
    }
    if !assets::set_scheduled_mode(&state.pool, project_id, asset_id, mode).await? {
        return Ok(views::not_found(principal.page()));
    }
    if !assets::set_scheduled_profile(&state.pool, project_id, asset_id, &profile).await? {
        return Ok(views::not_found(principal.page()));
    }
    let level = profile.level.as_str();
    record_audit_event(
        &state.pool,
        Some(principal.user_id()),
        Some(project_id),
        CADENCE_CHANGED_ACTION,
        &format!("{asset_id}:{tier}:{mode}:{level}"),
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
        let shown: Vec<String> = fact_values(&fact)
            .into_iter()
            .map(|(name, value)| format!("{name}={value}"))
            .collect();
        assert_eq!(
            shown,
            [
                "a=192.0.2.1, 192.0.2.2",
                "aaaa=none",
                "self signed=no",
                "status=200",
                "tls=not after: none",
            ]
        );
        assert_eq!(
            fact_values(&Value::from("nginx")),
            [(String::new(), "nginx".to_owned())]
        );
    }

    #[test]
    fn the_glance_names_what_an_asset_is_and_runs() {
        let fact = |kind: &str, value: Value| Fact {
            kind: kind.to_owned(),
            key: String::new(),
            value,
            source: String::new(),
        };
        let addresses: Vec<String> = (1..=8).map(|n| format!("192.0.2.{n}")).collect();
        let shown = glance(&[
            fact("dns", serde_json::json!({"a": addresses, "aaaa": []})),
            fact(
                "http",
                serde_json::json!({"webserver": "nginx", "technologies": ["PHP"]}),
            ),
            fact(
                "http",
                serde_json::json!({"webserver": "nginx", "technologies": ["PHP", "jQuery"]}),
            ),
            fact(
                "tls",
                serde_json::json!({"not_after": "2027-03-01T00:00:00Z"}),
            ),
            fact(
                "tls",
                serde_json::json!({"not_after": "2027-01-01T00:00:00Z"}),
            ),
        ]);
        let shown: Vec<_> = shown
            .iter()
            .map(|item| (item.label, item.technologies.join(", "), item.text.as_str()))
            .collect();
        let many = "192.0.2.1, 192.0.2.2, 192.0.2.3, 192.0.2.4, 192.0.2.5, 192.0.2.6 and 2 more";
        assert_eq!(
            shown,
            [
                ("Addresses", String::new(), many),
                ("Web server", "nginx".to_owned(), ""),
                ("Technologies", "PHP, jQuery".to_owned(), ""),
                ("Certificate until", String::new(), "2027-01-01"),
            ]
        );
        assert!(glance(&[]).is_empty());
    }
}
