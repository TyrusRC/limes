//! The findings list: filters, sorting, and the bulk decision about the selected findings.

use askama::Template;
use axum::{
    body::Bytes,
    extract::{Query, State},
    http::{StatusCode, Uri},
    response::Response,
};
use limes_core::{
    finding::{Category, Severity, Source},
    role::Role,
};
use limes_db::{
    DbError,
    findings::{
        self, BulkOutcome, BulkWaiver, FindingFilter, FindingRow, FindingSort, MAX_BULK_WAIVERS,
        SortCursor,
    },
    projects::{self, Member},
    subsidiaries::{self, Subsidiary},
    targets,
};
use serde::Deserialize;

use super::support::{
    Decision, EXPIRY_CHOICES_DAYS, LIKELY_EPSS, PAGE_SIZE, base_url, choice, clean_term, cvss_text,
    epss_text, is_cve, parse_decision, query_string, severity_label, shorten,
};
use crate::{
    AppState,
    error::AppError,
    extract::AppQuery,
    filters,
    flash::{self, Flash},
    policy::{Principal, ProjectScope},
    views::{self, Page, Section},
};

const MAX_LOCATION_CHARS: usize = 120;
const MAX_ASSET_TERM_CHARS: usize = 253;
const MAX_DEFINITION_ID_CHARS: usize = 200;
pub const MAX_TEXT_CHARS: usize = 100;
/// The list opens on what still needs work; `all` shows the rest too.
const DEFAULT_STATUS: &str = "unresolved";
const DEFAULT_SORT: &str = "severity";

/// A filter value and what the page calls it.
type Labelled = (&'static str, &'static str);

const STATUSES: [Labelled; 7] = [
    ("all", "Any"),
    ("unresolved", "Unresolved"),
    ("open", "Open"),
    ("regressed", "Regressed"),
    ("waived", "Waived"),
    ("false_positive", "False positive"),
    ("fixed", "Fixed"),
];
const AGES: [Labelled; 6] = [
    ("", "Any"),
    ("last-7", "Last 7 days"),
    ("last-30", "Last 30 days"),
    ("over-30", "Over 30 days ago"),
    ("over-90", "Over 90 days ago"),
    ("over-180", "Over 180 days ago"),
];
const EXPLOITATION: [Labelled; 4] = [
    ("", "Any"),
    ("kev", "Known exploited (KEV)"),
    ("likely", "EPSS 10% or more"),
    ("cve", "Any CVE"),
];
const OVERDUE: [Labelled; 2] = [("", "Any"), ("yes", "Overdue only")];
const SORTS: [Labelled; 6] = [
    ("severity", "Severity"),
    ("exploitation", "Exploitation (KEV, EPSS)"),
    ("cvss", "CVSS"),
    ("newest", "Newest first"),
    ("oldest", "Oldest first"),
    ("last_seen", "Last seen"),
];

#[derive(Deserialize, Default)]
pub struct FindingQuery {
    severity: Option<String>,
    status: Option<String>,
    category: Option<String>,
    source: Option<String>,
    asset: Option<String>,
    age: Option<String>,
    exploitation: Option<String>,
    overdue: Option<String>,
    definition: Option<String>,
    cve: Option<String>,
    q: Option<String>,
    /// A root domain or network: only findings under it.
    target: Option<i64>,
    /// Only findings of assets of this subsidiary.
    subsidiary: Option<i64>,
    sort: Option<String>,
    after_key: Option<f64>,
    after_id: Option<i64>,
}

/// The checked query, as the form shows it again.
struct Filters {
    severity: String,
    status: String,
    category: String,
    source: String,
    asset: String,
    age: String,
    exploitation: String,
    overdue: String,
    definition: String,
    cve: String,
    q: String,
    /// Empty without a target filter.
    target: String,
    /// Empty without a subsidiary filter.
    subsidiary: String,
    sort: String,
}

impl Filters {
    fn pairs(&self) -> Vec<(&str, &str)> {
        vec![
            ("severity", &self.severity),
            ("status", &self.status),
            ("category", &self.category),
            ("source", &self.source),
            ("asset", &self.asset),
            ("age", &self.age),
            ("exploitation", &self.exploitation),
            ("overdue", &self.overdue),
            ("definition", &self.definition),
            ("cve", &self.cve),
            ("q", &self.q),
            ("target", &self.target),
            ("subsidiary", &self.subsidiary),
            ("sort", &self.sort),
        ]
    }

    fn sort(&self) -> FindingSort {
        match self.sort.as_str() {
            "exploitation" => FindingSort::Exploitation,
            "cvss" => FindingSort::Cvss,
            "newest" => FindingSort::Newest,
            "oldest" => FindingSort::Oldest,
            "last_seen" => FindingSort::LastSeen,
            _ => FindingSort::Severity,
        }
    }

    fn finding_filter(&self) -> FindingFilter {
        let filled = |text: &str| (!text.is_empty()).then(|| text.to_owned());
        let days = |prefix: &str| self.age.strip_prefix(prefix)?.parse().ok();
        FindingFilter {
            severity: self.severity.parse().ok(),
            // `unresolved` and `all` are not stored statuses, so they parse to no status filter.
            status: self.status.parse().ok(),
            unresolved_only: self.status == DEFAULT_STATUS,
            category: self.category.parse().ok(),
            source: self.source.parse().ok(),
            asset_contains: filled(&self.asset),
            definition_id: filled(&self.definition),
            cve: filled(&self.cve),
            text: filled(&self.q),
            target_id: self.target.parse().ok(),
            subsidiary_id: self.subsidiary.parse().ok(),
            has_cve: self.exploitation == "cve",
            kev_only: self.exploitation == "kev",
            min_epss: (self.exploitation == "likely").then_some(LIKELY_EPSS),
            first_seen_within_days: days("last-"),
            older_than_days: days("over-"),
            overdue_only: self.overdue == "yes",
            ..FindingFilter::default()
        }
    }
}

fn severities() -> Vec<&'static str> {
    Severity::ALL.iter().rev().map(|s| s.as_str()).collect()
}

fn categories() -> Vec<&'static str> {
    Category::ALL.iter().map(|c| c.as_str()).collect()
}

fn sources() -> Vec<&'static str> {
    Source::ALL.iter().map(|s| s.as_str()).collect()
}

/// Checks every value of the query against what the page offers; anything else is a bad request.
fn parse_filters(query: &FindingQuery) -> Result<Filters, AppError> {
    let one_of = |value: &Option<String>, allowed: &[&str], default: &str| {
        choice(value.as_deref(), allowed).map(|found| found.unwrap_or(default).to_owned())
    };
    let values = |labelled: &[Labelled]| -> Vec<&'static str> {
        labelled.iter().map(|(value, _)| *value).collect()
    };
    let term = |value: &Option<String>, max_chars: usize| {
        clean_term(value.as_deref(), max_chars).map(|text| text.unwrap_or_default().to_owned())
    };
    let cve = term(&query.cve, MAX_TEXT_CHARS)?;
    if !cve.is_empty() && !is_cve(&cve) {
        return Err(AppError::BadRequest(StatusCode::BAD_REQUEST));
    }
    Ok(Filters {
        severity: one_of(&query.severity, &severities(), "")?,
        status: one_of(&query.status, &values(&STATUSES), DEFAULT_STATUS)?,
        category: one_of(&query.category, &categories(), "")?,
        source: one_of(&query.source, &sources(), "")?,
        asset: term(&query.asset, MAX_ASSET_TERM_CHARS)?,
        age: one_of(&query.age, &values(&AGES), "")?,
        exploitation: one_of(&query.exploitation, &values(&EXPLOITATION), "")?,
        overdue: one_of(&query.overdue, &values(&OVERDUE), "")?,
        definition: term(&query.definition, MAX_DEFINITION_ID_CHARS)?,
        cve,
        q: term(&query.q, MAX_TEXT_CHARS)?,
        target: query.target.map_or_else(String::new, |id| id.to_string()),
        subsidiary: query
            .subsidiary
            .map_or_else(String::new, |id| id.to_string()),
        sort: one_of(&query.sort, &values(&SORTS), DEFAULT_SORT)?,
    })
}

struct SelectOption {
    value: &'static str,
    label: String,
    is_selected: bool,
}

/// One drop-down of the filter bar.
struct SelectField {
    name: &'static str,
    label: &'static str,
    options: Vec<SelectOption>,
}

fn select(
    name: &'static str,
    label: &'static str,
    options: impl IntoIterator<Item = Labelled>,
    current: &str,
) -> SelectField {
    SelectField {
        name,
        label,
        options: options
            .into_iter()
            .map(|(value, label)| SelectOption {
                value,
                label: filters::words(label),
                is_selected: value == current,
            })
            .collect(),
    }
}

fn selects(filters: &Filters) -> Vec<SelectField> {
    let any = |names: Vec<&'static str>| {
        std::iter::once(("", "Any")).chain(names.into_iter().map(|name| (name, name)))
    };
    vec![
        select("severity", "Severity", any(severities()), &filters.severity),
        select("status", "Status", STATUSES, &filters.status),
        select("category", "Category", any(categories()), &filters.category),
        select("source", "Source", any(sources()), &filters.source),
        select("age", "First seen", AGES, &filters.age),
        select(
            "exploitation",
            "Exploitation",
            EXPLOITATION,
            &filters.exploitation,
        ),
        select("overdue", "SLA", OVERDUE, &filters.overdue),
        select("sort", "Sort by", SORTS, &filters.sort),
    ]
}

struct ListRow {
    id: i64,
    is_selected: bool,
    severity: &'static str,
    title: String,
    /// Set for a manual finding.
    author: Option<String>,
    category: String,
    asset_id: i64,
    asset: String,
    location: String,
    kev: bool,
    epss: Option<String>,
    cvss: Option<String>,
    status: String,
    first_seen: String,
    last_seen: String,
    due_at: String,
    is_overdue: bool,
}

fn list_row(row: FindingRow, selected: &[i64]) -> ListRow {
    ListRow {
        id: row.id,
        is_selected: selected.contains(&row.id),
        severity: severity_label(row.severity),
        title: row.definition_title,
        author: row.author,
        category: row.category,
        asset_id: row.asset_id,
        asset: row.asset_value,
        location: shorten(&row.location, MAX_LOCATION_CHARS),
        kev: row.kev,
        epss: row.epss.map(epss_text),
        cvss: row.cvss.map(cvss_text),
        status: row.effective_status,
        first_seen: row.first_seen,
        last_seen: row.last_seen,
        due_at: row.due_at,
        is_overdue: row.is_overdue,
    }
}

/// A column heading; one that the list can be sorted by carries the query that does it.
struct Head {
    label: &'static str,
    query: Option<String>,
    /// The `aria-sort` of the column the list is sorted by now.
    order: Option<&'static str>,
    is_shown: bool,
    /// A second value in the same column that the list can be sorted by: its name, the query, and whether it is.
    also: Option<(&'static str, String, bool)>,
}

fn heads(filters: &Filters, has_exploitation: bool) -> Vec<Head> {
    let sorted_by = |sort: &str| {
        let mut pairs = filters.pairs();
        pairs.retain(|(name, _)| *name != "sort");
        pairs.push(("sort", sort));
        Some(query_string(&pairs))
    };
    let current = filters.sort.as_str();
    let column = |label, sort: Option<&str>| Head {
        label,
        query: sort.and_then(sorted_by),
        order: sort
            .is_some_and(|sort| sort == current)
            .then_some("descending"),
        is_shown: true,
        also: None,
    };
    let first_seen = Head {
        order: match current {
            "newest" => Some("descending"),
            "oldest" => Some("ascending"),
            "last_seen" => Some("descending"),
            _ => None,
        },
        also: sorted_by("last_seen").map(|query| ("last seen", query, current == "last_seen")),
        // A second click turns the order round.
        ..column(
            "First seen",
            Some(if current == "newest" {
                "oldest"
            } else {
                "newest"
            }),
        )
    };
    vec![
        column("Severity", Some("severity")),
        column("Finding", None),
        column("Asset", None),
        Head {
            is_shown: has_exploitation,
            ..column("Exploitation", Some("exploitation"))
        },
        column("Status", None),
        first_seen,
    ]
}

/// The drop-downs that are always in view; the others wait behind "More filters".
const PRIMARY_FILTERS: usize = 3;

#[derive(Template)]
#[template(path = "findings.html")]
struct FindingsPage {
    page: Page,
    base: String,
    rows: Vec<ListRow>,
    heads: Vec<Head>,
    has_exploitation: bool,
    /// How many findings the filters select, on all pages.
    total: i64,
    is_first_page: bool,
    is_filtered: bool,
    has_more_filters: bool,
    /// These filters without the position.
    filter_query: String,
    filters: Filters,
    /// The name of the target the list is limited to, when it is one of this project.
    target_name: Option<String>,
    subsidiaries: Vec<Subsidiary>,
    selects: Vec<SelectField>,
    /// This page's own query, so a decision comes back to the same rows.
    current_query: String,
    next_query: Option<String>,
    can_act: bool,
    members: Vec<Member>,
    expiry_choices: &'static [u32],
    justification: String,
    errors: Vec<String>,
}

pub async fn list(
    State(state): State<AppState>,
    principal: Principal,
    scope: ProjectScope,
    AppQuery(query): AppQuery<FindingQuery>,
) -> Result<Response, AppError> {
    render(
        &state,
        &principal,
        &scope,
        StatusCode::OK,
        &query,
        &BulkForm::default(),
        Vec::new(),
    )
    .await
}

async fn render(
    state: &AppState,
    principal: &Principal,
    scope: &ProjectScope,
    status: StatusCode,
    query: &FindingQuery,
    draft: &BulkForm,
    errors: Vec<String>,
) -> Result<Response, AppError> {
    let filters = parse_filters(query)?;
    let after = query
        .after_key
        .zip(query.after_id)
        .map(|(key, id)| SortCursor { key, id });
    let mut found = findings::list_findings_sorted(
        &state.pool,
        scope.project().id,
        &filters.finding_filter(),
        filters.sort(),
        after,
        PAGE_SIZE + 1,
    )
    .await?;
    let has_more = found.len() > PAGE_SIZE as usize;
    found.truncate(PAGE_SIZE as usize);
    let query_after = |cursor: SortCursor| {
        let (key, id) = (cursor.key.to_string(), cursor.id.to_string());
        let mut pairs = filters.pairs();
        pairs.extend([("after_key", key.as_str()), ("after_id", id.as_str())]);
        query_string(&pairs)
    };
    let next_query = found
        .last()
        .filter(|_| has_more)
        .map(|last| query_after(last.sort_cursor()));
    let current_query = after.map_or_else(|| query_string(&filters.pairs()), query_after);
    let total =
        findings::count_findings(&state.pool, scope.project().id, &filters.finding_filter())
            .await?;
    let target_name = match query.target {
        Some(id) => targets::find(&state.pool, scope.project().id, id)
            .await?
            .map(|target| target.value),
        None => None,
    };
    let subsidiaries = subsidiaries::list(&state.pool, scope.project().id).await?;
    let has_exploitation = found
        .iter()
        .any(|row| row.kev || row.epss.is_some() || row.cvss.is_some());
    let filter_query = query_string(&filters.pairs());
    let has_more_filters = filters.sort != DEFAULT_SORT
        || [
            &filters.source,
            &filters.age,
            &filters.exploitation,
            &filters.overdue,
        ]
        .iter()
        .any(|value| !value.is_empty());
    let is_filtered = filters.pairs().iter().any(|(name, value)| match *name {
        "status" => *value != DEFAULT_STATUS,
        "sort" => false,
        _ => !value.is_empty(),
    });
    let can_act = scope.role().allows(Role::Standard);
    let members = if can_act {
        projects::members(&state.pool, scope.project().id).await?
    } else {
        Vec::new()
    };
    Ok(views::render(
        status,
        &FindingsPage {
            page: principal.page_in(scope, Section::Findings),
            base: base_url(scope),
            rows: found
                .into_iter()
                .map(|row| list_row(row, &draft.finding_ids))
                .collect(),
            selects: selects(&filters),
            heads: heads(&filters, has_exploitation),
            has_exploitation,
            total,
            is_first_page: after.is_none(),
            is_filtered,
            has_more_filters,
            filter_query,
            filters,
            target_name,
            subsidiaries,
            current_query,
            next_query,
            can_act,
            members,
            expiry_choices: &EXPIRY_CHOICES_DAYS,
            justification: draft.justification.clone(),
            errors,
        },
    ))
}

/// What the bulk form said, read from the raw body because `finding_id` repeats. The form also carries the fields
/// of a remediation request, which are ignored here.
#[derive(Default)]
struct BulkForm {
    finding_ids: Vec<i64>,
    kind: String,
    justification: String,
    expires_days: String,
    query: String,
}

fn parse_form(body: &[u8]) -> Result<BulkForm, AppError> {
    let bad = || AppError::BadRequest(StatusCode::BAD_REQUEST);
    let mut form = BulkForm::default();
    for (name, value) in form_urlencoded::parse(body) {
        match name.as_ref() {
            "finding_id" => {
                if form.finding_ids.len() >= MAX_BULK_WAIVERS {
                    return Err(bad());
                }
                form.finding_ids.push(value.parse().map_err(|_| bad())?);
            }
            "kind" => form.kind = value.into_owned(),
            "justification" => form.justification = value.into_owned(),
            "expires_days" => form.expires_days = value.into_owned(),
            "query" => form.query = value.into_owned(),
            _ => {}
        }
    }
    Ok(form)
}

/// The query of the page the form was on. One that does not check out becomes the plain list.
fn returning_query(text: &str) -> FindingQuery {
    format!("/?{text}")
        .parse::<Uri>()
        .ok()
        .and_then(|uri| Query::<FindingQuery>::try_from_uri(&uri).ok())
        .map(|Query(query)| query)
        .filter(|query| parse_filters(query).is_ok())
        .unwrap_or_default()
}

/// Waives the selected findings with one justification and expiry. All of them must be open findings of this
/// project, otherwise nothing changes. Each finding gets its own waiver and audit event.
pub async fn waive_selected(
    State(state): State<AppState>,
    principal: Principal,
    scope: ProjectScope,
    body: Bytes,
) -> Result<Response, AppError> {
    let form = parse_form(&body)?;
    let query = returning_query(&form.query);
    let refuse = |status: StatusCode, message: String| {
        render(
            &state,
            &principal,
            &scope,
            status,
            &query,
            &form,
            vec![message],
        )
    };
    let unprocessable = StatusCode::UNPROCESSABLE_ENTITY;
    if form.finding_ids.is_empty() {
        return refuse(unprocessable, "Select at least one finding.".to_owned()).await;
    }
    let Decision {
        kind,
        justification,
        expires_at,
    } = match parse_decision(&form.kind, &form.justification, &form.expires_days) {
        Ok(decision) => decision,
        Err(message) => return refuse(unprocessable, message.to_owned()).await,
    };
    let project_id = scope.project().id;
    let outcome = findings::waive_findings(
        &state.pool,
        project_id,
        &BulkWaiver {
            kind,
            finding_ids: &form.finding_ids,
            justification,
            actor_id: principal.user_id(),
            expires_at,
        },
    )
    .await;
    match outcome {
        Ok(BulkOutcome::Waived(_)) => {}
        Ok(BulkOutcome::NotOpen(count)) => {
            return refuse(
                StatusCode::CONFLICT,
                format!(
                    "Nothing was saved: {count} of the selected findings are fixed or already have a decision. Clear them and try again."
                ),
            )
            .await;
        }
        Err(DbError::Invalid) => {
            return refuse(
                unprocessable,
                "Nothing was saved: a selected finding is not in this project.".to_owned(),
            )
            .await;
        }
        Err(error) => return Err(error.into()),
    }
    findings::recompute_project_scores(&state.pool, project_id).await?;
    let filters = parse_filters(&query)?;
    Ok(flash::redirect(
        &format!(
            "{}/findings?{}",
            base_url(&scope),
            query_string(&filters.pairs())
        ),
        Flash::FindingWaived,
        state.config.cookie_secure,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_query_a_form_returns_to_is_checked_again() {
        assert_eq!(
            returning_query("severity=high&after_key=3&after_id=9")
                .severity
                .as_deref(),
            Some("high")
        );
        for bad in ["severity=nope", "after_id=x", "a b\n", "cve=CVE-1"] {
            assert!(returning_query(bad).severity.is_none(), "{bad}");
        }
    }

    #[test]
    fn ages_and_exploitation_become_filters() {
        let filter = |text: &str| {
            parse_filters(&returning_query(text))
                .unwrap()
                .finding_filter()
        };
        assert_eq!(filter("age=last-7").first_seen_within_days, Some(7));
        assert_eq!(filter("age=over-90").older_than_days, Some(90));
        assert!(filter("exploitation=kev").kev_only);
        assert_eq!(filter("exploitation=likely").min_epss, Some(LIKELY_EPSS));
        assert!(filter("").unresolved_only);
        assert!(!filter("status=all").unresolved_only);
    }
}
