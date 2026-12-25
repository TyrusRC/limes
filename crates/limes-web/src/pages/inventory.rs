//! The inventory views beside the asset list: services, ports, technologies, certificates and addresses, each with
//! filters, pages and a CSV export of what the filters select.

use std::collections::{BTreeMap, BTreeSet};

use askama::Template;
use axum::{extract::State, http::StatusCode, response::Response};
use limes_checks::waf::{self, Assessment};
use limes_core::role::Role;
use limes_core::{ip::address_scope, tag};
use limes_db::inventory::{
    self, Address, AddressFilter, Certificate, CertificateFilter, Port, PortFilter, Service,
    ServiceFilter, Slice, Technology, TechnologyFilter, WebFront,
};
use limes_db::screenshots;
use limes_db::{reports::csv_cell, targets, waf_audit};
use serde::Deserialize;

use super::{
    reports::csv_response,
    support::{PAGE_SIZE, base_url, choice, query_string},
};
use crate::{
    AppState,
    error::AppError,
    extract::{AppForm, AppQuery},
    filters,
    flash::{self, Flash},
    geo::{self, Attribution, Location},
    policy::{Principal, ProjectScope},
    views::{self, Page, Section},
};

/// Long enough for any technology name a scanner may report.
const MAX_SEARCH_CHARS: usize = 300;
/// Reading further back than this is what the filters and the export are for.
const MAX_PAGE: i64 = 1_000;

/// A filter value and how it is worded.
type Choice = (&'static str, &'static str);

const PROTOCOLS: [Choice; 2] = [("tcp", "TCP"), ("udp", "UDP")];
const SERVICE_KINDS: [Choice; 2] = [("web", "Web"), ("network", "Other network")];
const EXPIRY_STATES: [Choice; 5] = [
    ("expired", "Expired"),
    ("30_days", "Within 30 days"),
    ("90_days", "In 31 to 90 days"),
    ("later", "After 90 days"),
    ("unknown", "Date unknown"),
];
const SOURCES: [Choice; 4] = [
    ("web", "Web service"),
    ("service", "Open port"),
    ("os", "Operating system guess"),
    ("cdn", "CDN"),
];
const VERDICTS: [Choice; 4] = [
    ("none_seen", "No WAF or CDN seen"),
    ("edge_only", "CDN or proxy, no WAF seen"),
    ("waf_confirmed", "WAF seen"),
    ("unknown", "Unknown"),
];
const TRUST: [Choice; 1] = [("self_signed", "Self-signed")];
const FAMILIES: [Choice; 2] = [("4", "IPv4"), ("6", "IPv6")];
/// Every column any pivot view can be sorted by; a view ignores a key none of its columns offer.
const SORT_KEYS: [&str; 16] = [
    "host",
    "port",
    "service",
    "status",
    "title",
    "certificate",
    "last_seen",
    "protocol",
    "hosts",
    "name",
    "subject",
    "issuer",
    "tls_version",
    "starts",
    "ends",
    "address",
];

/// The filters of all views; each view reads its own. Everything is text, because a form sends empty fields too.
#[derive(Deserialize, Default)]
pub struct InventoryQuery {
    q: Option<String>,
    port: Option<String>,
    protocol: Option<String>,
    kind: Option<String>,
    technology: Option<String>,
    expiry: Option<String>,
    trust: Option<String>,
    source: Option<String>,
    family: Option<String>,
    verdict: Option<String>,
    country: Option<String>,
    page: Option<String>,
    sort: Option<String>,
    target: Option<String>,
    tag: Option<String>,
}

/// The checked filters, as the form shows them again; empty means "any".
struct Filters {
    q: String,
    port: String,
    protocol: &'static str,
    kind: &'static str,
    technology: String,
    expiry: &'static str,
    trust: &'static str,
    source: &'static str,
    family: &'static str,
    verdict: &'static str,
    /// A two-letter country code, or empty.
    country: String,
    page: i64,
    sort: &'static str,
    /// The target the services view is limited to, or empty.
    target: String,
    /// An automatic address tag the IPs view is limited to, or empty.
    tag: String,
}

fn bad_request() -> AppError {
    AppError::BadRequest(StatusCode::BAD_REQUEST)
}

fn chosen(value: Option<&str>, choices: &'static [Choice]) -> Result<&'static str, AppError> {
    let values: Vec<&'static str> = choices.iter().map(|(value, _)| *value).collect();
    let found = choice(value, &values)?;
    Ok(values
        .into_iter()
        .find(|value| Some(*value) == found)
        .unwrap_or_default())
}

/// A column to sort by, from a flat list rather than [`Choice`] pairs: sort keys have no separate wording.
fn sort_key(
    value: Option<&str>,
    choices: &'static [&'static str],
) -> Result<&'static str, AppError> {
    let found = choice(value, choices)?;
    Ok(choices
        .iter()
        .copied()
        .find(|value| Some(*value) == found)
        .unwrap_or_default())
}

/// Free text to look for: trimmed, bounded and without control characters (Postgres refuses a NUL).
fn search_text(value: Option<&str>) -> Result<String, AppError> {
    let text = value.unwrap_or_default().trim();
    if text.chars().count() > MAX_SEARCH_CHARS || text.chars().any(char::is_control) {
        return Err(bad_request());
    }
    Ok(text.to_owned())
}

/// A whole number from 1 to `max`; `None` when the field is empty.
fn number(value: Option<&str>, max: i64) -> Result<Option<i64>, AppError> {
    match value.map(str::trim) {
        None | Some("") => Ok(None),
        Some(text) => match text.parse::<i64>() {
            Ok(number) if (1..=max).contains(&number) => Ok(Some(number)),
            _ => Err(bad_request()),
        },
    }
}

/// Two ASCII letters, upper-cased; empty means any country.
fn country_code(value: Option<&str>) -> Result<String, AppError> {
    let code = value.unwrap_or_default().trim().to_ascii_uppercase();
    if code.is_empty() || (code.len() == 2 && code.bytes().all(|b| b.is_ascii_uppercase())) {
        Ok(code)
    } else {
        Err(bad_request())
    }
}

fn some_text(text: &str) -> Option<String> {
    (!text.is_empty()).then(|| text.to_owned())
}

impl Filters {
    fn parse(query: &InventoryQuery) -> Result<Self, AppError> {
        Ok(Self {
            q: search_text(query.q.as_deref())?,
            port: number(query.port.as_deref(), i64::from(u16::MAX))?
                .map_or_else(String::new, |port| port.to_string()),
            protocol: chosen(query.protocol.as_deref(), &PROTOCOLS)?,
            kind: chosen(query.kind.as_deref(), &SERVICE_KINDS)?,
            technology: search_text(query.technology.as_deref())?,
            expiry: chosen(query.expiry.as_deref(), &EXPIRY_STATES)?,
            trust: chosen(query.trust.as_deref(), &TRUST)?,
            source: chosen(query.source.as_deref(), &SOURCES)?,
            family: chosen(query.family.as_deref(), &FAMILIES)?,
            verdict: chosen(query.verdict.as_deref(), &VERDICTS)?,
            country: country_code(query.country.as_deref())?,
            page: number(query.page.as_deref(), MAX_PAGE)?.unwrap_or(1),
            sort: sort_key(query.sort.as_deref(), &SORT_KEYS)?,
            target: number(query.target.as_deref(), i64::MAX)?
                .map_or_else(String::new, |id| id.to_string()),
            tag: match query.tag.as_deref() {
                None | Some("") => String::new(),
                Some(name) => tag::normalise(name).map_err(|_| bad_request())?,
            },
        })
    }

    fn port(&self) -> Option<i32> {
        self.port.parse().ok()
    }

    fn slice(&self) -> Slice {
        Slice {
            limit: PAGE_SIZE + 1,
            offset: (self.page - 1) * PAGE_SIZE,
        }
    }

    /// `path` with these filters, at page `page` (the first page needs no number).
    fn href(&self, path: &str, page: i64) -> String {
        let page = if page > 1 {
            page.to_string()
        } else {
            String::new()
        };
        let query = query_string(&[
            ("q", &self.q),
            ("port", &self.port),
            ("protocol", self.protocol),
            ("kind", self.kind),
            ("technology", &self.technology),
            ("expiry", self.expiry),
            ("trust", self.trust),
            ("source", self.source),
            ("family", self.family),
            ("verdict", self.verdict),
            ("country", &self.country),
            ("sort", self.sort),
            ("target", &self.target),
            ("tag", &self.tag),
            ("page", &page),
        ]);
        if query.is_empty() {
            path.to_owned()
        } else {
            format!("{path}?{query}")
        }
    }

    /// `path`, with every current filter kept, sorted by `key` instead, starting again at the first page.
    fn sort_href(&self, path: &str, key: &'static str) -> String {
        let query = query_string(&[
            ("q", &self.q),
            ("port", &self.port),
            ("protocol", self.protocol),
            ("kind", self.kind),
            ("technology", &self.technology),
            ("expiry", self.expiry),
            ("trust", self.trust),
            ("source", self.source),
            ("family", self.family),
            ("verdict", self.verdict),
            ("country", &self.country),
            ("sort", key),
            ("target", &self.target),
            ("tag", &self.tag),
        ]);
        if query.is_empty() {
            path.to_owned()
        } else {
            format!("{path}?{query}")
        }
    }

    fn services(&self) -> ServiceFilter {
        ServiceFilter {
            search: some_text(&self.q),
            port: self.port(),
            protocol: some_text(self.protocol),
            is_web: (!self.kind.is_empty()).then_some(self.kind == "web"),
            technology: some_text(&self.technology),
            certificate: some_text(self.expiry),
            sort: some_text(self.sort),
            target_id: self.target.parse().ok(),
        }
    }

    fn ports(&self) -> PortFilter {
        PortFilter {
            search: some_text(&self.q),
            port: self.port(),
            protocol: some_text(self.protocol),
            sort: some_text(self.sort),
        }
    }

    fn technologies(&self) -> TechnologyFilter {
        TechnologyFilter {
            search: some_text(&self.q),
            source: some_text(self.source),
            sort: some_text(self.sort),
        }
    }

    fn certificates(&self) -> CertificateFilter {
        CertificateFilter {
            search: some_text(&self.q),
            state: some_text(self.expiry),
            self_signed_only: !self.trust.is_empty(),
            sort: some_text(self.sort),
        }
    }

    /// These filters with one country.
    fn in_country(&self, code: &str) -> Self {
        Self {
            country: code.to_owned(),
            q: self.q.clone(),
            port: self.port.clone(),
            technology: self.technology.clone(),
            target: self.target.clone(),
            tag: self.tag.clone(),
            ..*self
        }
    }

    fn addresses(&self) -> AddressFilter {
        AddressFilter {
            search: some_text(&self.q),
            family: self.family.parse().ok(),
            port: self.port(),
            among: None,
            sort: some_text(self.sort),
        }
    }
}

/// The links around a list.
struct Links {
    previous: Option<String>,
    next: Option<String>,
    export: String,
    /// Which rows are shown, such as `Rows 51 to 100`.
    range: String,
    is_filtered: bool,
}

impl Links {
    /// Cuts the extra row that was fetched to know whether a next page exists.
    fn around<T>(base: &str, view: &str, filters: &Filters, rows: &mut Vec<T>) -> Self {
        let path = format!("{base}/assets/{view}");
        let has_more = rows.len() > PAGE_SIZE as usize && filters.page < MAX_PAGE;
        rows.truncate(PAGE_SIZE as usize);
        let count = rows.len() as i64;
        let first = (filters.page - 1) * PAGE_SIZE + 1;
        Self {
            range: if filters.page == 1 && !has_more {
                format!("{count} in total")
            } else {
                format!(
                    "Rows {first} to {}{}",
                    first + count - 1,
                    if has_more {
                        ", more on the next page"
                    } else {
                        ""
                    }
                )
            },
            is_filtered: !filters.href("", 1).is_empty(),
            previous: (filters.page > 1).then(|| filters.href(&path, filters.page - 1)),
            next: has_more.then(|| filters.href(&path, filters.page + 1)),
            export: filters.href(&format!("{path}.csv"), 1),
        }
    }
}

/// When a certificate ends, in words, and the class that colours it.
struct Expiry {
    text: String,
    class: &'static str,
}

fn expiry(state: &str, days_left: Option<i64>) -> Expiry {
    match (state, days_left) {
        ("expired", _) => Expiry {
            text: "Expired".to_owned(),
            class: "overdue",
        },
        (_, Some(days)) => Expiry {
            text: match days {
                0 => "Less than a day left".to_owned(),
                1 => "1 day left".to_owned(),
                _ => format!("{days} days left"),
            },
            class: if state == "30_days" { "sev-medium" } else { "" },
        },
        _ => Expiry {
            text: "Date unknown".to_owned(),
            class: "muted",
        },
    }
}

/// How many hosts a row leaves unnamed.
fn unnamed(host_count: i64, named: usize) -> i64 {
    host_count.saturating_sub(i64::try_from(named).unwrap_or(i64::MAX))
}

fn services_href(base: &str, pairs: &[(&str, &str)]) -> String {
    format!("{base}/assets/services?{}", query_string(pairs))
}

/// A sortable column heading: its link, and the `aria-sort` to show when the list is ordered by it (matching the
/// fixed direction each sort key queries in, the same way `findings.html`'s columns each sort one way).
struct Head {
    href: String,
    order: Option<&'static str>,
}

fn head(filters: &Filters, path: &str, key: &'static str, direction: &'static str) -> Head {
    Head {
        href: filters.sort_href(path, key),
        order: (filters.sort == key).then_some(direction),
    }
}

/// The sortable columns of the services view; "Technologies" is left out, since it is a list of pills with no
/// single value to order a row by.
struct ServiceHeads {
    host: Head,
    port: Head,
    service: Head,
    status: Head,
    title: Head,
    certificate: Head,
    last_seen: Head,
}

impl ServiceHeads {
    fn new(filters: &Filters, path: &str) -> Self {
        Self {
            host: head(filters, path, "host", "ascending"),
            port: head(filters, path, "port", "ascending"),
            service: head(filters, path, "service", "ascending"),
            status: head(filters, path, "status", "ascending"),
            title: head(filters, path, "title", "ascending"),
            certificate: head(filters, path, "certificate", "ascending"),
            last_seen: head(filters, path, "last_seen", "descending"),
        }
    }
}

struct ServiceRow {
    service: Service,
    screenshot: Option<i64>,
    expiry: Option<Expiry>,
}

#[derive(Template)]
#[template(path = "inventory_services.html")]
struct ServicesPage {
    page: Page,
    base: String,
    rows: Vec<ServiceRow>,
    has_screenshots: bool,
    filters: Filters,
    links: Links,
    heads: ServiceHeads,
    /// The name of the target the list is limited to, when it is one of this project.
    target_name: Option<String>,
    /// One of the filters behind "More filters" is set.
    has_more_filters: bool,
    kinds: &'static [Choice],
    protocols: &'static [Choice],
    expiries: &'static [Choice],
}

pub async fn services(
    State(state): State<AppState>,
    principal: Principal,
    scope: ProjectScope,
    AppQuery(query): AppQuery<InventoryQuery>,
) -> Result<Response, AppError> {
    let filters = Filters::parse(&query)?;
    let mut rows = inventory::services(
        &state.pool,
        scope.project().id,
        &filters.services(),
        filters.slice(),
    )
    .await?;
    let target_name = match filters.target.parse() {
        Ok(id) => targets::find(&state.pool, scope.project().id, id)
            .await?
            .map(|target| target.value),
        Err(_) => None,
    };
    let base = base_url(&scope);
    let heads = ServiceHeads::new(&filters, &format!("{base}/assets/services"));
    let asset_ids: Vec<i64> = rows.iter().map(|row| row.asset_id).collect();
    let shots: BTreeMap<(i64, String), i64> =
        screenshots::for_assets(&state.pool, scope.project().id, &asset_ids)
            .await?
            .into_iter()
            .filter(|shot| shot.has_image)
            .map(|shot| ((shot.asset_id, shot.service), shot.id))
            .collect();
    Ok(views::render(
        StatusCode::OK,
        &ServicesPage {
            page: principal.page_in(&scope, Section::Assets),
            links: Links::around(&base, "services", &filters, &mut rows),
            has_screenshots: !shots.is_empty(),
            rows: rows
                .into_iter()
                .map(|service| ServiceRow {
                    screenshot: service
                        .service
                        .as_ref()
                        .and_then(|scheme| {
                            shots.get(&(service.asset_id, format!("{scheme}:{}", service.port)))
                        })
                        .copied(),
                    expiry: service
                        .certificate_state
                        .as_deref()
                        .map(|state| expiry(state, service.certificate_days)),
                    service,
                })
                .collect(),
            base,
            has_more_filters: !filters.kind.is_empty()
                || !filters.technology.is_empty()
                || !filters.expiry.is_empty(),
            filters,
            heads,
            target_name,
            kinds: &SERVICE_KINDS,
            protocols: &PROTOCOLS,
            expiries: &EXPIRY_STATES,
        },
    ))
}

pub async fn services_csv(
    State(state): State<AppState>,
    scope: ProjectScope,
    AppQuery(query): AppQuery<InventoryQuery>,
) -> Result<Response, AppError> {
    let filter = Filters::parse(&query)?.services();
    Ok(csv_response(
        "services.csv",
        inventory::services_csv(&state.pool, scope.project().id, &filter).await?,
    ))
}

struct PortRow {
    port: Port,
    href: String,
}

/// The sortable columns of the ports view; "Identified as" is left out, since it is a list of pills with no single
/// value to order a row by.
struct PortHeads {
    port: Head,
    protocol: Head,
    hosts: Head,
    last_seen: Head,
}

impl PortHeads {
    fn new(filters: &Filters, path: &str) -> Self {
        Self {
            port: head(filters, path, "port", "ascending"),
            protocol: head(filters, path, "protocol", "ascending"),
            hosts: head(filters, path, "hosts", "descending"),
            last_seen: head(filters, path, "last_seen", "descending"),
        }
    }
}

#[derive(Template)]
#[template(path = "inventory_ports.html")]
struct PortsPage {
    page: Page,
    base: String,
    rows: Vec<PortRow>,
    filters: Filters,
    links: Links,
    heads: PortHeads,
    protocols: &'static [Choice],
}

pub async fn ports(
    State(state): State<AppState>,
    principal: Principal,
    scope: ProjectScope,
    AppQuery(query): AppQuery<InventoryQuery>,
) -> Result<Response, AppError> {
    let filters = Filters::parse(&query)?;
    let mut rows = inventory::ports(
        &state.pool,
        scope.project().id,
        &filters.ports(),
        filters.slice(),
    )
    .await?;
    let base = base_url(&scope);
    let heads = PortHeads::new(&filters, &format!("{base}/assets/ports"));
    Ok(views::render(
        StatusCode::OK,
        &PortsPage {
            page: principal.page_in(&scope, Section::Assets),
            links: Links::around(&base, "ports", &filters, &mut rows),
            rows: rows
                .into_iter()
                .map(|port| PortRow {
                    href: services_href(
                        &base,
                        &[
                            ("port", &port.port.to_string()),
                            ("protocol", &port.protocol),
                        ],
                    ),
                    port,
                })
                .collect(),
            base,
            filters,
            heads,
            protocols: &PROTOCOLS,
        },
    ))
}

pub async fn ports_csv(
    State(state): State<AppState>,
    scope: ProjectScope,
    AppQuery(query): AppQuery<InventoryQuery>,
) -> Result<Response, AppError> {
    let filter = Filters::parse(&query)?.ports();
    Ok(csv_response(
        "ports.csv",
        inventory::ports_csv(&state.pool, scope.project().id, &filter).await?,
    ))
}

struct TechnologyRow {
    technology: Technology,
    href: String,
    sources: Vec<&'static str>,
    unnamed_hosts: i64,
}

/// The sortable columns of the technologies view; "Versions" and "Seen in" are left out, since each is a list of
/// pills with no single value to order a row by.
struct TechnologyHeads {
    name: Head,
    hosts: Head,
    last_seen: Head,
}

impl TechnologyHeads {
    fn new(filters: &Filters, path: &str) -> Self {
        Self {
            name: head(filters, path, "name", "ascending"),
            hosts: head(filters, path, "hosts", "descending"),
            last_seen: head(filters, path, "last_seen", "descending"),
        }
    }
}

#[derive(Template)]
#[template(path = "inventory_technologies.html")]
struct TechnologiesPage {
    page: Page,
    base: String,
    rows: Vec<TechnologyRow>,
    filters: Filters,
    links: Links,
    heads: TechnologyHeads,
    sources: &'static [Choice],
}

pub async fn technologies(
    State(state): State<AppState>,
    principal: Principal,
    scope: ProjectScope,
    AppQuery(query): AppQuery<InventoryQuery>,
) -> Result<Response, AppError> {
    let filters = Filters::parse(&query)?;
    let mut rows = inventory::technologies(
        &state.pool,
        scope.project().id,
        &filters.technologies(),
        filters.slice(),
    )
    .await?;
    let base = base_url(&scope);
    let heads = TechnologyHeads::new(&filters, &format!("{base}/assets/technologies"));
    Ok(views::render(
        StatusCode::OK,
        &TechnologiesPage {
            page: principal.page_in(&scope, Section::Technologies),
            links: Links::around(&base, "technologies", &filters, &mut rows),
            rows: rows
                .into_iter()
                .map(|technology| TechnologyRow {
                    href: services_href(&base, &[("technology", &technology.name)]),
                    sources: SOURCES
                        .iter()
                        .filter(|(value, _)| technology.sources.iter().any(|seen| seen == value))
                        .map(|(_, label)| *label)
                        .collect(),
                    unnamed_hosts: unnamed(technology.host_count, technology.hosts.len()),
                    technology,
                })
                .collect(),
            base,
            filters,
            heads,
            sources: &SOURCES,
        },
    ))
}

pub async fn technologies_csv(
    State(state): State<AppState>,
    scope: ProjectScope,
    AppQuery(query): AppQuery<InventoryQuery>,
) -> Result<Response, AppError> {
    let filter = Filters::parse(&query)?.technologies();
    Ok(csv_response(
        "technologies.csv",
        inventory::technologies_csv(&state.pool, scope.project().id, &filter).await?,
    ))
}

struct CertificateRow {
    certificate: Certificate,
    expiry: Expiry,
}

/// The sortable columns of the certificates view; every column is a plain value, so none are left out.
struct CertificateHeads {
    host: Head,
    port: Head,
    subject: Head,
    issuer: Head,
    tls_version: Head,
    starts: Head,
    ends: Head,
    last_seen: Head,
}

impl CertificateHeads {
    fn new(filters: &Filters, path: &str) -> Self {
        Self {
            host: head(filters, path, "host", "ascending"),
            port: head(filters, path, "port", "ascending"),
            subject: head(filters, path, "subject", "ascending"),
            issuer: head(filters, path, "issuer", "ascending"),
            tls_version: head(filters, path, "tls_version", "ascending"),
            starts: head(filters, path, "starts", "descending"),
            ends: head(filters, path, "ends", "ascending"),
            last_seen: head(filters, path, "last_seen", "descending"),
        }
    }
}

#[derive(Template)]
#[template(path = "inventory_certificates.html")]
struct CertificatesPage {
    page: Page,
    base: String,
    rows: Vec<CertificateRow>,
    filters: Filters,
    links: Links,
    heads: CertificateHeads,
    expiries: &'static [Choice],
    trusts: &'static [Choice],
}

pub async fn certificates(
    State(state): State<AppState>,
    principal: Principal,
    scope: ProjectScope,
    AppQuery(query): AppQuery<InventoryQuery>,
) -> Result<Response, AppError> {
    let filters = Filters::parse(&query)?;
    let mut rows = inventory::certificates(
        &state.pool,
        scope.project().id,
        &filters.certificates(),
        filters.slice(),
    )
    .await?;
    let base = base_url(&scope);
    let heads = CertificateHeads::new(&filters, &format!("{base}/assets/certificates"));
    Ok(views::render(
        StatusCode::OK,
        &CertificatesPage {
            page: principal.page_in(&scope, Section::Assets),
            links: Links::around(&base, "certificates", &filters, &mut rows),
            rows: rows
                .into_iter()
                .map(|certificate| CertificateRow {
                    expiry: expiry(&certificate.state, certificate.days_left),
                    certificate,
                })
                .collect(),
            base,
            filters,
            heads,
            expiries: &EXPIRY_STATES,
            trusts: &TRUST,
        },
    ))
}

pub async fn certificates_csv(
    State(state): State<AppState>,
    scope: ProjectScope,
    AppQuery(query): AppQuery<InventoryQuery>,
) -> Result<Response, AppError> {
    let filter = Filters::parse(&query)?.certificates();
    Ok(csv_response(
        "certificates.csv",
        inventory::certificates_csv(&state.pool, scope.project().id, &filter).await?,
    ))
}

struct AddressRow {
    address: Address,
    unnamed_hosts: i64,
    location: Location,
    /// Public, private, CGNAT or reserved.
    scope: &'static str,
    tags: Vec<String>,
}

/// How many addresses are in one country.
struct CountryCount {
    name: String,
    count: usize,
    href: String,
}

/// A country outline, with how strongly to colour it: 0 for none of the addresses.
struct Outline {
    /// The country and its count; empty for a country without addresses.
    title: String,
    path: &'static str,
    level: u8,
    href: Option<String>,
}

struct WorldMap {
    outlines: Vec<Outline>,
    countries: Vec<CountryCount>,
    unplaced: usize,
}

/// The darkest colour for the countries with at least half as many addresses as the busiest one.
fn level(count: usize, most: usize) -> u8 {
    match count {
        0 => 0,
        count if count * 2 >= most => 3,
        count if count * 10 >= most => 2,
        _ => 1,
    }
}

/// The map of `locations`, one per address. Its links keep the other filters.
fn world_map(base: &str, filters: &Filters, locations: &[(String, Location)]) -> WorldMap {
    let mut counts: BTreeMap<(&str, &str), usize> = BTreeMap::new();
    let mut unplaced = 0;
    for (_, location) in locations {
        match &location.code {
            Some(code) => {
                let name = location.country.as_deref().unwrap_or(code);
                *counts.entry((code, name)).or_default() += 1;
            }
            None => unplaced += 1,
        }
    }
    let most = counts.values().copied().max().unwrap_or(0);
    let path = format!("{base}/assets/ips");
    let href = |code: &str| filters.in_country(code).href(&path, 1);
    let outlines = geo::outlines()
        .map(|(code, path)| {
            let found = counts.iter().find(|((known, _), _)| *known == code);
            let count = found.map_or(0, |(_, count)| *count);
            Outline {
                title: found
                    .map_or_else(String::new, |((_, name), count)| format!("{name}: {count}")),
                path,
                level: level(count, most),
                href: found.map(|_| href(code)),
            }
        })
        .collect();
    let mut countries: Vec<CountryCount> = counts
        .iter()
        .map(|((code, name), count)| CountryCount {
            name: (*name).to_owned(),
            count: *count,
            href: href(code),
        })
        .collect();
    countries.sort_by(|a, b| b.count.cmp(&a.count).then_with(|| a.name.cmp(&b.name)));
    WorldMap {
        outlines,
        countries,
        unplaced,
    }
}

/// Where each selected address is, the tags they have between them, and the address filter narrowed to the chosen
/// country and tag. Neither is known to the database, so the addresses are read without their details and placed
/// here.
async fn placed(state: &AppState, project_id: i64, filters: &Filters) -> Result<Placed, AppError> {
    let mut filter = filters.addresses();
    let mut locations = Vec::new();
    let mut tags = BTreeSet::new();
    let mut among = Vec::new();
    for address in inventory::address_list(&state.pool, project_id, &filter).await? {
        let location = state.geo.locate(&address);
        let own = limes_checks::geo::address_tags(&state.geo, &address);
        if (filters.country.is_empty()
            || location.code.as_deref() == Some(filters.country.as_str()))
            && (filters.tag.is_empty() || own.contains(&filters.tag))
        {
            among.push(address.clone());
        }
        tags.extend(own);
        locations.push((address, location));
    }
    if !filters.country.is_empty() || !filters.tag.is_empty() {
        filter.among = Some(among);
    }
    Ok(Placed {
        locations,
        tags: tags.into_iter().collect(),
        filter,
    })
}

struct Placed {
    locations: Vec<(String, Location)>,
    tags: Vec<String>,
    filter: AddressFilter,
}

fn address_rows(state: &AppState, addresses: Vec<Address>) -> Vec<AddressRow> {
    addresses
        .into_iter()
        .map(|address| AddressRow {
            unnamed_hosts: unnamed(address.host_count, address.hosts.len()),
            location: state.geo.locate(&address.address),
            scope: address
                .address
                .parse()
                .map_or("", |ip| address_scope(ip).label()),
            tags: limes_checks::geo::address_tags(&state.geo, &address.address),
            address,
        })
        .collect()
}

/// The sortable columns of the IPs view. Country and network are left out: they come from a local lookup made over
/// the page already fetched, not from the query itself, so sorting by them would only reorder a single page rather
/// than the whole list. Open ports is left out too, since it is a list of pills with no single value to order a
/// row by.
struct AddressHeads {
    address: Head,
    hosts: Head,
    last_seen: Head,
}

impl AddressHeads {
    fn new(filters: &Filters, path: &str) -> Self {
        Self {
            address: head(filters, path, "address", "ascending"),
            hosts: head(filters, path, "hosts", "descending"),
            last_seen: head(filters, path, "last_seen", "descending"),
        }
    }
}

#[derive(Template)]
#[template(path = "inventory_ips.html")]
struct AddressesPage {
    page: Page,
    base: String,
    rows: Vec<AddressRow>,
    filters: Filters,
    links: Links,
    heads: AddressHeads,
    families: &'static [Choice],
    /// Whose location data is shown; empty when there is none.
    attributions: Vec<Attribution>,
    map: Option<WorldMap>,
    /// The automatic tags the selected addresses have, to filter by.
    tags: Vec<String>,
}

pub async fn ips(
    State(state): State<AppState>,
    principal: Principal,
    scope: ProjectScope,
    AppQuery(query): AppQuery<InventoryQuery>,
) -> Result<Response, AppError> {
    let filters = Filters::parse(&query)?;
    let base = base_url(&scope);
    let project = scope.project().id;
    let attributions = state.geo.attributions();
    let Placed {
        locations,
        tags,
        filter,
    } = placed(&state, project, &filters).await?;
    let map = (!attributions.is_empty()).then(|| world_map(&base, &filters, &locations));
    let found = inventory::addresses(&state.pool, project, &filter, filters.slice()).await?;
    let mut rows = address_rows(&state, found);
    let heads = AddressHeads::new(&filters, &format!("{base}/assets/ips"));
    Ok(views::render(
        StatusCode::OK,
        &AddressesPage {
            page: principal.page_in(&scope, Section::Assets),
            links: Links::around(&base, "ips", &filters, &mut rows),
            rows,
            base,
            filters,
            heads,
            families: &FAMILIES,
            attributions,
            map,
            tags,
        },
    ))
}

pub async fn ips_csv(
    State(state): State<AppState>,
    scope: ProjectScope,
    AppQuery(query): AppQuery<InventoryQuery>,
) -> Result<Response, AppError> {
    let filters = Filters::parse(&query)?;
    let attributions = state.geo.attributions();
    let project = scope.project().id;
    let mut csv = String::from("address,host_count,hosts,ports,last_seen,scope,provider,tags");
    if !attributions.is_empty() {
        // The column names carry the credit the data's licence asks for.
        let credit: Vec<String> = attributions
            .iter()
            .map(|source| format!("{} {}", source.name, source.url))
            .collect();
        let credit = credit.join(" ");
        csv.push_str(&format!(",country ({credit}),network ({credit})"));
    }
    let filter = placed(&state, project, &filters).await?.filter;
    csv.push_str("\r\n");
    let rows = inventory::addresses_export(&state.pool, project, &filter).await?;
    for row in address_rows(&state, rows) {
        let hosts: Vec<&str> = row
            .address
            .hosts
            .iter()
            .map(|host| host.value.as_str())
            .collect();
        let mut cells = vec![
            row.address.address.clone(),
            row.address.host_count.to_string(),
            hosts.join(" | "),
            row.address.ports.join(" | "),
            row.address.last_seen.clone(),
            row.scope.to_owned(),
            row.location.provider.clone().unwrap_or_default(),
            row.tags.join(" | "),
        ];
        if !attributions.is_empty() {
            cells.push(row.location.country.unwrap_or_default());
            cells.push(row.location.network.unwrap_or_default());
        }
        let cells: Vec<String> = cells.iter().map(|cell| csv_cell(cell)).collect();
        csv.push_str(&cells.join(","));
        csv.push_str("\r\n");
    }
    Ok(csv_response("ips.csv", csv))
}

struct FrontRow {
    front: WebFront,
    assessment: Assessment,
    label: &'static str,
}

/// How many services have one verdict, and the link that lists them.
struct VerdictCount {
    label: &'static str,
    count: usize,
    href: String,
}

fn verdict_label(verdict: &str) -> &'static str {
    VERDICTS
        .iter()
        .find(|(value, _)| *value == verdict)
        .map_or("Unknown", |(_, label)| label)
}

/// The web services with their verdicts: the ones with nothing in front first.
async fn assessed(state: &AppState, project_id: i64) -> Result<Vec<FrontRow>, AppError> {
    let mut rows: Vec<FrontRow> = inventory::web_fronts(&state.pool, project_id)
        .await?
        .into_iter()
        .map(|front| {
            let cnames = waf::cnames(front.cname_target.as_ref(), front.resolution.as_ref());
            let assessment = waf::assess(&front.http, &cnames);
            FrontRow {
                label: verdict_label(assessment.verdict.as_str()),
                assessment,
                front,
            }
        })
        .collect();
    // Stable: hosts stay in order within a verdict.
    rows.sort_by_key(|row| {
        VERDICTS
            .iter()
            .position(|(value, _)| *value == row.assessment.verdict.as_str())
    });
    Ok(rows)
}

fn matches(row: &FrontRow, filters: &Filters) -> bool {
    let search = filters.q.to_lowercase();
    (filters.verdict.is_empty() || row.assessment.verdict.as_str() == filters.verdict)
        && (search.is_empty()
            || row.front.host.to_lowercase().contains(&search)
            || row
                .assessment
                .vendors
                .iter()
                .any(|vendor| vendor.contains(&search)))
}

/// An owned address that answered for a host directly.
#[derive(Deserialize)]
struct Origin {
    address: String,
    confidence: String,
}

struct AuditRow {
    result: waf_audit::AuditResult,
    outcome: &'static str,
    origins: Vec<Origin>,
}

fn outcome_label(outcome: &str) -> &'static str {
    match outcome {
        "blocked" => "Test request blocked",
        "not_blocked" => "Test request not blocked",
        _ => "Inconclusive",
    }
}

#[derive(Deserialize)]
pub struct AuditSwitchForm {
    /// `on` or `off`.
    enabled: String,
}

pub async fn waf_audit_switch(
    State(state): State<AppState>,
    principal: Principal,
    scope: ProjectScope,
    AppForm(form): AppForm<AuditSwitchForm>,
) -> Result<Response, AppError> {
    let on = choice(Some(form.enabled.as_str()), &["on", "off"])?
        .ok_or(AppError::BadRequest(StatusCode::BAD_REQUEST))?
        == "on";
    waf_audit::set_enabled(&state.pool, scope.project().id, principal.user_id(), on).await?;
    Ok(flash::redirect(
        &format!("{}/assets/waf", base_url(&scope)),
        Flash::WafAuditSaved,
        state.config.cookie_secure,
    ))
}

pub async fn waf_audit_run(
    State(state): State<AppState>,
    principal: Principal,
    scope: ProjectScope,
) -> Result<Response, AppError> {
    let asked = waf_audit::request(&state.pool, scope.project().id, principal.user_id()).await?;
    let notice = if asked == waf_audit::Request::Queued {
        Flash::WafAuditQueued
    } else {
        Flash::WafAuditNotQueued
    };
    Ok(flash::redirect(
        &format!("{}/assets/waf", base_url(&scope)),
        notice,
        state.config.cookie_secure,
    ))
}

#[derive(Template)]
#[template(path = "inventory_waf.html")]
struct WafPage {
    page: Page,
    base: String,
    rows: Vec<FrontRow>,
    counts: Vec<VerdictCount>,
    filters: Filters,
    links: Links,
    verdicts: &'static [Choice],
    audit_on: bool,
    can_manage: bool,
    can_run: bool,
    audits: Vec<AuditRow>,
}

pub async fn waf_page(
    State(state): State<AppState>,
    principal: Principal,
    scope: ProjectScope,
    AppQuery(query): AppQuery<InventoryQuery>,
) -> Result<Response, AppError> {
    let filters = Filters::parse(&query)?;
    let all = assessed(&state, scope.project().id).await?;
    let base = base_url(&scope);
    let counts = VERDICTS
        .iter()
        .map(|(verdict, label)| VerdictCount {
            label,
            count: all
                .iter()
                .filter(|row| row.assessment.verdict.as_str() == *verdict)
                .count(),
            href: format!("{base}/assets/waf?verdict={verdict}"),
        })
        .collect();
    let slice = filters.slice();
    let mut rows: Vec<FrontRow> = all
        .into_iter()
        .filter(|row| matches(row, &filters))
        .skip(slice.offset as usize)
        .take(slice.limit as usize)
        .collect();
    let audits = waf_audit::results(&state.pool, scope.project().id)
        .await?
        .into_iter()
        .map(|result| AuditRow {
            outcome: outcome_label(&result.outcome),
            origins: serde_json::from_value(result.origins.clone()).unwrap_or_default(),
            result,
        })
        .collect();
    let audit_on = waf_audit::enabled(&state.pool, scope.project().id).await?;
    Ok(views::render(
        StatusCode::OK,
        &WafPage {
            page: principal.page_in(&scope, Section::Assets),
            links: Links::around(&base, "waf", &filters, &mut rows),
            rows,
            counts,
            base,
            filters,
            verdicts: &VERDICTS,
            audit_on,
            can_manage: scope.role().allows(Role::Admin),
            can_run: scope.role().allows(Role::Standard),
            audits,
        },
    ))
}

pub async fn waf_csv(
    State(state): State<AppState>,
    scope: ProjectScope,
    AppQuery(query): AppQuery<InventoryQuery>,
) -> Result<Response, AppError> {
    let filters = Filters::parse(&query)?;
    let mut csv = String::from("host,port,verdict,products,signals,last seen\r\n");
    for row in assessed(&state, scope.project().id)
        .await?
        .iter()
        .filter(|row| matches(row, &filters))
    {
        let cells = [
            row.front.host.clone(),
            row.front.port.to_string(),
            row.label.to_owned(),
            row.assessment.vendors.join(" | "),
            row.assessment.signals.join(" | "),
            row.front.last_seen.clone(),
        ];
        csv.push_str(&cells.map(|cell| csv_cell(&cell)).join(","));
        csv.push_str("\r\n");
    }
    Ok(csv_response("waf.csv", csv))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn numbers_are_bounded() {
        assert_eq!(number(Some(" 443 "), 65_535).unwrap(), Some(443));
        assert_eq!(number(Some(""), 65_535).unwrap(), None);
        for bad in ["0", "-1", "65536", "x", "99999999999999999999"] {
            assert!(number(Some(bad), 65_535).is_err(), "{bad}");
        }
    }

    #[test]
    fn search_text_is_bounded_and_printable() {
        assert_eq!(search_text(Some(" a%b ")).unwrap(), "a%b");
        assert!(search_text(Some("a\0b")).is_err());
        assert!(search_text(Some(&"x".repeat(MAX_SEARCH_CHARS + 1))).is_err());
    }

    #[test]
    fn expiry_wording_follows_the_state() {
        assert_eq!(expiry("expired", Some(-3)).text, "Expired");
        assert_eq!(expiry("30_days", Some(0)).text, "Less than a day left");
        assert_eq!(expiry("later", Some(200)).text, "200 days left");
        assert_eq!(expiry("unknown", None).text, "Date unknown");
    }
}
