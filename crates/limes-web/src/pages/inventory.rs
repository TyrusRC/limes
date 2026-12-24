//! The inventory views beside the asset list: services, ports, technologies, certificates and addresses, each with
//! filters, pages and a CSV export of what the filters select.

use askama::Template;
use axum::{extract::State, http::StatusCode, response::Response};
use limes_checks::waf::{self, Assessment};
use limes_db::inventory::{
    self, Address, AddressFilter, Certificate, CertificateFilter, Port, PortFilter, Service,
    ServiceFilter, Slice, Technology, TechnologyFilter, WebFront,
};
use limes_db::reports::csv_cell;
use serde::Deserialize;

use super::{
    reports::csv_response,
    support::{PAGE_SIZE, base_url, choice, query_string},
};
use crate::{
    AppState,
    error::AppError,
    extract::AppQuery,
    filters,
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
    page: Option<String>,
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
    page: i64,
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
            page: number(query.page.as_deref(), MAX_PAGE)?.unwrap_or(1),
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
            ("page", &page),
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
        }
    }

    fn ports(&self) -> PortFilter {
        PortFilter {
            search: some_text(&self.q),
            port: self.port(),
            protocol: some_text(self.protocol),
        }
    }

    fn technologies(&self) -> TechnologyFilter {
        TechnologyFilter {
            search: some_text(&self.q),
            source: some_text(self.source),
        }
    }

    fn certificates(&self) -> CertificateFilter {
        CertificateFilter {
            search: some_text(&self.q),
            state: some_text(self.expiry),
            self_signed_only: !self.trust.is_empty(),
        }
    }

    fn addresses(&self) -> AddressFilter {
        AddressFilter {
            search: some_text(&self.q),
            family: self.family.parse().ok(),
            port: self.port(),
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

struct ServiceRow {
    service: Service,
    expiry: Option<Expiry>,
}

#[derive(Template)]
#[template(path = "inventory_services.html")]
struct ServicesPage {
    page: Page,
    base: String,
    rows: Vec<ServiceRow>,
    filters: Filters,
    links: Links,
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
    let base = base_url(&scope);
    Ok(views::render(
        StatusCode::OK,
        &ServicesPage {
            page: principal.page_in(&scope, Section::Assets),
            links: Links::around(&base, "services", &filters, &mut rows),
            rows: rows
                .into_iter()
                .map(|service| ServiceRow {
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

#[derive(Template)]
#[template(path = "inventory_ports.html")]
struct PortsPage {
    page: Page,
    base: String,
    rows: Vec<PortRow>,
    filters: Filters,
    links: Links,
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

#[derive(Template)]
#[template(path = "inventory_technologies.html")]
struct TechnologiesPage {
    page: Page,
    base: String,
    rows: Vec<TechnologyRow>,
    filters: Filters,
    links: Links,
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
    Ok(views::render(
        StatusCode::OK,
        &TechnologiesPage {
            page: principal.page_in(&scope, Section::Assets),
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

#[derive(Template)]
#[template(path = "inventory_certificates.html")]
struct CertificatesPage {
    page: Page,
    base: String,
    rows: Vec<CertificateRow>,
    filters: Filters,
    links: Links,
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
}

#[derive(Template)]
#[template(path = "inventory_ips.html")]
struct AddressesPage {
    page: Page,
    base: String,
    rows: Vec<AddressRow>,
    filters: Filters,
    links: Links,
    families: &'static [Choice],
}

pub async fn ips(
    State(state): State<AppState>,
    principal: Principal,
    scope: ProjectScope,
    AppQuery(query): AppQuery<InventoryQuery>,
) -> Result<Response, AppError> {
    let filters = Filters::parse(&query)?;
    let mut rows = inventory::addresses(
        &state.pool,
        scope.project().id,
        &filters.addresses(),
        filters.slice(),
    )
    .await?;
    let base = base_url(&scope);
    Ok(views::render(
        StatusCode::OK,
        &AddressesPage {
            page: principal.page_in(&scope, Section::Assets),
            links: Links::around(&base, "ips", &filters, &mut rows),
            rows: rows
                .into_iter()
                .map(|address| AddressRow {
                    unnamed_hosts: unnamed(address.host_count, address.hosts.len()),
                    address,
                })
                .collect(),
            base,
            filters,
            families: &FAMILIES,
        },
    ))
}

pub async fn ips_csv(
    State(state): State<AppState>,
    scope: ProjectScope,
    AppQuery(query): AppQuery<InventoryQuery>,
) -> Result<Response, AppError> {
    let filter = Filters::parse(&query)?.addresses();
    Ok(csv_response(
        "ips.csv",
        inventory::addresses_csv(&state.pool, scope.project().id, &filter).await?,
    ))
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
