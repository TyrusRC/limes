//! Read-only views over the current facts of a project: services, ports, technologies, certificates and
//! addresses. Everything counts the inventory the project answers for: candidates, rejected and retired assets are
//! left out, and so are crawled URLs.
//!
//! Fact values come from scanners, so nothing here assumes their shape: a cast only runs on text that was checked
//! first, and a missing or mistyped field reads as unknown.

use std::collections::{BTreeSet, HashMap};

use sqlx::{AssertSqlSafe, PgPool};

use crate::{
    DbError, assets,
    reports::{MAX_EXPORT_ROWS, Table},
};

/// Hosts named in one cell of a page; the count next to them is always the full one.
pub const HOSTS_SHOWN: i32 = 5;
/// Hosts named in one cell of an export.
const HOSTS_EXPORTED: i32 = 200;
/// Versions or service names named in one cell.
const NAMES_SHOWN: i32 = 20;
/// Between the values of one export cell. Not `;`, which some spreadsheet locales take as a column separator.
const LIST_SEPARATOR: &str = " | ";

/// `facts` is the inventory with the port taken from the key (`https:443`, `tcp:22`, or `443` for `tls`). `$1` is
/// the project in every query.
const FACTS: &str = r"
    facts AS NOT MATERIALIZED (
        SELECT f.asset_id, a.value AS host, f.kind, f.key, f.value, f.last_seen,
               CASE WHEN f.key ~ '^((https?|tcp|udp):)?[0-9]{1,5}$'
                    THEN substring(f.key FROM '[0-9]+$')::integer END AS port
        FROM asset_facts f
        JOIN assets a ON a.project_id = f.project_id AND a.id = f.asset_id
        WHERE f.project_id = $1 AND f.key NOT LIKE 'url:%'
          AND a.scope_tier NOT IN ('candidate', 'rejected') AND a.state <> 'retired'
    )";

/// `web`, `open` and `certs`: the HTTP, port and TLS facts with their fields read out.
const OBSERVED: &str = r"
    web AS (
        SELECT asset_id, host, port, split_part(key, ':', 1) AS scheme, value ->> 'status' AS status,
               value ->> 'title' AS title, last_seen,
               ARRAY(SELECT name FROM jsonb_array_elements_text(
                         CASE WHEN jsonb_typeof(value -> 'technologies') = 'array'
                              THEN value -> 'technologies' ELSE '[]' END) AS name
                     WHERE name IS NOT NULL) AS technologies
        FROM facts WHERE kind = 'http' AND port IS NOT NULL
    ), open AS (
        SELECT asset_id, host, port, split_part(key, ':', 1) AS protocol, value ->> 'service' AS service,
               value ->> 'product' AS product, value ->> 'version' AS version, value ->> 'address' AS address,
               last_seen
        FROM facts WHERE kind = 'ports' AND port IS NOT NULL
    ), dated AS (
        SELECT asset_id, host, port, value ->> 'subject_cn' AS subject, value ->> 'issuer_cn' AS issuer,
               value -> 'self_signed' = 'true' AS self_signed, value ->> 'protocol' AS tls_version, last_seen,
               CASE WHEN value ->> 'not_after' ~* '^\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(\.\d+)?(Z|[+-]\d{2}:\d{2})$'
                         AND pg_input_is_valid(value ->> 'not_after', 'timestamptz')
                    THEN (value ->> 'not_after')::timestamptz END AS ends,
               CASE WHEN value ->> 'not_before' ~* '^\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(\.\d+)?(Z|[+-]\d{2}:\d{2})$'
                         AND pg_input_is_valid(value ->> 'not_before', 'timestamptz')
                    THEN (value ->> 'not_before')::timestamptz END AS starts
        FROM facts WHERE kind = 'tls' AND port IS NOT NULL
    ), certs AS (
        SELECT *, floor(extract(epoch FROM ends - now()) / 86400)::bigint AS days_left,
               CASE WHEN ends IS NULL THEN 'unknown'
                    WHEN ends <= now() THEN 'expired'
                    WHEN ends <= now() + interval '30 days' THEN '30_days'
                    WHEN ends <= now() + interval '90 days' THEN '90_days'
                    ELSE 'later' END AS state
        FROM dated
    )";

/// `services`: every web service, plus every open port no web service answered on. Needs [`OBSERVED`].
const SERVICES: &str = r"
    services AS (
        SELECT w.asset_id, w.host, w.port, 'tcp' AS protocol, w.scheme AS service, true AS is_web, w.status,
               w.title, w.technologies, p.product, p.version, c.ends, c.days_left, c.state,
               greatest(w.last_seen, p.last_seen) AS last_seen
        FROM web w
        LEFT JOIN open p ON p.asset_id = w.asset_id AND p.port = w.port AND p.protocol = 'tcp'
        LEFT JOIN certs c ON c.asset_id = w.asset_id AND c.port = w.port AND w.scheme = 'https'
        UNION ALL
        SELECT p.asset_id, p.host, p.port, p.protocol, p.service, false, NULL, NULL, '{}', p.product, p.version,
               NULL, NULL, NULL, p.last_seen
        FROM open p
        LEFT JOIN web w ON w.asset_id = p.asset_id AND w.port = p.port AND p.protocol = 'tcp'
        WHERE w.asset_id IS NULL
    )";

/// The number of services under each of these targets, counted as the services list counts them.
pub async fn services_per_target(
    pool: &PgPool,
    project_id: i64,
    targets: &[i64],
) -> Result<HashMap<i64, i64>, DbError> {
    let members = crate::targets::members_of(targets);
    let sql = format!(
        "WITH {FACTS}, {OBSERVED}, {SERVICES}
         SELECT m.target_id, count(*) FROM services s
         JOIN {members} m ON m.asset_id = s.asset_id
         WHERE m.target_id = ANY($2)
         GROUP BY m.target_id"
    );
    let rows: Vec<(i64, i64)> = sqlx::query_as(AssertSqlSafe(sql))
        .bind(project_id)
        .bind(targets)
        .fetch_all(pool)
        .await?;
    Ok(rows.into_iter().collect())
}

/// How instants are shown: to the minute, in UTC.
const SEEN_FORMAT: &str = r#"'YYYY-MM-DD HH24:MI "UTC"'"#;

/// The rows of a list to return.
#[derive(Debug, Clone, Copy)]
pub struct Slice {
    pub limit: i64,
    pub offset: i64,
}

impl Slice {
    const EXPORT: Self = Self {
        limit: MAX_EXPORT_ROWS as i64,
        offset: 0,
    };
}

/// An asset named in a row, for linking to its page.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Host {
    pub id: i64,
    pub value: String,
}

fn joined(values: impl IntoIterator<Item = String>) -> String {
    values.into_iter().collect::<Vec<_>>().join(LIST_SEPARATOR)
}

fn host_names(hosts: &[Host]) -> String {
    joined(hosts.iter().map(|host| host.value.clone()))
}

fn hosts_of(ids: &[i64], names: &HashMap<i64, String>) -> Vec<Host> {
    ids.iter()
        .filter_map(|id| {
            names.get(id).map(|value| Host {
                id: *id,
                value: value.clone(),
            })
        })
        .collect()
}

async fn names_of(
    pool: &PgPool,
    project_id: i64,
    ids: impl Iterator<Item = i64>,
) -> Result<HashMap<i64, String>, DbError> {
    let ids: Vec<i64> = ids.collect::<BTreeSet<_>>().into_iter().collect();
    assets::values_by_id(pool, project_id, &ids).await
}

// --- What is in front of web services ---------------------------------------------------------------------------

/// A web service with what a WAF verdict is judged from.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct WebFront {
    pub asset_id: i64,
    pub host: String,
    pub port: i32,
    /// The key of the `http` fact: `scheme:port`.
    pub key: String,
    /// The `http` fact.
    pub http: serde_json::Value,
    pub cname_target: Option<serde_json::Value>,
    pub resolution: Option<serde_json::Value>,
    pub last_seen: String,
}

/// Every web service of the project, by host and port. At most [`MAX_EXPORT_ROWS`].
pub async fn web_fronts(pool: &PgPool, project_id: i64) -> Result<Vec<WebFront>, DbError> {
    let sql = format!(
        "WITH {FACTS}
         SELECT h.asset_id, h.host, h.port, h.key, h.value AS http,
                (SELECT d.value FROM facts d WHERE d.asset_id = h.asset_id AND d.kind = 'dns'
                   AND d.key = 'cname_target') AS cname_target,
                (SELECT d.value FROM facts d WHERE d.asset_id = h.asset_id AND d.kind = 'dns'
                   AND d.key = 'resolution') AS resolution,
                to_char(h.last_seen AT TIME ZONE 'UTC', {SEEN_FORMAT}) AS last_seen
         FROM facts h
         WHERE h.kind = 'http' AND h.port IS NOT NULL
         ORDER BY h.host, h.port, h.key
         LIMIT $2"
    );
    Ok(sqlx::query_as(AssertSqlSafe(sql))
        .bind(project_id)
        .bind(MAX_EXPORT_ROWS as i64)
        .fetch_all(pool)
        .await?)
}

// --- Services ---------------------------------------------------------------------------------------------------

#[derive(Debug, Clone, Default)]
pub struct ServiceFilter {
    /// Part of the host, title, service, product or a technology, in any letter case.
    pub search: Option<String>,
    pub port: Option<i32>,
    pub protocol: Option<String>,
    pub is_web: Option<bool>,
    /// A technology name without its version, as the technologies view lists it.
    pub technology: Option<String>,
    /// One of the certificate states: `expired`, `30_days`, `90_days`, `later`, `unknown`.
    pub certificate: Option<String>,
    /// A column to sort by; anything not recognised here keeps the default order.
    pub sort: Option<String>,
    /// Only what lies under this target (see the SQL function `target_assets`).
    pub target_id: Option<i64>,
}

/// The services view's order, from a sort key; anything else is the default, by host.
fn services_order(sort: Option<&str>) -> &'static str {
    match sort {
        Some("port") => "s.port, s.protocol, s.host, s.asset_id",
        Some("service") => "s.service, s.host, s.port, s.asset_id",
        Some("status") => "s.status, s.host, s.port, s.asset_id",
        Some("title") => "s.title, s.host, s.port, s.asset_id",
        Some("certificate") => "s.days_left ASC NULLS LAST, s.host, s.port, s.asset_id",
        Some("last_seen") => "s.last_seen DESC, s.host, s.port, s.asset_id",
        _ => "s.host, s.port, s.protocol, s.service, s.asset_id",
    }
}

#[derive(Debug, Clone, sqlx::FromRow)]
pub struct Service {
    pub asset_id: i64,
    pub host: String,
    pub port: i32,
    pub protocol: String,
    pub service: Option<String>,
    pub status: Option<String>,
    pub title: Option<String>,
    /// Names with their version, such as `nginx 1.24`; the product behind the port comes last.
    pub technologies: Vec<String>,
    /// `YYYY-MM-DD`, when the service has a certificate with a readable date.
    pub certificate_ends: Option<String>,
    pub certificate_days: Option<i64>,
    /// `None` when the service has no certificate.
    pub certificate_state: Option<String>,
    pub last_seen: String,
}

pub async fn services(
    pool: &PgPool,
    project_id: i64,
    filter: &ServiceFilter,
    slice: Slice,
) -> Result<Vec<Service>, DbError> {
    let order = services_order(filter.sort.as_deref());
    let sql = format!(
        "WITH {FACTS}, {OBSERVED}, {SERVICES}
         SELECT s.asset_id, s.host, s.port, s.protocol, s.service, s.status, s.title,
                ARRAY(SELECT regexp_replace(name, ':', ' ') FROM unnest(s.technologies) AS name)
                    || CASE WHEN s.product IS NULL THEN '{{}}'::text[]
                            ELSE ARRAY[concat_ws(' ', s.product, s.version)] END AS technologies,
                to_char(s.ends AT TIME ZONE 'UTC', 'YYYY-MM-DD') AS certificate_ends,
                s.days_left AS certificate_days, s.state AS certificate_state,
                to_char(s.last_seen AT TIME ZONE 'UTC', {SEEN_FORMAT}) AS last_seen
         FROM services s
         WHERE ($2::text IS NULL
                OR strpos(lower(concat_ws(E'\\n', s.host, s.title, s.service, s.product,
                                          array_to_string(s.technologies, E'\\n'))), lower($2)) > 0)
           AND ($3::integer IS NULL OR s.port = $3)
           AND ($4::text IS NULL OR s.protocol = $4)
           AND ($5::boolean IS NULL OR s.is_web = $5)
           AND ($6::text IS NULL
                OR lower(s.product) = lower($6)
                OR EXISTS (SELECT 1 FROM unnest(s.technologies) AS name
                           WHERE lower(btrim(split_part(name, ':', 1))) = lower($6))
                OR s.asset_id IN (SELECT h.asset_id FROM facts h
                                  WHERE h.kind IN ('tech', 'cdn')
                                    AND lower(btrim(COALESCE(h.value ->> 'name', h.key))) = lower($6)))
           AND ($7::text IS NULL OR s.state = $7)
           AND ($10::bigint IS NULL OR s.asset_id IN (SELECT m.asset_id FROM target_assets($1, $10) m))
         ORDER BY {order}
         LIMIT $8 OFFSET $9"
    );
    Ok(sqlx::query_as(AssertSqlSafe(sql))
        .bind(project_id)
        .bind(filter.search.as_deref())
        .bind(filter.port)
        .bind(filter.protocol.as_deref())
        .bind(filter.is_web)
        .bind(filter.technology.as_deref())
        .bind(filter.certificate.as_deref())
        .bind(slice.limit)
        .bind(slice.offset)
        .bind(filter.target_id)
        .fetch_all(pool)
        .await?)
}

pub async fn services_csv(
    pool: &PgPool,
    project_id: i64,
    filter: &ServiceFilter,
) -> Result<String, DbError> {
    let rows = services(pool, project_id, filter, Slice::EXPORT).await?;
    Ok(Table {
        name: "Services",
        header: &[
            "host",
            "port",
            "protocol",
            "service",
            "status",
            "title",
            "technologies",
            "certificate_expires",
            "certificate_state",
            "last_seen",
        ],
        rows: rows
            .into_iter()
            .map(|row| {
                vec![
                    row.host,
                    row.port.to_string(),
                    row.protocol,
                    row.service.unwrap_or_default(),
                    row.status.unwrap_or_default(),
                    row.title.unwrap_or_default(),
                    joined(row.technologies),
                    row.certificate_ends.unwrap_or_default(),
                    row.certificate_state.unwrap_or_default(),
                    row.last_seen,
                ]
            })
            .collect(),
    }
    .csv())
}

// --- Ports ------------------------------------------------------------------------------------------------------

#[derive(Debug, Clone, Default)]
pub struct PortFilter {
    /// Part of the name of a service or product seen on the port.
    pub search: Option<String>,
    pub port: Option<i32>,
    pub protocol: Option<String>,
    /// A column to sort by; anything not recognised here keeps the default order.
    pub sort: Option<String>,
}

/// The ports view's order, from a sort key; anything else is the default, by host count.
fn ports_order(sort: Option<&str>) -> &'static str {
    match sort {
        Some("port") => "port, protocol",
        Some("protocol") => "protocol, port",
        Some("last_seen") => "max(last_seen) DESC, port, protocol",
        _ => "count(DISTINCT asset_id) DESC, port, protocol",
    }
}

#[derive(Debug, Clone, sqlx::FromRow)]
pub struct Port {
    pub port: i32,
    pub protocol: String,
    /// What was identified on the port, over all hosts.
    pub services: Vec<String>,
    pub host_count: i64,
    pub last_seen: String,
}

/// Ports by the number of hosts they are open on. A port a web service answered on counts, whether or not a port
/// scan covered the host, so the numbers agree with the services view.
pub async fn ports(
    pool: &PgPool,
    project_id: i64,
    filter: &PortFilter,
    slice: Slice,
) -> Result<Vec<Port>, DbError> {
    let order = ports_order(filter.sort.as_deref());
    let sql = format!(
        "WITH {FACTS}, {OBSERVED}, {SERVICES}
         SELECT port, protocol,
                COALESCE((array_agg(DISTINCT COALESCE(service || ' (' || product || ')', service, product))
                              FILTER (WHERE service IS NOT NULL OR product IS NOT NULL))[1:$5], '{{}}') AS services,
                count(DISTINCT asset_id) AS host_count,
                to_char(max(last_seen) AT TIME ZONE 'UTC', {SEEN_FORMAT}) AS last_seen
         FROM services
         WHERE ($2::integer IS NULL OR port = $2) AND ($3::text IS NULL OR protocol = $3)
         GROUP BY port, protocol
         HAVING $4::text IS NULL OR bool_or(strpos(lower(concat_ws(E'\\n', service, product)), lower($4)) > 0)
         ORDER BY {order}
         LIMIT $6 OFFSET $7"
    );
    Ok(sqlx::query_as(AssertSqlSafe(sql))
        .bind(project_id)
        .bind(filter.port)
        .bind(filter.protocol.as_deref())
        .bind(filter.search.as_deref())
        .bind(NAMES_SHOWN)
        .bind(slice.limit)
        .bind(slice.offset)
        .fetch_all(pool)
        .await?)
}

pub async fn ports_csv(
    pool: &PgPool,
    project_id: i64,
    filter: &PortFilter,
) -> Result<String, DbError> {
    let rows = ports(pool, project_id, filter, Slice::EXPORT).await?;
    Ok(Table {
        name: "Ports",
        header: &["port", "protocol", "services", "hosts", "last_seen"],
        rows: rows
            .into_iter()
            .map(|row| {
                vec![
                    row.port.to_string(),
                    row.protocol,
                    joined(row.services),
                    row.host_count.to_string(),
                    row.last_seen,
                ]
            })
            .collect(),
    }
    .csv())
}

// --- Technologies -----------------------------------------------------------------------------------------------

#[derive(Debug, Clone, Default)]
pub struct TechnologyFilter {
    /// Part of the name.
    pub search: Option<String>,
    /// Where it was seen: `web`, `service`, `os` or `cdn`.
    pub source: Option<String>,
    /// A column to sort by; anything not recognised here keeps the default order.
    pub sort: Option<String>,
}

/// The technologies view's order, from a sort key; anything else is the default, by host count.
fn technologies_order(sort: Option<&str>) -> &'static str {
    match sort {
        Some("name") => "lower(name)",
        Some("last_seen") => "max(last_seen) DESC, lower(name)",
        _ => "count(DISTINCT asset_id) DESC, lower(name)",
    }
}

#[derive(Debug, Clone)]
pub struct Technology {
    pub name: String,
    pub versions: Vec<String>,
    pub sources: Vec<String>,
    pub host_count: i64,
    pub hosts: Vec<Host>,
    pub last_seen: String,
}

#[derive(sqlx::FromRow)]
struct TechnologyRow {
    name: String,
    versions: Vec<String>,
    sources: Vec<String>,
    host_count: i64,
    host_ids: Vec<i64>,
    last_seen: String,
}

/// Technologies by the number of hosts: what web services reveal, the products behind open ports, operating system
/// guesses and content delivery networks. Names that differ only in letter case are one technology.
pub async fn technologies(
    pool: &PgPool,
    project_id: i64,
    filter: &TechnologyFilter,
    slice: Slice,
) -> Result<Vec<Technology>, DbError> {
    technologies_with(pool, project_id, filter, slice, HOSTS_SHOWN).await
}

async fn technologies_with(
    pool: &PgPool,
    project_id: i64,
    filter: &TechnologyFilter,
    slice: Slice,
    hosts_shown: i32,
) -> Result<Vec<Technology>, DbError> {
    let order = technologies_order(filter.sort.as_deref());
    let sql = format!(
        "WITH {FACTS}, {OBSERVED}, seen AS (
             SELECT w.asset_id, btrim(split_part(t.name, ':', 1)) AS name,
                    NULLIF(btrim(substr(t.name, length(split_part(t.name, ':', 1)) + 2)), '') AS version,
                    'web' AS source, w.last_seen
             FROM web w CROSS JOIN LATERAL unnest(w.technologies) AS t (name)
             UNION ALL
             SELECT asset_id, btrim(product), version, 'service', last_seen FROM open WHERE product IS NOT NULL
             UNION ALL
             SELECT asset_id, btrim(COALESCE(value ->> 'name', key)), NULL,
                    CASE kind WHEN 'cdn' THEN 'cdn' ELSE 'os' END, last_seen
             FROM facts WHERE kind IN ('tech', 'cdn')
         )
         SELECT min(name) AS name,
                COALESCE((array_agg(DISTINCT version) FILTER (WHERE version IS NOT NULL))[1:$4], '{{}}') AS versions,
                array_agg(DISTINCT source) AS sources, count(DISTINCT asset_id) AS host_count,
                (array_agg(DISTINCT asset_id))[1:$5] AS host_ids,
                to_char(max(last_seen) AT TIME ZONE 'UTC', {SEEN_FORMAT}) AS last_seen
         FROM seen
         WHERE name <> '' AND ($2::text IS NULL OR strpos(lower(name), lower($2)) > 0)
           AND ($3::text IS NULL OR source = $3)
         GROUP BY lower(name)
         ORDER BY {order}
         LIMIT $6 OFFSET $7"
    );
    let rows: Vec<TechnologyRow> = sqlx::query_as(AssertSqlSafe(sql))
        .bind(project_id)
        .bind(filter.search.as_deref())
        .bind(filter.source.as_deref())
        .bind(NAMES_SHOWN)
        .bind(hosts_shown)
        .bind(slice.limit)
        .bind(slice.offset)
        .fetch_all(pool)
        .await?;
    let ids = rows.iter().flat_map(|row| row.host_ids.iter().copied());
    let names = names_of(pool, project_id, ids).await?;
    Ok(rows
        .into_iter()
        .map(|row| Technology {
            hosts: hosts_of(&row.host_ids, &names),
            name: row.name,
            versions: row.versions,
            sources: row.sources,
            host_count: row.host_count,
            last_seen: row.last_seen,
        })
        .collect())
}

pub async fn technologies_csv(
    pool: &PgPool,
    project_id: i64,
    filter: &TechnologyFilter,
) -> Result<String, DbError> {
    let rows = technologies_with(pool, project_id, filter, Slice::EXPORT, HOSTS_EXPORTED).await?;
    Ok(Table {
        name: "Technologies",
        header: &[
            "technology",
            "versions",
            "seen_in",
            "host_count",
            "hosts",
            "last_seen",
        ],
        rows: rows
            .into_iter()
            .map(|row| {
                vec![
                    row.name,
                    joined(row.versions),
                    joined(row.sources),
                    row.host_count.to_string(),
                    host_names(&row.hosts),
                    row.last_seen,
                ]
            })
            .collect(),
    }
    .csv())
}

// --- Certificates -----------------------------------------------------------------------------------------------

/// Certificates by the time left, one per asset and port, as the certificates view lists them.
#[derive(Debug, Clone, Copy, Default, sqlx::FromRow)]
pub struct CertificateExpiry {
    pub expired: i64,
    pub within_30_days: i64,
    pub within_90_days: i64,
    pub later: i64,
}

pub async fn certificate_expiry(
    pool: &PgPool,
    project_id: i64,
) -> Result<CertificateExpiry, DbError> {
    let sql = format!(
        "WITH {FACTS}, {OBSERVED}
         SELECT count(*) FILTER (WHERE state = 'expired') AS expired,
                count(*) FILTER (WHERE state = '30_days') AS within_30_days,
                count(*) FILTER (WHERE state = '90_days') AS within_90_days,
                count(*) FILTER (WHERE state = 'later') AS later
         FROM certs"
    );
    Ok(sqlx::query_as(AssertSqlSafe(sql))
        .bind(project_id)
        .fetch_one(pool)
        .await?)
}

#[derive(Debug, Clone, Default)]
pub struct CertificateFilter {
    /// Part of the host, the subject or the issuer.
    pub search: Option<String>,
    /// One of the certificate states, see [`ServiceFilter::certificate`].
    pub state: Option<String>,
    pub self_signed_only: bool,
    /// A column to sort by; anything not recognised here keeps the default order.
    pub sort: Option<String>,
}

/// The certificates view's order, from a sort key; anything else is the default, by expiry.
fn certificates_order(sort: Option<&str>) -> &'static str {
    match sort {
        Some("host") => "host, port, asset_id",
        Some("port") => "port, host, asset_id",
        Some("subject") => "subject, host, port, asset_id",
        Some("issuer") => "issuer, host, port, asset_id",
        Some("tls_version") => "tls_version, host, port, asset_id",
        Some("starts") => "certs.starts DESC NULLS LAST, host, port, asset_id",
        Some("last_seen") => "certs.last_seen DESC, host, port, asset_id",
        _ => "certs.ends ASC NULLS LAST, host, port, asset_id",
    }
}

#[derive(Debug, Clone, sqlx::FromRow)]
pub struct Certificate {
    pub asset_id: i64,
    pub host: String,
    pub port: i32,
    pub subject: Option<String>,
    pub issuer: Option<String>,
    pub self_signed: bool,
    /// As the scanner reported it, such as `tls12`; shapes vary by tool, so this is shown as given.
    pub tls_version: Option<String>,
    /// `YYYY-MM-DD`; `None` when the scanner reported no readable date.
    pub starts: Option<String>,
    /// `YYYY-MM-DD`; `None` when the scanner reported no readable date.
    pub ends: Option<String>,
    pub days_left: Option<i64>,
    pub state: String,
    pub last_seen: String,
}

/// Certificates served by web services, one per host and port, the first to expire first.
pub async fn certificates(
    pool: &PgPool,
    project_id: i64,
    filter: &CertificateFilter,
    slice: Slice,
) -> Result<Vec<Certificate>, DbError> {
    let order = certificates_order(filter.sort.as_deref());
    let sql = format!(
        "WITH {FACTS}, {OBSERVED}
         SELECT asset_id, host, port, subject, issuer, COALESCE(self_signed, false) AS self_signed, tls_version,
                to_char(certs.starts AT TIME ZONE 'UTC', 'YYYY-MM-DD') AS starts,
                to_char(certs.ends AT TIME ZONE 'UTC', 'YYYY-MM-DD') AS ends, days_left, state,
                to_char(certs.last_seen AT TIME ZONE 'UTC', {SEEN_FORMAT}) AS last_seen
         FROM certs
         WHERE ($2::text IS NULL OR strpos(lower(concat_ws(E'\\n', host, subject, issuer)), lower($2)) > 0)
           AND ($3::text IS NULL OR state = $3)
           AND (NOT $4 OR self_signed)
         ORDER BY {order}
         LIMIT $5 OFFSET $6"
    );
    Ok(sqlx::query_as(AssertSqlSafe(sql))
        .bind(project_id)
        .bind(filter.search.as_deref())
        .bind(filter.state.as_deref())
        .bind(filter.self_signed_only)
        .bind(slice.limit)
        .bind(slice.offset)
        .fetch_all(pool)
        .await?)
}

pub async fn certificates_csv(
    pool: &PgPool,
    project_id: i64,
    filter: &CertificateFilter,
) -> Result<String, DbError> {
    let rows = certificates(pool, project_id, filter, Slice::EXPORT).await?;
    Ok(Table {
        name: "Certificates",
        header: &[
            "host",
            "port",
            "subject",
            "issuer",
            "self_signed",
            "tls_version",
            "valid_from",
            "expires",
            "state",
            "last_seen",
        ],
        rows: rows
            .into_iter()
            .map(|row| {
                vec![
                    row.host,
                    row.port.to_string(),
                    row.subject.unwrap_or_default(),
                    row.issuer.unwrap_or_default(),
                    row.self_signed.to_string(),
                    row.tls_version.unwrap_or_default(),
                    row.starts.unwrap_or_default(),
                    row.ends.unwrap_or_default(),
                    row.state,
                    row.last_seen,
                ]
            })
            .collect(),
    }
    .csv())
}

// --- Addresses --------------------------------------------------------------------------------------------------

#[derive(Debug, Clone, Default)]
pub struct AddressFilter {
    /// Part of the address or of the name of a host on it.
    pub search: Option<String>,
    /// 4 or 6.
    pub family: Option<i32>,
    pub port: Option<i32>,
    /// Only these addresses, as [`address_list`] writes them.
    pub among: Option<Vec<String>>,
    /// A column to sort by; anything not recognised here keeps the default order. Country and network are not
    /// here: they come from a local lookup over the page already fetched, not from this query, so sorting by them
    /// would only reorder a single page rather than the whole list.
    pub sort: Option<String>,
}

/// The addresses view's order, from a sort key; anything else is the default, by address.
fn addresses_order(sort: Option<&str>) -> &'static str {
    match sort {
        Some("hosts") => "count(DISTINCT asset_id) DESC, ip",
        Some("last_seen") => "max(last_seen) DESC, ip",
        _ => "ip",
    }
}

#[derive(Debug, Clone)]
pub struct Address {
    pub address: String,
    pub host_count: i64,
    pub hosts: Vec<Host>,
    /// Ports a port scan found open on this address, such as `443/tcp`, in numeric order.
    pub ports: Vec<String>,
    pub last_seen: String,
}

#[derive(sqlx::FromRow)]
struct AddressRow {
    address: String,
    host_count: i64,
    host_ids: Vec<i64>,
    ports: Vec<String>,
    last_seen: String,
}

/// The addresses hosts resolve to or were scanned on, and the addresses that are assets themselves.
pub async fn addresses(
    pool: &PgPool,
    project_id: i64,
    filter: &AddressFilter,
    slice: Slice,
) -> Result<Vec<Address>, DbError> {
    addresses_with(pool, project_id, filter, slice, HOSTS_SHOWN).await
}

/// The addresses `parsed` from every place a project names one. Ends with `parsed AS (...)`.
fn named_addresses() -> String {
    format!(
        "WITH {FACTS}, {OBSERVED}, named AS (
             SELECT asset_id, host, address, port, protocol, last_seen FROM open
             UNION ALL
             SELECT f.asset_id, f.host, t.address, NULL, NULL, f.last_seen
             FROM facts f
             CROSS JOIN LATERAL (VALUES (f.value -> 'addresses'), (f.value -> 'a'), (f.value -> 'aaaa')) AS l (list)
             CROSS JOIN LATERAL jsonb_array_elements_text(
                 CASE WHEN jsonb_typeof(l.list) = 'array' THEN l.list ELSE '[]' END) AS t (address)
             WHERE f.kind = 'dns' AND f.key IN ('resolution', 'addresses')
             UNION ALL
             SELECT id, value, value, NULL, NULL, last_seen FROM assets
             WHERE project_id = $1 AND kind = 'ip' AND scope_tier NOT IN ('candidate', 'rejected')
               AND state <> 'retired'
         ), parsed AS (
             SELECT *, CASE WHEN pg_input_is_valid(address, 'inet') THEN host(address::inet)::inet END AS ip
             FROM named
         )"
    )
}

/// Filters and groups `parsed`: `$2` search, `$3` family, `$4` port.
const ADDRESS_GROUPS: &str = "FROM parsed
         WHERE ip IS NOT NULL AND ($3::integer IS NULL OR family(ip) = $3)
         GROUP BY ip
         HAVING ($2::text IS NULL OR strpos(host(ip), lower($2)) > 0 OR bool_or(strpos(host, lower($2)) > 0))
            AND ($4::integer IS NULL OR bool_or(port = $4))";

/// Every address the filter selects, without the hosts and ports, and without a limit: for placing them.
/// `among` is not applied.
pub async fn address_list(
    pool: &PgPool,
    project_id: i64,
    filter: &AddressFilter,
) -> Result<Vec<String>, DbError> {
    let sql = format!(
        "{named} SELECT host(ip) {ADDRESS_GROUPS} ORDER BY ip",
        named = named_addresses()
    );
    Ok(sqlx::query_scalar(AssertSqlSafe(sql))
        .bind(project_id)
        .bind(filter.search.as_deref())
        .bind(filter.family)
        .bind(filter.port)
        .fetch_all(pool)
        .await?)
}

async fn addresses_with(
    pool: &PgPool,
    project_id: i64,
    filter: &AddressFilter,
    slice: Slice,
    hosts_shown: i32,
) -> Result<Vec<Address>, DbError> {
    let order = addresses_order(filter.sort.as_deref());
    let sql = format!(
        "{named}
         SELECT host(ip) AS address, count(DISTINCT asset_id) AS host_count,
                (array_agg(DISTINCT asset_id))[1:$5] AS host_ids,
                COALESCE(array_agg(DISTINCT port || '/' || protocol) FILTER (WHERE port IS NOT NULL), '{{}}') AS ports,
                to_char(max(last_seen) AT TIME ZONE 'UTC', {SEEN_FORMAT}) AS last_seen
         {ADDRESS_GROUPS}
            AND ($8::text[] IS NULL OR host(ip) = ANY($8))
         ORDER BY {order}
         LIMIT $6 OFFSET $7",
        named = named_addresses()
    );
    let rows: Vec<AddressRow> = sqlx::query_as(AssertSqlSafe(sql))
        .bind(project_id)
        .bind(filter.search.as_deref())
        .bind(filter.family)
        .bind(filter.port)
        .bind(hosts_shown)
        .bind(slice.limit)
        .bind(slice.offset)
        .bind(filter.among.as_deref())
        .bind(filter.among.as_deref())
        .fetch_all(pool)
        .await?;
    let ids = rows.iter().flat_map(|row| row.host_ids.iter().copied());
    let names = names_of(pool, project_id, ids).await?;
    Ok(rows
        .into_iter()
        .map(|mut row| {
            row.ports.sort_by_key(|port| port_number(port));
            Address {
                hosts: hosts_of(&row.host_ids, &names),
                address: row.address,
                host_count: row.host_count,
                ports: row.ports,
                last_seen: row.last_seen,
            }
        })
        .collect())
}

fn port_number(port: &str) -> Option<u32> {
    port.split('/').next()?.parse().ok()
}

/// The rows an export holds: up to [`MAX_EXPORT_ROWS`], with more hosts named per address than a page shows.
pub async fn addresses_export(
    pool: &PgPool,
    project_id: i64,
    filter: &AddressFilter,
) -> Result<Vec<Address>, DbError> {
    addresses_with(pool, project_id, filter, Slice::EXPORT, HOSTS_EXPORTED).await
}
