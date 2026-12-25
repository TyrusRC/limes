//! Turns parsed observations into inventory changes. One call is one batch and the caller owns the transaction,
//! so a batch is applied completely or not at all.

use crate::error::PipelineError;
use limes_db::{assets, findings, remediation_rules, zones};
use limes_scanners::{HttpService, Observation, PortService, PortSpec, Protocol};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use sqlx::PgConnection;
use std::collections::{BTreeSet, HashMap};
use std::net::IpAddr;

/// Observations per transaction.
pub const BATCH_SIZE: usize = 500;
const HTTPS_PORT: u16 = 443;
const HTTP_PORT: u16 = 80;
/// The source the probe stage stores its facts under: the tool's name.
const PROBE_SOURCE: &str = "httpx";
const URL_KEY_HEX_CHARS: usize = 32;
const OS_KEY_MAX_CHARS: usize = 60;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct BatchStats {
    pub assets_created: u64,
    pub facts_new: u64,
    pub facts_changed: u64,
    pub facts_unchanged: u64,
}

/// What the batch needs to know besides the observations.
pub struct IngestContext<'a> {
    pub project_id: i64,
    /// The internal zone whose remote worker found this; its addresses are recorded under the zone's own approvals.
    pub zone_id: Option<i64>,
    /// The tool that produced the batch; stored as the fact source.
    pub source: &'static str,
    /// For port scans of addresses: which hostnames resolved to each vetted address.
    pub address_hosts: &'a HashMap<IpAddr, Vec<String>>,
}

const NMAP: &str = "nmap";

pub async fn apply_batch(
    connection: &mut PgConnection,
    context: &IngestContext<'_>,
    batch: &[Observation],
) -> Result<BatchStats, PipelineError> {
    let mut stats = BatchStats::default();
    let mut opened = Vec::new();
    for observation in batch {
        match observation {
            Observation::Subdomain { name, .. } => {
                host_asset(connection, context, name.as_str(), &mut stats).await?;
            }
            Observation::Resolution {
                host,
                addresses,
                cnames,
            } => {
                let asset_id = host_asset(connection, context, host.as_str(), &mut stats).await?;
                let value = json!({
                    "addresses": sorted_unique(addresses.iter().map(ToString::to_string)),
                    "cnames": sorted_unique(cnames.iter().map(ToString::to_string)),
                });
                fact(
                    connection,
                    context,
                    asset_id,
                    "dns",
                    "resolution",
                    &value,
                    &mut stats,
                )
                .await?;
            }
            Observation::OpenPort {
                host,
                address,
                port,
                protocol,
                service,
            } => {
                let protocol = match protocol {
                    Protocol::Tcp => "tcp",
                    Protocol::Udp => "udp",
                };
                let key = format!("{protocol}:{port}");
                let value = port_value(*address, service.as_ref());
                for name in hosts_of_port(context, host, *address) {
                    let Some(asset_id) =
                        target_asset(connection, context, &name, &mut stats).await?
                    else {
                        continue;
                    };
                    let previous = existing_fact_value(
                        connection,
                        context.project_id,
                        asset_id,
                        "ports",
                        &key,
                    )
                    .await?;
                    let value = merge_port(previous.as_ref(), value.clone(), context.source);
                    fact(
                        connection, context, asset_id, "ports", &key, &value, &mut stats,
                    )
                    .await?;
                }
            }
            Observation::OsGuess {
                host,
                address,
                name,
                confidence,
            } => {
                let Some(key) = os_key(name) else {
                    continue;
                };
                let value = json!({
                    "kind": "os",
                    "name": name,
                    "confidence": confidence,
                    "address": address.to_string(),
                });
                for asset_name in hosts_of_port(context, host, *address) {
                    let Some(asset_id) =
                        target_asset(connection, context, &asset_name, &mut stats).await?
                    else {
                        continue;
                    };
                    fact(
                        connection, context, asset_id, "tech", &key, &value, &mut stats,
                    )
                    .await?;
                }
            }
            Observation::HttpService(service) => {
                let Some(parts) = UrlParts::parse(&service.url) else {
                    continue;
                };
                // A URL with an address as its host is stored only in a run that targets that address.
                if parts.host_is_address && !is_address_target(context, &parts.host) {
                    continue;
                }
                let Some(asset_id) =
                    target_asset(connection, context, &parts.host, &mut stats).await?
                else {
                    continue;
                };
                let key = format!("{}:{}", parts.scheme, parts.port);
                fact(
                    connection,
                    context,
                    asset_id,
                    "http",
                    &key,
                    &http_value(service),
                    &mut stats,
                )
                .await?;
                opened.extend(
                    crate::page_watch::observe(
                        connection,
                        context.project_id,
                        asset_id,
                        &parts,
                        service,
                    )
                    .await?,
                );
                if let Some(name) = cdn_of(service) {
                    let value = json!({ "name": name });
                    let key = name.to_ascii_lowercase();
                    fact(
                        connection, context, asset_id, "cdn", &key, &value, &mut stats,
                    )
                    .await?;
                }
                // After a redirect httpx reports the certificate of the https end for the http URL too. It belongs to
                // the https service, which is probed on its own.
                if parts.scheme == "https"
                    && let Some(tls) = tls_value(service)
                {
                    fact(
                        connection,
                        context,
                        asset_id,
                        "tls",
                        &parts.port.to_string(),
                        &tls,
                        &mut stats,
                    )
                    .await?;
                    stats.assets_created += assets::record_certificate_names(
                        connection,
                        context.project_id,
                        &service.tls_sans,
                    )
                    .await?;
                }
            }
            Observation::Technology { url, name } => {
                let Some(parts) = UrlParts::parse(url) else {
                    continue;
                };
                if parts.host_is_address {
                    continue;
                }
                let asset_id = host_asset(connection, context, &parts.host, &mut stats).await?;
                let key = format!("{}:{}", parts.scheme, parts.port);
                if let Some(mut value) =
                    existing_fact_value(connection, context.project_id, asset_id, "http", &key)
                        .await?
                {
                    merge_technology(&mut value, name);
                    // Not the generic `fact()` helper: it would stamp this stage's own source (`nuclei`) on a fact
                    // that httpx wrote the rest of, misattributing it until the next probe. The merge keeps the
                    // fact's current source.
                    let change = assets::merge_fact_value(
                        connection,
                        context.project_id,
                        asset_id,
                        "http",
                        &key,
                        &value,
                    )
                    .await?;
                    match change {
                        assets::FactChange::New => stats.facts_new += 1,
                        assets::FactChange::Changed => stats.facts_changed += 1,
                        assets::FactChange::Unchanged => stats.facts_unchanged += 1,
                    }
                }
                // Without an existing `http` fact for this service (the probe stage never ran, or found nothing
                // there), there is nothing honest to merge the technology into, so it is dropped.
            }
            Observation::DiscoveredUrl { url, source } => {
                let Some(parts) = UrlParts::parse(url) else {
                    continue;
                };
                if parts.host_is_address {
                    continue;
                }
                let asset_id = host_asset(connection, context, &parts.host, &mut stats).await?;
                let key = format!("url:{}", url_digest(url));
                let value = json!({ "url": url, "source": source });
                fact(
                    connection, context, asset_id, "http", &key, &value, &mut stats,
                )
                .await?;
            }
            // Findings are not inventory; the DAST stage hands them to the `FindingSink`.
            Observation::Finding { .. } => {}
        }
    }
    // Last, so that the grouping lock is not held while finding rows are still being locked.
    remediation_rules::apply_rules(connection, context.project_id, &opened).await?;
    Ok(stats)
}

/// The hosts a successful stage covered, and when it started.
pub struct Removal {
    pub asset_ids: Vec<i64>,
    pub started_epoch: f64,
    /// The ports a network stage scanned: nothing is known about the others.
    pub scanned_ports: PortSpec,
}

/// "Gone only when proven": after a stage succeeded, the facts it is responsible for that it did not report this
/// time are removed (history row and `fact_removed` event). A network stage that found nothing also records that the
/// network category was assessed, so the findings it closes can close on the next evaluation.
pub(crate) async fn remove_unreported(
    connection: &mut PgConnection,
    project_id: i64,
    stage: crate::stage::Stage,
    removal: &Removal,
) -> Result<u64, PipelineError> {
    use crate::stage::Stage;
    let kinds: &[&str] = match stage {
        // `tech` facts are the OS guesses groma reports alongside the ports.
        Stage::Network => &["ports", "tech"],
        Stage::Probe => &["http", "tls", "cdn"],
        _ => return Ok(0),
    };
    if removal.asset_ids.is_empty() {
        return Ok(0);
    }
    let removed = assets::remove_unreported_facts(
        connection,
        project_id,
        &removal.asset_ids,
        kinds,
        // The dns stage also records `cdn` facts (from the CNAME), and owns them: see `dns_stage::store`.
        (stage == Stage::Probe).then_some(PROBE_SOURCE),
        removal.started_epoch,
        (stage == Stage::Network)
            .then(|| removal.scanned_ports.ranges())
            .as_deref(),
    )
    .await?;
    if stage == Stage::Network {
        for asset_id in &removal.asset_ids {
            limes_db::findings::upsert_coverage(
                connection,
                project_id,
                *asset_id,
                limes_core::finding::Category::Network,
                limes_core::finding::CoverageStatus::Assessed,
                None,
            )
            .await?;
        }
    }
    if stage == Stage::Probe {
        for asset_id in &removal.asset_ids {
            close_vanished_web_services(connection, project_id, *asset_id).await?;
        }
    }
    Ok(removed)
}

/// A successful probe that left an asset with no HTTP service (or no TLS) proves the categories do not apply any
/// more: records `not_applicable` and closes the open findings of that category, which can no longer be seen.
/// Vigil only tests HTTP services, so its findings go with the last one.
async fn close_vanished_web_services(
    connection: &mut PgConnection,
    project_id: i64,
    asset_id: i64,
) -> Result<(), PipelineError> {
    use limes_core::finding::{Category, CoverageStatus, Source};
    let remaining: Vec<String> = sqlx::query_scalar(
        "SELECT kind FROM asset_facts
         WHERE project_id = $1 AND asset_id = $2 AND kind IN ('http', 'tls') AND key NOT LIKE 'url:%'",
    )
    .bind(project_id)
    .bind(asset_id)
    .fetch_all(&mut *connection)
    .await?;
    let has_http = remaining.iter().any(|kind| kind == "http");
    let has_tls = has_http && remaining.iter().any(|kind| kind == "tls");
    limes_db::page_watch::close_vanished(connection, project_id, asset_id).await?;
    if !has_http {
        findings::upsert_coverage(
            connection,
            project_id,
            asset_id,
            Category::Website,
            CoverageStatus::NotApplicable,
            None,
        )
        .await?;
        findings::mark_fixed_in_categories(
            connection,
            project_id,
            asset_id,
            Source::Check,
            &[Category::Website],
            &[],
        )
        .await?;
        findings::mark_fixed_in_categories(
            connection,
            project_id,
            asset_id,
            Source::Vigil,
            &[
                Category::Website,
                Category::Vulnerabilities,
                Category::Leakage,
            ],
            &[],
        )
        .await?;
        findings::withdraw_attestations(connection, project_id, asset_id, "vigil", &[]).await?;
    }
    if !has_tls {
        findings::upsert_coverage(
            connection,
            project_id,
            asset_id,
            Category::Encryption,
            CoverageStatus::NotApplicable,
            None,
        )
        .await?;
        findings::mark_fixed_in_categories(
            connection,
            project_id,
            asset_id,
            Source::Check,
            &[Category::Encryption],
            &[],
        )
        .await?;
    }
    Ok(())
}

/// The `ports` fact value: the address, plus the service name, product and version when the scanner identified it, and
/// `not_probed` when it must be left alone.
fn port_value(address: IpAddr, service: Option<&PortService>) -> Value {
    let mut value = json!({ "address": address.to_string() });
    if let (Some(service), Some(object)) = (service, value.as_object_mut()) {
        for (field, text) in [
            ("service", &service.name),
            ("product", &service.product),
            ("version", &service.version),
        ] {
            if let Some(text) = text {
                object.insert(field.to_owned(), json!(text));
            }
        }
        if service.not_probed {
            object.insert("not_probed".to_owned(), json!(true));
        }
        if !service.scripts.is_empty() {
            object.insert("scripts".to_owned(), json!(service.scripts));
        }
    }
    value
}

/// Set on a `ports` fact that nmap added something to.
const IDENTIFIED_BY: &str = "identified_by";
/// Which fields of such a fact nmap supplied; every other one is groma's.
const NMAP_FIELDS: &str = "nmap_fields";
/// What nmap last called the service, also when groma's name is the one shown.
const NMAP_SERVICE: &str = "nmap_service";

/// Combines the two network scanners' views of one port, so that they do not undo each other from run to run. nmap
/// fills what groma left out and later updates only what it filled; what it filled is dropped when it finds another
/// service there. A groma report equal to groma's own part of the fact leaves the fact as it is; any other replaces
/// it.
fn merge_port(previous: Option<&Value>, new: Value, source: &str) -> Value {
    let Some(fields) = new.as_object() else {
        return new;
    };
    let previous = previous.and_then(Value::as_object).filter(|previous| {
        previous.get("address") == fields.get("address") && !fields.contains_key("not_probed")
    });
    let supplied: BTreeSet<String> = previous
        .and_then(|previous| previous.get(NMAP_FIELDS)?.as_array())
        .into_iter()
        .flatten()
        .filter_map(|name| name.as_str().map(str::to_owned))
        .collect();
    if source != NMAP {
        let Some(previous) = previous.filter(|_| !supplied.is_empty()) else {
            return new;
        };
        let mut own = previous.clone();
        own.retain(|name, _| {
            !supplied.contains(name)
                && ![IDENTIFIED_BY, NMAP_FIELDS, NMAP_SERVICE].contains(&name.as_str())
        });
        return if own == *fields {
            Value::Object(previous.clone())
        } else {
            new
        };
    }
    let mut merged = previous.cloned().unwrap_or_default();
    let mut supplied = supplied;
    let differs = |merged: &Map<String, Value>, stored: &str, name: &str| matches!((merged.get(stored), fields.get(name)), (Some(old), Some(new)) if old != new);
    if differs(&merged, NMAP_SERVICE, "service") {
        merged.retain(|name, _| !supplied.contains(name));
        supplied.clear();
    } else if supplied.contains("product")
        && differs(&merged, "product", "product")
        && supplied.remove("version")
    {
        merged.remove("version");
    }
    for (name, value) in fields {
        if name == "address" || !merged.contains_key(name) || supplied.contains(name) {
            merged.insert(name.clone(), value.clone());
            if name != "address" {
                supplied.insert(name.clone());
            }
        }
    }
    if supplied.is_empty() {
        merged.remove(IDENTIFIED_BY);
        merged.remove(NMAP_FIELDS);
        merged.remove(NMAP_SERVICE);
    } else {
        merged.insert(IDENTIFIED_BY.to_owned(), json!(NMAP));
        merged.insert(NMAP_FIELDS.to_owned(), json!(supplied));
        if let Some(name) = fields.get("service") {
            merged.insert(NMAP_SERVICE.to_owned(), name.clone());
        }
    }
    Value::Object(merged)
}

/// The `tech` fact key of an OS guess: lowercase letters, digits, dots and dashes of its name.
fn os_key(name: &str) -> Option<String> {
    let key: String = name
        .to_ascii_lowercase()
        .chars()
        .map(|character| {
            if character.is_ascii_alphanumeric() || character == '.' {
                character
            } else {
                '-'
            }
        })
        .take(OS_KEY_MAX_CHARS)
        .collect();
    let key = key.trim_matches('-').to_owned();
    (!key.is_empty()).then_some(key)
}

fn hosts_of_port(context: &IngestContext<'_>, host: &str, address: IpAddr) -> Vec<String> {
    if host.parse::<IpAddr>().is_ok() {
        context
            .address_hosts
            .get(&address)
            .cloned()
            .unwrap_or_default()
    } else {
        vec![host.to_owned()]
    }
}

/// Whether the run targets this address itself (as opposed to a name that resolves to it).
fn is_address_target(context: &IngestContext<'_>, host: &str) -> bool {
    host.parse::<IpAddr>().is_ok_and(|address| {
        context.address_hosts.get(&address).is_some_and(|names| {
            names
                .iter()
                .any(|name| name.parse::<IpAddr>() == Ok(address))
        })
    })
}

/// The asset of a scanned target: a host name, or in an address run the address. `None` for an address that no
/// approved network covers any more.
async fn target_asset(
    connection: &mut PgConnection,
    context: &IngestContext<'_>,
    target: &str,
    stats: &mut BatchStats,
) -> Result<Option<i64>, PipelineError> {
    let Ok(address) = target.parse::<IpAddr>() else {
        return Ok(Some(host_asset(connection, context, target, stats).await?));
    };
    let found = match context.zone_id {
        Some(zone_id) => {
            zones::record_address(connection, context.project_id, zone_id, address).await?
        }
        None => assets::record_address(connection, context.project_id, address).await?,
    };
    Ok(found.map(|(asset_id, is_new)| {
        stats.assets_created += u64::from(is_new);
        asset_id
    }))
}

async fn host_asset(
    connection: &mut PgConnection,
    context: &IngestContext<'_>,
    hostname: &str,
    stats: &mut BatchStats,
) -> Result<i64, PipelineError> {
    let found = assets::record_discovered_host(connection, context.project_id, hostname).await?;
    if found.created {
        stats.assets_created += 1;
    }
    Ok(found.asset_id)
}

async fn fact(
    connection: &mut PgConnection,
    context: &IngestContext<'_>,
    asset_id: i64,
    kind: &str,
    key: &str,
    value: &Value,
    stats: &mut BatchStats,
) -> Result<(), PipelineError> {
    let change = assets::record_fact(
        connection,
        context.project_id,
        asset_id,
        kind,
        key,
        value,
        context.source,
    )
    .await?;
    match change {
        assets::FactChange::New => stats.facts_new += 1,
        assets::FactChange::Changed => stats.facts_changed += 1,
        assets::FactChange::Unchanged => stats.facts_unchanged += 1,
    }
    Ok(())
}

/// The current value of one fact, if any. Read with the same row lock `record_fact` takes, so a concurrent writer of
/// the same fact cannot be missed.
async fn existing_fact_value(
    connection: &mut PgConnection,
    project_id: i64,
    asset_id: i64,
    kind: &str,
    key: &str,
) -> Result<Option<Value>, PipelineError> {
    Ok(sqlx::query_scalar::<_, Value>(
        "SELECT value FROM asset_facts WHERE project_id = $1 AND asset_id = $2 AND kind = $3 AND key = $4 FOR UPDATE",
    )
    .bind(project_id)
    .bind(asset_id)
    .bind(kind)
    .bind(key)
    .fetch_optional(&mut *connection)
    .await?)
}

/// Adds a technology to an `http` fact's list, unless one already there is the same name case-insensitively (a
/// nuclei template id or product name next to an httpx Wappalyzer name, for instance).
fn merge_technology(value: &mut Value, name: &str) {
    let Some(object) = value.as_object_mut() else {
        return;
    };
    let mut technologies: Vec<String> = object
        .get("technologies")
        .and_then(Value::as_array)
        .map(|items| {
            items
                .iter()
                .filter_map(|item| item.as_str().map(str::to_owned))
                .collect()
        })
        .unwrap_or_default();
    if !technologies
        .iter()
        .any(|existing| existing.eq_ignore_ascii_case(name))
    {
        technologies.push(name.to_owned());
        technologies.sort();
        object.insert("technologies".to_owned(), json!(technologies));
    }
}

fn sorted_unique(values: impl Iterator<Item = String>) -> Vec<String> {
    values.collect::<BTreeSet<_>>().into_iter().collect()
}

fn http_value(service: &HttpService) -> Value {
    let mut technologies = service.technologies.clone();
    technologies.sort();
    technologies.dedup();
    let mut value = json!({
        "url": service.url,
        "status": service.status,
        "title": service.title,
        "technologies": technologies,
        "webserver": service.webserver,
        "redirect_location": service.redirect_location,
        "final_url": service.final_url,
    });
    if let (Some(headers), Some(object)) = (&service.headers, value.as_object_mut()) {
        object.insert("headers".to_owned(), json!(headers));
        object.insert("csp_truncated".to_owned(), json!(service.csp_truncated));
    }
    // What the probe recognised at this service's address. Stored here and not in the `cdn` fact, which the dns
    // stage writes too.
    if let Some(object) = value.as_object_mut() {
        for (field, known) in [
            ("cdn_name", &service.cdn_name),
            ("cdn_type", &service.cdn_type),
        ] {
            if let Some(known) = known {
                object.insert(field.to_owned(), json!(known));
            }
        }
        let cookies: std::collections::BTreeSet<&str> = service
            .cookie_names
            .iter()
            .filter_map(|name| limes_checks::waf::edge_cookie(name))
            .collect();
        // Written even when empty: it also says that this probe collected what a WAF verdict needs.
        object.insert("edge_cookies".to_owned(), json!(cookies));
        // Written, even when empty, only if the response set cookies: without them nothing is proven about flags.
        if let Some(cookies) = &service.weak_cookies {
            let weak: Vec<Value> = cookies
                .iter()
                .map(|cookie| {
                    json!({ "name": cookie.name, "secure": cookie.secure, "http_only": cookie.http_only })
                })
                .collect();
            object.insert("cookies".to_owned(), json!(weak));
        }
    }
    value
}

/// The CDN httpx named, or one that a response header gives away (a short, conservative list).
fn cdn_of(service: &HttpService) -> Option<String> {
    // A cloud VM is not an edge in front of the host, and treating it as one would keep it from ever being port
    // scanned.
    if let Some(name) = &service.cdn_name
        && service.cdn_type.as_deref() != Some("cloud")
    {
        return Some(name.clone());
    }
    let headers = service.headers.as_ref()?;
    if headers.contains_key("cf-ray") {
        Some("cloudflare".to_owned())
    } else if headers.contains_key("x-amz-cf-id") {
        Some("cloudfront".to_owned())
    } else {
        None
    }
}

fn tls_value(service: &HttpService) -> Option<Value> {
    if service.tls_issuer_cn.is_none()
        && service.tls_subject_cn.is_none()
        && service.tls_not_after.is_none()
        && service.tls_sans.is_empty()
    {
        return None;
    }
    Some(json!({
        "issuer_cn": service.tls_issuer_cn,
        "subject_cn": service.tls_subject_cn,
        "not_after": service.tls_not_after,
        "not_before": service.tls_not_before,
        "sans": service.tls_sans,
        "self_signed": service.tls_self_signed,
        "protocol": service.tls_protocol,
        "cipher": service.tls_cipher,
    }))
}

/// A short stable key for a URL, so a long URL never hits the fact key length limit.
fn url_digest(url: &str) -> String {
    let digest = Sha256::digest(url.as_bytes());
    let mut hex = String::with_capacity(digest.len() * 2);
    for byte in digest {
        hex.push_str(&format!("{byte:02x}"));
    }
    hex.truncate(URL_KEY_HEX_CHARS);
    hex
}

/// The scheme, lower-cased host and effective port of an `http(s)` URL. The scanners already validated the URL;
/// this only splits it.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct UrlParts {
    pub scheme: String,
    pub host: String,
    pub port: u16,
    pub host_is_address: bool,
}

impl UrlParts {
    pub(crate) fn parse(url: &str) -> Option<Self> {
        let (scheme, rest) = url.split_once("://")?;
        let scheme = scheme.to_ascii_lowercase();
        let default_port = match scheme.as_str() {
            "https" => HTTPS_PORT,
            "http" => HTTP_PORT,
            _ => return None,
        };
        let authority = rest.split(['/', '?', '#']).next()?;
        let (host, port) = match authority.strip_prefix('[') {
            Some(bracketed) => {
                let (address, tail) = bracketed.split_once(']')?;
                (address, tail.strip_prefix(':'))
            }
            None => match authority.rsplit_once(':') {
                Some((host, port)) => (host, Some(port)),
                None => (authority, None),
            },
        };
        let port = match port {
            Some(text) if !text.is_empty() => text.parse().ok()?,
            _ => default_port,
        };
        if host.is_empty() {
            return None;
        }
        Some(Self {
            scheme,
            host: host.to_ascii_lowercase(),
            port,
            host_is_address: host.parse::<IpAddr>().is_ok(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn url_parts_split_scheme_host_and_effective_port() {
        let parts = UrlParts::parse("HTTPS://Www.Example.com/a?b=c").unwrap();
        assert_eq!(
            (parts.scheme.as_str(), parts.host.as_str(), parts.port),
            ("https", "www.example.com", 443)
        );
        assert_eq!(
            UrlParts::parse("http://a.example.com:8080/").unwrap().port,
            8080
        );
        assert!(
            UrlParts::parse("http://[2606:2800::1]:81/")
                .unwrap()
                .host_is_address
        );
        assert!(UrlParts::parse("ftp://a.example.com").is_none());
        assert!(UrlParts::parse("http://").is_none());
    }

    #[test]
    fn differing_names_do_not_alternate_over_three_runs() {
        for (groma_name, nmap_name) in [("postgres", "postgresql"), ("https", "http")] {
            let groma = json!({ "address": "198.51.100.7", "service": groma_name });
            let nmap = json!({ "address": "198.51.100.7", "service": nmap_name, "version": "1.2" });
            let mut fact = merge_port(None, groma.clone(), "groma");
            fact = merge_port(Some(&fact), nmap.clone(), "nmap");
            assert_eq!(fact["service"], groma_name);
            assert_eq!(fact["version"], "1.2");
            let settled = fact.clone();
            for _ in 0..3 {
                for (report, source) in [(&groma, "groma"), (&nmap, "nmap")] {
                    fact = merge_port(Some(&fact), report.clone(), source);
                    assert_eq!(fact, settled, "{source}");
                }
            }
        }
    }

    #[test]
    fn nmap_updates_only_its_own_fields_and_drops_them_with_the_service() {
        let bare = json!({ "address": "198.51.100.7" });
        let first = json!({ "address": "198.51.100.7", "service": "redis", "product": "Redis", "version": "7.0" });
        let fact = merge_port(Some(&bare), first, "nmap");
        assert_eq!(merge_port(Some(&fact), bare.clone(), "groma"), fact);
        let upgraded = json!({ "address": "198.51.100.7", "service": "redis", "product": "Redis", "version": "7.2" });
        assert_eq!(merge_port(Some(&fact), upgraded, "nmap")["version"], "7.2");
        // Something else listens there now: nothing of the old answer stays.
        let other = json!({ "address": "198.51.100.7", "service": "ssh" });
        let replaced = merge_port(Some(&fact), other, "nmap");
        assert_eq!(replaced["service"], "ssh");
        assert!(replaced.get("version").is_none() && replaced.get("product").is_none());
        // groma seeing something else replaces the fact.
        let changed = json!({ "address": "198.51.100.7", "service": "ftp" });
        assert_eq!(merge_port(Some(&fact), changed.clone(), "groma"), changed);
        // A report that adds nothing marks nothing.
        assert_eq!(merge_port(Some(&bare), bare.clone(), "nmap"), bare);
    }

    #[test]
    fn port_facts_carry_the_service_only_when_it_is_known() {
        let address: IpAddr = "198.51.100.7".parse().unwrap();
        assert_eq!(
            port_value(address, None),
            json!({ "address": "198.51.100.7" })
        );
        let service = PortService {
            name: Some("http".into()),
            product: None,
            version: Some("1.2".into()),
            not_probed: false,
            scripts: Default::default(),
        };
        assert_eq!(
            port_value(address, Some(&service)),
            json!({ "address": "198.51.100.7", "service": "http", "version": "1.2" })
        );
        let printer = PortService {
            not_probed: true,
            scripts: Default::default(),
            ..PortService::default()
        };
        assert_eq!(
            port_value(address, Some(&printer)),
            json!({ "address": "198.51.100.7", "not_probed": true })
        );
    }

    #[test]
    fn os_guess_keys_are_safe() {
        assert_eq!(
            os_key("Linux 5.x (Ubuntu)").as_deref(),
            Some("linux-5.x--ubuntu")
        );
        assert_eq!(os_key(" -- "), None);
    }

    #[test]
    fn technologies_merge_case_insensitively() {
        let mut value = json!({
            "url": "https://a.example.com/",
            "technologies": ["Nginx", "React"],
        });
        merge_technology(&mut value, "wordpress");
        assert_eq!(
            value["technologies"],
            json!(["Nginx", "React", "wordpress"])
        );
        // Already there, differently cased: not added again, and the existing casing is kept.
        merge_technology(&mut value, "NGINX");
        assert_eq!(
            value["technologies"],
            json!(["Nginx", "React", "wordpress"])
        );
        // Fields the merge is not about are untouched.
        assert_eq!(value["url"], json!("https://a.example.com/"));
    }

    #[test]
    fn url_keys_are_short_and_stable() {
        let long = format!("https://a.example.com/{}", "x".repeat(2000));
        let key = url_digest(&long);
        assert_eq!(key.len(), URL_KEY_HEX_CHARS);
        assert_eq!(key, url_digest(&long));
        assert_ne!(key, url_digest("https://a.example.com/"));
    }
}
