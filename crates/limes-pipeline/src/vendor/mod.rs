//! Passive monitoring of vendors: third parties nobody authorised us to test. Everything that leaves this module goes
//! through [`VendorSources`], which can do three things only: ask public DNS, read Certificate Transparency and visit
//! a home page once. It is given no tool paths, no scanner, no run and no asset, and takes a [`VendorDomain`], which
//! nothing else in the pipeline accepts.

mod score;

pub use score::{SIGNALS, score};

use crate::error::PipelineError;
use crate::monitor::{CT_PROVIDER, CtResponse, CtTransport, GuardedCertSpotter, MonitorConfig};
use crate::runner::{Env, JobControl, failure_kind};
use crate::sink::BoxFuture;
use limes_checks::{AssetFacts, Fact};
use limes_core::asset::{normalise_hostname, registrable_domain};
use limes_core::shared_hosting::is_platform_domain;
use limes_db::{monitoring, vendors};
use limes_jobs::{FailureKind, Job};
use limes_net::{
    CertificateProblem, HomeVisit, NetError, RecordAnswer, RecordKind, Resolve, SystemResolver,
    visit_home_page,
};
use serde_json::{Map, Value, json};
use sqlx::PgPool;
use std::collections::BTreeSet;
use std::io;
use std::time::{SystemTime, UNIX_EPOCH};

const MAX_ISSUERS: usize = 100;
const MAX_ISSUER_CHARS: usize = 300;

/// A vendor's domain name, normalised.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VendorDomain(String);

impl VendorDomain {
    pub fn parse(raw: &str) -> Option<Self> {
        let name = normalise_hostname(raw).ok()?;
        let is_address = name.parse::<std::net::IpAddr>().is_ok();
        // A public suffix such as `co.uk`, or a hosting platform, is not one vendor's: excluding it would take
        // everybody's names under it out of scans.
        let is_one_owner = registrable_domain(&name).is_some() && !is_platform_domain(&name);
        (name.contains('.') && !is_address && is_one_owner).then_some(Self(name))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Everything a vendor check may do to the outside world.
pub trait VendorSources: Send + Sync {
    fn records<'a>(
        &'a self,
        name: &'a str,
        kind: RecordKind,
    ) -> BoxFuture<'a, io::Result<RecordAnswer>>;

    /// One page of the Certificate Transparency feed; `url` is built here from a constant host.
    fn certificates<'a>(&'a self, url: &'a str) -> BoxFuture<'a, Result<CtResponse, NetError>>;

    fn home_page<'a>(
        &'a self,
        host: &'a VendorDomain,
    ) -> BoxFuture<'a, Result<HomeVisit, NetError>>;
}

pub struct SystemVendorSources {
    api_key: Option<String>,
}

impl VendorSources for SystemVendorSources {
    fn records<'a>(
        &'a self,
        name: &'a str,
        kind: RecordKind,
    ) -> BoxFuture<'a, io::Result<RecordAnswer>> {
        Box::pin(SystemResolver.records(name, kind))
    }

    fn certificates<'a>(&'a self, url: &'a str) -> BoxFuture<'a, Result<CtResponse, NetError>> {
        GuardedCertSpotter.get(url, self.api_key.as_deref())
    }

    fn home_page<'a>(
        &'a self,
        host: &'a VendorDomain,
    ) -> BoxFuture<'a, Result<HomeVisit, NetError>> {
        Box::pin(visit_home_page(host.as_str()))
    }
}

/// What one look at a domain read. A signal that could not be read is absent from `signals`, never a pass.
#[derive(Debug, Default)]
struct Reading {
    signals: Vec<&'static str>,
    facts: Vec<Fact>,
    /// The comparable value of a signal, for change detection and the page.
    values: Map<String, Value>,
    /// Certificate problems: `(definition id, signal)`.
    certificate_problem: Option<&'static str>,
}

impl Reading {
    fn read(&mut self, signal: &'static str, value: Value) {
        self.signals.push(signal);
        self.values.insert(signal.to_owned(), value);
    }
}

/// The record with the given prefix, `Some(None)` when the zone has none and `None` when it could not be asked.
async fn txt_record(
    sources: &dyn VendorSources,
    name: &str,
    prefix: &str,
) -> Option<Option<String>> {
    match sources.records(name, RecordKind::Txt).await.ok()? {
        RecordAnswer::Records(records) => Some(
            records
                .into_iter()
                .find(|record| record.trim().to_ascii_lowercase().starts_with(prefix)),
        ),
        RecordAnswer::NoData | RecordAnswer::NxDomain => Some(None),
    }
}

async fn name_list(
    sources: &dyn VendorSources,
    name: &str,
    kind: RecordKind,
) -> Option<Vec<String>> {
    match sources.records(name, kind).await.ok()? {
        RecordAnswer::Records(records) => Some(records),
        RecordAnswer::NoData | RecordAnswer::NxDomain => Some(Vec::new()),
    }
}

async fn read_dns(sources: &dyn VendorSources, domain: &VendorDomain, reading: &mut Reading) {
    let name = domain.as_str();
    let mut email = Map::new();
    if let Some(spf) = txt_record(sources, name, "v=spf1").await {
        email.insert("spf".into(), json!(spf));
        reading.read("spf", json!(spf));
    }
    if let Some(dmarc) = txt_record(sources, &format!("_dmarc.{name}"), "v=dmarc1").await {
        // A deeper name may inherit its organisation's record, which is not looked up here.
        if dmarc.is_some() || name.split('.').count() == 2 {
            email.insert("dmarc".into(), json!(dmarc));
            reading.read("dmarc", json!(dmarc));
        }
    }
    if let Some(mx) = name_list(sources, name, RecordKind::Mx).await {
        reading.read("mx", json!(mx));
    }
    if let Some(ns) = name_list(sources, name, RecordKind::Ns).await {
        reading.read("ns", json!(ns));
    }
    let mut zone = Map::new();
    for (signal, field, kind) in [
        ("caa", "caa", RecordKind::Caa),
        ("dnssec", "ds", RecordKind::Ds),
    ] {
        if let Some(found) = name_list(sources, name, kind).await {
            zone.insert(field.into(), json!(!found.is_empty()));
            reading.read(signal, json!(!found.is_empty()));
        }
    }
    reading
        .facts
        .push(Fact::new("dns", "email", Value::Object(email)));
    reading
        .facts
        .push(Fact::new("dns", "zone", Value::Object(zone)));
}

/// The home page, following at most one redirect and only to the same site's `/` (apex to `www` and back).
async fn read_home_page(sources: &dyn VendorSources, domain: &VendorDomain, reading: &mut Reading) {
    let mut host = domain.clone();
    let mut visit = sources.home_page(&host).await;
    if let Ok(HomeVisit::Answered {
        status, headers, ..
    }) = &visit
        && (300..400).contains(status)
        && let Some(next) = same_site_redirect(domain, &host, headers)
    {
        host = next;
        visit = sources.home_page(&host).await;
    }
    match visit {
        Ok(HomeVisit::BadCertificate(problem)) => {
            let id = match problem {
                CertificateProblem::Expired => "tls.expired_cert",
                CertificateProblem::NameMismatch => "tls.hostname_mismatch",
                CertificateProblem::Untrusted => "tls.self_signed_cert",
            };
            reading.certificate_problem = Some(id);
            reading.read("tls", json!({ "host": host.as_str(), "problem": id }));
        }
        Ok(HomeVisit::Answered {
            tls_version,
            certificate,
            status,
            headers,
        }) => {
            reading.facts.push(Fact::new(
                "tls",
                "443",
                json!({
                    "issuer_cn": certificate.issuer_cn, "subject_cn": certificate.subject_cn,
                    "not_after": certificate.not_after, "sans": certificate.sans,
                    "protocol": tls_version, "self_signed": false,
                }),
            ));
            reading.read(
                "tls",
                json!({
                    "host": host.as_str(), "version": tls_version, "issuer": certificate.issuer_cn,
                    "expires": certificate.not_after,
                }),
            );
            // A redirect or a refusal (a WAF, an error page) does not show how the site's page is served.
            if (200..300).contains(&status) {
                let headers: Map<String, Value> = headers
                    .into_iter()
                    .filter(|(name, _)| name != "set-cookie")
                    .map(|(name, value)| (name, Value::String(value)))
                    .collect();
                reading.facts.push(Fact::new(
                    "http",
                    "https:443",
                    json!({ "status": status, "headers": headers }),
                ));
                reading.read("headers", json!({ "status": status }));
            }
        }
        Err(error) => tracing::debug!(%error, "a vendor home page was not read"),
    }
}

/// `www.` added to or taken off the listed domain, when the answer redirects exactly to that site's `/` over https.
fn same_site_redirect(
    domain: &VendorDomain,
    current: &VendorDomain,
    headers: &[(String, String)],
) -> Option<VendorDomain> {
    let location = &headers.iter().find(|(name, _)| name == "location")?.1;
    let other = location.strip_prefix("https://")?.strip_suffix('/')?;
    let other = other.to_ascii_lowercase();
    let apex = domain
        .as_str()
        .strip_prefix("www.")
        .unwrap_or(domain.as_str());
    let is_same_site = other == apex || other.strip_prefix("www.") == Some(apex);
    (is_same_site && other != current.as_str())
        .then(|| VendorDomain::parse(&other))
        .flatten()
}

/// Reads one page of certificates for the domain itself, within the request budget shared with the monitoring of
/// owned roots. `None` when nothing was read. Holds no database lock while waiting for the feed.
async fn fetch_certificates(
    pool: &PgPool,
    sources: &dyn VendorSources,
    requests_per_hour: i32,
    domain: &VendorDomain,
    after: Option<u64>,
) -> Result<Option<Vec<Value>>, PipelineError> {
    if !monitoring::claim_request(pool, CT_PROVIDER, requests_per_hour).await? {
        return Ok(None);
    }
    let mut url = format!(
        "https://api.certspotter.com/v1/issuances?domain={}&expand=issuer",
        domain.as_str()
    );
    if let Some(after) = after {
        url.push_str(&format!("&after={after}"));
    }
    let response = match sources.certificates(&url).await {
        Ok(response) if response.status == 200 => response,
        Ok(response) => {
            monitoring::record_feed_failure(
                pool,
                CT_PROVIDER,
                &format!("http {}", response.status),
                response.retry_after_seconds,
            )
            .await?;
            return Ok(None);
        }
        Err(_) => {
            monitoring::record_feed_failure(pool, CT_PROVIDER, "transport error", None).await?;
            return Ok(None);
        }
    };
    let Ok(issuances) = serde_json::from_slice::<Vec<Value>>(&response.body) else {
        return Ok(None);
    };
    monitoring::record_feed_success(pool, CT_PROVIDER).await?;
    Ok(Some(issuances))
}

/// Adds the issuers of a page to the set kept for the domain; returns those that are news.
fn merge_certificates(
    state: &mut Map<String, Value>,
    issuances: &[Value],
    reading: &mut Reading,
) -> Vec<String> {
    let mut issuers: BTreeSet<String> = state
        .get("ct_issuers")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .map(str::to_owned)
        .collect();
    // Only once the whole backlog has been read is an unknown issuer news.
    let was_caught_up = state.get("ct_caught_up").and_then(Value::as_bool) == Some(true);
    let mut new_issuers = Vec::new();
    let mut after = state.get("ct_after").and_then(Value::as_u64);
    for issuance in issuances {
        if let Some(id) = issuance
            .get("id")
            .and_then(Value::as_str)
            .and_then(|id| id.parse().ok())
        {
            after = after.max(Some(id));
        }
        let Some(name) = issuance.pointer("/issuer/name").and_then(Value::as_str) else {
            continue;
        };
        let name: String = name
            .chars()
            .filter(|character| !character.is_control())
            .take(MAX_ISSUER_CHARS)
            .collect();
        if issuers.len() < MAX_ISSUERS && issuers.insert(name.clone()) && was_caught_up {
            new_issuers.push(name);
        }
    }
    state.insert("ct_after".into(), json!(after));
    state.insert(
        "ct_caught_up".into(),
        json!(was_caught_up || issuances.is_empty()),
    );
    state.insert("ct_issuers".into(), json!(issuers));
    reading.read("ct", json!({ "issuers": issuers }));
    new_issuers
}

/// The findings of a reading, from the same checks that judge owned assets.
fn findings(domain: &VendorDomain, reading: &Reading, now_unix: i64) -> Vec<Value> {
    let facts = AssetFacts {
        hostname: domain.as_str().to_owned(),
        facts: reading.facts.clone(),
        now_unix,
    };
    let mut found: Vec<(&str, limes_core::finding::Severity, Value)> =
        limes_checks::evaluate(&facts)
            .into_iter()
            // A visit that was answered says nothing about services that were not asked.
            .filter(|finding| score::signal_of(finding.definition_id).is_some())
            .map(|finding| (finding.definition_id, finding.severity, finding.evidence))
            .collect();
    if let Some(definition) = reading
        .certificate_problem
        .and_then(limes_checks::definition)
    {
        found.push((definition.id, definition.default_severity, json!({})));
    }
    found
        .into_iter()
        .filter_map(|(id, severity, evidence)| {
            let definition = limes_checks::definition(id)?;
            Some(json!({
                "id": id,
                "title": definition.title,
                "severity": severity as i16,
                "evidence": evidence,
            }))
        })
        .collect()
}

struct Change {
    severity: i16,
    text: String,
}

/// Compares what was read now with what was last read of the same signals, and moves `state` on. A signal read for
/// the first time is a baseline; one that was not read keeps its old value.
fn changes_since(
    state: &mut Map<String, Value>,
    reading: &Reading,
    found: &[Value],
) -> Vec<Change> {
    let mut changes = Vec::new();
    for signal in &reading.signals {
        let now: Vec<&Value> = found
            .iter()
            .filter(|finding| finding["id"].as_str().and_then(score::signal_of) == Some(*signal))
            .collect();
        let value = reading.values.get(*signal).cloned().unwrap_or(Value::Null);
        let new_entry = json!({ "value": value, "findings": now });
        if let Some(before) = state.get(*signal) {
            let had = |list: &[&Value], id: &Value| list.iter().any(|finding| &finding["id"] == id);
            let old: Vec<&Value> = before["findings"]
                .as_array()
                .into_iter()
                .flatten()
                .collect();
            for finding in now.iter().filter(|finding| !had(&old, &finding["id"])) {
                changes.push(Change {
                    severity: finding["severity"]
                        .as_i64()
                        .and_then(|severity| i16::try_from(severity).ok())
                        .unwrap_or(0),
                    text: format!("new: {}", finding["title"].as_str().unwrap_or_default()),
                });
            }
            for finding in old.iter().filter(|finding| !had(&now, &finding["id"])) {
                changes.push(Change {
                    severity: 0,
                    text: format!(
                        "resolved: {}",
                        finding["title"].as_str().unwrap_or_default()
                    ),
                });
            }
            let old_value = &before["value"];
            let differs = match *signal {
                "mx" | "ns" => *old_value != value,
                "tls" => ["issuer", "version"].iter().any(|field| {
                    !old_value[*field].is_null()
                        && !value[*field].is_null()
                        && old_value[*field] != value[*field]
                }),
                _ => false,
            };
            if differs {
                changes.push(Change {
                    severity: 1,
                    text: match *signal {
                        "mx" => "mail servers (MX) changed".to_owned(),
                        "ns" => "name servers (NS) changed".to_owned(),
                        _ => "certificate issuer or TLS version changed".to_owned(),
                    },
                });
            }
        }
        state.insert((*signal).to_owned(), new_entry);
    }
    changes
}

/// Looks at every domain of one vendor that is due, and stores the result and what changed. Does nothing when the
/// project's vendor checks are off or the vendor is gone. Returns how many domains were looked at.
pub async fn check_vendor(
    pool: &PgPool,
    sources: &dyn VendorSources,
    ct_requests_per_hour: i32,
    project_id: i64,
    vendor_id: i64,
    control: &JobControl,
) -> Result<usize, PipelineError> {
    if !vendors::checks_enabled(pool, project_id).await? {
        return Ok(0);
    }
    let Some(vendor) = vendors::find(pool, project_id, vendor_id).await? else {
        return Ok(0);
    };
    let now_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| i64::try_from(elapsed.as_secs()).unwrap_or(0));
    let mut looked_at = 0;
    for name in vendors::domains(pool, project_id, vendor_id).await? {
        if control.lease_was_lost() {
            break;
        }
        if control.token.is_cancelled() {
            vendors::retry_tomorrow(pool, project_id, vendor_id, &name).await?;
            continue;
        }
        let Some(domain) = VendorDomain::parse(&name) else {
            continue;
        };
        if !vendors::claim_visit(pool, domain.as_str()).await? {
            vendors::retry_tomorrow(pool, project_id, vendor_id, &name).await?;
            continue;
        }
        let mut reading = Reading::default();
        read_dns(sources, &domain, &mut reading).await;
        read_home_page(sources, &domain, &mut reading).await;
        let after = vendors::read_state(pool, project_id, vendor_id, &name)
            .await?
            .and_then(|state| state.get("ct_after").and_then(Value::as_u64));
        let issuances =
            fetch_certificates(pool, sources, ct_requests_per_hour, &domain, after).await?;
        if control.lease_was_lost() {
            break;
        }
        let mut transaction = pool.begin().await?;
        let Some(state) =
            vendors::lock_state(&mut transaction, project_id, vendor_id, &name).await?
        else {
            continue;
        };
        let mut state = state.as_object().cloned().unwrap_or_default();
        let new_issuers = issuances.map_or_else(Vec::new, |issuances| {
            merge_certificates(&mut state, &issuances, &mut reading)
        });
        let found = findings(&domain, &reading, now_unix);
        let mut changes = changes_since(&mut state, &reading, &found);
        changes.extend(new_issuers.into_iter().map(|issuer| Change {
            severity: 1,
            text: format!("certificate from a new issuer: {issuer}"),
        }));
        let signals: Vec<String> = reading.signals.iter().map(|s| (*s).to_owned()).collect();
        let check = vendors::NewCheck {
            domain: &name,
            score: score(&reading.signals, &found),
            signals_read: &signals,
            observation: &Value::Object(reading.values),
            findings: &Value::Array(found),
            state: &Value::Object(state),
        };
        vendors::record_check(&mut transaction, project_id, vendor_id, &check).await?;
        for change in changes {
            let title = format!("Vendor {} ({name}): {}", vendor.name, change.text);
            vendors::record_change(
                &mut transaction,
                project_id,
                vendor_id,
                &name,
                change.severity,
                &title,
            )
            .await?;
        }
        transaction.commit().await?;
        looked_at += 1;
    }
    Ok(looked_at)
}

pub(crate) async fn run_vendor_job<R>(env: &Env<R>, job: &Job, control: &JobControl)
where
    R: Resolve + Send + Sync + 'static,
{
    let result = dispatch(&env.pool, &env.config.monitor, job, control).await;
    if control.lease_was_lost() {
        return;
    }
    let ended = match result {
        Ok(()) => limes_jobs::complete(&env.pool, job.id, &env.worker_name).await,
        Err(error) => {
            tracing::warn!(job_id = job.id, %error, "a vendor check failed");
            let kind = match error {
                PipelineError::InvalidPayload => FailureKind::Permanent,
                ref other => failure_kind(other),
            };
            limes_jobs::fail(
                &env.pool,
                job.id,
                &env.worker_name,
                &error.to_string(),
                kind,
            )
            .await
        }
    };
    if let Err(error) = ended {
        tracing::error!(job_id = job.id, %error, "could not record the end of a vendor check");
    }
}

async fn dispatch(
    pool: &PgPool,
    config: &MonitorConfig,
    job: &Job,
    control: &JobControl,
) -> Result<(), PipelineError> {
    let vendor_id = job.payload["vendor_id"]
        .as_i64()
        .ok_or(PipelineError::InvalidPayload)?;
    let sources = SystemVendorSources {
        api_key: crate::monitor::ct::read_api_key(config.certspotter_key_file.as_deref())?,
    };
    check_vendor(
        pool,
        &sources,
        config.certspotter_requests_per_hour,
        job.project_id,
        vendor_id,
        control,
    )
    .await?;
    Ok(())
}
