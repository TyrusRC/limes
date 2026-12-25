//! The finding sink that stores scanner findings through `limes_db::findings` and recomputes scores when a run ends.

use std::collections::{BTreeSet, HashMap};
use std::net::IpAddr;

use limes_core::finding::{self, Category, Confidence, CoverageStatus, Severity, Source};
use limes_db::DbError;
use limes_db::findings::{
    self, FindingChange, NewDefinition, Observation as FindingObservation, RecordedFinding,
};
use limes_db::gated;
use limes_db::remediation_rules;
use limes_scanners::{EngineIdentity, NetworkDetail, Observation, Severity as ScannerSeverity};
use serde_json::{Map, Value, json};
use sqlx::{PgConnection, PgPool};

use crate::sink::{BoxFuture, FindingBatch, FindingSink, SinkError};
use crate::vigil_findings;

/// What a successful vigil stage establishes for an asset: it looked for these categories.
const VIGIL_COVERED_CATEGORIES: [Category; 2] = [Category::Vulnerabilities, Category::Leakage];
/// Class names that mean "something that should not be public" rather than an exploitable flaw (plan section 4.7).
const EXPOSURE_CLASS_MARKERS: [&str; 6] = [
    "exposure",
    "exposed",
    "secret",
    "source-map",
    "sourcemap",
    "git",
];
const MAX_CLASS_CHARS: usize = 120;
const UNKNOWN_CLASS: &str = "unknown";
const DEFINITION_VERSION: i32 = 1;
const VIGIL: &str = "vigil";
const GROMA: &str = "groma";
const NUCLEI: &str = "nuclei";
const HTTPS_PORT: u16 = 443;
const HTTP_PORT: u16 = 80;
const DNS_PORT: u16 = 53;

/// Stores findings in the database and recomputes asset and project scores after a run.
pub struct DatabaseFindingSink {
    pool: PgPool,
}

impl DatabaseFindingSink {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

impl FindingSink for DatabaseFindingSink {
    fn submit<'a>(&'a self, batch: FindingBatch) -> BoxFuture<'a, Result<(), SinkError>> {
        Box::pin(async move {
            store_batch(&self.pool, &batch).await.map_err(|error| {
                tracing::error!(%error, run_id = batch.run_id, "storing findings failed");
                SinkError
            })
        })
    }

    fn run_finished<'a>(
        &'a self,
        project_id: i64,
        _run_id: i64,
    ) -> BoxFuture<'a, Result<(), SinkError>> {
        Box::pin(async move {
            findings::recompute_project_scores(&self.pool, project_id)
                .await
                .map_err(|error| {
                    tracing::error!(%error, project_id, "recomputing scores failed");
                    SinkError
                })
        })
    }
}

/// Lower-cases a vigil class and keeps `[a-z0-9._-]`, so it is safe inside a definition id.
pub(crate) fn class_slug(class: &str) -> String {
    let slug: String = class
        .trim()
        .chars()
        .take(MAX_CLASS_CHARS)
        .map(|character| {
            let lower = character.to_ascii_lowercase();
            if lower.is_ascii_alphanumeric() || matches!(lower, '.' | '_' | '-') {
                lower
            } else {
                '_'
            }
        })
        .collect();
    if slug.is_empty() {
        UNKNOWN_CLASS.to_owned()
    } else {
        slug
    }
}

pub(crate) fn category_of(slug: &str) -> Category {
    if EXPOSURE_CLASS_MARKERS
        .iter()
        .any(|marker| slug.contains(marker))
    {
        Category::Leakage
    } else {
        Category::Vulnerabilities
    }
}

pub(crate) fn title_of(slug: &str) -> String {
    let mut title = slug.replace(['-', '_', '.'], " ");
    if let Some(first) = title.get_mut(0..1) {
        first.make_ascii_uppercase();
    }
    title
}

pub(crate) fn severity_of(severity: ScannerSeverity) -> Severity {
    match severity {
        ScannerSeverity::Unknown | ScannerSeverity::Info => Severity::Info,
        ScannerSeverity::Low => Severity::Low,
        ScannerSeverity::Medium => Severity::Medium,
        ScannerSeverity::High => Severity::High,
        ScannerSeverity::Critical => Severity::Critical,
    }
}

async fn assets_by_value(
    connection: &mut PgConnection,
    project_id: i64,
    asset_ids: &[i64],
) -> Result<HashMap<String, i64>, DbError> {
    let rows: Vec<(String, i64)> = sqlx::query_as(
        "SELECT value, id FROM assets WHERE project_id = $1 AND id = ANY($2) AND kind IN ('root_domain', 'hostname', 'ip')",
    )
    .bind(project_id)
    .bind(asset_ids)
    .fetch_all(connection)
    .await?;
    Ok(rows.into_iter().collect())
}

/// A finding that arrived in a batch, reduced to what storing needs.
struct Incoming<'a> {
    id: &'a str,
    class: &'a str,
    severity: Severity,
    title: &'a str,
    url: &'a str,
    evidence: &'a str,
    references: &'a [String],
    cves: &'a [String],
    network: Option<&'a NetworkDetail>,
    engine: Option<&'a EngineIdentity>,
}

/// What a batch has recorded so far.
#[derive(Default)]
struct Written {
    /// Fingerprints of the findings this batch saw: they are not closed.
    seen: Vec<[u8; 32]>,
    /// Findings that opened or reopened, for the remediation rules.
    opened: Vec<i64>,
}

impl Written {
    fn add(&mut self, recorded: RecordedFinding) {
        self.seen.push(recorded.fingerprint);
        if recorded.change != FindingChange::Seen {
            self.opened.push(recorded.id);
        }
    }
}

/// One transaction: definitions, findings and sightings, then closure and coverage of the covered assets. The tool
/// that ran (`batch.tool`) decides which findings it may close.
async fn store_batch(pool: &PgPool, batch: &FindingBatch) -> Result<(), DbError> {
    let mut transaction = pool.begin().await?;
    let assets =
        assets_by_value(&mut transaction, batch.project_id, &batch.tested_asset_ids).await?;
    let mut written = Written::default();
    if batch.tool == VIGIL {
        vigil_findings::adopt_stored(&mut transaction, batch, &assets).await?;
    }
    for observation in &batch.observations {
        let Observation::Finding {
            tool,
            id,
            class,
            severity,
            title,
            url,
            evidence,
            references,
            cves,
            network,
            engine,
        } = observation
        else {
            continue;
        };
        let incoming = Incoming {
            id,
            class,
            severity: severity_of(*severity),
            title,
            url,
            evidence,
            references,
            cves,
            network: network.as_deref(),
            engine: engine.as_deref(),
        };
        match *tool {
            VIGIL | NUCLEI => {
                let source = if *tool == NUCLEI {
                    Source::Nuclei
                } else {
                    Source::Vigil
                };
                store_web(
                    &mut transaction,
                    batch,
                    &assets,
                    &incoming,
                    source,
                    &mut written,
                )
                .await?;
            }
            GROMA => store_groma(&mut transaction, batch, &assets, &incoming, &mut written).await?,
            _ => tracing::warn!("dropping a finding from an unknown tool"),
        }
    }
    let covered_sources: &[Source] = match batch.tool {
        VIGIL => &[Source::Vigil],
        GROMA => &[Source::Groma],
        NUCLEI => &[Source::Nuclei],
        _ => &[],
    };
    for asset_id in &batch.covered_asset_ids {
        let mut kept = written.seen.clone();
        if batch.tool == NUCLEI {
            kept.extend(untested_nuclei_findings(&mut transaction, batch, *asset_id).await?);
        }
        if batch.tool == VIGIL {
            kept.extend(vigil_findings::unproven(&mut transaction, batch, *asset_id).await?);
        }
        if batch.tool == GROMA {
            kept.extend(unchecked_groma_findings(&mut transaction, batch, *asset_id).await?);
        }
        findings::mark_fixed_if_covered(
            &mut transaction,
            batch.project_id,
            *asset_id,
            covered_sources,
            batch.run_id,
            &kept,
        )
        .await?;
        findings::withdraw_attestations(
            &mut transaction,
            batch.project_id,
            *asset_id,
            batch.tool,
            &kept,
        )
        .await?;
        // The network category is assessed by the port stage itself; groma and nuclei look for known CVEs only and
        // claim no vulnerability coverage.
        if batch.tool == VIGIL && vigil_findings::is_fully_tested(batch, &assets, *asset_id) {
            for category in VIGIL_COVERED_CATEGORIES {
                findings::upsert_coverage(
                    &mut transaction,
                    batch.project_id,
                    *asset_id,
                    category,
                    CoverageStatus::Assessed,
                    Some(batch.scan_job_id),
                )
                .await?;
            }
        }
    }
    // Last, so that the grouping lock is not held while finding rows are still being locked.
    remediation_rules::apply_rules(&mut transaction, batch.project_id, &written.opened).await?;
    transaction.commit().await?;
    Ok(())
}

/// Open findings of an asset that nuclei reported and this stage did not look for again: another service, a template
/// that left the bundle or no longer runs, or a request that failed. They stay as they are.
async fn untested_nuclei_findings(
    transaction: &mut PgConnection,
    batch: &FindingBatch,
    asset_id: i64,
) -> Result<Vec<[u8; 32]>, DbError> {
    let open =
        findings::open_tool_findings(transaction, batch.project_id, asset_id, NUCLEI).await?;
    Ok(open
        .into_iter()
        .filter(|found| {
            let (host, port) = target_of_location(&found.location);
            let was_tested = found.report_id.as_deref().is_some_and(|template| {
                batch
                    .nuclei
                    .as_ref()
                    .is_some_and(|coverage| coverage.tested(host, port, template))
            });
            !was_tested
        })
        .map(|found| found.fingerprint)
        .collect())
}

/// The host and port of a nuclei finding's location: a URL, or the `host:port` or bare host of a CVE.
fn target_of_location(location: &str) -> (&str, Option<u16>) {
    if let Some((host, port)) = host_and_port_of_location(location) {
        return (host, (!location.starts_with("dns://")).then_some(port));
    }
    location
        .rsplit_once(':')
        .and_then(|(host, port)| Some((host, Some(port.parse().ok()?))))
        .unwrap_or((location, None))
}

/// Open findings of an asset that this groma run proves nothing about, so they stay as they are: a port that is still
/// open but whose service it did not identify or probe, a port it did not scan (UDP included), and, unless every port
/// was scanned, a finding that names no port.
async fn unchecked_groma_findings(
    transaction: &mut PgConnection,
    batch: &FindingBatch,
    asset_id: i64,
) -> Result<Vec<[u8; 32]>, DbError> {
    let open = findings::open_tool_findings(transaction, batch.project_id, asset_id, GROMA).await?;
    Ok(open
        .into_iter()
        .filter(|found| {
            let Some(scanned) = &batch.scanned_ports else {
                return true;
            };
            // `<host>:<port>` for a CVE, `<protocol>:<port>` for the rest.
            let port = found
                .location
                .rsplit_once(':')
                .and_then(|(before, port)| Some((before, port.parse().ok()?)));
            match port {
                Some((before, port)) => {
                    before == "udp"
                        || !scanned.contains(port)
                        || batch.unchecked_ports.contains(&(asset_id, port))
                }
                None => !scanned.covers_all(),
            }
        })
        .map(|found| found.fingerprint)
        .collect())
}

/// Stores a finding whose location is a URL: vigil's, or one of a nuclei template.
async fn store_web(
    transaction: &mut PgConnection,
    batch: &FindingBatch,
    assets: &HashMap<String, i64>,
    incoming: &Incoming<'_>,
    source: Source,
    written: &mut Written,
) -> Result<(), DbError> {
    let tool = if source == Source::Nuclei {
        NUCLEI
    } else {
        VIGIL
    };
    let parameter = incoming
        .engine
        .and_then(|engine| engine.parameter.as_deref());
    let Some(location) = located(source, incoming.url, parameter) else {
        tracing::warn!("dropping a web finding with an unusable URL");
        return Ok(());
    };
    let Some((host, port)) = host_and_port_of_location(&location) else {
        tracing::warn!("dropping a web finding with an unusable URL");
        return Ok(());
    };
    let Some(asset_id) = assets.get(host) else {
        tracing::warn!("dropping a web finding for a host that was not tested");
        return Ok(());
    };
    // A nuclei template for a CVE is the same finding as groma's version match of that CVE on the same port.
    if let Some(cve) = web_cve(source, incoming.id, incoming.class, incoming.cves) {
        let evidence = json!({
            "id": incoming.id,
            "title": incoming.title,
            "url": incoming.url,
            "evidence": incoming.evidence,
            "references": incoming.references,
        });
        let recorded = record_cve_finding(
            transaction,
            batch,
            CveSighting {
                asset_id: *asset_id,
                host,
                // A record of a name has no port.
                port: (!location.starts_with("dns://")).then_some(port),
                cve: &cve,
                tool,
                severity: incoming.severity,
                confidence: Confidence::Likely,
                title: incoming.title,
                evidence,
                detail: None,
            },
        )
        .await?;
        gated::link_finding(
            transaction,
            batch.project_id,
            &format!("{host}:{port}"),
            incoming.id,
            recorded.id,
        )
        .await?;
        written.add(recorded);
        return Ok(());
    }
    let slug = class_slug(incoming.class);
    let definition_id = format!("{tool}:{slug}");
    let definition_title = if source == Source::Nuclei {
        incoming.title.to_owned()
    } else {
        title_of(&slug)
    };
    upsert_web_definition(
        transaction,
        &definition_id,
        source,
        category_of(&slug),
        &definition_title,
        incoming.severity,
    )
    .await?;
    let mut evidence = json!({
        "tool": tool,
        "id": incoming.id,
        "title": incoming.title,
        "url": incoming.url,
        "evidence": incoming.evidence,
        "references": incoming.references,
    });
    let mut key = location.clone();
    if let Some(engine) = incoming.engine {
        evidence["fingerprint"] = json!(engine.fingerprint);
        key = vigil_findings::key_of(engine);
    }
    let recorded = findings::record_keyed_finding(
        transaction,
        batch.project_id,
        &FindingObservation {
            asset_id: *asset_id,
            definition_id: &definition_id,
            location: &location,
            severity: incoming.severity,
            confidence: Confidence::Likely,
            evidence: &evidence,
            run_id: Some(batch.run_id),
        },
        &key,
    )
    .await?;
    findings::record_sighting(transaction, batch.project_id, recorded.id, batch.run_id).await?;
    if source == Source::Nuclei {
        gated::link_finding(
            transaction,
            batch.project_id,
            &format!("{host}:{port}"),
            incoming.id,
            recorded.id,
        )
        .await?;
    }
    written.add(recorded);
    Ok(())
}

/// The normalised location of a web finding. A parameter name the location cannot hold is left out.
pub(crate) fn located(source: Source, url: &str, parameter: Option<&str>) -> Option<String> {
    finding::normalise_location(source, url, parameter)
        .or_else(|_| finding::normalise_location(source, url, None))
        .ok()
}

/// The CVE a web finding is about, if any.
pub(crate) fn web_cve(source: Source, id: &str, class: &str, cves: &[String]) -> Option<String> {
    let classified = || cves.iter().find_map(|text| cve_identifier(text));
    let named = || cve_identifier(id).or_else(|| cve_identifier(class));
    if source == Source::Nuclei {
        // The template's classification is what its author states; the id is only a name.
        classified().or_else(named)
    } else {
        named().or_else(classified)
    }
}

pub(crate) async fn upsert_web_definition(
    transaction: &mut PgConnection,
    id: &str,
    source: Source,
    category: Category,
    title: &str,
    severity: Severity,
) -> Result<(), DbError> {
    findings::upsert_definition(
        transaction,
        &NewDefinition {
            id,
            source,
            category,
            labels: &[],
            title,
            description: "",
            why_it_matters: "",
            remediation: "",
            default_severity: severity,
            scored: true,
            provisional: false,
            informational: false,
            cwe: &[],
            cve: &[],
            version: DEFINITION_VERSION,
        },
    )
    .await
}

async fn store_groma(
    transaction: &mut PgConnection,
    batch: &FindingBatch,
    assets: &HashMap<String, i64>,
    incoming: &Incoming<'_>,
    written: &mut Written,
) -> Result<(), DbError> {
    let Some(detail) = incoming.network else {
        tracing::warn!("dropping a groma finding without a location");
        return Ok(());
    };
    // groma scans addresses: the finding belongs to every covered hostname that resolved to the address.
    let names = detail
        .host
        .parse::<IpAddr>()
        .ok()
        .and_then(|address| batch.address_hosts.get(&address))
        .into_iter()
        .flatten();
    let mut stored = false;
    for name in names {
        let Some(asset_id) = assets.get(name) else {
            continue;
        };
        stored = true;
        let evidence = json!({
            "id": incoming.id,
            "title": incoming.title,
            "address": detail.host,
            "port": detail.port,
            "protocol": protocol_label(detail),
            "service": detail.service,
            "product": detail.product,
            "version": detail.version,
            "cvss": detail.cvss,
            "cvss_vector": detail.cvss_vector,
            "kev": detail.kev,
            "kev_due_date": detail.kev_due_date,
            "epss": detail.epss,
            "evidence": incoming.evidence,
            "references": incoming.references,
        });
        let recorded = match &detail.cve {
            Some(cve) => {
                let confidence = if detail.version_unconfirmed {
                    Confidence::Unverified
                } else {
                    Confidence::Likely
                };
                record_cve_finding(
                    transaction,
                    batch,
                    CveSighting {
                        asset_id: *asset_id,
                        host: name,
                        port: detail.port,
                        cve,
                        tool: GROMA,
                        severity: incoming.severity,
                        confidence,
                        title: incoming.title,
                        evidence,
                        detail: Some(detail),
                    },
                )
                .await?
            }
            None => {
                store_groma_weakness(transaction, batch, *asset_id, incoming, detail, evidence)
                    .await?
            }
        };
        written.add(recorded);
    }
    if !stored {
        tracing::warn!("dropping a groma finding for an address that was not tested");
    }
    Ok(())
}

fn protocol_label(detail: &NetworkDetail) -> &'static str {
    match detail.protocol {
        limes_scanners::Protocol::Tcp => "tcp",
        limes_scanners::Protocol::Udp => "udp",
    }
}

/// A groma finding that is not a CVE (an exposed service, a weak configuration): `groma:<type>` at `<proto>:<port>`.
async fn store_groma_weakness(
    transaction: &mut PgConnection,
    batch: &FindingBatch,
    asset_id: i64,
    incoming: &Incoming<'_>,
    detail: &NetworkDetail,
    evidence: Value,
) -> Result<RecordedFinding, DbError> {
    let slug = class_slug(incoming.class);
    let definition_id = format!("{GROMA}:{slug}");
    let location = match detail.port {
        Some(port) => format!("{}:{port}", protocol_label(detail)),
        None => "host".to_owned(),
    };
    let location = finding::normalise_location(Source::Groma, &location, None)
        .map_err(|_| DbError::Invalid)?;
    findings::upsert_definition(
        transaction,
        &NewDefinition {
            id: &definition_id,
            source: Source::Groma,
            category: Category::Network,
            labels: &[],
            title: &title_of(&slug),
            description: "",
            why_it_matters: "",
            remediation: "",
            default_severity: incoming.severity,
            scored: true,
            provisional: false,
            informational: incoming.severity == Severity::Info,
            cwe: &[],
            cve: &[],
            version: DEFINITION_VERSION,
        },
    )
    .await?;
    let recorded = findings::record_finding(
        transaction,
        batch.project_id,
        &FindingObservation {
            asset_id,
            definition_id: &definition_id,
            location: &location,
            severity: incoming.severity,
            confidence: Confidence::Likely,
            evidence: &evidence,
            run_id: Some(batch.run_id),
        },
    )
    .await?;
    findings::record_sighting(transaction, batch.project_id, recorded.id, batch.run_id).await?;
    Ok(recorded)
}

/// One tool's report of one CVE on one asset.
struct CveSighting<'a> {
    asset_id: i64,
    /// The asset's own name: the location is `<name>:<port>`, whichever tool reported it.
    host: &'a str,
    port: Option<u16>,
    cve: &'a str,
    tool: &'static str,
    severity: Severity,
    confidence: Confidence,
    title: &'a str,
    evidence: Value,
    detail: Option<&'a NetworkDetail>,
}

/// A match on a version number alone, on a package a distribution may have patched without changing that number, is
/// shown as low, or medium when the CVE is known to be exploited. A tool that confirms it raises it again.
fn observed_severity(sighting: &CveSighting<'_>) -> Severity {
    if sighting.confidence != Confidence::Unverified {
        return sighting.severity;
    }
    let cap = if sighting.detail.is_some_and(|detail| detail.kev) {
        Severity::Medium
    } else {
        Severity::Low
    };
    sighting.severity.min(cap)
}

/// Records a CVE finding so that every tool that reports the same CVE on the same asset and port lands on ONE
/// finding (`cve:<CVE>` at `<host>:<port>`). The finding keeps what each tool saw (`evidence.tools`), the tools that
/// currently attest it (`evidence.attested_by`, used to close it only when none does) and the worst severity and
/// best confidence any of them reported.
async fn record_cve_finding(
    transaction: &mut PgConnection,
    batch: &FindingBatch,
    sighting: CveSighting<'_>,
) -> Result<RecordedFinding, DbError> {
    let definition_id = format!("cve:{}", sighting.cve);
    let location = match sighting.port {
        Some(port) => format!("{}:{port}", sighting.host),
        None => sighting.host.to_owned(),
    };
    let location = finding::normalise_location(Source::Groma, &location, None)
        .map_err(|_| DbError::Invalid)?;
    let source = match sighting.tool {
        GROMA => Source::Groma,
        NUCLEI => Source::Nuclei,
        _ => Source::Vigil,
    };
    findings::insert_definition_if_absent(
        transaction,
        &NewDefinition {
            id: &definition_id,
            source,
            category: Category::Vulnerabilities,
            labels: &[],
            title: sighting.cve,
            description: "",
            why_it_matters: "",
            remediation: "",
            default_severity: sighting.severity,
            scored: true,
            provisional: false,
            informational: false,
            cwe: &[],
            cve: &[sighting.cve.to_owned()],
            version: DEFINITION_VERSION,
        },
    )
    .await?;
    // The definition keeps the severity of the flaw; this finding is only as severe as what was shown about it.
    let sighting = CveSighting {
        severity: observed_severity(&sighting),
        ..sighting
    };
    let fingerprint = finding::fingerprint(sighting.asset_id, &definition_id, &location);
    let previous =
        findings::evidence_by_fingerprint(transaction, batch.project_id, &fingerprint).await?;
    let (evidence, severity, confidence) = merge_tool_report(previous.as_ref(), &sighting);
    let recorded = findings::record_finding(
        transaction,
        batch.project_id,
        &FindingObservation {
            asset_id: sighting.asset_id,
            definition_id: &definition_id,
            location: &location,
            severity,
            confidence,
            evidence: &evidence,
            run_id: Some(batch.run_id),
        },
    )
    .await?;
    findings::record_sighting(transaction, batch.project_id, recorded.id, batch.run_id).await?;
    findings::record_finding_cve(transaction, batch.project_id, recorded.id, sighting.cve).await?;
    if let Some(detail) = sighting.detail {
        findings::merge_cve_intel(
            transaction,
            sighting.cve,
            detail.cvss,
            detail.epss,
            detail.epss_percentile,
            detail.kev,
        )
        .await?;
    }
    Ok(recorded)
}

/// The evidence of a CVE finding after `sighting` joined the tools that already reported it, with the worst severity
/// and the best confidence over the tools that still attest it.
fn merge_tool_report(
    previous: Option<&Value>,
    sighting: &CveSighting<'_>,
) -> (Value, Severity, Confidence) {
    let mut tools: Map<String, Value> = previous
        .and_then(|value| value.get("tools"))
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default();
    let mut attested: BTreeSet<String> = previous
        .and_then(|value| value.get("attested_by"))
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|tool| tool.as_str().map(str::to_owned))
        .collect();
    attested.insert(sighting.tool.to_owned());
    tools.insert(
        sighting.tool.to_owned(),
        json!({
            "severity": sighting.severity.as_str(),
            "confidence": sighting.confidence.as_str(),
            "report": sighting.evidence,
        }),
    );
    let mut severity = sighting.severity;
    let mut confidence = sighting.confidence;
    for tool in &attested {
        let Some(entry) = tools.get(tool) else {
            continue;
        };
        if let Some(other) = entry
            .get("severity")
            .and_then(Value::as_str)
            .and_then(|text| text.parse::<Severity>().ok())
        {
            severity = severity.max(other);
        }
        if let Some(other) = entry
            .get("confidence")
            .and_then(Value::as_str)
            .and_then(|text| text.parse::<Confidence>().ok())
        {
            // `Confidence` is ordered from the most to the least certain.
            confidence = confidence.min(other);
        }
    }
    let evidence = json!({
        "cve": sighting.cve,
        "title": sighting.title,
        "attested_by": attested,
        "tools": tools,
    });
    (evidence, severity, confidence)
}

/// `CVE-YYYY-N{4,}` in upper case, or `None`.
fn cve_identifier(text: &str) -> Option<String> {
    let upper = text.trim().to_ascii_uppercase();
    let mut parts = upper.split('-');
    let is_cve = parts.next() == Some("CVE")
        && parts
            .next()
            .is_some_and(|year| year.len() == 4 && year.bytes().all(|byte| byte.is_ascii_digit()))
        && parts.next().is_some_and(|number| {
            number.len() >= 4 && number.bytes().all(|byte| byte.is_ascii_digit())
        })
        && parts.next().is_none();
    is_cve.then_some(upper)
}

/// The host and effective port of a normalised `scheme://host[:port]/...` location (default ports were dropped by
/// the normaliser, so they come back from the scheme).
pub(crate) fn host_and_port_of_location(location: &str) -> Option<(&str, u16)> {
    let (scheme, rest) = location.split_once("://")?;
    let authority = rest.split(['/', '?']).next()?;
    let default_port = match scheme {
        "https" => HTTPS_PORT,
        "dns" => DNS_PORT,
        _ => HTTP_PORT,
    };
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
        Some(text) => text.parse().ok()?,
        None => default_port,
    };
    (!host.is_empty()).then_some((host, port))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classes_become_safe_definition_ids_and_titles() {
        assert_eq!(class_slug("SQL Injection;'"), "sql_injection__");
        assert_eq!(class_slug("  "), "unknown");
        assert_eq!(title_of("sql-injection"), "Sql injection");
        assert_eq!(category_of("exposure.git-config"), Category::Leakage);
        assert_eq!(category_of("sql-injection"), Category::Vulnerabilities);
    }

    #[test]
    fn host_and_port_are_read_from_a_normalised_location() {
        assert_eq!(
            host_and_port_of_location("https://a.example.com/x?y"),
            Some(("a.example.com", 443))
        );
        assert_eq!(
            host_and_port_of_location("http://a.example.com/"),
            Some(("a.example.com", 80))
        );
        assert_eq!(
            host_and_port_of_location("http://a.example.com:8080/"),
            Some(("a.example.com", 8080))
        );
        assert_eq!(
            host_and_port_of_location("https://[2001:db8::1]:8443/"),
            Some(("2001:db8::1", 8443))
        );
        assert_eq!(host_and_port_of_location("nonsense"), None);
        for (location, target) in [
            ("dns://a.example.com/", ("a.example.com", None)),
            ("ssl://a.example.com:443/", ("a.example.com", Some(443))),
            ("tcp://a.example.com:6379/", ("a.example.com", Some(6379))),
            ("https://a.example.com/", ("a.example.com", Some(443))),
            ("a.example.com:8443", ("a.example.com", Some(8443))),
            ("a.example.com", ("a.example.com", None)),
        ] {
            assert_eq!(target_of_location(location), target, "{location}");
        }
    }

    #[test]
    fn cve_identifiers_are_strict() {
        assert_eq!(
            cve_identifier(" cve-2021-44228 ").as_deref(),
            Some("CVE-2021-44228")
        );
        for bad in [
            "CVE-21-1",
            "CVE-2021-123",
            "CVE-2021-1234-x",
            "sql-injection",
            "",
            "XCVE-2021-1234",
        ] {
            assert_eq!(cve_identifier(bad), None, "{bad}");
        }
    }

    #[test]
    fn two_tools_on_one_cve_merge_into_one_report() {
        let sighting =
            |tool: &'static str, severity: Severity, confidence: Confidence| CveSighting {
                asset_id: 1,
                host: "a.example.com",
                port: Some(443),
                cve: "CVE-2021-44228",
                tool,
                severity,
                confidence,
                title: "t",
                evidence: json!({ "from": tool }),
                detail: None,
            };
        let (first, severity, confidence) = merge_tool_report(
            None,
            &sighting("groma", Severity::High, Confidence::Unverified),
        );
        assert_eq!(
            (severity, confidence),
            (Severity::High, Confidence::Unverified)
        );
        let (second, severity, confidence) = merge_tool_report(
            Some(&first),
            &sighting("vigil", Severity::Critical, Confidence::Likely),
        );
        assert_eq!(
            (severity, confidence),
            (Severity::Critical, Confidence::Likely)
        );
        assert_eq!(second["attested_by"], json!(["groma", "vigil"]));
        assert_eq!(second["tools"]["groma"]["report"]["from"], "groma");
        assert_eq!(second["tools"]["vigil"]["report"]["from"], "vigil");
    }
}
