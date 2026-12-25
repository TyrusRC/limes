//! groma: the network scanner (port sweep, service fingerprinting, version-matched CVEs). It is only ever run as
//! `groma scan --safe --offline`, and it writes one JSON report to a file that is read after it exits.
//!
//! Report schema: `docs/report-schema.md` of groma v0.2.0 (format 1.1.0) and a real report of a loopback scan:
//! `{version, tool, generated_at, targets, duration_ms, findings[], summary, incomplete, hosts?[], kev_checked?,
//! coverage_gaps?[]}`. Reports of format 1.0.0 (groma 0.1) have no `incomplete`, `hosts`, `service_source` or
//! `not_probed` and are still read. The report has no separate port or OS section: an open port is a finding of type `open_port`,
//! the OS guess one of type `os-detected` (its name only exists inside `title`), a CVE one whose type is the CVE
//! identifier. Scores and intelligence with a wrong type or an out-of-range value are dropped, never
//! trusted; an unreadable `incomplete` or `not_probed` counts as true.

use std::ffi::OsString;
use std::fmt::{self, Display};
use std::net::IpAddr;

use serde::Deserialize;
use serde::de::IgnoredAny;

use crate::argv::Argv;
use crate::error::{ParseError, TargetError};
use crate::json::decode_document;
use crate::observation::{NetworkDetail, Observation, PortService, Protocol, Severity};
use crate::sanitize::{
    MAX_EVIDENCE_CHARS, MAX_LABEL_CHARS, MAX_TITLE_CHARS, MAX_URL_CHARS, clean_list, clean_text,
};
use crate::scope::Scope;
use crate::target::{FilePath, Host};

pub const TOOL_NAME: &str = "groma";
const MAX_FINDINGS_PER_REPORT: usize = 50_000;
const MAX_PORT_SPEC_BYTES: usize = 512;
const OPEN_PORT_TYPE: &str = "open_port";
const OS_GUESS_TYPE: &str = "os-detected";
/// `service_source` of a service named after its port number alone: a guess, not an identification.
const PORT_GUESS_SOURCE: &str = "port";
const COVERAGE_GAP_TYPE: &str = "coverage-gap";
const OS_GUESS_PREFIX: &str = "OS guess: ";
const MAX_CVSS: f64 = 10.0;

/// The only flags this module can put in an argv. `--safe` and `--offline` are always present: `--safe` skips default
/// credential checks, SNMP community guessing, UDP probes, active YAML probes and the other intrusive modules;
/// `--offline` forbids NVD lookups and automatic check updates. `--intel-cache` only names the directory the offline
/// run reads KEV and EPSS data from; with `--offline` groma never writes to it.
pub const ALLOWED_FLAGS: [&str; 6] = [
    "scan",
    "--safe",
    "--offline",
    "-o",
    "--ports",
    "--intel-cache",
];
/// Flags that groma documents and that must never be built: credentialed audits, compliance audits, webhooks and
/// anything that turns the intrusive modules back on.
pub const FORBIDDEN_FLAGS: [&str; 9] = [
    "--auth",
    "--compliance",
    "--webhook",
    "--check-default-creds",
    "--haruspex",
    "--fail-on",
    "--fresh",
    "--intel",
    "--no-safe",
];

/// A port selection in nmap syntax: comma separated ports (1 to 65535) or ranges `a-b`, digits only.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PortSpec(String);

impl PortSpec {
    pub fn parse(raw: &str) -> Result<Self, TargetError> {
        if raw.is_empty() || raw.len() > MAX_PORT_SPEC_BYTES {
            return Err(TargetError::Invalid("port specification"));
        }
        let port_number = |text: &str| -> Option<u32> {
            let is_digits = !text.is_empty()
                && text.len() <= 5
                && text.bytes().all(|byte| byte.is_ascii_digit());
            let number: u32 = text.parse().ok().filter(|_| is_digits)?;
            (1..=65_535).contains(&number).then_some(number)
        };
        let is_valid = raw.split(',').all(|part| match part.split_once('-') {
            None => port_number(part).is_some(),
            Some((low, high)) => matches!(
                (port_number(low), port_number(high)),
                (Some(low), Some(high)) if low <= high
            ),
        });
        if is_valid {
            Ok(Self(raw.to_owned()))
        } else {
            Err(TargetError::Invalid("port specification"))
        }
    }

    /// The selection as written, which [`Self::parse`] accepts again.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// The selected ports as sorted ranges that neither overlap nor touch.
    pub fn ranges(&self) -> Vec<(u16, u16)> {
        let mut ranges: Vec<(u16, u16)> = self
            .0
            .split(',')
            .filter_map(|part| {
                let (low, high) = part.split_once('-').unwrap_or((part, part));
                Some((low.parse().ok()?, high.parse().ok()?))
            })
            .collect();
        ranges.sort_unstable();
        let mut merged: Vec<(u16, u16)> = Vec::with_capacity(ranges.len());
        for (low, high) in ranges {
            match merged.last_mut() {
                Some(last) if low <= last.1.saturating_add(1) => last.1 = last.1.max(high),
                _ => merged.push((low, high)),
            }
        }
        merged
    }

    pub fn contains(&self, port: u16) -> bool {
        self.ranges()
            .iter()
            .any(|&(low, high)| (low..=high).contains(&port))
    }

    /// How many ports are selected.
    pub fn count(&self) -> u32 {
        self.ranges()
            .iter()
            .map(|&(low, high)| u32::from(high - low) + 1)
            .sum()
    }

    /// Whether every TCP port is selected.
    pub fn covers_all(&self) -> bool {
        self.ranges() == [(1, u16::MAX)]
    }
}

impl Display for PortSpec {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

#[derive(Debug, Clone)]
pub struct GromaInput {
    /// Where groma writes its JSON report (`-o`; the format follows the `.json` extension).
    pub output_file: FilePath,
    pub ports: PortSpec,
    /// An operator-provided directory with groma's KEV/EPSS cache (`--intel-cache`). Without it the offline run has
    /// no exploit intelligence at all.
    pub intel_cache_dir: Option<FilePath>,
    pub targets: Vec<Host>,
}

/// `groma scan --safe --offline -o <file> --ports <spec> [--intel-cache <dir>] <targets...>`. Nothing else can be
/// built.
pub fn build_argv(input: &GromaInput) -> Result<Vec<OsString>, TargetError> {
    if input.targets.is_empty() {
        return Err(TargetError::Empty);
    }
    let mut argv = Argv::new()
        .flag("scan")
        .flags(&["--safe", "--offline"])
        .option("-o", &input.output_file);
    // For the full range the flag is left out: groma scans 1-65535 by default and then allows 15 minutes per host.
    // With `--ports` it allows 5, which is too little for a host that drops the probes.
    if !input.ports.covers_all() {
        argv = argv.option("--ports", &input.ports);
    }
    if let Some(directory) = &input.intel_cache_dir {
        argv = argv.option("--intel-cache", directory);
    }
    for target in &input.targets {
        argv = argv.positional(target);
    }
    Ok(argv.build())
}

/// What one groma report holds, already restricted to the scope.
#[derive(Debug, Default)]
pub struct GromaReport {
    pub observations: Vec<Observation>,
    /// In-scope hosts with a coverage gap or marked incomplete: groma could not settle some checks there, so the
    /// absence of a port or a finding on them proves nothing.
    pub incomplete_hosts: Vec<String>,
    /// Something did not finish and the report does not say on which of the scanned hosts: it could be any of them.
    pub has_unplaced_gap: bool,
}

#[derive(Deserialize)]
struct Report {
    #[serde(default)]
    findings: Vec<RawFinding>,
    #[serde(default)]
    coverage_gaps: Vec<RawGap>,
    #[serde(default)]
    hosts: Vec<RawHost>,
    #[serde(default, deserialize_with = "true_unless_false")]
    incomplete: bool,
}

#[derive(Deserialize)]
struct RawHost {
    host: Option<String>,
    address: Option<String>,
    #[serde(default, deserialize_with = "true_unless_false")]
    incomplete: bool,
}

#[derive(Deserialize)]
struct RawGap {
    host: Option<String>,
}

#[derive(Deserialize)]
struct RawFinding {
    id: Option<String>,
    #[serde(rename = "type")]
    class: Option<String>,
    severity: Option<String>,
    title: Option<String>,
    description: Option<String>,
    host: Option<String>,
    port: Option<u32>,
    protocol: Option<String>,
    service: Option<String>,
    #[serde(default, deserialize_with = "lenient")]
    service_source: Option<String>,
    #[serde(default, deserialize_with = "true_unless_false")]
    not_probed: bool,
    product: Option<String>,
    version: Option<String>,
    evidence: Option<String>,
    #[serde(default, deserialize_with = "lenient")]
    version_unconfirmed: Option<bool>,
    #[serde(default, deserialize_with = "lenient")]
    cvss: Option<f64>,
    #[serde(default, deserialize_with = "lenient")]
    cvss_vector: Option<String>,
    #[serde(default, deserialize_with = "lenient")]
    epss: Option<f64>,
    #[serde(default, deserialize_with = "lenient")]
    epss_percentile: Option<f64>,
    #[serde(default, deserialize_with = "lenient")]
    kev: Option<bool>,
    #[serde(default, deserialize_with = "lenient")]
    kev_due_date: Option<String>,
    #[serde(default, deserialize_with = "lenient")]
    references: Option<Vec<String>>,
}

/// A field whose type is not the documented one becomes `None` instead of failing the whole report.
fn lenient<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Either<T> {
        Value(T),
        Other(IgnoredAny),
    }
    Ok(match Option::<Either<T>>::deserialize(deserializer)? {
        Some(Either::Value(value)) => Some(value),
        _ => None,
    })
}

/// A flag that warns the reader: absent, `null` and `false` are false, and anything unexpected counts as set.
fn true_unless_false<'de, D>(deserializer: D) -> Result<bool, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let value = serde_json::Value::deserialize(deserializer)?;
    Ok(!matches!(
        value,
        serde_json::Value::Null | serde_json::Value::Bool(false)
    ))
}

/// Parses the whole report. Findings of hosts outside the scope, hosts that are not IP addresses (groma is always
/// given addresses) and records without a host are dropped; a malformed document is an error.
pub fn parse_report(document: &str, scope: &Scope) -> Result<GromaReport, ParseError> {
    let report: Report = decode_document(document)?;
    let mut parsed = GromaReport::default();
    let gaps = report.coverage_gaps.into_iter().map(|gap| (gap.host, None));
    let unfinished = report
        .hosts
        .into_iter()
        .filter(|host| host.incomplete)
        .map(|host| (host.host, host.address));
    for (host, address) in gaps.chain(unfinished) {
        let named: Vec<IpAddr> = [host, address]
            .iter()
            .flatten()
            .filter_map(|raw| raw.trim().parse().ok())
            .collect();
        parsed.has_unplaced_gap |= named.is_empty();
        for address in named.into_iter().filter(|ip| scope.contains_address(*ip)) {
            let host = address.to_string();
            if !parsed.incomplete_hosts.contains(&host) {
                parsed.incomplete_hosts.push(host);
            }
        }
    }
    parsed.has_unplaced_gap |= report.incomplete && parsed.incomplete_hosts.is_empty();
    parsed.has_unplaced_gap |= report.findings.len() > MAX_FINDINGS_PER_REPORT;
    for finding in report.findings.into_iter().take(MAX_FINDINGS_PER_REPORT) {
        if let Some(observation) = observation_of(finding, scope) {
            parsed.observations.push(observation);
        }
    }
    Ok(parsed)
}

fn admit(raw: &str, scope: &Scope) -> Option<IpAddr> {
    let address: IpAddr = raw.trim().parse().ok()?;
    scope.contains_address(address).then_some(address)
}

fn protocol_of(raw: Option<&str>) -> Option<Protocol> {
    match raw.map(str::to_ascii_lowercase).as_deref() {
        None | Some("") | Some("tcp") => Some(Protocol::Tcp),
        Some("udp") => Some(Protocol::Udp),
        _ => None,
    }
}

fn optional_text(raw: Option<&str>, max_chars: usize) -> Option<String> {
    let text = clean_text(raw.unwrap_or_default(), max_chars);
    (!text.is_empty()).then_some(text)
}

fn observation_of(finding: RawFinding, scope: &Scope) -> Option<Observation> {
    let address = admit(finding.host.as_deref()?, scope)?;
    let host = address.to_string();
    let class = clean_text(
        finding.class.as_deref().unwrap_or_default(),
        MAX_LABEL_CHARS,
    );
    let port = match finding.port {
        None | Some(0) => None,
        Some(port) => Some(u16::try_from(port).ok()?),
    };
    let protocol = protocol_of(finding.protocol.as_deref())?;
    match class.as_str() {
        "" | COVERAGE_GAP_TYPE => None,
        OPEN_PORT_TYPE => Some(Observation::OpenPort {
            host,
            address,
            port: port?,
            protocol,
            service: Some(PortService {
                name: optional_text(finding.service.as_deref(), MAX_LABEL_CHARS)
                    .filter(|_| finding.service_source.as_deref() != Some(PORT_GUESS_SOURCE)),
                product: optional_text(finding.product.as_deref(), MAX_LABEL_CHARS),
                version: optional_text(finding.version.as_deref(), MAX_LABEL_CHARS),
                not_probed: finding.not_probed,
                scripts: Default::default(),
            }),
        }),
        OS_GUESS_TYPE => os_guess_of(&finding, host, address),
        _ => Some(finding_of(finding, class, host, port, protocol)),
    }
}

/// `OS guess: Linux (confidence 85/100)`: the name and the score only exist in the title.
fn os_guess_of(finding: &RawFinding, host: String, address: IpAddr) -> Option<Observation> {
    let title = clean_text(finding.title.as_deref()?, MAX_TITLE_CHARS);
    let rest = title.strip_prefix(OS_GUESS_PREFIX)?;
    let (name, confidence) = match rest.rsplit_once(" (confidence ") {
        Some((name, tail)) => (
            name,
            tail.strip_suffix("/100)")
                .and_then(|score| score.parse::<u8>().ok())
                .filter(|score| *score <= 100),
        ),
        None => (rest, None),
    };
    let name = name.trim();
    (!name.is_empty()).then(|| Observation::OsGuess {
        host,
        address,
        name: name.to_owned(),
        confidence,
    })
}

/// `CVE-YYYY-N{4,}` in upper case, or `None`.
fn cve_identifier(class: &str) -> Option<String> {
    let upper = class.to_ascii_uppercase();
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

fn score(value: Option<f64>, max: f64) -> Option<f32> {
    value
        .filter(|value| value.is_finite() && (0.0..=max).contains(value))
        .map(|value| value as f32)
}

/// `YYYY-MM-DD` shape only; the value is stored as text.
fn iso_date(raw: Option<&str>) -> Option<String> {
    let text = raw?.trim();
    let bytes = text.as_bytes();
    let is_date = bytes.len() == 10
        && bytes.iter().enumerate().all(|(index, byte)| match index {
            4 | 7 => *byte == b'-',
            _ => byte.is_ascii_digit(),
        });
    is_date.then(|| text.to_owned())
}

fn finding_of(
    finding: RawFinding,
    class: String,
    host: String,
    port: Option<u16>,
    protocol: Protocol,
) -> Observation {
    let cve = cve_identifier(&class);
    let title = match clean_text(
        finding.title.as_deref().unwrap_or_default(),
        MAX_TITLE_CHARS,
    ) {
        title if title.is_empty() => class.clone(),
        title => title,
    };
    let id = match clean_text(finding.id.as_deref().unwrap_or_default(), MAX_LABEL_CHARS) {
        id if id.is_empty() => class.clone(),
        id => id,
    };
    let scheme = match protocol {
        Protocol::Tcp => "tcp",
        Protocol::Udp => "udp",
    };
    let location = match port {
        Some(port) => format!("{scheme}://{host}:{port}"),
        None => format!("{scheme}://{host}"),
    };
    let mut evidence = clean_text(
        finding.evidence.as_deref().unwrap_or_default(),
        MAX_EVIDENCE_CHARS,
    );
    if evidence.is_empty() {
        evidence = clean_text(
            finding.description.as_deref().unwrap_or_default(),
            MAX_EVIDENCE_CHARS,
        );
    }
    let kev = finding.kev.unwrap_or(false);
    let detail = NetworkDetail {
        host,
        port,
        protocol,
        service: optional_text(finding.service.as_deref(), MAX_LABEL_CHARS),
        product: optional_text(finding.product.as_deref(), MAX_LABEL_CHARS),
        version: optional_text(finding.version.as_deref(), MAX_LABEL_CHARS),
        cve: cve.clone(),
        cvss: score(finding.cvss, MAX_CVSS),
        cvss_vector: optional_text(finding.cvss_vector.as_deref(), MAX_URL_CHARS),
        kev,
        kev_due_date: if kev {
            iso_date(finding.kev_due_date.as_deref())
        } else {
            None
        },
        epss: score(finding.epss, 1.0),
        epss_percentile: score(finding.epss_percentile, 1.0),
        version_unconfirmed: finding.version_unconfirmed.unwrap_or(false),
    };
    Observation::Finding {
        tool: TOOL_NAME,
        id,
        class: cve.unwrap_or(class),
        severity: Severity::from_label(finding.severity.as_deref().unwrap_or_default()),
        title,
        url: location,
        evidence,
        references: clean_list(&finding.references.unwrap_or_default(), MAX_URL_CHARS),
        cves: Vec::new(),
        network: Some(Box::new(detail)),
        engine: None,
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::*;
    use crate::argv::argv_strings;
    use crate::scope::tests::example_scope;
    use crate::target::IpAddress;

    fn input() -> GromaInput {
        GromaInput {
            output_file: FilePath::parse(Path::new("/work/groma.json")).unwrap(),
            ports: PortSpec::parse("22,80,8000-8100").unwrap(),
            intel_cache_dir: None,
            targets: vec![
                Host::Address(IpAddress::parse("198.51.100.7").unwrap()),
                Host::Address(IpAddress::parse("2001:db8::1").unwrap()),
            ],
        }
    }

    #[test]
    fn argv_is_exact_and_always_safe_and_offline() {
        let argv = build_argv(&input()).unwrap();
        assert_eq!(
            argv_strings(&argv),
            [
                "scan",
                "--safe",
                "--offline",
                "-o",
                "/work/groma.json",
                "--ports",
                "22,80,8000-8100",
                "198.51.100.7",
                "2001:db8::1"
            ]
        );
    }

    #[test]
    fn the_intel_cache_directory_is_passed_only_when_configured() {
        let mut with_cache = input();
        with_cache.intel_cache_dir =
            Some(FilePath::parse(std::path::Path::new("/var/cache/groma-intel")).unwrap());
        let argv = argv_strings(&build_argv(&with_cache).unwrap()).join(" ");
        assert!(
            argv.contains(
                "--ports 22,80,8000-8100 --intel-cache /var/cache/groma-intel 198.51.100.7"
            ),
            "{argv}"
        );
        assert!(!argv_strings(&build_argv(&input()).unwrap()).contains(&"--intel-cache"));
        // The offline and safe flags stay, with or without the cache.
        assert!(argv.contains("--safe --offline"));
    }

    #[test]
    fn only_allowlisted_flags_are_built_and_forbidden_ones_never() {
        let argv = build_argv(&input()).unwrap();
        let arguments = argv_strings(&argv);
        for argument in &arguments {
            if argument.starts_with('-') || *argument == "scan" {
                assert!(
                    ALLOWED_FLAGS.contains(argument),
                    "unexpected flag {argument}"
                );
            }
        }
        assert!(arguments.contains(&"--safe") && arguments.contains(&"--offline"));
        for forbidden in FORBIDDEN_FLAGS {
            assert!(!arguments.contains(&forbidden), "{forbidden} was built");
        }
        for always_forbidden in ["--auth", "--compliance", "--webhook"] {
            assert!(FORBIDDEN_FLAGS.contains(&always_forbidden));
        }
        assert!(
            ALLOWED_FLAGS
                .iter()
                .all(|flag| !FORBIDDEN_FLAGS.contains(flag))
        );
    }

    #[test]
    fn no_targets_means_no_argv() {
        let mut empty = input();
        empty.targets.clear();
        assert_eq!(build_argv(&empty).unwrap_err(), TargetError::Empty);
    }

    #[test]
    fn port_specs_are_validated() {
        for good in ["80", "1-65535", "22,80,443", "1-1024,8080"] {
            assert!(PortSpec::parse(good).is_ok(), "{good}");
        }
        for bad in [
            "",
            "0",
            "65536",
            "80-",
            "-80",
            "90-80",
            "80,,81",
            "80 81",
            "80;ls",
            "--auth",
            "a",
            "80-90-100",
            "１２",
        ] {
            assert!(PortSpec::parse(bad).is_err(), "{bad:?}");
        }
        assert!(PortSpec::parse(&"80,".repeat(300)).is_err());
    }

    #[test]
    fn the_full_range_is_left_to_groma_s_default() {
        let mut full = input();
        full.ports = PortSpec::parse("1-1024,1025-65535").unwrap();
        let argv = build_argv(&full).unwrap();
        assert!(!argv_strings(&argv).contains(&"--ports"));
    }

    #[test]
    fn port_ranges_are_merged_and_queried() {
        let ports = PortSpec::parse("8080,1-1024,1000-2000,2001").unwrap();
        assert_eq!(ports.ranges(), [(1, 2001), (8080, 8080)]);
        assert_eq!(ports.count(), 2002);
        assert!(ports.contains(443) && ports.contains(8080) && !ports.contains(8443));
        assert!(!ports.covers_all());
        assert!(PortSpec::parse("1-65535,80").unwrap().covers_all());
    }

    #[test]
    fn open_ports_os_and_cves_are_parsed() {
        let document = r#"{"version":"1.0.0","tool":"groma","kev_checked":true,"findings":[
          {"id":"a","tool":"groma","type":"open_port","severity":"info","host":"198.51.100.7","port":443,"protocol":"tcp","service":"https","product":"nginx","version":"1.18.0","evidence":"Banner: x"},
          {"id":"b","type":"open_port","severity":"info","host":"198.51.100.7","port":53,"protocol":"udp","service":"dns"},
          {"id":"c","type":"open_port","severity":"info","host":"198.51.100.7","port":9999,"protocol":"tcp"},
          {"id":"d","type":"os-detected","severity":"info","host":"198.51.100.7","title":"OS guess: Linux 5.x (confidence 85/100)"},
          {"id":"e","type":"cve-2021-23017","severity":"high","host":"198.51.100.7","port":443,"protocol":"tcp","service":"https","product":"nginx","version":"1.18.0","title":"nginx resolver off-by-one","cvss":7.7,"cvss_vector":"CVSS:3.1/AV:N","kev":true,"kev_due_date":"2026-01-02","epss":0.91,"epss_percentile":0.99,"references":["https://nvd.nist.gov/vuln/detail/CVE-2021-23017"]},
          {"id":"f","type":"CVE-2021-23017","severity":"high","host":"203.0.113.9","port":443}
        ]}"#;
        let report = parse_report(document, &example_scope()).unwrap();
        assert!(report.incomplete_hosts.is_empty());
        let observations = report.observations;
        assert_eq!(observations.len(), 5);
        assert!(
            matches!(&observations[0], Observation::OpenPort { port: 443, protocol: Protocol::Tcp, service: Some(service), .. }
            if service.name.as_deref() == Some("https") && service.product.as_deref() == Some("nginx")
            && service.version.as_deref() == Some("1.18.0") && service.is_identified())
        );
        assert!(matches!(
            &observations[1],
            Observation::OpenPort {
                port: 53,
                protocol: Protocol::Udp,
                ..
            }
        ));
        assert!(
            matches!(&observations[2], Observation::OpenPort { port: 9999, service: Some(service), .. }
            if !service.is_identified())
        );
        assert!(
            matches!(&observations[3], Observation::OsGuess { name, confidence: Some(85), .. } if name == "Linux 5.x")
        );
        let Observation::Finding {
            tool,
            id,
            class,
            severity,
            url,
            network: Some(detail),
            references,
            ..
        } = &observations[4]
        else {
            panic!("expected a finding")
        };
        assert_eq!(
            (*tool, id.as_str(), class.as_str()),
            ("groma", "e", "CVE-2021-23017")
        );
        assert_eq!(*severity, Severity::High);
        assert_eq!(url, "tcp://198.51.100.7:443");
        assert_eq!(detail.cve.as_deref(), Some("CVE-2021-23017"));
        assert_eq!(
            (detail.cvss, detail.epss, detail.kev),
            (Some(7.7), Some(0.91), true)
        );
        assert_eq!(detail.kev_due_date.as_deref(), Some("2026-01-02"));
        assert_eq!(references.len(), 1);
    }

    #[test]
    fn hostile_or_wrong_typed_fields_are_neutralised() {
        let document = r#"{"findings":[
          {"id":"x\u0000y","type":"weak-thing","severity":"critical","host":"198.51.100.7","port":22,
           "title":"T\u202eitle","evidence":"e\u001b[31m","cvss":99,"epss":"high","kev":"yes","kev_due_date":"tomorrow","references":"nope"},
          {"type":"open_port","host":"198.51.100.7","port":70000},
          {"type":"open_port","host":"198.51.100.7","port":22,"protocol":"icmp"},
          {"type":"open_port","host":"example.com","port":22},
          {"type":"open_port","port":22},
          {"type":"open_port","host":"198.51.100.7"},
          {"type":"CVE-2021-1","host":"198.51.100.7","port":22}]}"#;
        let observations = parse_report(document, &example_scope())
            .unwrap()
            .observations;
        assert_eq!(observations.len(), 2);
        let Observation::Finding {
            id,
            title,
            evidence,
            network: Some(detail),
            references,
            ..
        } = &observations[0]
        else {
            panic!("expected a finding")
        };
        assert_eq!((id.as_str(), title.as_str()), ("xy", "Title"));
        assert_eq!(evidence, "e[31m");
        assert_eq!(
            (detail.cvss, detail.epss, detail.kev, &detail.kev_due_date),
            (None, None, false, &None)
        );
        assert!(references.is_empty());
        // A malformed CVE identifier stays a plain finding keyed by its type.
        assert!(
            matches!(&observations[1], Observation::Finding { class, network: Some(detail), .. }
            if class == "CVE-2021-1" && detail.cve.is_none())
        );
    }

    #[test]
    fn coverage_gaps_mark_in_scope_hosts_incomplete() {
        let document = r#"{"findings":[],"coverage_gaps":[
          {"host":"198.51.100.7","port":22,"module":"service-probe","reason":"timeout"},
          {"host":"198.51.100.7","module":"host-reachability","reason":"x"},
          {"host":"203.0.113.9","module":"service-probe","reason":"x"}]}"#;
        let report = parse_report(document, &example_scope()).unwrap();
        assert_eq!(report.incomplete_hosts, ["198.51.100.7"]);
        assert!(!report.has_unplaced_gap);
    }

    #[test]
    fn findings_past_the_cap_are_dropped_and_mark_the_report_incomplete() {
        let finding = r#"{"type":"open_port","severity":"info","host":"198.51.100.7","port":80,"protocol":"tcp"}"#;
        let findings = std::iter::repeat_n(finding, MAX_FINDINGS_PER_REPORT + 1)
            .collect::<Vec<_>>()
            .join(",");
        let document = format!(r#"{{"findings":[{findings}]}}"#);
        let report = parse_report(&document, &example_scope()).unwrap();
        assert_eq!(report.observations.len(), MAX_FINDINGS_PER_REPORT);
        assert!(report.has_unplaced_gap);
    }

    #[test]
    fn hosts_marked_incomplete_are_incomplete_without_a_listed_gap() {
        let document = r#"{"findings":[],"incomplete":true,"hosts":[
          {"host":"app.example.com","address":"198.51.100.7","state":"up","incomplete":"?"},
          {"host":"198.51.100.8","state":"up","incomplete":false},
          {"host":"203.0.113.9","state":"not-scanned","incomplete":true}]}"#;
        let scope = Scope::new(
            Vec::new(),
            vec![
                "198.51.100.7".parse().unwrap(),
                "198.51.100.8".parse().unwrap(),
            ],
        );
        let report = parse_report(document, &scope).unwrap();
        assert_eq!(report.incomplete_hosts, ["198.51.100.7"]);
        assert!(!report.has_unplaced_gap);
    }

    #[test]
    fn a_gap_without_a_usable_host_could_be_on_any_host() {
        for (document, expected) in [
            (r#"{"findings":[],"incomplete":true}"#, true),
            (r#"{"findings":[],"incomplete":"yes"}"#, true),
            (
                r#"{"findings":[],"coverage_gaps":[{"module":"interrupted","reason":"x"}]}"#,
                true,
            ),
            (r#"{"findings":[],"incomplete":false,"hosts":[]}"#, false),
            (r#"{"findings":[],"incomplete":null}"#, false),
        ] {
            let report = parse_report(document, &example_scope()).unwrap();
            assert_eq!(report.has_unplaced_gap, expected, "{document}");
            assert!(report.incomplete_hosts.is_empty());
        }
    }

    #[test]
    fn malformed_documents_are_errors() {
        let scope = example_scope();
        assert!(parse_report("not json", &scope).is_err());
        assert!(parse_report(r#"{"findings":{}}"#, &scope).is_err());
        assert!(
            parse_report(r#"{"findings":[]}"#, &scope)
                .unwrap()
                .observations
                .is_empty()
        );
    }
}
