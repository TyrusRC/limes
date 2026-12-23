//! vigil: the DAST scanner (it runs nuclei internally). Findings come from one JSON document on stdout.

use std::ffi::OsString;

use serde::Deserialize;

use crate::argv::Argv;
use crate::error::{ParseError, TargetError};
use crate::json::decode_document;
use crate::observation::{Observation, Severity};
use crate::sanitize::{
    MAX_EVIDENCE_CHARS, MAX_LABEL_CHARS, MAX_TITLE_CHARS, MAX_URL_CHARS, clean_list, clean_text,
};
use crate::scope::Scope;
use crate::target::FilePath;

pub const TOOL_NAME: &str = "vigil";
const MAX_FINDINGS_PER_REPORT: usize = 10_000;
const MAX_DETECTOR_NAME_BYTES: usize = 40;
/// Flags that mutate state or send heavy traffic. They are opt-in in vigil and must never be built.
pub const FORBIDDEN_FLAGS: [&str; 7] = [
    "--h2-reset",
    "--h2-continuation",
    "--h2-madeyoureset",
    "--redos",
    "--mass-assign",
    "--proto-pollution-server",
    "--rate-limit",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Profile {
    Quick,
    Normal,
    Thorough,
}

impl Profile {
    fn name(self) -> &'static str {
        match self {
            Self::Quick => "quick",
            Self::Normal => "normal",
            Self::Thorough => "thorough",
        }
    }
}

/// The name of a detector to switch off (`--no-<name>`): lowercase letters, digits and hyphens only.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DetectorName(String);

impl DetectorName {
    pub fn parse(raw: &str) -> Result<Self, TargetError> {
        let is_valid = !raw.is_empty()
            && raw.len() <= MAX_DETECTOR_NAME_BYTES
            && !raw.starts_with('-')
            && raw
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-');
        if is_valid {
            Ok(Self(raw.to_owned()))
        } else {
            Err(TargetError::Invalid("detector name"))
        }
    }
}

#[derive(Debug, Clone)]
pub struct VigilInput {
    pub targets_file: FilePath,
    pub profile: Profile,
    /// YAML with the identity headers. It holds secrets, so it is a 0600 file and never inline.
    pub config_file: FilePath,
    pub output_dir: FilePath,
    pub disabled_detectors: Vec<DetectorName>,
    /// Set when the config file carries request headers other than the User-Agent, and for hosts outside the owned
    /// roots. vigil's cloud, subdomain-takeover
    /// and dependency-confusion detectors use an unscoped client that attaches the configured headers to requests
    /// to third-party hosts, so they are switched off then.
    pub skips_third_parties: bool,
}

/// vigil detector classes (`--skip`, see `vigil scan --list-detectors`) that reach hosts other than the target.
pub const THIRD_PARTY_DETECTORS: [&str; 3] = ["cloud", "subdomain-takeover", "dep-confusion"];

/// Longer than any stage timeout.
const VIGIL_NO_OWN_TIMEOUT: &str = "720h";

/// Always `vigil scan`; `vigil serve` is never built. vigil exits 0 (clean) or 2 (findings over a threshold) on
/// success.
pub fn build_argv(input: &VigilInput) -> Vec<OsString> {
    let mut argv = Argv::new()
        .flag("scan")
        .option("-l", &input.targets_file)
        .option("--profile", input.profile.name())
        // vigil stops at its own limit (30 minutes by default) and still exits successfully, which would close the
        // findings it never got to. The stage timeout of the supervisor is the only limit.
        .option("--timeout", VIGIL_NO_OWN_TIMEOUT)
        // Out-of-band callbacks go through a public server, which would learn about the targets.
        .flag("--no-oob")
        .option("--config", &input.config_file)
        .option("--output-dir", &input.output_dir)
        .flag("--json");
    for detector in &input.disabled_detectors {
        argv = argv.positional(format!("--no-{}", detector.0));
    }
    if input.skips_third_parties {
        argv = argv.option("--skip", THIRD_PARTY_DETECTORS.join(","));
    }
    argv.build()
}

#[derive(Deserialize)]
struct Report {
    scan_result: Option<ScanResult>,
}

#[derive(Deserialize)]
struct ScanResult {
    #[serde(default)]
    findings: Vec<RawFinding>,
}

#[derive(Deserialize)]
struct RawFinding {
    id: Option<String>,
    #[serde(rename = "type")]
    class: Option<String>,
    severity: Option<String>,
    title: Option<String>,
    url: Option<String>,
    evidence: Option<String>,
    #[serde(default)]
    references: Vec<String>,
    /// vigil keeps what nuclei knew about a template here (`nuclei.cve`, `nuclei.tags`, `nuclei.template-id`).
    /// Read as loose JSON: its shape belongs to vigil, so a surprise there must not fail the whole report.
    metadata: Option<serde_json::Value>,
}

/// Findings whose URL is outside the scope, or that have no URL, are dropped.
pub fn parse_report(document: &str, scope: &Scope) -> Result<Vec<Observation>, ParseError> {
    let report: Report = decode_document(document)?;
    let findings = report
        .scan_result
        .map(|result| result.findings)
        .unwrap_or_default();
    Ok(findings
        .into_iter()
        .take(MAX_FINDINGS_PER_REPORT)
        .filter_map(|finding| observation_of(finding, scope))
        .collect())
}

fn observation_of(finding: RawFinding, scope: &Scope) -> Option<Observation> {
    let url = scope.admit_url(finding.url.as_deref()?)?;
    let class = clean_text(
        finding.class.as_deref().unwrap_or_default(),
        MAX_LABEL_CHARS,
    );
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
    Some(Observation::Finding {
        tool: TOOL_NAME,
        id,
        class,
        severity: Severity::from_label(finding.severity.as_deref().unwrap_or_default()),
        title,
        url,
        evidence: clean_text(
            finding.evidence.as_deref().unwrap_or_default(),
            MAX_EVIDENCE_CHARS,
        ),
        cves: cve_identifiers(&finding),
        references: clean_list(&finding.references, MAX_URL_CHARS),
        network: None,
    })
}

const MAX_CVES_PER_FINDING: usize = 8;
const METADATA_CVE: &str = "nuclei.cve";
const METADATA_TAGS: &str = "nuclei.tags";
const METADATA_TEMPLATE: &str = "nuclei.template-id";

/// The CVE ids a finding carries beyond its own id and class, most reliable first: the template's classification,
/// its id and tags, then the reference URLs (which can mention related CVEs, so they come last).
fn cve_identifiers(finding: &RawFinding) -> Vec<String> {
    let metadata = finding.metadata.as_ref();
    let strings_of = |key: &str| -> Vec<&str> {
        match metadata.and_then(|metadata| metadata.get(key)) {
            Some(serde_json::Value::String(text)) => vec![text.as_str()],
            Some(serde_json::Value::Array(items)) => {
                items.iter().filter_map(|item| item.as_str()).collect()
            }
            _ => Vec::new(),
        }
    };
    let mut found: Vec<String> = Vec::new();
    let sources = strings_of(METADATA_CVE)
        .into_iter()
        .chain(strings_of(METADATA_TEMPLATE))
        .chain(strings_of(METADATA_TAGS))
        .chain(finding.references.iter().map(String::as_str));
    for text in sources {
        for id in cve_ids_in(text) {
            if found.len() < MAX_CVES_PER_FINDING && !found.contains(&id) {
                found.push(id);
            }
        }
    }
    found
}

/// Every `CVE-YYYY-NNNN+` in `text`, upper case, when it stands alone (not inside a longer word or number).
fn cve_ids_in(text: &str) -> Vec<String> {
    let upper = text.to_ascii_uppercase();
    let bytes = upper.as_bytes();
    let mut ids = Vec::new();
    let mut from = 0;
    while let Some(offset) = upper[from..].find("CVE-") {
        let start = from + offset;
        from = start + 4;
        let standalone_before = start == 0 || !bytes[start - 1].is_ascii_alphanumeric();
        let year_end = start + 8;
        let has_year = bytes.len() > year_end
            && bytes[start + 4..year_end].iter().all(u8::is_ascii_digit)
            && bytes[year_end] == b'-';
        if !standalone_before || !has_year {
            continue;
        }
        let digits = bytes[year_end + 1..]
            .iter()
            .take_while(|byte| byte.is_ascii_digit())
            .count();
        let end = year_end + 1 + digits;
        let standalone_after = end == bytes.len() || !bytes[end].is_ascii_alphanumeric();
        if digits >= 4 && standalone_after {
            ids.push(upper[start..end].to_owned());
        }
    }
    ids
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::*;
    use crate::argv::argv_strings;
    use crate::scope::tests::example_scope;

    fn path(text: &str) -> FilePath {
        FilePath::parse(Path::new(text)).unwrap()
    }

    fn input(disabled_detectors: Vec<DetectorName>) -> VigilInput {
        VigilInput {
            targets_file: path("/work/targets.txt"),
            profile: Profile::Normal,
            config_file: path("/work/secrets/vigil.yaml"),
            output_dir: path("/work/out"),
            disabled_detectors,
            skips_third_parties: false,
        }
    }

    #[test]
    fn argv_is_exact() {
        let detectors = vec![DetectorName::parse("sqli-time").unwrap()];
        assert_eq!(
            argv_strings(&build_argv(&input(detectors))),
            [
                "scan",
                "-l",
                "/work/targets.txt",
                "--profile",
                "normal",
                "--timeout",
                "720h",
                "--no-oob",
                "--config",
                "/work/secrets/vigil.yaml",
                "--output-dir",
                "/work/out",
                "--json",
                "--no-sqli-time"
            ]
        );
    }

    #[test]
    fn identity_headers_switch_off_the_detectors_that_reach_third_parties() {
        let mut built = input(Vec::new());
        built.skips_third_parties = true;
        let built_argv = build_argv(&built);
        let argv = argv_strings(&built_argv);
        let skip = argv
            .iter()
            .position(|argument| *argument == "--skip")
            .unwrap();
        assert_eq!(argv[skip + 1], "cloud,subdomain-takeover,dep-confusion");
        let plain_argv = build_argv(&input(Vec::new()));
        let plain = argv_strings(&plain_argv);
        assert!(!plain.contains(&"--skip"));
        assert!(plain.contains(&"--no-oob"));
    }

    #[test]
    fn forbidden_flags_can_never_appear() {
        for profile in [Profile::Quick, Profile::Normal, Profile::Thorough] {
            for name in [
                "h2-reset",
                "redos",
                "mass-assign",
                "proto-pollution-server",
                "rate-limit",
                "h2-continuation",
            ] {
                let mut built = input(vec![DetectorName::parse(name).unwrap()]);
                built.profile = profile;
                let argv = build_argv(&built);
                let strings = argv_strings(&argv);
                assert!(
                    strings
                        .iter()
                        .all(|argument| !FORBIDDEN_FLAGS.contains(argument)),
                    "{strings:?}"
                );
                assert_ne!(strings[0], "serve");
            }
        }
    }

    #[test]
    fn detector_names_reject_injection() {
        for value in [
            "",
            "-x",
            "a b",
            "A",
            "a;b",
            "--redos",
            "a=b",
            &"a".repeat(100),
        ] {
            assert!(DetectorName::parse(value).is_err(), "accepted {value:?}");
        }
    }

    #[test]
    fn findings_are_mapped_cleaned_and_scoped() {
        let document = r#"{"scan_result":{"findings":[
            {"id":"f1","type":"sql-injection","severity":"HIGH","title":"SQLi\u202e","url":"https://app.example.com/a?id=1","evidence":"err\u0000or","references":["https://cwe.mitre.org/89"],"unknown":{}},
            {"id":"f2","type":"xss","severity":"low","title":"Out","url":"https://evil-example.com/"},
            {"id":"f3","type":"xss","severity":"low","title":"No url"},
            {"type":"info-leak","severity":"weird","url":"https://example.com/.git/HEAD"}]}}"#;
        let observations = parse_report(document, &example_scope()).unwrap();
        assert_eq!(observations.len(), 2);
        assert_eq!(
            observations[0],
            Observation::Finding {
                tool: TOOL_NAME,
                id: "f1".into(),
                class: "sql-injection".into(),
                severity: Severity::High,
                title: "SQLi".into(),
                url: "https://app.example.com/a?id=1".into(),
                evidence: "error".into(),
                references: vec!["https://cwe.mitre.org/89".into()],
                cves: Vec::new(),
                network: None,
            }
        );
        assert!(
            matches!(&observations[1], Observation::Finding { severity: Severity::Unknown, id, title, .. } if id == "info-leak" && title == "info-leak")
        );
    }

    fn cves_of(document: &str) -> Vec<String> {
        match parse_report(document, &example_scope()).unwrap().remove(0) {
            Observation::Finding { cves, .. } => cves,
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn cve_ids_come_from_nuclei_metadata_template_id_tags_and_references() {
        let classified = r#"{"scan_result":{"findings":[{"id":"f","type":"nuclei","url":"https://app.example.com/",
            "metadata":{"nuclei.cve":["cve-2021-44228"],"nuclei.template-id":"log4j-rce","nuclei.tags":["cve","rce"]}}]}}"#;
        assert_eq!(cves_of(classified), ["CVE-2021-44228"]);
        let template = r#"{"scan_result":{"findings":[{"id":"f","type":"nuclei","url":"https://app.example.com/",
            "metadata":{"nuclei.template-id":"CVE-2022-22965","nuclei.tags":["spring","cve-2022-22963"]}}]}}"#;
        assert_eq!(cves_of(template), ["CVE-2022-22965", "CVE-2022-22963"]);
        let reference = r#"{"scan_result":{"findings":[{"id":"f","type":"nuclei","url":"https://app.example.com/",
            "references":["https://nvd.nist.gov/vuln/detail/CVE-2019-11510","https://example.org/CVE-2019-11510x"]}]}}"#;
        assert_eq!(cves_of(reference), ["CVE-2019-11510"]);
    }

    #[test]
    fn odd_metadata_never_fails_the_report_and_yields_no_cves() {
        for metadata in [
            r#"null"#,
            r#"[]"#,
            r#"{"nuclei.cve":5}"#,
            r#"{"nuclei.cve":[1,{"a":2}],"nuclei.tags":"nope"}"#,
            r#"{"nuclei.cve":["CVE-21-1","XCVE-2021-1234","CVE-2021-123"]}"#,
        ] {
            let document = format!(
                r#"{{"scan_result":{{"findings":[{{"id":"f","type":"x","url":"https://app.example.com/","metadata":{metadata}}}]}}}}"#
            );
            assert!(cves_of(&document).is_empty(), "{metadata}");
        }
    }

    #[test]
    fn a_hostile_metadata_list_is_capped() {
        let ids: Vec<String> = (0..50)
            .map(|n| format!("\"CVE-2020-{:04}\"", 1000 + n))
            .collect();
        let document = format!(
            r#"{{"scan_result":{{"findings":[{{"id":"f","type":"x","url":"https://app.example.com/","metadata":{{"nuclei.cve":[{}]}}}}]}}}}"#,
            ids.join(",")
        );
        assert_eq!(cves_of(&document).len(), MAX_CVES_PER_FINDING);
    }

    #[test]
    fn empty_and_malformed_documents() {
        let scope = example_scope();
        assert!(
            parse_report(r#"{"summary":{}}"#, &scope)
                .unwrap()
                .is_empty()
        );
        assert!(parse_report(r#"{"scan_result":{"findings":null}}"#, &scope).is_err());
        assert!(parse_report("not json", &scope).is_err());
        assert!(parse_report(r#"{"scan_result":{"findings":[{"url":5}]}}"#, &scope).is_err());
    }

    #[test]
    fn evidence_is_capped() {
        let document = format!(
            r#"{{"scan_result":{{"findings":[{{"type":"x","url":"https://a.example.com/","evidence":"{}"}}]}}}}"#,
            "e".repeat(1_000_000)
        );
        let observations = parse_report(&document, &example_scope()).unwrap();
        assert!(
            matches!(&observations[0], Observation::Finding { evidence, .. } if evidence.chars().count() == MAX_EVIDENCE_CHARS)
        );
    }
}
