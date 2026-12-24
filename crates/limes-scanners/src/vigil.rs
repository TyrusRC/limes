//! vigil: the DAST scanner (it runs nuclei internally). Findings come from one JSON document on stdout.

use std::ffi::OsString;

use serde::Deserialize;

use crate::argv::Argv;
use crate::error::{ParseError, TargetError};
use crate::json::decode_document;
use crate::observation::{EngineIdentity, Observation, Severity};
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
    pub disabled_detectors: Vec<DetectorName>,
}

/// vigil detector classes (`--skip`, see `vigil scan --list-detectors`) that need a browser. The image has none, and
/// vigil reports a scan whose browser checks could not run as incomplete, which would never close a finding.
const BROWSER_DETECTORS: [&str; 4] = [
    "dom-xss",
    "dom-redirect",
    "client-proto-pollution",
    "postmessage",
];

/// How the finding types start (see [`type_slug`]) that only the detectors switched off by `--safe` and
/// [`BROWSER_DETECTORS`] report. Earlier vigil releases ran some of them, so such findings can be stored, and a scan
/// that does not mention them proves nothing about them.
const UNTESTED_TYPES: &[&str] = &[
    // Browser.
    "dom-based-cross-site-scripting",
    "dom-based-open-redirection",
    "client-side-prototype-pollution",
    "unvalidated-postmessage-origin",
    // Stores or changes data.
    "second-order",
    "stored-xss",
    "file-upload-vulnerability",
    "fileops",
    "arbitrary-file",
    "mass-assignment",
    "prototype-pollution",
    "rsc-",
    "react-server-components",
    "http-verb-tampering",
    "http-method-override-bypass",
    "apollo-federation",
    "graphql-automatic-persisted-query-bypass",
    "graphql-field-suggestion-exposes-schema",
    "graphql-incremental-delivery",
    "graphql-mutation-accepted-over-get",
    "cross-site-request-forgery",
    "csrf-token",
    "webhooksig",
    "webhook-receiver",
    // Can lock accounts or send mail.
    "weak-password-policy",
    "duplicate-user-registration",
    "default-credentials",
    "cross-user-reset-token-accepted",
    "password-reset",
    "reset-token-replay",
    "mfa-",
    "email-header-injection",
    "missing-login-rate-limiting",
    "username-enumeration",
    "account-enumeration-via-timing",
    "authentication-type-juggling-bypass",
    // Can affect other users or load the target.
    "http-request-smuggling",
    "http-2-",
    "h3-",
    "http-3-advertised",
    "target-advertises-http-3",
    "web-cache-poisoning",
    "race-condition",
    "missing-rate-limit",
    "regular-expression-denial-of-service",
    "long-password-dos",
    "long-password-denial-of-service",
    "graphql-resource-exhaustion",
    "denial-of-service",
    // Contacts third parties.
    "cloud-storage-misconfiguration",
    "dependency-confusion",
    "internal-package-manifest-exposed",
    "vulnerable-js-dependency",
    "subdomain-takeover",
    // GraphQL variants of tested types; they keep their suffix in names stored before vigil had classes.
    "command-injection-graphql",
    "code-injection-graphql",
    "sql-injection-graphql",
    "server-side-request-forgery-graphql",
];

/// Whether this pipeline never runs the detector behind a finding type, so its absence from a report means nothing.
/// Takes a class, a display text or what a definition id made of one.
pub fn is_untested_type(name: &str) -> bool {
    let slug = type_slug(name);
    UNTESTED_TYPES.iter().any(|start| slug.starts_with(start))
}

/// Lowercase words joined by single hyphens, as vigil builds its classes.
fn type_slug(name: &str) -> String {
    name.split(|character: char| !character.is_ascii_alphanumeric())
        .filter(|word| !word.is_empty())
        .collect::<Vec<_>>()
        .join("-")
        .to_ascii_lowercase()
}

/// Longer than any stage timeout.
const VIGIL_NO_OWN_TIMEOUT: &str = "720h";

/// Always `vigil scan`; `vigil serve` is never built. vigil exits 0 (clean) or 2 (findings over a threshold) on
/// success, and an incomplete scan is a success too: only the report says what was tested.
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
        // No check that stores data, locks accounts, loads the target or contacts a third party, whatever else is set.
        .flag("--safe")
        .option("--skip", BROWSER_DETECTORS.join(","))
        .option("--config", &input.config_file)
        // Never `--output-dir`: vigil then writes the report to a file and nothing to stdout.
        .flag("--json");
    for detector in &input.disabled_detectors {
        argv = argv.positional(format!("--no-{}", detector.0));
    }
    argv.build()
}

/// What vigil says about one URL it was given.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VigilTarget {
    pub url: String,
    /// Every planned check ran and the host kept answering. Only then does a missing finding mean that it is gone.
    pub is_complete: bool,
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct VigilReport {
    /// Only `Observation::Finding` values.
    pub findings: Vec<Observation>,
    /// Empty for a report without target states (before schema 1.1): it proves nothing gone.
    pub targets: Vec<VigilTarget>,
}

const COMPLETE_STATUS: &str = "complete";
const MIN_FINGERPRINT_CHARS: usize = 16;
const MAX_FINGERPRINT_CHARS: usize = 128;

#[derive(Deserialize)]
struct Report {
    targets: Option<Vec<RawTarget>>,
    scan_result: Option<ScanResult>,
}

#[derive(Deserialize)]
struct RawTarget {
    url: Option<String>,
    status: Option<String>,
}

#[derive(Deserialize)]
struct ScanResult {
    findings: Option<Vec<RawFinding>>,
}

#[derive(Deserialize)]
struct RawFinding {
    id: Option<String>,
    class: Option<String>,
    fingerprint: Option<String>,
    #[serde(rename = "type")]
    label: Option<String>,
    parameter: Option<String>,
    severity: Option<String>,
    title: Option<String>,
    url: Option<String>,
    evidence: Option<String>,
    references: Option<Vec<String>>,
    /// vigil keeps what nuclei knew about a template here (`nuclei.cve`, `nuclei.tags`, `nuclei.template-id`).
    /// Read as loose JSON: its shape belongs to vigil, so a surprise there must not fail the whole report.
    metadata: Option<serde_json::Value>,
}

/// Findings and targets whose URL is outside the scope, or that have no URL, are dropped.
pub fn parse_report(document: &str, scope: &Scope) -> Result<VigilReport, ParseError> {
    let report: Report = decode_document(document)?;
    let findings = report
        .scan_result
        .and_then(|result| result.findings)
        .unwrap_or_default();
    Ok(VigilReport {
        findings: findings
            .into_iter()
            .take(MAX_FINDINGS_PER_REPORT)
            .filter_map(|finding| observation_of(finding, scope))
            .collect(),
        targets: report
            .targets
            .unwrap_or_default()
            .into_iter()
            .filter_map(|target| {
                Some(VigilTarget {
                    url: scope.admit_url(target.url.as_deref()?)?,
                    is_complete: target.status.as_deref() == Some(COMPLETE_STATUS),
                })
            })
            .collect(),
    })
}

/// `None` when the finding has no usable fingerprint: it is then identified by its type and location, as before.
fn engine_identity(finding: &RawFinding, label: &str) -> Option<Box<EngineIdentity>> {
    let fingerprint = finding.fingerprint.as_deref()?;
    let is_valid = (MIN_FINGERPRINT_CHARS..=MAX_FINGERPRINT_CHARS).contains(&fingerprint.len())
        && fingerprint
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte));
    is_valid.then(|| {
        Box::new(EngineIdentity {
            fingerprint: fingerprint.to_owned(),
            label: label.to_owned(),
            parameter: finding
                .parameter
                .as_deref()
                .map(|parameter| clean_text(parameter, MAX_LABEL_CHARS))
                .filter(|parameter| !parameter.is_empty()),
        })
    })
}

fn observation_of(finding: RawFinding, scope: &Scope) -> Option<Observation> {
    let url = scope.admit_url(finding.url.as_deref()?)?;
    let label = clean_text(
        finding.label.as_deref().unwrap_or_default(),
        MAX_LABEL_CHARS,
    );
    let class = match clean_text(
        finding.class.as_deref().unwrap_or_default(),
        MAX_LABEL_CHARS,
    ) {
        class if class.is_empty() => label.clone(),
        class => class,
    };
    let title = match clean_text(
        finding.title.as_deref().unwrap_or_default(),
        MAX_TITLE_CHARS,
    ) {
        title if title.is_empty() && label.is_empty() => class.clone(),
        title if title.is_empty() => label.clone(),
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
        engine: engine_identity(&finding, &label),
        references: clean_list(
            finding.references.as_deref().unwrap_or_default(),
            MAX_URL_CHARS,
        ),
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
        .chain(finding.references.iter().flatten().map(String::as_str));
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
            disabled_detectors,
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
                "--safe",
                "--skip",
                "dom-xss,dom-redirect,client-proto-pollution,postmessage",
                "--config",
                "/work/secrets/vigil.yaml",
                "--json",
                "--no-sqli-time"
            ]
        );
    }

    #[test]
    fn only_a_target_vigil_calls_complete_is_complete() {
        let document = r#"{"complete":false,"targets":[
            {"url":"https://app.example.com/a?id=1","status":"complete"},
            {"url":"https://app.example.com/b","status":"incomplete","stop_reason":"time_limit"},
            {"url":"https://app.example.com/c","status":"not_scanned"},
            {"url":"https://app.example.com/d"},
            {"url":"https://evil-example.com/","status":"complete"},
            {"status":"complete"}]}"#;
        let targets = parse_report(document, &example_scope()).unwrap().targets;
        assert_eq!(
            targets
                .iter()
                .map(|target| target.is_complete)
                .collect::<Vec<_>>(),
            [true, false, false, false]
        );
    }

    #[test]
    fn class_and_fingerprint_come_from_the_engine() {
        let document = |fingerprint: &str| {
            format!(
                r#"{{"scan_result":{{"findings":[{{"class":"sql-injection","type":"SQL Injection (Error-Based)","fingerprint":"{fingerprint}","url":"https://app.example.com/a?id=1","parameter":"id"}}]}}}}"#
            )
        };
        let parse = |fingerprint: &str| match parse_report(&document(fingerprint), &example_scope())
            .unwrap()
            .findings
            .remove(0)
        {
            Observation::Finding { class, engine, .. } => (class, engine),
            other => panic!("unexpected {other:?}"),
        };
        let valid = "571e7f5f0123456789abcdef01234567";
        assert_eq!(
            parse(valid),
            (
                "sql-injection".to_owned(),
                Some(Box::new(EngineIdentity {
                    fingerprint: valid.to_owned(),
                    label: "SQL Injection (Error-Based)".to_owned(),
                    parameter: Some("id".to_owned()),
                }))
            )
        );
        for bad in [
            "",
            "abc",
            "571E7F5F0123456789ABCDEF01234567",
            &"a".repeat(200),
        ] {
            assert_eq!(parse(bad).1, None, "{bad}");
        }
    }

    #[test]
    fn types_of_switched_off_detectors_are_recognised_in_every_spelling() {
        for name in [
            "dom-based-cross-site-scripting",
            "DOM-Based Cross-Site Scripting (XSS)",
            "cross-site_request_forgery__missing_origin_check_",
            "Vulnerable JS Dependency (CVE-2020-11022)",
            "fileops_read",
        ] {
            assert!(is_untested_type(name), "{name}");
        }
        for name in [
            "sql-injection",
            "cross-site_scripting__xss_",
            "missing-security-header",
            "client-side-template-injection",
            "",
        ] {
            assert!(!is_untested_type(name), "{name}");
        }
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
        let observations = parse_report(document, &example_scope()).unwrap().findings;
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
                engine: None,
            }
        );
        assert!(
            matches!(&observations[1], Observation::Finding { severity: Severity::Unknown, id, title, .. } if id == "info-leak" && title == "info-leak")
        );
    }

    fn cves_of(document: &str) -> Vec<String> {
        match parse_report(document, &example_scope())
            .unwrap()
            .findings
            .remove(0)
        {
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
        for empty in [
            r#"{"summary":{}}"#,
            r#"{"targets":null,"scan_result":{"findings":null}}"#,
        ] {
            assert_eq!(parse_report(empty, &scope).unwrap(), VigilReport::default());
        }
        assert!(parse_report("not json", &scope).is_err());
        assert!(parse_report(r#"{"scan_result":{"findings":[{"url":5}]}}"#, &scope).is_err());
    }

    #[test]
    fn evidence_is_capped() {
        let document = format!(
            r#"{{"scan_result":{{"findings":[{{"type":"x","url":"https://a.example.com/","evidence":"{}"}}]}}}}"#,
            "e".repeat(1_000_000)
        );
        let observations = parse_report(&document, &example_scope()).unwrap().findings;
        assert!(
            matches!(&observations[0], Observation::Finding { evidence, .. } if evidence.chars().count() == MAX_EVIDENCE_CHARS)
        );
    }
}
