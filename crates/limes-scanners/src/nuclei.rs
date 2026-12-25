//! nuclei: signed templates for known CVEs, exposed files and technology fingerprints against probed web services, and
//! signed `dns` and `ssl` templates against the names and TLS services of the target. One run is one protocol.
//! Findings are JSON lines on stdout; the error log says which templates and hosts were not tested to the end.

use std::collections::BTreeSet;
use std::ffi::OsString;
use std::path::Path;

use serde::Deserialize;
use serde_json::Value;

use crate::argv::Argv;
use crate::error::ParseError;
use crate::json::{check_document_size, decode_line};
use crate::observation::{Observation, Severity};
use crate::sanitize::{
    MAX_EVIDENCE_CHARS, MAX_LABEL_CHARS, MAX_TITLE_CHARS, MAX_URL_CHARS, clean_list, clean_text,
};
use crate::scope::Scope;
use crate::target::{FilePath, url_host};

pub const TOOL_NAME: &str = "nuclei";
/// The part of the template bundle a standard scan runs.
pub const TEMPLATE_SUBDIRECTORIES: [&str; 3] = ["http/cves", "http/exposures", "http/technologies"];
/// The subdirectory whose matches are inventory (a technology fingerprint), not a finding.
const TECHNOLOGIES_SUBDIRECTORY: &str = "http/technologies/";
/// Templates with one of these tags never run: they flood or fuzz, log in with default credentials, or change or run
/// something on the target. The image build drops them too (`scripts/intrusive-templates.awk`), with those only their
/// requests give away and those named in `scripts/denied-templates.txt`.
pub const EXCLUDED_TAGS: [&str; 18] = [
    "dos",
    "fuzz",
    "intrusive",
    // A typo that upstream templates carry.
    "instrusive",
    "bruteforce",
    "brute-force",
    "default-login",
    "rce",
    "cmdi",
    "code-injection",
    "ssti",
    "deserialization",
    "fileupload",
    "file-upload",
    "smuggling",
    "desync",
    "prototype-pollution",
    "creds-stuffing",
];
/// The id list the image build uses, embedded so that a bundle built without it still runs none of these.
const DENIED_TEMPLATES: &str = include_str!("../../../scripts/denied-templates.txt");
/// The reviewed templates with side effects, one `id path` per line. The image build puts each in `gated/`, outside
/// every directory a level runs; the worker names one only after recording that it is about to run it.
const GATED_TEMPLATES: &str = include_str!("../../../scripts/gated-templates.txt");
pub const GATED_DIRECTORY: &str = "gated";
/// The one excluded tag a gated run lifts.
const GATED_TAG: &str = "default-login";
const CONCURRENCY: u32 = 10;
/// Errors after which nuclei stops testing a host.
const MAX_HOST_ERRORS: usize = 30;
/// nuclei drops a host at once after an error of this kind.
const PERMANENT_ERROR: &str = "network-permanent-error";
/// Flags that run code, drive a browser, fuzz, contact third parties, upload, update or widen what is tested. They
/// must never be built.
pub const FORBIDDEN_FLAGS: [&str; 26] = [
    "-headless",
    "-code",
    "-file",
    "-dast",
    "-fuzz",
    "-itags",
    "-include-tags",
    "-it",
    "-include-templates",
    "-ev",
    "-env-vars",
    "-esc",
    "-lfa",
    "-iserver",
    "-interactsh-server",
    "-fr",
    "-fhr",
    "-sa",
    "-up",
    "-ut",
    "-ai",
    "-pd",
    "-pdu",
    "-cup",
    "-dashboard",
    "-cloud-upload",
];

#[derive(Debug, Clone)]
pub struct NucleiInput {
    /// `http`, `dns`, `ssl` or `tcp`.
    pub protocol: &'static str,
    /// One target per line: a service URL (`http`), a host name (`dns`) or a `host:port` (`ssl`, `tcp`).
    pub urls_file: FilePath,
    /// The read-only template bundle. nuclei also resolves payload files against it.
    pub templates_dir: FilePath,
    /// The subdirectories of the bundle to run.
    pub directories: Vec<String>,
    /// Only templates of these severities; empty means all.
    pub severities: Vec<String>,
    /// Only templates with one of these tags; empty means all. It only narrows: excluded tags stay excluded.
    pub tags: Vec<String>,
    /// Where nuclei writes one JSON line per failed request (see [`parse_errors`]).
    pub error_log: FilePath,
    /// Resolver addresses, one per line; without it nuclei asks public resolvers.
    pub resolvers_file: Option<FilePath>,
    /// `Name: value` lines. They can be secrets, so this is a `0600` file and never inline.
    pub headers_file: Option<FilePath>,
    /// Requests per second over the whole run.
    pub rate: u32,
    /// Run only this template of [`gated_ids`], instead of `directories`.
    pub gated: Option<&'static str>,
    /// The out-of-band server for templates that wait for a callback; without it they do not run (`-ni`).
    pub oob: Option<OobArgs>,
}

/// The project's own out-of-band (interactsh) server.
#[derive(Debug, Clone)]
pub struct OobArgs {
    pub server: String,
    /// A `0600` configuration file with the server's token, which must not be in the argument vector.
    pub config_file: Option<FilePath>,
}

/// The ids of the templates with side effects that a maximum scan may run, once per service.
pub fn gated_ids() -> impl Iterator<Item = &'static str> {
    GATED_TEMPLATES
        .lines()
        .filter_map(|line| line.split('#').next())
        .filter_map(|line| line.split_whitespace().next())
}

fn denied_ids() -> impl Iterator<Item = &'static str> {
    DENIED_TEMPLATES
        .lines()
        .filter_map(|line| line.split('#').next())
        .map(str::trim)
        .filter(|id| !id.is_empty())
}

pub fn build_argv(input: &NucleiInput) -> Vec<OsString> {
    let mut argv = Argv::new().option("-l", &input.urls_file);
    if let Some(id) = input.gated {
        let file = format!("{}/{GATED_DIRECTORY}/{id}.yaml", input.templates_dir);
        // A retried login is a second attempt against the account.
        argv = argv.option("-t", file).option("-retries", 0);
    } else {
        for part in &input.directories {
            argv = argv.option("-t", format!("{}/{part}", input.templates_dir));
        }
    }
    let excluded: Vec<&str> = EXCLUDED_TAGS
        .into_iter()
        .filter(|tag| input.gated.is_none() || *tag != GATED_TAG)
        .collect();
    let list = |values: &[String]| (!values.is_empty()).then(|| values.join(","));
    // A gated run tries one login and waits for no callback.
    let oob = input.oob.as_ref().filter(|_| input.gated.is_none());
    argv.option_if_some("-s", list(&input.severities).as_ref())
        .option_if_some("-tags", list(&input.tags).as_ref())
        .option("-ud", &input.templates_dir)
        .flag("-duc")
        .flag_if(oob.is_none(), "-ni")
        .flag("-dut")
        .flag("-dr")
        // Without clustering every failed request in the error log names the template it belongs to.
        .flag("-dc")
        .flag("-lna")
        .option("-pt", input.protocol)
        .option("-etags", excluded.join(","))
        .option("-eid", denied_ids().collect::<Vec<_>>().join(","))
        .option("-rl", input.rate)
        .option("-c", CONCURRENCY)
        .option("-mhe", MAX_HOST_ERRORS)
        .flag("-jsonl")
        .flag("-or")
        .flag("-ot")
        .flag("-nc")
        .flag("-no-stdin")
        .option("-elog", &input.error_log)
        .option_if_some("-r", input.resolvers_file.as_ref())
        .option_if_some("-H", input.headers_file.as_ref())
        .option_if_some("-iserver", oob.map(|oob| &oob.server))
        .option_if_some("-config", oob.and_then(|oob| oob.config_file.as_ref()))
        .build()
}

/// What of a template decides whether a selection runs it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TemplateInfo {
    pub id: String,
    /// Lower case; `unknown` when the template states none.
    pub severity: String,
    /// Lower case.
    pub tags: Vec<String>,
    /// It asks for a TLS version or cipher suite, which a server may rightly refuse.
    pub constrains_handshake: bool,
}

/// The top-level keys under which a template makes requests.
const PROTOCOL_KEYS: [&str; 11] = [
    "http",
    "requests",
    "dns",
    "ssl",
    "tcp",
    "network",
    "code",
    "javascript",
    "headless",
    "file",
    "websocket",
];

/// A template that nuclei really runs when selected, or `None` when it skips it (excluded tag or id, no signature) or it
/// can never match (it waits for an out-of-band callback, which `-ni` switches off). When in doubt it is `None`:
/// the ids are used to prove that something was looked for.
pub fn runnable_template(template: &str, protocol: &str) -> Option<TemplateInfo> {
    let value_of = |prefix: &str| {
        template
            .lines()
            .find_map(|line| line.strip_prefix(prefix))
            .map(|value| value.trim().trim_matches(['"', '\'']))
            .filter(|value| !value.is_empty())
    };
    let id = value_of("id:").filter(|id| {
        is_template_id(id) && !denied_ids().any(|denied| denied.eq_ignore_ascii_case(id))
    })?;
    let tags: Vec<String> = value_of("  tags:")?
        .split(',')
        .map(|tag| tag.trim().to_ascii_lowercase())
        .collect();
    let has_excluded_tag = tags.iter().any(|tag| EXCLUDED_TAGS.contains(&tag.as_str()));
    // A template that also speaks another protocol is not one of this protocol's.
    let mut spoken = template
        .lines()
        .filter_map(|line| line.split_once(':'))
        .map(|(key, _)| key)
        .filter(|key| PROTOCOL_KEYS.contains(key));
    let is_signed = spoken.clone().any(|key| key == protocol)
        && spoken.all(|key| key == protocol)
        && template.lines().any(|line| line.starts_with("# digest:"));
    (is_signed && !has_excluded_tag && !template.contains("interactsh")).then(|| TemplateInfo {
        id: id.to_owned(),
        severity: value_of("  severity:")
            .unwrap_or("unknown")
            .to_ascii_lowercase(),
        tags,
        constrains_handshake: template.lines().any(|line| {
            let line = line.trim_start().trim_start_matches("- ");
            ["min_version:", "max_version:", "cipher_suites:"]
                .iter()
                .any(|key| line.starts_with(key))
        }),
    })
}

fn is_template_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= MAX_LABEL_CHARS
        && id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
}

#[derive(Deserialize)]
struct RawFinding {
    /// The protocol of the request that matched; absent means `http`.
    #[serde(rename = "type", default)]
    protocol: Option<String>,
    /// For `dns`, the name nuclei was given: `matched-at` is the name it asked, which can be one below it.
    #[serde(default)]
    host: Option<String>,
    #[serde(rename = "template-id")]
    template_id: String,
    /// The template's path inside the bundle, for example `http/technologies/wordpress-detect.yaml`: which
    /// subdirectory a match came from, the only thing that tells a technology fingerprint from a CVE or exposure.
    template: String,
    #[serde(rename = "matched-at")]
    matched_at: String,
    #[serde(rename = "matcher-name")]
    matcher_name: Option<String>,
    #[serde(rename = "extracted-results", default)]
    extracted: Option<Vec<String>>,
    info: RawInfo,
}

#[derive(Deserialize)]
struct RawInfo {
    name: Option<String>,
    severity: Option<String>,
    /// A string or a list.
    reference: Option<Value>,
    classification: Option<RawClassification>,
    metadata: Option<RawMetadata>,
}

#[derive(Deserialize)]
struct RawMetadata {
    /// The template's own, short, lower-case name of the technology (its `cpe`/`shodan-query` vendor-product
    /// label). Only about four in ten `http/technologies` templates carry it.
    product: Option<String>,
}

#[derive(Deserialize)]
struct RawClassification {
    /// A string or a list.
    #[serde(rename = "cve-id")]
    cve_id: Option<Value>,
}

/// One finding per line. A line that is not a complete finding fails the whole report: it means truncated output.
/// Findings outside the scope are dropped.
pub fn parse_report(document: &str, scope: &Scope) -> Result<Vec<Observation>, ParseError> {
    check_document_size(document)?;
    let mut findings = Vec::new();
    for line in document.lines() {
        let Some(finding) = decode_line::<RawFinding>(line)? else {
            continue;
        };
        if !is_template_id(&finding.template_id) {
            return Err(ParseError::InvalidValue("template-id"));
        }
        findings.extend(observation_of(finding, scope));
    }
    Ok(findings)
}

/// Where a match is, as a URL: `http(s)://...`, `dns://host` or `ssl://host:port`. `None` when the host is not in
/// scope.
fn location_of(finding: &RawFinding, scope: &Scope) -> Option<String> {
    let in_scope = |host: &str| scope.admit_host(host).ok().flatten();
    match finding.protocol.as_deref() {
        Some("dns") => Some(format!("dns://{}", in_scope(finding.host.as_deref()?)?)),
        Some(protocol @ ("ssl" | "tcp")) => {
            // A network template that speaks TLS reports its address as `tls://host:port`.
            let address = finding.matched_at.split("://").last()?;
            let (host, port) = address.rsplit_once(':')?;
            let port: u16 = port.parse().ok().filter(|port| *port != 0)?;
            Some(format!("{protocol}://{}:{port}", in_scope(host)?))
        }
        _ => scope.admit_url(&finding.matched_at),
    }
}

fn observation_of(finding: RawFinding, scope: &Scope) -> Option<Observation> {
    let url = location_of(&finding, scope)?;
    if finding.template.starts_with(TECHNOLOGIES_SUBDIRECTORY) {
        // The templates' own `product` metadata is the closest to a clean, canonical name, but fewer than half
        // carry it; the template id is the one field every template has, and this codebase already treats it as a
        // stable identifier (see the title fallback below). Neither is guaranteed to match the Wappalyzer-style
        // names httpx reports, so the merge on ingest only dedups what happens to agree, case-insensitively.
        let name = finding
            .info
            .metadata
            .and_then(|metadata| metadata.product)
            .filter(|product| !product.trim().is_empty())
            .unwrap_or(finding.template_id);
        return Some(Observation::Technology {
            url,
            name: clean_text(&name, MAX_LABEL_CHARS),
        });
    }
    let title = match clean_text(
        finding.info.name.as_deref().unwrap_or_default(),
        MAX_TITLE_CHARS,
    ) {
        title if title.is_empty() => finding.template_id.clone(),
        title => title,
    };
    // What an exposure template extracts can be the secret itself. Only CVE templates, which extract versions and
    // the like, have it stored.
    let extracted = finding
        .extracted
        .filter(|_| finding.template_id.starts_with("CVE-"))
        .unwrap_or_default();
    let evidence: Vec<String> = finding.matcher_name.into_iter().chain(extracted).collect();
    let cve_ids = finding
        .info
        .classification
        .and_then(|classification| classification.cve_id);
    Some(Observation::Finding {
        tool: TOOL_NAME,
        class: finding.template_id.clone(),
        id: finding.template_id,
        severity: Severity::from_label(finding.info.severity.as_deref().unwrap_or_default()),
        title,
        url,
        evidence: clean_text(&evidence.join("; "), MAX_EVIDENCE_CHARS),
        references: clean_list(&strings_of(finding.info.reference), MAX_URL_CHARS),
        cves: clean_list(&strings_of(cve_ids), MAX_LABEL_CHARS)
            .into_iter()
            .map(|id| id.to_ascii_uppercase())
            .collect(),
        network: None,
        engine: None,
    })
}

fn strings_of(value: Option<Value>) -> Vec<String> {
    match value {
        Some(Value::String(text)) => vec![text],
        Some(Value::Array(items)) => items
            .into_iter()
            .filter_map(|item| item.as_str().map(str::to_owned))
            .collect(),
        _ => Vec::new(),
    }
}

/// What a finished run did not test to the end. Services are `host:port` (`http`), `dns://host` or `ssl://host:port`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NucleiErrors {
    /// Services nuclei may have stopped testing: later templates were skipped without a trace.
    pub given_up: BTreeSet<String>,
    /// (service, template id) pairs with a failed request.
    pub failed: BTreeSet<(String, String)>,
    /// An entry could not be read or attributed, so nothing about the run is certain.
    pub unattributed: bool,
}

#[derive(Deserialize)]
struct RawError {
    #[serde(rename = "type")]
    protocol: Option<String>,
    template: Option<String>,
    input: Option<String>,
    address: Option<String>,
    kind: Option<String>,
    error: Option<String>,
}

/// Reads the `-elog` file. It never fails: an entry it cannot use sets `unattributed`.
pub fn parse_errors(log: &str) -> NucleiErrors {
    let mut errors = NucleiErrors::default();
    let mut counts: std::collections::BTreeMap<String, usize> = std::collections::BTreeMap::new();
    for line in log.lines() {
        let entry = match decode_line::<RawError>(line) {
            Ok(Some(entry)) => entry,
            Ok(None) => continue,
            Err(_) => {
                errors.unattributed = true;
                continue;
            }
        };
        let protocol = entry.protocol.as_deref();
        // A network template that also tries TLS gets this from every plain service: the server's answer, not a
        // failure.
        if protocol == Some("tcp")
            && entry
                .error
                .as_deref()
                .is_some_and(|error| error.starts_with("tls: first record does not look like"))
        {
            continue;
        }
        let services = services_of(protocol, entry.input.as_deref(), entry.address.as_deref());
        // The path of the template, or for some protocols only its id.
        let template = entry
            .template
            .as_deref()
            .and_then(|path| Path::new(path).file_name()?.to_str())
            .map(|name| name.strip_suffix(".yaml").unwrap_or(name))
            .filter(|id| is_template_id(id));
        let (Some(template), false) = (template, services.is_empty()) else {
            errors.unattributed = true;
            continue;
        };
        for service in services {
            let count = counts.entry(service.clone()).or_default();
            *count += 1;
            // nuclei only drops web hosts. A name that does not exist is an error for every dns query of it, and a
            // server that refuses old TLS versions is one for every probe of them.
            if (*count >= MAX_HOST_ERRORS && !matches!(protocol, Some("dns" | "ssl")))
                || entry.kind.as_deref() == Some(PERMANENT_ERROR)
            {
                errors.given_up.insert(service.clone());
            }
            errors.failed.insert((service, template.to_owned()));
        }
    }
    errors
}

/// The services an error entry is about; empty when it cannot be told.
fn services_of(
    protocol: Option<&str>,
    input: Option<&str>,
    address: Option<&str>,
) -> BTreeSet<String> {
    let input = input.map(str::to_ascii_lowercase);
    let address = address.map(str::to_ascii_lowercase);
    let is_host_port = |text: &String| {
        !text.contains('/')
            && text
                .rsplit_once(':')
                .is_some_and(|(host, port)| !host.is_empty() && port.parse::<u16>().is_ok())
    };
    match protocol {
        Some("dns") => input
            .filter(|name| !name.is_empty() && !name.contains([':', '/']))
            .map(|name| format!("dns://{name}"))
            .into_iter()
            .collect(),
        Some(protocol @ ("ssl" | "tcp")) => {
            let Some(input) = input.filter(is_host_port) else {
                return BTreeSet::new();
            };
            std::iter::once(input)
                .chain(address.filter(is_host_port))
                .map(|service| format!("{protocol}://{service}"))
                .collect()
        }
        // The request can go to another port than the dialled address says, so both are blamed.
        _ => input
            .as_deref()
            .and_then(service_of)
            .into_iter()
            .chain(address)
            .filter(|service| !service.is_empty())
            .collect(),
    }
}

/// `host:port` of an `http(s)` URL, lower case, with the scheme's default port filled in.
fn service_of(url: &str) -> Option<String> {
    let host = url_host(url)?.to_ascii_lowercase();
    let (scheme, rest) = url.split_once("://")?;
    let authority = rest.split(['/', '?', '#']).next()?;
    let port = authority
        .rsplit_once(':')
        .map(|(_, port)| port)
        .filter(|port| !port.is_empty() && port.bytes().all(|byte| byte.is_ascii_digit()))
        .unwrap_or(if scheme.eq_ignore_ascii_case("https") {
            "443"
        } else {
            "80"
        });
    Some(format!("{host}:{port}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::argv::argv_strings;
    use crate::scope::tests::example_scope;

    fn path(text: &str) -> FilePath {
        FilePath::parse(Path::new(text)).unwrap()
    }

    fn input() -> NucleiInput {
        NucleiInput {
            protocol: "http",
            urls_file: path("/work/urls.txt"),
            templates_dir: path("/opt/templates"),
            directories: TEMPLATE_SUBDIRECTORIES.map(str::to_owned).to_vec(),
            severities: Vec::new(),
            tags: Vec::new(),
            error_log: path("/work/errors.jsonl"),
            resolvers_file: Some(path("/work/resolvers.txt")),
            headers_file: Some(path("/work/secrets/nuclei-headers")),
            rate: 50,
            gated: None,
            oob: None,
        }
    }

    #[test]
    fn a_gated_run_takes_one_template_and_lifts_only_the_default_login_tag() {
        let id = gated_ids().next().unwrap();
        let argv: Vec<String> = build_argv(&NucleiInput {
            gated: Some(id),
            ..input()
        })
        .into_iter()
        .map(|argument| argument.into_string().unwrap())
        .collect();
        let after = |flag: &str| {
            let at = argv.iter().position(|argument| argument == flag).unwrap();
            argv[at + 1].clone()
        };
        assert_eq!(argv.iter().filter(|argument| *argument == "-t").count(), 1);
        assert_eq!(after("-t"), format!("/opt/templates/gated/{id}.yaml"));
        assert_eq!(after("-retries"), "0");
        let excluded = after("-etags");
        assert!(!excluded.split(',').any(|tag| tag == "default-login"));
        assert_eq!(excluded.split(',').count(), EXCLUDED_TAGS.len() - 1);
        // The list never lifts an exclusion by id, and no level's directories hold these.
        assert!(gated_ids().all(|id| !denied_ids().any(|denied| denied.eq_ignore_ascii_case(id))));
        assert!(!TEMPLATE_SUBDIRECTORIES.contains(&GATED_DIRECTORY));
    }

    #[test]
    fn argv_is_exact() {
        let eid = denied_ids().collect::<Vec<_>>().join(",");
        assert!(eid.starts_with("CVE-2022-22965,spring4shell-"), "{eid}");
        assert!(!eid.contains(['#', ' ', '\n']), "{eid}");
        let expected = [
            "-l",
            "/work/urls.txt",
            "-t",
            "/opt/templates/http/cves",
            "-t",
            "/opt/templates/http/exposures",
            "-t",
            "/opt/templates/http/technologies",
            "-ud",
            "/opt/templates",
            "-duc",
            "-ni",
            "-dut",
            "-dr",
            "-dc",
            "-lna",
            "-pt",
            "http",
            "-etags",
            "dos,fuzz,intrusive,instrusive,bruteforce,brute-force,default-login,rce,cmdi,code-injection,ssti,deserialization,\
             fileupload,file-upload,smuggling,desync,prototype-pollution,creds-stuffing",
            "-eid",
            &eid,
            "-rl",
            "50",
            "-c",
            "10",
            "-mhe",
            "30",
            "-jsonl",
            "-or",
            "-ot",
            "-nc",
            "-no-stdin",
            "-elog",
            "/work/errors.jsonl",
            "-r",
            "/work/resolvers.txt",
            "-H",
            "/work/secrets/nuclei-headers",
        ];
        assert_eq!(argv_strings(&build_argv(&input())), expected);
        let plain = NucleiInput {
            resolvers_file: None,
            headers_file: None,
            ..input()
        };
        assert_eq!(argv_strings(&build_argv(&plain)), expected[..35]);
    }

    #[test]
    fn forbidden_flags_never_appear() {
        let argv = build_argv(&input());
        for argument in argv_strings(&argv) {
            let single_dash = argument.replacen("--", "-", 1);
            assert!(
                !FORBIDDEN_FLAGS.contains(&single_dash.as_str()),
                "{argument}"
            );
        }
    }

    fn id_of(template: &str) -> Option<String> {
        runnable_template(template, "http").map(|found| found.id)
    }

    #[test]
    fn a_selection_only_narrows() {
        let built = build_argv(&NucleiInput {
            severities: vec!["critical".into(), "high".into()],
            tags: vec!["wordpress".into()],
            ..input()
        });
        let argv = argv_strings(&built);
        let joined = argv.join(" ");
        assert!(
            joined.contains("-s critical,high -tags wordpress -ud"),
            "{joined}"
        );
        assert!(joined.contains("-etags dos,fuzz,intrusive,"), "{joined}");
        assert!(
            argv.iter()
                .all(|part| !FORBIDDEN_FLAGS.iter().any(|flag| part == flag))
        );
    }

    #[test]
    fn an_oob_server_replaces_no_interactsh_but_never_for_a_gated_run() {
        let oob = OobArgs {
            server: "https://oob.example.com".to_owned(),
            config_file: Some(FilePath::parse(Path::new("/work/secrets/nuclei-oob")).unwrap()),
        };
        let argv = build_argv(&NucleiInput {
            oob: Some(oob.clone()),
            ..input()
        });
        let built = argv_strings(&argv);
        assert!(!built.contains(&"-ni"));
        let joined = built.join(" ");
        assert!(
            joined.ends_with("-iserver https://oob.example.com -config /work/secrets/nuclei-oob"),
            "{joined}"
        );
        let argv = build_argv(&NucleiInput {
            oob: Some(oob),
            gated: gated_ids().next(),
            ..input()
        });
        let gated = argv_strings(&argv);
        assert!(gated.contains(&"-ni") && !gated.contains(&"-iserver"));
    }

    const TEMPLATE: &str = "id: CVE-2021-1\n\ninfo:\n  name: x\n  tags: cve,xss\n\nhttp:\n  - method: GET\n# digest: 4a0a\n";

    #[test]
    fn only_templates_that_really_run_count() {
        assert_eq!(id_of(TEMPLATE).as_deref(), Some("CVE-2021-1"));
        assert_eq!(
            id_of(&TEMPLATE.replace("id: CVE-2021-1", "id: 'CVE-2021-1'")).as_deref(),
            Some("CVE-2021-1")
        );
        for (from, to) in [
            ("cve,xss", "cve, DoS"),
            ("cve,xss", "cve,rce"),
            ("cve,xss", "intrusive,cve"),
            ("  tags: cve,xss\n", ""),
            ("  tags: cve,xss\n", "  tags:\n    - cve\n"),
            ("# digest: 4a0a\n", ""),
            ("method: GET", "raw: '{{interactsh-url}}'"),
            ("http:", "code:"),
            ("CVE-2021-1", "../x"),
            ("CVE-2021-1", "CVE-2024-5276"),
            ("CVE-2021-1", "cve-2018-19410"),
            ("cve,xss", "cve,instrusive"),
        ] {
            let changed = TEMPLATE.replace(from, to);
            assert_ne!(changed, TEMPLATE);
            assert_eq!(id_of(&changed), None, "{to}");
        }
    }

    #[test]
    fn a_template_counts_only_for_its_own_protocol() {
        for protocol in ["dns", "ssl"] {
            let template = TEMPLATE.replace("http:", &format!("{protocol}:"));
            assert!(runnable_template(&template, protocol).is_some());
            assert!(runnable_template(&template, "http").is_none());
            assert!(runnable_template(TEMPLATE, protocol).is_none());
            let mixed = template.replace("# digest", "tcp:\n  - host:\n# digest");
            assert!(runnable_template(&mixed, protocol).is_none());
        }
    }

    #[test]
    fn network_matches_and_errors_name_the_port() {
        let line = |matched_at: &str| {
            format!(
                r#"{{"template-id":"t","template":"network/6379/t.yaml","type":"tcp","info":{{"name":"n","severity":"high"}},"matched-at":"{matched_at}"}}"#
            )
        };
        for matched_at in ["a.example.com:6379", "tls://a.example.com:6379"] {
            let found = parse_report(&line(matched_at), &example_scope()).unwrap();
            assert!(
                matches!(&found[..], [Observation::Finding { url, .. }] if url == "tcp://a.example.com:6379"),
                "{matched_at}: {found:?}"
            );
        }
        let entry = |error: &str| {
            format!(
                r#"{{"template":"t.yaml","type":"tcp","input":"a.example.com:6379","address":"a.example.com:6379","error":"{error}"}}"#
            )
        };
        // A check that also tries TLS against a plain service has not failed.
        let plain = parse_errors(&entry(
            "tls: first record does not look like a TLS handshake",
        ));
        assert_eq!(plain, NucleiErrors::default());
        let reset = parse_errors(&entry("connection reset"));
        assert!(
            reset
                .failed
                .contains(&("tcp://a.example.com:6379".to_owned(), "t".to_owned()))
        );
    }

    #[test]
    fn dns_and_ssl_matches_are_located_on_their_target() {
        let scope = example_scope();
        let line = |protocol: &str, host: &str, matched_at: &str| {
            format!(
                r#"{{"template-id":"t","template":"{protocol}/t.yaml","type":"{protocol}","host":"{host}","info":{{"name":"n","severity":"info"}},"matched-at":"{matched_at}"}}"#
            )
        };
        let url = |line: String| match parse_report(&line, &scope).unwrap().pop() {
            Some(Observation::Finding { url, .. }) => Some(url),
            _ => None,
        };
        assert_eq!(
            url(line("dns", "a.example.com", "_dmarc.a.example.com")).as_deref(),
            Some("dns://a.example.com")
        );
        assert_eq!(
            url(line("ssl", "a.example.com", "a.example.com:8443")).as_deref(),
            Some("ssl://a.example.com:8443")
        );
        for outside in [
            line("dns", "evil-example.com", "a.example.com"),
            line("ssl", "a.example.com", "evil-example.com:443"),
            line("ssl", "a.example.com", "a.example.com"),
            line("ssl", "a.example.com", "a.example.com:0"),
        ] {
            assert_eq!(url(outside.clone()), None, "{outside}");
        }
    }

    #[test]
    fn dns_and_ssl_errors_name_their_own_services() {
        let entry = |protocol: &str, template: &str, input: &str, address: &str| {
            format!(
                r#"{{"template":"{template}","type":"{protocol}","input":"{input}","address":"{address}","error":"e","kind":"unknown-error"}}"#
            )
        };
        let dns = entry(
            "dns",
            "/t/dns/dmarc-detect.yaml",
            "a.example.com",
            "a.example.com:",
        );
        let errors = parse_errors(&vec![dns; MAX_HOST_ERRORS * 2].join("\n"));
        assert_eq!(
            errors.failed.iter().cloned().collect::<Vec<_>>(),
            [("dns://a.example.com".to_owned(), "dmarc-detect".to_owned())]
        );
        assert!(errors.given_up.is_empty() && !errors.unattributed);
        let ssl = entry(
            "ssl",
            "expired-ssl",
            "a.example.com:443",
            "a.example.com:443",
        );
        let errors = parse_errors(&ssl);
        assert_eq!(
            errors.failed.iter().cloned().collect::<Vec<_>>(),
            [(
                "ssl://a.example.com:443".to_owned(),
                "expired-ssl".to_owned()
            )]
        );
        for bad in [
            entry("dns", "x", "", ""),
            entry("ssl", "x", "a.example.com", ""),
        ] {
            assert!(parse_errors(&bad).unattributed, "{bad}");
        }
    }

    fn line(template: &str, url: &str, classification: &str) -> String {
        format!(
            r#"{{"template-id":"{template}","template":"http/cves/{template}.yaml","info":{{"name":"N\u202eame","severity":"critical","reference":["https://nvd.nist.gov/vuln/detail/CVE-1999-0001"],"classification":{classification}}},"matcher-name":"m","extracted-results":["1.2"],"matched-at":"{url}","curl-command":"curl -H 'X: secret'"}}"#
        )
    }

    #[test]
    fn findings_are_mapped_cleaned_and_scoped() {
        let document = [
            line(
                "CVE-2021-41773",
                "https://app.example.com/a?x=1",
                r#"{"cve-id":["cve-2021-41773"]}"#,
            ),
            line("CVE-2020-1", "https://evil-example.com/", "null"),
            String::new(),
            line("CVE-2020-2", "http://example.com:8080/", "null"),
            line(
                "panel",
                "http://example.com/",
                r#"{"cve-id":"CVE-2020-5555"}"#,
            ),
        ]
        .join("\n");
        let found = parse_report(&document, &example_scope()).unwrap();
        assert_eq!(found.len(), 3);
        assert_eq!(
            found[0],
            Observation::Finding {
                tool: TOOL_NAME,
                id: "CVE-2021-41773".into(),
                class: "CVE-2021-41773".into(),
                severity: Severity::Critical,
                title: "Name".into(),
                url: "https://app.example.com/a?x=1".into(),
                evidence: "m; 1.2".into(),
                references: vec!["https://nvd.nist.gov/vuln/detail/CVE-1999-0001".into()],
                cves: vec!["CVE-2021-41773".into()],
                network: None,
                engine: None,
            }
        );
        // A reference names a related CVE, never the finding's own.
        assert!(matches!(&found[1], Observation::Finding { cves, .. } if cves.is_empty()));
        assert!(
            matches!(&found[2], Observation::Finding { cves, .. } if cves == &["CVE-2020-5555"])
        );
    }

    #[test]
    fn malformed_or_truncated_output_fails_the_report() {
        let scope = example_scope();
        let good = line("CVE-2020-1", "https://example.com/", "null");
        assert!(parse_report("", &scope).unwrap().is_empty());
        for bad in [
            format!("{good}\n{}", &good[..good.len() / 2]),
            format!("{good}\nnot json"),
            r#"{"template-id":"x"}"#.to_owned(),
            line("../x", "https://example.com/", "null"),
        ] {
            assert!(parse_report(&bad, &scope).is_err(), "{bad}");
        }
    }

    fn error(template: &str, input: &str, address: &str, kind: &str) -> String {
        format!(
            r#"{{"template":"/opt/t/http/cves/2020/{template}.yaml","type":"http","input":"{input}","address":"{address}","error":"e","kind":"{kind}"}}"#
        )
    }

    #[test]
    fn errors_name_the_template_and_the_service() {
        let errors = parse_errors(&error(
            "CVE-2020-1",
            "https://A.example.com/x:y",
            "a.example.com:443",
            "unknown-error",
        ));
        assert_eq!(
            errors.failed.iter().cloned().collect::<Vec<_>>(),
            [("a.example.com:443".to_owned(), "CVE-2020-1".to_owned())]
        );
        assert!(errors.given_up.is_empty() && !errors.unattributed);
        assert_eq!(parse_errors(""), NucleiErrors::default());
    }

    #[test]
    fn a_host_nuclei_gave_up_on_is_reported() {
        let refused = error(
            "CVE-2020-1",
            "http://a.example.com:81/",
            "a.example.com:81",
            PERMANENT_ERROR,
        );
        assert!(parse_errors(&refused).given_up.contains("a.example.com:81"));
        let slow = error(
            "CVE-2020-1",
            "http://a.example.com/",
            "a.example.com:80",
            "network-temporary-error",
        );
        let lines = |count: usize| vec![slow.clone(); count].join("\n");
        assert!(
            parse_errors(&lines(MAX_HOST_ERRORS - 1))
                .given_up
                .is_empty()
        );
        assert!(
            parse_errors(&lines(MAX_HOST_ERRORS))
                .given_up
                .contains("a.example.com:80")
        );
    }

    #[test]
    fn an_unusable_error_entry_makes_the_run_uncertain() {
        for bad in [
            "not json",
            "{}",
            r#"{"template":"x.yaml"}"#,
            r#"{"input":"http://a.example.com/"}"#,
        ] {
            assert!(parse_errors(bad).unattributed, "{bad}");
        }
    }

    #[test]
    fn what_an_exposure_template_extracts_is_not_kept() {
        let scope = example_scope();
        let line = |id: &str| {
            format!(
                r#"{{"template-id":"{id}","template":"http/exposures/{id}.yaml","info":{{"name":"n","severity":"high"}},"matcher-name":"m","extracted-results":["s3cr3t"],"matched-at":"https://a.example.com/config"}}"#
            )
        };
        let line = |id: &str| {
            if id.starts_with("CVE-") {
                line(id).replace("http/exposures", "http/cves/2021")
            } else {
                line(id)
            }
        };
        let evidence = |id: &str| match parse_report(&line(id), &scope).unwrap().pop() {
            Some(Observation::Finding { evidence, .. }) => evidence,
            other => panic!("{other:?}"),
        };
        assert_eq!(evidence("generic-config"), "m");
        assert_eq!(evidence("CVE-2021-1000"), "m; s3cr3t");
    }

    #[test]
    fn a_technology_match_is_inventory_not_a_finding() {
        let scope = example_scope();
        let line = |id: &str, product: Option<&str>| {
            let metadata = match product {
                Some(product) => format!(r#","metadata":{{"product":"{product}"}}"#),
                None => String::new(),
            };
            format!(
                r#"{{"template-id":"{id}","template":"http/technologies/{id}.yaml","info":{{"name":"Some Thing Detect","severity":"info"{metadata}}},"matcher-name":"m","extracted-results":["6.4"],"matched-at":"https://a.example.com/"}}"#
            )
        };
        let technology = |document: &str| match parse_report(document, &scope).unwrap().pop() {
            Some(Observation::Technology { url, name }) => (url, name),
            other => panic!("{other:?}"),
        };
        // The template's own product metadata is used when it has it...
        assert_eq!(
            technology(&line("wordpress-detect", Some("wordpress"))),
            ("https://a.example.com/".to_owned(), "wordpress".to_owned())
        );
        // ...and the template id otherwise: never the free-text, inconsistently worded `info.name`, and never what
        // was extracted from the response.
        assert_eq!(
            technology(&line("abyss-web-server", None)),
            (
                "https://a.example.com/".to_owned(),
                "abyss-web-server".to_owned()
            )
        );
    }
}
