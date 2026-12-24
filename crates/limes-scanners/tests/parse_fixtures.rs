//! Parser tests over captured tool output.
//!
//! Real samples, copied from the legacy test fixtures: `dnsx.jsonl`, `subdomains_plain.txt` (host names, read
//! as bare subfinder lines). `vigil_report*.json` are vigil 0.1.0 scans of a local test server, cut down to a few
//! findings and moved to t.test.
//! `groma_0_2_0.json` is the report of a groma v0.2.0 run (format 1.1.0) against test listeners on loopback, with the
//! address replaced.
//! `nuclei.jsonl` and `nuclei_errors.jsonl` are lines of a nuclei 3.11.1 run against a local test server.
//! Built from each tool's documented output schema, no capture available: `subfinder.jsonl`, `groma_report.json`
//! (format 1.0.0, groma 0.1),
//! `httpx.jsonl`, `katana.txt`, `gau.txt` and `nmap.xml`.

use std::net::IpAddr;

use limes_scanners::{
    Hostname, Observation, ParseError, Scope, Severity, parse_dnsx_line, parse_gau_line,
    parse_groma_report, parse_httpx_line, parse_katana_line, parse_nmap_xml, parse_nuclei_errors,
    parse_nuclei_report, parse_subfinder_line, parse_vigil_report,
};

fn scope() -> Scope {
    Scope::new(
        vec![Hostname::parse("example.com").unwrap()],
        vec!["198.51.100.7".parse::<IpAddr>().unwrap()],
    )
}

type LineParser = fn(&str, &Scope) -> Result<Option<Observation>, ParseError>;

/// Parses every line, returning the observations and the number of lines that errored.
fn run(parser: LineParser, input: &str) -> (Vec<Observation>, usize) {
    let scope = scope();
    let mut observations = Vec::new();
    let mut errors = 0;
    for line in input.lines() {
        match parser(line, &scope) {
            Ok(observation) => observations.extend(observation),
            Err(_) => errors += 1,
        }
    }
    (observations, errors)
}

#[test]
fn subfinder_json_drops_the_lookalike() {
    let (observations, errors) = run(
        parse_subfinder_line,
        include_str!("fixtures/subfinder.jsonl"),
    );
    let names: Vec<_> = observations
        .iter()
        .map(|observation| match observation {
            Observation::Subdomain { name, .. } => name.as_str().to_owned(),
            other => panic!("unexpected {other:?}"),
        })
        .collect();
    assert_eq!(names, ["api.example.com", "mail.example.com"]);
    assert_eq!(errors, 0);
}

#[test]
fn plain_name_list_keeps_only_scoped_names() {
    let (observations, errors) = run(
        parse_subfinder_line,
        include_str!("fixtures/subdomains_plain.txt"),
    );
    assert_eq!(observations.len(), 6);
    assert_eq!(errors, 0);
}

#[test]
fn dnsx_sample_yields_resolutions_and_counts_errors() {
    let (observations, errors) = run(parse_dnsx_line, include_str!("fixtures/dnsx.jsonl"));
    // Kept: App.Example.com (2 addresses + cname) and alias.example.com (cname only).
    assert_eq!(observations.len(), 2);
    // Two non-JSON lines and the record without a host.
    assert_eq!(errors, 3);
    assert!(
        matches!(&observations[0], Observation::Resolution { host, addresses, .. }
        if host.as_str() == "app.example.com" && addresses.len() == 2)
    );
}

#[test]
fn groma_report_yields_ports_os_and_cves_inside_the_scope() {
    let report = parse_groma_report(include_str!("fixtures/groma_report.json"), &scope()).unwrap();
    assert!(report.incomplete_hosts.is_empty());
    let kinds: Vec<&str> = report
        .observations
        .iter()
        .map(|observation| match observation {
            Observation::OpenPort {
                port: 18080,
                service: Some(service),
                ..
            } => {
                assert_eq!(service.name.as_deref(), Some("http"));
                assert_eq!(service.product.as_deref(), Some("Python http.server"));
                assert_eq!(service.version.as_deref(), Some("3.14.10"));
                "web port"
            }
            Observation::OpenPort {
                port: 6379,
                service: Some(service),
                ..
            } => {
                assert!(!service.is_identified());
                "unidentified port"
            }
            Observation::OsGuess {
                name,
                confidence: Some(70),
                ..
            } if name == "Linux" => "os",
            Observation::Finding {
                class,
                network: Some(detail),
                ..
            } if class == "CVE-2021-23017" && detail.kev && detail.cvss == Some(7.7) => "cve",
            other => panic!("unexpected {other:?}"),
        })
        .collect();
    // The 203.0.113.9 record is outside the example scope.
    assert_eq!(kinds, ["web port", "unidentified port", "os", "cve"]);
}

#[test]
fn groma_0_2_report_separates_identified_guessed_and_unprobed_ports() {
    let report = parse_groma_report(include_str!("fixtures/groma_0_2_0.json"), &scope()).unwrap();
    // The SSH inspection was cut off.
    assert_eq!(report.incomplete_hosts, ["198.51.100.7"]);
    assert!(!report.has_unplaced_gap);
    let ports: Vec<(u16, Option<&str>, bool)> = report
        .observations
        .iter()
        .filter_map(|observation| match observation {
            Observation::OpenPort {
                port,
                service: Some(service),
                ..
            } => Some((*port, service.name.as_deref(), service.not_probed)),
            _ => None,
        })
        .collect();
    assert_eq!(
        ports,
        [
            (2222, Some("ssh"), false),
            // `service_source` is `port`: named after the port number only.
            (6379, None, false),
            (8443, None, false),
            (9100, None, true),
            (18080, Some("http"), false),
        ]
    );
    let cves: Vec<&str> = report
        .observations
        .iter()
        .filter_map(|observation| match observation {
            Observation::Finding {
                class,
                network: Some(detail),
                ..
            } => detail.version_unconfirmed.then_some(class.as_str()),
            _ => None,
        })
        .collect();
    assert_eq!(cves, ["CVE-2024-6387", "CVE-2025-26466"]);
}

#[test]
fn httpx_sample_yields_services_and_skips_failures() {
    let (observations, errors) = run(parse_httpx_line, include_str!("fixtures/httpx.jsonl"));
    assert_eq!(errors, 0);
    assert_eq!(observations.len(), 2);
    let Observation::HttpService(first) = &observations[0] else {
        panic!("expected a service")
    };
    assert_eq!(first.title.as_deref(), Some("Example Domain"));
    assert_eq!(first.tls_issuer_cn.as_deref(), Some("R3"));
    let Observation::HttpService(redirect) = &observations[1] else {
        panic!("expected a service")
    };
    assert_eq!(
        redirect.redirect_location.as_deref(),
        Some("https://www.example.com/")
    );
    assert_eq!(
        redirect.final_url.as_deref(),
        Some("https://www.example.com/")
    );
}

#[test]
fn url_discovery_samples_drop_third_party_hosts() {
    for parser in [parse_katana_line as LineParser, parse_gau_line] {
        let (observations, errors) = run(parser, include_str!("fixtures/katana.txt"));
        assert_eq!((observations.len(), errors), (3, 0));
    }
}

#[test]
fn nmap_xml_yields_only_open_in_scope_ports() {
    let observations = parse_nmap_xml(include_str!("fixtures/nmap.xml"), &scope()).unwrap();
    let ports: Vec<u16> = observations
        .iter()
        .map(|observation| match observation {
            Observation::OpenPort { host, port, .. } => {
                assert_eq!(host, "www.example.com");
                *port
            }
            other => panic!("unexpected {other:?}"),
        })
        .collect();
    assert_eq!(ports, [80, 443]);
    // The service name and product of an open port travel with it; the closed port 22 is not reported.
    assert!(observations.iter().all(|observation| matches!(
        observation,
        Observation::OpenPort { service: Some(service), .. } if service.is_identified()
    )));
}

#[test]
fn vigil_report_sample_yields_one_high_finding() {
    let document = include_str!("fixtures/vigil_report.json");
    // The captured sample targets t.test, which is outside the example scope.
    let outside = parse_vigil_report(document, &scope()).unwrap();
    assert!(outside.findings.is_empty() && outside.targets.is_empty());
    let test_scope = Scope::new(vec![Hostname::parse("t.test").unwrap()], Vec::new());
    let report = parse_vigil_report(document, &test_scope).unwrap();
    assert!(
        matches!(&report.findings[..], [Observation::Finding { class, severity: Severity::High, url, engine: Some(engine), .. }]
        if class == "cross-site-scripting" && url == "https://t.test/search?q=a" && engine.parameter.as_deref() == Some("q"))
    );
    assert!(matches!(&report.targets[..], [target] if target.is_complete));
}

#[test]
fn an_incomplete_vigil_report_says_which_target_was_not_tested() {
    let document = include_str!("fixtures/vigil_report_incomplete.json");
    let test_scope = Scope::new(vec![Hostname::parse("t.test").unwrap()], Vec::new());
    let report = parse_vigil_report(document, &test_scope).unwrap();
    let states: Vec<(&str, bool)> = report
        .targets
        .iter()
        .map(|target| (target.url.as_str(), target.is_complete))
        .collect();
    assert_eq!(
        states,
        [
            ("https://t.test/item?id=1", true),
            ("https://down.t.test/", false)
        ]
    );
    let mut fingerprints: Vec<&str> = report
        .findings
        .iter()
        .map(|observation| match observation {
            Observation::Finding {
                engine: Some(engine),
                ..
            } => engine.fingerprint.as_str(),
            other => panic!("unexpected {other:?}"),
        })
        .collect();
    fingerprints.sort_unstable();
    fingerprints.dedup();
    assert_eq!(fingerprints.len(), report.findings.len());
}

#[test]
fn nuclei_output_yields_scoped_findings_and_the_services_it_gave_up_on() {
    let document = include_str!("fixtures/nuclei.jsonl");
    let observations = parse_nuclei_report(document, &scope()).unwrap();
    let ids: Vec<&str> = observations
        .iter()
        .map(|observation| match observation {
            Observation::Finding { id, url, .. } => {
                assert!(url.starts_with("http://app.example.com/"), "{url}");
                id.as_str()
            }
            other => panic!("unexpected {other:?}"),
        })
        .collect();
    assert_eq!(ids.len(), 2);
    assert!(ids.contains(&"CVE-2019-9922") && ids.contains(&"CVE-2024-36527"));

    let errors = parse_nuclei_errors(include_str!("fixtures/nuclei_errors.jsonl"));
    assert!(!errors.unattributed);
    assert_eq!(
        errors
            .given_up
            .iter()
            .map(String::as_str)
            .collect::<Vec<_>>(),
        ["down.example.com:81"]
    );
}
