use super::*;
use limes_core::finding::Confidence;
use limes_core::finding::{Category, CoverageStatus, Severity};
use proptest::prelude::*;
use serde_json::{Value, json};

const NOW: i64 = 1_767_225_600; // 2026-01-01T00:00:00Z

fn asset(hostname: &str, facts: Vec<Fact>) -> AssetFacts {
    AssetFacts {
        hostname: hostname.to_owned(),
        facts,
        now_unix: NOW,
    }
}

fn ids(findings: &[CheckFinding]) -> Vec<&'static str> {
    findings
        .iter()
        .map(|finding| finding.definition_id)
        .collect()
}

fn tls(port: &str, value: Value) -> Fact {
    Fact::new("tls", port, value)
}

fn email(value: Value) -> Fact {
    Fact::new("dns", "email", value)
}

fn http(key: &str, value: Value) -> Fact {
    Fact::new("http", key, value)
}

#[test]
fn expired_certificate_is_high_and_verified() {
    let facts = asset(
        "a.example.com",
        vec![tls(
            "443",
            json!({ "subject_cn": "a.example.com", "issuer_cn": "R3", "not_after": "2025-12-31T23:59:59Z" }),
        )],
    );
    let found = evaluate(&facts);
    assert_eq!(ids(&found), ["tls.expired_cert"]);
    assert_eq!(found[0].location, "tcp:443");
    assert_eq!(found[0].severity, Severity::High);
    assert_eq!(found[0].evidence["not_after"], "2025-12-31T23:59:59Z");
}

#[test]
fn certificate_expiring_inside_thirty_days_is_flagged_and_outside_is_not() {
    let soon = tls(
        "443",
        json!({ "subject_cn": "a.example.com", "issuer_cn": "R3", "not_after": "2026-01-30T00:00:00Z" }),
    );
    let later = tls(
        "443",
        json!({ "subject_cn": "a.example.com", "issuer_cn": "R3", "not_after": "2026-02-02T00:00:00Z" }),
    );
    assert_eq!(
        ids(&evaluate(&asset("a.example.com", vec![soon]))),
        ["tls.expiring_cert"]
    );
    assert!(evaluate(&asset("a.example.com", vec![later])).is_empty());
}

#[test]
fn weak_protocols_are_reported_by_name() {
    let value = json!({ "subject_cn": "a.example.com", "issuer_cn": "R3", "protocols": ["TLSv1.0", "TLSv1.2", "SSLv3"] });
    let found = evaluate(&asset("a.example.com", vec![tls("443", value)]));
    assert_eq!(ids(&found), ["tls.weak_protocol"]);
    assert_eq!(found[0].evidence["accepted"], json!(["TLSv1.0", "SSLv3"]));
    let modern = json!({ "subject_cn": "a.example.com", "issuer_cn": "R3", "protocol": "TLSv1.3" });
    assert!(evaluate(&asset("a.example.com", vec![tls("443", modern)])).is_empty());
}

#[test]
fn self_signed_by_flag_or_by_equal_names() {
    let flagged = tls(
        "8443",
        json!({ "self_signed": true, "subject_cn": "a.example.com" }),
    );
    let same = tls(
        "443",
        json!({ "subject_cn": "a.example.com", "issuer_cn": "A.Example.com" }),
    );
    assert_eq!(
        ids(&evaluate(&asset("a.example.com", vec![flagged]))),
        ["tls.self_signed_cert"]
    );
    assert_eq!(
        ids(&evaluate(&asset("a.example.com", vec![same]))),
        ["tls.self_signed_cert"]
    );
    let denied = tls(
        "443",
        json!({ "self_signed": false, "subject_cn": "a.example.com", "issuer_cn": "a.example.com" }),
    );
    assert!(evaluate(&asset("a.example.com", vec![denied])).is_empty());
}

#[test]
fn hostname_mismatch_honours_sans_and_single_label_wildcards() {
    let other = tls(
        "443",
        json!({ "subject_cn": "other.example.org", "issuer_cn": "R3" }),
    );
    assert_eq!(
        ids(&evaluate(&asset("a.example.com", vec![other]))),
        ["tls.hostname_mismatch"]
    );
    let wildcard = tls(
        "443",
        json!({ "subject_cn": "*.example.com", "issuer_cn": "R3" }),
    );
    assert!(evaluate(&asset("a.example.com", vec![wildcard.clone()])).is_empty());
    assert_eq!(
        ids(&evaluate(&asset("a.b.example.com", vec![wildcard]))),
        ["tls.hostname_mismatch"]
    );
    let san = tls(
        "443",
        json!({ "subject_cn": "x.example.org", "sans": ["a.example.com"], "issuer_cn": "R3" }),
    );
    assert!(evaluate(&asset("a.example.com", vec![san])).is_empty());
}

#[test]
fn unknown_certificate_fields_produce_nothing() {
    let facts = asset(
        "a.example.com",
        vec![tls(
            "443",
            json!({ "not_after": "garbage", "subject_cn": 7 }),
        )],
    );
    assert!(evaluate(&facts).is_empty());
}

#[test]
fn mail_records_are_judged_only_when_they_were_collected() {
    // A name with no mail that is not the root: nothing was looked up, so the keys are absent.
    let not_collected = email(json!({ "mx": [] }));
    assert!(evaluate(&asset("www.example.com", vec![not_collected])).is_empty());
    // A root with no mail can still be forged as a sender.
    for mx in [json!([]), json!(["mx.example.com"])] {
        let bare = email(json!({ "mx": mx, "spf": null, "dmarc": null }));
        assert_eq!(
            ids(&evaluate(&asset("example.com", vec![bare]))),
            ["email.dmarc_missing", "email.spf_missing"]
        );
    }
}

#[test]
fn an_inherited_dmarc_record_counts_and_only_its_subdomain_policy_is_judged() {
    let found = |dmarc: &str| {
        let fact = email(json!({
            "mx": ["mx.example.com"], "spf": "v=spf1 -all",
            "dmarc": dmarc, "dmarc_from": "example.com"
        }));
        ids(&evaluate(&asset("mail.example.com", vec![fact])))
    };
    assert!(found("v=DMARC1; p=reject").is_empty());
    assert!(found("v=DMARC1; p=none").is_empty());
    assert_eq!(found("v=DMARC1; p=reject; sp=none"), ["email.dmarc_none"]);
}

#[test]
fn missing_caa_and_dnssec_are_informational() {
    let zone = |caa, ds| Fact::new("dns", "zone", json!({ "caa": caa, "ds": ds }));
    let found = evaluate(&asset("example.com", vec![zone(false, false)]));
    assert_eq!(ids(&found), ["dns.caa_missing", "dns.dnssec_missing"]);
    assert!(
        found
            .iter()
            .all(|finding| finding.severity == Severity::Info)
    );
    assert!(evaluate(&asset("example.com", vec![zone(true, true)])).is_empty());
    // Assessed even without an address, so a record added later closes the finding.
    let assessed = coverage(&asset("example.com", vec![zone(true, true)]));
    assert!(assessed.contains(&(Category::Dns, CoverageStatus::Assessed)));
}

#[test]
fn spf_qualifier_of_the_last_all_decides() {
    let found = |spf: &str| {
        let fact =
            email(json!({ "mx": ["mx.example.com"], "spf": spf, "dmarc": "v=DMARC1; p=reject" }));
        ids(&evaluate(&asset("example.com", vec![fact])))
    };
    assert_eq!(
        found("v=spf1 include:_spf.example.net +all"),
        ["email.spf_permissive"]
    );
    assert_eq!(found("v=spf1 ?all"), ["email.spf_permissive"]);
    assert_eq!(found("v=spf1 all"), ["email.spf_permissive"]);
    assert!(found("v=spf1 include:_spf.example.net -all").is_empty());
    assert!(found("v=spf1 mx ~all").is_empty());
    assert!(found("v=spf1 include:a.example.com?all-in-name -all").is_empty());
}

#[test]
fn dmarc_none_is_flagged_and_reject_is_not() {
    let found = |dmarc: &str| {
        let fact = email(json!({ "mx": ["mx.example.com"], "spf": "v=spf1 -all", "dmarc": dmarc }));
        ids(&evaluate(&asset("example.com", vec![fact])))
    };
    assert_eq!(
        found("v=DMARC1; p=none; rua=mailto:r@example.com"),
        ["email.dmarc_none"]
    );
    assert_eq!(found("v=DMARC1;p = NONE"), ["email.dmarc_none"]);
    assert!(found("v=DMARC1; p=reject").is_empty());
    assert!(found("v=DMARC1; sp=none; p=quarantine").is_empty());
}

#[test]
fn absent_mail_keys_mean_not_collected() {
    let fact = email(json!({ "mx": ["mx.example.com"] }));
    assert!(evaluate(&asset("example.com", vec![fact])).is_empty());
}

#[test]
fn dangling_cname_splits_on_claimable_providers() {
    let claimable = Fact::new(
        "dns",
        "cname_target",
        json!({ "target": "acme.github.io", "nxdomain": true }),
    );
    let found = evaluate(&asset("blog.example.com", vec![claimable]));
    assert_eq!(ids(&found), ["dns.takeover_candidate"]);
    assert_eq!(found[0].evidence["provider"], "github_pages");
    let plain = Fact::new(
        "dns",
        "cname_target",
        json!({ "target": "old.example.net", "nxdomain": true }),
    );
    assert_eq!(
        ids(&evaluate(&asset("blog.example.com", vec![plain]))),
        ["dns.dangling_cname"]
    );
    let alive = Fact::new(
        "dns",
        "cname_target",
        json!({ "target": "acme.github.io", "nxdomain": false }),
    );
    assert!(evaluate(&asset("blog.example.com", vec![alive])).is_empty());
    let unknown = Fact::new("dns", "cname_target", json!({ "target": "acme.github.io" }));
    assert!(evaluate(&asset("blog.example.com", vec![unknown])).is_empty());
}

#[test]
fn plain_http_without_https_and_without_redirect() {
    let only_http = http("http:80", json!({ "status": 200 }));
    assert_eq!(
        ids(&evaluate(&asset("a.example.com", vec![only_http]))),
        ["web.https_missing"]
    );
    // Redirecting to an HTTPS service the probe did not reach: reported, but not as verified.
    let unreached = http(
        "http:80",
        json!({ "status": 307, "redirect_location": "https://a.example.com/" }),
    );
    let found = evaluate(&asset("a.example.com", vec![unreached]));
    assert_eq!(ids(&found), ["web.https_missing"]);
    assert_eq!(found[0].confidence, Confidence::Unverified);
    let both = vec![
        http(
            "http:80",
            json!({ "status": 200, "redirect_location": null }),
        ),
        http("https:443", json!({ "status": 200 })),
    ];
    assert_eq!(
        ids(&evaluate(&asset("a.example.com", both))),
        ["web.http_no_redirect"]
    );
    // A followed redirect leaves no location, only where it ended up.
    let followed = http(
        "http:80",
        json!({ "status": 200, "final_url": "https://a.example.com/" }),
    );
    assert!(evaluate(&asset("a.example.com", vec![followed.clone()])).is_empty());
    let answers_https = http("https:443", json!({ "status": 200 }));
    assert!(evaluate(&asset("a.example.com", vec![followed, answers_https])).is_empty());
    // An open port 443 that the probe got nothing from is not proof that there is no HTTPS.
    let blocked = vec![
        http("http:80", json!({ "status": 403 })),
        Fact::new("ports", "tcp:443", json!({ "service": "https" })),
    ];
    let found = evaluate(&asset("a.example.com", blocked));
    assert_eq!(ids(&found), ["web.https_missing"]);
    assert_eq!(found[0].confidence, Confidence::Unverified);
    // A probe that was refused saw nothing served in cleartext.
    for status in [301, 403, 404] {
        let refused = http("http:80", json!({ "status": status }));
        let secure = http("https:443", json!({ "status": 200 }));
        assert!(evaluate(&asset("a.example.com", vec![refused, secure])).is_empty());
    }
    let redirected = vec![
        http(
            "http:80",
            json!({ "status": 301, "redirect_location": "HTTPS://a.example.com/" }),
        ),
        http("https:443", json!({ "status": 200 })),
    ];
    assert!(evaluate(&asset("a.example.com", redirected)).is_empty());
}

#[test]
fn security_headers_are_checked_only_when_headers_were_captured() {
    let no_headers = http("https:443", json!({ "status": 200 }));
    assert!(evaluate(&asset("a.example.com", vec![no_headers])).is_empty());
    let bare = http(
        "https:443",
        json!({ "status": 200, "headers": { "server": "nginx" } }),
    );
    assert_eq!(
        ids(&evaluate(&asset("a.example.com", vec![bare]))),
        [
            "web.content_type_options_missing",
            "web.csp_missing",
            "web.frame_options_missing",
            "web.hsts_missing"
        ]
    );
    let hardened = http(
        "https:443",
        json!({ "status": 200, "headers": {
        "Strict-Transport-Security": "max-age=31536000",
        "content-security-policy": "default-src 'self'; frame-ancestors 'none'",
        "x-content-type-options": "nosniff" } }),
    );
    assert!(evaluate(&asset("a.example.com", vec![hardened])).is_empty());
}

#[test]
fn risky_ports_are_flagged_and_ordinary_ones_are_not() {
    let ports = vec![
        Fact::new("ports", "tcp:5432", json!({ "address": "203.0.113.7" })),
        Fact::new("ports", "tcp:3389", json!({ "address": "203.0.113.7" })),
        Fact::new("ports", "tcp:443", json!({ "address": "203.0.113.7" })),
        Fact::new("ports", "udp:53", json!({ "address": "203.0.113.7" })),
    ];
    let found = evaluate(&asset("a.example.com", ports));
    assert_eq!(
        ids(&found),
        ["network.exposed_postgres", "network.exposed_rdp"]
    );
    assert_eq!(found[0].location, "tcp:5432");
    assert_eq!(found[0].evidence["address"], "203.0.113.7");
}

#[test]
fn coverage_follows_what_the_facts_show() {
    use CoverageStatus::{Assessed, NotApplicable};
    let bare = coverage(&asset("a.example.com", vec![]));
    assert_eq!(
        bare,
        [
            (Category::Website, NotApplicable),
            (Category::Encryption, NotApplicable)
        ]
    );
    let rich = coverage(&asset(
        "example.com",
        vec![
            http("https:443", json!({ "status": 200 })),
            email(json!({ "mx": ["mx.example.com"] })),
            Fact::new("dns", "resolution", json!({ "addresses": ["203.0.113.7"] })),
            Fact::new("ports", "tcp:443", json!({})),
        ],
    ));
    assert_eq!(
        rich,
        [
            (Category::Website, Assessed),
            (Category::Encryption, Assessed),
            (Category::Email, Assessed),
            (Category::Dns, Assessed),
            (Category::Network, Assessed),
        ]
    );
    let no_mx = coverage(&asset("example.com", vec![email(json!({ "mx": [] }))]));
    assert!(no_mx.contains(&(Category::Email, NotApplicable)));
}

#[test]
fn catalogue_is_consistent() {
    let mut seen = std::collections::BTreeSet::new();
    for definition in DEFINITIONS {
        assert!(seen.insert(definition.id), "duplicate {}", definition.id);
        assert!(definition.id.contains('.') && definition.id.len() <= 200);
        assert!(!definition.title.is_empty() && definition.title.len() <= 300);
        for text in [
            definition.description,
            definition.why_it_matters,
            definition.remediation,
        ] {
            assert!(!text.is_empty() && text.len() <= 5000, "{}", definition.id);
        }
    }
}

fn rich_fixture() -> AssetFacts {
    asset(
        "a.example.com",
        vec![
            tls(
                "443",
                json!({ "subject_cn": "x.example.org", "issuer_cn": "x.example.org", "not_after": "2025-01-01T00:00:00Z", "protocols": ["SSLv3"] }),
            ),
            email(
                json!({ "mx": ["m.example.com"], "spf": "v=spf1 +all", "dmarc": "v=DMARC1; p=none" }),
            ),
            Fact::new(
                "dns",
                "cname_target",
                json!({ "target": "x.herokuapp.com", "nxdomain": true }),
            ),
            http("http:80", json!({ "status": 200 })),
            Fact::new("ports", "tcp:6379", json!({ "address": "203.0.113.7" })),
        ],
    )
}

#[test]
fn every_emitted_id_is_in_the_catalogue_and_matches_its_category_prefix() {
    let found = evaluate(&rich_fixture());
    assert!(found.len() >= 8);
    for finding in &found {
        let definition = definition(finding.definition_id)
            .unwrap_or_else(|| panic!("{} not catalogued", finding.definition_id));
        assert_eq!(finding.severity, definition.default_severity);
    }
    for definition in DEFINITIONS {
        let prefix = definition.id.split('.').next().unwrap();
        let expected = match prefix {
            "tls" => Category::Encryption,
            "email" => Category::Email,
            "dns" => Category::Dns,
            "web" => Category::Website,
            "network" => Category::Network,
            other => panic!("unknown prefix {other}"),
        };
        assert_eq!(definition.category, expected, "{}", definition.id);
    }
}

#[test]
fn every_port_check_id_is_catalogued() {
    for (_, id) in crate::ports::RISKY_PORTS_FOR_TESTS {
        assert!(definition(id).is_some(), "{id}");
    }
}

fn arbitrary_json() -> impl Strategy<Value = Value> {
    let leaf = prop_oneof![
        Just(Value::Null),
        any::<bool>().prop_map(Value::Bool),
        any::<i64>().prop_map(|number| json!(number)),
        ".{0,40}".prop_map(Value::String),
        prop_oneof![
            Just("2026-01-01T00:00:00Z"),
            Just("v=spf1 +all"),
            Just("TLSv1")
        ]
        .prop_map(|text| json!(text)),
    ];
    leaf.prop_recursive(3, 24, 4, |inner| {
        prop_oneof![
            prop::collection::vec(inner.clone(), 0..4).prop_map(Value::Array),
            prop::collection::btree_map(
                prop_oneof![
                    Just("not_after".to_owned()),
                    Just("protocols".to_owned()),
                    Just("mx".to_owned()),
                    Just("spf".to_owned()),
                    Just("dmarc".to_owned()),
                    Just("target".to_owned()),
                    Just("nxdomain".to_owned()),
                    Just("headers".to_owned()),
                    Just("status".to_owned()),
                    Just("sans".to_owned()),
                    "[a-z_]{1,10}"
                ],
                inner,
                0..5
            )
            .prop_map(|map| Value::Object(map.into_iter().collect())),
        ]
    })
}

proptest! {
    #[test]
    fn checks_never_panic_on_arbitrary_facts(
        entries in prop::collection::vec(
            (prop_oneof![Just("tls"), Just("http"), Just("dns"), Just("ports"), Just("tech"), Just("x")],
             prop_oneof![Just("443".to_owned()), Just("email".to_owned()), Just("cname_target".to_owned()),
                         Just("https:443".to_owned()), Just("http:80".to_owned()), Just("tcp:5432".to_owned()),
                         Just("resolution".to_owned()), ".{0,12}"],
             arbitrary_json()),
            0..8),
        now in any::<i64>(),
        hostname in ".{0,30}",
    ) {
        let facts = entries.into_iter().map(|(kind, key, value)| Fact { kind: kind.to_owned(), key, value }).collect();
        let subject = AssetFacts { hostname, facts, now_unix: now };
        for finding in evaluate(&subject) {
            prop_assert!(definition(finding.definition_id).is_some());
            prop_assert!(finding.evidence.to_string().len() <= 8192);
        }
        let _ = coverage(&subject);
    }

    #[test]
    fn rfc3339_parser_never_panics(text in ".{0,40}") {
        let _ = parse_rfc3339(&text);
    }
}

#[test]
fn a_looked_up_name_is_assessed_for_dns_whichever_stage_stored_it() {
    for key in ["resolution", "addresses", "cname_target", "zone"] {
        let facts = asset("a.example.com", vec![Fact::new("dns", key, json!({}))]);
        assert!(
            coverage(&facts).contains(&(Category::Dns, CoverageStatus::Assessed)),
            "{key}"
        );
    }
}

#[test]
fn present_but_weak_headers_are_flagged() {
    let weak = |name: &str, value: &str| {
        let mut headers = json!({
            "strict-transport-security": "max-age=31536000",
            "content-security-policy": "default-src 'self'; frame-ancestors 'none'",
            "x-content-type-options": "nosniff",
            "x-frame-options": "DENY" });
        headers[name] = json!(value);
        let service = http("https:443", json!({ "status": 200, "headers": headers }));
        ids(&evaluate(&asset("a.example.com", vec![service])))
    };
    for value in [
        "max-age=0",
        "max-age=300; includeSubDomains",
        "includeSubDomains",
        "max-age=x",
    ] {
        assert_eq!(
            weak("strict-transport-security", value),
            ["web.hsts_weak"],
            "{value}"
        );
    }
    for value in [
        "Max-Age=\"15552000\"",
        "max-age=99999999999999999999999, max-age=1",
    ] {
        assert!(
            weak("strict-transport-security", value).is_empty(),
            "{value}"
        );
    }
    for value in [
        "frame-ancestors 'none'",
        "default-src 'self' 'unsafe-inline'",
        "default-src 'none'; script-src *",
        "script-src https:",
    ] {
        assert_eq!(
            weak("content-security-policy", value),
            ["web.csp_weak"],
            "{value}"
        );
    }
    for value in [
        "script-src 'unsafe-inline' 'nonce-abc'",
        "script-src 'strict-dynamic' 'sha256-abc' https: 'unsafe-inline'",
        "script-src *, default-src 'self'",
    ] {
        assert!(weak("content-security-policy", value).is_empty(), "{value}");
    }
    // A policy cut at the capture limit is not judged.
    let cut = format!("img-src {}", "a".repeat(503));
    assert!(weak("content-security-policy", &cut).is_empty());
    assert_eq!(
        weak("referrer-policy", "origin, unsafe-url"),
        ["web.referrer_policy_unsafe"]
    );
    assert!(weak("referrer-policy", "unsafe-url, same-origin").is_empty());
}

#[test]
fn cookie_flags_are_checked_on_https_only() {
    let value = json!({ "status": 200, "cookies": [
        { "name": "theme", "secure": false, "http_only": false },
        { "name": "XSRF-TOKEN", "secure": true, "http_only": false },
        { "name": "PHPSESSID", "secure": true, "http_only": false } ] });
    let found = evaluate(&asset(
        "a.example.com",
        vec![http("https:443", value.clone())],
    ));
    assert_eq!(
        ids(&found),
        ["web.cookie_no_httponly", "web.cookie_no_secure"]
    );
    assert_eq!(found[0].evidence["cookies"], json!(["PHPSESSID"]));
    assert_eq!(found[1].evidence["cookies"], json!(["theme"]));
    let plain = evaluate(&asset("a.example.com", vec![http("http:80", value)]));
    assert!(!ids(&plain).iter().any(|id| id.starts_with("web.cookie")));
}

#[test]
fn cut_policies_and_unproven_cookies_are_held() {
    let held = |value: Value| {
        crate::unjudged(&asset("a.example.com", vec![http("https:443", value)]))
            .into_iter()
            .map(|(id, _)| id)
            .collect::<Vec<_>>()
    };
    let cookies = ["web.cookie_no_secure", "web.cookie_no_httponly"];
    assert!(held(json!({ "status": 302, "cookies": [] })).is_empty());
    for value in [
        json!({ "status": 200 }),
        json!({ "status": 403, "cookies": [] }),
        json!({ "cookies": [] }),
    ] {
        assert_eq!(held(value.clone()), cookies, "{value}");
    }
    let long = json!({ "status": 200, "cookies": [], "csp_truncated": true,
        "headers": { "content-security-policy": "img-src x" } });
    assert_eq!(
        held(long.clone()),
        ["web.csp_weak", "web.frame_options_missing"]
    );
    let found = evaluate(&asset("a.example.com", vec![http("https:443", long)]));
    assert!(!ids(&found).contains(&"web.csp_weak"));
    assert!(!ids(&found).contains(&"web.frame_options_missing"));
}

#[test]
fn auth_counts_as_a_session_cookie_only_as_a_word() {
    let names = [
        "author",
        "authority",
        "x-auth",
        "authtoken",
        ".ASPXAUTH",
        "user.auth_v2",
    ];
    let cookies: Vec<_> = names
        .iter()
        .map(|name| json!({ "name": name, "secure": true, "http_only": false }))
        .collect();
    let value = json!({ "status": 200, "cookies": cookies });
    let found = evaluate(&asset("a.example.com", vec![http("https:443", value)]));
    let finding = found
        .iter()
        .find(|finding| finding.definition_id == "web.cookie_no_httponly")
        .unwrap();
    assert_eq!(
        finding.evidence["cookies"],
        json!(["x-auth", "authtoken", ".ASPXAUTH", "user.auth_v2"])
    );
}

#[test]
fn a_version_in_the_server_headers_is_reported_once_for_information() {
    let found = |headers: Value| -> Vec<CheckFinding> {
        let facts = vec![http(
            "https:443",
            json!({ "status": 200, "headers": headers }),
        )];
        evaluate(&asset("www.example.com", facts))
            .into_iter()
            .filter(|finding| finding.definition_id == "web.version_disclosed")
            .collect()
    };
    let findings = found(json!({ "server": "nginx/1.18.0", "x-powered-by": "PHP/8.1.2" }));
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].severity, Severity::Info);
    assert_eq!(
        findings[0].evidence["value"],
        "server: nginx/1.18.0; x-powered-by: PHP/8.1.2"
    );
    for quiet in [
        json!({ "server": "nginx" }),
        json!({ "server": "cloudflare", "x-powered-by": "Express" }),
        json!({ "server": "Apache/2 (Unix)" }),
        json!({ "server": "proxy/a.1" }),
        json!({}),
    ] {
        assert!(found(quiet.clone()).is_empty(), "{quiet}");
    }
}
