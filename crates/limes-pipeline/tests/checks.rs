//! The checks stage logic against a real Postgres (`DATABASE_URL`).

mod support;

use limes_db::{DbError, assets};
use limes_pipeline::{CheckContext, PipelineError, evaluate_checks};
use serde_json::{Value, json};
use sqlx::PgPool;
use support::Lab;

async fn fact(lab: &Lab, asset: i64, kind: &str, key: &str, value: Value) {
    let mut connection = lab.pool.acquire().await.unwrap();
    assets::record_fact(
        &mut connection,
        lab.project,
        asset,
        kind,
        key,
        &value,
        "test",
    )
    .await
    .unwrap();
}

async fn open_definitions(lab: &Lab, asset: i64) -> Vec<String> {
    sqlx::query_scalar(
        "SELECT definition_id FROM findings WHERE project_id = $1 AND asset_id = $2
         AND status IN ('open', 'regressed') ORDER BY definition_id",
    )
    .bind(lab.project)
    .bind(asset)
    .fetch_all(&lab.pool)
    .await
    .unwrap()
}

async fn coverage(lab: &Lab, asset: i64) -> Vec<(String, String)> {
    sqlx::query_as(
        "SELECT category, status FROM asset_category_coverage WHERE asset_id = $1 ORDER BY category",
    )
    .bind(asset)
    .fetch_all(&lab.pool)
    .await
    .unwrap()
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn findings_follow_the_facts_and_close_only_in_assessed_categories(pool: PgPool) {
    let lab = Lab::new(pool).await;
    let asset = lab.root;
    let context = CheckContext::default();
    fact(
        &lab,
        asset,
        "ports",
        "tcp:6379",
        json!({ "address": "203.0.113.7" }),
    )
    .await;
    fact(&lab, asset, "http", "http:80", json!({ "status": 200 })).await;

    let outcome = evaluate_checks(&lab.pool, lab.project, asset, context)
        .await
        .unwrap();
    assert_eq!(outcome.new, 2);
    assert_eq!(
        open_definitions(&lab, asset).await,
        ["network.exposed_redis", "web.https_missing"]
    );
    assert_eq!(
        coverage(&lab, asset).await,
        [
            ("encryption".to_owned(), "not_applicable".to_owned()),
            ("network".to_owned(), "assessed".to_owned()),
            ("website".to_owned(), "assessed".to_owned()),
        ]
    );

    // The email category is not assessed yet: no email facts, no email coverage row.
    assert!(
        coverage(&lab, asset)
            .await
            .iter()
            .all(|(category, _)| category != "email")
    );
    fact(
        &lab,
        asset,
        "dns",
        "email",
        json!({ "mx": ["mx.example.com"], "spf": null }),
    )
    .await;
    evaluate_checks(&lab.pool, lab.project, asset, context)
        .await
        .unwrap();
    assert!(
        open_definitions(&lab, asset)
            .await
            .contains(&"email.spf_missing".to_owned())
    );

    // The service moves to HTTPS with a redirect: the website finding is proven fixed; the SPF one is not.
    fact(&lab, asset, "http", "https:443", json!({ "status": 200 })).await;
    fact(
        &lab,
        asset,
        "http",
        "http:80",
        json!({ "status": 301, "redirect_location": "https://example.com/" }),
    )
    .await;
    fact(
        &lab,
        asset,
        "ports",
        "tcp:6379",
        json!({ "address": "203.0.113.7" }),
    )
    .await;
    let outcome = evaluate_checks(&lab.pool, lab.project, asset, context)
        .await
        .unwrap();
    assert_eq!(outcome.fixed, 1);
    let open = open_definitions(&lab, asset).await;
    assert!(!open.contains(&"web.https_missing".to_owned()));
    assert!(open.contains(&"network.exposed_redis".to_owned()));

    // A certificate that expires, is renewed and expires again is a regression, not a new finding.
    let expired = json!({ "subject_cn": "example.com", "issuer_cn": "R3", "not_after": "2020-01-01T00:00:00Z" });
    let renewed = json!({ "subject_cn": "example.com", "issuer_cn": "R3", "not_after": "2099-01-01T00:00:00Z" });
    fact(&lab, asset, "tls", "443", expired.clone()).await;
    assert_eq!(
        evaluate_checks(&lab.pool, lab.project, asset, context)
            .await
            .unwrap()
            .new,
        1
    );
    fact(&lab, asset, "tls", "443", renewed).await;
    assert_eq!(
        evaluate_checks(&lab.pool, lab.project, asset, context)
            .await
            .unwrap()
            .fixed,
        1
    );
    fact(&lab, asset, "tls", "443", expired).await;
    let outcome = evaluate_checks(&lab.pool, lab.project, asset, context)
        .await
        .unwrap();
    assert_eq!((outcome.new, outcome.regressed), (0, 1));
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn an_asset_of_another_project_is_refused(pool: PgPool) {
    let lab = Lab::new(pool).await;
    let other: i64 = sqlx::query_scalar(
        "INSERT INTO projects (slug, name) VALUES ('other', 'Other') RETURNING id",
    )
    .fetch_one(&lab.pool)
    .await
    .unwrap();
    let result = evaluate_checks(&lab.pool, other, lab.root, CheckContext::default()).await;
    assert!(matches!(result, Err(PipelineError::Db(DbError::Invalid))));
}

/// httpx output goes through the real parser, the ingest producers and the real checks, end to end.
#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn httpx_observations_produce_the_facts_the_checks_and_labels_read(pool: PgPool) {
    use limes_db::scans::RunMode;
    let lab = Lab::new(pool).await;
    lab.fixture_tool("httpx", "httpx_rich.jsonl");
    let worker = lab.worker(support::FakeResolver::public());
    let run = lab.start(RunMode::Check).await;
    lab.drain(&worker).await;
    assert_eq!(lab.run_status(run).await, "succeeded");

    let facts: Vec<(String, String)> =
        sqlx::query_as("SELECT kind, key FROM asset_facts WHERE asset_id = $1 ORDER BY kind, key")
            .bind(lab.root)
            .fetch_all(&lab.pool)
            .await
            .unwrap();
    for wanted in [("cdn", "cloudflare"), ("tls", "443"), ("http", "https:443")] {
        assert!(
            facts.contains(&(wanted.0.to_owned(), wanted.1.to_owned())),
            "{wanted:?} in {facts:?}"
        );
    }
    let open = open_definitions(&lab, lab.root).await;
    for wanted in [
        "tls.weak_protocol",
        "tls.self_signed_cert",
        "tls.expired_cert",
        "web.hsts_missing",
        "web.csp_missing",
        "web.frame_options_missing",
        "web.http_no_redirect",
        "web.login_surface",
    ] {
        assert!(open.contains(&wanted.to_owned()), "{wanted} in {open:?}");
    }
    // Present header, and a certificate that does cover the name: nothing to report.
    assert!(!open.contains(&"web.content_type_options_missing".to_owned()));
    assert!(!open.contains(&"tls.hostname_mismatch".to_owned()));
    // The set-cookie header was not kept.
    let stored: String = sqlx::query_scalar(
        "SELECT value::text FROM asset_facts WHERE asset_id = $1 AND kind = 'http' AND key = 'https:443'",
    )
    .bind(lab.root)
    .fetch_one(&lab.pool)
    .await
    .unwrap();
    assert!(!stored.contains("sid=abc"));
}

/// httpx follows the redirect to https and reports that certificate for the http URL too.
#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn a_redirect_to_https_stores_the_certificate_once(pool: PgPool) {
    use limes_db::scans::RunMode;
    let lab = Lab::new(pool).await;
    let tls = r#""tls":{"subject_cn":"other.example.net","issuer_cn":"R3","not_after":"2021-01-01T00:00:00Z"}"#;
    lab.tool(
        "httpx",
        &format!(
            r#"cat <<'LIMES_EOF'
{{"url":"http://example.com","status_code":200,"final_url":"https://example.com/",{tls}}}
{{"url":"https://example.com","status_code":200,{tls}}}
LIMES_EOF"#
        ),
    );
    let worker = lab.worker(support::FakeResolver::public());
    let run = lab.start(RunMode::Check).await;
    lab.drain(&worker).await;
    assert_eq!(lab.run_status(run).await, "succeeded");

    let keys: Vec<String> =
        sqlx::query_scalar("SELECT key FROM asset_facts WHERE asset_id = $1 AND kind = 'tls'")
            .bind(lab.root)
            .fetch_all(&lab.pool)
            .await
            .unwrap();
    assert_eq!(keys, ["443"]);
    let findings: Vec<(String, String)> = sqlx::query_as(
        "SELECT definition_id, location FROM findings
         WHERE asset_id = $1 AND definition_id LIKE 'tls.%' ORDER BY definition_id",
    )
    .bind(lab.root)
    .fetch_all(&lab.pool)
    .await
    .unwrap();
    let wanted = ["tls.expired_cert", "tls.hostname_mismatch"]
        .map(|definition| (definition.to_owned(), "tcp:443".to_owned()));
    assert_eq!(findings, wanted);
}

async fn port_facts(lab: &Lab) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM asset_facts WHERE asset_id = $1 AND kind = 'ports'")
        .bind(lab.root)
        .fetch_one(&lab.pool)
        .await
        .unwrap()
}

/// A port that a successful port stage no longer reports is removed with a history row and an event, and the
/// finding it caused closes at the next evaluation.
#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn a_port_that_is_no_longer_reported_is_removed_and_its_finding_closes(pool: PgPool) {
    use limes_db::scans::RunMode;
    let lab = Lab::new(pool).await;
    lab.install_fixture_tools();
    lab.groma_report(
        r#"{"findings":[{"type":"open_port","severity":"info","host":"93.184.216.34","port":6379,"protocol":"tcp"}]}"#,
    );
    lab.tool("httpx", "true");
    let worker = lab.worker(support::FakeResolver::public());
    lab.start(RunMode::Asm).await;
    lab.drain(&worker).await;
    assert!(
        open_definitions(&lab, lab.root)
            .await
            .contains(&"network.exposed_redis".to_owned())
    );

    // A failed port stage removes nothing.
    lab.tool("groma", "exit 3");
    let failing = lab.start(RunMode::Asm).await;
    lab.drain(&worker).await;
    assert_eq!(port_facts(&lab).await, 1);
    // The failed stage waits for a retry; end the run so that the next one may start (one active run per root).
    sqlx::query("UPDATE scan_runs SET status = 'failed', finished_at = now() WHERE id = $1")
        .bind(failing)
        .execute(&lab.pool)
        .await
        .unwrap();

    lab.groma_report(&support::answering_on_443());
    lab.start(RunMode::Asm).await;
    lab.drain(&worker).await;
    // The 443 that answered is all that is left.
    assert_eq!(port_facts(&lab).await, 1);
    let history: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM asset_fact_history WHERE asset_id = $1 AND kind = 'ports' AND key = 'tcp:6379'",
    )
    .bind(lab.root)
    .fetch_one(&lab.pool)
    .await
    .unwrap();
    let events: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM change_events WHERE asset_id = $1 AND kind = 'fact_removed'",
    )
    .bind(lab.root)
    .fetch_one(&lab.pool)
    .await
    .unwrap();
    assert_eq!((history, events), (1, 1));
    assert!(
        !open_definitions(&lab, lab.root)
            .await
            .contains(&"network.exposed_redis".to_owned())
    );
}

/// The dns stage turns record answers into the `dns` facts the checks read; the checks and the graph rules then
/// fire from them, end to end.
#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn dns_records_become_email_and_dangling_cname_findings(pool: PgPool) {
    use limes_db::scans::RunMode;
    use limes_net::{
        RecordAnswer::{NoData, NxDomain, Records},
        RecordKind::{Address, Cname, Mx, Ns, Txt},
    };
    let lab = Lab::new(pool).await;
    lab.install_fixture_tools();
    lab.tool("httpx", "true");
    let mut resolver = support::FakeResolver::public();
    // Every host of the run answers: no CNAME, no mail, except the two below.
    for host in [
        "example.com",
        "www.example.com",
        "api.example.com",
        "mail.example.com",
    ] {
        resolver = resolver
            .with_record(host, Cname, NoData)
            .with_record(host, Mx, NoData)
            .with_record(host, Ns, NoData);
    }
    let resolver = resolver
        .with_record("example.com", Mx, Records(vec!["mail.example.com".into()]))
        .with_record("example.com", Txt, Records(vec!["v=spf1 +all".into()]))
        .with_record("_dmarc.example.com", Txt, NoData)
        .with_record("example.com", Ns, Records(vec!["ns1.example.net".into()]))
        .with_record(
            "api.example.com",
            Cname,
            Records(vec!["acme.github.io".into()]),
        )
        .with_record("acme.github.io", Address, NxDomain);
    let worker = lab.worker(resolver);
    lab.start(RunMode::Asm).await;
    lab.drain(&worker).await;

    let email: serde_json::Value = sqlx::query_scalar(
        "SELECT value FROM asset_facts WHERE asset_id = $1 AND kind = 'dns' AND key = 'email'",
    )
    .bind(lab.root)
    .fetch_one(&lab.pool)
    .await
    .unwrap();
    assert_eq!(email["spf"], "v=spf1 +all");
    assert!(email["dmarc"].is_null());
    let addresses: serde_json::Value = sqlx::query_scalar(
        "SELECT value FROM asset_facts WHERE asset_id = $1 AND kind = 'dns' AND key = 'addresses'",
    )
    .bind(lab.root)
    .fetch_one(&lab.pool)
    .await
    .unwrap();
    assert_eq!(addresses["a"], serde_json::json!([support::PUBLIC_IP]));
    assert_eq!(addresses["aaaa"], serde_json::json!([]));
    let open = open_definitions(&lab, lab.root).await;
    assert!(
        open.contains(&"email.spf_permissive".to_owned()),
        "{open:?}"
    );
    assert!(open.contains(&"email.dmarc_missing".to_owned()), "{open:?}");

    let api: i64 = sqlx::query_scalar(
        "SELECT id FROM assets WHERE project_id = $1 AND value = 'api.example.com'",
    )
    .bind(lab.project)
    .fetch_one(&lab.pool)
    .await
    .unwrap();
    let open = open_definitions(&lab, api).await;
    assert!(
        open.contains(&"dns.takeover_candidate".to_owned()),
        "{open:?}"
    );
    assert!(
        open.contains(&"combo.dangling_takeover".to_owned()),
        "{open:?}"
    );
}

/// A root without mail is still checked for spoofing and zone records; a mail subdomain inherits its DMARC.
#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn zone_records_and_inherited_dmarc_are_read_from_the_root(pool: PgPool) {
    use limes_db::scans::RunMode;
    use limes_net::{
        RecordAnswer::{NoData, Records},
        RecordKind::{Caa, Cname, Ds, Mx, Ns, Txt},
    };
    let lab = Lab::new(pool).await;
    lab.install_fixture_tools();
    lab.tool("httpx", "true");
    let mut resolver = support::FakeResolver::public();
    for host in [
        "example.com",
        "www.example.com",
        "api.example.com",
        "mail.example.com",
    ] {
        resolver = resolver
            .with_record(host, Cname, NoData)
            .with_record(host, Mx, NoData)
            .with_record(host, Ns, NoData);
    }
    let resolver = resolver
        .with_record("example.com", Ns, Records(vec!["ns1.example.net".into()]))
        .with_record("example.com", Txt, NoData)
        .with_record(
            "_dmarc.example.com",
            Txt,
            Records(vec!["v=DMARC1; p=reject".into()]),
        )
        .with_record("example.com", Caa, NoData)
        .with_record("example.com", Ds, Records(vec!["present".into()]))
        .with_record(
            "mail.example.com",
            Mx,
            Records(vec!["mx.example.net".into()]),
        )
        .with_record("mail.example.com", Txt, NoData)
        .with_record("_dmarc.mail.example.com", Txt, NoData);
    let worker = lab.worker(resolver);
    lab.start(RunMode::Asm).await;
    lab.drain(&worker).await;

    let open = open_definitions(&lab, lab.root).await;
    assert!(open.contains(&"email.spf_missing".to_owned()), "{open:?}");
    assert!(open.contains(&"dns.caa_missing".to_owned()), "{open:?}");
    assert!(!open.contains(&"dns.dnssec_missing".to_owned()), "{open:?}");
    assert!(
        !open.contains(&"email.dmarc_missing".to_owned()),
        "{open:?}"
    );

    let mail: i64 = sqlx::query_scalar(
        "SELECT id FROM assets WHERE project_id = $1 AND value = 'mail.example.com'",
    )
    .bind(lab.project)
    .fetch_one(&lab.pool)
    .await
    .unwrap();
    let open = open_definitions(&lab, mail).await;
    assert!(open.contains(&"email.spf_missing".to_owned()), "{open:?}");
    assert!(
        !open.contains(&"email.dmarc_missing".to_owned()),
        "{open:?}"
    );
}

/// A provider page saying nothing is there, and NS and SPF names that no longer exist, become findings.
#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn unclaimed_provider_pages_and_dangling_references_become_findings(pool: PgPool) {
    use limes_db::scans::RunMode;
    use limes_net::{
        RecordAnswer::{NoData, NxDomain, Records},
        RecordKind::{Address, Cname, Mx, Ns, Txt},
    };
    let lab = Lab::new(pool).await;
    lab.install_fixture_tools();
    lab.tool("httpx", "true");
    let mut resolver = support::FakeResolver::public();
    for host in [
        "example.com",
        "www.example.com",
        "api.example.com",
        "mail.example.com",
    ] {
        resolver = resolver
            .with_record(host, Cname, NoData)
            .with_record(host, Mx, NoData)
            .with_record(host, Ns, NoData);
    }
    let resolver = resolver
        .with_record("example.com", Mx, Records(vec!["mail.example.com".into()]))
        .with_record(
            "example.com",
            Txt,
            Records(vec![
                "v=spf1 include:gone.example.net include:alive.example.net -all".into(),
            ]),
        )
        .with_record("_dmarc.example.com", Txt, NoData)
        .with_record("example.com", Ns, Records(vec!["ns1.example.net".into()]))
        .with_record("mail.example.com", Address, NoData)
        .with_record("ns1.example.net", Address, NxDomain)
        .with_record("gone.example.net", Txt, NxDomain)
        // A resolver that says "no such name" for a name that only lacks an address.
        .with_record("alive.example.net", Address, NxDomain)
        .with_record(
            "alive.example.net",
            Txt,
            Records(vec!["v=spf1 -all".into()]),
        )
        .with_record(
            "mail.example.com",
            Cname,
            Records(vec!["acme.github.io".into()]),
        )
        .with_record("acme.github.io", Address, NoData);
    let mut pages = support::FakePages::default();
    pages.0.insert(
        "https://mail.example.com/".into(),
        (404, "There isn't a GitHub Pages site here.".into()),
    );
    let worker = lab
        .worker(resolver)
        .with_page_probe(std::sync::Arc::new(pages));
    lab.start(RunMode::Asm).await;
    lab.drain(&worker).await;

    let root = open_definitions(&lab, lab.root).await;
    for expected in ["dns.dangling_ns", "dns.dangling_spf_include"] {
        assert!(root.contains(&expected.to_owned()), "{root:?}");
    }
    assert!(!root.contains(&"dns.dangling_mx".to_owned()), "{root:?}");
    let evidence: serde_json::Value = sqlx::query_scalar(
        "SELECT evidence FROM findings WHERE definition_id = 'dns.dangling_spf_include'",
    )
    .fetch_one(&lab.pool)
    .await
    .unwrap();
    assert_eq!(evidence["names"], serde_json::json!(["gone.example.net"]));
    let claimable: i64 =
        sqlx::query_scalar("SELECT id FROM assets WHERE value = 'mail.example.com'")
            .fetch_one(&lab.pool)
            .await
            .unwrap();
    let found = open_definitions(&lab, claimable).await;
    assert!(
        found.contains(&"dns.takeover_candidate".to_owned()),
        "{found:?}"
    );
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn the_checks_tag_the_asset_and_drop_the_tag_with_the_fact(pool: PgPool) {
    let lab = Lab::new(pool).await;
    fact(&lab, lab.root, "ports", "tcp:5432", json!({})).await;
    let names = async || -> Vec<String> {
        limes_db::tags::for_asset(&lab.pool, lab.project, lab.root)
            .await
            .unwrap()
            .into_iter()
            .map(|tag| tag.name)
            .collect()
    };
    evaluate_checks(&lab.pool, lab.project, lab.root, CheckContext::default())
        .await
        .unwrap();
    assert_eq!(names().await, ["database-exposed"]);

    sqlx::query("DELETE FROM asset_facts WHERE project_id = $1 AND asset_id = $2")
        .bind(lab.project)
        .bind(lab.root)
        .execute(&lab.pool)
        .await
        .unwrap();
    evaluate_checks(&lab.pool, lab.project, lab.root, CheckContext::default())
        .await
        .unwrap();
    assert!(names().await.is_empty());
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn findings_the_facts_cannot_judge_stay_open(pool: PgPool) {
    let lab = Lab::new(pool).await;
    let asset = lab.root;
    let service = async |value: Value| {
        fact(&lab, asset, "http", "https:443", value).await;
        evaluate_checks(&lab.pool, lab.project, asset, CheckContext::default())
            .await
            .unwrap();
        open_definitions(&lab, asset)
            .await
            .into_iter()
            .filter(|id| id == "web.csp_weak" || id == "web.cookie_no_secure")
            .collect::<Vec<_>>()
    };
    let both = ["web.cookie_no_secure", "web.csp_weak"];
    let weak = json!({ "status": 200, "csp_truncated": false,
        "headers": { "content-security-policy": "script-src *" },
        "cookies": [{ "name": "a", "secure": false, "http_only": true }] });
    assert_eq!(service(weak).await, both);
    let blind = json!({ "status": 403, "cookies": [], "csp_truncated": true,
        "headers": { "content-security-policy": "img-src x" } });
    assert_eq!(service(blind).await, both);
    let silent = json!({ "status": 200, "csp_truncated": true,
        "headers": { "content-security-policy": "img-src x" } });
    assert_eq!(service(silent).await, both);
    let fixed = json!({ "status": 200, "cookies": [], "csp_truncated": false,
        "headers": { "content-security-policy": "default-src 'self'" } });
    assert!(service(fixed).await.is_empty());
}
