//! The nuclei stage against a real Postgres (`DATABASE_URL`) and a fake nuclei: what it is given, how its CVEs merge with
//! groma's and vigil's, and what may close a finding.

mod support;

use limes_core::scan_level::ScanLevel;
use limes_crypto::{Key, SecretBox};
use limes_db::oob;
use limes_db::scans::RunMode;
use limes_pipeline::{
    BoxFuture, DatabaseFindingSink, DatabaseIdentity, IdentityError, IdentityHeader,
    IdentityProvider, NoIdentity, OobServer, Worker,
};
use serde_json::{Value, json};
use sqlx::PgPool;
use std::sync::Arc;
use support::{FIXTURES, FakeResolver, Lab, PUBLIC_IP, StaticIdentity};

const CVE: &str = "CVE-2021-23017";
const SERVICE: &str = "http://app.example.com:18080";

fn finding(template: &str, url: &str, cve: Option<&str>) -> String {
    let classification = cve.map_or("null".to_owned(), |cve| {
        format!(r#"{{"cve-id":["{cve}"]}}"#)
    });
    format!(
        r#"{{"template-id":"{template}","template":"http/cves/2021/{template}.yaml","info":{{"name":"Test flaw","severity":"critical","classification":{classification}}},"matched-at":"{url}"}}"#
    )
}

fn error(template: &str, kind: &str) -> String {
    format!(
        r#"{{"template":"/t/http/cves/2021/{template}.yaml","input":"{SERVICE}/x","address":"app.example.com:18080","error":"e","kind":"{kind}"}}"#
    )
}

/// A fake httpx that finds a service of `app.example.com` on each port, all with the same status.
fn httpx(lab: &Lab, ports: std::ops::Range<u16>, status: u16) {
    let services: String = ports
        .map(|port| {
            format!(
                "echo '{{\"url\":\"http://app.example.com:{port}\",\"input\":\"app.example.com\",\"scheme\":\"http\",\"status_code\":{status},\"host_ip\":\"{PUBLIC_IP}\"}}'\n"
            )
        })
        .collect();
    lab.tool("httpx", &services);
}

/// A fake nuclei whose batch with `SERVICE` runs `first`; every other batch finds nothing.
fn nuclei_with_first_batch(lab: &Lab, first: &str) {
    lab.tool(
        "nuclei",
        &format!(
            "while [ $# -gt 0 ]; do case \"$1\" in -l) list=\"$2\";; -elog) log=\"$2\";; esac; shift; done\nif grep -qxF '{SERVICE}' \"$list\"; then\n{first}\nfi\nexit 0"
        ),
    );
}

async fn status_at(lab: &Lab, location: &str) -> String {
    findings(lab, &format!("cve:{CVE}"))
        .await
        .into_iter()
        .find(|found| found.0 == location)
        .unwrap()
        .1
}

/// Fixture tools, a web service on the port groma's CVE is on, and a bundle with `CVE`'s template.
async fn lab(pool: PgPool) -> Lab {
    let lab = Lab::new(pool).await;
    lab.install_fixture_tools();
    lab.tool(
        "httpx",
        &format!(
            "cat '{FIXTURES}/httpx.jsonl'\necho '{{\"url\":\"{SERVICE}\",\"input\":\"app.example.com\",\"scheme\":\"http\",\"status_code\":200,\"host_ip\":\"{PUBLIC_IP}\"}}'"
        ),
    );
    lab.nuclei_templates(&[CVE]);
    lab
}

fn worker(lab: &Lab) -> Worker<FakeResolver> {
    let mut config = lab.config();
    config.nuclei = true;
    lab.worker_with(
        config,
        FakeResolver::public(),
        Arc::new(NoIdentity),
        Arc::new(DatabaseFindingSink::new(lab.pool.clone())),
    )
}

async fn scan(lab: &Lab, worker: &Worker<FakeResolver>, mode: RunMode) -> i64 {
    let run = lab.start(mode).await;
    lab.drain(worker).await;
    run
}

async fn scan_ok(lab: &Lab, worker: &Worker<FakeResolver>, mode: RunMode) {
    let run = scan(lab, worker, mode).await;
    assert_eq!(
        lab.run_status(run).await,
        "succeeded",
        "{:?}",
        lab.job_states(run).await
    );
}

/// (location, status, evidence) of the findings of a definition.
async fn findings(lab: &Lab, definition: &str) -> Vec<(String, String, Value)> {
    sqlx::query_as(
        "SELECT f.location, f.status, f.evidence FROM findings f JOIN assets a ON a.id = f.asset_id
         WHERE f.definition_id = $1 AND a.value = 'app.example.com' ORDER BY f.location",
    )
    .bind(definition)
    .fetch_all(&lab.pool)
    .await
    .unwrap()
}

async fn status(lab: &Lab) -> String {
    let found = findings(lab, &format!("cve:{CVE}")).await;
    assert_eq!(found.len(), 1, "{found:?}");
    found[0].1.clone()
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn nuclei_gets_probed_services_only_and_headers_in_a_private_file(pool: PgPool) {
    let lab = lab(pool).await;
    lab.nuclei_tool("", "");
    let mut config = lab.config();
    config.nuclei = true;
    let worker = lab.worker_with(
        config,
        FakeResolver::public(),
        Arc::new(StaticIdentity::plain(vec![(
            "X-Api-Key".to_owned(),
            "s3cr3t-value".to_owned(),
        )])),
        Arc::new(DatabaseFindingSink::new(lab.pool.clone())),
    );
    // The first full run records crawled URLs; the second must not hand them to nuclei.
    scan_ok(&lab, &worker, RunMode::Full).await;
    let read = |name: &str| std::fs::read_to_string(lab.tools_dir().join(name)).unwrap();
    std::fs::remove_file(lab.tools_dir().join("nuclei.urls")).unwrap();
    let run = scan(&lab, &worker, RunMode::Full).await;
    let stages: Vec<String> = lab
        .job_states(run)
        .await
        .into_iter()
        .map(|(stage, _, _)| stage)
        .collect();
    assert_eq!(stages[5..], ["checks", "crawl", "dast", "nuclei"]);

    let urls = read("nuclei.urls");
    assert!(urls.lines().any(|url| url == SERVICE), "{urls}");
    for url in urls.lines() {
        let authority = url.split_once("://").unwrap().1;
        assert!(
            !authority.contains('/') && authority.contains("example.com"),
            "{url}"
        );
    }
    let argv = read("nuclei.argv");
    assert!(!argv.contains("s3cr3t-value"), "{argv}");
    let bundle = lab.tools_dir().join("nuclei-templates");
    assert!(
        argv.lines()
            .any(|argument| argument == bundle.join("http/cves").to_str().unwrap()),
        "{argv}"
    );
    for forbidden in limes_scanners::NUCLEI_FORBIDDEN_FLAGS {
        assert!(!argv.lines().any(|argument| argument == forbidden));
    }
    assert_eq!(read("nuclei.headers"), "X-Api-Key: s3cr3t-value\n");
    assert_eq!(read("nuclei.mode").trim(), "600");
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn one_cve_from_three_tools_is_one_finding_closed_when_none_reports_it(pool: PgPool) {
    let lab = lab(pool).await;
    lab.groma_tool("groma_report.json");
    lab.nuclei_tool(&finding(CVE, &format!("{SERVICE}/a?b=1"), Some(CVE)), "");
    lab.tool(
        "vigil",
        &format!(
            "echo '{{\"scan_result\":{{\"findings\":[{{\"id\":\"{CVE}\",\"type\":\"cve\",\"severity\":\"high\",\"title\":\"t\",\"url\":\"{SERVICE}/x\"}}]}}}}'"
        ),
    );
    let worker = worker(&lab);
    scan_ok(&lab, &worker, RunMode::Full).await;
    let found = findings(&lab, &format!("cve:{CVE}")).await;
    assert_eq!(found.len(), 1, "{found:?}");
    assert_eq!(found[0].0, "app.example.com:18080");
    assert_eq!(
        found[0].2["attested_by"],
        serde_json::json!(["groma", "nuclei", "vigil"])
    );

    lab.groma_report(&support::answering_on_443());
    lab.vigil_tool("");
    scan_ok(&lab, &worker, RunMode::Full).await;
    let found = findings(&lab, &format!("cve:{CVE}")).await;
    assert_eq!(found[0].1, "open");
    assert_eq!(found[0].2["attested_by"], serde_json::json!(["nuclei"]));

    lab.nuclei_tool("", "");
    scan_ok(&lab, &worker, RunMode::Asm).await;
    assert_eq!(status(&lab).await, "fixed");
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn definitions_name_nuclei_as_their_source_and_foreign_hosts_are_dropped(pool: PgPool) {
    let lab = lab(pool).await;
    lab.nuclei_templates(&[CVE, "exposed-panel"]);
    lab.nuclei_tool(
        &[
            finding(CVE, SERVICE, None),
            finding("exposed-panel", &format!("{SERVICE}/admin"), None),
            finding("CVE-2020-9999", "https://evil-example.com/", None),
        ]
        .join("\n"),
        "",
    );
    let worker = worker(&lab);
    scan_ok(&lab, &worker, RunMode::Asm).await;
    let sources: Vec<(String, String, String)> = sqlx::query_as(
        "SELECT id, source, title FROM finding_definitions WHERE source = 'nuclei' ORDER BY id",
    )
    .fetch_all(&lab.pool)
    .await
    .unwrap();
    assert_eq!(
        sources,
        [
            (format!("cve:{CVE}"), "nuclei".to_owned(), CVE.to_owned()),
            (
                "nuclei:exposed-panel".to_owned(),
                "nuclei".to_owned(),
                "Test flaw".to_owned()
            )
        ]
    );
    let panel = findings(&lab, "nuclei:exposed-panel").await;
    assert_eq!(panel[0].0, format!("{SERVICE}/admin"));

    // Its template leaves the bundle: only the CVE was looked for and is closed.
    lab.nuclei_templates(&[CVE]);
    lab.nuclei_tool("", "");
    scan_ok(&lab, &worker, RunMode::Asm).await;
    assert_eq!(status(&lab).await, "fixed");
    assert_eq!(findings(&lab, "nuclei:exposed-panel").await[0].1, "open");
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn only_a_template_that_ran_to_the_end_closes_its_finding(pool: PgPool) {
    let lab = lab(pool).await;
    lab.nuclei_tool(&finding(CVE, SERVICE, Some(CVE)), "");
    let worker = worker(&lab);
    scan_ok(&lab, &worker, RunMode::Asm).await;
    assert_eq!(status(&lab).await, "open");

    // The template was dropped from the bundle.
    lab.nuclei_templates(&["CVE-2020-1111"]);
    lab.nuclei_tool("", "");
    scan_ok(&lab, &worker, RunMode::Asm).await;
    assert_eq!(status(&lab).await, "open");
    lab.nuclei_templates(&[CVE, "CVE-2020-1111"]);

    // Its request failed, nuclei gave up on the host because of another template, or the log is unreadable.
    for errors in [
        error(CVE, "network-temporary-error"),
        error("CVE-2020-1111", "network-permanent-error"),
        "not json".to_owned(),
    ] {
        lab.nuclei_tool("", &errors);
        scan_ok(&lab, &worker, RunMode::Asm).await;
        assert_eq!(status(&lab).await, "open", "{errors}");
    }

    // The service was not in the input.
    lab.nuclei_tool("", "");
    lab.fixture_tool("httpx", "httpx.jsonl");
    scan_ok(&lab, &worker, RunMode::Asm).await;
    assert_eq!(status(&lab).await, "open");

    // Another template failing on the service says nothing about this one.
    let lab_with_service = format!(
        "cat '{FIXTURES}/httpx.jsonl'\necho '{{\"url\":\"{SERVICE}\",\"input\":\"app.example.com\",\"scheme\":\"http\",\"status_code\":200,\"host_ip\":\"{PUBLIC_IP}\"}}'"
    );
    lab.tool("httpx", &lab_with_service);
    lab.nuclei_tool("", &error("CVE-2020-1111", "network-temporary-error"));
    scan_ok(&lab, &worker, RunMode::Asm).await;
    assert_eq!(status(&lab).await, "fixed");
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn a_failed_or_truncated_run_stores_and_closes_nothing(pool: PgPool) {
    let lab = lab(pool).await;
    lab.nuclei_tool(&finding(CVE, SERVICE, Some(CVE)), "");
    let worker = worker(&lab);
    scan_ok(&lab, &worker, RunMode::Asm).await;

    let other = finding("CVE-2020-1111", SERVICE, Some("CVE-2020-1111"));
    lab.nuclei_tool(&format!("{other}\n{}", &other[..40]), "");
    let run = scan(&lab, &worker, RunMode::Asm).await;
    assert_ne!(lab.run_status(run).await, "succeeded");
    assert_eq!(status(&lab).await, "open");

    lab.nuclei_templates(&[]);
    let run = scan(&lab, &worker, RunMode::Asm).await;
    let last = lab.job_states(run).await.pop().unwrap();
    assert_eq!((last.0.as_str(), last.1.as_str()), ("nuclei", "failed"));
    assert!(last.2.unwrap().contains("template bundle"));

    // Exit 1 after printing a complete finding.
    lab.nuclei_templates(&[CVE]);
    lab.tool("nuclei", &format!("echo '{other}'\nexit 1"));
    let run = scan(&lab, &worker, RunMode::Asm).await;
    assert_ne!(lab.run_status(run).await, "succeeded");
    assert_eq!(status(&lab).await, "open");
    assert!(findings(&lab, "cve:CVE-2020-1111").await.is_empty());
}

/// Ten services make two batches or more, and these two are never in the same one.
const FAR_SERVICE: &str = "http://app.example.com:18089";

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn one_failed_batch_leaves_the_others_their_results(pool: PgPool) {
    let lab = lab(pool).await;
    httpx(&lab, 18080..18090, 200);
    let mut config = lab.config();
    config.nuclei = true;
    config.timeouts.nuclei = std::time::Duration::from_secs(3);
    let worker = lab.worker_with(
        config,
        FakeResolver::public(),
        Arc::new(NoIdentity),
        Arc::new(DatabaseFindingSink::new(lab.pool.clone())),
    );
    let both = [
        finding(CVE, SERVICE, Some(CVE)),
        finding(CVE, FAR_SERVICE, Some(CVE)),
    ]
    .join("\n");
    for failure in [
        "exit 1",
        "sleep 30",
        "echo '{\"template-id\":'",
        "kill -9 $$",
        "echo 'not json' > \"$log\"",
    ] {
        lab.nuclei_tool(&both, "");
        scan_ok(&lab, &worker, RunMode::Asm).await;
        assert_ne!(status_at(&lab, "app.example.com:18089").await, "fixed");

        nuclei_with_first_batch(&lab, failure);
        scan_ok(&lab, &worker, RunMode::Asm).await;
        assert_ne!(
            status_at(&lab, "app.example.com:18080").await,
            "fixed",
            "{failure}"
        );
        assert_eq!(
            status_at(&lab, "app.example.com:18089").await,
            "fixed",
            "{failure}"
        );
    }
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn a_service_that_refuses_the_scanner_keeps_its_finding(pool: PgPool) {
    let lab = lab(pool).await;
    httpx(&lab, 18080..18081, 200);
    lab.nuclei_tool(&finding(CVE, SERVICE, Some(CVE)), "");
    let worker = worker(&lab);
    scan_ok(&lab, &worker, RunMode::Asm).await;
    lab.nuclei_tool("", "");
    for denied in [401, 403, 429] {
        httpx(&lab, 18080..18081, denied);
        scan_ok(&lab, &worker, RunMode::Asm).await;
        assert_eq!(status(&lab).await, "open", "{denied}");
    }
    httpx(&lab, 18080..18081, 404);
    scan_ok(&lab, &worker, RunMode::Asm).await;
    assert_eq!(status(&lab).await, "fixed");
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn a_host_that_moves_to_a_private_address_gets_no_further_batch(pool: PgPool) {
    let lab = lab(pool).await;
    httpx(&lab, 18080..18090, 200);
    let both = [
        finding(CVE, SERVICE, Some(CVE)),
        finding(CVE, FAR_SERVICE, Some(CVE)),
    ]
    .join("\n");
    lab.nuclei_tool(&both, "");
    scan_ok(&lab, &worker(&lab), RunMode::Asm).await;

    let tools = lab.tools_dir();
    let marker = tools.join("moved");
    let mut config = lab.config();
    config.nuclei = true;
    let moving = lab.worker_with(
        config,
        FakeResolver::public().private_once_exists(marker.clone()),
        Arc::new(NoIdentity),
        Arc::new(DatabaseFindingSink::new(lab.pool.clone())),
    );
    let _ = std::fs::remove_file(tools.join("nuclei.urls"));
    lab.tool(
        "nuclei",
        &format!(
            "while [ $# -gt 0 ]; do case \"$1\" in -l) cat \"$2\" >> '{}/nuclei.urls';; esac; shift; done\ntouch '{}'",
            tools.display(),
            marker.display()
        ),
    );
    scan_ok(&lab, &moving, RunMode::Asm).await;
    let urls = std::fs::read_to_string(tools.join("nuclei.urls")).unwrap();
    assert!(urls.lines().any(|url| url == SERVICE), "{urls}");
    assert!(!urls.lines().any(|url| url == FAR_SERVICE), "{urls}");
    assert_eq!(status_at(&lab, "app.example.com:18080").await, "fixed");
    assert_eq!(status_at(&lab, "app.example.com:18089").await, "open");

    // The address is private from the start: the whole stage is refused.
    let run = scan(&lab, &moving, RunMode::Asm).await;
    assert_ne!(lab.run_status(run).await, "succeeded");
}

/// `technologies` of `app.example.com`'s `http` fact at `SERVICE`'s scheme and port.
async fn service_technologies(lab: &Lab) -> Option<Value> {
    let key = SERVICE.split_once("://").unwrap().1;
    let key = format!("http:{}", key.rsplit_once(':').unwrap().1);
    sqlx::query_scalar::<_, Value>(
        "SELECT f.value -> 'technologies' FROM asset_facts f JOIN assets a ON a.id = f.asset_id
         WHERE a.value = 'app.example.com' AND f.kind = 'http' AND f.key = $1",
    )
    .bind(key)
    .fetch_optional(&lab.pool)
    .await
    .unwrap()
}

/// `source` of `app.example.com`'s `http` fact at `SERVICE`'s scheme and port.
async fn service_http_source(lab: &Lab) -> Option<String> {
    let key = SERVICE.split_once("://").unwrap().1;
    let key = format!("http:{}", key.rsplit_once(':').unwrap().1);
    sqlx::query_scalar::<_, String>(
        "SELECT f.source FROM asset_facts f JOIN assets a ON a.id = f.asset_id
         WHERE a.value = 'app.example.com' AND f.kind = 'http' AND f.key = $1",
    )
    .bind(key)
    .fetch_optional(&lab.pool)
    .await
    .unwrap()
}

/// A `http/technologies` match's JSON line: `product` metadata when given, otherwise none.
fn technology(id: &str, product: Option<&str>) -> String {
    let metadata = product.map_or(String::new(), |product| {
        format!(r#","metadata":{{"product":"{product}"}}"#)
    });
    format!(
        r#"{{"template-id":"{id}","template":"http/technologies/{id}.yaml","info":{{"name":"Some Thing Detect","severity":"info"{metadata}}},"matched-at":"{SERVICE}"}}"#
    )
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn a_technology_match_is_merged_into_the_http_fact_not_a_finding(pool: PgPool) {
    let lab = lab(pool).await;
    httpx(&lab, 18080..18081, 200);
    let document = [
        technology("wordpress-detect", Some("wordpress")),
        technology("abyss-web-server", None),
    ]
    .join("\n");
    lab.nuclei_tool(&document, "");
    scan_ok(&lab, &worker(&lab), RunMode::Asm).await;

    // Both matches became part of the service's technology inventory, not findings.
    assert_eq!(
        service_technologies(&lab).await,
        Some(json!(["abyss-web-server", "wordpress"]))
    );
    assert!(findings(&lab, "nuclei:wordpress-detect").await.is_empty());
    assert!(findings(&lab, "nuclei:abyss-web-server").await.is_empty());
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn merging_a_technology_keeps_the_fact_attributed_to_httpx(pool: PgPool) {
    let lab = lab(pool).await;
    httpx(&lab, 18080..18081, 200);
    lab.nuclei_tool(&technology("wordpress-detect", Some("wordpress")), "");
    scan_ok(&lab, &worker(&lab), RunMode::Asm).await;

    assert_eq!(service_technologies(&lab).await, Some(json!(["wordpress"])));
    // httpx wrote every other field of this fact; merging a technology into it must not reattribute the whole fact
    // to nuclei.
    assert_eq!(service_http_source(&lab).await.as_deref(), Some("httpx"));
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn a_stale_technology_is_gone_once_nuclei_stops_matching_it(pool: PgPool) {
    let lab = lab(pool).await;
    lab.tool(
        "httpx",
        &format!(
            "echo '{{\"url\":\"{SERVICE}\",\"input\":\"app.example.com\",\"scheme\":\"http\",\"status_code\":200,\"host_ip\":\"{PUBLIC_IP}\",\"tech\":[\"Nginx\"]}}'"
        ),
    );
    lab.nuclei_tool(&technology("wordpress-detect", Some("wordpress")), "");
    scan_ok(&lab, &worker(&lab), RunMode::Asm).await;
    assert_eq!(
        service_technologies(&lab).await,
        Some(json!(["Nginx", "wordpress"]))
    );

    // nuclei no longer matches (the service was patched, or the template was removed); httpx still finds the same
    // technology it always did. The next probe's full rewrite of `technologies` is what drops the stale entry, not
    // any cleanup of nuclei's own: merging must never grow into something that has to be undone later.
    lab.nuclei_tool("", "");
    scan_ok(&lab, &worker(&lab), RunMode::Asm).await;
    assert_eq!(service_technologies(&lab).await, Some(json!(["Nginx"])));
}

/// Runs an asm scan of this level and expects it to succeed.
async fn scan_level(lab: &Lab, worker: &Worker<FakeResolver>, level: ScanLevel) {
    let run = lab.start(RunMode::Asm).await;
    sqlx::query("UPDATE scan_runs SET scan_level = $2 WHERE id = $1")
        .bind(run)
        .bind(level.as_str())
        .execute(&lab.pool)
        .await
        .unwrap();
    lab.drain(worker).await;
    assert_eq!(
        lab.run_status(run).await,
        "succeeded",
        "{:?}",
        lab.job_states(run).await
    );
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn a_standard_scan_never_closes_what_only_a_maximum_scan_looks_for(pool: PgPool) {
    let lab = lab(pool).await;
    let directory = lab
        .tools_dir()
        .join("nuclei-templates/http/misconfiguration");
    std::fs::create_dir_all(&directory).unwrap();
    std::fs::write(
        directory.join("open-panel.yaml"),
        "id: open-panel\ninfo:\n  name: x\n  tags: misconfig\nhttp:\n  - raw:\n# digest: 00\n",
    )
    .unwrap();
    // A light scan needs something of its own to run.
    let directory = lab.tools_dir().join("nuclei-templates/http/exposures");
    std::fs::create_dir_all(&directory).unwrap();
    std::fs::write(
        directory.join("env-file.yaml"),
        "id: env-file\ninfo:\n  name: x\n  tags: exposure\nhttp:\n  - raw:\n# digest: 00\n",
    )
    .unwrap();
    let panel = |status: &'static str| [(format!("{SERVICE}/admin"), status.to_owned())];
    let panel_findings = || async {
        findings(&lab, "nuclei:open-panel")
            .await
            .into_iter()
            .map(|found| (found.0, found.1))
            .collect::<Vec<_>>()
    };
    lab.nuclei_tool(
        &finding("open-panel", &format!("{SERVICE}/admin"), None),
        "",
    );
    let worker = worker(&lab);
    scan_level(&lab, &worker, ScanLevel::Maximum).await;
    assert_eq!(panel_findings().await, panel("open"));

    lab.nuclei_tool("", "");
    for level in [ScanLevel::Light, ScanLevel::Standard] {
        scan_level(&lab, &worker, level).await;
        assert_eq!(panel_findings().await, panel("open"), "{level:?}");
    }
    scan_level(&lab, &worker, ScanLevel::Maximum).await;
    assert_eq!(panel_findings().await, panel("fixed"));
}

/// A bundle with one template of each protocol.
fn protocol_bundle(lab: &Lab) {
    let bundle = lab.tools_dir().join("nuclei-templates");
    for protocol in ["dns", "ssl"] {
        let directory = bundle.join(protocol);
        std::fs::create_dir_all(&directory).unwrap();
        std::fs::write(
            directory.join(format!("{protocol}-check.yaml")),
            format!("id: {protocol}-check\ninfo:\n  tags: x\n{protocol}:\n  - x:\n# digest: 00\n"),
        )
        .unwrap();
    }
    // One port the network scan reports open, and one it does not.
    for port in ["443", "6379"] {
        let directory = bundle.join("network").join(port);
        std::fs::create_dir_all(&directory).unwrap();
        std::fs::write(
            directory.join(format!("tcp-check-{port}.yaml")),
            format!("id: tcp-check-{port}\ninfo:\n  tags: x\ntcp:\n  - x:\n# digest: 00\n"),
        )
        .unwrap();
    }
}

/// A fake nuclei that keeps each protocol's target list and the proxy it was given, and prints what
/// `nuclei.<protocol>.out` and `nuclei.<protocol>.errors` hold.
fn protocol_nuclei(lab: &Lab) {
    lab.tool(
        "nuclei",
        &format!(
            "while [ $# -gt 0 ]; do case \"$1\" in -l) list=\"$2\";; -elog) log=\"$2\";; -pt) pt=\"$2\";; esac; shift; done\n\
             cd '{}'\necho \"$PATH\" > nuclei.$pt.path\nPATH=\"$PATH:/usr/bin:/bin\"\ncat \"$list\" >> nuclei.$pt.list\necho \"$HTTPS_PROXY\" > nuclei.$pt.proxy\n\
             if [ -f nuclei.$pt.errors ]; then cp nuclei.$pt.errors \"$log\"; fi\n\
             if [ -f nuclei.$pt.out ]; then cat nuclei.$pt.out; fi",
            lab.tools_dir().display()
        ),
    );
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn maximum_also_asks_dns_and_tls_and_closes_only_what_it_asked_again(pool: PgPool) {
    let lab = lab(pool).await;
    protocol_bundle(&lab);
    lab.tool(
        "httpx",
        &format!(
            "echo '{{\"url\":\"https://app.example.com:8443\",\"input\":\"app.example.com\",\"scheme\":\"https\",\"status_code\":200,\"host_ip\":\"{PUBLIC_IP}\",\"tls\":{{\"subject_cn\":\"app.example.com\"}}}}'"
        ),
    );
    protocol_nuclei(&lab);
    let tools = lab.tools_dir();
    let write = |name: &str, text: &str| std::fs::write(tools.join(name), text).unwrap();
    let read = |name: &str| std::fs::read_to_string(tools.join(name)).unwrap_or_default();
    let found = |protocol: &str, matched_at: &str| {
        format!(
            r#"{{"template-id":"{protocol}-check","template":"{protocol}/{protocol}-check.yaml","type":"{protocol}","host":"app.example.com","info":{{"name":"n","severity":"low"}},"matched-at":"{matched_at}"}}"#
        )
    };
    write("nuclei.dns.out", &found("dns", "app.example.com"));
    write("nuclei.ssl.out", &found("ssl", "app.example.com:8443"));
    write(
        "nuclei.tcp.out",
        r#"{"template-id":"tcp-check-443","template":"network/443/tcp-check-443.yaml","type":"tcp","info":{"name":"n","severity":"high"},"matched-at":"app.example.com:443"}"#,
    );
    let network = async || {
        findings(&lab, "nuclei:tcp-check-443")
            .await
            .into_iter()
            .map(|(location, status, _)| (location, status))
            .collect::<Vec<_>>()
    };
    let on_443 = |status: &str| vec![("tcp://app.example.com:443/".to_owned(), status.to_owned())];
    let worker = worker(&lab);
    let stored = async || {
        let mut rows = Vec::new();
        for protocol in ["dns", "ssl"] {
            let definition = format!("nuclei:{protocol}-check");
            rows.extend(
                findings(&lab, &definition)
                    .await
                    .into_iter()
                    .map(|(location, status, _)| (location, status)),
            );
        }
        rows
    };
    let expected = |dns: &str, ssl: &str| {
        vec![
            ("dns://app.example.com/".to_owned(), dns.to_owned()),
            ("ssl://app.example.com:8443/".to_owned(), ssl.to_owned()),
        ]
    };

    scan_level(&lab, &worker, ScanLevel::Maximum).await;
    assert!(
        read("nuclei.dns.list")
            .lines()
            .any(|line| line == "app.example.com")
    );
    // The port the web probe read a certificate on, and those the network scan named `https`.
    let tls_targets = read("nuclei.ssl.list");
    for target in ["app.example.com:8443", "app.example.com:443"] {
        assert!(
            tls_targets.lines().any(|line| line == target),
            "{tls_targets}"
        );
    }
    // Only the TLS run may not follow the URLs a certificate names.
    assert_eq!(read("nuclei.ssl.proxy").trim(), "http://127.0.0.1:0");
    assert_eq!(read("nuclei.dns.proxy").trim(), "");
    // Nor may it find an `openssl` to fall back to.
    assert_eq!(read("nuclei.ssl.path").trim(), tools.to_str().unwrap());
    assert!(read("nuclei.dns.path").contains("/usr/bin"));
    assert_eq!(stored().await, expected("open", "open"));
    assert_eq!(network().await, on_443("open"));
    // Only the port that is open is asked.
    let network_targets = read("nuclei.tcp.list");
    assert!(
        network_targets
            .lines()
            .any(|line| line == "app.example.com:443")
    );
    assert!(
        network_targets.lines().all(|line| line.ends_with(":443")),
        "{network_targets}"
    );

    for name in [
        "nuclei.dns.out",
        "nuclei.ssl.out",
        "nuclei.tcp.out",
        "nuclei.ssl.list",
    ] {
        std::fs::remove_file(tools.join(name)).unwrap();
    }
    scan_level(&lab, &worker, ScanLevel::Standard).await;
    assert!(read("nuclei.ssl.list").is_empty());
    assert_eq!(stored().await, expected("open", "open"));
    assert_eq!(network().await, on_443("open"));

    // A failed request proves nothing about its template.
    write(
        "nuclei.ssl.errors",
        r#"{"template":"ssl-check","type":"ssl","input":"app.example.com:8443","address":"app.example.com:8443","error":"e","kind":"unknown-error"}"#,
    );
    scan_level(&lab, &worker, ScanLevel::Maximum).await;
    assert_eq!(stored().await, expected("fixed", "open"));
    assert_eq!(network().await, on_443("fixed"));
    std::fs::remove_file(tools.join("nuclei.ssl.errors")).unwrap();
    scan_level(&lab, &worker, ScanLevel::Maximum).await;
    assert_eq!(stored().await, expected("fixed", "fixed"));
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn a_host_outside_the_roots_gets_no_dns_or_tls_templates(pool: PgPool) {
    let lab = lab(pool).await;
    protocol_bundle(&lab);
    protocol_nuclei(&lab);
    let host = limes_db::assets::add_target(
        &lab.pool,
        lab.project,
        limes_core::asset::AssetKind::Hostname,
        "demo.partner.test",
        lab.user,
        true,
    )
    .await
    .unwrap()
    .asset
    .id;
    lab.tool(
        "httpx",
        &format!(
            "echo '{{\"url\":\"https://demo.partner.test\",\"input\":\"demo.partner.test\",\"scheme\":\"https\",\"status_code\":200,\"host_ip\":\"{PUBLIC_IP}\",\"tls\":{{\"subject_cn\":\"demo.partner.test\"}}}}'"
        ),
    );
    let worker = worker(&lab);
    let run = lab.start_on(host, RunMode::Asm).await;
    sqlx::query("UPDATE scan_runs SET scan_level = 'maximum' WHERE id = $1")
        .bind(run)
        .execute(&lab.pool)
        .await
        .unwrap();
    lab.drain(&worker).await;
    assert_eq!(lab.run_status(run).await, "succeeded");
    let read = |name: &str| std::fs::read_to_string(lab.tools_dir().join(name)).unwrap_or_default();
    assert_eq!(read("nuclei.http.list"), "https://demo.partner.test\n");
    assert_eq!(read("nuclei.dns.list"), "");
    assert_eq!(read("nuclei.ssl.list"), "");
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn a_name_without_an_address_gets_the_dns_templates_only(pool: PgPool) {
    let lab = lab(pool).await;
    protocol_bundle(&lab);
    protocol_nuclei(&lab);
    limes_db::assets::add_target(
        &lab.pool,
        lab.project,
        limes_core::asset::AssetKind::Hostname,
        "mail.example.com",
        lab.user,
        true,
    )
    .await
    .unwrap();
    let mut config = lab.config();
    config.nuclei = true;
    let worker = lab.worker_with(
        config,
        FakeResolver::public().with("mail.example.com", &[]),
        Arc::new(NoIdentity),
        Arc::new(DatabaseFindingSink::new(lab.pool.clone())),
    );
    scan_level(&lab, &worker, ScanLevel::Maximum).await;
    let read = |name: &str| std::fs::read_to_string(lab.tools_dir().join(name)).unwrap_or_default();
    assert!(
        read("nuclei.dns.list")
            .lines()
            .any(|line| line == "mail.example.com")
    );
    for list in ["nuclei.http.list", "nuclei.ssl.list"] {
        assert!(!read(list).contains("mail.example.com"), "{list}");
    }
}

const GATED: &str = "grafana-default-login";

/// Puts a gated template into the bundle and a fake nuclei that logs each gated run and then does `then`.
fn gated_bundle(lab: &Lab, then: &str) {
    let gated = lab.tools_dir().join("nuclei-templates/gated");
    std::fs::create_dir_all(&gated).unwrap();
    std::fs::write(gated.join(format!("{GATED}.yaml")), "id: x\n").unwrap();
    let log = lab.tools_dir().join("gated.log");
    lab.tool(
        "nuclei",
        &format!(
            "case \"$*\" in */gated/*) echo run >> '{}'\n{then};; esac\nexit 0",
            log.display()
        ),
    );
}

fn gated_runs(lab: &Lab) -> usize {
    std::fs::read_to_string(lab.tools_dir().join("gated.log")).map_or(0, |log| log.lines().count())
}

/// Attempts with a side effect that gave no result.
async fn gated_unknown(lab: &Lab) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM gated_template_runs WHERE outcome = 'unknown'")
        .fetch_one(&lab.pool)
        .await
        .unwrap()
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn a_gated_template_runs_once_until_a_person_resolves_its_finding(pool: PgPool) {
    let lab = lab(pool).await;
    // One template, two locations of one service: two findings.
    let found = |path: &str| {
        format!(
            r#"{{"template-id":"{GATED}","template":"gated/{GATED}.yaml","info":{{"name":"Default login","severity":"high"}},"matched-at":"{SERVICE}/{path}"}}"#
        )
    };
    gated_bundle(
        &lab,
        &format!("echo '{}'\necho '{}'", found("admin"), found("login")),
    );
    let worker = worker(&lab);
    let found = || async {
        sqlx::query_as::<_, (i64, String)>(
            "SELECT id, status FROM findings WHERE evidence ->> 'id' = $1 ORDER BY id",
        )
        .bind(GATED)
        .fetch_all(&lab.pool)
        .await
        .unwrap()
    };
    let resolve = |project: i64, id: i64| {
        limes_db::manual_findings::resolve(&lab.pool, project, id, lab.user, "changed it")
    };

    scan_level(&lab, &worker, ScanLevel::Standard).await;
    assert_eq!(gated_runs(&lab), 0);
    scan_level(&lab, &worker, ScanLevel::Maximum).await;
    let first = gated_runs(&lab);
    assert!(first > 0);
    let findings = found().await;
    assert_eq!(findings.len(), 2);
    assert!(findings.iter().all(|(_, status)| status == "open"));
    let attempted = gated_unknown(&lab).await;
    assert_eq!(attempted, 0, "a read report is a result");

    // Skipped: nothing runs, the finding stays as it is and the run says what it left out.
    scan_level(&lab, &worker, ScanLevel::Maximum).await;
    assert_eq!(gated_runs(&lab), first);
    assert!(found().await.iter().all(|(_, status)| status == "open"));
    let skipped: i64 =
        sqlx::query_scalar("SELECT count(*) FROM gated_template_skips WHERE template_id = $1")
            .bind(GATED)
            .fetch_one(&lab.pool)
            .await
            .unwrap();
    assert!(skipped > 0);

    // Another project's id does nothing.
    let other = limes_db::projects::create(&lab.pool, "other", "other", lab.user)
        .await
        .unwrap()
        .id;
    assert!(!resolve(other, findings[0].0).await.unwrap());
    assert!(found().await.iter().all(|(_, status)| status == "open"));

    // Every finding can be resolved, and the check stays used up while one of them is open.
    assert!(resolve(lab.project, findings[0].0).await.unwrap());
    scan_level(&lab, &worker, ScanLevel::Maximum).await;
    assert_eq!(gated_runs(&lab), first);
    assert!(resolve(lab.project, findings[1].0).await.unwrap());
    scan_level(&lab, &worker, ScanLevel::Maximum).await;
    assert_eq!(gated_runs(&lab), first + 1);
    assert!(
        found()
            .await
            .iter()
            .all(|(_, status)| status == "regressed")
    );
    scan_level(&lab, &worker, ScanLevel::Maximum).await;
    assert_eq!(gated_runs(&lab), first + 1);
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn a_gated_run_that_fails_is_not_repeated(pool: PgPool) {
    let lab = lab(pool).await;
    gated_bundle(&lab, "exit 1");
    let worker = worker(&lab);
    scan_level(&lab, &worker, ScanLevel::Maximum).await;
    let first = gated_runs(&lab);
    assert!(first > 0);
    assert!(gated_unknown(&lab).await > 0);
    scan_level(&lab, &worker, ScanLevel::Maximum).await;
    assert_eq!(gated_runs(&lab), first);
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn light_and_custom_scans_never_run_a_gated_template(pool: PgPool) {
    let lab = lab(pool).await;
    // A light scan needs something of its own to run.
    let directory = lab.tools_dir().join("nuclei-templates/http/exposures");
    std::fs::create_dir_all(&directory).unwrap();
    std::fs::write(
        directory.join("env-file.yaml"),
        "id: env-file\ninfo:\n  name: x\n  tags: exposure\nhttp:\n  - raw:\n# digest: 00\n",
    )
    .unwrap();
    gated_bundle(&lab, "");
    let worker = worker(&lab);
    for level in [ScanLevel::Light, ScanLevel::Custom] {
        scan_level(&lab, &worker, level).await;
        assert_eq!(gated_runs(&lab), 0, "{level:?}");
    }
}

/// A secret header and a plain one.
/// What the image build leaves behind.
fn mark_reviewed(lab: &Lab) {
    let bundle = lab.tools_dir().join("nuclei-templates");
    std::fs::create_dir_all(bundle.join("oob")).unwrap();
    std::fs::write(bundle.join(".oob-reviewed"), "").unwrap();
}

struct MixedIdentity;

impl IdentityProvider for MixedIdentity {
    fn headers<'a>(
        &'a self,
        _project_id: i64,
        _asset_id: i64,
    ) -> BoxFuture<'a, Result<Vec<IdentityHeader>, IdentityError>> {
        Box::pin(async {
            let header = |name: &str, value: &str, is_secret| IdentityHeader {
                name: name.to_owned(),
                value: value.to_owned(),
                is_secret,
            };
            Ok(vec![
                header("Authorization", "Bearer scan-secret", true),
                header("X-Scan-Marker", "limes-marker", false),
            ])
        })
    }

    fn oob_server<'a>(
        &'a self,
        _project_id: i64,
    ) -> BoxFuture<'a, Result<Option<OobServer>, IdentityError>> {
        Box::pin(async {
            Ok(Some(OobServer {
                url: "https://oob.example.net".to_owned(),
                token: None,
            }))
        })
    }
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn the_out_of_band_pass_sends_no_identity_secret(pool: PgPool) {
    let lab = lab(pool).await;
    mark_reviewed(&lab);
    let tools = lab.tools_dir();
    lab.tool(
        "nuclei",
        &format!(
            "case \"$*\" in *-iserver*) out='{0}/oob.headers';; *) out='{0}/main.headers';; esac\n\
             while [ $# -gt 0 ]; do [ \"$1\" = -H ] && cat \"$2\" >> \"$out\"; shift; done",
            tools.display()
        ),
    );
    let mut config = lab.config();
    config.nuclei = true;
    let worker = lab.worker_with(
        config,
        FakeResolver::public(),
        Arc::new(MixedIdentity),
        Arc::new(DatabaseFindingSink::new(lab.pool.clone())),
    );
    scan_level(&lab, &worker, ScanLevel::Maximum).await;
    let sent = |name: &str| std::fs::read_to_string(tools.join(name)).unwrap();
    assert!(sent("main.headers").contains("scan-secret"));
    let oob = sent("oob.headers");
    assert!(oob.contains("X-Scan-Marker: limes-marker"), "{oob}");
    assert!(!oob.contains("scan-secret"), "{oob}");
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn a_gated_run_sends_the_plain_identity_headers_only(pool: PgPool) {
    let lab = lab(pool).await;
    let sent = lab.tools_dir().join("gated.headers");
    gated_bundle(
        &lab,
        &format!(
            "while [ $# -gt 0 ]; do [ \"$1\" = -H ] && cat \"$2\" >> '{}'; shift; done",
            sent.display()
        ),
    );
    let mut config = lab.config();
    config.nuclei = true;
    let worker = lab.worker_with(
        config,
        FakeResolver::public(),
        Arc::new(MixedIdentity),
        Arc::new(DatabaseFindingSink::new(lab.pool.clone())),
    );
    scan_level(&lab, &worker, ScanLevel::Maximum).await;
    let sent = std::fs::read_to_string(sent).unwrap();
    assert!(sent.contains("X-Scan-Marker: limes-marker"), "{sent}");
    assert!(!sent.contains("scan-secret"), "{sent}");
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn an_oob_server_is_used_by_a_maximum_run_and_its_token_stays_out_of_the_command(
    pool: PgPool,
) {
    let lab = lab(pool).await;
    let secrets = Arc::new(SecretBox::new(vec![Key::new(1, &[9u8; 32]).unwrap()]).unwrap());
    let tools = lab.tools_dir();
    lab.tool(
        "nuclei",
        &format!(
            "printf '%s ' \"$@\" >> '{tools}/nuclei.argv'\nwhile [ $# -gt 0 ]; do case \"$1\" in -config) cat \"$2\" > '{tools}/nuclei.config';; esac; shift; done\necho >> '{tools}/nuclei.argv'",
            tools = tools.display()
        ),
    );
    let set = async |url: &str, token: &str| {
        let sealed_token = Some(
            secrets
                .encrypt(token.as_bytes(), &oob::seal_context(lab.project))
                .unwrap(),
        );
        let setting = oob::OobSetting {
            url: url.to_owned(),
            sealed_token,
        };
        oob::set(&lab.pool, lab.project, lab.user, Some(&setting))
            .await
            .unwrap();
    };
    let run = async |level: ScanLevel, resolver: FakeResolver| {
        for name in ["nuclei.argv", "nuclei.config"] {
            let _ = std::fs::remove_file(tools.join(name));
        }
        let mut config = lab.config();
        config.nuclei = true;
        let worker = lab.worker_with(
            config,
            resolver,
            Arc::new(DatabaseIdentity::new(
                lab.pool.clone(),
                Some(secrets.clone()),
            )),
            Arc::new(DatabaseFindingSink::new(lab.pool.clone())),
        );
        scan_level(&lab, &worker, level).await;
        let read = |name: &str| std::fs::read_to_string(tools.join(name)).unwrap_or_default();
        (read("nuclei.argv"), read("nuclei.config"))
    };

    // A bundle that was not pruned keeps every callback template switched off.
    set("https://oob.example.net", "tok-12345678").await;
    let (argv, _) = run(ScanLevel::Maximum, FakeResolver::public()).await;
    assert!(argv.contains("-ni") && !argv.contains("-iserver"), "{argv}");
    mark_reviewed(&lab);

    let (argv, config) = run(ScanLevel::Maximum, FakeResolver::public()).await;
    // Only the pass with the reviewed templates gets the server.
    for line in argv.lines() {
        assert_eq!(
            line.contains("nuclei-templates/oob "),
            line.contains("-iserver"),
            "{line}"
        );
        assert_eq!(line.contains("-iserver"), !line.contains(" -ni "), "{line}");
    }
    assert!(argv.contains("-iserver https://oob.example.net"), "{argv}");
    assert!(!argv.contains("tok-12345678"), "{argv}");
    assert_eq!(config.trim(), "interactsh-token: 'tok-12345678'");

    let (argv, _) = run(ScanLevel::Standard, FakeResolver::public()).await;
    assert!(argv.contains("-ni") && !argv.contains("-iserver"), "{argv}");

    // The server's name no longer points at a public address.
    let resolver = FakeResolver::public().with("oob.example.net", &["10.0.0.1"]);
    let (argv, _) = run(ScanLevel::Maximum, resolver).await;
    assert!(argv.contains("-ni") && !argv.contains("-iserver"), "{argv}");

    // A stored token too short to redact is left out instead of failing the stage.
    set("https://oob.example.net", "ab").await;
    let (argv, config) = run(ScanLevel::Maximum, FakeResolver::public()).await;
    assert!(
        argv.contains("-iserver") && !argv.contains("-config"),
        "{argv}"
    );
    assert!(config.is_empty());

    // Nor is a stored address that would be read as two servers.
    set("https://oob.example.net,evil.example.net", "tok-12345678").await;
    let (argv, _) = run(ScanLevel::Maximum, FakeResolver::public()).await;
    assert!(!argv.contains("-iserver"), "{argv}");
}
