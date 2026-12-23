//! The nuclei stage against a real Postgres (`DATABASE_URL`) and a fake nuclei: what it is given, how its CVEs merge with
//! groma's and vigil's, and what may close a finding.

mod support;

use limes_db::scans::RunMode;
use limes_pipeline::{DatabaseFindingSink, NoIdentity, Worker};
use serde_json::Value;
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
        r#"{{"template-id":"{template}","info":{{"name":"Test flaw","severity":"critical","classification":{classification}}},"matched-at":"{url}"}}"#
    )
}

fn error(template: &str, kind: &str) -> String {
    format!(
        r#"{{"template":"/t/http/cves/2021/{template}.yaml","input":"{SERVICE}/x","address":"app.example.com:18080","error":"e","kind":"{kind}"}}"#
    )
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
        Arc::new(StaticIdentity(vec![(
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
    assert_eq!(stages[5..], ["checks", "nuclei", "crawl", "dast"]);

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
    lab.tool("vigil", "echo '{\"scan_result\":{\"findings\":[]}}'");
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
