//! What a successful stage retires when a service or a fact disappears: findings of a category that no longer
//! applies, and the facts of every kind the stage produces.

mod support;

use limes_core::finding::{Category, Confidence, Severity, Source, normalise_location};
use limes_db::assets;
use limes_db::findings::{self, NewDefinition, Observation};
use limes_db::scans::RunMode;
use limes_pipeline::{CheckContext, evaluate_checks};
use serde_json::json;
use sqlx::PgPool;
use support::{FakeResolver, Lab};

async fn fact(lab: &Lab, asset: i64, kind: &str, key: &str, value: serde_json::Value) {
    let mut connection = lab.pool.acquire().await.unwrap();
    assets::record_fact(
        &mut connection,
        lab.project,
        asset,
        kind,
        key,
        &value,
        "httpx",
    )
    .await
    .unwrap();
}

async fn finding_status(lab: &Lab, definition: &str) -> String {
    sqlx::query_scalar("SELECT status FROM findings WHERE project_id = $1 AND definition_id = $2")
        .bind(lab.project)
        .bind(definition)
        .fetch_one(&lab.pool)
        .await
        .unwrap()
}

async fn coverage_status(lab: &Lab, asset: i64, category: &str) -> Option<String> {
    sqlx::query_scalar(
        "SELECT status FROM asset_category_coverage WHERE asset_id = $1 AND category = $2",
    )
    .bind(asset)
    .bind(category)
    .fetch_optional(&lab.pool)
    .await
    .unwrap()
}

async fn vigil_finding(lab: &Lab, asset: i64, class: &str) {
    let definition = format!("vigil:{class}");
    let mut connection = lab.pool.acquire().await.unwrap();
    findings::upsert_definition(
        &mut connection,
        &NewDefinition {
            id: &definition,
            source: Source::Vigil,
            category: Category::Vulnerabilities,
            labels: &[],
            title: class,
            description: "",
            why_it_matters: "",
            remediation: "",
            default_severity: Severity::High,
            scored: true,
            provisional: false,
            informational: false,
            cwe: &[],
            cve: &[],
            version: 1,
        },
    )
    .await
    .unwrap();
    let location = normalise_location(Source::Vigil, "https://example.com/", None).unwrap();
    findings::record_finding(
        &mut connection,
        lab.project,
        &Observation {
            asset_id: asset,
            definition_id: &definition,
            location: &location,
            severity: Severity::High,
            confidence: Confidence::Likely,
            evidence: &json!({}),
            run_id: None,
        },
    )
    .await
    .unwrap();
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn findings_close_when_the_checks_see_that_the_category_no_longer_applies(pool: PgPool) {
    let lab = Lab::new(pool).await;
    let asset = lab.root;
    fact(&lab, asset, "http", "http:80", json!({ "status": 200 })).await;
    evaluate_checks(&lab.pool, lab.project, asset, CheckContext::default())
        .await
        .unwrap();
    assert_eq!(finding_status(&lab, "web.https_missing").await, "open");

    // The web service is gone (a successful probe removed its facts).
    assert!(
        assets::remove_fact(
            &mut lab.pool.acquire().await.unwrap(),
            lab.project,
            asset,
            "http",
            "http:80"
        )
        .await
        .unwrap()
    );
    let outcome = evaluate_checks(&lab.pool, lab.project, asset, CheckContext::default())
        .await
        .unwrap();
    assert_eq!(outcome.fixed, 1);
    assert_eq!(finding_status(&lab, "web.https_missing").await, "fixed");
    assert_eq!(
        coverage_status(&lab, asset, "website").await.as_deref(),
        Some("not_applicable")
    );
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn a_probe_that_finds_no_web_service_closes_what_was_open_on_it(pool: PgPool) {
    let lab = Lab::new(pool).await;
    lab.install_fixture_tools();
    lab.tool("httpx", "true");
    let asset = lab.root;
    fact(&lab, asset, "http", "https:443", json!({ "status": 200 })).await;
    fact(&lab, asset, "tls", "443", json!({ "issuer_cn": "R3" })).await;
    vigil_finding(&lab, asset, "xss").await;
    assert_eq!(finding_status(&lab, "vigil:xss").await, "open");

    let worker = lab.worker(FakeResolver::public());
    let run = lab.start(RunMode::Asm).await;
    lab.drain(&worker).await;
    assert_eq!(lab.run_status(run).await, "succeeded");

    assert_eq!(finding_status(&lab, "vigil:xss").await, "fixed");
    assert_eq!(
        coverage_status(&lab, asset, "website").await.as_deref(),
        Some("not_applicable")
    );
    assert_eq!(
        coverage_status(&lab, asset, "encryption").await.as_deref(),
        Some("not_applicable")
    );
    let removed: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM change_events WHERE project_id = $1 AND kind = 'fact_removed'",
    )
    .bind(lab.project)
    .fetch_one(&lab.pool)
    .await
    .unwrap();
    assert!(removed >= 2);
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn a_failed_probe_closes_nothing(pool: PgPool) {
    let lab = Lab::new(pool).await;
    lab.install_fixture_tools();
    lab.tool("httpx", "exit 3");
    let asset = lab.root;
    fact(&lab, asset, "http", "https:443", json!({ "status": 200 })).await;
    vigil_finding(&lab, asset, "xss").await;
    let worker = lab.worker(FakeResolver::public());
    lab.start(RunMode::Asm).await;
    lab.drain(&worker).await;
    assert_eq!(finding_status(&lab, "vigil:xss").await, "open");
}

async fn tech_and_port_keys(lab: &Lab, asset: i64) -> Vec<(String, String)> {
    assets::facts(&lab.pool, lab.project, asset)
        .await
        .unwrap()
        .into_iter()
        .filter(|fact| fact.kind == "tech" || fact.kind == "ports")
        .map(|fact| (fact.kind, fact.key))
        .collect()
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn an_os_guess_groma_stops_reporting_is_removed_with_history_and_an_event(pool: PgPool) {
    let lab = Lab::new(pool).await;
    lab.install_fixture_tools();
    lab.tool("httpx", "true");
    let report = format!(
        r#"{{"findings":[
            {{"type":"open_port","severity":"info","host":"{ip}","port":6379,"protocol":"tcp"}},
            {{"type":"os-detected","severity":"info","host":"{ip}","title":"OS guess: Linux 5.x (confidence 85/100)"}}
        ]}}"#,
        ip = support::PUBLIC_IP
    );
    lab.groma_report(&report);
    let worker = lab.worker(FakeResolver::public());
    lab.start(RunMode::Asm).await;
    lab.drain(&worker).await;
    let before = tech_and_port_keys(&lab, lab.root).await;
    assert!(before.iter().any(|(kind, _)| kind == "tech"), "{before:?}");
    assert!(before.iter().any(|(kind, _)| kind == "ports"), "{before:?}");

    lab.groma_report(&support::answering_on_443());
    lab.start(RunMode::Asm).await;
    lab.drain(&worker).await;
    // The 443 that answered is all that is left.
    assert_eq!(
        tech_and_port_keys(&lab, lab.root).await,
        [("ports".to_owned(), "tcp:443".to_owned())]
    );

    let history: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM asset_fact_history WHERE project_id = $1 AND kind = 'tech'",
    )
    .bind(lab.project)
    .fetch_one(&lab.pool)
    .await
    .unwrap();
    assert!(history >= 1);
    let events: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM change_events
         WHERE project_id = $1 AND kind = 'fact_removed' AND detail ->> 'fact_kind' = 'tech'",
    )
    .bind(lab.project)
    .fetch_one(&lab.pool)
    .await
    .unwrap();
    assert_eq!(events, history);
}
