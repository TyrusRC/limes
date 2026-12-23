//! Exploit intelligence against a real Postgres (`DATABASE_URL`) with feeds from memory: nothing is downloaded.

mod support;

use std::collections::HashMap;
use std::io::Write;

use limes_core::finding::{Category, Confidence, Severity, Source};
use limes_db::findings::{self, NewDefinition, Observation};
use limes_pipeline::{BoxFuture, FeedSource, sync_intel};
use serde_json::json;
use sqlx::PgPool;
use support::Lab;

struct Feeds(HashMap<&'static str, Vec<u8>>);

impl FeedSource for Feeds {
    fn get<'a>(&'a self, url: &'a str) -> BoxFuture<'a, Option<Vec<u8>>> {
        let feed = if url.contains("cisa.gov") {
            "kev"
        } else {
            "epss"
        };
        Box::pin(async move { self.0.get(feed).cloned() })
    }
}

fn feeds(exploited: &str) -> Feeds {
    // Padded to the size of a real catalogue: a short one is refused.
    let mut list: Vec<_> = (0..1000)
        .map(|n| json!({ "cveID": format!("CVE-1990-{n:05}"), "dateAdded": "2022-01-01" }))
        .collect();
    list.push(json!({ "cveID": exploited, "dateAdded": "2024-03-01" }));
    let kev = json!({ "vulnerabilities": list });
    let mut epss = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    epss.write_all(b"#model_version:v1\ncve,epss,percentile\nCVE-2024-0001,0.25,0.9\n")
        .unwrap();
    Feeds(HashMap::from([
        ("kev", kev.to_string().into_bytes()),
        ("epss", epss.finish().unwrap()),
    ]))
}

async fn finding_with_cve(lab: &Lab, cve: &str) {
    let none: &[String] = &[];
    let mut connection = lab.pool.acquire().await.unwrap();
    findings::upsert_definition(
        &mut connection,
        &NewDefinition {
            id: "cve:CVE-2024-0001",
            source: Source::Groma,
            category: Category::Network,
            labels: none,
            title: "a flaw",
            description: "",
            why_it_matters: "",
            remediation: "",
            default_severity: Severity::High,
            scored: true,
            provisional: false,
            informational: false,
            cwe: none,
            cve: none,
            version: 1,
        },
    )
    .await
    .unwrap();
    let finding = findings::record_finding(
        &mut connection,
        lab.project,
        &Observation {
            asset_id: lab.root,
            definition_id: "cve:CVE-2024-0001",
            location: "tcp:22",
            severity: Severity::High,
            confidence: Confidence::Likely,
            evidence: &json!({}),
            run_id: None,
        },
    )
    .await
    .unwrap();
    findings::record_finding_cve(&mut connection, lab.project, finding.id, cve)
        .await
        .unwrap();
}

async fn intel_of(pool: &PgPool) -> (Option<f32>, bool, Option<String>) {
    sqlx::query_as("SELECT epss, kev, kev_added::text FROM cve_intel WHERE cve = 'CVE-2024-0001'")
        .fetch_one(pool)
        .await
        .unwrap()
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn feeds_set_and_clear_kev_and_a_failed_download_changes_nothing(pool: PgPool) {
    let lab = Lab::new(pool).await;
    let listed = feeds("CVE-2024-0001");
    let unlisted = feeds("CVE-2000-0000");
    // No CVE, nothing to ask for.
    assert_eq!(sync_intel(&lab.pool, &listed).await.unwrap(), 0);
    finding_with_cve(&lab, "CVE-2024-0001").await;

    assert_eq!(sync_intel(&lab.pool, &listed).await.unwrap(), 1);
    assert_eq!(
        intel_of(&lab.pool).await,
        (Some(0.25), true, Some("2024-03-01".to_owned()))
    );
    // Fresh enough: not read again.
    assert_eq!(sync_intel(&lab.pool, &unlisted).await.unwrap(), 0);

    sqlx::query("UPDATE cve_intel SET synced_at = now() - interval '2 days'")
        .execute(&lab.pool)
        .await
        .unwrap();
    let broken = Feeds(HashMap::new());
    assert_eq!(sync_intel(&lab.pool, &broken).await.unwrap(), 0);
    assert!(intel_of(&lab.pool).await.1);

    // Gone from the catalogue.
    assert_eq!(sync_intel(&lab.pool, &unlisted).await.unwrap(), 1);
    assert_eq!(intel_of(&lab.pool).await, (Some(0.25), false, None));
}
