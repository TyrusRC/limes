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
