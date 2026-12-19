//! Monitoring repository against a real Postgres (`DATABASE_URL`); each test gets its own database.

use limes_core::asset::AssetKind;
use limes_db::monitoring::{self, NewSighting};
use limes_db::users::{self, NewUser};
use limes_db::{assets, projects};
use serde_json::json;
use sqlx::PgPool;

async fn project_with_root(pool: &PgPool, name: &str) -> (i64, i64) {
    let new_user = NewUser {
        username: name,
        email: None,
        password_hash: None,
        is_global_admin: false,
    };
    let user = users::create(pool, &new_user).await.unwrap().id;
    let project = projects::create(pool, name, name, user).await.unwrap().id;
    let root = assets::add_manual(pool, project, AssetKind::RootDomain, "example.com", user)
        .await
        .unwrap()
        .id;
    (project, root)
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn schedules_are_created_once_and_a_switched_off_root_stays_off(pool: PgPool) {
    let (project, root) = project_with_root(&pool, "alice").await;
    let mut connection = pool.acquire().await.unwrap();
    assert_eq!(
        monitoring::ensure_schedules(&mut connection, 1.0)
            .await
            .unwrap(),
        2
    );
    assert_eq!(
        monitoring::ensure_schedules(&mut connection, 1.0)
            .await
            .unwrap(),
        0
    );
    assert!(
        monitoring::set_monitoring(&mut connection, project, root, false)
            .await
            .unwrap()
    );
    monitoring::ensure_schedules(&mut connection, 1.0)
        .await
        .unwrap();
    assert!(
        !monitoring::is_enabled(&pool, project, root, "monitor.ct")
            .await
            .unwrap()
    );
    let due = monitoring::claim_due(&mut connection, 4_000_000_000.0, 10)
        .await
        .unwrap();
    assert!(due.is_empty(), "a root switched off is never due");
    let roots = monitoring::root_monitoring(&pool, project).await.unwrap();
    assert_eq!((roots.len(), roots[0].enabled), (1, false));
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn monitoring_cannot_be_switched_for_another_projects_or_a_non_root_asset(pool: PgPool) {
    let (alpha, root) = project_with_root(&pool, "alpha").await;
    let (beta, _) = project_with_root(&pool, "beta").await;
    let user = users::create(
        &pool,
        &NewUser {
            username: "carol",
            email: None,
            password_hash: None,
            is_global_admin: false,
        },
    )
    .await
    .unwrap()
    .id;
    let host = assets::add_manual(&pool, alpha, AssetKind::Hostname, "www.example.com", user)
        .await
        .unwrap()
        .id;
    let mut connection = pool.acquire().await.unwrap();
    assert!(
        !monitoring::set_monitoring(&mut connection, beta, root, false)
            .await
            .unwrap()
    );
    assert!(
        !monitoring::set_monitoring(&mut connection, alpha, host, false)
            .await
            .unwrap()
    );
    let rows: i64 = sqlx::query_scalar("SELECT count(*) FROM schedules")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(rows, 0);
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn the_provider_budget_is_exact_and_failures_back_off(pool: PgPool) {
    for _ in 0..3 {
        assert!(
            monitoring::claim_request(&pool, "certspotter", 3)
                .await
                .unwrap()
        );
    }
    assert!(
        !monitoring::claim_request(&pool, "certspotter", 3)
            .await
            .unwrap()
    );
    // Another provider has its own budget.
    assert!(monitoring::claim_request(&pool, "crtsh", 3).await.unwrap());

    sqlx::query("UPDATE feed_state SET window_started_at = now() - interval '2 hours'")
        .execute(&pool)
        .await
        .unwrap();
    assert!(
        monitoring::claim_request(&pool, "certspotter", 3)
            .await
            .unwrap()
    );

    monitoring::record_feed_failure(&pool, "certspotter", "http 429", None)
        .await
        .unwrap();
    let state = monitoring::feed_state(&pool, "certspotter")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        (state.consecutive_failures, state.backoff_active),
        (1, true)
    );
    assert!(
        !monitoring::claim_request(&pool, "certspotter", 3)
            .await
            .unwrap()
    );
    // Exponential growth, and a Retry-After longer than the computed delay wins (capped at six hours).
    let wait = |pool: PgPool| async move {
        sqlx::query_scalar::<_, f64>(
            "SELECT extract(epoch FROM backoff_until - now())::float8 FROM feed_state WHERE provider = 'certspotter'",
        )
        .fetch_one(&pool)
        .await
        .unwrap()
    };
    let first = wait(pool.clone()).await;
    monitoring::record_feed_failure(&pool, "certspotter", "http 503", None)
        .await
        .unwrap();
    let second = wait(pool.clone()).await;
    assert!(second > first * 1.2, "{first} then {second}");
    monitoring::record_feed_failure(&pool, "certspotter", "http 429", Some(3600))
        .await
        .unwrap();
    let told = wait(pool.clone()).await;
    assert!((3500.0..=3600.0).contains(&told), "{told}");
    monitoring::record_feed_failure(&pool, "certspotter", "http 429", Some(10_000_000))
        .await
        .unwrap();
    assert!(wait(pool.clone()).await <= 6.0 * 3600.0);
    monitoring::record_feed_success(&pool, "certspotter")
        .await
        .unwrap();
    assert!(
        monitoring::claim_request(&pool, "certspotter", 3)
            .await
            .unwrap()
    );
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn cursors_are_per_root_and_sightings_deduplicate_by_tbs_hash(pool: PgPool) {
    let (project, root) = project_with_root(&pool, "alice").await;
    let mut connection = pool.acquire().await.unwrap();
    assert!(
        monitoring::cursor(&mut connection, project, "certspotter", root)
            .await
            .unwrap()
            .is_none()
    );
    monitoring::save_cursor(
        &mut connection,
        project,
        "certspotter",
        root,
        &json!({"after": "7"}),
    )
    .await
    .unwrap();
    monitoring::save_cursor(
        &mut connection,
        project,
        "certspotter",
        root,
        &json!({"after": "9"}),
    )
    .await
    .unwrap();
    let saved = monitoring::cursor(&mut connection, project, "certspotter", root)
        .await
        .unwrap();
    assert_eq!(saved, Some(json!({"after": "9"})));

    let names = vec!["www.example.com".to_owned()];
    let sighting = NewSighting {
        asset_id: root,
        tbs_sha256: &[1; 32],
        cert_sha256: None,
        names: &names,
        other_names: 0,
        wildcard: false,
        issuer: Some("Test CA"),
        not_before_epoch: Some(1_700_000_000),
        not_after_epoch: None,
        source: "certspotter",
    };
    assert!(
        monitoring::insert_sighting(&mut connection, project, &sighting)
            .await
            .unwrap()
            .is_some()
    );
    assert!(
        monitoring::insert_sighting(&mut connection, project, &sighting)
            .await
            .unwrap()
            .is_none()
    );
    let recent = monitoring::recent_sightings(&pool, project, 10)
        .await
        .unwrap();
    assert_eq!(recent.len(), 1);
    assert_eq!(recent[0].names, names);
}
