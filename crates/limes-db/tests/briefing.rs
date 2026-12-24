//! The machine-interface read models against a real Postgres: keyset paging, project isolation, literal search
//! and timestamp validation.

use limes_core::asset::AssetKind;
use limes_db::briefing;
use limes_db::monitoring;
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

async fn event(pool: &PgPool, project: i64, asset: i64, kind: &str, title: &str) {
    let mut connection = pool.acquire().await.unwrap();
    monitoring::record_event(&mut connection, project, kind, asset, 2, title, &json!({}))
        .await
        .unwrap();
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn change_events_page_newest_first_and_stay_inside_the_project(pool: PgPool) {
    let (alpha, alpha_root) = project_with_root(&pool, "alpha").await;
    let (beta, beta_root) = project_with_root(&pool, "beta").await;
    for number in 0..5 {
        event(
            &pool,
            alpha,
            alpha_root,
            "dns_changed",
            &format!("a{number}"),
        )
        .await;
    }
    event(&pool, beta, beta_root, "dns_changed", "other project").await;

    let first = briefing::change_events_page(&pool, alpha, None, None, i64::MAX, 3)
        .await
        .unwrap();
    assert_eq!(
        first
            .iter()
            .map(|row| row.title.as_str())
            .collect::<Vec<_>>(),
        ["a4", "a3", "a2"]
    );
    let second =
        briefing::change_events_page(&pool, alpha, None, None, first.last().unwrap().id, 3)
            .await
            .unwrap();
    assert_eq!(second.len(), 2);
    assert!(second.iter().all(|row| row.title.starts_with('a')));

    let only_ct =
        briefing::change_events_page(&pool, alpha, Some("ct_new_name"), None, i64::MAX, 10)
            .await
            .unwrap();
    assert!(only_ct.is_empty());
    let future = briefing::change_events_page(&pool, alpha, None, Some("2999-01-01"), i64::MAX, 10)
        .await
        .unwrap();
    assert!(future.is_empty());
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn timestamps_are_checked_by_the_database(pool: PgPool) {
    assert!(
        briefing::is_valid_timestamp(&pool, "2026-01-02T03:04:05Z")
            .await
            .unwrap()
    );
    assert!(
        briefing::is_valid_timestamp(&pool, "2026-01-02")
            .await
            .unwrap()
    );
    assert!(
        !briefing::is_valid_timestamp(&pool, "2026-13-45")
            .await
            .unwrap()
    );
    assert!(
        !briefing::is_valid_timestamp(&pool, "yesterday-ish")
            .await
            .unwrap()
    );
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn search_matches_literally_and_only_in_its_project(pool: PgPool) {
    let (alpha, _) = project_with_root(&pool, "alpha").await;
    let (_beta, _) = project_with_root(&pool, "beta").await;
    let hits = briefing::search_assets(&pool, alpha, "EXAMPLE", 10)
        .await
        .unwrap();
    assert_eq!(hits.len(), 1);
    // `%` and `_` are plain characters, not wildcards.
    assert!(
        briefing::search_assets(&pool, alpha, "%", 10)
            .await
            .unwrap()
            .is_empty()
    );
    assert!(
        briefing::search_assets(&pool, alpha, "exa_ple", 10)
            .await
            .unwrap()
            .is_empty()
    );
    assert_eq!(briefing::escape_like(r"a%b_c\d"), r"a\%b\_c\\d");
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn coverage_counts_start_empty(pool: PgPool) {
    let (alpha, _) = project_with_root(&pool, "alpha").await;
    let coverage = briefing::scan_coverage(&pool, alpha).await.unwrap();
    assert_eq!(coverage.scannable_roots, 1);
    assert_eq!(coverage.runs_in_flight, 0);
    assert!(coverage.last_run_at.is_none());
    let (total, rows) = briefing::assets_needing_review(&pool, alpha, 5)
        .await
        .unwrap();
    assert_eq!((total, rows.len()), (0, 0));
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn projects_come_with_their_roles_in_one_query(pool: PgPool) {
    let (alpha, _) = project_with_root(&pool, "alpha").await;
    let user: i64 = sqlx::query_scalar("SELECT user_id FROM project_members WHERE project_id = $1")
        .bind(alpha)
        .fetch_one(&pool)
        .await
        .unwrap();
    let listed = projects::list_with_roles_for_user(&pool, user)
        .await
        .unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].0.slug, "alpha");
    assert_eq!(listed[0].1, Some(limes_core::role::Role::Admin));
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn fact_events_come_with_the_value_before_and_after(pool: PgPool) {
    let (alpha, root) = project_with_root(&pool, "alpha").await;
    let (beta, _) = project_with_root(&pool, "beta").await;
    for title in ["one", "two", "three"] {
        let mut connection = pool.acquire().await.unwrap();
        let value = json!({ "title": title });
        assets::record_fact(
            &mut connection,
            alpha,
            root,
            "http",
            "https:443",
            &value,
            "test",
        )
        .await
        .unwrap();
    }
    let events: Vec<i64> = briefing::change_events_page(&pool, alpha, None, None, i64::MAX, 10)
        .await
        .unwrap()
        .iter()
        .filter(|event| event.kind.starts_with("fact_"))
        .map(|event| event.id)
        .collect();
    let mut known = briefing::fact_values(&pool, alpha, &events).await.unwrap();
    known.sort_by_key(|values| values.event_id);
    let title = |value: &Option<serde_json::Value>| value.as_ref().map(|v| v["title"].clone());
    let shown: Vec<_> = known
        .iter()
        .map(|values| (title(&values.before), title(&values.after)))
        .collect();
    let (one, two, three) = (json!("one"), json!("two"), json!("three"));
    assert_eq!(
        shown,
        [
            (None, Some(one.clone())),
            (Some(one), Some(two.clone())),
            (Some(two), Some(three)),
        ]
    );
    let foreign = briefing::fact_values(&pool, beta, &events).await.unwrap();
    assert!(foreign.is_empty());
}
