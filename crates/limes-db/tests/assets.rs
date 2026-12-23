//! Inventory behaviour against a real Postgres (`DATABASE_URL`); each test gets its own database.

use limes_core::asset::AssetKind;
use limes_db::assets::{self, FactChange};
use limes_db::users::{self, NewUser};
use limes_db::{DbError, projects};
use serde_json::json;
use sqlx::PgPool;

async fn project(pool: &PgPool, name: &str) -> (i64, i64) {
    let new_user = NewUser {
        username: name,
        email: None,
        password_hash: None,
        is_global_admin: false,
    };
    let user = users::create(pool, &new_user).await.unwrap().id;
    let project = projects::create(pool, name, name, user).await.unwrap().id;
    (project, user)
}

async fn record_dns(
    pool: &PgPool,
    project_id: i64,
    asset_id: i64,
    value: serde_json::Value,
) -> FactChange {
    let mut connection = pool.acquire().await.unwrap();
    assets::record_fact(
        &mut connection,
        project_id,
        asset_id,
        "dns",
        "A",
        &value,
        "dnsx",
    )
    .await
    .unwrap()
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn manual_assets_are_normalised_deduplicated_and_scoped(pool: PgPool) {
    let (project_id, user) = project(&pool, "alice").await;
    let root = assets::add_manual(
        &pool,
        project_id,
        AssetKind::RootDomain,
        " Example.COM. ",
        user,
    )
    .await
    .unwrap();
    assert_eq!(
        (root.value.as_str(), root.scope_tier.as_str()),
        ("example.com", "owned_root")
    );
    let again = assets::add_manual(
        &pool,
        project_id,
        AssetKind::RootDomain,
        "example.com",
        user,
    )
    .await
    .unwrap();
    assert_eq!(again.id, root.id);

    let inside = assets::add_manual(
        &pool,
        project_id,
        AssetKind::Hostname,
        "WWW.example.com",
        user,
    )
    .await
    .unwrap();
    assert_eq!(inside.scope_tier, "owned_host");
    let outside = assets::add_manual(
        &pool,
        project_id,
        AssetKind::Hostname,
        "evilexample.com",
        user,
    )
    .await
    .unwrap();
    assert_eq!(outside.scope_tier, "candidate");

    for bad in ["localhost", "*.example.com", "10.0.0.1"] {
        let kind = if bad.starts_with("10.") {
            AssetKind::Ip
        } else {
            AssetKind::Hostname
        };
        assert!(matches!(
            assets::add_manual(&pool, project_id, kind, bad, user).await,
            Err(DbError::Invalid)
        ));
    }
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn one_project_cannot_see_or_use_another_projects_assets(pool: PgPool) {
    let (first, first_user) = project(&pool, "alice").await;
    let (second, second_user) = project(&pool, "bob").await;
    let secret = assets::add_manual(
        &pool,
        first,
        AssetKind::RootDomain,
        "example.com",
        first_user,
    )
    .await
    .unwrap();

    assert!(
        assets::find(&pool, second, secret.id)
            .await
            .unwrap()
            .is_none()
    );
    assert!(assets::list(&pool, second, 0, 50).await.unwrap().is_empty());
    assert!(
        assets::facts(&pool, second, secret.id)
            .await
            .unwrap()
            .is_empty()
    );
    // The same value in another project is a different asset.
    let own = assets::add_manual(
        &pool,
        second,
        AssetKind::RootDomain,
        "example.com",
        second_user,
    )
    .await
    .unwrap();
    assert_ne!(own.id, secret.id);

    // The database refuses a fact that points at another project's asset.
    let mut connection = pool.acquire().await.unwrap();
    let result = assets::record_fact(
        &mut connection,
        second,
        secret.id,
        "dns",
        "A",
        &json!(["1.1.1.1"]),
        "dnsx",
    )
    .await;
    assert!(result.is_err());
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn only_changes_reach_the_history_and_the_event_log(pool: PgPool) {
    let (project_id, user) = project(&pool, "alice").await;
    let host = assets::add_manual(
        &pool,
        project_id,
        AssetKind::Hostname,
        "www.example.com",
        user,
    )
    .await
    .unwrap();
    let first = json!({"a": ["1.1.1.1"], "ttl": 60});
    let reordered_keys = json!({"ttl": 60, "a": ["1.1.1.1"]});
    let moved = json!({"a": ["2.2.2.2"], "ttl": 60});
    assert_eq!(
        record_dns(&pool, project_id, host.id, first).await,
        FactChange::New
    );
    assert_eq!(
        record_dns(&pool, project_id, host.id, reordered_keys).await,
        FactChange::Unchanged
    );
    assert_eq!(
        record_dns(&pool, project_id, host.id, moved.clone()).await,
        FactChange::Changed
    );
    assert_eq!(
        record_dns(&pool, project_id, host.id, moved).await,
        FactChange::Unchanged
    );

    let history = assets::fact_history(&pool, project_id, host.id)
        .await
        .unwrap();
    assert_eq!(history.len(), 1);
    assert_eq!(history[0].value["a"], json!(["1.1.1.1"]));
    let current = assets::facts(&pool, project_id, host.id).await.unwrap();
    assert_eq!(current.len(), 1);
    assert_eq!(current[0].value["a"], json!(["2.2.2.2"]));
    let events: (i64,) = sqlx::query_as("SELECT count(*) FROM change_events WHERE project_id = $1")
        .bind(project_id)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(
        events.0, 2,
        "one event for the new fact, one for the change"
    );
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn deleting_a_project_removes_its_inventory(pool: PgPool) {
    let (project_id, user) = project(&pool, "alice").await;
    let host = assets::add_manual(
        &pool,
        project_id,
        AssetKind::Hostname,
        "a.example.com",
        user,
    )
    .await
    .unwrap();
    let mut connection = pool.acquire().await.unwrap();
    assets::record_fact(
        &mut connection,
        project_id,
        host.id,
        "dns",
        "A",
        &json!(1),
        "dnsx",
    )
    .await
    .unwrap();
    drop(connection);
    sqlx::query("DELETE FROM projects WHERE id = $1")
        .bind(project_id)
        .execute(&pool)
        .await
        .unwrap();
    let left: (i64,) =
        sqlx::query_as("SELECT (SELECT count(*) FROM assets) + (SELECT count(*) FROM asset_facts)")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(left.0, 0);
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn discovered_hosts_follow_the_scope_gate_and_never_become_active_testable(pool: PgPool) {
    let (project_id, user) = project(&pool, "alice").await;
    let root = assets::add_manual(
        &pool,
        project_id,
        AssetKind::RootDomain,
        "example.com",
        user,
    )
    .await
    .unwrap();
    let mut connection = pool.acquire().await.unwrap();

    let owned = assets::record_discovered_host(&mut connection, project_id, "API.Example.com.")
        .await
        .unwrap();
    assert!(owned.created);
    assert_eq!(owned.scope_tier, "owned_host");
    let foreign = assets::record_discovered_host(&mut connection, project_id, "evil-example.com")
        .await
        .unwrap();
    assert_eq!(foreign.scope_tier, "candidate");
    let lookalike =
        assets::record_discovered_host(&mut connection, project_id, "example.com.evil.net")
            .await
            .unwrap();
    assert_eq!(lookalike.scope_tier, "candidate");

    let rows: Vec<(String, String, bool, Option<i64>)> = sqlx::query_as(
        "SELECT value, scope_tier, active_authorized, parent_id FROM assets
         WHERE project_id = $1 AND kind = 'hostname' ORDER BY value",
    )
    .bind(project_id)
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(rows.len(), 3);
    for (value, tier, authorised, parent) in rows {
        match tier.as_str() {
            "owned_host" => assert_eq!((authorised, parent), (true, Some(root.id)), "{value}"),
            _ => assert_eq!((authorised, parent), (false, None), "{value}"),
        }
    }

    // Seeing a candidate again, or an owned host, keeps its tier; it is never promoted.
    let again = assets::record_discovered_host(&mut connection, project_id, "evil-example.com")
        .await
        .unwrap();
    assert_eq!(
        (again.created, again.scope_tier.as_str()),
        (false, "candidate")
    );
    // The root listed by a scanner is the root asset, not a duplicate hostname.
    let root_again = assets::record_discovered_host(&mut connection, project_id, "example.com")
        .await
        .unwrap();
    assert_eq!((root_again.asset_id, root_again.created), (root.id, false));
    // Hostile values are refused.
    for hostile in ["*.example.com", "a b.example.com", "", "1.2.3.4"] {
        assert!(
            assets::record_discovered_host(&mut connection, project_id, hostile)
                .await
                .is_err(),
            "{hostile:?}"
        );
    }
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn a_discovered_name_under_another_projects_root_is_a_candidate(pool: PgPool) {
    let (project_a, user_a) = project(&pool, "alice").await;
    let (project_b, _) = project(&pool, "bob").await;
    assets::add_manual(
        &pool,
        project_a,
        AssetKind::RootDomain,
        "example.com",
        user_a,
    )
    .await
    .unwrap();
    let mut connection = pool.acquire().await.unwrap();
    let found = assets::record_discovered_host(&mut connection, project_b, "www.example.com")
        .await
        .unwrap();
    assert_eq!(found.scope_tier, "candidate");
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn certificate_names_add_only_unknown_hosts_under_an_owned_root(pool: PgPool) {
    let (project_id, user) = project(&pool, "carol").await;
    assets::add_manual(
        &pool,
        project_id,
        AssetKind::RootDomain,
        "example.com",
        user,
    )
    .await
    .unwrap();
    let mut connection = pool.acquire().await.unwrap();
    let names = [
        "example.com",
        "New.example.com",
        "*.example.com",
        "other-customer.net",
        "new.example.com",
    ]
    .map(str::to_owned);

    let created = assets::record_certificate_names(&mut connection, project_id, &names)
        .await
        .unwrap();
    assert_eq!(created, 1);

    let hosts: Vec<(String, String)> =
        sqlx::query_as("SELECT value, scope_tier FROM assets WHERE project_id = $1 ORDER BY value")
            .bind(project_id)
            .fetch_all(&pool)
            .await
            .unwrap();
    let hosts: Vec<(&str, &str)> = hosts
        .iter()
        .map(|(a, b)| (a.as_str(), b.as_str()))
        .collect();
    assert_eq!(
        hosts,
        [
            ("example.com", "owned_root"),
            ("new.example.com", "owned_host")
        ]
    );
}
