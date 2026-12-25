//! Which addresses a WAF audit may ask, against a real Postgres (`DATABASE_URL`).

use limes_core::asset::AssetKind;
use limes_db::users::{self, NewUser};
use limes_db::{assets, projects, waf_audit};
use sqlx::PgPool;

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn only_addresses_approved_for_scanning_are_origin_candidates(pool: PgPool) {
    let new_user = NewUser {
        username: "alice",
        email: None,
        password_hash: None,
        is_global_admin: false,
    };
    let user = users::create(&pool, &new_user).await.unwrap().id;
    let project = projects::create(&pool, "alice", "alice", user)
        .await
        .unwrap()
        .id;
    let address = assets::add_manual(&pool, project, AssetKind::Ip, "93.184.216.34", user)
        .await
        .unwrap()
        .id;
    let network = assets::add_manual(&pool, project, AssetKind::Cidr, "93.184.217.0/24", user)
        .await
        .unwrap()
        .id;
    sqlx::query(
        "UPDATE assets SET active_authorized = true, scope_tier = 'owned_host' WHERE id = ANY($1)",
    )
    .bind([address, network])
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO assets (project_id, kind, value, scope_tier, active_authorized, derived_from_network)
         VALUES ($1, 'ip', '93.184.217.5', 'owned_host', true, true)",
    )
    .bind(project)
    .execute(&pool)
    .await
    .unwrap();
    let owned = waf_audit::owned_addresses(&pool, project).await.unwrap();
    assert_eq!(owned, ["93.184.216.34", "93.184.217.5"]);

    // Without its network, an address a scan found is no longer approved.
    sqlx::query("UPDATE assets SET active_authorized = false WHERE id = $1")
        .bind(network)
        .execute(&pool)
        .await
        .unwrap();
    let owned = waf_audit::owned_addresses(&pool, project).await.unwrap();
    assert_eq!(owned, ["93.184.216.34"]);
}
