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
    // Adding alone does not authorise an address or network.
    assert!(
        waf_audit::owned_addresses(&pool, project, 443)
            .await
            .unwrap()
            .is_empty()
    );
    sqlx::query("UPDATE assets SET active_authorized = true WHERE id = ANY($1)")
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
    let owned = waf_audit::owned_addresses(&pool, project, 443)
        .await
        .unwrap();
    assert_eq!(owned, ["93.184.216.34", "93.184.217.5"]);

    // The one with the port open is asked first.
    sqlx::query(
        "INSERT INTO asset_facts (project_id, asset_id, kind, key, value, value_hash, source)
         SELECT project_id, id, 'ports', 'tcp:443', '{}', decode(repeat('00', 32), 'hex'), 'groma'
         FROM assets WHERE value = '93.184.217.5'",
    )
    .execute(&pool)
    .await
    .unwrap();
    let owned = waf_audit::owned_addresses(&pool, project, 443)
        .await
        .unwrap();
    assert_eq!(owned, ["93.184.217.5", "93.184.216.34"]);

    // Without its network, an address a scan found is no longer approved.
    sqlx::query("UPDATE assets SET active_authorized = false WHERE id = $1")
        .bind(network)
        .execute(&pool)
        .await
        .unwrap();
    let owned = waf_audit::owned_addresses(&pool, project, 80)
        .await
        .unwrap();
    assert_eq!(owned, ["93.184.216.34"]);
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn an_address_is_authorised_only_by_saying_so(pool: PgPool) {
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
    for (kind, value) in [
        (AssetKind::Ip, "93.184.216.34"),
        (AssetKind::Cidr, "93.184.217.0/24"),
    ] {
        let plain = assets::add_target(&pool, project, kind, value, user, false)
            .await
            .unwrap();
        assert!(!plain.testing_authorised);
        let id = plain.asset.id;
        let authorised = assets::active_authorized(&pool, project, id).await.unwrap();
        assert_eq!(authorised, Some(false), "{value}");
        let confirmed = assets::add_target(&pool, project, kind, value, user, true)
            .await
            .unwrap();
        assert!(confirmed.testing_authorised, "{value}");
        assert!(
            assets::set_active_authorized(&pool, project, id, false)
                .await
                .unwrap()
        );
    }
}
