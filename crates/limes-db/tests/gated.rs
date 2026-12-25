//! The once-per-service limit against a real Postgres (`DATABASE_URL`).

use limes_core::asset::AssetKind;
use limes_db::scans::{self, RunMode, RunTrigger};
use limes_db::users::{self, NewUser};
use limes_db::{assets, gated, projects};
use sqlx::PgPool;

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn two_claims_at_once_give_the_attempt_to_exactly_one(pool: PgPool) {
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
    let root = assets::add_manual(&pool, project, AssetKind::RootDomain, "example.com", user)
        .await
        .unwrap()
        .id;
    let mut connection = pool.acquire().await.unwrap();
    let run = scans::create_run(
        &mut connection,
        project,
        Some(root),
        RunMode::Asm,
        RunTrigger::Manual,
        None,
    )
    .await
    .unwrap();
    drop(connection);

    for round in 0..20 {
        let service = format!("app{round}.example.com:443");
        let claim = || gated::claim(&pool, project, run, &service, "panel-default-login");
        let (first, second) = tokio::join!(claim(), claim());
        assert_ne!(first.unwrap(), second.unwrap(), "{service}");
    }
}
