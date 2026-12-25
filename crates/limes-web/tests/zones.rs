//! The internal zones page: networks are approved by project admins; zones and workers only by global administrators.

mod support;

use axum::http::StatusCode;
use sqlx::PgPool;
use support::*;

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn a_zone_is_set_up_and_scanned_from_the_page(pool: PgPool) {
    let global = user_without_password(&pool, "global", true).await;
    let admin = user_without_password(&pool, "admin", false).await;
    project(&pool, "alpha", "Alpha", admin).await;
    let app = app(pool.clone());
    let global = app.signed_in(global).await;
    let admin = app.signed_in(admin).await;
    let page = async |client: &Client| text(app.get(client, "/projects/alpha/zones").await).await;
    let one = async |sql: &'static str| -> i64 {
        sqlx::query_scalar(sql).fetch_one(&pool).await.unwrap()
    };

    let fields = [("project", "alpha"), ("name", "<b>Lyon</b>")];
    let created = app.post(&global, "/admin/zones", &fields).await;
    assert_eq!(location(&created), "/projects/alpha/zones");
    let refused = app.post(&admin, "/admin/zones", &fields).await;
    assert_eq!(refused.status(), StatusCode::FORBIDDEN);
    let zone = one("SELECT id FROM internal_zones").await;
    let html = page(&admin).await;
    assert!(!html.contains("<b>Lyon</b>") && !html.contains("/admin/zones"));

    let networks = format!("/projects/alpha/zones/{zone}/networks");
    for (network, days) in [
        ("8.8.8.0/24", "30"),
        ("169.254.169.254/32", "30"),
        ("10.1.0.0/24", "9999"),
        ("10.1.0.0/24", "x"),
    ] {
        let refused = app
            .post(&admin, &networks, &[("network", network), ("days", days)])
            .await;
        assert_eq!(
            refused.status(),
            StatusCode::UNPROCESSABLE_ENTITY,
            "{network}"
        );
    }
    let approved = app
        .post(
            &admin,
            &networks,
            &[("network", "10.1.0.0/24"), ("days", "30")],
        )
        .await;
    assert_eq!(approved.status(), StatusCode::SEE_OTHER);
    assert!(page(&admin).await.contains("10.1.0.0/24"));

    let asset = one("SELECT id FROM assets WHERE kind = 'cidr'").await;
    let started = app
        .post(
            &admin,
            "/projects/alpha/scans",
            &[("asset_id", &asset.to_string()), ("mode", "asm")],
        )
        .await;
    assert_eq!(started.status(), StatusCode::SEE_OTHER);
    let run_page = text(app.get(&admin, &location(&started)).await).await;
    assert!(run_page.contains("10.1.0.0/24"));

    let shown = app
        .post(
            &global,
            &format!("/admin/zones/{zone}/workers"),
            &[("label", "scanner-1")],
        )
        .await;
    assert_eq!(shown.status(), StatusCode::OK);
    assert_eq!(header_value(&shown, "cache-control"), "no-store");
    assert!(text(shown).await.contains("lme_"));
    assert!(!page(&global).await.contains("lme_"));

    let network = one("SELECT id FROM zone_networks WHERE revoked_at IS NULL").await;
    app.post(&admin, &format!("{networks}/{network}/revoke"), &[])
        .await;
    assert_eq!(
        one("SELECT count(*) FROM zone_networks WHERE revoked_at IS NULL").await,
        0
    );
    // Turning the zone off ends what is left of its runs.
    app.post(
        &global,
        &format!("/admin/zones/{zone}/state"),
        &[("enabled", "false")],
    )
    .await;
    assert_eq!(
        one("SELECT count(*) FROM scan_runs WHERE status IN ('queued', 'running')").await,
        0
    );
    let actions: Vec<String> = sqlx::query_scalar(
        "SELECT action FROM audit_events WHERE action LIKE 'zone_%' OR action LIKE 'remote_%' ORDER BY id",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(
        actions,
        [
            "zone_created",
            "zone_network_approved",
            "remote_worker_token_created",
            "zone_network_revoked",
            "zone_disabled"
        ]
    );
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn a_project_admin_cannot_reach_another_projects_zone(pool: PgPool) {
    let global = user_without_password(&pool, "global", true).await;
    let admin = user_without_password(&pool, "admin", false).await;
    let other = user_without_password(&pool, "other", false).await;
    let alpha = project(&pool, "alpha", "Alpha", admin).await;
    project(&pool, "beta", "Beta", other).await;
    let mut connection = pool.acquire().await.unwrap();
    let zone = limes_db::zones::create_zone(&mut connection, alpha, "Lyon", global)
        .await
        .unwrap()
        .id;
    let network = "10.1.0.0/24";
    limes_db::zones::approve_network(&mut connection, alpha, zone, network, 30, admin)
        .await
        .unwrap();
    let id: i64 = sqlx::query_scalar("SELECT id FROM zone_networks")
        .fetch_one(&pool)
        .await
        .unwrap();
    let app = app(pool.clone());
    let other = app.signed_in(other).await;
    let base = format!("/projects/beta/zones/{zone}/networks");
    let refused = app
        .post(&other, &base, &[("network", "10.9.0.0/24"), ("days", "30")])
        .await;
    assert_eq!(refused.status(), StatusCode::UNPROCESSABLE_ENTITY);
    app.post(&other, &format!("{base}/{id}/revoke"), &[]).await;
    let active: i64 =
        sqlx::query_scalar("SELECT count(*) FROM zone_networks WHERE revoked_at IS NULL")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(active, 1);
}
