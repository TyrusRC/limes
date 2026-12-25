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

/// A project with a zone, an approved network and a standard member.
struct Ready {
    global: i64,
    admin: i64,
    member: i64,
    project: i64,
    zone: i64,
    network: i64,
    asset: i64,
}

async fn ready(pool: &PgPool) -> Ready {
    let global = user_without_password(pool, "global", true).await;
    let admin = user_without_password(pool, "admin", false).await;
    let user = user_without_password(pool, "standard", false).await;
    let project = project(pool, "alpha", "Alpha", admin).await;
    member(pool, project, user, limes_core::role::Role::Standard).await;
    let mut connection = pool.acquire().await.unwrap();
    let zone = limes_db::zones::create_zone(&mut connection, project, "Lyon", global)
        .await
        .unwrap()
        .id;
    limes_db::zones::approve_network(&mut connection, project, zone, "10.1.0.0/24", 30, admin)
        .await
        .unwrap();
    let network = limes_db::zones::list_networks(pool, project).await.unwrap()[0].clone();
    Ready {
        global,
        admin,
        member: user,
        project,
        zone,
        network: network.id,
        asset: network.asset_id,
    }
}

async fn runs(pool: &PgPool) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM scan_runs")
        .fetch_one(pool)
        .await
        .unwrap()
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn only_a_project_admin_starts_or_repeats_a_zone_scan(pool: PgPool) {
    let ready = ready(&pool).await;
    let app = app(pool.clone());
    let admin = app.signed_in(ready.admin).await;
    let standard = app.signed_in(ready.member).await;
    let asset = ready.asset.to_string();
    let fields = [("asset_id", asset.as_str()), ("mode", "asm")];
    let refused = app.post(&standard, "/projects/alpha/scans", &fields).await;
    assert_eq!(refused.status(), StatusCode::FORBIDDEN);
    assert_eq!(runs(&pool).await, 0);
    let started = app.post(&admin, "/projects/alpha/scans", &fields).await;
    let run = location(&started);

    for sql in [
        "UPDATE scan_jobs SET status = 'failed', finished_at = now()",
        "UPDATE scan_runs SET status = 'failed', finished_at = now()",
        "UPDATE jobs SET status = 'dead', finished_at = now()",
    ] {
        sqlx::query(sql).execute(&pool).await.unwrap();
    }
    let retry = format!("{run}/retry");
    app.post(&standard, &retry, &[]).await;
    assert_eq!(runs(&pool).await, 1);
    // The retry of the system page takes the same way, so it makes a new run instead of reviving the job.
    let job: i64 = sqlx::query_scalar("SELECT id FROM jobs WHERE queue = 'remote'")
        .fetch_one(&pool)
        .await
        .unwrap();
    let global = app.signed_in(ready.global).await;
    app.post(&global, &format!("/admin/system/jobs/{job}/retry"), &[])
        .await;
    assert_eq!(runs(&pool).await, 2);
    let status: String = sqlx::query_scalar("SELECT status FROM jobs WHERE id = $1")
        .bind(job)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(status, "dead");
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn while_remote_workers_are_off_only_withdrawing_works(pool: PgPool) {
    let ready = ready(&pool).await;
    let mut off = config(false);
    off.remote_workers = false;
    let app = app_with(pool.clone(), off);
    let global = app.signed_in(ready.global).await;
    let zone = ready.zone;
    let networks = format!("/projects/alpha/zones/{zone}/networks");
    let asset = ready.asset.to_string();

    let html = text(app.get(&global, "/projects/alpha/zones").await).await;
    assert!(html.contains("switched off") && !html.contains("Approve for scanning"));
    let posts: [(String, Vec<(&str, &str)>); 6] = [
        (
            "/admin/zones".to_owned(),
            vec![("project", "alpha"), ("name", "Paris")],
        ),
        (
            format!("/admin/zones/{zone}/workers"),
            vec![("label", "box")],
        ),
        (
            format!("/admin/zones/{zone}/state"),
            vec![("enabled", "true")],
        ),
        ("/admin/remote-workers/1/approve".to_owned(), vec![]),
        (
            networks.clone(),
            vec![("network", "10.2.0.0/24"), ("days", "30")],
        ),
        (
            "/projects/alpha/scans".to_owned(),
            vec![("asset_id", &asset), ("mode", "asm")],
        ),
    ];
    for (path, fields) in &posts {
        let refused = app.post(&global, path, fields).await;
        assert_eq!(refused.status(), StatusCode::CONFLICT, "{path}");
        assert!(text(refused).await.contains("switched off"), "{path}");
    }
    assert_eq!(runs(&pool).await, 0);
    let zones = limes_db::zones::list_zones(&pool, ready.project)
        .await
        .unwrap();
    assert_eq!(zones.len(), 1);

    let revoke = format!("{networks}/{}/revoke", ready.network);
    app.post(&global, &revoke, &[]).await;
    let state = format!("/admin/zones/{zone}/state");
    app.post(&global, &state, &[("enabled", "false")]).await;
    let left = limes_db::zones::list_networks(&pool, ready.project)
        .await
        .unwrap();
    assert!(left.is_empty());
    let zones = limes_db::zones::list_zones(&pool, ready.project)
        .await
        .unwrap();
    assert!(!zones[0].is_enabled);
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn an_unused_token_is_listed_and_revoked(pool: PgPool) {
    let ready = ready(&pool).await;
    let app = app(pool.clone());
    let global = app.signed_in(ready.global).await;
    let path = format!("/admin/zones/{}/workers", ready.zone);
    app.post(&global, &path, &[("label", "scanner-9")]).await;
    let open = limes_db::zones::list_open_enrolments(&pool, ready.project)
        .await
        .unwrap();
    let action = format!("/admin/worker-enrolments/{}/revoke", open[0].id);
    let html = text(app.get(&global, "/projects/alpha/zones").await).await;
    assert!(html.contains("scanner-9") && html.contains(&action));
    app.post(&global, &action, &[]).await;
    let html = text(app.get(&global, "/projects/alpha/zones").await).await;
    assert!(!html.contains("scanner-9"));
    let events: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit_events WHERE action = 'remote_worker_token_revoked'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(events, 1);
}
