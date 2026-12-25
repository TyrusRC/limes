//! Project rename, archive and delete, and report options and deletion.

mod support;

use axum::http::StatusCode;
use limes_db::{projects, reports, reports::ReportOptions};
use limes_pipeline::{SchedulerOptions, enqueue_due_scans};
use sqlx::PgPool;
use support::*;

async fn count(pool: &PgPool, sql: &str) -> i64 {
    sqlx::query_scalar(sqlx::AssertSqlSafe(sql.to_owned()))
        .fetch_one(pool)
        .await
        .unwrap()
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn an_admin_renames_the_project(pool: PgPool) {
    let admin = user_without_password(&pool, "admin", false).await;
    project(&pool, "alpha", "Alpha", admin).await;
    let app = app(pool.clone());
    let client = app.signed_in(admin).await;

    let bad = app
        .post(&client, "/projects/alpha/settings/name", &[("name", "  ")])
        .await;
    assert_eq!(bad.status(), StatusCode::UNPROCESSABLE_ENTITY);
    app.post(
        &client,
        "/projects/alpha/settings/name",
        &[("name", "Renamed <b>")],
    )
    .await;

    let page = text(app.get(&client, "/projects/alpha/settings").await).await;
    assert!(page.contains("Renamed &#60;b&#62;"), "{page}");
    assert_eq!(
        count(
            &pool,
            "SELECT count(*) FROM audit_events WHERE action = 'project_renamed'"
        )
        .await,
        1
    );
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn an_archived_project_is_not_listed_and_starts_no_scan_but_keeps_its_data(pool: PgPool) {
    let admin = user_without_password(&pool, "admin", false).await;
    let alpha = project(&pool, "alpha", "Alpha", admin).await;
    let ids = seed_project(&pool, alpha, admin).await;
    let app = app(pool.clone());
    let client = app.signed_in(admin).await;
    let scan = [("asset_id", ids.root.to_string()), ("mode", "asm".into())];
    let scan: Vec<(&str, &str)> = scan.iter().map(|(n, v)| (*n, v.as_str())).collect();
    let started = app.post(&client, "/projects/alpha/scans", &scan).await;
    assert_eq!(started.status(), StatusCode::SEE_OTHER);

    app.post(&client, "/projects/alpha/settings/archive", &[])
        .await;

    assert!(
        projects::list_for_user(&pool, admin)
            .await
            .unwrap()
            .is_empty()
    );
    let home = text(app.get(&client, "/").await).await;
    assert!(home.contains("Archived projects"), "{home}");
    assert!(!home.contains("project-card"));
    assert_eq!(
        count(
            &pool,
            "SELECT count(*) FROM scan_runs WHERE status IN ('queued', 'running')"
        )
        .await,
        0
    );
    let refused = app.post(&client, "/projects/alpha/scans", &scan).await;
    assert_eq!(refused.status(), StatusCode::CONFLICT);
    let options = SchedulerOptions::default();
    let due = enqueue_due_scans(&pool, std::time::SystemTime::now(), &options)
        .await
        .unwrap();
    assert!(due.is_empty());
    reports::upsert_schedule(&pool, alpha, "weekly", None)
        .await
        .unwrap();
    assert_eq!(reports::enqueue_due_schedules(&pool).await.unwrap(), 0);
    assert!(count(&pool, "SELECT count(*) FROM findings").await > 0);

    app.post(&client, "/projects/alpha/settings/restore", &[])
        .await;
    assert_eq!(
        projects::list_for_user(&pool, admin).await.unwrap().len(),
        1
    );
    assert_eq!(reports::enqueue_due_schedules(&pool).await.unwrap(), 1);
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn deleting_needs_the_name_and_leaves_nothing_of_the_project(pool: PgPool) {
    let admin = user_without_password(&pool, "admin", false).await;
    let other = user_without_password(&pool, "other", false).await;
    let alpha = project(&pool, "alpha", "Alpha", admin).await;
    let beta = project(&pool, "beta", "Beta", other).await;
    seed_project(&pool, alpha, admin).await;
    seed_project(&pool, beta, other).await;
    reports::generate(&pool, alpha, "day:2026-01-01", Some(admin))
        .await
        .unwrap();
    let app = app(pool.clone());
    let client = app.signed_in(admin).await;

    let wrong = app
        .post(
            &client,
            "/projects/alpha/settings/delete",
            &[("confirm", "alpha")],
        )
        .await;
    assert_eq!(wrong.status(), StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(count(&pool, "SELECT count(*) FROM projects").await, 2);

    let done = app
        .post(
            &client,
            "/projects/alpha/settings/delete",
            &[("confirm", "Alpha")],
        )
        .await;
    assert_eq!(done.status(), StatusCode::SEE_OTHER);

    // Every table that names a project, so a new one cannot be forgotten. The audit log is append-only.
    let tables: Vec<String> = sqlx::query_scalar(
        "SELECT c.table_name::text FROM information_schema.columns c
         JOIN information_schema.tables t USING (table_schema, table_name)
         WHERE c.table_schema = 'public' AND c.column_name = 'project_id' AND t.table_type = 'BASE TABLE'
           AND c.table_name <> 'audit_events'",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    assert!(tables.len() > 20);
    for table in tables {
        let sql = format!("SELECT count(*) FROM {table} WHERE project_id = {alpha}");
        assert_eq!(count(&pool, &sql).await, 0, "{table} kept rows");
    }
    let beta_assets = format!("SELECT count(*) FROM assets WHERE project_id = {beta}");
    assert!(count(&pool, &beta_assets).await > 0);
    assert_eq!(
        count(
            &pool,
            "SELECT count(*) FROM audit_events
             WHERE action = 'project_deleted' AND project_id IS NULL AND target = 'alpha'"
        )
        .await,
        1
    );
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn a_report_keeps_its_options_and_can_be_deleted(pool: PgPool) {
    let admin = user_without_password(&pool, "admin", false).await;
    let alpha = project(&pool, "alpha", "Alpha", admin).await;
    let ids = seed_project(&pool, alpha, admin).await;
    let app = app(pool.clone());
    let client = app.signed_in(admin).await;

    for fields in [
        [("from", "2026-02-30"), ("to", "")],
        [("from", "2026-03-02"), ("to", "2026-03-01")],
        [("target", "999999"), ("to", "")],
    ] {
        let refused = app.post(&client, "/projects/alpha/reports", &fields).await;
        assert_eq!(refused.status(), StatusCode::UNPROCESSABLE_ENTITY);
    }
    let root = ids.root.to_string();
    let queued = app
        .post(
            &client,
            "/projects/alpha/reports",
            &[("target", &root), ("min_severity", "high")],
        )
        .await;
    assert_eq!(queued.status(), StatusCode::SEE_OTHER);
    let params: serde_json::Value =
        sqlx::query_scalar("SELECT payload -> 'params' FROM jobs WHERE kind = 'report.generate'")
            .fetch_one(&pool)
            .await
            .unwrap();
    let options: ReportOptions = serde_json::from_value(params).unwrap();
    assert_eq!(options.target.as_deref(), Some("example.com"));
    assert_eq!(options.min_severity, Some(3));

    // The seeded finding is medium, on the root.
    let (high, _) = reports::generate_limited(&pool, alpha, "day:2026-01-01", &options, None)
        .await
        .unwrap();
    let medium = ReportOptions {
        min_severity: Some(2),
        ..options.clone()
    };
    let (medium, _) = reports::generate_limited(&pool, alpha, "day:2026-01-01", &medium, None)
        .await
        .unwrap();
    assert_ne!(high, medium);
    let past = ReportOptions {
        to: Some("2000-01-01".to_owned()),
        ..ReportOptions::default()
    };
    let (past, _) = reports::generate_limited(&pool, alpha, "day:2026-01-01", &past, None)
        .await
        .unwrap();
    for (id, listed) in [(high, 0), (medium, 1), (past, 0)] {
        let (run, snapshot) = reports::find_run(&pool, alpha, id).await.unwrap().unwrap();
        assert_eq!(
            snapshot.findings_total,
            listed,
            "{}",
            run.options.describe()
        );
    }
    let page = text(
        app.get(&client, &format!("/projects/alpha/reports/{high}"))
            .await,
    )
    .await;
    assert!(
        page.contains("target example.com, high and above"),
        "{page}"
    );

    let gone = app
        .post(
            &client,
            &format!("/projects/alpha/reports/{high}/delete"),
            &[],
        )
        .await;
    assert_eq!(gone.status(), StatusCode::SEE_OTHER);
    assert!(
        reports::find_run(&pool, alpha, high)
            .await
            .unwrap()
            .is_none()
    );
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn a_deleted_scheduled_report_is_not_made_again(pool: PgPool) {
    let admin = user_without_password(&pool, "admin", false).await;
    let alpha = project(&pool, "alpha", "Alpha", admin).await;
    reports::upsert_schedule(&pool, alpha, "monthly", None)
        .await
        .unwrap();
    assert_eq!(reports::enqueue_due_schedules(&pool).await.unwrap(), 1);
    let period: String = sqlx::query_scalar("SELECT payload ->> 'period_key' FROM jobs")
        .fetch_one(&pool)
        .await
        .unwrap();
    let (id, _) = reports::generate(&pool, alpha, &period, None)
        .await
        .unwrap();
    reports::delete_run(&pool, alpha, id).await.unwrap();
    assert_eq!(reports::enqueue_due_schedules(&pool).await.unwrap(), 0);
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn screenshots_are_off_until_an_admin_switches_them_on_and_served_to_members_only(
    pool: PgPool,
) {
    let admin = user_without_password(&pool, "admin", false).await;
    let other = user_without_password(&pool, "other", false).await;
    let alpha = project(&pool, "alpha", "Alpha", admin).await;
    project(&pool, "beta", "Beta", other).await;
    let ids = seed_project(&pool, alpha, admin).await;
    let app = app(pool.clone());
    let client = app.signed_in(admin).await;
    assert!(!limes_db::screenshots::setting(&pool, alpha).await.unwrap());

    for _ in 0..2 {
        app.post(
            &client,
            "/projects/alpha/settings/screenshots",
            &[("enabled", "yes")],
        )
        .await;
    }
    assert!(limes_db::screenshots::setting(&pool, alpha).await.unwrap());
    app.post(&client, "/projects/alpha/settings/screenshots", &[])
        .await;
    assert!(!limes_db::screenshots::setting(&pool, alpha).await.unwrap());
    assert_eq!(
        count(
            &pool,
            "SELECT count(*) FROM audit_events WHERE action LIKE 'screenshots\\_%'"
        )
        .await,
        2,
        "one event per change"
    );

    sqlx::query(
        "INSERT INTO asset_facts (project_id, asset_id, kind, key, value, value_hash, source)
         VALUES ($1, $2, 'http', 'https:443', '{}', decode(repeat('00', 32), 'hex'), 'httpx')",
    )
    .bind(alpha)
    .bind(ids.root)
    .execute(&pool)
    .await
    .unwrap();
    limes_db::screenshots::store(&pool, alpha, ids.root, "https:443", b"pixels", 1, 1)
        .await
        .unwrap();
    let id: i64 = sqlx::query_scalar("SELECT id FROM screenshots")
        .fetch_one(&pool)
        .await
        .unwrap();
    let uri = format!("/projects/alpha/screenshots/{id}");

    let detail = text(
        app.get(&client, &format!("/projects/alpha/assets/{}", ids.root))
            .await,
    )
    .await;
    assert!(detail.contains(&uri), "{detail}");
    let services = text(app.get(&client, "/projects/alpha/assets/services").await).await;
    assert!(services.contains(&uri), "{services}");

    let image = app.get(&client, &uri).await;
    assert_eq!(image.status(), StatusCode::OK);
    assert_eq!(header_value(&image, "content-type"), "image/png");
    assert_eq!(header_value(&image, "cache-control"), "private, no-store");
    assert_eq!(header_value(&image, "x-content-type-options"), "nosniff");

    // Another project's member finds nothing, also through their own project.
    let stranger = app.signed_in(other).await;
    for path in [uri, format!("/projects/beta/screenshots/{id}")] {
        assert_eq!(
            app.get(&stranger, &path).await.status(),
            StatusCode::NOT_FOUND
        );
    }
}
