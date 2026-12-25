//! Vendor pages through the real router.

mod support;

use axum::http::StatusCode;
use limes_core::role::Role;
use sqlx::PgPool;
use support::*;

const XSS_NAME: &str = "<script>alert(1)</script>";

async fn setup(pool: PgPool) -> (TestApp, Client, i64) {
    let admin = user_without_password(&pool, "admin", false).await;
    let alpha = project(&pool, "alpha", "Alpha", admin).await;
    project(&pool, "beta", "Beta", admin).await;
    let app = app(pool);
    let client = app.signed_in(admin).await;
    (app, client, alpha)
}

async fn audit_count(pool: &PgPool, action: &str) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM audit_events WHERE action = $1")
        .bind(action)
        .fetch_one(pool)
        .await
        .unwrap()
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn a_vendor_is_kept_in_its_project_escaped_and_audited(pool: PgPool) {
    let (app, client, alpha) = setup(pool.clone()).await;
    let fields = [
        ("name", XSS_NAME),
        ("domains", "Vendor.Example"),
        ("tier", "high"),
        ("owner", "=1+1"),
    ];
    let response = app.post(&client, "/projects/alpha/vendors", &fields).await;
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    let page = location(&response);
    let id: i64 = sqlx::query_scalar("SELECT id FROM vendors WHERE project_id = $1")
        .bind(alpha)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(page, format!("/projects/alpha/vendors/{id}"));

    for uri in ["/projects/alpha/vendors", page.as_str()] {
        let html = text(app.get(&client, uri).await).await;
        assert!(html.contains("vendor.example") || html.contains("&#60;script"));
        assert!(!html.contains(XSS_NAME), "{uri}");
    }
    let csv = text(app.get(&client, "/projects/alpha/vendors.csv").await).await;
    assert!(csv.contains("'=1+1") && csv.contains("0/9"), "{csv}");

    // Another project's address does not reach it, to read or to change.
    let foreign = format!("/projects/beta/vendors/{id}");
    assert_eq!(
        app.get(&client, &foreign).await.status(),
        StatusCode::NOT_FOUND
    );
    for action in ["", "/delete", "/questionnaires"] {
        app.post(&client, &format!("{foreign}{action}"), &fields)
            .await;
    }
    let kept: (i64, i64) = sqlx::query_as(
        "SELECT (SELECT count(*) FROM vendors WHERE project_id = $1),
                (SELECT count(*) FROM vendor_questionnaires)",
    )
    .bind(alpha)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(kept, (1, 0));

    app.post(
        &client,
        "/projects/alpha/vendors/settings",
        &[("enabled", "on")],
    )
    .await;
    app.post(&client, &format!("{page}/check"), &[]).await;
    app.post(&client, &page, &fields).await;
    let started = app
        .post(
            &client,
            &format!("{page}/questionnaires"),
            &[("reviewer", "r"), ("due_on", "2027-01-31")],
        )
        .await;
    let questionnaire = location(&started);
    let bad = app
        .post(
            &client,
            &questionnaire,
            &[("evidence_data", "javascript:alert(1)")],
        )
        .await;
    assert_eq!(bad.status(), StatusCode::UNPROCESSABLE_ENTITY);
    let good = app
        .post(
            &client,
            &questionnaire,
            &[
                ("answer_data", XSS_NAME),
                ("evidence_data", "https://files.example/report.pdf"),
                ("completed", "on"),
            ],
        )
        .await;
    assert_eq!(good.status(), StatusCode::SEE_OTHER);
    let html = text(app.get(&client, &questionnaire).await).await;
    assert!(!html.contains(XSS_NAME) && html.contains("https://files.example/report.pdf"));
    app.post(&client, &format!("{page}/delete"), &[]).await;
    for action in [
        "vendor_created",
        "vendor_updated",
        "vendor_deleted",
        "vendor_checks_enabled",
        "vendor_check_requested",
        "vendor_questionnaire_created",
        "vendor_questionnaire_saved",
    ] {
        assert_eq!(audit_count(&pool, action).await, 1, "{action}");
    }
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn an_address_or_an_unknown_tier_is_no_vendor(pool: PgPool) {
    let (app, client, _) = setup(pool.clone()).await;
    for (domains, tier) in [
        ("127.0.0.1", "low"),
        ("localhost", "low"),
        ("https://vendor.example/x", "low"),
        ("vendor.example", "urgent"),
    ] {
        let response = app
            .post(
                &client,
                "/projects/alpha/vendors",
                &[("name", "V"), ("domains", domains), ("tier", tier)],
            )
            .await;
        assert_eq!(
            response.status(),
            StatusCode::UNPROCESSABLE_ENTITY,
            "{domains} {tier}"
        );
    }
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn only_an_admin_changes_what_a_vendor_excludes(pool: PgPool) {
    let (app, admin, alpha) = setup(pool.clone()).await;
    let user = user_without_password(&pool, "standard", false).await;
    member(&pool, alpha, user, Role::Standard).await;
    let standard = app.signed_in(user).await;
    let fields = [
        ("name", "V"),
        ("domains", "vendor.example"),
        ("tier", "low"),
    ];
    let refused = app
        .post(&standard, "/projects/alpha/vendors", &fields)
        .await;
    assert_eq!(refused.status(), StatusCode::FORBIDDEN);
    let created = app.post(&admin, "/projects/alpha/vendors", &fields).await;
    let page = location(&created);

    // Line breaks count once, as in the browser's own limit.
    let notes = "a\r\n".repeat(2000);
    for (domains, status) in [
        ("vendor.example", StatusCode::SEE_OTHER),
        ("vendor.example other.example", StatusCode::FORBIDDEN),
        ("other.example", StatusCode::FORBIDDEN),
    ] {
        let response = app
            .post(
                &standard,
                &page,
                &[
                    ("name", "V"),
                    ("domains", domains),
                    ("tier", "high"),
                    ("notes", &notes),
                ],
            )
            .await;
        assert_eq!(response.status(), status, "{domains}");
    }
    let suffix = app
        .post(
            &admin,
            &page,
            &[("name", "V"), ("domains", "co.uk"), ("tier", "low")],
        )
        .await;
    assert_eq!(suffix.status(), StatusCode::UNPROCESSABLE_ENTITY);

    let detail: String =
        sqlx::query_scalar("SELECT detail::text FROM audit_events WHERE action = 'vendor_created'")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert!(detail.contains("vendor.example"), "{detail}");
    let exclusions = text(app.get(&admin, "/projects/alpha/exclusions").await).await;
    assert!(exclusions.contains("vendor.example") && exclusions.contains("Vendor domains"));

    let added = app
        .post(
            &standard,
            "/projects/alpha/assets",
            &[("kind", "root_domain"), ("value", "vendor.example")],
        )
        .await;
    assert_eq!(added.status(), StatusCode::SEE_OTHER);
    let flash = format!("{:?}", added.headers());
    assert!(flash.contains("asset_under_vendor"), "{flash}");

    app.post(&admin, &format!("{page}/delete"), &[]).await;
    let detail: String =
        sqlx::query_scalar("SELECT detail::text FROM audit_events WHERE action = 'vendor_deleted'")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert!(detail.contains("vendor.example"), "{detail}");
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn a_refused_questionnaire_keeps_what_was_typed(pool: PgPool) {
    let (app, client, _) = setup(pool.clone()).await;
    let fields = [
        ("name", "V"),
        ("domains", "vendor.example"),
        ("tier", "low"),
    ];
    let created = app.post(&client, "/projects/alpha/vendors", &fields).await;
    let started = app
        .post(
            &client,
            &format!("{}/questionnaires", location(&created)),
            &[],
        )
        .await;
    let questionnaire = location(&started);
    let answer = "x\r\n".repeat(1000);
    let kept = app
        .post(&client, &questionnaire, &[("answer_data", &answer)])
        .await;
    assert_eq!(kept.status(), StatusCode::SEE_OTHER);
    let refused = app
        .post(
            &client,
            &questionnaire,
            &[
                ("reviewer", "typed reviewer"),
                ("answer_data", "typed answer"),
                ("evidence_data", "javascript:alert(1)"),
            ],
        )
        .await;
    assert_eq!(refused.status(), StatusCode::UNPROCESSABLE_ENTITY);
    let html = text(refused).await;
    assert!(html.contains("typed reviewer") && html.contains("typed answer"));
    assert!(!html.contains("href=\"javascript:"));
}
