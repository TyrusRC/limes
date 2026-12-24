//! The exclusions page: rules are validated, escaped, audited and stay inside the project and its admins.

mod support;

use axum::http::StatusCode;
use sqlx::PgPool;
use support::*;

const HOSTILE: &str = "<script>alert(1)</script>";

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn rules_are_added_listed_and_removed_by_the_project_admin(pool: PgPool) {
    let admin = user_without_password(&pool, "admin", false).await;
    let other = user_without_password(&pool, "other", false).await;
    let alpha = project(&pool, "alpha", "Alpha", admin).await;
    project(&pool, "beta", "Beta", other).await;
    let app = app(pool.clone());
    let admin = app.signed_in(admin).await;
    let other = app.signed_in(other).await;
    let add = async |kind: &str, pattern: &str, reason: &str| {
        app.post(
            &admin,
            "/projects/alpha/exclusions",
            &[
                ("match_kind", kind),
                ("pattern", pattern),
                ("reason", reason),
            ],
        )
        .await
    };

    let added = add("hostname", "*.Internal.Example.com", HOSTILE).await;
    assert_eq!(added.status(), StatusCode::SEE_OTHER);
    assert_eq!(location(&added), "/projects/alpha/exclusions");
    assert_eq!(
        add("cidr", "192.0.2.9/24", "").await.status(),
        StatusCode::SEE_OTHER
    );
    for (kind, pattern) in [
        ("cidr", "192.0.2.0/24"),
        ("cidr", "not-a-range"),
        ("hostname", "10.0.0.1"),
        ("hostname", HOSTILE),
    ] {
        let refused = add(kind, pattern, "").await;
        assert_eq!(
            refused.status(),
            StatusCode::UNPROCESSABLE_ENTITY,
            "{pattern}"
        );
        assert!(!text(refused).await.contains(HOSTILE), "{pattern}");
    }

    let html = text(app.get(&admin, "/projects/alpha/exclusions").await).await;
    assert!(html.contains("*.internal.example.com") && html.contains("192.0.2.0/24"));
    assert!(!html.contains(HOSTILE), "the reason is escaped");

    let rule: i64 = sqlx::query_scalar("SELECT id FROM scope_rules WHERE match_kind = 'cidr'")
        .fetch_one(&pool)
        .await
        .unwrap();
    // Another project's admin cannot reach the rule through their own project.
    app.post(
        &other,
        &format!("/projects/beta/exclusions/{rule}/delete"),
        &[],
    )
    .await;
    let count = async || -> i64 {
        sqlx::query_scalar("SELECT count(*) FROM scope_rules WHERE project_id = $1")
            .bind(alpha)
            .fetch_one(&pool)
            .await
            .unwrap()
    };
    assert_eq!(count().await, 2);
    let removed = app
        .post(
            &admin,
            &format!("/projects/alpha/exclusions/{rule}/delete"),
            &[],
        )
        .await;
    assert_eq!(removed.status(), StatusCode::SEE_OTHER);
    assert_eq!(count().await, 1);

    let audit: Vec<(String, String)> = sqlx::query_as(
        "SELECT action, target FROM audit_events WHERE action LIKE 'scope_exclusion%' ORDER BY id",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    let expected = [
        ("scope_exclusion_added", "*.internal.example.com"),
        ("scope_exclusion_added", "192.0.2.0/24"),
        ("scope_exclusion_removed", "192.0.2.0/24"),
    ]
    .map(|(action, target)| (action.to_owned(), target.to_owned()));
    assert_eq!(audit, expected);
}
