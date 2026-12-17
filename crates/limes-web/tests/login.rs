mod support;

use axum::http::StatusCode;
use limes_web::CONTENT_SECURITY_POLICY;
use sqlx::PgPool;
use support::*;

async fn log_in(
    app: &TestApp,
    client: &Client,
    username: &str,
    password: &str,
    next: &str,
) -> axum::http::Response<axum::body::Body> {
    app.post(
        client,
        "/login",
        &[
            ("username", username),
            ("password", password),
            ("next", next),
        ],
    )
    .await
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn login_succeeds_and_the_session_unlocks_the_home_page(pool: PgPool) {
    user(&pool, "alice", false).await;
    let app = app(pool);
    let anonymous = app.anonymous().await;

    let response = log_in(&app, &anonymous, "Alice", PASSWORD, "").await;
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    assert_eq!(location(&response), "/");
    let cookie = session_cookie(&response).expect("a session cookie is set");
    let header = header_value(&response, "set-cookie");
    assert!(
        header.contains("HttpOnly") && header.contains("SameSite=Lax") && header.contains("Path=/")
    );
    assert!(!header.contains("Secure"), "plain HTTP localhost profile");

    let signed_in = Client {
        cookie: Some(cookie),
        csrf: None,
    };
    let home = app.get(&signed_in, "/").await;
    assert_eq!(home.status(), StatusCode::OK);
    let html = text(home).await;
    assert!(
        html.contains("Signed in as <strong>Alice</strong>")
            || html.contains("Signed in as <strong>alice</strong>")
    );
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn the_secure_profile_uses_the_host_prefixed_secure_cookie_and_hsts(pool: PgPool) {
    user(&pool, "alice", false).await;
    let app = app_with(pool, config(true));
    let response = app.get(&Client::default(), "/login").await;
    let header = header_value(&response, "set-cookie");
    assert!(header.starts_with("__Host-limes_session="));
    assert!(
        header.contains("; Secure")
            && header.contains("HttpOnly")
            && header.contains("SameSite=Lax")
    );
    assert!(header_value(&response, "strict-transport-security").starts_with("max-age="));
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn every_kind_of_failure_gives_the_same_generic_answer(pool: PgPool) {
    user(&pool, "alice", false).await;
    let inactive = user(&pool, "bob", false).await;
    sqlx::query("UPDATE users SET is_active = false WHERE id = $1")
        .bind(inactive)
        .execute(&pool)
        .await
        .unwrap();
    let app = app(pool);
    let client = app.anonymous().await;

    let wrong_password = log_in(&app, &client, "alice", "not the password", "").await;
    let unknown_user = log_in(&app, &client, "nobody", PASSWORD, "").await;
    let inactive_user = log_in(&app, &client, "bob", PASSWORD, "").await;
    let statuses = [
        wrong_password.status(),
        unknown_user.status(),
        inactive_user.status(),
    ];
    assert_eq!(statuses, [StatusCode::UNAUTHORIZED; 3]);
    assert!(session_cookie(&wrong_password).is_none());
    let bodies = [
        text(wrong_password).await,
        text(unknown_user).await,
        text(inactive_user).await,
    ];
    assert_eq!(bodies[0], bodies[1]);
    assert_eq!(bodies[1], bodies[2]);
    assert!(bodies[0].contains("The username or password is not correct."));
    assert!(bodies[0].contains("role=\"alert\""));
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn a_session_cookie_from_before_login_is_dead_afterwards(pool: PgPool) {
    user(&pool, "alice", false).await;
    let app = app(pool);
    let before = app.anonymous().await;

    let response = log_in(&app, &before, "alice", PASSWORD, "").await;
    let after = session_cookie(&response).unwrap();
    assert_ne!(
        Some(after.clone()),
        before.cookie,
        "the id must change at login"
    );

    // The planted cookie neither works as a signed-in session nor can it act with its old CSRF token.
    let attacker = Client {
        cookie: before.cookie.clone(),
        csrf: before.csrf.clone(),
    };
    let home = app.get(&attacker, "/").await;
    assert_eq!(home.status(), StatusCode::SEE_OTHER);
    assert!(location(&home).starts_with("/login"));
    assert_eq!(
        app.post(&attacker, "/logout", &[]).await.status(),
        StatusCode::FORBIDDEN
    );
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn logout_invalidates_the_session(pool: PgPool) {
    let id = user_without_password(&pool, "alice", false).await;
    let app = app(pool);
    let client = app.signed_in(id).await;
    assert_eq!(app.get(&client, "/").await.status(), StatusCode::OK);

    let response = app.post(&client, "/logout", &[]).await;
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    assert_eq!(location(&response), "/login");
    assert!(header_value(&response, "set-cookie").contains("Max-Age=0"));

    let after = app.get(&client, "/").await;
    assert_eq!(after.status(), StatusCode::SEE_OTHER);
    assert!(location(&after).starts_with("/login"));
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn next_is_followed_only_for_same_site_paths(pool: PgPool) {
    user(&pool, "alice", false).await;
    let app = app(pool);
    for (next, expected) in [
        ("/projects/alpha", "/projects/alpha"),
        ("//evil.example", "/"),
        ("https://evil.example", "/"),
        ("/\\evil.example", "/"),
        ("javascript:alert(1)", "/"),
    ] {
        let client = app.anonymous().await;
        let response = log_in(&app, &client, "alice", PASSWORD, next).await;
        assert_eq!(location(&response), expected, "{next}");
    }
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn an_unauthenticated_visit_is_sent_to_login_and_back(pool: PgPool) {
    let app = app(pool);
    let response = app.get(&Client::default(), "/projects/alpha?tab=1").await;
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    assert_eq!(
        location(&response),
        "/login?next=%2Fprojects%2Falpha%3Ftab%3D1"
    );
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn repeated_failures_are_throttled(pool: PgPool) {
    user(&pool, "alice", false).await;
    let app = app(pool);
    let client = app.anonymous().await;
    let mut last = StatusCode::OK;
    for _ in 0..limes_auth::throttle::MAX_FAILURES_PER_IP_AND_USERNAME + 1 {
        last = log_in(&app, &client, "alice", "wrong password here", "")
            .await
            .status();
    }
    assert_eq!(last, StatusCode::TOO_MANY_REQUESTS);
    // Even the right password is refused while throttled.
    assert_eq!(
        log_in(&app, &client, "alice", PASSWORD, "").await.status(),
        StatusCode::TOO_MANY_REQUESTS
    );
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn a_deactivated_user_loses_the_session_at_once(pool: PgPool) {
    let id = user_without_password(&pool, "alice", false).await;
    let app = app(pool.clone());
    let client = app.signed_in(id).await;
    sqlx::query("UPDATE users SET is_active = false WHERE id = $1")
        .bind(id)
        .execute(&pool)
        .await
        .unwrap();
    assert_eq!(app.get(&client, "/").await.status(), StatusCode::SEE_OTHER);
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn the_login_page_has_labels_security_headers_and_no_inline_code(pool: PgPool) {
    let app = app(pool);
    let response = app.get(&Client::default(), "/login").await;
    assert_eq!(
        header_value(&response, "content-security-policy"),
        CONTENT_SECURITY_POLICY
    );
    assert_eq!(header_value(&response, "cache-control"), "no-store");
    let html = text(response).await;
    assert!(html.contains("<label for=\"username\">") && html.contains("<label for=\"password\">"));
    assert!(
        html.contains("hx-headers="),
        "htmx gets the CSRF header from <body>"
    );
    assert!(html.contains("<html lang=\"en\">"));
    let lowered = html.to_ascii_lowercase();
    assert!(!lowered.contains("<style") && !lowered.contains(" style="));
    assert!(!lowered.contains(" onclick=") && !lowered.contains(" onload="));
    for script in lowered.split("<script").skip(1) {
        assert!(
            script.trim_start().starts_with("src=\"/static/"),
            "inline script: {script:.60}"
        );
    }
}
