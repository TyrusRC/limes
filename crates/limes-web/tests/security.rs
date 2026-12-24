//! Transport-level protections: Host allow-list, headers, body limit, CSRF, health.

mod support;

use axum::{
    body::Body,
    http::{Method, Request, StatusCode, header},
};
use limes_web::CONTENT_SECURITY_POLICY;
use sqlx::PgPool;
use support::*;

#[test]
fn csp_is_exactly_the_specified_policy() {
    assert_eq!(
        CONTENT_SECURITY_POLICY,
        "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; font-src 'self'; \
connect-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"
    );
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn every_response_carries_the_security_headers_even_rejections(pool: PgPool) {
    let app = app(pool);
    let wrong_host = Request::get("/login")
        .header(header::HOST, "evil.example")
        .body(Body::empty())
        .unwrap();
    let responses = [
        app.get(&Client::default(), "/login").await,
        app.get(&Client::default(), "/static/app.css").await,
        app.get(&Client::default(), "/nope").await,
        app.send(wrong_host).await,
    ];
    for response in responses {
        assert_eq!(
            header_value(&response, "content-security-policy"),
            CONTENT_SECURITY_POLICY
        );
        assert_eq!(header_value(&response, "x-content-type-options"), "nosniff");
        assert_eq!(header_value(&response, "referrer-policy"), "same-origin");
        assert_eq!(
            header_value(&response, "cross-origin-opener-policy"),
            "same-origin"
        );
        assert!(header_value(&response, "permissions-policy").contains("camera=()"));
    }
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn the_host_header_must_be_on_the_allow_list(pool: PgPool) {
    let app = app(pool);
    let with_host = |host: Option<&str>| {
        let mut builder = Request::get("/healthz");
        if let Some(host) = host {
            builder = builder.header(header::HOST, host);
        }
        builder.body(Body::empty()).unwrap()
    };
    assert_eq!(
        app.send(with_host(Some(HOST))).await.status(),
        StatusCode::OK
    );
    assert_eq!(
        app.send(with_host(Some("LIMES.example.com:8443")))
            .await
            .status(),
        StatusCode::OK
    );
    assert_eq!(
        app.send(with_host(Some("evil.example"))).await.status(),
        StatusCode::MISDIRECTED_REQUEST
    );
    assert_eq!(
        app.send(with_host(Some("limes.example.com.evil.example")))
            .await
            .status(),
        StatusCode::MISDIRECTED_REQUEST
    );
    assert_eq!(
        app.send(with_host(None)).await.status(),
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        app.send(with_host(Some("bad host"))).await.status(),
        StatusCode::BAD_REQUEST
    );
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn oversized_bodies_are_rejected_before_any_handler_runs(pool: PgPool) {
    let app = app(pool);
    let client = app.anonymous().await;
    let big = "a".repeat(70 * 1024);
    let response = app
        .post(
            &client,
            "/login",
            &[("username", "alice"), ("password", &big)],
        )
        .await;
    assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(header_value(&response, "x-content-type-options"), "nosniff");
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn healthz_needs_no_session_and_reveals_nothing(pool: PgPool) {
    let app = app(pool);
    let response = app.get(&Client::default(), "/healthz").await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(text(response).await, "ok");
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn unsafe_requests_need_the_csrf_token(pool: PgPool) {
    let id = user_without_password(&pool, "alice", false).await;
    let app = app(pool);
    let client = app.signed_in(id).await;
    let token = client.csrf.clone().unwrap();
    let no_token = Client {
        cookie: client.cookie.clone(),
        csrf: None,
    };
    let wrong_token = Client {
        cookie: client.cookie.clone(),
        csrf: Some("0".repeat(64)),
    };

    // Missing, wrong and empty tokens are refused for every unsafe method; the session survives the attempts.
    assert_eq!(
        app.post(&no_token, "/logout", &[]).await.status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        app.post(&wrong_token, "/logout", &[]).await.status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        app.post(&no_token, "/logout", &[("csrf_token", "")])
            .await
            .status(),
        StatusCode::FORBIDDEN
    );
    for method in [Method::PUT, Method::PATCH, Method::DELETE] {
        let response = app.send(request(method, "/logout", &no_token, None)).await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
    }
    // A token that is only in the query string does not count.
    let in_query = format!("/logout?csrf_token={token}");
    assert_eq!(
        app.post(&no_token, &in_query, &[]).await.status(),
        StatusCode::FORBIDDEN
    );
    // No cookie at all: no session, nothing to compare with.
    assert_eq!(
        app.post(
            &Client {
                cookie: None,
                csrf: Some(token.clone())
            },
            "/logout",
            &[]
        )
        .await
        .status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(app.get(&client, "/").await.status(), StatusCode::OK);

    // The header form (what htmx sends) is accepted.
    let mut by_header = request(Method::POST, "/logout", &no_token, None);
    by_header
        .headers_mut()
        .insert("x-csrf-token", token.parse().unwrap());
    assert_eq!(app.send(by_header).await.status(), StatusCode::SEE_OTHER);
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn the_form_field_token_is_accepted_and_the_body_still_reaches_the_handler(pool: PgPool) {
    let id = user_without_password(&pool, "alice", true).await;
    let app = app(pool);
    let client = app.signed_in(id).await;
    let response = app
        .post(
            &client,
            "/projects",
            &[("name", "Alpha"), ("slug", "alpha")],
        )
        .await;
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    assert_eq!(location(&response), "/projects/alpha");
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn cross_site_browsers_are_refused_even_with_a_valid_token(pool: PgPool) {
    let id = user_without_password(&pool, "alice", false).await;
    let app = app(pool);
    let client = app.signed_in(id).await;
    let post_with = |name: &str, value: &str| {
        let mut request = request(
            Method::POST,
            "/logout",
            &client,
            Some(form_body(&[(
                "csrf_token",
                client.csrf.as_deref().unwrap(),
            )])),
        );
        request.headers_mut().insert(
            axum::http::HeaderName::from_bytes(name.as_bytes()).unwrap(),
            value.parse().unwrap(),
        );
        request
    };
    for (name, value) in [
        ("sec-fetch-site", "cross-site"),
        ("sec-fetch-site", "same-site"),
        ("origin", "https://evil.example"),
        ("origin", "null"),
        // Scheme and port must match too, not only the host name.
        ("origin", "https://limes.example.com"),
        ("origin", "http://limes.example.com:81"),
        ("origin", "http://limes.example.com.evil.example"),
    ] {
        assert_eq!(
            app.send(post_with(name, value)).await.status(),
            StatusCode::FORBIDDEN,
            "{name}: {value}"
        );
    }
    let response = app
        .send(post_with("origin", "http://limes.example.com"))
        .await;
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn a_malformed_session_cookie_is_ignored(pool: PgPool) {
    let app = app(pool);
    for cookie in [
        "limes_session=short",
        "limes_session=%00",
        &format!("limes_session={}", "g".repeat(64)),
    ] {
        let client = Client {
            cookie: Some(cookie.to_owned()),
            csrf: None,
        };
        let response = app.get(&client, "/").await;
        assert_eq!(response.status(), StatusCode::SEE_OTHER);
    }
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn extractor_rejections_show_a_generic_page_without_parser_detail(pool: PgPool) {
    let id = user_without_password(&pool, "alice", true).await;
    let app = app(pool);
    let client = app.signed_in(id).await;
    project(&app.pool, "alpha", "Alpha", id).await;

    let missing_field = app
        .post(&client, "/projects", &[("name", "only a name")])
        .await;
    let wrong_path = app
        .post(
            &client,
            "/projects/alpha/members/not-a-number/role",
            &[("role", "admin")],
        )
        .await;
    let mut json = request(Method::POST, "/projects", &client, Some("{}".to_owned()));
    json.headers_mut()
        .insert(header::CONTENT_TYPE, "application/json".parse().unwrap());
    json.headers_mut().insert(
        "x-csrf-token",
        client.csrf.as_deref().unwrap().parse().unwrap(),
    );
    let wrong_type = app.send(json).await;

    for response in [missing_field, wrong_path, wrong_type] {
        assert!(response.status().is_client_error());
        assert!(!response.status().is_success());
        let html = text(response).await;
        assert!(html.contains("Request not understood"));
        for detail in [
            "missing field",
            "Failed to",
            "Cannot parse",
            "invalid digit",
            "Content-Type",
        ] {
            assert!(!html.contains(detail), "{detail}");
        }
    }
}
