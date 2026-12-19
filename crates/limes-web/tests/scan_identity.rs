//! The scan identity page: secret values are sealed and never rendered, hostile text is escaped, and everything
//! stays inside the project and its admins.

mod support;

use axum::http::StatusCode;
use limes_core::role::Role;
use limes_crypto::{Key, SecretBox};
use limes_db::scan_identity::seal_context;
use limes_web::AppState;
use sqlx::PgPool;
use support::*;

const LONG_SECRET: &str = "long-secret-value-0123456789-abcdef-WXYZ";
const SHORT_SECRET: &str = "short-secret";
const HOSTILE: &str = "<script>alert(1)</script>";

struct Setup {
    app: TestApp,
    admin: Client,
    reader: Client,
    other_admin: Client,
    alpha: i64,
}

fn secret_box() -> SecretBox {
    SecretBox::new(vec![Key::new(1, &[5u8; 32]).unwrap()]).unwrap()
}

async fn setup_with(pool: PgPool, secrets: bool) -> Setup {
    let admin = user_without_password(&pool, "admin", false).await;
    let reader = user_without_password(&pool, "reader", false).await;
    let other = user_without_password(&pool, "other", false).await;
    let alpha = project(&pool, "alpha", "Alpha", admin).await;
    member(&pool, alpha, reader, Role::ReadOnly).await;
    project(&pool, "beta", "Beta", other).await;
    let mut state = AppState::new(pool, config(false), signer());
    if secrets {
        state = state.with_secrets(secret_box());
    }
    let app = app_with_state(state);
    Setup {
        admin: app.signed_in(admin).await,
        reader: app.signed_in(reader).await,
        other_admin: app.signed_in(other).await,
        app,
        alpha,
    }
}

async fn setup(pool: PgPool) -> Setup {
    setup_with(pool, true).await
}

async fn add_header(s: &Setup, name: &str, kind: &str, value: &str) -> StatusCode {
    s.app
        .post(
            &s.admin,
            "/projects/alpha/scan-identity/headers",
            &[("name", name), ("kind", kind), ("value", value)],
        )
        .await
        .status()
}

async fn page(s: &Setup) -> String {
    text(s.app.get(&s.admin, "/projects/alpha/scan-identity").await).await
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn a_secret_is_sealed_bound_to_its_row_and_never_shown(pool: PgPool) {
    let s = setup(pool.clone()).await;
    assert_eq!(
        add_header(&s, "X-Api-Key", "secret", LONG_SECRET).await,
        StatusCode::SEE_OTHER
    );
    assert_eq!(
        add_header(&s, "X-Short", "secret", SHORT_SECRET).await,
        StatusCode::SEE_OTHER
    );
    let html = page(&s).await;
    assert!(html.contains("X-Api-Key") && html.contains("currently set (ends in WXYZ)"));
    assert!(
        html.contains("X-Short") && !html.contains("ends in ret"),
        "no tail for a short value"
    );
    assert!(!html.contains(LONG_SECRET) && !html.contains(SHORT_SECRET));

    let (id, sealed): (i64, Vec<u8>) = sqlx::query_as(
        "SELECT id, sealed_value FROM scan_identity_headers WHERE name = 'X-Api-Key'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    let sealed = String::from_utf8(sealed).unwrap();
    assert!(!sealed.contains(LONG_SECRET));
    let secrets = secret_box();
    let opened = secrets
        .decrypt(&sealed, &seal_context(s.alpha, id))
        .unwrap();
    assert_eq!(opened.as_slice(), LONG_SECRET.as_bytes());
    assert!(
        secrets
            .decrypt(&sealed, &seal_context(s.alpha, id + 1))
            .is_err(),
        "a value moved to another row does not open"
    );
    assert!(
        secrets
            .decrypt(&sealed, &seal_context(s.alpha + 1, id))
            .is_err()
    );

    // The audit trail names the header and never carries a value.
    let audit: String = sqlx::query_scalar(
        "SELECT string_agg(to_jsonb(a)::text, ' ') FROM audit_events a WHERE action LIKE 'scan_identity%'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(audit.contains("X-Api-Key"));
    assert!(!audit.contains(LONG_SECRET) && !audit.contains(SHORT_SECRET));
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn replacing_and_removing_a_header(pool: PgPool) {
    let s = setup(pool.clone()).await;
    add_header(&s, "X-Api-Key", "secret", LONG_SECRET).await;
    add_header(&s, "x-api-key", "plain", "now-plain-value").await;
    let rows: i64 = sqlx::query_scalar("SELECT count(*) FROM scan_identity_headers")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(rows, 1);
    let html = page(&s).await;
    assert!(html.contains("now-plain-value") && !html.contains("currently set"));

    let id: i64 = sqlx::query_scalar("SELECT id FROM scan_identity_headers")
        .fetch_one(&pool)
        .await
        .unwrap();
    let response = s
        .app
        .post(
            &s.admin,
            &format!("/projects/alpha/scan-identity/headers/{id}/delete"),
            &[],
        )
        .await;
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    assert!(!page(&s).await.contains("now-plain-value"));
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn bad_input_is_refused_without_echoing_a_secret(pool: PgPool) {
    let s = setup(pool.clone()).await;
    let cases = [
        ("Host", "plain", "example.org"),
        ("User-Agent", "plain", "x"),
        ("bad name", "plain", "x"),
        ("X-Ok", "plain", "line\r\nX-Injected: 1"),
        ("X-Ok", "secret", "short"),
        ("X-Ok", "secret", "has-a-newline-in-the-secret\nvalue"),
        ("X-Ok", "other", "value-value-value"),
    ];
    for (name, kind, value) in cases {
        let response = s
            .app
            .post(
                &s.admin,
                "/projects/alpha/scan-identity/headers",
                &[("name", name), ("kind", kind), ("value", value)],
            )
            .await;
        assert_eq!(
            response.status(),
            StatusCode::UNPROCESSABLE_ENTITY,
            "{name} {kind}"
        );
        let body = text(response).await;
        assert!(!body.contains(value) || value.len() < 12, "{body}");
    }
    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM scan_identity_headers")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(count, 0);

    let response = s
        .app
        .post(
            &s.admin,
            "/projects/alpha/scan-identity",
            &[("user_agent", "bad\r\nagent")],
        )
        .await;
    assert_eq!(response.status(), StatusCode::UNPROCESSABLE_ENTITY);
    let response = s
        .app
        .post(
            &s.admin,
            "/projects/alpha/scan-identity",
            &[("user_agent", "limes/2")],
        )
        .await;
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    assert!(page(&s).await.contains("value=\"limes/2\""));
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn without_a_secret_key_secret_headers_are_refused_and_plain_ones_still_work(pool: PgPool) {
    let s = setup_with(pool.clone(), false).await;
    assert_eq!(
        add_header(&s, "X-Api-Key", "secret", LONG_SECRET).await,
        StatusCode::UNPROCESSABLE_ENTITY
    );
    assert_eq!(
        add_header(&s, "X-Marker", "plain", "m-1").await,
        StatusCode::SEE_OTHER
    );
    let html = page(&s).await;
    assert!(html.contains("X-Marker") && !html.contains(LONG_SECRET));
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn hostile_text_is_escaped(pool: PgPool) {
    let s = setup(pool).await;
    s.app
        .post(
            &s.admin,
            "/projects/alpha/scan-identity",
            &[("user_agent", HOSTILE)],
        )
        .await;
    add_header(&s, "X-Marker", "plain", HOSTILE).await;
    let html = page(&s).await;
    assert!(!html.contains(HOSTILE), "{html}");
    assert!(html.contains("&#60;script&#62;"));
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn only_project_admins_can_use_it_and_other_projects_see_nothing(pool: PgPool) {
    let s = setup(pool.clone()).await;
    add_header(&s, "X-Api-Key", "secret", LONG_SECRET).await;
    let id: i64 = sqlx::query_scalar("SELECT id FROM scan_identity_headers")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(
        s.app
            .get(&s.reader, "/projects/alpha/scan-identity")
            .await
            .status(),
        StatusCode::FORBIDDEN
    );
    let denied = s
        .app
        .post(
            &s.reader,
            "/projects/alpha/scan-identity/headers",
            &[("name", "X-A"), ("kind", "plain"), ("value", "v")],
        )
        .await;
    assert_eq!(denied.status(), StatusCode::FORBIDDEN);
    // Another project's admin cannot see alpha, and cannot remove alpha's header through their own project.
    assert_eq!(
        s.app
            .get(&s.other_admin, "/projects/alpha/scan-identity")
            .await
            .status(),
        StatusCode::NOT_FOUND
    );
    let beta = page_of(&s, "beta").await;
    assert!(!beta.contains("X-Api-Key"));
    let attempt = s
        .app
        .post(
            &s.other_admin,
            &format!("/projects/beta/scan-identity/headers/{id}/delete"),
            &[],
        )
        .await;
    assert_eq!(attempt.status(), StatusCode::SEE_OTHER);
    let left: i64 = sqlx::query_scalar("SELECT count(*) FROM scan_identity_headers")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(left, 1, "beta's admin deleted alpha's header");
}

async fn page_of(s: &Setup, slug: &str) -> String {
    text(
        s.app
            .get(&s.other_admin, &format!("/projects/{slug}/scan-identity"))
            .await,
    )
    .await
}
