//! The SIEM export settings page and the audit pull.

mod support;

use axum::{
    body::Body,
    http::{Response, StatusCode, header},
};
use limes_crypto::{KEY_LEN, Key, SecretBox};
use limes_web::AppState;
use sqlx::PgPool;
use support::*;

const SECRET: &str = "s3cr3t-never-show-this";

fn siem_app(pool: PgPool) -> TestApp {
    let secrets = SecretBox::new(vec![Key::new(1, &[5; KEY_LEN]).unwrap()]).unwrap();
    app_with_state(AppState::new(pool, config(false), signer()).with_secrets(secrets))
}

async fn admin(app: &TestApp) -> Client {
    let id = user_without_password(&app.pool, "root", true).await;
    app.signed_in(id).await
}

async fn page(response: Response<Body>, status: StatusCode) -> String {
    assert_eq!(response.status(), status);
    let html = text(response).await;
    assert!(!html.contains(SECRET), "the secret must never be in a page");
    html
}

async fn stored(pool: &PgPool) -> (String, Vec<u8>) {
    sqlx::query_as("SELECT config->>'url', secret FROM siem_export")
        .fetch_one(pool)
        .await
        .unwrap()
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn a_new_destination_needs_the_secret_and_it_is_never_echoed(pool: PgPool) {
    let app = siem_app(pool.clone());
    let client = admin(&app).await;
    let first = [
        ("kind", "hec"),
        ("url", "https://siem.example.com/hec"),
        ("secret", SECRET),
    ];
    let response = app.post(&client, "/admin/siem", &first).await;
    assert!(response.status().is_redirection());
    let saved = stored(&pool).await;
    assert!(!String::from_utf8_lossy(&saved.1).contains(SECRET));

    let moved = [
        ("kind", "hec"),
        ("url", "https://other.example.net/hec"),
        ("secret", ""),
    ];
    let response = app.post(&client, "/admin/siem", &moved).await;
    page(response, StatusCode::UNPROCESSABLE_ENTITY).await;
    assert_eq!(stored(&pool).await, saved);

    let invalid = [("kind", "hec"), ("url", "http://x"), ("secret", SECRET)];
    let response = app.post(&client, "/admin/siem", &invalid).await;
    page(response, StatusCode::UNPROCESSABLE_ENTITY).await;
    page(app.get(&client, "/admin/siem").await, StatusCode::OK).await;

    let target: String =
        sqlx::query_scalar("SELECT target FROM audit_events WHERE action = 'siem_export_saved'")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert!(!target.contains(SECRET));
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn a_pull_that_cannot_lock_the_audit_log_can_be_retried(pool: PgPool) {
    let app = siem_app(pool.clone());
    let client = admin(&app).await;
    let mut writer = pool.begin().await.unwrap();
    limes_db::record_audit_event(&mut *writer, None, None, "held", "x")
        .await
        .unwrap();
    let response = app.get(&client, "/admin/audit.ndjson").await;
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert!(response.headers().contains_key(header::RETRY_AFTER));
    writer.rollback().await.unwrap();
}
