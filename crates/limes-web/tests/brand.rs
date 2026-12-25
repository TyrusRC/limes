//! The leaked-credentials settings page: the key is write-only.

mod support;

use axum::http::StatusCode;
use limes_core::role::Role;
use limes_crypto::{KEY_LEN, Key, SecretBox};
use limes_web::AppState;
use sqlx::PgPool;
use support::*;

const KEY: &str = "0123456789abcdef0123456789abcdef";

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn the_api_key_is_sealed_and_never_shown(pool: PgPool) {
    let secrets = SecretBox::new(vec![Key::new(1, &[5; KEY_LEN]).unwrap()]).unwrap();
    let app =
        app_with_state(AppState::new(pool.clone(), config(false), signer()).with_secrets(secrets));
    let admin = user_without_password(&pool, "root", true).await;
    let alpha = project(&pool, "alpha", "Alpha", admin).await;
    member(&pool, alpha, admin, Role::Admin).await;
    let client = app.signed_in(admin).await;
    let url = "/projects/alpha/leaked-credentials";
    let settings = format!("{url}/settings");

    let without_key = [("enabled", "on"), ("retention_days", "90")];
    let response = app.post(&client, &settings, &without_key).await;
    assert_eq!(response.status(), StatusCode::UNPROCESSABLE_ENTITY);

    let with_key = [
        ("api_key", KEY),
        ("enabled", "on"),
        ("retention_days", "90"),
    ];
    let response = app.post(&client, &settings, &with_key).await;
    assert!(response.status().is_redirection());
    let sealed: String = sqlx::query_scalar("SELECT sealed_key FROM leak_watch")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert!(!sealed.contains(KEY));
    let html = text(app.get(&client, url).await).await;
    assert!(html.contains("A key is stored") && !html.contains(KEY));
    let lookalikes = app.get(&client, "/projects/alpha/lookalikes").await;
    assert_eq!(lookalikes.status(), StatusCode::OK);
}
