//! Tests of area A: the shell, the dashboard, search and notifications.

mod support;

use axum::http::StatusCode;
use sqlx::PgPool;
use support::*;

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn the_main_pages_of_the_area_answer(pool: PgPool) {
    let admin = user_without_password(&pool, "admin", false).await;
    project(&pool, "alpha", "Alpha", admin).await;
    let app = app(pool);
    let client = app.signed_in(admin).await;
    for path in [
        "/projects/alpha",
        "/projects/alpha/search?q=shop",
        "/projects/alpha/notifications",
    ] {
        let response = app.get(&client, path).await;
        assert_eq!(response.status(), StatusCode::OK, "{path}");
    }
}
