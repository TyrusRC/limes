//! The signed-in user's own account page, through the real router.

mod support;

use axum::http::StatusCode;
use limes_auth::password::verify_password;
use limes_db::users;
use sqlx::PgPool;
use support::*;

const NEW_PASSWORD: &str = "a brand new passphrase";

async fn change(
    app: &TestApp,
    client: &Client,
    current: &str,
    new: &str,
    repeat: &str,
) -> axum::http::Response<axum::body::Body> {
    app.post(
        client,
        "/settings/account/password",
        &[("current", current), ("password", new), ("repeat", repeat)],
    )
    .await
}

async fn has_password(pool: &PgPool, id: i64, password: &str) -> bool {
    let user = users::find_by_id(pool, id).await.unwrap().unwrap();
    verify_password(user.password_hash.as_deref(), password)
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn changing_the_password_ends_other_sessions_and_rotates_this_one(pool: PgPool) {
    let id = user(&pool, "alice", false).await;
    let app = app(pool.clone());
    let here = app.signed_in(id).await;
    let elsewhere = app.signed_in(id).await;

    let response = change(&app, &here, PASSWORD, NEW_PASSWORD, NEW_PASSWORD).await;
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    let rotated = Client {
        cookie: session_cookie(&response),
        csrf: None,
    };
    assert!(rotated.cookie.is_some() && rotated.cookie != here.cookie);
    assert_eq!(
        app.get(&rotated, "/settings/account").await.status(),
        StatusCode::OK
    );
    for gone in [&here, &elsewhere] {
        assert_eq!(app.get(gone, "/").await.status(), StatusCode::SEE_OTHER);
    }
    assert!(has_password(&pool, id, NEW_PASSWORD).await);
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn wrong_or_weak_input_changes_nothing_and_guessing_is_throttled(pool: PgPool) {
    let id = user(&pool, "alice", false).await;
    let app = app(pool.clone());
    let client = app.signed_in(id).await;
    for (current, new, repeat, message) in [
        (PASSWORD, NEW_PASSWORD, "different", "not the same"),
        (PASSWORD, "short", "short", "at least 12 characters"),
        (
            "wrong",
            NEW_PASSWORD,
            NEW_PASSWORD,
            "current password is not correct",
        ),
    ] {
        let response = change(&app, &client, current, new, repeat).await;
        assert_eq!(response.status(), StatusCode::UNPROCESSABLE_ENTITY);
        assert!(text(response).await.contains(message), "{message}");
    }
    for _ in 0..5 {
        change(&app, &client, "wrong", NEW_PASSWORD, NEW_PASSWORD).await;
    }
    // Even the right password is refused now.
    let response = change(&app, &client, PASSWORD, NEW_PASSWORD, NEW_PASSWORD).await;
    assert!(text(response).await.contains("Too many attempts"));
    assert!(has_password(&pool, id, PASSWORD).await);
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn a_user_ends_only_their_own_other_sessions(pool: PgPool) {
    let alice = user_without_password(&pool, "alice", false).await;
    let bob = user_without_password(&pool, "bob", false).await;
    let app = app(pool.clone());
    let here = app.signed_in(alice).await;
    let elsewhere = app.signed_in(alice).await;
    let bobs = app.signed_in(bob).await;
    let page = text(app.get(&here, "/settings/account").await).await;
    assert!(page.contains("1 other browser") && page.contains("no password to change"));

    let response = app.post(&here, "/settings/account/sessions/end", &[]).await;
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    assert_eq!(app.get(&here, "/").await.status(), StatusCode::OK);
    assert_eq!(app.get(&bobs, "/").await.status(), StatusCode::OK);
    assert_eq!(
        app.get(&elsewhere, "/").await.status(),
        StatusCode::SEE_OTHER
    );
}
