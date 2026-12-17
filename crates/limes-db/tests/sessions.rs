//! Session repository behaviour against a real Postgres (`DATABASE_URL`); each test gets its own database.

use limes_db::sessions::{self, IDLE_TIMEOUT_SECONDS};
use limes_db::users::{self, NewUser};
use sqlx::PgPool;

const HASH: [u8; 32] = [1; 32];
const OTHER_HASH: [u8; 32] = [2; 32];

async fn user(pool: &PgPool, name: &str) -> i64 {
    let new_user = NewUser {
        username: name,
        email: None,
        password_hash: None,
        is_global_admin: false,
    };
    users::create(pool, &new_user).await.unwrap().id
}

async fn age(pool: &PgPool, column: &str, seconds: i64) {
    let sql = format!(
        "UPDATE sessions SET {column} = {column} - make_interval(secs => {seconds}) WHERE id_hash = $1"
    );
    sqlx::query(sqlx::AssertSqlSafe(sql))
        .bind(&HASH[..])
        .execute(pool)
        .await
        .unwrap();
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn a_created_session_loads_and_debug_hides_secrets(pool: PgPool) {
    let user_id = user(&pool, "alice").await;
    sessions::create(&pool, &HASH, Some(user_id), "csrf-secret")
        .await
        .unwrap();

    let session = sessions::load(&pool, &HASH).await.unwrap().unwrap();
    assert_eq!(session.user_id, Some(user_id));
    assert_eq!(session.csrf_token, "csrf-secret");
    assert!(sessions::load(&pool, &OTHER_HASH).await.unwrap().is_none());
    let shown = format!("{session:?}");
    assert!(!shown.contains("csrf-secret"));
    assert!(!shown.contains("id_hash"));
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn the_id_hash_must_be_32_bytes(pool: PgPool) {
    let result = sessions::create(&pool, &[1, 2, 3], None, "csrf").await;
    assert!(matches!(result, Err(limes_db::DbError::Invalid)));
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn an_idle_session_is_dead_and_touch_restarts_the_timeout(pool: PgPool) {
    sessions::create(&pool, &HASH, None, "csrf").await.unwrap();

    age(&pool, "last_seen_at", IDLE_TIMEOUT_SECONDS - 60).await;
    assert!(sessions::touch(&pool, &HASH).await.unwrap());
    age(&pool, "last_seen_at", IDLE_TIMEOUT_SECONDS - 60).await;
    assert!(sessions::load(&pool, &HASH).await.unwrap().is_some());

    age(&pool, "last_seen_at", 120).await;
    assert!(sessions::load(&pool, &HASH).await.unwrap().is_none());
    assert!(!sessions::touch(&pool, &HASH).await.unwrap());
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn a_session_past_its_absolute_lifetime_is_dead_even_when_active(pool: PgPool) {
    sessions::create(&pool, &HASH, None, "csrf").await.unwrap();
    // Move the whole lifetime into the past while the session stays recently used.
    age(&pool, "expires_at", sessions::ABSOLUTE_LIFETIME_SECONDS + 1).await;
    assert!(sessions::load(&pool, &HASH).await.unwrap().is_none());
    assert!(!sessions::touch(&pool, &HASH).await.unwrap());
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn rotating_replaces_the_id_and_csrf_token_and_keeps_the_data(pool: PgPool) {
    let user_id = user(&pool, "alice").await;
    sessions::create(&pool, &HASH, Some(user_id), "old-csrf")
        .await
        .unwrap();
    sqlx::query("UPDATE sessions SET data = '{\"next\": \"/x\"}'")
        .execute(&pool)
        .await
        .unwrap();

    assert!(
        sessions::rotate(&pool, &HASH, &OTHER_HASH, "new-csrf", Some(user_id))
            .await
            .unwrap()
    );

    assert!(sessions::load(&pool, &HASH).await.unwrap().is_none());
    let rotated = sessions::load(&pool, &OTHER_HASH).await.unwrap().unwrap();
    assert_eq!(rotated.user_id, Some(user_id));
    assert_eq!(rotated.csrf_token, "new-csrf");
    assert_eq!(rotated.data.0["next"], "/x");
    let rows: i64 = sqlx::query_scalar("SELECT count(*) FROM sessions")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(rows, 1);
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn rotating_keeps_the_original_expiry(pool: PgPool) {
    sessions::create(&pool, &HASH, None, "csrf").await.unwrap();
    age(&pool, "expires_at", 3600).await;
    let before: String = sqlx::query_scalar("SELECT expires_at::text FROM sessions")
        .fetch_one(&pool)
        .await
        .unwrap();
    sessions::rotate(&pool, &HASH, &OTHER_HASH, "csrf2", None)
        .await
        .unwrap();
    let after: String = sqlx::query_scalar("SELECT expires_at::text FROM sessions")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(before, after);
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn rotating_a_dead_or_unknown_session_does_nothing(pool: PgPool) {
    assert!(
        !sessions::rotate(&pool, &HASH, &OTHER_HASH, "csrf", None)
            .await
            .unwrap()
    );
    sessions::create(&pool, &HASH, None, "csrf").await.unwrap();
    age(&pool, "last_seen_at", IDLE_TIMEOUT_SECONDS + 1).await;
    assert!(
        !sessions::rotate(&pool, &HASH, &OTHER_HASH, "csrf", None)
            .await
            .unwrap()
    );
    assert!(sessions::load(&pool, &OTHER_HASH).await.unwrap().is_none());
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn delete_ends_only_that_session(pool: PgPool) {
    sessions::create(&pool, &HASH, None, "a").await.unwrap();
    sessions::create(&pool, &OTHER_HASH, None, "b")
        .await
        .unwrap();
    sessions::delete(&pool, &HASH).await.unwrap();
    assert!(sessions::load(&pool, &HASH).await.unwrap().is_none());
    assert!(sessions::load(&pool, &OTHER_HASH).await.unwrap().is_some());
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn deleting_all_for_a_user_spares_other_users(pool: PgPool) {
    let alice = user(&pool, "alice").await;
    let bob = user(&pool, "bob").await;
    sessions::create(&pool, &HASH, Some(alice), "a")
        .await
        .unwrap();
    sessions::create(&pool, &OTHER_HASH, Some(bob), "b")
        .await
        .unwrap();

    assert_eq!(
        sessions::delete_all_for_user(&pool, alice).await.unwrap(),
        1
    );
    assert!(sessions::load(&pool, &HASH).await.unwrap().is_none());
    assert!(sessions::load(&pool, &OTHER_HASH).await.unwrap().is_some());
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn deleting_a_user_kills_their_sessions(pool: PgPool) {
    let alice = user(&pool, "alice").await;
    sessions::create(&pool, &HASH, Some(alice), "a")
        .await
        .unwrap();
    sqlx::query("DELETE FROM users WHERE id = $1")
        .bind(alice)
        .execute(&pool)
        .await
        .unwrap();
    assert!(sessions::load(&pool, &HASH).await.unwrap().is_none());
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn purge_removes_only_dead_sessions(pool: PgPool) {
    sessions::create(&pool, &HASH, None, "a").await.unwrap();
    sessions::create(&pool, &OTHER_HASH, None, "b")
        .await
        .unwrap();
    age(&pool, "last_seen_at", IDLE_TIMEOUT_SECONDS + 1).await;

    assert_eq!(sessions::purge_expired(&pool).await.unwrap(), 1);
    let rows: i64 = sqlx::query_scalar("SELECT count(*) FROM sessions")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(rows, 1);
    assert!(sessions::load(&pool, &OTHER_HASH).await.unwrap().is_some());
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn rotating_to_another_user_drops_the_session_data(pool: PgPool) {
    let alice = user(&pool, "alice").await;
    let bob = user(&pool, "bob").await;
    sessions::create(&pool, &HASH, None, "csrf").await.unwrap();
    sqlx::query("UPDATE sessions SET data = '{\"next\": \"/x\"}'")
        .execute(&pool)
        .await
        .unwrap();

    // Anonymous to alice is a change of user.
    sessions::rotate(&pool, &HASH, &OTHER_HASH, "csrf2", Some(alice))
        .await
        .unwrap();
    let as_alice = sessions::load(&pool, &OTHER_HASH).await.unwrap().unwrap();
    assert_eq!(as_alice.data.0, serde_json::json!({}));

    sqlx::query("UPDATE sessions SET data = '{\"cart\": 1}'")
        .execute(&pool)
        .await
        .unwrap();
    sessions::rotate(&pool, &OTHER_HASH, &HASH, "csrf3", Some(alice))
        .await
        .unwrap();
    assert_eq!(
        sessions::load(&pool, &HASH).await.unwrap().unwrap().data.0["cart"],
        1
    );

    sessions::rotate(&pool, &HASH, &OTHER_HASH, "csrf4", Some(bob))
        .await
        .unwrap();
    let as_bob = sessions::load(&pool, &OTHER_HASH).await.unwrap().unwrap();
    assert_eq!(as_bob.data.0, serde_json::json!({}));
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn sessions_of_a_deactivated_user_stop_working(pool: PgPool) {
    let alice = user(&pool, "alice").await;
    sessions::create(&pool, &HASH, Some(alice), "csrf")
        .await
        .unwrap();
    sessions::create(&pool, &OTHER_HASH, None, "anonymous")
        .await
        .unwrap();
    assert!(sessions::load(&pool, &HASH).await.unwrap().is_some());

    sqlx::query("UPDATE users SET is_active = false WHERE id = $1")
        .bind(alice)
        .execute(&pool)
        .await
        .unwrap();

    assert!(sessions::load(&pool, &HASH).await.unwrap().is_none());
    assert!(!sessions::touch(&pool, &HASH).await.unwrap());
    assert!(
        !sessions::rotate(&pool, &HASH, &[3; 32], "csrf2", Some(alice))
            .await
            .unwrap()
    );
    // Anonymous sessions have no user to deactivate.
    assert!(sessions::load(&pool, &OTHER_HASH).await.unwrap().is_some());
    assert_eq!(
        sessions::delete_all_for_user(&pool, alice).await.unwrap(),
        1
    );
}
