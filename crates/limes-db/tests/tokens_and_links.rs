//! API token and OIDC identity repositories, and the single-use session data used by the SSO redirect.

use limes_db::users::{self, NewUser};
use limes_db::{DbError, api_tokens, oidc_identities, sessions};
use sqlx::PgPool;

async fn user(pool: &PgPool, name: &str, email: Option<&str>) -> i64 {
    let new_user = NewUser {
        username: name,
        email,
        password_hash: None,
        is_global_admin: false,
    };
    users::create(pool, &new_user).await.unwrap().id
}

fn hash(byte: u8) -> Vec<u8> {
    vec![byte; 32]
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn a_token_is_listed_for_its_owner_only_and_without_a_hash(pool: PgPool) {
    let (alice, bob) = (
        user(&pool, "alice", None).await,
        user(&pool, "bob", None).await,
    );
    let created = api_tokens::create(&pool, alice, "ci", "abcdefgh", &hash(1), "read", 30)
        .await
        .unwrap();
    assert!(created.is_usable() && created.expires_at.is_some());
    assert_eq!(
        api_tokens::list_for_user(&pool, alice).await.unwrap().len(),
        1
    );
    assert!(
        api_tokens::list_for_user(&pool, bob)
            .await
            .unwrap()
            .is_empty()
    );
    assert_eq!(api_tokens::count_usable(&pool, alice).await.unwrap(), 1);
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn revoking_is_owner_only_and_burning_is_independent(pool: PgPool) {
    let (alice, bob) = (
        user(&pool, "alice", None).await,
        user(&pool, "bob", None).await,
    );
    let token = api_tokens::create(&pool, alice, "ci", "abcdefgh", &hash(1), "read_write", 90)
        .await
        .unwrap();
    assert!(!api_tokens::revoke(&pool, bob, token.id).await.unwrap());
    assert!(api_tokens::revoke(&pool, alice, token.id).await.unwrap());
    assert!(!api_tokens::revoke(&pool, alice, token.id).await.unwrap());

    let other = api_tokens::create(&pool, alice, "two", "bcdefghi", &hash(2), "read", 30)
        .await
        .unwrap();
    assert!(api_tokens::burn(&pool, other.id).await.unwrap());
    assert!(!api_tokens::burn(&pool, other.id).await.unwrap());
    let stored = api_tokens::find_by_public_id(&pool, "bcdefghi")
        .await
        .unwrap()
        .unwrap();
    assert!(stored.is_burned && !stored.is_revoked && !stored.is_expired);
    assert_eq!(api_tokens::count_usable(&pool, alice).await.unwrap(), 0);
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn an_expired_token_reports_it_and_scope_is_constrained(pool: PgPool) {
    let alice = user(&pool, "alice", None).await;
    api_tokens::create(&pool, alice, "old", "abcdefgh", &hash(1), "read", 30)
        .await
        .unwrap();
    sqlx::query("UPDATE api_tokens SET expires_at = now() - interval '1 minute'")
        .execute(&pool)
        .await
        .unwrap();
    let stored = api_tokens::find_by_public_id(&pool, "abcdefgh")
        .await
        .unwrap()
        .unwrap();
    assert!(stored.is_expired);
    assert!(
        api_tokens::find_by_public_id(&pool, "zzzzzzzz")
            .await
            .unwrap()
            .is_none()
    );
    let bad_scope = api_tokens::create(&pool, alice, "x", "cdefghij", &hash(3), "admin", 30).await;
    assert!(matches!(bad_scope, Err(DbError::Invalid)));
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn last_used_is_written_at_most_once_a_minute(pool: PgPool) {
    let alice = user(&pool, "alice", None).await;
    let token = api_tokens::create(&pool, alice, "ci", "abcdefgh", &hash(1), "read", 30)
        .await
        .unwrap();
    assert!(api_tokens::touch_last_used(&pool, token.id).await.unwrap());
    assert!(!api_tokens::touch_last_used(&pool, token.id).await.unwrap());
    sqlx::query("UPDATE api_tokens SET last_used_at = now() - interval '2 minutes'")
        .execute(&pool)
        .await
        .unwrap();
    assert!(api_tokens::touch_last_used(&pool, token.id).await.unwrap());
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn identities_link_once_per_issuer_and_per_subject(pool: PgPool) {
    let alice = user(&pool, "alice", Some("alice@example.org")).await;
    let bob = user(&pool, "bob", None).await;
    assert!(
        oidc_identities::find_user(&pool, "https://idp", "s1")
            .await
            .unwrap()
            .is_none()
    );
    oidc_identities::link(&pool, alice, "https://idp", "s1")
        .await
        .unwrap();
    let found = oidc_identities::find_user(&pool, "https://idp", "s1")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(found.id, alice);
    assert!(
        oidc_identities::has_link_for_issuer(&pool, alice, "https://idp")
            .await
            .unwrap()
    );
    assert!(
        !oidc_identities::has_link_for_issuer(&pool, bob, "https://idp")
            .await
            .unwrap()
    );
    assert!(matches!(
        oidc_identities::link(&pool, bob, "https://idp", "s1").await,
        Err(DbError::Conflict)
    ));
    assert!(matches!(
        oidc_identities::link(&pool, alice, "https://idp", "s2").await,
        Err(DbError::Conflict)
    ));
    let by_email = users::find_by_email(&pool, "ALICE@example.org")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(by_email.id, alice);
    assert!(
        users::find_by_email(&pool, "nobody@example.org")
            .await
            .unwrap()
            .is_none()
    );
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn session_data_can_be_taken_only_once(pool: PgPool) {
    let id_hash = [7u8; 32];
    sessions::create(&pool, &id_hash, None, "csrf")
        .await
        .unwrap();
    let value = serde_json::json!({"state": "abc"});
    assert!(
        sessions::put_data(&pool, &id_hash, "oidc", &value)
            .await
            .unwrap()
    );
    assert_eq!(
        sessions::take_data(&pool, &id_hash, "oidc").await.unwrap(),
        Some(value)
    );
    assert_eq!(
        sessions::take_data(&pool, &id_hash, "oidc").await.unwrap(),
        None
    );
    assert_eq!(
        sessions::take_data(&pool, &[8u8; 32], "oidc")
            .await
            .unwrap(),
        None
    );
    assert!(
        !sessions::put_data(&pool, &[8u8; 32], "oidc", &serde_json::json!(1))
            .await
            .unwrap()
    );
}
