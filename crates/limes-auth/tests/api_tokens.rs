//! Token creation and the bearer check against a real Postgres (`DATABASE_URL`).

use limes_auth::api_tokens::{
    self, MAX_USABLE_TOKENS_PER_USER, Rejection, TokenError, TokenScope, TokenVerifier, VerifyError,
};
use limes_crypto::new_api_token;
use limes_db::users::{self, NewUser};
use sqlx::PgPool;

async fn add_user(pool: &PgPool, name: &str) -> i64 {
    let new_user = NewUser {
        username: name,
        email: None,
        password_hash: None,
        is_global_admin: false,
    };
    users::create(pool, &new_user).await.unwrap().id
}

async fn count(pool: &PgPool, sql: &'static str) -> i64 {
    sqlx::query_scalar(sql).fetch_one(pool).await.unwrap()
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn a_new_token_verifies_and_only_its_hash_is_stored(pool: PgPool) {
    let alice = add_user(&pool, "alice").await;
    let created = api_tokens::create(&pool, alice, " ci ", TokenScope::ReadWrite, 90)
        .await
        .unwrap();
    assert!(created.secret.starts_with("lmk_"));
    assert_eq!(created.summary.name, "ci");
    assert!(!format!("{created:?}").contains(&created.secret));

    let stored_text: String = sqlx::query_scalar("SELECT encode(sha256, 'hex') FROM api_tokens")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(stored_text, limes_crypto::hash_token(&created.secret));
    assert!(!stored_text.contains(&created.secret));

    let verified = TokenVerifier::default()
        .verify(&pool, &created.secret)
        .await
        .unwrap();
    assert_eq!(verified.user_id, alice);
    assert_eq!(verified.scope, TokenScope::ReadWrite);
    assert_eq!(verified.public_id, created.summary.public_id);
    assert_eq!(
        count(
            &pool,
            "SELECT count(*) FROM audit_events WHERE action = 'api_token_created'"
        )
        .await,
        1
    );
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn creation_is_validated(pool: PgPool) {
    let alice = add_user(&pool, "alice").await;
    let make = |name: &'static str, days| {
        let pool = pool.clone();
        async move { api_tokens::create(&pool, alice, name, TokenScope::Read, days).await }
    };
    assert_eq!(make("", 30).await.unwrap_err(), TokenError::InvalidName);
    assert_eq!(make("a\nb", 30).await.unwrap_err(), TokenError::InvalidName);
    assert_eq!(
        make("ok", 7).await.unwrap_err(),
        TokenError::InvalidLifetime
    );
    for _ in 0..MAX_USABLE_TOKENS_PER_USER {
        make("ok", 30).await.unwrap();
    }
    assert_eq!(make("ok", 30).await.unwrap_err(), TokenError::TooManyTokens);
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn every_refusal_is_a_rejection_with_its_own_reason(pool: PgPool) {
    let alice = add_user(&pool, "alice").await;
    let verifier = TokenVerifier::default();
    let rejected = |result: Result<_, VerifyError>| match result {
        Err(VerifyError::Rejected(reason)) => reason,
        other => panic!("expected a rejection, got {other:?}"),
    };

    assert_eq!(
        rejected(verifier.verify(&pool, "nope").await),
        Rejection::Malformed
    );
    let unknown = new_api_token().unwrap();
    assert_eq!(
        rejected(verifier.verify(&pool, &unknown.token).await),
        Rejection::Unknown
    );

    let token = api_tokens::create(&pool, alice, "ci", TokenScope::Read, 30)
        .await
        .unwrap();
    // Same public id, other secret.
    let forged = format!("{}{}", &token.secret[..13], "A".repeat(43));
    assert_eq!(
        rejected(verifier.verify(&pool, &forged).await),
        Rejection::Mismatch
    );

    sqlx::query("UPDATE api_tokens SET expires_at = now() - interval '1 second'")
        .execute(&pool)
        .await
        .unwrap();
    assert_eq!(
        rejected(verifier.verify(&pool, &token.secret).await),
        Rejection::Expired
    );
    sqlx::query("UPDATE api_tokens SET expires_at = now() + interval '1 day'")
        .execute(&pool)
        .await
        .unwrap();
    verifier.verify(&pool, &token.secret).await.unwrap();

    sqlx::query("UPDATE users SET is_active = false")
        .execute(&pool)
        .await
        .unwrap();
    assert_eq!(
        rejected(verifier.verify(&pool, &token.secret).await),
        Rejection::UserInactive
    );
    sqlx::query("UPDATE users SET is_active = true")
        .execute(&pool)
        .await
        .unwrap();

    assert!(
        api_tokens::revoke(&pool, alice, token.summary.id)
            .await
            .unwrap()
    );
    assert_eq!(
        rejected(verifier.verify(&pool, &token.secret).await),
        Rejection::Revoked
    );
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn a_leaked_token_is_burned_only_by_its_full_value(pool: PgPool) {
    let alice = add_user(&pool, "alice").await;
    let token = api_tokens::create(&pool, alice, "ci", TokenScope::Read, 30)
        .await
        .unwrap();
    let verifier = TokenVerifier::default();

    let guess = format!("{}{}", &token.secret[..13], "A".repeat(43));
    assert!(!api_tokens::burn_if_leaked(&pool, &guess).await.unwrap());
    verifier.verify(&pool, &token.secret).await.unwrap();

    assert!(
        api_tokens::burn_if_leaked(&pool, &token.secret)
            .await
            .unwrap()
    );
    assert!(
        !api_tokens::burn_if_leaked(&pool, &token.secret)
            .await
            .unwrap()
    );
    assert_eq!(
        verifier.verify(&pool, &token.secret).await.unwrap_err(),
        VerifyError::Rejected(Rejection::Burned)
    );
    assert_eq!(
        count(
            &pool,
            "SELECT count(*) FROM audit_events WHERE action = 'api_token_burned'"
        )
        .await,
        1
    );
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn a_user_cannot_revoke_another_users_token(pool: PgPool) {
    let (alice, bob) = (add_user(&pool, "alice").await, add_user(&pool, "bob").await);
    let token = api_tokens::create(&pool, alice, "ci", TokenScope::Read, 30)
        .await
        .unwrap();
    assert!(
        !api_tokens::revoke(&pool, bob, token.summary.id)
            .await
            .unwrap()
    );
    TokenVerifier::default()
        .verify(&pool, &token.secret)
        .await
        .unwrap();
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn unknown_ids_never_throttle_a_real_token(pool: PgPool) {
    let alice = add_user(&pool, "alice").await;
    let token = api_tokens::create(&pool, alice, "ci", TokenScope::Read, 30)
        .await
        .unwrap();
    let verifier = TokenVerifier::default();
    for _ in 0..700 {
        let unknown = new_api_token().unwrap();
        assert!(matches!(
            verifier.verify(&pool, &unknown.token).await,
            Err(VerifyError::Rejected(Rejection::Unknown))
        ));
    }
    assert!(verifier.verify(&pool, &token.secret).await.is_ok());
}
