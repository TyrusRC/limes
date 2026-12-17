//! Local login and sessions against a real Postgres (`DATABASE_URL`); each test gets its own database.

use limes_auth::login::{LoginError, authenticate};
use limes_auth::password::hash_password;
use limes_auth::session::{self, SessionId};
use limes_auth::throttle::{LoginThrottle, MAX_FAILURES_PER_IP_AND_USERNAME, ThrottleConfig};
use limes_db::users::{self, NewUser};
use sqlx::PgPool;
use std::net::IpAddr;

const PASSWORD: &str = "correct horse battery staple";
const IP: &str = "198.51.100.7";

fn ip() -> IpAddr {
    IP.parse().unwrap()
}

async fn add_user(pool: &PgPool, name: &str, password: Option<&str>, is_active: bool) -> i64 {
    let hash = password.map(|password| hash_password(password).unwrap());
    let new_user = NewUser {
        username: name,
        email: None,
        password_hash: hash.as_deref(),
        is_global_admin: false,
    };
    let id = users::create(pool, &new_user).await.unwrap().id;
    if !is_active {
        sqlx::query("UPDATE users SET is_active = false WHERE id = $1")
            .bind(id)
            .execute(pool)
            .await
            .unwrap();
    }
    id
}

async fn audit_rows(pool: &PgPool, action: &str) -> Vec<(Option<i64>, String)> {
    sqlx::query_as("SELECT actor_user_id, target FROM audit_events WHERE action = $1 ORDER BY id")
        .bind(action)
        .fetch_all(pool)
        .await
        .unwrap()
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn a_correct_password_logs_in_case_insensitively_and_is_audited(pool: PgPool) {
    let id = add_user(&pool, "Alice", Some(PASSWORD), true).await;
    let throttle = LoginThrottle::default();

    let user = authenticate(&pool, &throttle, ip(), "ALICE", PASSWORD)
        .await
        .unwrap();

    assert_eq!(user.id, id);
    let last_login: Option<String> =
        sqlx::query_scalar("SELECT last_login_at::text FROM users WHERE id = $1")
            .bind(id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert!(last_login.is_some());
    assert_eq!(
        audit_rows(&pool, "login_success").await,
        vec![(Some(id), "Alice".to_owned())]
    );
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn unknown_wrong_inactive_and_passwordless_accounts_are_indistinguishable(pool: PgPool) {
    add_user(&pool, "active", Some(PASSWORD), true).await;
    add_user(&pool, "inactive", Some(PASSWORD), false).await;
    add_user(&pool, "sso_only", None, true).await;
    let throttle = LoginThrottle::default();

    let attempts = [
        ("nobody", PASSWORD),
        ("active", "wrong password"),
        ("inactive", PASSWORD),
        ("sso_only", PASSWORD),
        ("sso_only", ""),
    ];
    for (username, password) in attempts {
        let result = authenticate(&pool, &throttle, ip(), username, password).await;
        assert!(
            matches!(result, Err(LoginError::InvalidCredentials)),
            "{username}"
        );
    }
    // Every failure was audited in the same shape, with no actor and no password.
    let failures = audit_rows(&pool, "login_failure").await;
    assert_eq!(failures.len(), attempts.len());
    assert!(failures.iter().all(|(actor, _)| actor.is_none()));
    assert!(
        failures
            .iter()
            .all(|(_, target)| !target.contains(PASSWORD))
    );
    assert!(audit_rows(&pool, "login_success").await.is_empty());
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn hostile_usernames_and_passwords_fail_generically_and_are_audited_safely(pool: PgPool) {
    add_user(&pool, "alice", Some(PASSWORD), true).await;
    let throttle = LoginThrottle::default();
    let long_name = "a".repeat(5000);

    for username in [long_name.as_str(), "nul\0byte", "line\nbreak", ""] {
        let result = authenticate(&pool, &throttle, ip(), username, "x").await;
        assert!(matches!(result, Err(LoginError::InvalidCredentials)));
    }
    let too_long = "p".repeat(2000);
    let result = authenticate(&pool, &throttle, ip(), "alice", &too_long).await;
    assert!(matches!(result, Err(LoginError::InvalidCredentials)));

    let failures = audit_rows(&pool, "login_failure").await;
    assert_eq!(failures[0].1.chars().count(), 100);
    assert_eq!(failures[1].1, "nul\u{fffd}byte");
    assert_eq!(failures[2].1, "line\u{fffd}break");
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn repeated_failures_lock_the_username_even_for_the_right_password(pool: PgPool) {
    add_user(&pool, "alice", Some(PASSWORD), true).await;
    let throttle = LoginThrottle::default();

    for _ in 0..MAX_FAILURES_PER_IP_AND_USERNAME {
        let result = authenticate(&pool, &throttle, ip(), "alice", "wrong").await;
        assert!(matches!(result, Err(LoginError::InvalidCredentials)));
    }
    let result = authenticate(&pool, &throttle, ip(), "alice", PASSWORD).await;
    assert!(matches!(result, Err(LoginError::Throttled)));
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn a_success_clears_the_username_counter(pool: PgPool) {
    add_user(&pool, "alice", Some(PASSWORD), true).await;
    let throttle = LoginThrottle::default();

    for _ in 0..MAX_FAILURES_PER_IP_AND_USERNAME - 1 {
        let _ = authenticate(&pool, &throttle, ip(), "alice", "wrong").await;
    }
    authenticate(&pool, &throttle, ip(), "alice", PASSWORD)
        .await
        .unwrap();
    for _ in 0..MAX_FAILURES_PER_IP_AND_USERNAME - 1 {
        let result = authenticate(&pool, &throttle, ip(), "alice", "wrong").await;
        assert!(matches!(result, Err(LoginError::InvalidCredentials)));
    }
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn login_rotates_the_session_id_and_csrf_token(pool: PgPool) {
    let user_id = add_user(&pool, "alice", Some(PASSWORD), true).await;
    let (anonymous_id, anonymous) = session::start(&pool, None).await.unwrap();

    let (login_id, logged_in) = session::establish_login(&pool, Some(&anonymous_id), user_id)
        .await
        .unwrap();

    assert_ne!(login_id, anonymous_id);
    assert_ne!(logged_in.csrf_token, anonymous.csrf_token);
    assert_eq!(logged_in.user_id, Some(user_id));
    assert!(
        session::resume(&pool, &anonymous_id)
            .await
            .unwrap()
            .is_none()
    );
    let resumed = session::resume(&pool, &login_id).await.unwrap().unwrap();
    assert_eq!(resumed.csrf_token, logged_in.csrf_token);
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn login_without_a_live_session_starts_a_new_one(pool: PgPool) {
    let user_id = add_user(&pool, "alice", Some(PASSWORD), true).await;
    let stale = SessionId::parse(&"ab".repeat(32)).unwrap();

    let (id, session) = session::establish_login(&pool, Some(&stale), user_id)
        .await
        .unwrap();

    assert_ne!(id, stale);
    assert_eq!(session.user_id, Some(user_id));
    assert!(session::resume(&pool, &id).await.unwrap().is_some());
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn privilege_changes_rotate_and_logout_deletes(pool: PgPool) {
    let user_id = add_user(&pool, "alice", Some(PASSWORD), true).await;
    let (first_id, _) = session::start(&pool, Some(user_id)).await.unwrap();

    let (second_id, _) = session::rotate(&pool, &first_id, Some(user_id))
        .await
        .unwrap()
        .unwrap();
    assert!(session::resume(&pool, &first_id).await.unwrap().is_none());
    assert!(
        session::rotate(&pool, &first_id, Some(user_id))
            .await
            .unwrap()
            .is_none()
    );

    session::end(&pool, &second_id).await.unwrap();
    assert!(session::resume(&pool, &second_id).await.unwrap().is_none());
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn the_database_holds_only_the_hash_of_the_session_id(pool: PgPool) {
    let (id, session) = session::start(&pool, None).await.unwrap();
    let stored: Vec<u8> = sqlx::query_scalar("SELECT id_hash FROM sessions")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(stored, session.id_hash);
    assert_ne!(stored, id.as_str().as_bytes());
    let id_in_any_column: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM sessions WHERE sessions::text LIKE '%' || $1 || '%'",
    )
    .bind(id.as_str())
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(id_in_any_column, 0);
    assert!(!format!("{session:?}").contains(&session.csrf_token));
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn invalid_usernames_are_never_looked_up_but_still_throttled_per_address(pool: PgPool) {
    add_user(&pool, "alice", Some(PASSWORD), true).await;
    let throttle = LoginThrottle::default();

    // Distinct invalid names all share one counter, so they cannot be used to spray without limit.
    for index in 0..MAX_FAILURES_PER_IP_AND_USERNAME {
        let result = authenticate(&pool, &throttle, ip(), &format!("bad name {index}"), "x").await;
        assert!(matches!(result, Err(LoginError::InvalidCredentials)));
    }
    let result = authenticate(&pool, &throttle, ip(), "bad name again", "x").await;
    assert!(matches!(result, Err(LoginError::Throttled)));
    // A real account is unaffected.
    authenticate(&pool, &throttle, ip(), "alice", PASSWORD)
        .await
        .unwrap();
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn a_busy_hasher_refuses_at_once_instead_of_queueing(pool: PgPool) {
    add_user(&pool, "alice", Some(PASSWORD), true).await;
    let throttle = LoginThrottle::new(ThrottleConfig {
        max_concurrent_hashes: 1,
        ..ThrottleConfig::default()
    });
    let busy = throttle.try_acquire_hashing().unwrap();

    let result = authenticate(&pool, &throttle, ip(), "alice", PASSWORD).await;
    assert!(matches!(result, Err(LoginError::Throttled)));

    drop(busy);
    authenticate(&pool, &throttle, ip(), "alice", PASSWORD)
        .await
        .unwrap();
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn concurrent_logins_are_bounded_by_the_attempt_limit(pool: PgPool) {
    add_user(&pool, "alice", Some(PASSWORD), true).await;
    // Enough hashing slots that only the attempt limit decides, whatever the CPU count of the machine.
    let throttle = LoginThrottle::new(ThrottleConfig {
        max_concurrent_hashes: 32,
        ..ThrottleConfig::default()
    });

    let attempts = (0..20).map(|_| authenticate(&pool, &throttle, ip(), "alice", "wrong"));
    let results = futures_join_all(attempts).await;

    let hashed = results
        .iter()
        .filter(|result| matches!(result, Err(LoginError::InvalidCredentials)))
        .count();
    assert_eq!(hashed, MAX_FAILURES_PER_IP_AND_USERNAME);
    assert!(results.iter().all(|result| matches!(
        result,
        Err(LoginError::InvalidCredentials | LoginError::Throttled)
    )));
}

/// Polls all futures on this task, so they interleave at every await point.
async fn futures_join_all<F: std::future::Future>(
    futures: impl IntoIterator<Item = F>,
) -> Vec<F::Output> {
    let mut pending: Vec<_> = futures.into_iter().map(|future| Box::pin(future)).collect();
    let mut results: Vec<Option<F::Output>> = pending.iter().map(|_| None).collect();
    std::future::poll_fn(|context| {
        let mut all_done = true;
        for (future, slot) in pending.iter_mut().zip(results.iter_mut()) {
            if slot.is_none() {
                match future.as_mut().poll(context) {
                    std::task::Poll::Ready(value) => *slot = Some(value),
                    std::task::Poll::Pending => all_done = false,
                }
            }
        }
        if all_done {
            std::task::Poll::Ready(())
        } else {
            std::task::Poll::Pending
        }
    })
    .await;
    results.into_iter().flatten().collect()
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn an_outdated_hash_is_upgraded_after_a_successful_login(pool: PgPool) {
    use argon2::{Algorithm, Argon2, Params, PasswordHasher, Version};
    let weak = Argon2::new(
        Algorithm::Argon2id,
        Version::V0x13,
        Params::new(8, 1, 1, None).unwrap(),
    )
    .hash_password_with_salt(PASSWORD.as_bytes(), &[9; 16])
    .unwrap()
    .to_string();
    let new_user = NewUser {
        username: "alice",
        email: None,
        password_hash: Some(&weak),
        is_global_admin: false,
    };
    let id = users::create(&pool, &new_user).await.unwrap().id;
    let throttle = LoginThrottle::default();

    let wrong = authenticate(&pool, &throttle, ip(), "alice", "wrong").await;
    assert!(wrong.is_err());
    let stored: String = sqlx::query_scalar("SELECT password_hash FROM users WHERE id = $1")
        .bind(id)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(stored, weak, "a failed login must not touch the hash");

    authenticate(&pool, &throttle, ip(), "alice", PASSWORD)
        .await
        .unwrap();
    let upgraded: String = sqlx::query_scalar("SELECT password_hash FROM users WHERE id = $1")
        .bind(id)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert!(upgraded.starts_with("$argon2id$v=19$m=19456,t=2,p=1$"));
    authenticate(&pool, &throttle, ip(), "alice", PASSWORD)
        .await
        .unwrap();
}
