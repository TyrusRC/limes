//! Two-step sign-in through the real router: turning it on, signing in with it, recovery and reset.

mod support;

use std::time::{SystemTime, UNIX_EPOCH};

use axum::{body::Body, http::Response, http::StatusCode};
use limes_auth::{
    throttle::LoginThrottle,
    totp::{TotpError, new_recovery_codes},
};
use limes_crypto::{Key, SecretBox, totp_code};
use limes_db::totp::{self, TotpState};
use limes_web::AppState;
use sqlx::{
    PgPool,
    postgres::{PgConnectOptions, PgPoolOptions},
};
use support::*;

fn secret_box() -> SecretBox {
    SecretBox::new(vec![Key::new(1, &[7; 32]).unwrap()]).unwrap()
}

fn totp_app(pool: PgPool) -> TestApp {
    app_with_state(AppState::new(pool, config(false), signer()).with_secrets(secret_box()))
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

/// The current code of the user's stored secret.
async fn code(pool: &PgPool, id: i64) -> String {
    let sealed: String = sqlx::query_scalar("SELECT secret FROM user_totp WHERE user_id = $1")
        .bind(id)
        .fetch_one(pool)
        .await
        .unwrap();
    let secret = secret_box()
        .decrypt(&sealed, &format!("user:{id}:totp"))
        .unwrap();
    totp_code(&secret, now())
}

/// Lets the current code be used again, as if the next 30 seconds had come.
async fn forget_used_step(pool: &PgPool) {
    sqlx::query("UPDATE user_totp SET last_step = 0")
        .execute(pool)
        .await
        .unwrap();
}

/// Turns two-step sign-in on and returns the recovery codes.
async fn enable(app: &TestApp, client: &Client, id: i64) -> Vec<String> {
    let started = app
        .post(
            client,
            "/settings/account/totp/start",
            &[("password", PASSWORD)],
        )
        .await;
    assert_eq!(started.status(), StatusCode::OK);
    assert!(text(started).await.contains("otpauth://totp/Limes:"));
    let confirmed = app
        .post(
            client,
            "/settings/account/totp/confirm",
            &[("code", &code(&app.pool, id).await)],
        )
        .await;
    assert_eq!(confirmed.status(), StatusCode::OK);
    let html = text(confirmed).await;
    let codes: Vec<String> = html
        .split("<li><code>")
        .skip(1)
        .map(|rest| rest.split('<').next().unwrap().to_owned())
        .collect();
    assert_eq!(codes.len(), 10);
    forget_used_step(&app.pool).await;
    codes
}

/// The password step; returns the browser that has to enter a code next.
async fn password_step(app: &TestApp, name: &str) -> Client {
    let mut browser = app.anonymous().await;
    let response = app
        .post(
            &browser,
            "/login",
            &[
                ("username", name),
                ("password", PASSWORD),
                ("next", "/settings/tokens"),
            ],
        )
        .await;
    assert_eq!(location(&response), "/login/code");
    browser.cookie = session_cookie(&response);
    browser
}

async fn code_step(app: &TestApp, browser: &Client, code: &str) -> Response<Body> {
    app.post(browser, "/login/code", &[("code", code)]).await
}

async fn audits(pool: &PgPool, action: &str) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM audit_events WHERE action = $1")
        .bind(action)
        .fetch_one(pool)
        .await
        .unwrap()
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn sign_in_needs_the_code_after_the_password(pool: PgPool) {
    let id = user(&pool, "alice", false).await;
    let app = totp_app(pool.clone());
    let client = app.signed_in(id).await;
    let elsewhere = app.signed_in(id).await;
    enable(&app, &client, id).await;
    assert_eq!(
        app.get(&elsewhere, "/").await.status(),
        StatusCode::SEE_OTHER
    );

    let browser = password_step(&app, "alice").await;
    // The password alone opens nothing and is not recorded as a sign-in.
    assert_eq!(app.get(&browser, "/").await.status(), StatusCode::SEE_OTHER);
    assert_eq!(audits(&pool, "login_success").await, 0);
    assert_eq!(
        app.get(&browser, "/login/code").await.status(),
        StatusCode::OK
    );
    assert_eq!(
        code_step(&app, &browser, "000000x").await.status(),
        StatusCode::UNAUTHORIZED
    );

    let right = code(&pool, id).await;
    let response = code_step(&app, &browser, &right).await;
    assert_eq!(location(&response), "/settings/tokens");
    let signed_in = Client {
        cookie: session_cookie(&response),
        csrf: None,
    };
    assert_ne!(signed_in.cookie, browser.cookie);
    assert_eq!(app.get(&signed_in, "/").await.status(), StatusCode::OK);
    assert_eq!(audits(&pool, "login_success").await, 1);
    assert_eq!(audits(&pool, "totp_failure").await, 1);

    // The same code does not work a second time.
    let again = password_step(&app, "alice").await;
    assert_eq!(
        code_step(&app, &again, &right).await.status(),
        StatusCode::UNAUTHORIZED
    );
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn a_recovery_code_works_once(pool: PgPool) {
    let id = user(&pool, "alice", false).await;
    let app = totp_app(pool.clone());
    let client = app.signed_in(id).await;
    let codes = enable(&app, &client, id).await;
    let stored: Vec<Vec<u8>> = sqlx::query_scalar("SELECT sha256 FROM totp_recovery_codes")
        .fetch_all(&pool)
        .await
        .unwrap();
    assert!(stored.iter().all(|hash| hash.len() == 32));

    let browser = password_step(&app, "alice").await;
    let typed = codes[0].to_uppercase();
    assert_eq!(
        code_step(&app, &browser, &typed).await.status(),
        StatusCode::SEE_OTHER
    );
    let browser = password_step(&app, "alice").await;
    assert_eq!(
        code_step(&app, &browser, &codes[0]).await.status(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        totp::state(&pool, id).await.unwrap(),
        TotpState::On {
            recovery_codes_left: 9
        }
    );
    // New codes replace the old ones.
    let response = app
        .post(
            &client,
            "/settings/account/totp/codes",
            &[("code", &codes[1])],
        )
        .await;
    assert_eq!(response.status(), StatusCode::OK);
    let browser = password_step(&app, "alice").await;
    assert_eq!(
        code_step(&app, &browser, &codes[2]).await.status(),
        StatusCode::UNAUTHORIZED
    );
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn codes_are_throttled_apart_from_the_password(pool: PgPool) {
    let id = user(&pool, "alice", false).await;
    let app = totp_app(pool.clone());
    let client = app.signed_in(id).await;
    enable(&app, &client, id).await;
    // Entering the right password between the guesses does not reset their count.
    for _ in 0..5 {
        let browser = password_step(&app, "alice").await;
        assert_eq!(
            code_step(&app, &browser, "nope").await.status(),
            StatusCode::UNAUTHORIZED
        );
    }
    let browser = password_step(&app, "alice").await;
    let right = code(&pool, id).await;
    assert_eq!(
        code_step(&app, &browser, &right).await.status(),
        StatusCode::TOO_MANY_REQUESTS
    );
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn the_first_step_expires_and_ends_with_a_password_change(pool: PgPool) {
    let id = user(&pool, "alice", false).await;
    let app = totp_app(pool.clone());
    let client = app.signed_in(id).await;
    enable(&app, &client, id).await;
    let right = code(&pool, id).await;

    let without_first_step = app.anonymous().await;
    let response = code_step(&app, &without_first_step, &right).await;
    assert_eq!(location(&response), "/login");

    let browser = password_step(&app, "alice").await;
    sqlx::query(
        "UPDATE sessions SET data = jsonb_set(data, '{totp,expires}', '1') WHERE data ? 'totp'",
    )
    .execute(&pool)
    .await
    .unwrap();
    assert_eq!(location(&code_step(&app, &browser, &right).await), "/login");

    let browser = password_step(&app, "alice").await;
    limes_db::users::set_password_hash(&pool, id, "something else")
        .await
        .unwrap();
    assert_eq!(location(&code_step(&app, &browser, &right).await), "/login");
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn turning_it_on_needs_the_password_and_off_needs_a_code(pool: PgPool) {
    let id = user(&pool, "alice", false).await;
    let app = totp_app(pool.clone());
    let client = app.signed_in(id).await;
    let refused = app
        .post(
            &client,
            "/settings/account/totp/start",
            &[("password", "wrong")],
        )
        .await;
    assert_eq!(refused.status(), StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(totp::state(&pool, id).await.unwrap(), TotpState::Off);

    enable(&app, &client, id).await;
    // A second secret cannot replace the one in use.
    let again = app
        .post(
            &client,
            "/settings/account/totp/start",
            &[("password", PASSWORD)],
        )
        .await;
    assert_eq!(again.status(), StatusCode::UNPROCESSABLE_ENTITY);
    let off = "/settings/account/totp/disable";
    let wrong = app.post(&client, off, &[("code", "nope")]).await;
    assert_eq!(wrong.status(), StatusCode::UNPROCESSABLE_ENTITY);
    let right = code(&pool, id).await;
    let done = app.post(&client, off, &[("code", &right)]).await;
    assert_eq!(done.status(), StatusCode::SEE_OTHER);
    assert_eq!(totp::state(&pool, id).await.unwrap(), TotpState::Off);
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn an_admin_resets_it_for_someone_else_only(pool: PgPool) {
    let root = user(&pool, "root", true).await;
    let id = user(&pool, "alice", false).await;
    let app = totp_app(pool.clone());
    let alice = app.signed_in(id).await;
    enable(&app, &alice, id).await;
    let admin = app.signed_in(root).await;
    let own = app
        .post(&admin, &format!("/admin/users/{root}/totp/reset"), &[])
        .await;
    assert_eq!(own.status(), StatusCode::CONFLICT);
    let reset = app
        .post(&admin, &format!("/admin/users/{id}/totp/reset"), &[])
        .await;
    assert_eq!(reset.status(), StatusCode::SEE_OTHER);
    assert_eq!(totp::state(&pool, id).await.unwrap(), TotpState::Off);
    assert_eq!(app.get(&alice, "/").await.status(), StatusCode::SEE_OTHER);
    assert_eq!(audits(&pool, "totp_reset").await, 1);
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn ten_wrong_codes_in_a_row_lock_app_codes_until_a_recovery_code(pool: PgPool) {
    let root = user(&pool, "root", true).await;
    let id = user(&pool, "alice", false).await;
    let app = totp_app(pool.clone());
    let client = app.signed_in(id).await;
    let codes = enable(&app, &client, id).await;
    sqlx::query("UPDATE user_totp SET failed_count = 9")
        .execute(&pool)
        .await
        .unwrap();
    let browser = password_step(&app, "alice").await;
    assert_eq!(
        code_step(&app, &browser, "nope").await.status(),
        StatusCode::UNAUTHORIZED
    );
    let right = code(&pool, id).await;
    // The count is in the database, so a restart of the server does not forget it.
    let restarted = totp_app(pool.clone());
    let refused = code_step(&restarted, &browser, &right).await;
    assert_eq!(refused.status(), StatusCode::TOO_MANY_REQUESTS);
    assert!(text(refused).await.contains("Use a recovery code"));
    assert_eq!(audits(&pool, "totp_locked").await, 1);
    let admin = app.signed_in(root).await;
    let list = text(app.get(&admin, "/admin/users").await).await;
    assert!(list.contains("Wrong codes in a row: 10, app codes locked until"));

    assert_eq!(
        code_step(&restarted, &browser, &codes[0]).await.status(),
        StatusCode::SEE_OTHER
    );
    let browser = password_step(&app, "alice").await;
    assert_eq!(
        code_step(&app, &browser, &right).await.status(),
        StatusCode::SEE_OTHER
    );
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn each_further_wrong_code_doubles_the_lock_up_to_a_day(pool: PgPool) {
    let id = user_without_password(&pool, "alice", false).await;
    totp::put_unconfirmed(&pool, id, "sealed").await.unwrap();
    for (failed_count, minutes) in [(8, None), (9, Some(15)), (10, Some(30)), (500, Some(1440))] {
        sqlx::query("UPDATE user_totp SET failed_count = $1")
            .bind(failed_count)
            .execute(&pool)
            .await
            .unwrap();
        assert_eq!(
            totp::record_failure(&pool, id).await.unwrap(),
            minutes.is_some()
        );
        let left: Option<i32> = sqlx::query_scalar(
            "SELECT round(extract(epoch FROM locked_until - now()) / 60)::int FROM user_totp",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(left, minutes);
    }
}

/// Wrong codes at the same time need one connection each, never a second one while they hold the first.
#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn parallel_wrong_codes_do_not_stall_the_pool(
    options: PgPoolOptions,
    connection: PgConnectOptions,
) {
    let pool = options
        .max_connections(1)
        .acquire_timeout(std::time::Duration::from_secs(5))
        .connect_with(connection)
        .await
        .unwrap();
    let id = user_without_password(&pool, "alice", false).await;
    totp::put_unconfirmed(&pool, id, "sealed").await.unwrap();
    assert!(totp::use_step(&pool, id, 1).await.unwrap());
    let throttle = LoginThrottle::default();
    let guess = || {
        new_recovery_codes(
            &pool,
            &throttle,
            None,
            "192.0.2.1".parse().unwrap(),
            id,
            "nope",
        )
    };
    let (first, second, third) = tokio::join!(guess(), guess(), guess());
    for result in [first, second, third] {
        assert_eq!(result.unwrap_err(), TotpError::WrongCode);
    }
    assert_eq!(audits(&pool, "totp_failure").await, 3);
}
