//! User administration and the one-time password links, through the real router.

mod support;

use axum::http::StatusCode;
use limes_auth::{
    api_tokens::{self, Rejection, TokenScope, TokenVerifier, VerifyError},
    password::verify_password,
};
use limes_db::users;
use sqlx::PgPool;
use support::*;

const NEW_PASSWORD: &str = "a brand new passphrase";

async fn setup(pool: PgPool) -> (TestApp, Client, i64) {
    let root = user(&pool, "root", true).await;
    let app = app(pool);
    let client = app.signed_in(root).await;
    (app, client, root)
}

async fn audit(pool: &PgPool, action: &str) -> Vec<(Option<i64>, String)> {
    sqlx::query_as("SELECT actor_user_id, target FROM audit_events WHERE action = $1 ORDER BY id")
        .bind(action)
        .fetch_all(pool)
        .await
        .unwrap()
}

/// The code of the link shown on the page.
fn code_from(html: &str) -> String {
    let marker = format!("http://{HOST}/account/link#");
    let start = html.find(&marker).expect("page shows a link") + marker.len();
    html[start..start + 64].to_owned()
}

async fn redeem(app: &TestApp, code: &str, password: &str, repeat: &str) -> (StatusCode, String) {
    let page = text(app.get(&Client::default(), "/account/link").await).await;
    let browser = Client {
        cookie: None,
        csrf: Some(csrf_from(&page)),
    };
    let response = app
        .post(
            &browser,
            "/account/link",
            &[("code", code), ("password", password), ("repeat", repeat)],
        )
        .await;
    (response.status(), text(response).await)
}

async fn create(app: &TestApp, client: &Client, name: &str, role: &str) -> (i64, String) {
    let response = app
        .post(
            client,
            "/admin/users",
            &[("username", name), ("email", ""), ("role", role)],
        )
        .await;
    assert_eq!(response.status(), StatusCode::OK);
    let code = code_from(&text(response).await);
    let created = users::find_by_username(&app.pool, name)
        .await
        .unwrap()
        .unwrap();
    (created.id, code)
}

async fn sign_in(app: &TestApp, name: &str, password: &str) -> StatusCode {
    let browser = app.anonymous().await;
    app.post(
        &browser,
        "/login",
        &[("username", name), ("password", password)],
    )
    .await
    .status()
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn a_new_user_sets_their_own_password_with_a_link_that_works_once(pool: PgPool) {
    let (app, client, root) = setup(pool.clone()).await;
    let (id, code) = create(&app, &client, "newbie", "auditor").await;
    let account = users::find_account(&pool, id).await.unwrap().unwrap();
    assert!(!account.has_password && account.link_expires_at.is_some());
    assert_eq!(account.global_role.as_deref(), Some("auditor"));
    // The code is shown once and stored only as a hash.
    let list = text(app.get(&client, "/admin/users").await).await;
    assert!(!list.contains(&code) && list.contains("No password yet"));
    assert_eq!(
        audit(&pool, "user_created").await,
        [(Some(root), "newbie".to_owned())]
    );
    assert_eq!(audit(&pool, "password_link_created").await.len(), 1);

    // A refused password does not use the link up.
    let (status, html) = redeem(&app, &code, "short", "short").await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    assert!(html.contains("at least 12 characters"));
    let (status, _) = redeem(&app, &code, NEW_PASSWORD, "something else entirely").await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);

    let (status, _) = redeem(&app, &code, NEW_PASSWORD, NEW_PASSWORD).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        sign_in(&app, "newbie", NEW_PASSWORD).await,
        StatusCode::SEE_OTHER
    );
    assert_eq!(audit(&pool, "password_link_used").await[0].0, Some(id));

    let (status, html) = redeem(
        &app,
        &code,
        "another good passphrase",
        "another good passphrase",
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    assert!(html.contains("This link does not work"));
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn expired_and_replaced_links_do_not_work_and_a_reset_ends_sessions(pool: PgPool) {
    let (app, client, _) = setup(pool.clone()).await;
    let bob = user(&pool, "bob", false).await;
    let bobs = app.signed_in(bob).await;
    let uri = format!("/admin/users/{bob}/link");
    let first = code_from(&text(app.post(&client, &uri, &[]).await).await);
    let second = code_from(&text(app.post(&client, &uri, &[]).await).await);
    let (status, _) = redeem(&app, &first, NEW_PASSWORD, NEW_PASSWORD).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    // The old password works until the link is used.
    assert_eq!(sign_in(&app, "bob", PASSWORD).await, StatusCode::SEE_OTHER);

    sqlx::query("UPDATE account_links SET expires_at = now()")
        .execute(&pool)
        .await
        .unwrap();
    let (status, _) = redeem(&app, &second, NEW_PASSWORD, NEW_PASSWORD).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);

    let third = code_from(&text(app.post(&client, &uri, &[]).await).await);
    let (status, _) = redeem(&app, &third, NEW_PASSWORD, NEW_PASSWORD).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(app.get(&bobs, "/").await.status(), StatusCode::SEE_OTHER);
    let stored = users::find_by_id(&pool, bob).await.unwrap().unwrap();
    assert!(verify_password(
        stored.password_hash.as_deref(),
        NEW_PASSWORD
    ));
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn disabling_ends_sessions_and_revokes_tokens_for_good(pool: PgPool) {
    let (app, client, root) = setup(pool.clone()).await;
    let bob = user(&pool, "bob", false).await;
    let bobs = app.signed_in(bob).await;
    let token = api_tokens::create(&pool, bob, "ci", TokenScope::Read, 30)
        .await
        .unwrap();
    let verifier = TokenVerifier::default();
    assert!(verifier.verify(&pool, &token.secret).await.is_ok());
    let link = text(
        app.post(&client, &format!("/admin/users/{bob}/link"), &[])
            .await,
    )
    .await;

    let response = app
        .post(&client, &format!("/admin/users/{bob}/disable"), &[])
        .await;
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    assert_eq!(app.get(&bobs, "/").await.status(), StatusCode::SEE_OTHER);
    assert_eq!(
        sign_in(&app, "bob", PASSWORD).await,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        verifier.verify(&pool, &token.secret).await.unwrap_err(),
        VerifyError::Rejected(Rejection::Revoked)
    );
    let refused = app
        .post(&client, &format!("/admin/users/{bob}/link"), &[])
        .await;
    assert_eq!(refused.status(), StatusCode::CONFLICT);

    let response = app
        .post(&client, &format!("/admin/users/{bob}/enable"), &[])
        .await;
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    assert_eq!(sign_in(&app, "bob", PASSWORD).await, StatusCode::SEE_OTHER);
    assert_eq!(app.get(&bobs, "/").await.status(), StatusCode::SEE_OTHER);
    assert!(verifier.verify(&pool, &token.secret).await.is_err());
    let (status, _) = redeem(&app, &code_from(&link), NEW_PASSWORD, NEW_PASSWORD).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    for action in ["user_disabled", "user_enabled"] {
        assert_eq!(audit(&pool, action).await, [(Some(root), "bob".to_owned())]);
    }
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn nobody_changes_their_own_account_or_removes_the_last_admin(pool: PgPool) {
    let (app, client, root) = setup(pool.clone()).await;
    for (action, fields) in [
        ("disable", vec![]),
        ("link", vec![]),
        ("role", vec![("role", "user")]),
    ] {
        let uri = format!("/admin/users/{root}/{action}");
        let response = app.post(&client, &uri, &fields).await;
        assert_eq!(response.status(), StatusCode::CONFLICT, "{action}");
        assert!(text(response).await.contains("your own account"));
    }
    // An invited admin who has no password yet does not count as someone who can sign in.
    let (invited, code) = create(&app, &client, "second", "global_admin").await;
    for is_disable in [true, false] {
        let result = if is_disable {
            limes_auth::accounts::disable(&pool, invited, root).await
        } else {
            limes_auth::accounts::set_role(
                &pool,
                invited,
                root,
                limes_auth::accounts::GlobalRole::User,
            )
            .await
        };
        assert_eq!(
            result,
            Err(limes_auth::accounts::AccountError::LastGlobalAdmin)
        );
    }
    let (status, _) = redeem(&app, &code, NEW_PASSWORD, NEW_PASSWORD).await;
    assert_eq!(status, StatusCode::OK);
    let second = app.signed_in(invited).await;
    let demoted = app
        .post(
            &second,
            &format!("/admin/users/{root}/role"),
            &[("role", "user")],
        )
        .await;
    assert_eq!(demoted.status(), StatusCode::SEE_OTHER);
    assert_eq!(app.get(&client, "/").await.status(), StatusCode::SEE_OTHER);
    assert_eq!(
        audit(&pool, "user_global_role_changed")
            .await
            .last()
            .unwrap(),
        &(Some(invited), "root:user".to_owned())
    );
}

/// Two admins who demote each other at the same moment: exactly one of them succeeds.
#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn two_admins_cannot_demote_each_other_at_once(pool: PgPool) {
    let first = user(&pool, "first", true).await;
    let second = user(&pool, "second", true).await;
    let (one, two) = tokio::join!(
        limes_auth::accounts::disable(&pool, first, second),
        limes_auth::accounts::disable(&pool, second, first),
    );
    assert_ne!(one.is_ok(), two.is_ok());
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn bad_input_and_sso_only_accounts_are_refused(pool: PgPool) {
    let (app, client, _) = setup(pool.clone()).await;
    for (name, email, wanted) in [
        ("a b", "", StatusCode::UNPROCESSABLE_ENTITY),
        ("ok", "not-an-address", StatusCode::UNPROCESSABLE_ENTITY),
        ("ROOT", "", StatusCode::CONFLICT),
    ] {
        let response = app
            .post(
                &client,
                "/admin/users",
                &[("username", name), ("email", email), ("role", "user")],
            )
            .await;
        assert_eq!(response.status(), wanted, "{name} {email}");
        assert!(text(response).await.contains("id=\"error-summary\""));
    }
    let sso = user_without_password(&pool, "sso", false).await;
    limes_db::oidc_identities::link(&pool, sso, "https://idp.example.com", "s")
        .await
        .unwrap();
    let response = app
        .post(&client, &format!("/admin/users/{sso}/link"), &[])
        .await;
    assert_eq!(response.status(), StatusCode::CONFLICT);
    let missing = app.post(&client, "/admin/users/999999/disable", &[]).await;
    assert_eq!(missing.status(), StatusCode::NOT_FOUND);
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn a_reset_revokes_tokens_and_a_role_change_voids_the_link(pool: PgPool) {
    let (app, client, _) = setup(pool.clone()).await;
    let bob = user(&pool, "bob", false).await;
    let token = api_tokens::create(&pool, bob, "ci", TokenScope::Read, 30)
        .await
        .unwrap();
    let link_uri = format!("/admin/users/{bob}/link");
    let void = code_from(&text(app.post(&client, &link_uri, &[]).await).await);
    let changed = app
        .post(
            &client,
            &format!("/admin/users/{bob}/role"),
            &[("role", "auditor")],
        )
        .await;
    assert_eq!(changed.status(), StatusCode::SEE_OTHER);
    let (status, _) = redeem(&app, &void, NEW_PASSWORD, NEW_PASSWORD).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    let verifier = TokenVerifier::default();
    assert!(verifier.verify(&pool, &token.secret).await.is_ok());

    let code = code_from(&text(app.post(&client, &link_uri, &[]).await).await);
    let (status, _) = redeem(&app, &code, NEW_PASSWORD, NEW_PASSWORD).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        verifier.verify(&pool, &token.secret).await.unwrap_err(),
        VerifyError::Rejected(Rejection::Revoked)
    );
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn enabling_an_account_disabled_by_sql_revives_nothing(pool: PgPool) {
    let (app, client, _) = setup(pool.clone()).await;
    let bob = user(&pool, "bob", false).await;
    let bobs = app.signed_in(bob).await;
    let token = api_tokens::create(&pool, bob, "ci", TokenScope::Read, 30)
        .await
        .unwrap();
    sqlx::query("UPDATE users SET is_active = false WHERE id = $1")
        .bind(bob)
        .execute(&pool)
        .await
        .unwrap();
    let response = app
        .post(&client, &format!("/admin/users/{bob}/enable"), &[])
        .await;
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    assert_eq!(app.get(&bobs, "/").await.status(), StatusCode::SEE_OTHER);
    assert!(
        TokenVerifier::default()
            .verify(&pool, &token.secret)
            .await
            .is_err()
    );
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn the_pentester_role_is_shown_and_survives_an_unchanged_form(pool: PgPool) {
    let (app, client, _) = setup(pool.clone()).await;
    let bob = user_without_password(&pool, "bob", false).await;
    sqlx::query("UPDATE users SET global_role = 'pentester' WHERE id = $1")
        .bind(bob)
        .execute(&pool)
        .await
        .unwrap();
    let html = text(app.get(&client, "/admin/users").await).await;
    assert_eq!(
        html.matches("<option value=\"pentester\" selected>")
            .count(),
        1
    );
    let response = app
        .post(
            &client,
            &format!("/admin/users/{bob}/role"),
            &[("role", "pentester")],
        )
        .await;
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    assert_eq!(
        users::global_role(&pool, bob).await.unwrap().as_deref(),
        Some("pentester")
    );
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn an_admin_ends_all_sessions_of_another_user_only(pool: PgPool) {
    let (app, client, root) = setup(pool.clone()).await;
    let bob = user(&pool, "bob", false).await;
    let first = app.signed_in(bob).await;
    let second = app.signed_in(bob).await;
    let token = api_tokens::create(&pool, bob, "ci", TokenScope::Read, 30)
        .await
        .unwrap();
    let uri = format!("/admin/users/{bob}/sessions/end");

    // Without the CSRF token nothing happens.
    let forged = Client {
        cookie: client.cookie.clone(),
        csrf: None,
    };
    assert_eq!(
        app.post(&forged, &uri, &[]).await.status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(app.get(&first, "/").await.status(), StatusCode::OK);

    assert_eq!(
        app.post(&client, &uri, &[]).await.status(),
        StatusCode::SEE_OTHER
    );
    for session in [&first, &second] {
        assert_eq!(app.get(session, "/").await.status(), StatusCode::SEE_OTHER);
    }
    // The admin stays signed in, and the user's token and password keep working.
    assert_eq!(app.get(&client, "/").await.status(), StatusCode::OK);
    let verifier = TokenVerifier::default();
    assert!(verifier.verify(&pool, &token.secret).await.is_ok());
    assert_eq!(sign_in(&app, "bob", PASSWORD).await, StatusCode::SEE_OTHER);
    assert_eq!(
        audit(&pool, "user_sessions_ended").await,
        [(Some(root), "bob".to_owned())]
    );

    let own = format!("/admin/users/{root}/sessions/end");
    assert_eq!(
        app.post(&client, &own, &[]).await.status(),
        StatusCode::CONFLICT
    );
    assert_eq!(
        app.post(&client, "/admin/users/999999/sessions/end", &[])
            .await
            .status(),
        StatusCode::NOT_FOUND
    );
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn link_attempts_are_rate_limited(pool: PgPool) {
    let app = app(pool);
    let page = text(app.get(&Client::default(), "/account/link").await).await;
    let browser = Client {
        cookie: None,
        csrf: Some(csrf_from(&page)),
    };
    let mut limited = false;
    for _ in 0..limes_web::rate_limit::LOGIN_REQUESTS_PER_WINDOW {
        let response = app.get(&Client::default(), "/account/link").await;
        if response.status() == StatusCode::TOO_MANY_REQUESTS {
            limited = true;
            break;
        }
    }
    assert!(limited);
    let response = app
        .post(
            &browser,
            "/account/link",
            &[
                ("code", "guess"),
                ("password", NEW_PASSWORD),
                ("repeat", NEW_PASSWORD),
            ],
        )
        .await;
    assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS);
}
