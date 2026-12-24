//! The single sign-on settings page, against the in-process fake provider.

mod support;

use std::sync::Arc;

use axum::{
    body::Body,
    http::{Method, Response, StatusCode},
};
use limes_auth::{OidcSettings, sso::OidcService, sso::SsoPolicy};
use limes_crypto::{KEY_LEN, Key, SecretBox};
use limes_web::{AppState, SsoSetup};
use serde_json::json;
use sqlx::PgPool;
use support::{idp::*, *};

const SECRET: &str = "s3cr3t-never-show-this";

fn secret_box() -> SecretBox {
    SecretBox::new(vec![Key::new(1, &[5; KEY_LEN]).unwrap()]).unwrap()
}

fn state(pool: PgPool, idp: &Arc<FakeIdp>) -> AppState {
    AppState::new(pool, config(false), signer())
        .with_secrets(secret_box())
        .with_sso_connector(FakeTransport(idp.clone()))
}

/// Single sign-on as the environment would set it up, with or without the password form.
fn environment(idp: &Arc<FakeIdp>, local_login: bool) -> SsoSetup {
    let settings = OidcSettings {
        issuer: ISSUER.into(),
        client_id: CLIENT_ID.into(),
        client_secret: None,
        redirect_url: REDIRECT_URL.into(),
        extra_scopes: Vec::new(),
        groups_claim: None,
        claims: Default::default(),
    };
    SsoSetup {
        flow: Arc::new(OidcService::new(FakeTransport(idp.clone()), settings)),
        policy: SsoPolicy::default(),
        local_login,
        label: "single sign-on".into(),
    }
}

fn form() -> Vec<(&'static str, &'static str)> {
    vec![
        ("enabled", "yes"),
        ("display_name", "Example ID"),
        ("issuer_url", ISSUER),
        ("client_id", CLIENT_ID),
        ("client_secret", SECRET),
        ("redirect_url", REDIRECT_URL),
        ("scopes", "email profile"),
        ("auto_provision", "yes"),
    ]
}

/// `form` with one field replaced or added.
fn with(name: &'static str, value: &'static str) -> Vec<(&'static str, &'static str)> {
    let mut fields = form();
    fields.retain(|(field, _)| *field != name);
    fields.push((name, value));
    fields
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

async fn stored(pool: &PgPool) -> Option<(bool, String, Option<String>)> {
    sqlx::query_as("SELECT enabled, issuer_url, client_secret_sealed FROM oidc_providers")
        .fetch_optional(pool)
        .await
        .unwrap()
}

async fn login_page(app: &TestApp) -> String {
    text(app.get(&Client::default(), "/login").await).await
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn a_saved_provider_signs_people_in_and_the_secret_goes_nowhere(pool: PgPool) {
    let idp = FakeIdp::new();
    let app = app_with_state(state(pool.clone(), &idp));
    let root = admin(&app).await;
    assert!(!login_page(&app).await.contains("/login/oidc"));

    let saved = app.post(&root, "/admin/sso", &form()).await;
    assert_eq!(saved.status(), StatusCode::SEE_OTHER);

    let (enabled, _, sealed) = stored(&pool).await.unwrap();
    let sealed = sealed.unwrap();
    assert!(enabled && sealed.starts_with("v1.1.") && !sealed.contains(SECRET));
    let opened = secret_box()
        .decrypt(&sealed, "oidc_providers:1:client_secret")
        .unwrap();
    assert_eq!(opened.as_slice(), SECRET.as_bytes());

    let html = page(app.get(&root, "/admin/sso").await, StatusCode::OK).await;
    assert!(html.contains("A secret is stored") && !html.contains(&sealed));
    assert!(html.contains(&format!("{ISSUER}/token")));
    let log = page(app.get(&root, "/admin/audit").await, StatusCode::OK).await;
    assert!(log.contains("sso_provider_saved"));
    let events: Vec<String> = sqlx::query_scalar("SELECT target || detail::text FROM audit_events")
        .fetch_all(&pool)
        .await
        .unwrap();
    assert!(events.iter().any(|event| event.contains("secret set")));
    assert!(
        events
            .iter()
            .any(|event| event.contains("changed: client_id auto_provision,"))
    );
    assert!(!events.iter().any(|event| event.contains(SECRET)));

    // A whole sign-in with the saved settings, taking effect without a restart.
    assert!(login_page(&app).await.contains("Sign in with Example ID"));
    let response = app.get(&Client::default(), "/login/oidc").await;
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    let authorize_url = location(&response);
    assert!(!authorize_url.contains(SECRET));
    let browser = Client {
        cookie: session_cookie(&response),
        csrf: None,
    };
    let code = idp.grant(
        &authorize_url,
        json!({"email": "ada@example.org", "email_verified": true, "name": "Ada Lovelace"}),
    );
    let state_value = form_urlencoded::parse(authorize_url.split_once('?').unwrap().1.as_bytes())
        .find(|(name, _)| name == "state")
        .unwrap()
        .1
        .into_owned();
    let query = form_body(&[("code", &code), ("state", &state_value)]);
    let done = app
        .get(&browser, &format!("/login/oidc/callback?{query}"))
        .await;
    assert_eq!(done.status(), StatusCode::SEE_OTHER);
    let users = page(app.get(&root, "/admin/users").await, StatusCode::OK).await;
    assert!(users.contains("ada@example.org") && users.contains("Ada Lovelace"));
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn the_stored_secret_is_only_reused_for_the_same_issuer_and_client(pool: PgPool) {
    let idp = FakeIdp::new();
    let app = app_with_state(state(pool.clone(), &idp));
    let root = admin(&app).await;
    app.post(&root, "/admin/sso", &form()).await;
    let first = stored(&pool).await.unwrap().2.unwrap();

    let kept = app
        .post(&root, "/admin/sso", &with("client_secret", ""))
        .await;
    assert_eq!(kept.status(), StatusCode::SEE_OTHER);
    assert_eq!(stored(&pool).await.unwrap().2.unwrap(), first);

    for (name, value) in [
        ("issuer_url", "https://elsewhere.example.net"),
        ("client_id", "another-client"),
    ] {
        let mut fields = with("client_secret", "");
        fields.retain(|(field, _)| *field != name);
        fields.push((name, value));
        let html = page(
            app.post(&root, "/admin/sso", &fields).await,
            StatusCode::UNPROCESSABLE_ENTITY,
        )
        .await;
        assert!(html.contains("Enter the client secret again"), "{name}");
    }
    assert_eq!(stored(&pool).await.unwrap().1, ISSUER);

    let mut removed = with("client_secret", "");
    removed.push(("remove_secret", "yes"));
    app.post(&root, "/admin/sso", &removed).await;
    assert_eq!(stored(&pool).await.unwrap().2, None);
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn nothing_is_saved_when_a_check_fails_and_the_secret_is_not_echoed(pool: PgPool) {
    let idp = FakeIdp::new();
    let app = app_with_state(state(pool.clone(), &idp));
    let root = admin(&app).await;
    for (name, value, wanted) in [
        (
            "issuer_url",
            "https://nowhere.example.net",
            "Discovery failed",
        ),
        (
            "issuer_url",
            "http://idp.example.com",
            "Issuer URL is not valid",
        ),
        (
            "redirect_url",
            "https://limes.example.com/x",
            "Redirect URL is not valid",
        ),
        ("display_name", "", "Display name must have"),
        ("groups_claim", "groups", "A groups claim needs"),
        ("admin_groups", "ops", "Groups claim is required"),
    ] {
        let html = page(
            app.post(&root, "/admin/sso", &with(name, value)).await,
            StatusCode::UNPROCESSABLE_ENTITY,
        )
        .await;
        assert!(html.contains(wanted), "{name}: {wanted}");
    }
    assert!(stored(&pool).await.is_none());

    let html = page(
        app.post(&root, "/admin/sso/discover", &form()).await,
        StatusCode::OK,
    )
    .await;
    assert!(html.contains(&format!("{ISSUER}/authorize")));
    assert!(stored(&pool).await.is_none());

    // Without the CSRF token nothing happens.
    let forged = app
        .send(request(
            Method::POST,
            "/admin/sso",
            &root,
            Some(form_body(&form())),
        ))
        .await;
    assert_eq!(forged.status(), StatusCode::FORBIDDEN);
    assert!(stored(&pool).await.is_none());
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn a_secret_lost_in_a_re_render_does_not_make_a_public_client(pool: PgPool) {
    let idp = FakeIdp::new();
    let app = app_with_state(state(pool.clone(), &idp));
    let root = admin(&app).await;
    let html = page(
        app.post(&root, "/admin/sso/discover", &form()).await,
        StatusCode::OK,
    )
    .await;
    assert!(html.contains(r#"name="secret_pending""#));

    let mut fields = with("client_secret", "");
    fields.push(("secret_pending", "true"));
    let html = page(
        app.post(&root, "/admin/sso", &fields).await,
        StatusCode::UNPROCESSABLE_ENTITY,
    )
    .await;
    assert!(html.contains("Enter the client secret again"));
    // Still pending on the next try.
    assert!(html.contains(r#"name="secret_pending""#));
    assert!(stored(&pool).await.is_none());

    // With a stored secret, an empty field keeps it.
    app.post(&root, "/admin/sso", &form()).await;
    let kept = app.post(&root, "/admin/sso", &fields).await;
    assert_eq!(kept.status(), StatusCode::SEE_OTHER);
    assert!(stored(&pool).await.unwrap().2.is_some());
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn saved_settings_override_the_environment_until_they_are_removed(pool: PgPool) {
    let idp = FakeIdp::new();
    let app = app_with_state(state(pool.clone(), &idp).with_sso(environment(&idp, true)));
    let root = admin(&app).await;
    assert!(
        login_page(&app)
            .await
            .contains("Sign in with single sign-on")
    );

    let mut disabled = form();
    disabled.retain(|(name, _)| *name != "enabled");
    app.post(&root, "/admin/sso", &disabled).await;
    assert!(!login_page(&app).await.contains("/login/oidc"));
    let refused = app.get(&Client::default(), "/login/oidc").await;
    assert_eq!(refused.status(), StatusCode::UNAUTHORIZED);

    let removed = app.post(&root, "/admin/sso/remove", &[]).await;
    assert_eq!(removed.status(), StatusCode::SEE_OTHER);
    assert!(stored(&pool).await.is_none());
    assert!(
        login_page(&app)
            .await
            .contains("Sign in with single sign-on")
    );
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn single_sign_on_cannot_be_turned_off_when_it_is_the_only_way_in(pool: PgPool) {
    let idp = FakeIdp::new();
    let app = app_with_state(state(pool.clone(), &idp).with_sso(environment(&idp, false)));
    let root = admin(&app).await;
    let mut disabled = form();
    disabled.retain(|(name, _)| *name != "enabled");
    let html = page(
        app.post(&root, "/admin/sso", &disabled).await,
        StatusCode::UNPROCESSABLE_ENTITY,
    )
    .await;
    assert!(html.contains("nobody could sign in"));
    assert!(stored(&pool).await.is_none());
}
