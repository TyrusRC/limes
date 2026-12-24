//! OpenID Connect sign-in through the real router, against the in-process fake provider.

mod support;

use std::sync::Arc;

use axum::http::{StatusCode, header};
use limes_auth::{
    OidcSettings,
    groups::{GroupMapping, ProjectGrant},
    sso::{OidcService, SsoPolicy},
};
use limes_core::role::Role;
use limes_db::{oidc_identities, projects, users};
use limes_web::{AppState, SsoSetup};
use serde_json::{Value, json};
use sqlx::PgPool;
use support::{idp::*, *};

struct Sso {
    app: TestApp,
    idp: Arc<FakeIdp>,
}

fn settings() -> OidcSettings {
    OidcSettings {
        issuer: ISSUER.into(),
        client_id: CLIENT_ID.into(),
        client_secret: Some(CLIENT_SECRET.into()),
        redirect_url: REDIRECT_URL.into(),
        extra_scopes: Vec::new(),
        groups_claim: Some("groups".into()),
        claims: Default::default(),
    }
}

fn sso_app(pool: PgPool, policy: SsoPolicy, local_login: bool) -> Sso {
    let idp = FakeIdp::new();
    let flow = OidcService::new(FakeTransport(idp.clone()), settings());
    let state = AppState::new(pool, config(false), signer()).with_sso(SsoSetup {
        flow: Arc::new(flow),
        policy,
        local_login,
        label: "single sign-on".into(),
    });
    Sso {
        app: app_with_state(state),
        idp,
    }
}

fn policy(link_by_email: bool, auto_provision: bool, domains: &[&str]) -> SsoPolicy {
    SsoPolicy {
        link_by_email,
        auto_provision,
        allowed_email_domains: domains.iter().map(|domain| (*domain).to_owned()).collect(),
        groups: None,
    }
}

fn closed() -> SsoPolicy {
    policy(false, false, &[])
}

/// What the provider receives and the browser holds after `/login/oidc`.
struct Started {
    browser: Client,
    authorize_url: String,
    state: String,
}

impl Sso {
    async fn start(&self, next: Option<&str>) -> Started {
        let uri = match next {
            Some(next) => format!("/login/oidc?next={next}"),
            None => "/login/oidc".to_owned(),
        };
        let response = self.app.get(&Client::default(), &uri).await;
        assert_eq!(response.status(), StatusCode::SEE_OTHER);
        let authorize_url = location(&response);
        let cookie = session_cookie(&response).expect("a pre-login session cookie is set");
        let state = form_urlencoded::parse(authorize_url.split_once('?').unwrap().1.as_bytes())
            .find(|(name, _)| name == "state")
            .unwrap()
            .1
            .into_owned();
        Started {
            browser: Client {
                cookie: Some(cookie),
                csrf: None,
            },
            authorize_url,
            state,
        }
    }

    async fn callback(
        &self,
        browser: &Client,
        query: &[(&str, &str)],
    ) -> axum::http::Response<axum::body::Body> {
        let query = form_body(query);
        self.app
            .get(browser, &format!("/login/oidc/callback?{query}"))
            .await
    }

    /// The whole happy-path journey, with `claims` merged into the ID token.
    async fn sign_in(&self, claims: Value) -> axum::http::Response<axum::body::Body> {
        let started = self.start(None).await;
        let code = self.idp.grant(&started.authorize_url, claims);
        self.callback(
            &started.browser,
            &[("code", &code), ("state", &started.state)],
        )
        .await
    }
}

async fn link(pool: &PgPool, user_id: i64, subject: &str) {
    oidc_identities::link(pool, user_id, ISSUER, subject)
        .await
        .unwrap();
}

fn without_token(html: String) -> String {
    html.replace(&csrf_from(&html), "TOKEN")
}

async fn assert_generic_failure(response: axum::http::Response<axum::body::Body>) -> String {
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    assert!(
        session_cookie(&response).is_none(),
        "a failure must not set a session"
    );
    let html = without_token(text(response).await);
    assert!(html.contains("Single sign-on did not work."));
    html
}

async fn audit_targets(pool: &PgPool, action: &str) -> Vec<String> {
    sqlx::query_scalar("SELECT target FROM audit_events WHERE action = $1 ORDER BY id")
        .bind(action)
        .fetch_all(pool)
        .await
        .unwrap()
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn start_sends_the_browser_to_the_provider_with_pkce_state_and_nonce(pool: PgPool) {
    let sso = sso_app(pool.clone(), closed(), true);
    let started = sso.start(None).await;
    assert!(
        started
            .authorize_url
            .starts_with(&format!("{ISSUER}/authorize?"))
    );
    for expected in [
        "code_challenge_method=S256",
        "nonce=",
        "state=",
        "scope=openid",
    ] {
        assert!(started.authorize_url.contains(expected), "{expected}");
    }
    // The pre-login session is anonymous and holds the secrets server-side only.
    let (user, data): (Option<i64>, Value) = sqlx::query_as("SELECT user_id, data FROM sessions")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(user, None);
    assert_eq!(data["oidc"]["state"], started.state);
    assert!(
        !started
            .authorize_url
            .contains(data["oidc"]["pkce_verifier"].as_str().unwrap())
    );
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn a_linked_account_signs_in_and_the_session_is_rotated(pool: PgPool) {
    let alice = user_without_password(&pool, "alice", false).await;
    link(&pool, alice, "subject-1").await;
    let sso = sso_app(pool.clone(), closed(), true);

    let started = sso.start(Some("/settings/tokens")).await;
    let code = sso.idp.grant(&started.authorize_url, json!({}));
    let response = sso
        .callback(
            &started.browser,
            &[("code", &code), ("state", &started.state)],
        )
        .await;
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    assert_eq!(location(&response), "/settings/tokens");
    let header = header_value(&response, "set-cookie");
    assert!(header.contains("HttpOnly") && header.contains("SameSite=Lax"));
    let signed_in = Client {
        cookie: Some(session_cookie(&response).unwrap()),
        csrf: None,
    };
    assert_ne!(
        signed_in.cookie, started.browser.cookie,
        "the id must change at login"
    );

    assert_eq!(sso.app.get(&signed_in, "/").await.status(), StatusCode::OK);
    // The pre-login id no longer names any session.
    let old = sso.app.get(&started.browser, "/").await;
    assert_eq!(old.status(), StatusCode::SEE_OTHER);
    assert!(location(&old).starts_with("/login"));
    assert_eq!(
        audit_targets(&pool, "sso_login_success").await,
        ["existing"]
    );
    let last_login: Option<String> =
        sqlx::query_scalar("SELECT last_login_at::text FROM users WHERE id = $1")
            .bind(alice)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert!(last_login.is_some());
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn an_off_site_next_is_ignored(pool: PgPool) {
    let alice = user_without_password(&pool, "alice", false).await;
    link(&pool, alice, "subject-1").await;
    let sso = sso_app(pool, closed(), true);
    let started = sso.start(Some("//evil.example")).await;
    let code = sso.idp.grant(&started.authorize_url, json!({}));
    let response = sso
        .callback(
            &started.browser,
            &[("code", &code), ("state", &started.state)],
        )
        .await;
    assert_eq!(location(&response), "/");
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn a_callback_can_only_be_used_once(pool: PgPool) {
    let alice = user_without_password(&pool, "alice", false).await;
    link(&pool, alice, "subject-1").await;
    let sso = sso_app(pool, closed(), true);
    let started = sso.start(None).await;
    let code = sso.idp.grant(&started.authorize_url, json!({}));
    let query = [("code", code.as_str()), ("state", started.state.as_str())];
    assert_eq!(
        sso.callback(&started.browser, &query).await.status(),
        StatusCode::SEE_OTHER
    );
    assert_generic_failure(sso.callback(&started.browser, &query).await).await;
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn every_failure_gives_the_same_generic_page(pool: PgPool) {
    let alice = user_without_password(&pool, "alice", false).await;
    link(&pool, alice, "subject-1").await;
    let bob = user_without_password(&pool, "bob", false).await;
    link(&pool, bob, "subject-bob").await;
    sqlx::query("UPDATE users SET is_active = false WHERE id = $1")
        .bind(bob)
        .execute(&pool)
        .await
        .unwrap();
    let sso = sso_app(pool.clone(), closed(), true);
    let mut pages = Vec::new();

    // Wrong state.
    let started = sso.start(None).await;
    let code = sso.idp.grant(&started.authorize_url, json!({}));
    pages.push(
        assert_generic_failure(
            sso.callback(&started.browser, &[("code", &code), ("state", "forged")])
                .await,
        )
        .await,
    );

    // The provider reports an error.
    let started = sso.start(None).await;
    pages.push(
        assert_generic_failure(
            sso.callback(
                &started.browser,
                &[("error", "access_denied"), ("state", &started.state)],
            )
            .await,
        )
        .await,
    );

    // No code, no cookie, an unknown code.
    let started = sso.start(None).await;
    pages.push(
        assert_generic_failure(
            sso.callback(&started.browser, &[("state", &started.state)])
                .await,
        )
        .await,
    );
    pages.push(
        assert_generic_failure(
            sso.callback(&Client::default(), &[("code", "x"), ("state", "y")])
                .await,
        )
        .await,
    );
    let started = sso.start(None).await;
    pages.push(
        assert_generic_failure(
            sso.callback(
                &started.browser,
                &[("code", "never-issued"), ("state", &started.state)],
            )
            .await,
        )
        .await,
    );

    // The pending login has expired.
    let started = sso.start(None).await;
    sqlx::query("UPDATE sessions SET data = jsonb_set(data, '{oidc,expires}', '1')")
        .execute(&pool)
        .await
        .unwrap();
    let code = sso.idp.grant(&started.authorize_url, json!({}));
    pages.push(
        assert_generic_failure(
            sso.callback(
                &started.browser,
                &[("code", &code), ("state", &started.state)],
            )
            .await,
        )
        .await,
    );

    // Account problems: unknown subject, deactivated account.
    pages.push(assert_generic_failure(sso.sign_in(json!({"sub": "stranger"})).await).await);
    pages.push(assert_generic_failure(sso.sign_in(json!({"sub": "subject-bob"})).await).await);

    // Token problems.
    for tamper in [
        |s: &mut Sabotage| s.wrong_nonce = true,
        |s: &mut Sabotage| s.other_signing_key = true,
        |s: &mut Sabotage| s.unsigned = true,
    ] {
        tamper(&mut sso.idp.sabotage.lock().unwrap());
        pages.push(assert_generic_failure(sso.sign_in(json!({})).await).await);
        *sso.idp.sabotage.lock().unwrap() = Sabotage::default();
    }
    for claims in [
        json!({"iss": "https://evil.example.com"}),
        json!({"aud": "another-client"}),
        json!({"exp": 1}),
    ] {
        pages.push(assert_generic_failure(sso.sign_in(claims).await).await);
    }

    for page in &pages {
        assert_eq!(page, &pages[0]);
    }
    // And the one good attempt afterwards still works.
    assert_eq!(sso.sign_in(json!({})).await.status(), StatusCode::SEE_OTHER);
    assert!(!audit_targets(&pool, "sso_login_failure").await.is_empty());
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn an_unknown_account_is_never_created_or_linked_by_default(pool: PgPool) {
    user_without_password(&pool, "alice", false).await;
    sqlx::query("UPDATE users SET email = 'alice@example.org'")
        .execute(&pool)
        .await
        .unwrap();
    let sso = sso_app(pool.clone(), closed(), true);
    let claims = json!({"sub": "new", "email": "alice@example.org", "email_verified": true});
    assert_generic_failure(sso.sign_in(claims).await).await;
    let users: i64 = sqlx::query_scalar("SELECT count(*) FROM users")
        .fetch_one(&pool)
        .await
        .unwrap();
    let links: i64 = sqlx::query_scalar("SELECT count(*) FROM oidc_identities")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!((users, links), (1, 0));
    assert_eq!(
        audit_targets(&pool, "sso_login_failure").await,
        ["unknown_account"]
    );
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn linking_by_email_needs_a_verified_email_when_enabled(pool: PgPool) {
    let alice = user_without_password(&pool, "alice", false).await;
    sqlx::query("UPDATE users SET email = 'alice@example.org'")
        .execute(&pool)
        .await
        .unwrap();
    let sso = sso_app(pool.clone(), policy(true, false, &[]), true);
    let unverified =
        json!({"sub": "s-alice", "email": "alice@example.org", "email_verified": false});
    assert_generic_failure(sso.sign_in(unverified).await).await;
    let verified = json!({"sub": "s-alice", "email": "alice@example.org", "email_verified": true});
    assert_eq!(sso.sign_in(verified).await.status(), StatusCode::SEE_OTHER);
    let linked = oidc_identities::find_user(&pool, ISSUER, "s-alice")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(linked.id, alice);
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn auto_provisioned_accounts_have_no_projects_and_no_admin_rights(pool: PgPool) {
    let admin = user_without_password(&pool, "admin", false).await;
    project(&pool, "alpha", "Alpha", admin).await;
    let sso = sso_app(pool.clone(), policy(false, true, &["example.org"]), true);

    let other_domain = json!({"sub": "x", "email": "x@evil.example", "email_verified": true});
    assert_generic_failure(sso.sign_in(other_domain).await).await;

    let claims = json!({"sub": "newcomer", "email": "new@example.org", "email_verified": true});
    let response = sso.sign_in(claims).await;
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    let browser = Client {
        cookie: Some(session_cookie(&response).unwrap()),
        csrf: None,
    };
    let (is_admin, memberships): (bool, i64) = sqlx::query_as(
        "SELECT u.is_global_admin, (SELECT count(*) FROM project_members m WHERE m.user_id = u.id)
         FROM users u WHERE u.username = 'new@example.org'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!((is_admin, memberships), (false, 0));
    let home = text(sso.app.get(&browser, "/").await).await;
    assert!(home.contains("not a member of any project") && !home.contains("/projects/alpha"));
    assert_eq!(
        sso.app.get(&browser, "/projects/alpha").await.status(),
        StatusCode::NOT_FOUND
    );
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn the_login_page_offers_sso_and_hides_the_password_form_when_local_login_is_off(
    pool: PgPool,
) {
    let both = sso_app(pool.clone(), closed(), true);
    let html = text(both.app.get(&Client::default(), "/login").await).await;
    assert!(html.contains("href=\"/login/oidc?next=/\"") && html.contains("name=\"password\""));

    let sso_only = sso_app(pool.clone(), closed(), false);
    let html = text(sso_only.app.get(&Client::default(), "/login").await).await;
    assert!(html.contains("/login/oidc") && !html.contains("name=\"password\""));
    // No form on the page means no token on it either; a hand-made request carries a valid one.
    let unix_now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let client = Client {
        cookie: None,
        csrf: Some(signer().issue(unix_now).unwrap()),
    };
    let response = sso_only
        .app
        .post(
            &client,
            "/login",
            &[("username", "alice"), ("password", PASSWORD)],
        )
        .await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    assert!(response.headers().get(header::SET_COOKIE).is_none());

    let plain = app(pool);
    let html = text(plain.get(&Client::default(), "/login").await).await;
    assert!(!html.contains("/login/oidc") && html.contains("name=\"password\""));
    let response = plain.get(&Client::default(), "/login/oidc").await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn the_provider_is_only_reached_through_the_transport_it_was_given(pool: PgPool) {
    // The fake refuses every URL outside its issuer, so a flow that reached for another host would fail here.
    let alice = user_without_password(&pool, "alice", false).await;
    link(&pool, alice, "subject-1").await;
    let sso = sso_app(pool, closed(), true);
    assert_eq!(sso.sign_in(json!({})).await.status(), StatusCode::SEE_OTHER);
    assert_eq!(sso.idp.token_requests.lock().unwrap().len(), 1);
}

fn mapped(auto_provision: bool) -> SsoPolicy {
    let grant = |group: &str, slug: &str, role| ProjectGrant {
        group: group.into(),
        slug: slug.into(),
        role,
    };
    SsoPolicy {
        groups: Some(GroupMapping {
            admin_groups: vec!["limes-admins".into()],
            project_grants: vec![
                grant("ops", "alpha", Role::Admin),
                grant("staff", "alpha", Role::ReadOnly),
                grant("staff", "no-such-project", Role::Admin),
            ],
        }),
        ..policy(false, auto_provision, &[])
    }
}

async fn is_admin(pool: &PgPool, id: i64) -> bool {
    users::find_by_id(pool, id)
        .await
        .unwrap()
        .unwrap()
        .is_global_admin
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn groups_give_and_take_back_rights_at_each_sign_in(pool: PgPool) {
    let root = user(&pool, "root", true).await;
    let alpha = project(&pool, "alpha", "Alpha", root).await;
    let sso = sso_app(pool.clone(), mapped(true), true);
    let sign_in = async |groups: Value| {
        let response = sso
            .sign_in(json!({
                "email": "new@example.org", "email_verified": true, "groups": groups
            }))
            .await;
        assert_eq!(response.status(), StatusCode::SEE_OTHER);
        assert_eq!(location(&response), "/");
    };
    sign_in(json!(["limes-admins", "staff", "ops"])).await;
    let id = users::find_by_username(&pool, "new@example.org")
        .await
        .unwrap()
        .unwrap()
        .id;
    let role = async || projects::role_in_project(&pool, alpha, id).await.unwrap();
    assert!(is_admin(&pool, id).await);
    assert_eq!(role().await, Some(Role::Admin));

    sign_in(json!(["staff"])).await;
    assert!(!is_admin(&pool, id).await);
    assert_eq!(role().await, Some(Role::ReadOnly));

    // No claim at all is the same as no groups.
    sign_in(Value::Null).await;
    assert_eq!(role().await, None);
    for (action, count) in [
        ("sso_global_admin_granted", 1),
        ("sso_global_admin_withdrawn", 1),
        ("sso_project_role_granted", 2),
        ("sso_project_role_withdrawn", 1),
    ] {
        assert_eq!(audit_targets(&pool, action).await.len(), count, "{action}");
    }
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn groups_never_touch_rights_set_by_hand(pool: PgPool) {
    let root = user(&pool, "root", true).await;
    let alice = user_without_password(&pool, "alice", true).await;
    link(&pool, alice, "subject-1").await;
    let alpha = project(&pool, "alpha", "Alpha", root).await;
    member(&pool, alpha, alice, Role::Standard).await;
    let sso = sso_app(pool.clone(), mapped(false), true);
    for groups in [json!([]), json!(["ops"])] {
        sso.sign_in(json!({"groups": groups})).await;
        assert!(is_admin(&pool, alice).await);
        assert_eq!(
            projects::role_in_project(&pool, alpha, alice)
                .await
                .unwrap(),
            Some(Role::Standard)
        );
    }
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn groups_never_remove_a_last_admin(pool: PgPool) {
    let alice = user_without_password(&pool, "alice", false).await;
    link(&pool, alice, "subject-1").await;
    let root = user(&pool, "root", true).await;
    let alpha = project(&pool, "alpha", "Alpha", root).await;
    let sso = sso_app(pool.clone(), mapped(false), true);
    sso.sign_in(json!({"groups": ["limes-admins", "ops"]}))
        .await;
    // Everyone else who was an admin goes away.
    projects::remove_member(&pool, alpha, root).await.unwrap();
    limes_auth::accounts::disable(&pool, alice, root)
        .await
        .unwrap();

    for groups in [json!(["staff"]), json!([])] {
        let response = sso.sign_in(json!({"groups": groups})).await;
        assert_eq!(response.status(), StatusCode::SEE_OTHER);
        assert!(is_admin(&pool, alice).await);
        assert_eq!(
            projects::role_in_project(&pool, alpha, alice)
                .await
                .unwrap(),
            Some(Role::Admin)
        );
    }
    assert_eq!(audit_targets(&pool, "sso_last_admin_kept").await.len(), 4);
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn without_the_mapping_the_groups_claim_gives_nothing(pool: PgPool) {
    let alice = user_without_password(&pool, "alice", false).await;
    link(&pool, alice, "subject-1").await;
    let sso = sso_app(pool.clone(), closed(), true);
    sso.sign_in(json!({"groups": ["limes-admins"]})).await;
    assert!(!is_admin(&pool, alice).await);
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn a_demotion_or_removal_by_hand_outlasts_the_next_sign_in(pool: PgPool) {
    let root = user(&pool, "root", true).await;
    let alice = user_without_password(&pool, "alice", false).await;
    link(&pool, alice, "subject-1").await;
    let alpha = project(&pool, "alpha", "Alpha", root).await;
    let sso = sso_app(pool.clone(), mapped(false), true);
    let groups = json!({"groups": ["limes-admins", "ops"]});
    let role = async || {
        projects::role_in_project(&pool, alpha, alice)
            .await
            .unwrap()
    };
    sso.sign_in(groups.clone()).await;
    assert!(is_admin(&pool, alice).await);
    assert_eq!(role().await, Some(Role::Admin));

    let admin = sso.app.signed_in(root).await;
    for (uri, fields) in [
        (format!("/admin/users/{alice}/role"), vec![("role", "user")]),
        (format!("/projects/alpha/members/{alice}/remove"), vec![]),
    ] {
        let response = sso.app.post(&admin, &uri, &fields).await;
        assert_eq!(response.status(), StatusCode::SEE_OTHER);
    }
    sso.sign_in(groups.clone()).await;
    assert!(!is_admin(&pool, alice).await);
    assert_eq!(role().await, None);

    // Adding by hand ends the exclusion, and that role is then kept as well.
    let response = sso
        .app
        .post(
            &admin,
            "/projects/alpha/members",
            &[("username", "alice"), ("role", "read_only")],
        )
        .await;
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    let exclusions: i64 = sqlx::query_scalar("SELECT count(*) FROM project_sso_exclusions")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(exclusions, 0);
    sso.sign_in(groups).await;
    assert_eq!(role().await, Some(Role::ReadOnly));
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn a_password_sign_in_ends_rights_from_groups_until_the_next_sso(pool: PgPool) {
    let alice = user(&pool, "alice", false).await;
    link(&pool, alice, "subject-1").await;
    let root = user(&pool, "root", true).await;
    let alpha = project(&pool, "alpha", "Alpha", root).await;
    let sso = sso_app(pool.clone(), mapped(false), true);
    let groups = json!({"groups": ["limes-admins", "ops"]});
    let role = async || {
        projects::role_in_project(&pool, alpha, alice)
            .await
            .unwrap()
    };
    let password_sign_in = async || {
        let browser = sso.app.anonymous().await;
        let response = sso
            .app
            .post(
                &browser,
                "/login",
                &[("username", "alice"), ("password", PASSWORD)],
            )
            .await;
        assert_eq!(response.status(), StatusCode::SEE_OTHER);
    };
    sso.sign_in(groups.clone()).await;
    password_sign_in().await;
    assert!(!is_admin(&pool, alice).await);
    assert_eq!(role().await, None);
    sso.sign_in(groups).await;
    assert!(is_admin(&pool, alice).await);
    assert_eq!(role().await, Some(Role::Admin));

    // As the last usable global admin they keep the right.
    limes_auth::accounts::disable(&pool, alice, root)
        .await
        .unwrap();
    password_sign_in().await;
    assert!(is_admin(&pool, alice).await);
    assert_eq!(role().await, None);
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn groups_left_out_of_the_token_are_audited(pool: PgPool) {
    let alice = user_without_password(&pool, "alice", false).await;
    link(&pool, alice, "subject-1").await;
    let sso = sso_app(pool.clone(), mapped(false), true);
    sso.sign_in(json!({"_claim_names": {"groups": "src1"}}))
        .await;
    assert_eq!(audit_targets(&pool, "sso_groups_omitted").await, ["alice"]);
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn linking_an_identity_or_becoming_admin_voids_an_unused_link(pool: PgPool) {
    let root = user(&pool, "root", true).await;
    let alice = user(&pool, "alice", false).await;
    sqlx::query("UPDATE users SET email = 'a@example.org' WHERE id = $1")
        .bind(alice)
        .execute(&pool)
        .await
        .unwrap();
    let policy = SsoPolicy {
        link_by_email: true,
        ..mapped(false)
    };
    let sso = sso_app(pool.clone(), policy, true);
    for groups in [json!([]), json!(["limes-admins"])] {
        limes_auth::accounts::issue_link(&pool, root, alice)
            .await
            .unwrap();
        sso.sign_in(json!({
            "email": "a@example.org", "email_verified": true, "groups": groups
        }))
        .await;
        let links: i64 = sqlx::query_scalar("SELECT count(*) FROM account_links")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(links, 0);
    }
}
