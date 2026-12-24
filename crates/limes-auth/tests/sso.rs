//! SSO account resolution against a real Postgres (`DATABASE_URL`).

use limes_auth::Identity;
use limes_auth::sso::{SsoDenied, SsoPolicy, resolve_account};
use limes_db::users::{self, NewUser};
use limes_db::{oidc_identities, projects};
use sqlx::PgPool;

const ISSUER: &str = "https://idp.example.com";

fn identity(subject: &str, email: Option<&str>, verified: bool) -> Identity {
    Identity {
        issuer: ISSUER.into(),
        subject: subject.into(),
        email: email.map(str::to_owned),
        email_verified: verified,
        name: None,
        groups: Vec::new(),
        are_groups_omitted: false,
    }
}

fn closed() -> SsoPolicy {
    SsoPolicy::default()
}

fn link_only() -> SsoPolicy {
    SsoPolicy {
        link_by_email: true,
        ..SsoPolicy::default()
    }
}

fn provisioning() -> SsoPolicy {
    SsoPolicy {
        auto_provision: true,
        ..SsoPolicy::default()
    }
}

async fn add_user(pool: &PgPool, name: &str, email: Option<&str>, admin: bool) -> i64 {
    let new_user = NewUser {
        username: name,
        email,
        password_hash: None,
        is_global_admin: admin,
    };
    users::create(pool, &new_user).await.unwrap().id
}

async fn audit(pool: &PgPool, action: &str) -> Vec<String> {
    sqlx::query_scalar("SELECT target FROM audit_events WHERE action = $1 ORDER BY id")
        .bind(action)
        .fetch_all(pool)
        .await
        .unwrap()
}

async fn user_count(pool: &PgPool) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM users")
        .fetch_one(pool)
        .await
        .unwrap()
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn an_existing_link_wins_and_needs_no_email_or_policy(pool: PgPool) {
    let alice = add_user(&pool, "alice", None, false).await;
    oidc_identities::link(&pool, alice, ISSUER, "s1")
        .await
        .unwrap();
    let user = resolve_account(&pool, &closed(), &identity("s1", None, false))
        .await
        .unwrap();
    assert_eq!(user.id, alice);
    assert_eq!(audit(&pool, "sso_login_success").await, ["existing"]);
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn a_linked_but_deactivated_account_is_refused(pool: PgPool) {
    let alice = add_user(&pool, "alice", None, false).await;
    oidc_identities::link(&pool, alice, ISSUER, "s1")
        .await
        .unwrap();
    sqlx::query("UPDATE users SET is_active = false")
        .execute(&pool)
        .await
        .unwrap();
    let result = resolve_account(&pool, &provisioning(), &identity("s1", None, false)).await;
    assert_eq!(result.unwrap_err(), SsoDenied::AccountInactive);
    assert_eq!(
        audit(&pool, "sso_login_failure").await,
        ["account_inactive"]
    );
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn an_unknown_identity_is_refused_when_nothing_is_enabled(pool: PgPool) {
    add_user(&pool, "alice", Some("alice@example.org"), false).await;
    let result = resolve_account(
        &pool,
        &closed(),
        &identity("s1", Some("alice@example.org"), true),
    )
    .await;
    assert_eq!(result.unwrap_err(), SsoDenied::UnknownAccount);
    assert_eq!(user_count(&pool).await, 1);
    let linked: i64 = sqlx::query_scalar("SELECT count(*) FROM oidc_identities")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(linked, 0);
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn linking_by_email_needs_the_option_and_a_verified_email(pool: PgPool) {
    let alice = add_user(&pool, "alice", Some("alice@example.org"), false).await;
    let verified = identity("s1", Some("Alice@Example.org"), true);
    let unverified = identity("s1", Some("alice@example.org"), false);

    // Provisioning alone never links to an existing email.
    assert_eq!(
        resolve_account(&pool, &provisioning(), &verified)
            .await
            .unwrap_err(),
        SsoDenied::EmailBelongsToAnotherAccount
    );
    assert_eq!(
        resolve_account(&pool, &link_only(), &unverified)
            .await
            .unwrap_err(),
        SsoDenied::EmailNotVerified
    );
    let user = resolve_account(&pool, &link_only(), &verified)
        .await
        .unwrap();
    assert_eq!(user.id, alice);
    assert_eq!(audit(&pool, "sso_account_linked").await.len(), 1);
    // The second sign-in goes through the link, whatever the email claim says now.
    let again = resolve_account(&pool, &closed(), &identity("s1", None, false))
        .await
        .unwrap();
    assert_eq!(again.id, alice);
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn global_admins_are_never_linked_and_one_account_links_one_identity_per_issuer(
    pool: PgPool,
) {
    add_user(&pool, "root", Some("root@example.org"), true).await;
    let result = resolve_account(
        &pool,
        &link_only(),
        &identity("s1", Some("root@example.org"), true),
    )
    .await;
    assert_eq!(result.unwrap_err(), SsoDenied::PrivilegedAccount);

    let alice = add_user(&pool, "alice", Some("alice@example.org"), false).await;
    oidc_identities::link(&pool, alice, ISSUER, "first")
        .await
        .unwrap();
    let hijack = resolve_account(
        &pool,
        &link_only(),
        &identity("second", Some("alice@example.org"), true),
    )
    .await;
    assert_eq!(hijack.unwrap_err(), SsoDenied::AlreadyLinked);
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn accounts_with_a_global_role_are_never_linked(pool: PgPool) {
    let pentester = add_user(&pool, "pen", Some("pen@example.org"), false).await;
    sqlx::query("UPDATE users SET global_role = 'pentester' WHERE id = $1")
        .bind(pentester)
        .execute(&pool)
        .await
        .unwrap();
    let result = resolve_account(
        &pool,
        &link_only(),
        &identity("s1", Some("pen@example.org"), true),
    )
    .await;
    assert_eq!(result.unwrap_err(), SsoDenied::PrivilegedAccount);
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn a_deactivated_account_is_not_linked_by_email(pool: PgPool) {
    add_user(&pool, "alice", Some("alice@example.org"), false).await;
    sqlx::query("UPDATE users SET is_active = false")
        .execute(&pool)
        .await
        .unwrap();
    let result = resolve_account(
        &pool,
        &link_only(),
        &identity("s1", Some("alice@example.org"), true),
    )
    .await;
    assert_eq!(result.unwrap_err(), SsoDenied::AccountInactive);
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn provisioning_creates_a_powerless_non_admin_account(pool: PgPool) {
    let user = resolve_account(
        &pool,
        &provisioning(),
        &identity("s1", Some("new.person@example.org"), true),
    )
    .await
    .unwrap();
    assert_eq!(user.username, "new.person@example.org");
    assert!(!user.is_global_admin && user.is_active && user.password_hash.is_none());
    assert_eq!(users::global_role(&pool, user.id).await.unwrap(), None);
    assert!(
        projects::list_for_user(&pool, user.id)
            .await
            .unwrap()
            .is_empty()
    );
    assert_eq!(audit(&pool, "sso_account_provisioned").await.len(), 1);
    let again = resolve_account(&pool, &closed(), &identity("s1", None, false))
        .await
        .unwrap();
    assert_eq!(again.id, user.id);
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn provisioning_respects_the_domain_list_and_needs_a_verified_email(pool: PgPool) {
    let policy = SsoPolicy {
        auto_provision: true,
        allowed_email_domains: vec!["example.org".into()],
        ..SsoPolicy::default()
    };
    let cases = [
        (
            identity("a", Some("a@evil.example"), true),
            SsoDenied::DomainNotAllowed,
        ),
        (
            identity("b", Some("b@example.org"), false),
            SsoDenied::EmailNotVerified,
        ),
        (identity("c", None, true), SsoDenied::EmailInvalid),
    ];
    for (identity, expected) in cases {
        assert_eq!(
            resolve_account(&pool, &policy, &identity)
                .await
                .unwrap_err(),
            expected
        );
    }
    assert_eq!(user_count(&pool).await, 0);
    resolve_account(&pool, &policy, &identity("d", Some("d@example.org"), true))
        .await
        .unwrap();
    assert_eq!(user_count(&pool).await, 1);
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn a_username_clash_is_refused_not_merged(pool: PgPool) {
    add_user(&pool, "bob@example.org", None, false).await;
    let result = resolve_account(
        &pool,
        &provisioning(),
        &identity("s1", Some("bob@example.org"), true),
    )
    .await;
    assert_eq!(result.unwrap_err(), SsoDenied::Conflict);
    assert_eq!(user_count(&pool).await, 1);
}
