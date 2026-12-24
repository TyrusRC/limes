//! Identity schema behaviour against a real Postgres (`DATABASE_URL`); each test gets its own database.

use limes_core::role::Role;
use limes_db::users::{self, NewUser};
use limes_db::{DbError, projects, record_audit_event};
use sqlx::PgPool;

async fn user(pool: &PgPool, name: &str) -> i64 {
    let new_user = NewUser {
        username: name,
        email: None,
        password_hash: None,
        is_global_admin: false,
    };
    users::create(pool, &new_user).await.unwrap().id
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn usernames_and_emails_are_unique_ignoring_case(pool: PgPool) {
    let first = NewUser {
        username: "Alice",
        email: Some("Alice@Example.org"),
        password_hash: None,
        is_global_admin: false,
    };
    users::create(&pool, &first).await.unwrap();

    let same_name = NewUser {
        username: "alice",
        email: None,
        ..first
    };
    assert!(matches!(
        users::create(&pool, &same_name).await,
        Err(DbError::Conflict)
    ));
    let same_email = NewUser {
        username: "bob",
        email: Some("alice@example.ORG"),
        ..first
    };
    assert!(matches!(
        users::create(&pool, &same_email).await,
        Err(DbError::Conflict)
    ));

    let found = users::find_by_username(&pool, "ALICE")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(found.username, "Alice");
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn several_accounts_may_have_no_email(pool: PgPool) {
    user(&pool, "a").await;
    user(&pool, "b").await;
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn malformed_usernames_are_refused(pool: PgPool) {
    for name in [
        "",
        "has space",
        "semi;colon",
        "quote'",
        "<script>",
        &"x".repeat(151),
    ] {
        let new_user = NewUser {
            username: name,
            email: None,
            password_hash: None,
            is_global_admin: false,
        };
        assert!(
            matches!(users::create(&pool, &new_user).await, Err(DbError::Invalid)),
            "{name:?}"
        );
    }
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn a_users_debug_output_never_shows_the_password_hash(pool: PgPool) {
    let new_user = NewUser {
        username: "carol",
        email: None,
        password_hash: Some("$argon2id$v=19$m=19456,t=2,p=1$c2FsdA$aGFzaA"),
        is_global_admin: false,
    };
    let created = users::create(&pool, &new_user).await.unwrap();
    let shown = format!("{created:?}");
    assert!(!shown.contains("argon2") && !shown.contains("aGFzaA"));
    assert!(created.password_hash.is_some());
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn project_slugs_are_validated_and_unique(pool: PgPool) {
    let admin = user(&pool, "admin").await;
    projects::create(&pool, "acme", "Acme", admin)
        .await
        .unwrap();

    assert!(matches!(
        projects::create(&pool, "acme", "Again", admin).await,
        Err(DbError::Conflict)
    ));
    for slug in [
        "Acme",
        "has_underscore",
        "-leading",
        "",
        "a b",
        &"a".repeat(64),
    ] {
        assert!(
            matches!(
                projects::create(&pool, slug, "Bad", admin).await,
                Err(DbError::Invalid)
            ),
            "{slug:?}"
        );
    }
    let rejected: i64 = sqlx::query_scalar("SELECT count(*) FROM projects")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(rejected, 1, "a failed create leaves nothing behind");
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn the_last_admin_cannot_be_demoted_or_removed(pool: PgPool) {
    let admin = user(&pool, "admin").await;
    let other = user(&pool, "other").await;
    let project = projects::create(&pool, "acme", "Acme", admin)
        .await
        .unwrap();

    assert!(matches!(
        projects::set_member_role(&pool, project.id, admin, Role::Standard).await,
        Err(DbError::LastAdmin)
    ));
    assert!(matches!(
        projects::remove_member(&pool, project.id, admin).await,
        Err(DbError::LastAdmin)
    ));

    projects::set_member_role(&pool, project.id, other, Role::Admin)
        .await
        .unwrap();
    projects::set_member_role(&pool, project.id, admin, Role::Standard)
        .await
        .unwrap();
    assert!(matches!(
        projects::remove_member(&pool, project.id, other).await,
        Err(DbError::LastAdmin)
    ));
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn deleting_a_user_cannot_orphan_a_project_but_deleting_the_project_is_allowed(pool: PgPool) {
    let admin = user(&pool, "admin").await;
    let project = projects::create(&pool, "acme", "Acme", admin)
        .await
        .unwrap();

    let deleted = sqlx::query("DELETE FROM users WHERE id = $1")
        .bind(admin)
        .execute(&pool)
        .await;
    assert!(
        deleted.is_err(),
        "the last admin's account cannot be removed from under the project"
    );

    sqlx::query("DELETE FROM projects WHERE id = $1")
        .bind(project.id)
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("DELETE FROM users WHERE id = $1")
        .bind(admin)
        .execute(&pool)
        .await
        .unwrap();
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn unknown_projects_and_non_members_look_the_same(pool: PgPool) {
    let admin = user(&pool, "admin").await;
    let outsider = user(&pool, "outsider").await;
    let reader = user(&pool, "reader").await;
    let project = projects::create(&pool, "acme", "Acme", admin)
        .await
        .unwrap();
    projects::set_member_role(&pool, project.id, reader, Role::ReadOnly)
        .await
        .unwrap();

    assert_eq!(
        projects::member_role(&pool, admin, "acme").await.unwrap(),
        Some(Role::Admin)
    );
    assert_eq!(
        projects::member_role(&pool, reader, "acme").await.unwrap(),
        Some(Role::ReadOnly)
    );
    assert_eq!(
        projects::member_role(&pool, outsider, "acme")
            .await
            .unwrap(),
        None
    );
    assert_eq!(
        projects::member_role(&pool, admin, "no-such-project")
            .await
            .unwrap(),
        None
    );
    assert_eq!(
        projects::slugs_for_user(&pool, outsider).await.unwrap(),
        Vec::<String>::new()
    );
    assert_eq!(
        projects::slugs_for_user(&pool, reader).await.unwrap(),
        ["acme"]
    );
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn the_audit_log_is_append_only(pool: PgPool) {
    let admin = user(&pool, "admin").await;
    record_audit_event(&pool, Some(admin), None, "login", "admin")
        .await
        .unwrap();

    for statement in [
        "UPDATE audit_events SET action = 'forged'",
        "DELETE FROM audit_events",
        "TRUNCATE audit_events",
    ] {
        assert!(
            sqlx::query(statement).execute(&pool).await.is_err(),
            "{statement}"
        );
    }
    let action: String = sqlx::query_scalar("SELECT action FROM audit_events")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(action, "login");

    sqlx::query("DELETE FROM users WHERE id = $1")
        .bind(admin)
        .execute(&pool)
        .await
        .unwrap();
    let actor: Option<i64> = sqlx::query_scalar("SELECT actor_user_id FROM audit_events")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(actor, None, "deleting a user keeps their events, detached");
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn token_and_identity_constraints_hold(pool: PgPool) {
    let id = user(&pool, "dave").await;
    let other = user(&pool, "erin").await;
    let insert_token = |public_id: &'static str, hash_len: usize, scope: &'static str| {
        let pool = pool.clone();
        async move {
            sqlx::query("INSERT INTO api_tokens (public_id, user_id, name, sha256, scope) VALUES ($1, $2, 't', $3, $4)")
                .bind(public_id)
                .bind(id)
                .bind(vec![7u8; hash_len])
                .bind(scope)
                .execute(&pool)
                .await
        }
    };
    assert!(insert_token("abcd1234", 32, "read").await.is_ok());
    assert!(
        insert_token("abcd1234", 32, "read").await.is_err(),
        "public ids are unique"
    );
    assert!(
        insert_token("efgh5678", 31, "read").await.is_err(),
        "a sha256 is 32 bytes"
    );
    assert!(
        insert_token("ijkl9012", 32, "admin").await.is_err(),
        "scope is read or read_write"
    );

    let link = |user_id: i64, issuer: &'static str, subject: &'static str| {
        let pool = pool.clone();
        async move {
            sqlx::query(
                "INSERT INTO oidc_identities (user_id, issuer, subject) VALUES ($1, $2, $3)",
            )
            .bind(user_id)
            .bind(issuer)
            .bind(subject)
            .execute(&pool)
            .await
        }
    };
    assert!(link(id, "https://idp.example.org", "sub-1").await.is_ok());
    assert!(
        link(other, "https://idp.example.org", "sub-1")
            .await
            .is_err(),
        "one account per (issuer, sub)"
    );
    assert!(
        link(id, "https://idp.example.org", "sub-2").await.is_err(),
        "one subject per (user, issuer)"
    );
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn global_roles_are_limited(pool: PgPool) {
    let id = user(&pool, "frank").await;
    for (role, accepted) in [("pentester", true), ("auditor", true), ("root", false)] {
        let result = sqlx::query("UPDATE users SET global_role = $2 WHERE id = $1")
            .bind(id)
            .bind(role)
            .execute(&pool)
            .await;
        assert_eq!(result.is_ok(), accepted, "{role}");
    }
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn project_listings_members_and_lookup(pool: PgPool) {
    let alice = user(&pool, "alice").await;
    let bob = user(&pool, "bob").await;
    let alpha = projects::create(&pool, "alpha", "Alpha", alice)
        .await
        .unwrap();
    projects::create(&pool, "beta", "Beta", bob).await.unwrap();
    projects::set_member_role(&pool, alpha.id, bob, Role::ReadOnly)
        .await
        .unwrap();

    let found = projects::find_by_slug(&pool, "alpha")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(found.id, alpha.id);
    assert!(
        projects::find_by_slug(&pool, "gamma")
            .await
            .unwrap()
            .is_none()
    );

    let slugs = |list: Vec<projects::Project>| list.into_iter().map(|p| p.slug).collect::<Vec<_>>();
    assert_eq!(
        slugs(projects::list_for_user(&pool, alice).await.unwrap()),
        ["alpha"]
    );
    assert_eq!(
        slugs(projects::list_for_user(&pool, bob).await.unwrap()),
        ["alpha", "beta"]
    );
    assert_eq!(
        slugs(projects::list_all(&pool).await.unwrap()),
        ["alpha", "beta"]
    );

    let members = projects::members(&pool, alpha.id).await.unwrap();
    let pairs: Vec<_> = members
        .iter()
        .map(|m| (m.username.as_str(), m.role.as_str()))
        .collect();
    assert_eq!(pairs, [("alice", "admin"), ("bob", "read_only")]);
    assert_eq!(
        projects::role_in_project(&pool, alpha.id, bob)
            .await
            .unwrap(),
        Some(Role::ReadOnly)
    );
    assert_eq!(
        projects::role_in_project(&pool, alpha.id, 999_999)
            .await
            .unwrap(),
        None
    );

    let everyone = users::list_accounts(&pool).await.unwrap();
    assert_eq!(everyone.len(), 2);
    assert!(
        everyone
            .iter()
            .all(|u| u.is_active && u.link_expires_at.is_none())
    );
}
