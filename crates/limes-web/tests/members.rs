//! Projects and member management through the real router.

mod support;

use axum::http::{Method, StatusCode};
use limes_core::role::Role;
use limes_db::projects;
use sqlx::PgPool;
use support::*;

const XSS_NAME: &str = "<script>alert(1)</script>";

async fn setup(pool: PgPool) -> (TestApp, Client, i64, i64) {
    setup_as(pool, false).await
}

async fn setup_as(pool: PgPool, admin_is_global: bool) -> (TestApp, Client, i64, i64) {
    let admin = user_without_password(&pool, "admin", admin_is_global).await;
    let bob = user_without_password(&pool, "bob", false).await;
    let alpha = project(&pool, "alpha", "Alpha", admin).await;
    let app = app(pool);
    let client = app.signed_in(admin).await;
    (app, client, alpha, bob)
}

async fn audit_count(pool: &PgPool, action: &str) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM audit_events WHERE action = $1")
        .bind(action)
        .fetch_one(pool)
        .await
        .unwrap()
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn a_global_admin_creates_a_project_and_becomes_its_admin(pool: PgPool) {
    let id = user_without_password(&pool, "alice", true).await;
    let app = app(pool.clone());
    let client = app.signed_in(id).await;

    let response = app
        .post(
            &client,
            "/projects",
            &[("name", " Acme Corp "), ("slug", "acme")],
        )
        .await;
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    assert_eq!(location(&response), "/projects/acme");
    assert_eq!(
        projects::member_role(&pool, id, "acme").await.unwrap(),
        Some(Role::Admin)
    );
    assert_eq!(audit_count(&pool, "project_created").await, 1);

    let home = text(app.get(&client, "/").await).await;
    assert!(home.contains("Acme Corp"));
    let dashboard = text(app.get(&client, "/projects/acme").await).await;
    assert!(dashboard.contains("Acme Corp") && dashboard.contains("/projects/acme/settings"));
    let settings = text(app.get(&client, "/projects/acme/settings").await).await;
    assert!(settings.contains("/projects/acme/members"));
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn invalid_and_duplicate_projects_show_an_error_summary(pool: PgPool) {
    let (app, client, _, _) = setup_as(pool.clone(), true).await;
    for (name, slug) in [("", "ok"), ("Ok", "Bad Slug"), ("Ok", "-x"), ("Ok", "")] {
        let response = app
            .post(&client, "/projects", &[("name", name), ("slug", slug)])
            .await;
        assert_eq!(
            response.status(),
            StatusCode::UNPROCESSABLE_ENTITY,
            "{name:?} {slug:?}"
        );
        let html = text(response).await;
        assert!(html.contains("id=\"error-summary\"") && html.contains("role=\"alert\""));
    }
    let duplicate = app
        .post(
            &client,
            "/projects",
            &[("name", "Again"), ("slug", "alpha")],
        )
        .await;
    assert_eq!(duplicate.status(), StatusCode::CONFLICT);
    assert!(text(duplicate).await.contains("already exists"));
    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM projects")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(count, 1);
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn an_admin_adds_changes_and_removes_members(pool: PgPool) {
    let (app, client, alpha, bob) = setup(pool.clone()).await;

    let added = app
        .post(
            &client,
            "/projects/alpha/members",
            &[("username", "BOB"), ("role", "read_only")],
        )
        .await;
    assert_eq!(added.status(), StatusCode::SEE_OTHER);
    assert_eq!(
        projects::role_in_project(&pool, alpha, bob).await.unwrap(),
        Some(Role::ReadOnly)
    );
    let page = text(app.get(&client, "/projects/alpha/members").await).await;
    assert!(page.contains("bob") && page.contains("<caption"));

    let changed = app
        .post(
            &client,
            &format!("/projects/alpha/members/{bob}/role"),
            &[("role", "standard")],
        )
        .await;
    assert_eq!(changed.status(), StatusCode::SEE_OTHER);
    assert_eq!(
        projects::role_in_project(&pool, alpha, bob).await.unwrap(),
        Some(Role::Standard)
    );

    let removed = app
        .post(
            &client,
            &format!("/projects/alpha/members/{bob}/remove"),
            &[],
        )
        .await;
    assert_eq!(removed.status(), StatusCode::SEE_OTHER);
    assert_eq!(
        projects::role_in_project(&pool, alpha, bob).await.unwrap(),
        None
    );
    // Removing again is harmless, and the removed user no longer sees the project.
    assert_eq!(
        app.post(
            &client,
            &format!("/projects/alpha/members/{bob}/remove"),
            &[]
        )
        .await
        .status(),
        StatusCode::SEE_OTHER
    );
    let bob_client = app.signed_in(bob).await;
    assert_eq!(
        app.get(&bob_client, "/projects/alpha").await.status(),
        StatusCode::NOT_FOUND
    );

    for action in [
        "project_member_added",
        "project_member_role_changed",
        "project_member_removed",
    ] {
        assert_eq!(audit_count(&pool, action).await, 1, "{action}");
    }
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn an_audit_entry_says_where_from_and_what_changed(pool: PgPool) {
    let (app, client, _, bob) = setup(pool.clone()).await;
    // No proxy is trusted, so the forwarded address is ignored.
    let mut add = request(
        Method::POST,
        "/projects/alpha/members",
        &client,
        Some(form_body(&[
            ("csrf_token", client.csrf.as_deref().unwrap()),
            ("username", "bob"),
            ("role", "read_only"),
        ])),
    );
    add.headers_mut()
        .insert("user-agent", "=cmd() <b>".parse().unwrap());
    add.headers_mut()
        .insert("x-real-ip", "203.0.113.9".parse().unwrap());
    assert_eq!(app.send(add).await.status(), StatusCode::SEE_OTHER);

    let (id, ip, agent, detail): (i64, String, String, String) = sqlx::query_as(
        "SELECT id, host(client_ip), user_agent, detail::text FROM audit_events
         WHERE action = 'project_member_added'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!((ip.as_str(), agent.as_str()), ("192.0.2.10", "=cmd() <b>"));
    let detail: serde_json::Value = serde_json::from_str(&detail).unwrap();
    assert_eq!(
        detail,
        serde_json::json!({"user_id": bob, "from": null, "to": "read_only"})
    );

    let page = text(
        app.get(&client, &format!("/projects/alpha/audit/{id}"))
            .await,
    )
    .await;
    assert!(page.contains("192.0.2.10") && page.contains("read_only"));
    assert!(!page.contains("<b>"));
    let csv = text(app.get(&client, "/projects/alpha/audit.csv").await).await;
    assert!(
        csv.contains("client_ip") && csv.contains("'=cmd()"),
        "{csv}"
    );

    // An event of no project is not part of this project's log.
    let outside: i64 = sqlx::query_scalar(
        "INSERT INTO audit_events (action) VALUES ('login_success') RETURNING id",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    let hidden = app
        .get(&client, &format!("/projects/alpha/audit/{outside}"))
        .await;
    assert_eq!(hidden.status(), StatusCode::NOT_FOUND);

    // The row has an address and an agent, so each of these would change it; only the trigger can refuse.
    for change in [
        "client_ip = NULL",
        "user_agent = NULL",
        "client_ip = NULL, actor_user_id = NULL",
        "user_agent = NULL, actor_user_id = NULL",
    ] {
        let sql = format!("UPDATE audit_events SET {change} WHERE id = $1");
        let error = sqlx::query(sqlx::AssertSqlSafe(sql))
            .bind(id)
            .execute(&pool)
            .await
            .expect_err(change);
        assert!(error.to_string().contains("append-only"), "{error}");
    }
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn a_project_log_hides_where_outsiders_connected_from(pool: PgPool) {
    let (app, client, alpha, bob) = setup(pool.clone()).await;
    // bob is not a member of alpha.
    let id: i64 = sqlx::query_scalar(
        "INSERT INTO audit_events (actor_user_id, project_id, action, client_ip, user_agent)
         VALUES ($1, $2, 'outsider_action', '198.51.100.7', 'outsider-agent') RETURNING id",
    )
    .bind(bob)
    .bind(alpha)
    .fetch_one(&pool)
    .await
    .unwrap();

    for path in [
        "/projects/alpha/audit".to_owned(),
        format!("/projects/alpha/audit/{id}"),
        "/projects/alpha/audit.csv".to_owned(),
    ] {
        let body = text(app.get(&client, &path).await).await;
        assert!(body.contains("outsider_action"), "{path}");
        assert!(
            !body.contains("198.51.100.7") && !body.contains("outsider-agent"),
            "{path}"
        );
    }
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn bad_member_input_gets_a_message_and_changes_nothing(pool: PgPool) {
    let (app, client, alpha, bob) = setup(pool.clone()).await;
    let unknown = app
        .post(
            &client,
            "/projects/alpha/members",
            &[("username", "nobody"), ("role", "admin")],
        )
        .await;
    assert_eq!(unknown.status(), StatusCode::UNPROCESSABLE_ENTITY);
    assert!(
        text(unknown)
            .await
            .contains("no active user with that username")
    );

    let hostile = app
        .post(
            &client,
            "/projects/alpha/members",
            &[("username", XSS_NAME), ("role", "admin")],
        )
        .await;
    let html = text(hostile).await;
    assert!(
        !html.contains("<script>alert"),
        "the hostile name is never echoed raw"
    );

    let bad_role = app
        .post(
            &client,
            "/projects/alpha/members",
            &[("username", "bob"), ("role", "root")],
        )
        .await;
    assert_eq!(bad_role.status(), StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(
        projects::role_in_project(&pool, alpha, bob).await.unwrap(),
        None
    );

    sqlx::query("UPDATE users SET is_active = false WHERE id = $1")
        .bind(bob)
        .execute(&pool)
        .await
        .unwrap();
    let inactive = app
        .post(
            &client,
            "/projects/alpha/members",
            &[("username", "bob"), ("role", "admin")],
        )
        .await;
    assert_eq!(inactive.status(), StatusCode::UNPROCESSABLE_ENTITY);

    // A user id that is not a member of this project cannot be turned into one through the role route.
    let stranger = app
        .post(
            &client,
            &format!("/projects/alpha/members/{bob}/role"),
            &[("role", "admin")],
        )
        .await;
    assert_eq!(stranger.status(), StatusCode::NOT_FOUND);
    assert_eq!(
        projects::role_in_project(&pool, alpha, bob).await.unwrap(),
        None
    );
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn adding_an_existing_member_is_refused_instead_of_silently_changing_the_role(pool: PgPool) {
    let (app, client, alpha, bob) = setup(pool.clone()).await;
    member(&pool, alpha, bob, Role::ReadOnly).await;
    let response = app
        .post(
            &client,
            "/projects/alpha/members",
            &[("username", "bob"), ("role", "admin")],
        )
        .await;
    assert_eq!(response.status(), StatusCode::CONFLICT);
    assert_eq!(
        projects::role_in_project(&pool, alpha, bob).await.unwrap(),
        Some(Role::ReadOnly)
    );
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn the_last_admin_cannot_be_demoted_or_removed(pool: PgPool) {
    let (app, client, alpha, _) = setup(pool.clone()).await;
    let admin_id: i64 = sqlx::query_scalar("SELECT id FROM users WHERE username = 'admin'")
        .fetch_one(&pool)
        .await
        .unwrap();

    let demote = app
        .post(
            &client,
            &format!("/projects/alpha/members/{admin_id}/role"),
            &[("role", "standard")],
        )
        .await;
    assert_eq!(demote.status(), StatusCode::CONFLICT);
    let html = text(demote).await;
    assert!(html.contains("must keep at least one admin") && html.contains("role=\"alert\""));

    let remove = app
        .post(
            &client,
            &format!("/projects/alpha/members/{admin_id}/remove"),
            &[],
        )
        .await;
    assert_eq!(remove.status(), StatusCode::CONFLICT);
    assert!(text(remove).await.contains("must keep at least one admin"));
    assert_eq!(
        projects::role_in_project(&pool, alpha, admin_id)
            .await
            .unwrap(),
        Some(Role::Admin)
    );
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn non_admin_members_cannot_manage_members(pool: PgPool) {
    let (app, _, alpha, bob) = setup(pool.clone()).await;
    member(&pool, alpha, bob, Role::Standard).await;
    let client = app.signed_in(bob).await;
    assert_eq!(
        app.get(&client, "/projects/alpha").await.status(),
        StatusCode::OK
    );
    assert_eq!(
        app.get(&client, "/projects/alpha/members").await.status(),
        StatusCode::FORBIDDEN
    );
    let response = app
        .post(
            &client,
            "/projects/alpha/members",
            &[("username", "admin"), ("role", "read_only")],
        )
        .await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    let dashboard = text(app.get(&client, "/projects/alpha").await).await;
    assert!(!dashboard.contains("Manage members"));
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn hostile_text_is_escaped_in_every_page(pool: PgPool) {
    let admin = user_without_password(&pool, "admin", true).await;
    let slug = "xss";
    project(&pool, slug, XSS_NAME, admin).await;
    let app = app(pool.clone());
    let client = app.signed_in(admin).await;

    for path in [
        "/",
        "/projects/xss",
        "/projects/xss/members",
        "/admin/users",
    ] {
        let html = text(app.get(&client, path).await).await;
        assert!(!html.contains("<script>alert"), "{path} echoed raw markup");
    }
    let home = text(app.get(&client, "/").await).await;
    assert!(home.contains("&#60;script&#62;alert(1)&#60;/script&#62;"));

    // The database refuses such a username, so it can never reach a page; a name with markup in the login `next`
    // value is escaped as well.
    let refused = limes_db::users::create(
        &pool,
        &limes_db::users::NewUser {
            username: XSS_NAME,
            email: None,
            password_hash: None,
            is_global_admin: false,
        },
    )
    .await;
    assert!(matches!(refused, Err(limes_db::DbError::Invalid)));
    let login = text(
        app.get(
            &Client::default(),
            "/login?next=/%22%3E%3Cscript%3Ealert(1)%3C/script%3E",
        )
        .await,
    )
    .await;
    assert!(!login.contains("<script>alert"));
}
