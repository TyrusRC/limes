//! The alert, notification and report pages: secrets are sealed and never rendered, hostile text is escaped,
//! everything stays inside the project, and CSV cells cannot start formulas.

mod support;

use axum::http::StatusCode;
use limes_core::role::Role;
use limes_crypto::{Key, SecretBox};
use limes_web::AppState;
use sqlx::PgPool;
use support::*;

const HOSTILE: &str = "<script>alert(1)</script>";
const SECRET: &str = "super-secret-signing-key-0123456789-9876";

struct Setup {
    app: TestApp,
    admin: Client,
    reader: Client,
    other_admin: Client,
}

async fn setup(pool: PgPool) -> Setup {
    let admin = user_without_password(&pool, "admin", false).await;
    let reader = user_without_password(&pool, "reader", false).await;
    let other = user_without_password(&pool, "other", false).await;
    let alpha = project(&pool, "alpha", "Alpha", admin).await;
    member(&pool, alpha, reader, Role::ReadOnly).await;
    project(&pool, "beta", "Beta", other).await;
    let secrets = SecretBox::new(vec![Key::new(1, &[5u8; 32]).unwrap()]).unwrap();
    let state = AppState::new(pool, config(false), signer()).with_secrets(secrets);
    let app = app_with_state(state);
    Setup {
        admin: app.signed_in(admin).await,
        reader: app.signed_in(reader).await,
        other_admin: app.signed_in(other).await,
        app,
    }
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn a_secret_is_sealed_and_only_its_last_four_characters_are_shown(pool: PgPool) {
    let s = setup(pool.clone()).await;
    let response = s
        .app
        .post(
            &s.admin,
            "/projects/alpha/integrations",
            &[
                ("kind", "webhook"),
                ("name", HOSTILE),
                ("url", "https://hooks.example.com/in/TOKENPATH"),
                ("secret", SECRET),
            ],
        )
        .await;
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    let html = text(s.app.get(&s.admin, "/projects/alpha/integrations").await).await;
    assert!(html.contains("ends in 9876"));
    assert!(!html.contains(SECRET));
    assert!(html.contains("hooks.example.com") && !html.contains("TOKENPATH"));
    assert!(!html.contains(HOSTILE) && html.contains("&#60;script&#62;"));
    let stored: Vec<u8> = sqlx::query_scalar("SELECT secret FROM alert_integrations")
        .fetch_one(&pool)
        .await
        .unwrap();
    let stored = String::from_utf8_lossy(&stored);
    assert!(!stored.contains(SECRET) && !stored.contains("TOKENPATH"));
    let config: String = sqlx::query_scalar("SELECT config::text FROM alert_integrations")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert!(!config.contains("TOKENPATH"));
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn unsafe_integrations_are_refused_and_non_admins_cannot_even_look(pool: PgPool) {
    let s = setup(pool.clone()).await;
    for (url, secret) in [
        ("http://hooks.example.com/in", ""),
        ("https://localhost/in", ""),
        ("https://user:pw@hooks.example.com/", ""),
        ("https://hooks.example.com/in", "short"),
        ("https://hooks.example.com/in", ""),
        (
            "https://hooks.example.com/in",
            "0123456789012345678901234567890",
        ),
    ] {
        let fields = [
            ("kind", "webhook"),
            ("name", "x"),
            ("url", url),
            ("secret", secret),
        ];
        let response = s
            .app
            .post(&s.admin, "/projects/alpha/integrations", &fields)
            .await;
        assert_eq!(
            response.status(),
            StatusCode::UNPROCESSABLE_ENTITY,
            "{url} {secret}"
        );
    }
    let slack = [
        ("kind", "slack"),
        ("name", "x"),
        ("secret", "https://evil.example/services/T"),
    ];
    assert_eq!(
        s.app
            .post(&s.admin, "/projects/alpha/integrations", &slack)
            .await
            .status(),
        StatusCode::UNPROCESSABLE_ENTITY
    );
    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM alert_integrations")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(count, 0);
    assert_eq!(
        s.app
            .get(&s.reader, "/projects/alpha/integrations")
            .await
            .status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        s.app
            .get(&s.reader, "/projects/alpha/alert-rules")
            .await
            .status(),
        StatusCode::FORBIDDEN
    );
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn another_projects_admin_cannot_use_or_delete_an_integration(pool: PgPool) {
    let s = setup(pool.clone()).await;
    s.app
        .post(
            &s.admin,
            "/projects/alpha/integrations",
            &[
                ("kind", "email"),
                ("name", "mail"),
                ("recipients", "ops@example.com"),
            ],
        )
        .await;
    let id: i64 = sqlx::query_scalar("SELECT id FROM alert_integrations")
        .fetch_one(&pool)
        .await
        .unwrap();
    // A rule in beta cannot name alpha's integration.
    let id_text = id.to_string();
    let rule = [
        ("name", "r"),
        ("min_severity", "1"),
        ("integration_id", id_text.as_str()),
    ];
    let response = s
        .app
        .post(&s.other_admin, "/projects/beta/alert-rules", &rule)
        .await;
    assert_eq!(response.status(), StatusCode::UNPROCESSABLE_ENTITY);
    // Deleting through beta's URL touches nothing of alpha's.
    s.app
        .post(
            &s.other_admin,
            &format!("/projects/beta/integrations/{id}/delete"),
            &[],
        )
        .await;
    s.app
        .post(
            &s.other_admin,
            &format!("/projects/beta/integrations/{id}/test"),
            &[],
        )
        .await;
    let remaining: i64 = sqlx::query_scalar("SELECT count(*) FROM alert_integrations")
        .fetch_one(&pool)
        .await
        .unwrap();
    let deliveries: i64 = sqlx::query_scalar("SELECT count(*) FROM deliveries")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!((remaining, deliveries), (1, 0));
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn rules_create_notifications_that_each_member_reads_separately_and_titles_are_escaped(
    pool: PgPool,
) {
    let s = setup(pool.clone()).await;
    let rule = [("name", "everything"), ("min_severity", "0")];
    assert_eq!(
        s.app
            .post(&s.admin, "/projects/alpha/alert-rules", &rule)
            .await
            .status(),
        StatusCode::SEE_OTHER
    );
    let project_id: i64 = sqlx::query_scalar("SELECT id FROM projects WHERE slug = 'alpha'")
        .fetch_one(&pool)
        .await
        .unwrap();
    sqlx::query("INSERT INTO change_events (project_id, kind, severity, title) VALUES ($1, 'finding.new', 3, $2)")
        .bind(project_id)
        .bind(HOSTILE)
        .execute(&pool)
        .await
        .unwrap();
    let html = text(s.app.get(&s.reader, "/projects/alpha/notifications").await).await;
    assert!(
        html.contains("1 unread") && html.contains("&#60;script&#62;") && !html.contains(HOSTILE)
    );
    let id: i64 = sqlx::query_scalar("SELECT id FROM in_app_notifications")
        .fetch_one(&pool)
        .await
        .unwrap();
    s.app
        .post(
            &s.reader,
            &format!("/projects/alpha/notifications/{id}/read"),
            &[],
        )
        .await;
    assert!(
        text(s.app.get(&s.reader, "/projects/alpha/notifications").await)
            .await
            .contains("0 unread")
    );
    assert!(
        text(s.app.get(&s.admin, "/projects/alpha/notifications").await)
            .await
            .contains("1 unread")
    );
    // The navigation of every page of the project carries the caller's own unread count, and nobody else's.
    let nav = |html: &str| html.contains("nav-badge");
    assert!(!nav(&text(
        s.app.get(&s.reader, "/projects/alpha/assets").await
    )
    .await));
    let admin_page = text(s.app.get(&s.admin, "/projects/alpha/assets").await).await;
    assert!(
        admin_page.contains(r#"<span class="badge nav-badge" title="Unread notifications">1<span"#),
        "{admin_page}"
    );
    // Outsiders get the not-found page.
    assert_eq!(
        s.app
            .get(&s.other_admin, "/projects/alpha/notifications")
            .await
            .status(),
        StatusCode::NOT_FOUND
    );
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn reports_render_escaped_and_csv_cells_cannot_start_formulas(pool: PgPool) {
    let s = setup(pool.clone()).await;
    let admin_id: i64 = sqlx::query_scalar("SELECT id FROM users WHERE username = 'admin'")
        .fetch_one(&pool)
        .await
        .unwrap();
    let project_id: i64 = sqlx::query_scalar("SELECT id FROM projects WHERE slug = 'alpha'")
        .fetch_one(&pool)
        .await
        .unwrap();
    limes_db::assets::add_manual(
        &pool,
        project_id,
        limes_core::asset::AssetKind::Hostname,
        "=cmd.example.com",
        admin_id,
    )
    .await
    .ok();
    let seeded = seed_project(&pool, project_id, admin_id).await;
    sqlx::query("UPDATE finding_definitions SET title = $1")
        .bind("=HYPERLINK(\"http://evil\")")
        .execute(&pool)
        .await
        .unwrap();
    let _ = seeded;
    let (run, _) = limes_db::reports::generate(&pool, project_id, "day:2026-01-02", None)
        .await
        .unwrap();
    let html = text(
        s.app
            .get(&s.reader, &format!("/projects/alpha/reports/{run}"))
            .await,
    )
    .await;
    assert!(html.contains("Security report: Alpha") && !html.contains("<script>"));
    assert!(!html.contains("HYPERLINK(\"http"));
    let response = s
        .app
        .get(&s.reader, "/projects/alpha/reports/findings.csv")
        .await;
    assert_eq!(
        header_value(&response, "content-type"),
        "text/csv; charset=utf-8"
    );
    let csv = text(response).await;
    assert!(
        csv.contains("'=HYPERLINK")
            && !csv.contains(",=HYPERLINK")
            && !csv.contains(",\"=HYPERLINK")
    );
    assert!(
        !csv.contains("reflected"),
        "evidence never leaves in an export"
    );
    // Another project's report id is not found.
    assert_eq!(
        s.app
            .get(&s.other_admin, &format!("/projects/beta/reports/{run}"))
            .await
            .status(),
        StatusCode::NOT_FOUND
    );
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn jira_and_slack_secrets_show_no_tail_and_test_messages_are_rate_limited(pool: PgPool) {
    let s = setup(pool.clone()).await;
    let jira = [
        ("kind", "jira"),
        ("name", "jira"),
        ("url", "https://acme.example.com"),
        ("project_key", "SEC"),
        (
            "secret",
            "me@example.com:very-long-api-token-value-1234567890-ABCD",
        ),
    ];
    assert_eq!(
        s.app
            .post(&s.admin, "/projects/alpha/integrations", &jira)
            .await
            .status(),
        StatusCode::SEE_OTHER
    );
    let html = text(s.app.get(&s.admin, "/projects/alpha/integrations").await).await;
    assert!(html.contains("<td>set</td>") && !html.contains("ends in") && !html.contains("ABCD"));
    let id: i64 = sqlx::query_scalar("SELECT id FROM alert_integrations")
        .fetch_one(&pool)
        .await
        .unwrap();
    for _ in 0..8 {
        s.app
            .post(
                &s.admin,
                &format!("/projects/alpha/integrations/{id}/test"),
                &[],
            )
            .await;
    }
    let tests: i64 = sqlx::query_scalar("SELECT count(*) FROM deliveries WHERE kind = 'test'")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(tests, 5);
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn a_teams_url_is_sealed_never_shown_and_can_be_tested(pool: PgPool) {
    let s = setup(pool.clone()).await;
    let page = "/projects/alpha/integrations";
    let html = text(s.app.get(&s.admin, page).await).await;
    assert!(html.contains("?kind=teams\""));
    let fields = |url: &'static str| [("kind", "teams"), ("name", "soc"), ("secret", url)];
    let retired = fields("https://acme.webhook.office.com/webhookb2/a/IncomingWebhook/b/c");
    let refused = s.app.post(&s.admin, page, &retired).await;
    assert_eq!(refused.status(), StatusCode::UNPROCESSABLE_ENTITY);
    assert!(text(refused).await.contains("Microsoft retired"));
    let good = fields(
        "https://default0.aa.environment.api.powerplatform.com:443/powerautomate/automations/direct/workflows/WFID/triggers/manual/paths/invoke?api-version=1&sig=SIGTOKEN",
    );
    let saved = s.app.post(&s.admin, page, &good).await;
    assert_eq!(saved.status(), StatusCode::SEE_OTHER);
    let html = text(s.app.get(&s.admin, page).await).await;
    assert!(html.contains("Teams workflow") && html.contains("<td>set</td>"));
    let (id, stored): (i64, String) = sqlx::query_as(
        "SELECT id, config::text || convert_from(secret, 'UTF8') || coalesce(secret_last4, '') FROM alert_integrations",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    for hidden in ["SIGTOKEN", "WFID", "powerplatform"] {
        assert!(!html.contains(hidden) && !stored.contains(hidden));
    }
    s.app
        .post(&s.admin, &format!("{page}/{id}/test"), &[])
        .await;
    let jobs: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM jobs WHERE kind = 'notify.deliver' AND status = 'queued'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(jobs, 1);
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn the_nav_badge_caps_its_count_and_pages_without_unread_show_none(pool: PgPool) {
    let s = setup(pool.clone()).await;
    let project_id: i64 = sqlx::query_scalar("SELECT id FROM projects WHERE slug = 'alpha'")
        .fetch_one(&pool)
        .await
        .unwrap();
    let home = text(s.app.get(&s.admin, "/projects/alpha").await).await;
    assert!(!home.contains("nav-badge"));
    sqlx::query(
        "WITH events AS (
             INSERT INTO change_events (project_id, kind, severity, title)
             SELECT $1, 'finding.new', 1, 'n' || g FROM generate_series(1, 150) AS g
             RETURNING id, title
         )
         INSERT INTO in_app_notifications (project_id, event_id, title, severity)
         SELECT $1, id, title, 1 FROM events",
    )
    .bind(project_id)
    .execute(&pool)
    .await
    .unwrap();
    let home = text(s.app.get(&s.admin, "/projects/alpha").await).await;
    assert!(
        home.contains(r#"title="Unread notifications">99+<span"#),
        "{home}"
    );
    // The other project's members see nothing of it.
    let beta = text(s.app.get(&s.other_admin, "/projects/beta").await).await;
    assert!(!beta.contains("nav-badge"));
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn rule_changes_are_audited_and_unknown_events_are_refused(pool: PgPool) {
    let s = setup(pool.clone()).await;
    let actions = async || -> Vec<(String, String)> {
        sqlx::query_as(
            "SELECT action, target FROM audit_events WHERE action LIKE 'alert_rule%' ORDER BY id",
        )
        .fetch_all(&pool)
        .await
        .unwrap()
    };
    for bad in ["findng.new", "finding.new, finding.regressed", "%"] {
        let fields = [
            ("name", "typo"),
            ("min_severity", "0"),
            ("event_kinds", bad),
        ];
        let refused = s
            .app
            .post(&s.admin, "/projects/alpha/alert-rules", &fields)
            .await;
        assert_eq!(refused.status(), StatusCode::UNPROCESSABLE_ENTITY, "{bad}");
        assert!(
            text(refused)
                .await
                .contains("Choose the events from the list.")
        );
    }
    assert!(actions().await.is_empty());

    let fields = [
        ("name", "two events"),
        ("min_severity", "0"),
        ("event_kinds", "finding.regressed"),
        ("event_kinds", "finding.new"),
    ];
    let saved = s
        .app
        .post(&s.admin, "/projects/alpha/alert-rules", &fields)
        .await;
    assert_eq!(saved.status(), StatusCode::SEE_OTHER);
    let (id, kinds): (i64, Vec<String>) = sqlx::query_as("SELECT id, event_kinds FROM alert_rules")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(kinds, ["finding.new", "finding.regressed"]);
    // A rule from before the check stays, and the page says that it is silent.
    sqlx::query("UPDATE alert_rules SET event_kinds = event_kinds || '{findng.new}'")
        .execute(&pool)
        .await
        .unwrap();
    let html = text(s.app.get(&s.admin, "/projects/alpha/alert-rules").await).await;
    assert!(
        html.contains("New finding, Finding came back, findng.new (unknown, never matches)"),
        "{html}"
    );
    for kind in limes_db::alerts::EVENT_KINDS {
        assert!(html.contains(&format!("value=\"{kind}\"")), "{kind}");
    }

    for step in ["toggle", "toggle", "delete", "delete"] {
        s.app
            .post(
                &s.admin,
                &format!("/projects/alpha/alert-rules/{id}/{step}"),
                &[],
            )
            .await;
    }
    let target = id.to_string();
    let expected = ["created", "disabled", "enabled", "deleted"]
        .map(|what| (format!("alert_rule_{what}"), target.clone()));
    assert_eq!(actions().await, expected);
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn the_integration_form_shows_the_fields_of_one_kind_and_keeps_what_was_typed(pool: PgPool) {
    let s = setup(pool).await;
    let page = "/projects/alpha/integrations";
    let list = text(s.app.get(&s.admin, page).await).await;
    assert!(list.contains("No integration yet") && list.contains("?kind=teams"));
    assert!(!list.contains("name=\"secret\""), "{list}");
    for (kind, shown, hidden) in [
        ("teams", "name=\"secret\"", "name=\"recipients\""),
        ("email", "name=\"recipients\"", "name=\"secret\""),
        ("jira", "name=\"project_key\"", "name=\"recipients\""),
        ("webhook", "name=\"url\"", "name=\"project_key\""),
    ] {
        let form = text(s.app.get(&s.admin, &format!("{page}?kind={kind}")).await).await;
        assert!(
            form.contains(shown) && !form.contains(hidden),
            "{kind}: {form}"
        );
    }
    let unknown = s.app.get(&s.admin, &format!("{page}?kind=pager")).await;
    assert_eq!(unknown.status(), StatusCode::BAD_REQUEST);

    let fields = [
        ("name", "Security <channel>"),
        ("kind", "webhook"),
        ("url", "http://192.168.1.1/hook"),
        ("secret", "do-not-show-this-again-0123456789"),
    ];
    let refused = s.app.post(&s.admin, page, &fields).await;
    assert_eq!(refused.status(), StatusCode::UNPROCESSABLE_ENTITY);
    let form = text(refused).await;
    assert!(
        form.contains("value=\"Security &#60;channel&#62;\""),
        "{form}"
    );
    assert!(!form.contains("do-not-show-this-again"));
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn an_edit_keeps_the_secret_until_the_destination_changes(pool: PgPool) {
    let s = setup(pool.clone()).await;
    let base = "/projects/alpha/integrations";
    let fields = [
        ("kind", "github"),
        ("name", "issues"),
        ("repository", "acme/security"),
        ("secret", "ghp_first"),
    ];
    let created = s.app.post(&s.admin, base, &fields).await;
    assert_eq!(created.status(), StatusCode::SEE_OTHER);
    let (id, sealed): (i64, Vec<u8>) = sqlx::query_as("SELECT id, secret FROM alert_integrations")
        .fetch_one(&pool)
        .await
        .unwrap();
    let edit = format!("{base}/{id}/edit");
    let form = text(s.app.get(&s.admin, &edit).await).await;
    assert!(form.contains("acme/security") && !form.contains("ghp_first"));

    let renamed = [
        ("kind", "github"),
        ("name", "renamed"),
        ("repository", "acme/security"),
    ];
    let response = s.app.post(&s.admin, &edit, &renamed).await;
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    let moved = [
        ("kind", "github"),
        ("name", "renamed"),
        ("repository", "acme/public"),
    ];
    let response = s.app.post(&s.admin, &edit, &moved).await;
    assert_eq!(response.status(), StatusCode::UNPROCESSABLE_ENTITY);
    let new_server = [
        ("kind", "github"),
        ("name", "renamed"),
        ("url", "https://git.example.com"),
        ("repository", "acme/security"),
    ];
    let response = s.app.post(&s.admin, &edit, &new_server).await;
    assert_eq!(response.status(), StatusCode::UNPROCESSABLE_ENTITY);
    // Another spelling of github.com is the same destination.
    let alias = [
        ("kind", "github"),
        ("name", "renamed"),
        ("url", "https://WWW.GitHub.com/"),
        ("repository", "acme/security"),
    ];
    let response = s.app.post(&s.admin, &edit, &alias).await;
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    let elsewhere = [
        ("kind", "github"),
        ("name", "renamed"),
        ("url", "https://10.0.0.1"),
        ("repository", "acme/security"),
        ("secret", "ghp_second"),
    ];
    let response = s.app.post(&s.admin, &edit, &elsewhere).await;
    assert_eq!(response.status(), StatusCode::UNPROCESSABLE_ENTITY);
    let kept: Vec<u8> = sqlx::query_scalar("SELECT secret FROM alert_integrations")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(kept, sealed);
    let audited: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit_events WHERE action = 'alert_integration_updated'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(audited, 2);
    let relocated = [
        ("kind", "github"),
        ("name", "renamed"),
        ("repository", "acme/private"),
        ("secret", "ghp_third"),
    ];
    let response = s.app.post(&s.admin, &edit, &relocated).await;
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    let target: String = sqlx::query_scalar(
        "SELECT target FROM audit_events WHERE action = 'alert_integration_updated' ORDER BY id DESC LIMIT 1",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(target, format!("{id}:github:destination:secret"));

    let response = s.app.get(&s.reader, &edit).await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    let response = s.app.post(&s.other_admin, &edit, &renamed).await;
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn a_webhook_edit_needs_the_signing_secret_for_a_new_endpoint(pool: PgPool) {
    let s = setup(pool.clone()).await;
    let base = "/projects/alpha/integrations";
    let fields = [
        ("kind", "webhook"),
        ("name", "hook"),
        ("url", "https://hooks.example.com/in/one"),
        ("secret", SECRET),
    ];
    s.app.post(&s.admin, base, &fields).await;
    let id: i64 = sqlx::query_scalar("SELECT id FROM alert_integrations")
        .fetch_one(&pool)
        .await
        .unwrap();
    let edit = format!("{base}/{id}/edit");
    for (url, expected) in [
        ("", StatusCode::SEE_OTHER),
        ("https://hooks.example.com/in/one", StatusCode::SEE_OTHER),
        (
            "https://other.example.com/in",
            StatusCode::UNPROCESSABLE_ENTITY,
        ),
    ] {
        let fields = [("kind", "webhook"), ("name", "hook"), ("url", url)];
        let response = s.app.post(&s.admin, &edit, &fields).await;
        assert_eq!(response.status(), expected, "{url}");
    }
    // Typing the same URL again neither re-seals the secret nor counts as a move.
    let targets: Vec<String> = sqlx::query_scalar(
        "SELECT target FROM audit_events WHERE action = 'alert_integration_updated' ORDER BY id",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(targets, vec![format!("{id}:webhook"); 2]);
}
