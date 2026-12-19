//! The alert schema: rule matching on event insert, the outbox, project scoping and idempotency.

use limes_db::alerts::{self, IntegrationKind, NewRule};
use limes_db::users::{self, NewUser};
use limes_db::{DbError, projects};
use serde_json::json;
use sqlx::PgPool;

async fn project(pool: &PgPool, name: &str) -> (i64, i64) {
    let user = users::create(
        pool,
        &NewUser {
            username: name,
            email: None,
            password_hash: None,
            is_global_admin: false,
        },
    )
    .await
    .unwrap()
    .id;
    (
        projects::create(pool, name, name, user).await.unwrap().id,
        user,
    )
}

async fn integration(pool: &PgPool, project_id: i64, user: i64, name: &str) -> i64 {
    let mut connection = pool.acquire().await.unwrap();
    alerts::create_integration(
        &mut connection,
        project_id,
        IntegrationKind::Webhook,
        name,
        &json!({"url": "https://hooks.example.com/x"}),
        user,
    )
    .await
    .unwrap()
}

async fn event(pool: &PgPool, project_id: i64, kind: &str, severity: i16) -> i64 {
    sqlx::query_scalar(
        "INSERT INTO change_events (project_id, kind, severity, title) VALUES ($1, $2, $3, 'T') RETURNING id",
    )
    .bind(project_id)
    .bind(kind)
    .bind(severity)
    .fetch_one(pool)
    .await
    .unwrap()
}

async fn count(pool: &PgPool, sql: &str) -> i64 {
    sqlx::query_scalar(sqlx::AssertSqlSafe(sql.to_owned()))
        .fetch_one(pool)
        .await
        .unwrap()
}

fn rule<'a>(
    integration_id: Option<i64>,
    min: i16,
    kinds: &'a [String],
    mode: &'a str,
) -> NewRule<'a> {
    NewRule {
        name: "r",
        min_severity: min,
        event_kinds: kinds,
        integration_id,
        digest_mode: mode,
    }
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn a_matching_event_queues_one_delivery_and_one_job(pool: PgPool) {
    let (alpha, user) = project(&pool, "alpha").await;
    let hook = integration(&pool, alpha, user, "hook").await;
    let kinds = vec!["finding.new".to_owned()];
    alerts::create_rule(
        &pool,
        alpha,
        &rule(Some(hook), 3, &kinds, "immediate"),
        user,
    )
    .await
    .unwrap();
    event(&pool, alpha, "finding.new", 2).await;
    event(&pool, alpha, "asset_discovered", 4).await;
    assert_eq!(count(&pool, "SELECT count(*) FROM deliveries").await, 0);
    event(&pool, alpha, "finding.new", 4).await;
    assert_eq!(count(&pool, "SELECT count(*) FROM deliveries").await, 1);
    assert_eq!(
        count(
            &pool,
            "SELECT count(*) FROM jobs WHERE kind = 'notify.deliver'"
        )
        .await,
        1
    );
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn two_rules_for_one_integration_send_once_and_rules_stay_in_their_project(pool: PgPool) {
    let (alpha, user) = project(&pool, "alpha").await;
    let (beta, other) = project(&pool, "beta").await;
    let hook = integration(&pool, alpha, user, "hook").await;
    let none: Vec<String> = vec![];
    for _ in 0..2 {
        alerts::create_rule(&pool, alpha, &rule(Some(hook), 0, &none, "immediate"), user)
            .await
            .unwrap();
    }
    // A rule of beta cannot point at alpha's integration.
    let cross =
        alerts::create_rule(&pool, beta, &rule(Some(hook), 0, &none, "immediate"), other).await;
    assert!(matches!(cross, Err(DbError::Invalid)));
    event(&pool, beta, "finding.new", 4).await;
    event(&pool, alpha, "finding.new", 1).await;
    assert_eq!(count(&pool, "SELECT count(*) FROM deliveries").await, 1);
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn in_app_rules_make_notifications_with_per_user_read_state(pool: PgPool) {
    let (alpha, user) = project(&pool, "alpha").await;
    let none: Vec<String> = vec![];
    alerts::create_rule(&pool, alpha, &rule(None, 2, &none, "immediate"), user)
        .await
        .unwrap();
    event(&pool, alpha, "finding.new", 3).await;
    event(&pool, alpha, "finding.new", 1).await;
    assert_eq!(alerts::unread_count(&pool, alpha, user).await.unwrap(), 1);
    let listed = alerts::list_notifications(&pool, alpha, user)
        .await
        .unwrap();
    assert!(
        alerts::mark_read(&pool, alpha, user, listed[0].id)
            .await
            .unwrap()
    );
    assert_eq!(alerts::unread_count(&pool, alpha, user).await.unwrap(), 0);
    let (beta, _) = project(&pool, "beta").await;
    assert!(
        !alerts::mark_read(&pool, beta, user, listed[0].id)
            .await
            .unwrap()
    );
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn a_rolled_back_event_queues_nothing(pool: PgPool) {
    let (alpha, user) = project(&pool, "alpha").await;
    let hook = integration(&pool, alpha, user, "hook").await;
    let none: Vec<String> = vec![];
    alerts::create_rule(&pool, alpha, &rule(Some(hook), 0, &none, "immediate"), user)
        .await
        .unwrap();
    let mut transaction = pool.begin().await.unwrap();
    sqlx::query(
        "INSERT INTO change_events (project_id, kind, severity, title) VALUES ($1, 'x', 1, 'T')",
    )
    .bind(alpha)
    .execute(&mut *transaction)
    .await
    .unwrap();
    transaction.rollback().await.unwrap();
    assert_eq!(count(&pool, "SELECT count(*) FROM deliveries").await, 0);
    assert_eq!(count(&pool, "SELECT count(*) FROM jobs").await, 0);
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn secrets_are_never_part_of_the_listing_and_digest_closes_once(pool: PgPool) {
    let (alpha, user) = project(&pool, "alpha").await;
    let hook = integration(&pool, alpha, user, "hook").await;
    let mut connection = pool.acquire().await.unwrap();
    alerts::set_integration_secret(&mut connection, alpha, hook, b"sealed", Some("wxyz"))
        .await
        .unwrap();
    drop(connection);
    let listed = alerts::list_integrations(&pool, alpha).await.unwrap();
    assert!(listed[0].is_set);
    assert_eq!(listed[0].secret_last4.as_deref(), Some("wxyz"));
    assert!(!format!("{listed:?}").contains("sealed"));

    let none: Vec<String> = vec![];
    let rule_id = alerts::create_rule(&pool, alpha, &rule(Some(hook), 0, &none, "daily"), user)
        .await
        .unwrap();
    event(&pool, alpha, "finding.new", 3).await;
    assert_eq!(count(&pool, "SELECT count(*) FROM deliveries").await, 0);
    sqlx::query("UPDATE alert_rules SET last_digest_at = now() - interval '2 days'")
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("UPDATE change_events SET created_at = now() - interval '1 day'")
        .execute(&pool)
        .await
        .unwrap();
    let mut connection = pool.acquire().await.unwrap();
    assert!(
        alerts::close_digest_window(&mut connection, alpha, rule_id)
            .await
            .unwrap()
            .is_some()
    );
    assert!(
        alerts::close_digest_window(&mut connection, alpha, rule_id)
            .await
            .unwrap()
            .is_none()
    );
}
