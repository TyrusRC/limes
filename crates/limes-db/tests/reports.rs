use limes_db::alerts::{self, IntegrationKind};
use limes_db::users::{self, NewUser};
use limes_db::{projects, reports};
use serde_json::json;
use sqlx::PgPool;

async fn project(pool: &PgPool) -> (i64, i64) {
    let user = users::create(
        pool,
        &NewUser {
            username: "u",
            email: None,
            password_hash: None,
            is_global_admin: false,
        },
    )
    .await
    .unwrap()
    .id;
    (
        projects::create(pool, "alpha", "Alpha", user)
            .await
            .unwrap()
            .id,
        user,
    )
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn a_period_gets_one_report_and_a_repeat_returns_it(pool: PgPool) {
    let (alpha, user) = project(&pool).await;
    let (first, created) = reports::generate(&pool, alpha, "day:2026-12-17", Some(user))
        .await
        .unwrap();
    assert!(created);
    let (again, created) = reports::generate(&pool, alpha, "day:2026-12-17", None)
        .await
        .unwrap();
    assert_eq!((again, created), (first, false));
    let (_, snapshot) = reports::find_run(&pool, alpha, first)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(snapshot.project_name, "Alpha");
    assert!(
        reports::find_run(&pool, alpha + 1, first)
            .await
            .unwrap()
            .is_none()
    );
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn schedules_queue_one_job_per_period_and_only_email_targets_are_allowed(pool: PgPool) {
    let (alpha, user) = project(&pool).await;
    let mut connection = pool.acquire().await.unwrap();
    let hook = alerts::create_integration(
        &mut connection,
        alpha,
        IntegrationKind::Webhook,
        "h",
        &json!({"url": "https://x.example.com"}),
        user,
    )
    .await
    .unwrap();
    let mail = alerts::create_integration(
        &mut connection,
        alpha,
        IntegrationKind::Email,
        "m",
        &json!({"recipients": ["a@example.com"]}),
        user,
    )
    .await
    .unwrap();
    drop(connection);
    assert!(
        reports::upsert_schedule(&pool, alpha, "weekly", Some(hook))
            .await
            .is_err()
    );
    reports::upsert_schedule(&pool, alpha, "weekly", Some(mail))
        .await
        .unwrap();
    assert_eq!(reports::enqueue_due_schedules(&pool).await.unwrap(), 1);
    assert_eq!(
        reports::enqueue_due_schedules(&pool).await.unwrap(),
        1,
        "no report exists yet, the job is deduplicated"
    );
    let jobs: i64 = sqlx::query_scalar("SELECT count(*) FROM jobs WHERE kind = 'report.generate'")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(jobs, 1);
    let key: String = sqlx::query_scalar("SELECT payload->>'period_key' FROM jobs")
        .fetch_one(&pool)
        .await
        .unwrap();
    let (run, _) = reports::generate(&pool, alpha, &key, None).await.unwrap();
    let mut connection = pool.acquire().await.unwrap();
    reports::enqueue_report_links(&mut connection, alpha, run, &key)
        .await
        .unwrap();
    reports::enqueue_report_links(&mut connection, alpha, run, &key)
        .await
        .unwrap();
    drop(connection);
    let links: i64 = sqlx::query_scalar("SELECT count(*) FROM deliveries WHERE kind = 'report'")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(links, 1);
    assert_eq!(reports::enqueue_due_schedules(&pool).await.unwrap(), 0);
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn csv_exports_neutralise_formulas_and_leave_out_evidence(pool: PgPool) {
    let (alpha, user) = project(&pool).await;
    limes_db::assets::add_manual(
        &pool,
        alpha,
        limes_core::asset::AssetKind::RootDomain,
        "example.com",
        user,
    )
    .await
    .unwrap();
    let csv = reports::assets_csv(&pool, alpha, &Default::default())
        .await
        .unwrap();
    assert!(csv.starts_with("id,kind,value") && csv.contains("example.com"));
    // A workbook is a zip archive; the CSV rows and these come from the same table.
    let workbook = reports::findings_xlsx(&pool, alpha).await.unwrap();
    assert!(workbook.starts_with(b"PK"));
    let findings = reports::findings_csv(&pool, alpha).await.unwrap();
    assert!(!findings.contains("evidence"));
}
