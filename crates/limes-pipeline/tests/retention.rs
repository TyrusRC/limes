//! The daily retention job: queued about once a day, run by a worker, and it removes only expired rows.

mod support;

use limes_pipeline::{RETENTION_JOB_KIND, enqueue_retention_sweep};
use sqlx::PgPool;
use support::{FakeResolver, Lab};

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn the_sweep_is_queued_once_a_day_and_a_worker_runs_it(pool: PgPool) {
    let lab = Lab::new(pool).await;
    sqlx::query(
        "INSERT INTO change_events (project_id, kind, severity, title, created_at)
         VALUES ($1, 'finding.new', 3, 'old', now() - interval '401 days'),
                ($1, 'finding.new', 3, 'fresh', now() - interval '1 day')",
    )
    .bind(lab.project)
    .execute(&lab.pool)
    .await
    .unwrap();

    assert!(enqueue_retention_sweep(&lab.pool).await.unwrap().is_some());
    assert!(
        enqueue_retention_sweep(&lab.pool).await.unwrap().is_none(),
        "one queued job at a time"
    );

    let worker = lab.worker(FakeResolver::public());
    assert!(worker.claim_and_process_one().await.unwrap());
    let titles: Vec<String> = sqlx::query_scalar("SELECT title FROM change_events")
        .fetch_all(&lab.pool)
        .await
        .unwrap();
    assert_eq!(titles, ["fresh"]);
    let status: String = sqlx::query_scalar("SELECT status FROM jobs WHERE kind = $1")
        .bind(RETENTION_JOB_KIND)
        .fetch_one(&lab.pool)
        .await
        .unwrap();
    assert_eq!(status, "done");

    // Done does not mean due again: nothing is queued until a day has passed.
    assert!(enqueue_retention_sweep(&lab.pool).await.unwrap().is_none());
    sqlx::query("UPDATE jobs SET created_at = now() - interval '25 hours' WHERE kind = $1")
        .bind(RETENTION_JOB_KIND)
        .execute(&lab.pool)
        .await
        .unwrap();
    assert!(enqueue_retention_sweep(&lab.pool).await.unwrap().is_some());
    assert!(worker.claim_and_process_one().await.unwrap());
    let titles: i64 = sqlx::query_scalar("SELECT count(*) FROM change_events")
        .fetch_one(&lab.pool)
        .await
        .unwrap();
    assert_eq!(titles, 1, "the second sweep changes nothing");
}
