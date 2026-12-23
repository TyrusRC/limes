use limes_db::{scans, system};
use sqlx::PgPool;

#[sqlx::test]
async fn workers_and_the_queue_are_reported(pool: PgPool) {
    assert!(system::workers(&pool).await.unwrap().is_empty());
    assert!(system::job_counts(&pool).await.unwrap().is_empty());
    assert!(system::dead_jobs(&pool).await.unwrap().is_empty());

    scans::register_worker(&pool, "w1", &["scan".into(), "io".into()], 2, "0.1.0")
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO jobs (queue, kind, project_id, status, last_error)
         VALUES ('scan', 'probe', 1, 'dead', repeat('x', 1000))",
    )
    .execute(&pool)
    .await
    .unwrap();

    let workers = system::workers(&pool).await.unwrap();
    assert!(workers[0].online && workers[0].queues == "scan, io");
    assert_eq!(system::job_counts(&pool).await.unwrap()[0].count, 1);
    assert_eq!(system::dead_jobs(&pool).await.unwrap()[0].error.len(), 300);

    sqlx::query("UPDATE workers SET last_heartbeat_at = now() - interval '5 minutes'")
        .execute(&pool)
        .await
        .unwrap();
    assert!(!system::workers(&pool).await.unwrap()[0].online);
}
