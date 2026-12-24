use limes_db::{scans, system};
use sqlx::PgPool;

#[sqlx::test]
async fn workers_and_the_queue_are_reported(pool: PgPool) {
    assert!(system::workers(&pool).await.unwrap().is_empty());
    assert!(!system::has_online_worker(&pool).await.unwrap());
    assert!(system::job_counts(&pool).await.unwrap().is_empty());
    assert!(system::failed_jobs(&pool).await.unwrap().is_empty());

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

    assert!(system::has_online_worker(&pool).await.unwrap());
    let workers = system::workers(&pool).await.unwrap();
    assert!(workers[0].online && workers[0].queues == "scan, io");
    assert_eq!(system::job_counts(&pool).await.unwrap()[0].count, 1);
    assert_eq!(
        system::failed_jobs(&pool).await.unwrap()[0].error.len(),
        300
    );

    sqlx::query("UPDATE workers SET last_heartbeat_at = now() - interval '5 minutes'")
        .execute(&pool)
        .await
        .unwrap();
    assert!(!system::workers(&pool).await.unwrap()[0].online);
    assert!(!system::has_online_worker(&pool).await.unwrap());

    // A job that failed at once is listed like one that used up its attempts.
    sqlx::query(
        "INSERT INTO jobs (queue, kind, project_id, status, last_error, finished_at)
         VALUES ('io', 'monitor.ct', 1, 'failed', 'unknown_job', now())",
    )
    .execute(&pool)
    .await
    .unwrap();
    let failed = system::failed_jobs(&pool).await.unwrap();
    assert_eq!(
        (
            failed.len(),
            failed[0].status.as_str(),
            failed[0].error.as_str()
        ),
        (2, "failed", "unknown_job")
    );
}

#[sqlx::test]
async fn failed_jobs_are_queued_again_only_when_that_can_help(pool: PgPool) {
    sqlx::query(
        "INSERT INTO jobs (queue, kind, project_id, status, attempts, last_error, dedupe_key)
         VALUES ('io', 'monitor.ct', 1, 'dead', 3, 'x', 'ct:1'),
                ('io', 'monitor.ct', 1, 'queued', 0, NULL, 'ct:2'),
                ('io', 'monitor.ct', 1, 'failed', 1, 'x', 'ct:2'),
                ('scan', 'stage.probe', 1, 'dead', 3, 'x', NULL),
                ('io', 'notify.deliver', 1, 'failed', 1, 'x', NULL)",
    )
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query("UPDATE jobs SET finished_at = now() WHERE status IN ('failed', 'dead')")
        .execute(&pool)
        .await
        .unwrap();
    let mut connection = pool.acquire().await.unwrap();
    let id = |key: &str| {
        let sql = format!("SELECT id FROM jobs WHERE {key}");
        let pool = pool.clone();
        async move {
            sqlx::query_scalar::<_, i64>(sqlx::AssertSqlSafe(sql))
                .fetch_one(&pool)
                .await
                .unwrap()
        }
    };
    let dead = id("dedupe_key = 'ct:1'").await;
    assert!(system::requeue_job(&mut connection, dead).await.unwrap());
    let state: (String, i32) = sqlx::query_as("SELECT status, attempts FROM jobs WHERE id = $1")
        .bind(dead)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(state, ("queued".into(), 0));
    // Not dead any more; already queued under the same key; a scan step; a delivery that is gone.
    for refused in [
        dead,
        id("dedupe_key = 'ct:2' AND status = 'failed'").await,
        id("kind = 'stage.probe'").await,
        id("kind = 'notify.deliver'").await,
    ] {
        assert!(!system::requeue_job(&mut connection, refused).await.unwrap());
    }
}

#[sqlx::test]
async fn a_worker_reports_its_state_jobs_and_failures(pool: PgPool) {
    let id = scans::register_worker(&pool, "w1", &["scan".into()], 2, "0.1.0")
        .await
        .unwrap();
    sqlx::query("INSERT INTO projects (name, slug) VALUES ('Alpha', 'alpha')")
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO jobs (queue, kind, project_id, status, worker_id, claimed_by, lease_until, finished_at)
         SELECT 'scan', kind, p.id, status, worker, claimed, now(), ended
         FROM projects p, (VALUES
             ('stage.probe', 'running', 'w1', 'w1', NULL::timestamptz),
             ('stage.dast', 'dead', NULL, 'w1', now()),
             ('stage.crawl', 'failed', NULL, 'w1', now() - interval '8 days'),
             ('stage.dns', 'failed', NULL, 'w2', now())) AS j (kind, status, worker, claimed, ended)",
    )
    .execute(&pool)
    .await
    .unwrap();

    let worker = system::worker_statuses(&pool, Some(id))
        .await
        .unwrap()
        .remove(0);
    assert_eq!(
        (worker.state.as_str(), worker.running, worker.failed),
        ("online", 1, 1)
    );
    let running = system::worker_running_jobs(&pool, "w1", None)
        .await
        .unwrap();
    assert_eq!(running[0].project, "alpha");
    // Someone who is not a member is not told which project it is.
    let failed = system::worker_failed_jobs(&pool, "w1", Some(1))
        .await
        .unwrap();
    assert_eq!(
        (
            failed.len(),
            failed[0].kind.as_str(),
            failed[0].project.as_str()
        ),
        (1, "stage.dast", "")
    );

    for (age, state) in [(45, "stale"), (90, "offline")] {
        sqlx::query("UPDATE workers SET last_heartbeat_at = now() - make_interval(secs => $1)")
            .bind(f64::from(age))
            .execute(&pool)
            .await
            .unwrap();
        assert_eq!(
            system::worker_statuses(&pool, None).await.unwrap()[0].state,
            state
        );
    }
}
