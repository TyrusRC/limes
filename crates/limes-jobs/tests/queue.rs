//! Behavioural tests of the queue against a real Postgres (`DATABASE_URL`); each test gets its own database.

use limes_jobs::{
    ClaimOptions, FailureKind, LeaseState, NewJob, Queue, cancel_run, claim, claim_kinds, complete,
    enqueue, extend_lease, fail, listen, reap,
};
use sqlx::PgPool;
use std::collections::HashSet;
use std::time::Duration;

fn options(worker: &str, batch: i64, cap: i64) -> ClaimOptions {
    ClaimOptions {
        worker_id: worker.to_owned(),
        batch,
        lease_seconds: 60,
        per_project_cap: cap,
    }
}

async fn status_of(pool: &PgPool, id: i64) -> String {
    sqlx::query_scalar("SELECT status FROM jobs WHERE id = $1")
        .bind(id)
        .fetch_one(pool)
        .await
        .unwrap()
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn higher_priority_runs_first_and_delayed_jobs_wait(pool: PgPool) {
    let mut low = NewJob::new(Queue::Scan, "low", 1);
    low.priority = 0;
    let mut high = NewJob::new(Queue::Scan, "high", 1);
    high.priority = 10;
    let mut later = NewJob::new(Queue::Scan, "later", 1);
    later.priority = 100;
    later.delay_seconds = 3600;
    for job in [&low, &high, &later] {
        enqueue(&pool, job).await.unwrap();
    }

    let claimed = claim(&pool, Queue::Scan, &options("w1", 10, 100))
        .await
        .unwrap();

    assert_eq!(
        claimed
            .iter()
            .map(|job| job.kind.as_str())
            .collect::<Vec<_>>(),
        ["high", "low"]
    );
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn a_dedupe_key_allows_one_active_job_and_is_free_again_after_completion(pool: PgPool) {
    let mut job = NewJob::new(Queue::Io, "check", 1);
    job.dedupe_key = Some("check:asset:7".into());

    let first = enqueue(&pool, &job).await.unwrap();
    assert!(first.is_some());
    assert_eq!(enqueue(&pool, &job).await.unwrap(), None);

    let claimed = claim(&pool, Queue::Io, &options("w1", 1, 10))
        .await
        .unwrap();
    assert_eq!(
        enqueue(&pool, &job).await.unwrap(),
        None,
        "a running job still holds the key"
    );

    assert!(complete(&pool, claimed[0].id, "w1").await.unwrap());
    assert!(enqueue(&pool, &job).await.unwrap().is_some());
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn enqueue_shares_the_callers_transaction(pool: PgPool) {
    let mut rolled_back = pool.begin().await.unwrap();
    enqueue(&mut *rolled_back, &NewJob::new(Queue::Scan, "ghost", 1))
        .await
        .unwrap();
    rolled_back.rollback().await.unwrap();

    let mut committed = pool.begin().await.unwrap();
    enqueue(&mut *committed, &NewJob::new(Queue::Scan, "real", 1))
        .await
        .unwrap();
    committed.commit().await.unwrap();

    let kinds: Vec<String> = sqlx::query_scalar("SELECT kind FROM jobs")
        .fetch_all(&pool)
        .await
        .unwrap();
    assert_eq!(kinds, ["real"]);
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn concurrent_claimers_get_every_job_exactly_once(pool: PgPool) {
    const JOBS: i64 = 200;
    for index in 0..JOBS {
        enqueue(&pool, &NewJob::new(Queue::Scan, "scan", index % 7))
            .await
            .unwrap();
    }

    let mut workers = Vec::new();
    for worker in 0..8 {
        let pool = pool.clone();
        workers.push(tokio::spawn(async move {
            let mut mine = Vec::new();
            loop {
                let batch = claim(
                    &pool,
                    Queue::Scan,
                    &options(&format!("w{worker}"), 5, 1_000),
                )
                .await
                .unwrap();
                if batch.is_empty() {
                    return mine;
                }
                mine.extend(batch.into_iter().map(|job| job.id));
            }
        }));
    }
    let mut all = Vec::new();
    for worker in workers {
        all.extend(worker.await.unwrap());
    }

    assert_eq!(all.len() as i64, JOBS, "no job lost");
    assert_eq!(
        all.iter().collect::<HashSet<_>>().len() as i64,
        JOBS,
        "no job claimed twice"
    );
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn the_per_project_cap_holds_even_with_concurrent_claimers(pool: PgPool) {
    for project in [1, 2] {
        for _ in 0..10 {
            enqueue(&pool, &NewJob::new(Queue::Scan, "scan", project))
                .await
                .unwrap();
        }
    }

    let mut workers = Vec::new();
    for worker in 0..6 {
        let pool = pool.clone();
        workers.push(tokio::spawn(async move {
            claim(&pool, Queue::Scan, &options(&format!("w{worker}"), 20, 3))
                .await
                .unwrap()
        }));
    }
    let mut claimed = Vec::new();
    for worker in workers {
        claimed.extend(worker.await.unwrap());
    }

    for project in [1, 2] {
        let count = claimed
            .iter()
            .filter(|job| job.project_id == project)
            .count();
        assert_eq!(count, 3, "project {project}");
    }
    assert!(
        claim(&pool, Queue::Scan, &options("w9", 5, 3))
            .await
            .unwrap()
            .is_empty(),
        "cap reached"
    );
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn a_slot_frees_up_when_a_job_finishes(pool: PgPool) {
    for _ in 0..4 {
        enqueue(&pool, &NewJob::new(Queue::Scan, "scan", 1))
            .await
            .unwrap();
    }
    let first = claim(&pool, Queue::Scan, &options("w1", 10, 2))
        .await
        .unwrap();
    assert_eq!(first.len(), 2);

    assert!(complete(&pool, first[0].id, "w1").await.unwrap());

    let next = claim(&pool, Queue::Scan, &options("w2", 10, 2))
        .await
        .unwrap();
    assert_eq!(next.len(), 1);
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn an_expired_lease_requeues_the_job_then_kills_it_when_attempts_run_out(pool: PgPool) {
    let mut job = NewJob::new(Queue::Scan, "scan", 1);
    job.max_attempts = 2;
    let id = enqueue(&pool, &job).await.unwrap().unwrap();

    for expected in ["queued", "dead"] {
        claim(&pool, Queue::Scan, &options("w1", 1, 10))
            .await
            .unwrap();
        sqlx::query("UPDATE jobs SET lease_until = now() - interval '1 second' WHERE id = $1")
            .bind(id)
            .execute(&pool)
            .await
            .unwrap();
        assert_eq!(reap(&pool).await.unwrap(), 1);
        assert_eq!(status_of(&pool, id).await, expected);
    }
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn only_the_lease_holder_can_extend_complete_or_fail(pool: PgPool) {
    let id = enqueue(&pool, &NewJob::new(Queue::Scan, "scan", 1))
        .await
        .unwrap()
        .unwrap();
    claim(&pool, Queue::Scan, &options("w1", 1, 10))
        .await
        .unwrap();

    assert_eq!(
        extend_lease(&pool, id, "w1", 60).await.unwrap(),
        LeaseState::Extended
    );
    assert_eq!(
        extend_lease(&pool, id, "intruder", 60).await.unwrap(),
        LeaseState::Lost
    );
    assert!(!complete(&pool, id, "intruder").await.unwrap());
    assert!(
        !fail(&pool, id, "intruder", "x", FailureKind::Permanent)
            .await
            .unwrap()
    );
    assert!(complete(&pool, id, "w1").await.unwrap());
    assert_eq!(
        extend_lease(&pool, id, "w1", 60).await.unwrap(),
        LeaseState::Lost,
        "finished jobs have no lease"
    );
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn stop_cancels_queued_jobs_and_tells_running_ones(pool: PgPool) {
    let mut in_run = NewJob::new(Queue::Scan, "scan", 1);
    in_run.run_id = Some(42);
    let running = enqueue(&pool, &in_run).await.unwrap().unwrap();
    claim(&pool, Queue::Scan, &options("w1", 1, 10))
        .await
        .unwrap();
    let queued = enqueue(&pool, &in_run).await.unwrap().unwrap();
    let mut other_run = NewJob::new(Queue::Scan, "scan", 1);
    other_run.run_id = Some(43);
    let untouched = enqueue(&pool, &other_run).await.unwrap().unwrap();

    assert_eq!(cancel_run(&pool, 42).await.unwrap(), (1, 1));

    assert_eq!(status_of(&pool, queued).await, "cancelled");
    assert_eq!(status_of(&pool, untouched).await, "queued");
    assert_eq!(
        extend_lease(&pool, running, "w1", 60).await.unwrap(),
        LeaseState::CancelRequested
    );
    sqlx::query("UPDATE jobs SET lease_until = now() - interval '1 second' WHERE id = $1")
        .bind(running)
        .execute(&pool)
        .await
        .unwrap();
    reap(&pool).await.unwrap();
    assert_eq!(
        status_of(&pool, running).await,
        "cancelled",
        "a flagged job whose worker vanished is not retried"
    );
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn failures_retry_with_backoff_or_end_by_kind(pool: PgPool) {
    let mut job = NewJob::new(Queue::Io, "intel", 1);
    job.max_attempts = 2;
    let transient = enqueue(&pool, &job).await.unwrap().unwrap();
    let permanent = enqueue(&pool, &job).await.unwrap().unwrap();
    claim(&pool, Queue::Io, &options("w1", 2, 10))
        .await
        .unwrap();

    assert!(
        fail(&pool, transient, "w1", "timeout", FailureKind::Transient)
            .await
            .unwrap()
    );
    assert!(
        fail(&pool, permanent, "w1", "bad input", FailureKind::Permanent)
            .await
            .unwrap()
    );

    assert_eq!(status_of(&pool, transient).await, "queued");
    assert_eq!(status_of(&pool, permanent).await, "failed");
    assert!(
        claim(&pool, Queue::Io, &options("w1", 5, 10))
            .await
            .unwrap()
            .is_empty(),
        "backoff delays the retry"
    );

    sqlx::query("UPDATE jobs SET run_at = now() WHERE id = $1")
        .bind(transient)
        .execute(&pool)
        .await
        .unwrap();
    claim(&pool, Queue::Io, &options("w1", 5, 10))
        .await
        .unwrap();
    assert!(
        fail(&pool, transient, "w1", "timeout", FailureKind::Transient)
            .await
            .unwrap()
    );
    assert_eq!(
        status_of(&pool, transient).await,
        "dead",
        "attempts exhausted"
    );
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn committing_an_enqueue_wakes_a_listening_worker(pool: PgPool) {
    let mut listener = listen(&pool).await.unwrap();

    enqueue(&pool, &NewJob::new(Queue::Scan, "scan", 1))
        .await
        .unwrap();

    let notification = tokio::time::timeout(Duration::from_secs(5), listener.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(notification.payload(), "scan");
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn queues_do_not_share_jobs(pool: PgPool) {
    enqueue(&pool, &NewJob::new(Queue::Io, "intel", 1))
        .await
        .unwrap();
    assert!(
        claim(&pool, Queue::Scan, &options("w1", 5, 10))
            .await
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        claim(&pool, Queue::Io, &options("w1", 5, 10))
            .await
            .unwrap()
            .len(),
        1
    );
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn a_claim_by_kind_leaves_the_other_jobs_of_the_queue_alone(pool: PgPool) {
    let theirs = enqueue(&pool, &NewJob::new(Queue::Io, "monitor.ct", 1))
        .await
        .unwrap()
        .unwrap();
    enqueue(&pool, &NewJob::new(Queue::Io, "alert.deliver", 1))
        .await
        .unwrap();

    let claimed = claim_kinds(
        &pool,
        Queue::Io,
        &["alert.deliver"],
        &options("w1", 10, 100),
    )
    .await
    .unwrap();

    assert_eq!(claimed.len(), 1);
    assert_eq!(claimed[0].kind, "alert.deliver");
    assert_eq!(status_of(&pool, theirs).await, "queued");
}
