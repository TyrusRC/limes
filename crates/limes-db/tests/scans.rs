//! Scan repository behaviour against a real Postgres (`DATABASE_URL`).

use limes_core::asset::AssetKind;
use limes_db::scans::{self, CommandLog, JobStatus, RunMode, RunStatus, RunTrigger, ScanError};
use limes_db::users::{self, NewUser};
use limes_db::{assets, projects};
use limes_jobs::{ClaimOptions, NewJob, Queue};
use sqlx::PgPool;

async fn project(pool: &PgPool, name: &str) -> (i64, i64, i64) {
    let new_user = NewUser {
        username: name,
        email: None,
        password_hash: None,
        is_global_admin: false,
    };
    let user = users::create(pool, &new_user).await.unwrap().id;
    let project = projects::create(pool, name, name, user).await.unwrap().id;
    let root = assets::add_manual(pool, project, AssetKind::RootDomain, "example.com", user)
        .await
        .unwrap()
        .id;
    (project, user, root)
}

async fn new_run(pool: &PgPool, project: i64, root: i64) -> i64 {
    let mut connection = pool.acquire().await.unwrap();
    scans::create_run(
        &mut connection,
        project,
        Some(root),
        RunMode::Asm,
        RunTrigger::Manual,
        None,
    )
    .await
    .unwrap()
}

async fn status_of(pool: &PgPool, project: i64, run: i64) -> RunStatus {
    scans::find_run(pool, project, run)
        .await
        .unwrap()
        .unwrap()
        .run_status()
}

async fn enqueue_for(pool: &PgPool, project: i64, run: i64, scan_job: i64) -> i64 {
    let mut job = NewJob::new(Queue::Scan, "stage", project);
    job.run_id = Some(run);
    job.payload = serde_json::json!({ "scan_job_id": scan_job });
    limes_jobs::enqueue(pool, &job).await.unwrap().unwrap()
}

#[test]
fn run_transition_table_refuses_illegal_moves() {
    use RunStatus::*;
    assert!(Queued.can_become(Running));
    assert!(Running.can_become(Cancelling));
    assert!(Cancelling.can_become(Cancelled));
    for terminal in [Cancelled, Succeeded, Partial, Failed] {
        for next in [
            Queued, Running, Cancelling, Cancelled, Succeeded, Partial, Failed,
        ] {
            assert!(!terminal.can_become(next), "{terminal:?} -> {next:?}");
        }
    }
    assert!(!Cancelling.can_become(Running), "a stop cannot be undone");
    assert!(!Cancelling.can_become(Succeeded));
    assert!(!Queued.can_become(Succeeded));
    assert!(!JobStatus::Succeeded.can_become(JobStatus::Running));
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn status_changes_are_checked_and_timestamped(pool: PgPool) {
    let (project, _, root) = project(&pool, "alice").await;
    let run = new_run(&pool, project, root).await;
    let mut connection = pool.acquire().await.unwrap();
    scans::set_run_status(&mut connection, project, run, RunStatus::Running, None)
        .await
        .unwrap();
    scans::set_run_status(
        &mut connection,
        project,
        run,
        RunStatus::Failed,
        Some("boom"),
    )
    .await
    .unwrap();
    let error = scans::set_run_status(&mut connection, project, run, RunStatus::Running, None)
        .await
        .unwrap_err();
    assert!(matches!(
        error,
        ScanError::IllegalTransition {
            from: "failed",
            to: "running"
        }
    ));
    let found = scans::find_run(&pool, project, run).await.unwrap().unwrap();
    assert!(found.started_at.is_some() && found.finished_at.is_some());
    assert_eq!(found.error.as_deref(), Some("boom"));
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn runs_are_project_scoped(pool: PgPool) {
    let (project_a, _, root_a) = project(&pool, "alice").await;
    let (project_b, _, root_b) = project(&pool, "bob").await;
    let run_a = new_run(&pool, project_a, root_a).await;
    // The composite foreign key refuses another project's asset as the root.
    let mut connection = pool.acquire().await.unwrap();
    assert!(
        scans::create_run(
            &mut connection,
            project_a,
            Some(root_b),
            RunMode::Asm,
            RunTrigger::Manual,
            None
        )
        .await
        .is_err()
    );
    assert!(
        scans::find_run(&pool, project_b, run_a)
            .await
            .unwrap()
            .is_none()
    );
    assert!(matches!(
        scans::request_stop(&pool, project_b, run_a).await,
        Err(ScanError::NotFound)
    ));
    assert!(
        scans::list_runs(&pool, project_b, i64::MAX, 10)
            .await
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        scans::list_runs(&pool, project_a, i64::MAX, 10)
            .await
            .unwrap()
            .len(),
        1
    );
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn stop_cancels_queued_jobs_and_ends_the_run_when_nothing_runs(pool: PgPool) {
    let (project, _, root) = project(&pool, "alice").await;
    let run = new_run(&pool, project, root).await;
    let mut connection = pool.acquire().await.unwrap();
    let scan_job = scans::add_scan_job(&mut connection, project, run, Some(root), "discovery")
        .await
        .unwrap();
    drop(connection);
    let queue_job = enqueue_for(&pool, project, run, scan_job).await;

    let summary = scans::request_stop(&pool, project, run).await.unwrap();
    assert_eq!((summary.cancelled_jobs, summary.signalled_jobs), (1, 0));
    assert_eq!(summary.status, RunStatus::Cancelled);
    let queue_status: String = sqlx::query_scalar("SELECT status FROM jobs WHERE id = $1")
        .bind(queue_job)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(queue_status, "cancelled");
    let jobs = scans::list_scan_jobs(&pool, project, run).await.unwrap();
    assert_eq!(jobs[0].status, "cancelled");
    // A finished run cannot be stopped again.
    assert!(matches!(
        scans::request_stop(&pool, project, run).await,
        Err(ScanError::IllegalTransition { .. })
    ));
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn stop_flags_running_jobs_and_the_run_stays_cancelling_until_they_end(pool: PgPool) {
    let (project, _, root) = project(&pool, "alice").await;
    let run = new_run(&pool, project, root).await;
    let mut connection = pool.acquire().await.unwrap();
    let scan_job = scans::add_scan_job(&mut connection, project, run, Some(root), "discovery")
        .await
        .unwrap();
    scans::set_run_status(&mut connection, project, run, RunStatus::Running, None)
        .await
        .unwrap();
    scans::set_scan_job_status(
        &mut connection,
        project,
        scan_job,
        JobStatus::Running,
        Some(1),
        None,
    )
    .await
    .unwrap();
    drop(connection);
    let queue_job = enqueue_for(&pool, project, run, scan_job).await;
    let options = ClaimOptions {
        worker_id: "w1".into(),
        batch: 1,
        lease_seconds: 60,
        per_project_cap: 4,
    };
    assert_eq!(
        limes_jobs::claim(&pool, Queue::Scan, &options)
            .await
            .unwrap()
            .len(),
        1
    );

    let summary = scans::request_stop(&pool, project, run).await.unwrap();
    assert_eq!((summary.cancelled_jobs, summary.signalled_jobs), (0, 1));
    assert_eq!(summary.status, RunStatus::Cancelling);
    assert_eq!(
        limes_jobs::extend_lease(&pool, queue_job, "w1", 60)
            .await
            .unwrap(),
        limes_jobs::LeaseState::CancelRequested
    );

    // The worker acknowledges: job cancelled, then the run ends cancelled.
    let mut transaction = pool.begin().await.unwrap();
    limes_jobs::mark_cancelled(&mut *transaction, queue_job, "w1")
        .await
        .unwrap();
    scans::set_scan_job_status(
        &mut transaction,
        project,
        scan_job,
        JobStatus::Cancelled,
        None,
        None,
    )
    .await
    .unwrap();
    let ended = scans::finish_run_if_done(&mut transaction, project, run)
        .await
        .unwrap();
    transaction.commit().await.unwrap();
    assert_eq!(ended, Some(RunStatus::Cancelled));
    assert_eq!(status_of(&pool, project, run).await, RunStatus::Cancelled);
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn a_run_finishes_as_succeeded_partial_or_failed(pool: PgPool) {
    let (project, _, root) = project(&pool, "alice").await;
    let cases = [
        (
            &[JobStatus::Succeeded, JobStatus::Succeeded][..],
            RunStatus::Succeeded,
        ),
        (
            &[JobStatus::Succeeded, JobStatus::Failed][..],
            RunStatus::Partial,
        ),
        (&[JobStatus::Failed][..], RunStatus::Failed),
    ];
    for (stages, expected) in cases {
        let run = new_run(&pool, project, root).await;
        let mut connection = pool.acquire().await.unwrap();
        scans::set_run_status(&mut connection, project, run, RunStatus::Running, None)
            .await
            .unwrap();
        for (index, final_status) in stages.iter().enumerate() {
            let stage = ["discovery", "resolve"][index];
            let job = scans::add_scan_job(&mut connection, project, run, Some(root), stage)
                .await
                .unwrap();
            scans::set_scan_job_status(
                &mut connection,
                project,
                job,
                JobStatus::Running,
                Some(1),
                None,
            )
            .await
            .unwrap();
            assert_eq!(
                scans::finish_run_if_done(&mut connection, project, run)
                    .await
                    .unwrap(),
                None,
                "a running job keeps the run open"
            );
            scans::set_scan_job_status(
                &mut connection,
                project,
                job,
                *final_status,
                None,
                Some("tool failed"),
            )
            .await
            .unwrap();
        }
        let ended = scans::finish_run_if_done(&mut connection, project, run)
            .await
            .unwrap();
        assert_eq!(ended, Some(expected));
        assert_eq!(
            scans::finish_run_if_done(&mut connection, project, run)
                .await
                .unwrap(),
            None
        );
    }
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn command_logs_are_stored_and_size_capped(pool: PgPool) {
    let (project, _, root) = project(&pool, "alice").await;
    let run = new_run(&pool, project, root).await;
    let mut connection = pool.acquire().await.unwrap();
    let job = scans::add_scan_job(&mut connection, project, run, Some(root), "probe")
        .await
        .unwrap();
    let log = CommandLog {
        argv_redacted: vec!["-H".into(), "X-Key: [REDACTED]".into()],
        exit_code: Some(0),
        duration_ms: 1500,
        timed_out: false,
        cancelled: false,
        tail: "ok".into(),
    };
    scans::record_command_log(&mut connection, project, job, &log)
        .await
        .unwrap();
    let too_big = CommandLog {
        tail: "x".repeat(65_537),
        ..log.clone()
    };
    assert!(
        scans::record_command_log(&mut connection, project, job, &too_big)
            .await
            .is_err()
    );
    let stored: Vec<String> =
        sqlx::query_scalar("SELECT argv_redacted[2] FROM command_logs WHERE scan_job_id = $1")
            .bind(job)
            .fetch_all(&pool)
            .await
            .unwrap();
    assert_eq!(stored, ["X-Key: [REDACTED]"]);
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn workers_register_once_per_name(pool: PgPool) {
    let queues = vec!["scan".to_owned()];
    let first = scans::register_worker(&pool, "w", &queues, 2, "0.1")
        .await
        .unwrap();
    let second = scans::register_worker(&pool, "w", &queues, 4, "0.1")
        .await
        .unwrap();
    assert_eq!(first, second);
    scans::heartbeat_worker(&pool, "w").await.unwrap();
    let slots: i32 = sqlx::query_scalar("SELECT slots FROM workers WHERE id = $1")
        .bind(first)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(slots, 4);
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn one_run_per_root_and_only_owned_roots(pool: PgPool) {
    let (project, user, root) = project(&pool, "gamma").await;
    let mut connection = pool.acquire().await.unwrap();
    assert!(
        scans::ensure_can_start_run(&mut connection, project, root, scans::ZoneScans::Off)
            .await
            .is_ok()
    );
    let host = assets::add_manual(&pool, project, AssetKind::Hostname, "www.example.com", user)
        .await
        .unwrap()
        .id;
    assert!(matches!(
        scans::ensure_can_start_run(&mut connection, project, host, scans::ZoneScans::Off).await,
        Err(ScanError::NotScannableRoot)
    ));
    assert!(matches!(
        scans::ensure_can_start_run(&mut connection, project, i64::MAX, scans::ZoneScans::Off)
            .await,
        Err(ScanError::NotFound)
    ));
    let run = new_run(&pool, project, root).await;
    assert!(matches!(
        scans::ensure_can_start_run(&mut connection, project, root, scans::ZoneScans::Off).await,
        Err(ScanError::RunInFlight)
    ));
    // The index refuses a racing insert that slipped past the check.
    let racing = scans::create_run(
        &mut connection,
        project,
        Some(root),
        RunMode::Asm,
        RunTrigger::Manual,
        None,
    )
    .await;
    assert!(matches!(racing, Err(ScanError::RunInFlight)));
    sqlx::query("UPDATE scan_runs SET status = 'cancelled' WHERE id = $1")
        .bind(run)
        .execute(&pool)
        .await
        .unwrap();
    assert!(
        scans::ensure_can_start_run(&mut connection, project, root, scans::ZoneScans::Off)
            .await
            .is_ok()
    );
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn an_authorised_host_outside_the_roots_is_a_target_of_its_own(pool: PgPool) {
    let (project, user, _) = project(&pool, "delta").await;
    let mut connection = pool.acquire().await.unwrap();
    let add = |value: &'static str, may_test: bool| {
        let pool = pool.clone();
        async move {
            assets::add_target(&pool, project, AssetKind::Hostname, value, user, may_test)
                .await
                .unwrap()
                .asset
                .id
        }
    };
    let demo = add("demo.vercel.app", true).await;
    let waiting = add("other.vercel.app", false).await;
    add("www.example.com", true).await;
    assert!(
        scans::ensure_can_start_run(&mut connection, project, demo, scans::ZoneScans::Off)
            .await
            .is_ok()
    );
    assert!(matches!(
        scans::ensure_can_start_run(&mut connection, project, waiting, scans::ZoneScans::Off).await,
        Err(ScanError::NotScannableRoot)
    ));
    let targets: Vec<i64> = scans::standalone_targets(&pool, project, 10)
        .await
        .unwrap()
        .into_iter()
        .map(|asset| asset.id)
        .collect();
    assert_eq!(targets, [demo]);
    for (value, web_only) in [
        ("www.example.com", false),
        ("example.com", false),
        ("evilexample.com", true),
        ("demo.vercel.app", true),
    ] {
        assert_eq!(
            scans::is_web_only(&mut connection, project, value)
                .await
                .unwrap(),
            web_only,
            "{value}"
        );
    }
}
