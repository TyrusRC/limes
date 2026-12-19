//! Retention: old rows go class by class, fresh and kept rows stay, projects are treated alike and the sweep can be
//! repeated.

use limes_core::asset::AssetKind;
use limes_db::alerts::{self, IntegrationKind, NewRule};
use limes_db::retention::{self, BATCH_SIZE};
use limes_db::users::{self, NewUser};
use limes_db::{assets, projects};
use sqlx::PgPool;
use std::time::SystemTime;

struct Seed {
    project: i64,
    user: i64,
    asset: i64,
    run: i64,
    job: i64,
}

async fn seed_project(pool: &PgPool, name: &str) -> Seed {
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
    let project = projects::create(pool, name, name, user).await.unwrap().id;
    let asset = assets::add_manual(
        pool,
        project,
        AssetKind::RootDomain,
        &format!("{name}.example"),
        user,
    )
    .await
    .unwrap()
    .id;
    let run: i64 = sqlx::query_scalar(
        "INSERT INTO scan_runs (project_id, root_asset_id, mode, status, trigger)
         VALUES ($1, $2, 'asm', 'succeeded', 'manual') RETURNING id",
    )
    .bind(project)
    .bind(asset)
    .fetch_one(pool)
    .await
    .unwrap();
    let job: i64 = sqlx::query_scalar(
        "INSERT INTO scan_jobs (project_id, run_id, asset_id, stage, status)
         VALUES ($1, $2, $3, 'discovery', 'succeeded') RETURNING id",
    )
    .bind(project)
    .bind(run)
    .bind(asset)
    .fetch_one(pool)
    .await
    .unwrap();
    Seed {
        project,
        user,
        asset,
        run,
        job,
    }
}

/// One old and one fresh row of every time-based class for the project.
async fn seed_rows(pool: &PgPool, seed: &Seed, tag: &str) {
    sqlx::query(
        "INSERT INTO finding_definitions (id, source, category, title, default_severity)
         VALUES ('test.def', 'check', 'website', 'Test', 2) ON CONFLICT DO NOTHING",
    )
    .execute(pool)
    .await
    .unwrap();
    for (index, age) in [("old", 181), ("fresh", 5)] {
        let finding: i64 = sqlx::query_scalar(
            "INSERT INTO findings (project_id, asset_id, definition_id, location, fingerprint, severity, confidence)
             VALUES ($1, $2, 'test.def', $3, sha256(convert_to($3, 'UTF8')), 2, 'likely') RETURNING id",
        )
        .bind(seed.project)
        .bind(seed.asset)
        .bind(format!("{tag}-{index}"))
        .fetch_one(pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO finding_sightings (project_id, finding_id, run_id, seen_at, evidence_hash)
             VALUES ($1, $2, $3, now() - make_interval(days => $4), sha256('x'::bytea))",
        )
        .bind(seed.project)
        .bind(finding)
        .bind(seed.run)
        .bind(age)
        .execute(pool)
        .await
        .unwrap();
    }
    for (title, age) in [("old", 401), ("fresh", 5), ("edge-399", 399)] {
        sqlx::query(
            "INSERT INTO change_events (project_id, kind, severity, title, created_at)
             VALUES ($1, 'finding.new', 3, $2, now() - make_interval(days => $3))",
        )
        .bind(seed.project)
        .bind(format!("{tag}-{title}"))
        .bind(age)
        .execute(pool)
        .await
        .unwrap();
    }
    for age in [91, 5] {
        sqlx::query(
            "INSERT INTO command_logs (project_id, scan_job_id, argv_redacted, duration_ms, tail, started_at)
             VALUES ($1, $2, ARRAY['tool'], 1, $3, now() - make_interval(days => $4))",
        )
        .bind(seed.project)
        .bind(seed.job)
        .bind(format!("{tag}-{age}"))
        .bind(age)
        .execute(pool)
        .await
        .unwrap();
    }
    for (age, key) in [(731, "old"), (30, "fresh")] {
        sqlx::query(
            "INSERT INTO asset_fact_history (project_id, asset_id, kind, key, value, valid_from, valid_to, source)
             VALUES ($1, $2, 'dns', $3, '{}', now() - make_interval(days => $4 + 10), now() - make_interval(days => $4), 'test')",
        )
        .bind(seed.project)
        .bind(seed.asset)
        .bind(format!("{tag}-{key}"))
        .bind(age)
        .execute(pool)
        .await
        .unwrap();
    }
    for (age, key) in [(401, "old"), (10, "fresh")] {
        sqlx::query(
            "INSERT INTO report_runs (project_id, period_key, snapshot, generated_at)
             VALUES ($1, $2, '{}', now() - make_interval(days => $3))",
        )
        .bind(seed.project)
        .bind(format!("{tag}:{key}"))
        .bind(age)
        .execute(pool)
        .await
        .unwrap();
    }
    for (action, age) in [
        ("mcp.list_findings", 91),
        ("api.list_assets", 100),
        ("mcp.list_findings", 60),
        ("login_success", 2000),
        ("api_token_created", 2000),
        ("project_member_added", 2000),
    ] {
        sqlx::query(
            "INSERT INTO audit_events (at, actor_user_id, project_id, action, target)
             VALUES (now() - make_interval(days => $1), $2, $3, $4, $5)",
        )
        .bind(age)
        .bind(seed.user)
        .bind(seed.project)
        .bind(action)
        .bind(format!("{tag}-{age}"))
        .execute(pool)
        .await
        .unwrap();
    }
}

async fn count(pool: &PgPool, sql: &'static str, project: i64) -> i64 {
    sqlx::query_scalar(sql)
        .bind(project)
        .fetch_one(pool)
        .await
        .unwrap()
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn old_rows_go_and_fresh_and_kept_rows_stay_in_every_project(pool: PgPool) {
    let alpha = seed_project(&pool, "alpha").await;
    let beta = seed_project(&pool, "beta").await;
    seed_rows(&pool, &alpha, "alpha").await;
    seed_rows(&pool, &beta, "beta").await;

    let report = retention::sweep(&pool, SystemTime::now()).await.unwrap();
    let deleted = |class: &str| {
        report
            .deleted
            .iter()
            .find(|(name, _)| *name == class)
            .unwrap()
            .1
    };
    // One old row per class per project.
    for class in [
        "finding_sightings",
        "change_events",
        "command_logs",
        "call_audit",
        "asset_fact_history",
        "report_runs",
    ] {
        let expected = if class == "call_audit" { 4 } else { 2 };
        assert_eq!(deleted(class), expected, "{class}");
    }

    for project in [alpha.project, beta.project] {
        assert_eq!(
            count(
                &pool,
                "SELECT count(*) FROM finding_sightings WHERE project_id = $1",
                project
            )
            .await,
            1
        );
        assert_eq!(
            count(
                &pool,
                "SELECT count(*) FROM change_events WHERE project_id = $1",
                project
            )
            .await,
            2,
            "fresh and 399-day-old events stay"
        );
        assert_eq!(
            count(
                &pool,
                "SELECT count(*) FROM command_logs WHERE project_id = $1",
                project
            )
            .await,
            1
        );
        assert_eq!(
            count(
                &pool,
                "SELECT count(*) FROM asset_fact_history WHERE project_id = $1",
                project
            )
            .await,
            1
        );
        assert_eq!(
            count(
                &pool,
                "SELECT count(*) FROM report_runs WHERE project_id = $1",
                project
            )
            .await,
            1
        );
        // Call records older than 90 days go; access changes and sign-ins stay however old; a 60-day call stays.
        let kept: Vec<String> = sqlx::query_scalar(
            "SELECT action FROM audit_events WHERE project_id = $1 ORDER BY action",
        )
        .bind(project)
        .fetch_all(&pool)
        .await
        .unwrap();
        assert_eq!(
            kept,
            [
                "api_token_created",
                "login_success",
                "mcp.list_findings",
                "project_member_added"
            ]
        );
    }

    // A second sweep finds nothing: the sweep is idempotent.
    let again = retention::sweep(&pool, SystemTime::now()).await.unwrap();
    assert_eq!(again.total(), 0);
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn the_database_refuses_to_delete_access_changes_or_recent_call_records(pool: PgPool) {
    let alpha = seed_project(&pool, "alpha").await;
    seed_rows(&pool, &alpha, "alpha").await;
    for statement in [
        "DELETE FROM audit_events WHERE action = 'login_success'",
        "DELETE FROM audit_events WHERE action = 'project_member_added'",
        // A call record younger than the 30-day floor cannot be deleted even though it matches the class.
        "INSERT INTO audit_events (action, target) VALUES ('mcp.recent', 'x'); DELETE FROM audit_events WHERE action = 'mcp.recent'",
        "UPDATE audit_events SET target = 'changed' WHERE action = 'mcp.list_findings'",
        "TRUNCATE audit_events",
    ] {
        let mut statements = statement.split("; ");
        let mut result = Ok(());
        for single in &mut statements {
            result = sqlx::query(sqlx::AssertSqlSafe(single.to_owned()))
                .execute(&pool)
                .await
                .map(|_| ());
        }
        assert!(result.is_err(), "{statement}");
    }
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn expired_sessions_and_sent_deliveries_and_cascades(pool: PgPool) {
    let alpha = seed_project(&pool, "alpha").await;
    let beta = seed_project(&pool, "beta").await;

    // Sessions: only the expired go.
    sqlx::query(
        "INSERT INTO sessions (id_hash, csrf_token, expires_at)
         SELECT sha256(convert_to(i::text, 'UTF8')), 'c', now() + CASE WHEN i % 2 = 0 THEN interval '-1 hour' ELSE interval '1 hour' END
         FROM generate_series(1, 20) AS i",
    )
    .execute(&pool)
    .await
    .unwrap();

    // Events with an in-app notification and a delivery each; the notification and delivery follow their event.
    let mut connection = pool.acquire().await.unwrap();
    for seed in [&alpha, &beta] {
        let integration = alerts::create_integration(
            &mut connection,
            seed.project,
            IntegrationKind::Email,
            "mail",
            &serde_json::json!({"recipients": ["ops@example.com"]}),
            seed.user,
        )
        .await
        .unwrap();
        let none: Vec<String> = vec![];
        for integration_id in [None, Some(integration)] {
            alerts::create_rule(
                &pool,
                seed.project,
                &NewRule {
                    name: if integration_id.is_some() {
                        "mail"
                    } else {
                        "in-app"
                    },
                    min_severity: 0,
                    event_kinds: &none,
                    integration_id,
                    digest_mode: "immediate",
                },
                seed.user,
            )
            .await
            .unwrap();
        }
    }
    drop(connection);
    for seed in [&alpha, &beta] {
        for title in ["old", "fresh"] {
            sqlx::query("INSERT INTO change_events (project_id, kind, severity, title) VALUES ($1, 'finding.new', 3, $2)")
                .bind(seed.project)
                .bind(title)
                .execute(&pool)
                .await
                .unwrap();
        }
    }
    // Age alpha's "old" event; beta's identical event stays.
    sqlx::query("UPDATE change_events SET created_at = now() - interval '401 days' WHERE project_id = $1 AND title = 'old'")
        .bind(alpha.project)
        .execute(&pool)
        .await
        .unwrap();
    // Deliveries: sent long ago, sent just now, and still pending.
    sqlx::query("UPDATE deliveries SET status = 'sent', sent_at = now() - interval '31 days' WHERE project_id = $1 AND event_id IN (SELECT id FROM change_events WHERE title = 'fresh')")
        .bind(beta.project)
        .execute(&pool)
        .await
        .unwrap();

    let report = retention::sweep(&pool, SystemTime::now()).await.unwrap();
    let removed = |class: &str| report.deleted.iter().find(|(n, _)| *n == class).unwrap().1;
    assert_eq!(removed("expired_sessions"), 10);
    assert_eq!(removed("sent_deliveries"), 1);
    assert_eq!(removed("change_events"), 1);

    let sessions: i64 = sqlx::query_scalar("SELECT count(*) FROM sessions")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(sessions, 10);
    // Alpha lost its old event, its notification and its delivery; beta's identical rows are untouched.
    for (project, notifications, deliveries) in [(alpha.project, 1, 1), (beta.project, 2, 1)] {
        let events: Vec<String> = sqlx::query_scalar(
            "SELECT title FROM change_events WHERE project_id = $1 ORDER BY title",
        )
        .bind(project)
        .fetch_all(&pool)
        .await
        .unwrap();
        assert_eq!(events.len() as i64, notifications, "{events:?}");
        assert_eq!(
            count(
                &pool,
                "SELECT count(*) FROM in_app_notifications WHERE project_id = $1",
                project
            )
            .await,
            notifications
        );
        assert_eq!(
            count(
                &pool,
                "SELECT count(*) FROM deliveries WHERE project_id = $1",
                project
            )
            .await,
            deliveries
        );
    }
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn large_classes_are_deleted_in_batches(pool: PgPool) {
    let rows = BATCH_SIZE * 2 + 17;
    sqlx::query(
        "INSERT INTO sessions (id_hash, csrf_token, expires_at)
         SELECT sha256(convert_to(i::text, 'UTF8')), 'c', now() - interval '1 day' FROM generate_series(1, $1::bigint) AS i",
    )
    .bind(rows)
    .execute(&pool)
    .await
    .unwrap();
    let report = retention::sweep(&pool, SystemTime::now()).await.unwrap();
    let removed = report
        .deleted
        .iter()
        .find(|(name, _)| *name == "expired_sessions")
        .unwrap()
        .1;
    assert_eq!(removed, rows as u64);
    assert_eq!(
        retention::sweep(&pool, SystemTime::now())
            .await
            .unwrap()
            .total(),
        0
    );
}
