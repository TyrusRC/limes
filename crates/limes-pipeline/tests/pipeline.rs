//! The scan pipeline against a real Postgres (`DATABASE_URL`) and fake scanner tools that print the fixtures of
//! `limes-scanners`. No real scanner is needed or run.

mod support;

use limes_core::scan_level::ScanProfile;
use limes_db::scans::{self, RunMode};
use limes_db::{assets, scans as scan_repo};
use limes_pipeline::{DatabaseFindingSink, LoggingFindingSink, NoIdentity, SchedulerOptions};
use sqlx::PgPool;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};
use support::{
    CollectingSink, FakeResolver, Lab, PUBLIC_IP, StaticIdentity, is_alive, read_pid, wait_until,
};
use tokio_util::sync::CancellationToken;

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn an_asm_run_discovers_resolves_scans_probes_and_checks(pool: PgPool) {
    let lab = Lab::new(pool).await;
    lab.install_fixture_tools();
    let worker = lab.worker(FakeResolver::public());
    let run = lab.start(RunMode::Asm).await;
    lab.drain(&worker).await;

    assert_eq!(lab.run_status(run).await, "succeeded");
    let stages: Vec<_> = lab
        .job_states(run)
        .await
        .into_iter()
        .map(|(stage, status, _)| (stage, status))
        .collect();
    assert_eq!(
        stages,
        ["discovery", "resolve", "dns", "network", "probe", "checks"]
            .map(|stage| (stage.to_owned(), "succeeded".to_owned()))
    );

    // Discovery: owned names became owned_host, the lookalike a candidate that is not testable.
    assert_eq!(
        lab.asset_tier("api.example.com").await,
        Some(("owned_host".into(), true))
    );
    assert_eq!(
        lab.asset_tier("mail.example.com").await,
        Some(("owned_host".into(), true))
    );
    assert_eq!(
        lab.asset_tier("evil-example.com").await,
        Some(("candidate".into(), false))
    );

    // The checks stage queued the graph evaluation, and the worker ran it: edges came from the facts.
    let resolved_edges: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM graph_edges WHERE project_id = $1 AND kind = 'resolves_to'",
    )
    .bind(lab.project)
    .fetch_one(&lab.pool)
    .await
    .unwrap();
    assert!(resolved_edges > 0);

    // Resolve, network and probe wrote facts to the right assets.
    let app: i64 = sqlx::query_scalar(
        "SELECT id FROM assets WHERE project_id = $1 AND value = 'app.example.com'",
    )
    .bind(lab.project)
    .fetch_one(&lab.pool)
    .await
    .unwrap();
    let dns = assets::facts(&lab.pool, lab.project, app).await.unwrap();
    assert!(
        dns.iter()
            .any(|fact| fact.kind == "dns" && fact.key == "resolution")
    );
    // groma reports the address; every vetted host that resolves to it gets the port facts (www only appears at the
    // probe stage, after the network stage ran).
    let ports: Vec<(String, String)> = assets::facts(&lab.pool, lab.project, app)
        .await
        .unwrap()
        .into_iter()
        .map(|fact| (fact.kind, fact.key))
        .collect();
    for key in ["tcp:443", "tcp:8080"] {
        assert!(
            ports.contains(&("ports".to_owned(), key.to_owned())),
            "{ports:?}"
        );
    }
    let www: i64 = sqlx::query_scalar(
        "SELECT id FROM assets WHERE project_id = $1 AND value = 'www.example.com'",
    )
    .bind(lab.project)
    .fetch_one(&lab.pool)
    .await
    .unwrap();
    let kinds: Vec<(String, String)> = assets::facts(&lab.pool, lab.project, www)
        .await
        .unwrap()
        .into_iter()
        .map(|fact| (fact.kind, fact.key))
        .collect();
    for expected in [("http", "https:443"), ("tls", "443")] {
        assert!(
            kinds.contains(&(expected.0.to_owned(), expected.1.to_owned())),
            "{expected:?} in {kinds:?}"
        );
    }

    // Every tool run is logged with its exit code.
    let logs: Vec<(String, Option<i32>)> = sqlx::query_as(
        "SELECT argv_redacted[1], exit_code FROM command_logs WHERE project_id = $1 ORDER BY id",
    )
    .bind(lab.project)
    .fetch_all(&lab.pool)
    .await
    .unwrap();
    assert_eq!(logs.len(), 4);
    assert!(logs.iter().all(|(_, code)| *code == Some(0)));

    // The worker registered itself.
    let worker_rows: i64 = sqlx::query_scalar("SELECT count(*) FROM workers WHERE name = $1")
        .bind(worker.name())
        .fetch_one(&lab.pool)
        .await
        .unwrap();
    assert_eq!(
        worker_rows, 0,
        "claim_and_process_one does not register; run() does"
    );
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn history_is_written_only_when_a_fact_changes(pool: PgPool) {
    let lab = Lab::new(pool).await;
    lab.install_fixture_tools();
    let worker = lab.worker(FakeResolver::public());
    // Hosts that the probe stage discovers are only port-scanned from the next run on: settle that first.
    lab.start(RunMode::Asm).await;
    lab.drain(&worker).await;
    let warm_up = lab.start(RunMode::Asm).await;
    lab.drain(&worker).await;
    assert_eq!(lab.run_status(warm_up).await, "succeeded");
    let facts_after_first: i64 = sqlx::query_scalar("SELECT count(*) FROM asset_facts")
        .fetch_one(&lab.pool)
        .await
        .unwrap();

    // The same output again: nothing new, no history.
    let second = lab.start(RunMode::Asm).await;
    lab.drain(&worker).await;
    assert_eq!(lab.run_status(second).await, "succeeded");
    let facts_after_second: i64 = sqlx::query_scalar("SELECT count(*) FROM asset_facts")
        .fetch_one(&lab.pool)
        .await
        .unwrap();
    let history: i64 = sqlx::query_scalar("SELECT count(*) FROM asset_fact_history")
        .fetch_one(&lab.pool)
        .await
        .unwrap();
    assert_eq!((facts_after_second, history), (facts_after_first, 0));

    // One changed answer: exactly one history row.
    lab.tool(
        "dnsx",
        r#"echo '{"host":"app.example.com","a":["93.184.216.99"],"aaaa":[],"cname":[]}'"#,
    );
    lab.start(RunMode::Asm).await;
    lab.drain(&worker).await;
    // The dns stage reuses the new answer for the host's `addresses` fact, so that one changes with it.
    let history: Vec<(String, String)> =
        sqlx::query_as("SELECT kind, key FROM asset_fact_history ORDER BY key")
            .fetch_all(&lab.pool)
            .await
            .unwrap();
    assert_eq!(
        history,
        [
            ("dns".to_owned(), "addresses".to_owned()),
            ("dns".to_owned(), "resolution".to_owned())
        ]
    );
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn a_full_run_crawls_and_hands_findings_to_the_sink(pool: PgPool) {
    let lab = Lab::new(pool).await;
    lab.install_fixture_tools();
    let sink = Arc::new(CollectingSink(Mutex::new(Vec::new())));
    let worker = lab.worker_with(
        lab.config(),
        FakeResolver::public(),
        Arc::new(NoIdentity),
        sink.clone(),
    );
    let run = lab.start(RunMode::Full).await;
    lab.drain(&worker).await;

    assert_eq!(
        lab.run_status(run).await,
        "succeeded",
        "{:?}",
        lab.job_states(run).await
    );
    assert_eq!(lab.job_states(run).await.len(), 8);
    let crawled: i64 =
        sqlx::query_scalar("SELECT count(*) FROM asset_facts WHERE key LIKE 'url:%'")
            .fetch_one(&lab.pool)
            .await
            .unwrap();
    assert!(crawled >= 2, "katana and gau URLs are stored as facts");
    let batches = sink.0.lock().unwrap();
    // The network stage hands over groma's findings (none in the basic fixture), the DAST stage vigil's.
    assert_eq!(batches.len(), 2);
    assert_eq!(
        (batches[0].tool, batches[0].observations.len()),
        ("groma", 0)
    );
    assert_eq!(
        (batches[1].tool, batches[1].observations.len()),
        ("vigil", 1)
    );
    // Secret files never outlive their job.
    let leftovers: Vec<_> = walk(&lab.work_dir())
        .into_iter()
        .filter(|path| path.contains("/secrets"))
        .collect();
    assert!(leftovers.is_empty(), "{leftovers:?}");
    // A finished job leaves no directory at all.
    assert!(walk(&lab.work_dir()).is_empty());
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn the_database_sink_stores_findings_closes_only_covered_ones_and_scores_the_run(
    pool: PgPool,
) {
    let lab = Lab::new(pool).await;
    lab.install_fixture_tools();
    let worker = lab.worker_with(
        lab.config(),
        FakeResolver::public(),
        Arc::new(NoIdentity),
        Arc::new(DatabaseFindingSink::new(lab.pool.clone())),
    );
    let run = lab.start(RunMode::Full).await;
    lab.drain(&worker).await;
    assert_eq!(lab.run_status(run).await, "succeeded");

    let stored: Vec<(String, String, String, i16, i64)> = sqlx::query_as(
        "SELECT f.definition_id, f.location, f.status, f.severity,
                (SELECT count(*) FROM finding_sightings s WHERE s.finding_id = f.id)
         FROM findings f WHERE f.definition_id LIKE 'vigil:%'",
    )
    .fetch_all(&lab.pool)
    .await
    .unwrap();
    assert_eq!(
        stored,
        [(
            "vigil:cross-site-scripting".to_owned(),
            "https://www.example.com/search?q#param=q".to_owned(),
            "open".to_owned(),
            3,
            1
        )]
    );
    let category: String = sqlx::query_scalar(
        "SELECT category FROM finding_definitions WHERE id = 'vigil:cross-site-scripting'",
    )
    .fetch_one(&lab.pool)
    .await
    .unwrap();
    assert_eq!(category, "vulnerabilities");
    let coverage: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM asset_category_coverage WHERE category IN ('vulnerabilities', 'leakage')",
    )
    .fetch_one(&lab.pool)
    .await
    .unwrap();
    assert!(coverage >= 2 && coverage % 2 == 0, "{coverage}");
    let snapshot: (i32,) =
        sqlx::query_as("SELECT open_issues FROM score_snapshots WHERE project_id = $1")
            .bind(lab.project)
            .fetch_one(&lab.pool)
            .await
            .unwrap();
    // The vigil finding plus the expired certificate that the fixture probe reports to the checks stage.
    assert_eq!(snapshot.0, 2);
    let scored: i64 = sqlx::query_scalar("SELECT count(*) FROM asset_scores WHERE project_id = $1")
        .bind(lab.project)
        .fetch_one(&lab.pool)
        .await
        .unwrap();
    assert!(scored >= 1);

    // The next full run finds nothing: the covered finding is closed and the score follows.
    lab.vigil_tool("");
    let second = lab.start(RunMode::Full).await;
    lab.drain(&worker).await;
    assert_eq!(lab.run_status(second).await, "succeeded");
    let status: String =
        sqlx::query_scalar("SELECT status FROM findings WHERE definition_id LIKE 'vigil:%'")
            .fetch_one(&lab.pool)
            .await
            .unwrap();
    assert_eq!(status, "fixed");
    let open: i32 =
        sqlx::query_scalar("SELECT open_issues FROM score_snapshots WHERE project_id = $1")
            .bind(lab.project)
            .fetch_one(&lab.pool)
            .await
            .unwrap();
    // Only the expired certificate from the checks stage is still open.
    assert_eq!(open, 1);
}

const SERVICE: &str = "https://www.example.com";

fn vigil_finding(class: &str, label: &str, fingerprint: &str, path: &str, extra: &str) -> String {
    format!(
        r#"{{"id":"x","class":"{class}","type":"{label}","title":"{label}","fingerprint":"{fingerprint}0123456789abcdef","severity":"medium","url":"{SERVICE}{path}"{extra}}}"#
    )
}

/// (definition, location, status) of every finding that is vigil's own, in the order they were first stored.
async fn vigil_rows(lab: &Lab) -> Vec<(i64, String, String, String)> {
    sqlx::query_as(
        "SELECT id, definition_id, location, status FROM findings WHERE definition_id LIKE 'vigil:%' ORDER BY id",
    )
    .fetch_all(&lab.pool)
    .await
    .unwrap()
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn an_incomplete_vigil_scan_stores_but_closes_nothing(pool: PgPool) {
    let lab = Lab::new(pool).await;
    lab.install_fixture_tools();
    let worker = lab.worker_with(
        lab.config(),
        FakeResolver::public(),
        Arc::new(NoIdentity),
        Arc::new(DatabaseFindingSink::new(lab.pool.clone())),
    );
    let scan = async |expected: &str| {
        let run = lab.start(RunMode::Full).await;
        lab.drain(&worker).await;
        assert_eq!(lab.run_status(run).await, "succeeded");
        let rows = vigil_rows(&lab).await;
        assert_eq!(rows.len(), 1, "{rows:?}");
        assert_eq!(rows[0].3, expected);
    };
    let https = vigil_finding("missing-https", "Missing HTTPS", "aa", "/", "");
    lab.vigil_tool_with_status(&https, "incomplete");
    scan("open").await;
    let assessed: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM asset_category_coverage WHERE category IN ('vulnerabilities', 'leakage')",
    )
    .fetch_one(&lab.pool)
    .await
    .unwrap();
    assert_eq!(assessed, 0, "a scan that was cut short assesses nothing");
    for status in ["incomplete", "not_scanned"] {
        lab.vigil_tool_with_status("", status);
        scan("open").await;
    }
    // A report that does not say what was tested proves nothing either.
    lab.tool("vigil", r#"echo '{"scan_result":{"findings":[]}}'"#);
    scan("open").await;
    lab.vigil_tool("");
    scan("fixed").await;
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn a_finding_whose_detector_no_longer_runs_stays_open(pool: PgPool) {
    let lab = Lab::new(pool).await;
    lab.install_fixture_tools();
    let worker = lab.worker_with(
        lab.config(),
        FakeResolver::public(),
        Arc::new(NoIdentity),
        Arc::new(DatabaseFindingSink::new(lab.pool.clone())),
    );
    lab.vigil_tool(&format!(
        r#"{{"id":"a","type":"DOM-Based Cross-Site Scripting (XSS)","severity":"high","url":"{SERVICE}/"}},
           {{"id":"b","type":"Vulnerable JS Dependency (CVE-2020-11022)","severity":"high","url":"{SERVICE}/","references":["https://nvd.nist.gov/vuln/detail/CVE-2020-11022"]}}"#
    ));
    lab.start(RunMode::Full).await;
    lab.drain(&worker).await;
    lab.vigil_tool("");
    lab.start(RunMode::Full).await;
    lab.drain(&worker).await;
    let open: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM findings WHERE status = 'open'
         AND (definition_id LIKE 'vigil:dom-based%' OR definition_id = 'cve:CVE-2020-11022')",
    )
    .fetch_one(&lab.pool)
    .await
    .unwrap();
    assert_eq!(open, 2);
}

/// Findings stored by vigil 0.0.7 (no class, no fingerprint) keep their row when 0.1.0 reports them.
#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn findings_of_an_older_vigil_are_carried_over_once(pool: PgPool) {
    let lab = Lab::new(pool).await;
    lab.install_fixture_tools();
    let worker = lab.worker_with(
        lab.config(),
        FakeResolver::public(),
        Arc::new(NoIdentity),
        Arc::new(DatabaseFindingSink::new(lab.pool.clone())),
    );
    let scan = async || {
        let run = lab.start(RunMode::Full).await;
        lab.drain(&worker).await;
        assert_eq!(lab.run_status(run).await, "succeeded");
    };
    let old = |label: &str, path: &str| {
        format!(
            r#"{{"id":"x","type":"{label}","title":"{label}","severity":"medium","url":"{SERVICE}{path}"}}"#
        )
    };
    lab.vigil_tool(
        &[
            old("SQL Injection (Error-Based)", "/item?id=1"),
            old("Missing Security Header", "/"),
            old("Missing Security Header", "/item?id=1"),
            old("Open Redirect", "/go?to=1"),
            old("Missing Security Header", "/search?q=1"),
        ]
        .join(","),
    );
    scan().await;
    let before = vigil_rows(&lab).await;
    assert_eq!(before.len(), 5);
    assert_eq!(before[0].1, "vigil:sql_injection__error-based_");
    let user: i64 =
        sqlx::query_scalar("INSERT INTO users (username) VALUES ('waiver') RETURNING id")
            .fetch_one(&lab.pool)
            .await
            .unwrap();
    limes_db::findings::create_waiver(
        &lab.pool,
        lab.project,
        &limes_db::findings::NewWaiver {
            kind: limes_core::finding::WaiverKind::AcceptedRisk,
            scope: limes_db::findings::WaiverScope::DefinitionAllAssets(before[0].1.clone()),
            justification: "accepted",
            actor_id: user,
            expires_at: 4_000_000_000,
        },
    )
    .await
    .unwrap();

    // The same bugs as 0.1.0 names them, on a scan that was cut short: only the carry-over may change anything.
    let new = [
        vigil_finding(
            "sql-injection",
            "SQL Injection (UNION-based)",
            "a1",
            "/item?id=1",
            r#","parameter":"id""#,
        ),
        vigil_finding(
            "missing-security-header",
            "Missing Security Header",
            "b1",
            "/",
            r#","parameter":"X-Frame-Options""#,
        ),
        vigil_finding(
            "missing-security-header",
            "Missing Security Header",
            "b2",
            "/",
            r#","parameter":"Referrer-Policy""#,
        ),
    ]
    .join(",");
    lab.vigil_tool_with_status(&new, "incomplete");
    scan().await;
    let after = vigil_rows(&lab).await;
    let summary: Vec<(&str, &str, &str)> = after
        .iter()
        .map(|(_, definition, location, status)| {
            (definition.as_str(), location.as_str(), status.as_str())
        })
        .collect();
    assert_eq!(
        summary,
        [
            (
                "vigil:sql-injection",
                "https://www.example.com/item?id#param=id",
                "open"
            ),
            (
                "vigil:missing-security-header",
                "https://www.example.com/#param=X-Frame-Options",
                "open"
            ),
            (
                "vigil:missing-security-header",
                "https://www.example.com/#param=Referrer-Policy",
                "open"
            ),
            (
                "vigil:open_redirect",
                "https://www.example.com/go?to",
                "open"
            ),
        ]
    );
    assert!(
        after.iter().zip(&before).all(|(new, old)| new.0 == old.0),
        "the rows, and so their history, are the old ones"
    );
    let waived: Vec<(String, String)> =
        sqlx::query_as("SELECT scope, definition_id FROM waivers WHERE finding_id = $1")
            .bind(before[0].0)
            .fetch_all(&lab.pool)
            .await
            .unwrap();
    assert_eq!(
        waived,
        [("finding".to_owned(), "vigil:sql-injection".to_owned())]
    );

    // Again, and complete: nothing new, and only what is really gone is closed.
    lab.vigil_tool(&new);
    scan().await;
    let last = vigil_rows(&lab).await;
    assert_eq!(last[..3], after[..3]);
    assert_eq!((last.len(), last[3].3.as_str()), (4, "fixed"));
    let waivers: i64 = sqlx::query_scalar("SELECT count(*) FROM waivers")
        .fetch_one(&lab.pool)
        .await
        .unwrap();
    assert_eq!(waivers, 2);
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn a_failed_dast_stage_closes_nothing(pool: PgPool) {
    let lab = Lab::new(pool).await;
    lab.install_fixture_tools();
    let sink = Arc::new(DatabaseFindingSink::new(lab.pool.clone()));
    let worker = lab.worker_with(
        lab.config(),
        FakeResolver::public(),
        Arc::new(NoIdentity),
        sink,
    );
    let run = lab.start(RunMode::Full).await;
    lab.drain(&worker).await;
    assert_eq!(lab.run_status(run).await, "succeeded");

    lab.tool("vigil", "exit 1");
    let failing = lab.start(RunMode::Full).await;
    lab.drain(&worker).await;
    assert_ne!(lab.run_status(failing).await, "succeeded");
    let status: String =
        sqlx::query_scalar("SELECT status FROM findings WHERE definition_id LIKE 'vigil:%'")
            .fetch_one(&lab.pool)
            .await
            .unwrap();
    assert_eq!(status, "open");
}

fn walk(dir: &std::path::Path) -> Vec<String> {
    let mut found = Vec::new();
    if let Ok(entries) = std::fs::read_dir(dir) {
        for entry in entries.flatten() {
            found.push(entry.path().to_string_lossy().into_owned());
            found.extend(walk(&entry.path()));
        }
    }
    found
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn the_scope_gate_refuses_private_resolutions_and_never_runs_the_tool(pool: PgPool) {
    let lab = Lab::new(pool).await;
    lab.install_fixture_tools();
    let marker = lab.dir.path().join("httpx-ran");
    lab.tool("httpx", &format!("touch '{}'", marker.display()));
    for answer in [
        &["10.0.0.5"][..],
        &[PUBLIC_IP, "169.254.169.254"][..],
        &["::1"][..],
    ] {
        let worker = lab.worker(FakeResolver::public().with("example.com", answer));
        let run = lab.start(RunMode::Check).await;
        lab.drain(&worker).await;
        let states = lab.job_states(run).await;
        assert_eq!(states[0].1, "failed", "{answer:?}");
        assert!(
            states[0].2.as_deref().unwrap().starts_with("scope_refused"),
            "{states:?}"
        );
        assert_eq!(lab.run_status(run).await, "failed");
        let attempts: i32 = sqlx::query_scalar("SELECT attempts FROM jobs WHERE run_id = $1")
            .bind(run)
            .fetch_one(&lab.pool)
            .await
            .unwrap();
        assert_eq!(attempts, 1, "a refusal is permanent, not retried");
    }
    assert!(!marker.exists(), "the tool must not run for a refused job");
    let logs: i64 = sqlx::query_scalar("SELECT count(*) FROM command_logs")
        .fetch_one(&lab.pool)
        .await
        .unwrap();
    assert_eq!(logs, 0);
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn the_scope_gate_refuses_candidates_and_unauthorised_co_brand_assets(pool: PgPool) {
    let lab = Lab::new(pool).await;
    lab.install_fixture_tools();
    let marker = lab.dir.path().join("httpx-ran");
    lab.tool("httpx", &format!("touch '{}'", marker.display()));
    let mut connection = lab.pool.acquire().await.unwrap();
    let candidate =
        assets::record_discovered_host(&mut connection, lab.project, "evil-example.com")
            .await
            .unwrap();
    let co_brand: i64 = sqlx::query_scalar(
        "INSERT INTO assets (project_id, kind, value, scope_tier, active_authorized)
         VALUES ($1, 'hostname', 'partner.example.net', 'co_brand', false) RETURNING id",
    )
    .bind(lab.project)
    .fetch_one(&lab.pool)
    .await
    .unwrap();
    let worker = lab.worker(FakeResolver::public());
    for asset in [candidate.asset_id, co_brand] {
        let run = lab.start_on(asset, RunMode::Check).await;
        lab.drain(&worker).await;
        let states = lab.job_states(run).await;
        assert!(
            states[0].2.as_deref().unwrap().starts_with("scope_refused"),
            "{states:?}"
        );
    }
    assert!(!marker.exists());

    // Authorising the co-brand asset lets it through.
    sqlx::query("UPDATE assets SET active_authorized = true WHERE id = $1")
        .bind(co_brand)
        .execute(&lab.pool)
        .await
        .unwrap();
    let run = lab.start_on(co_brand, RunMode::Check).await;
    lab.drain(&worker).await;
    assert_eq!(lab.run_status(run).await, "succeeded");
    assert!(marker.exists());
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn a_missing_tool_fails_the_job_with_a_clear_error(pool: PgPool) {
    let lab = Lab::new(pool).await;
    let worker = lab.worker(FakeResolver::public());
    let run = lab.start(RunMode::Check).await;
    lab.drain(&worker).await;
    let states = lab.job_states(run).await;
    assert_eq!(states[0].1, "failed");
    let error = states[0].2.clone().unwrap();
    assert!(
        error.contains("httpx") && error.contains("missing"),
        "{error}"
    );
    assert_eq!(lab.run_status(run).await, "failed");
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn a_failing_tool_is_retried_with_backoff_and_then_dies(pool: PgPool) {
    let lab = Lab::new(pool).await;
    lab.tool("httpx", "echo broken >&2; exit 1");
    let worker = lab.worker(FakeResolver::public());
    let run = lab.start(RunMode::Check).await;
    for attempt in 1..=3 {
        assert!(
            worker.claim_and_process_one().await.unwrap(),
            "attempt {attempt}"
        );
        let (status, attempts): (String, i32) =
            sqlx::query_as("SELECT status, attempts FROM jobs WHERE run_id = $1")
                .bind(run)
                .fetch_one(&lab.pool)
                .await
                .unwrap();
        assert_eq!(attempts, attempt);
        if attempt < 3 {
            assert_eq!(status, "queued");
            assert!(
                !worker.claim_and_process_one().await.unwrap(),
                "backoff delays the retry"
            );
            assert_eq!(lab.job_states(run).await[0].1, "queued");
            sqlx::query("UPDATE jobs SET run_at = now() WHERE run_id = $1")
                .bind(run)
                .execute(&lab.pool)
                .await
                .unwrap();
        } else {
            assert_eq!(status, "dead");
        }
    }
    assert_eq!(lab.job_states(run).await[0].1, "failed");
    assert_eq!(lab.run_status(run).await, "failed");
    let tails: Vec<String> = sqlx::query_scalar("SELECT tail FROM command_logs ORDER BY id")
        .fetch_all(&lab.pool)
        .await
        .unwrap();
    assert_eq!(tails.len(), 3);
    assert!(tails.iter().all(|tail| tail.contains("broken")));
    assert!(
        walk(&lab.work_dir()).is_empty(),
        "failed jobs leave no directory by default"
    );
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn a_failed_job_dir_is_kept_only_when_the_flag_is_set(pool: PgPool) {
    let lab = Lab::new(pool).await;
    lab.tool("httpx", "echo broken >&2; exit 1");
    let mut config = lab.config();
    config.keep_failed_jobs = true;
    let worker = lab.worker_with(
        config,
        FakeResolver::public(),
        Arc::new(NoIdentity),
        Arc::new(LoggingFindingSink),
    );
    lab.start(RunMode::Check).await;
    assert!(worker.claim_and_process_one().await.unwrap());
    assert!(!walk(&lab.work_dir()).is_empty());
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn stop_cancels_a_running_stage_and_leaves_no_orphan_processes(pool: PgPool) {
    let lab = Lab::new(pool).await;
    lab.install_fixture_tools();
    let pids = lab.dir.path().join("pids");
    std::fs::create_dir(&pids).unwrap();
    lab.tool(
        "subfinder",
        &format!(
            "echo $$ > '{0}/leader'\nsleep 300 &\necho $! > '{0}/child'\necho api.example.com\nwait",
            pids.display()
        ),
    );
    let worker = Arc::new(lab.worker(FakeResolver::public()));
    let shutdown = CancellationToken::new();
    let running = tokio::spawn({
        let (worker, shutdown) = (worker.clone(), shutdown.clone());
        async move { worker.run(shutdown).await }
    });
    let run = lab.start(RunMode::Asm).await;
    wait_until(20, "the tool to start", || async {
        pids.join("child").exists()
    })
    .await;
    let (leader, child) = (
        read_pid(&pids.join("leader")),
        read_pid(&pids.join("child")),
    );
    assert!(is_alive(leader) && is_alive(child));

    let summary = scans::request_stop(&lab.pool, lab.project, run)
        .await
        .unwrap();
    assert_eq!(summary.signalled_jobs, 1);
    wait_until(20, "the run to end", || async {
        lab.run_status(run).await == "cancelled"
    })
    .await;

    wait_until(10, "the process group to die", || async {
        !is_alive(leader) && !is_alive(child)
    })
    .await;
    let states = lab.job_states(run).await;
    assert_eq!(
        states,
        [("discovery".to_owned(), "cancelled".to_owned(), None)],
        "no stage starts after a stop"
    );
    let queue: Vec<String> = sqlx::query_scalar("SELECT status FROM jobs WHERE run_id = $1")
        .bind(run)
        .fetch_all(&lab.pool)
        .await
        .unwrap();
    assert_eq!(queue, ["cancelled"]);
    assert!(
        walk(&lab.work_dir()).is_empty(),
        "a cancelled job leaves no directory"
    );
    // What discovery had already printed is kept.
    assert!(lab.asset_tier("api.example.com").await.is_some());
    let cancelled: bool = sqlx::query_scalar("SELECT cancelled FROM command_logs")
        .fetch_one(&lab.pool)
        .await
        .unwrap();
    assert!(cancelled);
    // The worker registered and heartbeats.
    let workers: i64 = sqlx::query_scalar("SELECT count(*) FROM workers WHERE name = $1")
        .bind(worker.name())
        .fetch_one(&lab.pool)
        .await
        .unwrap();
    assert_eq!(workers, 1);

    shutdown.cancel();
    running.await.unwrap().unwrap();
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn a_crashed_worker_loses_its_lease_and_another_worker_finishes_the_job(pool: PgPool) {
    let lab = Lab::new(pool).await;
    lab.install_fixture_tools();
    lab.tool("subfinder", "exec sleep 300");
    let doomed = Arc::new(lab.worker(FakeResolver::public()));
    let run = lab.start(RunMode::Asm).await;
    let crashing = tokio::spawn({
        let doomed = doomed.clone();
        async move { doomed.claim_and_process_one().await }
    });
    wait_until(20, "the stage to start", || async {
        lab.job_states(run).await[0].1 == "running"
    })
    .await;
    crashing.abort(); // the process dies: no more heartbeats, the tool is killed with it
    let _ = crashing.await;

    // Still leased: the reaper must not touch it.
    assert_eq!(
        limes_pipeline::reap_expired_leases(&lab.pool)
            .await
            .unwrap(),
        0
    );
    sqlx::query("UPDATE jobs SET lease_until = now() - interval '1 second' WHERE run_id = $1")
        .bind(run)
        .execute(&lab.pool)
        .await
        .unwrap();
    assert_eq!(
        limes_pipeline::reap_expired_leases(&lab.pool)
            .await
            .unwrap(),
        1
    );
    assert_eq!(lab.job_states(run).await[0].1, "queued");

    lab.fixture_tool("subfinder", "subfinder.jsonl");
    let rescuer = lab.worker(FakeResolver::public());
    lab.drain(&rescuer).await;
    assert_eq!(lab.run_status(run).await, "succeeded");
    let attempts: i32 = sqlx::query_scalar(
        "SELECT attempts FROM jobs WHERE run_id = $1 AND kind = 'stage.discovery'",
    )
    .bind(run)
    .fetch_one(&lab.pool)
    .await
    .unwrap();
    assert_eq!(attempts, 2);
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn a_lease_that_ran_out_too_often_ends_the_run_as_failed(pool: PgPool) {
    let lab = Lab::new(pool).await;
    let run = lab.start(RunMode::Check).await;
    let options = limes_jobs::ClaimOptions {
        worker_id: "ghost".into(),
        batch: 1,
        lease_seconds: 30,
        per_project_cap: 4,
    };
    for _ in 0..3 {
        assert_eq!(
            limes_jobs::claim(&lab.pool, limes_jobs::Queue::Scan, &options)
                .await
                .unwrap()
                .len(),
            1
        );
        sqlx::query("UPDATE jobs SET lease_until = now() - interval '1 second' WHERE run_id = $1")
            .bind(run)
            .execute(&lab.pool)
            .await
            .unwrap();
        limes_pipeline::reap_expired_leases(&lab.pool)
            .await
            .unwrap();
    }
    assert_eq!(lab.job_states(run).await[0].1, "failed");
    assert_eq!(lab.run_status(run).await, "failed");
    // The reaper ended the run, so it rescored the project like a worker would.
    let snapshots: i64 =
        sqlx::query_scalar("SELECT count(*) FROM score_snapshots WHERE project_id = $1")
            .bind(lab.project)
            .fetch_one(&lab.pool)
            .await
            .unwrap();
    assert_eq!(snapshots, 1);
}

/// 600 names with one the database refuses: the first batch of 500 is committed on its own, the second writes
/// nothing, and the job is retried.
#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn a_failing_batch_writes_nothing_while_earlier_batches_stay(pool: PgPool) {
    let lab = Lab::new(pool).await;
    sqlx::raw_sql(
        "CREATE FUNCTION refuse_poison() RETURNS trigger AS $$
         BEGIN IF NEW.value = 'poison.example.com' THEN RAISE EXCEPTION 'poison'; END IF; RETURN NEW; END
         $$ LANGUAGE plpgsql;
         CREATE TRIGGER refuse_poison BEFORE INSERT ON assets FOR EACH ROW EXECUTE FUNCTION refuse_poison();",
    )
    .execute(&lab.pool)
    .await
    .unwrap();
    let names = |poison_at: u32| {
        format!(
            "i=0; while [ $i -lt 600 ]; do if [ $i -eq {poison_at} ]; then echo poison.example.com; \
             else echo h$i.example.com; fi; i=$((i+1)); done"
        )
    };
    // Only the size limit may split batches here, never the timer.
    let mut config = lab.config();
    config.batch_interval = Duration::from_secs(600);
    let worker = lab.worker_with(
        config,
        FakeResolver::public(),
        Arc::new(NoIdentity),
        Arc::new(LoggingFindingSink),
    );

    // Poison in the second batch.
    lab.tool("subfinder", &names(550));
    let run = lab.start(RunMode::Asm).await;
    assert!(worker.claim_and_process_one().await.unwrap());
    assert_eq!(
        lab.hostname_count().await,
        500,
        "the first batch stays, the failing one wrote nothing"
    );
    assert!(lab.asset_tier("h499.example.com").await.is_some());
    assert!(lab.asset_tier("h500.example.com").await.is_none());
    assert!(
        lab.asset_tier("h549.example.com").await.is_none(),
        "no partial second batch"
    );
    let states = lab.job_states(run).await;
    assert_eq!(states[0].1, "queued", "transient failure: retried later");

    // Poison in the first batch: the tool is stopped and nothing at all is written.
    sqlx::query("DELETE FROM assets WHERE kind = 'hostname'")
        .execute(&lab.pool)
        .await
        .unwrap();
    sqlx::query("UPDATE jobs SET run_at = now() WHERE run_id = $1")
        .bind(run)
        .execute(&lab.pool)
        .await
        .unwrap();
    lab.tool("subfinder", &names(10));
    assert!(worker.claim_and_process_one().await.unwrap());
    assert_eq!(lab.hostname_count().await, 0);
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn secret_headers_never_reach_command_logs_or_stored_output(pool: PgPool) {
    let lab = Lab::new(pool).await;
    lab.install_fixture_tools();
    let secret = "s3cr3t-Token/value+42";
    let received = lab.dir.path().join("httpx-args");
    // The fake tool proves it received the secret, then leaks it on stdout and stderr.
    lab.tool(
        "httpx",
        &format!(
            "echo \"$@\" > '{}'\necho \"debug $@\" >&2\necho \"{{\\\"leak\\\":\\\"{secret}\\\"}}\"\ncat '{FIXTURES}/httpx.jsonl'",
            received.display(),
            FIXTURES = support::FIXTURES,
        ),
    );
    lab.tool(
        "katana",
        &format!(
            "echo \"$@\" > '{}'\ncat '{}/katana.txt'",
            lab.dir.path().join("katana-args").display(),
            support::FIXTURES
        ),
    );
    let identity = Arc::new(StaticIdentity::secret(vec![(
        "X-Api-Key".to_owned(),
        secret.to_owned(),
    )]));
    let worker = lab.worker_with(
        lab.config(),
        FakeResolver::public(),
        identity,
        Arc::new(LoggingFindingSink),
    );
    let run = lab.start(RunMode::Full).await;
    lab.drain(&worker).await;
    assert_eq!(
        lab.run_status(run).await,
        "succeeded",
        "{:?}",
        lab.job_states(run).await
    );

    assert!(
        std::fs::read_to_string(&received).unwrap().contains(secret),
        "httpx really got the header"
    );
    let katana_args = std::fs::read_to_string(lab.dir.path().join("katana-args")).unwrap();
    assert!(
        !katana_args.contains(secret),
        "katana gets an @file, not the value"
    );
    assert!(
        katana_args.contains("-dr") && katana_args.contains("/secrets/"),
        "{katana_args}"
    );

    let dump: Vec<String> = sqlx::query_scalar(
        "SELECT array_to_string(argv_redacted, ' ') || ' ' || tail FROM command_logs",
    )
    .fetch_all(&lab.pool)
    .await
    .unwrap();
    assert!(!dump.is_empty());
    for row in &dump {
        assert!(!row.contains(secret), "{row}");
    }
    assert!(
        dump.iter()
            .any(|row| row.contains("[redacted]") || row.contains("[REDACTED]"))
    );
    let stored_everywhere: Vec<String> = sqlx::query_scalar(
        "SELECT value::text FROM asset_facts UNION ALL SELECT detail::text FROM change_events",
    )
    .fetch_all(&lab.pool)
    .await
    .unwrap();
    assert!(stored_everywhere.iter().all(|text| !text.contains(secret)));
    for path in walk(&lab.work_dir()) {
        if let Ok(text) = std::fs::read_to_string(&path) {
            assert!(!text.contains(secret), "{path} keeps the secret");
        }
    }
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn due_scans_respect_cadence_in_flight_runs_and_caps(pool: PgPool) {
    let lab = Lab::new(pool).await;
    let add_root = |value: &'static str| {
        let (pool, project, user) = (lab.pool.clone(), lab.project, lab.user);
        async move {
            assets::add_manual(
                &pool,
                project,
                limes_core::asset::AssetKind::RootDomain,
                value,
                user,
            )
            .await
            .unwrap()
            .id
        }
    };
    let off = add_root("off-example.org").await;
    let later = add_root("later-example.org").await;
    let jewel = add_root("jewel-example.org").await;
    sqlx::query("UPDATE assets SET cadence_tier = 'off' WHERE id = $1")
        .bind(off)
        .execute(&lab.pool)
        .await
        .unwrap();
    sqlx::query("UPDATE assets SET next_scan_at = now() + interval '2 days' WHERE id = $1")
        .bind(later)
        .execute(&lab.pool)
        .await
        .unwrap();
    sqlx::query("UPDATE assets SET cadence_tier = 'crown_jewel', next_scan_at = now() - interval '1 hour' WHERE id = $1").bind(jewel).execute(&lab.pool).await.unwrap();

    let now = SystemTime::now();
    let options = SchedulerOptions {
        max_new_runs: 10,
        per_project_runs_in_flight: 10,
        continuous_scans: true,
        ..SchedulerOptions::default()
    };
    // The kill switch stops everything.
    let paused = SchedulerOptions {
        continuous_scans: false,
        ..options
    };
    assert!(
        limes_pipeline::enqueue_due_scans(&lab.pool, now, &paused)
            .await
            .unwrap()
            .is_empty()
    );

    let started = limes_pipeline::enqueue_due_scans(&lab.pool, now, &options)
        .await
        .unwrap();
    assert_eq!(
        started.len(),
        2,
        "example.com (never scanned) and the overdue crown jewel"
    );
    let roots: Vec<i64> = sqlx::query_scalar("SELECT root_asset_id FROM scan_runs ORDER BY id")
        .fetch_all(&lab.pool)
        .await
        .unwrap();
    assert!(roots.contains(&lab.root) && roots.contains(&jewel));
    let priorities: Vec<i16> = sqlx::query_scalar("SELECT priority FROM jobs")
        .fetch_all(&lab.pool)
        .await
        .unwrap();
    assert_eq!(priorities, [0, 0], "cadence runs yield to people");
    let jewel_next: f64 = sqlx::query_scalar(
        "SELECT extract(epoch FROM next_scan_at - now())::float8 FROM assets WHERE id = $1",
    )
    .bind(jewel)
    .fetch_one(&lab.pool)
    .await
    .unwrap();
    assert!((jewel_next - 86_400.0).abs() < 60.0, "{jewel_next}");

    // Roots with a run in flight are skipped; only the root that was not due before is due 8 days later.
    let week_later = now + Duration::from_secs(8 * 86_400);
    let second = limes_pipeline::enqueue_due_scans(&lab.pool, week_later, &options)
        .await
        .unwrap();
    assert_eq!(
        second.len(),
        1,
        "example.com and the crown jewel still have their first run in flight"
    );
    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM scan_runs WHERE root_asset_id = $1")
        .bind(jewel)
        .fetch_one(&lab.pool)
        .await
        .unwrap();
    assert_eq!(count, 1);

    // Once the runs are stopped, the roots whose next_scan_at passed are due again.
    for run in started.iter().chain(&second) {
        scans::request_stop(&lab.pool, lab.project, *run)
            .await
            .unwrap();
    }
    let again = limes_pipeline::enqueue_due_scans(&lab.pool, week_later, &options)
        .await
        .unwrap();
    assert_eq!(again.len(), 2);

    // The per-project cap limits automatic runs.
    for run in &again {
        scans::request_stop(&lab.pool, lab.project, *run)
            .await
            .unwrap();
    }
    let capped = SchedulerOptions {
        per_project_runs_in_flight: 2,
        ..options
    };
    let some = limes_pipeline::enqueue_due_scans(
        &lab.pool,
        now + Duration::from_secs(40 * 86_400),
        &capped,
    )
    .await
    .unwrap();
    assert_eq!(some.len(), 2);
    let _ = scan_repo::list_runs(&lab.pool, lab.project, i64::MAX, 100)
        .await
        .unwrap();
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn a_root_s_scheduled_mode_chooses_its_cadence_run(pool: PgPool) {
    let lab = Lab::new(pool).await;
    let profile = ScanProfile::parse(
        "custom",
        &["dns", "ssl"],
        &["wordpress"],
        &["high"],
        Some(8),
    )
    .unwrap();
    assets::set_scheduled_profile(&lab.pool, lab.project, lab.root, &profile)
        .await
        .unwrap();
    sqlx::query("UPDATE assets SET scheduled_mode = 'full' WHERE id = $1")
        .bind(lab.root)
        .execute(&lab.pool)
        .await
        .unwrap();
    let options = SchedulerOptions {
        max_new_runs: 10,
        per_project_runs_in_flight: 10,
        continuous_scans: true,
        ..SchedulerOptions::default()
    };
    let started = limes_pipeline::enqueue_due_scans(&lab.pool, SystemTime::now(), &options)
        .await
        .unwrap();
    assert_eq!(started.len(), 1);
    let mode: String = sqlx::query_scalar("SELECT mode FROM scan_runs WHERE id = $1")
        .bind(started[0])
        .fetch_one(&lab.pool)
        .await
        .unwrap();
    assert_eq!(
        mode, "full",
        "the root's own scheduled_mode, not the asm default"
    );
    let stored = limes_db::scans::run_profile(&lab.pool, lab.project, started[0])
        .await
        .unwrap();
    assert_eq!(stored, profile, "the schedule's level goes to the run");
}

/// A host outside the owned roots that a person may test, added as the web form does.
async fn authorised_host(lab: &Lab, value: &str) -> i64 {
    assets::add_target(
        &lab.pool,
        lab.project,
        limes_core::asset::AssetKind::Hostname,
        value,
        lab.user,
        true,
    )
    .await
    .unwrap()
    .asset
    .id
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn a_host_outside_the_roots_is_tested_as_a_web_site_only(pool: PgPool) {
    let lab = Lab::new(pool).await;
    lab.install_fixture_tools();
    for name in ["subfinder", "groma", "nmap"] {
        lab.tool(
            name,
            &format!("touch '{}/{name}-ran'", lab.dir.path().display()),
        );
    }
    lab.tool(
        "httpx",
        r#"echo '{"url":"https://demo.vercel.app","input":"demo.vercel.app","host":"demo.vercel.app","port":"443","scheme":"https","status_code":200}'"#,
    );
    lab.tool(
        "katana",
        "echo https://demo.vercel.app/a; echo https://x.demo.vercel.app/b; echo https://vercel.app/c",
    );
    lab.tool(
        "vigil",
        &format!(
            "printf '%s\\n' \"$@\" > '{}/vigil.argv'; echo '{{}}'",
            lab.dir.path().display()
        ),
    );
    let demo = authorised_host(&lab, "demo.vercel.app").await;
    // A name below it that is authorised too is still a target of its own.
    authorised_host(&lab, "y.demo.vercel.app").await;
    let mut config = lab.config();
    config.nmap_fallback = true;
    config.nuclei = true;
    lab.nuclei_templates(&["CVE-2021-23017"]);
    lab.tool(
        "nuclei",
        &format!(
            "while [ $# -gt 0 ]; do case \"$1\" in -l) cat \"$2\" >> '{}/nuclei.list';; esac; shift; done",
            lab.dir.path().display()
        ),
    );
    let worker = lab.worker_with(
        config,
        FakeResolver::public(),
        Arc::new(NoIdentity),
        Arc::new(LoggingFindingSink),
    );
    let run = lab.start_on(demo, RunMode::Full).await;
    lab.drain(&worker).await;

    let states = lab.job_states(run).await;
    assert_eq!(lab.run_status(run).await, "succeeded", "{states:?}");
    let stages: Vec<&str> = states.iter().map(|(stage, ..)| stage.as_str()).collect();
    assert_eq!(
        stages,
        [
            "resolve", "dns", "probe", "checks", "crawl", "dast", "nuclei"
        ]
    );
    let services = std::fs::read_to_string(lab.dir.path().join("nuclei.list")).unwrap();
    assert!(
        services
            .lines()
            .all(|url| url.starts_with("https://demo.vercel.app"))
    );
    for name in ["subfinder", "groma", "nmap"] {
        assert!(
            !lab.dir.path().join(format!("{name}-ran")).exists(),
            "{name}"
        );
    }
    let argv = std::fs::read_to_string(lab.dir.path().join("vigil.argv")).unwrap();
    assert!(argv.lines().any(|line| line == "--safe"));
    // The crawler named a host below it and the platform: neither entered the inventory.
    assert_eq!(lab.asset_tier("x.demo.vercel.app").await, None);
    assert_eq!(lab.asset_tier("vercel.app").await, None);
    let urls: Vec<String> = sqlx::query_scalar(
        "SELECT value ->> 'url' FROM asset_facts WHERE kind = 'http' AND key LIKE 'url:%'",
    )
    .fetch_all(&lab.pool)
    .await
    .unwrap();
    assert_eq!(urls, ["https://demo.vercel.app/a"]);
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn the_scope_gate_refuses_port_scans_and_discovery_outside_the_roots(pool: PgPool) {
    let lab = Lab::new(pool).await;
    let demo = authorised_host(&lab, "brand.customer.org").await;
    // Whatever queued the job, the gate decides again when it is claimed.
    for stage in [
        limes_pipeline::Stage::Discovery,
        limes_pipeline::Stage::Network,
        limes_pipeline::Stage::NmapFallback,
    ] {
        let run = lab.start_on(demo, RunMode::Check).await;
        sqlx::query("UPDATE jobs SET payload = jsonb_set(payload, '{stage}', to_jsonb($2::text)) WHERE run_id = $1")
            .bind(run)
            .bind(stage.as_str())
            .execute(&lab.pool)
            .await
            .unwrap();
        lab.drain(&lab.worker(FakeResolver::public())).await;
        let states = lab.job_states(run).await;
        assert!(
            states[0].2.as_deref().unwrap().contains("web site"),
            "{states:?}"
        );
    }
    // Once its domain is an owned root, the host is scanned from there like any other.
    assets::add_manual(
        &lab.pool,
        lab.project,
        limes_core::asset::AssetKind::RootDomain,
        "customer.org",
        lab.user,
    )
    .await
    .unwrap();
    let mut connection = lab.pool.acquire().await.unwrap();
    assert!(
        !scans::is_web_only(&mut connection, lab.project, "brand.customer.org")
            .await
            .unwrap()
    );
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn due_hosts_outside_the_roots_are_scheduled_after_the_roots_and_within_the_cap(
    pool: PgPool,
) {
    let lab = Lab::new(pool).await;
    for value in ["a.vercel.app", "b.vercel.app", "c.vercel.app"] {
        authorised_host(&lab, value).await;
    }
    assets::add_manual(
        &lab.pool,
        lab.project,
        limes_core::asset::AssetKind::Hostname,
        "waiting.vercel.app",
        lab.user,
    )
    .await
    .unwrap();
    let options = SchedulerOptions {
        per_project_runs_in_flight: 2,
        continuous_scans: true,
        ..SchedulerOptions::default()
    };
    let now = SystemTime::now();
    let mut scanned: Vec<String> = Vec::new();
    for _ in 0..3 {
        let runs = limes_pipeline::enqueue_due_scans(&lab.pool, now, &options)
            .await
            .unwrap();
        assert!(runs.len() <= 2);
        for run in runs {
            scanned.push(
                sqlx::query_scalar(
                    "SELECT a.value FROM scan_runs r JOIN assets a ON a.id = r.root_asset_id WHERE r.id = $1",
                )
                .bind(run)
                .fetch_one(&lab.pool)
                .await
                .unwrap(),
            );
            scans::request_stop(&lab.pool, lab.project, run)
                .await
                .unwrap();
        }
    }
    assert_eq!(
        scanned,
        [
            "example.com",
            "a.vercel.app",
            "b.vercel.app",
            "c.vercel.app"
        ]
    );
}
