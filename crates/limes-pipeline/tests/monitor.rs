//! The monitoring jobs against a real Postgres (`DATABASE_URL`). Cert Spotter is a local HTTP server reached through
//! a test transport handed to `poll_root`; production code only ever uses the guarded client.

mod support;

use limes_core::asset::AssetKind;
use limes_db::{assets, monitoring};
use limes_net::{NetError, RecordAnswer, RecordKind};
use limes_pipeline::monitor::{
    CtResponse, CtTransport, GuardedCertSpotter, MonitorConfig, poll_root, watch_root,
};
use limes_pipeline::{PipelineError, SchedulerOptions, enqueue_due_monitoring};
use serde_json::{Value, json};
use sqlx::PgPool;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};
use support::{FakeResolver, Lab};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

type Responder = Box<dyn Fn(&str) -> (u16, Vec<u8>) + Send + Sync>;

/// A loopback HTTP server that answers each request through `responder` and remembers the request targets.
struct Feed {
    port: u16,
    targets: Arc<Mutex<Vec<String>>>,
}

async fn serve(responder: Responder) -> Feed {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let targets = Arc::new(Mutex::new(Vec::new()));
    let seen = Arc::clone(&targets);
    tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else {
                return;
            };
            let mut buffer = vec![0_u8; 8192];
            let Ok(read) = socket.read(&mut buffer).await else {
                continue;
            };
            let request = String::from_utf8_lossy(&buffer[..read]).into_owned();
            let target = request.split_whitespace().nth(1).unwrap_or("").to_owned();
            seen.lock().unwrap().push(target.clone());
            let (status, body) = responder(&target);
            let retry = if status == 429 {
                "Retry-After: 1800\r\n"
            } else {
                ""
            };
            let head = format!(
                "HTTP/1.1 {status} X\r\n{retry}Content-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let _ = socket.write_all(head.as_bytes()).await;
            let _ = socket.write_all(&body).await;
            let _ = socket.shutdown().await;
        }
    });
    Feed { port, targets }
}

impl Feed {
    fn request_count(&self) -> usize {
        self.targets.lock().unwrap().len()
    }
}

/// Sends the poller's request to the local server instead of the real host, after checking the host it asked for.
struct LocalTransport {
    port: u16,
    keys: Mutex<Vec<Option<String>>>,
}

impl LocalTransport {
    fn new(feed: &Feed) -> Self {
        Self {
            port: feed.port,
            keys: Mutex::new(Vec::new()),
        }
    }
}

impl CtTransport for LocalTransport {
    fn get<'a>(
        &'a self,
        url: &'a str,
        api_key: Option<&'a str>,
    ) -> limes_pipeline::BoxFuture<'a, Result<CtResponse, NetError>> {
        self.keys.lock().unwrap().push(api_key.map(str::to_owned));
        Box::pin(async move {
            let target = url
                .strip_prefix("https://api.certspotter.com/")
                .expect("the poller asks only for the Cert Spotter host");
            let failed = |_| NetError::Request("local transport".into());
            let mut stream = TcpStream::connect(("127.0.0.1", self.port))
                .await
                .map_err(failed)?;
            let request =
                format!("GET /{target} HTTP/1.1\r\nHost: test\r\nConnection: close\r\n\r\n");
            stream.write_all(request.as_bytes()).await.map_err(failed)?;
            let mut raw = Vec::new();
            stream.read_to_end(&mut raw).await.map_err(failed)?;
            let split = raw
                .windows(4)
                .position(|window| window == b"\r\n\r\n")
                .unwrap_or(0);
            let head = String::from_utf8_lossy(&raw[..split]).into_owned();
            let status = head
                .split_whitespace()
                .nth(1)
                .and_then(|code| code.parse().ok())
                .unwrap_or(0);
            let retry_after_seconds = head
                .lines()
                .find_map(|line| line.strip_prefix("Retry-After: "))
                .and_then(|value| value.trim().parse().ok());
            Ok(CtResponse {
                status,
                retry_after_seconds,
                body: raw[(split + 4).min(raw.len())..].to_vec(),
            })
        })
    }
}

fn tbs(seed: u8) -> String {
    format!("{seed:02x}").repeat(32)
}

fn issuance(id: u64, seed: u8, names: &[&str]) -> Value {
    json!({
        "id": id.to_string(),
        "tbs_sha256": tbs(seed),
        "cert_sha256": tbs(seed.wrapping_add(1)),
        "dns_names": names,
        "not_before": "2026-01-01T00:00:00-00:00",
        "not_after": "2026-04-01T00:00:00Z",
        "issuer": { "name": "C=US, O=Test CA" },
    })
}

fn page(issuances: &[Value]) -> (u16, Vec<u8>) {
    (200, serde_json::to_vec(issuances).unwrap())
}

fn config() -> MonitorConfig {
    MonitorConfig {
        certspotter_requests_per_hour: 100,
        ..MonitorConfig::default()
    }
}

async fn count(pool: &PgPool, sql: &'static str) -> i64 {
    sqlx::query_scalar(sql).fetch_one(pool).await.unwrap()
}

async fn asset_tier(lab: &Lab, value: &str) -> Option<String> {
    sqlx::query_scalar("SELECT scope_tier FROM assets WHERE project_id = $1 AND value = $2")
        .bind(lab.project)
        .bind(value)
        .fetch_optional(&lab.pool)
        .await
        .unwrap()
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn a_poll_records_sightings_hosts_events_the_cursor_and_queues_a_check(pool: PgPool) {
    let lab = Lab::new(pool).await;
    let first = vec![
        issuance(
            100,
            1,
            &[
                "www.example.com",
                "*.example.com",
                "evil.com",
                "exаmple.com",
                "evilexample.com",
            ],
        ),
        issuance(101, 2, &["unrelated.org"]),
        issuance(102, 1, &["www.example.com"]),
    ];
    let feed = serve(Box::new(move |target| {
        if target.contains("after=102") {
            page(&[])
        } else {
            page(&first)
        }
    }))
    .await;
    let transport = LocalTransport::new(&feed);
    let outcome = poll_root(&lab.pool, &transport, &config(), lab.project, lab.root)
        .await
        .unwrap();
    assert_eq!(
        (
            outcome.sightings,
            outcome.duplicates,
            outcome.ignored,
            outcome.new_hosts
        ),
        (1, 1, 1, 1)
    );
    assert_eq!(outcome.pages, 2, "the empty second page ends the poll");

    // Scope: only the owned name became an asset; the wildcard, the lookalikes and the foreign name did not.
    assert_eq!(
        asset_tier(&lab, "www.example.com").await.as_deref(),
        Some("owned_host")
    );
    for value in [
        "*.example.com",
        "evil.com",
        "evilexample.com",
        "unrelated.org",
    ] {
        assert_eq!(asset_tier(&lab, value).await, None, "{value}");
    }
    let homoglyphs = count(
        &lab.pool,
        "SELECT count(*) FROM assets WHERE value LIKE 'xn--%'",
    )
    .await;
    assert_eq!(
        homoglyphs, 0,
        "the Cyrillic lookalike of the root is not under the root"
    );

    let (names, other, wildcard): (Vec<String>, i32, bool) = sqlx::query_as(
        "SELECT names, other_names, wildcard FROM cert_sightings WHERE project_id = $1",
    )
    .bind(lab.project)
    .fetch_one(&lab.pool)
    .await
    .unwrap();
    assert_eq!(names, ["www.example.com", "*.example.com"]);
    assert_eq!((other, wildcard), (3, true));

    // The first poll is the baseline: hosts are added but nothing is announced.
    assert_eq!(
        count(
            &lab.pool,
            "SELECT count(*) FROM change_events WHERE kind = 'ct_new_name'"
        )
        .await,
        0
    );
    assert_eq!(
        count(
            &lab.pool,
            "SELECT count(*) FROM scan_runs WHERE trigger = 'event'"
        )
        .await,
        1
    );

    let mut connection = lab.pool.acquire().await.unwrap();
    let cursor = monitoring::cursor(&mut connection, lab.project, "certspotter", lab.root)
        .await
        .unwrap();
    assert_eq!(cursor, Some(json!({ "after": "102", "baseline": false })));

    let run: (String, String, i64) =
        sqlx::query_as("SELECT mode, trigger, root_asset_id FROM scan_runs WHERE id = $1")
            .bind(
                outcome
                    .check_run
                    .expect("a check run for the new owned host"),
            )
            .fetch_one(&lab.pool)
            .await
            .unwrap();
    assert_eq!(run, ("check".to_owned(), "event".to_owned(), lab.root));
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn a_second_poll_resumes_from_the_cursor_and_does_not_repeat_work(pool: PgPool) {
    let lab = Lab::new(pool).await;
    let feed = serve(Box::new(|target| {
        if target.contains("after=100") {
            page(&[issuance(101, 2, &["api.example.com"])])
        } else if target.contains("after=101") {
            page(&[])
        } else {
            page(&[issuance(100, 1, &["www.example.com"])])
        }
    }))
    .await;
    let transport = LocalTransport::new(&feed);
    let single_page = MonitorConfig {
        ct_max_pages: 1,
        ..config()
    };
    poll_root(&lab.pool, &transport, &single_page, lab.project, lab.root)
        .await
        .unwrap();
    assert_eq!(asset_tier(&lab, "api.example.com").await, None);

    let resumed = poll_root(&lab.pool, &transport, &config(), lab.project, lab.root)
        .await
        .unwrap();
    assert_eq!(resumed.sightings, 1);
    let targets = feed.targets.lock().unwrap().clone();
    assert!(targets[1].contains("after=100"), "{targets:?}");
    assert!(
        targets[1].contains("domain=example.com") && targets[1].contains("include_subdomains=true")
    );
    assert_eq!(
        asset_tier(&lab, "api.example.com").await.as_deref(),
        Some("owned_host")
    );
    assert_eq!(
        count(&lab.pool, "SELECT count(*) FROM cert_sightings").await,
        2
    );
    // Both polls were still catching up with the feed, so neither announced anything.
    assert_eq!(
        count(
            &lab.pool,
            "SELECT count(*) FROM change_events WHERE kind = 'ct_new_name'"
        )
        .await,
        0
    );
    // The run of the first poll is still in flight, so the second does not queue another one for the root.
    assert!(resumed.check_run.is_none());
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn hostile_certificates_are_capped_and_cannot_widen_the_scope(pool: PgPool) {
    let lab = Lab::new(pool).await;
    let mut names: Vec<String> = (0..2000)
        .map(|index| format!("h{index}.example.com"))
        .collect();
    names.extend((0..3000).map(|index| format!("x{index}.attacker.net")));
    names.extend(
        [
            "example.com.evil.net",
            "a.b.example.com",
            "EXAMPLE.com.",
            "bad_name.example.com",
            "ex ample.example.com",
        ]
        .map(str::to_owned),
    );
    let name_refs: Vec<&str> = names.iter().map(String::as_str).collect();
    let mut broken = issuance(7, 9, &["www.example.com"]);
    broken["tbs_sha256"] = json!("not hex");
    let documents = vec![
        issuance(5, 3, &name_refs),
        broken,
        json!({ "id": ["x"], "tbs_sha256": tbs(4), "dns_names": ["ok.example.com"] }),
        issuance(6, 5, &["a\u{0}b.example.com", "\u{202e}example.com"]),
    ];
    let feed = serve(Box::new(move |target| {
        if target.contains("after=") {
            page(&[])
        } else {
            page(&documents)
        }
    }))
    .await;
    let transport = LocalTransport::new(&feed);
    let outcome = poll_root(&lab.pool, &transport, &config(), lab.project, lab.root)
        .await
        .unwrap();
    assert_eq!(outcome.sightings, 1);
    assert_eq!(
        outcome.ignored, 3,
        "bad hash, bad id, no name under the root"
    );

    let (stored, other): (i32, i32) = sqlx::query_as(
        "SELECT cardinality(names), other_names FROM cert_sightings WHERE project_id = $1",
    )
    .bind(lab.project)
    .fetch_one(&lab.pool)
    .await
    .unwrap();
    assert_eq!(stored, 100, "stored names are capped");
    assert!(other >= 3000, "everything not stored is counted");
    assert_eq!(
        count(
            &lab.pool,
            "SELECT count(*) FROM assets WHERE value LIKE '%attacker.net'"
        )
        .await,
        0
    );
    assert_eq!(asset_tier(&lab, "example.com.evil.net").await, None);
    let added = count(
        &lab.pool,
        "SELECT count(*) FROM assets WHERE kind = 'hostname'",
    )
    .await;
    assert!(
        added <= 100,
        "at most the stored names become assets, got {added}"
    );
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn the_budget_and_the_backoff_limit_requests_across_polls(pool: PgPool) {
    let lab = Lab::new(pool).await;
    let feed = serve(Box::new(|target| {
        if target.contains("after=") {
            page(&[])
        } else {
            page(&[issuance(1, 1, &["www.example.com"])])
        }
    }))
    .await;
    let transport = LocalTransport::new(&feed);
    let budget = MonitorConfig {
        certspotter_requests_per_hour: 1,
        ..config()
    };
    let first = poll_root(&lab.pool, &transport, &budget, lab.project, lab.root)
        .await
        .unwrap();
    assert!(
        first.throttled,
        "the second page needs a request the budget does not have"
    );
    assert_eq!(feed.request_count(), 1);
    let second = poll_root(&lab.pool, &transport, &budget, lab.project, lab.root)
        .await
        .unwrap();
    assert!(second.throttled && second.pages == 0);
    assert_eq!(
        feed.request_count(),
        1,
        "no request while the hour's budget is spent"
    );

    // An error answer starts a backoff that also holds back a poll with budget to spare.
    sqlx::query("UPDATE feed_state SET window_started_at = now() - interval '2 hours'")
        .execute(&lab.pool)
        .await
        .unwrap();
    let failing = serve(Box::new(|_| (429, b"slow down".to_vec()))).await;
    let failing_transport = LocalTransport::new(&failing);
    let error = poll_root(
        &lab.pool,
        &failing_transport,
        &config(),
        lab.project,
        lab.root,
    )
    .await
    .unwrap_err();
    assert!(matches!(error, PipelineError::ProviderUnavailable));
    let state = monitoring::feed_state(&lab.pool, "certspotter")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        (state.consecutive_failures, state.backoff_active),
        (1, true)
    );
    let remaining: f64 = sqlx::query_scalar(
        "SELECT extract(epoch FROM backoff_until - now())::float8 FROM feed_state WHERE provider = 'certspotter'",
    )
    .fetch_one(&lab.pool)
    .await
    .unwrap();
    assert!(
        remaining > 1700.0,
        "Retry-After of 1800 s is honoured, got {remaining}"
    );
    let held = poll_root(&lab.pool, &transport, &config(), lab.project, lab.root)
        .await
        .unwrap();
    assert!(held.throttled);
    assert_eq!(feed.request_count(), 1);
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn error_statuses_and_unusable_bodies_fail_the_poll_without_touching_the_cursor(
    pool: PgPool,
) {
    let lab = Lab::new(pool).await;
    for (status, body, transient) in [
        (500, b"oops".to_vec(), true),
        (403, b"no".to_vec(), false),
        (200, b"{\"not\": \"a list\"}".to_vec(), false),
        (302, Vec::new(), false),
    ] {
        sqlx::query("UPDATE feed_state SET backoff_until = NULL")
            .execute(&lab.pool)
            .await
            .unwrap();
        let feed = serve(Box::new(move |_| (status, body.clone()))).await;
        let transport = LocalTransport::new(&feed);
        let error = poll_root(&lab.pool, &transport, &config(), lab.project, lab.root)
            .await
            .unwrap_err();
        assert_eq!(
            matches!(error, PipelineError::ProviderUnavailable),
            transient,
            "status {status}"
        );
    }
    assert_eq!(
        count(&lab.pool, "SELECT count(*) FROM provider_cursors").await,
        0
    );
    assert_eq!(
        count(&lab.pool, "SELECT count(*) FROM cert_sightings").await,
        0
    );
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn the_optional_key_comes_from_the_file_and_bad_files_fail_closed(pool: PgPool) {
    let lab = Lab::new(pool).await;
    let feed = serve(Box::new(|_| page(&[]))).await;
    let transport = LocalTransport::new(&feed);
    poll_root(&lab.pool, &transport, &config(), lab.project, lab.root)
        .await
        .unwrap();
    let key_file = lab.dir.path().join("certspotter.key");
    std::fs::write(&key_file, "  secret-key-123\n").unwrap();
    let with_key = MonitorConfig {
        certspotter_key_file: Some(key_file.clone()),
        ..config()
    };
    poll_root(&lab.pool, &transport, &with_key, lab.project, lab.root)
        .await
        .unwrap();
    assert_eq!(
        *transport.keys.lock().unwrap(),
        [None, Some("secret-key-123".to_owned())]
    );
    for contents in ["", "two words", "caf\u{e9}"] {
        std::fs::write(&key_file, contents).unwrap();
        let error = poll_root(&lab.pool, &transport, &with_key, lab.project, lab.root)
            .await
            .unwrap_err();
        assert!(
            matches!(error, PipelineError::InvalidTarget),
            "{contents:?}"
        );
    }
    std::fs::remove_file(&key_file).unwrap();
    assert!(
        poll_root(&lab.pool, &transport, &with_key, lab.project, lab.root)
            .await
            .is_err()
    );
    assert_eq!(
        feed.request_count(),
        2,
        "a bad key file stops the poll before any request"
    );
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn a_switched_off_root_and_another_projects_root_are_not_polled(pool: PgPool) {
    let lab = Lab::new(pool).await;
    let feed = serve(Box::new(|_| page(&[issuance(1, 1, &["www.example.com"])]))).await;
    let transport = LocalTransport::new(&feed);
    let mut connection = lab.pool.acquire().await.unwrap();
    monitoring::set_monitoring(&mut connection, lab.project, lab.root, false)
        .await
        .unwrap();
    let off = poll_root(&lab.pool, &transport, &config(), lab.project, lab.root)
        .await
        .unwrap();
    assert!(off.skipped);
    monitoring::set_monitoring(&mut connection, lab.project, lab.root, true)
        .await
        .unwrap();
    let foreign = poll_root(
        &lab.pool,
        &transport,
        &config(),
        lab.project + 1000,
        lab.root,
    )
    .await
    .unwrap();
    assert!(foreign.skipped);
    // A hostname asset is no root either.
    let host = assets::add_manual(
        &lab.pool,
        lab.project,
        AssetKind::Hostname,
        "www.example.com",
        lab.user,
    )
    .await
    .unwrap();
    assert!(
        poll_root(&lab.pool, &transport, &config(), lab.project, host.id)
            .await
            .unwrap()
            .skipped
    );
    assert_eq!(feed.request_count(), 0);
}

#[tokio::test]
async fn the_production_transport_only_reaches_the_cert_spotter_host_over_https() {
    for url in [
        "https://api.certspotter.com.evil.net/v1/issuances",
        "https://evil.example/v1/issuances",
        "https://sub.api.certspotter.com/v1/issuances",
        "http://api.certspotter.com/v1/issuances",
        "https://api.certspotter.com:8443/v1/issuances",
        "https://user:pass@api.certspotter.com/v1/issuances",
    ] {
        assert!(
            GuardedCertSpotter.get(url, Some("k")).await.is_err(),
            "{url}"
        );
    }
}

fn scheduler_options() -> SchedulerOptions {
    SchedulerOptions {
        monitor_jobs_per_project: 2,
        ..SchedulerOptions::default()
    }
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn the_scheduler_enqueues_each_monitor_once_per_interval_and_honours_switches_and_caps(
    pool: PgPool,
) {
    let lab = Lab::new(pool).await;
    let now = SystemTime::now();
    let options = scheduler_options();
    let jobs = enqueue_due_monitoring(&lab.pool, now, &options)
        .await
        .unwrap();
    assert_eq!(jobs.len(), 2);
    let kinds: Vec<(String, String)> =
        sqlx::query_as("SELECT kind, queue FROM jobs WHERE project_id = $1 ORDER BY kind")
            .bind(lab.project)
            .fetch_all(&lab.pool)
            .await
            .unwrap();
    assert_eq!(
        kinds,
        [
            ("monitor.ct".to_owned(), "io".to_owned()),
            ("monitor.dns".to_owned(), "io".to_owned())
        ]
    );

    // Not due again within the interval; and once due, an unfinished job is not duplicated (dedupe key).
    assert!(
        enqueue_due_monitoring(&lab.pool, now + Duration::from_secs(60), &options)
            .await
            .unwrap()
            .is_empty()
    );
    let later = now + Duration::from_secs(7 * 3600);
    assert!(
        enqueue_due_monitoring(&lab.pool, later, &options)
            .await
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        count(
            &lab.pool,
            "SELECT count(*) FROM jobs WHERE kind LIKE 'monitor.%'"
        )
        .await,
        2
    );

    // The intervals come from the options: CT 6 h, DNS 24 h.
    sqlx::query("UPDATE jobs SET status = 'done'")
        .execute(&lab.pool)
        .await
        .unwrap();
    let ct_only = enqueue_due_monitoring(
        &lab.pool,
        later + Duration::from_secs(6 * 3600 + 60),
        &options,
    )
    .await
    .unwrap();
    assert_eq!(ct_only.len(), 1);
    let due: (String,) = sqlx::query_as("SELECT kind FROM jobs WHERE id = $1")
        .bind(ct_only[0])
        .fetch_one(&lab.pool)
        .await
        .unwrap();
    assert_eq!(due.0, "monitor.ct");

    // Switched off: nothing. Kill switch: nothing.
    sqlx::query("UPDATE jobs SET status = 'done'")
        .execute(&lab.pool)
        .await
        .unwrap();
    let mut connection = lab.pool.acquire().await.unwrap();
    monitoring::set_monitoring(&mut connection, lab.project, lab.root, false)
        .await
        .unwrap();
    let far = now + Duration::from_secs(3 * 24 * 3600);
    assert!(
        enqueue_due_monitoring(&lab.pool, far, &options)
            .await
            .unwrap()
            .is_empty()
    );
    monitoring::set_monitoring(&mut connection, lab.project, lab.root, true)
        .await
        .unwrap();
    let killed = SchedulerOptions {
        continuous_scans: false,
        ..options
    };
    assert!(
        enqueue_due_monitoring(&lab.pool, far, &killed)
            .await
            .unwrap()
            .is_empty()
    );
    let capped = SchedulerOptions {
        monitor_jobs_per_project: 1,
        ..options
    };
    assert_eq!(
        enqueue_due_monitoring(&lab.pool, far, &capped)
            .await
            .unwrap()
            .len(),
        1,
        "per-project cap"
    );
}

fn hosts_resolver(cname_target: &str, nxdomain: bool, address: &str) -> FakeResolver {
    let target_answer = if nxdomain {
        RecordAnswer::NxDomain
    } else {
        RecordAnswer::Records(vec!["192.0.2.1".to_owned()])
    };
    FakeResolver::public()
        .with("www.example.com", &[address])
        .with_record(
            "www.example.com",
            RecordKind::Cname,
            RecordAnswer::Records(vec![cname_target.to_owned()]),
        )
        .with_record(cname_target, RecordKind::Address, target_answer)
        .with_record("www.example.com", RecordKind::Mx, RecordAnswer::NoData)
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn the_dns_watch_baselines_reports_changes_and_flags_dangling_cnames_once(pool: PgPool) {
    let lab = Lab::new(pool).await;
    let mut connection = lab.pool.acquire().await.unwrap();
    assets::record_discovered_host(&mut connection, lab.project, "www.example.com")
        .await
        .unwrap();
    drop(connection);
    let config = config();
    let watch = |resolver: FakeResolver| {
        let pool = lab.pool.clone();
        let (project, root) = (lab.project, lab.root);
        let config = config.clone();
        async move {
            watch_root(&pool, &Arc::new(resolver), &config, project, root)
                .await
                .unwrap()
        }
    };
    let events = |kind: &'static str| {
        let pool = lab.pool.clone();
        let project = lab.project;
        async move {
            sqlx::query_scalar::<_, i64>(
                "SELECT count(*) FROM change_events WHERE project_id = $1 AND kind = $2",
            )
            .bind(project)
            .bind(kind)
            .fetch_one(&pool)
            .await
            .unwrap()
        }
    };

    let baseline = watch(hosts_resolver("old.example.net", false, "93.184.216.34")).await;
    assert_eq!((baseline.changes, baseline.dangling), (0, 0));
    assert_eq!(events("dns_changed").await, 0);
    let unchanged = watch(hosts_resolver("old.example.net", false, "93.184.216.34")).await;
    assert_eq!(unchanged.changes, 0);

    let changed = watch(hosts_resolver("new.example.net", false, "93.184.216.35")).await;
    assert_eq!(changed.changes, 2, "A/AAAA and CNAME");
    assert_eq!(events("dns_changed").await, 2);
    let detail: Value = sqlx::query_scalar(
        "SELECT detail FROM change_events WHERE kind = 'dns_changed' AND title = 'CNAME changed'",
    )
    .fetch_one(&lab.pool)
    .await
    .unwrap();
    assert_eq!(detail["previous"], "old.example.net");
    assert_eq!(detail["current"], "new.example.net");
    assert_eq!(events("dns_dangling_cname").await, 0);

    let dangling = watch(hosts_resolver("new.example.net", true, "93.184.216.35")).await;
    assert_eq!((dangling.changes, dangling.dangling), (0, 1));
    let again = watch(hosts_resolver("new.example.net", true, "93.184.216.35")).await;
    assert_eq!(again.dangling, 0);
    assert_eq!(events("dns_dangling_cname").await, 1);

    // A lookup that fails is not a change.
    let outage = watch(FakeResolver::public().with("www.example.com", &["93.184.216.35"])).await;
    assert_eq!(outage.changes, 0);
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn the_dns_watch_skips_a_switched_off_root_and_runs_through_the_worker(pool: PgPool) {
    let lab = Lab::new(pool).await;
    let mut connection = lab.pool.acquire().await.unwrap();
    monitoring::set_monitoring(&mut connection, lab.project, lab.root, false)
        .await
        .unwrap();
    let resolver = Arc::new(FakeResolver::public());
    let skipped = watch_root(&lab.pool, &resolver, &config(), lab.project, lab.root)
        .await
        .unwrap();
    assert!(skipped.skipped);
    monitoring::set_monitoring(&mut connection, lab.project, lab.root, true)
        .await
        .unwrap();

    // The worker claims the io queue and runs a monitor.dns job to completion.
    enqueue_due_monitoring(&lab.pool, SystemTime::now(), &scheduler_options())
        .await
        .unwrap();
    sqlx::query("UPDATE jobs SET status = 'cancelled' WHERE kind = 'monitor.ct'")
        .execute(&lab.pool)
        .await
        .unwrap();
    let worker = lab.worker(FakeResolver::public());
    assert!(worker.claim_and_process_one().await.unwrap());
    let status: String = sqlx::query_scalar("SELECT status FROM jobs WHERE kind = 'monitor.dns'")
        .fetch_one(&lab.pool)
        .await
        .unwrap();
    assert_eq!(status, "done");
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn only_polls_after_the_baseline_announce_new_names(pool: PgPool) {
    let lab = Lab::new(pool).await;
    let hits_after_two = std::sync::atomic::AtomicUsize::new(0);
    let feed = serve(Box::new(move |target| {
        if target.contains("after=3") {
            page(&[])
        } else if target.contains("after=2") {
            // Empty at the end of the baseline, a new certificate by the next poll.
            if hits_after_two.fetch_add(1, std::sync::atomic::Ordering::SeqCst) == 0 {
                page(&[])
            } else {
                page(&[issuance(3, 3, &["new.example.com"])])
            }
        } else if target.contains("after=1") {
            page(&[issuance(2, 2, &["old2.example.com"])])
        } else {
            page(&[issuance(1, 1, &["old1.example.com"])])
        }
    }))
    .await;
    let transport = LocalTransport::new(&feed);
    // Baseline: reaches the end of the feed, adds the hosts, announces nothing, queues one check run.
    let baseline = poll_root(&lab.pool, &transport, &config(), lab.project, lab.root)
        .await
        .unwrap();
    assert_eq!(baseline.new_hosts, 2);
    assert_eq!(
        count(
            &lab.pool,
            "SELECT count(*) FROM change_events WHERE kind = 'ct_new_name'"
        )
        .await,
        0
    );
    assert_eq!(count(&lab.pool, "SELECT count(*) FROM scan_runs").await, 1);
    assert_eq!(
        count(
            &lab.pool,
            "SELECT count(*) FROM assets WHERE scope_tier = 'owned_host'"
        )
        .await,
        2
    );
    // A later poll announces a new name.
    sqlx::query("UPDATE scan_runs SET status = 'succeeded', finished_at = now()")
        .execute(&lab.pool)
        .await
        .unwrap();
    let later = poll_root(&lab.pool, &transport, &config(), lab.project, lab.root)
        .await
        .unwrap();
    assert_eq!(later.new_hosts, 1);
    let titles: Vec<String> =
        sqlx::query_scalar("SELECT title FROM change_events WHERE kind = 'ct_new_name'")
            .fetch_all(&lab.pool)
            .await
            .unwrap();
    assert_eq!(titles, ["new.example.com"]);
}
