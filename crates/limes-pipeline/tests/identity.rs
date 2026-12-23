//! The scan identity end to end: stored sealed in the database, opened by the worker, handed to tools only through
//! the defined mechanisms, and nowhere else.

mod support;

use limes_core::asset::AssetKind;
use limes_crypto::{Key, SecretBox};
use limes_db::assets;
use limes_db::scan_identity::{self, StoredValue, seal_context};
use limes_db::scans::{self, RunMode};
use limes_pipeline::{DatabaseIdentity, LoggingFindingSink};
use sqlx::PgPool;
use std::path::Path;
use std::sync::Arc;
use support::{FakeResolver, Lab, read_pid, wait_until};
use tokio_util::sync::CancellationToken;

const SECRET: &str = "s3cr3t/Tok+en=value&more-0123456789";
const OVERRIDE_SECRET: &str = "0verride/Only+for=www&host-9876543210";
const USER_AGENT: &str = "limes-scanner/1.0";
const MARKER: &str = "marker-123";

fn secret_box() -> Arc<SecretBox> {
    Arc::new(SecretBox::new(vec![Key::new(1, &[9u8; 32]).unwrap()]).unwrap())
}

async fn put_secret(
    lab: &Lab,
    secrets: &SecretBox,
    asset_id: Option<i64>,
    name: &str,
    value: &str,
) {
    let mut connection = lab.pool.acquire().await.unwrap();
    let id = scan_identity::reserve_header_id(&mut *connection)
        .await
        .unwrap();
    let sealed = secrets
        .encrypt(value.as_bytes(), &seal_context(lab.project, id))
        .unwrap();
    scan_identity::put_header(
        &mut connection,
        lab.project,
        asset_id,
        id,
        name,
        StoredValue::Sealed {
            ciphertext: sealed.as_bytes(),
            last4: scan_identity::tail_of(value).as_deref(),
        },
        lab.user,
    )
    .await
    .unwrap();
}

async fn put_plain(lab: &Lab, name: &str, value: &str) {
    let mut connection = lab.pool.acquire().await.unwrap();
    let id = scan_identity::reserve_header_id(&mut *connection)
        .await
        .unwrap();
    scan_identity::put_header(
        &mut connection,
        lab.project,
        None,
        id,
        name,
        StoredValue::Plain(value),
        lab.user,
    )
    .await
    .unwrap();
}

async fn configure_identity(lab: &Lab, secrets: &SecretBox) {
    scan_identity::set_user_agent(&lab.pool, lab.project, Some(USER_AGENT), lab.user)
        .await
        .unwrap();
    put_plain(lab, "X-Scan-Marker", MARKER).await;
    put_secret(lab, secrets, None, "X-Api-Key", SECRET).await;
}

/// Every tool records its argument vector. httpx also leaks the header on both streams; katana and vigil copy
/// the secret file they were pointed at, and note where it was and its mode.
fn install_recording_tools(lab: &Lab, record: &Path) {
    lab.install_fixture_tools();
    let record = record.display();
    for name in ["subfinder", "dnsx", "groma", "gau"] {
        let existing = std::fs::read_to_string(lab.tools_dir().join(name)).unwrap();
        let body = existing.trim_start_matches("#!/bin/sh\n").to_owned();
        lab.tool(
            name,
            &format!("printf '%s\\n' \"$@\" > '{record}/{name}.argv'\n{body}"),
        );
    }
    let fixtures = support::FIXTURES;
    lab.tool(
        "httpx",
        &format!(
            "printf '%s\\n' \"$@\" >> '{record}/httpx.argv'\necho \"debug $@\" >&2\n\
             echo \"{{\\\"leak\\\":\\\"{SECRET}\\\"}}\"\ncat '{fixtures}/httpx.jsonl'"
        ),
    );
    lab.tool(
        "katana",
        &format!(
            "printf '%s\\n' \"$@\" > '{record}/katana.argv'\n\
             for a in \"$@\"; do case \"$a\" in @*) f=\"${{a#@}}\"; cat \"$f\" > '{record}/katana.file'; \
             stat -c %a \"$f\" > '{record}/katana.mode'; echo \"$f\" > '{record}/katana.path';; esac; done\n\
             cat '{fixtures}/katana.txt'"
        ),
    );
    lab.tool(
        "vigil",
        &format!(
            "printf '%s\\n' \"$@\" > '{record}/vigil.argv'\n\
             while [ $# -gt 0 ]; do if [ \"$1\" = --config ]; then cat \"$2\" > '{record}/vigil.config'; \
             echo \"$2\" > '{record}/vigil.path'; fi; shift; done\n\
             sed 's#https://t.test#https://www.example.com#' '{fixtures}/vigil_report.json'"
        ),
    );
}

fn read(path: &Path) -> String {
    std::fs::read_to_string(path).unwrap_or_default()
}

fn walk(dir: &Path) -> Vec<std::path::PathBuf> {
    let mut found = Vec::new();
    if let Ok(entries) = std::fs::read_dir(dir) {
        for entry in entries.flatten() {
            found.push(entry.path());
            found.extend(walk(&entry.path()));
        }
    }
    found
}

/// Every text column of every table, except the table that holds the sealed values themselves.
async fn database_text(pool: &PgPool) -> String {
    let tables: Vec<String> = sqlx::query_scalar(
        "SELECT table_name::text FROM information_schema.tables
         WHERE table_schema = 'public' AND table_type = 'BASE TABLE' AND table_name <> 'scan_identity_headers'",
    )
    .fetch_all(pool)
    .await
    .unwrap();
    let mut everything = String::new();
    for table in tables {
        let rows: Vec<String> = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
            "SELECT to_jsonb(t)::text FROM \"{table}\" t"
        )))
        .fetch_all(pool)
        .await
        .unwrap();
        everything.push_str(&rows.join("\n"));
    }
    everything
}

fn worker_with_identity(
    lab: &Lab,
    identity: DatabaseIdentity,
    keep_failed: bool,
) -> limes_pipeline::Worker<FakeResolver> {
    let mut config = lab.config();
    config.keep_failed_jobs = keep_failed;
    lab.worker_with(
        config,
        FakeResolver::public(),
        Arc::new(identity),
        Arc::new(LoggingFindingSink),
    )
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn identity_headers_reach_only_the_tools_that_may_have_them_and_leave_no_trace(pool: PgPool) {
    let lab = Lab::new(pool).await;
    let record = lab.dir.path().join("record");
    std::fs::create_dir(&record).unwrap();
    install_recording_tools(&lab, &record);
    let secrets = secret_box();
    configure_identity(&lab, &secrets).await;
    let worker = worker_with_identity(
        &lab,
        DatabaseIdentity::new(lab.pool.clone(), Some(secrets.clone())),
        false,
    );
    let run = lab.start(RunMode::Full).await;
    lab.drain(&worker).await;
    assert_eq!(
        lab.run_status(run).await,
        "succeeded",
        "{:?}",
        lab.job_states(run).await
    );

    // httpx has no file option: the headers are inline.
    let httpx = read(&record.join("httpx.argv"));
    assert!(httpx.contains(&format!("X-Api-Key: {SECRET}")), "{httpx}");
    assert!(httpx.contains(&format!("User-Agent: {USER_AGENT}")));
    assert!(httpx.contains("-fhr") && !httpx.lines().any(|line| line == "-fr"));

    // katana gets a 0600 @file, never the values.
    let katana = read(&record.join("katana.argv"));
    assert!(!katana.contains(SECRET), "{katana}");
    assert!(katana.contains("-dr"));
    let file = read(&record.join("katana.file"));
    assert!(file.contains(&format!("X-Api-Key: {SECRET}")), "{file}");
    assert!(file.contains(&format!("X-Scan-Marker: {MARKER}")));
    assert_eq!(read(&record.join("katana.mode")).trim(), "600");

    // vigil takes its documented --config file: headers as "Name: value" strings, the User-Agent as its own key.
    let vigil_argv = read(&record.join("vigil.argv"));
    assert!(!vigil_argv.contains(SECRET), "{vigil_argv}");
    // With headers present the detectors that reach third-party hosts are off, so the headers cannot leak there.
    for expected in [
        "--skip",
        "cloud,subdomain-takeover,dep-confusion",
        "--no-oob",
    ] {
        assert!(
            vigil_argv.lines().any(|line| line == expected),
            "{vigil_argv}"
        );
    }
    let config: serde_json::Value =
        serde_json::from_str(&read(&record.join("vigil.config"))).unwrap();
    let headers: Vec<&str> = config["headers"]
        .as_array()
        .unwrap()
        .iter()
        .map(|value| value.as_str().unwrap())
        .collect();
    assert!(headers.contains(&format!("X-Api-Key: {SECRET}").as_str()));
    assert_eq!(config["user_agent"], USER_AGENT);

    // The secret files are gone once the job is over.
    for name in ["katana.path", "vigil.path"] {
        let path = read(&record.join(name));
        let path = Path::new(path.trim());
        assert!(!path.exists(), "{path:?} outlived its job");
        assert!(!path.parent().unwrap().exists());
    }

    // Discovery, resolution, port scanning and archive lookups never see the identity.
    for name in ["subfinder", "dnsx", "groma", "gau"] {
        let argv = read(&record.join(format!("{name}.argv")));
        assert!(!argv.is_empty(), "{name} did not run");
        assert!(
            !argv.contains(SECRET) && !argv.contains(MARKER),
            "{name}: {argv}"
        );
    }

    // Nothing stored anywhere holds the value, including the output httpx echoed.
    let stored = database_text(&lab.pool).await;
    assert!(!stored.contains(SECRET), "a stored row holds the secret");
    let logged: Vec<String> = sqlx::query_scalar(
        "SELECT array_to_string(argv_redacted, ' ') || ' ' || tail FROM command_logs",
    )
    .fetch_all(&lab.pool)
    .await
    .unwrap();
    assert!(
        logged
            .iter()
            .any(|row| row.contains("[REDACTED]") || row.contains("[redacted]"))
    );
    for path in walk(&lab.work_dir()) {
        assert!(!read(&path).contains(SECRET), "{path:?} keeps the secret");
    }
    // The stored value is ciphertext.
    let sealed: Vec<u8> =
        sqlx::query_scalar("SELECT sealed_value FROM scan_identity_headers WHERE is_secret")
            .fetch_one(&lab.pool)
            .await
            .unwrap();
    assert!(!String::from_utf8_lossy(&sealed).contains(SECRET));
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn a_tool_that_echoes_its_headers_is_redacted_in_stored_output(pool: PgPool) {
    let lab = Lab::new(pool).await;
    let record = lab.dir.path().join("record");
    std::fs::create_dir(&record).unwrap();
    install_recording_tools(&lab, &record);
    // The echo carries the value raw, URL-encoded, JSON-escaped and as base64, in a stored field (a page title).
    let encoded = "s3cr3t%2FTok%2Ben%3Dvalue%26more-0123456789";
    let base64 = {
        use base64::Engine;
        base64::engine::general_purpose::STANDARD.encode(SECRET)
    };
    lab.tool(
        "httpx",
        &format!(
            "echo '{{\"url\":\"https://api.example.com\",\"input\":\"api.example.com\",\"host\":\"{PUBLIC}\",\"port\":\"443\",\"scheme\":\"https\",\"status_code\":200,\"title\":\"{SECRET} {encoded} {base64}\"}}'",
            PUBLIC = support::PUBLIC_IP
        ),
    );
    let secrets = secret_box();
    configure_identity(&lab, &secrets).await;
    let worker = worker_with_identity(
        &lab,
        DatabaseIdentity::new(lab.pool.clone(), Some(secrets)),
        false,
    );
    lab.start(RunMode::Asm).await;
    lab.drain(&worker).await;
    let stored = database_text(&lab.pool).await;
    assert!(!stored.contains(SECRET));
    assert!(!stored.contains(encoded));
    assert!(!stored.contains(&base64));
    assert!(
        stored.contains("[REDACTED]"),
        "the echo was stored redacted"
    );
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn an_asset_override_reaches_only_its_own_host(pool: PgPool) {
    let lab = Lab::new(pool).await;
    let record = lab.dir.path().join("record");
    std::fs::create_dir(&record).unwrap();
    let www = assets::add_manual(
        &lab.pool,
        lab.project,
        AssetKind::Hostname,
        "www.example.com",
        lab.user,
    )
    .await
    .unwrap();
    assets::add_manual(
        &lab.pool,
        lab.project,
        AssetKind::Hostname,
        "api.example.com",
        lab.user,
    )
    .await
    .unwrap();
    // httpx logs which hosts each invocation was given, next to the header it received.
    lab.tool(
        "httpx",
        &format!(
            "for a in \"$@\"; do case \"$a\" in X-Api-Key*) key=\"$a\";; esac; done\n\
             while [ $# -gt 0 ]; do if [ \"$1\" = -l ]; then hosts=$(tr '\\n' ',' < \"$2\"); fi; shift; done\n\
             echo \"$hosts|$key\" >> '{}/httpx.runs'",
            record.display()
        ),
    );
    let secrets = secret_box();
    put_secret(&lab, &secrets, None, "X-Api-Key", SECRET).await;
    put_secret(&lab, &secrets, Some(www.id), "X-Api-Key", OVERRIDE_SECRET).await;
    let worker = worker_with_identity(
        &lab,
        DatabaseIdentity::new(lab.pool.clone(), Some(secrets)),
        false,
    );
    lab.start(RunMode::Check).await;
    lab.drain(&worker).await;

    let runs = read(&record.join("httpx.runs"));
    let lines: Vec<&str> = runs.lines().collect();
    assert_eq!(lines.len(), 2, "one httpx run per identity: {runs}");
    for line in lines {
        let (hosts, key) = line.split_once('|').unwrap();
        if hosts.contains("www.example.com") {
            assert_eq!(hosts, "www.example.com,", "{line}");
            assert_eq!(key, format!("X-Api-Key: {OVERRIDE_SECRET}"));
        } else {
            assert!(hosts.contains("api.example.com"));
            assert_eq!(key, format!("X-Api-Key: {SECRET}"));
        }
    }
    let stored = database_text(&lab.pool).await;
    assert!(!stored.contains(SECRET) && !stored.contains(OVERRIDE_SECRET));
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn without_the_key_a_project_with_secret_headers_does_not_scan(pool: PgPool) {
    let lab = Lab::new(pool).await;
    let record = lab.dir.path().join("record");
    std::fs::create_dir(&record).unwrap();
    install_recording_tools(&lab, &record);
    let secrets = secret_box();
    configure_identity(&lab, &secrets).await;
    let worker = worker_with_identity(&lab, DatabaseIdentity::new(lab.pool.clone(), None), false);
    lab.start(RunMode::Check).await;
    lab.drain(&worker).await;
    assert!(
        !record.join("httpx.argv").exists(),
        "httpx must not run unauthenticated"
    );
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn plain_headers_work_without_a_key(pool: PgPool) {
    let lab = Lab::new(pool).await;
    let record = lab.dir.path().join("record");
    std::fs::create_dir(&record).unwrap();
    install_recording_tools(&lab, &record);
    scan_identity::set_user_agent(&lab.pool, lab.project, Some(USER_AGENT), lab.user)
        .await
        .unwrap();
    let worker = worker_with_identity(&lab, DatabaseIdentity::new(lab.pool.clone(), None), false);
    lab.start(RunMode::Check).await;
    lab.drain(&worker).await;
    let httpx = read(&record.join("httpx.argv"));
    assert!(
        httpx.contains(&format!("User-Agent: {USER_AGENT}")),
        "{httpx}"
    );
    // A plain identity is not secret, so the stored argv keeps it.
    let logged: Vec<String> =
        sqlx::query_scalar("SELECT array_to_string(argv_redacted, ' ') FROM command_logs")
            .fetch_all(&lab.pool)
            .await
            .unwrap();
    assert!(logged.iter().any(|row| row.contains(USER_AGENT)));
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn the_secrets_directory_is_gone_after_a_failed_job(pool: PgPool) {
    let lab = Lab::new(pool).await;
    let record = lab.dir.path().join("record");
    std::fs::create_dir(&record).unwrap();
    install_recording_tools(&lab, &record);
    lab.tool(
        "katana",
        &format!(
            "for a in \"$@\"; do case \"$a\" in @*) echo \"${{a#@}}\" > '{0}/katana.path'; cat \"${{a#@}}\" > '{0}/katana.file';; esac; done\necho boom >&2\nexit 1",
            record.display()
        ),
    );
    let secrets = secret_box();
    configure_identity(&lab, &secrets).await;
    // The job directory is kept after a failure, so only the secrets directory itself can be missing.
    let worker = worker_with_identity(
        &lab,
        DatabaseIdentity::new(lab.pool.clone(), Some(secrets)),
        true,
    );
    let run = lab.start(RunMode::Full).await;
    lab.drain(&worker).await;
    assert_ne!(lab.run_status(run).await, "succeeded");
    assert!(
        read(&record.join("katana.file")).contains(SECRET),
        "katana ran with the file"
    );
    let path = read(&record.join("katana.path"));
    let path = Path::new(path.trim());
    assert!(
        path.parent().unwrap().parent().unwrap().exists(),
        "the job dir is kept"
    );
    assert!(
        !path.parent().unwrap().exists(),
        "the secrets dir outlived a failed job"
    );
    for entry in walk(&lab.work_dir()) {
        assert!(!read(&entry).contains(SECRET), "{entry:?}");
    }
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn the_secrets_directory_is_gone_after_a_stop(pool: PgPool) {
    let lab = Lab::new(pool).await;
    let record = lab.dir.path().join("record");
    std::fs::create_dir(&record).unwrap();
    install_recording_tools(&lab, &record);
    lab.tool(
        "katana",
        &format!(
            "for a in \"$@\"; do case \"$a\" in @*) echo \"${{a#@}}\" > '{0}/katana.path';; esac; done\necho $$ > '{0}/katana.pid'\nsleep 300 & wait",
            record.display()
        ),
    );
    let secrets = secret_box();
    configure_identity(&lab, &secrets).await;
    let mut config = lab.config();
    config.keep_failed_jobs = true;
    let worker = Arc::new(lab.worker_with(
        config,
        FakeResolver::public(),
        Arc::new(DatabaseIdentity::new(lab.pool.clone(), Some(secrets))),
        Arc::new(LoggingFindingSink),
    ));
    let shutdown = CancellationToken::new();
    let running = tokio::spawn({
        let (worker, shutdown) = (worker.clone(), shutdown.clone());
        async move { worker.run(shutdown).await }
    });
    let run = lab.start(RunMode::Full).await;
    wait_until(60, "katana to start", || async {
        record.join("katana.pid").exists()
    })
    .await;
    let path = read(&record.join("katana.path"));
    let path = Path::new(path.trim()).to_owned();
    assert!(path.exists(), "the secret file exists while the tool runs");
    let _leader = read_pid(&record.join("katana.pid"));
    scans::request_stop(&lab.pool, lab.project, run)
        .await
        .unwrap();
    wait_until(30, "the run to end", || async {
        lab.run_status(run).await == "cancelled"
    })
    .await;
    wait_until(10, "the secrets directory to go", || async {
        !path.parent().unwrap().exists()
    })
    .await;
    shutdown.cancel();
    running.await.unwrap().unwrap();
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn a_secret_reflected_in_vigil_evidence_never_reaches_the_findings(pool: PgPool) {
    let lab = Lab::new(pool).await;
    let record = lab.dir.path().join("record");
    std::fs::create_dir(&record).unwrap();
    install_recording_tools(&lab, &record);
    let secret = "Sec&ret<tok>\"AbCd/1234 xyz";
    // Go's encoder, a URL-encoded copy, and a copy whose first character is a \u escape: the last one only shows
    // the secret once the JSON is decoded.
    let evidence = "go=Sec\\u0026ret\\u003ctok\\u003e\\\"AbCd/1234 xyz url=Sec%26ret%3Ctok%3E%22AbCd%2F1234%20xyz decoded=\\u0053ec&ret<tok>\\\"AbCd/1234 xyz";
    let report = format!(
        "{{\"scan_result\":{{\"findings\":[{{\"id\":\"f1\",\"type\":\"sql-injection\",\"severity\":\"high\",\"title\":\"SQLi\",\"url\":\"https://www.example.com/a?id=1\",\"evidence\":\"{evidence}\"}}]}}}}"
    );
    lab.tool(
        "vigil",
        &format!("cat <<'EOF_REPORT'\n{report}\nEOF_REPORT"),
    );
    let secrets = secret_box();
    put_secret(&lab, &secrets, None, "X-Api-Key", secret).await;
    let sink = Arc::new(support::CollectingSink(std::sync::Mutex::new(Vec::new())));
    let worker = lab.worker_with(
        lab.config(),
        FakeResolver::public(),
        Arc::new(DatabaseIdentity::new(lab.pool.clone(), Some(secrets))),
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
    let batches = sink.0.lock().unwrap();
    let text = format!("{batches:?}");
    assert!(
        text.contains("sql-injection"),
        "the finding arrived: {text}"
    );
    for form in [
        secret,
        "Sec&ret",
        "Sec\\\\u0026ret",
        "Sec%26ret",
        "AbCd%2F1234",
    ] {
        assert!(!text.contains(form), "{form} survived in {text}");
    }
    assert!(text.contains("[REDACTED]"));
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn vigil_output_that_quotes_the_headers_is_deleted_even_when_the_job_fails(pool: PgPool) {
    let lab = Lab::new(pool).await;
    let record = lab.dir.path().join("record");
    std::fs::create_dir(&record).unwrap();
    install_recording_tools(&lab, &record);
    lab.tool(
        "vigil",
        &format!(
            "echo \"$TMPDIR\" > '{0}/out.path'; echo 'X-Api-Key: {SECRET}' > \"$TMPDIR/report.txt\"; \
             mkdir -p \"$HOME/.vigil\" && echo 'X-Api-Key: {SECRET}' > \"$HOME/.vigil/vigil.db\"\nexit 3",
            record.display()
        ),
    );
    let secrets = secret_box();
    configure_identity(&lab, &secrets).await;
    let worker = worker_with_identity(
        &lab,
        DatabaseIdentity::new(lab.pool.clone(), Some(secrets)),
        true,
    );
    let run = lab.start(RunMode::Full).await;
    lab.drain(&worker).await;
    assert_ne!(lab.run_status(run).await, "succeeded");
    let out = read(&record.join("out.path"));
    assert!(!out.trim().is_empty(), "vigil ran");
    assert!(
        !Path::new(out.trim()).exists(),
        "vigil's output outlived the job"
    );
    for entry in walk(&lab.work_dir()) {
        assert!(!read(&entry).contains(SECRET), "{entry:?}");
    }
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn project_secrets_are_not_sent_to_hosts_outside_the_owned_roots(pool: PgPool) {
    let lab = Lab::new(pool).await;
    let secrets = secret_box();
    configure_identity(&lab, &secrets).await;
    let demo = assets::add_target(
        &lab.pool,
        lab.project,
        AssetKind::Hostname,
        "demo.vercel.app",
        lab.user,
        true,
    )
    .await
    .unwrap()
    .asset
    .id;
    let names = |headers: limes_db::scan_identity::EffectiveIdentity| -> Vec<String> {
        headers.headers.into_iter().map(|h| h.name).collect()
    };
    let own = scan_identity::load_effective(&lab.pool, lab.project, lab.root)
        .await
        .unwrap();
    assert_eq!(names(own), ["X-Api-Key", "X-Scan-Marker"]);
    let outside = scan_identity::load_effective(&lab.pool, lab.project, demo)
        .await
        .unwrap();
    assert_eq!(names(outside), ["X-Scan-Marker"]);
    // A secret someone set for that host is meant for it.
    put_secret(&lab, &secrets, Some(demo), "X-Api-Key", "another-secret").await;
    let overridden = scan_identity::load_effective(&lab.pool, lab.project, demo)
        .await
        .unwrap();
    assert_eq!(names(overridden), ["X-Api-Key", "X-Scan-Marker"]);
}
