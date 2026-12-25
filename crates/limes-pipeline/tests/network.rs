//! The groma network stage, the optional nmap fallback and CVE de-duplication across groma and vigil, against a real
//! Postgres (`DATABASE_URL`) and fake scanner tools.

mod support;

use limes_crypto::{Key, SecretBox};
use limes_db::assets;
use limes_db::scan_identity::{self, StoredValue, seal_context};
use limes_db::scans::RunMode;
use limes_pipeline::{DatabaseFindingSink, DatabaseIdentity, NoIdentity};
use sqlx::PgPool;
use std::sync::Arc;
use std::time::Duration;
use support::{FIXTURES, FakeResolver, Lab, PUBLIC_IP};

const NMAP_REDIS_XML: &str = r#"<?xml version="1.0"?><nmaprun><host><address addr="93.184.216.34" addrtype="ipv4"/><ports><port protocol="tcp" portid="6379"><state state="open"/><service name="redis" product="Redis key-value store" version="7.0.5"/></port></ports></host></nmaprun>"#;

async fn ports_of(lab: &Lab, asset: i64) -> Vec<(String, serde_json::Value, String)> {
    assets::facts(&lab.pool, lab.project, asset)
        .await
        .unwrap()
        .into_iter()
        .filter(|fact| fact.kind == "ports")
        .map(|fact| (fact.key, fact.value, fact.source))
        .collect()
}

async fn stages(lab: &Lab, run: i64) -> Vec<String> {
    lab.job_states(run)
        .await
        .into_iter()
        .map(|(stage, _, _)| stage)
        .collect()
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn groma_runs_safe_and_offline_and_port_facts_carry_the_service(pool: PgPool) {
    let lab = Lab::new(pool).await;
    lab.install_fixture_tools();
    lab.groma_tool("groma_report.json");
    let worker = lab.worker(FakeResolver::public());
    let run = lab.start(RunMode::Asm).await;
    lab.drain(&worker).await;
    assert_eq!(lab.run_status(run).await, "succeeded");

    let argv = std::fs::read_to_string(lab.tools_dir().join("groma.argv")).unwrap();
    let argv: Vec<&str> = argv.lines().collect();
    assert_eq!(&argv[..3], ["scan", "--safe", "--offline"]);
    assert!(argv.contains(&PUBLIC_IP), "{argv:?}");
    for forbidden in limes_scanners::GROMA_FORBIDDEN_FLAGS {
        assert!(!argv.contains(&forbidden), "{forbidden}");
    }

    let ports = ports_of(&lab, lab.root).await;
    let web = ports
        .iter()
        .find(|(key, _, _)| key == "tcp:18080")
        .expect("the identified port");
    assert_eq!(web.1["service"], "http");
    assert_eq!(web.1["product"], "Python http.server");
    assert_eq!(web.1["version"], "3.14.10");
    assert_eq!(web.2, "groma");
    let bare = ports.iter().find(|(key, _, _)| key == "tcp:6379").unwrap();
    assert!(bare.1.get("service").is_none() && bare.1["address"] == PUBLIC_IP);
    // The OS guess is a technology fact.
    let os: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM asset_facts WHERE asset_id = $1 AND kind = 'tech' AND key = 'linux'",
    )
    .bind(lab.root)
    .fetch_one(&lab.pool)
    .await
    .unwrap();
    assert_eq!(os, 1);
    // The checks keep working from the port facts.
    let redis: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM findings WHERE asset_id = $1 AND definition_id = 'network.exposed_redis'",
    )
    .bind(lab.root)
    .fetch_one(&lab.pool)
    .await
    .unwrap();
    assert_eq!(redis, 1);
    // nmap is not part of the run unless enabled, and the stage list has no fallback.
    assert!(
        !stages(&lab, run)
            .await
            .contains(&"nmap_fallback".to_owned())
    );
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn the_nmap_fallback_runs_only_for_unidentified_ports_when_enabled(pool: PgPool) {
    let lab = Lab::new(pool).await;
    lab.install_fixture_tools();
    lab.groma_tool("groma_report.json");
    lab.tool(
        "nmap",
        &format!(
            "printf '%s\\n' \"$@\" >> '{tools}/nmap.argv'\ncat <<'LIMES_EOF'\n{NMAP_REDIS_XML}\nLIMES_EOF",
            tools = lab.tools_dir().display()
        ),
    );
    let mut config = lab.config();
    config.nmap = true;
    let worker = lab.worker_with(
        config,
        FakeResolver::public(),
        Arc::new(NoIdentity),
        Arc::new(limes_pipeline::LoggingFindingSink),
    );
    let run = lab.start(RunMode::Asm).await;
    lab.drain(&worker).await;
    assert_eq!(lab.run_status(run).await, "succeeded");
    assert_eq!(
        stages(&lab, run).await,
        [
            "discovery",
            "resolve",
            "dns",
            "network",
            "nmap_fallback",
            "probe",
            "checks"
        ]
    );

    // Only the ports groma did not fully identify went to nmap, once per address, with named safe scripts only.
    let argv = std::fs::read_to_string(lab.tools_dir().join("nmap.argv")).unwrap();
    let argv: Vec<&str> = argv.lines().collect();
    // The private script database is in the job's directory.
    let data_dir = argv[argv.iter().position(|arg| *arg == "--datadir").unwrap() + 1];
    assert!(data_dir.ends_with("/nmap-data"), "{data_dir}");
    assert_eq!(
        argv,
        [
            "--unprivileged",
            "-sT",
            "-n",
            "-Pn",
            "-sV",
            "--datadir",
            data_dir,
            "--script",
            limes_scanners::NMAP_SCRIPT_SELECTION,
            "--script-timeout",
            "30s",
            "-oX",
            "-",
            "-p",
            "6379",
            "--max-rate",
            "100",
            PUBLIC_IP
        ]
    );
    let ports = ports_of(&lab, lab.root).await;
    let redis = ports.iter().find(|(key, _, _)| key == "tcp:6379").unwrap();
    assert_eq!(redis.1["service"], "redis");
    assert_eq!(redis.1["version"], "7.0.5");
    assert_eq!(redis.2, "nmap");
    // The port groma identified keeps groma's facts.
    let web = ports.iter().find(|(key, _, _)| key == "tcp:18080").unwrap();
    assert_eq!(
        (web.1["service"].as_str(), web.2.as_str()),
        (Some("http"), "groma")
    );
}

/// groma 0.2 names a service after its port number when it learned nothing, and lists the ports it must not touch.
#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn the_nmap_fallback_takes_guessed_services_and_leaves_unprobed_and_old_ports_alone(
    pool: PgPool,
) {
    let lab = Lab::new(pool).await;
    lab.install_fixture_tools();
    lab.groma_tool("groma_0_2_0.json");
    lab.tool(
        "nmap",
        &format!(
            "printf '%s\\n' \"$@\" >> '{tools}/nmap.argv'\ncat <<'LIMES_EOF'\n{NMAP_REDIS_XML}\nLIMES_EOF",
            tools = lab.tools_dir().display()
        ),
    );
    // Known from an earlier run only; this run does not see it.
    let mut connection = lab.pool.acquire().await.unwrap();
    assets::record_fact(
        &mut connection,
        lab.project,
        lab.root,
        "ports",
        "tcp:9101",
        &serde_json::json!({ "address": PUBLIC_IP }),
        "groma",
    )
    .await
    .unwrap();
    sqlx::query(
        "UPDATE asset_facts SET last_seen = now() - interval '1 day' WHERE key = 'tcp:9101'",
    )
    .execute(&mut *connection)
    .await
    .unwrap();
    drop(connection);
    let mut config = lab.config();
    config.nmap = true;
    let worker = lab.worker_with(
        config,
        FakeResolver::public(),
        Arc::new(NoIdentity),
        Arc::new(limes_pipeline::LoggingFindingSink),
    );
    let run = lab.start(RunMode::Asm).await;
    lab.drain(&worker).await;
    assert_eq!(lab.run_status(run).await, "succeeded");
    let argv = std::fs::read_to_string(lab.tools_dir().join("nmap.argv")).unwrap();
    let argv: Vec<&str> = argv.lines().collect();
    let ports: Vec<&str> = argv
        .windows(2)
        .filter(|pair| pair[0] == "-p")
        .map(|pair| pair[1])
        .collect();
    assert_eq!(ports, ["6379,8443"]);
    let stored = ports_of(&lab, lab.root).await;
    let printer = stored.iter().find(|(key, _, _)| key == "tcp:9100").unwrap();
    assert_eq!(printer.1["not_probed"], true);
    let guessed = stored.iter().find(|(key, _, _)| key == "tcp:8443").unwrap();
    assert!(guessed.1.get("service").is_none(), "{guessed:?}");
    // The host was incomplete, so the port that was not seen stays.
    assert!(stored.iter().any(|(key, _, _)| key == "tcp:9101"));
}

/// A CVE and a weakness found once stay open while groma says, in any of its ways, that it did not check them again,
/// and close when it did.
#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn findings_groma_did_not_check_again_stay_open(pool: PgPool) {
    const CVE: &str = "CVE-2021-23017";
    let lab = Lab::new(pool).await;
    lab.install_fixture_tools();
    let port = |extra: &str| {
        format!(
            r#"{{"type":"open_port","severity":"info","host":"{PUBLIC_IP}","port":9100,"protocol":"tcp"{extra}}}"#
        )
    };
    let identified = port(r#","service":"http","service_source":"probe""#);
    let report = |findings: &str, rest: &str| format!(r#"{{"findings":[{findings}]{rest}}}"#);
    let host = |incomplete: bool| {
        format!(
            r#""hosts":[{{"host":"{PUBLIC_IP}","address":"{PUBLIC_IP}","state":"up","incomplete":{incomplete}}}]"#
        )
    };
    lab.groma_report(&report(
        &format!(
            r#"{identified},
            {{"type":"{CVE}","severity":"high","host":"{PUBLIC_IP}","port":9100,"protocol":"tcp"}},
            {{"type":"weak-thing","severity":"medium","host":"{PUBLIC_IP}","port":9100,"protocol":"tcp"}}"#
        ),
        "",
    ));
    let worker = lab.worker_with(
        lab.config(),
        FakeResolver::public(),
        Arc::new(NoIdentity),
        Arc::new(DatabaseFindingSink::new(lab.pool.clone())),
    );
    let statuses = async || -> Vec<String> {
        let run = lab.start(RunMode::Asm).await;
        lab.drain(&worker).await;
        assert_eq!(lab.run_status(run).await, "succeeded");
        sqlx::query_scalar(
            "SELECT f.status FROM findings f JOIN assets a ON a.id = f.asset_id
             WHERE f.definition_id IN ($1, 'groma:weak-thing') AND a.value = 'app.example.com'",
        )
        .bind(format!("cve:{CVE}"))
        .fetch_all(&lab.pool)
        .await
        .unwrap()
    };
    assert_eq!(statuses().await, ["open", "open"]);

    let complete = format!(r#","incomplete":false,{}"#, host(false));
    for (what, document) in [
        (
            "nvd gap",
            report(
                &identified,
                &format!(
                    r#","coverage_gaps":[{{"host":"{PUBLIC_IP}","port":9100,"protocol":"tcp","module":"nvd","reason":"x"}}]"#
                ),
            ),
        ),
        (
            "incomplete host",
            report(
                &identified,
                &format!(r#","incomplete":true,{}"#, host(true)),
            ),
        ),
        (
            "incomplete report",
            report(
                &identified,
                &format!(r#","incomplete":true,{}"#, host(false)),
            ),
        ),
        (
            "not probed",
            report(&port(r#","not_probed":true"#), &complete),
        ),
        (
            "guessed service",
            report(
                &port(r#","service":"jetdirect","service_source":"port""#),
                &complete,
            ),
        ),
    ] {
        lab.groma_report(&document);
        assert_eq!(statuses().await, ["open", "open"], "{what}");
    }

    lab.groma_report(&report(&identified, &complete));
    assert_eq!(statuses().await, ["fixed", "fixed"]);
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn nmap_is_never_pointed_at_brokers_or_industrial_controllers(pool: PgPool) {
    let lab = Lab::new(pool).await;
    lab.install_fixture_tools();
    let open: Vec<String> = [102, 1883, 6379, 7000, 8883, 44818]
        .iter()
        .map(|port| {
            let service = if *port == 7000 {
                r#","service":"mqtt""#
            } else {
                ""
            };
            format!(
                r#"{{"type":"open_port","severity":"info","host":"{PUBLIC_IP}","port":{port},"protocol":"tcp"{service}}}"#
            )
        })
        .collect();
    lab.groma_report(&format!(r#"{{"findings":[{}]}}"#, open.join(",")));
    lab.tool(
        "nmap",
        &format!(
            "printf '%s\\n' \"$@\" >> '{tools}/nmap.argv'\ncat <<'LIMES_EOF'\n{NMAP_REDIS_XML}\nLIMES_EOF",
            tools = lab.tools_dir().display()
        ),
    );
    let mut config = lab.config();
    config.nmap = true;
    let worker = lab.worker_with(
        config,
        FakeResolver::public(),
        Arc::new(NoIdentity),
        Arc::new(limes_pipeline::LoggingFindingSink),
    );
    let run = lab.start(RunMode::Asm).await;
    lab.drain(&worker).await;
    assert_eq!(lab.run_status(run).await, "succeeded");
    let argv = std::fs::read_to_string(lab.tools_dir().join("nmap.argv")).unwrap();
    let argv: Vec<&str> = argv.lines().collect();
    let ports: Vec<&str> = argv
        .windows(2)
        .filter(|pair| pair[0] == "-p")
        .map(|pair| pair[1])
        .collect();
    assert_eq!(ports, ["6379"]);
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn the_fallback_stage_does_nothing_when_every_service_is_identified(pool: PgPool) {
    let lab = Lab::new(pool).await;
    lab.install_fixture_tools();
    // Product and version are known for the only port; a nmap that would fail the job proves it is never run.
    lab.groma_report(&format!(
        r#"{{"findings":[{{"type":"open_port","severity":"info","host":"{PUBLIC_IP}","port":22,"protocol":"tcp","service":"ssh","product":"OpenSSH","version":"9.6"}}]}}"#
    ));
    lab.tool("nmap", "exit 9");
    let mut config = lab.config();
    config.nmap = true;
    let worker = lab.worker_with(
        config,
        FakeResolver::public(),
        Arc::new(NoIdentity),
        Arc::new(limes_pipeline::LoggingFindingSink),
    );
    let run = lab.start(RunMode::Asm).await;
    lab.drain(&worker).await;
    assert_eq!(lab.run_status(run).await, "succeeded");
    assert!(
        stages(&lab, run)
            .await
            .contains(&"nmap_fallback".to_owned())
    );
}

async fn retry_now(lab: &Lab, run: i64) {
    sqlx::query("UPDATE jobs SET run_at = now() WHERE run_id = $1 AND status = 'queued'")
        .bind(run)
        .execute(&lab.pool)
        .await
        .unwrap();
}

async fn nmap_failure_lab(pool: PgPool) -> (Lab, limes_pipeline::Worker<FakeResolver>, i64) {
    let lab = Lab::new(pool).await;
    lab.install_fixture_tools();
    lab.groma_tool("groma_report.json");
    lab.tool("nmap", "exit 9");
    let mut config = lab.config();
    config.nmap = true;
    let worker = lab.worker_with(
        config,
        FakeResolver::public(),
        Arc::new(NoIdentity),
        Arc::new(limes_pipeline::LoggingFindingSink),
    );
    let run = lab.start(RunMode::Asm).await;
    lab.drain(&worker).await;
    (lab, worker, run)
}

async fn assert_went_on_without_nmap(lab: &Lab, run: i64) {
    let states: Vec<(String, String)> = lab
        .job_states(run)
        .await
        .into_iter()
        .map(|(stage, status, _)| (stage, status))
        .collect();
    for (stage, status) in [
        ("nmap_fallback", "failed"),
        ("probe", "succeeded"),
        ("checks", "succeeded"),
    ] {
        assert!(
            states.contains(&(stage.to_owned(), status.to_owned())),
            "{states:?}"
        );
    }
    assert_eq!(lab.run_status(run).await, "partial");
    // What groma found stands.
    let ports = ports_of(lab, lab.root).await;
    assert!(
        ports.iter().any(|(key, _, _)| key == "tcp:6379"),
        "{ports:?}"
    );
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn a_failing_nmap_step_does_not_stop_the_run(pool: PgPool) {
    let (lab, worker, run) = nmap_failure_lab(pool).await;
    // Retried first, like any stage.
    for _ in 0..3 {
        retry_now(&lab, run).await;
        lab.drain(&worker).await;
    }
    assert_went_on_without_nmap(&lab, run).await;
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn an_nmap_step_lost_with_its_worker_does_not_stop_the_run(pool: PgPool) {
    let (lab, worker, run) = nmap_failure_lab(pool).await;
    limes_db::scans::register_worker(&lab.pool, "gone", &["scan".to_owned()], 1, "0")
        .await
        .unwrap();
    sqlx::query(
        "UPDATE jobs SET status = 'running', attempts = max_attempts, lease_until = now() - interval '1 hour',
             worker_id = (SELECT id FROM workers WHERE name = 'gone')
         WHERE run_id = $1 AND status = 'queued'",
    )
    .bind(run)
    .execute(&lab.pool)
    .await
    .unwrap();
    limes_pipeline::reap_expired_leases(&lab.pool)
        .await
        .unwrap();
    lab.drain(&worker).await;
    assert_went_on_without_nmap(&lab, run).await;
}

/// Establishes `tcp:6379` with a good report, then checks that a stage that crashed, timed out, produced garbage or
/// reported a coverage gap or heard nothing from the host removes nothing, and that a report where the host
/// answered on another port only removes it.
#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn a_failed_or_incomplete_network_stage_removes_nothing(pool: PgPool) {
    let lab = Lab::new(pool).await;
    lab.install_fixture_tools();
    lab.tool("httpx", "true");
    let open_redis = format!(
        r#"{{"findings":[{{"type":"open_port","severity":"info","host":"{PUBLIC_IP}","port":6379,"protocol":"tcp"}}]}}"#
    );
    lab.groma_report(&open_redis);
    let mut config = lab.config();
    config.timeouts.network = Duration::from_millis(300);
    let worker = lab.worker_with(
        config,
        FakeResolver::public(),
        Arc::new(NoIdentity),
        Arc::new(limes_pipeline::LoggingFindingSink),
    );
    lab.start(RunMode::Asm).await;
    lab.drain(&worker).await;
    assert_eq!(ports_of(&lab, lab.root).await.len(), 1);

    let failures: [(&str, String); 6] = [
        ("crash", "exit 3".to_owned()),
        ("timeout", "sleep 5".to_owned()),
        ("garbage report", {
            "while [ $# -gt 0 ]; do if [ \"$1\" = -o ]; then echo 'not json' > \"$2\"; fi; shift; done".to_owned()
        }),
        ("no report", "true".to_owned()),
        // What a firewall that drops every probe looks like: a clean report with no open port.
        ("silent host", {
            "while [ $# -gt 0 ]; do if [ \"$1\" = -o ]; then echo '{\"findings\":[]}' > \"$2\"; fi; shift; done".to_owned()
        }),
        // Exit 0 and a report, but groma says it could not settle everything on the host.
        ("coverage gap", {
            format!(
                "while [ $# -gt 0 ]; do if [ \"$1\" = -o ]; then echo '{{\"findings\":[],\"coverage_gaps\":[{{\"host\":\"{PUBLIC_IP}\",\"module\":\"port-sweep\",\"reason\":\"incomplete\"}}]}}' > \"$2\"; fi; shift; done"
            )
        }),
    ];
    for (what, body) in failures {
        lab.tool("groma", &body);
        let attempt = lab.start(RunMode::Asm).await;
        lab.drain(&worker).await;
        assert_eq!(ports_of(&lab, lab.root).await.len(), 1, "{what}");
        // A failed stage waits for a retry; end the run so that the next one may start.
        sqlx::query("UPDATE scan_runs SET status = 'failed', finished_at = now() WHERE id = $1")
            .bind(attempt)
            .execute(&lab.pool)
            .await
            .unwrap();
        sqlx::query("UPDATE jobs SET status = 'dead' WHERE run_id = $1 AND status = 'queued'")
            .bind(attempt)
            .execute(&lab.pool)
            .await
            .unwrap();
    }

    lab.groma_report(&open_redis.replace("6379", "443"));
    lab.start(RunMode::Asm).await;
    lab.drain(&worker).await;
    let ports = ports_of(&lab, lab.root).await;
    assert_eq!(ports.len(), 1);
    assert!(format!("{ports:?}").contains("tcp:443"), "{ports:?}");
}

/// httpx finds the web service on app.example.com:18080 that vigil then tests, as in a real run (a probe that sees
/// no web service on a host closes the web findings it has).
fn serve_web_on_the_cve_port(lab: &Lab) {
    lab.tool(
        "httpx",
        &format!(
            "cat '{FIXTURES}/httpx.jsonl'\necho '{{\"url\":\"http://app.example.com:18080\",\"input\":\"app.example.com\",\"scheme\":\"http\",\"status_code\":200,\"host_ip\":\"{PUBLIC_IP}\"}}'"
        ),
    );
}

fn vigil_reporting(cve: &str) -> String {
    format!(
        "echo '{{\"scan_result\":{{\"findings\":[{{\"id\":\"{cve}\",\"type\":\"cve\",\"severity\":\"critical\",\"title\":\"t\",\"url\":\"http://app.example.com:18080/x?y=1\"}}]}}}}'"
    )
}

async fn cve_state(
    lab: &Lab,
    cve: &str,
) -> Vec<(String, String, String, i16, serde_json::Value, i64)> {
    sqlx::query_as(
        "SELECT a.value, f.location, f.status, f.severity, f.evidence,
                (SELECT count(*) FROM finding_sightings s WHERE s.finding_id = f.id)
         FROM findings f JOIN assets a ON a.id = f.asset_id
         WHERE f.definition_id = $1 AND a.value = 'app.example.com' ORDER BY a.value",
    )
    .bind(format!("cve:{cve}"))
    .fetch_all(&lab.pool)
    .await
    .unwrap()
}

/// groma and vigil report CVE-2021-23017 for app.example.com:18080: one finding, two attestations. It closes only
/// when neither tool reports it any more.
#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn one_cve_reported_by_groma_and_vigil_is_one_finding_closed_only_when_both_stop(
    pool: PgPool,
) {
    const CVE: &str = "CVE-2021-23017";
    let lab = Lab::new(pool).await;
    lab.install_fixture_tools();
    lab.groma_tool("groma_report.json");
    serve_web_on_the_cve_port(&lab);
    lab.tool("vigil", &vigil_reporting(CVE));
    let worker = lab.worker_with(
        lab.config(),
        FakeResolver::public(),
        Arc::new(NoIdentity),
        Arc::new(DatabaseFindingSink::new(lab.pool.clone())),
    );
    let first = lab.start(RunMode::Full).await;
    lab.drain(&worker).await;
    assert_eq!(lab.run_status(first).await, "succeeded");

    let state = cve_state(&lab, CVE).await;
    assert_eq!(state.len(), 1, "{state:?}");
    let (_, location, status, severity, evidence, sightings) = &state[0];
    assert_eq!(location, "app.example.com:18080");
    assert_eq!(status, "open");
    // Critical from vigil beats high from groma; both sightings of the run are one sighting row.
    assert_eq!((*severity, *sightings), (4, 1));
    assert_eq!(
        evidence["attested_by"],
        serde_json::json!(["groma", "vigil"])
    );
    assert!(
        evidence["tools"]["groma"]["report"]["kev"]
            .as_bool()
            .unwrap()
    );
    assert_eq!(evidence["tools"]["vigil"]["report"]["id"], CVE);
    // One definition, one CVE link, and groma's intelligence reached cve_intel (KEV flag included).
    let definitions: i64 =
        sqlx::query_scalar("SELECT count(*) FROM finding_definitions WHERE id = $1")
            .bind(format!("cve:{CVE}"))
            .fetch_one(&lab.pool)
            .await
            .unwrap();
    assert_eq!(definitions, 1);
    let intel: (bool, Option<f32>, Option<f32>) =
        sqlx::query_as("SELECT kev, cvss, epss FROM cve_intel WHERE cve = $1")
            .bind(CVE)
            .fetch_one(&lab.pool)
            .await
            .unwrap();
    assert_eq!(intel, (true, Some(7.7), Some(0.91)));
    let links: i64 = sqlx::query_scalar("SELECT count(*) FROM finding_cves WHERE cve = $1 AND finding_id IN (SELECT id FROM findings WHERE definition_id = $2)")
        .bind(CVE)
        .bind(format!("cve:{CVE}"))
        .fetch_one(&lab.pool)
        .await
        .unwrap();
    assert!(links >= 1);

    // groma stops reporting it but vigil still does: it stays open, attested by vigil only.
    lab.groma_report(&support::answering_on_443());
    let second = lab.start(RunMode::Full).await;
    lab.drain(&worker).await;
    assert_eq!(lab.run_status(second).await, "succeeded");
    let state = cve_state(&lab, CVE).await;
    assert_eq!(state[0].2, "open");
    assert_eq!(state[0].4["attested_by"], serde_json::json!(["vigil"]));
    assert!(state[0].4["tools"].get("groma").is_none());

    // vigil stops too: now it is fixed.
    lab.vigil_tool("");
    let third = lab.start(RunMode::Full).await;
    lab.drain(&worker).await;
    assert_eq!(lab.run_status(third).await, "succeeded");
    let state = cve_state(&lab, CVE).await;
    assert_eq!(state[0].2, "fixed");
    assert_eq!(state[0].4["attested_by"], serde_json::json!([]));

    // groma sees it again: the finding regresses with a single attestation.
    lab.groma_tool("groma_report.json");
    lab.start(RunMode::Full).await;
    lab.drain(&worker).await;
    let state = cve_state(&lab, CVE).await;
    assert_eq!(state[0].2, "regressed");
    assert_eq!(state[0].4["attested_by"], serde_json::json!(["groma"]));
}

/// A version-only match on a distribution package is not shown with the severity of the flaw.
#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn a_cve_matched_on_a_version_alone_is_capped(pool: PgPool) {
    let lab = Lab::new(pool).await;
    lab.install_fixture_tools();
    let report = |cve: &str, kev: bool| {
        format!(
            r#"{{"id":"{cve}","type":"{cve}","severity":"critical","host":"{PUBLIC_IP}","port":22,"protocol":"tcp","title":"t","kev":{kev},"version_unconfirmed":true}}"#
        )
    };
    lab.groma_report(&format!(
        r#"{{"findings":[{},{}]}}"#,
        report("CVE-2024-6387", false),
        report("CVE-2021-23017", true)
    ));
    let worker = lab.worker_with(
        lab.config(),
        FakeResolver::public(),
        Arc::new(NoIdentity),
        Arc::new(DatabaseFindingSink::new(lab.pool.clone())),
    );
    let run = lab.start(RunMode::Asm).await;
    lab.drain(&worker).await;
    assert_eq!(lab.run_status(run).await, "succeeded");

    let stored: Vec<(String, i16, i16, String)> = sqlx::query_as(
        "SELECT DISTINCT f.definition_id, f.severity, d.default_severity, f.confidence
         FROM findings f JOIN finding_definitions d ON d.id = f.definition_id
         WHERE f.definition_id LIKE 'cve:%' ORDER BY 1",
    )
    .fetch_all(&lab.pool)
    .await
    .unwrap();
    let unverified = |id: &str, severity| (id.to_owned(), severity, 4, "unverified".to_owned());
    assert_eq!(
        stored,
        [
            unverified("cve:CVE-2021-23017", 2),
            unverified("cve:CVE-2024-6387", 1)
        ]
    );
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn the_network_stage_skips_addresses_of_cdn_fronted_hosts(pool: PgPool) {
    let lab = Lab::new(pool).await;
    lab.install_fixture_tools();
    lab.groma_tool("groma_report.json");
    let mut connection = lab.pool.acquire().await.unwrap();
    assets::record_fact(
        &mut connection,
        lab.project,
        lab.root,
        "cdn",
        "cloudflare",
        &serde_json::json!({ "name": "cloudflare" }),
        "test",
    )
    .await
    .unwrap();
    drop(connection);
    let worker = lab.worker(FakeResolver::public());
    let run = lab.start(RunMode::Asm).await;
    lab.drain(&worker).await;
    assert_eq!(lab.run_status(run).await, "succeeded");
    assert!(
        !lab.tools_dir().join("groma.argv").exists(),
        "groma must not run against a CDN-fronted address"
    );
}

/// The `cdn` fact can be gone by the time of the port scan, when the host left the CNAME that showed it: what the last
/// probe recognised still keeps a shared edge from being scanned.
#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn the_network_stage_skips_hosts_the_probe_saw_behind_a_cdn(pool: PgPool) {
    let lab = Lab::new(pool).await;
    lab.install_fixture_tools();
    lab.groma_tool("groma_report.json");
    let mut connection = lab.pool.acquire().await.unwrap();
    assets::record_fact(
        &mut connection,
        lab.project,
        lab.root,
        "http",
        "https:443",
        &serde_json::json!({ "status": 200, "cdn_name": "Incapsula", "cdn_type": "waf" }),
        "httpx",
    )
    .await
    .unwrap();
    drop(connection);
    let worker = lab.worker(FakeResolver::public());
    let run = lab.start(RunMode::Asm).await;
    lab.drain(&worker).await;
    assert_eq!(lab.run_status(run).await, "succeeded");
    assert!(!lab.tools_dir().join("groma.argv").exists());
}

/// A cloud provider recorded as a CDN by an earlier version does not keep its machines from being port scanned.
#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn the_network_stage_scans_addresses_of_cloud_hosts(pool: PgPool) {
    let lab = Lab::new(pool).await;
    lab.install_fixture_tools();
    lab.groma_tool("groma_report.json");
    let mut connection = lab.pool.acquire().await.unwrap();
    assets::record_fact(
        &mut connection,
        lab.project,
        lab.root,
        "cdn",
        "azure",
        &serde_json::json!({ "name": "azure" }),
        "test",
    )
    .await
    .unwrap();
    drop(connection);
    let worker = lab.worker(FakeResolver::public());
    let run = lab.start(RunMode::Asm).await;
    lab.drain(&worker).await;
    assert_eq!(lab.run_status(run).await, "succeeded");
    assert!(lab.tools_dir().join("groma.argv").exists());
}

/// A nuclei template whose id and class are not a CVE but whose classification names one still merges with groma's
/// finding of that CVE on the same port.
#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn a_cve_only_named_in_the_nuclei_metadata_merges_with_groma_s_finding(pool: PgPool) {
    const CVE: &str = "CVE-2021-23017";
    let lab = Lab::new(pool).await;
    lab.install_fixture_tools();
    lab.groma_tool("groma_report.json");
    lab.tool(
        "vigil",
        r#"echo '{"scan_result":{"findings":[{"id":"nginx-resolver-overflow","type":"nuclei","severity":"high","title":"t","url":"http://app.example.com:18080/x","metadata":{"nuclei.cve":["CVE-2021-23017"],"nuclei.tags":["cve","nginx"]}}]}}'"#,
    );
    let worker = lab.worker_with(
        lab.config(),
        FakeResolver::public(),
        Arc::new(NoIdentity),
        Arc::new(DatabaseFindingSink::new(lab.pool.clone())),
    );
    let run = lab.start(RunMode::Full).await;
    lab.drain(&worker).await;
    assert_eq!(lab.run_status(run).await, "succeeded");

    let state = cve_state(&lab, CVE).await;
    assert_eq!(state.len(), 1, "{state:?}");
    assert_eq!(
        state[0].4["attested_by"],
        serde_json::json!(["groma", "vigil"])
    );
    let vigil_definitions: i64 =
        sqlx::query_scalar("SELECT count(*) FROM finding_definitions WHERE id = 'vigil:nuclei'")
            .fetch_one(&lab.pool)
            .await
            .unwrap();
    assert_eq!(vigil_definitions, 0);
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn a_configured_intel_cache_is_handed_to_groma_while_it_stays_offline(pool: PgPool) {
    let lab = Lab::new(pool).await;
    lab.install_fixture_tools();
    lab.groma_tool("groma_report.json");
    let cache = lab.dir.path().join("intel");
    std::fs::create_dir(&cache).unwrap();
    let mut config = lab.config();
    config.groma_cache_dir = Some(cache.clone());
    let worker = lab.worker_with(
        config,
        FakeResolver::public(),
        Arc::new(NoIdentity),
        Arc::new(limes_pipeline::LoggingFindingSink),
    );
    let run = lab.start(RunMode::Asm).await;
    lab.drain(&worker).await;
    assert_eq!(lab.run_status(run).await, "succeeded");
    let argv = std::fs::read_to_string(lab.tools_dir().join("groma.argv")).unwrap();
    let argv: Vec<&str> = argv.lines().collect();
    assert_eq!(&argv[..3], ["scan", "--safe", "--offline"]);
    let position = argv
        .iter()
        .position(|flag| *flag == "--intel-cache")
        .unwrap();
    assert_eq!(argv[position + 1], cache.to_str().unwrap());
}

/// An address that answered on no port is scanned a second time, and what that pass finds is kept.
#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn a_silent_address_is_scanned_again(pool: PgPool) {
    let lab = Lab::new(pool).await;
    lab.install_fixture_tools();
    lab.tool("httpx", "true");
    // Silent the first time it runs, answering on 443 after that.
    let answer = support::answering_on_443();
    lab.tool(
        "groma",
        &format!(
            "seen=\"$(dirname \"$0\")/groma.seen\"\nif [ -f \"$seen\" ]; then report='{answer}'; else report='{{\"findings\":[]}}'; : > \"$seen\"; fi\nwhile [ $# -gt 0 ]; do if [ \"$1\" = -o ]; then echo \"$report\" > \"$2\"; fi; shift; done"
        ),
    );
    let worker = lab.worker(FakeResolver::public());
    lab.start(RunMode::Asm).await;
    lab.drain(&worker).await;
    let ports = ports_of(&lab, lab.root).await;
    assert!(format!("{ports:?}").contains("tcp:443"), "{ports:?}");
}

/// A run over fewer ports proves nothing about the others: their facts stay and their findings stay open. A later run
/// that does scan them removes and closes them.
#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn a_narrower_port_list_removes_and_closes_nothing_outside_it(pool: PgPool) {
    let lab = Lab::new(pool).await;
    lab.install_fixture_tools();
    lab.tool("httpx", "true");
    let finding = |class: &str, port: u16, protocol: &str| {
        format!(
            r#"{{"type":"{class}","severity":"medium","host":"{PUBLIC_IP}","port":{port},"protocol":"{protocol}"}}"#
        )
    };
    let report = |findings: &[String]| format!(r#"{{"findings":[{}]}}"#, findings.join(","));
    lab.groma_report(&report(&[
        finding("open_port", 80, "tcp"),
        finding("open_port", 443, "tcp"),
        finding("open_port", 9999, "tcp"),
        finding("low-weak", 80, "tcp"),
        finding("high-weak", 9999, "tcp"),
        finding("CVE-2021-23017", 9999, "tcp"),
        finding("udp-weak", 53, "udp"),
        format!(
            r#"{{"type":"os-detected","severity":"info","host":"{PUBLIC_IP}","title":"OS guess: Linux (confidence 85/100)"}}"#
        ),
    ]));
    let scan = async |ports: &str| {
        let mut config = lab.config();
        config.groma_ports = limes_scanners::PortSpec::parse(ports).unwrap();
        let worker = lab.worker_with(
            config,
            FakeResolver::public(),
            Arc::new(NoIdentity),
            Arc::new(DatabaseFindingSink::new(lab.pool.clone())),
        );
        let run = lab.start(RunMode::Asm).await;
        lab.drain(&worker).await;
        assert_eq!(lab.run_status(run).await, "succeeded");
    };
    let keys = async || -> Vec<String> {
        sqlx::query_scalar(
            "SELECT key FROM asset_facts WHERE asset_id = $1 AND kind IN ('ports', 'tech') ORDER BY key",
        )
        .bind(lab.root)
        .fetch_all(&lab.pool)
        .await
        .unwrap()
    };
    let findings = async || -> Vec<(String, String)> {
        sqlx::query_as(
            "SELECT definition_id, status FROM findings WHERE asset_id = $1
             AND (definition_id LIKE 'groma:%' OR definition_id LIKE 'cve:%') ORDER BY definition_id",
        )
        .bind(lab.root)
        .fetch_all(&lab.pool)
        .await
        .unwrap()
    };
    let expected = |statuses: [&str; 4]| -> Vec<(String, String)> {
        [
            "cve:CVE-2021-23017",
            "groma:high-weak",
            "groma:low-weak",
            "groma:udp-weak",
        ]
        .into_iter()
        .zip(statuses)
        .map(|(id, status)| (id.to_owned(), status.to_owned()))
        .collect()
    };
    scan("1-65535").await;
    assert_eq!(keys().await, ["linux", "tcp:443", "tcp:80", "tcp:9999"]);
    assert_eq!(findings().await, expected(["open"; 4]));

    lab.groma_report(&report(&[finding("open_port", 443, "tcp")]));
    scan("1-1024").await;
    // Port 80 was scanned and is gone; 9999, UDP and the OS guess were not looked at.
    assert_eq!(keys().await, ["linux", "tcp:443", "tcp:9999"]);
    assert_eq!(
        findings().await,
        expected(["open", "open", "fixed", "open"])
    );

    scan("1-65535").await;
    assert_eq!(keys().await, ["tcp:443"]);
    assert_eq!(
        findings().await,
        expected(["fixed", "fixed", "fixed", "open"])
    );
}

/// Open ports besides 80 and 443 reach httpx as `name:port`, so a web service there is seen. Ports that cannot be
/// web services, or must not be probed, do not.
#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn open_web_ports_are_handed_to_the_probe(pool: PgPool) {
    let lab = Lab::new(pool).await;
    lab.install_fixture_tools();
    let port = |port: u16, extra: &str| {
        format!(
            r#"{{"type":"open_port","severity":"info","host":"{PUBLIC_IP}","port":{port},"protocol":"tcp"{extra}}}"#
        )
    };
    lab.groma_report(&format!(
        r#"{{"findings":[{},{},{},{},{}]}}"#,
        port(22, r#","service":"ssh","service_source":"probe""#),
        port(443, ""),
        port(3000, ""),
        port(8443, r#","service":"https","service_source":"probe""#),
        port(9100, r#","not_probed":true"#),
    ));
    let targets = lab.tools_dir().join("httpx.targets");
    lab.tool(
        "httpx",
        &format!(
            "while [ $# -gt 0 ]; do if [ \"$1\" = -l ]; then cat \"$2\" >> '{}'; fi; shift; done\n\
             echo '{{\"url\":\"https://app.example.com:8443\",\"status_code\":200,\"host_ip\":\"{PUBLIC_IP}\"}}'",
            targets.display()
        ),
    );
    let worker = lab.worker(FakeResolver::public());
    let run = lab.start(RunMode::Asm).await;
    lab.drain(&worker).await;
    assert_eq!(lab.run_status(run).await, "succeeded");

    let listed = std::fs::read_to_string(&targets).unwrap();
    let of_app: Vec<&str> = listed
        .lines()
        .filter(|line| line.split(':').next() == Some("app.example.com"))
        .collect();
    assert_eq!(
        of_app,
        [
            "app.example.com",
            "app.example.com:8443",
            "app.example.com:3000"
        ]
    );
    // Only vetted names are listed.
    assert!(!listed.contains("evil-example.com") && !listed.contains(PUBLIC_IP));
    let found: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM asset_facts WHERE kind = 'http' AND key = 'https:8443'",
    )
    .fetch_one(&lab.pool)
    .await
    .unwrap();
    assert_eq!(found, 1);
}

/// A group with a secret header must stay on the default web ports: an open port the network stage found is not
/// vetted to receive it, so it is dropped from the probe's target list entirely rather than probed bare.
#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn a_secret_header_s_group_is_not_probed_on_extra_open_ports(pool: PgPool) {
    let lab = Lab::new(pool).await;
    lab.install_fixture_tools();
    let port = |port: u16, extra: &str| {
        format!(
            r#"{{"type":"open_port","severity":"info","host":"{PUBLIC_IP}","port":{port},"protocol":"tcp"{extra}}}"#
        )
    };
    lab.groma_report(&format!(
        r#"{{"findings":[{}]}}"#,
        port(8443, r#","service":"https","service_source":"probe""#),
    ));
    let targets = lab.tools_dir().join("httpx.targets");
    lab.tool(
        "httpx",
        &format!(
            "while [ $# -gt 0 ]; do if [ \"$1\" = -l ]; then cat \"$2\" >> '{}'; fi; shift; done\n\
             echo '{{\"url\":\"https://app.example.com:8443\",\"status_code\":200,\"host_ip\":\"{PUBLIC_IP}\"}}'",
            targets.display()
        ),
    );

    let secrets = Arc::new(SecretBox::new(vec![Key::new(1, &[7u8; 32]).unwrap()]).unwrap());
    let mut connection = lab.pool.acquire().await.unwrap();
    let id = scan_identity::reserve_header_id(&mut *connection)
        .await
        .unwrap();
    let value = "s3cr3t-value-0123456789";
    let sealed = secrets
        .encrypt(value.as_bytes(), &seal_context(lab.project, id))
        .unwrap();
    scan_identity::put_header(
        &mut connection,
        lab.project,
        None,
        id,
        "X-Api-Key",
        StoredValue::Sealed {
            ciphertext: sealed.as_bytes(),
            last4: scan_identity::tail_of(value).as_deref(),
        },
        lab.user,
    )
    .await
    .unwrap();
    drop(connection);

    let worker = lab.worker_with(
        lab.config(),
        FakeResolver::public(),
        Arc::new(DatabaseIdentity::new(lab.pool.clone(), Some(secrets))),
        Arc::new(DatabaseFindingSink::new(lab.pool.clone())),
    );
    let run = lab.start(RunMode::Asm).await;
    lab.drain(&worker).await;
    assert_eq!(lab.run_status(run).await, "succeeded");

    let listed = std::fs::read_to_string(&targets).unwrap();
    let of_app: Vec<&str> = listed
        .lines()
        .filter(|line| line.split(':').next() == Some("app.example.com"))
        .collect();
    assert_eq!(
        of_app,
        ["app.example.com"],
        "the secret-bearing group must not be probed on :8443: {listed}"
    );
}

/// A host's port, once recorded as an http/https fact, must keep being probed even after the host moves to another
/// address: a stale DNS answer at plan time must never quietly drop it and let it be marked fixed.
#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn a_stored_service_s_port_is_probed_again_after_the_host_s_address_changes(pool: PgPool) {
    const OLD_IP: &str = PUBLIC_IP;
    const NEW_IP: &str = "203.0.114.9";

    let lab = Lab::new(pool).await;
    lab.install_fixture_tools();
    let marker = lab.dir.path().join("groma-ran-once");
    lab.tool(
        "groma",
        &format!(
            "while [ $# -gt 0 ]; do if [ \"$1\" = -o ]; then out=\"$2\"; fi; shift; done\n\
             if [ -f '{marker}' ]; then\n\
             printf '{{\"findings\":[]}}' > \"$out\"\n\
             else\n\
             touch '{marker}'\n\
             printf '{{\"findings\":[{{\"type\":\"open_port\",\"severity\":\"info\",\"host\":\"{OLD_IP}\",\"port\":8443,\"protocol\":\"tcp\",\"service\":\"https\",\"service_source\":\"probe\"}}]}}' > \"$out\"\n\
             fi",
            marker = marker.display()
        ),
    );
    let targets = lab.tools_dir().join("httpx.targets");
    lab.tool(
        "httpx",
        &format!(
            "while [ $# -gt 0 ]; do if [ \"$1\" = -l ]; then cat \"$2\" >> '{}'; fi; shift; done\n\
             echo '{{\"url\":\"https://app.example.com:8443\",\"status_code\":200,\"host_ip\":\"{OLD_IP}\"}}'",
            targets.display()
        ),
    );

    // Round 1: the host resolves to its original address, groma finds :8443 open and httpx records the service.
    let worker = lab.worker(FakeResolver::public());
    let run = lab.start(RunMode::Asm).await;
    lab.drain(&worker).await;
    assert_eq!(
        lab.run_status(run).await,
        "succeeded",
        "{:?}",
        lab.job_states(run).await
    );
    let found: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM asset_facts WHERE kind = 'http' AND key = 'https:8443'",
    )
    .fetch_one(&lab.pool)
    .await
    .unwrap();
    assert_eq!(found, 1, "the first round must have recorded the service");
    std::fs::remove_file(&targets).unwrap();

    // Round 2: the host now resolves elsewhere and groma reports nothing open there, but :8443 was proven once and
    // must still be probed.
    let worker = lab.worker(FakeResolver::public().with("app.example.com", &[NEW_IP]));
    let run = lab.start(RunMode::Asm).await;
    lab.drain(&worker).await;
    assert_eq!(
        lab.run_status(run).await,
        "succeeded",
        "{:?}",
        lab.job_states(run).await
    );

    let listed = std::fs::read_to_string(&targets).unwrap();
    let of_app: Vec<&str> = listed
        .lines()
        .filter(|line| line.split(':').next() == Some("app.example.com"))
        .collect();
    assert!(
        of_app.contains(&"app.example.com:8443"),
        "a known service's port must survive a DNS change, not be dropped and marked fixed: {listed}"
    );
}
