//! Remote workers end to end: a real HTTP server, a real worker with a fake groma, and Postgres (`DATABASE_URL`).

use axum::Router;
use limes_core::asset::AssetKind;
use limes_db::scans::{RunMode, RunTrigger};
use limes_db::users::{self, NewUser};
use limes_db::zones::{self, RemoteWorker};
use limes_db::{assets, projects, scans};
use limes_pipeline::remote::{
    Directive, Gateway, GatewayError, LocalNetworks, RemoteOutcome, RemoteResult, RemoteStep,
    RemoteTools,
};
use limes_pipeline::{PipelineError, start_run};
use limes_remote::agent::{self, AgentError, State};
use limes_remote::server;
use sqlx::PgPool;
use std::net::{IpAddr, SocketAddr};
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::time::Duration;
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

const NETWORK: &str = "10.20.0.0/30";
const ADDRESS: &str = "10.20.0.1";

struct Site {
    pool: PgPool,
    admin: i64,
    project: i64,
    zone: i64,
    gateway: Gateway,
    dir: TempDir,
}

async fn project(pool: &PgPool, name: &str, admin: i64) -> i64 {
    projects::create(pool, name, name, admin).await.unwrap().id
}

impl Site {
    async fn new(pool: PgPool) -> Self {
        let user = NewUser {
            username: "root",
            email: None,
            password_hash: None,
            is_global_admin: true,
        };
        let admin = users::create(&pool, &user).await.unwrap().id;
        let project = project(&pool, "alpha", admin).await;
        let mut connection = pool.acquire().await.unwrap();
        let zone = zones::create_zone(&mut connection, project, "Lyon", admin)
            .await
            .unwrap()
            .id;
        drop(connection);
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir(dir.path().join("tools")).unwrap();
        Self {
            gateway: Gateway::new(pool.clone(), Some("22,80")).unwrap(),
            pool,
            admin,
            project,
            zone,
            dir,
        }
    }

    async fn approve(&self, network: &str) -> i64 {
        let mut connection = self.pool.acquire().await.unwrap();
        zones::approve_network(
            &mut connection,
            self.project,
            self.zone,
            network,
            30,
            self.admin,
        )
        .await
        .unwrap();
        self.asset(network).await
    }

    async fn asset(&self, value: &str) -> i64 {
        sqlx::query_scalar("SELECT id FROM assets WHERE project_id = $1 AND value = $2")
            .bind(self.project)
            .bind(value)
            .fetch_one(&self.pool)
            .await
            .unwrap()
    }

    async fn start(&self, asset: i64) -> Result<i64, PipelineError> {
        let mut transaction = self.pool.begin().await.unwrap();
        let run = start_run(
            &mut transaction,
            self.project,
            asset,
            RunMode::Asm,
            RunTrigger::Manual,
            Some(self.admin),
        )
        .await?;
        transaction.commit().await.unwrap();
        Ok(run)
    }

    async fn token(&self, zone: i64) -> String {
        let token = limes_crypto::new_enrolment_token().unwrap();
        let mut connection = self.pool.acquire().await.unwrap();
        zones::create_enrolment(&mut connection, zone, "box", &token, self.admin)
            .await
            .unwrap();
        token.token
    }

    /// An approved worker of the zone and its credential.
    async fn worker(&self, zone: i64) -> (RemoteWorker, String) {
        let token = self.token(zone).await;
        let credential = limes_crypto::new_worker_token().unwrap();
        let mut connection = self.pool.acquire().await.unwrap();
        let enrolled = zones::enrol(&mut connection, &token, &credential, "0.1.0")
            .await
            .unwrap()
            .enrolled()
            .unwrap();
        zones::approve_worker(&mut connection, enrolled.worker_id, self.admin)
            .await
            .unwrap()
            .unwrap();
        let worker = zones::authenticate_worker(&self.pool, &credential.token)
            .await
            .unwrap()
            .unwrap();
        (worker, credential.token)
    }

    async fn run_status(&self, run: i64) -> (String, Option<String>) {
        sqlx::query_as(
            "SELECT r.status, (SELECT max(error) FROM scan_jobs WHERE run_id = r.id) FROM scan_runs r WHERE r.id = $1",
        )
        .bind(run)
        .fetch_one(&self.pool)
        .await
        .unwrap()
    }

    async fn count(&self, sql: &'static str) -> i64 {
        sqlx::query_scalar(sql).fetch_one(&self.pool).await.unwrap()
    }

    /// Serves the worker endpoints on loopback and returns the address.
    async fn serve(&self) -> String {
        let app: Router = server::router(
            self.gateway.clone(),
            vec!["127.0.0.1".to_owned()],
            Vec::new(),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(
                listener,
                app.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .await
            .unwrap();
        });
        format!("http://{address}")
    }

    /// A fake groma that reports port 22 of `addresses`, and notes the arguments it was given.
    fn groma(&self, addresses: &[&str]) {
        let path = self.dir.path().join("tools/groma");
        let script = format!(
            "#!/bin/sh\nprintf '%s\\n' \"$@\" >> '{}'\nwhile [ $# -gt 0 ]; do if [ \"$1\" = -o ]; then out=\"$2\"; fi; shift; done\ncat > \"$out\" <<'LIMES_EOF'\n{}\nLIMES_EOF\n",
            self.argv().display(),
            report(addresses),
        );
        std::fs::write(&path, script).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
    }

    fn argv(&self) -> PathBuf {
        self.dir.path().join("groma.argv")
    }

    fn tools(&self) -> RemoteTools {
        RemoteTools {
            tools_dir: self.dir.path().join("tools"),
            work_dir: self.dir.path().join("work"),
            groma_cache_dir: None,
        }
    }
}

fn report(addresses: &[&str]) -> String {
    let findings: Vec<_> = addresses
        .iter()
        .map(|address| {
            serde_json::json!({
                "id": format!("port-{address}"), "tool": "groma", "type": "open_port", "severity": "info",
                "title": "Port 22/tcp open", "host": address, "port": 22, "protocol": "tcp", "service": "ssh",
                "product": "OpenSSH", "version": "9.6"
            })
        })
        .collect();
    serde_json::json!({
        "version": "1.0.0", "tool": "groma", "targets": addresses, "findings": findings,
        "summary": {"total_findings": addresses.len(), "critical": 0, "high": 0, "medium": 0, "low": 0,
                    "info": addresses.len()},
        "kev_checked": true
    })
    .to_string()
}

fn result_for(addresses: &[&str]) -> RemoteResult {
    RemoteResult {
        steps: vec![RemoteStep {
            addresses: addresses.iter().map(|text| text.parse().unwrap()).collect(),
            log: None,
            report: Some(report(addresses)),
        }],
        outcome: RemoteOutcome::Completed,
    }
}

fn networks(text: &str) -> LocalNetworks {
    LocalNetworks::parse(text, Vec::new()).unwrap()
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn a_worker_enrols_waits_for_approval_scans_and_reports(pool: PgPool) {
    let site = Site::new(pool).await;
    let network = site.approve(NETWORK).await;
    let run = site.start(network).await.unwrap();
    // The first address answers; the report also names an address outside the order.
    site.groma(&[ADDRESS, "10.99.0.1"]);
    let server = site.serve().await;
    let state_file = site.dir.path().join("state");
    let token = site.token(site.zone).await;

    let name = agent::enrol(&server, &token, &state_file).await.unwrap();
    let mode = std::fs::metadata(&state_file).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o600);
    // The token works once.
    let again = agent::enrol(&server, &token, &site.dir.path().join("other")).await;
    assert!(matches!(again, Err(AgentError::Refused)));
    assert!(!site.dir.path().join("other").exists());

    let state = State::load(&state_file).unwrap();
    let allowed = networks("10.20.0.0/16");
    let waiting = agent::run_once(&state, &site.tools(), &allowed).await;
    assert!(matches!(waiting, Err(AgentError::NotApproved)));
    let worker: i64 = sqlx::query_scalar("SELECT id FROM workers WHERE name = $1")
        .bind(&name)
        .fetch_one(&site.pool)
        .await
        .unwrap();
    let mut connection = site.pool.acquire().await.unwrap();
    zones::approve_worker(&mut connection, worker, site.admin)
        .await
        .unwrap()
        .unwrap();

    assert!(
        agent::run_once(&state, &site.tools(), &allowed)
            .await
            .unwrap()
    );
    let (status, error) = site.run_status(run).await;
    assert_eq!(status, "succeeded", "{error:?}");
    let argv = std::fs::read_to_string(site.argv()).unwrap();
    assert!(argv.contains(ADDRESS) && argv.contains("--safe") && argv.contains("--offline"));

    let host = site.asset(ADDRESS).await;
    let facts = assets::facts(&site.pool, site.project, host).await.unwrap();
    let port = facts.iter().find(|fact| fact.key == "tcp:22").unwrap();
    assert_eq!(port.value["service"], "ssh");
    let (zone, authorised): (Option<i64>, bool) =
        sqlx::query_as("SELECT zone_id, active_authorized FROM assets WHERE id = $1")
            .bind(host)
            .fetch_one(&site.pool)
            .await
            .unwrap();
    assert_eq!((zone, authorised), (Some(site.zone), false));
    assert_eq!(
        site.count("SELECT count(*) FROM assets WHERE value = '10.99.0.1'")
            .await,
        0
    );
    // A port scan is all a zone gets.
    assert_eq!(
        site.count("SELECT count(*) FROM scan_jobs WHERE stage <> 'network'")
            .await,
        0
    );
    assert_eq!(
        site.count("SELECT count(*) FROM audit_events WHERE action = 'remote_worker_enrolled'")
            .await,
        1
    );
    assert!(
        !agent::run_once(&state, &site.tools(), &allowed)
            .await
            .unwrap()
    );

    // Revoking ends the credential at once.
    zones::revoke_worker(&mut connection, worker)
        .await
        .unwrap()
        .unwrap();
    let revoked = agent::run_once(&state, &site.tools(), &allowed).await;
    assert!(matches!(revoked, Err(AgentError::Refused)));
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn a_worker_scans_nothing_outside_its_own_list(pool: PgPool) {
    let site = Site::new(pool).await;
    let network = site.approve(NETWORK).await;
    let run = site.start(network).await.unwrap();
    site.groma(&[ADDRESS]);
    let server = site.serve().await;
    let (worker, credential) = site.worker(site.zone).await;
    let state: State = serde_json::from_value(serde_json::json!({
        "server": server, "worker": worker.name, "credential": credential
    }))
    .unwrap();
    assert!(
        agent::run_once(&state, &site.tools(), &networks("192.168.0.0/16"))
            .await
            .unwrap()
    );
    assert!(!site.argv().exists(), "no tool may run");
    let (status, error) = site.run_status(run).await;
    assert_eq!(status, "failed");
    assert!(error.unwrap().contains("refused"));
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn enrolment_tokens_expire_and_die_with_their_zone(pool: PgPool) {
    let site = Site::new(pool).await;
    let mut connection = site.pool.acquire().await.unwrap();
    let credential = limes_crypto::new_worker_token().unwrap();

    let token = site.token(site.zone).await;
    sqlx::query("UPDATE worker_enrolments SET expires_at = now()")
        .execute(&site.pool)
        .await
        .unwrap();
    assert!(
        zones::enrol(&mut connection, &token, &credential, "1")
            .await
            .unwrap()
            .enrolled()
            .is_none()
    );

    let token = site.token(site.zone).await;
    // The right token with another secret, and a credential in the place of a token.
    let mut forged = token.clone();
    let last = forged.pop().unwrap();
    forged.push(if last == 'A' { 'B' } else { 'A' });
    for wrong in [forged.as_str(), &credential.token, "", "lme_x"] {
        assert!(
            zones::enrol(&mut connection, wrong, &credential, "1")
                .await
                .unwrap()
                .enrolled()
                .is_none(),
            "{wrong}"
        );
        assert!(
            zones::authenticate_worker(&site.pool, wrong)
                .await
                .unwrap()
                .is_none()
        );
    }
    zones::set_zone_enabled(&mut connection, site.zone, false)
        .await
        .unwrap();
    assert!(
        zones::enrol(&mut connection, &token, &credential, "1")
            .await
            .unwrap()
            .enrolled()
            .is_none()
    );
    // Only hashes are stored.
    let secret = token.rsplit('_').next().unwrap().to_owned();
    let stored: String =
        sqlx::query_scalar("SELECT string_agg(row_to_json(e)::text, '') FROM worker_enrolments e")
            .fetch_one(&site.pool)
            .await
            .unwrap();
    assert!(!stored.contains(&secret));
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn a_worker_only_touches_its_own_jobs(pool: PgPool) {
    let site = Site::new(pool).await;
    let network = site.approve(NETWORK).await;
    let run = site.start(network).await.unwrap();
    let mut connection = site.pool.acquire().await.unwrap();
    let other_zone = zones::create_zone(&mut connection, site.project, "Paris", site.admin)
        .await
        .unwrap()
        .id;
    let (worker, _) = site.worker(site.zone).await;
    let (neighbour, _) = site.worker(site.zone).await;
    let (stranger, _) = site.worker(other_zone).await;

    // A worker of another zone is not offered the job.
    assert!(site.gateway.claim(&stranger).await.unwrap().is_none());
    let order = site.gateway.claim(&worker).await.unwrap().unwrap();
    let (job, attempt) = (order.job_id(), order.attempt());
    let order_text = serde_json::to_string(&order).unwrap();
    assert!(!order_text.contains("alpha") && !order_text.contains("Lyon"));

    for other in [&neighbour, &stranger] {
        assert_eq!(
            site.gateway.heartbeat(other, job, attempt).await.unwrap(),
            Directive::Lost
        );
        let vetted = site
            .gateway
            .vet(other, job, attempt, &[ADDRESS.parse().unwrap()])
            .await;
        assert!(matches!(vetted, Err(GatewayError::NotYours)));
        let reported = site
            .gateway
            .report(other, job, attempt, result_for(&[ADDRESS]))
            .await;
        assert!(matches!(reported, Err(GatewayError::NotYours)));
    }
    let wrong_attempt = site
        .gateway
        .report(&worker, job, attempt + 1, result_for(&[ADDRESS]))
        .await;
    assert!(matches!(wrong_attempt, Err(GatewayError::NotYours)));
    assert_eq!(
        site.gateway.heartbeat(&worker, job, attempt).await.unwrap(),
        Directive::Continue
    );

    // Vetting answers with the addresses of the order only.
    let asked: Vec<IpAddr> = [ADDRESS, "10.20.0.77", "169.254.169.254", "8.8.8.8"]
        .iter()
        .map(|text| text.parse().unwrap())
        .collect();
    let vetted = site
        .gateway
        .vet(&worker, job, attempt, &asked)
        .await
        .unwrap();
    assert_eq!(vetted, asked[..1]);

    // Results outside the order are dropped, even when the step claims a good address.
    let mut result = result_for(&[ADDRESS]);
    result.steps[0].report = Some(report(&[ADDRESS, "10.20.0.77", "8.8.8.8"]));
    result
        .steps
        .extend(result_for(&["10.30.0.1", "93.184.216.34"]).steps);
    site.gateway
        .report(&worker, job, attempt, result.clone())
        .await
        .unwrap();
    assert_eq!(site.run_status(run).await.0, "succeeded");
    let stored: Vec<String> =
        sqlx::query_scalar("SELECT value FROM assets WHERE kind = 'ip' ORDER BY value")
            .fetch_all(&site.pool)
            .await
            .unwrap();
    assert_eq!(stored, [ADDRESS]);

    let twice = site.gateway.report(&worker, job, attempt, result).await;
    assert!(matches!(twice, Err(GatewayError::NotYours)));
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn a_withdrawn_approval_stops_the_scan_and_drops_its_results(pool: PgPool) {
    let site = Site::new(pool).await;
    let network = site.approve(NETWORK).await;
    let run = site.start(network).await.unwrap();
    let (worker, _) = site.worker(site.zone).await;
    let order = site.gateway.claim(&worker).await.unwrap().unwrap();
    let (job, attempt) = (order.job_id(), order.attempt());
    sqlx::query("UPDATE zone_networks SET expires_at = now()")
        .execute(&site.pool)
        .await
        .unwrap();
    assert_eq!(
        site.gateway.heartbeat(&worker, job, attempt).await.unwrap(),
        Directive::Stop
    );
    let vetted = site
        .gateway
        .vet(&worker, job, attempt, &[ADDRESS.parse().unwrap()])
        .await
        .unwrap();
    assert!(vetted.is_empty());
    site.gateway
        .report(&worker, job, attempt, result_for(&[ADDRESS]))
        .await
        .unwrap();
    let (status, error) = site.run_status(run).await;
    assert_eq!(status, "failed");
    assert!(error.unwrap().starts_with("scope_refused"));
    assert_eq!(
        site.count("SELECT count(*) FROM assets WHERE kind = 'ip'")
            .await,
        0
    );
    let mut connection = site.pool.acquire().await.unwrap();
    let again = scans::ensure_can_start_run(
        &mut connection,
        site.project,
        network,
        scans::ZoneScans::Allowed,
    )
    .await;
    assert!(again.is_err(), "no new run either");
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn an_exclusion_rule_leaves_an_address_out_of_the_order(pool: PgPool) {
    let site = Site::new(pool).await;
    let network = site.approve(NETWORK).await;
    limes_db::scope_rules::add_rule(&site.pool, site.project, "cidr", ADDRESS, None, site.admin)
        .await
        .unwrap();
    site.start(network).await.unwrap();
    let (worker, _) = site.worker(site.zone).await;
    let order = site.gateway.claim(&worker).await.unwrap().unwrap();
    let text = serde_json::to_string(&order).unwrap();
    assert!(text.contains("\"10.20.0.2\"") && !text.contains("\"10.20.0.1\""));
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn a_disabled_zone_locks_its_workers_out(pool: PgPool) {
    let site = Site::new(pool).await;
    let (_, credential) = site.worker(site.zone).await;
    let mut connection = site.pool.acquire().await.unwrap();
    zones::set_zone_enabled(&mut connection, site.zone, false)
        .await
        .unwrap();
    let locked_out = zones::authenticate_worker(&site.pool, &credential)
        .await
        .unwrap();
    assert!(locked_out.is_none());
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn only_private_networks_that_do_not_overlap_are_approved(pool: PgPool) {
    let site = Site::new(pool).await;
    site.approve("10.20.0.0/24").await;
    // Renewing is fine.
    site.approve("10.20.0.0/24").await;
    let mut connection = site.pool.acquire().await.unwrap();
    let other = zones::create_zone(&mut connection, site.project, "Paris", site.admin)
        .await
        .unwrap()
        .id;
    for (zone, network, days) in [
        (site.zone, "8.8.8.0/24", 30),
        (site.zone, "169.254.169.0/24", 30),
        (site.zone, "127.0.0.0/24", 30),
        (site.zone, "10.0.0.0/8", 30),
        (site.zone, "app.example.com", 30),
        (site.zone, "10.50.0.0/24", 0),
        (site.zone, "10.50.0.0/24", 366),
        (site.zone, "10.20.0.128/25", 30),
        (other, "10.20.0.0/24", 30),
        (other + 100, "10.50.0.0/24", 30),
    ] {
        let refused = zones::approve_network(
            &mut connection,
            site.project,
            zone,
            network,
            days,
            site.admin,
        )
        .await;
        assert!(refused.is_err(), "{zone} {network} {days}");
    }
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn zone_assets_never_reach_the_instances_own_workers(pool: PgPool) {
    let site = Site::new(pool).await;
    let network = site.approve(NETWORK).await;
    site.start(network).await.unwrap();
    assert_eq!(
        site.count("SELECT count(*) FROM jobs WHERE queue <> 'remote'")
            .await,
        0
    );
    let options = limes_jobs::ClaimOptions {
        worker_id: "local".to_owned(),
        batch: 10,
        lease_seconds: 60,
        per_project_cap: 10,
    };
    for queue in [limes_jobs::Queue::Scan, limes_jobs::Queue::Io] {
        assert!(
            limes_jobs::claim(&site.pool, queue, &options)
                .await
                .unwrap()
                .is_empty()
        );
    }
    let mut connection = site.pool.acquire().await.unwrap();
    assert!(
        !scans::is_approved_address(&mut connection, site.project, network)
            .await
            .unwrap()
    );
    // The table itself refuses the flag that would admit it to the ordinary scans.
    let flagged = sqlx::query("UPDATE assets SET active_authorized = true WHERE id = $1")
        .bind(network)
        .execute(&site.pool)
        .await;
    assert!(flagged.is_err());
    // An ordinary private address is still no target.
    assert!(
        assets::add_manual(
            &site.pool,
            site.project,
            AssetKind::Cidr,
            "10.60.0.0/24",
            site.admin
        )
        .await
        .is_err()
    );
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn requests_without_a_good_credential_all_get_the_same_answer(pool: PgPool) {
    let site = Site::new(pool).await;
    let server = site.serve().await;
    let (_, credential) = site.worker(site.zone).await;
    let client = reqwest::Client::new();
    let mut answers = Vec::new();
    for token in [None, Some("nonsense"), Some("lmw_unknown_secret")] {
        let mut request = client
            .post(format!("{server}/worker/v1/claim"))
            .body("{\"protocol\":1}");
        if let Some(token) = token {
            request = request.bearer_auth(token);
        }
        let response = request.send().await.unwrap();
        answers.push((response.status().as_u16(), response.text().await.unwrap()));
    }
    assert_eq!(answers[0].0, 401);
    assert!(answers.iter().all(|answer| *answer == answers[0]));
    let ask = |path: &str| {
        client
            .post(format!("{server}/worker/v1/{path}"))
            .bearer_auth(&credential)
    };
    let old = ask("claim").body("{\"protocol\":0}").send().await.unwrap();
    assert_eq!(old.status(), 426);
    let browser = ask("claim")
        .header("cookie", "a=b")
        .body("{\"protocol\":1}")
        .send()
        .await
        .unwrap();
    assert_eq!(browser.status(), 401);
    let elsewhere = ask("claim")
        .header("host", "evil.example")
        .body("{\"protocol\":1}")
        .send()
        .await
        .unwrap();
    assert_eq!(elsewhere.status(), 421);
    let foreign = ask("jobs/999/1/result")
        .body("{\"steps\":[],\"outcome\":\"completed\"}")
        .send()
        .await
        .unwrap();
    assert_eq!(foreign.status(), 409);
}

/// Sends the head of a result request that announces `length` bytes, and none of them.
async fn open_upload(
    server: &str,
    credential: &str,
    job: i64,
    attempt: i32,
    length: usize,
) -> TcpStream {
    let address = server.trim_start_matches("http://");
    let mut stream = TcpStream::connect(address).await.unwrap();
    let head = format!(
        "POST /worker/v1/jobs/{job}/{attempt}/result HTTP/1.1\r\nhost: 127.0.0.1\r\nauthorization: Bearer {credential}\r\ncontent-length: {length}\r\nconnection: close\r\n\r\n"
    );
    stream.write_all(head.as_bytes()).await.unwrap();
    stream
}

/// The status of the answer, which must come without the rest of the body.
async fn status_of(stream: &mut TcpStream) -> u16 {
    let mut head = [0u8; 12];
    tokio::time::timeout(Duration::from_secs(10), stream.read_exact(&mut head))
        .await
        .expect("an answer before the body is complete")
        .unwrap();
    std::str::from_utf8(&head[9..]).unwrap().parse().unwrap()
}

impl Site {
    /// A job of the zone, held by `worker`.
    async fn held_job(&self, worker: &RemoteWorker) -> (i64, i32) {
        let network = self.approve(NETWORK).await;
        self.start(network).await.unwrap();
        let order = self.gateway.claim(worker).await.unwrap().unwrap();
        (order.job_id(), order.attempt())
    }

    async fn lease_seconds(&self, job: i64) -> f64 {
        sqlx::query_scalar(
            "SELECT extract(epoch FROM lease_until - now())::float8 FROM jobs WHERE id = $1",
        )
        .bind(job)
        .fetch_one(&self.pool)
        .await
        .unwrap()
    }

    /// Waits until the server has accepted the head of an upload, which extends the lease.
    async fn upload_accepted(&self, job: i64) {
        for _ in 0..200 {
            if self.lease_seconds(job).await > 300.0 {
                return;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        panic!("the upload was not accepted");
    }
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn a_result_is_refused_before_its_body_is_read(pool: PgPool) {
    let site = Site::new(pool).await;
    let server = site.serve().await;
    let (worker, credential) = site.worker(site.zone).await;
    let (other, other_credential) = site.worker(site.zone).await;
    let (job, attempt) = site.held_job(&worker).await;

    let mut foreign = open_upload(&server, &other_credential, job, attempt, 1000).await;
    assert_eq!(status_of(&mut foreign).await, 409);
    let mut stale = open_upload(&server, &credential, job, attempt + 1, 1000).await;
    assert_eq!(status_of(&mut stale).await, 409);
    sqlx::query("UPDATE workers SET approved_at = NULL WHERE id = $1")
        .bind(other.id)
        .execute(&site.pool)
        .await
        .unwrap();
    let mut unapproved = open_upload(&server, &other_credential, job, attempt, 1000).await;
    assert_eq!(status_of(&mut unapproved).await, 403);

    // One result at a time for each worker; the place is free again once the first is gone.
    let first = open_upload(&server, &credential, job, attempt, 1000).await;
    site.upload_accepted(job).await;
    let mut second = open_upload(&server, &credential, job, attempt, 1000).await;
    assert_eq!(status_of(&mut second).await, 429);
    // A heartbeat meanwhile does not shorten what the upload was given.
    site.gateway.heartbeat(&worker, job, attempt).await.unwrap();
    assert!(site.lease_seconds(job).await > 300.0);
    drop(first);
    let body = serde_json::to_string(&result_for(&[ADDRESS])).unwrap();
    let mut accepted = 0;
    for _ in 0..100 {
        let mut again = open_upload(&server, &credential, job, attempt, body.len()).await;
        again.write_all(body.as_bytes()).await.unwrap();
        accepted = status_of(&mut again).await;
        if accepted != 429 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(accepted, 204);
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn a_worker_revoked_while_it_sends_stores_nothing(pool: PgPool) {
    let site = Site::new(pool).await;
    let server = site.serve().await;
    let (worker, credential) = site.worker(site.zone).await;
    let (job, attempt) = site.held_job(&worker).await;
    let body = serde_json::to_string(&result_for(&[ADDRESS])).unwrap();
    let mut upload = open_upload(&server, &credential, job, attempt, body.len()).await;
    site.upload_accepted(job).await;
    let mut connection = site.pool.acquire().await.unwrap();
    zones::revoke_worker(&mut connection, worker.id)
        .await
        .unwrap()
        .unwrap();
    upload.write_all(body.as_bytes()).await.unwrap();
    assert_eq!(status_of(&mut upload).await, 401);
    // Nor does the gateway take it from someone who was authenticated earlier.
    let late = site
        .gateway
        .report(&worker, job, attempt, result_for(&[ADDRESS]))
        .await;
    assert!(matches!(late, Err(GatewayError::NotYours)));
    assert_eq!(
        site.count("SELECT count(*) FROM assets WHERE kind = 'ip'")
            .await,
        0
    );
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn an_overdue_attempt_reports_nothing(pool: PgPool) {
    let site = Site::new(pool).await;
    let (worker, _) = site.worker(site.zone).await;
    let (job, attempt) = site.held_job(&worker).await;
    sqlx::query("UPDATE remote_executions SET created_at = now() - interval '25 hours'")
        .execute(&site.pool)
        .await
        .unwrap();
    let begun = site.gateway.begin_report(&worker, job, attempt).await;
    assert!(matches!(begun, Err(GatewayError::NotYours)));
    let reported = site
        .gateway
        .report(&worker, job, attempt, result_for(&[ADDRESS]))
        .await;
    assert!(matches!(reported, Err(GatewayError::NotYours)));
    assert_eq!(
        site.gateway.heartbeat(&worker, job, attempt).await.unwrap(),
        Directive::Lost
    );
    assert!(site.lease_seconds(job).await <= 120.0, "not extended");
    assert_eq!(
        site.count("SELECT count(*) FROM assets WHERE kind = 'ip'")
            .await,
        0
    );
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn each_worker_has_its_own_request_budget(pool: PgPool) {
    let site = Site::new(pool).await;
    let server = site.serve().await;
    let (_, busy) = site.worker(site.zone).await;
    let (_, quiet) = site.worker(site.zone).await;
    let client = reqwest::Client::new();
    let claim = async |credential: &str| {
        client
            .post(format!("{server}/worker/v1/claim"))
            .bearer_auth(credential)
            .body("{\"protocol\":1}")
            .send()
            .await
            .unwrap()
            .status()
            .as_u16()
    };
    let mut answers = Vec::new();
    for _ in 0..241 {
        answers.push(claim(&busy).await);
    }
    assert!(answers[..240].iter().all(|status| *status == 200));
    assert_eq!(answers[240], 429);
    assert_eq!(claim(&quiet).await, 200, "same address, another worker");
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn a_used_token_presented_again_is_audited_once(pool: PgPool) {
    let site = Site::new(pool).await;
    let server = site.serve().await;
    let token = site.token(site.zone).await;
    let file = |name: &str| site.dir.path().join(name);
    agent::enrol(&server, &token, &file("first")).await.unwrap();
    for name in ["second", "third"] {
        let refused = agent::enrol(&server, &token, &file(name)).await;
        assert!(matches!(refused, Err(AgentError::Refused)));
    }
    // A token that was never issued leaves no trace in the log.
    let unknown = limes_crypto::new_enrolment_token().unwrap();
    let refused = agent::enrol(&server, &unknown.token, &file("fourth")).await;
    assert!(matches!(refused, Err(AgentError::Refused)));
    let events: Vec<(String, String, i64)> = sqlx::query_as(
        "SELECT target, detail ->> 'reason', project_id FROM audit_events WHERE action = 'remote_worker_token_refused'",
    )
    .fetch_all(&site.pool)
    .await
    .unwrap();
    assert_eq!(
        events,
        [("box".to_owned(), "used".to_owned(), site.project)]
    );
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn unused_tokens_end_with_a_revocation_and_when_the_zone_is_turned_off(pool: PgPool) {
    let site = Site::new(pool).await;
    let mut connection = site.pool.acquire().await.unwrap();
    let credential = limes_crypto::new_worker_token().unwrap();
    let revoked = site.token(site.zone).await;
    let open = zones::list_open_enrolments(&site.pool, site.project)
        .await
        .unwrap();
    assert!(
        zones::revoke_enrolment(&mut connection, open[0].id)
            .await
            .unwrap()
            .is_some()
    );
    let forgotten = site.token(site.zone).await;
    for enabled in [false, true] {
        zones::set_zone_enabled(&mut connection, site.zone, enabled)
            .await
            .unwrap();
    }
    for token in [revoked, forgotten] {
        let outcome = zones::enrol(&mut connection, &token, &credential, "1")
            .await
            .unwrap();
        assert!(
            outcome.enrolled().is_none(),
            "turning the zone on again revives nothing"
        );
    }
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn hanging_up_makes_no_room_while_the_result_is_stored(pool: PgPool) {
    let site = Site::new(pool).await;
    let server = site.serve().await;
    let (worker, credential) = site.worker(site.zone).await;
    let (job, attempt) = site.held_job(&worker).await;
    let run: i64 = sqlx::query_scalar("SELECT run_id FROM jobs WHERE id = $1")
        .bind(job)
        .fetch_one(&site.pool)
        .await
        .unwrap();
    let body = serde_json::to_string(&result_for(&[ADDRESS])).unwrap();
    let mut upload = open_upload(&server, &credential, job, attempt, body.len()).await;
    site.upload_accepted(job).await;
    // Storing begins with this row, so it waits for as long as the test holds it.
    let mut blocker = site.pool.begin().await.unwrap();
    sqlx::query("SELECT 1 FROM remote_executions WHERE job_id = $1 FOR UPDATE")
        .bind(job)
        .execute(&mut *blocker)
        .await
        .unwrap();
    upload.write_all(body.as_bytes()).await.unwrap();
    let mut is_storing = false;
    for _ in 0..200 {
        let waiting = site
            .count(
                "SELECT count(*) FROM pg_stat_activity
                 WHERE datname = current_database() AND wait_event_type = 'Lock'",
            )
            .await;
        is_storing = waiting > 0;
        if is_storing {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(is_storing);

    drop(upload);
    tokio::time::sleep(Duration::from_millis(300)).await;
    let mut second = open_upload(&server, &credential, job, attempt, 1000).await;
    assert_eq!(status_of(&mut second).await, 429);

    // The result is stored all the same, and then there is room again.
    blocker.rollback().await.unwrap();
    for _ in 0..200 {
        if site.run_status(run).await.0 == "succeeded" {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert_eq!(site.run_status(run).await.0, "succeeded");
    let mut status = 0;
    for _ in 0..100 {
        let mut third = open_upload(&server, &credential, job, attempt, 1000).await;
        status = status_of(&mut third).await;
        if status != 429 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert_eq!(status, 409);
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn a_worker_cannot_hold_a_job_by_starting_to_report_again_and_again(pool: PgPool) {
    let site = Site::new(pool).await;
    let (worker, _) = site.worker(site.zone).await;
    let (job, attempt) = site.held_job(&worker).await;
    for _ in 0..limes_pipeline::remote::MAX_REPORT_STARTS {
        site.gateway
            .begin_report(&worker, job, attempt)
            .await
            .unwrap();
    }
    sqlx::query("UPDATE jobs SET lease_until = now() + interval '10 seconds'")
        .execute(&site.pool)
        .await
        .unwrap();
    let refused = site.gateway.begin_report(&worker, job, attempt).await;
    assert!(matches!(refused, Err(GatewayError::NotYours)));
    assert!(site.lease_seconds(job).await <= 10.0, "not extended");
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn the_job_of_a_revoked_worker_goes_to_another_one(pool: PgPool) {
    let site = Site::new(pool).await;
    let (worker, _) = site.worker(site.zone).await;
    let (other, _) = site.worker(site.zone).await;
    let (job, attempt) = site.held_job(&worker).await;
    site.gateway
        .begin_report(&worker, job, attempt)
        .await
        .unwrap();
    let mut connection = site.pool.acquire().await.unwrap();
    // Another worker's revocation leaves the job alone.
    let (third, _) = site.worker(site.zone).await;
    zones::revoke_worker(&mut connection, third.id)
        .await
        .unwrap()
        .unwrap();
    assert!(site.lease_seconds(job).await > 300.0);
    zones::revoke_worker(&mut connection, worker.id)
        .await
        .unwrap()
        .unwrap();
    limes_pipeline::reap_expired_leases(&site.pool)
        .await
        .unwrap();
    let order = site.gateway.claim(&other).await.unwrap().unwrap();
    assert_eq!((order.job_id(), order.attempt()), (job, attempt + 1));
}
