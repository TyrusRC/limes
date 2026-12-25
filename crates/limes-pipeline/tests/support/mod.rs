//! Shared fixtures: a project with an owned root, fake scanner tools that print the fixtures of `limes-scanners`,
//! and a resolver that answers from a table.

#![allow(dead_code)]

use limes_core::asset::AssetKind;
use limes_db::scans::{RunMode, RunTrigger};
use limes_db::users::{self, NewUser};
use limes_db::{assets, projects};
use limes_net::{RecordAnswer, RecordKind, Resolve};
use limes_pipeline::{
    FindingBatch, FindingSink, IdentityError, IdentityHeader, IdentityProvider, LoggingFindingSink,
    NoIdentity, PageProbe, SinkError, Worker, WorkerConfig, start_run,
};
use sqlx::PgPool;
use std::collections::HashMap;
use std::io;
use std::net::IpAddr;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tempfile::TempDir;

pub const FIXTURES: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../limes-scanners/tests/fixtures"
);
pub const PUBLIC_IP: &str = "93.184.216.34";

/// Answers from a table; any other name resolves to a public address.
pub struct FakeResolver {
    answers: HashMap<String, Vec<IpAddr>>,
    records: HashMap<(String, RecordKind), RecordAnswer>,
    private_once_exists: Option<PathBuf>,
}

impl FakeResolver {
    pub fn public() -> Self {
        Self {
            answers: HashMap::new(),
            records: HashMap::new(),
            private_once_exists: None,
        }
    }

    /// Every host moves to a private address when a fake tool creates `marker`.
    pub fn private_once_exists(mut self, marker: PathBuf) -> Self {
        self.private_once_exists = Some(marker);
        self
    }

    /// The answer to a record query; a query that is not listed fails like an unreachable server.
    pub fn with_record(mut self, name: &str, kind: RecordKind, answer: RecordAnswer) -> Self {
        self.records.insert((name.to_owned(), kind), answer);
        self
    }

    pub fn with(mut self, host: &str, addresses: &[&str]) -> Self {
        self.answers.insert(
            host.to_owned(),
            addresses.iter().map(|text| text.parse().unwrap()).collect(),
        );
        self
    }
}

/// Pages by URL; anything not listed cannot be read. No test reaches the network.
#[derive(Default)]
pub struct FakePages(pub HashMap<String, (u16, String)>);

impl PageProbe for FakePages {
    fn get<'a>(
        &'a self,
        url: &'a str,
        _headers: &'a [(&'a str, &'a str)],
        _exclusions: &'a [limes_core::scope_exclusion::ExclusionRule],
    ) -> limes_pipeline::BoxFuture<'a, Option<(u16, String)>> {
        Box::pin(async move { self.0.get(url).cloned() })
    }
}

impl Resolve for FakeResolver {
    async fn records(&self, name: &str, kind: RecordKind) -> io::Result<RecordAnswer> {
        self.records
            .get(&(name.to_owned(), kind))
            .cloned()
            .ok_or_else(|| io::Error::from(io::ErrorKind::TimedOut))
    }

    async fn lookup(&self, host: &str) -> io::Result<Vec<IpAddr>> {
        if self
            .private_once_exists
            .as_ref()
            .is_some_and(|path| path.exists())
        {
            return Ok(vec!["10.0.0.1".parse().unwrap()]);
        }
        Ok(self
            .answers
            .get(host)
            .cloned()
            .unwrap_or_else(|| vec![PUBLIC_IP.parse().unwrap()]))
    }
}

pub struct CollectingSink(pub Mutex<Vec<FindingBatch>>);

impl FindingSink for CollectingSink {
    fn submit<'a>(
        &'a self,
        batch: FindingBatch,
    ) -> limes_pipeline::BoxFuture<'a, Result<(), SinkError>> {
        Box::pin(async move {
            self.0.lock().unwrap().push(batch);
            Ok(())
        })
    }
}

pub struct StaticIdentity {
    headers: Vec<(String, String)>,
    secret: bool,
}

impl StaticIdentity {
    /// Headers sealed like a project's real secret identity: inline values are redacted and a secret-bearing group
    /// only reaches the default web ports.
    pub fn secret(headers: Vec<(String, String)>) -> Self {
        Self {
            headers,
            secret: true,
        }
    }

    /// Headers that are not a secret: still carried only through the documented mechanisms, but not confined to
    /// 80 and 443.
    pub fn plain(headers: Vec<(String, String)>) -> Self {
        Self {
            headers,
            secret: false,
        }
    }
}

impl IdentityProvider for StaticIdentity {
    fn headers<'a>(
        &'a self,
        _project_id: i64,
        _asset_id: i64,
    ) -> limes_pipeline::BoxFuture<'a, Result<Vec<IdentityHeader>, IdentityError>> {
        Box::pin(async move {
            Ok(self
                .headers
                .iter()
                .map(|(name, value)| IdentityHeader {
                    name: name.clone(),
                    value: value.clone(),
                    is_secret: self.secret,
                })
                .collect())
        })
    }
}

pub struct Lab {
    pub dir: TempDir,
    pub pool: PgPool,
    pub project: i64,
    pub user: i64,
    pub root: i64,
}

impl Lab {
    pub async fn new(pool: PgPool) -> Self {
        let new_user = NewUser {
            username: "alice",
            email: None,
            password_hash: None,
            is_global_admin: false,
        };
        let user = users::create(&pool, &new_user).await.unwrap().id;
        let project = projects::create(&pool, "alice", "alice", user)
            .await
            .unwrap()
            .id;
        let root = assets::add_manual(&pool, project, AssetKind::RootDomain, "example.com", user)
            .await
            .unwrap()
            .id;
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir(dir.path().join("tools")).unwrap();
        Self {
            dir,
            pool,
            project,
            user,
            root,
        }
    }

    pub fn tools_dir(&self) -> PathBuf {
        self.dir.path().join("tools")
    }

    pub fn work_dir(&self) -> PathBuf {
        self.dir.path().join("work")
    }

    /// Installs a fake tool: a shell script at an absolute path in the tools directory.
    pub fn tool(&self, name: &str, body: &str) {
        let target = self.tools_dir().join(name);
        let staging = self.tools_dir().join(format!(".{name}.new"));
        std::fs::write(&staging, format!("#!/bin/sh\n{body}\n")).unwrap();
        std::fs::set_permissions(&staging, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::rename(&staging, &target).unwrap();
    }

    pub fn fixture_tool(&self, name: &str, fixture: &str) {
        self.tool(name, &format!("cat '{FIXTURES}/{fixture}'"));
    }

    /// A fake groma: copies a fixture report, with its in-scope address moved to the one every host resolves to, to
    /// the path given after `-o`. The scan arguments are recorded in `groma.argv` of the tools directory.
    pub fn groma_tool(&self, fixture: &str) {
        self.tool(
            "groma",
            &format!(
                "printf '%s\\n' \"$@\" > '{tools}/groma.argv'\nwhile [ $# -gt 0 ]; do if [ \"$1\" = -o ]; then out=\"$2\"; fi; shift; done\nsed 's#198.51.100.7#{PUBLIC_IP}#g' '{FIXTURES}/{fixture}' > \"$out\"",
                tools = self.tools_dir().display()
            ),
        );
    }

    /// A fake groma that writes `document` (JSON) as its report.
    pub fn groma_report(&self, document: &str) {
        self.tool(
            "groma",
            &format!(
                "while [ $# -gt 0 ]; do if [ \"$1\" = -o ]; then out=\"$2\"; fi; shift; done\ncat > \"$out\" <<'LIMES_EOF'\n{document}\nLIMES_EOF"
            ),
        );
    }

    /// Every tool prints its fixture. vigil prints its report with the finding moved onto an in-scope URL.
    pub fn install_fixture_tools(&self) {
        self.fixture_tool("subfinder", "subfinder.jsonl");
        self.fixture_tool("dnsx", "dnsx.jsonl");
        self.groma_tool("groma_basic.json");
        self.fixture_tool("httpx", "httpx.jsonl");
        self.fixture_tool("katana", "katana.txt");
        self.fixture_tool("gau", "gau.txt");
        self.tool(
            "vigil",
            &format!(
                "sed 's#https://t.test#https://www.example.com#' '{FIXTURES}/vigil_report.json'"
            ),
        );
    }

    /// A fake vigil that reports `findings` (JSON objects, comma separated) and calls every URL it was given complete.
    pub fn vigil_tool(&self, findings: &str) {
        self.vigil_tool_with_status(findings, "complete");
    }

    pub fn vigil_tool_with_status(&self, findings: &str, status: &str) {
        self.tool(
            "vigil",
            &format!(
                "while [ $# -gt 0 ]; do if [ \"$1\" = -l ]; then list=\"$2\"; fi; shift; done\nprintf '{{\"schema_version\":\"1.1\",\"targets\":['\nsed 's/.*/{{\"url\":\"&\",\"status\":\"{status}\"}}/; $!s/$/,/' \"$list\"\ncat <<'LIMES_EOF'\n],\"scan_result\":{{\"findings\":[{findings}]}}}}\nLIMES_EOF"
            ),
        );
    }

    /// Installs a template bundle with these templates only.
    pub fn nuclei_templates(&self, ids: &[&str]) {
        let bundle = self.tools_dir().join("nuclei-templates");
        let _ = std::fs::remove_dir_all(&bundle);
        let directory = bundle.join("http/cves/2021");
        std::fs::create_dir_all(&directory).unwrap();
        for id in ids {
            std::fs::write(
                directory.join(format!("{id}.yaml")),
                format!("id: {id}\ninfo:\n  name: x\n  tags: cve\nhttp:\n  - raw:\n# digest: 00\n"),
            )
            .unwrap();
        }
    }

    /// A fake nuclei: records its arguments and URL list in the tools directory, prints `findings` and writes
    /// `errors` to the path given after `-elog` when there are any.
    pub fn nuclei_tool(&self, findings: &str, errors: &str) {
        self.tool(
            "nuclei",
            &format!(
                "printf '%s\\n' \"$@\" > '{tools}/nuclei.argv'\nwhile [ $# -gt 0 ]; do case \"$1\" in -elog) log=\"$2\";; -l) cat \"$2\" >> '{tools}/nuclei.urls';; -H) cp \"$2\" '{tools}/nuclei.headers'; stat -c %a \"$2\" > '{tools}/nuclei.mode';; esac; shift; done\ncat > \"$log.new\" <<'LIMES_EOF'\n{errors}\nLIMES_EOF\nif [ -n \"$(cat \"$log.new\")\" ]; then mv \"$log.new\" \"$log\"; fi\ncat <<'LIMES_EOF'\n{findings}\nLIMES_EOF",
                tools = self.tools_dir().display()
            ),
        );
    }

    pub fn config(&self) -> WorkerConfig {
        let mut config = WorkerConfig::new(String::new(), self.tools_dir(), self.work_dir());
        config.heartbeat_interval = Duration::from_millis(50);
        config.poll_interval = Duration::from_millis(100);
        config.batch_interval = Duration::from_millis(100);
        config.shutdown_grace = Duration::from_secs(5);
        config.housekeeping_interval = Duration::from_secs(3600);
        config.continuous_scans = false;
        config.vuln_intel = false;
        // The nuclei tests switch it on.
        config.nuclei = false;
        // As do the nmap tests.
        config.nmap = false;
        config.lease_seconds = 30;
        config.worker_name = format!("test-worker-{}", self.project);
        config
    }

    pub fn worker(&self, resolver: FakeResolver) -> Worker<FakeResolver> {
        self.worker_with(
            self.config(),
            resolver,
            Arc::new(NoIdentity),
            Arc::new(LoggingFindingSink),
        )
    }

    pub fn worker_with(
        &self,
        config: WorkerConfig,
        resolver: FakeResolver,
        identity: Arc<dyn IdentityProvider>,
        findings: Arc<dyn FindingSink>,
    ) -> Worker<FakeResolver> {
        Worker::new(self.pool.clone(), config, resolver, identity, findings)
            .unwrap()
            .with_page_probe(Arc::new(FakePages::default()))
    }

    pub async fn start(&self, mode: RunMode) -> i64 {
        self.start_on(self.root, mode).await
    }

    pub async fn start_on(&self, asset_id: i64, mode: RunMode) -> i64 {
        let mut transaction = self.pool.begin().await.unwrap();
        let run = start_run(
            &mut transaction,
            self.project,
            asset_id,
            mode,
            RunTrigger::Manual,
            Some(self.user),
        )
        .await
        .unwrap();
        transaction.commit().await.unwrap();
        run
    }

    /// Processes jobs on this task until none is runnable.
    pub async fn drain(&self, worker: &Worker<FakeResolver>) {
        while worker.claim_and_process_one().await.unwrap() {}
    }

    pub async fn run_status(&self, run: i64) -> String {
        sqlx::query_scalar("SELECT status FROM scan_runs WHERE id = $1")
            .bind(run)
            .fetch_one(&self.pool)
            .await
            .unwrap()
    }

    pub async fn job_states(&self, run: i64) -> Vec<(String, String, Option<String>)> {
        sqlx::query_as("SELECT stage, status, error FROM scan_jobs WHERE run_id = $1 ORDER BY id")
            .bind(run)
            .fetch_all(&self.pool)
            .await
            .unwrap()
    }

    pub async fn asset_tier(&self, value: &str) -> Option<(String, bool)> {
        sqlx::query_as(
            "SELECT scope_tier, active_authorized FROM assets WHERE project_id = $1 AND value = $2",
        )
        .bind(self.project)
        .bind(value)
        .fetch_optional(&self.pool)
        .await
        .unwrap()
    }

    pub async fn hostname_count(&self) -> i64 {
        sqlx::query_scalar(
            "SELECT count(*) FROM assets WHERE project_id = $1 AND kind = 'hostname'",
        )
        .bind(self.project)
        .fetch_one(&self.pool)
        .await
        .unwrap()
    }
}

/// Polls until `check` returns true, failing the test after `seconds`.
pub async fn wait_until<F, Fut>(seconds: u64, what: &str, mut check: F)
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = bool>,
{
    let deadline = tokio::time::Instant::now() + Duration::from_secs(seconds);
    while !check().await {
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for {what}"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// A process is gone when `/proc` has no entry or it is a zombie awaiting its parent.
pub fn is_alive(pid: u32) -> bool {
    match std::fs::read_to_string(format!("/proc/{pid}/stat")) {
        Err(_) => false,
        Ok(stat) => {
            let state = stat
                .rsplit(')')
                .next()
                .and_then(|tail| tail.trim().chars().next());
            state != Some('Z')
        }
    }
}

pub fn read_pid(path: &Path) -> u32 {
    std::fs::read_to_string(path)
        .unwrap()
        .trim()
        .parse()
        .unwrap()
}

/// A groma report where the host answered on 443 and nothing else. An empty report would mean the host was silent,
/// which proves nothing about its other ports.
pub fn answering_on_443() -> String {
    format!(
        r#"{{"findings":[{{"type":"open_port","severity":"info","host":"{PUBLIC_IP}","port":443,"protocol":"tcp"}}]}}"#
    )
}
