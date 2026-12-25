//! Scans of internal zones by enrolled remote workers. [`Gateway`] is the server's side: it hands out work orders and
//! judges what comes back. [`execute_order`] is the worker's side: it has no database, and checks every order against
//! its own list of networks.
//!
//! Neither side trusts the other. The server takes nothing from a worker but raw reports for addresses it asked for
//! itself, vetted again when they arrive; the worker scans nothing outside the networks its operator listed, whatever
//! the server says.

use crate::config::{StageTimeouts, Tool, ToolPaths, WorkerConfig};
use crate::error::PipelineError;
use crate::execute::{
    self, ErrorLog, ExecEnv, Execution, RawReport, ServerLink, Step, StepBatch, Stopped, Verdict,
};
use crate::findings_sink::DatabaseFindingSink;
use crate::intake::Intake;
use crate::job_dirs::remove_job_dir;
use crate::nuclei_stage;
use crate::order::{self, Dispatch, OrderHost, OrderProfile, WorkOrder};
use crate::plan::Parser;
use crate::run::zone_job_kind;
use crate::runner::{self, Env, Finish, JobInfo, Pending};
use crate::scope::{self, ScopeRefusal, VettedTargets};
use crate::sink::NoIdentity;
use crate::stage::Stage;
use limes_core::asset::MAX_ZONE_ADDRESSES;
use limes_core::ip::is_zone_target;
use limes_core::scope_exclusion::Cidr;
use limes_db::scans::CommandLog;
use limes_db::zones::{self, RemoteWorker};
use limes_jobs::{ClaimOptions, FailureKind, Job, LeaseState, Queue};
use limes_net::SystemResolver;
use limes_scanners::PortSpec;
use serde::de::{Error as _, IgnoredAny, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize};
use sqlx::PgPool;
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fmt;
use std::future::Future;
use std::marker::PhantomData;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

pub use crate::runner::JobControl;

/// Raised when the messages below change in a way an older side cannot read.
pub const PROTOCOL: u32 = 1;
/// Largest result a worker may send.
pub const MAX_RESULT_BYTES: usize = 32 * 1024 * 1024;
/// Report text a worker collects for one result; escaping it as JSON must still fit [`MAX_RESULT_BYTES`].
const MAX_REPORTS_BYTES: usize = 14 * 1024 * 1024;
/// How long a worker keeps a job without a heartbeat.
const LEASE_SECONDS: i32 = 120;
/// How long a worker keeps a job once it starts to send the result: waiting for a slot, sending and storing.
const REPORT_LEASE_SECONDS: i32 = 600;
/// No scan runs longer: a worker cannot hold a job by heartbeats alone.
const MAX_EXECUTION_HOURS: i32 = 24;
/// How often a worker may begin to send the result of one attempt. Each start keeps the job for
/// [`REPORT_LEASE_SECONDS`], so without an end a worker could hold it by starting over.
pub const MAX_REPORT_STARTS: i32 = 25;
const JOBS_PER_PROJECT: i64 = 4;
const MAX_STEPS: usize = 2048;
const MAX_ARGUMENTS: usize = 256;
const MAX_ARGUMENT_CHARS: usize = 4096;
const MAX_TAIL_BYTES: usize = 64 * 1024;
const MAX_ERROR_CHARS: usize = 300;

// ---- messages ------------------------------------------------------------------------------------------------

/// A work order as it travels to a worker. Opaque outside this crate; [`execute_order`] checks what is in it.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RemoteOrder(WorkOrder);

impl RemoteOrder {
    pub fn job_id(&self) -> i64 {
        self.0.queue_job_id
    }

    pub fn attempt(&self) -> i32 {
        self.0.attempt
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Directive {
    Continue,
    /// End the scan and report.
    Stop,
    /// The job is no longer this worker's: end the scan and report nothing.
    Lost,
}

/// One tool run and what it left.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RemoteStep {
    #[serde(deserialize_with = "bounded::<_, _, MAX_ZONE_ADDRESSES>")]
    pub addresses: Vec<IpAddr>,
    pub log: Option<RemoteLog>,
    /// The raw report; `None` when the tool failed or its report could not be read.
    pub report: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RemoteLog {
    #[serde(deserialize_with = "bounded::<_, _, MAX_ARGUMENTS>")]
    pub argv: Vec<String>,
    pub exit_code: Option<i32>,
    pub duration_ms: i64,
    pub timed_out: bool,
    pub cancelled: bool,
    pub tail: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RemoteOutcome {
    Completed,
    Failed { error: String, is_permanent: bool },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RemoteResult {
    #[serde(deserialize_with = "bounded::<_, _, MAX_STEPS>")]
    pub steps: Vec<RemoteStep>,
    pub outcome: RemoteOutcome,
}

/// Addresses in a question or an answer about which of them may be scanned.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Addresses {
    #[serde(deserialize_with = "bounded::<_, _, MAX_ZONE_ADDRESSES>")]
    pub addresses: Vec<IpAddr>,
}

/// Reads a list of at most `MAX` items and fails at the first one more, before it takes any memory.
fn bounded<'de, D, T, const MAX: usize>(deserializer: D) -> Result<Vec<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    struct Items<T, const MAX: usize>(PhantomData<T>);

    impl<'de, T: Deserialize<'de>, const MAX: usize> Visitor<'de> for Items<T, MAX> {
        type Value = Vec<T>;

        fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
            write!(formatter, "a list of at most {MAX} items")
        }

        fn visit_seq<A: SeqAccess<'de>>(self, mut items: A) -> Result<Vec<T>, A::Error> {
            let mut read = Vec::new();
            while read.len() < MAX {
                match items.next_element()? {
                    Some(item) => read.push(item),
                    None => return Ok(read),
                }
            }
            match items.next_element::<IgnoredAny>()? {
                None => Ok(read),
                Some(_) => Err(A::Error::invalid_length(MAX + 1, &self)),
            }
        }
    }

    deserializer.deserialize_seq(Items::<T, MAX>(PhantomData))
}

// ---- the server ----------------------------------------------------------------------------------------------

#[derive(Debug, thiserror::Error)]
pub enum GatewayError {
    /// The job, or this attempt of it, is not this worker's to report on.
    #[error("the job is not yours")]
    NotYours,
    #[error("the worker is waiting for approval")]
    NotApproved,
    #[error(transparent)]
    Internal(#[from] PipelineError),
}

impl From<limes_db::DbError> for GatewayError {
    fn from(error: limes_db::DbError) -> Self {
        Self::Internal(error.into())
    }
}

impl From<limes_jobs::JobsError> for GatewayError {
    fn from(error: limes_jobs::JobsError) -> Self {
        Self::Internal(error.into())
    }
}

impl From<sqlx::Error> for GatewayError {
    fn from(error: sqlx::Error) -> Self {
        Self::Internal(error.into())
    }
}

/// A job a worker holds, read back from the server's own records.
struct Held {
    info: JobInfo,
    execution: zones::Execution,
}

#[derive(Clone)]
pub struct Gateway {
    pool: PgPool,
    groma_ports: PortSpec,
}

impl Gateway {
    /// `ports` is what the port scans of zones cover, in nmap syntax; `None` for the default of the local workers.
    pub fn new(pool: PgPool, ports: Option<&str>) -> Result<Self, PipelineError> {
        let groma_ports = match ports {
            Some(ports) => PortSpec::parse(ports).map_err(|_| PipelineError::InvalidTarget)?,
            None => base_config().groma_ports,
        };
        Ok(Self { pool, groma_ports })
    }

    pub fn pool(&self) -> &PgPool {
        &self.pool
    }

    /// What the shared runner code needs, acting in the queue as `worker`. No tool, resolver or identity is used.
    fn env(
        &self,
        worker: &RemoteWorker,
        ports: PortSpec,
    ) -> Result<Env<SystemResolver>, PipelineError> {
        let mut config = base_config();
        config.groma_ports = ports;
        Ok(Env {
            pool: self.pool.clone(),
            tools: ToolPaths::new(&config.tools_dir)?,
            config: Arc::new(config),
            resolver: Arc::new(SystemResolver),
            identity: Arc::new(NoIdentity),
            findings: Arc::new(DatabaseFindingSink::new(self.pool.clone())),
            pages: Arc::new(crate::SystemPageProbe),
            renderer: None,
            worker_name: worker.name.clone(),
            secrets: None,
        })
    }

    /// The next job of the worker's zone that passes the scope gate, or `None`. A job that does not pass is ended.
    pub async fn claim(&self, worker: &RemoteWorker) -> Result<Option<RemoteOrder>, GatewayError> {
        if !worker.is_approved {
            return Err(GatewayError::NotApproved);
        }
        let options = ClaimOptions {
            worker_id: worker.name.clone(),
            batch: 1,
            lease_seconds: LEASE_SECONDS,
            per_project_cap: JOBS_PER_PROJECT,
        };
        let kind = zone_job_kind(worker.zone_id);
        let Some(job) =
            limes_jobs::claim_kinds(&self.pool, Queue::Remote, &[kind.as_str()], &options)
                .await?
                .pop()
        else {
            return Ok(None);
        };
        let env = self.env(worker, self.groma_ports.clone())?;
        let info = match runner::job_info(&env, &job).await {
            Ok(info) if job.project_id == worker.project_id => JobInfo {
                zone_id: Some(worker.zone_id),
                ..info
            },
            _ => {
                let kind = FailureKind::Permanent;
                limes_jobs::fail(
                    &self.pool,
                    job.id,
                    &worker.name,
                    "invalid job payload",
                    kind,
                )
                .await?;
                return Ok(None);
            }
        };
        if !order::mark_started(&env, &info).await? {
            let pending = Pending::empty();
            runner::finalize(&env, &info, Finish::Cancelled { pending }).await?;
            return Ok(None);
        }
        let targets = match self.authorise(worker, &info).await {
            Ok(targets) => targets,
            Err(refusal) => {
                runner::finalize(&env, &info, refused(refusal)).await?;
                return Ok(None);
            }
        };
        let order = work_order(&info, &targets, &self.groma_ports);
        let addresses: Vec<String> = targets
            .addresses()
            .iter()
            .map(ToString::to_string)
            .collect();
        zones::record_execution(
            &self.pool,
            job.id,
            job.attempts,
            worker.id,
            &addresses,
            self.groma_ports.as_str(),
        )
        .await?;
        Ok(Some(RemoteOrder(order)))
    }

    async fn authorise(
        &self,
        worker: &RemoteWorker,
        info: &JobInfo,
    ) -> Result<VettedTargets, ScopeRefusal> {
        scope::authorise_zone(
            &self.pool,
            info.project_id,
            worker.zone_id,
            info.asset_id,
            info.stage,
        )
        .await
    }

    /// The job behind a request, when this attempt is still the worker's and has not been reported.
    async fn held(
        &self,
        worker: &RemoteWorker,
        job_id: i64,
        attempt: i32,
    ) -> Result<Held, GatewayError> {
        if !worker.is_approved {
            return Err(GatewayError::NotApproved);
        }
        let execution =
            zones::find_execution(&self.pool, worker, job_id, attempt, MAX_EXECUTION_HOURS)
                .await?
                .ok_or(GatewayError::NotYours)?;
        let job: Job = sqlx::query_as(
            "SELECT id, queue, kind, payload, project_id, run_id, attempts, max_attempts FROM jobs
             WHERE id = $1 AND kind = $2",
        )
        .bind(job_id)
        .bind(zone_job_kind(worker.zone_id))
        .fetch_optional(&self.pool)
        .await?
        .ok_or(GatewayError::NotYours)?;
        let env = self.env(worker, self.groma_ports.clone())?;
        let info = JobInfo {
            zone_id: Some(worker.zone_id),
            ..runner::job_info(&env, &job).await?
        };
        // The job may have moved on between the two reads.
        if info.attempt != attempt {
            return Err(GatewayError::NotYours);
        }
        Ok(Held { info, execution })
    }

    /// Keeps the job. Once a stop was requested or the network is no longer approved the lease is not extended, so a
    /// worker that ignores the answer loses the job.
    pub async fn heartbeat(
        &self,
        worker: &RemoteWorker,
        job_id: i64,
        attempt: i32,
    ) -> Result<Directive, GatewayError> {
        let held = match self.held(worker, job_id, attempt).await {
            Err(GatewayError::NotYours) => return Ok(Directive::Lost),
            other => other?,
        };
        if held.execution.is_overdue {
            return Ok(Directive::Lost);
        }
        if held.execution.cancel_requested {
            return Ok(Directive::Stop);
        }
        match self.authorise(worker, &held.info).await {
            Ok(_) => {}
            Err(ScopeRefusal::CheckFailed) => {
                return Err(PipelineError::InvalidTarget.into());
            }
            Err(_) => return Ok(Directive::Stop),
        }
        let lease =
            limes_jobs::extend_lease(&self.pool, job_id, &worker.name, LEASE_SECONDS).await?;
        Ok(match lease {
            LeaseState::Extended => Directive::Continue,
            LeaseState::CancelRequested => Directive::Stop,
            LeaseState::Lost => Directive::Lost,
        })
    }

    /// Which of `addresses` the worker may scan now: those of its order that still pass the gate.
    pub async fn vet(
        &self,
        worker: &RemoteWorker,
        job_id: i64,
        attempt: i32,
        addresses: &[IpAddr],
    ) -> Result<Vec<IpAddr>, GatewayError> {
        let held = self.held(worker, job_id, attempt).await?;
        if held.execution.cancel_requested || held.execution.is_overdue {
            return Ok(Vec::new());
        }
        let allowed = match self.authorise(worker, &held.info).await {
            Ok(targets) => addresses_in_order(&targets, &held.execution),
            Err(refusal) => {
                tracing::warn!(run_id = held.info.run_id, %refusal, "remote batch refused by the scope gate");
                HashSet::new()
            }
        };
        Ok(addresses
            .iter()
            .copied()
            .filter(|address| allowed.contains(address))
            .collect())
    }

    /// Asks, before a result is read, whether this worker may report this attempt, and keeps the job for as long as
    /// sending and storing take.
    pub async fn begin_report(
        &self,
        worker: &RemoteWorker,
        job_id: i64,
        attempt: i32,
    ) -> Result<(), GatewayError> {
        self.reportable(worker, job_id, attempt).await?;
        if !zones::count_report_start(&self.pool, job_id, attempt, MAX_REPORT_STARTS).await? {
            return Err(GatewayError::NotYours);
        }
        self.keep_for_report(worker, job_id).await
    }

    /// [`Self::held`], but an attempt that ran longer than any scan may is over: its results are too old to trust.
    async fn reportable(
        &self,
        worker: &RemoteWorker,
        job_id: i64,
        attempt: i32,
    ) -> Result<Held, GatewayError> {
        let held = self.held(worker, job_id, attempt).await?;
        if held.execution.is_overdue {
            return Err(GatewayError::NotYours);
        }
        Ok(held)
    }

    async fn keep_for_report(
        &self,
        worker: &RemoteWorker,
        job_id: i64,
    ) -> Result<(), GatewayError> {
        let lease =
            limes_jobs::extend_lease(&self.pool, job_id, &worker.name, REPORT_LEASE_SECONDS)
                .await?;
        if lease == LeaseState::Lost {
            return Err(GatewayError::NotYours);
        }
        Ok(())
    }

    /// Stores the result of an attempt and ends its job. The gate runs again: what is no longer approved, was not in
    /// the order or belongs to another zone is dropped, and counts as not scanned.
    pub async fn report(
        &self,
        worker: &RemoteWorker,
        job_id: i64,
        attempt: i32,
        result: RemoteResult,
    ) -> Result<(), GatewayError> {
        let Held { info, execution } = self.reportable(worker, job_id, attempt).await?;
        if !zones::take_report(&self.pool, job_id, attempt).await? {
            return Err(GatewayError::NotYours);
        }
        self.keep_for_report(worker, job_id).await?;
        let ports = PortSpec::parse(&execution.ports).map_err(|_| PipelineError::InvalidPayload)?;
        let env = self.env(worker, ports)?;
        let finish = match self.store(&env, worker, &info, &execution, result).await {
            Ok(finish) => finish,
            Err(error) => Finish::failed(error.to_string(), runner::failure_kind(&error)),
        };
        runner::finalize(&env, &info, finish).await?;
        Ok(())
    }

    async fn store(
        &self,
        env: &Env<SystemResolver>,
        worker: &RemoteWorker,
        info: &JobInfo,
        execution: &zones::Execution,
        result: RemoteResult,
    ) -> Result<Finish, PipelineError> {
        let mut targets = match self.authorise(worker, info).await {
            Ok(targets) => targets,
            Err(refusal) => return Ok(refused(refusal)),
        };
        let allowed = addresses_in_order(&targets, execution);
        targets.hosts.retain(|host| {
            host.addresses
                .iter()
                .all(|address| allowed.contains(address))
        });
        let dispatch = Dispatch {
            order: work_order(info, &targets, &env.config.groma_ports),
            targets,
            dns_hosts: Vec::new(),
        };
        let mut intake = Intake::new(env, info, dispatch)
            .await?
            .started_at(execution.started_epoch);
        for step in result.steps {
            let addresses: Vec<IpAddr> = step
                .addresses
                .into_iter()
                .filter(|address| allowed.contains(address))
                .collect();
            if addresses.is_empty() {
                continue;
            }
            // The tool is not the worker's to say: a zone is only ever port-scanned.
            let checked = Step {
                tool: Tool::Groma,
                parser: Parser::GromaReport,
                batch: None,
                addresses,
            };
            intake.begin_step(&checked).await?;
            if let Some(log) = step.log {
                intake.command_log(command_log(log)).await?;
            }
            let report = RawReport {
                stdout_truncated: false,
                report_file: step.report,
                error_log: ErrorLog::Absent,
            };
            intake.report(&checked, report).await;
        }
        let ended = if execution.cancel_requested {
            Execution::Stopped(Stopped::Cancelled)
        } else {
            match result.outcome {
                RemoteOutcome::Completed => Execution::Completed {
                    templates: nuclei_stage::Templates::default(),
                    planned_services: BTreeSet::new(),
                },
                RemoteOutcome::Failed {
                    error,
                    is_permanent,
                } => Execution::Stopped(Stopped::Failed {
                    error: format!("remote worker: {}", one_line(&error, MAX_ERROR_CHARS)),
                    kind: if is_permanent {
                        FailureKind::Permanent
                    } else {
                        FailureKind::Transient
                    },
                }),
            }
        };
        intake.finish(ended).await
    }
}

/// Settings of the gateway's half of the runner. It opens no connection and runs no tool with them.
fn base_config() -> WorkerConfig {
    WorkerConfig::new(
        String::new(),
        PathBuf::from("/nonexistent"),
        PathBuf::from("/nonexistent"),
    )
}

fn refused(refusal: ScopeRefusal) -> Finish {
    let kind = if refusal == ScopeRefusal::CheckFailed {
        FailureKind::Transient
    } else {
        FailureKind::Permanent
    };
    Finish::failed(format!("scope_refused: {refusal}"), kind)
}

/// The addresses of the order that still pass the gate.
fn addresses_in_order(targets: &VettedTargets, execution: &zones::Execution) -> HashSet<IpAddr> {
    let ordered: HashSet<IpAddr> = execution
        .addresses
        .iter()
        .filter_map(|text| text.parse().ok())
        .collect();
    targets
        .addresses()
        .into_iter()
        .filter(|address| ordered.contains(address))
        .collect()
}

/// The order of a zone scan. It names addresses and nothing else: no scan identity, no host name, no secret.
fn work_order(info: &JobInfo, targets: &VettedTargets, ports: &PortSpec) -> WorkOrder {
    WorkOrder {
        project_id: info.project_id,
        run_id: info.run_id,
        scan_job_id: info.scan_job_id,
        queue_job_id: info.queue_job_id,
        attempt: info.attempt,
        stage: info.stage.as_str().to_owned(),
        profile: OrderProfile::of(&info.profile),
        root: targets.root.value.clone(),
        is_address_root: true,
        web_only: false,
        hosts: targets
            .hosts
            .iter()
            .map(|host| OrderHost {
                asset_id: host.asset_id,
                name: host.name.to_string(),
                addresses: host.addresses.clone(),
                partly_excluded: false,
            })
            .collect(),
        dns_names: Vec::new(),
        identity_groups: Vec::new(),
        service_urls: Vec::new(),
        crawled_urls: Vec::new(),
        unidentified_ports: Vec::new(),
        web_ports: BTreeMap::new(),
        tls_ports: BTreeMap::new(),
        open_ports: BTreeMap::new(),
        oob: None,
        groma_ports: ports.as_str().to_owned(),
        nuclei_rate: 1,
    }
}

fn one_line(text: &str, max_chars: usize) -> String {
    text.chars()
        .map(|character| {
            if character.is_control() {
                ' '
            } else {
                character
            }
        })
        .take(max_chars)
        .collect()
}

/// A worker's log line within the bounds of the table; the text is hostile and only ever shown escaped.
fn command_log(log: RemoteLog) -> CommandLog {
    let mut tail: String = log
        .tail
        .chars()
        .filter(|character| !character.is_control() || matches!(character, '\n' | '\t'))
        .collect();
    let mut start = tail.len().saturating_sub(MAX_TAIL_BYTES);
    while !tail.is_char_boundary(start) {
        start += 1;
    }
    tail.drain(..start);
    CommandLog {
        argv_redacted: log
            .argv
            .iter()
            .take(MAX_ARGUMENTS)
            .map(|argument| one_line(argument, MAX_ARGUMENT_CHARS))
            .collect(),
        exit_code: log.exit_code,
        duration_ms: log.duration_ms.max(0),
        timed_out: log.timed_out,
        cancelled: log.cancelled,
        tail,
    }
}

// ---- the worker ----------------------------------------------------------------------------------------------

/// The networks the worker's own operator allows it to scan. It holds whatever the server asks.
#[derive(Debug, Clone)]
pub struct LocalNetworks {
    networks: Vec<Cidr>,
    /// Addresses of the control plane, never scanned.
    server: Vec<IpAddr>,
}

impl LocalNetworks {
    /// `text` is a comma-separated list of networks. `None` when it is empty or has an entry that is not a network.
    pub fn parse(text: &str, server: Vec<IpAddr>) -> Option<Self> {
        let networks = text
            .split(',')
            .map(str::trim)
            .filter(|entry| !entry.is_empty())
            .map(|entry| entry.parse().ok())
            .collect::<Option<Vec<Cidr>>>()?;
        (!networks.is_empty()).then_some(Self { networks, server })
    }

    fn allows(&self, address: IpAddr) -> bool {
        is_zone_target(address)
            && self
                .networks
                .iter()
                .any(|network| network.contains(address))
    }

    /// Whether to leave out an address that the order may name: this machine and the control plane.
    fn is_own(&self, address: IpAddr) -> bool {
        self.server.contains(&address) || is_local_address(address)
    }
}

/// Whether the address belongs to this machine: the system would then use it as the source for talking to itself.
/// Connecting a UDP socket sends nothing.
fn is_local_address(address: IpAddr) -> bool {
    let unspecified: IpAddr = if address.is_ipv4() {
        std::net::Ipv4Addr::UNSPECIFIED.into()
    } else {
        std::net::Ipv6Addr::UNSPECIFIED.into()
    };
    std::net::UdpSocket::bind((unspecified, 0))
        .and_then(|socket| {
            socket.connect((address, 9))?;
            socket.local_addr()
        })
        .is_ok_and(|local| local.ip() == address)
}

/// Asks the server which addresses may still be scanned. Any failure must answer with none.
pub trait Vetting: Send {
    fn vet(&mut self, addresses: &[IpAddr]) -> impl Future<Output = Vec<IpAddr>> + Send;
}

/// Where the worker's tools and scratch files are.
#[derive(Debug, Clone)]
pub struct RemoteTools {
    pub tools_dir: PathBuf,
    pub work_dir: PathBuf,
    pub groma_cache_dir: Option<PathBuf>,
}

/// Runs an order and returns what to report. An order that asks for anything but a port scan of allowed addresses is
/// refused whole, before any tool runs.
pub async fn execute_order<V: Vetting>(
    tools: &RemoteTools,
    networks: &LocalNetworks,
    order: &RemoteOrder,
    control: &JobControl,
    vetting: V,
) -> RemoteResult {
    let order = &order.0;
    let failed = |error: String, is_permanent| RemoteOutcome::Failed {
        error,
        is_permanent,
    };
    if !is_acceptable(order, networks) {
        return RemoteResult {
            steps: Vec::new(),
            outcome: failed(
                "refused: the order is outside the networks this worker allows".to_owned(),
                true,
            ),
        };
    }
    let mut recorder = Recorder {
        vetting,
        networks,
        steps: Vec::new(),
        report_bytes: 0,
    };
    let executed = match ToolPaths::new(&tools.tools_dir) {
        Ok(paths) => {
            let env = ExecEnv {
                tools: paths,
                work_dir: tools.work_dir.clone(),
                groma_cache_dir: tools.groma_cache_dir.clone(),
                timeouts: StageTimeouts::default(),
            };
            execute::execute(&env, order, control, &mut recorder).await
        }
        Err(error) => Err(error),
    };
    let outcome = match executed {
        Ok(Execution::Completed { .. }) => RemoteOutcome::Completed,
        Ok(Execution::Stopped(Stopped::Failed { error, kind })) => {
            failed(error, kind == FailureKind::Permanent)
        }
        Ok(Execution::Stopped(_)) => failed("the scan was stopped".to_owned(), false),
        Err(error) => failed(
            error.to_string(),
            runner::failure_kind(&error) == FailureKind::Permanent,
        ),
    };
    let dir = execute::job_dir(
        &tools.work_dir,
        order.project_id,
        order.run_id,
        order.scan_job_id,
        order.attempt,
    );
    // Best effort: the directory holds no secret.
    let _ = tokio::task::spawn_blocking(move || remove_job_dir(&dir)).await;
    RemoteResult {
        steps: recorder.steps,
        outcome,
    }
}

fn is_acceptable(order: &WorkOrder, networks: &LocalNetworks) -> bool {
    order.stage == Stage::Network.as_str()
        // A zone scan carries no scan identity and no out-of-band server.
        && order.identity_groups.is_empty()
        && order.oob.is_none()
        && !order.hosts.is_empty()
        && order.hosts.iter().all(|host| {
            matches!(host.addresses[..], [address]
                if host.name.parse() == Ok(address) && networks.allows(address))
        })
}

/// Collects what the execution reports, for one message at the end.
struct Recorder<'a, V> {
    vetting: V,
    networks: &'a LocalNetworks,
    steps: Vec<RemoteStep>,
    report_bytes: usize,
}

impl<V: Vetting> ServerLink for Recorder<'_, V> {
    async fn output_dir(&mut self, _: &Path) -> Result<(), PipelineError> {
        Ok(())
    }

    async fn vet_addresses(&mut self, addresses: &[IpAddr]) -> Vec<IpAddr> {
        let own: Vec<IpAddr> = addresses
            .iter()
            .copied()
            .filter(|address| self.networks.allows(*address) && !self.networks.is_own(*address))
            .collect();
        let mut allowed = self.vetting.vet(&own).await;
        allowed.retain(|address| own.contains(address));
        allowed
    }

    async fn vet_services(&mut self, _: &StepBatch) -> Result<Vec<String>, PipelineError> {
        Ok(Vec::new())
    }

    async fn begin_step(&mut self, step: &Step) -> Result<(), PipelineError> {
        self.steps.push(RemoteStep {
            addresses: step.addresses.clone(),
            ..RemoteStep::default()
        });
        Ok(())
    }

    async fn stream(
        &mut self,
        _: &Step,
        mut lines: mpsc::Receiver<String>,
        _: &CancellationToken,
    ) -> Result<(), PipelineError> {
        // groma writes its report to a file.
        while lines.recv().await.is_some() {}
        Ok(())
    }

    async fn command_log(&mut self, log: CommandLog) -> Result<(), PipelineError> {
        if let Some(step) = self.steps.last_mut() {
            step.log = Some(RemoteLog {
                argv: log.argv_redacted.into_iter().take(MAX_ARGUMENTS).collect(),
                exit_code: log.exit_code,
                duration_ms: log.duration_ms,
                timed_out: log.timed_out,
                cancelled: log.cancelled,
                tail: log.tail,
            });
        }
        Ok(())
    }

    async fn report(&mut self, _: &Step, report: RawReport) -> Verdict {
        let Some(text) = report
            .report_file
            .filter(|text| self.report_bytes + text.len() <= MAX_REPORTS_BYTES)
        else {
            return Verdict::Unreadable;
        };
        self.report_bytes += text.len();
        if let Some(step) = self.steps.last_mut() {
            step.report = Some(text);
        }
        Verdict::Accepted
    }

    async fn batch_failed(&mut self, _: &StepBatch) {}

    /// Only the server reads reports, so it alone knows; it closes nothing on an address that stayed silent.
    async fn silent_addresses(&mut self) -> Vec<IpAddr> {
        Vec::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn order(stage: &str, name: &str, address: &str) -> WorkOrder {
        serde_json::from_value(serde_json::json!({
            "project_id": 1, "run_id": 1, "scan_job_id": 1, "queue_job_id": 1, "attempt": 1, "stage": stage,
            "profile": {"level": "standard", "protocols": [], "tags": [], "severities": [], "timeout_hours": null},
            "root": "10.0.0.0/24", "is_address_root": true, "web_only": false,
            "hosts": [{"asset_id": 0, "name": name, "addresses": [address], "partly_excluded": false}],
            "dns_names": [], "identity_groups": [], "service_urls": [], "crawled_urls": [], "unidentified_ports": [],
            "web_ports": {}, "tls_ports": {}, "groma_ports": "80", "nuclei_rate": 1
        }))
        .unwrap()
    }

    #[test]
    fn a_worker_refuses_orders_outside_its_own_networks() {
        // Broad on purpose: the fixed rules hold whatever the operator lists.
        let wide = LocalNetworks::parse("0.0.0.0/0, ::/0", Vec::new()).unwrap();
        let narrow = LocalNetworks::parse("10.0.0.0/24", Vec::new()).unwrap();
        assert!(is_acceptable(
            &order("network", "10.0.0.5", "10.0.0.5"),
            &narrow
        ));
        assert!(!is_acceptable(
            &order("network", "10.0.1.5", "10.0.1.5"),
            &narrow
        ));
        for refused in [
            order("nuclei", "10.0.0.5", "10.0.0.5"),
            order("network", "10.0.0.6", "10.0.0.5"),
            order("network", "app.example.com", "10.0.0.5"),
            order("network", "169.254.169.254", "169.254.169.254"),
            order("network", "100.100.100.200", "100.100.100.200"),
            order("network", "127.0.0.1", "127.0.0.1"),
            order("network", "8.8.8.8", "8.8.8.8"),
        ] {
            assert!(!is_acceptable(&refused, &wide), "{refused:?}");
        }
        let mut with_server = order("network", "10.0.0.5", "10.0.0.5");
        with_server.oob = Some(crate::plan::OobServer {
            url: "https://oob.example.net".to_owned(),
            token: Some("tok-12345678".to_owned()),
        });
        assert!(!is_acceptable(&with_server, &wide));
        assert!(!format!("{with_server:?}").contains("tok-12345678"));
        assert!(LocalNetworks::parse("", Vec::new()).is_none());
        assert!(LocalNetworks::parse("10.0.0.0/8,nonsense", Vec::new()).is_none());
    }

    #[test]
    fn lists_longer_than_their_bound_are_refused_while_reading() {
        let steps = |count: usize, addresses: usize| {
            let step = serde_json::json!({"addresses": vec!["10.0.0.1"; addresses], "log": null, "report": null});
            serde_json::json!({"steps": vec![step; count], "outcome": "completed"}).to_string()
        };
        let reads = |text: &str| serde_json::from_str::<RemoteResult>(text).is_ok();
        assert!(reads(&steps(MAX_STEPS, 1)) && !reads(&steps(MAX_STEPS + 1, 1)));
        assert!(reads(&steps(1, MAX_ZONE_ADDRESSES)) && !reads(&steps(1, MAX_ZONE_ADDRESSES + 1)));
        let log = |count: usize| {
            serde_json::json!({"argv": vec!["a"; count], "exit_code": 0, "duration_ms": 1, "timed_out": false,
                               "cancelled": false, "tail": ""})
            .to_string()
        };
        assert!(serde_json::from_str::<RemoteLog>(&log(MAX_ARGUMENTS)).is_ok());
        assert!(serde_json::from_str::<RemoteLog>(&log(MAX_ARGUMENTS + 1)).is_err());
        let asked = serde_json::json!({"addresses": vec!["10.0.0.1"; MAX_ZONE_ADDRESSES + 1]});
        assert!(serde_json::from_value::<Addresses>(asked).is_err());
    }

    #[test]
    fn a_machine_recognises_its_own_addresses() {
        assert!(is_local_address("127.0.0.1".parse().unwrap()));
        assert!(!is_local_address("192.0.2.1".parse().unwrap()));
    }

    #[test]
    fn a_hostile_log_is_cut_to_what_the_table_takes() {
        let log = command_log(RemoteLog {
            argv: vec!["a\0b\n".repeat(5000); MAX_ARGUMENTS + 1],
            duration_ms: -5,
            tail: "\0é".repeat(100_000),
            ..RemoteLog::default()
        });
        assert_eq!(log.argv_redacted.len(), MAX_ARGUMENTS);
        assert!(log.argv_redacted[0].chars().count() <= MAX_ARGUMENT_CHARS);
        assert!(!log.argv_redacted[0].contains('\0'));
        assert!(log.tail.len() <= MAX_TAIL_BYTES && !log.tail.contains('\0'));
        assert_eq!(log.duration_ms, 0);
    }
}
