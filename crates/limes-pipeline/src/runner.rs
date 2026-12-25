//! Runs one claimed stage job from start to finish: scope gate, tool invocations with streamed ingestion, command
//! logs, and the single transaction that ends the job and enqueues its successor.

use crate::checks::{CheckContext, evaluate_checks};
use crate::config::{ToolPaths, WorkerConfig};
use crate::error::PipelineError;
use crate::ingest::{IngestContext, Removal};
use crate::plan::OobServer;
use crate::plan::{self, IdentityGroup, Invocation, PlanInput};
use crate::run::{StagePayload, enqueue_stage, priority_for, reach_of};
use crate::scope::{self, NO_ASSET, ScopeRefusal, VettedTargets};
use crate::sink::{FindingBatch, FindingSink, IdentityProvider, NucleiCoverage, VigilCoverage};
use crate::stage::{OptionalStages, Stage, next_stage_for};
use crate::stream::{self, StreamSettings, Streamed};
use limes_core::scan_level::{ScanLevel, ScanProfile, ScanProtocol};
use limes_db::scans::{self, CommandLog, JobStatus, RunMode, RunStatus};
use limes_exec::{Limits, Outcome, Redactor, RunSpec, SecretFiles};
use limes_jobs::{FailureKind, Job};
use limes_net::Resolve;
use limes_scanners::{
    NucleiErrors, Observation, PortService, Scope, VigilReport, parse_groma_report, parse_nmap_xml,
    parse_nuclei_errors, parse_nuclei_report, parse_vigil_report,
};
use sqlx::PgPool;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::ffi::OsString;
use std::net::IpAddr;
use std::os::unix::fs::DirBuilderExt;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Instant;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

const LINE_CHANNEL_CAPACITY: usize = 1024;
use crate::job_dirs::{job_dir_path, remove_job_dir};
use crate::nuclei_stage;
use limes_db::gated;

const JOB_DIR_MODE: u32 = 0o700;
/// Largest report file read back from a tool (the same bound as a streamed document).
const MAX_REPORT_BYTES: u64 = 16 * 1024 * 1024;
/// Largest groma report file read back: a wide port selection over several addresses can produce a much longer
/// document than other tools' reports, so it gets its own, higher bound.
const MAX_GROMA_REPORT_BYTES: u64 = 64 * 1024 * 1024;
const TOOL_PATH_SYSTEM_DIRS: &str = "/usr/bin:/bin";

/// Why a running job was told to stop.
#[derive(Clone)]
pub struct JobControl {
    pub token: CancellationToken,
    stop_requested: Arc<AtomicBool>,
    lease_lost: Arc<AtomicBool>,
}

impl JobControl {
    pub fn new(parent: &CancellationToken) -> Self {
        Self {
            token: parent.child_token(),
            stop_requested: Arc::new(AtomicBool::new(false)),
            lease_lost: Arc::new(AtomicBool::new(false)),
        }
    }

    /// Stop was requested for the run: cancel the tool.
    pub fn request_stop(&self) {
        self.stop_requested.store(true, Ordering::SeqCst);
        self.token.cancel();
    }

    /// The queue no longer considers this worker the owner: stop and write nothing more.
    pub fn lose_lease(&self) {
        self.lease_lost.store(true, Ordering::SeqCst);
        self.token.cancel();
    }

    fn stop_was_requested(&self) -> bool {
        self.stop_requested.load(Ordering::SeqCst)
    }

    fn lease_was_lost(&self) -> bool {
        self.lease_lost.load(Ordering::SeqCst)
    }
}

/// Everything a job needs from the worker.
pub(crate) struct Env<R> {
    pub pool: PgPool,
    pub config: Arc<WorkerConfig>,
    pub tools: ToolPaths,
    pub resolver: Arc<R>,
    pub identity: Arc<dyn IdentityProvider>,
    pub findings: Arc<dyn FindingSink>,
    pub pages: Arc<dyn crate::PageProbe>,
    /// `None` when no renderer is configured: screenshot jobs are then neither queued nor claimed.
    pub renderer: Option<Arc<dyn crate::Capture>>,
    pub worker_name: String,
}

struct JobInfo {
    project_id: i64,
    run_id: i64,
    scan_job_id: i64,
    asset_id: i64,
    stage: Stage,
    mode: RunMode,
    profile: ScanProfile,
    attempt: i32,
    queue_job_id: i64,
}

/// Observations parsed but not yet stored, with what is needed to store them.
struct Pending {
    source: &'static str,
    address_hosts: HashMap<IpAddr, Vec<String>>,
    observations: Vec<Observation>,
}

impl Pending {
    fn empty() -> Self {
        Self {
            source: "worker",
            address_hosts: HashMap::new(),
            observations: Vec::new(),
        }
    }
}

enum Finish {
    Succeeded {
        pending: Pending,
        findings: Vec<Observation>,
        covered_asset_ids: Vec<i64>,
        tested_asset_ids: Vec<i64>,
        /// Database clock (epoch seconds) from before the tool ran: a fact not touched since is no longer reported.
        started_epoch: f64,
        /// Only for the nuclei stage.
        nuclei: Option<NucleiCoverage>,
        /// Only for the DAST stage.
        vigil: Option<Box<VigilCoverage>>,
        /// Only for the network stage: see [`FindingBatch::unchecked_ports`].
        unchecked_ports: BTreeSet<(i64, u16)>,
        /// `(service, template id)` of the gated runs that gave a result.
        gated_completed: Vec<(String, &'static str)>,
    },
    Cancelled {
        pending: Pending,
    },
    Failed {
        error: String,
        kind: FailureKind,
        pending: Pending,
    },
    LeaseLost,
}

impl Finish {
    fn failed(error: impl Into<String>, kind: FailureKind) -> Self {
        Self::Failed {
            error: error.into(),
            kind,
            pending: Pending::empty(),
        }
    }
}

pub(crate) async fn process_job<R>(env: &Env<R>, job: Job, control: &JobControl)
where
    R: Resolve + Send + Sync + 'static,
{
    if crate::monitor::is_monitor_kind(&job.kind) {
        crate::monitor::run_monitor_job(env, &job).await;
        return;
    }
    if job.kind == limes_db::waf_audit::WAF_AUDIT_KIND {
        crate::waf_audit::run_waf_audit_job(env, &job).await;
        return;
    }
    if crate::retention::is_retention_kind(&job.kind) {
        crate::retention::run_retention_job(&env.pool, &env.worker_name, &job).await;
        return;
    }
    if job.kind == crate::screenshots::SCREENSHOT_JOB_KIND
        && let Some(renderer) = &env.renderer
    {
        crate::screenshots::run_screenshot_job(env, renderer, &job).await;
        return;
    }
    if job.kind == limes_graph::EVALUATE_JOB_KIND {
        run_graph_job(env, &job).await;
        return;
    }
    let info = match job_info(env, &job).await {
        Ok(info) => info,
        Err(error) => {
            tracing::error!(job_id = job.id, %error, "refusing a job with an unusable payload");
            let outcome = limes_jobs::fail(
                &env.pool,
                job.id,
                &env.worker_name,
                "invalid job payload",
                FailureKind::Permanent,
            )
            .await;
            if let Err(error) = outcome {
                tracing::error!(job_id = job.id, %error, "could not fail the job");
            }
            return;
        }
    };
    let finish = match run_stage(env, &info, control).await {
        Ok(finish) => finish,
        Err(error) => Finish::failed(error.to_string(), failure_kind(&error)),
    };
    let keep_job_dir = env.config.keep_failed_jobs && matches!(finish, Finish::Failed { .. });
    if let Err(error) = finalize(env, &info, finish).await {
        // The lease will expire and the reaper requeues the job; nothing was half-applied.
        tracing::error!(job_id = job.id, %error, "could not record the end of a job");
    }
    if !keep_job_dir {
        remove_finished_job_dir(env, &info).await;
    }
}

/// The scratch directory (up to a stdout capture and the tool's own output) is useless once the job ended.
async fn remove_finished_job_dir<R>(env: &Env<R>, info: &JobInfo) {
    let dir = job_dir_for(env, info);
    if tokio::task::spawn_blocking(move || remove_job_dir(&dir))
        .await
        .is_err()
    {
        tracing::warn!(
            job_id = info.queue_job_id,
            "job directory removal did not finish"
        );
    }
}

fn job_dir_for<R>(env: &Env<R>, info: &JobInfo) -> PathBuf {
    job_dir_path(
        &env.config.work_dir,
        info.project_id,
        info.run_id,
        &format!("{}-{}", info.scan_job_id, info.attempt),
    )
}

/// Edge derivation and combination rules for the assets a stage touched. A failure is transient: the next
/// attempt re-reads the current facts, so nothing is half-applied.
async fn run_graph_job<R>(env: &Env<R>, job: &Job) {
    let outcome = match limes_graph::run_evaluate_job(&env.pool, job).await {
        Ok(_) => limes_jobs::complete(&env.pool, job.id, &env.worker_name)
            .await
            .map(|_| ()),
        Err(error) => {
            tracing::warn!(job_id = job.id, %error, "graph evaluation failed");
            let kind = match error {
                limes_graph::GraphError::InvalidPayload => FailureKind::Permanent,
                _ => FailureKind::Transient,
            };
            limes_jobs::fail(
                &env.pool,
                job.id,
                &env.worker_name,
                "graph evaluation failed",
                kind,
            )
            .await
            .map(|_| ())
        }
    };
    if let Err(error) = outcome {
        tracing::error!(job_id = job.id, %error, "could not record the end of a graph job");
    }
}

pub(crate) fn failure_kind(error: &PipelineError) -> FailureKind {
    match error {
        PipelineError::ToolMissing(_)
        | PipelineError::TemplatesMissing
        | PipelineError::NothingSelected
        | PipelineError::InvalidPayload
        | PipelineError::InvalidTarget
        | PipelineError::ProviderRejected => FailureKind::Permanent,
        _ => FailureKind::Transient,
    }
}

async fn job_info<R>(env: &Env<R>, job: &Job) -> Result<JobInfo, PipelineError> {
    let payload: StagePayload =
        serde_json::from_value(job.payload.clone()).map_err(|_| PipelineError::InvalidPayload)?;
    let stage = Stage::parse(&payload.stage).ok_or(PipelineError::InvalidPayload)?;
    let run_id = job.run_id.ok_or(PipelineError::InvalidPayload)?;
    let run = scans::find_run(&env.pool, job.project_id, run_id)
        .await?
        .ok_or(PipelineError::InvalidPayload)?;
    let mode = RunMode::parse(&run.mode).ok_or(PipelineError::InvalidPayload)?;
    let profile = scans::run_profile(&env.pool, job.project_id, run_id).await?;
    Ok(JobInfo {
        project_id: job.project_id,
        run_id,
        scan_job_id: payload.scan_job_id,
        asset_id: payload.asset_id,
        stage,
        mode,
        profile,
        attempt: job.attempts,
        queue_job_id: job.id,
    })
}

async fn run_stage<R>(
    env: &Env<R>,
    info: &JobInfo,
    control: &JobControl,
) -> Result<Finish, PipelineError>
where
    R: Resolve + Send + Sync + 'static,
{
    if !mark_started(env, info).await? {
        return Ok(Finish::Cancelled {
            pending: Pending::empty(),
        });
    }
    let dns_targets = if info.stage == Stage::Nuclei
        && info.profile.run_protocols().contains(&ScanProtocol::Dns)
    {
        scope::dns_targets(&env.pool, &env.resolver, info.project_id, info.asset_id)
            .await
            .ok()
            .filter(|targets| !targets.hosts.is_empty())
    } else {
        None
    };
    let authorised = scope::authorise(
        &env.pool,
        &env.resolver,
        info.project_id,
        info.asset_id,
        info.stage,
    )
    .await;
    let targets = match (authorised, &dns_targets) {
        (Ok(targets), _) => targets,
        // No host has a usable address, but their names can still be asked about.
        (Err(ScopeRefusal::NoVettedTargets | ScopeRefusal::Excluded), Some(dns)) => VettedTargets {
            hosts: Vec::new(),
            ..dns.clone()
        },
        (Err(refusal), _) => {
            tracing::warn!(run_id = info.run_id, stage = info.stage.as_str(), %refusal, "job refused by the scope gate");
            return Ok(Finish::failed(
                format!("scope_refused: {refusal}"),
                FailureKind::Permanent,
            ));
        }
    };
    let targets = if info.stage == Stage::Network {
        let cdn_asset_ids = load_cdn_asset_ids(env, info, &targets).await?;
        let without_edge = without_cdn_addresses(targets, &cdn_asset_ids);
        if without_edge.hosts.is_empty() {
            // Shared edge infrastructure is never port-scanned; with nothing else left the stage is done.
            return Ok(Finish::Succeeded {
                pending: Pending::empty(),
                findings: Vec::new(),
                covered_asset_ids: Vec::new(),
                tested_asset_ids: Vec::new(),
                started_epoch: database_epoch(&env.pool).await?,
                nuclei: None,
                vigil: None,
                unchecked_ports: BTreeSet::new(),
                gated_completed: Vec::new(),
            });
        }
        without_edge
    } else {
        targets
    };
    // An address run after the port scan with nothing found on any address: no tool has anything to do.
    if targets.root.is_address_kind() && targets.hosts.is_empty() {
        return Ok(Finish::Succeeded {
            pending: Pending::empty(),
            findings: Vec::new(),
            covered_asset_ids: Vec::new(),
            tested_asset_ids: Vec::new(),
            started_epoch: database_epoch(&env.pool).await?,
            nuclei: None,
            vigil: None,
            unchecked_ports: BTreeSet::new(),
            gated_completed: Vec::new(),
        });
    }
    if info.stage == Stage::Dns {
        return run_dns(env, info, &targets, control).await;
    }
    if info.stage == Stage::Checks {
        return run_checks(env, info, &targets, control).await;
    }
    let job_dir = prepare_job_dir(env, info).await?;
    let identity_groups = match identity_groups(env, info.project_id, &targets).await {
        Ok(groups) => groups,
        Err(error) => return Ok(Finish::failed(error.to_string(), FailureKind::Transient)),
    };
    let oob = oob_server(env, info).await;
    let secret_values: BTreeSet<&str> = identity_groups
        .iter()
        .flat_map(|group| &group.headers)
        .filter(|header| header.is_secret)
        .map(|header| header.value.as_str())
        .chain(oob.as_ref().and_then(|server| server.token.as_deref()))
        .collect();
    let redactor = Arc::new(Redactor::new(secret_values)?);
    let secrets = SecretFiles::new(&job_dir)?;
    let (service_urls, crawled_urls) = load_urls(env, info, &targets).await?;
    let unidentified_ports = load_unidentified_ports(env, info, &targets).await?;
    let web_ports = load_web_ports(env, info, &targets).await?;
    let (tls_ports, open_ports) = load_service_ports(env, info, &targets).await?;
    let nuclei_templates_dir = env.tools.nuclei_templates_dir();
    let dns_hosts = dns_targets.map(|targets| targets.hosts).unwrap_or_default();
    let dns_names: Vec<_> = dns_hosts
        .iter()
        .filter_map(|host| host.name.name().cloned())
        .collect();
    let plan_input = PlanInput {
        stage: info.stage,
        targets: &targets,
        dns_names: &dns_names,
        job_dir: &job_dir,
        identity_groups: &identity_groups,
        secrets: &secrets,
        service_urls: &service_urls,
        crawled_urls: &crawled_urls,
        groma_ports: &env.config.groma_ports,
        groma_cache_dir: env.config.groma_cache_dir.as_deref(),
        nuclei_templates_dir: &nuclei_templates_dir,
        nuclei_rate: env.config.nuclei_rate,
        scan_profile: &info.profile,
        unidentified_ports: &unidentified_ports,
        web_ports: &web_ports,
        tls_ports: &tls_ports,
        open_ports: &open_ports,
        oob: oob.as_ref(),
    };
    let mut invocations = plan::build(&plan_input)?;
    let nuclei_templates = if info.stage == Stage::Nuclei && !invocations.is_empty() {
        let bundle = nuclei_templates_dir.clone();
        let profile = info.profile.clone();
        let found = tokio::task::spawn_blocking(move || {
            nuclei_stage::runnable_templates(&bundle, &profile)
        })
        .await
        .unwrap_or_default();
        if found.ids.is_empty() {
            return Err(if info.profile.level == ScanLevel::Custom {
                PipelineError::NothingSelected
            } else {
                PipelineError::TemplatesMissing
            });
        }
        found
    } else {
        nuclei_stage::Templates::default()
    };
    // nuclei fails when it is left without a template, which a selection can do to one protocol.
    invocations.retain(|invocation| {
        invocation.batch.as_ref().is_none_or(|batch| {
            batch.is_extra()
                || nuclei_templates
                    .ids
                    .iter()
                    .any(|(protocol, _)| *protocol == batch.protocol)
                    && (batch.protocol != ScanProtocol::Tcp
                        || batch
                            .services
                            .first()
                            .and_then(|line| line.rsplit_once(':'))
                            .and_then(|(_, port)| port.parse().ok())
                            .is_some_and(|port| nuclei_templates.tcp_ports.contains(&port)))
        })
    });
    let planned_services: BTreeSet<String> = invocations
        .iter()
        .filter_map(|invocation| invocation.batch.as_ref())
        .filter(|batch| !batch.is_extra())
        .flat_map(|batch| nuclei_stage::service_keys(batch.protocol, &batch.services))
        .collect();
    // Tool output that may quote the identity headers goes when the stage ends, on every path including a panic.
    let _scratch = ScratchDirs(
        invocations
            .iter()
            .flat_map(|invocation| invocation.scratch_dirs.clone())
            .collect(),
    );
    // A missing binary fails the job before any tool of the stage has run.
    let programs = invocations
        .iter()
        .map(|invocation| env.tools.resolve(invocation.tool))
        .collect::<Result<Vec<_>, _>>()?;

    let mut address_hosts: HashMap<IpAddr, Vec<String>> = HashMap::new();
    for host in &targets.hosts {
        for address in &host.addresses {
            address_hosts
                .entry(*address)
                .or_default()
                .push(host.name.to_string());
        }
    }
    let started_epoch = database_epoch(&env.pool).await?;
    let mut findings = Vec::new();
    let mut vigil_targets = Vec::new();
    let mut nuclei_errors = NucleiErrors::default();
    // Services of nuclei batches that did not finish. The stage goes on without them and fails only when no batch
    // finished, with the last failure.
    let mut untested_services: BTreeSet<String> = BTreeSet::new();
    let mut has_finished_batch = false;
    let mut gated_completed = Vec::new();
    let mut batch_failure: Option<Finish> = None;
    let mut incomplete_hosts: HashSet<IpAddr> = HashSet::new();
    let mut has_unplaced_gap = false;
    let mut answered_hosts: HashSet<IpAddr> = HashSet::new();
    let mut unidentified_ports: HashSet<(IpAddr, u16)> = HashSet::new();
    let mut pending = Pending::empty();
    pending.address_hosts = address_hosts;
    std::fs::create_dir_all(job_dir.join(TOOL_TMP_DIR))?;
    let mut env_vars = tool_environment(env, &job_dir);
    if info.stage == Stage::Nuclei {
        // What nuclei verifies the project's own signed templates with.
        let certificate = nuclei_templates_dir.join(nuclei_stage::USER_CERTIFICATE);
        if certificate.is_file() {
            env_vars.push((
                OsString::from("NUCLEI_USER_CERTIFICATE"),
                certificate.into_os_string(),
            ));
        }
    }
    env_vars.shrink_to_fit();

    let mut queue: VecDeque<_> = invocations.into_iter().zip(programs).collect();
    let mut retried = false;
    loop {
        let Some((mut invocation, program)) = queue.pop_front() else {
            // Addresses that answered on no port are scanned once more: a block on the scanner often lifts.
            if info.stage != Stage::Network || retried {
                break;
            }
            retried = true;
            let addresses = targets.addresses();
            let silent: Vec<IpAddr> = addresses
                .iter()
                .filter(|address| !answered_hosts.contains(address))
                .copied()
                .collect();
            if silent.is_empty() {
                break;
            }
            // The second pass reports its own gaps for them.
            for address in &silent {
                incomplete_hosts.remove(address);
            }
            let scope = targets.scope(addresses);
            for invocation in plan::groma_invocations(&plan_input, &silent, &scope, 1)? {
                let program = env.tools.resolve(invocation.tool)?;
                queue.push_back((invocation, program));
            }
            continue;
        };
        if invocation.parser == plan::Parser::GromaReport && !invocation.addresses.is_empty() {
            // The stage runs for a while: what was vetted when the batch was planned may not hold any more.
            let names: HashSet<String> = invocation
                .addresses
                .iter()
                .flat_map(|address| {
                    pending
                        .address_hosts
                        .get(address)
                        .cloned()
                        .unwrap_or_default()
                })
                .collect();
            let vetted = scope::reauthorise(
                &env.pool,
                &env.resolver,
                info.project_id,
                info.asset_id,
                info.stage,
                &names,
            )
            .await;
            let vetted_addresses: HashSet<IpAddr> = match vetted {
                Ok(hosts) => hosts
                    .iter()
                    .flat_map(|host| host.addresses.iter().copied())
                    .collect(),
                Err(refusal) => {
                    tracing::warn!(run_id = info.run_id, %refusal, "groma batch refused by the scope gate");
                    HashSet::new()
                }
            };
            let allowed: Vec<IpAddr> = invocation
                .addresses
                .iter()
                .copied()
                .filter(|address| vetted_addresses.contains(address))
                .collect();
            if allowed.len() != invocation.addresses.len() {
                incomplete_hosts.extend(
                    invocation
                        .addresses
                        .iter()
                        .copied()
                        .filter(|address| !vetted_addresses.contains(address)),
                );
                if allowed.is_empty() {
                    continue;
                }
                let report_path = invocation
                    .report_file
                    .clone()
                    .ok_or(PipelineError::InvalidTarget)?;
                invocation = plan::groma_invocation_for_addresses(
                    &plan_input,
                    &allowed,
                    &invocation.scope,
                    &report_path,
                )?;
            }
        }
        // Out-of-band and gated runs come last. A stage that is about to fail stores nothing, so it must not use a
        // gated run up.
        if !has_finished_batch
            && invocation
                .batch
                .as_ref()
                .is_some_and(plan::ServiceBatch::is_extra)
        {
            continue;
        }
        let invocation = &invocation;
        if !pending.observations.is_empty() {
            apply_pending(env, info, &mut pending).await?;
        }
        pending.source = invocation.tool.binary_name();
        // Services this gated run was recorded for.
        let mut attempted = BTreeSet::new();
        if let Some(batch) = &invocation.batch {
            // The stage runs for hours: what was vetted at its start may not hold any more.
            let vetted = nuclei_stage::vet_batch(env, info.project_id, info.asset_id, batch).await;
            let (allowed, refused) = vetted.unwrap_or_else(|refusal| {
                tracing::warn!(run_id = info.run_id, %refusal, "nuclei batch refused by the scope gate");
                (
                    Vec::new(),
                    nuclei_stage::service_keys(batch.protocol, &batch.services),
                )
            });
            if !batch.is_extra() {
                untested_services.extend(refused);
            }
            let allowed = match batch.gated {
                // Recorded before the tool starts, so that nothing that happens later can run it again.
                Some(template) => {
                    // A run that is being stopped must not use it up.
                    if control.token.is_cancelled() {
                        continue;
                    }
                    let allowed = claim_gated(env, info, template, allowed).await?;
                    if allowed.is_empty() {
                        continue;
                    }
                    attempted = nuclei_stage::service_keys(ScanProtocol::Http, &allowed);
                    allowed
                }
                None => allowed,
            };
            if allowed.is_empty() {
                batch_failure = Some(Finish::failed(
                    "scope_refused: the services no longer pass the scope gate",
                    FailureKind::Permanent,
                ));
                continue;
            }
            plan::write_lines(&batch.urls_file, allowed.into_iter())?;
        }
        // Network templates can also try TLS, so they get the same restriction.
        let is_tls_run = invocation
            .batch
            .as_ref()
            .is_some_and(|batch| matches!(batch.protocol, ScanProtocol::Ssl | ScanProtocol::Tcp));
        // tlsx falls back to an `openssl` on the PATH, which resolves the name again without nuclei's local-network
        // deny.
        let own_env;
        let tool_env = if is_tls_run {
            own_env = [
                env_vars.clone(),
                vec![(
                    OsString::from("PATH"),
                    env.tools.dir().as_os_str().to_owned(),
                )],
            ]
            .concat();
            &own_env
        } else {
            &env_vars
        };
        let step = run_invocation(
            env,
            info,
            control,
            &redactor,
            invocation,
            program,
            &job_dir,
            tool_env,
            &pending.address_hosts,
        )
        .await?;
        match step {
            Step::Done { streamed } => {
                pending.observations = streamed.leftover;
                let report = if streamed.truncated && invocation.parser.reads_stdout_document() {
                    Err(())
                } else {
                    read_tool_report(invocation, &streamed.document, &job_dir).await
                };
                match report {
                    Ok(Report::None) => {}
                    Ok(Report::Vigil(mut report)) => {
                        crate::observation_redaction::redact_observations(
                            &redactor,
                            &mut report.findings,
                        );
                        findings.extend(report.findings);
                        vigil_targets.extend(report.targets);
                    }
                    Ok(Report::Nuclei(mut found, errors)) => {
                        let is_oob = invocation.batch.as_ref().is_some_and(|batch| batch.oob);
                        has_finished_batch |= !is_oob;
                        let gated_template =
                            invocation.batch.as_ref().and_then(|batch| batch.gated);
                        crate::observation_redaction::redact_observations(&redactor, &mut found);
                        for observation in found {
                            if matches!(observation, Observation::Finding { .. }) {
                                findings.push(observation);
                            } else {
                                // A `http/technologies` match: inventory, merged into the service's `technologies`
                                // fact on ingest, not a finding.
                                pending.observations.push(observation);
                            }
                        }
                        if let Some(template) = gated_template {
                            // A service with any error may not have been asked at all.
                            if !errors.unattributed {
                                gated_completed.extend(
                                    std::mem::take(&mut attempted)
                                        .into_iter()
                                        .filter(|service| {
                                            !errors.given_up.contains(service)
                                                && !errors
                                                    .failed
                                                    .iter()
                                                    .any(|(at, _)| at == service)
                                        })
                                        .map(|service| (service, template)),
                                );
                            }
                            continue;
                        }
                        // Its templates prove nothing, so what it could not ask holds nothing open.
                        if is_oob {
                            continue;
                        }
                        nuclei_errors.given_up.extend(errors.given_up);
                        nuclei_errors.failed.extend(errors.failed);
                        // Failed requests that cannot be placed could be any of this batch's.
                        if let Some(batch) =
                            invocation.batch.as_ref().filter(|_| errors.unattributed)
                        {
                            untested_services.extend(nuclei_stage::service_keys(
                                batch.protocol,
                                &batch.services,
                            ));
                        }
                    }
                    Ok(Report::Groma(report)) => {
                        has_unplaced_gap |= report.has_unplaced_gap;
                        incomplete_hosts.extend(
                            report
                                .incomplete_hosts
                                .iter()
                                .filter_map(|host| host.parse::<IpAddr>().ok()),
                        );
                        for mut observation in report.observations {
                            crate::observation_redaction::redact_observation(
                                &redactor,
                                &mut observation,
                            );
                            if matches!(observation, Observation::Finding { .. }) {
                                findings.push(observation);
                            } else {
                                if let Observation::OpenPort {
                                    address,
                                    port,
                                    service,
                                    ..
                                } = &observation
                                {
                                    answered_hosts.insert(*address);
                                    if !service.as_ref().is_some_and(PortService::is_identified) {
                                        unidentified_ports.insert((*address, *port));
                                    }
                                }
                                pending.observations.push(observation);
                            }
                        }
                    }
                    Ok(Report::Nmap(mut found)) => {
                        crate::observation_redaction::redact_observations(&redactor, &mut found);
                        pending.observations.extend(found);
                    }
                    Err(()) => {
                        let error = "the scanner report could not be read";
                        if let Some(batch) = &invocation.batch {
                            tracing::warn!(run_id = info.run_id, error, "nuclei batch failed");
                            if batch.is_extra() {
                                continue;
                            }
                            untested_services.extend(nuclei_stage::service_keys(
                                batch.protocol,
                                &batch.services,
                            ));
                            batch_failure = Some(Finish::failed(error, FailureKind::Permanent));
                            continue;
                        }
                        if invocation.parser == plan::Parser::GromaReport {
                            // An oversized or unreadable report of one batch does not sink the others: its
                            // addresses were not assessed, so nothing is removed or closed on them.
                            tracing::warn!(
                                run_id = info.run_id,
                                error,
                                "groma report could not be read"
                            );
                            incomplete_hosts.extend(invocation.addresses.iter().copied());
                            continue;
                        }
                        return Ok(Finish::Failed {
                            error: error.to_owned(),
                            kind: FailureKind::Permanent,
                            pending,
                        });
                    }
                }
            }
            Step::Ended { finish } => match (&invocation.batch, &*finish) {
                // A stop, a lost lease or a shutdown ends the job; a failed or timed-out batch does not.
                (Some(batch), Finish::Failed { error, .. }) if !control.token.is_cancelled() => {
                    tracing::warn!(run_id = info.run_id, %error, "nuclei batch failed");
                    if !batch.is_extra() {
                        untested_services
                            .extend(nuclei_stage::service_keys(batch.protocol, &batch.services));
                        batch_failure = Some(*finish);
                    }
                }
                _ => return Ok(*finish),
            },
        }
    }
    if let Some(failure) = batch_failure.filter(|_| !has_finished_batch) {
        return Ok(failure);
    }
    let mut targets = targets;
    if targets.root.is_address_kind() && info.stage == Stage::Network {
        // Storing what was found creates the assets of addresses seen for the first time, which the findings and
        // the coverage below are recorded on. An address with nothing found on it has none and nothing to close.
        apply_pending(env, info, &mut pending).await?;
        let values: Vec<String> = targets
            .hosts
            .iter()
            .map(|host| host.name.to_string())
            .collect();
        let mut connection = env.pool.acquire().await?;
        let ids: HashMap<String, i64> =
            scans::address_asset_ids(&mut connection, info.project_id, &values)
                .await?
                .into_iter()
                .collect();
        for host in &mut targets.hosts {
            host.asset_id = ids.get(&host.name.to_string()).copied().unwrap_or(NO_ASSET);
        }
        targets.hosts.retain(|host| host.asset_id != NO_ASSET);
    }
    // A host groma reported as incomplete was not fully assessed: nothing is removed or closed on it. The same
    // holds for a network scan of an address where no port answered at all: a firewall or rate limit that drops
    // the probes looks exactly like closed ports, and groma reports it as filtered, not as a gap.
    // vigil only tests the URLs it is given: a host with none, or with none completed, was not tested.
    let vigil =
        (info.stage == Stage::Dast).then(|| crate::vigil_findings::coverage(&vigil_targets));
    let proven = |address: &IpAddr| {
        !has_unplaced_gap
            && !incomplete_hosts.contains(address)
            && (info.stage != Stage::Network || answered_hosts.contains(address))
    };
    let (covered_asset_ids, nuclei) = if info.stage == Stage::Nuclei {
        let mut hosts = targets.hosts.clone();
        hosts.extend(
            dns_hosts
                .into_iter()
                .filter(|host| targets.hosts.iter().all(|seen| seen.name != host.name)),
        );
        let (covered, coverage) = nuclei_stage::coverage(
            &hosts,
            &planned_services,
            &service_urls,
            nuclei_templates,
            &nuclei_errors,
            untested_services,
        );
        (covered, Some(coverage))
    } else {
        let covered = targets
            .hosts
            .iter()
            .filter(|host| {
                !host.partly_excluded
                    && host.addresses.iter().all(proven)
                    && vigil
                        .as_ref()
                        .is_none_or(|coverage| coverage.tested_any_of(&host.name.to_string()))
            })
            .map(|host| host.asset_id)
            .collect();
        (covered, None)
    };
    let tested_asset_ids = targets.hosts.iter().map(|host| host.asset_id).collect();
    let unchecked_ports = targets
        .hosts
        .iter()
        .flat_map(|host| {
            unidentified_ports
                .iter()
                .filter(|(address, _)| host.addresses.contains(address))
                .map(|(_, port)| (host.asset_id, *port))
        })
        .collect();
    Ok(Finish::Succeeded {
        pending,
        findings,
        covered_asset_ids,
        tested_asset_ids,
        started_epoch,
        nuclei,
        vigil: vigil.map(Box::new),
        unchecked_ports,
        gated_completed,
    })
}

/// The lines of a target list whose service may still take this gated template, which is recorded as run on each;
/// the others are recorded as skipped by the run.
async fn claim_gated<R>(
    env: &Env<R>,
    info: &JobInfo,
    template: &str,
    lines: Vec<String>,
) -> Result<Vec<String>, PipelineError> {
    let mut claimed = Vec::new();
    for line in lines {
        let keys = nuclei_stage::service_keys(ScanProtocol::Http, std::slice::from_ref(&line));
        let Some(service) = keys.first() else {
            continue;
        };
        if gated::claim(&env.pool, info.project_id, info.run_id, service, template).await? {
            claimed.push(line);
        }
    }
    Ok(claimed)
}

/// The dns stage: record lookups through the guarded resolver, no tool.
async fn run_dns<R>(
    env: &Env<R>,
    info: &JobInfo,
    targets: &VettedTargets,
    control: &JobControl,
) -> Result<Finish, PipelineError>
where
    R: Resolve + Send + Sync + 'static,
{
    if control.token.is_cancelled() {
        return Ok(Finish::Cancelled {
            pending: Pending::empty(),
        });
    }
    crate::dns_stage::run(
        &env.pool,
        &env.resolver,
        info.project_id,
        info.run_id,
        targets,
    )
    .await?;
    crate::references_stage::run(
        &env.pool,
        &env.resolver,
        env.pages.as_ref(),
        env.identity.as_ref(),
        info.project_id,
        targets,
    )
    .await?;
    Ok(Finish::Succeeded {
        pending: Pending::empty(),
        findings: Vec::new(),
        covered_asset_ids: Vec::new(),
        tested_asset_ids: Vec::new(),
        started_epoch: 0.0,
        nuclei: None,
        vigil: None,
        unchecked_ports: BTreeSet::new(),
        gated_completed: Vec::new(),
    })
}

/// The checks stage: no tool, only the stored facts of each vetted host, one transaction per host.
async fn run_checks<R>(
    env: &Env<R>,
    info: &JobInfo,
    targets: &VettedTargets,
    control: &JobControl,
) -> Result<Finish, PipelineError> {
    let context = CheckContext {
        run_id: Some(info.run_id),
        scan_job_id: Some(info.scan_job_id),
    };
    for host in &targets.hosts {
        if control.token.is_cancelled() {
            return Ok(if control.lease_was_lost() {
                Finish::LeaseLost
            } else if control.stop_was_requested() {
                Finish::Cancelled {
                    pending: Pending::empty(),
                }
            } else {
                Finish::failed("the worker is shutting down", FailureKind::Transient)
            });
        }
        evaluate_checks(&env.pool, info.project_id, host.asset_id, context).await?;
    }
    let touched: Vec<i64> = targets.hosts.iter().map(|host| host.asset_id).collect();
    let mut connection = env.pool.acquire().await?;
    limes_graph::enqueue_evaluate(
        &mut connection,
        info.project_id,
        &touched,
        Some(info.run_id),
    )
    .await?;
    Ok(Finish::Succeeded {
        pending: Pending::empty(),
        findings: Vec::new(),
        covered_asset_ids: Vec::new(),
        tested_asset_ids: Vec::new(),
        started_epoch: 0.0,
        nuclei: None,
        vigil: None,
        unchecked_ports: BTreeSet::new(),
        gated_completed: Vec::new(),
    })
}

/// What a finished tool's report held.
enum Report {
    None,
    Vigil(VigilReport),
    Nuclei(Vec<Observation>, NucleiErrors),
    Groma(limes_scanners::GromaReport),
    Nmap(Vec<Observation>),
}

/// Reads the report of a tool that prints or writes one document. An unreadable or malformed report is an error
/// without detail: its content is attacker-controlled.
async fn read_tool_report(
    invocation: &Invocation,
    stdout_document: &str,
    job_dir: &std::path::Path,
) -> Result<Report, ()> {
    let scope: &Scope = &invocation.scope;
    match invocation.parser {
        plan::Parser::VigilReport => parse_vigil_report(stdout_document, scope)
            .map(Report::Vigil)
            .map_err(|_| ()),
        plan::Parser::NucleiReport => {
            let found = parse_nuclei_report(stdout_document, scope).map_err(|_| ())?;
            let path = invocation.report_file.clone().ok_or(())?;
            // nuclei creates the error log with the first error. A log that cannot be read closes nothing.
            let errors =
                tokio::task::spawn_blocking(move || match std::fs::symlink_metadata(&path) {
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                        NucleiErrors::default()
                    }
                    _ => read_report_file(&path, MAX_REPORT_BYTES).map_or_else(
                        |()| NucleiErrors {
                            unattributed: true,
                            ..NucleiErrors::default()
                        },
                        |log| parse_nuclei_errors(&log),
                    ),
                })
                .await
                .map_err(|_| ())?;
            Ok(Report::Nuclei(found, errors))
        }
        plan::Parser::NmapXml => parse_nmap_xml(stdout_document, scope)
            .map(Report::Nmap)
            .map_err(|_| ()),
        plan::Parser::GromaReport => {
            let path = invocation.report_file.clone().ok_or(())?;
            if !path.starts_with(job_dir) {
                return Err(());
            }
            let document = tokio::task::spawn_blocking(move || {
                read_report_file(&path, MAX_GROMA_REPORT_BYTES)
            })
            .await
            .map_err(|_| ())??;
            parse_groma_report(&document, scope)
                .map(Report::Groma)
                .map_err(|_| ())
        }
        _ => Ok(Report::None),
    }
}

/// A regular file (not a link) no larger than `max_bytes`, read as UTF-8.
fn read_report_file(path: &std::path::Path, max_bytes: u64) -> Result<String, ()> {
    use std::io::Read;
    let metadata = std::fs::symlink_metadata(path).map_err(|_| ())?;
    if !metadata.is_file() || metadata.len() > max_bytes {
        return Err(());
    }
    let mut text = String::new();
    std::fs::File::open(path)
        .map_err(|_| ())?
        .take(max_bytes)
        .read_to_string(&mut text)
        .map_err(|_| ())?;
    Ok(text)
}

enum Step {
    Done { streamed: Streamed },
    Ended { finish: Box<Finish> },
}

#[allow(clippy::too_many_arguments)]
async fn run_invocation<R>(
    env: &Env<R>,
    info: &JobInfo,
    control: &JobControl,
    redactor: &Arc<Redactor>,
    invocation: &Invocation,
    program: PathBuf,
    job_dir: &std::path::Path,
    env_vars: &[(OsString, OsString)],
    address_hosts: &HashMap<IpAddr, Vec<String>>,
) -> Result<Step, PipelineError> {
    let spec = RunSpec {
        program,
        args: invocation.args.clone(),
        job_dir: job_dir.to_owned(),
        env: env_vars
            .iter()
            .cloned()
            .chain(
                invocation
                    .environment
                    .iter()
                    .map(|(name, value)| (OsString::from(name), OsString::from(value))),
            )
            .collect(),
        limits: Limits::new(env.config.timeouts.for_run(info.stage, &info.profile)),
    };
    let tool_cancel = control.token.child_token();
    let (sender, receiver) = mpsc::channel(LINE_CHANNEL_CAPACITY);
    let context = IngestContext {
        project_id: info.project_id,
        source: invocation.tool.binary_name(),
        address_hosts,
    };
    let consume = stream::consume(
        receiver,
        StreamSettings {
            pool: &env.pool,
            context: &context,
            parser: invocation.parser,
            scope: &invocation.scope,
            batch_interval: env.config.batch_interval,
            abort_tool: &tool_cancel,
            redactor,
        },
    );
    let started = Instant::now();
    let (ran, consumed) = tokio::join!(
        limes_exec::run(&spec, redactor.clone(), Some(sender), &tool_cancel),
        consume
    );
    let duration_ms = i64::try_from(started.elapsed().as_millis()).unwrap_or(i64::MAX);

    let result = match ran {
        Ok(result) => result,
        Err(error) => {
            return Ok(Step::Ended {
                finish: Box::new(Finish::failed(
                    format!("the tool could not be run: {error}"),
                    FailureKind::Permanent,
                )),
            });
        }
    };
    let log = CommandLog {
        argv_redacted: redactor.redact_args(&invocation.stored_args),
        exit_code: match result.outcome {
            Outcome::Exited(code) => Some(code),
            _ => None,
        },
        duration_ms,
        timed_out: result.outcome == Outcome::TimedOut,
        cancelled: result.outcome == Outcome::Cancelled,
        tail: result.stderr_tail.clone(),
    };
    let mut connection = env.pool.acquire().await?;
    scans::record_command_log(&mut connection, info.project_id, info.scan_job_id, &log).await?;
    drop(connection);

    let streamed = match consumed {
        Ok(mut streamed) => {
            streamed.truncated |= result.stdout_truncated;
            streamed
        }
        Err(error) => {
            return Ok(Step::Ended {
                finish: Box::new(Finish::failed(
                    format!("storing a batch failed: {error}"),
                    FailureKind::Transient,
                )),
            });
        }
    };
    if streamed.parse_errors > 0 {
        tracing::warn!(
            run_id = info.run_id,
            tool = invocation.tool.binary_name(),
            lines = streamed.parse_errors,
            "tool output lines could not be parsed and were skipped"
        );
    }
    let finish = match result.outcome {
        Outcome::Exited(code) if invocation.tool.is_success_exit(code) => {
            return Ok(Step::Done { streamed });
        }
        Outcome::Exited(code) => Finish::failed(
            format!("{} exited with code {code}", invocation.tool.binary_name()),
            FailureKind::Transient,
        ),
        Outcome::Signalled => Finish::failed(
            format!("{} was killed by a signal", invocation.tool.binary_name()),
            FailureKind::Transient,
        ),
        Outcome::TimedOut => Finish::failed(
            format!("{} timed out", invocation.tool.binary_name()),
            FailureKind::Transient,
        ),
        Outcome::Cancelled if control.lease_was_lost() => Finish::LeaseLost,
        Outcome::Cancelled if control.stop_was_requested() => Finish::Cancelled {
            pending: Pending::empty(),
        },
        Outcome::Cancelled => Finish::failed("the worker is shutting down", FailureKind::Transient),
    };
    let finish = match finish {
        Finish::Failed { error, kind, .. } => Finish::Failed {
            error,
            kind,
            pending: Pending {
                source: invocation.tool.binary_name(),
                address_hosts: address_hosts.clone(),
                observations: streamed.leftover,
            },
        },
        Finish::Cancelled { .. } => Finish::Cancelled {
            pending: Pending {
                source: invocation.tool.binary_name(),
                address_hosts: address_hosts.clone(),
                observations: streamed.leftover,
            },
        },
        other => other,
    };
    Ok(Step::Ended {
        finish: Box::new(finish),
    })
}

async fn apply_pending<R>(
    env: &Env<R>,
    info: &JobInfo,
    pending: &mut Pending,
) -> Result<(), PipelineError> {
    let context = IngestContext {
        project_id: info.project_id,
        source: pending.source,
        address_hosts: &pending.address_hosts,
    };
    stream::apply(&env.pool, &context, &pending.observations).await?;
    pending.observations.clear();
    Ok(())
}

/// Moves the run and the stage job to `running` under the run lock. `false` means Stop won the race (or the run
/// is already over): the job must end cancelled without touching a target.
/// The database's clock in epoch seconds, so "not seen since" is measured on the same clock as `last_seen`.
async fn database_epoch(pool: &PgPool) -> Result<f64, PipelineError> {
    Ok(
        sqlx::query_scalar("SELECT extract(epoch FROM clock_timestamp())::float8")
            .fetch_one(pool)
            .await?,
    )
}

async fn mark_started<R>(env: &Env<R>, info: &JobInfo) -> Result<bool, PipelineError> {
    let mut transaction = env.pool.begin().await?;
    let run = scans::lock_run(&mut transaction, info.project_id, info.run_id).await?;
    match run.run_status() {
        RunStatus::Queued => {
            scans::set_run_status(
                &mut transaction,
                info.project_id,
                info.run_id,
                RunStatus::Running,
                None,
            )
            .await?;
        }
        RunStatus::Running => {}
        _ => return Ok(false),
    }
    scans::set_scan_job_status(
        &mut transaction,
        info.project_id,
        info.scan_job_id,
        JobStatus::Running,
        Some(info.attempt),
        None,
    )
    .await?;
    transaction.commit().await?;
    Ok(true)
}

async fn prepare_job_dir<R>(env: &Env<R>, info: &JobInfo) -> Result<PathBuf, PipelineError> {
    let dir = job_dir_for(env, info);
    let to_create = dir.clone();
    tokio::task::spawn_blocking(move || {
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(JOB_DIR_MODE)
            .create(&to_create)
    })
    .await
    .map_err(|_| PipelineError::InvalidTarget)??;
    let mut connection = env.pool.acquire().await?;
    scans::set_scan_job_output_dir(
        &mut connection,
        info.project_id,
        info.scan_job_id,
        &dir.to_string_lossy(),
    )
    .await?;
    Ok(dir)
}

/// Where scanners put temporary files; inside the job directory, so it goes with the job.
pub(crate) const TOOL_TMP_DIR: &str = "tmp";

fn tool_environment<R>(env: &Env<R>, job_dir: &std::path::Path) -> Vec<(OsString, OsString)> {
    let path = format!(
        "{}:{TOOL_PATH_SYSTEM_DIRS}",
        env.tools.dir().to_string_lossy()
    );
    vec![
        (OsString::from("PATH"), OsString::from(path)),
        (OsString::from("HOME"), job_dir.as_os_str().to_owned()),
        // Scanners' temporary files are removed with the job.
        (
            OsString::from("TMPDIR"),
            job_dir.join(TOOL_TMP_DIR).into_os_string(),
        ),
    ]
}

/// Service names of the network scan that mean TLS from the first byte.
const TLS_SERVICES: &[&str] = &[
    "https",
    "https-alt",
    "ssl",
    "tls",
    "imaps",
    "pop3s",
    "smtps",
    "ldaps",
    "ftps",
    "ircs",
    "mqtts",
    "amqps",
];
const MAX_TLS_PORTS_PER_HOST: usize = 16;

/// Open TCP ports of the vetted hosts that no scanner identified, for the nmap fallback stage only.
/// Providers that host machines and are not an edge in front of them. Earlier versions stored them as `cdn` facts.
const CLOUD_PROVIDERS: &[&str] = &[
    "aws",
    "azure",
    "gabia",
    "hostway",
    "ktcloud",
    "navercloud",
    "nhncloud",
    "office365",
    "oracle",
];

async fn load_cdn_asset_ids<R>(
    env: &Env<R>,
    info: &JobInfo,
    targets: &VettedTargets,
) -> Result<HashSet<i64>, PipelineError> {
    let asset_ids: Vec<i64> = targets.hosts.iter().map(|host| host.asset_id).collect();
    // Also what the last probe recognised at a service: the dns stage runs first and may have just removed the
    // `cdn` fact of a host that left its CNAME but not the provider.
    let ids: Vec<i64> = sqlx::query_scalar(
        "SELECT DISTINCT asset_id FROM asset_facts
         WHERE project_id = $1 AND asset_id = ANY($2)
           AND ((kind = 'cdn' AND NOT (lower(key) = ANY($3)))
                OR (kind = 'http' AND key NOT LIKE 'url:%' AND value ->> 'cdn_type' IN ('cdn', 'waf')
                    AND NOT (lower(value ->> 'cdn_name') = ANY($3))))",
    )
    .bind(info.project_id)
    .bind(&asset_ids)
    .bind(CLOUD_PROVIDERS)
    .fetch_all(&env.pool)
    .await?;
    Ok(ids.into_iter().collect())
}

/// Drops every address that belongs to a host fronted by a CDN (even when another host shares it), then the
/// hosts left without an address.
fn without_cdn_addresses(
    mut targets: VettedTargets,
    cdn_asset_ids: &HashSet<i64>,
) -> VettedTargets {
    let edge_addresses: HashSet<IpAddr> = targets
        .hosts
        .iter()
        .filter(|host| cdn_asset_ids.contains(&host.asset_id))
        .flat_map(|host| host.addresses.iter().copied())
        .collect();
    for host in &mut targets.hosts {
        host.addresses
            .retain(|address| !edge_addresses.contains(address));
    }
    targets.hosts.retain(|host| !host.addresses.is_empty());
    targets
}

/// The open ports this run's network stage left without a service. A port groma did not probe on purpose, or that is
/// only known from an earlier run, is left out.
async fn load_unidentified_ports<R>(
    env: &Env<R>,
    info: &JobInfo,
    targets: &VettedTargets,
) -> Result<Vec<plan::UnidentifiedPort>, PipelineError> {
    if info.stage != Stage::NmapFallback {
        return Ok(Vec::new());
    }
    let asset_ids: Vec<i64> = targets.hosts.iter().map(|host| host.asset_id).collect();
    let rows: Vec<(Option<String>, String)> = sqlx::query_as(
        "SELECT DISTINCT value ->> 'address', key FROM asset_facts
         WHERE project_id = $1 AND asset_id = ANY($2) AND kind = 'ports' AND key LIKE 'tcp:%'
           AND COALESCE(value ->> 'service', '') = '' AND COALESCE(value ->> 'product', '') = ''
           AND value ->> 'not_probed' IS DISTINCT FROM 'true'
           AND last_seen >= (SELECT created_at FROM scan_runs WHERE project_id = $1 AND id = $3)",
    )
    .bind(info.project_id)
    .bind(&asset_ids)
    .bind(info.run_id)
    .fetch_all(&env.pool)
    .await?;
    Ok(rows
        .into_iter()
        .filter_map(|(address, key)| {
            Some(plan::UnidentifiedPort {
                address: address?.parse().ok()?,
                port: key.strip_prefix("tcp:")?.parse().ok()?,
            })
        })
        .collect())
}

/// Services groma identifies that never speak HTTP. Anything else, unidentified ports included, is worth a probe.
const NON_HTTP_SERVICES: &[&str] = &[
    "amqp",
    "domain",
    "ftp",
    "imap",
    "imaps",
    "ldap",
    "ldaps",
    "memcached",
    "microsoft-ds",
    "mongodb",
    "mssql",
    "mysql",
    "netbios-ssn",
    "pop3",
    "pop3s",
    "postgres",
    "rdp",
    "redis",
    "smtp",
    "smtps",
    "snmp",
    "ssh",
    "telnet",
    "vnc",
    "zookeeper",
];
/// Ports of one host handed to httpx besides 80 and 443. A host that answers on every port must not turn one probe
/// into 65535; identified HTTP services come first, then the lowest ports.
const MAX_WEB_PORTS_PER_HOST: usize = 100;

/// The open TCP ports, for the probe stage, of each vetted host: without them a web service on 8080 or 8443 is never
/// seen. A port recorded on an address the host no longer resolves to is left out of the port-scan candidates, as is
/// one groma must not probe; the port of a web service already recorded for the host is always re-probed regardless,
/// ahead of the cap, whatever the host resolves to now. A web-only target gets none, since its ports may not be
/// scanned.
async fn load_web_ports<R>(
    env: &Env<R>,
    info: &JobInfo,
    targets: &VettedTargets,
) -> Result<BTreeMap<String, Vec<u16>>, PipelineError> {
    if info.stage != Stage::Probe || targets.web_only {
        return Ok(BTreeMap::new());
    }
    let asset_ids: Vec<i64> = targets.hosts.iter().map(|host| host.asset_id).collect();
    let rows: Vec<(i64, String, Option<String>, Option<String>)> = sqlx::query_as(
        "SELECT asset_id, key, value ->> 'address', value ->> 'service' FROM asset_facts
         WHERE project_id = $1 AND asset_id = ANY($2) AND kind = 'ports' AND key LIKE 'tcp:%'
           AND value ->> 'not_probed' IS DISTINCT FROM 'true'",
    )
    .bind(info.project_id)
    .bind(&asset_ids)
    .fetch_all(&env.pool)
    .await?;
    // A web service httpx already found for the host: re-probed whatever the host resolves to now, so changing DNS
    // answer never silently drops it and marks it fixed.
    let http_rows: Vec<(i64, String)> = sqlx::query_as(
        "SELECT asset_id, key FROM asset_facts
         WHERE project_id = $1 AND asset_id = ANY($2) AND kind = 'http'
           AND (key LIKE 'http:%' OR key LIKE 'https:%')",
    )
    .bind(info.project_id)
    .bind(&asset_ids)
    .fetch_all(&env.pool)
    .await?;
    let mut known_ports: BTreeMap<i64, BTreeSet<u16>> = BTreeMap::new();
    for (asset_id, key) in &http_rows {
        if let Some(port) = key
            .split_once(':')
            .and_then(|(_, port)| port.parse::<u16>().ok())
            && !matches!(port, 80 | 443)
        {
            known_ports.entry(*asset_id).or_default().insert(port);
        }
    }
    let mut web_ports = BTreeMap::new();
    for host in &targets.hosts {
        let known = known_ports.get(&host.asset_id);
        let mut candidates: Vec<(bool, u16)> = rows
            .iter()
            .filter(|(asset_id, _, address, _)| {
                *asset_id == host.asset_id
                    && address
                        .as_deref()
                        .and_then(|text| text.parse().ok())
                        .is_some_and(|address| host.addresses.contains(&address))
            })
            .filter_map(|(_, key, _, service)| {
                let port: u16 = key.strip_prefix("tcp:")?.parse().ok()?;
                let service = service.as_deref().unwrap_or_default();
                (!matches!(port, 80 | 443)
                    && !NON_HTTP_SERVICES.contains(&service)
                    && !known.is_some_and(|known| known.contains(&port)))
                .then_some((!service.starts_with("http"), port))
            })
            .collect();
        candidates.sort_unstable();
        let budget = MAX_WEB_PORTS_PER_HOST.saturating_sub(known.map_or(0, BTreeSet::len));
        candidates.truncate(budget);
        // A port of a stored http/https fact is always kept, ahead of the cap and whatever the host resolves to
        // now: it is not a port-scan candidate, so it never competes with them for the budget.
        let mut ports: Vec<u16> = known.into_iter().flatten().copied().collect();
        ports.extend(candidates.into_iter().map(|(_, port)| port));
        if !ports.is_empty() {
            web_ports.insert(host.name.to_string(), ports);
        }
    }
    Ok(web_ports)
}

/// The out-of-band server a maximum or custom run uses, if the project has one that is still usable. Any problem
/// means the run goes on without it: the templates that need a callback then do not run.
async fn oob_server<R>(env: &Env<R>, info: &JobInfo) -> Option<OobServer>
where
    R: Resolve + Send + Sync + 'static,
{
    if info.stage != Stage::Nuclei || !info.profile.level.takes_timeout() {
        return None;
    }
    let reviewed = env
        .tools
        .nuclei_templates_dir()
        .join(nuclei_stage::OOB_REVIEWED);
    if !reviewed.is_file() {
        tracing::warn!(
            run_id = info.run_id,
            "the template bundle has no reviewed out-of-band templates"
        );
        return None;
    }
    let server = match env.identity.oob_server(info.project_id).await {
        Ok(server) => server?,
        Err(_) => {
            tracing::warn!(
                run_id = info.run_id,
                "the out-of-band server setting cannot be read"
            );
            return None;
        }
    };
    // Checked when it was saved; the name can point elsewhere by now. nuclei resolves it again on its own, so this
    // is no guard against a server that answers differently then (docs/security-model.md).
    let origin = limes_net::vet_oob_origin(&server.url)?;
    let url = limes_net::vet_url(&origin).ok()?;
    if let Some(name) = url.domain()
        && limes_net::resolve_vetted(env.resolver.as_ref(), name)
            .await
            .is_err()
    {
        tracing::warn!(
            run_id = info.run_id,
            "the out-of-band server is not at a public address"
        );
        return None;
    }
    Some(OobServer {
        url: origin,
        ..server
    })
}

/// Ports of the vetted hosts on which TLS was seen: a certificate the web probe read, or a port the network scan named
/// as a TLS service at an address the host still has. A port the network scan was told to leave alone never counts.
async fn load_service_ports<R>(
    env: &Env<R>,
    info: &JobInfo,
    targets: &VettedTargets,
) -> Result<(ServicePorts, ServicePorts), PipelineError> {
    if info.stage != Stage::Nuclei || targets.web_only {
        return Ok((BTreeMap::new(), BTreeMap::new()));
    }
    let asset_ids: Vec<i64> = targets.hosts.iter().map(|host| host.asset_id).collect();
    type Row = (i64, String, String, Option<String>, Option<String>, bool);
    let rows: Vec<Row> = sqlx::query_as(
        "SELECT asset_id, kind, key, value ->> 'address', value ->> 'service',
                COALESCE(value ->> 'not_probed' = 'true', false)
         FROM asset_facts
         WHERE project_id = $1 AND asset_id = ANY($2)
           AND (kind = 'tls' OR (kind = 'ports' AND key LIKE 'tcp:%'))",
    )
    .bind(info.project_id)
    .bind(&asset_ids)
    .fetch_all(&env.pool)
    .await?;
    let mut tls_ports = BTreeMap::new();
    let mut open_ports = BTreeMap::new();
    for host in &targets.hosts {
        let mut ports = BTreeSet::new();
        let mut open = BTreeSet::new();
        let mut left_alone = BTreeSet::new();
        for (asset_id, kind, key, address, service, not_probed) in &rows {
            let port = key.strip_prefix("tcp:").unwrap_or(key).parse::<u16>();
            let (true, Ok(port)) = (*asset_id == host.asset_id, port) else {
                continue;
            };
            let is_current = address
                .as_deref()
                .and_then(|text| text.parse().ok())
                .is_some_and(|address| host.addresses.contains(&address));
            if kind == "ports" && is_current && !*not_probed {
                open.insert(port);
            }
            if *not_probed {
                left_alone.insert(port);
            } else if kind == "tls"
                || (is_current && TLS_SERVICES.contains(&service.as_deref().unwrap_or_default()))
            {
                ports.insert(port);
            }
        }
        let ports: Vec<u16> = ports
            .difference(&left_alone)
            .copied()
            .take(MAX_TLS_PORTS_PER_HOST)
            .collect();
        if !ports.is_empty() {
            tls_ports.insert(host.name.to_string(), ports);
        }
        let open: Vec<u16> = open.difference(&left_alone).copied().collect();
        if !open.is_empty() {
            open_ports.insert(host.name.to_string(), open);
        }
    }
    Ok((tls_ports, open_ports))
}

type ServicePorts = BTreeMap<String, Vec<u16>>;

/// Probed service URLs and crawled URLs of the vetted hosts, for the stages that take URLs.
async fn load_urls<R>(
    env: &Env<R>,
    info: &JobInfo,
    targets: &VettedTargets,
) -> Result<(Vec<scans::StageUrl>, Vec<scans::StageUrl>), PipelineError> {
    if !matches!(info.stage, Stage::Nuclei | Stage::Crawl | Stage::Dast) {
        return Ok((Vec::new(), Vec::new()));
    }
    let asset_ids: Vec<i64> = targets.hosts.iter().map(|host| host.asset_id).collect();
    let mut connection = env.pool.acquire().await?;
    let all = scans::stage_urls(&mut connection, info.project_id, &asset_ids, true).await?;
    let services = scans::stage_urls(&mut connection, info.project_id, &asset_ids, false).await?;
    let service_keys: std::collections::HashSet<&str> =
        services.iter().map(|found| found.url.as_str()).collect();
    let crawled = all
        .into_iter()
        .filter(|found| !service_keys.contains(found.url.as_str()))
        .collect();
    Ok((services, crawled))
}

// ---- ending a job ------------------------------------------------------------------------------------------

async fn finalize<R>(env: &Env<R>, info: &JobInfo, finish: Finish) -> Result<(), PipelineError> {
    match finish {
        Finish::LeaseLost => {
            tracing::warn!(
                job_id = info.queue_job_id,
                "lease lost; leaving the job to its new owner"
            );
            Ok(())
        }
        Finish::Cancelled { pending } => end_job(env, info, &pending, End::Cancelled).await,
        Finish::Failed {
            error,
            kind,
            pending,
        } => end_job(env, info, &pending, End::Failed { error, kind }).await,
        Finish::Succeeded {
            pending,
            findings,
            covered_asset_ids,
            tested_asset_ids,
            started_epoch,
            nuclei,
            vigil,
            unchecked_ports,
            gated_completed,
        } => {
            let removal = Removal {
                asset_ids: covered_asset_ids.clone(),
                started_epoch,
                scanned_ports: env.config.groma_ports.clone(),
            };
            let finding_tool = match info.stage {
                Stage::Dast => Some("vigil"),
                Stage::Nuclei => Some("nuclei"),
                Stage::Network => Some("groma"),
                _ => None,
            };
            if let Some(tool) = finding_tool {
                let batch = FindingBatch {
                    tool,
                    project_id: info.project_id,
                    run_id: info.run_id,
                    scan_job_id: info.scan_job_id,
                    observations: findings,
                    covered_asset_ids,
                    tested_asset_ids,
                    address_hosts: pending.address_hosts.clone(),
                    nuclei,
                    vigil: vigil.map(|coverage| *coverage),
                    unchecked_ports,
                    scanned_ports: (tool == "groma").then(|| env.config.groma_ports.clone()),
                };
                if env.findings.submit(batch).await.is_err() {
                    let end = End::Failed {
                        error: "the findings sink failed".to_owned(),
                        kind: FailureKind::Transient,
                    };
                    return end_job(env, info, &Pending::empty(), end).await;
                }
            }
            if let Err(error) = complete_job(env, info, &pending, &removal, &gated_completed).await
            {
                tracing::error!(job_id = info.queue_job_id, %error, "the final batch failed");
                let end = End::Failed {
                    error: "storing the final batch failed".to_owned(),
                    kind: FailureKind::Transient,
                };
                return end_job(env, info, &Pending::empty(), end).await;
            }
            Ok(())
        }
    }
}

/// The last batch, the job's completion, the successor job and the run's end, in one transaction.
async fn complete_job<R>(
    env: &Env<R>,
    info: &JobInfo,
    pending: &Pending,
    removal: &Removal,
    gated_completed: &[(String, &str)],
) -> Result<(), PipelineError> {
    let mut transaction = env.pool.begin().await?;
    let run = scans::lock_run(&mut transaction, info.project_id, info.run_id).await?;
    let context = IngestContext {
        project_id: info.project_id,
        source: pending.source,
        address_hosts: &pending.address_hosts,
    };
    crate::ingest::apply_batch(&mut transaction, &context, &pending.observations).await?;
    crate::ingest::remove_unreported(&mut transaction, info.project_id, info.stage, removal)
        .await?;
    if !limes_jobs::complete(&mut *transaction, info.queue_job_id, &env.worker_name).await? {
        // Another worker owns the job now; keep none of this attempt's last batch.
        return Ok(());
    }
    set_scan_job_final(&mut transaction, info, JobStatus::Succeeded, None).await?;
    gated::complete(
        &mut transaction,
        info.project_id,
        info.run_id,
        gated_completed,
    )
    .await?;
    let reach = reach_of(&mut transaction, info.project_id, info.asset_id).await?;
    if run.run_status() != RunStatus::Cancelling
        && let Some(next) = next_stage_for(
            info.mode,
            info.stage,
            OptionalStages {
                nmap_fallback: env.config.nmap_fallback,
                nuclei: env.config.nuclei,
            },
            reach,
        )
    {
        enqueue_stage(
            &mut transaction,
            info.project_id,
            info.run_id,
            info.asset_id,
            next,
            priority_for(&run.trigger),
        )
        .await?;
    }
    let finished =
        scans::finish_run_if_done(&mut transaction, info.project_id, info.run_id).await?;
    transaction.commit().await?;
    if finished.is_some() {
        announce_run_finished(env, info).await;
    }
    Ok(())
}

/// Tells the finding sink that the run ended. Its failure is logged only: the run's outcome is already stored.
async fn announce_run_finished<R>(env: &Env<R>, info: &JobInfo) {
    if env
        .findings
        .run_finished(info.project_id, info.run_id)
        .await
        .is_err()
    {
        tracing::error!(run_id = info.run_id, "the finished run could not be scored");
    }
}

enum End {
    Cancelled,
    Failed { error: String, kind: FailureKind },
}

/// Ends the job as cancelled or failed. Output the stage keeps on a stop or failure is stored first (in a
/// savepoint, so a bad batch cannot stop the job from ending). A failure on a run that is being stopped is a
/// cancellation. A transient failure with attempts left puts the job back in the queue.
async fn end_job<R>(
    env: &Env<R>,
    info: &JobInfo,
    pending: &Pending,
    end: End,
) -> Result<(), PipelineError> {
    let mut transaction = env.pool.begin().await?;
    let run = scans::lock_run(&mut transaction, info.project_id, info.run_id).await?;
    let end = if run.run_status() == RunStatus::Cancelling {
        End::Cancelled
    } else {
        end
    };
    if info.stage.keeps_partial_output() && !pending.observations.is_empty() {
        let context = IngestContext {
            project_id: info.project_id,
            source: pending.source,
            address_hosts: &pending.address_hosts,
        };
        let mut savepoint = sqlx::Acquire::begin(&mut transaction).await?;
        match crate::ingest::apply_batch(&mut savepoint, &context, &pending.observations).await {
            Ok(_) => savepoint.commit().await?,
            Err(error) => {
                tracing::warn!(job_id = info.queue_job_id, %error, "dropping the unstored batch of an ended job");
                savepoint.rollback().await?;
            }
        }
    }
    match end {
        End::Cancelled => {
            if !limes_jobs::mark_cancelled(&mut *transaction, info.queue_job_id, &env.worker_name)
                .await?
            {
                return Ok(());
            }
            set_scan_job_final(&mut transaction, info, JobStatus::Cancelled, None).await?;
        }
        End::Failed { error, kind } => {
            let owned = limes_jobs::fail(
                &mut *transaction,
                info.queue_job_id,
                &env.worker_name,
                &error,
                kind,
            )
            .await?;
            if !owned {
                return Ok(());
            }
            let queue_status: String = sqlx::query_scalar("SELECT status FROM jobs WHERE id = $1")
                .bind(info.queue_job_id)
                .fetch_one(&mut *transaction)
                .await?;
            if queue_status == "queued" {
                scans::set_scan_job_status(
                    &mut transaction,
                    info.project_id,
                    info.scan_job_id,
                    JobStatus::Queued,
                    None,
                    Some(&error),
                )
                .await?;
            } else {
                set_scan_job_final(&mut transaction, info, JobStatus::Failed, Some(&error)).await?;
            }
        }
    }
    let finished =
        scans::finish_run_if_done(&mut transaction, info.project_id, info.run_id).await?;
    transaction.commit().await?;
    if finished.is_some() {
        announce_run_finished(env, info).await;
    }
    Ok(())
}

/// Sets a final status unless a stop request already ended the stage job.
async fn set_scan_job_final(
    connection: &mut sqlx::PgConnection,
    info: &JobInfo,
    status: JobStatus,
    error: Option<&str>,
) -> Result<(), PipelineError> {
    let current = scans::find_scan_job(connection, info.project_id, info.scan_job_id).await?;
    let already_ended = current
        .as_ref()
        .and_then(|job| JobStatus::parse(&job.status))
        .is_some_and(|status| {
            matches!(
                status,
                JobStatus::Succeeded | JobStatus::Failed | JobStatus::Cancelled
            )
        });
    if !already_ended {
        scans::set_scan_job_status(
            connection,
            info.project_id,
            info.scan_job_id,
            status,
            None,
            error,
        )
        .await?;
    }
    Ok(())
}

/// Splits the vetted hosts by the identity that applies to each, so a header meant for one host (an asset override)
/// is never sent to another. Hosts with the same identity share a group; with no hosts there is one empty group.
async fn identity_groups<R>(
    env: &Env<R>,
    project_id: i64,
    targets: &VettedTargets,
) -> Result<Vec<IdentityGroup>, crate::sink::IdentityError> {
    let mut groups: Vec<IdentityGroup> = Vec::new();
    for host in &targets.hosts {
        let headers = env.identity.headers(project_id, host.asset_id).await?;
        match groups.iter_mut().find(|group| group.headers == headers) {
            Some(group) => group.host_names.push(host.name.clone()),
            None => groups.push(IdentityGroup {
                host_names: vec![host.name.clone()],
                headers,
            }),
        }
    }
    if groups.is_empty() {
        groups.push(IdentityGroup::default());
    }
    Ok(groups)
}

/// Removes its directories when dropped.
struct ScratchDirs(Vec<PathBuf>);

impl Drop for ScratchDirs {
    fn drop(&mut self) {
        for dir in &self.0 {
            // Nothing useful can be done with a failure here (possibly while unwinding).
            let _ = std::fs::remove_dir_all(dir);
        }
    }
}
