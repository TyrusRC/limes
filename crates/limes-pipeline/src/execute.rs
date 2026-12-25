//! Runs the tools of a [`WorkOrder`] under `limes-exec`. It has no database: everything it needs is in the order, and
//! everything it learns goes to the server through [`ServerLink`] as raw, size-capped output. It never parses a
//! report.

use crate::config::{StageTimeouts, Tool, ToolPaths};
use crate::error::PipelineError;
use crate::job_dirs::job_dir_path;
use crate::nuclei_stage;
use crate::order::{OrderUrl, WorkOrder};
use crate::plan::{self, Invocation, Parser, PlanInput, UnidentifiedPort};
use crate::runner::JobControl;
use crate::stage::Stage;
use limes_core::scan_level::{ScanLevel, ScanProfile, ScanProtocol};
use limes_db::scans::{CommandLog, StageUrl};
use limes_exec::{Limits, Outcome, Redactor, RunSpec, SecretFiles};
use limes_jobs::FailureKind;
use std::collections::{BTreeSet, VecDeque};
use std::ffi::OsString;
use std::future::Future;
use std::net::IpAddr;
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Instant;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

const LINE_CHANNEL_CAPACITY: usize = 1024;
const JOB_DIR_MODE: u32 = 0o700;
/// Largest report file read back from a tool (the same bound as a streamed document).
pub(crate) const MAX_REPORT_BYTES: u64 = 16 * 1024 * 1024;
/// Largest groma report file read back: a wide port selection over several addresses can produce a much longer
/// document than other tools' reports, so it gets its own, higher bound.
pub(crate) const MAX_GROMA_REPORT_BYTES: u64 = 64 * 1024 * 1024;
const TOOL_PATH_SYSTEM_DIRS: &str = "/usr/bin:/bin";
/// Where scanners put temporary files; inside the job directory, so it goes with the job.
pub(crate) const TOOL_TMP_DIR: &str = "tmp";

/// What belongs to the machine that runs the tools.
pub(crate) struct ExecEnv {
    pub tools: ToolPaths,
    pub work_dir: PathBuf,
    pub groma_cache_dir: Option<PathBuf>,
    pub timeouts: StageTimeouts,
}

/// One tool invocation, as the server is told about it.
pub(crate) struct Step {
    pub tool: Tool,
    pub parser: Parser,
    /// Only for nuclei: what the batch tests.
    pub batch: Option<StepBatch>,
    /// Only for groma: the addresses of this batch.
    pub addresses: Vec<IpAddr>,
}

pub(crate) struct StepBatch {
    pub protocol: ScanProtocol,
    pub services: Vec<String>,
    /// The template with side effects this run is for.
    pub gated: Option<&'static str>,
    /// The pass with the templates that wait for a callback.
    pub oob: bool,
}

impl StepBatch {
    /// A run on top of the normal ones: it proves nothing, and its failure does not count.
    pub fn is_extra(&self) -> bool {
        self.oob || self.gated.is_some()
    }
}

impl Step {
    fn of(invocation: &Invocation) -> Self {
        Self {
            tool: invocation.tool,
            parser: invocation.parser,
            batch: invocation.batch.as_ref().map(|batch| StepBatch {
                protocol: batch.protocol,
                services: batch.services.clone(),
                gated: batch.gated,
                oob: batch.oob,
            }),
            addresses: invocation.addresses.clone(),
        }
    }
}

/// What a tool that exited successfully left besides its stdout.
pub(crate) struct RawReport {
    pub stdout_truncated: bool,
    /// The report file of a tool that writes one; `None` when it could not be read within its bound.
    pub report_file: Option<String>,
    /// nuclei's error log.
    pub error_log: ErrorLog,
}

pub(crate) enum ErrorLog {
    /// nuclei creates it with the first error.
    Absent,
    Unreadable,
    Text(String),
}

/// Whether the server could use a report.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Verdict {
    Accepted,
    Unreadable,
}

/// What the execution asks of, and hands to, the server. In process it is [`crate::intake::Intake`].
pub(crate) trait ServerLink: Send {
    /// The job directory in use.
    fn output_dir(&mut self, dir: &Path) -> impl Future<Output = Result<(), PipelineError>> + Send;

    /// The addresses of a port scan batch that still pass the scope gate. A stage runs for hours: what was vetted at
    /// its start may not hold any more.
    fn vet_addresses(&mut self, addresses: &[IpAddr]) -> impl Future<Output = Vec<IpAddr>> + Send;

    /// The services of a nuclei batch that still pass the scope gate and, for a gated template, that may still take
    /// it: the attempt is recorded before the tool starts, so that nothing that happens later can run it again.
    fn vet_services(
        &mut self,
        batch: &StepBatch,
    ) -> impl Future<Output = Result<Vec<String>, PipelineError>> + Send;

    /// A tool is about to start: what earlier ones reported is stored first.
    fn begin_step(&mut self, step: &Step)
    -> impl Future<Output = Result<(), PipelineError>> + Send;

    /// Takes the tool's redacted stdout lines while it runs. `abort` stops the tool.
    fn stream(
        &mut self,
        step: &Step,
        lines: mpsc::Receiver<String>,
        abort: &CancellationToken,
    ) -> impl Future<Output = Result<(), PipelineError>> + Send;

    fn command_log(
        &mut self,
        log: CommandLog,
    ) -> impl Future<Output = Result<(), PipelineError>> + Send;

    /// The report of a tool that exited successfully.
    fn report(&mut self, step: &Step, report: RawReport) -> impl Future<Output = Verdict> + Send;

    /// A nuclei batch failed: its services were not tested.
    fn batch_failed(&mut self, batch: &StepBatch) -> impl Future<Output = ()> + Send;

    /// The addresses no port answered on, which are about to be scanned once more.
    fn silent_addresses(&mut self) -> impl Future<Output = Vec<IpAddr>> + Send;
}

/// Why the execution ended early.
#[derive(Debug)]
pub(crate) enum Stopped {
    LeaseLost,
    Cancelled,
    Failed { error: String, kind: FailureKind },
}

impl Stopped {
    fn failed(error: impl Into<String>, kind: FailureKind) -> Self {
        Self::Failed {
            error: error.into(),
            kind,
        }
    }
}

pub(crate) enum Execution {
    Completed {
        /// The nuclei templates of this machine's bundle that the run used.
        templates: nuclei_stage::Templates,
        planned_services: BTreeSet<String>,
    },
    Stopped(Stopped),
}

pub(crate) fn job_dir(
    work_dir: &Path,
    project_id: i64,
    run_id: i64,
    scan_job_id: i64,
    attempt: i32,
) -> PathBuf {
    job_dir_path(
        work_dir,
        project_id,
        run_id,
        &format!("{scan_job_id}-{attempt}"),
    )
}

pub(crate) async fn execute<L: ServerLink>(
    env: &ExecEnv,
    order: &WorkOrder,
    control: &JobControl,
    server: &mut L,
) -> Result<Execution, PipelineError> {
    let stage = order.stage()?;
    let profile = order.profile()?;
    let targets = order.targets()?;
    let dns_names = order.dns_names()?;
    let identity_groups = order.identity_groups()?;
    let groma_ports = order.groma_ports()?;
    let job_dir = prepare_job_dir(env, order).await?;
    server.output_dir(&job_dir).await?;
    let redactor = Arc::new(Redactor::new(order.secret_values())?);
    let secrets = SecretFiles::new(&job_dir)?;
    let stage_url = |found: &OrderUrl| StageUrl {
        asset_id: found.asset_id,
        url: found.url.clone(),
        denied: found.denied,
    };
    let service_urls: Vec<_> = order.service_urls.iter().map(stage_url).collect();
    let crawled_urls: Vec<_> = order.crawled_urls.iter().map(stage_url).collect();
    let unidentified_ports: Vec<_> = order
        .unidentified_ports
        .iter()
        .map(|&(address, port)| UnidentifiedPort { address, port })
        .collect();
    let nuclei_templates_dir = env.tools.nuclei_templates_dir();
    // A bundle that was not pruned still holds callback templates nobody reviewed: it gets no server.
    let is_pruned = nuclei_templates_dir
        .join(nuclei_stage::OOB_REVIEWED)
        .is_file();
    let oob = order.oob.as_ref().filter(|_| is_pruned);
    if order.oob.is_some() && !is_pruned {
        tracing::warn!(
            run_id = order.run_id,
            "the template bundle has no reviewed out-of-band templates"
        );
    }
    let plan_input = PlanInput {
        stage,
        targets: &targets,
        dns_names: &dns_names,
        job_dir: &job_dir,
        identity_groups: &identity_groups,
        secrets: &secrets,
        service_urls: &service_urls,
        crawled_urls: &crawled_urls,
        groma_ports: &groma_ports,
        groma_cache_dir: env.groma_cache_dir.as_deref(),
        nuclei_templates_dir: &nuclei_templates_dir,
        nuclei_rate: order.nuclei_rate,
        scan_profile: &profile,
        unidentified_ports: &unidentified_ports,
        web_ports: &order.web_ports,
        tls_ports: &order.tls_ports,
        open_ports: &order.open_ports,
        oob,
    };
    let mut invocations = plan::build(&plan_input)?;
    let nuclei_templates = if stage == Stage::Nuclei && !invocations.is_empty() {
        let bundle = nuclei_templates_dir.clone();
        let selection = profile.clone();
        let found = tokio::task::spawn_blocking(move || {
            nuclei_stage::runnable_templates(&bundle, &selection)
        })
        .await
        .unwrap_or_default();
        if found.ids.is_empty() {
            return Err(if profile.level == ScanLevel::Custom {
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

    std::fs::create_dir_all(job_dir.join(TOOL_TMP_DIR))?;
    let mut env_vars = tool_environment(env, &job_dir);
    if stage == Stage::Nuclei {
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
    let run = Run {
        env,
        stage,
        profile: &profile,
        control,
        redactor: &redactor,
        job_dir: &job_dir,
    };

    // The stage goes on without a nuclei batch that did not finish, and fails only when no batch finished, with the
    // last failure.
    let mut has_finished_batch = false;
    let mut batch_failure: Option<Stopped> = None;
    let mut queue: VecDeque<_> = invocations.into_iter().zip(programs).collect();
    let mut retried = false;
    loop {
        let Some((mut invocation, program)) = queue.pop_front() else {
            // Addresses that answered on no port are scanned once more: a block on the scanner often lifts.
            if stage != Stage::Network || retried {
                break;
            }
            retried = true;
            let silent = server.silent_addresses().await;
            if silent.is_empty() {
                break;
            }
            for invocation in plan::groma_invocations(&plan_input, &silent, 1)? {
                let program = env.tools.resolve(invocation.tool)?;
                queue.push_back((invocation, program));
            }
            continue;
        };
        if invocation.parser == Parser::GromaReport && !invocation.addresses.is_empty() {
            let allowed = server.vet_addresses(&invocation.addresses).await;
            if allowed.len() != invocation.addresses.len() {
                if allowed.is_empty() {
                    continue;
                }
                let report_path = invocation
                    .report_file
                    .clone()
                    .ok_or(PipelineError::InvalidTarget)?;
                invocation =
                    plan::groma_invocation_for_addresses(&plan_input, &allowed, &report_path)?;
            }
        }
        // Out-of-band and gated runs come last. A stage that is about to fail stores nothing, so it must not use a
        // gated run up.
        let is_extra = invocation
            .batch
            .as_ref()
            .is_some_and(plan::ServiceBatch::is_extra);
        if is_extra && !has_finished_batch {
            continue;
        }
        let is_gated = invocation
            .batch
            .as_ref()
            .is_some_and(|batch| batch.gated.is_some());
        let invocation = &invocation;
        let step = Step::of(invocation);
        server.begin_step(&step).await?;
        if let (Some(batch), Some(asked)) = (&invocation.batch, &step.batch) {
            // A run that is being stopped must not use a gated template up.
            if is_gated && control.token.is_cancelled() {
                continue;
            }
            let allowed = server.vet_services(asked).await?;
            if allowed.is_empty() {
                if is_extra {
                    continue;
                }
                batch_failure = Some(Stopped::failed(
                    "scope_refused: the services no longer pass the scope gate",
                    FailureKind::Permanent,
                ));
                continue;
            }
            plan::write_lines(&batch.urls_file, allowed.into_iter())?;
        }
        let is_tls_run = invocation
            .batch
            .as_ref()
            .is_some_and(|batch| matches!(batch.protocol, ScanProtocol::Ssl | ScanProtocol::Tcp));
        // Network templates can also try TLS, so they get the same restriction.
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
        match run_invocation(&run, server, &step, invocation, program, tool_env).await? {
            Ran::Done { stdout_truncated } => {
                let report = read_report(invocation, stdout_truncated, &job_dir).await;
                match server.report(&step, report).await {
                    Verdict::Accepted => {
                        has_finished_batch |=
                            invocation.batch.as_ref().is_some_and(|batch| !batch.oob);
                    }
                    Verdict::Unreadable => {
                        let error = "the scanner report could not be read";
                        if is_extra {
                            tracing::warn!(run_id = order.run_id, error, "nuclei batch failed");
                        } else if invocation.batch.is_some() {
                            tracing::warn!(run_id = order.run_id, error, "nuclei batch failed");
                            batch_failure = Some(Stopped::failed(error, FailureKind::Permanent));
                        } else if invocation.parser == Parser::GromaReport {
                            // An oversized or unreadable report of one batch does not sink the others.
                            tracing::warn!(
                                run_id = order.run_id,
                                error,
                                "groma report could not be read"
                            );
                        } else {
                            return Ok(Execution::Stopped(Stopped::failed(
                                error,
                                FailureKind::Permanent,
                            )));
                        }
                    }
                }
            }
            Ran::Ended(stopped) => match (&step.batch, stopped) {
                // A stop, a lost lease or a shutdown ends the job; a failed or timed-out batch does not.
                (Some(batch), Stopped::Failed { error, kind }) if !control.token.is_cancelled() => {
                    tracing::warn!(run_id = order.run_id, %error, "nuclei batch failed");
                    server.batch_failed(batch).await;
                    if !is_extra {
                        batch_failure = Some(Stopped::Failed { error, kind });
                    }
                }
                (_, stopped) => return Ok(Execution::Stopped(stopped)),
            },
        }
    }
    if let Some(failure) = batch_failure.filter(|_| !has_finished_batch) {
        return Ok(Execution::Stopped(failure));
    }
    Ok(Execution::Completed {
        templates: nuclei_templates,
        planned_services,
    })
}

/// Reads the files a tool wrote, each within its bound.
async fn read_report(invocation: &Invocation, stdout_truncated: bool, job_dir: &Path) -> RawReport {
    let mut report = RawReport {
        stdout_truncated,
        report_file: None,
        error_log: ErrorLog::Absent,
    };
    let Some(path) = invocation.report_file.clone() else {
        return report;
    };
    match invocation.parser {
        Parser::NucleiReport => {
            // A log that cannot be read closes nothing.
            report.error_log =
                tokio::task::spawn_blocking(move || match std::fs::symlink_metadata(&path) {
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => ErrorLog::Absent,
                    _ => read_report_file(&path, MAX_REPORT_BYTES)
                        .map_or(ErrorLog::Unreadable, ErrorLog::Text),
                })
                .await
                .unwrap_or(ErrorLog::Unreadable);
        }
        Parser::GromaReport if path.starts_with(job_dir) => {
            report.report_file = tokio::task::spawn_blocking(move || {
                read_report_file(&path, MAX_GROMA_REPORT_BYTES).ok()
            })
            .await
            .ok()
            .flatten();
        }
        _ => {}
    }
    report
}

/// A regular file (not a link) no larger than `max_bytes`, read as UTF-8.
fn read_report_file(path: &Path, max_bytes: u64) -> Result<String, ()> {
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

/// What every invocation of one execution shares.
struct Run<'a> {
    env: &'a ExecEnv,
    stage: Stage,
    profile: &'a ScanProfile,
    control: &'a JobControl,
    redactor: &'a Arc<Redactor>,
    job_dir: &'a Path,
}

enum Ran {
    Done { stdout_truncated: bool },
    Ended(Stopped),
}

async fn run_invocation<L: ServerLink>(
    run: &Run<'_>,
    server: &mut L,
    step: &Step,
    invocation: &Invocation,
    program: PathBuf,
    env_vars: &[(OsString, OsString)],
) -> Result<Ran, PipelineError> {
    let spec = RunSpec {
        program,
        args: invocation.args.clone(),
        job_dir: run.job_dir.to_owned(),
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
        limits: Limits::new(run.env.timeouts.for_run(run.stage, run.profile)),
    };
    let tool_cancel = run.control.token.child_token();
    let (sender, receiver) = mpsc::channel(LINE_CHANNEL_CAPACITY);
    let started = Instant::now();
    let (ran, consumed) = tokio::join!(
        limes_exec::run(&spec, run.redactor.clone(), Some(sender), &tool_cancel),
        server.stream(step, receiver, &tool_cancel)
    );
    let duration_ms = i64::try_from(started.elapsed().as_millis()).unwrap_or(i64::MAX);

    let result = match ran {
        Ok(result) => result,
        Err(error) => {
            return Ok(Ran::Ended(Stopped::failed(
                format!("the tool could not be run: {error}"),
                FailureKind::Permanent,
            )));
        }
    };
    server
        .command_log(CommandLog {
            argv_redacted: run.redactor.redact_args(&invocation.stored_args),
            exit_code: match result.outcome {
                Outcome::Exited(code) => Some(code),
                _ => None,
            },
            duration_ms,
            timed_out: result.outcome == Outcome::TimedOut,
            cancelled: result.outcome == Outcome::Cancelled,
            tail: result.stderr_tail.clone(),
        })
        .await?;

    if let Err(error) = consumed {
        return Ok(Ran::Ended(Stopped::failed(
            format!("storing a batch failed: {error}"),
            FailureKind::Transient,
        )));
    }
    let tool = invocation.tool.binary_name();
    let stopped = match result.outcome {
        Outcome::Exited(code) if invocation.tool.is_success_exit(code) => {
            return Ok(Ran::Done {
                stdout_truncated: result.stdout_truncated,
            });
        }
        Outcome::Exited(code) => Stopped::failed(
            format!("{tool} exited with code {code}"),
            FailureKind::Transient,
        ),
        Outcome::Signalled => Stopped::failed(
            format!("{tool} was killed by a signal"),
            FailureKind::Transient,
        ),
        Outcome::TimedOut => Stopped::failed(format!("{tool} timed out"), FailureKind::Transient),
        Outcome::Cancelled if run.control.lease_was_lost() => Stopped::LeaseLost,
        Outcome::Cancelled if run.control.stop_was_requested() => Stopped::Cancelled,
        Outcome::Cancelled => {
            Stopped::failed("the worker is shutting down", FailureKind::Transient)
        }
    };
    Ok(Ran::Ended(stopped))
}

async fn prepare_job_dir(env: &ExecEnv, order: &WorkOrder) -> Result<PathBuf, PipelineError> {
    let dir = job_dir(
        &env.work_dir,
        order.project_id,
        order.run_id,
        order.scan_job_id,
        order.attempt,
    );
    let to_create = dir.clone();
    tokio::task::spawn_blocking(move || {
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(JOB_DIR_MODE)
            .create(&to_create)
    })
    .await
    .map_err(|_| PipelineError::InvalidTarget)??;
    Ok(dir)
}

fn tool_environment(env: &ExecEnv, job_dir: &Path) -> Vec<(OsString, OsString)> {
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::order::{OrderHost, OrderIdentity, OrderProfile};
    use crate::sink::IdentityHeader;
    use std::collections::BTreeMap;
    use std::os::unix::fs::PermissionsExt;

    #[derive(Default)]
    struct Recorded {
        dirs: Vec<PathBuf>,
        lines: Vec<String>,
        logs: Vec<CommandLog>,
        reports: usize,
    }

    impl ServerLink for Recorded {
        async fn output_dir(&mut self, dir: &Path) -> Result<(), PipelineError> {
            self.dirs.push(dir.to_owned());
            Ok(())
        }

        async fn vet_addresses(&mut self, addresses: &[IpAddr]) -> Vec<IpAddr> {
            addresses.to_vec()
        }

        async fn vet_services(&mut self, batch: &StepBatch) -> Result<Vec<String>, PipelineError> {
            Ok(batch.services.clone())
        }

        async fn begin_step(&mut self, _: &Step) -> Result<(), PipelineError> {
            Ok(())
        }

        async fn stream(
            &mut self,
            _: &Step,
            mut lines: mpsc::Receiver<String>,
            _: &CancellationToken,
        ) -> Result<(), PipelineError> {
            while let Some(line) = lines.recv().await {
                self.lines.push(line);
            }
            Ok(())
        }

        async fn command_log(&mut self, log: CommandLog) -> Result<(), PipelineError> {
            self.logs.push(log);
            Ok(())
        }

        async fn report(&mut self, _: &Step, _: RawReport) -> Verdict {
            self.reports += 1;
            Verdict::Accepted
        }

        async fn batch_failed(&mut self, _: &StepBatch) {}

        async fn silent_addresses(&mut self) -> Vec<IpAddr> {
            Vec::new()
        }
    }

    #[tokio::test]
    async fn a_work_order_from_json_runs_without_a_database() {
        let dir = tempfile::tempdir().unwrap();
        let tools = dir.path().join("tools");
        std::fs::create_dir(&tools).unwrap();
        let httpx = tools.join("httpx");
        std::fs::write(&httpx, "#!/bin/sh\necho 'raw sesame-secret-value'\n").unwrap();
        std::fs::set_permissions(&httpx, std::fs::Permissions::from_mode(0o755)).unwrap();
        let order = WorkOrder {
            project_id: 1,
            run_id: 2,
            scan_job_id: 3,
            queue_job_id: 4,
            attempt: 5,
            stage: "probe".to_owned(),
            profile: OrderProfile {
                level: "standard".to_owned(),
                protocols: Vec::new(),
                tags: BTreeSet::new(),
                severities: BTreeSet::new(),
                timeout_hours: None,
            },
            root: "example.com".to_owned(),
            is_address_root: false,
            web_only: false,
            hosts: vec![OrderHost {
                asset_id: 6,
                name: "app.example.com".to_owned(),
                addresses: vec!["93.184.216.34".parse().unwrap()],
                partly_excluded: false,
            }],
            dns_names: Vec::new(),
            identity_groups: vec![OrderIdentity {
                host_names: vec!["app.example.com".to_owned()],
                headers: vec![IdentityHeader {
                    name: "Authorization".to_owned(),
                    value: "sesame-secret-value".to_owned(),
                    is_secret: true,
                }],
            }],
            service_urls: Vec::new(),
            crawled_urls: Vec::new(),
            unidentified_ports: Vec::new(),
            web_ports: BTreeMap::new(),
            tls_ports: BTreeMap::new(),
            open_ports: BTreeMap::new(),
            oob: None,
            groma_ports: "80,443".to_owned(),
            nuclei_rate: 10,
        };
        assert!(!format!("{order:?}").contains("sesame"));
        let wire = serde_json::to_string(&order).unwrap();
        let received: WorkOrder = serde_json::from_str(&wire).unwrap();
        assert_eq!(received, order);
        let env = ExecEnv {
            tools: ToolPaths::new(&tools).unwrap(),
            work_dir: dir.path().join("work"),
            groma_cache_dir: None,
            timeouts: StageTimeouts::default(),
        };
        let control = JobControl::new(&CancellationToken::new());
        let mut server = Recorded::default();

        let execution = execute(&env, &received, &control, &mut server)
            .await
            .unwrap();

        assert!(matches!(execution, Execution::Completed { .. }));
        assert_eq!(server.dirs, [env.work_dir.join("1/2/3-5")]);
        assert_eq!(server.lines.len(), 1);
        assert!(!server.lines[0].contains("sesame"));
        assert_eq!(server.logs.len(), 1);
        assert!(!format!("{:?}", server.logs[0].argv_redacted).contains("sesame"));
        assert_eq!(server.reports, 1);
    }
}
