//! Runs one tool as a supervised process group.

use crate::error::ExecError;
use crate::lines::{TailBuffer, read_capped_line};
use crate::redact::Redactor;
use nix::errno::Errno;
use nix::sys::signal::{Signal, killpg};
use nix::unistd::Pid;
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::{ExitStatus, Stdio};
use std::sync::Arc;
use std::time::Duration;
use tokio::fs::OpenOptions;
use tokio::io::{AsyncRead, AsyncWriteExt, BufReader};
use tokio::process::{Child, Command};
use tokio::sync::mpsc;
use tokio::time::{sleep, timeout};
use tokio_util::sync::CancellationToken;

/// Time between SIGTERM and SIGKILL.
pub const DEFAULT_GRACE: Duration = Duration::from_secs(10);
/// Longest stdout/stderr line kept; the rest of the line is dropped.
pub const DEFAULT_MAX_LINE_BYTES: usize = 1024 * 1024;
/// Most stdout bytes stored per run; further output is read and discarded.
pub const DEFAULT_MAX_OUTPUT_BYTES: u64 = 256 * 1024 * 1024;
/// Size of the stderr tail.
pub const STDERR_TAIL_BYTES: usize = 64 * 1024;
/// File under the job directory that receives the redacted stdout.
pub const STDOUT_FILE_NAME: &str = "stdout.jsonl";
const STDOUT_FILE_MODE: u32 = 0o600;
/// How long to wait for the output readers after the group is dead (a tool that left its group may hold the pipes).
const READER_DRAIN_TIMEOUT: Duration = Duration::from_secs(2);

/// Time and size limits of a run.
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    /// Deadline for the whole run.
    pub timeout: Duration,
    /// Wait between SIGTERM and SIGKILL.
    pub grace: Duration,
    pub max_line_bytes: usize,
    pub max_output_bytes: u64,
}

impl Limits {
    /// Default grace and size caps with the given deadline.
    pub fn new(timeout: Duration) -> Self {
        Self {
            timeout,
            grace: DEFAULT_GRACE,
            max_line_bytes: DEFAULT_MAX_LINE_BYTES,
            max_output_bytes: DEFAULT_MAX_OUTPUT_BYTES,
        }
    }
}

/// What to run. The tool gets exactly `args` as its argument vector and exactly `env` as its environment.
#[derive(Debug, Clone)]
pub struct RunSpec {
    pub program: PathBuf,
    pub args: Vec<OsString>,
    pub job_dir: PathBuf,
    /// The environment allowlist with values. See [`inherit_env`].
    pub env: Vec<(OsString, OsString)>,
    pub limits: Limits,
}

/// How the tool ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    Exited(i32),
    /// Ended by a signal that the supervisor did not send.
    Signalled,
    TimedOut,
    Cancelled,
}

/// Result of a run. Everything here is already redacted.
#[derive(Debug)]
pub struct RunResult {
    pub outcome: Outcome,
    /// The last [`STDERR_TAIL_BYTES`] of stderr.
    pub stderr_tail: String,
    pub stdout_lines: u64,
    /// True if the output cap was hit and later stdout was discarded.
    pub stdout_truncated: bool,
}

/// Copies the named variables from this process's environment, skipping unset ones.
pub fn inherit_env(names: &[&str]) -> Vec<(OsString, OsString)> {
    names
        .iter()
        .filter_map(|name| std::env::var_os(name).map(|value| (OsString::from(name), value)))
        .collect()
}

struct StdoutSummary {
    lines: u64,
    truncated: bool,
}

/// Runs the tool and waits for it, honouring the deadline and `cancel`.
///
/// Redacted stdout lines are written to `job_dir/stdout.jsonl` and sent to `sink` (a closed sink is ignored).
/// On timeout or cancellation the whole process group gets SIGTERM, then SIGKILL after the grace period; the
/// group is also swept with SIGKILL after every run, so no grandchild survives.
pub async fn run(
    spec: &RunSpec,
    redactor: Arc<Redactor>,
    sink: Option<mpsc::Sender<String>>,
    cancel: &CancellationToken,
) -> Result<RunResult, ExecError> {
    let mut child = Command::new(&spec.program)
        .args(&spec.args)
        .env_clear()
        .envs(spec.env.iter().map(|(key, value)| (key, value)))
        .current_dir(&spec.job_dir)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .process_group(0)
        .kill_on_drop(true)
        .spawn()
        .map_err(ExecError::Spawn)?;
    let group = child
        .id()
        .and_then(|pid| i32::try_from(pid).ok())
        .map(Pid::from_raw);

    let stdout = child.stdout.take().ok_or_else(missing_pipe)?;
    let stderr = child.stderr.take().ok_or_else(missing_pipe)?;
    let stdout_path = spec.job_dir.join(STDOUT_FILE_NAME);
    let stdout_task = tokio::spawn(pump_stdout(
        stdout,
        stdout_path,
        spec.limits,
        redactor.clone(),
        sink,
    ));
    let stderr_task = tokio::spawn(pump_stderr(stderr, spec.limits.max_line_bytes, redactor));

    let outcome = supervise(&mut child, group, &spec.limits, cancel).await?;
    if let Some(group) = group {
        signal_group(group, Signal::SIGKILL);
    }

    let stdout_summary = drain(stdout_task).await?;
    let stderr_tail = drain(stderr_task).await?;
    Ok(RunResult {
        outcome,
        stderr_tail,
        stdout_lines: stdout_summary.lines,
        stdout_truncated: stdout_summary.truncated,
    })
}

fn missing_pipe() -> ExecError {
    ExecError::Io(std::io::Error::other("child output pipe was not created"))
}

async fn supervise(
    child: &mut Child,
    group: Option<Pid>,
    limits: &Limits,
    cancel: &CancellationToken,
) -> Result<Outcome, ExecError> {
    tokio::select! {
        status = child.wait() => Ok(classify(status?)),
        () = sleep(limits.timeout) => {
            terminate(child, group, limits.grace).await?;
            Ok(Outcome::TimedOut)
        }
        () = cancel.cancelled() => {
            terminate(child, group, limits.grace).await?;
            Ok(Outcome::Cancelled)
        }
    }
}

fn classify(status: ExitStatus) -> Outcome {
    status.code().map_or(Outcome::Signalled, Outcome::Exited)
}

/// SIGTERM to the group, wait up to `grace` for the leader, SIGKILL to the group, then reap the leader.
async fn terminate(
    child: &mut Child,
    group: Option<Pid>,
    grace: Duration,
) -> Result<(), ExecError> {
    if let Some(group) = group {
        signal_group(group, Signal::SIGTERM);
    }
    if timeout(grace, child.wait()).await.is_err() {
        if let Some(group) = group {
            signal_group(group, Signal::SIGKILL);
        }
        child.wait().await?;
    }
    Ok(())
}

/// A group that is already gone (ESRCH) is the expected outcome, so errors are not reported.
fn signal_group(group: Pid, signal: Signal) {
    match killpg(group, signal) {
        Ok(()) | Err(Errno::ESRCH) => {}
        Err(errno) => eprintln!("limes-exec: killpg({group}, {signal}) failed: {errno}"),
    }
}

async fn drain<T>(task: tokio::task::JoinHandle<std::io::Result<T>>) -> Result<T, ExecError> {
    let abort = task.abort_handle();
    match timeout(READER_DRAIN_TIMEOUT, task).await {
        Ok(joined) => Ok(joined.map_err(std::io::Error::other)??),
        Err(_) => {
            abort.abort();
            Err(ExecError::Io(std::io::Error::other(
                "tool output did not close after the process group ended",
            )))
        }
    }
}

async fn pump_stdout<R: AsyncRead + Unpin>(
    stdout: R,
    path: PathBuf,
    limits: Limits,
    redactor: Arc<Redactor>,
    sink: Option<mpsc::Sender<String>>,
) -> std::io::Result<StdoutSummary> {
    let mut file = open_stdout_file(&path).await?;
    let mut reader = BufReader::new(stdout);
    let mut raw = Vec::new();
    let (mut lines, mut stored_bytes, mut truncated) = (0, 0u64, false);
    while read_capped_line(&mut reader, limits.max_line_bytes, &mut raw).await? {
        let line = redactor.redact(&String::from_utf8_lossy(&raw));
        let line_bytes = line.len() as u64 + 1;
        if stored_bytes + line_bytes > limits.max_output_bytes {
            truncated = true;
            continue;
        }
        stored_bytes += line_bytes;
        lines += 1;
        file.write_all(line.as_bytes()).await?;
        file.write_all(b"\n").await?;
        if let Some(sink) = &sink {
            // A dropped receiver only means nobody is listening any more.
            let _ = sink.send(line).await;
        }
    }
    file.flush().await?;
    Ok(StdoutSummary { lines, truncated })
}

async fn open_stdout_file(path: &Path) -> std::io::Result<tokio::fs::File> {
    OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(STDOUT_FILE_MODE)
        .open(path)
        .await
}

async fn pump_stderr<R: AsyncRead + Unpin>(
    stderr: R,
    max_line_bytes: usize,
    redactor: Arc<Redactor>,
) -> std::io::Result<String> {
    let mut reader = BufReader::new(stderr);
    let mut raw = Vec::new();
    let mut tail = TailBuffer::new(STDERR_TAIL_BYTES);
    while read_capped_line(&mut reader, max_line_bytes, &mut raw).await? {
        tail.push_line(&redactor.redact(&String::from_utf8_lossy(&raw)));
    }
    Ok(tail.into_string())
}
