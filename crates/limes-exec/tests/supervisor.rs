//! Integration tests that run the shell-free `fake_tool` example under the supervisor.

use limes_exec::{Limits, Outcome, Redactor, RunResult, RunSpec, SecretFiles, inherit_env, run};
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

const TEST_TIMEOUT: Duration = Duration::from_secs(20);
const SHORT_GRACE: Duration = Duration::from_millis(200);

fn fake_tool() -> PathBuf {
    let test_exe = std::env::current_exe().unwrap();
    let tool = test_exe
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .join("examples/fake_tool");
    assert!(tool.exists(), "build the example first: {}", tool.display());
    tool
}

fn spec(job_dir: &Path, args: &[&str]) -> RunSpec {
    let mut limits = Limits::new(TEST_TIMEOUT);
    limits.grace = SHORT_GRACE;
    RunSpec {
        program: fake_tool(),
        args: args.iter().map(OsString::from).collect(),
        job_dir: job_dir.to_owned(),
        env: Vec::new(),
        limits,
    }
}

fn no_redaction() -> Arc<Redactor> {
    Arc::new(Redactor::new([]).unwrap())
}

async fn run_plain(spec: &RunSpec) -> RunResult {
    run(spec, no_redaction(), None, &CancellationToken::new())
        .await
        .unwrap()
}

fn process_is_gone(pid: u32) -> bool {
    match std::fs::read_to_string(format!("/proc/{pid}/stat")) {
        Err(_) => true,
        Ok(stat) => stat
            .rsplit(')')
            .next()
            .is_some_and(|rest| rest.trim_start().starts_with('Z')),
    }
}

async fn assert_gone_soon(pid: u32) {
    let deadline = Instant::now() + Duration::from_secs(5);
    while !process_is_gone(pid) {
        assert!(Instant::now() < deadline, "grandchild {pid} survived");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

async fn read_pid(path: &Path) -> u32 {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if let Some(pid) = std::fs::read_to_string(path)
            .ok()
            .and_then(|text| text.parse().ok())
        {
            return pid;
        }
        assert!(Instant::now() < deadline, "pid file never appeared");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

#[tokio::test]
async fn reports_exit_codes() {
    let job = tempfile::tempdir().unwrap();
    assert_eq!(
        run_plain(&spec(job.path(), &["exit", "0"])).await.outcome,
        Outcome::Exited(0)
    );
    assert_eq!(
        run_plain(&spec(job.path(), &["exit", "3"])).await.outcome,
        Outcome::Exited(3)
    );
}

#[tokio::test]
async fn missing_program_is_a_spawn_error() {
    let job = tempfile::tempdir().unwrap();
    let mut missing = spec(job.path(), &[]);
    missing.program = job.path().join("does-not-exist");
    let result = run(&missing, no_redaction(), None, &CancellationToken::new()).await;
    assert!(matches!(result, Err(limes_exec::ExecError::Spawn(_))));
}

#[tokio::test]
async fn streams_stdout_to_sink_and_file() {
    let job = tempfile::tempdir().unwrap();
    let (sender, mut receiver) = mpsc::channel(16);
    let result = run(
        &spec(job.path(), &["print", "one", "two"]),
        no_redaction(),
        Some(sender),
        &CancellationToken::new(),
    )
    .await
    .unwrap();
    assert_eq!((result.stdout_lines, result.stdout_truncated), (2, false));
    assert_eq!(receiver.recv().await.as_deref(), Some("one"));
    assert_eq!(receiver.recv().await.as_deref(), Some("two"));
    assert_eq!(
        std::fs::read_to_string(job.path().join("stdout.jsonl")).unwrap(),
        "one\ntwo\n"
    );
}

#[tokio::test]
async fn environment_is_cleared_to_the_allowlist_and_cwd_is_the_job_dir() {
    let job = tempfile::tempdir().unwrap();
    let mut run_spec = spec(job.path(), &["print-env"]);
    run_spec.env = vec![(OsString::from("ALLOWED"), OsString::from("yes"))];
    run_plain(&run_spec).await;
    assert_eq!(
        std::fs::read_to_string(job.path().join("stdout.jsonl")).unwrap(),
        "ALLOWED=yes\n"
    );

    assert!(
        inherit_env(&["PATH", "LIMES_SURELY_UNSET_VARIABLE"])
            .iter()
            .all(|(key, _)| key == "PATH")
    );

    run_plain(&spec(job.path(), &["print-cwd"])).await;
    let printed = std::fs::read_to_string(job.path().join("stdout.jsonl")).unwrap();
    assert_eq!(
        Path::new(printed.trim()).canonicalize().unwrap(),
        job.path().canonicalize().unwrap()
    );
}

#[tokio::test]
async fn caps_line_length_and_total_output() {
    let job = tempfile::tempdir().unwrap();
    let mut capped = spec(job.path(), &["flood", "100", "0123456789"]);
    capped.limits.max_line_bytes = 4;
    capped.limits.max_output_bytes = 50;
    let result = run_plain(&capped).await;
    assert_eq!(result.outcome, Outcome::Exited(0));
    assert!(result.stdout_truncated);
    assert_eq!(result.stdout_lines, 10);
    assert_eq!(
        std::fs::read_to_string(job.path().join("stdout.jsonl")).unwrap(),
        "0123\n".repeat(10)
    );
}

#[tokio::test]
async fn keeps_a_bounded_stderr_tail() {
    let job = tempfile::tempdir().unwrap();
    let result = run_plain(&spec(job.path(), &["print-err", "first", "last"])).await;
    assert_eq!(result.stderr_tail, "first\nlast\n");
}

#[tokio::test]
async fn redacts_stdout_file_sink_and_stderr() {
    let job = tempfile::tempdir().unwrap();
    let redactor = Arc::new(Redactor::new(["s3cr3t-value"]).unwrap());
    let (sender, mut receiver) = mpsc::channel(4);
    let both = spec(job.path(), &["print", "token s3cr3t-value"]);
    let result = run(
        &both,
        redactor.clone(),
        Some(sender),
        &CancellationToken::new(),
    )
    .await
    .unwrap();
    assert_eq!(receiver.recv().await.unwrap(), "token [REDACTED]");
    assert_eq!(
        std::fs::read_to_string(job.path().join("stdout.jsonl")).unwrap(),
        "token [REDACTED]\n"
    );
    assert!(result.stderr_tail.is_empty());

    let errs = run(
        &spec(job.path(), &["print-err", "bad s3cr3t-value"]),
        redactor,
        None,
        &CancellationToken::new(),
    )
    .await
    .unwrap();
    assert_eq!(errs.stderr_tail, "bad [REDACTED]\n");
}

#[tokio::test]
async fn secret_file_argument_reaches_the_tool_and_is_cleaned_up() {
    let job = tempfile::tempdir().unwrap();
    let secrets = SecretFiles::new(job.path()).unwrap();
    let argument = secrets.add("header", "Bearer abcd1234").unwrap();
    let mut run_spec = spec(job.path(), &["print-file"]);
    run_spec.args.push(argument.clone());
    let redactor = Arc::new(Redactor::new(["Bearer abcd1234"]).unwrap());
    run(&run_spec, redactor, None, &CancellationToken::new())
        .await
        .unwrap();
    assert_eq!(
        std::fs::read_to_string(job.path().join("stdout.jsonl")).unwrap(),
        "[REDACTED]\n"
    );
    drop(secrets);
    assert!(!job.path().join("secrets").exists());
}

#[tokio::test]
async fn timeout_kills_the_whole_process_group() {
    let job = tempfile::tempdir().unwrap();
    let pid_file = job.path().join("grandchild.pid");
    let mut slow = spec(job.path(), &["spawn-sleeper", pid_file.to_str().unwrap()]);
    slow.limits.timeout = Duration::from_millis(800);
    let started = Instant::now();
    let result = run_plain(&slow).await;
    assert_eq!(result.outcome, Outcome::TimedOut);
    assert!(started.elapsed() < Duration::from_secs(10));
    assert_gone_soon(read_pid(&pid_file).await).await;
}

#[tokio::test]
async fn cancellation_kills_the_whole_process_group() {
    let job = tempfile::tempdir().unwrap();
    let pid_file = job.path().join("grandchild.pid");
    let cancelling = spec(job.path(), &["spawn-sleeper", pid_file.to_str().unwrap()]);
    let cancel = CancellationToken::new();
    let (sender, mut receiver) = mpsc::channel(4);
    let supervised = tokio::spawn({
        let cancel = cancel.clone();
        async move {
            run(&cancelling, no_redaction(), Some(sender), &cancel)
                .await
                .unwrap()
        }
    });
    assert_eq!(receiver.recv().await.as_deref(), Some("ready"));
    cancel.cancel();
    assert_eq!(supervised.await.unwrap().outcome, Outcome::Cancelled);
    assert_gone_soon(read_pid(&pid_file).await).await;
}
