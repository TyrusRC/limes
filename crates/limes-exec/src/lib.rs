//! Subprocess supervisor for scanner tools.
//!
//! - [`run`] starts a program from `program + Vec<OsString>` only (no shell anywhere) in its own process group,
//!   with a cleared environment plus the [`RunSpec::env`] allowlist, `job_dir` as working directory, stdin null and
//!   `kill_on_drop`. Stdout is streamed line by line, redacted, to a channel and to `job_dir/stdout.jsonl`, with a
//!   per-line and a total cap. Stderr keeps a 64 KiB tail. The result is an [`Outcome`].
//! - On timeout or cancellation ([`tokio_util::sync::CancellationToken`]) the whole group gets SIGTERM, then
//!   SIGKILL after [`Limits::grace`]. The group is swept with SIGKILL after every run.
//! - [`SecretFiles`] writes secret values to `0600` files under `job_dir/secrets/`, returns `@path` arguments and
//!   deletes the files on drop, also while unwinding from a panic.
//! - [`Redactor`] hides secrets and their URL-encoded, JSON-escaped and base64 forms in text and argv. Secrets
//!   shorter than [`MIN_SECRET_LEN`] bytes are refused.
//!
//! Resource limits (`setrlimit`) are not applied: they would need `pre_exec`, which is `unsafe`, and the
//! workspace forbids `unsafe`. The container limits remain the bound.

mod error;
mod lines;
mod redact;
mod secrets;
mod supervisor;

pub use error::ExecError;
pub use redact::{MIN_SECRET_LEN, REDACTION_MARKER, Redactor};
pub use secrets::SecretFiles;
pub use supervisor::{
    DEFAULT_GRACE, DEFAULT_MAX_LINE_BYTES, DEFAULT_MAX_OUTPUT_BYTES, Limits, Outcome, RunResult,
    RunSpec, STDERR_TAIL_BYTES, STDOUT_FILE_NAME, inherit_env, run,
};

#[cfg(test)]
mod source_rules {
    use std::fs;
    use std::path::Path;

    /// Argv builders must never go through a shell. The needles are assembled so this file does not match itself.
    #[test]
    fn sources_never_name_a_shell_or_its_command_flag() {
        let needles = [["\"s", "h\""].concat(), ["\"-", "c\""].concat()];
        let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        for entry in fs::read_dir(src).unwrap() {
            let path = entry.unwrap().path();
            let text = fs::read_to_string(&path).unwrap();
            for needle in &needles {
                assert!(
                    !text.contains(needle.as_str()),
                    "{} contains {needle}",
                    path.display()
                );
            }
        }
    }
}
