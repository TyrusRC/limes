//! Asks an installed tool for its version, for `limes doctor`. The tool runs under `limes-exec`: absolute path,
//! cleared environment, a deadline, and its own scratch directory.

use crate::catalog::shipped_tools;
use crate::config::{Tool, ToolPaths};
use limes_exec::{Limits, Outcome, Redactor, RunSpec, STDOUT_FILE_NAME, run};
use std::ffi::OsString;
use std::io::{self, Read as _};
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio_util::sync::CancellationToken;

/// The first start of a tool can be slow (it writes its configuration); a version question never takes longer.
const PROBE_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_OUTPUT_BYTES: u64 = 16 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ToolState {
    /// Not an executable file in the tools directory.
    Missing,
    /// It did not run to a successful end, or printed nothing that looks like a version.
    Unusable,
    Pinned {
        version: String,
    },
    Different {
        found: String,
        pinned: String,
    },
}

/// How one program ended and what it printed (stdout, then stderr).
#[derive(Debug)]
pub struct Probe {
    pub success: bool,
    pub output: String,
}

/// A directory only this user can read, removed on drop.
struct Scratch(PathBuf);

impl Scratch {
    fn new() -> io::Result<Self> {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |elapsed| elapsed.as_nanos());
        let path = std::env::temp_dir().join(format!(
            "limes-probe-{}-{nanos}-{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        // Not recursive: an existing path, planted or not, is an error.
        std::fs::DirBuilder::new().mode(0o700).create(&path)?;
        Ok(Self(path))
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Runs `program` with `args`. `None` when it could not be started.
pub async fn probe_program(program: &Path, args: &[&str]) -> Option<Probe> {
    let scratch = Scratch::new().ok()?;
    let mut limits = Limits::new(PROBE_TIMEOUT);
    limits.max_output_bytes = MAX_OUTPUT_BYTES;
    let spec = RunSpec {
        program: program.to_owned(),
        args: args.iter().map(OsString::from).collect(),
        job_dir: scratch.0.clone(),
        env: vec![
            (OsString::from("PATH"), OsString::from("/usr/bin:/bin")),
            (OsString::from("HOME"), scratch.0.clone().into_os_string()),
            (OsString::from("TMPDIR"), scratch.0.clone().into_os_string()),
        ],
        limits,
    };
    let redactor = Arc::new(Redactor::new(std::iter::empty::<&str>()).ok()?);
    let result = run(&spec, redactor, None, &CancellationToken::new())
        .await
        .ok()?;
    let mut bytes = Vec::new();
    if let Ok(file) = std::fs::File::open(scratch.0.join(STDOUT_FILE_NAME)) {
        let _ = file.take(MAX_OUTPUT_BYTES).read_to_end(&mut bytes);
    }
    let mut output = String::from_utf8_lossy(&bytes).into_owned();
    output.push('\n');
    output.push_str(&result.stderr_tail);
    Some(Probe {
        success: result.outcome == Outcome::Exited(0),
        output,
    })
}

fn version_arguments(tool: Tool) -> &'static [&'static str] {
    match tool {
        Tool::Subfinder | Tool::Dnsx | Tool::Httpx | Tool::Katana | Tool::Nuclei => {
            &["-duc", "-version"]
        }
        Tool::Gau | Tool::Nmap => &["--version"],
        Tool::Groma | Tool::Vigil => &["version"],
    }
}

/// The first dotted number of the text, such as `2.17.0` in `Current Version: v2.17.0`.
fn first_version(text: &str) -> Option<&str> {
    text.split(|c: char| !(c.is_ascii_digit() || c == '.'))
        .map(|part| part.trim_matches('.'))
        .find(|part| part.contains('.') && part.split('.').all(|number| !number.is_empty()))
}

/// The upstream version of a tool pinned by this build; a package revision such as `+dfsg-3` is left out.
pub fn pinned_version(tool: Tool) -> Option<&'static str> {
    shipped_tools()
        .into_iter()
        .find(|shipped| shipped.name == tool.binary_name())
        .and_then(|shipped| shipped.pin)
        .and_then(|pin| pin.version.split(['+', '-']).next())
}

/// Finds the tool in the tools directory and compares its version with the pin.
pub async fn check_tool(tools: &ToolPaths, tool: Tool) -> ToolState {
    let Ok(path) = tools.resolve(tool) else {
        return ToolState::Missing;
    };
    let Some(probe) = probe_program(&path, version_arguments(tool)).await else {
        return ToolState::Unusable;
    };
    let (true, Some(found), Some(pinned)) = (
        probe.success,
        first_version(&probe.output),
        pinned_version(tool),
    ) else {
        return ToolState::Unusable;
    };
    if found == pinned {
        ToolState::Pinned {
            version: found.to_owned(),
        }
    } else {
        ToolState::Different {
            found: found.to_owned(),
            pinned: pinned.to_owned(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn fake_tool(directory: &Path, name: &str, body: &str) {
        let staging = directory.join(format!("{name}.new"));
        std::fs::write(&staging, format!("#!/bin/sh\n{body}\n")).unwrap();
        std::fs::set_permissions(&staging, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::rename(staging, directory.join(name)).unwrap();
    }

    #[test]
    fn versions_are_read_from_the_output_of_each_tool() {
        for (output, version) in [
            (
                "[\u{1b}[34mINF\u{1b}[0m] Current Version: v2.17.0",
                "2.17.0",
            ),
            ("groma version v0.2.0 (commit: abc)", "0.2.0"),
            ("gau version: 2.2.4", "2.2.4"),
            ("Nmap version 7.95 ( https://nmap.org )", "7.95"),
            ("vigil 0.1.1.", "0.1.1"),
        ] {
            assert_eq!(first_version(output), Some(version), "{output}");
        }
        assert_eq!(first_version("no number 34 here ..."), None);
    }

    #[test]
    fn every_tool_has_a_pinned_upstream_version() {
        for tool in Tool::ALL {
            let version = pinned_version(tool).unwrap_or_else(|| panic!("{}", tool.binary_name()));
            assert_eq!(first_version(version), Some(version));
        }
    }

    #[tokio::test]
    async fn a_tool_is_missing_pinned_different_or_unusable() {
        let directory = tempfile::tempdir().unwrap();
        let tools = ToolPaths::new(directory.path()).unwrap();
        assert_eq!(check_tool(&tools, Tool::Gau).await, ToolState::Missing);

        let pinned = pinned_version(Tool::Gau).unwrap();
        fake_tool(
            directory.path(),
            "gau",
            &format!("echo 'gau version: {pinned}'"),
        );
        assert_eq!(
            check_tool(&tools, Tool::Gau).await,
            ToolState::Pinned {
                version: pinned.to_owned()
            }
        );

        fake_tool(directory.path(), "gau", "echo 'gau version: 0.0.1' >&2");
        assert_eq!(
            check_tool(&tools, Tool::Gau).await,
            ToolState::Different {
                found: "0.0.1".to_owned(),
                pinned: pinned.to_owned()
            }
        );

        fake_tool(directory.path(), "gau", "exit 1");
        assert_eq!(check_tool(&tools, Tool::Gau).await, ToolState::Unusable);
    }
}
