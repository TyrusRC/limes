//! Worker settings, read from the environment and validated at start-up.

use crate::error::PipelineError;
use crate::stage::Stage;
use std::fmt;
use std::path::{Path, PathBuf};
use std::time::Duration;

const DEFAULT_SLOTS: usize = 2;
const MAX_SLOTS: usize = 256;
const DEFAULT_PER_PROJECT_CAP: i64 = 4;
const DEFAULT_LEASE_SECONDS: i32 = 60;
const DEFAULT_WORK_DIR_NAME: &str = "limes-work";

/// Per-stage time budgets (plan 5.3).
#[derive(Debug, Clone, Copy)]
pub struct StageTimeouts {
    pub discovery: Duration,
    pub resolve: Duration,
    pub ports: Duration,
    pub probe: Duration,
    pub crawl: Duration,
    pub dast: Duration,
}

impl Default for StageTimeouts {
    fn default() -> Self {
        let hour = Duration::from_secs(3600);
        Self {
            discovery: hour * 2,
            resolve: hour,
            ports: hour * 2,
            probe: hour,
            crawl: hour * 2,
            dast: hour * 6,
        }
    }
}

impl StageTimeouts {
    pub fn for_stage(&self, stage: Stage) -> Duration {
        match stage {
            Stage::Discovery => self.discovery,
            Stage::Resolve => self.resolve,
            Stage::Ports => self.ports,
            Stage::Probe => self.probe,
            // No tool runs in this stage; the probe budget is a generous bound on a database-only pass.
            Stage::Checks | Stage::Dns => self.probe,
            Stage::Crawl => self.crawl,
            Stage::Dast => self.dast,
        }
    }
}

#[derive(Clone)]
pub struct WorkerConfig {
    pub database_url: String,
    /// Absolute directory that holds the tool binaries, named after the tool (`subfinder`, `dnsx`, ...).
    pub tools_dir: PathBuf,
    /// Absolute directory for per-job output (`<project>/<run>/<job>-<attempt>`).
    pub work_dir: PathBuf,
    /// Jobs run at the same time by this worker.
    pub slots: usize,
    pub lease_seconds: i32,
    /// How often a running job extends its lease (and reads back Stop requests).
    pub heartbeat_interval: Duration,
    /// Safety-net poll when no wake-up arrives.
    pub poll_interval: Duration,
    pub per_project_cap: i64,
    /// Running jobs get this long to finish after a shutdown signal before they are cancelled.
    pub shutdown_grace: Duration,
    /// A batch is also applied when this much time passed since the last one, however small.
    pub batch_interval: Duration,
    /// How often the reaper and the scheduler run.
    pub housekeeping_interval: Duration,
    /// The `LIMES_CONTINUOUS_SCANS` kill switch: false stops every automatic scan.
    pub continuous_scans: bool,
    pub worker_name: String,
    pub timeouts: StageTimeouts,
}

impl fmt::Debug for WorkerConfig {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("WorkerConfig")
            .field("database_url", &"[redacted]")
            .field("tools_dir", &self.tools_dir)
            .field("work_dir", &self.work_dir)
            .field("slots", &self.slots)
            .field("worker_name", &self.worker_name)
            .finish_non_exhaustive()
    }
}

impl WorkerConfig {
    /// Defaults for everything but the three things a deployment must choose.
    pub fn new(database_url: String, tools_dir: PathBuf, work_dir: PathBuf) -> Self {
        Self {
            database_url,
            tools_dir,
            work_dir,
            slots: DEFAULT_SLOTS,
            lease_seconds: DEFAULT_LEASE_SECONDS,
            heartbeat_interval: Duration::from_secs(15),
            poll_interval: Duration::from_secs(5),
            per_project_cap: DEFAULT_PER_PROJECT_CAP,
            shutdown_grace: Duration::from_secs(30),
            batch_interval: Duration::from_secs(10),
            housekeeping_interval: Duration::from_secs(60),
            continuous_scans: true,
            worker_name: default_worker_name(),
            timeouts: StageTimeouts::default(),
        }
    }

    /// `DATABASE_URL` (or `DATABASE_URL_FILE`) and `LIMES_TOOLS_DIR` (absolute) are required; `LIMES_WORK_DIR` (absolute),
    /// `LIMES_SCAN_SLOTS` and `LIMES_CONTINUOUS_SCANS=false` are optional.
    pub fn from_env() -> Result<Self, ConfigError> {
        Self::load(|name| {
            let value = std::env::var(name)
                .ok()
                .filter(|value| !value.trim().is_empty());
            if name != "DATABASE_URL" || value.is_some() {
                return value;
            }
            // `DATABASE_URL_FILE` keeps the password out of the environment (container secrets).
            let path = std::env::var("DATABASE_URL_FILE").ok()?;
            std::fs::read_to_string(path)
                .ok()
                .map(|text| text.trim().to_owned())
        })
    }

    pub fn load(lookup: impl Fn(&str) -> Option<String>) -> Result<Self, ConfigError> {
        let required = |name: &'static str| {
            lookup(name)
                .map(|value| value.trim().to_owned())
                .filter(|value| !value.is_empty())
                .ok_or(ConfigError::Missing(name))
        };
        let absolute = |name: &'static str, value: String| {
            let path = PathBuf::from(value);
            if path.is_absolute() {
                Ok(path)
            } else {
                Err(ConfigError::Invalid(name, "expected an absolute path"))
            }
        };
        let database_url = required("DATABASE_URL")?;
        let tools_dir = absolute("LIMES_TOOLS_DIR", required("LIMES_TOOLS_DIR")?)?;
        let work_dir = match lookup("LIMES_WORK_DIR").filter(|value| !value.trim().is_empty()) {
            Some(value) => absolute("LIMES_WORK_DIR", value.trim().to_owned())?,
            None => std::env::temp_dir().join(DEFAULT_WORK_DIR_NAME),
        };
        let mut config = Self::new(database_url, tools_dir, work_dir);
        if let Some(text) = lookup("LIMES_SCAN_SLOTS") {
            let slots: usize = text
                .trim()
                .parse()
                .map_err(|_| ConfigError::Invalid("LIMES_SCAN_SLOTS", "expected a number"))?;
            if !(1..=MAX_SLOTS).contains(&slots) {
                return Err(ConfigError::Invalid(
                    "LIMES_SCAN_SLOTS",
                    "expected 1 to 256",
                ));
            }
            config.slots = slots;
        }
        config.continuous_scans = lookup("LIMES_CONTINUOUS_SCANS")
            .is_none_or(|value| !value.trim().eq_ignore_ascii_case("false"));
        Ok(config)
    }
}

fn default_worker_name() -> String {
    let host = std::env::var("HOSTNAME")
        .ok()
        .filter(|name| !name.is_empty() && name.len() <= 100)
        .unwrap_or_else(|| "local".to_owned());
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.subsec_nanos());
    format!("{host}-{}-{nanos:08x}", std::process::id())
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum ConfigError {
    #[error("{0} is required")]
    Missing(&'static str),
    #[error("{0} is invalid: {1}")]
    Invalid(&'static str, &'static str),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tool {
    Subfinder,
    Dnsx,
    Naabu,
    Httpx,
    Katana,
    Gau,
    Vigil,
}

impl Tool {
    pub fn binary_name(self) -> &'static str {
        match self {
            Self::Subfinder => "subfinder",
            Self::Dnsx => "dnsx",
            Self::Naabu => "naabu",
            Self::Httpx => "httpx",
            Self::Katana => "katana",
            Self::Gau => "gau",
            Self::Vigil => "vigil",
        }
    }

    /// vigil exits 2 when it found something over its threshold; every tool exits 0 on success.
    pub fn is_success_exit(self, code: i32) -> bool {
        code == 0 || (self == Self::Vigil && code == 2)
    }
}

/// Tool binaries live in one configured directory and are always run by absolute path: nothing user-supplied is
/// ever looked up through `PATH`.
#[derive(Debug, Clone)]
pub struct ToolPaths {
    dir: PathBuf,
}

impl ToolPaths {
    pub fn new(dir: &Path) -> Result<Self, PipelineError> {
        if !dir.is_absolute() {
            return Err(PipelineError::InvalidTarget);
        }
        Ok(Self {
            dir: dir.to_owned(),
        })
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// The tool's absolute path, or `ToolMissing` when it is not an executable regular file.
    pub fn resolve(&self, tool: Tool) -> Result<PathBuf, PipelineError> {
        use std::os::unix::fs::PermissionsExt;
        let path = self.dir.join(tool.binary_name());
        match std::fs::metadata(&path) {
            Ok(metadata) if metadata.is_file() && metadata.permissions().mode() & 0o111 != 0 => {
                Ok(path)
            }
            _ => Err(PipelineError::ToolMissing(tool.binary_name())),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn env(pairs: &'static [(&'static str, &'static str)]) -> impl Fn(&str) -> Option<String> {
        move |name| {
            pairs
                .iter()
                .find(|(key, _)| *key == name)
                .map(|(_, value)| (*value).to_owned())
        }
    }

    #[test]
    fn required_values_and_absolute_paths_are_enforced() {
        assert_eq!(
            WorkerConfig::load(env(&[])).unwrap_err(),
            ConfigError::Missing("DATABASE_URL")
        );
        assert_eq!(
            WorkerConfig::load(env(&[("DATABASE_URL", "postgres://x")])).unwrap_err(),
            ConfigError::Missing("LIMES_TOOLS_DIR")
        );
        assert!(matches!(
            WorkerConfig::load(env(&[
                ("DATABASE_URL", "postgres://x"),
                ("LIMES_TOOLS_DIR", "tools"),
            ])),
            Err(ConfigError::Invalid("LIMES_TOOLS_DIR", _))
        ));
        let config = WorkerConfig::load(env(&[
            ("DATABASE_URL", "postgres://secret@x"),
            ("LIMES_TOOLS_DIR", "/opt/tools"),
            ("LIMES_SCAN_SLOTS", "8"),
            ("LIMES_CONTINUOUS_SCANS", "false"),
        ]))
        .unwrap();
        assert_eq!((config.slots, config.continuous_scans), (8, false));
        assert!(!format!("{config:?}").contains("secret"));
    }

    #[test]
    fn slots_are_bounded() {
        for bad in ["0", "257", "many"] {
            let lookup = move |name: &str| match name {
                "DATABASE_URL" => Some("postgres://x".to_owned()),
                "LIMES_TOOLS_DIR" => Some("/opt/tools".to_owned()),
                "LIMES_SCAN_SLOTS" => Some(bad.to_owned()),
                _ => None,
            };
            assert!(WorkerConfig::load(lookup).is_err(), "{bad}");
        }
    }

    #[test]
    fn a_missing_or_non_executable_tool_is_a_clear_error() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let paths = ToolPaths::new(dir.path()).unwrap();
        assert!(matches!(
            paths.resolve(Tool::Subfinder),
            Err(PipelineError::ToolMissing("subfinder"))
        ));
        let file = dir.path().join("subfinder");
        std::fs::write(&file, "#!/bin/true\n").unwrap();
        assert!(paths.resolve(Tool::Subfinder).is_err(), "not executable");
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o700)).unwrap();
        assert_eq!(paths.resolve(Tool::Subfinder).unwrap(), file);
        assert!(ToolPaths::new(Path::new("relative")).is_err());
    }

    #[test]
    fn vigil_exit_two_is_a_success() {
        assert!(Tool::Vigil.is_success_exit(2));
        assert!(!Tool::Naabu.is_success_exit(2));
        assert!(!Tool::Vigil.is_success_exit(1));
    }
}
