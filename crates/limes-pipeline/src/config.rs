//! Worker settings, read from the environment and validated at start-up.

use crate::error::PipelineError;
use crate::monitor::MonitorConfig;
use crate::stage::Stage;
use limes_core::scan_level::ScanProfile;
use limes_scanners::{FilePath, PortSpec};
use std::fmt;
use std::path::{Path, PathBuf};
use std::time::Duration;

const DEFAULT_SLOTS: usize = 2;
const MAX_SLOTS: usize = 256;
const DEFAULT_NUCLEI_RATE: u32 = 50;
/// Below 10 a batch of services would not finish within its time limit; above 500 nuclei is a load test.
const NUCLEI_RATE_RANGE: (u32, u32) = (10, 500);
const DEFAULT_PER_PROJECT_CAP: i64 = 4;
const DEFAULT_LEASE_SECONDS: i32 = 60;
const DEFAULT_WORK_DIR_NAME: &str = "limes-work";
const NUCLEI_TEMPLATES_DIR: &str = "nuclei-templates";

/// Per-stage time budgets (plan 5.3).
#[derive(Debug, Clone, Copy)]
pub struct StageTimeouts {
    pub discovery: Duration,
    pub resolve: Duration,
    pub network: Duration,
    pub nmap_fallback: Duration,
    pub probe: Duration,
    /// For one nuclei run over a batch of URLs, not for the whole stage.
    pub nuclei: Duration,
    /// The same for a maximum or custom scan, which runs several times as many templates, unless the run sets its own.
    pub nuclei_maximum: Duration,
    pub crawl: Duration,
    pub dast: Duration,
}

impl Default for StageTimeouts {
    fn default() -> Self {
        let hour = Duration::from_secs(3600);
        Self {
            discovery: hour * 2,
            resolve: hour,
            network: hour * 2,
            nmap_fallback: hour,
            probe: hour,
            nuclei: hour * 2,
            nuclei_maximum: hour * 6,
            crawl: hour * 2,
            dast: hour * 6,
        }
    }
}

impl StageTimeouts {
    /// The time limit of one tool invocation of this stage in a run of this profile.
    pub fn for_run(&self, stage: Stage, profile: &ScanProfile) -> Duration {
        if stage != Stage::Nuclei || !profile.level.takes_timeout() {
            return self.for_stage(stage);
        }
        profile.timeout_hours.map_or(self.nuclei_maximum, |hours| {
            Duration::from_secs(u64::from(hours) * 3600)
        })
    }

    pub fn for_stage(&self, stage: Stage) -> Duration {
        match stage {
            Stage::Discovery => self.discovery,
            Stage::Resolve => self.resolve,
            Stage::Network => self.network,
            Stage::NmapFallback => self.nmap_fallback,
            Stage::Probe => self.probe,
            // No tool runs in this stage; the probe budget is a generous bound on a database-only pass.
            Stage::Checks | Stage::Dns => self.probe,
            Stage::Nuclei => self.nuclei,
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
    /// Days between scheduled scans of a `standard` root (`LIMES_SCAN_INTERVAL_DAYS`).
    pub scan_interval_days: u32,
    pub worker_name: String,
    pub timeouts: StageTimeouts,
    /// Run nmap `-sV` with safe scripts on the open ports groma did not fully identify (`LIMES_NMAP`, default on;
    /// `LIMES_NMAP_FALLBACK` is its earlier name and is read when `LIMES_NMAP` is unset).
    pub nmap: bool,
    /// Run the CVE templates of nuclei on the probed web services (`LIMES_NUCLEI=false` turns it off).
    pub nuclei: bool,
    /// Requests per second of a nuclei run (`LIMES_NUCLEI_RATE`).
    pub nuclei_rate: u32,
    /// What groma scans (`LIMES_GROMA_PORTS`, nmap syntax).
    pub groma_ports: PortSpec,
    /// Directory with groma's KEV/EPSS cache, passed as `--intel-cache` (`LIMES_GROMA_CACHE_DIR`). groma runs offline
    /// and only reads it; `None` leaves the scans without exploit intelligence.
    pub groma_cache_dir: Option<PathBuf>,
    /// Read CISA KEV and EPSS for the CVEs found (`LIMES_VULN_INTEL=false` turns it off).
    pub vuln_intel: bool,
    /// Keep the directory of a failed job for debugging (`LIMES_KEEP_FAILED_JOBS=1`, default off).
    pub keep_failed_jobs: bool,
    /// The screenshot renderer, `http://host:port` (`LIMES_RENDERER_URL`). `None`, the default, takes none, whatever
    /// a project has switched on.
    pub renderer_url: Option<String>,
    /// An Obscura binary on this host that takes the screenshots when no renderer is configured
    /// (`LIMES_SCREENSHOT_BROWSER`, absolute). Setting it is the operator's consent to run it next to Limes.
    pub screenshot_browser: Option<PathBuf>,
    /// Intervals, caps and the Cert Spotter settings of the monitor jobs.
    pub monitor: MonitorConfig,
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
            scan_interval_days: 7,
            worker_name: default_worker_name(),
            timeouts: StageTimeouts::default(),
            nmap: true,
            nuclei: true,
            nuclei_rate: DEFAULT_NUCLEI_RATE,
            groma_ports: default_groma_ports(),
            groma_cache_dir: None,
            vuln_intel: true,
            keep_failed_jobs: false,
            renderer_url: None,
            screenshot_browser: None,
            monitor: MonitorConfig::default(),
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
        if let Some(text) = lookup("LIMES_VULN_INTEL").filter(|text| !text.trim().is_empty()) {
            config.vuln_intel = match text.trim().to_ascii_lowercase().as_str() {
                "true" => true,
                "false" => false,
                _ => {
                    return Err(ConfigError::Invalid(
                        "LIMES_VULN_INTEL",
                        "expected true or false",
                    ));
                }
            };
        }
        let nmap_setting = ["LIMES_NMAP", "LIMES_NMAP_FALLBACK"]
            .into_iter()
            .find_map(|name| {
                let text = lookup(name).filter(|text| !text.trim().is_empty())?;
                Some((name, text))
            });
        if let Some((name, text)) = nmap_setting {
            config.nmap = match text.trim().to_ascii_lowercase().as_str() {
                "true" => true,
                "false" => false,
                _ => {
                    return Err(ConfigError::Invalid(name, "expected true or false"));
                }
            };
        }
        if let Some(rate) = number_setting(&lookup, "LIMES_NUCLEI_RATE", NUCLEI_RATE_RANGE)? {
            config.nuclei_rate = rate;
        }
        if let Some(text) = lookup("LIMES_NUCLEI").filter(|text| !text.trim().is_empty()) {
            config.nuclei = match text.trim().to_ascii_lowercase().as_str() {
                "true" => true,
                "false" => false,
                _ => {
                    return Err(ConfigError::Invalid(
                        "LIMES_NUCLEI",
                        "expected true or false",
                    ));
                }
            };
        }
        if let Some(text) = lookup("LIMES_GROMA_PORTS").filter(|text| !text.trim().is_empty()) {
            config.groma_ports = PortSpec::parse(text.trim()).map_err(|_| {
                ConfigError::Invalid(
                    "LIMES_GROMA_PORTS",
                    "expected nmap-style ports such as 1-1024,8080",
                )
            })?;
        }
        if let Some(text) = lookup("LIMES_GROMA_CACHE_DIR").filter(|text| !text.trim().is_empty()) {
            let directory = absolute("LIMES_GROMA_CACHE_DIR", text.trim().to_owned())?;
            if !directory.is_dir() {
                return Err(ConfigError::Invalid(
                    "LIMES_GROMA_CACHE_DIR",
                    "expected an existing directory",
                ));
            }
            // The same character rules as every other path that reaches an argv.
            FilePath::parse(&directory).map_err(|_| {
                ConfigError::Invalid("LIMES_GROMA_CACHE_DIR", "expected a plain absolute path")
            })?;
            config.groma_cache_dir = Some(directory);
        }
        config.keep_failed_jobs = lookup("LIMES_KEEP_FAILED_JOBS")
            .is_some_and(|value| matches!(value.trim(), "1" | "true"));
        if let Some(text) = lookup("LIMES_RENDERER_URL").filter(|text| !text.trim().is_empty()) {
            let url = text.trim();
            if limes_render::client::RendererClient::new(url).is_none() {
                return Err(ConfigError::Invalid(
                    "LIMES_RENDERER_URL",
                    "expected http://host:port",
                ));
            }
            config.renderer_url = Some(url.to_owned());
        }
        if let Some(text) =
            lookup("LIMES_SCREENSHOT_BROWSER").filter(|text| !text.trim().is_empty())
        {
            let path = PathBuf::from(text.trim());
            if !path.is_absolute() {
                return Err(ConfigError::Invalid(
                    "LIMES_SCREENSHOT_BROWSER",
                    "expected an absolute path",
                ));
            }
            config.screenshot_browser = Some(path);
        }
        config.monitor = load_monitor(&lookup, absolute)?;
        if let Some(days) = number_setting(&lookup, "LIMES_SCAN_INTERVAL_DAYS", (1, 30))? {
            config.scan_interval_days = days;
        }
        config.continuous_scans = lookup("LIMES_CONTINUOUS_SCANS")
            .is_none_or(|value| !value.trim().eq_ignore_ascii_case("false"));
        Ok(config)
    }
}

const MIN_MONITOR_INTERVAL_SECONDS: u64 = 300;
const MAX_MONITOR_INTERVAL_SECONDS: u64 = 30 * 24 * 3600;
const MAX_MONITOR_JOBS_PER_PROJECT: i64 = 20;
const MAX_REQUESTS_PER_HOUR: i32 = 10_000;

fn number_setting<T: std::str::FromStr + PartialOrd>(
    lookup: &impl Fn(&str) -> Option<String>,
    name: &'static str,
    range: (T, T),
) -> Result<Option<T>, ConfigError> {
    let Some(text) = lookup(name).filter(|text| !text.trim().is_empty()) else {
        return Ok(None);
    };
    let value: T = text
        .trim()
        .parse()
        .map_err(|_| ConfigError::Invalid(name, "expected a number"))?;
    if value < range.0 || value > range.1 {
        return Err(ConfigError::Invalid(name, "out of range"));
    }
    Ok(Some(value))
}

/// The monitor settings: intervals in seconds (300 s to 30 days), the per-project job cap, the Cert Spotter budget
/// and the optional key file (absolute).
fn load_monitor(
    lookup: &impl Fn(&str) -> Option<String>,
    absolute: impl Fn(&'static str, String) -> Result<PathBuf, ConfigError>,
) -> Result<MonitorConfig, ConfigError> {
    let mut monitor = MonitorConfig::default();
    let interval_range = (MIN_MONITOR_INTERVAL_SECONDS, MAX_MONITOR_INTERVAL_SECONDS);
    if let Some(seconds) =
        number_setting(lookup, "LIMES_MONITOR_CT_INTERVAL_SECONDS", interval_range)?
    {
        monitor.ct_interval = Duration::from_secs(seconds);
    }
    if let Some(seconds) =
        number_setting(lookup, "LIMES_MONITOR_DNS_INTERVAL_SECONDS", interval_range)?
    {
        monitor.dns_interval = Duration::from_secs(seconds);
    }
    if let Some(cap) = number_setting(
        lookup,
        "LIMES_MONITOR_JOBS_PER_PROJECT",
        (1, MAX_MONITOR_JOBS_PER_PROJECT),
    )? {
        monitor.jobs_per_project = cap;
    }
    if let Some(budget) = number_setting(
        lookup,
        "LIMES_CERTSPOTTER_REQUESTS_PER_HOUR",
        (1, MAX_REQUESTS_PER_HOUR),
    )? {
        monitor.certspotter_requests_per_hour = budget;
    }
    if let Some(path) = lookup("LIMES_CERTSPOTTER_KEY_FILE").filter(|text| !text.trim().is_empty())
    {
        monitor.certspotter_key_file = Some(absolute(
            "LIMES_CERTSPOTTER_KEY_FILE",
            path.trim().to_owned(),
        )?);
    }
    Ok(monitor)
}

/// Every scan covers every TCP port unless `LIMES_GROMA_PORTS` says otherwise.
const DEFAULT_GROMA_PORTS: &str = "1-65535";

/// The well-known range plus the common service ports above it, including every port `limes-checks` judges. For a
/// lighter scan level.
pub const TOP_GROMA_PORTS: &str = "1-1024,1433,1521,2049,2375,2376,3000,3306,3389,5000,5432,5601,5900,5985,5986,6379,\
8000,8008,8080,8081,8443,8888,9000,9090,9200,9300,10000,11211,27017";

fn default_groma_ports() -> PortSpec {
    PortSpec::parse(DEFAULT_GROMA_PORTS).expect("the default port list is valid")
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
    Groma,
    Nmap,
    Httpx,
    Katana,
    Gau,
    Vigil,
    Nuclei,
}

impl Tool {
    pub const ALL: [Self; 9] = [
        Self::Subfinder,
        Self::Dnsx,
        Self::Groma,
        Self::Nmap,
        Self::Httpx,
        Self::Katana,
        Self::Gau,
        Self::Vigil,
        Self::Nuclei,
    ];

    /// The one stage that runs this tool.
    pub fn stage(self) -> Stage {
        match self {
            Self::Subfinder => Stage::Discovery,
            Self::Dnsx => Stage::Resolve,
            Self::Groma => Stage::Network,
            Self::Nmap => Stage::NmapFallback,
            Self::Httpx => Stage::Probe,
            Self::Katana | Self::Gau => Stage::Crawl,
            Self::Vigil => Stage::Dast,
            Self::Nuclei => Stage::Nuclei,
        }
    }

    pub fn binary_name(self) -> &'static str {
        match self {
            Self::Subfinder => "subfinder",
            Self::Dnsx => "dnsx",
            Self::Groma => "groma",
            Self::Nmap => "nmap",
            Self::Httpx => "httpx",
            Self::Katana => "katana",
            Self::Gau => "gau",
            Self::Vigil => "vigil",
            Self::Nuclei => "nuclei",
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

    /// The nuclei template bundle, installed next to the binaries.
    pub fn nuclei_templates_dir(&self) -> PathBuf {
        self.dir.join(NUCLEI_TEMPLATES_DIR)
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
            ("LIMES_SCAN_INTERVAL_DAYS", "1"),
        ]))
        .unwrap();
        assert_eq!((config.slots, config.continuous_scans), (8, false));
        assert_eq!(config.scan_interval_days, 1);
        assert!(!format!("{config:?}").contains("secret"));
    }

    #[test]
    fn network_options_are_validated() {
        let lookup = |extra: &'static [(&'static str, &'static str)]| {
            let extra = extra.to_vec();
            move |name: &str| match name {
                "DATABASE_URL" => Some("postgres://x".to_owned()),
                "LIMES_TOOLS_DIR" => Some("/opt/tools".to_owned()),
                other => extra
                    .iter()
                    .find(|(key, _)| *key == other)
                    .map(|(_, value)| (*value).to_owned()),
            }
        };
        let defaults = WorkerConfig::load(lookup(&[])).unwrap();
        assert!(defaults.nmap && defaults.nuclei);
        let without_nuclei = WorkerConfig::load(lookup(&[("LIMES_NUCLEI", "false")])).unwrap();
        assert!(!without_nuclei.nuclei);
        assert_eq!(defaults.nuclei_rate, 50);
        let slow = WorkerConfig::load(lookup(&[("LIMES_NUCLEI_RATE", "10")])).unwrap();
        assert_eq!(slow.nuclei_rate, 10);
        for refused in [
            &[("LIMES_NUCLEI_RATE", "9")],
            &[("LIMES_NUCLEI_RATE", "501")],
            &[("LIMES_NUCLEI_RATE", "fast")],
        ] {
            assert!(WorkerConfig::load(lookup(refused)).is_err());
        }
        assert_eq!(defaults.groma_ports.to_string(), "1-65535");
        assert!(PortSpec::parse(TOP_GROMA_PORTS).unwrap().contains(27017));
        let custom = WorkerConfig::load(lookup(&[
            ("LIMES_NMAP", "false"),
            ("LIMES_GROMA_PORTS", "22,8000-8100"),
        ]))
        .unwrap();
        assert!(!custom.nmap);
        assert_eq!(custom.groma_ports.to_string(), "22,8000-8100");
        assert_eq!(defaults.groma_cache_dir, None);
        let cache = std::env::temp_dir();
        let cache_text: &'static str =
            Box::leak(cache.to_string_lossy().into_owned().into_boxed_str());
        let cached = WorkerConfig::load(lookup(Box::leak(Box::new([(
            "LIMES_GROMA_CACHE_DIR",
            cache_text,
        )]))))
        .unwrap();
        assert_eq!(cached.groma_cache_dir, Some(cache));
        for bad in [
            ("LIMES_NMAP_FALLBACK", "yes"),
            ("LIMES_NUCLEI", "1"),
            ("LIMES_GROMA_PORTS", "80;ls"),
            ("LIMES_GROMA_CACHE_DIR", "relative/cache"),
            ("LIMES_GROMA_CACHE_DIR", "/nonexistent/limes-groma-cache"),
            ("LIMES_GROMA_CACHE_DIR", "/tmp/a b"),
        ] {
            let bad: &'static [(&'static str, &'static str)] = Box::leak(Box::new([bad]));
            assert!(WorkerConfig::load(lookup(bad)).is_err());
        }
    }

    #[test]
    fn monitor_settings_have_defaults_and_are_validated() {
        let lookup = |extra: &'static [(&'static str, &'static str)]| {
            move |name: &str| match name {
                "DATABASE_URL" => Some("postgres://x".to_owned()),
                "LIMES_TOOLS_DIR" => Some("/opt/tools".to_owned()),
                other => extra
                    .iter()
                    .find(|(key, _)| *key == other)
                    .map(|(_, value)| (*value).to_owned()),
            }
        };
        let defaults = WorkerConfig::load(lookup(&[])).unwrap().monitor;
        assert_eq!(defaults.ct_interval, Duration::from_secs(6 * 3600));
        assert_eq!(defaults.dns_interval, Duration::from_secs(24 * 3600));
        assert!(defaults.certspotter_key_file.is_none());
        let custom = WorkerConfig::load(lookup(&[
            ("LIMES_MONITOR_CT_INTERVAL_SECONDS", "900"),
            ("LIMES_CERTSPOTTER_KEY_FILE", "/run/secrets/certspotter"),
        ]))
        .unwrap()
        .monitor;
        assert_eq!(custom.ct_interval, Duration::from_secs(900));
        assert_eq!(
            custom.certspotter_key_file,
            Some(PathBuf::from("/run/secrets/certspotter"))
        );
        for bad in [
            ("LIMES_MONITOR_CT_INTERVAL_SECONDS", "10"),
            ("LIMES_MONITOR_DNS_INTERVAL_SECONDS", "soon"),
            ("LIMES_MONITOR_JOBS_PER_PROJECT", "0"),
            ("LIMES_CERTSPOTTER_KEY_FILE", "relative/key"),
        ] {
            let bad: &'static [(&'static str, &'static str)] = Box::leak(Box::new([bad]));
            assert!(WorkerConfig::load(lookup(bad)).is_err(), "{bad:?}");
        }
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
        assert!(!Tool::Groma.is_success_exit(2));
        assert!(!Tool::Vigil.is_success_exit(1));
    }
}
