//! Monitoring jobs (M5, reduced): the Certificate Transparency poller (`monitor.ct`) and the DNS watch
//! (`monitor.dns`). Both are recurring jobs the scheduler enqueues per owned root; their results are stored as
//! sightings, facts and `change_events` that the alerts work reads later.

pub mod ct;
pub mod dns;
mod jobs;

pub use ct::{CT_PROVIDER, CtOutcome, CtResponse, CtTransport, GuardedCertSpotter, poll_root};
pub use dns::{DnsOutcome, watch_root};
pub(crate) use jobs::{is_monitor_kind, run_monitor_job};

use std::path::PathBuf;
use std::time::Duration;

const DEFAULT_CT_INTERVAL: Duration = Duration::from_secs(6 * 3600);
const DEFAULT_DNS_INTERVAL: Duration = Duration::from_secs(24 * 3600);
const DEFAULT_JOBS_PER_PROJECT: i64 = 2;
const DEFAULT_CERTSPOTTER_REQUESTS_PER_HOUR: i32 = 7;
const DEFAULT_RUNS_IN_FLIGHT_CAP: i64 = 4;
const DEFAULT_CT_MAX_PAGES: usize = 5;

/// Monitoring settings of a worker.
#[derive(Debug, Clone)]
pub struct MonitorConfig {
    /// How often each root's CT feed is polled (`LIMES_MONITOR_CT_INTERVAL_SECONDS`).
    pub ct_interval: Duration,
    /// How often each root's DNS records are compared (`LIMES_MONITOR_DNS_INTERVAL_SECONDS`).
    pub dns_interval: Duration,
    /// Monitor jobs one project may have queued or running at once (`LIMES_MONITOR_JOBS_PER_PROJECT`).
    pub jobs_per_project: i64,
    /// File holding the optional Cert Spotter API key (`LIMES_CERTSPOTTER_KEY_FILE`, absolute).
    pub certspotter_key_file: Option<PathBuf>,
    /// The Cert Spotter request budget per hour across every worker (`LIMES_CERTSPOTTER_REQUESTS_PER_HOUR`).
    pub certspotter_requests_per_hour: i32,
    /// Runs a project may have in flight before a CT discovery queues another `check` run.
    pub runs_in_flight_cap: i64,
    /// Pages one poll may fetch before it stops and resumes at the next run.
    pub ct_max_pages: usize,
}

impl Default for MonitorConfig {
    fn default() -> Self {
        Self {
            ct_interval: DEFAULT_CT_INTERVAL,
            dns_interval: DEFAULT_DNS_INTERVAL,
            jobs_per_project: DEFAULT_JOBS_PER_PROJECT,
            certspotter_key_file: None,
            certspotter_requests_per_hour: DEFAULT_CERTSPOTTER_REQUESTS_PER_HOUR,
            runs_in_flight_cap: DEFAULT_RUNS_IN_FLIGHT_CAP,
            ct_max_pages: DEFAULT_CT_MAX_PAGES,
        }
    }
}

/// The queue payload of a monitor job: which root to watch. Everything else is read at claim time.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct MonitorPayload {
    pub asset_id: i64,
}
