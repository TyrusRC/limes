//! Collaborators the worker is handed rather than owns, so later branches can plug in without touching the runtime.

use limes_scanners::{Observation, PortSpec};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt;
use std::future::Future;
use std::net::IpAddr;
use std::pin::Pin;

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// What one DAST, nuclei or network stage found, handed over once the stage has succeeded.
#[derive(Debug)]
pub struct FindingBatch {
    /// The tool that ran the stage (`vigil`, `nuclei` or `groma`): the only source whose findings this batch may close.
    pub tool: &'static str,
    pub project_id: i64,
    pub run_id: i64,
    pub scan_job_id: i64,
    /// Only `Observation::Finding` values.
    pub observations: Vec<Observation>,
    /// The assets the stage tested completely. Only these may have findings closed or coverage recorded.
    pub covered_asset_ids: Vec<i64>,
    /// Every asset the stage ran against. A finding seen on one is stored even when its test was incomplete.
    pub tested_asset_ids: Vec<i64>,
    /// Which hostnames of the covered assets resolved to each scanned address: a network scanner reports addresses.
    pub address_hosts: HashMap<IpAddr, Vec<String>>,
    /// Set by the nuclei stage: a finding of a covered asset closes only when this proves it gone.
    pub nuclei: Option<NucleiCoverage>,
    /// Set by the DAST stage: a finding of a covered asset closes only when this proves it gone.
    pub vigil: Option<VigilCoverage>,
    /// Set by the network stage: (asset id, port) pairs that are open but whose service groma did not identify or
    /// probe. No check ran against that service, so findings there stay as they are.
    pub unchecked_ports: BTreeSet<(i64, u16)>,
    /// Set by the network stage: the TCP ports it scanned. Findings on any other port stay as they are.
    pub scanned_ports: Option<PortSpec>,
}

/// What a finished nuclei stage looked for, and where. Services are `host:port`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NucleiCoverage {
    /// The probed services of the covered hosts.
    pub services: BTreeSet<String>,
    /// Ids of the templates that ran.
    pub templates: BTreeSet<String>,
    /// (service, template id) pairs with a failed request: the template proved nothing there.
    pub failed: BTreeSet<(String, String)>,
}

impl NucleiCoverage {
    /// Whether `template` ran to the end against `service`, so not reporting a finding means it is gone.
    pub fn tested(&self, service: &str, template: &str) -> bool {
        self.services.contains(service)
            && self.templates.contains(template)
            && !self
                .failed
                .contains(&(service.to_owned(), template.to_owned()))
    }
}

/// What a finished vigil stage tested to the end. A scan that was cut short succeeds all the same, so this is the only
/// proof that a missing finding is gone.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct VigilCoverage {
    /// The services (`host:port`) vigil was given, and whether every target on them was completed.
    pub services: BTreeMap<String, bool>,
    /// Normalised locations of the targets that were completed.
    pub pages: BTreeSet<String>,
}

#[derive(Debug, thiserror::Error)]
#[error("the finding sink refused the batch")]
pub struct SinkError;

/// Where findings go: [`crate::DatabaseFindingSink`] in production, [`LoggingFindingSink`] where nothing should be
/// stored. The stage submits at most once per successful job, never for a stopped or failed one, so a
/// half-run scan cannot close findings.
pub trait FindingSink: Send + Sync {
    fn submit<'a>(&'a self, batch: FindingBatch) -> BoxFuture<'a, Result<(), SinkError>>;

    /// Called after a run reached a final status (succeeded, partial, failed or cancelled), so scores can be
    /// recomputed from what the run stored. A failure here is logged and never changes the run.
    fn run_finished<'a>(
        &'a self,
        _project_id: i64,
        _run_id: i64,
    ) -> BoxFuture<'a, Result<(), SinkError>> {
        Box::pin(async { Ok(()) })
    }
}

/// Logs how many findings arrived and drops them.
pub struct LoggingFindingSink;

impl FindingSink for LoggingFindingSink {
    fn submit<'a>(&'a self, batch: FindingBatch) -> BoxFuture<'a, Result<(), SinkError>> {
        Box::pin(async move {
            tracing::info!(
                project_id = batch.project_id,
                run_id = batch.run_id,
                scan_job_id = batch.scan_job_id,
                findings = batch.observations.len(),
                "findings received and dropped by the logging sink"
            );
            Ok(())
        })
    }
}

/// One request header of a scan identity. `Debug` never prints the value. A secret value is passed to tools only
/// through the `@file` or inline mechanisms of `plan` and is added to the redactor; a plain one (the User-Agent, a
/// marker header) may appear in stored argument vectors.
#[derive(Clone, PartialEq, Eq)]
pub struct IdentityHeader {
    pub name: String,
    pub value: String,
    pub is_secret: bool,
}

impl fmt::Debug for IdentityHeader {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("IdentityHeader")
            .field("name", &self.name)
            .field("value", &"[redacted]")
            .finish()
    }
}

#[derive(Debug, thiserror::Error)]
#[error("the scan identity could not be loaded")]
pub struct IdentityError;

/// Supplies the decrypted identity headers that apply to one asset (a host) at job start: the project's headers,
/// with the asset's own overrides applied. [`NoIdentity`] supplies none.
pub trait IdentityProvider: Send + Sync {
    fn headers<'a>(
        &'a self,
        project_id: i64,
        asset_id: i64,
    ) -> BoxFuture<'a, Result<Vec<IdentityHeader>, IdentityError>>;
}

pub struct NoIdentity;

impl IdentityProvider for NoIdentity {
    fn headers<'a>(
        &'a self,
        _project_id: i64,
        _asset_id: i64,
    ) -> BoxFuture<'a, Result<Vec<IdentityHeader>, IdentityError>> {
        Box::pin(async { Ok(Vec::new()) })
    }
}
