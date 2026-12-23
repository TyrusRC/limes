//! Collaborators the worker is handed rather than owns, so later branches can plug in without touching the runtime.

use limes_scanners::Observation;
use std::collections::HashMap;
use std::fmt;
use std::future::Future;
use std::net::IpAddr;
use std::pin::Pin;

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// What one DAST or network stage found, handed over once the stage has succeeded.
#[derive(Debug)]
pub struct FindingBatch {
    /// The tool that ran the stage (`vigil` or `groma`): the only source whose findings this batch may close.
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
}

#[derive(Debug, thiserror::Error)]
#[error("the finding sink refused the batch")]
pub struct SinkError;

/// Where findings go: [`crate::DatabaseFindingSink`] in production, [`LoggingFindingSink`] where nothing should be
/// stored. The stage submits at most once per successful DAST job, never for a stopped or failed one, so a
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
