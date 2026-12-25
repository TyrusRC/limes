//! The server side of a running work order: scope checks asked for during the run, parsing of the raw reports against a
//! scope derived from the server's own targets, redaction, storage, and what the results prove. What a worker
//! reports is stored only while its attempt still owns the job (the fence), so a superseded execution cannot write it.

use crate::error::PipelineError;
use crate::execute::{
    ErrorLog, Execution, MAX_GROMA_REPORT_BYTES, MAX_REPORT_BYTES, RawReport, ServerLink, Step,
    StepBatch, Stopped, Verdict,
};
use crate::ingest::IngestContext;
use crate::nuclei_stage;
use crate::observation_redaction::{redact_observation, redact_observations};
use crate::order::{Dispatch, database_epoch};
use crate::plan::{self, Parser};
use crate::runner::{Env, Finish, JobInfo, Pending, fence_of};
use crate::scope::{self, NO_ASSET, VettedHost, VettedTargets};
use crate::stage::Stage;
use crate::stream::{self, StreamSettings};
use limes_core::scan_level::ScanProtocol;
use limes_db::gated;
use limes_db::scans::{self, CommandLog, StageUrl};
use limes_exec::Redactor;
use limes_net::Resolve;
use limes_scanners::{
    Hostname, NucleiErrors, Observation, PortService, Scope, VigilTarget, parse_groma_report,
    parse_nmap_xml, parse_nuclei_errors, parse_nuclei_report, parse_vigil_report,
};
use sqlx::{PgConnection, PgPool};
use std::collections::{BTreeSet, HashMap, HashSet};
use std::net::IpAddr;
use std::path::Path;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

/// The one attempt of a queue job that may write.
pub(crate) struct Fence {
    pub job_id: i64,
    pub worker: String,
    pub attempt: i32,
}

impl Fence {
    /// Whether the attempt still owns the job, keeping it so until the transaction ends.
    pub async fn holds(&self, connection: &mut PgConnection) -> Result<bool, PipelineError> {
        let found: Option<i64> = sqlx::query_scalar(
            "SELECT id FROM jobs WHERE id = $1 AND worker_id = $2 AND attempts = $3 AND status = 'running'
             FOR NO KEY UPDATE",
        )
        .bind(self.job_id)
        .bind(&self.worker)
        .bind(self.attempt)
        .fetch_optional(connection)
        .await?;
        Ok(found.is_some())
    }

    pub async fn holds_now(&self, pool: &PgPool) -> Result<bool, PipelineError> {
        let mut connection = pool.acquire().await?;
        self.holds(&mut connection).await
    }
}

pub(crate) struct Intake<'a, R> {
    env: &'a Env<R>,
    info: &'a JobInfo,
    fence: Fence,
    targets: VettedTargets,
    dns_hosts: Vec<VettedHost>,
    dns_names: Vec<Hostname>,
    service_urls: Vec<StageUrl>,
    redactor: Redactor,
    /// Database clock from before any tool ran.
    started_epoch: f64,
    pending: Pending,
    /// The stdout of a tool that prints one report, and whether part of it was dropped.
    document: String,
    truncated: bool,
    findings: Vec<Observation>,
    vigil_targets: Vec<VigilTarget>,
    nuclei_errors: NucleiErrors,
    /// Services of nuclei batches that did not finish.
    untested_services: BTreeSet<String>,
    incomplete_hosts: HashSet<IpAddr>,
    has_unplaced_gap: bool,
    answered_hosts: HashSet<IpAddr>,
    unidentified_ports: HashSet<(IpAddr, u16)>,
    /// Services the running gated template was recorded for.
    attempted: BTreeSet<String>,
    gated_completed: Vec<(String, &'static str)>,
}

impl<'a, R> Intake<'a, R>
where
    R: Resolve + Send + Sync + 'static,
{
    pub async fn new(
        env: &'a Env<R>,
        info: &'a JobInfo,
        dispatch: Dispatch,
    ) -> Result<Self, PipelineError> {
        let Dispatch {
            order,
            targets,
            dns_hosts,
        } = dispatch;
        let mut address_hosts: HashMap<IpAddr, Vec<String>> = HashMap::new();
        for host in &targets.hosts {
            for address in &host.addresses {
                address_hosts
                    .entry(*address)
                    .or_default()
                    .push(host.name.to_string());
            }
        }
        let mut pending = Pending::empty();
        pending.address_hosts = address_hosts;
        Ok(Self {
            env,
            info,
            fence: fence_of(env, info),
            dns_names: dns_hosts
                .iter()
                .filter_map(|host| host.name.name().cloned())
                .collect(),
            targets,
            dns_hosts,
            redactor: Redactor::new(order.secret_values())?,
            service_urls: order
                .service_urls
                .into_iter()
                .map(|found| StageUrl {
                    asset_id: found.asset_id,
                    url: found.url,
                    denied: found.denied,
                })
                .collect(),
            started_epoch: database_epoch(&env.pool).await?,
            pending,
            document: String::new(),
            truncated: false,
            findings: Vec::new(),
            vigil_targets: Vec::new(),
            nuclei_errors: NucleiErrors::default(),
            untested_services: BTreeSet::new(),
            incomplete_hosts: HashSet::new(),
            has_unplaced_gap: false,
            answered_hosts: HashSet::new(),
            unidentified_ports: HashSet::new(),
            attempted: BTreeSet::new(),
            gated_completed: Vec::new(),
        })
    }

    /// Judges facts by when the tools started, for an execution that was not waited for here.
    pub fn started_at(mut self, epoch: f64) -> Self {
        self.started_epoch = epoch;
        self
    }

    /// How the job ends, given how the execution did.
    pub async fn finish(mut self, execution: Execution) -> Result<Finish, PipelineError> {
        if self.targets.root.is_address_kind()
            && self.info.stage == Stage::Network
            && matches!(execution, Execution::Completed { .. })
        {
            self.place_addresses().await?;
        }
        let pending = std::mem::replace(&mut self.pending, Pending::empty());
        let (templates, planned_services) = match execution {
            Execution::Stopped(Stopped::LeaseLost) => return Ok(Finish::LeaseLost),
            Execution::Stopped(Stopped::Cancelled) => return Ok(Finish::Cancelled { pending }),
            Execution::Stopped(Stopped::Failed { error, kind }) => {
                return Ok(Finish::Failed {
                    error,
                    kind,
                    pending,
                });
            }
            Execution::Completed {
                templates,
                planned_services,
            } => (templates, planned_services),
        };
        let info = self.info;
        // A host groma reported as incomplete was not fully assessed: nothing is removed or closed on it. The same
        // holds for a network scan of an address where no port answered at all: a firewall or rate limit that drops
        // the probes looks exactly like closed ports, and groma reports it as filtered, not as a gap.
        // vigil only tests the URLs it is given: a host with none, or with none completed, was not tested.
        let vigil = (info.stage == Stage::Dast)
            .then(|| crate::vigil_findings::coverage(&self.vigil_targets));
        let proven = |address: &IpAddr| {
            !self.has_unplaced_gap
                && !self.incomplete_hosts.contains(address)
                && (info.stage != Stage::Network || self.answered_hosts.contains(address))
        };
        let targets = &self.targets;
        let (covered_asset_ids, nuclei) = if info.stage == Stage::Nuclei {
            let mut hosts = targets.hosts.clone();
            hosts.extend(
                self.dns_hosts
                    .into_iter()
                    .filter(|host| targets.hosts.iter().all(|seen| seen.name != host.name)),
            );
            let (covered, coverage) = nuclei_stage::coverage(
                &hosts,
                &planned_services,
                &self.service_urls,
                templates,
                &self.nuclei_errors,
                self.untested_services,
            );
            (covered, Some(coverage))
        } else {
            let covered = targets
                .hosts
                .iter()
                .filter(|host| {
                    !host.partly_excluded
                        && host.addresses.iter().all(proven)
                        && vigil
                            .as_ref()
                            .is_none_or(|coverage| coverage.tested_any_of(&host.name.to_string()))
                })
                .map(|host| host.asset_id)
                .collect();
            (covered, None)
        };
        let tested_asset_ids = targets.hosts.iter().map(|host| host.asset_id).collect();
        let unchecked_ports = targets
            .hosts
            .iter()
            .flat_map(|host| {
                self.unidentified_ports
                    .iter()
                    .filter(|(address, _)| host.addresses.contains(address))
                    .map(|(_, port)| (host.asset_id, *port))
            })
            .collect();
        Ok(Finish::Succeeded {
            pending,
            findings: self.findings,
            covered_asset_ids,
            tested_asset_ids,
            started_epoch: self.started_epoch,
            nuclei,
            vigil: vigil.map(Box::new),
            unchecked_ports,
            gated_completed: self.gated_completed,
        })
    }

    /// Stores what was found, which creates the assets of addresses seen for the first time: findings and coverage are
    /// recorded on them. An address with nothing found on it has no asset and nothing to close.
    async fn place_addresses(&mut self) -> Result<(), PipelineError> {
        self.apply_pending().await?;
        let values: Vec<String> = self
            .targets
            .hosts
            .iter()
            .map(|host| host.name.to_string())
            .collect();
        let mut connection = self.env.pool.acquire().await?;
        let ids: HashMap<String, i64> =
            scans::address_asset_ids(&mut connection, self.info.project_id, &values)
                .await?
                .into_iter()
                .collect();
        for host in &mut self.targets.hosts {
            host.asset_id = ids.get(&host.name.to_string()).copied().unwrap_or(NO_ASSET);
        }
        self.targets.hosts.retain(|host| host.asset_id != NO_ASSET);
        Ok(())
    }

    async fn apply_pending(&mut self) -> Result<(), PipelineError> {
        if self.pending.observations.is_empty() {
            return Ok(());
        }
        let context = IngestContext {
            project_id: self.info.project_id,
            zone_id: self.info.zone_id,
            source: self.pending.source,
            address_hosts: &self.pending.address_hosts,
        };
        stream::apply(
            &self.env.pool,
            &self.fence,
            &context,
            &self.pending.observations,
        )
        .await?;
        self.pending.observations.clear();
        Ok(())
    }

    fn scope_of(&self, step: &Step) -> Scope {
        let protocol = step.batch.as_ref().map(|batch| batch.protocol);
        plan::output_scope(&self.targets, &self.dns_names, step.parser, protocol)
    }

    /// Parses one report. An unreadable or malformed report is an error without detail: its content is
    /// attacker-controlled. The size bounds are checked again, whoever read the files.
    fn take_report(&mut self, step: &Step, report: RawReport) -> Result<(), ()> {
        let document = std::mem::take(&mut self.document);
        if (self.truncated || report.stdout_truncated) && step.parser.reads_stdout_document() {
            return Err(());
        }
        let scope = self.scope_of(step);
        match step.parser {
            Parser::VigilReport => {
                let mut found = parse_vigil_report(&document, &scope).map_err(|_| ())?;
                redact_observations(&self.redactor, &mut found.findings);
                self.findings.extend(found.findings);
                self.vigil_targets.extend(found.targets);
            }
            Parser::NucleiReport => {
                let mut found = parse_nuclei_report(&document, &scope).map_err(|_| ())?;
                let errors = match report.error_log {
                    ErrorLog::Absent => NucleiErrors::default(),
                    ErrorLog::Text(log) if log.len() as u64 <= MAX_REPORT_BYTES => {
                        parse_nuclei_errors(&log)
                    }
                    ErrorLog::Text(_) | ErrorLog::Unreadable => NucleiErrors {
                        unattributed: true,
                        ..NucleiErrors::default()
                    },
                };
                redact_observations(&self.redactor, &mut found);
                for observation in found {
                    if matches!(observation, Observation::Finding { .. }) {
                        self.findings.push(observation);
                    } else {
                        // A `http/technologies` match: inventory, merged into the service's `technologies`
                        // fact on ingest, not a finding.
                        self.pending.observations.push(observation);
                    }
                }
                if let Some(template) = step.batch.as_ref().and_then(|batch| batch.gated) {
                    // A service with any error may not have been asked at all.
                    if !errors.unattributed {
                        self.gated_completed.extend(
                            std::mem::take(&mut self.attempted)
                                .into_iter()
                                .filter(|service| {
                                    !errors.given_up.contains(service)
                                        && !errors.failed.iter().any(|(at, _)| at == service)
                                })
                                .map(|service| (service, template)),
                        );
                    }
                    return Ok(());
                }
                // Its templates prove nothing, so what it could not ask holds nothing open.
                if step.batch.as_ref().is_some_and(|batch| batch.oob) {
                    return Ok(());
                }
                self.nuclei_errors.given_up.extend(errors.given_up);
                self.nuclei_errors.failed.extend(errors.failed);
                // Failed requests that cannot be placed could be any of this batch's.
                if let Some(batch) = step.batch.as_ref().filter(|_| errors.unattributed) {
                    self.untested_services
                        .extend(nuclei_stage::service_keys(batch.protocol, &batch.services));
                }
            }
            Parser::GromaReport => {
                let document = report
                    .report_file
                    .filter(|text| text.len() as u64 <= MAX_GROMA_REPORT_BYTES)
                    .ok_or(())?;
                let found = parse_groma_report(&document, &scope).map_err(|_| ())?;
                self.take_groma(found);
            }
            Parser::NmapXml => {
                let mut found = parse_nmap_xml(&document, &scope).map_err(|_| ())?;
                redact_observations(&self.redactor, &mut found);
                self.pending.observations.extend(found);
            }
            Parser::Subfinder | Parser::Dnsx | Parser::Httpx | Parser::Katana | Parser::Gau => {}
        }
        Ok(())
    }

    fn take_groma(&mut self, report: limes_scanners::GromaReport) {
        self.has_unplaced_gap |= report.has_unplaced_gap;
        self.incomplete_hosts.extend(
            report
                .incomplete_hosts
                .iter()
                .filter_map(|host| host.parse::<IpAddr>().ok()),
        );
        for mut observation in report.observations {
            redact_observation(&self.redactor, &mut observation);
            if matches!(observation, Observation::Finding { .. }) {
                self.findings.push(observation);
            } else {
                if let Observation::OpenPort {
                    address,
                    port,
                    service,
                    ..
                } = &observation
                {
                    self.answered_hosts.insert(*address);
                    if !service.as_ref().is_some_and(PortService::is_identified) {
                        self.unidentified_ports.insert((*address, *port));
                    }
                }
                self.pending.observations.push(observation);
            }
        }
    }
}

impl<R> ServerLink for Intake<'_, R>
where
    R: Resolve + Send + Sync + 'static,
{
    async fn output_dir(&mut self, dir: &Path) -> Result<(), PipelineError> {
        let mut transaction = self.env.pool.begin().await?;
        if !self.fence.holds(&mut transaction).await? {
            return Err(PipelineError::Superseded);
        }
        scans::set_scan_job_output_dir(
            &mut transaction,
            self.info.project_id,
            self.info.scan_job_id,
            &dir.to_string_lossy(),
        )
        .await?;
        transaction.commit().await?;
        Ok(())
    }

    async fn vet_addresses(&mut self, addresses: &[IpAddr]) -> Vec<IpAddr> {
        let names: HashSet<String> = addresses
            .iter()
            .flat_map(|address| {
                self.pending
                    .address_hosts
                    .get(address)
                    .cloned()
                    .unwrap_or_default()
            })
            .collect();
        let vetted = scope::reauthorise(
            &self.env.pool,
            &self.env.resolver,
            self.info.project_id,
            self.info.asset_id,
            self.info.stage,
            &names,
        )
        .await;
        let vetted_addresses: HashSet<IpAddr> = match vetted {
            Ok(hosts) => hosts
                .iter()
                .flat_map(|host| host.addresses.iter().copied())
                .collect(),
            Err(refusal) => {
                tracing::warn!(run_id = self.info.run_id, %refusal, "groma batch refused by the scope gate");
                HashSet::new()
            }
        };
        let (allowed, refused): (Vec<IpAddr>, Vec<IpAddr>) = addresses
            .iter()
            .copied()
            .partition(|address| vetted_addresses.contains(address));
        self.incomplete_hosts.extend(refused);
        allowed
    }

    async fn vet_services(&mut self, batch: &StepBatch) -> Result<Vec<String>, PipelineError> {
        let (protocol, services) = (batch.protocol, batch.services.as_slice());
        let vetted = nuclei_stage::vet_batch(
            self.env,
            self.info.project_id,
            self.info.asset_id,
            protocol,
            services,
        )
        .await;
        let (allowed, refused) = vetted.unwrap_or_else(|refusal| {
            tracing::warn!(run_id = self.info.run_id, %refusal, "nuclei batch refused by the scope gate");
            (Vec::new(), nuclei_stage::service_keys(protocol, services))
        });
        let Some(template) = batch.gated else {
            if !batch.oob {
                self.untested_services.extend(refused);
            }
            return Ok(allowed);
        };
        let mut claimed = Vec::new();
        for line in allowed {
            let keys = nuclei_stage::service_keys(ScanProtocol::Http, std::slice::from_ref(&line));
            let Some(service) = keys.first() else {
                continue;
            };
            let (project_id, run_id) = (self.info.project_id, self.info.run_id);
            if gated::claim(&self.env.pool, project_id, run_id, service, template).await? {
                claimed.push(line);
            }
        }
        self.attempted = nuclei_stage::service_keys(ScanProtocol::Http, &claimed);
        Ok(claimed)
    }

    async fn begin_step(&mut self, step: &Step) -> Result<(), PipelineError> {
        self.apply_pending().await?;
        self.pending.source = step.tool.binary_name();
        Ok(())
    }

    async fn stream(
        &mut self,
        step: &Step,
        lines: mpsc::Receiver<String>,
        abort: &CancellationToken,
    ) -> Result<(), PipelineError> {
        let scope = self.scope_of(step);
        let context = IngestContext {
            project_id: self.info.project_id,
            zone_id: self.info.zone_id,
            source: step.tool.binary_name(),
            address_hosts: &self.pending.address_hosts,
        };
        let streamed = stream::consume(
            lines,
            StreamSettings {
                pool: &self.env.pool,
                fence: &self.fence,
                context: &context,
                parser: step.parser,
                scope: &scope,
                batch_interval: self.env.config.batch_interval,
                abort_tool: abort,
                redactor: &self.redactor,
            },
        )
        .await?;
        if streamed.parse_errors > 0 {
            tracing::warn!(
                run_id = self.info.run_id,
                tool = step.tool.binary_name(),
                lines = streamed.parse_errors,
                "tool output lines could not be parsed and were skipped"
            );
        }
        self.pending.observations = streamed.leftover;
        self.document = streamed.document;
        self.truncated = streamed.truncated;
        Ok(())
    }

    async fn command_log(&mut self, log: CommandLog) -> Result<(), PipelineError> {
        let mut transaction = self.env.pool.begin().await?;
        if !self.fence.holds(&mut transaction).await? {
            return Ok(());
        }
        scans::record_command_log(
            &mut transaction,
            self.info.project_id,
            self.info.scan_job_id,
            &log,
        )
        .await?;
        transaction.commit().await?;
        Ok(())
    }

    async fn report(&mut self, step: &Step, report: RawReport) -> Verdict {
        if self.take_report(step, report).is_ok() {
            return Verdict::Accepted;
        }
        match &step.batch {
            Some(batch) => self.batch_failed(batch).await,
            // The addresses of an unreadable port scan report were not assessed: nothing is removed or closed on
            // them. Empty for every other tool.
            None => self.incomplete_hosts.extend(step.addresses.iter().copied()),
        }
        Verdict::Unreadable
    }

    async fn batch_failed(&mut self, batch: &StepBatch) {
        // A gated run proves nothing about the ordinary templates, so its failure withdraws nothing either.
        if !batch.is_extra() {
            self.untested_services
                .extend(nuclei_stage::service_keys(batch.protocol, &batch.services));
        }
    }

    async fn silent_addresses(&mut self) -> Vec<IpAddr> {
        let silent: Vec<IpAddr> = self
            .targets
            .addresses()
            .into_iter()
            .filter(|address| !self.answered_hosts.contains(address))
            .collect();
        // The second pass reports its own gaps for them.
        for address in &silent {
            self.incomplete_hosts.remove(address);
        }
        silent
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use limes_jobs::{ClaimOptions, NewJob, Queue};

    #[sqlx::test(migrator = "limes_db::MIGRATOR")]
    async fn only_the_attempt_that_owns_the_job_passes_the_fence(pool: PgPool) {
        let project: i64 = sqlx::query_scalar(
            "INSERT INTO projects (slug, name) VALUES ('fence', 'Fence') RETURNING id",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        let job = NewJob::new(Queue::Scan, "fence", project);
        limes_jobs::enqueue(&pool, &job).await.unwrap();
        let options = ClaimOptions {
            worker_id: "w".to_owned(),
            batch: 1,
            lease_seconds: 60,
            per_project_cap: 1,
        };
        let claimed = limes_jobs::claim(&pool, Queue::Scan, &options)
            .await
            .unwrap();
        let fence = |attempt, worker: &str| Fence {
            job_id: claimed[0].id,
            worker: worker.to_owned(),
            attempt,
        };
        let attempt = claimed[0].attempts;

        assert!(fence(attempt, "w").holds_now(&pool).await.unwrap());
        assert!(!fence(attempt - 1, "w").holds_now(&pool).await.unwrap());
        assert!(!fence(attempt, "other").holds_now(&pool).await.unwrap());
        limes_jobs::complete(&pool, claimed[0].id, "w")
            .await
            .unwrap();
        assert!(!fence(attempt, "w").holds_now(&pool).await.unwrap());
    }
}
