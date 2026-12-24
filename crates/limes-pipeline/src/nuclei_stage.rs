//! What the nuclei stage needs besides its invocations: which templates of the bundle really run, and what a finished
//! stage proved.

use crate::ingest::UrlParts;
use crate::plan::{ServiceBatch, service_urls_of};
use crate::runner::Env;
use crate::scope::{self, ScopeRefusal, VettedTargets};
use crate::sink::NucleiCoverage;
use limes_db::scans::StageUrl;
use limes_net::Resolve;
use limes_scanners::{
    NUCLEI_TEMPLATE_SUBDIRECTORIES, NucleiErrors, Url, runnable_nuclei_template_id,
};
use std::collections::{BTreeSet, HashSet};
use std::path::Path;

/// The ids of the templates that run. An unreadable directory or template is left out: what is not known to have run
/// proves nothing.
pub(crate) fn runnable_templates(bundle: &Path) -> BTreeSet<String> {
    let mut ids = BTreeSet::new();
    let mut directories = NUCLEI_TEMPLATE_SUBDIRECTORIES
        .map(|part| bundle.join(part))
        .to_vec();
    while let Some(directory) = directories.pop() {
        let Ok(entries) = std::fs::read_dir(&directory) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            match entry.file_type() {
                Ok(kind) if kind.is_dir() => directories.push(path),
                Ok(kind)
                    if kind.is_file()
                        && path
                            .extension()
                            .is_some_and(|extension| extension == "yaml") =>
                {
                    ids.extend(
                        std::fs::read_to_string(&path)
                            .ok()
                            .and_then(|text| runnable_nuclei_template_id(&text))
                            // The error log names the file, a finding names the id: they must agree.
                            .filter(|id| path.file_stem().is_some_and(|stem| stem == id.as_str())),
                    );
                }
                _ => {}
            }
        }
    }
    ids
}

/// `host:port`, the way coverage names a service.
fn service_key(url: &str) -> Option<String> {
    UrlParts::parse(url).map(|parts| format!("{}:{}", parts.host, parts.port))
}

/// Splits the services of a batch into those whose host passes the scope gate now and the names of the others.
pub(crate) async fn vet_batch<R>(
    env: &Env<R>,
    project_id: i64,
    root_asset_id: i64,
    batch: &ServiceBatch,
) -> Result<(Vec<Url>, BTreeSet<String>), ScopeRefusal>
where
    R: Resolve + Send + Sync + 'static,
{
    let host_of = |url: &Url| UrlParts::parse(url.as_str()).map(|parts| parts.host);
    let names: HashSet<String> = batch.services.iter().filter_map(host_of).collect();
    let vetted =
        scope::reauthorise(&env.pool, &env.resolver, project_id, root_asset_id, &names).await?;
    let (allowed, refused): (Vec<Url>, Vec<Url>) =
        batch.services.iter().cloned().partition(|url| {
            host_of(url).is_some_and(|host| vetted.iter().any(|found| found.name.as_str() == host))
        });
    Ok((allowed, service_keys(&refused)))
}

pub(crate) fn service_keys(services: &[Url]) -> BTreeSet<String> {
    services
        .iter()
        .filter_map(|url| service_key(url.as_str()))
        .collect()
}

/// The hosts with a service that was tested to the end, and what was proven on them. Services in `untested` (their
/// batch did not finish or its error log is unusable) and those that refuse the scanner prove nothing; a host nuclei gave up on, or without a
/// probed service, is not covered at all.
pub(crate) fn coverage(
    targets: &VettedTargets,
    service_urls: &[StageUrl],
    templates: BTreeSet<String>,
    errors: &NucleiErrors,
    mut untested: BTreeSet<String>,
) -> (Vec<i64>, NucleiCoverage) {
    let mut coverage = NucleiCoverage {
        templates,
        failed: errors.failed.clone(),
        services: BTreeSet::new(),
    };
    let mut covered = Vec::new();
    // A 401, 403 or 429 for every request looks to nuclei like a service without the flaw.
    untested.extend(
        service_urls
            .iter()
            .filter(|found| found.denied)
            .filter_map(|found| service_key(&found.url)),
    );
    for host in &targets.hosts {
        let mut services: BTreeSet<String> =
            service_urls_of(std::slice::from_ref(&host.name), service_urls)
                .iter()
                .filter_map(|url| service_key(url.as_str()))
                .collect();
        if !services.is_disjoint(&errors.given_up) {
            continue;
        }
        services.retain(|service| !untested.contains(service));
        if !services.is_empty() {
            covered.push(host.asset_id);
            coverage.services.extend(services);
        }
    }
    (covered, coverage)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn templates_are_found_in_year_directories_and_must_match_their_file_name() {
        let bundle = tempfile::tempdir().unwrap();
        let year = bundle.path().join("http/cves/2021");
        std::fs::create_dir_all(&year).unwrap();
        let template =
            |id: &str| format!("id: {id}\ninfo:\n  tags: cve\nhttp:\n  - raw:\n# digest: 00\n");
        for (file, id) in [
            ("CVE-2021-1000.yaml", "CVE-2021-1000"),
            ("CVE-2021-1001.yaml", "CVE-2021-9999"),
            ("CVE-2021-1002.txt", "CVE-2021-1002"),
        ] {
            std::fs::write(year.join(file), template(id)).unwrap();
        }
        assert_eq!(
            runnable_templates(bundle.path()),
            BTreeSet::from(["CVE-2021-1000".to_owned()])
        );
        assert!(runnable_templates(&bundle.path().join("missing")).is_empty());
    }
}
