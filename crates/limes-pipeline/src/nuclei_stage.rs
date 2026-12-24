//! What the nuclei stage needs besides its invocations: which templates of the bundle really run, and what a finished
//! stage proved.

use crate::ingest::UrlParts;
use crate::plan::{ServiceBatch, service_urls_of};
use crate::runner::Env;
use crate::scope::{self, ScopeRefusal, VettedTargets};
use crate::sink::NucleiCoverage;
use crate::stage::Stage;
use limes_core::scan_level::{ScanLevel, ScanProfile};
use limes_db::scans::StageUrl;
use limes_net::Resolve;
use limes_scanners::{
    NUCLEI_TEMPLATE_SUBDIRECTORIES, NucleiErrors, NucleiTemplate, Url, runnable_nuclei_template,
};
use std::collections::{BTreeSet, HashSet};
use std::path::Path;

const LIGHT_DIRECTORIES: [&str; 2] = ["http/exposures", "http/technologies"];
/// Every vetted part of the bundle. Default logins, fuzzing, credential stuffing and checks that send tokens or names
/// to third parties are not among them.
const ALL_DIRECTORIES: [&str; 10] = [
    "http/cnvd",
    "http/cves",
    "http/exposed-panels",
    "http/exposures",
    "http/iot",
    "http/miscellaneous",
    "http/misconfiguration",
    "http/takeovers",
    "http/technologies",
    "http/vulnerabilities",
];

/// The parts of the bundle a level runs.
pub(crate) fn template_directories(level: ScanLevel) -> &'static [&'static str] {
    match level {
        ScanLevel::Light => &LIGHT_DIRECTORIES,
        ScanLevel::Standard => &NUCLEI_TEMPLATE_SUBDIRECTORIES,
        ScanLevel::Maximum | ScanLevel::Custom => &ALL_DIRECTORIES,
    }
}

/// Whether the selection of a custom profile takes this template; other levels take all of their directories.
// TODO: a custom tag or severity filter also drops `http/technologies` templates that do not match it, so such a
// run can lose its technology fingerprints. Changing this changes what a run covers; test before doing so.
fn is_selected(profile: &ScanProfile, template: &NucleiTemplate) -> bool {
    (profile.severities.is_empty() || profile.severities.contains(&template.severity))
        && (profile.tags.is_empty() || template.tags.iter().any(|tag| profile.tags.contains(tag)))
}

/// The ids of the templates a run of this profile runs. An unreadable directory or template is left out: what is not
/// known to have run proves nothing, and only these can close a finding.
pub(crate) fn runnable_templates(bundle: &Path, profile: &ScanProfile) -> BTreeSet<String> {
    let mut ids = BTreeSet::new();
    let mut directories: Vec<_> = template_directories(profile.level)
        .iter()
        .map(|part| bundle.join(part))
        .collect();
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
                            .and_then(|text| runnable_nuclei_template(&text))
                            .filter(|found| is_selected(profile, found))
                            .map(|found| found.id)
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
    let vetted = scope::reauthorise(
        &env.pool,
        &env.resolver,
        project_id,
        root_asset_id,
        Stage::Nuclei,
        &names,
    )
    .await?;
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
            runnable_templates(bundle.path(), &ScanProfile::default()),
            BTreeSet::from(["CVE-2021-1000".to_owned()])
        );
        let missing = bundle.path().join("missing");
        assert!(runnable_templates(&missing, &ScanProfile::default()).is_empty());
    }

    #[test]
    fn the_image_fetches_every_part_a_level_runs() {
        let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../scripts/fetch-tools.sh");
        let script = std::fs::read_to_string(script).unwrap();
        let line = script
            .lines()
            .find_map(|line| line.strip_prefix("parts=(http/{"))
            .and_then(|line| line.strip_suffix("})"))
            .unwrap();
        let fetched: Vec<String> = line.split(',').map(|part| format!("http/{part}")).collect();
        assert_eq!(fetched, ALL_DIRECTORIES);
    }

    #[test]
    fn a_level_runs_only_its_own_templates() {
        let bundle = tempfile::tempdir().unwrap();
        for (directory, id, severity, tags) in [
            ("http/cves", "CVE-2021-1", "critical", "cve,wordpress"),
            ("http/exposures", "env-file", "medium", "exposure"),
            ("http/misconfiguration", "open-panel", "low", "misconfig"),
        ] {
            let directory = bundle.path().join(directory);
            std::fs::create_dir_all(&directory).unwrap();
            let text = format!(
                "id: {id}\ninfo:\n  severity: {severity}\n  tags: {tags}\nhttp:\n  - raw:\n# digest: 00\n"
            );
            std::fs::write(directory.join(format!("{id}.yaml")), text).unwrap();
        }
        let ids = |profile: &ScanProfile| {
            runnable_templates(bundle.path(), profile)
                .into_iter()
                .collect::<Vec<_>>()
        };
        let level = ScanProfile::of_level;
        assert_eq!(ids(&level(ScanLevel::Light)), ["env-file"]);
        assert_eq!(ids(&level(ScanLevel::Standard)), ["CVE-2021-1", "env-file"]);
        assert_eq!(
            ids(&level(ScanLevel::Maximum)),
            ["CVE-2021-1", "env-file", "open-panel"]
        );
        let custom = |tags: &[&str], severities: &[&str]| {
            ScanProfile::parse("custom", &[], tags, severities, None).unwrap()
        };
        assert_eq!(
            ids(&custom(&["wordpress", "misconfig"], &[])),
            ["CVE-2021-1", "open-panel"]
        );
        assert_eq!(
            ids(&custom(&["wordpress", "misconfig"], &["low"])),
            ["open-panel"]
        );
    }
}
