//! What the nuclei stage needs besides its invocations: which templates of the bundle really run, and what a finished
//! stage proved.

use crate::ingest::UrlParts;
use crate::plan::ServiceBatch;
use crate::runner::Env;
use crate::scope::{self, ScopeRefusal, VettedTargets};
use crate::sink::{NucleiCoverage, service_key};
use crate::stage::Stage;
use limes_core::scan_level::{ScanLevel, ScanProfile, ScanProtocol};
use limes_db::scans::StageUrl;
use limes_net::Resolve;
use limes_scanners::{
    NUCLEI_TEMPLATE_SUBDIRECTORIES, NucleiErrors, NucleiTemplate, runnable_nuclei_template,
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

/// The parts of the bundle a level runs for a protocol.
pub(crate) fn template_directories(
    level: ScanLevel,
    protocol: ScanProtocol,
) -> &'static [&'static str] {
    match (protocol, level) {
        (ScanProtocol::Dns, _) => &["dns"],
        (ScanProtocol::Ssl, _) => &["ssl"],
        (ScanProtocol::Http, ScanLevel::Light) => &LIGHT_DIRECTORIES,
        (ScanProtocol::Http, ScanLevel::Standard) => &NUCLEI_TEMPLATE_SUBDIRECTORIES,
        (ScanProtocol::Http, ScanLevel::Maximum | ScanLevel::Custom) => &ALL_DIRECTORIES,
    }
}

/// Whether the selection of a custom profile takes this template; other levels take all of their directories.
// TODO: a custom tag or severity filter also drops `http/technologies` templates that do not match it, so such a
// run can lose its technology fingerprints. Changing this changes what a run covers; test before doing so.
fn is_selected(profile: &ScanProfile, template: &NucleiTemplate) -> bool {
    (profile.severities.is_empty() || profile.severities.contains(&template.severity))
        && (profile.tags.is_empty() || template.tags.iter().any(|tag| profile.tags.contains(tag)))
}

/// The templates a run of this profile runs, each with its protocol. An unreadable directory or template is left out:
/// what is not known to have run proves nothing, and only these can close a finding.
pub(crate) fn runnable_templates(
    bundle: &Path,
    profile: &ScanProfile,
) -> BTreeSet<(ScanProtocol, String)> {
    let mut ids = BTreeSet::new();
    for protocol in profile.run_protocols() {
        let mut directories: Vec<_> = template_directories(profile.level, protocol)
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
                                .and_then(|text| runnable_nuclei_template(&text, protocol.as_str()))
                                .filter(|found| is_selected(profile, found))
                                .map(|found| found.id)
                                // The error log names the file, a finding names the id: they must agree.
                                .filter(|id| {
                                    path.file_stem().is_some_and(|stem| stem == id.as_str())
                                })
                                .map(|id| (protocol, id)),
                        );
                    }
                    _ => {}
                }
            }
        }
    }
    ids
}

/// The host and port a line of a target list is about.
fn target_of(protocol: ScanProtocol, line: &str) -> Option<(String, Option<u16>)> {
    match protocol {
        ScanProtocol::Http => UrlParts::parse(line).map(|parts| (parts.host, Some(parts.port))),
        ScanProtocol::Dns => Some((line.to_owned(), None)),
        ScanProtocol::Ssl => line
            .rsplit_once(':')
            .and_then(|(host, port)| Some((host.to_owned(), Some(port.parse().ok()?)))),
    }
}

/// How coverage names the targets of these lines.
pub(crate) fn service_keys(protocol: ScanProtocol, lines: &[String]) -> BTreeSet<String> {
    lines
        .iter()
        .filter_map(|line| target_of(protocol, line))
        .filter_map(|(host, port)| service_key(protocol, &host, port))
        .collect()
}

/// Splits the targets of a batch into those whose host passes the scope gate now and the names of the others.
pub(crate) async fn vet_batch<R>(
    env: &Env<R>,
    project_id: i64,
    root_asset_id: i64,
    batch: &ServiceBatch,
) -> Result<(Vec<String>, BTreeSet<String>), ScopeRefusal>
where
    R: Resolve + Send + Sync + 'static,
{
    let host_of = |line: &String| target_of(batch.protocol, line).map(|(host, _)| host);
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
    let (allowed, refused): (Vec<String>, Vec<String>) =
        batch.services.iter().cloned().partition(|line| {
            host_of(line).is_some_and(|host| vetted.iter().any(|found| found.name.as_str() == host))
        });
    let refused = service_keys(batch.protocol, &refused);
    Ok((allowed, refused))
}

/// The hosts with a target that was tested to the end, and what was proven on them. `planned` is what the stage set out
/// to ask. Services in `untested` (their batch did not finish or its error log is unusable) and web services that
/// refuse the scanner prove nothing, and neither does a target nuclei gave up on; a host it gave up on as a web server
/// has none of its web services covered.
pub(crate) fn coverage(
    targets: &VettedTargets,
    planned: &BTreeSet<String>,
    service_urls: &[StageUrl],
    templates: BTreeSet<(ScanProtocol, String)>,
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
            .filter_map(|found| UrlParts::parse(&found.url))
            .filter_map(|parts| service_key(ScanProtocol::Http, &parts.host, Some(parts.port))),
    );
    for host in &targets.hosts {
        let name = host.name.as_str();
        let is_of_host = |service: &&String| {
            let target = service
                .split_once("://")
                .map_or(service.as_str(), |(_, rest)| rest);
            target.split_once(':').map_or(target, |(host, _)| host) == name
        };
        let is_web = |service: &String| !service.contains("://");
        let mut services: BTreeSet<String> = planned.iter().filter(is_of_host).cloned().collect();
        if services
            .iter()
            .any(|service| is_web(service) && errors.given_up.contains(service))
        {
            services.retain(|service| !is_web(service));
        }
        services
            .retain(|service| !untested.contains(service) && !errors.given_up.contains(service));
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
            BTreeSet::from([(ScanProtocol::Http, "CVE-2021-1000".to_owned())])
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
        assert!(script.lines().any(|line| line == "protocols=(dns ssl)"));
    }

    #[test]
    fn a_level_runs_only_its_own_templates() {
        let bundle = tempfile::tempdir().unwrap();
        for (directory, id, severity, tags) in [
            ("http/cves", "CVE-2021-1", "critical", "cve,wordpress"),
            ("http/exposures", "env-file", "medium", "exposure"),
            ("http/misconfiguration", "open-panel", "low", "misconfig"),
            ("dns", "caa-record", "info", "dns"),
            ("ssl/c2", "bad-cert", "info", "ssl"),
        ] {
            let protocol = directory.split('/').next().unwrap();
            let directory = bundle.path().join(directory);
            std::fs::create_dir_all(&directory).unwrap();
            let text = format!(
                "id: {id}\ninfo:\n  severity: {severity}\n  tags: {tags}\n{protocol}:\n  - raw:\n# digest: 00\n"
            );
            std::fs::write(directory.join(format!("{id}.yaml")), text).unwrap();
        }
        let ids = |profile: &ScanProfile| {
            runnable_templates(bundle.path(), profile)
                .into_iter()
                .map(|(_, id)| id)
                .collect::<Vec<_>>()
        };
        let level = ScanProfile::of_level;
        assert_eq!(ids(&level(ScanLevel::Light)), ["env-file"]);
        assert_eq!(ids(&level(ScanLevel::Standard)), ["CVE-2021-1", "env-file"]);
        assert_eq!(
            ids(&level(ScanLevel::Maximum)),
            [
                "CVE-2021-1",
                "env-file",
                "open-panel",
                "caa-record",
                "bad-cert"
            ]
        );
        let only_dns = ScanProfile::parse("custom", &["dns"], &[], &[], None).unwrap();
        assert_eq!(ids(&only_dns), ["caa-record"]);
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
