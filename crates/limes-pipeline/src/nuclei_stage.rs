//! What the nuclei stage needs besides its invocations: which templates of the bundle really run, and what a finished
//! stage proved.

use crate::ingest::UrlParts;
use crate::plan::ServiceBatch;
use crate::runner::Env;
use crate::scope::{self, ScopeRefusal, VettedHost};
use crate::sink::{NucleiCoverage, service_key};
use crate::stage::Stage;
use limes_core::scan_level::{ScanLevel, ScanProfile, ScanProtocol};
use limes_db::scans::StageUrl;
use limes_net::Resolve;
use limes_scanners::{
    NUCLEI_TEMPLATE_SUBDIRECTORIES, NucleiErrors, NucleiTemplate, runnable_nuclei_template,
};
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::path::Path;

const LIGHT_DIRECTORIES: [&str; 2] = ["http/exposures", "http/technologies"];
/// Every vetted part of the bundle. Default logins, fuzzing, credential stuffing and checks that send tokens or names
/// to third parties are not among them.
const ALL_DIRECTORIES: [&str; 11] = [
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
    CUSTOM_DIRECTORY,
];
/// The project's own signed templates. They run only when the certificate that verifies them is in the bundle:
/// without it nuclei skips them as unsigned, and they would prove nothing.
const CUSTOM_DIRECTORY: &str = "custom";
/// Inside the bundle.
pub(crate) const USER_CERTIFICATE: &str = "nuclei-user.crt";
/// One folder per port inside it, with the network templates that declare that port.
pub(crate) const NETWORK_DIRECTORY: &str = "network";
/// The reviewed templates that wait for a callback, run by a pass of their own.
pub(crate) const OOB_DIRECTORY: &str = "oob";
/// Written by the image build once every other such template is gone (scripts/oob-templates.sh).
pub(crate) const OOB_REVIEWED: &str = ".oob-reviewed";

/// The parts of the bundle a level runs for a protocol.
pub(crate) fn template_directories(
    level: ScanLevel,
    protocol: ScanProtocol,
) -> &'static [&'static str] {
    match (protocol, level) {
        (ScanProtocol::Dns, _) => &["dns"],
        (ScanProtocol::Ssl, _) => &["ssl"],
        (ScanProtocol::Tcp, _) => &[NETWORK_DIRECTORY],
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

/// The templates a run of this profile runs.
#[derive(Debug, Default)]
pub(crate) struct Templates {
    /// Each id with its protocol.
    pub ids: BTreeSet<(ScanProtocol, String)>,
    /// The ports that have a selected network template.
    pub tcp_ports: BTreeSet<u16>,
    /// The `ssl` ids that ask for a TLS version or cipher suite.
    constrained: BTreeSet<String>,
    /// The ids of templates whose file is named differently: the error log names the file.
    ids_of_stem: BTreeMap<String, BTreeSet<String>>,
}

/// The templates a run of this profile runs. An unreadable directory or template is left out: what is not known to
/// have run proves nothing, and only these can close a finding.
pub(crate) fn runnable_templates(bundle: &Path, profile: &ScanProfile) -> Templates {
    let mut templates = Templates::default();
    for protocol in profile.run_protocols() {
        let mut directories: Vec<_> = template_directories(profile.level, protocol)
            .iter()
            .filter(|part| **part != CUSTOM_DIRECTORY || bundle.join(USER_CERTIFICATE).is_file())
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
                        let Some(found) = std::fs::read_to_string(&path)
                            .ok()
                            .and_then(|text| runnable_nuclei_template(&text, protocol.as_str()))
                            .filter(|found| is_selected(profile, found))
                        else {
                            continue;
                        };
                        let Some(stem) = path.file_stem().and_then(|stem| stem.to_str()) else {
                            continue;
                        };
                        if stem != found.id {
                            templates
                                .ids_of_stem
                                .entry(stem.to_owned())
                                .or_default()
                                .insert(found.id.clone());
                        }
                        if protocol == ScanProtocol::Ssl && found.constrains_handshake {
                            templates.constrained.insert(found.id.clone());
                        }
                        if protocol == ScanProtocol::Tcp
                            && let Some(port) = port_of_folder(&directory)
                        {
                            templates.tcp_ports.insert(port);
                        }
                        templates.ids.insert((protocol, found.id));
                    }
                    _ => {}
                }
            }
        }
    }
    templates
}

/// The port a folder of network templates is for.
pub(crate) fn port_of_folder(folder: &Path) -> Option<u16> {
    folder.file_name()?.to_str()?.parse().ok()
}

/// The failed (target, template id) pairs that prove nothing.
///
/// nuclei logs a server's TLS refusal like a dial error or a timeout ("could not connect to host"), so it is told
/// apart by what else the target answered: when every `ssl` template that asks for no version or cipher got through,
/// a failed probe for one is the server's answer (for example, the old version is now switched off).
fn failed_requests(templates: &Templates, errors: &NucleiErrors) -> BTreeSet<(String, String)> {
    let mut failed = errors.failed.clone();
    for (service, name) in &errors.failed {
        for id in templates.ids_of_stem.get(name).into_iter().flatten() {
            failed.insert((service.clone(), id.clone()));
        }
    }
    let unconstrained: BTreeSet<&str> = templates
        .ids
        .iter()
        .filter(|(protocol, id)| {
            *protocol == ScanProtocol::Ssl && !templates.constrained.contains(id)
        })
        .map(|(_, id)| id.as_str())
        .collect();
    if unconstrained.is_empty() {
        return failed;
    }
    let unanswered: BTreeSet<String> = failed
        .iter()
        .filter(|(_, id)| unconstrained.contains(id.as_str()))
        .map(|(service, _)| service.clone())
        .collect();
    failed.retain(|(service, id)| {
        !service.starts_with("ssl://")
            || unanswered.contains(service)
            || !templates.constrained.contains(id)
    });
    failed
}

/// The host and port a line of a target list is about.
fn target_of(protocol: ScanProtocol, line: &str) -> Option<(String, Option<u16>)> {
    match protocol {
        ScanProtocol::Http => UrlParts::parse(line).map(|parts| (parts.host, Some(parts.port))),
        ScanProtocol::Dns => Some((line.to_owned(), None)),
        ScanProtocol::Ssl | ScanProtocol::Tcp => line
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
    // dns templates only ask the resolvers, so their names need no address.
    let vetted = if batch.protocol == ScanProtocol::Dns {
        scope::dns_targets(&env.pool, &env.resolver, project_id, root_asset_id)
            .await?
            .hosts
    } else {
        scope::reauthorise(
            &env.pool,
            &env.resolver,
            project_id,
            root_asset_id,
            Stage::Nuclei,
            &names,
        )
        .await?
    };
    let (allowed, refused): (Vec<String>, Vec<String>) =
        batch.services.iter().cloned().partition(|line| {
            host_of(line)
                .is_some_and(|host| vetted.iter().any(|found| found.name.to_string() == host))
        });
    let refused = service_keys(batch.protocol, &refused);
    Ok((allowed, refused))
}

/// The hosts with a target that was tested to the end, and what was proven on them. `planned` is what the stage set out
/// to ask. Services in `untested` (their batch did not finish or its error log is unusable) and web services that
/// refuse the scanner prove nothing, and neither does a target nuclei gave up on; a host it gave up on as a web server
/// has none of its web services covered.
pub(crate) fn coverage(
    hosts: &[VettedHost],
    planned: &BTreeSet<String>,
    service_urls: &[StageUrl],
    templates: Templates,
    errors: &NucleiErrors,
    mut untested: BTreeSet<String>,
) -> (Vec<i64>, NucleiCoverage) {
    let mut coverage = NucleiCoverage {
        failed: failed_requests(&templates, errors),
        templates: templates.ids,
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
    for host in hosts {
        let name = host.name.to_string();
        let is_of_host = |service: &&String| {
            let target = service
                .split_once("://")
                .map_or(service.as_str(), |(_, rest)| rest);
            target.split_once(':').map_or(target, |(host, _)| host) == name.as_str()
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
        let found = runnable_templates(bundle.path(), &ScanProfile::default());
        assert_eq!(
            found.ids,
            ["CVE-2021-1000", "CVE-2021-9999"]
                .map(|id| (ScanProtocol::Http, id.to_owned()))
                .into()
        );
        let errors = NucleiErrors {
            failed: [("a:80".to_owned(), "CVE-2021-1001".to_owned())].into(),
            ..NucleiErrors::default()
        };
        assert!(
            failed_requests(&found, &errors)
                .contains(&("a:80".to_owned(), "CVE-2021-9999".to_owned()))
        );
        let missing = bundle.path().join("missing");
        assert!(
            runnable_templates(&missing, &ScanProfile::default())
                .ids
                .is_empty()
        );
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
        assert_eq!(
            fetched,
            ALL_DIRECTORIES[..ALL_DIRECTORIES.len() - 1],
            "the last one is the custom bundle"
        );
        assert!(script.contains("${bundle}/custom"));
        assert!(script.contains("${bundle}/network/${port}"));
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
            ("network/6379", "open-redis", "high", "network"),
            ("custom/exposures", "own-check", "high", "custom"),
        ] {
            let protocol = match directory.split('/').next().unwrap() {
                "network" => "tcp",
                "custom" => "http",
                other => other,
            };
            let directory = bundle.path().join(directory);
            std::fs::create_dir_all(&directory).unwrap();
            let text = format!(
                "id: {id}\ninfo:\n  severity: {severity}\n  tags: {tags}\n{protocol}:\n  - raw:\n# digest: 00\n"
            );
            std::fs::write(directory.join(format!("{id}.yaml")), text).unwrap();
        }
        let ids = |profile: &ScanProfile| {
            runnable_templates(bundle.path(), profile)
                .ids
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
                "bad-cert",
                "open-redis"
            ]
        );
        // Without the certificate nuclei would skip the custom templates, so they count for nothing.
        std::fs::write(bundle.path().join(USER_CERTIFICATE), "test").unwrap();
        assert!(ids(&level(ScanLevel::Maximum)).contains(&"own-check".to_owned()));
        assert_eq!(
            runnable_templates(bundle.path(), &level(ScanLevel::Maximum)).tcp_ports,
            [6379].into()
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

    #[test]
    fn a_refused_tls_version_is_an_answer_only_when_the_rest_got_through() {
        let bundle = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(bundle.path().join("ssl")).unwrap();
        for (id, request) in [
            ("expired", "  - address: x\n"),
            ("old-tls", "  - address: x\n    min_version: tls10\n"),
        ] {
            let text = format!("id: {id}\ninfo:\n  tags: x\nssl:\n{request}# digest: 00\n");
            std::fs::write(bundle.path().join(format!("ssl/{id}.yaml")), text).unwrap();
        }
        let found = runnable_templates(bundle.path(), &ScanProfile::of_level(ScanLevel::Maximum));
        let failed = |pairs: &[(&str, &str)]| NucleiErrors {
            failed: pairs
                .iter()
                .map(|(service, id)| (format!("ssl://{service}"), (*id).to_owned()))
                .collect(),
            ..NucleiErrors::default()
        };
        let errors = failed(&[("up:443", "old-tls")]);
        assert!(failed_requests(&found, &errors).is_empty());
        let errors = failed(&[("down:443", "old-tls"), ("down:443", "expired")]);
        assert_eq!(failed_requests(&found, &errors), errors.failed);
    }
}
