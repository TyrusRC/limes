//! What the nuclei stage needs besides its invocations: which templates of the bundle really run, and what a finished
//! stage proved.

use crate::ingest::UrlParts;
use crate::plan::service_urls_of;
use crate::scope::VettedTargets;
use crate::sink::NucleiCoverage;
use limes_db::scans::StageUrl;
use limes_scanners::{NUCLEI_TEMPLATES_SUBDIRECTORY, NucleiErrors, runnable_nuclei_template_id};
use std::collections::BTreeSet;
use std::path::Path;

/// The ids of the templates that run. An unreadable directory or template is left out: what is not known to have run
/// proves nothing.
pub(crate) fn runnable_templates(bundle: &Path) -> BTreeSet<String> {
    let mut ids = BTreeSet::new();
    let mut directories = vec![bundle.join(NUCLEI_TEMPLATES_SUBDIRECTORY)];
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

/// The hosts whose every service was tested to the end, and what was proven on them. A host without a probed
/// service was not in the input and is not covered.
pub(crate) fn coverage(
    targets: &VettedTargets,
    service_urls: &[StageUrl],
    templates: BTreeSet<String>,
    errors: &NucleiErrors,
) -> (Vec<i64>, NucleiCoverage) {
    let mut coverage = NucleiCoverage {
        templates,
        failed: errors.failed.clone(),
        services: BTreeSet::new(),
    };
    let mut covered = Vec::new();
    if errors.unattributed {
        return (covered, coverage);
    }
    for host in &targets.hosts {
        let services: BTreeSet<String> =
            service_urls_of(std::slice::from_ref(&host.name), service_urls)
                .iter()
                .filter_map(|url| UrlParts::parse(url.as_str()))
                .map(|parts| format!("{}:{}", parts.host, parts.port))
                .collect();
        if !services.is_empty() && services.is_disjoint(&errors.given_up) {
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
