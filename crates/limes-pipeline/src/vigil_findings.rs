//! What is special about vigil's findings: vigil identifies them itself, findings stored before it did are carried over,
//! and a missing finding is gone only when vigil says that it tested its target to the end.

use std::collections::{BTreeMap, HashMap, HashSet};

use limes_core::finding::Source;
use limes_db::DbError;
use limes_db::findings::{self, UnkeyedFinding};
use limes_scanners::{EngineIdentity, Observation, VigilTarget, is_untested_vigil_type};
use sqlx::PgConnection;

use crate::findings_sink::{
    category_of, class_slug, host_and_port_of_location, located, severity_of, title_of,
    upsert_web_definition, web_cve,
};
use crate::sink::{FindingBatch, VigilCoverage};

const TOOL: &str = "vigil";
const DEFINITION_PREFIX: &str = "vigil:";
const PARAMETER_MARK: &str = "#param=";
/// Classes whose parameter names something the whole site shares (a header, a cookie). vigil reports them once per
/// origin, on whichever page shows them first.
const ORIGIN_WIDE_CLASSES: [&str; 5] = [
    "cookie-session-misconfiguration",
    "missing-security-header",
    "insecure-security-header",
    "information-disclosure-header",
    "insecure-randomness-token",
];

/// What takes the place of the location in the identity of a finding that vigil identified.
pub(crate) fn key_of(engine: &EngineIdentity) -> String {
    format!("{TOOL}/{}", engine.fingerprint)
}

/// Sums up what the targets of a stage prove.
pub(crate) fn coverage(targets: &[VigilTarget]) -> VigilCoverage {
    let mut services = BTreeMap::new();
    let mut pages = BTreeMap::new();
    for target in targets {
        let Some(page) = located(Source::Vigil, &target.url, None) else {
            continue;
        };
        if let Some(service) = service_of(&page) {
            *services.entry(service).or_insert(true) &= target.is_complete;
        }
        *pages.entry(page).or_insert(true) &= target.is_complete;
    }
    VigilCoverage {
        services,
        pages: pages
            .into_iter()
            .filter_map(|(page, is_complete)| is_complete.then_some(page))
            .collect(),
    }
}

/// `host:port` of a URL, or the location of a CVE, which has that form already.
fn service_of(location: &str) -> Option<String> {
    if !location.contains("://") {
        return Some(location.to_owned());
    }
    host_and_port_of_location(location).map(|(host, port)| format!("{host}:{port}"))
}

impl VigilCoverage {
    /// Whether any target on the host was completed.
    pub(crate) fn tested_any_of(&self, host: &str) -> bool {
        self.pages.iter().any(|page| {
            host_and_port_of_location(page).is_some_and(|(page_host, _)| page_host == host)
        })
    }

    fn tested_all_of(&self, host: &str) -> bool {
        let mut services = self
            .services
            .iter()
            .filter(|(service, _)| {
                service
                    .rsplit_once(':')
                    .is_some_and(|(service_host, _)| service_host == host)
            })
            .peekable();
        services.peek().is_some() && services.all(|(_, is_complete)| *is_complete)
    }

    /// Whether not reporting a finding of this class at this location means that it is gone: its page was completed
    /// (for the parameter of one page), or everything on its service (for the rest, which any page can show).
    fn proves_gone(&self, class: &str, location: &str) -> bool {
        let page = location
            .split_once(PARAMETER_MARK)
            .filter(|_| !ORIGIN_WIDE_CLASSES.contains(&class));
        page.is_some_and(|(page, _)| self.pages.contains(page))
            || service_of(location)
                .is_some_and(|service| self.services.get(&service).copied().unwrap_or(false))
    }
}

/// Whether the stage tested all it was given on this asset, so its categories count as assessed.
pub(crate) fn is_fully_tested(
    batch: &FindingBatch,
    assets: &HashMap<String, i64>,
    asset_id: i64,
) -> bool {
    batch.vigil.as_ref().is_some_and(|coverage| {
        assets
            .iter()
            .any(|(name, id)| *id == asset_id && coverage.tested_all_of(name))
    })
}

/// Open findings of an asset that vigil reported and this stage did not prove gone: their target was not completed, or
/// their detector does not run any more. They stay as they are.
pub(crate) async fn unproven(
    transaction: &mut PgConnection,
    batch: &FindingBatch,
    asset_id: i64,
) -> Result<Vec<[u8; 32]>, DbError> {
    let open = findings::open_tool_findings(transaction, batch.project_id, asset_id, TOOL).await?;
    Ok(open
        .into_iter()
        .filter(|found| {
            // A shared CVE definition does not say which detector reported it; the title does.
            let class = found.definition_id.strip_prefix(DEFINITION_PREFIX);
            let is_untested = match class {
                Some(class) => is_untested_vigil_type(class),
                None => found
                    .report_title
                    .as_deref()
                    .is_some_and(is_untested_vigil_type),
            };
            let is_gone = batch.vigil.as_ref().is_some_and(|coverage| {
                coverage.proves_gone(class.unwrap_or_default(), &found.location)
            });
            is_untested || !is_gone
        })
        .map(|found| found.fingerprint)
        .collect())
}

/// A reported finding, reduced to what recognises its stored form.
struct Reported<'a> {
    asset_id: i64,
    severity: limes_core::finding::Severity,
    class: String,
    key: String,
    label: &'a str,
    title: &'a str,
    evidence: &'a str,
    /// Without the parameter: that is how findings used to be located.
    location: String,
    parameter: Option<&'a str>,
}

/// What a stored finding and the reported one have in common beyond type and coverage, surest match first.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Match {
    Evidence,
    Title,
    Place,
}

impl Reported<'_> {
    fn definition_id(&self) -> String {
        format!("{DEFINITION_PREFIX}{}", self.class)
    }

    /// Definitions used to be named after the display text, which can carry the technique that hit in parentheses:
    /// `SQL Injection (Error-Based)` was `vigil:sql_injection__error-based_`.
    fn is_same_type(&self, definition_id: &str) -> bool {
        let Some(stored) = definition_id.strip_prefix(DEFINITION_PREFIX) else {
            return false;
        };
        let base = class_slug(self.label.split('(').next().unwrap_or_default());
        stored == class_slug(self.label)
            || stored == base
            || stored
                .strip_prefix(base.as_str())
                .is_some_and(|rest| rest.starts_with("__"))
    }

    /// Whether vigil's identity of the finding covers this location: its page for a parameter, else its origin.
    fn covers(&self, location: &str) -> bool {
        let is_page_bound =
            self.parameter.is_some() && !ORIGIN_WIDE_CLASSES.contains(&&*self.class);
        if location == self.location {
            return true;
        }
        if !is_page_bound {
            return origin_of(location) == origin_of(&self.location);
        }
        let (page, keys) = location.split_once('?').unwrap_or((location, ""));
        page == self.location.split('?').next().unwrap_or_default()
            && keys.split('&').any(|key| Some(key) == self.parameter)
    }

    fn matches(&self, stored: &UnkeyedFinding) -> Option<Match> {
        if !self.is_same_type(&stored.definition_id) || !self.covers(&stored.location) {
            return None;
        }
        if stored.title != self.title {
            return (stored.location == self.location).then_some(Match::Place);
        }
        Some(if stored.evidence == self.evidence {
            Match::Evidence
        } else {
            Match::Title
        })
    }
}

/// `scheme://host[:port]` of a normalised location.
fn origin_of(location: &str) -> &str {
    let start = location.find("://").map_or(0, |at| at + 3);
    let end = location[start..]
        .find(['/', '?', '#'])
        .map_or(location.len(), |at| start + at);
    &location[..end]
}

/// Carries findings over that were stored before vigil identified them: each gets the identity of the reported finding
/// it is, so it is neither listed twice nor closed. One it reports as part of another is dropped.
pub(crate) async fn adopt_stored(
    transaction: &mut PgConnection,
    batch: &FindingBatch,
    assets: &HashMap<String, i64>,
) -> Result<(), DbError> {
    let mut by_asset: BTreeMap<i64, Vec<Reported<'_>>> = BTreeMap::new();
    for reported in batch
        .observations
        .iter()
        .filter_map(|observation| reported(observation, assets))
    {
        by_asset
            .entry(reported.asset_id)
            .or_default()
            .push(reported);
    }
    for (asset_id, reported) in by_asset {
        let mut stored =
            findings::unkeyed_findings(transaction, batch.project_id, asset_id, Source::Vigil)
                .await?;
        if stored.is_empty() {
            continue;
        }
        let mut known = HashSet::new();
        for finding in &reported {
            let fingerprint =
                limes_core::finding::fingerprint(asset_id, &finding.definition_id(), &finding.key);
            if findings::evidence_by_fingerprint(transaction, batch.project_id, &fingerprint)
                .await?
                .is_some()
            {
                known.insert(finding.key.clone());
            }
        }
        for wanted in [Match::Evidence, Match::Title, Match::Place] {
            for finding in &reported {
                if known.contains(&finding.key) {
                    continue;
                }
                let candidate = |same_place: bool| {
                    stored.iter().position(|old| {
                        finding.matches(old).is_some_and(|found| found <= wanted)
                            && (!same_place || old.location == finding.location)
                    })
                };
                let Some(position) = candidate(true).or_else(|| candidate(false)) else {
                    continue;
                };
                let old = stored.remove(position);
                let definition_id = finding.definition_id();
                upsert_web_definition(
                    transaction,
                    &definition_id,
                    Source::Vigil,
                    category_of(&finding.class),
                    &title_of(&finding.class),
                    finding.severity,
                )
                .await?;
                findings::rekey_finding(
                    transaction,
                    batch.project_id,
                    old.id,
                    asset_id,
                    &definition_id,
                    &finding.key,
                )
                .await?;
                known.insert(finding.key.clone());
            }
        }
        let merged: Vec<i64> = stored
            .iter()
            .filter(|old| {
                old.is_open
                    && reported.iter().any(|finding| {
                        finding
                            .matches(old)
                            .is_some_and(|found| found <= Match::Title)
                    })
            })
            .map(|old| old.id)
            .collect();
        findings::drop_merged_findings(transaction, batch.project_id, &merged).await?;
    }
    Ok(())
}

fn reported<'a>(
    observation: &'a Observation,
    assets: &HashMap<String, i64>,
) -> Option<Reported<'a>> {
    let Observation::Finding {
        id,
        class,
        severity,
        title,
        url,
        evidence,
        cves,
        engine: Some(engine),
        ..
    } = observation
    else {
        return None;
    };
    if web_cve(Source::Vigil, id, class, cves).is_some() {
        return None;
    }
    let location = located(Source::Vigil, url, None)?;
    let (host, _) = host_and_port_of_location(&location)?;
    Some(Reported {
        asset_id: *assets.get(host)?,
        severity: severity_of(*severity),
        class: class_slug(class),
        key: key_of(engine),
        label: &engine.label,
        title,
        evidence,
        parameter: engine.parameter.as_deref(),
        location,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn target(url: &str, is_complete: bool) -> VigilTarget {
        VigilTarget {
            url: url.to_owned(),
            is_complete,
        }
    }

    #[test]
    fn only_completed_targets_prove_a_finding_gone() {
        let coverage = coverage(&[
            target("https://a.example.com/x?id=1", true),
            target("https://a.example.com/y", false),
            target("https://a.example.com:8443/", true),
        ]);
        let gone = |class: &str, location: &str| coverage.proves_gone(class, location);
        assert!(gone("sql-injection", "https://a.example.com/x?id#param=id"));
        assert!(!gone("sql-injection", "https://a.example.com/y#param=id"));
        // One page of the service was cut short, and it could have shown a site-wide issue.
        assert!(!gone(
            "missing-security-header",
            "https://a.example.com/x?id#param=X-Frame-Options"
        ));
        assert!(!gone("missing-https", "https://a.example.com/x?id"));
        assert!(gone("missing-https", "https://a.example.com:8443/"));
        assert!(gone("", "a.example.com:8443"));
        assert!(!gone("", "a.example.com:443"));
        assert!(!gone("missing-https", "https://never-given.example.com/"));
        assert!(coverage.tested_any_of("a.example.com"));
        assert!(!coverage.tested_all_of("a.example.com"));
        assert!(
            !coverage.tested_all_of("b.example.com") && !coverage.tested_any_of("b.example.com")
        );
    }

    #[test]
    fn stored_findings_are_recognised_by_type_and_place() {
        let reported = Reported {
            asset_id: 1,
            severity: limes_core::finding::Severity::High,
            class: "sql-injection".to_owned(),
            key: "vigil/ab".to_owned(),
            label: "SQL Injection (Error-Based)",
            title: "SQL Injection",
            evidence: "e",
            location: "https://a.example.com/x?id".to_owned(),
            parameter: Some("id"),
        };
        let stored = |definition: &str, location: &str, title: &str| UnkeyedFinding {
            id: 1,
            definition_id: definition.to_owned(),
            location: location.to_owned(),
            is_open: true,
            title: title.to_owned(),
            evidence: String::new(),
        };
        let place = "https://a.example.com/x?id";
        for (definition, location, title, expected) in [
            (
                "vigil:sql_injection__error-based_",
                place,
                "SQL Injection",
                Some(Match::Title),
            ),
            (
                "vigil:sql_injection__union-based_",
                place,
                "SQL Injection",
                Some(Match::Title),
            ),
            (
                "vigil:sql_injection",
                "https://a.example.com/x?b&id",
                "SQL Injection",
                Some(Match::Title),
            ),
            ("vigil:sql_injection", place, "other", Some(Match::Place)),
            (
                "vigil:sql_injection",
                "https://a.example.com/x?b",
                "SQL Injection",
                None,
            ),
            (
                "vigil:sql_injection",
                "https://a.example.com/y?id",
                "SQL Injection",
                None,
            ),
            ("vigil:sql_injection_x", place, "SQL Injection", None),
            ("vigil:nosql_injection", place, "SQL Injection", None),
        ] {
            assert_eq!(
                reported.matches(&stored(definition, location, title)),
                expected,
                "{definition} {location}"
            );
        }
    }
}
