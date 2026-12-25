//! Configuration checks as pure functions over an asset's facts (plan 4.2 and 4.3): TLS, DNS and email, HTTP, and
//! exposed risky ports. Nothing here performs I/O: the caller loads the facts and stores the findings.
//!
//! A check never trusts a fact's shape. A missing or mistyped field means "unknown" and yields no finding, because
//! a gap in what we know must not look like a problem (or like a pass: coverage is decided separately, see
//! [`coverage`]).

mod autotag;
mod catalogue;
mod coverage;
mod dns;
mod evidence;
mod facts;
pub mod geo;
mod http;
mod hygiene;
pub mod page;
mod ports;
mod surface;
pub mod takeover;
mod time;
mod tls;
pub mod waf;

pub use autotag::auto_tags;
pub use catalogue::{DEFINITIONS, Definition, definition};
pub use coverage::coverage;
pub use facts::{AssetFacts, Fact};
pub use time::parse_rfc3339;

use limes_core::finding::{Confidence, Severity};
use serde_json::Value;

/// One finding a check produced. `location` is already in its normalised form (a port, a service key or a record
/// name) and `evidence` is capped.
#[derive(Debug, Clone, PartialEq)]
pub struct CheckFinding {
    pub definition_id: &'static str,
    pub location: String,
    pub severity: Severity,
    pub confidence: Confidence,
    pub evidence: Value,
}

impl CheckFinding {
    /// A finding at the definition's default severity. The id must exist in [`DEFINITIONS`]; a test enforces it
    /// for everything the checks emit.
    pub(crate) fn new(
        definition_id: &'static str,
        location: impl Into<String>,
        confidence: Confidence,
        evidence: Value,
    ) -> Self {
        let severity =
            definition(definition_id).map_or(Severity::Info, |found| found.default_severity);
        Self {
            definition_id,
            location: location.into(),
            severity,
            confidence,
            evidence: evidence::capped(&evidence),
        }
    }
}

/// `(definition_id, location)` pairs these facts cannot judge. The caller must not close a finding there merely
/// because [`evaluate`] did not report it.
pub fn unjudged(asset: &AssetFacts) -> Vec<(&'static str, String)> {
    http::unjudged(asset)
}

/// Runs every check over the asset's facts. The result is deterministic: sorted by definition and location.
pub fn evaluate(asset: &AssetFacts) -> Vec<CheckFinding> {
    let mut findings = Vec::new();
    findings.extend(tls::check(asset));
    findings.extend(dns::check(asset));
    findings.extend(http::check(asset));
    findings.extend(ports::check(asset));
    findings.extend(surface::check(asset));
    findings.sort_by(|left, right| {
        (left.definition_id, &left.location).cmp(&(right.definition_id, &right.location))
    });
    findings.dedup_by(|left, right| {
        left.definition_id == right.definition_id && left.location == right.location
    });
    findings
}

#[cfg(test)]
mod tests;
