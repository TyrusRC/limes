//! Mail, zone and dangling-name checks over `dns` facts.

use crate::facts::{AssetFacts, text, texts};
use crate::{CheckFinding, takeover};
use limes_core::finding::Confidence;
use serde_json::{Value, json};

const EMAIL_LOCATION: &str = "email";
const CNAME_LOCATION: &str = "cname";

pub(crate) fn check(asset: &AssetFacts) -> Vec<CheckFinding> {
    let mut findings = Vec::new();
    if let Some(email) = asset.get("dns", "email") {
        email_checks(email, &mut findings);
    }
    if let Some(cname) = asset.get("dns", "cname_target") {
        dangling_cname(cname, &mut findings);
        unclaimed_cname(cname, asset.get("dns", "takeover_probe"), &mut findings);
    }
    if let Some(references) = asset.get("dns", "dangling_references") {
        dangling_references(references, &mut findings);
    }
    if let Some(zone) = asset.get("dns", "zone") {
        zone_checks(zone, &mut findings);
    }
    findings
}

fn email_checks(email: &Value, findings: &mut Vec<CheckFinding>) {
    // A key that is absent means "not collected"; an explicit null means "looked and found none".
    if let Some(spf) = email.get("spf") {
        match spf.as_str().filter(|record| is_spf(record)) {
            None => findings.push(CheckFinding::new(
                "email.spf_missing",
                EMAIL_LOCATION,
                Confidence::Likely,
                json!({}),
            )),
            Some(record) if spf_allows_anyone(record) => findings.push(CheckFinding::new(
                "email.spf_permissive",
                EMAIL_LOCATION,
                Confidence::Verified,
                json!({ "spf": record }),
            )),
            Some(_) => {}
        }
    }
    if let Some(dmarc) = email.get("dmarc") {
        match dmarc.as_str().filter(|record| is_dmarc(record)) {
            None => findings.push(CheckFinding::new(
                "email.dmarc_missing",
                EMAIL_LOCATION,
                Confidence::Likely,
                json!({}),
            )),
            // An inherited record is reported on the root itself; here only its own subdomain policy counts.
            Some(record)
                if dmarc_tag(
                    record,
                    if email.get("dmarc_from").is_some() {
                        "sp"
                    } else {
                        "p"
                    },
                )
                .as_deref()
                    == Some("none") =>
            {
                findings.push(CheckFinding::new(
                    "email.dmarc_none",
                    EMAIL_LOCATION,
                    Confidence::Verified,
                    json!({ "dmarc": record }),
                ))
            }
            Some(_) => {}
        }
    }
}

fn is_spf(record: &str) -> bool {
    record.trim().to_ascii_lowercase().starts_with("v=spf1")
}

fn is_dmarc(record: &str) -> bool {
    record.trim().to_ascii_lowercase().starts_with("v=dmarc1")
}

/// The last `all` mechanism decides: `-all` and `~all` restrict, `+all`, `?all` and a bare `all` do not.
fn spf_allows_anyone(record: &str) -> bool {
    let record = record.to_ascii_lowercase();
    let qualifier = record
        .split_whitespace()
        .filter_map(|term| match term.strip_prefix(['+', '-', '~', '?']) {
            Some("all") => term.chars().next(),
            _ if term == "all" => Some('+'),
            _ => None,
        })
        .next_back();
    matches!(qualifier, Some('+' | '?'))
}

fn dmarc_tag(record: &str, wanted: &str) -> Option<String> {
    record.split(';').find_map(|tag| {
        let (name, value) = tag.split_once('=')?;
        (name.trim().eq_ignore_ascii_case(wanted)).then(|| value.trim().to_ascii_lowercase())
    })
}

fn zone_checks(zone: &Value, findings: &mut Vec<CheckFinding>) {
    for (field, definition) in [("caa", "dns.caa_missing"), ("ds", "dns.dnssec_missing")] {
        if zone.get(field).and_then(Value::as_bool) == Some(false) {
            findings.push(CheckFinding::new(
                definition,
                field,
                Confidence::Verified,
                json!({}),
            ));
        }
    }
}

/// A CNAME that still resolves, to a provider that answers "nothing here". The probe must be of the target the
/// CNAME has now; an older answer says nothing about a record that was since changed.
fn unclaimed_cname(cname: &Value, probe: Option<&Value>, findings: &mut Vec<CheckFinding>) {
    let (Some(target), Some(probe)) = (text(cname, "target"), probe) else {
        return;
    };
    let unclaimed = probe.get("unclaimed").and_then(Value::as_bool) == Some(true);
    let resolves = cname.get("nxdomain").and_then(Value::as_bool) == Some(false);
    if !(unclaimed && resolves && text(probe, "target") == Some(target)) {
        return;
    }
    if let Some(provider) = takeover::provider_for(target) {
        findings.push(CheckFinding::new(
            "dns.takeover_candidate",
            CNAME_LOCATION,
            Confidence::Likely,
            json!({ "target": target, "provider": provider, "status": probe.get("status") }),
        ));
    }
}

/// NS, MX and SPF `include` names that do not exist.
fn dangling_references(references: &Value, findings: &mut Vec<CheckFinding>) {
    for (field, definition, location) in [
        ("ns", "dns.dangling_ns", "ns"),
        ("mx", "dns.dangling_mx", "mx"),
        ("spf_include", "dns.dangling_spf_include", "spf"),
    ] {
        let names = texts(references, field);
        if !names.is_empty() {
            findings.push(CheckFinding::new(
                definition,
                location,
                Confidence::Verified,
                json!({ "names": names }),
            ));
        }
    }
}

fn dangling_cname(cname: &Value, findings: &mut Vec<CheckFinding>) {
    let Some(target) = text(cname, "target") else {
        return;
    };
    if cname.get("nxdomain").and_then(Value::as_bool) != Some(true) {
        return;
    }
    match takeover::provider_for(target) {
        Some(provider) => findings.push(CheckFinding::new(
            "dns.takeover_candidate",
            CNAME_LOCATION,
            Confidence::Likely,
            json!({ "target": target, "provider": provider }),
        )),
        None => findings.push(CheckFinding::new(
            "dns.dangling_cname",
            CNAME_LOCATION,
            Confidence::Verified,
            json!({ "target": target }),
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unclaimed(target_now: &str, probed: &str, nxdomain: bool) -> usize {
        let cname = json!({ "target": target_now, "nxdomain": nxdomain });
        let probe = json!({ "target": probed, "unclaimed": true });
        let mut findings = Vec::new();
        unclaimed_cname(&cname, Some(&probe), &mut findings);
        findings.len()
    }

    #[test]
    fn a_probe_counts_only_for_the_target_the_record_has_now() {
        assert_eq!(unclaimed("a.github.io", "a.github.io", false), 1);
        assert_eq!(unclaimed("b.github.io", "a.github.io", false), 0);
        // NXDOMAIN is already a finding of its own.
        assert_eq!(unclaimed("a.github.io", "a.github.io", true), 0);
    }
}
