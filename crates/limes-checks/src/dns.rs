//! SPF, DMARC and dangling-CNAME checks over `dns` facts. Mail checks only apply to a name that receives mail.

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
    }
    findings
}

fn email_checks(email: &Value, findings: &mut Vec<CheckFinding>) {
    if texts(email, "mx").is_empty() {
        return;
    }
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
            Some(record) if dmarc_policy(record).as_deref() == Some("none") => {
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

fn dmarc_policy(record: &str) -> Option<String> {
    record.split(';').find_map(|tag| {
        let (name, value) = tag.split_once('=')?;
        (name.trim().eq_ignore_ascii_case("p")).then(|| value.trim().to_ascii_lowercase())
    })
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
