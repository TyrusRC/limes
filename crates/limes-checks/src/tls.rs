//! Certificate and protocol checks over `tls` facts.

use crate::CheckFinding;
use crate::facts::{AssetFacts, text, texts};
use crate::time::parse_rfc3339;
use limes_core::finding::Confidence;
use serde_json::{Value, json};

const EXPIRY_WINDOW_SECONDS: i64 = 30 * 86_400;
const WEAK_PROTOCOLS: &[&str] = &[
    "sslv2", "sslv3", "ssl2", "ssl3", "tlsv1", "tls1", "tlsv10", "tls10", "tlsv11", "tls11",
];

pub(crate) fn check(asset: &AssetFacts) -> Vec<CheckFinding> {
    let mut findings = Vec::new();
    for fact in asset.of_kind("tls") {
        let location = format!("tcp:{}", fact.key);
        certificate_dates(asset, &fact.value, &location, &mut findings);
        weak_protocol(&fact.value, &location, &mut findings);
        self_signed(&fact.value, &location, &mut findings);
        hostname(asset, &fact.value, &location, &mut findings);
    }
    findings
}

fn certificate_dates(
    asset: &AssetFacts,
    value: &Value,
    location: &str,
    findings: &mut Vec<CheckFinding>,
) {
    let Some(not_after) = text(value, "not_after") else {
        return;
    };
    let Some(expires) = parse_rfc3339(not_after) else {
        return;
    };
    let evidence = json!({ "not_after": not_after });
    if expires <= asset.now_unix {
        findings.push(CheckFinding::new(
            "tls.expired_cert",
            location,
            Confidence::Verified,
            evidence,
        ));
    } else if expires.saturating_sub(asset.now_unix) <= EXPIRY_WINDOW_SECONDS {
        findings.push(CheckFinding::new(
            "tls.expiring_cert",
            location,
            Confidence::Verified,
            evidence,
        ));
    }
}

fn weak_protocol(value: &Value, location: &str, findings: &mut Vec<CheckFinding>) {
    let mut offered = texts(value, "protocols");
    offered.extend(text(value, "protocol"));
    let weak: Vec<&str> = offered
        .into_iter()
        .filter(|name| is_weak_protocol(name))
        .collect();
    if !weak.is_empty() {
        findings.push(CheckFinding::new(
            "tls.weak_protocol",
            location,
            Confidence::Verified,
            json!({ "accepted": weak }),
        ));
    }
}

fn is_weak_protocol(name: &str) -> bool {
    let normalised: String = name
        .chars()
        .filter(char::is_ascii_alphanumeric)
        .map(|c| c.to_ascii_lowercase())
        .collect();
    WEAK_PROTOCOLS.contains(&normalised.as_str())
}

fn self_signed(value: &Value, location: &str, findings: &mut Vec<CheckFinding>) {
    let explicit = value.get("self_signed").and_then(Value::as_bool);
    let issuer = text(value, "issuer_cn");
    let subject = text(value, "subject_cn");
    let same_name = matches!((issuer, subject), (Some(issuer), Some(subject))
        if !issuer.is_empty() && issuer.eq_ignore_ascii_case(subject));
    if explicit == Some(true) || (explicit.is_none() && same_name) {
        findings.push(CheckFinding::new(
            "tls.self_signed_cert",
            location,
            Confidence::Likely,
            json!({ "issuer_cn": issuer, "subject_cn": subject }),
        ));
    }
}

fn hostname(asset: &AssetFacts, value: &Value, location: &str, findings: &mut Vec<CheckFinding>) {
    let mut names = texts(value, "sans");
    names.extend(text(value, "subject_cn"));
    if names.is_empty() {
        return;
    }
    let host = asset.hostname.to_ascii_lowercase();
    if !names.iter().any(|name| name_covers(name, &host)) {
        findings.push(CheckFinding::new(
            "tls.hostname_mismatch",
            location,
            Confidence::Likely,
            json!({ "hostname": host, "names": names }),
        ));
    }
}

/// An exact match, or a `*.` wildcard standing for exactly one label.
fn name_covers(name: &str, host: &str) -> bool {
    let name = name.trim().trim_end_matches('.').to_ascii_lowercase();
    match name.strip_prefix("*.") {
        Some(suffix) => host
            .split_once('.')
            .is_some_and(|(label, rest)| !label.is_empty() && rest == suffix),
        None => name == host,
    }
}
