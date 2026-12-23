//! Transport and security-header checks over `http` facts keyed `<scheme>:<port>`.

use crate::CheckFinding;
use crate::facts::{AssetFacts, text};
use limes_core::finding::Confidence;
use serde_json::{Map, Value, json};

struct Service<'a> {
    key: &'a str,
    is_https: bool,
    value: &'a Value,
}

pub(crate) fn check(asset: &AssetFacts) -> Vec<CheckFinding> {
    let services: Vec<Service<'_>> = asset
        .of_kind("http")
        .filter_map(|fact| {
            let (scheme, port) = fact.key.split_once(':')?;
            port.parse::<u16>().ok()?;
            let is_https = match scheme {
                "https" => true,
                "http" => false,
                _ => return None,
            };
            Some(Service {
                key: &fact.key,
                is_https,
                value: &fact.value,
            })
        })
        .collect();
    let mut findings = Vec::new();
    let has_https = services.iter().any(|service| service.is_https);
    for service in services
        .iter()
        .filter(|service| !service.is_https && answered(service))
    {
        if !has_https {
            // A redirect to HTTPS that was never reached may be a failed probe rather than a missing service.
            let confidence = if redirects_to_https(service.value) {
                Confidence::Unverified
            } else {
                Confidence::Verified
            };
            findings.push(CheckFinding::new(
                "web.https_missing",
                service.key,
                confidence,
                json!({}),
            ));
        } else if !redirects_to_https(service.value) {
            findings.push(CheckFinding::new(
                "web.http_no_redirect",
                service.key,
                Confidence::Verified,
                json!({ "location": text(service.value, "redirect_location") }),
            ));
        }
    }
    for service in services
        .iter()
        .filter(|service| service.is_https && answered(service))
    {
        if let Some(headers) = service.value.get("headers").and_then(Value::as_object) {
            header_checks(service.key, headers, &mut findings);
        }
    }
    findings
}

fn answered(service: &Service<'_>) -> bool {
    service.value.get("status").is_some_and(Value::is_number)
}

fn redirects_to_https(value: &Value) -> bool {
    text(value, "redirect_location")
        .is_some_and(|location| location.trim().to_ascii_lowercase().starts_with("https://"))
}

fn header_checks(location: &str, headers: &Map<String, Value>, findings: &mut Vec<CheckFinding>) {
    let header = |name: &str| {
        headers
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .and_then(|(_, value)| value.as_str())
    };
    let mut missing = |id: &'static str| {
        findings.push(CheckFinding::new(
            id,
            location,
            Confidence::Verified,
            json!({}),
        ));
    };
    if header("strict-transport-security").is_none() {
        missing("web.hsts_missing");
    }
    if header("content-security-policy").is_none() {
        missing("web.csp_missing");
    }
    let framing_limited = header("x-frame-options").is_some()
        || header("content-security-policy")
            .is_some_and(|policy| policy.to_ascii_lowercase().contains("frame-ancestors"));
    if !framing_limited {
        missing("web.frame_options_missing");
    }
    if !header("x-content-type-options")
        .is_some_and(|value| value.trim().eq_ignore_ascii_case("nosniff"))
    {
        missing("web.content_type_options_missing");
    }
}
