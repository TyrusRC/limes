//! Transport and security-header checks over `http` facts keyed `<scheme>:<port>`.

use crate::CheckFinding;
use crate::facts::{AssetFacts, text};
use crate::hygiene;
use limes_core::finding::Confidence;
use serde_json::{Map, Value, json};

struct Service<'a> {
    key: &'a str,
    is_https: bool,
    value: &'a Value,
}

const HTTPS_PORT_FACT: &str = "tcp:443";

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
    // An open HTTPS port with no answer is more likely a probe that failed (rate limited, blocked, timed out) than
    // a site without HTTPS.
    let https_port_open = asset
        .of_kind("ports")
        .any(|fact| fact.key == HTTPS_PORT_FACT);
    for service in services
        .iter()
        .filter(|service| !service.is_https && answered(service))
    {
        // The probe followed a redirect and was answered over HTTPS.
        if reached_https(service.value) {
            continue;
        }
        if !has_https {
            // A redirect to HTTPS that was never reached may be a failed probe rather than a missing service.
            let confidence = if https_port_open || redirects_to_https(service.value) {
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
        } else if !redirects_to_https(service.value) && served_in_cleartext(service.value) {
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
            let csp_cut = hygiene::csp_is_cut(service.value);
            header_checks(service.key, headers, csp_cut, &mut findings);
        }
        hygiene::cookies(service.key, service.value, &mut findings);
    }
    findings
}

fn answered(service: &Service<'_>) -> bool {
    service.value.get("status").is_some_and(Value::is_number)
}

fn redirects_to_https(value: &Value) -> bool {
    is_https_url(value, "redirect_location") || reached_https(value)
}

/// Content answered over plain HTTP, or a redirect that stays there. A refusal (a WAF blocking the probe answers
/// 403 where a browser is redirected) shows neither.
fn served_in_cleartext(value: &Value) -> bool {
    let status = value.get("status").and_then(Value::as_u64).unwrap_or(0);
    (200..300).contains(&status)
        || text(value, "redirect_location").is_some_and(|location| !location.trim().is_empty())
}

/// `final_url` is where the probe ended up after following redirects.
fn reached_https(value: &Value) -> bool {
    is_https_url(value, "final_url")
}

fn is_https_url(value: &Value, field: &str) -> bool {
    text(value, field).is_some_and(|url| url.trim().to_ascii_lowercase().starts_with("https://"))
}

/// The definitions these facts can neither report nor clear, by location: a finding already open there stays open.
pub(crate) fn unjudged(asset: &AssetFacts) -> Vec<(&'static str, String)> {
    let mut held = Vec::new();
    for fact in asset.of_kind("http") {
        if !fact.key.starts_with("https:") {
            continue;
        }
        let mut hold = |id| held.push((id, fact.key.clone()));
        if hygiene::csp_is_cut(&fact.value) {
            hold("web.csp_weak");
            // `frame-ancestors` may be in the part that was cut off.
            hold("web.frame_options_missing");
        }
        // Only a successful or redirecting answer that set cookies shows how they are protected now.
        let status = fact.value.get("status").and_then(Value::as_u64);
        let proven = status.is_some_and(|status| (200..400).contains(&status))
            && fact.value.get("cookies").is_some_and(Value::is_array);
        if !proven {
            hold("web.cookie_no_secure");
            hold("web.cookie_no_httponly");
        }
    }
    held
}

fn header_checks(
    location: &str,
    headers: &Map<String, Value>,
    csp_cut: bool,
    findings: &mut Vec<CheckFinding>,
) {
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
    if !framing_limited && !csp_cut {
        missing("web.frame_options_missing");
    }
    if !header("x-content-type-options")
        .is_some_and(|value| value.trim().eq_ignore_ascii_case("nosniff"))
    {
        missing("web.content_type_options_missing");
    }
    hygiene::headers(location, header, csp_cut, findings);
}
