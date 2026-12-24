//! Headers that are present but protect little, and cookies without protective flags. Reads only what the probe
//! already captured.

use crate::CheckFinding;
use crate::facts::text;
use limes_core::finding::Confidence;
use serde_json::{Value, json};

/// 180 days: the shortest lifetime common hardening guides accept.
const MIN_HSTS_SECONDS: u64 = 15_552_000;
/// The probe cuts header values at this length (`limes-scanners`); a cut policy cannot be judged.
const CAPTURED_HEADER_CHARS: usize = 512;

/// Checks of one answered HTTPS service whose `headers` were captured.
pub(crate) fn headers<'a>(
    location: &str,
    header: impl Fn(&str) -> Option<&'a str>,
    findings: &mut Vec<CheckFinding>,
) {
    let mut report = |id: &'static str, value: &str| {
        findings.push(CheckFinding::new(
            id,
            location,
            Confidence::Verified,
            json!({ "value": value }),
        ));
    };
    if let Some(value) = header("strict-transport-security")
        && hsts_is_weak(value)
    {
        report("web.hsts_weak", value);
    }
    if let Some(value) = header("content-security-policy")
        && value.chars().count() < CAPTURED_HEADER_CHARS
        // Several policies are all enforced, so one strict one is enough.
        && value.split(',').all(allows_any_script)
    {
        report("web.csp_weak", value);
    }
    if let Some(value) = header("referrer-policy")
        && effective_referrer_policy(value).as_deref() == Some("unsafe-url")
    {
        report("web.referrer_policy_unsafe", value);
    }
}

/// Browsers read the first header only; repeated ones arrive joined with a comma.
fn hsts_is_weak(value: &str) -> bool {
    let first = value.split(',').next().unwrap_or_default();
    let max_age = first.split(';').find_map(|directive| {
        let (name, seconds) = directive.split_once('=')?;
        name.trim()
            .eq_ignore_ascii_case("max-age")
            .then(|| seconds.trim().trim_matches('"'))
    });
    match max_age {
        Some(seconds) if !seconds.is_empty() && seconds.bytes().all(|b| b.is_ascii_digit()) => {
            // Too large for u64 is certainly long enough.
            seconds
                .parse::<u64>()
                .is_ok_and(|seconds| seconds < MIN_HSTS_SECONDS)
        }
        // Without a valid max-age the browser ignores the header.
        _ => true,
    }
}

/// Whether the policy leaves injected script free to run: no directive restricts scripts, or the one that does
/// allows inline script or any host.
fn allows_any_script(policy: &str) -> bool {
    let directive = |wanted: &str| {
        policy.split(';').find_map(|directive| {
            let mut words = directive.split_ascii_whitespace();
            words
                .next()?
                .eq_ignore_ascii_case(wanted)
                .then(|| words.map(str::to_ascii_lowercase).collect::<Vec<_>>())
        })
    };
    let Some(sources) = directive("script-src").or_else(|| directive("default-src")) else {
        return true;
    };
    // With these, browsers ignore `'unsafe-inline'`; with `'strict-dynamic'` also host sources.
    let pinned = sources.iter().any(|source| {
        ["'nonce-", "'sha256-", "'sha384-", "'sha512-"]
            .iter()
            .any(|prefix| source.starts_with(prefix))
    });
    let strict_dynamic = sources.iter().any(|source| source == "'strict-dynamic'");
    let inline = !pinned && !strict_dynamic && sources.iter().any(|s| s == "'unsafe-inline'");
    let any_host = !strict_dynamic
        && sources
            .iter()
            .any(|s| ["*", "http:", "https:", "data:"].contains(&s.as_str()));
    inline || any_host
}

/// The last policy a browser knows wins.
fn effective_referrer_policy(value: &str) -> Option<String> {
    value
        .split(',')
        .map(|token| token.trim().to_ascii_lowercase())
        .rfind(|token| {
            [
                "no-referrer",
                "no-referrer-when-downgrade",
                "origin",
                "origin-when-cross-origin",
                "same-origin",
                "strict-origin",
                "strict-origin-when-cross-origin",
                "unsafe-url",
            ]
            .contains(&token.as_str())
        })
}

/// `cookies` is `[{name, secure, http_only}]`: the cookies of an HTTPS service that lack a flag.
pub(crate) fn cookies(location: &str, service: &Value, findings: &mut Vec<CheckFinding>) {
    let Some(cookies) = service.get("cookies").and_then(Value::as_array) else {
        return;
    };
    let lacking = |flag: &str, wanted: fn(&str) -> bool| {
        cookies
            .iter()
            .filter(|cookie| cookie.get(flag).and_then(Value::as_bool) == Some(false))
            .filter_map(|cookie| text(cookie, "name"))
            .filter(|name| wanted(name))
            .collect::<Vec<_>>()
    };
    for (id, names) in [
        ("web.cookie_no_secure", lacking("secure", |_| true)),
        (
            "web.cookie_no_httponly",
            lacking("http_only", looks_like_session),
        ),
    ] {
        if !names.is_empty() {
            findings.push(CheckFinding::new(
                id,
                location,
                Confidence::Verified,
                json!({ "cookies": names }),
            ));
        }
    }
}

/// Only a session or login cookie has to be hidden from scripts; many others are meant to be read by them.
fn looks_like_session(name: &str) -> bool {
    let name = name.to_ascii_lowercase();
    // Anti-forgery tokens are read by the page's script by design.
    if name.contains("csrf") || name.contains("xsrf") {
        return false;
    }
    ["sess", "auth", "jwt"]
        .iter()
        .any(|part| name.contains(part))
        || name.ends_with("sid")
}
