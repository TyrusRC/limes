//! Headers that are present but protect little or tell too much, and cookies without protective flags. Reads only what the probe
//! already captured.

use crate::CheckFinding;
use crate::facts::text;
use limes_core::finding::Confidence;
use serde_json::{Value, json};

/// 180 days: the shortest lifetime common hardening guides accept.
const MIN_HSTS_SECONDS: u64 = 15_552_000;
/// Facts stored before the probe wrote `csp_truncated` had every header cut at 512 characters, then trimmed.
const OLD_CAPTURE_CHARS: usize = 511;

/// Checks of one answered HTTPS service whose `headers` were captured.
pub(crate) fn headers<'a>(
    location: &str,
    header: impl Fn(&str) -> Option<&'a str>,
    csp_cut: bool,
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
        && !csp_cut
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
    let disclosed: Vec<String> = ["server", "x-powered-by"]
        .into_iter()
        .filter_map(|name| {
            let value = header(name)?;
            names_a_version(value).then(|| format!("{name}: {value}"))
        })
        .collect();
    if !disclosed.is_empty() {
        report("web.version_disclosed", &disclosed.join("; "));
    }
}

/// Whether a product token carries a dotted version, such as `nginx/1.18.0`. A bare name or a major number alone
/// says too little to report.
fn names_a_version(value: &str) -> bool {
    value.split('/').skip(1).any(|after| {
        let rest = after.trim_start_matches(|c: char| c.is_ascii_digit());
        rest.len() < after.len()
            && rest
                .strip_prefix('.')
                .is_some_and(|minor| minor.starts_with(|c: char| c.is_ascii_digit()))
    })
}

/// Whether the stored policy is only the start of the real one.
pub(crate) fn csp_is_cut(service: &Value) -> bool {
    service
        .get("csp_truncated")
        .and_then(Value::as_bool)
        .unwrap_or_else(|| {
            service
                .get("headers")
                .and_then(Value::as_object)
                .into_iter()
                .flatten()
                .any(|(name, value)| {
                    name.eq_ignore_ascii_case("content-security-policy")
                        && value
                            .as_str()
                            .is_some_and(|value| value.chars().count() >= OLD_CAPTURE_CHARS)
                })
        })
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
    // `auth` only as a whole word, or `author` and the like would count.
    let auth = name.split(['_', '-', '.']).any(|token| {
        [
            "auth",
            "authn",
            "authorization",
            "authtoken",
            "authid",
            "authkey",
            "authcookie",
            "authsid",
            "aspxauth",
            "oauth",
            "oauthtoken",
        ]
        .contains(&token)
    });
    auth || ["sess", "jwt"].iter().any(|part| name.contains(part)) || name.ends_with("sid")
}
