//! What sits in front of a web service, judged only from what a scan already saw: CNAMEs, response headers, cookie
//! names and the provider httpx matched the address or CNAME to. Nothing is sent to provoke a WAF, so a verdict says
//! that a product is in the path, never that it blocks anything.
//!
//! A CDN or reverse proxy is not a WAF. Cloudflare, Akamai, CloudFront and the like sell both, and which one a
//! customer has turned on does not show from outside; they are `edge_only` unless something only the WAF produces
//! was seen.

use crate::facts::{text, texts};
use serde_json::{Value, json};
use std::collections::BTreeSet;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    /// Something only a WAF produces was seen.
    Confirmed,
    /// A CDN or reverse proxy was seen, and nothing that shows a WAF.
    EdgeOnly,
    /// The service answered with its headers, and none of the signals was there.
    NoneSeen,
    /// The service did not answer, or its headers were not collected.
    Unknown,
}

impl Verdict {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Confirmed => "waf_confirmed",
            Self::EdgeOnly => "edge_only",
            Self::NoneSeen => "none_seen",
            Self::Unknown => "unknown",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Assessment {
    pub verdict: Verdict,
    /// The products behind the verdict: the WAF ones when confirmed, the edge ones otherwise. Sorted.
    pub vendors: Vec<String>,
    /// What was seen, in words. Cookie values are never part of it: they are not collected.
    pub signals: Vec<String>,
}

impl Assessment {
    pub fn to_value(&self) -> Value {
        json!({
            "verdict": self.verdict.as_str(),
            "vendors": self.vendors,
            "signals": self.signals,
        })
    }
}

/// CNAME target suffix -> provider, as spelled in the graph's technology catalogue. Short and conservative.
/// The last field: the domain belongs to a WAF product, not to a CDN that may have one switched on.
const CNAME_SUFFIXES: &[(&str, &str, bool)] = &[
    ("cloudfront.net", "cloudfront", false),
    ("cdn.cloudflare.net", "cloudflare", false),
    ("akamaiedge.net", "akamai", false),
    ("akamai.net", "akamai", false),
    ("edgekey.net", "akamai", false),
    ("edgesuite.net", "akamai", false),
    ("fastly.net", "fastly", false),
    ("b-cdn.net", "bunnycdn", false),
    ("kxcdn.com", "keycdn", false),
    ("stackpathdns.com", "stackpath", false),
    ("azurefd.net", "azure front door", false),
    ("incapdns.net", "imperva", true),
    ("impervadns.net", "imperva", true),
    ("sucuridns.com", "sucuri", true),
];

fn cname_match(target: &str) -> Option<(&'static str, &'static str, bool)> {
    let target = target.trim().trim_end_matches('.').to_ascii_lowercase();
    CNAME_SUFFIXES.iter().copied().find(|(suffix, ..)| {
        target
            .strip_suffix(suffix)
            .is_some_and(|head| head.is_empty() || head.ends_with('.'))
    })
}

/// The CDN or cloud WAF a CNAME target points into, if it is on the list.
pub fn cdn_for_cname(target: &str) -> Option<&'static str> {
    cname_match(target).map(|(_, name, _)| name)
}

/// Response header whose presence names a product: (header, product, only a WAF sets it).
const HEADERS: &[(&str, &str, bool)] = &[
    ("x-iinfo", "imperva", true),
    ("x-sucuri-id", "sucuri", true),
    ("x-sucuri-cache", "sucuri", true),
    ("x-amzn-waf-action", "aws waf", true),
    // Cloudflare sets it when it challenges or blocks a request.
    ("cf-mitigated", "cloudflare", true),
    ("cf-ray", "cloudflare", false),
    ("x-amz-cf-id", "cloudfront", false),
    ("x-azure-ref", "azure front door", false),
];

/// Header value that names a product: (header, lowercase part of the value, product, only a WAF sends it).
const HEADER_VALUES: &[(&str, &str, &str, bool)] = &[
    ("server", "sucuri", "sucuri", true),
    ("server", "cloudflare", "cloudflare", false),
    ("server", "akamaighost", "akamai", false),
    ("x-cdn", "imperva", "imperva", true),
    ("x-cdn", "incapsula", "imperva", true),
    ("via", "cloudfront", "cloudfront", false),
    ("via", "varnish", "varnish", false),
    ("x-served-by", "cache-", "fastly", false),
];

/// Cookie names as the probe records them (never values): (name, product, only a WAF sets it).
const COOKIES: &[(&str, &str, bool)] = &[
    ("incap_ses", "imperva", true),
    ("visid_incap", "imperva", true),
    ("nlbi", "imperva", true),
    ("sucuri_cloudproxy_uuid", "sucuri", true),
    ("aws-waf-token", "aws waf", true),
    ("barra_counter_session", "barracuda", true),
    ("fortiwafsid", "fortiweb", true),
    ("ns_af", "citrix app firewall", true),
    ("__cf_bm", "cloudflare", false),
    ("ak_bmsc", "akamai", false),
    ("bm_sz", "akamai", false),
];

/// Products httpx matches by address or CNAME that sell nothing but a protected edge. Its `cdn_type` `waf` also
/// covers Cloudflare, where it only says whose address it is.
const WAF_ONLY_PROVIDERS: &[(&str, &str)] = &[
    ("incapsula", "imperva"),
    ("imperva", "imperva"),
    ("sucuri", "sucuri"),
];

/// Cookies whose name ends in an id (`incap_ses_123_456`): the listed name is the prefix.
const COOKIE_FAMILIES: &[&str] = &["incap_ses", "visid_incap", "nlbi", "sucuri_cloudproxy_uuid"];

/// The listed name of a cookie, if it is one that names an edge product. Anything else is not worth keeping.
pub fn edge_cookie(name: &str) -> Option<&'static str> {
    let name = name.to_ascii_lowercase();
    COOKIES.iter().map(|(known, ..)| *known).find(|known| {
        name == *known
            || (COOKIE_FAMILIES.contains(known)
                && name
                    .strip_prefix(known)
                    .is_some_and(|rest| rest.starts_with('_')))
    })
}

#[derive(Default)]
struct Seen {
    waf: Vec<(String, String)>,
    edge: Vec<(String, String)>,
}

impl Seen {
    fn add(&mut self, is_waf: bool, vendor: &str, signal: String) {
        let list = if is_waf {
            &mut self.waf
        } else {
            &mut self.edge
        };
        list.push((vendor.to_owned(), signal));
    }
}

/// The verdict for one web service: its `http` fact and the CNAMEs of its host.
pub fn assess(http: &Value, cnames: &[&str]) -> Assessment {
    let mut seen = Seen::default();
    for target in cnames {
        if let Some((suffix, vendor, is_waf)) = cname_match(target) {
            seen.add(is_waf, vendor, format!("CNAME under {suffix}"));
        }
    }
    let headers = http.get("headers").and_then(Value::as_object);
    if let Some(headers) = headers {
        for (header, vendor, is_waf) in HEADERS {
            if headers.contains_key(*header) {
                seen.add(*is_waf, vendor, format!("header {header}"));
            }
        }
        for (header, part, vendor, is_waf) in HEADER_VALUES {
            let matches = headers
                .get(*header)
                .and_then(Value::as_str)
                .is_some_and(|value| value.to_ascii_lowercase().contains(part));
            if matches {
                seen.add(*is_waf, vendor, format!("header {header} names {vendor}"));
            }
        }
    }
    for cookie in texts(http, "edge_cookies") {
        if let Some((name, vendor, is_waf)) = COOKIES.iter().find(|(name, ..)| *name == cookie) {
            seen.add(*is_waf, vendor, format!("cookie {name}"));
        }
    }
    let kind = text(http, "cdn_type");
    if let Some(name) = text(http, "cdn_name")
        && kind != Some("cloud")
    {
        let name = name.to_ascii_lowercase();
        let signal = "address or CNAME in the provider's published list".to_owned();
        match WAF_ONLY_PROVIDERS.iter().find(|(known, _)| *known == name) {
            Some((_, vendor)) => seen.add(true, vendor, signal),
            None => seen.add(false, &name, signal),
        }
    }

    // Without `edge_cookies` the fact is older than the signals above, so their absence says nothing.
    let answered = headers.is_some()
        && http.get("edge_cookies").is_some()
        && http.get("status").and_then(Value::as_u64).is_some();
    let (verdict, found) = if !seen.waf.is_empty() {
        (Verdict::Confirmed, seen.waf)
    } else if !seen.edge.is_empty() {
        (Verdict::EdgeOnly, seen.edge)
    } else if answered {
        (Verdict::NoneSeen, Vec::new())
    } else {
        (Verdict::Unknown, Vec::new())
    };
    let mut vendors: Vec<String> = found.iter().map(|(vendor, _)| vendor.clone()).collect();
    vendors.sort();
    vendors.dedup();
    let mut signals: Vec<String> = found
        .into_iter()
        .map(|(vendor, signal)| format!("{vendor}: {signal}"))
        .collect();
    signals.sort();
    signals.dedup();
    Assessment {
        verdict,
        vendors,
        signals,
    }
}

/// The CNAMEs of a host, from the values of its `dns` facts `cname_target` and `resolution`.
pub fn cnames<'a>(target: Option<&'a Value>, resolution: Option<&'a Value>) -> Vec<&'a str> {
    let mut cnames: Vec<&str> = target
        .and_then(|value| text(value, "target"))
        .into_iter()
        .collect();
    if let Some(resolution) = resolution {
        cnames.extend(texts(resolution, "cnames"));
    }
    cnames
}

// --- The opt-in audit -------------------------------------------------------------------------------------------

/// The only test input the audit sends: a query that looks like script injection to a rule set and does nothing. It
/// names no real parameter, carries no code that could act, and is not varied to get past a filter.
pub const AUDIT_QUERY: &str = "limes_waf_audit=%3Cscript%3Elimes-waf-test%3C%2Fscript%3E";

/// One answer, as far as the audit reads it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reply {
    pub status: u16,
    pub body: Vec<u8>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BlockOutcome {
    Blocked,
    NotBlocked,
    Inconclusive,
}

impl BlockOutcome {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Blocked => "blocked",
            Self::NotBlocked => "not_blocked",
            Self::Inconclusive => "inconclusive",
        }
    }
}

/// Fewer distinct words than this say too little to call two pages the same.
const MIN_WORDS: usize = 20;

fn words(body: &[u8]) -> BTreeSet<&[u8]> {
    body.split(|byte| !byte.is_ascii_alphanumeric())
        .filter(|word| !word.is_empty())
        .collect()
}

/// Whether two bodies are the same page: at least nine in ten of their distinct words are shared, which leaves room
/// for a token or a time that changes on every request. Short pages never match.
pub fn same_page(left: &[u8], right: &[u8]) -> bool {
    let (left, right) = (words(left), words(right));
    let shared = left.intersection(&right).count();
    let all = left.len() + right.len() - shared;
    shared >= MIN_WORDS && shared * 10 >= all * 9
}

/// What the test request shows, against two normal requests. `attack` is `None` when it got no answer.
pub fn judge_block(
    first: &Reply,
    second: &Reply,
    attack: Option<&Reply>,
) -> (BlockOutcome, String) {
    use BlockOutcome::{Blocked, Inconclusive, NotBlocked};
    if first.status != second.status || !(200..300).contains(&first.status) {
        let note = "The normal requests did not both return the page";
        return (Inconclusive, note.to_owned());
    }
    let Some(attack) = attack else {
        let note = "The test request got no answer";
        return (Inconclusive, note.to_owned());
    };
    let status = attack.status;
    if matches!(status, 403 | 406 | 501 | 999) {
        return (Blocked, format!("The test request was refused ({status})"));
    }
    if status != first.status {
        let note = format!("The test request was answered with status {status}");
        return (Inconclusive, note);
    }
    // A block page can come with status 200; only a stable page can show that.
    if same_page(&first.body, &second.body) && !same_page(&first.body, &attack.body) {
        let note = "The test request got a different page";
        return (Inconclusive, note.to_owned());
    }
    (
        NotBlocked,
        "The test request was answered as usual".to_owned(),
    )
}

/// How sure an address is the origin behind a host. `certificate`: it completed a verified TLS handshake for the
/// name; `content`: it served the same page. Both are needed for `high`.
pub fn origin_confidence(certificate: bool, content: bool) -> Option<&'static str> {
    match (certificate, content) {
        (true, true) => Some("high"),
        (false, true) => Some("medium"),
        (true, false) => Some("low"),
        (false, false) => None,
    }
}

#[cfg(test)]
mod tests {
    fn reply(status: u16, body: &str) -> Reply {
        Reply {
            status,
            body: body.as_bytes().to_vec(),
        }
    }

    fn page(extra: &str) -> String {
        let words: Vec<String> = (0..40).map(|index| format!("word{index}")).collect();
        format!("{} {extra}", words.join(" "))
    }

    #[test]
    fn a_block_needs_a_page_that_normally_answers() {
        let ok = reply(200, &page("a"));
        let judge = |attack: Reply| judge_block(&ok, &ok, Some(&attack)).0;
        assert_eq!(judge(reply(403, "no")), BlockOutcome::Blocked);
        assert_eq!(judge(reply(200, &page("b"))), BlockOutcome::NotBlocked);
        assert_eq!(judge(reply(200, "denied")), BlockOutcome::Inconclusive);
        assert_eq!(judge(reply(429, "slow")), BlockOutcome::Inconclusive);
        assert_eq!(judge_block(&ok, &ok, None).0, BlockOutcome::Inconclusive);
        let refused = reply(403, "no");
        assert_eq!(
            judge_block(&refused, &refused, Some(&refused)).0,
            BlockOutcome::Inconclusive
        );
    }

    #[test]
    fn high_confidence_needs_certificate_and_content() {
        assert_eq!(origin_confidence(true, true), Some("high"));
        assert_eq!(origin_confidence(true, false), Some("low"));
        assert_eq!(origin_confidence(false, true), Some("medium"));
        assert_eq!(origin_confidence(false, false), None);
        assert!(same_page(page("x").as_bytes(), page("y").as_bytes()));
        assert!(!same_page(b"Welcome", b"Welcome"));
    }

    use super::*;

    fn http(headers: Value) -> Value {
        json!({ "status": 200, "headers": headers, "edge_cookies": [] })
    }

    fn verdict(value: &Value, cnames: &[&str]) -> Verdict {
        assess(value, cnames).verdict
    }

    #[test]
    fn a_cdn_alone_is_an_edge_and_not_a_waf() {
        for headers in [
            json!({ "cf-ray": "1", "server": "cloudflare" }),
            json!({ "x-amz-cf-id": "1" }),
            json!({ "server": "AkamaiGHost" }),
        ] {
            assert_eq!(verdict(&http(headers), &[]), Verdict::EdgeOnly);
        }
        // httpx calls Cloudflare's address range `waf`; that is only whose address it is.
        let ranged =
            json!({ "status": 200, "headers": {}, "cdn_name": "cloudflare", "cdn_type": "waf" });
        assert_eq!(verdict(&ranged, &[]), Verdict::EdgeOnly);
        assert_eq!(
            verdict(&http(json!({})), &["a.example.cdn.cloudflare.net."]),
            Verdict::EdgeOnly
        );
    }

    #[test]
    fn what_only_a_waf_produces_confirms_one() {
        let challenged = http(json!({ "cf-ray": "1", "cf-mitigated": "challenge" }));
        assert_eq!(verdict(&challenged, &[]), Verdict::Confirmed);
        let cookie = json!({ "status": 200, "headers": {}, "edge_cookies": ["aws-waf-token"] });
        assert_eq!(assess(&cookie, &[]).vendors, ["aws waf"]);
        assert_eq!(
            verdict(&http(json!({})), &["x.ng.impervadns.net"]),
            Verdict::Confirmed
        );
        let ranged = json!({ "cdn_name": "Incapsula", "cdn_type": "waf" });
        assert_eq!(assess(&ranged, &[]).vendors, ["imperva"]);
        assert_eq!(verdict(&ranged, &[]), Verdict::Confirmed);
    }

    #[test]
    fn silence_is_none_seen_only_when_the_service_answered() {
        let plain = http(json!({ "server": "nginx" }));
        assert_eq!(
            verdict(&plain, &["host.notincapdns.net"]),
            Verdict::NoneSeen
        );
        assert_eq!(verdict(&json!({ "status": 200 }), &[]), Verdict::Unknown);
        assert_eq!(verdict(&json!({ "headers": {} }), &[]), Verdict::Unknown);
        let older = json!({ "status": 200, "headers": {} });
        assert_eq!(verdict(&older, &[]), Verdict::Unknown);
        let cloud = json!({ "status": 200, "headers": {}, "edge_cookies": [], "cdn_name": "aws", "cdn_type": "cloud" });
        assert_eq!(verdict(&cloud, &[]), Verdict::NoneSeen);
    }

    #[test]
    fn cookie_names_are_reduced_to_the_listed_ones() {
        assert_eq!(edge_cookie("incap_ses_12_34"), Some("incap_ses"));
        assert_eq!(edge_cookie("__CF_BM"), Some("__cf_bm"));
        assert_eq!(edge_cookie("nlbix"), None);
        assert_eq!(edge_cookie("sessionid"), None);
    }

    #[test]
    fn cname_suffixes_match_on_label_boundaries() {
        assert_eq!(cdn_for_cname("d1.CloudFront.net."), Some("cloudfront"));
        assert_eq!(cdn_for_cname("cloudfront.net"), Some("cloudfront"));
        assert_eq!(cdn_for_cname("evilcloudfront.net"), None);
    }
}
