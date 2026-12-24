//! httpx: HTTP probing (status, title, technologies, TLS, redirects). Reads JSONL from stdout.
//!
//! httpx's `-H` is inline-only (no `@file` form), so identity headers, secret ones included, are passed as
//! `-H "Name: value"`. Known, accepted exposure: the values are readable in the process table by the same OS user
//! while the tool runs. Mitigation: `redacted_argv` is the only form to log or store, and the runner redacts
//! stdout and stderr. Redirects are always limited to the same host (`-fhr`), with or without secrets.

use std::ffi::OsString;
use std::net::IpAddr;
use std::num::NonZeroU32;

use serde::Deserialize;

use crate::argv::Argv;
use crate::error::ParseError;
use crate::header::InlineHeaders;
use crate::json::decode_line;
use crate::observation::{CookieFlags, HttpService, Observation};
use crate::sanitize::{
    MAX_ITEMS_PER_FIELD, MAX_LABEL_CHARS, MAX_TITLE_CHARS, clean_list, clean_text,
    clean_text_flagged,
};
use crate::scope::Scope;
use crate::target::{FilePath, Url, url_host};

#[derive(Debug, Clone)]
pub enum HttpxTargets {
    Single(Url),
    List(FilePath),
}

/// The only redirect flag httpx is ever given: follow redirects on the same host. Following any host (`-fr`) would
/// let an active scanner reach hosts the claim-time scope gate never vetted.
const SAME_HOST_REDIRECTS: &str = "-fhr";

#[derive(Debug, Clone)]
pub struct HttpxInput {
    pub targets: HttpxTargets,
    /// When set, httpx follows same-host redirects only (`-fhr`), never `-fr`.
    pub headers: InlineHeaders,
    pub follow_redirects: bool,
    pub threads: Option<NonZeroU32>,
    pub proxy: Option<Url>,
}

/// The real argv, secret values included. Never log or store it; use `redacted_argv` for that.
pub fn build_argv(input: &HttpxInput) -> Vec<OsString> {
    argv(input, false)
}

/// The same argv with every secret header value replaced by `[redacted]`.
pub fn redacted_argv(input: &HttpxInput) -> Vec<OsString> {
    argv(input, true)
}

fn argv(input: &HttpxInput, redact: bool) -> Vec<OsString> {
    let argv = Argv::new()
        .flags(&[
            "-cl",
            "-ct",
            "-rt",
            "-location",
            "-td",
            "-websocket",
            "-cname",
            "-asn",
            "-cdn",
            "-irh",
            "-probe",
            "-tls-grab",
            // Probe both schemes. By default httpx reports only one, and the checks would read the other as absent.
            "-no-fallback",
        ])
        // The body fingerprint the page change watch compares.
        .flags(&["-hash", "simhash"])
        .option_if_some("-t", input.threads)
        .option_if_some("--http-proxy", input.proxy.as_ref())
        .inline_headers(&input.headers, redact)
        .flag("-json");
    let argv = match &input.targets {
        HttpxTargets::Single(url) => argv.option("-u", url),
        HttpxTargets::List(file) => argv.option("-l", file),
    };
    argv.flag("-silent")
        .flag_if(input.follow_redirects, SAME_HOST_REDIRECTS)
        .build()
}

#[derive(Deserialize)]
struct Tls {
    issuer_cn: Option<String>,
    subject_cn: Option<String>,
    not_after: Option<String>,
    not_before: Option<String>,
    #[serde(default)]
    subject_an: Vec<String>,
    self_signed: Option<bool>,
    version: Option<String>,
    cipher: Option<String>,
}

/// Response headers worth keeping: the ones the security-header checks read plus a few that identify software.
const KEPT_HEADERS: &[&str] = &[
    "strict-transport-security",
    "content-security-policy",
    "x-frame-options",
    "x-content-type-options",
    "referrer-policy",
    "permissions-policy",
    "server",
    "x-powered-by",
    "via",
    "cf-ray",
    "x-served-by",
    "x-amz-cf-id",
    "x-azure-ref",
    "x-cdn",
    "x-iinfo",
    "x-sucuri-id",
    "x-sucuri-cache",
    "x-amzn-waf-action",
    "cf-mitigated",
];
/// Headers that carry an id of the request: only their presence is kept, or every probe would change the fact.
const PRESENCE_ONLY_HEADERS: &[&str] = &["cf-ray", "x-amz-cf-id", "x-azure-ref", "x-iinfo"];
const MAX_HEADER_VALUE_CHARS: usize = 512;
/// A policy is judged as a whole, so its cap is far above what real sites send.
const MAX_CSP_CHARS: usize = 16 * 1024;
const CSP_HEADER: &str = "content-security-policy";
const MAX_SANS: usize = 100;

/// httpx names headers with underscores (`strict_transport_security`); only allowlisted names are kept, each
/// value cleaned and capped. The flag says that the `Content-Security-Policy` was cut.
fn kept_headers(
    raw: Option<std::collections::HashMap<String, serde_json::Value>>,
) -> (Option<std::collections::BTreeMap<String, String>>, bool) {
    let Some(raw) = raw else {
        return (None, false);
    };
    let mut kept = std::collections::BTreeMap::new();
    let mut csp_truncated = false;
    for (name, value) in raw {
        let name = name.to_ascii_lowercase().replace('_', "-");
        if !KEPT_HEADERS.contains(&name.as_str()) {
            continue;
        }
        if PRESENCE_ONLY_HEADERS.contains(&name.as_str()) {
            kept.insert(name, "present".to_owned());
            continue;
        }
        let text = match &value {
            serde_json::Value::String(text) => text.clone(),
            serde_json::Value::Array(items) => items
                .iter()
                .filter_map(serde_json::Value::as_str)
                .collect::<Vec<_>>()
                .join(", "),
            _ => continue,
        };
        let is_csp = name == CSP_HEADER;
        let max_chars = if is_csp {
            MAX_CSP_CHARS
        } else {
            MAX_HEADER_VALUE_CHARS
        };
        let (value, cut) = clean_text_flagged(&text, max_chars);
        csp_truncated |= is_csp && cut;
        kept.insert(name, value);
    }
    (Some(kept), csp_truncated)
}

/// One cookie a response set: its name and protective attributes. The value is never read out of the header.
struct SetCookie<'a> {
    name: &'a str,
    secure: bool,
    http_only: bool,
    /// The response removes the cookie instead of setting it.
    expired: bool,
}

/// httpx joins several headers with `, `, which also occurs inside `Expires`, so a part starts a cookie only when a
/// cookie name (no spaces) stands before its first `=`; any other part continues the cookie before it. A cookie
/// whose name is not an RFC 6265 token is dropped with its attributes: it may be a piece of a value.
fn set_cookies(
    raw: Option<&std::collections::HashMap<String, serde_json::Value>>,
    now: i64,
) -> Vec<SetCookie<'_>> {
    let values = raw
        .into_iter()
        .flatten()
        .filter(|(name, _)| name.to_ascii_lowercase().replace('_', "-") == "set-cookie")
        .flat_map(|(_, value)| match value {
            serde_json::Value::Array(items) => items.iter().collect(),
            single => vec![single],
        })
        .filter_map(serde_json::Value::as_str);
    let mut cookies = Vec::new();
    for value in values {
        // Each cookie as a slice of the header, so that a date split by the joining `, ` is whole again.
        let mut starts = Vec::new();
        let mut offset = 0;
        for part in value.split(", ") {
            let starts_cookie = part.split_once('=').is_some_and(|(name, _)| {
                !name.is_empty() && name.chars().all(|c| c.is_ascii_graphic() && c != ';')
            });
            if starts_cookie {
                starts.push(offset);
            }
            offset += part.len() + ", ".len();
        }
        let ends = starts
            .iter()
            .skip(1)
            .map(|next| next - ", ".len())
            .chain([value.len()]);
        cookies.extend(
            starts
                .iter()
                .zip(ends)
                .filter_map(|(start, end)| set_cookie(&value[*start..end], now)),
        );
    }
    cookies
}

fn set_cookie(text: &str, now: i64) -> Option<SetCookie<'_>> {
    let mut attributes = text.split(';');
    let (name, _) = attributes.next()?.split_once('=')?;
    if !is_token(name) {
        return None;
    }
    let mut cookie = SetCookie {
        name,
        secure: false,
        http_only: false,
        expired: false,
    };
    let (mut max_age, mut expires) = (None, None);
    for attribute in attributes {
        let (key, value) = attribute.split_once('=').unwrap_or((attribute, ""));
        let value = value.trim();
        match key.trim().to_ascii_lowercase().as_str() {
            "secure" => cookie.secure = true,
            "httponly" => cookie.http_only = true,
            "max-age" => max_age = max_age_deletes(value).or(max_age),
            "expires" => expires = cookie_date(value).map(|at| at <= now).or(expires),
            _ => {}
        }
    }
    // `Max-Age` wins over `Expires` (RFC 6265, 5.3).
    cookie.expired = max_age.or(expires).unwrap_or(false);
    Some(cookie)
}

/// RFC 6265 cookie names are RFC 7230 tokens.
fn is_token(name: &str) -> bool {
    !name.is_empty()
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
}

/// Whether this `Max-Age` removes the cookie: zero or negative. `None` for a value browsers ignore.
fn max_age_deletes(value: &str) -> Option<bool> {
    let (negative, digits) = match value.strip_prefix('-') {
        Some(digits) => (true, digits),
        None => (false, value),
    };
    (!digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()))
        .then(|| negative || digits.bytes().all(|b| b == b'0'))
}

/// A cookie `Expires` date as Unix seconds, read as leniently as browsers do (RFC 6265, 5.1.1).
fn cookie_date(text: &str) -> Option<i64> {
    const MONTHS: [&str; 12] = [
        "jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec",
    ];
    let (mut time, mut day, mut month, mut year) = (None, None, None, None);
    for token in text.split(|c: char| !c.is_ascii_alphanumeric() && c != ':') {
        let number = |digits: &str| digits.parse::<i64>().ok().filter(|n| *n >= 0);
        if token.contains(':') {
            let mut fields = token.split(':').map(number);
            let mut field = |max| fields.next().flatten().filter(|n| *n <= max);
            time = time.or_else(|| Some(field(23)? * 3600 + field(59)? * 60 + field(59)?));
        } else if let Some(n) = number(token) {
            if day.is_none() && token.len() <= 2 {
                day = Some(n);
            } else if year.is_none() && (2..=4).contains(&token.len()) {
                year = Some(match n {
                    70..=99 => n + 1900,
                    0..=69 => n + 2000,
                    _ => n,
                });
            }
        } else if month.is_none() {
            let start = token.get(..3).map(str::to_ascii_lowercase);
            month = (1..)
                .zip(MONTHS)
                .find_map(|(number, name)| (start.as_deref() == Some(name)).then_some(number));
        }
    }
    let (time, day, month, year) = (time?, day?, month?, year?);
    if !(1..=31).contains(&day) || year < 1601 {
        return None;
    }
    // Days since 1970-01-01, counting years from March so that the leap day comes last.
    let year = if month <= 2 { year - 1 } else { year };
    let day_of_year = (153 * ((month + 9) % 12) + 2) / 5 + day - 1;
    let days = year * 365 + year / 4 - year / 100 + year / 400 + day_of_year - 719_468;
    Some(days * 86_400 + time)
}

fn now_unix() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |elapsed| {
            i64::try_from(elapsed.as_secs()).unwrap_or(i64::MAX)
        })
}

/// The names of the cookies the response set.
fn cookie_names(cookies: &[SetCookie<'_>]) -> Vec<String> {
    // Not capped: a cap would let a server push a WAF cookie out, and only listed names are ever stored.
    cookies
        .iter()
        .map(|cookie| clean_text(cookie.name, MAX_LABEL_CHARS))
        .collect::<std::collections::BTreeSet<_>>()
        .into_iter()
        .collect()
}

/// The cookies that lack `Secure` or `HttpOnly`. Generated ids in a name become `*`, or every probe would change
/// the fact.
/// `None` when the response set no cookie at all: that says nothing about the flags.
fn weak_cookies(cookies: &[SetCookie<'_>]) -> Option<Vec<CookieFlags>> {
    if cookies.iter().all(|cookie| cookie.expired) {
        return None;
    }
    let mut weak = std::collections::BTreeMap::new();
    for cookie in cookies {
        if cookie.expired || (cookie.secure && cookie.http_only) {
            continue;
        }
        let name = stable_name(&clean_text(cookie.name, MAX_LABEL_CHARS));
        let flags = weak.entry(name).or_insert((true, true));
        flags.0 &= cookie.secure;
        flags.1 &= cookie.http_only;
    }
    Some(
        weak.into_iter()
            .take(MAX_ITEMS_PER_FIELD)
            .map(|(name, (secure, http_only))| CookieFlags {
                name,
                secure,
                http_only,
            })
            .collect(),
    )
}

/// Pieces of a name that look generated become `*`.
fn stable_name(name: &str) -> String {
    name.split_inclusive(|c: char| !c.is_ascii_alphanumeric())
        .map(|piece| {
            let word = piece.trim_end_matches(|c: char| !c.is_ascii_alphanumeric());
            if looks_random(word) {
                format!("*{}", &piece[word.len()..])
            } else {
                piece.to_owned()
            }
        })
        .collect()
}

/// At least four digits; or eight characters that keep switching between letters and digits; or too long to be a
/// word somebody chose.
fn looks_random(word: &str) -> bool {
    let digits = word.bytes().filter(u8::is_ascii_digit).count();
    let switches = word
        .as_bytes()
        .windows(2)
        .filter(|pair| pair[0].is_ascii_digit() != pair[1].is_ascii_digit())
        .count();
    digits >= 4 || (word.len() >= 8 && switches >= 3) || word.len() >= 24
}

#[derive(Deserialize)]
struct Record {
    url: Option<String>,
    host_ip: Option<String>,
    status_code: Option<u16>,
    title: Option<String>,
    #[serde(default)]
    tech: Vec<String>,
    webserver: Option<String>,
    location: Option<String>,
    final_url: Option<String>,
    #[serde(default)]
    failed: bool,
    tls: Option<Tls>,
    header: Option<std::collections::HashMap<String, serde_json::Value>>,
    cdn_name: Option<String>,
    /// `cdn`, `waf` or `cloud`.
    cdn_type: Option<String>,
    /// `body_simhash` is a decimal number in a string.
    hash: Option<std::collections::HashMap<String, serde_json::Value>>,
}

fn label(value: Option<String>, max_chars: usize) -> Option<String> {
    value
        .map(|text| clean_text(&text, max_chars))
        .filter(|text| !text.is_empty())
}

pub fn parse_line(line: &str, scope: &Scope) -> Result<Option<Observation>, ParseError> {
    let Some(record) = decode_line::<Record>(line)? else {
        return Ok(None);
    };
    if record.failed {
        return Ok(None);
    }
    let raw_url = record.url.ok_or(ParseError::InvalidValue("url"))?;
    let Some(url) = scope.admit_url(&raw_url) else {
        return Ok(None);
    };
    let host = url_host(&url)
        .map(str::to_ascii_lowercase)
        .ok_or(ParseError::InvalidValue("url"))?;
    let address = record
        .host_ip
        .as_deref()
        .and_then(|text| text.parse::<IpAddr>().ok());
    let tls = record.tls.unwrap_or(Tls {
        issuer_cn: None,
        subject_cn: None,
        not_after: None,
        not_before: None,
        subject_an: Vec::new(),
        self_signed: None,
        version: None,
        cipher: None,
    });
    let mut tls_sans = clean_list(&tls.subject_an, MAX_LABEL_CHARS);
    tls_sans.truncate(MAX_SANS);
    let mut technologies = clean_list(&record.tech, MAX_LABEL_CHARS);
    technologies.truncate(MAX_ITEMS_PER_FIELD);
    let cookies = set_cookies(record.header.as_ref(), now_unix());
    let (cookie_names, weak_cookies) = (cookie_names(&cookies), weak_cookies(&cookies));
    let (headers, csp_truncated) = kept_headers(record.header);
    Ok(Some(Observation::HttpService(Box::new(HttpService {
        url,
        host,
        address,
        status: record.status_code,
        title: label(record.title, MAX_TITLE_CHARS),
        technologies,
        webserver: label(record.webserver, MAX_LABEL_CHARS),
        redirect_location: record
            .location
            .and_then(|location| scope.admit_url(&location)),
        final_url: record
            .final_url
            .and_then(|final_url| scope.admit_url(&final_url)),
        tls_issuer_cn: label(tls.issuer_cn, MAX_LABEL_CHARS),
        tls_subject_cn: label(tls.subject_cn, MAX_LABEL_CHARS),
        tls_not_after: label(tls.not_after, MAX_LABEL_CHARS),
        tls_not_before: label(tls.not_before, MAX_LABEL_CHARS),
        tls_sans,
        tls_self_signed: tls.self_signed,
        tls_protocol: label(tls.version, MAX_LABEL_CHARS),
        tls_cipher: label(tls.cipher, MAX_LABEL_CHARS),
        cookie_names,
        weak_cookies,
        headers,
        csp_truncated,
        // Also the cloud an address belongs to; `cdn_type` tells them apart.
        cdn_name: label(record.cdn_name, MAX_LABEL_CHARS),
        cdn_type: record
            .cdn_type
            .filter(|kind| ["cdn", "waf", "cloud"].contains(&kind.as_str())),
        body_simhash: record
            .hash
            .as_ref()
            .and_then(|hashes| hashes.get("body_simhash"))
            .and_then(serde_json::Value::as_str)
            .and_then(|text| text.parse().ok()),
    }))))
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::*;
    use crate::argv::argv_strings;
    use crate::header::Header;
    use crate::scope::tests::example_scope;

    const BASE: [&str; 15] = [
        "-cl",
        "-ct",
        "-rt",
        "-location",
        "-td",
        "-websocket",
        "-cname",
        "-asn",
        "-cdn",
        "-irh",
        "-probe",
        "-tls-grab",
        "-no-fallback",
        "-hash",
        "simhash",
    ];
    const SECRET: &str = "s3cr3t-token";

    fn secret_header() -> Header {
        Header::new("Authorization", &format!("Bearer {SECRET}")).unwrap()
    }

    fn input(headers: InlineHeaders, follow_redirects: bool) -> HttpxInput {
        HttpxInput {
            targets: HttpxTargets::List(FilePath::parse(Path::new("/work/urls.txt")).unwrap()),
            headers,
            follow_redirects,
            threads: None,
            proxy: None,
        }
    }

    #[test]
    fn argv_without_headers_follows_same_host_redirects_only() {
        let argv = build_argv(&input(InlineHeaders::None, true));
        let mut want = BASE.to_vec();
        want.extend(["-json", "-l", "/work/urls.txt", "-silent", "-fhr"]);
        assert_eq!(argv_strings(&argv), want);
    }

    #[test]
    fn secret_headers_are_inline_and_use_same_host_redirects() {
        let built = input(InlineHeaders::Secret(vec![secret_header()]), true);
        let mut want = BASE.to_vec();
        want.extend([
            "-H",
            "Authorization: Bearer s3cr3t-token",
            "-json",
            "-l",
            "/work/urls.txt",
            "-silent",
            "-fhr",
        ]);
        assert_eq!(argv_strings(&build_argv(&built)), want);
        assert!(!argv_strings(&build_argv(&built)).contains(&"-fr"));
    }

    #[test]
    fn redacted_argv_hides_secret_values_and_keeps_plain_ones() {
        let plain = Header::new("User-Agent", "limes").unwrap();
        let built = input(
            InlineHeaders::Secret(vec![plain.clone(), secret_header()]),
            true,
        );
        let redacted = redacted_argv(&built);
        let strings = argv_strings(&redacted);
        assert!(strings.contains(&"Authorization: [redacted]"));
        assert!(!strings.iter().any(|argument| argument.contains(SECRET)));
        assert!(strings.contains(&"User-Agent: [redacted]"));
        let plain_only = input(InlineHeaders::Plain(vec![plain]), true);
        assert_eq!(redacted_argv(&plain_only), build_argv(&plain_only));
    }

    #[test]
    fn debug_of_the_input_never_contains_the_secret() {
        let built = input(InlineHeaders::Secret(vec![secret_header()]), true);
        assert!(!format!("{built:?}").contains(SECRET));
    }

    #[test]
    fn no_builder_input_can_produce_follow_any_host() {
        for headers in [
            InlineHeaders::None,
            InlineHeaders::Plain(vec![Header::new("User-Agent", "limes").unwrap()]),
            InlineHeaders::Secret(vec![secret_header()]),
        ] {
            for follow_redirects in [true, false] {
                let built = input(headers.clone(), follow_redirects);
                assert!(!argv_strings(&build_argv(&built)).contains(&"-fr"));
                assert!(!argv_strings(&redacted_argv(&built)).contains(&"-fr"));
            }
        }
    }

    #[test]
    fn redirects_off_adds_no_redirect_flag_even_with_secrets() {
        for headers in [
            InlineHeaders::None,
            InlineHeaders::Secret(vec![secret_header()]),
        ] {
            let argv = build_argv(&input(headers, false));
            let strings = argv_strings(&argv);
            assert!(!strings.contains(&"-fr") && !strings.contains(&"-fhr"));
        }
    }

    #[test]
    fn single_url_with_options() {
        let full = HttpxInput {
            targets: HttpxTargets::Single(Url::parse("https://app.example.com").unwrap()),
            headers: InlineHeaders::Plain(vec![Header::new("User-Agent", "limes").unwrap()]),
            follow_redirects: true,
            threads: NonZeroU32::new(5),
            proxy: Some(Url::parse("http://127.0.0.1:8080").unwrap()),
        };
        let mut want = BASE.to_vec();
        want.extend([
            "-t",
            "5",
            "--http-proxy",
            "http://127.0.0.1:8080",
            "-H",
            "User-Agent: limes",
            "-json",
            "-u",
            "https://app.example.com",
            "-silent",
            "-fhr",
        ]);
        assert_eq!(argv_strings(&build_argv(&full)), want);
    }

    const SAMPLE: &str = r#"{"timestamp":"2025-01-01T00:00:00Z","url":"https://App.Example.com","input":"app.example.com","title":"Welcome","scheme":"https","webserver":"nginx","content_type":"text/html","method":"GET","host_ip":"198.51.100.7","status_code":200,"tech":["Nginx","React"],"location":"https://app.example.com/login","final_url":"https://evil.com/x","tls":{"subject_cn":"app.example.com","issuer_cn":"R3","not_after":"2026-01-01T00:00:00Z","unknown":1},"extra":true}"#;

    #[test]
    fn http_service_is_parsed_and_out_of_scope_redirects_dropped() {
        let Some(Observation::HttpService(service)) = parse_line(SAMPLE, &example_scope()).unwrap()
        else {
            panic!("expected an http service");
        };
        assert_eq!(service.url, "https://App.Example.com");
        assert_eq!(service.host, "app.example.com");
        assert_eq!(service.address, Some("198.51.100.7".parse().unwrap()));
        assert_eq!(service.status, Some(200));
        assert_eq!(service.title.as_deref(), Some("Welcome"));
        assert_eq!(service.technologies, ["Nginx", "React"]);
        assert_eq!(service.webserver.as_deref(), Some("nginx"));
        assert_eq!(
            service.redirect_location.as_deref(),
            Some("https://app.example.com/login")
        );
        assert_eq!(service.final_url, None);
        assert_eq!(service.tls_issuer_cn.as_deref(), Some("R3"));
        assert_eq!(service.tls_subject_cn.as_deref(), Some("app.example.com"));
    }

    #[test]
    fn security_headers_tls_details_and_cdn_are_parsed_with_an_allowlist() {
        let line = r#"{"url":"https://a.example.com","status_code":200,"cdn_name":"cloudflare","header":{"strict_transport_security":"max-age=1","set_cookie":"sid=secret","x_frame_options":"DENY","server":["a","b"]},"tls":{"version":"tls10","cipher":"AES","self_signed":true,"subject_an":["a.example.com"],"not_before":"2025-01-01T00:00:00Z"}}"#;
        let Some(Observation::HttpService(service)) = parse_line(line, &example_scope()).unwrap()
        else {
            panic!("expected an http service");
        };
        let headers = service.headers.unwrap();
        assert_eq!(headers.len(), 3);
        assert!(!headers.contains_key("set-cookie"));
        assert_eq!(headers["server"], "a, b");
        assert_eq!(service.tls_protocol.as_deref(), Some("tls10"));
        assert_eq!(service.tls_self_signed, Some(true));
        assert_eq!(service.tls_sans, ["a.example.com"]);
        assert_eq!(service.cdn_name.as_deref(), Some("cloudflare"));
        let cloud = r#"{"url":"https://a.example.com","cdn_name":"azure","cdn_type":"cloud"}"#;
        let Some(Observation::HttpService(service)) = parse_line(cloud, &example_scope()).unwrap()
        else {
            panic!("expected an http service");
        };
        assert_eq!(service.cdn_name.as_deref(), Some("azure"));
        assert_eq!(service.cdn_type.as_deref(), Some("cloud"));
        let bare = parse_line(r#"{"url":"https://a.example.com"}"#, &example_scope()).unwrap();
        let Some(Observation::HttpService(bare)) = bare else {
            panic!()
        };
        assert!(bare.headers.is_none());
    }

    #[test]
    fn hostile_title_is_sanitised_and_capped() {
        let line = format!(
            r#"{{"url":"https://a.example.com","title":"<b>x</b>\u202e\u0007{}"}}"#,
            "t".repeat(100_000)
        );
        let Some(Observation::HttpService(service)) = parse_line(&line, &example_scope()).unwrap()
        else {
            panic!("expected an http service");
        };
        let title = service.title.unwrap();
        assert_eq!(title.chars().count(), MAX_TITLE_CHARS);
        assert!(!title.contains(['\u{202e}', '\u{7}']));
    }

    #[test]
    fn failed_probes_and_out_of_scope_urls_are_dropped() {
        let scope = example_scope();
        assert_eq!(
            parse_line(r#"{"url":"https://a.example.com","failed":true}"#, &scope).unwrap(),
            None
        );
        assert_eq!(
            parse_line(r#"{"url":"https://evil-example.com"}"#, &scope).unwrap(),
            None
        );
        assert_eq!(
            parse_line(r#"{"url":"https://example.com@evil.com"}"#, &scope).unwrap(),
            None
        );
    }

    #[test]
    fn malformed_lines_error() {
        let scope = example_scope();
        for line in [
            "<html>",
            r#"{"title":"no url"}"#,
            r#"{"url":"https://a.example.com","status_code":"200"}"#,
            "[]",
        ] {
            assert!(parse_line(line, &scope).is_err(), "{line}");
        }
    }

    #[test]
    fn cookie_flags_are_read_per_cookie_without_values() {
        let line = r#"{"url":"https://a.example.com","header":{"set_cookie":"sid_8f3a9c1d22=SECRET; Expires=Wed, 21 Oct 2027 07:28:00 GMT; secure, theme=dark; Path=/, ok=1; Secure; HttpOnly, gone=; Max-Age=0"}}"#;
        let Some(Observation::HttpService(service)) = parse_line(line, &example_scope()).unwrap()
        else {
            panic!("expected an http service");
        };
        let flags: Vec<_> = service
            .weak_cookies
            .iter()
            .flatten()
            .map(|cookie| (cookie.name.as_str(), cookie.secure, cookie.http_only))
            .collect();
        assert_eq!(flags, [("sid_*", true, false), ("theme", false, false)]);
        assert!(!format!("{:?}", service.weak_cookies).contains("SECRET"));
    }

    #[test]
    fn only_cookie_names_are_read_from_set_cookie() {
        let line = r#"{"url":"https://a.example.com","header":{"set_cookie":"incap_ses_1=SECRET; Expires=Wed, 21 Oct 2027 07:28:00 GMT; Path=/, __cf_bm=OTHER; Path=/"}}"#;
        let Some(Observation::HttpService(service)) = parse_line(line, &example_scope()).unwrap()
        else {
            panic!("expected an http service");
        };
        assert_eq!(service.cookie_names, ["__cf_bm", "incap_ses_1"]);
        assert!(!format!("{service:?}").contains("SECRET"));
    }

    fn parsed(header: serde_json::Value) -> HttpService {
        let line = serde_json::json!({ "url": "https://a.example.com", "header": header });
        let Some(Observation::HttpService(service)) =
            parse_line(&line.to_string(), &example_scope()).unwrap()
        else {
            panic!("expected an http service");
        };
        *service
    }

    fn weak_names(set_cookie: &str) -> Option<Vec<String>> {
        parsed(serde_json::json!({ "set_cookie": set_cookie }))
            .weak_cookies
            .map(|cookies| cookies.into_iter().map(|cookie| cookie.name).collect())
    }

    #[test]
    fn deletion_cookies_count_as_expired() {
        for deletion in [
            "a=; Expires=Thu, 01 Jan 1970 00:00:00 GMT",
            "a=; expires=Thu, 01-Jan-1970 00:00:01 GMT; Path=/",
            "a=; Expires=Wed, 21 Oct 2015 07:28:00 GMT",
            "a=; Max-Age=-1",
            "a=; Max-Age=0; Expires=Wed, 21 Oct 2099 07:28:00 GMT",
        ] {
            assert_eq!(weak_names(deletion), None, "{deletion}");
        }
        for live in [
            "a=1; Expires=Wed, 21 Oct 2099 07:28:00 GMT",
            "a=1; Max-Age=60; Expires=Thu, 01 Jan 1970 00:00:00 GMT",
            "a=1; Max-Age=soon",
            "a=1; Expires=never",
        ] {
            assert_eq!(weak_names(live).unwrap(), ["a"], "{live}");
        }
        assert_eq!(cookie_date("Thu, 01 Jan 1970 00:00:00 GMT"), Some(0));
        assert_eq!(
            cookie_date("Tue, 29-Feb-2000 12:00:00 GMT"),
            Some(951_825_600)
        );
    }

    #[test]
    fn only_token_names_are_kept_and_random_pieces_masked() {
        let header = "ok=1; Secure; HttpOnly, a{secret}=2, x/y+z=3; Secure, \
                      .AspNetCore.Antiforgery.9TtSrW0hXlo=4, t_qwertyuiopasdfghjklzxcvbn=5, oauth2TokenId=6";
        assert_eq!(
            weak_names(header).unwrap(),
            [".AspNetCore.Antiforgery.*", "oauth2TokenId", "t_*"]
        );
        let service = parsed(serde_json::json!({ "set_cookie": header }));
        assert!(
            !service
                .cookie_names
                .iter()
                .any(|name| name.contains("secret"))
        );
    }

    #[test]
    fn a_long_policy_is_kept_whole_or_flagged_as_cut() {
        let csp = |length: usize| {
            parsed(serde_json::json!({ "content_security_policy": "a".repeat(length) }))
        };
        let whole = csp(MAX_CSP_CHARS);
        assert!(!whole.csp_truncated);
        assert_eq!(whole.headers.unwrap()[CSP_HEADER].len(), MAX_CSP_CHARS);
        assert!(csp(MAX_CSP_CHARS + 1).csp_truncated);
        // Trimming the cut value must not hide that it was cut.
        let spaced = format!("{} b", "a".repeat(MAX_CSP_CHARS - 1));
        assert!(parsed(serde_json::json!({ "content_security_policy": spaced })).csp_truncated);
    }
}
