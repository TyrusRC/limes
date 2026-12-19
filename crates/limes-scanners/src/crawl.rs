//! katana and gau: URL discovery that only feeds the DAST scanner. Both print one URL per line.

use std::ffi::OsString;
use std::num::NonZeroU32;

use crate::argv::{Argv, Headers};
use crate::error::{ParseError, TargetError};
use crate::observation::Observation;
use crate::sanitize::MAX_LINE_BYTES;
use crate::scope::Scope;
use crate::target::{FilePath, Hostname, Url};

const KATANA_SOURCE: &str = "katana";
const GAU_SOURCE: &str = "gau";
const MAX_CRAWL_DEPTH: u8 = 5;

/// Crawl depth between 1 and `MAX_CRAWL_DEPTH`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CrawlDepth(u8);

impl CrawlDepth {
    pub fn new(depth: u8) -> Result<Self, TargetError> {
        if (1..=MAX_CRAWL_DEPTH).contains(&depth) {
            Ok(Self(depth))
        } else {
            Err(TargetError::Invalid("crawl depth"))
        }
    }
}

#[derive(Debug, Clone)]
pub struct KatanaInput {
    pub urls_file: FilePath,
    pub depth: CrawlDepth,
    pub headers: Headers,
    pub threads: Option<NonZeroU32>,
    pub proxy: Option<Url>,
}

pub fn build_katana_argv(input: &KatanaInput) -> Vec<OsString> {
    Argv::new()
        .option("-list", &input.urls_file)
        .flags(&["-silent", "-jc"])
        .option("-kf", "all")
        .option("-d", input.depth.0)
        .option("-fs", "fqdn")
        .flag("-dr")
        .option_if_some("-proxy", input.proxy.as_ref())
        .option_if_some("-c", input.threads)
        .headers(&input.headers)
        .build()
}

/// gau queries web archives, not the target, so it carries no identity headers.
#[derive(Debug, Clone)]
pub struct GauInput {
    pub host: Hostname,
    pub threads: Option<NonZeroU32>,
    pub proxy: Option<Url>,
}

pub fn build_gau_argv(input: &GauInput) -> Vec<OsString> {
    Argv::new()
        .positional(&input.host)
        .option_if_some("--proxy", input.proxy.as_ref())
        .option_if_some("--threads", input.threads)
        .build()
}

fn parse_url_line(
    line: &str,
    scope: &Scope,
    source: &'static str,
) -> Result<Option<Observation>, ParseError> {
    if line.len() > MAX_LINE_BYTES {
        return Err(ParseError::LineTooLong {
            max: MAX_LINE_BYTES,
        });
    }
    let line = line.trim();
    if line.is_empty() {
        return Ok(None);
    }
    Ok(scope
        .admit_url(line)
        .map(|url| Observation::DiscoveredUrl { url, source }))
}

pub fn parse_katana_line(line: &str, scope: &Scope) -> Result<Option<Observation>, ParseError> {
    parse_url_line(line, scope, KATANA_SOURCE)
}

pub fn parse_gau_line(line: &str, scope: &Scope) -> Result<Option<Observation>, ParseError> {
    parse_url_line(line, scope, GAU_SOURCE)
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::*;
    use crate::argv::argv_strings;
    use crate::scope::tests::example_scope;

    fn katana_input(headers: Headers) -> KatanaInput {
        KatanaInput {
            urls_file: FilePath::parse(Path::new("/work/urls.txt")).unwrap(),
            depth: CrawlDepth::new(3).unwrap(),
            headers,
            threads: None,
            proxy: None,
        }
    }

    #[test]
    fn katana_argv_is_exact() {
        assert_eq!(
            argv_strings(&build_katana_argv(&katana_input(Headers::None))),
            [
                "-list",
                "/work/urls.txt",
                "-silent",
                "-jc",
                "-kf",
                "all",
                "-d",
                "3",
                "-fs",
                "fqdn",
                "-dr"
            ]
        );
    }

    #[test]
    fn katana_secret_headers_disable_redirects_and_use_file_references() {
        let secret = FilePath::parse(Path::new("/work/secrets/h1")).unwrap();
        let mut input = katana_input(Headers::Secret(vec![secret]));
        input.threads = NonZeroU32::new(10);
        input.proxy = Some(Url::parse("http://127.0.0.1:8080").unwrap());
        assert_eq!(
            argv_strings(&build_katana_argv(&input)),
            [
                "-list",
                "/work/urls.txt",
                "-silent",
                "-jc",
                "-kf",
                "all",
                "-d",
                "3",
                "-fs",
                "fqdn",
                "-dr",
                "-proxy",
                "http://127.0.0.1:8080",
                "-c",
                "10",
                "-H",
                "@/work/secrets/h1"
            ]
        );
    }

    #[test]
    fn katana_always_disables_redirects() {
        let plain = FilePath::parse(Path::new("/work/h")).unwrap();
        let argv = build_katana_argv(&katana_input(Headers::Plain(vec![plain])));
        assert!(argv_strings(&argv).contains(&"-dr"));
        let argv = build_katana_argv(&katana_input(Headers::None));
        assert!(argv_strings(&argv).contains(&"-dr"));
    }

    #[test]
    fn crawl_depth_is_bounded() {
        assert!(CrawlDepth::new(0).is_err());
        assert!(CrawlDepth::new(MAX_CRAWL_DEPTH + 1).is_err());
    }

    #[test]
    fn gau_argv_is_exact() {
        let input = GauInput {
            host: Hostname::parse("example.com").unwrap(),
            threads: NonZeroU32::new(4),
            proxy: Some(Url::parse("http://127.0.0.1:8080").unwrap()),
        };
        assert_eq!(
            argv_strings(&build_gau_argv(&input)),
            [
                "example.com",
                "--proxy",
                "http://127.0.0.1:8080",
                "--threads",
                "4"
            ]
        );
    }

    #[test]
    fn url_lines_are_scoped_and_cleaned() {
        let scope = example_scope();
        let Some(Observation::DiscoveredUrl { url, source }) =
            parse_katana_line("  https://app.example.com/a.js?x=1\u{202e} \n", &scope).unwrap()
        else {
            panic!("expected a url");
        };
        assert_eq!(
            (url.as_str(), source),
            ("https://app.example.com/a.js?x=1", KATANA_SOURCE)
        );
        for outside in [
            "https://evil-example.com/a",
            "https://cdn.other.net/a.js",
            "not a url",
            "javascript:alert(1)",
        ] {
            assert_eq!(parse_gau_line(outside, &scope).unwrap(), None, "{outside}");
        }
        assert_eq!(parse_gau_line("", &scope).unwrap(), None);
    }

    #[test]
    fn oversized_line_is_an_error() {
        let line = format!("https://a.example.com/{}", "a".repeat(MAX_LINE_BYTES));
        assert!(parse_gau_line(&line, &example_scope()).is_err());
    }
}
