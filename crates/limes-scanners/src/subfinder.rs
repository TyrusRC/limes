//! subfinder: passive subdomain discovery. Reads JSONL from stdout; a bare hostname line is accepted too.

use std::ffi::OsString;
use std::num::NonZeroU32;

use serde::Deserialize;

use crate::argv::Argv;
use crate::error::ParseError;
use crate::json::decode_line;
use crate::observation::Observation;
use crate::sanitize::{MAX_LABEL_CHARS, clean_text};
use crate::scope::Scope;
use crate::target::{Hostname, Url};

const DEFAULT_SOURCE: &str = "subfinder";
const SOURCE_SEPARATOR: &str = ",";

#[derive(Debug, Clone)]
pub struct SubfinderInput {
    pub domain: Hostname,
    pub proxy: Option<Url>,
    pub timeout_seconds: Option<NonZeroU32>,
    pub threads: Option<NonZeroU32>,
}

pub fn build_argv(input: &SubfinderInput) -> Vec<OsString> {
    Argv::new()
        .option("-d", &input.domain)
        .option_if_some("-proxy", input.proxy.as_ref())
        .option_if_some("-timeout", input.timeout_seconds)
        .option_if_some("-t", input.threads)
        .flags(&["-json", "-silent"])
        .build()
}

#[derive(Deserialize)]
#[serde(untagged)]
enum Sources {
    One(String),
    Many(Vec<String>),
}

#[derive(Deserialize)]
struct Record {
    host: String,
    source: Option<Sources>,
}

pub fn parse_line(line: &str, scope: &Scope) -> Result<Option<Observation>, ParseError> {
    let (host, source) = if line.trim_start().starts_with('{') {
        let Some(record) = decode_line::<Record>(line)? else {
            return Ok(None);
        };
        let source = match record.source {
            Some(Sources::One(source)) => source,
            Some(Sources::Many(sources)) => sources.join(SOURCE_SEPARATOR),
            None => String::new(),
        };
        (record.host, source)
    } else {
        (line.trim().to_owned(), String::new())
    };
    if host.is_empty() {
        return Ok(None);
    }
    let source = match clean_text(&source, MAX_LABEL_CHARS) {
        cleaned if cleaned.is_empty() => DEFAULT_SOURCE.to_owned(),
        cleaned => cleaned,
    };
    Ok(scope
        .admit_name(&host)?
        .map(|name| Observation::Subdomain { name, source }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::argv::argv_strings;
    use crate::scope::tests::example_scope;

    #[test]
    fn argv_is_exact() {
        let input = SubfinderInput {
            domain: Hostname::parse("example.com").unwrap(),
            proxy: Some(Url::parse("http://127.0.0.1:3128").unwrap()),
            timeout_seconds: NonZeroU32::new(30),
            threads: NonZeroU32::new(10),
        };
        assert_eq!(
            argv_strings(&build_argv(&input)),
            [
                "-d",
                "example.com",
                "-proxy",
                "http://127.0.0.1:3128",
                "-timeout",
                "30",
                "-t",
                "10",
                "-json",
                "-silent"
            ]
        );
    }

    #[test]
    fn minimal_argv_has_no_optional_flags() {
        let input = SubfinderInput {
            domain: Hostname::parse("example.com").unwrap(),
            proxy: None,
            timeout_seconds: None,
            threads: None,
        };
        assert_eq!(
            argv_strings(&build_argv(&input)),
            ["-d", "example.com", "-json", "-silent"]
        );
    }

    #[test]
    fn json_line_yields_subdomain_with_joined_sources() {
        let line = r#"{"host":"API.example.com","input":"example.com","source":["crtsh","alienvault"],"extra":1}"#;
        let observation = parse_line(line, &example_scope()).unwrap().unwrap();
        assert_eq!(
            observation,
            Observation::Subdomain {
                name: Hostname::parse("api.example.com").unwrap(),
                source: "crtsh,alienvault".into()
            }
        );
    }

    #[test]
    fn bare_hostname_line_uses_default_source() {
        let observation = parse_line("www.example.com\n", &example_scope())
            .unwrap()
            .unwrap();
        assert!(
            matches!(observation, Observation::Subdomain { source, .. } if source == DEFAULT_SOURCE)
        );
    }

    #[test]
    fn out_of_scope_names_are_dropped_case_insensitively() {
        let scope = example_scope();
        for host in [
            "evil-example.com",
            "EVIL-EXAMPLE.COM",
            "example.com.evil.com",
            "notexample.com",
        ] {
            let line = format!(r#"{{"host":"{host}","source":"x"}}"#);
            assert_eq!(parse_line(&line, &scope).unwrap(), None, "{host}");
            assert_eq!(parse_line(host, &scope).unwrap(), None, "{host}");
        }
        assert!(parse_line("WWW.Example.COM", &scope).unwrap().is_some());
    }

    #[test]
    fn malformed_and_hostile_lines_error_without_panicking() {
        let scope = example_scope();
        assert!(parse_line("{not json", &scope).is_err());
        assert!(parse_line(r#"{"host":5}"#, &scope).is_err());
        assert!(parse_line("bad host.example.com", &scope).is_err());
        assert!(parse_line(&"a".repeat(2 * crate::sanitize::MAX_LINE_BYTES), &scope).is_err());
        assert_eq!(parse_line("   ", &scope).unwrap(), None);
    }

    #[test]
    fn source_is_sanitised_and_capped() {
        let line = format!(
            r#"{{"host":"a.example.com","source":"{}\u202e\u0000x"}}"#,
            "s".repeat(1000)
        );
        let Some(Observation::Subdomain { source, .. }) =
            parse_line(&line, &example_scope()).unwrap()
        else {
            panic!("expected a subdomain");
        };
        assert_eq!(source.chars().count(), MAX_LABEL_CHARS);
    }
}
