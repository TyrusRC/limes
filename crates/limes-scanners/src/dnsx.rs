//! dnsx: bulk DNS resolution (A, AAAA, CNAME). Reads JSONL from stdout.

use std::ffi::OsString;
use std::net::{IpAddr, SocketAddr};

use serde::Deserialize;

use crate::argv::Argv;
use crate::error::ParseError;
use crate::json::decode_line;
use crate::observation::Observation;
use crate::sanitize::MAX_ITEMS_PER_FIELD;
use crate::scope::Scope;
use crate::target::{FilePath, Hostname};

#[derive(Debug, Clone)]
pub struct DnsxInput {
    pub hosts_file: FilePath,
    /// The resolvers to ask. Empty leaves dnsx its built-in public ones, which many networks do not let out.
    pub resolvers: Vec<IpAddr>,
}

pub fn build_argv(input: &DnsxInput) -> Vec<OsString> {
    let resolvers = input
        .resolvers
        .iter()
        .map(|address| SocketAddr::new(*address, 53).to_string())
        .collect::<Vec<_>>()
        .join(",");
    Argv::new()
        .option("-l", &input.hosts_file)
        .flags(&["-a", "-aaaa", "-cname", "-resp", "-json", "-silent"])
        .option_if_some("-r", Some(resolvers).filter(|list| !list.is_empty()))
        .build()
}

#[derive(Deserialize)]
struct Record {
    host: String,
    #[serde(default)]
    a: Vec<String>,
    #[serde(default)]
    aaaa: Vec<String>,
    #[serde(default)]
    cname: Vec<String>,
}

/// Unparseable addresses and CNAMEs are skipped, not fatal. CNAME targets are facts about an in-scope host and
/// are often third-party names, so they are kept without a scope check.
pub fn parse_line(line: &str, scope: &Scope) -> Result<Option<Observation>, ParseError> {
    let Some(record) = decode_line::<Record>(line)? else {
        return Ok(None);
    };
    let Some(host) = scope.admit_name(&record.host)? else {
        return Ok(None);
    };
    let mut addresses: Vec<IpAddr> = Vec::new();
    for address in record
        .a
        .iter()
        .chain(&record.aaaa)
        .filter_map(|text| text.parse().ok())
    {
        if !addresses.contains(&address) && addresses.len() < MAX_ITEMS_PER_FIELD {
            addresses.push(address);
        }
    }
    let mut cnames: Vec<Hostname> = Vec::new();
    for cname in record
        .cname
        .iter()
        .filter_map(|text| Hostname::parse(text).ok())
    {
        if !cnames.contains(&cname) && cnames.len() < MAX_ITEMS_PER_FIELD {
            cnames.push(cname);
        }
    }
    if addresses.is_empty() && cnames.is_empty() {
        return Ok(None);
    }
    Ok(Some(Observation::Resolution {
        host,
        addresses,
        cnames,
    }))
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::*;
    use crate::argv::argv_strings;
    use crate::scope::tests::example_scope;

    #[test]
    fn argv_is_exact() {
        let input = DnsxInput {
            hosts_file: FilePath::parse(Path::new("/work/hosts.txt")).unwrap(),
            resolvers: vec!["127.0.0.11".parse().unwrap(), "::1".parse().unwrap()],
        };
        assert_eq!(
            argv_strings(&build_argv(&input)),
            [
                "-l",
                "/work/hosts.txt",
                "-a",
                "-aaaa",
                "-cname",
                "-resp",
                "-json",
                "-silent",
                "-r",
                "127.0.0.11:53,[::1]:53"
            ]
        );
    }

    #[test]
    fn resolution_dedups_addresses_and_normalises_names() {
        let line = r#"{"host":"App.Example.com","a":["93.184.216.34","93.184.216.34"],"aaaa":["2606:2800:220:1::1"],"cname":["Edge.CDN.net."],"status_code":"NOERROR"}"#;
        let Some(Observation::Resolution {
            host,
            addresses,
            cnames,
        }) = parse_line(line, &example_scope()).unwrap()
        else {
            panic!("expected a resolution");
        };
        assert_eq!(host.as_str(), "app.example.com");
        assert_eq!(addresses.len(), 2);
        assert_eq!(cnames[0].as_str(), "edge.cdn.net");
    }

    #[test]
    fn bad_addresses_are_skipped_and_empty_records_dropped() {
        let scope = example_scope();
        assert_eq!(
            parse_line(r#"{"host":"bad.example.com","a":["not-an-ip"]}"#, &scope).unwrap(),
            None
        );
        assert_eq!(
            parse_line(r#"{"host":"evil.com","a":["1.2.3.4"]}"#, &scope).unwrap(),
            None
        );
    }

    #[test]
    fn malformed_lines_error() {
        let scope = example_scope();
        for line in [
            "not json",
            r#"{"a":["1.2.3.4"]}"#,
            r#"{"host":"x.example.com","a":"x"}"#,
            r#"{"host":"x.example.com","a":[7]}"#,
        ] {
            assert!(parse_line(line, &scope).is_err(), "{line}");
        }
    }
}
