//! naabu: port discovery. Reads JSONL from stdout.

use std::ffi::OsString;
use std::net::IpAddr;
use std::num::NonZeroU32;

use serde::Deserialize;

use crate::argv::{Argv, PortList};
use crate::error::ParseError;
use crate::json::decode_line;
use crate::observation::{Observation, Protocol};
use crate::scope::Scope;
use crate::target::FilePath;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PortSelection {
    Top100,
    Top1000,
    All,
    List(PortList),
}

#[derive(Debug, Clone)]
pub struct NaabuInput {
    pub targets_file: FilePath,
    pub ports: PortSelection,
    pub exclude_ports: Option<PortList>,
    pub threads: Option<NonZeroU32>,
    pub rate_limit: Option<NonZeroU32>,
    pub timeout_seconds: Option<NonZeroU32>,
    pub passive: bool,
}

pub fn build_argv(input: &NaabuInput) -> Vec<OsString> {
    let argv = Argv::new()
        .flag("-json")
        .flag("-exclude-cdn")
        .option("-list", &input.targets_file);
    let argv = match &input.ports {
        PortSelection::Top100 => argv.option("-top-ports", 100),
        PortSelection::Top1000 => argv.option("-top-ports", 1000),
        PortSelection::All => argv.option("-p", "-"),
        PortSelection::List(ports) => argv.option("-p", ports),
    };
    argv.option_if_some("-c", input.threads)
        .option_if_some("-rate", input.rate_limit)
        .option_if_some(
            "-timeout",
            input.timeout_seconds.map(|seconds| format!("{seconds}s")),
        )
        .flag_if(input.passive, "-passive")
        .option_if_some("-exclude-ports", input.exclude_ports.as_ref())
        .flag("-silent")
        .build()
}

#[derive(Deserialize)]
struct Record {
    host: Option<String>,
    ip: String,
    port: u16,
    protocol: Option<String>,
}

pub fn parse_line(line: &str, scope: &Scope) -> Result<Option<Observation>, ParseError> {
    let Some(record) = decode_line::<Record>(line)? else {
        return Ok(None);
    };
    let address: IpAddr = record
        .ip
        .parse()
        .map_err(|_| ParseError::InvalidValue("ip"))?;
    let protocol = match record
        .protocol
        .as_deref()
        .map(str::to_ascii_lowercase)
        .as_deref()
    {
        None | Some("tcp") => Protocol::Tcp,
        Some("udp") => Protocol::Udp,
        Some(_) => return Err(ParseError::InvalidValue("protocol")),
    };
    // Port 0 is naabu's placeholder for "host is up", not an open port.
    if record.port == 0 {
        return Ok(None);
    }
    let host = match record.host.as_deref().filter(|host| !host.is_empty()) {
        Some(host) => host.to_owned(),
        None => address.to_string(),
    };
    Ok(scope.admit_host(&host)?.map(|host| Observation::OpenPort {
        host,
        address,
        port: record.port,
        protocol,
    }))
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::*;
    use crate::argv::argv_strings;
    use crate::scope::tests::example_scope;

    fn input(ports: PortSelection) -> NaabuInput {
        NaabuInput {
            targets_file: FilePath::parse(Path::new("/work/hosts.txt")).unwrap(),
            ports,
            exclude_ports: None,
            threads: None,
            rate_limit: None,
            timeout_seconds: None,
            passive: false,
        }
    }

    #[test]
    fn argv_for_each_port_selection() {
        let base = ["-json", "-exclude-cdn", "-list", "/work/hosts.txt"];
        let cases = [
            (PortSelection::Top100, vec!["-top-ports", "100"]),
            (PortSelection::Top1000, vec!["-top-ports", "1000"]),
            (PortSelection::All, vec!["-p", "-"]),
            (
                PortSelection::List(PortList::new(vec![22, 8080]).unwrap()),
                vec!["-p", "22,8080"],
            ),
        ];
        for (ports, expected) in cases {
            let argv = build_argv(&input(ports));
            let mut want: Vec<&str> = base.to_vec();
            want.extend(expected);
            want.push("-silent");
            assert_eq!(argv_strings(&argv), want);
        }
    }

    #[test]
    fn argv_with_every_option() {
        let mut full = input(PortSelection::Top100);
        full.exclude_ports = Some(PortList::new(vec![25]).unwrap());
        full.threads = NonZeroU32::new(25);
        full.rate_limit = NonZeroU32::new(500);
        full.timeout_seconds = NonZeroU32::new(10);
        full.passive = true;
        assert_eq!(
            argv_strings(&build_argv(&full)),
            [
                "-json",
                "-exclude-cdn",
                "-list",
                "/work/hosts.txt",
                "-top-ports",
                "100",
                "-c",
                "25",
                "-rate",
                "500",
                "-timeout",
                "10s",
                "-passive",
                "-exclude-ports",
                "25",
                "-silent"
            ]
        );
    }

    #[test]
    fn port_list_rejects_empty_and_zero() {
        assert!(PortList::new(vec![]).is_err());
        assert!(PortList::new(vec![80, 0]).is_err());
    }

    #[test]
    fn open_port_line_is_parsed() {
        let line = r#"{"host":"WWW.example.com","ip":"198.51.100.7","timestamp":"t","port":443,"protocol":"tcp","tls":true}"#;
        assert_eq!(
            parse_line(line, &example_scope()).unwrap(),
            Some(Observation::OpenPort {
                host: "www.example.com".into(),
                address: "198.51.100.7".parse().unwrap(),
                port: 443,
                protocol: Protocol::Tcp
            })
        );
    }

    #[test]
    fn ip_only_line_uses_the_address_as_host_and_respects_scope() {
        let scope = example_scope();
        assert!(
            parse_line(r#"{"ip":"198.51.100.7","port":22}"#, &scope)
                .unwrap()
                .is_some()
        );
        assert_eq!(
            parse_line(r#"{"ip":"203.0.113.9","port":22}"#, &scope).unwrap(),
            None
        );
        assert_eq!(
            parse_line(
                r#"{"host":"evil-example.com","ip":"198.51.100.7","port":22}"#,
                &scope
            )
            .unwrap(),
            None
        );
        assert_eq!(
            parse_line(r#"{"ip":"198.51.100.7","port":0}"#, &scope).unwrap(),
            None
        );
    }

    #[test]
    fn malformed_lines_error() {
        let scope = example_scope();
        for line in [
            "garbage",
            r#"{"ip":"198.51.100.7","port":70000}"#,
            r#"{"ip":"nope","port":1}"#,
            r#"{"ip":"198.51.100.7","port":1,"protocol":"icmp"}"#,
            r#"{"port":1}"#,
        ] {
            assert!(parse_line(line, &scope).is_err(), "{line}");
        }
    }
}
