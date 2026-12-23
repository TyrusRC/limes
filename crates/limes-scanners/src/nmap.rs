//! nmap: service detection (`-sV`) on ports another scanner found open but could not identify. The open ports and
//! the `<service>` name, product and version are taken from the XML report; no NSE scripts are run.

use std::ffi::OsString;
use std::net::IpAddr;
use std::num::NonZeroU32;

use quick_xml::events::{BytesStart, Event};
use quick_xml::{Reader, XmlVersion};

use crate::argv::{Argv, PortList};
use crate::error::ParseError;
use crate::json::check_document_size;
use crate::observation::{Observation, PortService, Protocol};
use crate::sanitize::{MAX_LABEL_CHARS, clean_text};
use crate::scope::Scope;
use crate::target::Host;

#[derive(Debug, Clone)]
pub struct NmapInput {
    pub host: Host,
    pub ports: PortList,
    pub max_rate: Option<NonZeroU32>,
}

/// XML goes to stdout (`-oX -`). `-Pn` because discovery already proved the host is up; `-n` so nmap does no reverse
/// DNS and the report names the address it was given.
pub fn build_argv(input: &NmapInput) -> Vec<OsString> {
    Argv::new()
        .flags(&["-n", "-Pn", "-sV"])
        .option("-oX", "-")
        .option("-p", &input.ports)
        .option_if_some("--max-rate", input.max_rate)
        .positional(&input.host)
        .build()
}

fn attribute(element: &BytesStart<'_>, name: &str) -> Result<Option<String>, ParseError> {
    for attribute in element.attributes() {
        let attribute = attribute.map_err(|error| ParseError::Xml(error.to_string()))?;
        if attribute.key.as_ref() == name {
            let value = attribute
                .normalized_value(XmlVersion::Implicit1_0)
                .map_err(|error| ParseError::Xml(error.to_string()))?;
            return Ok(Some(value.into_owned()));
        }
    }
    Ok(None)
}

#[derive(Default)]
struct HostReport {
    address: Option<IpAddr>,
    hostname: Option<String>,
    ports: Vec<(u16, Protocol, Option<PortService>)>,
}

struct PendingPort {
    number: u16,
    protocol: Option<Protocol>,
    /// The `<state>` said open, so the port is in the host's list and a later `<service>` belongs to it.
    is_open: bool,
}

fn protocol_of(label: Option<String>) -> Option<Protocol> {
    match label.as_deref() {
        Some("tcp") => Some(Protocol::Tcp),
        Some("udp") => Some(Protocol::Udp),
        _ => None,
    }
}

fn observations_of(report: HostReport, scope: &Scope) -> Result<Vec<Observation>, ParseError> {
    let Some(address) = report.address else {
        return Ok(Vec::new());
    };
    let name = report.hostname.unwrap_or_else(|| address.to_string());
    let Some(host) = scope.admit_host(&name)? else {
        return Ok(Vec::new());
    };
    Ok(report
        .ports
        .into_iter()
        .map(|(port, protocol, service)| Observation::OpenPort {
            host: host.clone(),
            address,
            port,
            protocol,
            service,
        })
        .collect())
}

/// One `OpenPort` per open port of every in-scope host in an nmap XML report.
pub fn parse_xml(document: &str, scope: &Scope) -> Result<Vec<Observation>, ParseError> {
    check_document_size(document)?;
    let mut reader = Reader::from_str(document);
    let mut observations = Vec::new();
    let mut host: Option<HostReport> = None;
    let mut port: Option<PendingPort> = None;
    loop {
        let event = reader
            .read_event()
            .map_err(|error| ParseError::Xml(error.to_string()))?;
        match event {
            Event::Eof => break,
            Event::Start(ref element) | Event::Empty(ref element) => {
                match (element.name().as_ref(), host.as_mut()) {
                    ("host", _) => host = Some(HostReport::default()),
                    ("address", Some(report)) => {
                        let is_ip = attribute(element, "addrtype")?
                            .is_some_and(|kind| kind == "ipv4" || kind == "ipv6");
                        if is_ip && report.address.is_none() {
                            let text = attribute(element, "addr")?.unwrap_or_default();
                            report.address =
                                Some(text.parse().map_err(|_| ParseError::InvalidValue("addr"))?);
                        }
                    }
                    ("hostname", Some(report)) if report.hostname.is_none() => {
                        report.hostname = attribute(element, "name")?
                    }
                    ("port", Some(_)) => {
                        let number =
                            attribute(element, "portid")?.and_then(|text| text.parse().ok());
                        let protocol = protocol_of(attribute(element, "protocol")?);
                        port = number.map(|number| PendingPort {
                            number,
                            protocol,
                            is_open: false,
                        });
                    }
                    ("state", Some(report)) => {
                        let is_open =
                            attribute(element, "state")?.is_some_and(|state| state == "open");
                        if let (true, Some(pending)) = (is_open, port.as_mut())
                            && let Some(protocol) = pending.protocol
                        {
                            report.ports.push((pending.number, protocol, None));
                            pending.is_open = true;
                        }
                    }
                    ("service", Some(report)) if port.as_ref().is_some_and(|port| port.is_open) => {
                        let field = |name| -> Result<Option<String>, ParseError> {
                            Ok(attribute(element, name)?
                                .map(|value| clean_text(&value, MAX_LABEL_CHARS))
                                .filter(|value| !value.is_empty() && value != "unknown"))
                        };
                        let service = PortService {
                            name: field("name")?,
                            product: field("product")?,
                            version: field("version")?,
                            not_probed: false,
                        };
                        if let Some(last) = report.ports.last_mut() {
                            last.2 = Some(service);
                        }
                    }
                    _ => {}
                }
            }
            Event::End(ref element) => match element.name().as_ref() {
                "port" => port = None,
                "host" => {
                    if let Some(report) = host.take() {
                        observations.extend(observations_of(report, scope)?);
                    }
                }
                _ => {}
            },
            _ => {}
        }
    }
    Ok(observations)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::argv::argv_strings;
    use crate::scope::tests::example_scope;
    use crate::target::{Hostname, IpAddress};

    #[test]
    fn argv_is_exact() {
        let input = NmapInput {
            host: Host::Name(Hostname::parse("app.example.com").unwrap()),
            ports: PortList::new(vec![22, 443]).unwrap(),
            max_rate: NonZeroU32::new(100),
        };
        assert_eq!(
            argv_strings(&build_argv(&input)),
            [
                "-n",
                "-Pn",
                "-sV",
                "-oX",
                "-",
                "-p",
                "22,443",
                "--max-rate",
                "100",
                "app.example.com"
            ]
        );
        let by_address = NmapInput {
            host: Host::Address(IpAddress::parse("198.51.100.7").unwrap()),
            max_rate: None,
            ..input
        };
        assert_eq!(
            argv_strings(&build_argv(&by_address)).last(),
            Some(&"198.51.100.7")
        );
    }

    #[test]
    fn argv_never_enables_scripts() {
        let input = NmapInput {
            host: Host::Address(IpAddress::parse("198.51.100.7").unwrap()),
            ports: PortList::new(vec![80]).unwrap(),
            max_rate: None,
        };
        let argv = build_argv(&input);
        assert!(
            argv_strings(&argv)
                .iter()
                .all(|argument| !argument.contains("script")
                    && *argument != "-sC"
                    && *argument != "-A")
        );
    }

    #[test]
    fn xml_without_open_ports_or_scope_yields_nothing() {
        let xml = r#"<nmaprun><host><address addr="203.0.113.9" addrtype="ipv4"/><ports><port protocol="tcp" portid="22"><state state="open"/></port></ports></host></nmaprun>"#;
        assert!(parse_xml(xml, &example_scope()).unwrap().is_empty());
    }

    #[test]
    fn malformed_xml_is_an_error() {
        assert!(parse_xml("<nmaprun><host></nmaprun>", &example_scope()).is_err());
    }
}
