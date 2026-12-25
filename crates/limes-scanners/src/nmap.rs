//! nmap: service detection (`-sV`) and a fixed set of safe NSE scripts on ports another scanner found open but did
//! not fully identify. The open ports, the `<service>` name, product and version and the script output are taken from
//! the XML report.

use std::ffi::OsString;
use std::net::IpAddr;
use std::num::NonZeroU32;

use quick_xml::events::{BytesStart, Event};
use quick_xml::{Reader, XmlVersion};

use crate::argv::{Argv, PortList};
use crate::error::ParseError;
use crate::json::check_document_size;
use crate::observation::{Observation, PortService, Protocol};
use crate::sanitize::{MAX_EVIDENCE_CHARS, MAX_LABEL_CHARS, clean_text};
use crate::scope::Scope;
use crate::target::{FilePath, Host};

/// The only NSE scripts that can run, with their categories as nmap's own `script.db` lists them: each is `safe` and
/// none logs in.
const SCRIPTS: [(&str, &str); 5] = [
    ("rdp-enum-encryption", r#""discovery", "safe""#),
    ("smtp-commands", r#""default", "discovery", "safe""#),
    ("ssh-hostkey", r#""default", "discovery", "safe""#),
    ("ssh2-enum-algos", r#""discovery", "safe""#),
    ("ssl-cert", r#""default", "discovery", "safe""#),
];

/// `--script`: the names of [`SCRIPTS`], guarded by category.
pub const SCRIPT_SELECTION: &str = "(rdp-enum-encryption or smtp-commands or ssh-hostkey or ssh2-enum-algos \
or ssl-cert) and safe and not (auth or broadcast or brute or dos or exploit or external or fuzzer or intrusive \
or malware or vuln)";

/// The private `scripts/script.db` of the data directory given to nmap. `--script` cannot keep scripts out: `-sV`
/// also runs every script of the `version` category that the database lists, some of which talk to the service at
/// length (`mqtt-subscribe` collects other people's messages, `s7-info` and friends query industrial controllers).
/// With this database in front of nmap's own, only the scripts above exist. The script files themselves are still
/// nmap's.
pub fn script_database() -> Vec<String> {
    SCRIPTS
        .iter()
        .map(|(name, categories)| {
            format!(r#"Entry {{ filename = "{name}.nse", categories = {{ {categories}, }} }}"#)
        })
        .collect()
}
const MAX_SCRIPTS_PER_PORT: usize = 8;

#[derive(Debug, Clone)]
pub struct NmapInput {
    pub host: Host,
    pub ports: PortList,
    pub max_rate: Option<NonZeroU32>,
    /// A directory holding [`script_database`] as `scripts/script.db`. It must exist: nmap silently falls back to
    /// its own database otherwise.
    pub data_dir: FilePath,
}

/// `--unprivileged -sT`: a connect scan, whatever the binary's file capabilities or a distribution wrapper would
/// pick. A SYN scan needs raw sockets, which the worker's sandbox refuses (`no_new_privs`), and has reported open
/// local ports as filtered. XML goes to stdout (`-oX -`). `-Pn` because discovery already proved the host is up; `-n` so nmap does no reverse
/// DNS and the report names the address it was given.
pub fn build_argv(input: &NmapInput) -> Vec<OsString> {
    let argv = Argv::new().flags(&["--unprivileged", "-sT", "-n", "-Pn", "-sV"]);
    // Without `-6` nmap skips an IPv6 address and still exits successfully. A hostname has no colon.
    let argv = if input.host.to_string().contains(':') {
        argv.flag("-6")
    } else {
        argv
    };
    argv.option("--datadir", &input.data_dir)
        .option("--script", SCRIPT_SELECTION)
        .option("--script-timeout", "30s")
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

/// The name of a service nmap found inside TLS.
fn over_tls(name: String) -> String {
    match name.as_str() {
        "http" | "imap" | "pop3" | "smtp" | "ldap" => format!("{name}s"),
        _ => name,
    }
}

/// One `OpenPort` per open port of every in-scope host in an nmap XML report. A report without any host is an error:
/// nmap skipped the target and scanned nothing, whatever its exit status. A host that answers nothing is listed.
pub fn parse_xml(document: &str, scope: &Scope) -> Result<Vec<Observation>, ParseError> {
    check_document_size(document)?;
    let mut reader = Reader::from_str(document);
    let mut observations = Vec::new();
    let mut host: Option<HostReport> = None;
    let mut port: Option<PendingPort> = None;
    let mut has_host = false;
    loop {
        let event = reader
            .read_event()
            .map_err(|error| ParseError::Xml(error.to_string()))?;
        match event {
            Event::Eof => break,
            Event::Start(ref element) | Event::Empty(ref element) => {
                match (element.name().as_ref(), host.as_mut()) {
                    ("host", _) => {
                        has_host = true;
                        host = Some(HostReport::default());
                    }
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
                        // `method="table"` is a guess from the port number, not an identification.
                        let is_guess =
                            attribute(element, "method")?.is_some_and(|method| method == "table");
                        let tls =
                            attribute(element, "tunnel")?.is_some_and(|tunnel| tunnel == "ssl");
                        let named = if is_guess { None } else { field("name")? };
                        let service = PortService {
                            name: named.map(|name| if tls { over_tls(name) } else { name }),
                            product: field("product")?,
                            version: field("version")?,
                            not_probed: false,
                            scripts: Default::default(),
                        };
                        if let Some(last) = report.ports.last_mut() {
                            let scripts = last.2.take().map(|old| old.scripts).unwrap_or_default();
                            last.2 = Some(PortService { scripts, ..service });
                        }
                    }
                    // Only scripts inside an open `<port>`: host scripts have no port to belong to.
                    ("script", Some(report)) if port.as_ref().is_some_and(|port| port.is_open) => {
                        let id = clean_text(
                            &attribute(element, "id")?.unwrap_or_default(),
                            MAX_LABEL_CHARS,
                        );
                        let output = clean_text(
                            &attribute(element, "output")?.unwrap_or_default(),
                            MAX_EVIDENCE_CHARS,
                        );
                        if let Some(last) = report.ports.last_mut()
                            && SCRIPTS.iter().any(|(name, _)| *name == id)
                            && !output.is_empty()
                        {
                            let service = last.2.get_or_insert_with(|| PortService {
                                name: None,
                                product: None,
                                version: None,
                                not_probed: false,
                                scripts: Default::default(),
                            });
                            if service.scripts.len() < MAX_SCRIPTS_PER_PORT {
                                service.scripts.insert(id, output);
                            }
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
    if !has_host {
        return Err(ParseError::InvalidValue("nmap scanned no host"));
    }
    Ok(observations)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::argv::argv_strings;
    use crate::scope::tests::example_scope;
    use crate::target::{Hostname, IpAddress};

    fn data_dir() -> FilePath {
        FilePath::parse(std::path::Path::new("/jobs/1/nmap-data")).unwrap()
    }

    #[test]
    fn ipv6_targets_are_scanned_with_minus_6() {
        let argv = build_argv(&NmapInput {
            host: Host::Address(IpAddress::parse("2001:db8::7").unwrap()),
            ports: PortList::new(vec![22]).unwrap(),
            max_rate: None,
            data_dir: data_dir(),
        });
        assert!(argv_strings(&argv).contains(&"-6"));
    }

    #[test]
    fn a_report_without_a_host_is_an_error_and_a_silent_host_is_not() {
        let scope = example_scope();
        assert!(
            parse_xml(
                r#"<nmaprun><runstats><hosts total="0"/></runstats></nmaprun>"#,
                &scope
            )
            .is_err()
        );
        let silent = r#"<nmaprun><host><status state="up"/><address addr="203.0.113.9" addrtype="ipv4"/><ports><port protocol="tcp" portid="22"><state state="filtered"/></port></ports></host></nmaprun>"#;
        assert!(parse_xml(silent, &scope).unwrap().is_empty());
    }

    #[test]
    fn the_private_database_lists_the_selected_scripts_only() {
        let lines = script_database();
        assert_eq!(lines.len(), SCRIPTS.len());
        for (name, categories) in SCRIPTS {
            assert!(SCRIPT_SELECTION.contains(name), "{name}");
            assert!(categories.contains("safe") && !categories.contains("version"));
        }
    }

    #[test]
    fn argv_is_exact() {
        let input = NmapInput {
            host: Host::Name(Hostname::parse("app.example.com").unwrap()),
            ports: PortList::new(vec![22, 443]).unwrap(),
            max_rate: NonZeroU32::new(100),
            data_dir: data_dir(),
        };
        assert_eq!(
            argv_strings(&build_argv(&input)),
            [
                "--unprivileged",
                "-sT",
                "-n",
                "-Pn",
                "-sV",
                "--datadir",
                "/jobs/1/nmap-data",
                "--script",
                SCRIPT_SELECTION,
                "--script-timeout",
                "30s",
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
    fn only_named_safe_scripts_can_run() {
        let (names, filter) = SCRIPT_SELECTION.split_once(") and safe and not (").unwrap();
        for category in [
            "vuln",
            "intrusive",
            "brute",
            "exploit",
            "dos",
            "auth",
            "external",
        ] {
            assert!(filter.contains(category), "{category}");
        }
        for name in names.trim_start_matches('(').split(" or ") {
            // A script name, never a category or a wildcard.
            assert!(name.contains('-') && !name.contains('*'), "{name}");
        }
        let argv = build_argv(&NmapInput {
            host: Host::Address(IpAddress::parse("198.51.100.7").unwrap()),
            ports: PortList::new(vec![80]).unwrap(),
            max_rate: None,
            data_dir: data_dir(),
        });
        assert!(
            argv_strings(&argv)
                .iter()
                .all(|argument| !["-sC", "-A", "--script-args"].contains(argument))
        );
    }

    #[test]
    fn script_output_is_kept_and_table_guesses_are_not_identifications() {
        let xml = r#"<nmaprun><host><address addr="93.184.216.34" addrtype="ipv4"/><ports><port protocol="tcp" portid="22"><state state="open"/><service name="ssh" method="table"/><script id="ssh-hostkey" output="&#xa;  256 aa:bb (ED25519)"/><script id="mqtt-subscribe" output="someone else's message"/></port><port protocol="tcp" portid="443"><state state="open"/><service name="http" tunnel="ssl" method="probed"/></port></ports><hostscript><script id="x" output="y"/></hostscript></host></nmaprun>"#;
        let scope = Scope::new(Vec::new(), vec!["93.184.216.34".parse().unwrap()]);
        let found = parse_xml(xml, &scope).unwrap();
        let Some(Observation::OpenPort {
            service: Some(service),
            ..
        }) = found.first()
        else {
            panic!("{found:?}");
        };
        assert_eq!(service.name, None);
        assert_eq!(service.scripts.len(), 1);
        let Some(Observation::OpenPort {
            service: Some(tls), ..
        }) = found.get(1)
        else {
            panic!("{found:?}");
        };
        assert_eq!(tls.name.as_deref(), Some("https"));
        assert!(service.scripts["ssh-hostkey"].contains("ED25519"));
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
