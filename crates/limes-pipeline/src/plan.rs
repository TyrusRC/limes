//! Builds the tool invocations of a stage from vetted targets. Only the validated newtypes of `limes-scanners`
//! reach an argument vector; target lists and secrets go through `0600` files.

use crate::config::Tool;
use crate::error::PipelineError;
use crate::ingest::UrlParts;
use crate::nuclei_stage::{NETWORK_DIRECTORY, OOB_DIRECTORY, port_of_folder, template_directories};
use crate::scope::{VettedHost, VettedTargets};
use crate::sink::IdentityHeader;
use crate::stage::Stage;
use limes_core::scan_level::{ScanLevel, ScanProfile, ScanProtocol};
use limes_db::scans::StageUrl;
use limes_exec::SecretFiles;
use limes_scanners::CrawlDepth;
use limes_scanners::{
    DnsxInput, FilePath, GATED_DIRECTORY, GauInput, GromaInput, Header, Headers, Host, Hostname,
    HttpxInput, HttpxTargets, InlineHeaders, IpAddress, KatanaInput, NmapInput, NucleiInput,
    NucleiOob, Observation, ParseError, PortList, PortSpec, Scope, SubfinderInput, Url, VigilInput,
    VigilProfile, build_dnsx_argv, build_gau_argv, build_groma_argv, build_httpx_argv,
    build_katana_argv, build_nmap_argv, build_nuclei_argv, build_subfinder_argv, build_vigil_argv,
    gated_ids, nmap_script_database, parse_dnsx_line, parse_gau_line, parse_httpx_line,
    parse_katana_line, parse_subfinder_line, redacted_httpx_argv,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::ffi::OsString;
use std::fs::OpenOptions;
use std::io::Write;
use std::net::IpAddr;
use std::num::NonZeroU32;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

const FILE_MODE: u32 = 0o600;
/// nuclei's `ssl` requests also fetch the revocation list and issuer that the target's certificate names, with a client
/// that ignores `-lna`: a certificate could send the worker to any address. A proxy that cannot exist stops those
/// fetches; the TLS connections themselves do not use it. Go never proxies loopback, so that stays reachable.
/// The runner also gives this run a `PATH` without `openssl`.
const SSL_ENVIRONMENT: &[(&str, &str)] = &[
    ("HTTP_PROXY", "http://127.0.0.1:0"),
    ("HTTPS_PROXY", "http://127.0.0.1:0"),
];
const SUBFINDER_TIMEOUT_SECONDS: u32 = 30;
const NMAP_MAX_RATE: u32 = 100;
/// Ports handed to one nmap run; the rest wait for the next run.
const NMAP_MAX_PORTS_PER_HOST: usize = 256;
/// Never handed to nmap, whatever groma said about them: MQTT brokers and industrial controllers. The private script
/// database already keeps their scripts out; this keeps nmap's version probes away too.
const NMAP_NEVER_PORTS: [u16; 4] = [102, 1883, 8883, 44818];
/// Addresses handed to one groma run. A long list scanned at once makes large providers drop the probes: in one
/// measurement of 74 addresses 38 answered in a single run and 57 in batches of this size.
const GROMA_BATCH_ADDRESSES: usize = 8;
/// The same for a wide port selection. groma's hosts share one budget of 1000 connections and each has its own time
/// limit: eight silent hosts over 65535 ports need about 26 minutes for one pass, two need under 7.
const GROMA_WIDE_BATCH_ADDRESSES: usize = 2;
/// Above this many ports per address a selection is wide.
const GROMA_WIDE_PORTS: u32 = 8192;
const HTTPX_THREADS: u32 = 25;
const CRAWL_DEPTH: u8 = 2;
const KATANA_HEADERS_FILE: &str = "katana-headers";
const NUCLEI_HEADERS_FILE: &str = "nuclei-headers";
/// Services handed to one nuclei run. At the default rate the CVE templates take about two minutes per service.
const NUCLEI_BATCH_SERVICES: usize = 5;
const VIGIL_CONFIG_FILE: &str = "vigil-config";

/// How a tool's stdout is read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Parser {
    Subfinder,
    Dnsx,
    /// groma writes its report to a file; nothing is parsed from stdout.
    GromaReport,
    /// One nmap XML document over the whole of stdout.
    NmapXml,
    Httpx,
    Katana,
    Gau,
    /// One JSON report over the whole of stdout.
    VigilReport,
    /// One JSON finding per line, read as a whole so a truncated output fails.
    NucleiReport,
}

impl Parser {
    /// Parsers that need the whole of stdout as one document.
    pub fn reads_stdout_document(self) -> bool {
        matches!(self, Self::VigilReport | Self::NmapXml | Self::NucleiReport)
    }

    pub fn parse_line(self, line: &str, scope: &Scope) -> Result<Option<Observation>, ParseError> {
        match self {
            Self::Subfinder => parse_subfinder_line(line, scope),
            Self::Dnsx => parse_dnsx_line(line, scope),
            Self::Httpx => parse_httpx_line(line, scope),
            Self::Katana => parse_katana_line(line, scope),
            Self::Gau => parse_gau_line(line, scope),
            Self::GromaReport | Self::NmapXml | Self::VigilReport | Self::NucleiReport => Ok(None),
        }
    }
}

pub struct Invocation {
    pub tool: Tool,
    pub args: Vec<OsString>,
    /// What to store in `command_logs` before the redactor runs over it.
    pub stored_args: Vec<OsString>,
    pub parser: Parser,
    /// The file the tool writes its report to ([`Parser::GromaReport`]) or its error log ([`Parser::NucleiReport`]).
    pub report_file: Option<PathBuf>,
    /// Directories the tool fills with output that may hold request headers (vigil reports quote them). They are
    /// deleted when the stage ends, whatever the outcome.
    pub scratch_dirs: Vec<PathBuf>,
    /// Only for nuclei.
    pub batch: Option<ServiceBatch>,
    /// Variables this tool gets besides the job's.
    pub environment: &'static [(&'static str, &'static str)],
    /// Only for groma: the addresses of this batch, so an unreadable or oversized report can mark just them
    /// incomplete instead of failing the whole stage.
    pub addresses: Vec<IpAddr>,
}

/// The vetted targets of one stage, as a work order carries them.
pub struct PlanTargets {
    /// The value of the run's root asset.
    pub root: String,
    /// The root is an address or a network.
    pub is_address_root: bool,
    pub web_only: bool,
    pub hosts: Vec<VettedHost>,
}

impl PlanTargets {
    pub fn addresses(&self) -> Vec<IpAddr> {
        crate::scope::addresses_of(&self.hosts)
    }

    /// The DNS names among the hosts; address targets have none.
    pub fn names(&self) -> Vec<Hostname> {
        self.hosts
            .iter()
            .filter_map(|host| host.name.name().cloned())
            .collect()
    }
}

/// What the output of one invocation may name. The server derives it from the targets it vetted itself, never from
/// anything a worker says.
pub(crate) fn output_scope(
    targets: &VettedTargets,
    dns_names: &[Hostname],
    parser: Parser,
    protocol: Option<ScanProtocol>,
) -> Scope {
    match (parser, protocol) {
        // Only passive discovery output: the names are data for the inventory's scope gate.
        (Parser::Subfinder, _) => Scope::any_name(),
        (Parser::Dnsx, _) => targets.scope(Vec::new()),
        (_, Some(ScanProtocol::Dns)) => Scope::new(dns_names.to_vec(), Vec::new()),
        _ => targets.scope(targets.addresses()),
    }
}

/// The targets of one nuclei run. The runner vets their hosts again and writes the list just before the run.
#[derive(Debug, Clone)]
pub struct ServiceBatch {
    /// The template with side effects this run is for; the runner records it for each service before the run.
    pub gated: Option<&'static str>,
    pub urls_file: PathBuf,
    pub protocol: ScanProtocol,
    /// The lines of the list: service URLs (`http`), host names (`dns`) or `host:port` (`ssl`, `tcp`).
    pub services: Vec<String>,
    /// The pass with the templates that wait for a callback.
    pub oob: bool,
}

impl ServiceBatch {
    /// A run on top of the normal ones: it proves nothing, and its failure does not count.
    pub(crate) fn is_extra(&self) -> bool {
        self.oob || self.gated.is_some()
    }
}

pub struct PlanInput<'a> {
    pub stage: Stage,
    pub targets: &'a PlanTargets,
    /// The names for nuclei's `dns` templates, which need no address ([`crate::scope::dns_targets`]).
    pub dns_names: &'a [Hostname],
    pub job_dir: &'a Path,
    /// The target hosts split by the identity that applies to them: a header reaches only the hosts of its group.
    pub identity_groups: &'a [IdentityGroup],
    pub secrets: &'a SecretFiles,
    /// URLs recorded for the vetted hosts, for the crawl and DAST stages.
    pub service_urls: &'a [StageUrl],
    pub crawled_urls: &'a [StageUrl],
    pub groma_ports: &'a PortSpec,
    pub groma_cache_dir: Option<&'a Path>,
    pub nuclei_templates_dir: &'a Path,
    pub nuclei_rate: u32,
    /// How much the run looks for.
    pub scan_profile: &'a ScanProfile,
    /// Open TCP ports of the vetted hosts that no scanner has identified yet, for the nmap fallback.
    pub unidentified_ports: &'a [UnidentifiedPort],
    /// Open ports of the vetted hosts that the probe stage asks besides 80 and 443.
    pub web_ports: &'a BTreeMap<String, Vec<u16>>,
    /// Ports of the vetted hosts on which TLS was seen, for nuclei's `ssl` templates.
    pub tls_ports: &'a BTreeMap<String, Vec<u16>>,
    /// Open TCP ports of the vetted hosts, for nuclei's network templates.
    pub open_ports: &'a BTreeMap<String, Vec<u16>>,
    /// The project's out-of-band server, for a maximum or custom run.
    pub oob: Option<&'a OobServer>,
}

/// The project's own out-of-band server, checked for use in a run.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OobServer {
    pub url: String,
    pub token: Option<String>,
}

impl std::fmt::Debug for OobServer {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("OobServer")
            .field("url", &self.url)
            .field("token", &self.token.as_ref().map(|_| "..."))
            .finish()
    }
}

/// Hosts that share one effective identity. A group without headers is a plain run.
#[derive(Debug, Clone, Default)]
pub struct IdentityGroup {
    pub host_names: Vec<Host>,
    pub headers: Vec<IdentityHeader>,
}

/// An open TCP port whose service is unknown.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct UnidentifiedPort {
    pub address: IpAddr,
    pub port: u16,
}

/// The invocations of a stage, in order; empty when there is nothing to do (for example no URLs to crawl).
pub fn build(input: &PlanInput<'_>) -> Result<Vec<Invocation>, PipelineError> {
    let names = input.targets.names();
    let addresses = input.targets.addresses();
    match input.stage {
        Stage::Discovery => {
            let domain = Hostname::parse(&input.targets.root).map_err(invalid)?;
            let argv = build_subfinder_argv(&SubfinderInput {
                domain,
                proxy: None,
                timeout_seconds: NonZeroU32::new(SUBFINDER_TIMEOUT_SECONDS),
                threads: None,
            });
            Ok(vec![plain(Tool::Subfinder, argv, Parser::Subfinder)])
        }
        Stage::Resolve => {
            let hosts_file = write_list(
                input.job_dir,
                "hosts.txt",
                names.iter().map(ToString::to_string),
            )?;
            let argv = build_dnsx_argv(&DnsxInput {
                hosts_file,
                resolvers: system_nameservers(),
            });
            Ok(vec![plain(Tool::Dnsx, argv, Parser::Dnsx)])
        }
        Stage::Network => groma_invocations(input, &addresses, 0),
        Stage::NmapFallback => nmap_invocations(input),
        Stage::Probe => {
            let mut invocations = Vec::new();
            // Nothing was found on any address of the target.
            if input.targets.hosts.is_empty() {
                return Ok(invocations);
            }
            for (index, group) in input.identity_groups.iter().enumerate() {
                if group.host_names.is_empty() && index > 0 {
                    continue;
                }
                // A secret identity header must only reach the default web ports: an extra port this scan opened
                // is not vetted to receive it, so the group gets no extra ports at all.
                let empty_web_ports: BTreeMap<String, Vec<u16>> = BTreeMap::new();
                let web_ports = if has_secret(&group.headers) {
                    &empty_web_ports
                } else {
                    input.web_ports
                };
                let hosts_file = write_list(
                    input.job_dir,
                    &indexed("hosts", "txt", index),
                    probe_targets(&group.host_names, web_ports),
                )?;
                let httpx = HttpxInput {
                    targets: HttpxTargets::List(hosts_file),
                    headers: inline_headers(&group.headers)?,
                    follow_redirects: true,
                    threads: NonZeroU32::new(HTTPX_THREADS),
                    proxy: None,
                };
                invocations.push(Invocation {
                    tool: Tool::Httpx,
                    args: build_httpx_argv(&httpx),
                    stored_args: redacted_httpx_argv(&httpx),
                    parser: Parser::Httpx,
                    report_file: None,
                    scratch_dirs: Vec::new(),
                    batch: None,
                    environment: &[],
                    addresses: Vec::new(),
                });
            }
            Ok(invocations)
        }
        Stage::Checks | Stage::Dns => Ok(Vec::new()),
        Stage::Nuclei => nuclei_invocations(input),
        Stage::Crawl => {
            let mut invocations = Vec::new();
            for (index, group) in input.identity_groups.iter().enumerate() {
                let urls = default_port_urls_if_secret(
                    vetted_urls(&group.host_names, input.service_urls),
                    &group.headers,
                );
                if urls.is_empty() {
                    continue;
                }
                let urls_file = write_list(
                    input.job_dir,
                    &indexed("urls", "txt", index),
                    urls.iter().map(ToString::to_string),
                )?;
                let headers = katana_headers(input, index, group)?;
                let argv = build_katana_argv(&KatanaInput {
                    urls_file,
                    depth: CrawlDepth::new(CRAWL_DEPTH).map_err(invalid)?,
                    headers,
                    threads: None,
                    proxy: None,
                });
                invocations.push(plain(Tool::Katana, argv, Parser::Katana));
            }
            // gau only asks public archives about the host; it never receives an identity.
            let host = Hostname::parse(&input.targets.root).map_err(invalid)?;
            let argv = build_gau_argv(&GauInput {
                host,
                threads: None,
                proxy: None,
            });
            invocations.push(plain(Tool::Gau, argv, Parser::Gau));
            Ok(invocations)
        }
        Stage::Dast => {
            let all: Vec<StageUrl> = input
                .service_urls
                .iter()
                .chain(input.crawled_urls)
                .cloned()
                .collect();
            let mut invocations = Vec::new();
            for (index, group) in input.identity_groups.iter().enumerate() {
                let urls = default_port_urls_if_secret(
                    vetted_urls(&group.host_names, &all),
                    &group.headers,
                );
                if urls.is_empty() {
                    continue;
                }
                let targets_file = write_list(
                    input.job_dir,
                    &indexed("urls", "txt", index),
                    urls.iter().map(ToString::to_string),
                )?;
                let config_file = vigil_config(input, index, group)?;
                let argv = build_vigil_argv(&VigilInput {
                    targets_file,
                    profile: VigilProfile::Normal,
                    config_file,
                    disabled_detectors: Vec::new(),
                });
                invocations.push(Invocation {
                    // vigil keeps its history under HOME and its work files under TMPDIR; both can quote the headers.
                    scratch_dirs: vec![
                        input.job_dir.join(".vigil"),
                        input.job_dir.join(crate::execute::TOOL_TMP_DIR),
                    ],
                    ..plain(Tool::Vigil, argv, Parser::VigilReport)
                });
            }
            Ok(invocations)
        }
    }
}

/// Each host by name, which httpx probes on 80 and 443, then `name:port` for its other open ports. Only the vetted
/// names appear, so a target stays in scope whatever the stored ports say.
fn probe_targets<'a>(
    names: &'a [Host],
    web_ports: &'a BTreeMap<String, Vec<u16>>,
) -> impl Iterator<Item = String> + 'a {
    let others = names.iter().flat_map(|name| {
        web_ports
            .get(&name.to_string())
            .into_iter()
            .flatten()
            .map(move |port| format!("{}:{port}", url_authority(name)))
    });
    names.iter().map(url_authority).chain(others)
}

/// The host as it stands in a URL: an IPv6 address in brackets.
fn url_authority(host: &Host) -> String {
    match host {
        Host::Address(address) if address.as_ip().is_ipv6() => format!("[{address}]"),
        other => other.to_string(),
    }
}

/// `base.ext` for the first group and `base-N.ext` for the others, so one file name never serves two identities.
fn indexed(base: &str, extension: &str, index: usize) -> String {
    let stem = if index == 0 {
        base.to_owned()
    } else {
        format!("{base}-{index}")
    };
    if extension.is_empty() {
        stem
    } else {
        format!("{stem}.{extension}")
    }
}

fn plain(tool: Tool, args: Vec<OsString>, parser: Parser) -> Invocation {
    Invocation {
        tool,
        stored_args: args.clone(),
        args,
        parser,
        report_file: None,
        scratch_dirs: Vec::new(),
        batch: None,
        environment: &[],
        addresses: Vec::new(),
    }
}

/// One groma run per batch of addresses. `round` keeps the report files of a second pass apart from the first.
pub(crate) fn groma_invocations(
    input: &PlanInput<'_>,
    addresses: &[IpAddr],
    round: usize,
) -> Result<Vec<Invocation>, PipelineError> {
    let batch_addresses = if input.groma_ports.count() > GROMA_WIDE_PORTS {
        GROMA_WIDE_BATCH_ADDRESSES
    } else {
        GROMA_BATCH_ADDRESSES
    };
    addresses
        .chunks(batch_addresses)
        .enumerate()
        .map(|(batch, chunk)| {
            let targets = chunk
                .iter()
                .map(|address| IpAddress::parse(&address.to_string()).map(Host::Address))
                .collect::<Result<Vec<_>, _>>()
                .map_err(invalid)?;
            let report_path = input.job_dir.join(format!("groma-{round}-{batch}.json"));
            let argv = build_groma_argv(&GromaInput {
                output_file: FilePath::parse(&report_path).map_err(invalid)?,
                ports: input.groma_ports.clone(),
                intel_cache_dir: input
                    .groma_cache_dir
                    .map(FilePath::parse)
                    .transpose()
                    .map_err(invalid)?,
                targets,
            })
            .map_err(invalid)?;
            Ok(Invocation {
                report_file: Some(report_path),
                addresses: chunk.to_vec(),
                ..plain(Tool::Groma, argv, Parser::GromaReport)
            })
        })
        .collect()
}

/// Rebuilds one groma invocation for a narrower address list, keeping its report file: the runner calls this just
/// before the run when some of the batch's addresses no longer pass the scope gate, the same way a nuclei batch's
/// URL file is rewritten with only the services that are still allowed.
pub(crate) fn groma_invocation_for_addresses(
    input: &PlanInput<'_>,
    addresses: &[IpAddr],
    report_path: &Path,
) -> Result<Invocation, PipelineError> {
    let targets = addresses
        .iter()
        .map(|address| IpAddress::parse(&address.to_string()).map(Host::Address))
        .collect::<Result<Vec<_>, _>>()
        .map_err(invalid)?;
    let argv = build_groma_argv(&GromaInput {
        output_file: FilePath::parse(report_path).map_err(invalid)?,
        ports: input.groma_ports.clone(),
        intel_cache_dir: input
            .groma_cache_dir
            .map(FilePath::parse)
            .transpose()
            .map_err(invalid)?,
        targets,
    })
    .map_err(invalid)?;
    Ok(Invocation {
        report_file: Some(report_path.to_path_buf()),
        addresses: addresses.to_vec(),
        ..plain(Tool::Groma, argv, Parser::GromaReport)
    })
}

/// One nuclei run per identity and batch of services.
/// The ports the bundle has network templates for.
fn network_ports(bundle: &Path) -> BTreeSet<u16> {
    std::fs::read_dir(bundle.join(NETWORK_DIRECTORY))
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|entry| port_of_folder(&entry.path()))
        .collect()
}

/// A YAML single-quoted scalar.
fn yaml_quoted(text: &str) -> String {
    format!("'{}'", text.replace('\'', "''"))
}

fn nuclei_invocations(input: &PlanInput<'_>) -> Result<Vec<Invocation>, PipelineError> {
    let templates_dir = FilePath::parse(input.nuclei_templates_dir).map_err(invalid)?;
    let resolvers = system_nameservers();
    let resolvers_file = if resolvers.is_empty() {
        None
    } else {
        let lines = resolvers.iter().map(ToString::to_string);
        Some(write_list(input.job_dir, "resolvers.txt", lines)?)
    };
    let protocols = input.scan_profile.run_protocols();
    let mut runs = Vec::new();
    let directories = |protocol| -> Vec<String> {
        template_directories(input.scan_profile.level, protocol)
            .iter()
            .map(ToString::to_string)
            .collect()
    };
    let oob = match input.oob {
        Some(server) => {
            let config_file = match &server.token {
                Some(token) => {
                    let line = format!("interactsh-token: {}\n", yaml_quoted(token));
                    let reference = input.secrets.add("nuclei-oob", &line)?;
                    Some(secret_file_path(&reference)?)
                }
                None => None,
            };
            Some(NucleiOob {
                server: server.url.clone(),
                config_file,
            })
        }
        None => None,
    };
    // The pass for the templates that wait for a callback, after all the others.
    let mut oob_runs = Vec::new();
    // The headers file without identity secrets, per identity group.
    let mut gated_headers = BTreeMap::new();
    for (index, group) in input.identity_groups.iter().enumerate() {
        if !protocols.contains(&ScanProtocol::Http) {
            break;
        }
        let urls = default_port_urls_if_secret(
            service_urls_of(&group.host_names, input.service_urls),
            &group.headers,
        );
        if urls.is_empty() {
            continue;
        }
        let headers_file = if group.headers.is_empty() {
            None
        } else {
            let reference = input.secrets.add(
                &indexed(NUCLEI_HEADERS_FILE, "", index),
                &header_lines(&group.headers)?,
            )?;
            Some(secret_file_path(&reference)?)
        };
        // No identity secret goes with a gated or out-of-band run: a login by the scan identity would look like a
        // default password that works, and a target that forwards a request would hand the secret to the
        // out-of-band server. The other headers (User-Agent, markers) still do.
        let gated_file = if has_secret(&group.headers) {
            let plain: Vec<IdentityHeader> = group
                .headers
                .iter()
                .filter(|header| !header.is_secret)
                .cloned()
                .collect();
            if plain.is_empty() {
                None
            } else {
                let reference = input.secrets.add(
                    &indexed("nuclei-gated-headers", "", index),
                    &header_lines(&plain)?,
                )?;
                Some(secret_file_path(&reference)?)
            }
        } else {
            headers_file.clone()
        };
        gated_headers.insert(index, gated_file.clone());
        let lines: Vec<String> = urls.iter().map(ToString::to_string).collect();
        if oob.is_some() {
            oob_runs.push((index, lines.clone(), gated_file));
        }
        runs.push((
            ScanProtocol::Http,
            index,
            lines,
            headers_file,
            directories(ScanProtocol::Http),
            false,
        ));
    }
    // A host outside the owned roots is tested as a web site only. The others send no identity, so they need no
    // grouping.
    if !input.targets.web_only {
        let names = input.targets.names();
        if protocols.contains(&ScanProtocol::Dns) {
            let lines: Vec<String> = input.dns_names.iter().map(ToString::to_string).collect();
            runs.push((
                ScanProtocol::Dns,
                0,
                lines,
                None,
                directories(ScanProtocol::Dns),
                false,
            ));
        }
        if protocols.contains(&ScanProtocol::Ssl) {
            let lines: Vec<String> = names
                .iter()
                .flat_map(|name| {
                    let ports = input.tls_ports.get(name.as_str());
                    ports
                        .into_iter()
                        .flatten()
                        .map(move |port| format!("{name}:{port}"))
                })
                .collect();
            runs.push((
                ScanProtocol::Ssl,
                0,
                lines,
                None,
                directories(ScanProtocol::Ssl),
                false,
            ));
        }
        if protocols.contains(&ScanProtocol::Tcp) {
            // One run per port: its templates, against the hosts that have the port open. nuclei connects to the
            // port of its input, so nothing else is contacted.
            for port in network_ports(input.nuclei_templates_dir) {
                let lines: Vec<String> = names
                    .iter()
                    // An IPv6 address has no unambiguous `host:port` line here.
                    .filter(|name| !name.as_str().contains(':'))
                    .filter(|name| {
                        input
                            .open_ports
                            .get(name.as_str())
                            .is_some_and(|open| open.contains(&port))
                    })
                    .map(|name| format!("{name}:{port}"))
                    .collect();
                let folder = format!("{NETWORK_DIRECTORY}/{port}");
                runs.push((
                    ScanProtocol::Tcp,
                    usize::from(port),
                    lines,
                    None,
                    vec![folder],
                    false,
                ));
            }
        }
    }

    for (index, lines, headers_file) in oob_runs {
        let directory = vec![OOB_DIRECTORY.to_owned()];
        runs.push((
            ScanProtocol::Http,
            index,
            lines,
            headers_file,
            directory,
            true,
        ));
    }

    let mut invocations = Vec::new();
    let mut gated = Vec::new();
    for (protocol, index, lines, headers_file, directories, is_oob) in runs {
        let name = if is_oob { "oob" } else { protocol.as_str() };
        for (batch, chunk) in lines.chunks(NUCLEI_BATCH_SERVICES).enumerate() {
            let error_log = input
                .job_dir
                .join(format!("nuclei-errors-{name}-{index}-{batch}.jsonl"));
            let urls_file = input
                .job_dir
                .join(format!("urls-{name}-{index}-{batch}.txt"));
            let input_of_run = NucleiInput {
                protocol: protocol.as_str(),
                urls_file: FilePath::parse(&urls_file).map_err(invalid)?,
                templates_dir: templates_dir.clone(),
                directories: directories.clone(),
                severities: input.scan_profile.severities.iter().cloned().collect(),
                tags: input.scan_profile.tags.iter().cloned().collect(),
                error_log: FilePath::parse(&error_log).map_err(invalid)?,
                resolvers_file: resolvers_file.clone(),
                headers_file: headers_file.clone(),
                rate: input.nuclei_rate,
                gated: None,
                oob: oob.clone().filter(|_| is_oob),
            };
            let argv = build_nuclei_argv(&input_of_run);
            invocations.push(Invocation {
                report_file: Some(error_log),
                batch: Some(ServiceBatch {
                    gated: None,
                    oob: is_oob,
                    urls_file,
                    protocol,
                    services: chunk.to_vec(),
                }),
                environment: if matches!(protocol, ScanProtocol::Ssl | ScanProtocol::Tcp) {
                    SSL_ENVIRONMENT
                } else {
                    &[]
                },
                ..plain(Tool::Nuclei, argv, Parser::NucleiReport)
            });
            // Only a maximum scan, and only of a target inside the owned roots, tries default credentials. Not of an
            // address or network: the limit is per `host:port`, so the same service would be tried again by address.
            if protocol == ScanProtocol::Http
                && !is_oob
                && input.scan_profile.level == ScanLevel::Maximum
                && !input.targets.web_only
                && !input.targets.is_address_root
            {
                gated.push((index, batch, input_of_run, chunk.to_vec()));
            }
        }
    }
    // Last, so that a run that stops early has not used them up.
    for (index, batch, plain_run, services) in gated {
        for id in gated_ids() {
            let file = input
                .nuclei_templates_dir
                .join(GATED_DIRECTORY)
                .join(format!("{id}.yaml"));
            if !file.is_file() {
                continue;
            }
            let error_log = input
                .job_dir
                .join(format!("nuclei-errors-{id}-{index}-{batch}.jsonl"));
            let urls_file = input.job_dir.join(format!("urls-{id}-{index}-{batch}.txt"));
            let argv = build_nuclei_argv(&NucleiInput {
                urls_file: FilePath::parse(&urls_file).map_err(invalid)?,
                error_log: FilePath::parse(&error_log).map_err(invalid)?,
                headers_file: gated_headers.get(&index).cloned().flatten(),
                gated: Some(id),
                ..plain_run.clone()
            });
            invocations.push(Invocation {
                report_file: Some(error_log),
                batch: Some(ServiceBatch {
                    gated: Some(id),
                    oob: false,
                    urls_file,
                    protocol: ScanProtocol::Http,
                    services: services.clone(),
                }),
                ..plain(Tool::Nuclei, argv, Parser::NucleiReport)
            });
        }
    }
    Ok(invocations)
}

/// One nmap `-sV` run per vetted address that has unidentified ports. Addresses outside the vetted set and
/// duplicate ports are ignored.
fn nmap_invocations(input: &PlanInput<'_>) -> Result<Vec<Invocation>, PipelineError> {
    let vetted: HashSet<IpAddr> = input.targets.addresses().into_iter().collect();
    let mut by_address: BTreeMap<IpAddr, Vec<u16>> = BTreeMap::new();
    for unidentified in input.unidentified_ports {
        if vetted.contains(&unidentified.address) && !NMAP_NEVER_PORTS.contains(&unidentified.port)
        {
            by_address
                .entry(unidentified.address)
                .or_default()
                .push(unidentified.port);
        }
    }
    let mut invocations = Vec::new();
    if by_address.is_empty() {
        return Ok(invocations);
    }
    // Written before any run: nmap would fall back to its own script database if it were missing.
    let data_dir = input.job_dir.join("nmap-data");
    std::fs::create_dir_all(data_dir.join("scripts"))?;
    write_lines(
        &data_dir.join("scripts/script.db"),
        nmap_script_database().into_iter(),
    )?;
    let data_dir = FilePath::parse(&data_dir).map_err(invalid)?;
    for (address, mut ports) in by_address {
        ports.sort_unstable();
        ports.dedup();
        ports.truncate(NMAP_MAX_PORTS_PER_HOST);
        let argv = build_nmap_argv(&NmapInput {
            host: Host::Address(IpAddress::parse(&address.to_string()).map_err(invalid)?),
            ports: PortList::new(ports).map_err(invalid)?,
            max_rate: NonZeroU32::new(NMAP_MAX_RATE),
            data_dir: data_dir.clone(),
        });
        invocations.push(plain(Tool::Nmap, argv, Parser::NmapXml));
    }
    Ok(invocations)
}

fn invalid(_: limes_scanners::TargetError) -> PipelineError {
    PipelineError::InvalidTarget
}

fn inline_headers(headers: &[IdentityHeader]) -> Result<InlineHeaders, PipelineError> {
    if headers.is_empty() {
        return Ok(InlineHeaders::None);
    }
    let parsed = headers
        .iter()
        .map(|header| Header::new(&header.name, &header.value).map_err(invalid))
        .collect::<Result<Vec<_>, _>>()?;
    // One secret makes the whole list "secret": every value is then hidden in stored argument vectors.
    Ok(if headers.iter().any(|header| header.is_secret) {
        InlineHeaders::Secret(parsed)
    } else {
        InlineHeaders::Plain(parsed)
    })
}

/// `Name: value` lines for the tools that read headers from a file.
fn header_lines(headers: &[IdentityHeader]) -> Result<String, PipelineError> {
    let mut content = String::new();
    for header in headers {
        // Validation first: a header with a control character must not reach a file either.
        Header::new(&header.name, &header.value).map_err(invalid)?;
        content.push_str(&format!("{}: {}\n", header.name, header.value));
    }
    Ok(content)
}

fn katana_headers(
    input: &PlanInput<'_>,
    index: usize,
    group: &IdentityGroup,
) -> Result<Headers, PipelineError> {
    if group.headers.is_empty() {
        return Ok(Headers::None);
    }
    let reference = input.secrets.add(
        &indexed(KATANA_HEADERS_FILE, "", index),
        &header_lines(&group.headers)?,
    )?;
    let files = vec![secret_file_path(&reference)?];
    Ok(if group.headers.iter().any(|header| header.is_secret) {
        Headers::Secret(files)
    } else {
        Headers::Plain(files)
    })
}

/// A YAML (JSON is YAML) config for vigil's `--config`; it carries the identity, so it is a secret file. vigil reads
/// `headers` as a list of `Name: value` strings and `user_agent` as text, and rejects unknown keys.
fn vigil_config(
    input: &PlanInput<'_>,
    index: usize,
    group: &IdentityGroup,
) -> Result<FilePath, PipelineError> {
    let mut headers = Vec::new();
    let mut user_agent = None;
    for header in &group.headers {
        Header::new(&header.name, &header.value).map_err(invalid)?;
        if header.name.eq_ignore_ascii_case("user-agent") {
            user_agent = Some(header.value.clone());
        } else {
            headers.push(format!("{}: {}", header.name, header.value));
        }
    }
    let mut document = serde_json::Map::new();
    document.insert("headers".to_owned(), serde_json::Value::from(headers));
    if let Some(user_agent) = user_agent {
        document.insert("user_agent".to_owned(), serde_json::Value::from(user_agent));
    }
    let reference = input.secrets.add(
        &indexed(VIGIL_CONFIG_FILE, "", index),
        &serde_json::Value::Object(document).to_string(),
    )?;
    secret_file_path(&reference)
}

fn secret_file_path(reference: &OsString) -> Result<FilePath, PipelineError> {
    let text = reference.to_str().ok_or(PipelineError::InvalidTarget)?;
    let path = text.strip_prefix('@').ok_or(PipelineError::InvalidTarget)?;
    FilePath::parse(Path::new(path)).map_err(invalid)
}

/// URLs that parse and whose host is one of the vetted names, once each.
fn has_secret(headers: &[IdentityHeader]) -> bool {
    headers.iter().any(|header| header.is_secret)
}

/// Drops every URL outside the default web ports when the group's identity carries a secret header: an extra port
/// this scan opened was never vetted to receive it, so a secret-bearing group stays confined to 80 and 443.
fn default_port_urls_if_secret(urls: Vec<Url>, headers: &[IdentityHeader]) -> Vec<Url> {
    if !has_secret(headers) {
        return urls;
    }
    urls.into_iter()
        .filter(|url| {
            matches!(
                UrlParts::parse(url.as_str()),
                Some(parts) if parts.port == 80 || parts.port == 443
            )
        })
        .collect()
}

fn vetted_urls(names: &[Host], urls: &[StageUrl]) -> Vec<Url> {
    let allowed: HashSet<String> = names.iter().map(ToString::to_string).collect();
    let mut seen = HashSet::new();
    urls.iter()
        .filter_map(|candidate| {
            let url = Url::parse(&candidate.url).ok()?;
            let parts = UrlParts::parse(url.as_str())?;
            (allowed.contains(&parts.host) && seen.insert(url.as_str().to_owned())).then_some(url)
        })
        .collect()
}

/// The root URL of every probed service of the named hosts, once per scheme, host and port.
pub(crate) fn service_urls_of(names: &[Host], urls: &[StageUrl]) -> Vec<Url> {
    let roots: BTreeSet<String> = vetted_urls(names, urls)
        .iter()
        .filter_map(|url| UrlParts::parse(url.as_str()))
        .map(|parts| match (parts.scheme.as_str(), parts.port) {
            // A default port in the URL would end up in the Host header.
            ("http", 80) | ("https", 443) => format!("{}://{}", parts.scheme, parts.host),
            (scheme, port) => format!("{scheme}://{}:{port}", parts.host),
        })
        .collect();
    roots
        .iter()
        .filter_map(|root| Url::parse(root).ok())
        .collect()
}

fn write_list(
    job_dir: &Path,
    name: &str,
    lines: impl Iterator<Item = String>,
) -> Result<FilePath, PipelineError> {
    let path = job_dir.join(name);
    write_lines(&path, lines)?;
    FilePath::parse(&path).map_err(invalid)
}

/// Writes a new private file, one item per line.
pub(crate) fn write_lines(
    path: &Path,
    lines: impl Iterator<Item = String>,
) -> Result<(), PipelineError> {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(FILE_MODE)
        .open(path)?;
    for line in lines {
        writeln!(file, "{line}")?;
    }
    Ok(())
}

/// Where the system says which resolvers to ask; the guarded lookups use the same ones.
const RESOLV_CONF: &str = "/etc/resolv.conf";

fn system_nameservers() -> Vec<IpAddr> {
    std::fs::read_to_string(RESOLV_CONF)
        .map(|text| nameservers(&text))
        .unwrap_or_default()
}

fn nameservers(resolv_conf: &str) -> Vec<IpAddr> {
    resolv_conf
        .lines()
        .filter_map(|line| {
            let mut words = line.split_whitespace();
            (words.next() == Some("nameserver"))
                .then(|| words.next()?.parse().ok())
                .flatten()
        })
        .take(3)
        .collect()
}

#[cfg(test)]
mod service_url_tests {
    use super::*;

    #[test]
    fn services_are_vetted_and_listed_once_without_their_path() {
        let urls: Vec<StageUrl> = [
            "https://app.example.com/login?next=/",
            "https://app.example.com:443/",
            "http://app.example.com",
            "http://APP.example.com:8080/x",
            "https://evil-example.com/",
        ]
        .map(|url| StageUrl {
            asset_id: 1,
            url: url.to_owned(),
            denied: false,
        })
        .to_vec();
        let names = [Host::Name(Hostname::parse("app.example.com").unwrap())];
        let found: Vec<String> = service_urls_of(&names, &urls)
            .iter()
            .map(ToString::to_string)
            .collect();
        assert_eq!(
            found,
            [
                "http://app.example.com",
                "http://app.example.com:8080",
                "https://app.example.com"
            ]
        );
    }
}

#[cfg(test)]
mod resolver_tests {
    use super::*;

    #[test]
    fn nameserver_lines_are_read_and_the_rest_ignored() {
        let text = "# nameserver 9.9.9.9\nsearch lan\nnameserver 127.0.0.11\nnameserver fe80::1%eth0\nnameserver ::1\noptions ndots:0\n";
        assert_eq!(
            nameservers(text),
            [
                "127.0.0.11".parse::<IpAddr>().unwrap(),
                "::1".parse().unwrap()
            ]
        );
    }
}
