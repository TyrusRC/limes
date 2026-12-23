//! Builds the tool invocations of a stage from vetted targets. Only the validated newtypes of `limes-scanners`
//! reach an argument vector; target lists and secrets go through `0600` files.

use crate::config::Tool;
use crate::error::PipelineError;
use crate::ingest::UrlParts;
use crate::scope::VettedTargets;
use crate::sink::IdentityHeader;
use crate::stage::Stage;
use limes_db::scans::StageUrl;
use limes_exec::SecretFiles;
use limes_scanners::CrawlDepth;
use limes_scanners::{
    DnsxInput, FilePath, GauInput, GromaInput, Header, Headers, Host, Hostname, HttpxInput,
    HttpxTargets, InlineHeaders, IpAddress, KatanaInput, NmapInput, Observation, ParseError,
    PortList, PortSpec, Scope, SubfinderInput, Url, VigilInput, VigilProfile, build_dnsx_argv,
    build_gau_argv, build_groma_argv, build_httpx_argv, build_katana_argv, build_nmap_argv,
    build_subfinder_argv, build_vigil_argv, parse_dnsx_line, parse_gau_line, parse_httpx_line,
    parse_katana_line, parse_subfinder_line, redacted_httpx_argv,
};
use std::collections::{BTreeMap, HashSet};
use std::ffi::OsString;
use std::fs::OpenOptions;
use std::io::Write;
use std::net::IpAddr;
use std::num::NonZeroU32;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

const FILE_MODE: u32 = 0o600;
const DIR_MODE: u32 = 0o700;
const SUBFINDER_TIMEOUT_SECONDS: u32 = 30;
const NMAP_MAX_RATE: u32 = 100;
/// Ports handed to one nmap run; the rest wait for the next run.
const NMAP_MAX_PORTS_PER_HOST: usize = 256;
/// Addresses handed to one groma run. A long list scanned at once makes large providers drop the probes: in one
/// measurement of 74 addresses 38 answered in a single run and 57 in batches of this size.
const GROMA_BATCH_ADDRESSES: usize = 8;
const HTTPX_THREADS: u32 = 25;
const CRAWL_DEPTH: u8 = 2;
const VIGIL_OUTPUT_DIR: &str = "vigil-out";
const KATANA_HEADERS_FILE: &str = "katana-headers";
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
}

impl Parser {
    /// Parsers that need the whole of stdout as one document.
    pub fn reads_stdout_document(self) -> bool {
        matches!(self, Self::VigilReport | Self::NmapXml)
    }

    pub fn parse_line(self, line: &str, scope: &Scope) -> Result<Option<Observation>, ParseError> {
        match self {
            Self::Subfinder => parse_subfinder_line(line, scope),
            Self::Dnsx => parse_dnsx_line(line, scope),
            Self::Httpx => parse_httpx_line(line, scope),
            Self::Katana => parse_katana_line(line, scope),
            Self::Gau => parse_gau_line(line, scope),
            Self::GromaReport | Self::NmapXml | Self::VigilReport => Ok(None),
        }
    }
}

pub struct Invocation {
    pub tool: Tool,
    pub args: Vec<OsString>,
    /// What to store in `command_logs` before the redactor runs over it.
    pub stored_args: Vec<OsString>,
    pub parser: Parser,
    pub scope: Scope,
    /// The file the tool writes its report to, for [`Parser::GromaReport`].
    pub report_file: Option<PathBuf>,
    /// Directories the tool fills with output that may hold request headers (vigil reports quote them). They are
    /// deleted when the stage ends, whatever the outcome.
    pub scratch_dirs: Vec<PathBuf>,
}

pub struct PlanInput<'a> {
    pub stage: Stage,
    pub targets: &'a VettedTargets,
    pub job_dir: &'a Path,
    /// The target hosts split by the identity that applies to them: a header reaches only the hosts of its group.
    pub identity_groups: &'a [IdentityGroup],
    pub secrets: &'a SecretFiles,
    /// URLs recorded for the vetted hosts, for the crawl and DAST stages.
    pub service_urls: &'a [StageUrl],
    pub crawled_urls: &'a [StageUrl],
    pub groma_ports: &'a PortSpec,
    pub groma_cache_dir: Option<&'a Path>,
    /// Open TCP ports of the vetted hosts that no scanner has identified yet, for the nmap fallback.
    pub unidentified_ports: &'a [UnidentifiedPort],
}

/// Hosts that share one effective identity. A group without headers is a plain run.
#[derive(Debug, Clone, Default)]
pub struct IdentityGroup {
    pub host_names: Vec<Hostname>,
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
    let target_scope = Scope::new(names.clone(), addresses.clone());
    match input.stage {
        Stage::Discovery => {
            let domain = Hostname::parse(&input.targets.root.value).map_err(invalid)?;
            let argv = build_subfinder_argv(&SubfinderInput {
                domain,
                proxy: None,
                timeout_seconds: NonZeroU32::new(SUBFINDER_TIMEOUT_SECONDS),
                threads: None,
            });
            Ok(vec![plain(
                Tool::Subfinder,
                argv,
                Parser::Subfinder,
                Scope::any_name(),
            )])
        }
        Stage::Resolve => {
            let hosts_file = write_list(
                input.job_dir,
                "hosts.txt",
                names.iter().map(ToString::to_string),
            )?;
            let argv = build_dnsx_argv(&DnsxInput {
                hosts_file,
                resolvers: std::fs::read_to_string(RESOLV_CONF)
                    .map(|text| nameservers(&text))
                    .unwrap_or_default(),
            });
            Ok(vec![plain(
                Tool::Dnsx,
                argv,
                Parser::Dnsx,
                Scope::new(names, Vec::new()),
            )])
        }
        Stage::Network => groma_invocations(input, &addresses, &target_scope, 0),
        Stage::NmapFallback => nmap_invocations(input, &target_scope),
        Stage::Probe => {
            let mut invocations = Vec::new();
            for (index, group) in input.identity_groups.iter().enumerate() {
                if group.host_names.is_empty() && index > 0 {
                    continue;
                }
                let hosts_file = write_list(
                    input.job_dir,
                    &indexed("hosts", "txt", index),
                    group.host_names.iter().map(ToString::to_string),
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
                    scope: target_scope.clone(),
                    report_file: None,
                    scratch_dirs: Vec::new(),
                });
            }
            Ok(invocations)
        }
        Stage::Checks | Stage::Dns => Ok(Vec::new()),
        Stage::Crawl => {
            let mut invocations = Vec::new();
            for (index, group) in input.identity_groups.iter().enumerate() {
                let urls = vetted_urls(&group.host_names, input.service_urls);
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
                invocations.push(plain(
                    Tool::Katana,
                    argv,
                    Parser::Katana,
                    target_scope.clone(),
                ));
            }
            // gau only asks public archives about the host; it never receives an identity.
            let host = Hostname::parse(&input.targets.root.value).map_err(invalid)?;
            let argv = build_gau_argv(&GauInput {
                host,
                threads: None,
                proxy: None,
            });
            invocations.push(plain(Tool::Gau, argv, Parser::Gau, target_scope));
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
                let urls = vetted_urls(&group.host_names, &all);
                if urls.is_empty() {
                    continue;
                }
                let targets_file = write_list(
                    input.job_dir,
                    &indexed("urls", "txt", index),
                    urls.iter().map(ToString::to_string),
                )?;
                let config_file = vigil_config(input, index, group)?;
                let output_path = input.job_dir.join(indexed(VIGIL_OUTPUT_DIR, "", index));
                let output_dir = job_subdir(input.job_dir, &indexed(VIGIL_OUTPUT_DIR, "", index))?;
                let argv = build_vigil_argv(&VigilInput {
                    targets_file,
                    profile: VigilProfile::Normal,
                    config_file,
                    output_dir,
                    disabled_detectors: Vec::new(),
                    has_identity_headers: group
                        .headers
                        .iter()
                        .any(|header| !header.name.eq_ignore_ascii_case("user-agent")),
                });
                invocations.push(Invocation {
                    scratch_dirs: vec![output_path],
                    ..plain(Tool::Vigil, argv, Parser::VigilReport, target_scope.clone())
                });
            }
            Ok(invocations)
        }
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

fn plain(tool: Tool, args: Vec<OsString>, parser: Parser, scope: Scope) -> Invocation {
    Invocation {
        tool,
        stored_args: args.clone(),
        args,
        parser,
        scope,
        report_file: None,
        scratch_dirs: Vec::new(),
    }
}

/// One groma run per batch of addresses. `round` keeps the report files of a second pass apart from the first.
pub(crate) fn groma_invocations(
    input: &PlanInput<'_>,
    addresses: &[IpAddr],
    target_scope: &Scope,
    round: usize,
) -> Result<Vec<Invocation>, PipelineError> {
    addresses
        .chunks(GROMA_BATCH_ADDRESSES)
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
                ..plain(Tool::Groma, argv, Parser::GromaReport, target_scope.clone())
            })
        })
        .collect()
}

/// One nmap `-sV` run per vetted address that has unidentified ports. Addresses outside the vetted set and
/// duplicate ports are ignored.
fn nmap_invocations(
    input: &PlanInput<'_>,
    target_scope: &Scope,
) -> Result<Vec<Invocation>, PipelineError> {
    let vetted: HashSet<IpAddr> = input.targets.addresses().into_iter().collect();
    let mut by_address: BTreeMap<IpAddr, Vec<u16>> = BTreeMap::new();
    for unidentified in input.unidentified_ports {
        if vetted.contains(&unidentified.address) {
            by_address
                .entry(unidentified.address)
                .or_default()
                .push(unidentified.port);
        }
    }
    let mut invocations = Vec::new();
    for (address, mut ports) in by_address {
        ports.sort_unstable();
        ports.dedup();
        ports.truncate(NMAP_MAX_PORTS_PER_HOST);
        let argv = build_nmap_argv(&NmapInput {
            host: Host::Address(IpAddress::parse(&address.to_string()).map_err(invalid)?),
            ports: PortList::new(ports).map_err(invalid)?,
            max_rate: NonZeroU32::new(NMAP_MAX_RATE),
        });
        invocations.push(plain(
            Tool::Nmap,
            argv,
            Parser::NmapXml,
            target_scope.clone(),
        ));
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

fn katana_headers(
    input: &PlanInput<'_>,
    index: usize,
    group: &IdentityGroup,
) -> Result<Headers, PipelineError> {
    if group.headers.is_empty() {
        return Ok(Headers::None);
    }
    let mut content = String::new();
    for header in &group.headers {
        // Validation first: a header with a control character must not reach a file either.
        Header::new(&header.name, &header.value).map_err(invalid)?;
        content.push_str(&format!("{}: {}\n", header.name, header.value));
    }
    let reference = input
        .secrets
        .add(&indexed(KATANA_HEADERS_FILE, "", index), &content)?;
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
fn vetted_urls(names: &[Hostname], urls: &[StageUrl]) -> Vec<Url> {
    let allowed: HashSet<&str> = names.iter().map(Hostname::as_str).collect();
    let mut seen = HashSet::new();
    urls.iter()
        .filter_map(|candidate| {
            let url = Url::parse(&candidate.url).ok()?;
            let parts = UrlParts::parse(url.as_str())?;
            (allowed.contains(parts.host.as_str()) && seen.insert(url.as_str().to_owned()))
                .then_some(url)
        })
        .collect()
}

fn write_list(
    job_dir: &Path,
    name: &str,
    lines: impl Iterator<Item = String>,
) -> Result<FilePath, PipelineError> {
    let path = job_dir.join(name);
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(FILE_MODE)
        .open(&path)?;
    for line in lines {
        writeln!(file, "{line}")?;
    }
    FilePath::parse(&path).map_err(invalid)
}

fn job_subdir(job_dir: &Path, name: &str) -> Result<FilePath, PipelineError> {
    let path: PathBuf = job_dir.join(name);
    std::fs::DirBuilder::new().mode(DIR_MODE).create(&path)?;
    FilePath::parse(&path).map_err(invalid)
}

/// Where the system says which resolvers to ask; the guarded lookups use the same ones.
const RESOLV_CONF: &str = "/etc/resolv.conf";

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
