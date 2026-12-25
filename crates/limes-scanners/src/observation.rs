//! The neutral records every parser produces.

use std::net::IpAddr;

use crate::target::Hostname;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Protocol {
    Tcp,
    Udp,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Severity {
    Unknown,
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    pub(crate) fn from_label(label: &str) -> Self {
        match label.trim().to_ascii_lowercase().as_str() {
            "info" | "informational" => Self::Info,
            "low" => Self::Low,
            "medium" => Self::Medium,
            "high" => Self::High,
            "critical" => Self::Critical,
            _ => Self::Unknown,
        }
    }
}

/// The protective attributes of one cookie, never its value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CookieFlags {
    pub name: String,
    pub secure: bool,
    pub http_only: bool,
}

/// What httpx learned about one URL.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpService {
    pub url: String,
    pub host: String,
    pub address: Option<IpAddr>,
    pub status: Option<u16>,
    pub title: Option<String>,
    pub technologies: Vec<String>,
    pub webserver: Option<String>,
    /// Only kept when the redirect target is inside the scope.
    pub redirect_location: Option<String>,
    /// Only kept when the final URL is inside the scope.
    pub final_url: Option<String>,
    pub tls_issuer_cn: Option<String>,
    pub tls_subject_cn: Option<String>,
    pub tls_not_after: Option<String>,
    pub tls_not_before: Option<String>,
    pub tls_sans: Vec<String>,
    pub tls_self_signed: Option<bool>,
    pub tls_protocol: Option<String>,
    pub tls_cipher: Option<String>,
    /// Allowlisted response headers (names lowercase with dashes). `None` when httpx reported no header block at
    /// all, so "not collected" is never mistaken for "no security headers".
    pub headers: Option<std::collections::BTreeMap<String, String>>,
    /// The `Content-Security-Policy` in `headers` was cut at the capture limit, so it cannot be judged.
    pub csp_truncated: bool,
    /// Names of the cookies the response set. Values are never read out of the header.
    pub cookie_names: Vec<String>,
    /// Cookies the response set without `Secure` or `HttpOnly`. `None` when it set no cookie, `Some` and empty when
    /// every cookie it set has both.
    pub weak_cookies: Option<Vec<CookieFlags>>,
    /// The CDN, WAF or cloud provider httpx recognised from the address or CNAME, if any.
    pub cdn_name: Option<String>,
    /// `cdn`, `waf` or `cloud`: what `cdn_name` is, by the provider list httpx uses.
    pub cdn_type: Option<String>,
    /// The simhash of the response body (of the final response after same-host redirects).
    pub body_simhash: Option<u64>,
}

/// What a scanner learned about the service behind an open port. Every field is optional: a scanner that could not
/// identify the service reports none of them.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PortService {
    pub name: Option<String>,
    pub product: Option<String>,
    pub version: Option<String>,
    /// The scanner sent nothing to this port on purpose (a printer or industrial-control port): no other tool may
    /// probe it either.
    pub not_probed: bool,
    /// Output of the safe nmap scripts that ran on the port, by script id. Empty for every other scanner.
    pub scripts: std::collections::BTreeMap<String, String>,
}

impl PortService {
    /// True when the scanner named the service or the product behind the port.
    pub fn is_identified(&self) -> bool {
        self.name.is_some() || self.product.is_some()
    }
}

/// Where a network scanner found something and the exploit intelligence it attached. Scores are range-checked by the
/// parser; `None` means "not reported", never "zero".
#[derive(Debug, Clone, PartialEq)]
pub struct NetworkDetail {
    /// The scanned address or name, as the scanner reported it.
    pub host: String,
    pub port: Option<u16>,
    pub protocol: Protocol,
    pub service: Option<String>,
    pub product: Option<String>,
    pub version: Option<String>,
    /// A CVE identifier (`CVE-YYYY-NNNN...`) when the finding is a version-matched vulnerability.
    pub cve: Option<String>,
    pub cvss: Option<f32>,
    pub cvss_vector: Option<String>,
    pub kev: bool,
    /// `YYYY-MM-DD`.
    pub kev_due_date: Option<String>,
    pub epss: Option<f32>,
    pub epss_percentile: Option<f32>,
    /// The match rests on a version string alone (a distro may have backported the fix).
    pub version_unconfirmed: bool,
}

#[derive(Debug, Clone, PartialEq)]
pub enum Observation {
    Subdomain {
        name: Hostname,
        source: String,
    },
    Resolution {
        host: Hostname,
        addresses: Vec<IpAddr>,
        cnames: Vec<Hostname>,
    },
    OpenPort {
        /// A hostname or an IP address, whatever the scanner was given.
        host: String,
        address: IpAddr,
        port: u16,
        protocol: Protocol,
        /// `None` when the scanner reports only that the port is open (nmap without `-sV` data).
        service: Option<PortService>,
    },
    /// A best-effort operating-system guess for a scanned host.
    OsGuess {
        host: String,
        address: IpAddr,
        name: String,
        /// 0 to 100 when the scanner states one.
        confidence: Option<u8>,
    },
    HttpService(Box<HttpService>),
    /// A URL found by a crawler or an archive, to be fed to the DAST scanner.
    DiscoveredUrl {
        url: String,
        source: &'static str,
    },
    /// A technology nuclei's `http/technologies` templates fingerprinted at a URL: inventory, merged into the
    /// service's `technologies`, never a finding.
    Technology {
        url: String,
        name: String,
    },
    Finding {
        tool: &'static str,
        id: String,
        class: String,
        severity: Severity,
        title: String,
        url: String,
        evidence: String,
        references: Vec<String>,
        /// CVE identifiers (`CVE-YYYY-N`, upper case) the tool attaches to the finding besides its id and class,
        /// for instance a nuclei template's classification. Empty when it names none.
        cves: Vec<String>,
        /// Set by network scanners; `None` for web findings, whose location is the URL.
        network: Option<Box<NetworkDetail>>,
        /// Set by vigil, whose own identity of a finding stays the same from run to run.
        engine: Option<Box<EngineIdentity>>,
    },
}

/// How a scanner that tracks its findings itself names one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EngineIdentity {
    /// Lowercase hex; the same bug has the same value in every run.
    pub fingerprint: String,
    /// The display text of the finding type. Earlier releases of the scanner had no class and only this text.
    pub label: String,
    /// The input, header or cookie the finding is about.
    pub parameter: Option<String>,
}
