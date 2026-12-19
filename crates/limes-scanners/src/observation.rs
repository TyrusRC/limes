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
    /// The CDN httpx recognised, if any.
    pub cdn_name: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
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
    },
    HttpService(Box<HttpService>),
    /// A URL found by a crawler or an archive, to be fed to the DAST scanner.
    DiscoveredUrl {
        url: String,
        source: &'static str,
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
    },
}
