//! Argument builders and output parsers for the external scanners. Pure functions: no I/O, no process
//! spawning, no async. `limes-exec` runs the tools; this crate decides what to pass and how to read the output.

mod argv;
mod crawl;
mod dnsx;
mod error;
mod groma;
mod header;
mod httpx;
mod json;
mod nmap;
mod nuclei;
mod observation;
mod sanitize;
mod scope;
mod subfinder;
mod target;
mod vigil;

pub use argv::{Headers, PortList};
pub use error::{ParseError, TargetError};
pub use header::{Header, InlineHeaders};
pub use observation::{
    CookieFlags, EngineIdentity, HttpService, NetworkDetail, Observation, PortService, Protocol,
    Severity,
};
pub use scope::Scope;
pub use target::{FilePath, Host, Hostname, IpAddress, Url};

pub use crawl::{
    CrawlDepth, GauInput, KatanaInput, build_gau_argv, build_katana_argv, parse_gau_line,
    parse_katana_line,
};
pub use dnsx::{DnsxInput, build_argv as build_dnsx_argv, parse_line as parse_dnsx_line};
pub use groma::{
    ALLOWED_FLAGS as GROMA_ALLOWED_FLAGS, FORBIDDEN_FLAGS as GROMA_FORBIDDEN_FLAGS, GromaInput,
    GromaReport, PortSpec, build_argv as build_groma_argv, parse_report as parse_groma_report,
};
pub use httpx::{
    HttpxInput, HttpxTargets, build_argv as build_httpx_argv, parse_line as parse_httpx_line,
    redacted_argv as redacted_httpx_argv,
};
pub use nmap::{
    NmapInput, SCRIPT_SELECTION as NMAP_SCRIPT_SELECTION, build_argv as build_nmap_argv,
    parse_xml as parse_nmap_xml, script_database as nmap_script_database,
};
pub use nuclei::{
    EXCLUDED_TAGS as NUCLEI_EXCLUDED_TAGS, FORBIDDEN_FLAGS as NUCLEI_FORBIDDEN_FLAGS,
    GATED_DIRECTORY, NucleiErrors, NucleiInput, OobArgs as NucleiOob,
    TEMPLATE_SUBDIRECTORIES as NUCLEI_TEMPLATE_SUBDIRECTORIES, TemplateInfo as NucleiTemplate,
    build_argv as build_nuclei_argv, gated_ids, parse_errors as parse_nuclei_errors,
    parse_report as parse_nuclei_report, runnable_template as runnable_nuclei_template,
};
pub use subfinder::{
    SubfinderInput, build_argv as build_subfinder_argv, parse_line as parse_subfinder_line,
};
pub use vigil::{
    DetectorName, FORBIDDEN_FLAGS as VIGIL_FORBIDDEN_FLAGS, Profile as VigilProfile, VigilInput,
    VigilReport, VigilTarget, build_argv as build_vigil_argv,
    is_untested_type as is_untested_vigil_type, parse_report as parse_vigil_report,
};
