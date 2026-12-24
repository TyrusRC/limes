//! Findings: the closed vocabularies (severity, confidence, status, source, category), location normalisation and
//! the fingerprint that deduplicates a finding (plan sections 4.2 and 4.3).
//!
//! A finding is a definition that holds on an asset at a location. The location is normalised per source so the
//! same issue found on many URLs, or with different query values, collapses into one fingerprint.

use std::collections::BTreeSet;
use std::str::FromStr;

/// The check finding of the page change watch. It comes from a comparison with an accepted page, not from stored
/// facts, so only the watch itself closes it.
pub const PAGE_CHANGED_DEFINITION: &str = "web.page_changed";

/// Longest location the database accepts.
pub const MAX_LOCATION_LEN: usize = 2048;
const MAX_PARAMETER_LEN: usize = 100;
const MAX_NAME_LEN: usize = 253;
const PARAMETER_FRAGMENT: &str = "param=";

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum FindingError {
    #[error("unknown {0}")]
    Unknown(&'static str),
    #[error("not a valid location: {0}")]
    InvalidLocation(&'static str),
}

macro_rules! text_enum {
    ($(#[$meta:meta])* $name:ident, $label:literal, { $($variant:ident => $text:literal),+ $(,)? }) => {
        $(#[$meta])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
        pub enum $name { $($variant),+ }

        impl $name {
            pub const ALL: &'static [Self] = &[$(Self::$variant),+];

            pub fn as_str(self) -> &'static str {
                match self { $(Self::$variant => $text),+ }
            }
        }

        impl FromStr for $name {
            type Err = FindingError;

            fn from_str(value: &str) -> Result<Self, Self::Err> {
                match value { $($text => Ok(Self::$variant),)+ _ => Err(FindingError::Unknown($label)) }
            }
        }
    };
}

text_enum!(
    /// Ordered from least to most severe, stored as `smallint` 0 to 4.
    Severity, "severity", {
        Info => "info", Low => "low", Medium => "medium", High => "high", Critical => "critical",
    }
);

impl Severity {
    pub fn as_i16(self) -> i16 {
        match self {
            Self::Info => 0,
            Self::Low => 1,
            Self::Medium => 2,
            Self::High => 3,
            Self::Critical => 4,
        }
    }

    pub fn from_i16(value: i16) -> Result<Self, FindingError> {
        match value {
            0 => Ok(Self::Info),
            1 => Ok(Self::Low),
            2 => Ok(Self::Medium),
            3 => Ok(Self::High),
            4 => Ok(Self::Critical),
            _ => Err(FindingError::Unknown("severity")),
        }
    }
}

text_enum!(
    Confidence, "confidence", { Verified => "verified", Likely => "likely", Unverified => "unverified" }
);

text_enum!(
    Status, "status", {
        Open => "open", Fixed => "fixed", Waived => "waived", FalsePositive => "false_positive",
        Regressed => "regressed",
    }
);

text_enum!(
    /// Who produced a definition. Coverage of a stage is expressed per source.
    Source, "source", {
        Check => "check", Nuclei => "nuclei", Vigil => "vigil", Nmap => "nmap", Graph => "graph",
        Groma => "groma", Manual => "manual",
    }
);

text_enum!(
    Category, "category", {
        Website => "website", Encryption => "encryption", Email => "email", Dns => "dns", Network => "network",
        Vulnerabilities => "vulnerabilities", Reputation => "reputation", Brand => "brand", Leakage => "leakage",
    }
);

text_enum!(
    /// The closed vocabulary of definition labels. The graph combination rules (plan 4.8) match these, never
    /// definition ids, so a new check or scanner mapping joins a rule by carrying the label.
    Label, "label", {
        AdminPanel => "admin_panel", LoginSurface => "login_surface", TakeoverCapable => "takeover_capable",
        PublicBucket => "public_bucket", DatabaseService => "database_service",
        ManagementService => "management_service", DanglingDns => "dangling_dns", InvalidCert => "invalid_cert",
        WeakTls => "weak_tls", MissingSecurityHeader => "missing_security_header",
        PlaintextHttp => "plaintext_http", EmailSpoofable => "email_spoofable", Waf => "waf", Cdn => "cdn",
    }
);

text_enum!(
    CoverageStatus, "coverage status", { Assessed => "assessed", NotApplicable => "not_applicable" }
);

text_enum!(
    WaiverKind, "waiver kind", { AcceptedRisk => "accepted_risk", FalsePositive => "false_positive" }
);

/// Normalises a location for a source: URL-shaped for `vigil` and `nuclei`, a port or record name for checks and
/// `nmap` and `groma`, the rule id for graph combinations. `parameter` only applies to URL-shaped sources.
pub fn normalise_location(
    source: Source,
    raw: &str,
    parameter: Option<&str>,
) -> Result<String, FindingError> {
    match source {
        Source::Vigil | Source::Nuclei => web_location(raw, parameter),
        Source::Check | Source::Nmap | Source::Graph | Source::Groma | Source::Manual => {
            simple_location(raw)
        }
    }
}

/// nuclei's `dns` and `ssl` matches are `dns://host/` and `ssl://host:port/`.
///
/// `scheme://host[:port]/path[?key&key][#param=name]`: lowercase scheme and host, default port, credentials and
/// fragment dropped, query keys sorted and deduplicated with their values dropped. Normalising the result again
/// changes nothing.
pub fn web_location(raw: &str, parameter: Option<&str>) -> Result<String, FindingError> {
    let raw = raw.trim();
    if raw.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err(FindingError::InvalidLocation(
            "whitespace or control character",
        ));
    }
    let (without_fragment, fragment) = match raw.split_once('#') {
        Some((url, fragment)) => (url, Some(fragment)),
        None => (raw, None),
    };
    let kept_parameter = fragment.and_then(|fragment| fragment.strip_prefix(PARAMETER_FRAGMENT));
    let parameter = parameter.or(kept_parameter);

    let (scheme, rest) = without_fragment
        .split_once("://")
        .ok_or(FindingError::InvalidLocation("missing scheme"))?;
    let scheme = scheme.to_ascii_lowercase();
    if !is_scheme(&scheme) {
        return Err(FindingError::InvalidLocation("bad scheme"));
    }
    let authority_end = rest.find(['/', '?']).unwrap_or(rest.len());
    let (authority, path_and_query) = rest.split_at(authority_end);
    let host_port = authority
        .rsplit_once('@')
        .map_or(authority, |(_, host)| host);
    let (host, port) = split_host_port(host_port)?;

    let (path, query) = match path_and_query.split_once('?') {
        Some((path, query)) => (path, Some(query)),
        None => (path_and_query, None),
    };
    let path = if path.is_empty() { "/" } else { path };

    let mut location = format!("{scheme}://{host}");
    if let Some(port) = port.filter(|port| Some(*port) != default_port(&scheme)) {
        location.push_str(&format!(":{port}"));
    }
    location.push_str(path);
    let keys: BTreeSet<&str> = query
        .into_iter()
        .flat_map(|query| query.split('&'))
        .map(|pair| pair.split_once('=').map_or(pair, |(key, _)| key))
        .filter(|key| !key.is_empty())
        .collect();
    for (index, key) in keys.into_iter().enumerate() {
        location.push(if index == 0 { '?' } else { '&' });
        location.push_str(key);
    }
    if let Some(parameter) = parameter {
        check_parameter(parameter)?;
        location.push('#');
        location.push_str(PARAMETER_FRAGMENT);
        location.push_str(parameter);
    }
    if location.len() > MAX_LOCATION_LEN {
        return Err(FindingError::InvalidLocation("too long"));
    }
    Ok(location)
}

fn is_scheme(scheme: &str) -> bool {
    let mut chars = scheme.chars();
    chars.next().is_some_and(|c| c.is_ascii_lowercase())
        && chars
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '+' | '.' | '-'))
}

fn default_port(scheme: &str) -> Option<u16> {
    match scheme {
        "http" => Some(80),
        "https" => Some(443),
        _ => None,
    }
}

fn split_host_port(host_port: &str) -> Result<(String, Option<u16>), FindingError> {
    let (host, port_text) = if host_port.starts_with('[') {
        let end = host_port
            .find(']')
            .ok_or(FindingError::InvalidLocation("unclosed address bracket"))?;
        let (host, after) = host_port.split_at(end + 1);
        match after {
            "" => (host, None),
            _ => (
                host,
                Some(
                    after
                        .strip_prefix(':')
                        .ok_or(FindingError::InvalidLocation("bad port"))?,
                ),
            ),
        }
    } else {
        match host_port.rsplit_once(':') {
            Some((host, port)) => (host, Some(port)),
            None => (host_port, None),
        }
    };
    let host = host.to_ascii_lowercase();
    let host = if host.starts_with('[') {
        host
    } else {
        host.trim_end_matches('.').to_owned()
    };
    if host.is_empty() || host.len() > MAX_NAME_LEN {
        return Err(FindingError::InvalidLocation("bad host"));
    }
    let port = match port_text {
        None | Some("") => None,
        Some(text) if text.bytes().all(|b| b.is_ascii_digit()) => Some(
            text.parse::<u16>()
                .map_err(|_| FindingError::InvalidLocation("bad port"))?,
        ),
        Some(_) => return Err(FindingError::InvalidLocation("bad port")),
    };
    Ok((host, port))
}

fn check_parameter(parameter: &str) -> Result<(), FindingError> {
    let is_bad = parameter.is_empty()
        || parameter.len() > MAX_PARAMETER_LEN
        || parameter
            .chars()
            .any(|c| c.is_control() || c.is_whitespace() || c == '#');
    if is_bad {
        return Err(FindingError::InvalidLocation("bad parameter name"));
    }
    Ok(())
}

/// A port, record name or rule id: trimmed and lowercased, so `Port:443` and `port:443` are one location.
pub fn simple_location(raw: &str) -> Result<String, FindingError> {
    let value = raw.trim().to_ascii_lowercase();
    if value.is_empty() || value.len() > MAX_NAME_LEN {
        return Err(FindingError::InvalidLocation("empty or too long"));
    }
    if value.chars().any(|c| c.is_control()) {
        return Err(FindingError::InvalidLocation("control character"));
    }
    Ok(value)
}

/// `sha256(asset_id || definition_id || location)` with every field length-prefixed (`<len>:<field>`), so no two
/// different field triples can produce the same input to the hash.
pub fn fingerprint(asset_id: i64, definition_id: &str, location: &str) -> [u8; 32] {
    let mut input = String::new();
    for field in [asset_id.to_string().as_str(), definition_id, location] {
        input.push_str(&field.len().to_string());
        input.push(':');
        input.push_str(field);
    }
    limes_crypto::hash_token_bytes(&input)
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn enums_round_trip_through_text() {
        for severity in Severity::ALL {
            assert_eq!(severity.as_str().parse::<Severity>(), Ok(*severity));
            assert_eq!(Severity::from_i16(severity.as_i16()), Ok(*severity));
        }
        for status in Status::ALL {
            assert_eq!(status.as_str().parse::<Status>(), Ok(*status));
        }
        for source in Source::ALL {
            assert_eq!(source.as_str().parse::<Source>(), Ok(*source));
        }
        for category in Category::ALL {
            assert_eq!(category.as_str().parse::<Category>(), Ok(*category));
        }
        assert!("High".parse::<Severity>().is_err());
        assert!(Severity::from_i16(5).is_err());
        assert!(Severity::Critical > Severity::High);
    }

    #[test]
    fn web_location_keeps_keys_and_drops_values_credentials_and_default_port() {
        let location = web_location(
            "HTTPS://user:pw@Example.COM.:443/a/b?z=1&a=2&z=3#frag",
            None,
        )
        .unwrap();
        assert_eq!(location, "https://example.com/a/b?a&z");
        let with_parameter = web_location("http://h:8080", Some("q")).unwrap();
        assert_eq!(with_parameter, "http://h:8080/#param=q");
    }

    #[test]
    fn web_location_rejects_garbage() {
        for bad in [
            "",
            "example.com/x",
            "http://",
            "http://h:99999/",
            "ht tp://h/",
            "http://h/a\nb",
        ] {
            assert!(web_location(bad, None).is_err(), "{bad:?}");
        }
        assert!(web_location("http://h/", Some("a b")).is_err());
        assert!(web_location("http://h/", Some("")).is_err());
    }

    #[test]
    fn simple_locations_are_lowercased() {
        assert_eq!(simple_location(" Port:443 ").unwrap(), "port:443");
        assert!(simple_location("  ").is_err());
        assert_eq!(
            normalise_location(Source::Graph, "Combo.Takeover", None).unwrap(),
            "combo.takeover"
        );
    }

    #[test]
    fn fingerprint_is_stable_and_field_boundary_safe() {
        assert_eq!(fingerprint(1, "a", "b"), fingerprint(1, "a", "b"));
        assert_ne!(fingerprint(1, "ab", "c"), fingerprint(1, "a", "bc"));
        assert_ne!(fingerprint(1, "a", "b"), fingerprint(2, "a", "b"));
        assert_ne!(fingerprint(12, "3", "x"), fingerprint(1, "23", "x"));
    }

    proptest! {
        #[test]
        fn web_location_is_idempotent(
            scheme in "(http|https|HTTP)",
            host in "[A-Za-z0-9.-]{1,20}",
            port in proptest::option::of(1u16..),
            path in "(/[a-zA-Z0-9._~-]{0,8}){0,3}",
            query in "[a-z0-9=&]{0,24}",
            parameter in proptest::option::of("[a-z_]{1,10}"),
        ) {
            let port = port.map_or(String::new(), |port| format!(":{port}"));
            let url = format!("{scheme}://{host}{port}{path}?{query}");
            if let Ok(once) = web_location(&url, parameter.as_deref()) {
                prop_assert_eq!(web_location(&once, None).unwrap(), once);
            }
        }

        #[test]
        fn query_order_and_values_do_not_change_the_location(
            keys in proptest::collection::btree_set("[a-z]{1,6}", 1..6),
            values in proptest::collection::vec("[a-z0-9]{0,6}", 6),
        ) {
            let keys: Vec<&String> = keys.iter().collect();
            let forward: Vec<String> = keys.iter().zip(&values).map(|(k, v)| format!("{k}={v}")).collect();
            let backward: Vec<String> = keys.iter().rev().map(|k| format!("{k}=other")).collect();
            let first = web_location(&format!("https://h/p?{}", forward.join("&")), None).unwrap();
            let second = web_location(&format!("https://h/p?{}", backward.join("&")), None).unwrap();
            prop_assert_eq!(first, second);
        }

        #[test]
        fn fingerprint_separates_fields(
            asset in any::<i64>(), definition in "[a-z:.0-9]{0,12}", location in "[a-z:.0-9]{0,12}",
            split in 0usize..12,
        ) {
            let joined = format!("{definition}{location}");
            let cut = split.min(joined.len());
            let (left, right) = joined.split_at(cut);
            if left != definition {
                prop_assert_ne!(fingerprint(asset, &definition, &location), fingerprint(asset, left, right));
            }
        }
    }
}
