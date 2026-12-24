//! Scope exclusion rules (OASM backlog #10): a hostname pattern or an address range that is never in scope,
//! whatever tier or root domain would otherwise admit it. Checked by `scope::authorise` in `limes-pipeline`
//! alongside the tier/authorization check, at the same gate, for every stage and every trigger.
//!
//! An exclusion CIDR is deliberately not restricted to public addresses or to a minimum size the way
//! [`crate::asset::normalise_cidr`] is for a scanned asset: excluding more, including a private range kept as
//! defence in depth, can never widen what is scanned.

use std::net::IpAddr;
use std::str::FromStr;

use crate::asset::{AssetError, is_within_root, normalise_hostname};

/// A hostname exclusion: either one name, or `*.` followed by a root domain, which matches that root's strict
/// subdomains but never the root itself (list the root separately to exclude it too).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HostPattern {
    Exact(String),
    Wildcard(String),
}

impl HostPattern {
    pub fn parse(raw: &str) -> Result<Self, AssetError> {
        let trimmed = raw.trim();
        match trimmed.strip_prefix("*.") {
            Some(root_raw) => Ok(Self::Wildcard(normalise_hostname(root_raw)?)),
            None => Ok(Self::Exact(normalise_hostname(trimmed)?)),
        }
    }

    pub fn matches(&self, host: &str) -> bool {
        // Stored names are normalised; a caller's name may still differ in case or carry the root dot.
        let host = host.strip_suffix('.').unwrap_or(host).to_ascii_lowercase();
        let host = host.as_str();
        match self {
            Self::Exact(name) => host == name,
            // `is_within_root` admits the root itself; a wildcard must not, so a user who also wants the root
            // excluded has to say so.
            Self::Wildcard(root) => host != root && is_within_root(host, root),
        }
    }

    /// The canonical text stored and shown: `*.<root>` or the bare name.
    pub fn as_pattern(&self) -> String {
        match self {
            Self::Exact(name) => name.clone(),
            Self::Wildcard(root) => format!("*.{root}"),
        }
    }
}

/// An address range such as `10.0.0.0/8` or `fd00::/8`; a bare address means that one host. Unlike
/// [`crate::asset::normalise_cidr`] there is no public-address or minimum-size requirement: this is what must stay
/// out, not what may be scanned.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cidr {
    network: u128,
    mask: u128,
    is_ipv6: bool,
}

impl Cidr {
    fn max_prefix(is_ipv6: bool) -> u32 {
        if is_ipv6 { 128 } else { 32 }
    }

    fn bits(address: IpAddr) -> u128 {
        match address {
            IpAddr::V4(v4) => u128::from(u32::from(v4)),
            IpAddr::V6(v6) => u128::from(v6),
        }
    }

    pub fn contains(&self, address: IpAddr) -> bool {
        let address = address.to_canonical();
        address.is_ipv6() == self.is_ipv6 && Self::bits(address) & self.mask == self.network
    }

    /// The canonical `network/prefix` text stored and shown.
    pub fn as_pattern(&self) -> String {
        let prefix = self.mask.count_ones();
        if self.is_ipv6 {
            format!("{}/{prefix}", std::net::Ipv6Addr::from(self.network))
        } else {
            format!("{}/{prefix}", std::net::Ipv4Addr::from(self.network as u32))
        }
    }
}

impl FromStr for Cidr {
    type Err = AssetError;

    fn from_str(text: &str) -> Result<Self, AssetError> {
        let (address_text, prefix_text) = match text.split_once('/') {
            Some((address, prefix)) => (address, Some(prefix)),
            None => (text, None),
        };
        let address: IpAddr = address_text
            .parse()
            .map_err(|_| AssetError::InvalidAddress("not an IP address"))?;
        let is_ipv6 = address.is_ipv6();
        let max_prefix = Self::max_prefix(is_ipv6);
        let prefix = match prefix_text {
            Some(prefix) => prefix
                .parse::<u32>()
                .map_err(|_| AssetError::InvalidAddress("bad prefix length"))?,
            None => max_prefix,
        };
        if prefix > max_prefix {
            return Err(AssetError::InvalidAddress("prefix length out of range"));
        }
        // Addresses are compared in canonical form, so a rule written as IPv4-mapped IPv6 must become IPv4 or it
        // would never match anything.
        let (address, is_ipv6, max_prefix, prefix) = match (address, address.to_canonical()) {
            (IpAddr::V6(_), v4 @ IpAddr::V4(_)) if prefix >= 96 => (v4, false, 32, prefix - 96),
            // A shorter mapped range would cover IPv6 space well beyond IPv4, which cannot be stored as IPv4.
            (IpAddr::V6(_), IpAddr::V4(_)) => {
                return Err(AssetError::InvalidAddress(
                    "IPv4-mapped prefix must be 96 or longer",
                ));
            }
            _ => (address, is_ipv6, max_prefix, prefix),
        };
        let width_mask = if is_ipv6 {
            u128::MAX
        } else {
            u128::from(u32::MAX)
        };
        let mask = width_mask & width_mask.checked_shl(max_prefix - prefix).unwrap_or(0);
        Ok(Self {
            network: Self::bits(address) & mask,
            mask,
            is_ipv6,
        })
    }
}

/// One stored exclusion rule, matched either against hostnames or against resolved addresses, never both.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExclusionRule {
    Host(HostPattern),
    Address(Cidr),
}

/// The two kinds of pattern a rule can hold, as stored in `scope_rules.match_kind`.
pub const MATCH_KIND_HOSTNAME: &str = "hostname";
pub const MATCH_KIND_CIDR: &str = "cidr";

impl ExclusionRule {
    pub fn parse(match_kind: &str, pattern: &str) -> Result<Self, AssetError> {
        match match_kind {
            MATCH_KIND_HOSTNAME => Ok(Self::Host(HostPattern::parse(pattern)?)),
            MATCH_KIND_CIDR => {
                Ok(Self::Address(pattern.trim().parse().map_err(|_| {
                    AssetError::InvalidAddress("not an address range")
                })?))
            }
            _ => Err(AssetError::UnknownKind),
        }
    }

    pub fn match_kind(&self) -> &'static str {
        match self {
            Self::Host(_) => MATCH_KIND_HOSTNAME,
            Self::Address(_) => MATCH_KIND_CIDR,
        }
    }

    pub fn as_pattern(&self) -> String {
        match self {
            Self::Host(pattern) => pattern.as_pattern(),
            Self::Address(cidr) => cidr.as_pattern(),
        }
    }
}

/// True when `host` matches any hostname exclusion rule.
pub fn is_excluded_host(rules: &[ExclusionRule], host: &str) -> bool {
    rules.iter().any(|rule| match rule {
        ExclusionRule::Host(pattern) => pattern.matches(host),
        ExclusionRule::Address(_) => false,
    })
}

/// True when `address` matches any CIDR exclusion rule.
pub fn is_excluded_address(rules: &[ExclusionRule], address: IpAddr) -> bool {
    rules.iter().any(|rule| match rule {
        ExclusionRule::Address(cidr) => cidr.contains(address),
        ExclusionRule::Host(_) => false,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    #[test]
    fn an_exact_host_pattern_matches_only_that_name() {
        let pattern = HostPattern::parse("admin.example.com").unwrap();
        assert!(pattern.matches("admin.example.com"));
        assert!(pattern.matches("ADMIN.example.com"), "case-insensitive");
        for outside in [
            "notadmin.example.com",
            "admin.example.com.evil.com",
            "sub.admin.example.com",
            "example.com",
        ] {
            assert!(!pattern.matches(outside), "{outside}");
        }
    }

    #[test]
    fn a_wildcard_pattern_matches_strict_subdomains_only() {
        let pattern = HostPattern::parse("*.internal.example.com").unwrap();
        for inside in ["a.internal.example.com", "a.b.internal.example.com"] {
            assert!(pattern.matches(inside), "{inside}");
        }
        for outside in [
            "internal.example.com",
            "fakeinternal.example.com",
            "notinternal.example.com",
            "internal.example.com.evil.com",
            "example.com",
        ] {
            assert!(!pattern.matches(outside), "{outside}");
        }
    }

    #[test]
    fn host_patterns_round_trip_through_their_canonical_text() {
        assert_eq!(
            HostPattern::parse("Admin.Example.COM")
                .unwrap()
                .as_pattern(),
            "admin.example.com"
        );
        assert_eq!(
            HostPattern::parse("*.Internal.Example.com")
                .unwrap()
                .as_pattern(),
            "*.internal.example.com"
        );
    }

    #[test]
    fn invalid_host_patterns_are_rejected() {
        for raw in ["", "*.", "*.*", "not a host", "*"] {
            assert!(HostPattern::parse(raw).is_err(), "{raw:?}");
        }
    }

    #[test]
    fn cidr_ranges_contain_their_addresses_and_nothing_else() {
        let net: Cidr = "10.0.0.0/8".parse().unwrap();
        assert!(net.contains(ip("10.0.0.1")));
        assert!(net.contains(ip("10.255.255.255")));
        assert!(!net.contains(ip("11.0.0.0")), "just outside the range");
        assert!(!net.contains(ip("9.255.255.255")), "just outside the range");
    }

    #[test]
    fn a_private_or_oversized_cidr_is_accepted_unlike_an_asset_cidr() {
        // Unlike `asset::normalise_cidr`, an exclusion may be private space or wider than the scan-asset minimum.
        assert!("10.0.0.0/8".parse::<Cidr>().is_ok());
        assert!("0.0.0.0/0".parse::<Cidr>().is_ok());
        assert!("::/0".parse::<Cidr>().is_ok());
    }

    #[test]
    fn ipv6_ranges_work_and_do_not_match_ipv4() {
        let net: Cidr = "fd00::/8".parse().unwrap();
        assert!(net.contains(ip("fd12::1")));
        assert!(!net.contains(ip("fe80::1")));
        assert!(!net.contains(ip("0.0.0.1")));
    }

    #[test]
    fn a_mapped_ipv4_address_is_checked_against_ipv4_ranges() {
        let net: Cidr = "10.0.0.0/8".parse().unwrap();
        assert!(net.contains(ip("::ffff:10.0.0.1")));
        assert!(!net.contains(ip("::ffff:11.0.0.1")));
    }

    #[test]
    fn a_rule_written_as_mapped_ipv4_is_stored_and_matched_as_ipv4() {
        let net: Cidr = "::ffff:10.0.0.0/104".parse().unwrap();
        assert_eq!(net.as_pattern(), "10.0.0.0/8");
        assert!(net.contains(ip("10.1.2.3")));
        assert!(net.contains(ip("::ffff:10.1.2.3")));
        assert!(!net.contains(ip("11.0.0.1")));
    }

    #[test]
    fn a_mapped_ipv4_rule_with_a_prefix_below_96_is_rejected() {
        for text in [
            "::ffff:10.0.0.0/8",
            "::ffff:10.0.0.0/95",
            "::ffff:0.0.0.0/0",
        ] {
            assert!(text.parse::<Cidr>().is_err(), "{text:?}");
            assert!(
                ExclusionRule::parse(MATCH_KIND_CIDR, text).is_err(),
                "{text:?}"
            );
        }
        assert!(ExclusionRule::parse(MATCH_KIND_CIDR, "::ffff:10.0.0.0/104").is_ok());
    }

    #[test]
    fn a_bare_address_is_one_host_and_host_bits_are_cleared() {
        assert_eq!(
            "192.0.2.7".parse::<Cidr>().unwrap().as_pattern(),
            "192.0.2.7/32"
        );
        assert_eq!(
            "2001:DB8::1".parse::<Cidr>().unwrap().as_pattern(),
            "2001:db8::1/128"
        );
        assert_eq!(
            "192.0.2.7/24".parse::<Cidr>().unwrap().as_pattern(),
            "192.0.2.0/24"
        );
    }

    #[test]
    fn a_trailing_dot_or_capitals_do_not_slip_past_a_rule() {
        let exact = HostPattern::parse("admin.example.com.").unwrap();
        assert_eq!(exact.as_pattern(), "admin.example.com");
        assert!(exact.matches("Admin.Example.com."));
        let wildcard = HostPattern::parse("*.example.com").unwrap();
        assert!(wildcard.matches("A.EXAMPLE.COM."));
        assert!(!wildcard.matches("example.com."));
    }

    #[test]
    fn a_hostname_rule_cannot_hold_an_address_or_a_range() {
        for raw in ["10.0.0.1", "10.0.0.0/8", "a.*.example.com"] {
            assert!(HostPattern::parse(raw).is_err(), "{raw:?}");
        }
    }

    #[test]
    fn invalid_cidrs_are_rejected() {
        for text in [
            "",
            "10.0.0.0/33",
            "::/129",
            "nope",
            "10.0.0.0/-1",
            "10.0.0.0/8/8",
        ] {
            assert!(text.parse::<Cidr>().is_err(), "{text:?}");
        }
    }

    #[test]
    fn exclusion_rule_parsing_dispatches_on_match_kind() {
        assert!(matches!(
            ExclusionRule::parse(MATCH_KIND_HOSTNAME, "admin.example.com").unwrap(),
            ExclusionRule::Host(_)
        ));
        assert!(matches!(
            ExclusionRule::parse(MATCH_KIND_CIDR, "10.0.0.0/8").unwrap(),
            ExclusionRule::Address(_)
        ));
        assert!(ExclusionRule::parse("bogus", "x").is_err());
    }

    #[test]
    fn host_rules_never_match_addresses_and_address_rules_never_match_hosts() {
        let rules = vec![
            ExclusionRule::parse(MATCH_KIND_HOSTNAME, "admin.example.com").unwrap(),
            ExclusionRule::parse(MATCH_KIND_CIDR, "10.0.0.0/8").unwrap(),
        ];
        assert!(is_excluded_host(&rules, "admin.example.com"));
        assert!(!is_excluded_host(&rules, "other.example.com"));
        assert!(is_excluded_address(&rules, ip("10.1.2.3")));
        assert!(!is_excluded_address(&rules, ip("11.1.2.3")));
    }
}
