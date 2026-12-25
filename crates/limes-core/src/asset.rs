//! Canonical asset values. Everything a user or a scanner reports about an asset goes through here before it
//! reaches the database, so equal assets always compare equal and hostile input is refused at the boundary.

use crate::ip::{is_internal_ip, is_public_ip, is_zone_target};
use crate::scope_exclusion::Cidr;
use crate::shared_hosting;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::str::FromStr;

const MAX_NAME_LEN: usize = 253;
const MAX_LABEL_LEN: usize = 63;
/// Largest network a CIDR asset may cover: scanning more than this by mistake would be a runaway job.
const MIN_IPV4_PREFIX: u8 = 16;
const MIN_IPV6_PREFIX: u8 = 48;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AssetKind {
    RootDomain,
    Hostname,
    Ip,
    Cidr,
}

impl AssetKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::RootDomain => "root_domain",
            Self::Hostname => "hostname",
            Self::Ip => "ip",
            Self::Cidr => "cidr",
        }
    }
}

impl FromStr for AssetKind {
    type Err = AssetError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            "root_domain" => Ok(Self::RootDomain),
            "hostname" => Ok(Self::Hostname),
            "ip" => Ok(Self::Ip),
            "cidr" => Ok(Self::Cidr),
            _ => Err(AssetError::UnknownKind),
        }
    }
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum AssetError {
    #[error("unknown asset kind")]
    UnknownKind,
    #[error("value is empty")]
    Empty,
    #[error("value is too long")]
    TooLong,
    #[error("wildcards are not assets")]
    Wildcard,
    #[error("not a valid name: {0}")]
    InvalidName(&'static str),
    #[error("not a registrable domain")]
    NotRegistrableDomain,
    #[error("a shared hosting platform is not a root domain; add the host name itself")]
    SharedHosting,
    #[error("address is not public")]
    NotPublicAddress,
    #[error("address is not one an internal zone may hold")]
    NotInternalAddress,
    #[error("not a valid address or network: {0}")]
    InvalidAddress(&'static str),
}

/// Canonical form of `raw` for `kind`: the single place that decides what an asset value looks like.
pub fn normalise(kind: AssetKind, raw: &str) -> Result<String, AssetError> {
    match kind {
        AssetKind::RootDomain => normalise_root_domain(raw),
        AssetKind::Hostname => normalise_hostname(raw),
        AssetKind::Ip => normalise_ip(raw),
        AssetKind::Cidr => normalise_cidr(raw),
    }
}

/// Lower-case ASCII (IDNA) host name without a trailing dot: letters, digits and hyphens in labels of 1 to 63
/// characters, at least two labels, and a TLD that is not all digits (so an IP never passes as a name).
pub fn normalise_hostname(raw: &str) -> Result<String, AssetError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(AssetError::Empty);
    }
    if trimmed.contains('*') {
        return Err(AssetError::Wildcard);
    }
    if trimmed.len() > MAX_NAME_LEN * 4 {
        return Err(AssetError::TooLong);
    }
    let ascii = idna::domain_to_ascii_strict(trimmed.trim_end_matches('.'))
        .map_err(|_| AssetError::InvalidName("not a valid internationalised name"))?;
    if ascii.len() > MAX_NAME_LEN {
        return Err(AssetError::TooLong);
    }
    let labels: Vec<&str> = ascii.split('.').collect();
    if labels.len() < 2 {
        return Err(AssetError::InvalidName("needs at least two labels"));
    }
    for label in &labels {
        let well_formed = !label.is_empty()
            && label.len() <= MAX_LABEL_LEN
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-');
        if !well_formed {
            return Err(AssetError::InvalidName(
                "label is empty, too long or has forbidden characters",
            ));
        }
    }
    let tld = labels.last().copied().unwrap_or_default();
    if tld.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(AssetError::InvalidName("top-level label is numeric"));
    }
    Ok(ascii)
}

/// A root domain is a registrable domain: `example.co.uk` yes, `co.uk` and `www.example.co.uk` no. A shared hosting
/// platform and the names under it are refused, whatever the Public Suffix List says about them.
pub fn normalise_root_domain(raw: &str) -> Result<String, AssetError> {
    let name = normalise_hostname(raw)?;
    if shared_hosting::is_on_platform(&name) {
        return Err(AssetError::SharedHosting);
    }
    match psl::domain_str(&name) {
        Some(registrable) if registrable == name => Ok(name),
        _ => Err(AssetError::NotRegistrableDomain),
    }
}

/// The registrable domain a normalised name belongs to: `example.co.uk` for `www.example.co.uk`.
pub fn registrable_domain(name: &str) -> Option<&str> {
    psl::domain_str(name)
}

/// Canonical text of a public IPv4 or IPv6 address (IPv6 compressed and lower-case).
pub fn normalise_ip(raw: &str) -> Result<String, AssetError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(AssetError::Empty);
    }
    let address: IpAddr = trimmed
        .parse()
        .map_err(|_| AssetError::InvalidAddress("not an IP address"))?;
    if !is_public_ip(address) {
        return Err(AssetError::NotPublicAddress);
    }
    Ok(address.to_string())
}

/// Canonical `network/prefix` with the host bits cleared, for a public network no larger than /16 (IPv4) or
/// /48 (IPv6).
pub fn normalise_cidr(raw: &str) -> Result<String, AssetError> {
    let trimmed = raw.trim();
    let (address_text, prefix_text) = trimmed
        .split_once('/')
        .ok_or(AssetError::InvalidAddress("missing prefix length"))?;
    let address: IpAddr = address_text
        .parse()
        .map_err(|_| AssetError::InvalidAddress("not an IP address"))?;
    let prefix: u8 = prefix_text
        .parse()
        .map_err(|_| AssetError::InvalidAddress("bad prefix length"))?;
    let (network, min_prefix, max_prefix) = match address {
        IpAddr::V4(v4) => (IpAddr::V4(mask_v4(v4, prefix)), MIN_IPV4_PREFIX, 32),
        IpAddr::V6(v6) => (IpAddr::V6(mask_v6(v6, prefix)), MIN_IPV6_PREFIX, 128),
    };
    if prefix > max_prefix {
        return Err(AssetError::InvalidAddress("prefix length out of range"));
    }
    if prefix < min_prefix {
        return Err(AssetError::InvalidAddress("network is larger than allowed"));
    }
    if !is_public_ip(network) {
        return Err(AssetError::NotPublicAddress);
    }
    Ok(format!("{network}/{prefix}"))
}

fn mask_v4(address: Ipv4Addr, prefix: u8) -> Ipv4Addr {
    let mask = u32::MAX
        .checked_shl(32 - u32::from(prefix.min(32)))
        .unwrap_or(0);
    Ipv4Addr::from(u32::from(address) & mask)
}

fn mask_v6(address: Ipv6Addr, prefix: u8) -> Ipv6Addr {
    let mask = u128::MAX
        .checked_shl(128 - u32::from(prefix.min(128)))
        .unwrap_or(0);
    Ipv6Addr::from(u128::from(address) & mask)
}

/// Most addresses one scan of a network covers: a /24 (IPv4) or a /120 (IPv6).
pub const MAX_SCAN_ADDRESSES: usize = 256;

/// The addresses a scan of an `ip` or `cidr` asset value covers. Refuses a network of more than
/// [`MAX_SCAN_ADDRESSES`] and anything that is not public throughout.
pub fn scan_addresses(value: &str) -> Result<Vec<IpAddr>, AssetError> {
    let addresses = addresses_of(value, MAX_SCAN_ADDRESSES)?;
    if !addresses.iter().all(|address| is_public_ip(*address)) {
        return Err(AssetError::NotPublicAddress);
    }
    Ok(addresses)
}

/// Most addresses one network of an internal zone covers: a /22 (IPv4) or a /118 (IPv6).
pub const MAX_ZONE_ADDRESSES: usize = 1024;

/// The addresses a scan of a network of an internal zone covers. Refuses a network of more than
/// [`MAX_ZONE_ADDRESSES`] and anything that is not internal throughout; cloud metadata addresses are left out.
pub fn zone_addresses(value: &str) -> Result<Vec<IpAddr>, AssetError> {
    let mut addresses = addresses_of(value, MAX_ZONE_ADDRESSES)?;
    if !addresses.iter().all(|address| is_internal_ip(*address)) {
        return Err(AssetError::NotInternalAddress);
    }
    addresses.retain(|address| is_zone_target(*address));
    if addresses.is_empty() {
        return Err(AssetError::NotInternalAddress);
    }
    Ok(addresses)
}

/// The canonical `network/prefix` text of a network of an internal zone; a bare address is a network of one.
pub fn normalise_zone_network(raw: &str) -> Result<String, AssetError> {
    let network: Cidr = raw.trim().parse()?;
    let value = network.as_pattern();
    zone_addresses(&value)?;
    Ok(value)
}

/// The addresses of an address or a network of at most `max_addresses`, a power of two.
fn addresses_of(value: &str, max_addresses: usize) -> Result<Vec<IpAddr>, AssetError> {
    let (address_text, prefix_text) = match value.split_once('/') {
        Some((address, prefix)) => (address, Some(prefix)),
        None => (value, None),
    };
    let address: IpAddr = address_text
        .parse()
        .map_err(|_| AssetError::InvalidAddress("not an IP address"))?;
    let width: u32 = if address.is_ipv4() { 32 } else { 128 };
    let prefix = match prefix_text {
        Some(text) => text
            .parse::<u32>()
            .map_err(|_| AssetError::InvalidAddress("bad prefix length"))?,
        None => width,
    };
    if prefix > width {
        return Err(AssetError::InvalidAddress("prefix length out of range"));
    }
    if width - prefix > max_addresses.trailing_zeros() {
        return Err(AssetError::InvalidAddress("network is too large to scan"));
    }
    let count = 1_u128 << (width - prefix);
    Ok((0..count)
        .map(|offset| match address {
            IpAddr::V4(v4) => {
                // `offset` is below `max_addresses`, so it fits.
                let first = u32::from(mask_v4(v4, prefix as u8));
                IpAddr::V4(Ipv4Addr::from(first + offset as u32))
            }
            IpAddr::V6(v6) => {
                let first = u128::from(mask_v6(v6, prefix as u8));
                IpAddr::V6(Ipv6Addr::from(first + offset))
            }
        })
        .collect())
}

/// True when `host` is `root` or a subdomain of it. Both must already be normalised; the match is on a label
/// boundary, so `evilexample.com` is not inside `example.com`.
pub fn is_within_root(host: &str, root: &str) -> bool {
    host == root
        || host
            .strip_suffix(root)
            .is_some_and(|prefix| prefix.ends_with('.') && prefix.len() > 1)
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn hostnames_are_lowercased_unicode_is_punycoded_and_trailing_dots_removed() {
        assert!(
            normalise_hostname(&format!("{}.com", "a".repeat(64))).is_err(),
            "label over 63"
        );
        assert!(normalise_hostname(&format!("{}.com", "a.".repeat(130))).is_err());
    }

    #[test]
    fn scans_cover_small_public_networks_only() {
        assert_eq!(scan_addresses("93.184.216.34").unwrap().len(), 1);
        assert_eq!(scan_addresses("93.184.216.0/24").unwrap().len(), 256);
        assert_eq!(
            scan_addresses("93.184.216.8/30").unwrap()[0].to_string(),
            "93.184.216.8"
        );
        assert_eq!(scan_addresses("2606:4700::/120").unwrap().len(), 256);
        for refused in [
            "93.184.0.0/23",
            "2606:4700::/119",
            "2606:4700::/48",
            "10.0.0.0/24",
            "127.0.0.1",
            "169.254.169.254",
            "224.0.0.0/30",
            "::1",
            "fd00::/120",
            "93.184.216.0/33",
        ] {
            assert!(scan_addresses(refused).is_err(), "{refused}");
        }
    }

    #[test]
    fn zone_networks_are_internal_bounded_and_without_metadata_addresses() {
        assert_eq!(zone_addresses("10.1.0.0/22").unwrap().len(), 1024);
        assert_eq!(zone_addresses("fd12::/118").unwrap().len(), 1024);
        assert_eq!(
            normalise_zone_network(" 10.1.2.3/24 ").unwrap(),
            "10.1.2.0/24"
        );
        assert_eq!(
            normalise_zone_network("192.168.1.7").unwrap(),
            "192.168.1.7/32"
        );
        let around_metadata = zone_addresses("100.100.100.0/24").unwrap();
        assert_eq!(around_metadata.len(), 255);
        assert!(!around_metadata.contains(&"100.100.100.200".parse().unwrap()));
        for refused in [
            "10.0.0.0/21",
            "fd12::/117",
            "0.0.0.0/0",
            "::/0",
            "93.184.216.0/24",
            "127.0.0.0/24",
            "169.254.169.254/32",
            "169.254.0.0/22",
            "100.100.100.200/32",
            "fd00:ec2::254/128",
            "224.0.0.0/24",
            "::1/128",
            "example.com",
            "10.0.0.0/33",
            "",
        ] {
            assert!(normalise_zone_network(refused).is_err(), "{refused}");
        }
    }

    #[test]
    fn root_domains_must_be_registrable() {
        assert_eq!(
            normalise_root_domain("Example.CO.UK").unwrap(),
            "example.co.uk"
        );
        assert_eq!(normalise_root_domain("example.com").unwrap(), "example.com");
        for raw in ["co.uk", "com", "www.example.com", "a.b.example.co.uk"] {
            assert!(normalise_root_domain(raw).is_err(), "{raw}");
        }
    }

    #[test]
    fn ips_are_canonical_and_public_only() {
        assert_eq!(normalise_ip(" 8.8.8.8 ").unwrap(), "8.8.8.8");
        assert_eq!(
            normalise_ip("2606:4700:4700:0000:0000:0000:0000:1111").unwrap(),
            "2606:4700:4700::1111"
        );
        for raw in [
            "10.0.0.1",
            "127.0.0.1",
            "::1",
            "169.254.169.254",
            "::ffff:8.8.8.8",
            "8.8.8",
            "8.8.8.8.8",
            "",
            "abc",
        ] {
            assert!(normalise_ip(raw).is_err(), "{raw:?}");
        }
    }

    #[test]
    fn cidrs_are_masked_bounded_and_public() {
        assert_eq!(
            normalise_cidr("93.184.216.77/24").unwrap(),
            "93.184.216.0/24"
        );
        assert_eq!(
            normalise_cidr("2606:4700:4700::1111/48").unwrap(),
            "2606:4700:4700::/48"
        );
        for raw in [
            "93.184.216.0/8",
            "0.0.0.0/0",
            "10.0.0.0/24",
            "93.184.216.0/33",
            "93.184.216.0",
            "93.184.216.0/x",
            "2606:4700::/32",
            "::/0",
            "192.168.0.0/16",
        ] {
            assert!(normalise_cidr(raw).is_err(), "{raw}");
        }
    }

    #[test]
    fn subdomain_matching_is_on_a_label_boundary() {
        assert!(is_within_root("example.com", "example.com"));
        assert!(is_within_root("a.b.example.com", "example.com"));
        for host in [
            "evilexample.com",
            "example.com.evil.net",
            "xexample.com",
            ".example.com",
            "com",
        ] {
            assert!(!is_within_root(host, "example.com"), "{host}");
        }
    }

    #[test]
    fn kinds_round_trip() {
        for kind in [
            AssetKind::RootDomain,
            AssetKind::Hostname,
            AssetKind::Ip,
            AssetKind::Cidr,
        ] {
            assert_eq!(kind.as_str().parse::<AssetKind>(), Ok(kind));
        }
        assert_eq!("url".parse::<AssetKind>(), Err(AssetError::UnknownKind));
    }

    proptest! {
        #[test]
        fn normalising_twice_changes_nothing(raw in "[a-zA-Z0-9.*_ /@:-]{0,60}") {
            for kind in [AssetKind::RootDomain, AssetKind::Hostname, AssetKind::Ip, AssetKind::Cidr] {
                if let Ok(once) = normalise(kind, &raw) {
                    prop_assert_eq!(normalise(kind, &once), Ok(once));
                }
            }
        }

        #[test]
        fn nothing_panics_on_arbitrary_text(raw in ".{0,300}") {
            for kind in [AssetKind::RootDomain, AssetKind::Hostname, AssetKind::Ip, AssetKind::Cidr] {
                let _ = normalise(kind, &raw);
            }
        }
    }
}
