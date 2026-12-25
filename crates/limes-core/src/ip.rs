//! Classification of IP addresses an outbound request may reach.
//!
//! Anything not globally routable unicast is refused: the check is an allowlist of public space minus an explicit
//! reserved list, so a range nobody thought of is blocked rather than allowed.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// IPv4 ranges that are not public, as (network, prefix length).
const RESERVED_V4: &[(Ipv4Addr, u8)] = &[
    (Ipv4Addr::new(0, 0, 0, 0), 8),       // "this" network
    (Ipv4Addr::new(10, 0, 0, 0), 8),      // private
    (Ipv4Addr::new(100, 64, 0, 0), 10),   // carrier-grade NAT
    (Ipv4Addr::new(127, 0, 0, 0), 8),     // loopback
    (Ipv4Addr::new(169, 254, 0, 0), 16),  // link-local, cloud metadata
    (Ipv4Addr::new(172, 16, 0, 0), 12),   // private
    (Ipv4Addr::new(192, 0, 0, 0), 24),    // IETF protocol assignments
    (Ipv4Addr::new(192, 0, 2, 0), 24),    // documentation
    (Ipv4Addr::new(192, 88, 99, 0), 24),  // 6to4 relay anycast
    (Ipv4Addr::new(192, 168, 0, 0), 16),  // private
    (Ipv4Addr::new(198, 18, 0, 0), 15),   // benchmarking
    (Ipv4Addr::new(198, 51, 100, 0), 24), // documentation
    (Ipv4Addr::new(203, 0, 113, 0), 24),  // documentation
    (Ipv4Addr::new(224, 0, 0, 0), 4),     // multicast
    (Ipv4Addr::new(240, 0, 0, 0), 4),     // reserved and broadcast
];

/// IPv6 ranges inside 2000::/3 that are still not public, as (network, prefix length).
const RESERVED_V6: &[(Ipv6Addr, u8)] = &[
    (Ipv6Addr::new(0x2001, 0, 0, 0, 0, 0, 0, 0), 23), // IETF assignments, Teredo (2001::/32), benchmarking, ORCHID
    (Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0), 32), // documentation
    (Ipv6Addr::new(0x2002, 0, 0, 0, 0, 0, 0, 0), 16), // 6to4
    (Ipv6Addr::new(0x3fff, 0, 0, 0, 0, 0, 0, 0), 20), // documentation
];

/// Ranges an internal zone may hold: private, carrier-grade NAT and unique-local space. Loopback, link-local (with the
/// usual cloud metadata address) and everything else are never internal targets.
const INTERNAL_V4: &[(Ipv4Addr, u8)] = &[
    (Ipv4Addr::new(10, 0, 0, 0), 8),
    (Ipv4Addr::new(100, 64, 0, 0), 10),
    (Ipv4Addr::new(172, 16, 0, 0), 12),
    (Ipv4Addr::new(192, 168, 0, 0), 16),
];
const INTERNAL_V6: (Ipv6Addr, u8) = (Ipv6Addr::new(0xfc00, 0, 0, 0, 0, 0, 0, 0), 7);

/// Cloud metadata services that live inside the internal ranges.
const METADATA_V4: &[(Ipv4Addr, u8)] = &[
    (Ipv4Addr::new(100, 100, 100, 200), 32), // Alibaba Cloud
];
const METADATA_V6: &[(Ipv6Addr, u8)] = &[
    (Ipv6Addr::new(0xfd00, 0xec2, 0, 0, 0, 0, 0, 0), 32), // AWS metadata, DNS and time
    (Ipv6Addr::new(0xfd20, 0xce, 0, 0, 0, 0, 0, 0x254), 128), // Google Cloud
];

/// What kind of address this is, as the automatic tags name it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AddressScope {
    Public,
    /// RFC 1918 and IPv6 unique-local.
    Private,
    /// Carrier-grade NAT, 100.64.0.0/10.
    Cgnat,
    /// Loopback, link-local, documentation, multicast and the other special ranges.
    Reserved,
}

impl AddressScope {
    pub fn tag(self) -> &'static str {
        match self {
            Self::Public => "public-ip",
            Self::Private => "private-ip",
            Self::Cgnat => "cgnat-ip",
            Self::Reserved => "reserved-ip",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Public => "Public",
            Self::Private => "Private",
            Self::Cgnat => "CGNAT",
            Self::Reserved => "Reserved",
        }
    }
}

pub fn address_scope(address: IpAddr) -> AddressScope {
    if is_public_ip(address) {
        AddressScope::Public
    } else if matches!(address, IpAddr::V4(v4) if v4_in(v4, Ipv4Addr::new(100, 64, 0, 0), 10)) {
        AddressScope::Cgnat
    } else if is_internal_ip(address) {
        AddressScope::Private
    } else {
        AddressScope::Reserved
    }
}

/// True for an address of the ranges an internal zone may hold. IPv4-mapped IPv6 is not one.
pub fn is_internal_ip(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(v4) => INTERNAL_V4
            .iter()
            .any(|&(network, prefix)| v4_in(v4, network, prefix)),
        IpAddr::V6(v6) => v6_in(v6, INTERNAL_V6.0, INTERNAL_V6.1),
    }
}

/// True for a cloud metadata service inside the internal ranges. The link-local one is not internal at all.
pub fn is_metadata_ip(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(v4) => METADATA_V4
            .iter()
            .any(|&(network, prefix)| v4_in(v4, network, prefix)),
        IpAddr::V6(v6) => METADATA_V6
            .iter()
            .any(|&(network, prefix)| v6_in(v6, network, prefix)),
    }
}

/// Whether a remote worker may ever be asked to scan this address.
pub fn is_zone_target(address: IpAddr) -> bool {
    is_internal_ip(address) && !is_metadata_ip(address)
}

fn v4_in(address: Ipv4Addr, network: Ipv4Addr, prefix: u8) -> bool {
    let mask = u32::MAX.checked_shl(32 - u32::from(prefix)).unwrap_or(0);
    u32::from(address) & mask == u32::from(network) & mask
}

fn v6_in(address: Ipv6Addr, network: Ipv6Addr, prefix: u8) -> bool {
    let mask = u128::MAX.checked_shl(128 - u32::from(prefix)).unwrap_or(0);
    u128::from(address) & mask == u128::from(network) & mask
}

/// True when `address` is globally routable and not in a reserved range.
///
/// IPv4-mapped, NAT64, 6to4, Teredo, site-local, unique-local, link-local and multicast IPv6 addresses are never
/// public here, even when the address they embed would be.
pub fn is_public_ip(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(v4) => !RESERVED_V4
            .iter()
            .any(|&(network, prefix)| v4_in(v4, network, prefix)),
        IpAddr::V6(v6) => {
            // Only global unicast 2000::/3 is considered; this excludes ::, ::1, ::ffff:0:0/96 (mapped), 64:ff9b::/96
            // (NAT64), fc00::/7, fe80::/10, fec0::/10 and ff00::/8 in one rule.
            let is_global_unicast = v6_in(v6, Ipv6Addr::new(0x2000, 0, 0, 0, 0, 0, 0, 0), 3);
            is_global_unicast
                && !RESERVED_V6
                    .iter()
                    .any(|&(network, prefix)| v6_in(v6, network, prefix))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn public(text: &str) -> bool {
        is_public_ip(text.parse().expect("valid test address"))
    }

    #[test]
    fn public_addresses_are_allowed() {
        for text in [
            "8.8.8.8",
            "1.1.1.1",
            "93.184.216.34",
            "2606:4700:4700::1111",
            "2a00:1450:4001::200e",
        ] {
            assert!(public(text), "{text} should be public");
        }
    }

    #[test]
    fn private_loopback_and_metadata_ranges_are_refused() {
        for text in [
            "0.0.0.0",
            "10.1.2.3",
            "100.64.0.1",
            "127.0.0.1",
            "169.254.169.254",
            "172.16.0.1",
            "172.31.255.255",
            "192.168.1.1",
            "198.18.0.1",
            "224.0.0.1",
            "240.0.0.1",
            "255.255.255.255",
            "192.0.2.1",
        ] {
            assert!(!public(text), "{text} should be refused");
        }
    }

    #[test]
    fn zone_targets_are_private_and_never_metadata_or_local() {
        let target = |text: &str| is_zone_target(text.parse().unwrap());
        for text in [
            "10.0.0.1",
            "172.16.0.1",
            "172.31.255.255",
            "192.168.1.1",
            "100.64.0.1",
            "fd12:3456::1",
        ] {
            assert!(target(text), "{text} should be allowed");
        }
        for text in [
            "8.8.8.8",
            "0.0.0.0",
            "127.0.0.1",
            "169.254.169.254",
            "172.32.0.1",
            "100.100.100.200",
            "100.128.0.1",
            "224.0.0.1",
            "255.255.255.255",
            "::1",
            "fe80::1",
            "fd00:ec2::254",
            "fd20:ce::254",
            "::ffff:10.0.0.1",
            "::ffff:169.254.169.254",
            "64:ff9b::a00:1",
            "2606:4700::1",
        ] {
            assert!(!target(text), "{text} should be refused");
        }
    }

    #[test]
    fn every_address_has_a_scope() {
        for (text, scope) in [
            ("8.8.8.8", AddressScope::Public),
            ("10.0.0.1", AddressScope::Private),
            ("fd12::1", AddressScope::Private),
            ("100.64.0.1", AddressScope::Cgnat),
            ("127.0.0.1", AddressScope::Reserved),
            ("169.254.169.254", AddressScope::Reserved),
        ] {
            assert_eq!(address_scope(text.parse().unwrap()), scope, "{text}");
        }
    }

    #[test]
    fn range_edges_do_not_leak() {
        assert!(public("172.15.255.255"));
        assert!(!public("172.16.0.0"));
        assert!(public("172.32.0.0"));
        assert!(public("100.63.255.255"));
        assert!(public("100.128.0.0"));
    }

    #[test]
    fn special_ipv6_ranges_are_refused() {
        for text in [
            "::",
            "::1",
            "::ffff:8.8.8.8",
            "::ffff:127.0.0.1",
            "64:ff9b::808:808",
            "2002:808:808::1",
            "2001:0:4136:e378:8000:63bf:3fff:fdd2",
            "fe80::1",
            "fec0::1",
            "fc00::1",
            "fd12:3456::1",
            "ff02::1",
            "2001:db8::1",
            "100::1",
        ] {
            assert!(!public(text), "{text} should be refused");
        }
    }
}
