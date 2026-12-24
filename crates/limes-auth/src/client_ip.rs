//! The client address used for rate limiting. `X-Real-IP` is trusted only when the TCP peer is one of the
//! configured reverse proxies; from anyone else the header is attacker-controlled and ignored.

pub use limes_db::request_origin::{RequestOrigin, with_origin};
use std::net::IpAddr;
use std::str::FromStr;

/// An address range such as `10.0.0.0/8` or `fd00::/8`. A bare address means a single host.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cidr {
    network: u128,
    mask: u128,
    is_ipv6: bool,
}

#[derive(Debug, thiserror::Error)]
#[error("not an address range: expected `address` or `address/prefix`")]
pub struct CidrParseError;

impl Cidr {
    fn max_prefix(is_ipv6: bool) -> u32 {
        if is_ipv6 { 128 } else { 32 }
    }

    /// Both addresses are widened to 128 bits; an IPv4 address uses only the low 32.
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
}

impl FromStr for Cidr {
    type Err = CidrParseError;

    fn from_str(text: &str) -> Result<Self, CidrParseError> {
        let (address_text, prefix_text) = match text.split_once('/') {
            Some((address, prefix)) => (address, Some(prefix)),
            None => (text, None),
        };
        let address: IpAddr = address_text.parse().map_err(|_| CidrParseError)?;
        let is_ipv6 = address.is_ipv6();
        let max_prefix = Self::max_prefix(is_ipv6);
        let prefix = match prefix_text {
            Some(prefix) => prefix.parse::<u32>().map_err(|_| CidrParseError)?,
            None => max_prefix,
        };
        if prefix > max_prefix {
            return Err(CidrParseError);
        }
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

/// The address to rate-limit: the `X-Real-IP` value when the peer is a trusted proxy and the header holds a valid
/// address, otherwise the peer itself.
pub fn client_ip(peer: IpAddr, x_real_ip: Option<&str>, trusted_proxies: &[Cidr]) -> IpAddr {
    let peer = peer.to_canonical();
    let is_trusted = trusted_proxies.iter().any(|proxy| proxy.contains(peer));
    if !is_trusted {
        return peer;
    }
    x_real_ip
        .and_then(|value| value.trim().parse::<IpAddr>().ok())
        .map_or(peer, |address| address.to_canonical())
}

/// What the audit trail records about a request: the address as [`client_ip`] sees it, and the `User-Agent`.
pub fn request_origin(
    peer: IpAddr,
    x_real_ip: Option<&str>,
    user_agent: Option<&str>,
    trusted_proxies: &[Cidr],
) -> RequestOrigin {
    RequestOrigin::new(client_ip(peer, x_real_ip, trusted_proxies), user_agent)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    fn cidr(text: &str) -> Cidr {
        text.parse().unwrap()
    }

    #[test]
    fn ranges_contain_their_addresses_and_nothing_else() {
        let net = cidr("10.1.0.0/16");
        assert!(net.contains(ip("10.1.0.0")));
        assert!(net.contains(ip("10.1.255.255")));
        assert!(!net.contains(ip("10.2.0.0")));
        assert!(!net.contains(ip("10.0.255.255")));
        assert!(!net.contains(ip("::ffff:10.2.0.1")));
        assert!(net.contains(ip("::ffff:10.1.0.1")));
    }

    #[test]
    fn a_bare_address_is_one_host_and_zero_prefix_is_everything() {
        let host = cidr("192.168.1.5");
        assert!(host.contains(ip("192.168.1.5")));
        assert!(!host.contains(ip("192.168.1.6")));
        assert!(cidr("0.0.0.0/0").contains(ip("8.8.8.8")));
        assert!(!cidr("0.0.0.0/0").contains(ip("2001:db8::1")));
    }

    #[test]
    fn ipv6_ranges_work_and_do_not_match_ipv4() {
        let net = cidr("fd00::/8");
        assert!(net.contains(ip("fd12::1")));
        assert!(!net.contains(ip("fe80::1")));
        assert!(!net.contains(ip("0.0.0.1")));
    }

    #[test]
    fn host_bits_in_the_network_are_ignored() {
        assert!(cidr("10.1.2.3/8").contains(ip("10.9.9.9")));
    }

    #[test]
    fn invalid_ranges_are_rejected() {
        for text in [
            "",
            "10.0.0.0/33",
            "::/129",
            "10.0.0.0/-1",
            "10.0.0.0/x",
            "nope",
            "10.0.0.0/8/8",
            "/8",
        ] {
            assert!(text.parse::<Cidr>().is_err(), "{text:?}");
        }
    }

    #[test]
    fn the_header_is_used_when_the_peer_is_a_trusted_proxy() {
        let proxies = [cidr("172.18.0.0/16")];
        assert_eq!(
            client_ip(ip("172.18.0.2"), Some("203.0.113.9"), &proxies),
            ip("203.0.113.9")
        );
        assert_eq!(
            client_ip(ip("172.18.0.2"), Some(" 2001:db8::7 "), &proxies),
            ip("2001:db8::7")
        );
    }

    #[test]
    fn a_spoofed_header_from_an_untrusted_peer_is_ignored() {
        let proxies = [cidr("172.18.0.0/16")];
        assert_eq!(
            client_ip(ip("198.51.100.4"), Some("203.0.113.9"), &proxies),
            ip("198.51.100.4")
        );
        assert_eq!(
            client_ip(ip("198.51.100.4"), Some("203.0.113.9"), &[]),
            ip("198.51.100.4")
        );
    }

    #[test]
    fn a_missing_or_malformed_header_falls_back_to_the_peer() {
        let proxies = [cidr("172.18.0.0/16")];
        let peer = ip("172.18.0.2");
        for header in [
            None,
            Some(""),
            Some("not an ip"),
            Some("1.2.3.4, 5.6.7.8"),
            Some("1.2.3.4:80"),
        ] {
            assert_eq!(client_ip(peer, header, &proxies), peer, "{header:?}");
        }
    }
}
