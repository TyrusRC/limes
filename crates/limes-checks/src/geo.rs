//! Where an address is, from database files the operator puts on the server. Lookups are local: no address of a
//! project is ever sent anywhere. Only public addresses are looked up.

use std::collections::{BTreeMap, HashMap};
use std::net::IpAddr;
use std::path::Path;
use std::sync::OnceLock;

use limes_core::ip::{address_scope, is_public_ip};
use maxminddb::{Reader, geoip2};

/// File names looked for in the directory (`LIMES_GEOIP_DIR`); `scripts/fetch-geoip.sh` writes these.
pub const COUNTRY_FILE: &str = "country.mmdb";
pub const ASN_FILE: &str = "asn.mmdb";
/// The ranges the cloud providers publish, one `CIDR<tab>provider` per line.
pub const RANGES_FILE: &str = "cloud-ranges.tsv";

#[derive(Default)]
pub struct GeoIp {
    country: Option<Reader<Vec<u8>>>,
    asn: Option<Reader<Vec<u8>>>,
    ranges: Ranges,
}

/// Published ranges by prefix length, so that the most specific one wins. IPv4 and IPv6 are kept apart.
#[derive(Default)]
struct Ranges {
    v4: BTreeMap<u8, HashMap<u128, String>>,
    v6: BTreeMap<u8, HashMap<u128, String>>,
}

/// The bits of an address and how many there are.
fn bits(address: IpAddr) -> (u128, u8) {
    match address {
        IpAddr::V4(v4) => (u128::from(u32::from(v4)), 32),
        IpAddr::V6(v6) => (u128::from(v6), 128),
    }
}

fn network_of(bits: u128, width: u8, prefix: u8) -> u128 {
    bits.checked_shr(u32::from(width - prefix)).unwrap_or(0)
}

impl Ranges {
    /// Lines that are not a range with a provider name fit for a tag are skipped.
    fn parse(text: &str) -> Self {
        let mut ranges = Self::default();
        for line in text.lines() {
            let Some((cidr, provider)) = line.split_once('\t') else {
                continue;
            };
            let Some((address, prefix)) = cidr.split_once('/') else {
                continue;
            };
            let (Ok(address), Ok(prefix)) = (address.parse::<IpAddr>(), prefix.parse::<u8>())
            else {
                continue;
            };
            let (value, width) = bits(address);
            let provider = provider.trim();
            let is_name = !provider.is_empty()
                && provider.len() <= 20
                && provider
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
            // A very short prefix would claim a large part of the internet: a broken file, not a provider.
            if !is_name || prefix < 8 || prefix > width {
                continue;
            }
            let family = if width == 32 {
                &mut ranges.v4
            } else {
                &mut ranges.v6
            };
            family
                .entry(prefix)
                .or_default()
                .insert(network_of(value, width, prefix), provider.to_owned());
        }
        ranges
    }

    fn is_empty(&self) -> bool {
        self.v4.is_empty() && self.v6.is_empty()
    }

    fn provider(&self, address: IpAddr) -> Option<&str> {
        let (value, width) = bits(address);
        let family = if width == 32 { &self.v4 } else { &self.v6 };
        family.iter().rev().find_map(|(prefix, networks)| {
            networks
                .get(&network_of(value, width, *prefix))
                .map(String::as_str)
        })
    }
}

/// What the databases say about one address.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Location {
    /// ISO 3166-1 alpha-2.
    pub code: Option<String>,
    pub country: Option<String>,
    /// The network that announces the address, such as `AS15169 Google LLC`.
    pub network: Option<String>,
    /// The number of that network.
    pub asn: Option<u32>,
    /// The provider that publishes a range holding the address, such as `aws`. Never guessed from the network.
    pub provider: Option<String>,
}

/// Whose data is in use, to be named wherever it is shown.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Attribution {
    pub name: &'static str,
    pub url: &'static str,
}

impl GeoIp {
    /// Loads what the directory holds. A missing file only leaves its columns out; an unreadable one is reported.
    pub fn load(directory: &Path) -> (Self, Vec<String>) {
        let mut problems = Vec::new();
        let mut open = |name: &str| {
            let path = directory.join(name);
            match path.try_exists() {
                Ok(true) => {}
                Ok(false) => return None,
                // Such as a directory the server may not enter.
                Err(error) => {
                    problems.push(format!("{}: {error}", path.display()));
                    return None;
                }
            }
            Reader::open_readfile(&path)
                .map_err(|error| problems.push(format!("{}: {error}", path.display())))
                .ok()
        };
        let country = open(COUNTRY_FILE);
        let asn = open(ASN_FILE);
        let ranges = match std::fs::read_to_string(directory.join(RANGES_FILE)) {
            Ok(text) => {
                let ranges = Ranges::parse(&text);
                if ranges.is_empty() {
                    problems.push(format!("{RANGES_FILE}: holds no usable range"));
                }
                ranges
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ranges::default(),
            Err(error) => {
                problems.push(format!("{RANGES_FILE}: {error}"));
                Ranges::default()
            }
        };
        let loaded = Self {
            country,
            asn,
            ranges,
        };
        (loaded, problems)
    }

    pub fn is_loaded(&self) -> bool {
        self.country.is_some() || self.asn.is_some()
    }

    /// Every provider whose data is in use.
    pub fn attributions(&self) -> Vec<Attribution> {
        let mut found: Vec<Attribution> = [&self.country, &self.asn]
            .into_iter()
            .flatten()
            .map(|reader| {
                let kind = &reader.metadata().database_type;
                if kind.starts_with("DBIP") {
                    Attribution {
                        name: "DB-IP",
                        url: "https://db-ip.com",
                    }
                } else if kind.starts_with("Geo") {
                    Attribution {
                        name: "MaxMind",
                        url: "https://www.maxmind.com",
                    }
                } else {
                    Attribution {
                        name: "the provider of the database on this server",
                        url: "",
                    }
                }
            })
            .collect();
        found.dedup();
        found
    }

    /// `address` as text; anything that is not an address, or is in no database, gives an empty location.
    pub fn locate(&self, address: &str) -> Location {
        let mut location = Location::default();
        let Ok(address) = address.parse::<IpAddr>() else {
            return location;
        };
        if !is_public_ip(address) {
            return location;
        }
        location.provider = self.ranges.provider(address).map(str::to_owned);
        let country = self.country.as_ref().and_then(|reader| {
            reader
                .lookup(address)
                .ok()?
                .decode::<geoip2::Country>()
                .ok()?
        });
        if let Some(record) = country {
            location.code = record.country.iso_code.map(str::to_owned);
            location.country = record.country.names.english.map(str::to_owned);
        }
        let asn = self
            .asn
            .as_ref()
            .and_then(|reader| reader.lookup(address).ok()?.decode::<geoip2::Asn>().ok()?);
        if let Some(record) = asn {
            location.asn = record.autonomous_system_number;
            let parts = [
                record
                    .autonomous_system_number
                    .map(|number| format!("AS{number}")),
                record.autonomous_system_organization.map(str::to_owned),
            ];
            let network = parts.into_iter().flatten().collect::<Vec<_>>().join(" ");
            location.network = (!network.is_empty()).then_some(network);
        }
        location
    }
}

/// The automatic tags of one address; none for text that is not an address. Without databases only the scope
/// (`public-ip`, `private-ip`, ...) is known.
pub fn address_tags(geo: &GeoIp, address: &str) -> Vec<String> {
    let Ok(parsed) = address.parse::<IpAddr>() else {
        return Vec::new();
    };
    let location = geo.locate(address);
    let mut tags = vec![address_scope(parsed).tag().to_owned()];
    if let Some(code) = location.code
        && code.len() == 2
        && code.bytes().all(|b| b.is_ascii_alphabetic())
    {
        tags.push(format!("country-{}", code.to_ascii_lowercase()));
    }
    if let Some(provider) = location.provider {
        tags.push(format!("provider-{provider}"));
    }
    if let Some(asn) = location.asn {
        tags.push(format!("as{asn}"));
    }
    tags
}

/// The databases of `LIMES_GEOIP_DIR`, read once per process, with what could not be read. Empty when unset.
pub fn shared() -> &'static (GeoIp, Vec<String>) {
    static SHARED: OnceLock<(GeoIp, Vec<String>)> = OnceLock::new();
    SHARED.get_or_init(|| {
        std::env::var_os("LIMES_GEOIP_DIR")
            .filter(|value| !value.is_empty())
            .map_or_else(Default::default, |directory| {
                GeoIp::load(Path::new(&directory))
            })
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// MaxMind's published test databases.
    fn test_databases(ranges: &str) -> GeoIp {
        let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("../limes-web/tests/fixtures");
        let open = |name: &str| Some(Reader::open_readfile(fixtures.join(name)).unwrap());
        GeoIp {
            country: open("GeoIP2-Country-Test.mmdb"),
            asn: open("GeoLite2-ASN-Test.mmdb"),
            ranges: Ranges::parse(ranges),
        }
    }

    #[test]
    fn an_address_gets_its_country_and_network() {
        let geo = test_databases("");
        let japan = geo.locate("2001:218::1");
        assert_eq!(japan.code.as_deref(), Some("JP"));
        assert_eq!(japan.country.as_deref(), Some("Japan"));
        assert_eq!(
            geo.locate("1.128.0.1").network.as_deref(),
            Some("AS1221 Telstra Pty Ltd")
        );
        assert_eq!(geo.locate("10.0.0.1"), Location::default());
        assert_eq!(geo.locate("not an address"), Location::default());
    }

    #[test]
    fn a_directory_without_databases_loads_nothing_and_complains_about_broken_ones() {
        let directory = tempfile::tempdir().unwrap();
        let (empty, problems) = GeoIp::load(directory.path());
        assert!(!empty.is_loaded() && problems.is_empty() && empty.attributions().is_empty());
        std::fs::write(directory.path().join(COUNTRY_FILE), b"not a database").unwrap();
        let (broken, problems) = GeoIp::load(directory.path());
        assert!(!broken.is_loaded() && problems.len() == 1);
    }

    #[test]
    fn a_published_range_names_the_provider_and_the_most_specific_wins() {
        let geo = test_databases(
            "1.128.0.0/11\taws\n1.128.0.0/24\tcloudflare\n2001:218::/32\tgcp\n\
             10.0.0.0/8\taws\n0.0.0.0/0\tazure\n9.0.0.0/8\tBad Name\n",
        );
        let provider = |address: &str| geo.locate(address).provider;
        assert_eq!(provider("1.128.0.1").as_deref(), Some("cloudflare"));
        assert_eq!(provider("1.129.0.1").as_deref(), Some("aws"));
        assert_eq!(provider("2001:218::1").as_deref(), Some("gcp"));
        assert_eq!(provider("9.1.1.1"), None);
        // Never looked up, whatever a file says.
        assert_eq!(geo.locate("10.0.0.1"), Location::default());
    }

    #[test]
    fn tags_say_what_is_known() {
        let geo = test_databases("1.128.0.0/11\taws\n");
        assert_eq!(
            address_tags(&geo, "1.128.0.1"),
            ["public-ip", "provider-aws", "as1221"]
        );
        assert_eq!(
            address_tags(&geo, "2001:218::1")[..2],
            ["public-ip", "country-jp"]
        );
        assert_eq!(address_tags(&geo, "192.168.0.1"), ["private-ip"]);
        assert_eq!(address_tags(&GeoIp::default(), "8.8.8.8"), ["public-ip"]);
        assert!(address_tags(&geo, "example.com").is_empty());
    }
}
