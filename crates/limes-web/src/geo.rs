//! Where an address is, from database files the operator puts on the server. Lookups are local: no address of a
//! project is ever sent anywhere.

use std::net::IpAddr;
use std::path::Path;

use maxminddb::{Reader, geoip2};

/// File names looked for in the directory (`LIMES_GEOIP_DIR`); `scripts/fetch-geoip.sh` writes these.
pub const COUNTRY_FILE: &str = "country.mmdb";
pub const ASN_FILE: &str = "asn.mmdb";

#[derive(Default)]
pub struct GeoIp {
    country: Option<Reader<Vec<u8>>>,
    asn: Option<Reader<Vec<u8>>>,
}

/// What the databases say about one address.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Location {
    /// ISO 3166-1 alpha-2.
    pub code: Option<String>,
    pub country: Option<String>,
    /// The network that announces the address, such as `AS15169 Google LLC`.
    pub network: Option<String>,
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
        let loaded = Self {
            country: open(COUNTRY_FILE),
            asn: open(ASN_FILE),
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

/// The outlines of the countries, from Natural Earth 1:110m (public domain): `(alpha-2 code, SVG path)` in a
/// 720 by 360 equirectangular plane. Small states have no outline at this scale; the table beside the map has them.
pub fn outlines() -> impl Iterator<Item = (&'static str, &'static str)> {
    include_str!("world_map.tsv")
        .lines()
        .filter_map(|line| line.split_once('\t'))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// MaxMind's published test databases.
    fn test_databases() -> GeoIp {
        let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
        let open = |name: &str| Some(Reader::open_readfile(fixtures.join(name)).unwrap());
        GeoIp {
            country: open("GeoIP2-Country-Test.mmdb"),
            asn: open("GeoLite2-ASN-Test.mmdb"),
        }
    }

    #[test]
    fn an_address_gets_its_country_and_network() {
        let geo = test_databases();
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
    fn every_outline_has_a_path() {
        assert!(outlines().count() > 150);
        assert!(outlines().all(|(code, path)| code.len() <= 2 && path.starts_with('M')));
    }
}
