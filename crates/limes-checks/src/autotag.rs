//! Tags derived from an asset's facts, so that assets can be filtered by what they are without a person labelling
//! them. None of the names is one the graph rules read (`limes_core::tag::CRITICAL_TAGS`).

use std::collections::BTreeSet;

use crate::facts::{AssetFacts, text, texts};
use crate::geo::{self, GeoIp};
use crate::waf::{self, Verdict};

const MAIL_PORTS: &[&str] = &["25", "110", "143", "465", "587", "993", "995"];
const DATABASE_PORTS: &[&str] = &[
    "1433", "1521", "3306", "5432", "6379", "9200", "11211", "27017",
];

/// The addresses the facts name: what the host resolves to, where open ports were found, and the asset itself when
/// it is an address.
fn addresses(asset: &AssetFacts) -> BTreeSet<&str> {
    let mut found = BTreeSet::from([asset.hostname.as_str()]);
    for key in ["resolution", "addresses"] {
        if let Some(value) = asset.get("dns", key) {
            for field in ["addresses", "a", "aaaa"] {
                found.extend(texts(value, field));
            }
        }
    }
    found.extend(
        asset
            .of_kind("ports")
            .filter_map(|fact| text(&fact.value, "address")),
    );
    found
}

/// The tags the facts support, by name.
pub fn auto_tags(asset: &AssetFacts, geo: &GeoIp) -> Vec<String> {
    let mut address_tags = BTreeSet::new();
    for address in addresses(asset) {
        address_tags.extend(geo::address_tags(geo, address));
    }
    let mut tags = BTreeSet::new();
    let cnames = waf::cnames(
        asset.get("dns", "cname_target"),
        asset.get("dns", "resolution"),
    );
    for fact in asset
        .of_kind("http")
        .filter(|fact| !fact.key.starts_with("url:"))
    {
        match waf::assess(&fact.value, &cnames).verdict {
            Verdict::Confirmed => {
                tags.insert("waf");
            }
            Verdict::EdgeOnly => {
                tags.insert("cdn");
            }
            Verdict::NoneSeen | Verdict::Unknown => {}
        }
        if text(&fact.value, "cdn_type") == Some("cloud") {
            tags.insert("cloud");
        }
        let header = |name: &str| {
            fact.value
                .get("headers")
                .and_then(|headers| text(headers, name))
        };
        if header("via").is_some()
            || header("server")
                .is_some_and(|server| server.to_ascii_lowercase().contains("varnish"))
        {
            tags.insert("proxy");
        }
    }
    for fact in asset.of_kind("ports") {
        if let Some(port) = fact.key.strip_prefix("tcp:") {
            if MAIL_PORTS.contains(&port) {
                tags.insert("mail");
            }
            if DATABASE_PORTS.contains(&port) {
                tags.insert("database-exposed");
            }
        }
    }
    for finding in crate::surface::check(asset) {
        match finding.definition_id {
            "web.admin_panel" => tags.insert("admin-panel"),
            "web.login_surface" => tags.insert("login"),
            _ => false,
        };
    }
    tags.into_iter()
        .map(str::to_owned)
        .chain(address_tags)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::facts::Fact;
    use serde_json::json;

    fn asset(facts: Vec<Fact>) -> AssetFacts {
        AssetFacts {
            hostname: "a.example.com".into(),
            facts,
            now_unix: 0,
        }
    }

    #[test]
    fn tags_follow_the_facts() {
        let facts = vec![
            Fact::new(
                "http",
                "https:443",
                json!({ "status": 200, "title": "Sign in", "url": "https://a.example.com/admin",
                        "headers": { "cf-ray": "present", "via": "1.1 x" }, "edge_cookies": [] }),
            ),
            Fact::new("ports", "tcp:5432", json!({})),
            Fact::new("ports", "tcp:25", json!({})),
        ];
        assert_eq!(
            auto_tags(&asset(facts), &GeoIp::default()),
            [
                "admin-panel",
                "cdn",
                "database-exposed",
                "login",
                "mail",
                "proxy"
            ]
        );
        assert!(auto_tags(&asset(Vec::new()), &GeoIp::default()).is_empty());
        let fronted = Fact::new(
            "http",
            "https:443",
            json!({ "headers": { "x-iinfo": "present" }, "cdn_name": "aws", "cdn_type": "cloud" }),
        );
        assert_eq!(
            auto_tags(&asset(vec![fronted]), &GeoIp::default()),
            ["cloud", "waf"]
        );
    }

    #[test]
    fn every_tag_is_a_valid_name_and_none_marks_a_host_critical() {
        for name in limes_core::tag::AUTO_TAGS {
            assert_eq!(limes_core::tag::normalise(name).as_deref(), Ok(name));
            assert!(!limes_core::tag::CRITICAL_TAGS.contains(&name));
        }
    }
}
