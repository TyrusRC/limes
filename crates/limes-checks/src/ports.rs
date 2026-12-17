//! Exposed risky services, from `ports` facts keyed `tcp:<port>`. Only the ports below are judged; the rest of the
//! open ports are inventory, not findings.

use crate::CheckFinding;
use crate::facts::{AssetFacts, text};
use limes_core::finding::Confidence;
use serde_json::json;

const RISKY_PORTS: &[(u16, &str)] = &[
    (21, "network.exposed_ftp"),
    (23, "network.exposed_telnet"),
    (445, "network.exposed_smb"),
    (3389, "network.exposed_rdp"),
    (5900, "network.exposed_vnc"),
    (2375, "network.exposed_docker"),
    (1433, "network.exposed_mssql"),
    (1521, "network.exposed_oracle"),
    (3306, "network.exposed_mysql"),
    (5432, "network.exposed_postgres"),
    (6379, "network.exposed_redis"),
    (9200, "network.exposed_elasticsearch"),
    (11211, "network.exposed_memcached"),
    (27017, "network.exposed_mongodb"),
];

#[cfg(test)]
pub(crate) const RISKY_PORTS_FOR_TESTS: &[(u16, &str)] = RISKY_PORTS;

pub(crate) fn check(asset: &AssetFacts) -> Vec<CheckFinding> {
    asset
        .of_kind("ports")
        .filter_map(|fact| {
            let port: u16 = fact.key.strip_prefix("tcp:")?.parse().ok()?;
            let (_, id) = RISKY_PORTS.iter().find(|(risky, _)| *risky == port)?;
            Some(CheckFinding::new(
                id,
                &fact.key,
                Confidence::Likely,
                json!({ "port": port, "address": text(&fact.value, "address") }),
            ))
        })
        .collect()
}
