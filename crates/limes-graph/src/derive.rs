//! Edge derivation: turns an asset's stored facts into graph nodes and edges (hostname -> ip, ip -> service,
//! hostname -> technology, cname -> target), all assets of a call in one transaction.
//!
//! An edge is ended only when proven: the facts are the current state, so an edge this asset's facts no longer
//! support is ended, and an asset whose facts say nothing new keeps its edges.

use crate::edge::{EdgeKind, NodeKind};
use crate::{GraphError, sql, technology};
use limes_checks::takeover;
use limes_core::finding::Label;
use serde_json::{Value, json};
use sqlx::{PgConnection, PgPool};
use std::collections::BTreeMap;
use std::net::IpAddr;

const SOURCE: &str = "facts";
const MAX_ADDRESSES: usize = 20;
const MAX_CNAMES: usize = 5;
const MAX_TECHNOLOGIES: usize = 30;
const MAX_VALUE_LEN: usize = 253;
const MAX_ASSETS_PER_CALL: usize = 500;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DeriveStats {
    pub assets: u64,
    pub edges_active: u64,
    pub edges_ended: u64,
}

struct DesiredEdge {
    source: Source,
    target: Target,
    kind: EdgeKind,
    evidence: Value,
}

#[derive(Clone, Copy)]
enum Source {
    Host,
    /// The external node of an address (the one a `ports` fact was found on).
    Address(IpAddr),
}

enum Target {
    Value {
        kind: NodeKind,
        value: String,
        labels: Vec<Label>,
    },
    Service {
        fact_id: i64,
    },
}

/// Derives the edges of the given assets of one project, in one transaction.
pub async fn derive_edges(
    pool: &PgPool,
    project_id: i64,
    asset_ids: &[i64],
    run_id: Option<i64>,
) -> Result<DeriveStats, GraphError> {
    if asset_ids.len() > MAX_ASSETS_PER_CALL {
        return Err(GraphError::TooManyAnchors);
    }
    let mut transaction = pool.begin().await?;
    let mut stats = DeriveStats::default();
    for asset_id in asset_ids {
        derive_asset(&mut transaction, project_id, *asset_id, run_id, &mut stats).await?;
    }
    transaction.commit().await?;
    Ok(stats)
}

async fn derive_asset(
    connection: &mut PgConnection,
    project_id: i64,
    asset_id: i64,
    run_id: Option<i64>,
    stats: &mut DeriveStats,
) -> Result<(), GraphError> {
    let exists: Option<(String,)> = sqlx::query_as(sql::ASSET_FOR_DERIVATION)
        .bind(project_id)
        .bind(asset_id)
        .fetch_optional(&mut *connection)
        .await?;
    if exists.is_none() {
        return Ok(());
    }
    let facts: Vec<(i64, String, String, Value)> = sqlx::query_as(sql::ASSET_FACTS)
        .bind(project_id)
        .bind(asset_id)
        .fetch_all(&mut *connection)
        .await?;
    let desired = desired_edges(asset_id, &facts);
    let host_node = scalar_id(
        connection,
        sqlx::query_scalar(sql::UPSERT_ASSET_NODE)
            .bind(project_id)
            .bind(asset_id),
    )
    .await?;
    let mut keep = Vec::with_capacity(desired.len());
    for edge in &desired {
        let source_node = match edge.source {
            Source::Host => host_node,
            Source::Address(address) => {
                value_node(
                    connection,
                    project_id,
                    NodeKind::External,
                    &address.to_string(),
                    &[],
                )
                .await?
            }
        };
        let target_node = match &edge.target {
            Target::Value {
                kind,
                value,
                labels,
            } => value_node(connection, project_id, *kind, value, labels).await?,
            Target::Service { fact_id } => {
                scalar_id(
                    connection,
                    sqlx::query_scalar(sql::UPSERT_SERVICE_NODE)
                        .bind(project_id)
                        .bind(fact_id),
                )
                .await?
            }
        };
        if source_node == target_node {
            continue;
        }
        let edge_id = scalar_id(
            connection,
            sqlx::query_scalar(sql::UPSERT_EDGE)
                .bind(project_id)
                .bind(source_node)
                .bind(target_node)
                .bind(edge.kind.as_str())
                .bind(SOURCE)
                .bind(run_id)
                .bind(1.0_f32)
                .bind(&edge.evidence),
        )
        .await?;
        keep.push(edge_id);
    }
    let ended = sqlx::query(sql::END_STALE_EDGES)
        .bind(project_id)
        .bind(asset_id.to_string())
        .bind(&keep)
        .execute(connection)
        .await?
        .rows_affected();
    stats.assets += 1;
    stats.edges_active += keep.len() as u64;
    stats.edges_ended += ended;
    Ok(())
}

async fn scalar_id<'q>(
    connection: &mut PgConnection,
    query: sqlx::query::QueryScalar<'q, sqlx::Postgres, i64, sqlx::postgres::PgArguments>,
) -> Result<i64, GraphError> {
    // A refused insert (an asset or fact of another project) selects no row; that is an invalid reference.
    query
        .fetch_optional(connection)
        .await?
        .ok_or(GraphError::Db(limes_db::DbError::Invalid))
}

async fn value_node(
    connection: &mut PgConnection,
    project_id: i64,
    kind: NodeKind,
    value: &str,
    labels: &[Label],
) -> Result<i64, GraphError> {
    let labels: Vec<String> = labels
        .iter()
        .map(|label| label.as_str().to_owned())
        .collect();
    scalar_id(
        connection,
        sqlx::query_scalar(sql::UPSERT_VALUE_NODE)
            .bind(project_id)
            .bind(kind.as_str())
            .bind(value)
            .bind(labels),
    )
    .await
}

fn desired_edges(asset_id: i64, facts: &[(i64, String, String, Value)]) -> Vec<DesiredEdge> {
    // Keyed so a fact that repeats an edge (a `cname_target` and the resolution's cnames) yields it once.
    let mut unique: BTreeMap<(String, String, &'static str), DesiredEdge> = BTreeMap::new();
    let mut add = |edge: DesiredEdge| {
        let source = match edge.source {
            Source::Host => "host".to_owned(),
            Source::Address(address) => address.to_string(),
        };
        let target = match &edge.target {
            Target::Value { kind, value, .. } => format!("{}:{value}", kind.as_str()),
            Target::Service { fact_id } => format!("service:{fact_id}"),
        };
        unique
            .entry((source, target, edge.kind.as_str()))
            .or_insert(edge);
    };
    let tagged = |extra: Value| {
        let mut evidence = json!({ "asset_id": asset_id });
        if let (Some(base), Some(more)) = (evidence.as_object_mut(), extra.as_object()) {
            base.extend(more.clone());
        }
        evidence
    };

    for (fact_id, kind, key, value) in facts {
        match (kind.as_str(), key.as_str()) {
            ("dns", "resolution") => {
                for address in strings(value, "addresses")
                    .into_iter()
                    .filter_map(parse_ip)
                    .take(MAX_ADDRESSES)
                {
                    add(resolves_to_edge(address, &tagged));
                }
                for target in strings(value, "cnames").into_iter().take(MAX_CNAMES) {
                    add(cname_edge(target, &tagged));
                }
            }
            // What the dns stage and the watch store; the resolve stage's `resolution` may be missing.
            ("dns", "addresses") => {
                for address in ["a", "aaaa"]
                    .into_iter()
                    .flat_map(|field| strings(value, field))
                    .filter_map(parse_ip)
                    .take(MAX_ADDRESSES)
                {
                    add(resolves_to_edge(address, &tagged));
                }
            }
            ("dns", "cname_target") => {
                if let Some(target) = value.get("target").and_then(Value::as_str) {
                    add(cname_edge(target, &tagged));
                }
            }
            ("ports", _) => {
                add(DesiredEdge {
                    source: Source::Host,
                    target: Target::Service { fact_id: *fact_id },
                    kind: EdgeKind::Serves,
                    evidence: tagged(json!({ "port": key })),
                });
                if let Some(address) = value
                    .get("address")
                    .and_then(Value::as_str)
                    .and_then(parse_ip)
                {
                    add(DesiredEdge {
                        source: Source::Address(address),
                        target: Target::Service { fact_id: *fact_id },
                        kind: EdgeKind::Serves,
                        evidence: tagged(json!({ "port": key })),
                    });
                }
            }
            ("http", _) if !key.starts_with("url:") => {
                let mut names = strings(value, "technologies");
                names.extend(value.get("webserver").and_then(Value::as_str));
                for name in names.into_iter().take(MAX_TECHNOLOGIES) {
                    add(technology_edge(name, &tagged));
                }
            }
            ("tech", name) => add(technology_edge(name, &tagged)),
            ("cdn", name) => {
                let name = value.get("name").and_then(Value::as_str).unwrap_or(name);
                let mut edge = technology_edge(name, &tagged);
                edge.kind = EdgeKind::FrontedBy;
                add(edge);
            }
            _ => {}
        }
    }
    unique.into_values().collect()
}

fn resolves_to_edge(address: IpAddr, tagged: &dyn Fn(Value) -> Value) -> DesiredEdge {
    DesiredEdge {
        source: Source::Host,
        target: Target::Value {
            kind: NodeKind::External,
            value: address.to_string(),
            labels: vec![],
        },
        kind: EdgeKind::ResolvesTo,
        evidence: tagged(json!({})),
    }
}

fn cname_edge(target: &str, tagged: &dyn Fn(Value) -> Value) -> DesiredEdge {
    let target = target.trim().trim_end_matches('.').to_ascii_lowercase();
    let provider = takeover::provider_for(&target);
    let labels = if provider.is_some() {
        vec![Label::TakeoverCapable]
    } else {
        vec![]
    };
    let value: String = target.chars().take(MAX_VALUE_LEN).collect();
    DesiredEdge {
        source: Source::Host,
        target: Target::Value {
            kind: NodeKind::External,
            value,
            labels,
        },
        kind: EdgeKind::Cname,
        evidence: tagged(json!({ "provider": provider })),
    }
}

fn technology_edge(name: &str, tagged: &dyn Fn(Value) -> Value) -> DesiredEdge {
    let value: String = name.trim().to_ascii_lowercase().chars().take(100).collect();
    let labels = technology::labels_for(&value);
    let fronts = labels.contains(&Label::Waf) || labels.contains(&Label::Cdn);
    DesiredEdge {
        source: Source::Host,
        target: Target::Value {
            kind: NodeKind::Tech,
            value,
            labels,
        },
        kind: if fronts {
            EdgeKind::FrontedBy
        } else {
            EdgeKind::Runs
        },
        evidence: tagged(json!({})),
    }
}

fn strings<'a>(value: &'a Value, field: &str) -> Vec<&'a str> {
    value
        .get(field)
        .and_then(Value::as_array)
        .map(|items| {
            items
                .iter()
                .filter_map(Value::as_str)
                .filter(|text| !text.trim().is_empty())
                .collect()
        })
        .unwrap_or_default()
}

fn parse_ip(text: &str) -> Option<IpAddr> {
    text.trim().parse().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn addresses_of_the_dns_stage_are_linked_without_a_resolution_fact() {
        let facts = vec![(
            1,
            "dns".to_owned(),
            "addresses".to_owned(),
            json!({ "a": ["203.0.113.7"], "aaaa": ["2001:db8::7"] }),
        )];
        let edges = desired_edges(9, &facts);
        assert_eq!(edges.len(), 2);
        assert!(edges.iter().all(|edge| edge.kind == EdgeKind::ResolvesTo));
    }

    #[test]
    fn facts_become_the_expected_edges_once_each() {
        let facts = vec![
            (
                1,
                "dns".to_owned(),
                "resolution".to_owned(),
                json!({ "addresses": ["203.0.113.7", "nope"], "cnames": ["Acme.GitHub.io."] }),
            ),
            (
                2,
                "dns".to_owned(),
                "cname_target".to_owned(),
                json!({ "target": "acme.github.io", "nxdomain": true }),
            ),
            (
                3,
                "ports".to_owned(),
                "tcp:5432".to_owned(),
                json!({ "address": "203.0.113.7" }),
            ),
            (
                4,
                "http".to_owned(),
                "https:443".to_owned(),
                json!({ "technologies": ["Nginx", "Cloudflare"], "webserver": "nginx" }),
            ),
            (
                5,
                "http".to_owned(),
                "url:abc".to_owned(),
                json!({ "technologies": ["Ignored"] }),
            ),
        ];
        let desired = desired_edges(9, &facts);
        let mut kinds: Vec<&str> = desired.iter().map(|edge| edge.kind.as_str()).collect();
        kinds.sort_unstable();
        // resolves_to, cname (once), serves host->port, serves ip->port, runs nginx (once), fronted_by cloudflare
        assert_eq!(
            kinds,
            [
                "cname",
                "fronted_by",
                "resolves_to",
                "runs",
                "serves",
                "serves"
            ]
        );
    }
}
