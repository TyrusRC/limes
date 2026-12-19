//! The stored attack path of a combination finding, resolved into text a person can read: the nodes and edges it
//! touched, ordered by distance from the anchor asset, and the findings that made the rule match.

use crate::{GraphError, sql};
use sqlx::PgPool;
use std::collections::{BTreeMap, VecDeque};

/// A path of one combination finding. The attack path table stores sets of ids, so the edges are ordered here by
/// their distance from the anchor node.
#[derive(Debug, Clone, PartialEq)]
pub struct PathView {
    pub edges: Vec<PathEdgeView>,
    pub nodes: Vec<PathNodeView>,
    pub contributing: Vec<PathFinding>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct PathNodeView {
    pub node_id: i64,
    pub kind: String,
    /// What to show: the asset value, `asset (port key)` for a service, or the stored external or technology value.
    pub label: String,
    /// The inventory asset behind the node, for a link.
    pub asset_id: Option<i64>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct PathEdgeView {
    pub kind: String,
    pub from: String,
    pub to: String,
    pub confidence: f32,
}

#[derive(Debug, Clone, PartialEq)]
pub struct PathFinding {
    pub id: i64,
    pub title: String,
    pub severity: i16,
    pub status: String,
    pub asset_value: String,
}

#[derive(sqlx::FromRow)]
struct NodeRow {
    id: i64,
    kind: String,
    value: Option<String>,
    asset_id: Option<i64>,
    asset_value: Option<String>,
    fact_key: Option<String>,
    fact_asset_id: Option<i64>,
    fact_asset_value: Option<String>,
}

#[derive(sqlx::FromRow)]
struct EdgeRow {
    id: i64,
    src_node_id: i64,
    dst_node_id: i64,
    kind: String,
    confidence: f32,
}

#[derive(sqlx::FromRow)]
struct FindingRow {
    id: i64,
    title: String,
    severity: i16,
    status: String,
    value: String,
}

impl NodeRow {
    fn into_view(self) -> PathNodeView {
        let asset_id = self.asset_id.or(self.fact_asset_id);
        let label = match (
            self.value,
            self.asset_value,
            self.fact_asset_value,
            self.fact_key,
        ) {
            (Some(value), ..) => value,
            (None, Some(asset), ..) => asset,
            (None, None, Some(asset), Some(key)) => format!("{asset} ({key})"),
            (None, None, Some(asset), None) => asset,
            _ => format!("node {}", self.id),
        };
        PathNodeView {
            node_id: self.id,
            kind: self.kind,
            label,
            asset_id,
        }
    }
}

/// The path stored for a combination finding of `project_id`, or `None` when the finding has none (or belongs to
/// another project). `anchor_asset_id` is the finding's own asset; it decides where the chain starts.
pub async fn attack_path_view(
    pool: &PgPool,
    project_id: i64,
    finding_id: i64,
    anchor_asset_id: i64,
) -> Result<Option<PathView>, GraphError> {
    let stored: Option<(Vec<i64>, Vec<i64>, Vec<i64>)> = sqlx::query_as(sql::PATH_ROW)
        .bind(project_id)
        .bind(finding_id)
        .fetch_optional(pool)
        .await?;
    let Some((node_ids, edge_ids, finding_ids)) = stored else {
        return Ok(None);
    };
    let node_rows: Vec<NodeRow> = sqlx::query_as(sql::PATH_NODES)
        .bind(project_id)
        .bind(&node_ids)
        .fetch_all(pool)
        .await?;
    let edge_rows: Vec<EdgeRow> = sqlx::query_as(sql::PATH_EDGES)
        .bind(project_id)
        .bind(&edge_ids)
        .fetch_all(pool)
        .await?;
    let finding_rows: Vec<FindingRow> = sqlx::query_as(sql::PATH_FINDINGS)
        .bind(project_id)
        .bind(&finding_ids)
        .fetch_all(pool)
        .await?;
    let anchor_node = node_rows
        .iter()
        .find(|row| row.asset_id == Some(anchor_asset_id))
        .map(|row| row.id);
    let nodes: Vec<PathNodeView> = node_rows.into_iter().map(NodeRow::into_view).collect();
    let labels: BTreeMap<i64, &str> = nodes
        .iter()
        .map(|node| (node.node_id, node.label.as_str()))
        .collect();
    let depths = depths_from(anchor_node, &edge_rows);
    let mut ordered: Vec<&EdgeRow> = edge_rows.iter().collect();
    ordered.sort_by_key(|edge| {
        (
            depths.get(&edge.src_node_id).copied().unwrap_or(u32::MAX),
            edge.id,
        )
    });
    let edges = ordered
        .into_iter()
        .map(|edge| PathEdgeView {
            kind: edge.kind.clone(),
            from: labels
                .get(&edge.src_node_id)
                .map_or_else(|| format!("node {}", edge.src_node_id), |l| (*l).to_owned()),
            to: labels
                .get(&edge.dst_node_id)
                .map_or_else(|| format!("node {}", edge.dst_node_id), |l| (*l).to_owned()),
            confidence: edge.confidence,
        })
        .collect();
    let contributing = finding_rows
        .into_iter()
        .map(|row| PathFinding {
            id: row.id,
            title: row.title,
            severity: row.severity,
            status: row.status,
            asset_value: row.value,
        })
        .collect();
    Ok(Some(PathView {
        edges,
        nodes,
        contributing,
    }))
}

/// Breadth-first distance of each node from `start` over the directed edges.
fn depths_from(start: Option<i64>, edges: &[EdgeRow]) -> BTreeMap<i64, u32> {
    let mut depths = BTreeMap::new();
    let Some(start) = start else {
        return depths;
    };
    depths.insert(start, 0);
    let mut queue = VecDeque::from([start]);
    while let Some(node) = queue.pop_front() {
        let next = depths[&node] + 1;
        for edge in edges.iter().filter(|edge| edge.src_node_id == node) {
            if let std::collections::btree_map::Entry::Vacant(slot) = depths.entry(edge.dst_node_id)
            {
                slot.insert(next);
                queue.push_back(edge.dst_node_id);
            }
        }
    }
    depths
}
