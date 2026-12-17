//! Blast radius: what a compromise of one asset can reach, following propagating edges in both directions up to a
//! small depth. Bounded in depth, nodes, edges and time, and scoped to one project in every part of the query.

use crate::edge::EdgeKind;
use crate::{GraphError, sql};
use sqlx::{PgConnection, PgPool};
use std::collections::BTreeMap;

pub const MAX_DEPTH: u8 = 4;
pub const MAX_NODES: i64 = 2000;
pub const MAX_EDGES: i64 = 5000;
const DEFAULT_MIN_CONFIDENCE: f32 = 0.5;
const STATEMENT_TIMEOUT: &str = "SET LOCAL statement_timeout = '2s'";

#[derive(sqlx::FromRow)]
struct WalkRow {
    node_id: i64,
    depth: i32,
    via_kind: Option<String>,
    kind: String,
    value: Option<String>,
    asset_id: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlastNode {
    pub node_id: i64,
    pub hop: u8,
    /// The kind of the edge this node was first reached by; `None` for the starting node.
    pub via: Option<String>,
    pub node_kind: String,
    /// The inventory asset behind the node, if any (a service node belongs to the asset of its fact).
    pub asset_id: Option<i64>,
    /// The asset value or the external/technology value.
    pub label: Option<String>,
    pub open_findings: i64,
    pub worst_severity: Option<i16>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlastRadius {
    /// Ordered by hop, then node id.
    pub nodes: Vec<BlastNode>,
    pub truncated: bool,
}

impl BlastRadius {
    /// Inventory assets reached, excluding the starting asset.
    pub fn reached_asset_ids(&self, start_asset_id: i64) -> Vec<i64> {
        let mut assets: Vec<i64> = self
            .nodes
            .iter()
            .filter_map(|node| node.asset_id)
            .filter(|asset| *asset != start_asset_id)
            .collect();
        assets.sort_unstable();
        assets.dedup();
        assets
    }
}

/// The assets and values reachable from `asset_id` within `depth` hops (clamped to 1..=[`MAX_DEPTH`]) over the
/// given edge kinds, or the propagating kinds when `kinds` is empty. Edges below `min_confidence` (default 0.5)
/// are not followed. An asset with no node yet (or of another project) has an empty radius.
pub async fn blast_radius(
    pool: &PgPool,
    project_id: i64,
    asset_id: i64,
    depth: u8,
    kinds: &[EdgeKind],
    min_confidence: Option<f32>,
) -> Result<BlastRadius, GraphError> {
    let mut transaction = pool.begin().await?;
    sqlx::query(STATEMENT_TIMEOUT)
        .execute(&mut *transaction)
        .await?;
    let result = radius(
        &mut transaction,
        project_id,
        asset_id,
        depth,
        kinds,
        min_confidence,
    )
    .await;
    transaction.rollback().await?;
    result
}

async fn radius(
    connection: &mut PgConnection,
    project_id: i64,
    asset_id: i64,
    depth: u8,
    kinds: &[EdgeKind],
    min_confidence: Option<f32>,
) -> Result<BlastRadius, GraphError> {
    let start: Option<i64> = sqlx::query_scalar(sql::ASSET_NODE_ID)
        .bind(project_id)
        .bind(asset_id)
        .fetch_optional(&mut *connection)
        .await?;
    let Some(start) = start else {
        return Ok(BlastRadius {
            nodes: Vec::new(),
            truncated: false,
        });
    };
    let allowed: Vec<EdgeKind> = if kinds.is_empty() {
        EdgeKind::propagating()
    } else {
        kinds
            .iter()
            .copied()
            .filter(|kind| kind.propagates())
            .collect()
    };
    let kind_names: Vec<&str> = allowed.iter().map(|kind| kind.as_str()).collect();
    let rows: Vec<WalkRow> = sqlx::query_as(sql::BLAST_WALK)
        .bind(project_id)
        .bind(start)
        .bind(&kind_names)
        .bind(i32::from(depth.clamp(1, MAX_DEPTH)))
        .bind(min_confidence.unwrap_or(DEFAULT_MIN_CONFIDENCE))
        .bind(MAX_NODES + 1)
        .fetch_all(&mut *connection)
        .await?;
    let truncated_nodes = rows.len() as i64 > MAX_NODES;
    let rows: Vec<_> = rows.into_iter().take(MAX_NODES as usize).collect();
    let node_ids: Vec<i64> = rows.iter().map(|row| row.node_id).collect();
    let asset_ids: Vec<i64> = rows.iter().filter_map(|row| row.asset_id).collect();

    let edge_count: i64 = sqlx::query_scalar(sql::BLAST_EDGE_COUNT)
        .bind(project_id)
        .bind(&node_ids)
        .fetch_one(&mut *connection)
        .await?;
    let findings: Vec<(i64, i64, i16)> = sqlx::query_as(sql::BLAST_FINDINGS)
        .bind(project_id)
        .bind(&asset_ids)
        .fetch_all(&mut *connection)
        .await?;
    let findings: BTreeMap<i64, (i64, i16)> = findings
        .into_iter()
        .map(|(asset, count, worst)| (asset, (count, worst)))
        .collect();
    let values: Vec<(i64, String)> = sqlx::query_as(sql::BLAST_ASSET_VALUES)
        .bind(project_id)
        .bind(&asset_ids)
        .fetch_all(connection)
        .await?;
    let values: BTreeMap<i64, String> = values.into_iter().collect();

    let mut nodes: Vec<BlastNode> = rows
        .into_iter()
        .map(|row| {
            let WalkRow {
                node_id,
                depth: hop,
                via_kind: via,
                kind: node_kind,
                value,
                asset_id: asset,
                ..
            } = row;
            let summary = asset.and_then(|id| findings.get(&id).copied());
            BlastNode {
                node_id,
                hop: u8::try_from(hop).unwrap_or(MAX_DEPTH),
                via,
                label: value.or_else(|| asset.and_then(|id| values.get(&id).cloned())),
                node_kind,
                asset_id: asset,
                open_findings: summary.map_or(0, |(count, _)| count),
                worst_severity: summary.map(|(_, worst)| worst),
            }
        })
        .collect();
    nodes.sort_by_key(|node| (node.hop, node.node_id));
    Ok(BlastRadius {
        nodes,
        truncated: truncated_nodes || edge_count > MAX_EDGES,
    })
}
