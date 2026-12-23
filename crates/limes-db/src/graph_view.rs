//! What the security graph page draws: a few assets, what each one is connected to, and what is wrong with it.
//! Every statement filters on `project_id`.

use sqlx::PgPool;

use crate::{DbError, findings::waiver_lateral};

#[derive(Debug, Clone, sqlx::FromRow)]
pub struct GraphAsset {
    pub id: i64,
    pub value: String,
}

/// Assets with open findings, the worst first. Findings under an active waiver do not count.
pub async fn riskiest_assets(
    pool: &PgPool,
    project_id: i64,
    limit: i64,
) -> Result<Vec<GraphAsset>, DbError> {
    let sql = format!(
        "SELECT a.id, a.value FROM findings f
         JOIN assets a ON a.project_id = f.project_id AND a.id = f.asset_id {lateral}
         WHERE f.project_id = $1 AND f.status IN ('open', 'regressed') AND active_waiver.kind IS NULL
         GROUP BY a.id
         ORDER BY max(f.severity) DESC, count(*) FILTER (WHERE f.severity >= 2) DESC, count(*) DESC, a.id
         LIMIT $2",
        lateral = waiver_lateral("now()")
    );
    Ok(sqlx::query_as(sqlx::AssertSqlSafe(sql))
        .bind(project_id)
        .bind(limit)
        .fetch_all(pool)
        .await?)
}

/// One asset of this project, whether or not anything is wrong with it.
pub async fn asset(
    pool: &PgPool,
    project_id: i64,
    asset_id: i64,
) -> Result<Option<GraphAsset>, DbError> {
    Ok(
        sqlx::query_as("SELECT id, value FROM assets WHERE project_id = $1 AND id = $2")
            .bind(project_id)
            .bind(asset_id)
            .fetch_optional(pool)
            .await?,
    )
}

#[derive(Debug, Clone, sqlx::FromRow)]
pub struct GraphFinding {
    pub asset_id: i64,
    pub id: i64,
    pub severity: i16,
    pub title: String,
}

/// Open findings of the given assets, the worst first.
pub async fn open_findings(
    pool: &PgPool,
    project_id: i64,
    asset_ids: &[i64],
) -> Result<Vec<GraphFinding>, DbError> {
    let sql = format!(
        "SELECT asset_id, id, severity, title FROM (
             SELECT f.asset_id, f.id, f.severity, d.title,
                    row_number() OVER (PARTITION BY f.asset_id ORDER BY f.severity DESC, f.id) AS place
             FROM findings f
             JOIN finding_definitions d ON d.id = f.definition_id {lateral}
             WHERE f.project_id = $1 AND f.asset_id = ANY($2) AND f.status IN ('open', 'regressed')
               AND active_waiver.kind IS NULL
         ) ranked
         WHERE place <= 200
         ORDER BY severity DESC, id",
        lateral = waiver_lateral("now()")
    );
    Ok(sqlx::query_as(sqlx::AssertSqlSafe(sql))
        .bind(project_id)
        .bind(asset_ids)
        .fetch_all(pool)
        .await?)
}

/// One active edge out of an asset. `value` is the technology, the outside name or the other asset; for a
/// service it is the protocol and port, with the service name in `service`.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct GraphLink {
    pub asset_id: i64,
    pub edge_kind: String,
    pub node_kind: String,
    pub value: String,
    pub service: Option<String>,
    pub labels: Vec<String>,
}

pub async fn links(
    pool: &PgPool,
    project_id: i64,
    asset_ids: &[i64],
) -> Result<Vec<GraphLink>, DbError> {
    Ok(sqlx::query_as(
        "SELECT asset_id, edge_kind, node_kind, value, service, labels FROM (
         SELECT s.asset_id, e.kind AS edge_kind, t.kind AS node_kind,
                coalesce(t.value, f.key, a.value) AS value, f.value ->> 'service' AS service, t.labels,
                row_number() OVER (PARTITION BY s.asset_id
                                   ORDER BY (e.kind <> 'fronted_by'), t.kind, t.id) AS place
         FROM graph_nodes s
         JOIN graph_edges e ON e.project_id = s.project_id AND e.src_node_id = s.id AND e.state = 'active'
         JOIN graph_nodes t ON t.project_id = e.project_id AND t.id = e.dst_node_id
         LEFT JOIN asset_facts f ON f.project_id = t.project_id AND f.id = t.fact_id
         LEFT JOIN assets a ON a.project_id = t.project_id AND a.id = t.asset_id
         WHERE s.project_id = $1 AND s.kind = 'asset' AND s.asset_id = ANY($2)
         ) ranked
         WHERE place <= 200
         ORDER BY asset_id, node_kind, value",
    )
    .bind(project_id)
    .bind(asset_ids)
    .fetch_all(pool)
    .await?)
}

/// The project's own hosts and addresses that still exist, for the map.
pub async fn inventory(
    pool: &PgPool,
    project_id: i64,
    limit: i64,
) -> Result<Vec<GraphAsset>, DbError> {
    Ok(sqlx::query_as(
        "SELECT id, value FROM assets
         WHERE project_id = $1 AND scope_tier IN ('owned_root', 'owned_host')
           AND kind IN ('root_domain', 'hostname', 'ip') AND state <> 'retired'
         ORDER BY value, id LIMIT $2",
    )
    .bind(project_id)
    .bind(limit)
    .fetch_all(pool)
    .await?)
}

/// The assets offered in the page's picker, by name.
pub async fn picker(
    pool: &PgPool,
    project_id: i64,
    limit: i64,
) -> Result<Vec<GraphAsset>, DbError> {
    Ok(sqlx::query_as(
        "SELECT id, value FROM assets WHERE project_id = $1 ORDER BY value, id LIMIT $2",
    )
    .bind(project_id)
    .bind(limit)
    .fetch_all(pool)
    .await?)
}
