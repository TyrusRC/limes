//! Every graph query, as a constant. Parameters are always bound; nothing here is built from caller text. Each
//! statement filters on `project_id`, and a recursive one filters in its anchor term **and** its recursive term; a
//! test below asserts it for the whole list (plan 4.8, scoping invariants).

pub const UPSERT_ASSET_NODE: &str = "INSERT INTO graph_nodes (project_id, kind, asset_id)
     SELECT a.project_id, 'asset', a.id FROM assets a WHERE a.project_id = $1 AND a.id = $2
     ON CONFLICT (project_id, asset_id) WHERE kind = 'asset' DO UPDATE SET kind = 'asset'
     RETURNING id";

pub const UPSERT_SERVICE_NODE: &str = "INSERT INTO graph_nodes (project_id, kind, fact_id)
     SELECT f.project_id, 'service', f.id FROM asset_facts f WHERE f.project_id = $1 AND f.id = $2
     ON CONFLICT (project_id, fact_id) WHERE kind = 'service' DO UPDATE SET kind = 'service'
     RETURNING id";

pub const UPSERT_VALUE_NODE: &str = "INSERT INTO graph_nodes (project_id, kind, value, labels)
     SELECT p.id, $2, $3, $4 FROM projects p WHERE p.id = $1
     ON CONFLICT (project_id, kind, value) WHERE kind IN ('tech', 'external') DO UPDATE SET labels = excluded.labels
     RETURNING id";

pub const UPSERT_EDGE: &str = "INSERT INTO graph_edges
         (project_id, src_node_id, dst_node_id, kind, source, run_id, confidence, evidence)
     SELECT s.project_id, s.id, d.id, $4, $5, $6, $7, $8
     FROM graph_nodes s JOIN graph_nodes d ON d.project_id = s.project_id AND d.id = $3
     WHERE s.project_id = $1 AND s.id = $2
     ON CONFLICT (project_id, src_node_id, dst_node_id, kind) DO UPDATE SET
         last_seen = now(), state = 'active', ended_at = NULL, run_id = excluded.run_id,
         confidence = excluded.confidence, evidence = excluded.evidence
     RETURNING id";

pub const END_STALE_EDGES: &str = "UPDATE graph_edges SET state = 'ended', ended_at = now()
     WHERE project_id = $1 AND source = 'facts' AND state = 'active'
       AND evidence ->> 'asset_id' = $2 AND NOT (id = ANY($3))";

pub const ASSET_FACTS: &str = "SELECT id, kind, key, value FROM asset_facts
     WHERE project_id = $1 AND asset_id = $2 ORDER BY kind, key LIMIT 2000";

pub const ASSET_FOR_DERIVATION: &str =
    "SELECT value FROM assets WHERE project_id = $1 AND id = $2 AND kind <> 'cidr'";

/// Assets that point at the given assets over one active edge: they must be re-evaluated when a target changes.
pub const INCOMING_NEIGHBOUR_ASSETS: &str = "SELECT DISTINCT src.asset_id
     FROM graph_nodes dst
     JOIN graph_edges e ON e.project_id = dst.project_id AND e.dst_node_id = dst.id AND e.state = 'active'
     JOIN graph_nodes src ON src.project_id = e.project_id AND src.id = e.src_node_id AND src.kind = 'asset'
     WHERE dst.project_id = $1 AND dst.kind = 'asset' AND dst.asset_id = ANY($2)
     LIMIT 500";

/// Owned, active assets of the anchor kind among the given ids. The rules speak of what the internet can reach, so the
/// private addresses of an internal zone are none.
pub const ELIGIBLE_ANCHORS: &str = "SELECT id FROM assets
     WHERE project_id = $1 AND id = ANY($2) AND kind = $3
       AND scope_tier IN ('owned_root', 'owned_host') AND state = 'active' AND zone_id IS NULL
     ORDER BY id";

/// Outbound walk from one node over the given edge kinds, bounded by depth and cycle-free. Returns each reached
/// node with the node and edge path that led there, and the asset that owns it (a service node belongs to the
/// asset of its fact).
pub const WALK_OUT: &str = "WITH RECURSIVE walk (node_id, depth, node_path, edge_path) AS (
         SELECT n.id, 0, ARRAY[n.id], ARRAY[]::bigint[]
         FROM graph_nodes n WHERE n.project_id = $1 AND n.id = $2
       UNION ALL
         SELECT e.dst_node_id, w.depth + 1, w.node_path || e.dst_node_id, w.edge_path || e.id
         FROM walk w
         JOIN graph_edges e ON e.project_id = $1 AND e.src_node_id = w.node_id
         WHERE w.depth < $4 AND e.state = 'active' AND e.kind = ANY($3) AND e.confidence >= 0.5
           AND NOT (e.dst_node_id = ANY(w.node_path))
     )
     SELECT w.node_id, w.depth, w.node_path, w.edge_path, COALESCE(n.asset_id, f.asset_id) AS asset_id
     FROM walk w
     JOIN graph_nodes n ON n.project_id = $1 AND n.id = w.node_id
     LEFT JOIN asset_facts f ON f.project_id = $1 AND f.id = n.fact_id
     ORDER BY w.depth, w.node_id
     LIMIT 500";

/// Excludes findings under an active false-positive waiver; an accepted-risk waiver does not remove a finding from
/// matching (the risk still exists).
macro_rules! not_false_positive {
    () => {
        "AND NOT EXISTS (
         SELECT 1 FROM waivers w
         WHERE w.project_id = f.project_id AND w.kind = 'false_positive' AND w.revoked_at IS NULL
           AND w.approved_at IS NOT NULL AND (w.expires_at IS NULL OR w.expires_at > now())
           AND w.definition_id = f.definition_id
           AND (w.scope = 'definition_all_assets'
                OR (w.scope = 'finding' AND w.finding_id = f.id)
                OR (w.scope = 'definition_selected_assets' AND EXISTS (
                      SELECT 1 FROM waiver_assets wa
                      WHERE wa.project_id = w.project_id AND wa.waiver_id = w.id AND wa.asset_id = f.asset_id))))"
    };
}

/// Open findings on the given assets whose definition carries any of the labels.
pub const FINDINGS_WITH_LABEL: &str = concat!(
    "SELECT f.id, f.asset_id, f.confidence FROM findings f
     JOIN finding_definitions d ON d.id = f.definition_id
     WHERE f.project_id = $1 AND f.asset_id = ANY($2) AND f.status IN ('open', 'regressed')
       AND d.labels && $3 ",
    not_false_positive!(),
    " ORDER BY f.id LIMIT 20"
);

pub const FINDINGS_WITH_CVE: &str = concat!(
    "SELECT DISTINCT f.id, f.asset_id, f.confidence FROM findings f
     JOIN finding_cves c ON c.project_id = f.project_id AND c.finding_id = f.id
     JOIN cve_intel i ON i.cve = c.cve
     WHERE f.project_id = $1 AND f.asset_id = ANY($2) AND f.status IN ('open', 'regressed')
       AND (($3 AND i.kev) OR ($4::real IS NOT NULL AND i.epss >= $4::real)) ",
    not_false_positive!(),
    " ORDER BY f.id LIMIT 20"
);

pub const FACT_MATCH: &str = "SELECT id FROM asset_facts
     WHERE project_id = $1 AND asset_id = $2 AND kind = $3 AND starts_with(key, $4) AND value @> $5
     ORDER BY id LIMIT 1";

pub const EDGE_MATCH: &str = "SELECT e.id, e.dst_node_id FROM graph_edges e
     JOIN graph_nodes n ON n.project_id = e.project_id AND n.id = e.dst_node_id
     WHERE e.project_id = $1 AND e.src_node_id = $2 AND e.kind = $3 AND e.state = 'active' AND e.confidence >= 0.5
       AND ($4::text IS NULL OR (n.kind = $4 AND n.labels @> ARRAY[$5]::text[]))
     ORDER BY e.id LIMIT 1";

pub const CADENCE_MATCH: &str =
    "SELECT id FROM assets WHERE project_id = $1 AND id = $2 AND cadence_tier = $3";

/// A host the business marked as critical: the crown-jewel cadence tier, or a tag from `$3` (limes_core::tag).
pub const CRITICAL_HOST_MATCH: &str = "SELECT a.id FROM assets a
     WHERE a.project_id = $1 AND a.id = $2
       AND (a.cadence_tier = 'crown_jewel' OR EXISTS (
            SELECT 1 FROM asset_tags link JOIN tags t ON t.project_id = link.project_id AND t.id = link.tag_id
            WHERE link.project_id = a.project_id AND link.asset_id = a.id AND t.name = ANY($3)))";

pub const EVIDENCE_ESCALATION: &str = "SELECT 1 FROM findings WHERE project_id = $1 AND id = ANY($2) AND evidence ->> $3 = $4 LIMIT 1";

pub const CLOSE_COMBINATION: &str = "UPDATE findings SET status = 'fixed', fixed_at = now()
     WHERE project_id = $1 AND asset_id = $2 AND definition_id = $3 AND status IN ('open', 'regressed')";

pub const UPSERT_ATTACK_PATH: &str = "INSERT INTO attack_paths
         (project_id, finding_id, rule_id, rule_version, node_ids, edge_ids, contributing_finding_ids)
     SELECT f.project_id, f.id, $3, $4, $5, $6, $7 FROM findings f WHERE f.project_id = $1 AND f.id = $2
     ON CONFLICT (finding_id) DO UPDATE SET
         rule_id = excluded.rule_id, rule_version = excluded.rule_version, node_ids = excluded.node_ids,
         edge_ids = excluded.edge_ids, contributing_finding_ids = excluded.contributing_finding_ids,
         evaluated_at = now()";

/// Undirected walk over propagating edges from one node, for blast radius. A recursive term may name the walk
/// only once, so the neighbour is picked with a CASE.
pub const BLAST_WALK: &str = "WITH RECURSIVE walk (node_id, depth, node_path, via_edge, via_kind) AS (
         SELECT n.id, 0, ARRAY[n.id], NULL::bigint, NULL::text
         FROM graph_nodes n WHERE n.project_id = $1 AND n.id = $2
       UNION ALL
         SELECT CASE WHEN e.src_node_id = w.node_id THEN e.dst_node_id ELSE e.src_node_id END,
                w.depth + 1,
                w.node_path || CASE WHEN e.src_node_id = w.node_id THEN e.dst_node_id ELSE e.src_node_id END,
                e.id, e.kind
         FROM walk w
         JOIN graph_edges e ON e.project_id = $1 AND (e.src_node_id = w.node_id OR e.dst_node_id = w.node_id)
         WHERE w.depth < $4 AND e.state = 'active' AND e.kind = ANY($3) AND e.confidence >= $5
           AND NOT ((CASE WHEN e.src_node_id = w.node_id THEN e.dst_node_id ELSE e.src_node_id END) = ANY(w.node_path))
     )
     SELECT DISTINCT ON (w.node_id) w.node_id, w.depth, w.via_edge, w.via_kind, n.kind, n.value,
            COALESCE(n.asset_id, f.asset_id) AS asset_id
     FROM walk w
     JOIN graph_nodes n ON n.project_id = $1 AND n.id = w.node_id
     LEFT JOIN asset_facts f ON f.project_id = $1 AND f.id = n.fact_id
     ORDER BY w.node_id, w.depth
     LIMIT $6";

pub const BLAST_EDGE_COUNT: &str = "SELECT count(*) FROM graph_edges
     WHERE project_id = $1 AND state = 'active' AND src_node_id = ANY($2) AND dst_node_id = ANY($2)";

pub const BLAST_FINDINGS: &str =
    "SELECT f.asset_id, count(*), max(f.severity)::smallint FROM findings f
     WHERE f.project_id = $1 AND f.asset_id = ANY($2) AND f.status IN ('open', 'regressed')
     GROUP BY f.asset_id";

pub const BLAST_ASSET_VALUES: &str =
    "SELECT id, value FROM assets WHERE project_id = $1 AND id = ANY($2)";

pub const ASSET_NODE_ID: &str =
    "SELECT id FROM graph_nodes WHERE project_id = $1 AND kind = 'asset' AND asset_id = $2";

pub const PATH_ROW: &str = "SELECT node_ids, edge_ids, contributing_finding_ids FROM attack_paths
     WHERE project_id = $1 AND finding_id = $2";

/// A node with the text to show for it: an asset's value, a service's fact key on its asset, or the stored value.
pub const PATH_NODES: &str =
    "SELECT n.id, n.kind, n.value, a.id AS asset_id, a.value AS asset_value, f.key AS fact_key,
            fa.id AS fact_asset_id, fa.value AS fact_asset_value
     FROM graph_nodes n
     LEFT JOIN assets a ON a.project_id = n.project_id AND a.id = n.asset_id
     LEFT JOIN asset_facts f ON f.project_id = n.project_id AND f.id = n.fact_id
     LEFT JOIN assets fa ON fa.project_id = f.project_id AND fa.id = f.asset_id
     WHERE n.project_id = $1 AND n.id = ANY($2) ORDER BY n.id";

pub const PATH_EDGES: &str =
    "SELECT id, src_node_id, dst_node_id, kind, confidence FROM graph_edges
     WHERE project_id = $1 AND id = ANY($2) ORDER BY id";

pub const PATH_FINDINGS: &str = "SELECT f.id, d.title, f.severity, f.status, a.value
     FROM findings f
     JOIN finding_definitions d ON d.id = f.definition_id
     JOIN assets a ON a.project_id = f.project_id AND a.id = f.asset_id
     WHERE f.project_id = $1 AND f.id = ANY($2) ORDER BY f.id";

/// Every statement, for the scoping test.
pub const ALL: &[&str] = &[
    UPSERT_ASSET_NODE,
    UPSERT_SERVICE_NODE,
    UPSERT_VALUE_NODE,
    UPSERT_EDGE,
    END_STALE_EDGES,
    ASSET_FACTS,
    ASSET_FOR_DERIVATION,
    INCOMING_NEIGHBOUR_ASSETS,
    ELIGIBLE_ANCHORS,
    WALK_OUT,
    FINDINGS_WITH_LABEL,
    FINDINGS_WITH_CVE,
    FACT_MATCH,
    EDGE_MATCH,
    CADENCE_MATCH,
    CRITICAL_HOST_MATCH,
    EVIDENCE_ESCALATION,
    CLOSE_COMBINATION,
    UPSERT_ATTACK_PATH,
    BLAST_WALK,
    BLAST_EDGE_COUNT,
    BLAST_FINDINGS,
    BLAST_ASSET_VALUES,
    ASSET_NODE_ID,
    PATH_ROW,
    PATH_NODES,
    PATH_EDGES,
    PATH_FINDINGS,
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_query_filters_on_the_project() {
        for query in ALL {
            assert!(
                query.contains("project_id = $1") || query.contains("p.id = $1"),
                "{query}"
            );
        }
    }

    #[test]
    fn recursive_queries_filter_in_the_anchor_and_the_recursive_term() {
        for query in [WALK_OUT, BLAST_WALK] {
            let recursive_start = query.find("UNION ALL").expect("recursive");
            let (anchor, recursive) = query.split_at(recursive_start);
            assert!(anchor.contains("project_id = $1"), "anchor term of {query}");
            assert!(
                recursive.contains("project_id = $1"),
                "recursive term of {query}"
            );
        }
    }
}
