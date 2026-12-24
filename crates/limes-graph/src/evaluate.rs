//! The rule interpreter: each condition of a rule becomes one fixed, parameterised query over the project's own
//! rows. A match upserts a combination finding on the anchor asset and replaces its attack path; no match closes
//! an open combination ("fixed only when proven": the conditions read current state, so a constituent that was
//! proven fixed, waived as a false positive, or an edge that was proven ended, is what ends the match).

use crate::edge::EdgeKind;
use crate::rules::{Condition, Rule, builtin_rules};
use crate::{GraphError, sql};
use limes_core::finding::{Confidence, Severity, Source, normalise_location};
use limes_core::tag::CRITICAL_TAGS;
use limes_db::findings::{self, FindingChange, NewDefinition, Observation};
use limes_db::remediation_rules;
use serde_json::json;
use sqlx::{PgConnection, PgPool};
use std::collections::BTreeSet;
use std::str::FromStr;

/// Anchors per evaluation (plan 4.8).
pub const MAX_ANCHORS: usize = 500;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct EvaluateStats {
    pub anchors: u64,
    pub matched: u64,
    pub closed: u64,
}

/// What a satisfied rule contributes to the path.
#[derive(Debug, Default)]
struct Evidence {
    node_ids: BTreeSet<i64>,
    edge_ids: BTreeSet<i64>,
    finding_ids: BTreeSet<i64>,
    confidences: Vec<String>,
}

impl Evidence {
    fn absorb(&mut self, other: Self) {
        self.node_ids.extend(other.node_ids);
        self.edge_ids.extend(other.edge_ids);
        self.finding_ids.extend(other.finding_ids);
        self.confidences.extend(other.confidences);
    }
}

#[derive(sqlx::FromRow)]
struct Reached {
    node_id: i64,
    depth: i32,
    node_path: Vec<i64>,
    edge_path: Vec<i64>,
    asset_id: Option<i64>,
}

/// Writes the rules into `finding_definitions` (source graph, never scored). Idempotent.
pub async fn seed_rule_definitions(connection: &mut PgConnection) -> Result<(), GraphError> {
    for rule in builtin_rules()? {
        findings::upsert_definition(
            connection,
            &NewDefinition {
                id: &rule.id,
                source: Source::Graph,
                category: rule.category,
                labels: &[],
                title: &rule.title,
                description: &rule.description,
                why_it_matters: &rule.why_it_matters,
                remediation: &rule.remediation,
                default_severity: rule.severity,
                scored: false,
                provisional: false,
                informational: false,
                cwe: &[],
                cve: &[],
                version: rule.version,
            },
        )
        .await?;
    }
    Ok(())
}

/// Evaluates every built-in rule for the given anchor assets of one project, in one transaction. Assets that are
/// not owned, active assets of the project (including ids of another project) are skipped silently.
pub async fn evaluate_combinations(
    pool: &PgPool,
    project_id: i64,
    asset_ids: &[i64],
) -> Result<EvaluateStats, GraphError> {
    if asset_ids.len() > MAX_ANCHORS {
        return Err(GraphError::TooManyAnchors);
    }
    let rules = builtin_rules()?;
    let mut transaction = pool.begin().await?;
    seed_rule_definitions(&mut transaction).await?;
    let mut stats = EvaluateStats::default();
    let mut opened = Vec::new();
    for rule in rules {
        let anchors: Vec<(i64,)> = sqlx::query_as(sql::ELIGIBLE_ANCHORS)
            .bind(project_id)
            .bind(asset_ids)
            .bind(rule.anchor.asset_kind())
            .fetch_all(&mut *transaction)
            .await?;
        for (anchor,) in anchors {
            stats.anchors += 1;
            match evaluate_rule(&mut transaction, project_id, anchor, rule).await? {
                Some(matched) => {
                    opened.extend(
                        record_match(&mut transaction, project_id, anchor, rule, matched).await?,
                    );
                    stats.matched += 1;
                }
                None => {
                    stats.closed +=
                        close_combination(&mut transaction, project_id, anchor, rule).await?
                }
            }
        }
    }
    // Last, so that the grouping lock is not held while finding rows are still being locked.
    remediation_rules::apply_rules(&mut transaction, project_id, &opened).await?;
    transaction.commit().await?;
    Ok(stats)
}

async fn evaluate_rule(
    connection: &mut PgConnection,
    project_id: i64,
    anchor: i64,
    rule: &Rule,
) -> Result<Option<Evidence>, GraphError> {
    let anchor_node: i64 = sqlx::query_scalar(sql::UPSERT_ASSET_NODE)
        .bind(project_id)
        .bind(anchor)
        .fetch_one(&mut *connection)
        .await?;
    let mut collected = Evidence::default();
    collected.node_ids.insert(anchor_node);
    for condition in &rule.all {
        match satisfy(
            connection,
            project_id,
            anchor,
            anchor_node,
            rule.hops,
            condition,
        )
        .await?
        {
            Some(found) => collected.absorb(found),
            None => return Ok(None),
        }
    }
    for condition in &rule.none {
        if satisfy(
            connection,
            project_id,
            anchor,
            anchor_node,
            rule.hops,
            condition,
        )
        .await?
        .is_some()
        {
            return Ok(None);
        }
    }
    Ok(Some(collected))
}

async fn satisfy(
    connection: &mut PgConnection,
    project_id: i64,
    anchor: i64,
    anchor_node: i64,
    hops: u8,
    condition: &Condition,
) -> Result<Option<Evidence>, GraphError> {
    match condition {
        Condition::FindingLabel {
            labels,
            via,
            neighbour_only,
        } => {
            let reached = walk(connection, project_id, anchor_node, anchor, via, hops).await?;
            let assets = assets_of(&reached, *neighbour_only);
            let names: Vec<String> = labels
                .iter()
                .map(|label| label.as_str().to_owned())
                .collect();
            let rows: Vec<(i64, i64, String)> = sqlx::query_as(sql::FINDINGS_WITH_LABEL)
                .bind(project_id)
                .bind(&assets)
                .bind(&names)
                .fetch_all(connection)
                .await?;
            Ok(contributed(&reached, rows))
        }
        Condition::Cve { kev, epss_min, via } => {
            let reached = walk(connection, project_id, anchor_node, anchor, via, hops).await?;
            let assets = assets_of(&reached, false);
            let rows: Vec<(i64, i64, String)> = sqlx::query_as(sql::FINDINGS_WITH_CVE)
                .bind(project_id)
                .bind(&assets)
                .bind(kev)
                .bind(epss_min)
                .fetch_all(connection)
                .await?;
            Ok(contributed(&reached, rows))
        }
        Condition::Fact {
            kind,
            key_prefix,
            contains,
        } => {
            let found: Option<(i64,)> = sqlx::query_as(sql::FACT_MATCH)
                .bind(project_id)
                .bind(anchor)
                .bind(kind)
                .bind(key_prefix)
                .bind(contains)
                .fetch_optional(connection)
                .await?;
            Ok(found.map(|_| Evidence::default()))
        }
        Condition::Edge { kind, to } => {
            let (target_kind, target_label) = match to {
                Some((node_kind, label)) => (Some(node_kind.as_str()), Some(label.as_str())),
                None => (None, None),
            };
            let found: Option<(i64, i64)> = sqlx::query_as(sql::EDGE_MATCH)
                .bind(project_id)
                .bind(anchor_node)
                .bind(kind.as_str())
                .bind(target_kind)
                .bind(target_label)
                .fetch_optional(connection)
                .await?;
            Ok(found.map(|(edge_id, node_id)| Evidence {
                edge_ids: BTreeSet::from([edge_id]),
                node_ids: BTreeSet::from([node_id]),
                ..Evidence::default()
            }))
        }
        Condition::CadenceTier(tier) => {
            let found: Option<(i64,)> = sqlx::query_as(sql::CADENCE_MATCH)
                .bind(project_id)
                .bind(anchor)
                .bind(tier)
                .fetch_optional(connection)
                .await?;
            Ok(found.map(|_| Evidence::default()))
        }
        Condition::CriticalHost => {
            let found: Option<(i64,)> = sqlx::query_as(sql::CRITICAL_HOST_MATCH)
                .bind(project_id)
                .bind(anchor)
                .bind(&CRITICAL_TAGS[..])
                .fetch_optional(connection)
                .await?;
            Ok(found.map(|_| Evidence::default()))
        }
    }
}

/// The anchor and what it reaches over `via` within `hops`. With no `via` kinds that is the anchor alone.
async fn walk(
    connection: &mut PgConnection,
    project_id: i64,
    anchor_node: i64,
    anchor: i64,
    via: &[EdgeKind],
    hops: u8,
) -> Result<Vec<Reached>, GraphError> {
    if via.is_empty() {
        return Ok(vec![Reached {
            node_id: anchor_node,
            depth: 0,
            node_path: vec![anchor_node],
            edge_path: vec![],
            asset_id: Some(anchor),
        }]);
    }
    let kinds: Vec<&str> = via.iter().map(|kind| kind.as_str()).collect();
    let rows: Vec<Reached> = sqlx::query_as(sql::WALK_OUT)
        .bind(project_id)
        .bind(anchor_node)
        .bind(&kinds)
        .bind(i32::from(hops))
        .fetch_all(connection)
        .await?;
    Ok(rows)
}

fn assets_of(reached: &[Reached], neighbour_only: bool) -> Vec<i64> {
    let assets: BTreeSet<i64> = reached
        .iter()
        .filter(|node| !neighbour_only || node.depth > 0)
        .filter_map(|node| node.asset_id)
        .collect();
    assets.into_iter().collect()
}

/// Findings found on the reached assets, with the shortest node and edge path that leads to each.
fn contributed(reached: &[Reached], rows: Vec<(i64, i64, String)>) -> Option<Evidence> {
    if rows.is_empty() {
        return None;
    }
    let mut evidence = Evidence::default();
    for (finding_id, asset_id, confidence) in rows {
        evidence.finding_ids.insert(finding_id);
        evidence.confidences.push(confidence);
        if let Some(node) = reached
            .iter()
            .filter(|node| node.asset_id == Some(asset_id))
            .min_by_key(|node| node.depth)
        {
            evidence.node_ids.extend(node.node_path.iter().copied());
            evidence.edge_ids.extend(node.edge_path.iter().copied());
            evidence.node_ids.insert(node.node_id);
        }
    }
    Some(evidence)
}

async fn record_match(
    connection: &mut PgConnection,
    project_id: i64,
    anchor: i64,
    rule: &Rule,
    matched: Evidence,
) -> Result<Option<i64>, GraphError> {
    let finding_ids: Vec<i64> = matched.finding_ids.iter().copied().collect();
    let severity = escalated_severity(connection, project_id, rule, &finding_ids).await?;
    let location = normalise_location(Source::Graph, &rule.id, None)
        .map_err(|_| GraphError::Unknown("rule id"))?;
    let confidence = weakest(&matched.confidences);
    let recorded = findings::record_finding(
        connection,
        project_id,
        &Observation {
            asset_id: anchor,
            definition_id: &rule.id,
            location: &location,
            severity,
            confidence,
            evidence: &json!({ "rule": rule.id, "rule_version": rule.version, "contributing_findings": finding_ids }),
            run_id: None,
        },
    )
    .await?;
    sqlx::query(sql::UPSERT_ATTACK_PATH)
        .bind(project_id)
        .bind(recorded.id)
        .bind(&rule.id)
        .bind(rule.version)
        .bind(matched.node_ids.iter().copied().collect::<Vec<_>>())
        .bind(matched.edge_ids.iter().copied().collect::<Vec<_>>())
        .bind(&finding_ids)
        .execute(connection)
        .await?;
    Ok((recorded.change != FindingChange::Seen).then_some(recorded.id))
}

async fn escalated_severity(
    connection: &mut PgConnection,
    project_id: i64,
    rule: &Rule,
    finding_ids: &[i64],
) -> Result<Severity, GraphError> {
    let Some(escalation) = &rule.escalate else {
        return Ok(rule.severity);
    };
    let hit: Option<(i32,)> = sqlx::query_as(sql::EVIDENCE_ESCALATION)
        .bind(project_id)
        .bind(finding_ids)
        .bind(&escalation.evidence_key)
        .bind(&escalation.evidence_equals)
        .fetch_optional(connection)
        .await?;
    Ok(if hit.is_some() {
        escalation.severity.max(rule.severity)
    } else {
        rule.severity
    })
}

/// A combination is only as certain as its weakest constituent.
fn weakest(confidences: &[String]) -> Confidence {
    let parsed = confidences
        .iter()
        .filter_map(|text| Confidence::from_str(text).ok());
    if parsed
        .clone()
        .any(|confidence| confidence == Confidence::Unverified)
    {
        Confidence::Unverified
    } else if parsed
        .clone()
        .all(|confidence| confidence == Confidence::Verified)
        && !confidences.is_empty()
    {
        Confidence::Verified
    } else {
        Confidence::Likely
    }
}

async fn close_combination(
    connection: &mut PgConnection,
    project_id: i64,
    anchor: i64,
    rule: &Rule,
) -> Result<u64, GraphError> {
    Ok(sqlx::query(sql::CLOSE_COMBINATION)
        .bind(project_id)
        .bind(anchor)
        .bind(&rule.id)
        .execute(connection)
        .await?
        .rows_affected())
}
