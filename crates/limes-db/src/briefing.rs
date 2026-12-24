//! Read models for the machine interfaces (MCP and the REST API): feeds with keyset paging, a bounded text
//! search, and the small aggregates of a project briefing. Every statement filters on the project id, every value
//! is a bound parameter, and every list has a hard limit.

use serde_json::Value;
use sqlx::PgPool;

use crate::{DbError, findings::waiver_lateral};

/// Largest page any function here returns.
pub const MAX_ROWS: i64 = 200;
/// SQLSTATE class 22: a value that cannot be cast, for example a timestamp such as `2026-13-45`.
const DATA_EXCEPTION_CLASS: &str = "22";

fn clamp(limit: i64) -> i64 {
    limit.clamp(1, MAX_ROWS)
}

/// Whether the database accepts this text as a timestamp. Used to refuse a bad filter before it reaches a query.
pub async fn is_valid_timestamp(pool: &PgPool, text: &str) -> Result<bool, DbError> {
    match sqlx::query_scalar::<_, bool>("SELECT $1::timestamptz IS NOT NULL")
        .bind(text)
        .fetch_one(pool)
        .await
    {
        Ok(valid) => Ok(valid),
        Err(error)
            if error
                .as_database_error()
                .and_then(|database| database.code())
                .is_some_and(|code| code.starts_with(DATA_EXCEPTION_CLASS)) =>
        {
            Ok(false)
        }
        Err(error) => Err(error.into()),
    }
}

/// Escapes `%`, `_` and `\` so that user text matches literally inside a `LIKE ... ESCAPE '\'` pattern.
pub fn escape_like(term: &str) -> String {
    let mut escaped = String::with_capacity(term.len());
    for character in term.chars() {
        if matches!(character, '%' | '_' | '\\') {
            escaped.push('\\');
        }
        escaped.push(character);
    }
    escaped
}

#[derive(Debug, Clone, sqlx::FromRow)]
pub struct ChangeEventRow {
    pub id: i64,
    pub kind: String,
    pub asset_id: Option<i64>,
    pub asset_value: Option<String>,
    pub severity: i16,
    pub title: String,
    pub detail: Value,
    pub created_at: String,
}

/// The change list of the web page: newest first by default, or in the order of `sort`. `cursor` is the last row of
/// the page before (`i64::MAX` for the first page); in a sorted list the next page starts after that row's place.
pub async fn change_events_sorted(
    pool: &PgPool,
    project_id: i64,
    kind: Option<&str>,
    target_id: Option<i64>,
    sort: &str,
    cursor: i64,
    limit: i64,
) -> Result<Vec<ChangeEventRow>, DbError> {
    let order = match sort {
        "at" => "e.created_at, e.id",
        "severity" => "e.severity DESC, e.id DESC",
        "title" => "lower(e.title), e.id DESC",
        "asset" => "lower(a.value) NULLS LAST, e.id DESC",
        _ => return events_page(pool, project_id, kind, target_id, None, cursor, limit).await,
    };
    let sql = format!(
        "WITH ranked AS (
             SELECT e.id AS ranked_id, row_number() OVER (ORDER BY {order}) AS place
             FROM change_events e LEFT JOIN assets a ON a.project_id = e.project_id AND a.id = e.asset_id
             WHERE e.project_id = $1
         )
         SELECT e.id, e.kind, e.asset_id, a.value AS asset_value, e.severity, e.title, e.detail,
                e.created_at::text AS created_at
         FROM change_events e
         JOIN ranked r ON r.ranked_id = e.id
         LEFT JOIN assets a ON a.project_id = e.project_id AND a.id = e.asset_id
         WHERE e.project_id = $1 AND ($3::text IS NULL OR e.kind = $3)
           AND ($5::bigint IS NULL OR e.asset_id IN (SELECT m.asset_id FROM target_assets($1, $5) m))
           AND r.place > COALESCE((SELECT place FROM ranked WHERE ranked_id = $2), 0)
         ORDER BY r.place LIMIT $4"
    );
    Ok(sqlx::query_as(sqlx::AssertSqlSafe(sql))
        .bind(project_id)
        .bind(cursor)
        .bind(kind)
        .bind(clamp(limit))
        .bind(target_id)
        .fetch_all(pool)
        .await?)
}

/// Change events, newest first, below `before_id` (`i64::MAX` for the first page).
pub async fn change_events_page(
    pool: &PgPool,
    project_id: i64,
    kind: Option<&str>,
    since: Option<&str>,
    before_id: i64,
    limit: i64,
) -> Result<Vec<ChangeEventRow>, DbError> {
    events_page(pool, project_id, kind, None, since, before_id, limit).await
}

async fn events_page(
    pool: &PgPool,
    project_id: i64,
    kind: Option<&str>,
    target_id: Option<i64>,
    since: Option<&str>,
    before_id: i64,
    limit: i64,
) -> Result<Vec<ChangeEventRow>, DbError> {
    Ok(sqlx::query_as(
        "SELECT e.id, e.kind, e.asset_id, a.value AS asset_value, e.severity, e.title, e.detail,
                e.created_at::text AS created_at
         FROM change_events e LEFT JOIN assets a ON a.project_id = e.project_id AND a.id = e.asset_id
         WHERE e.project_id = $1 AND e.id < $2 AND ($3::text IS NULL OR e.kind = $3)
           AND ($4::timestamptz IS NULL OR e.created_at >= $4::timestamptz)
           AND ($6::bigint IS NULL OR e.asset_id IN (SELECT m.asset_id FROM target_assets($1, $6) m))
         ORDER BY e.id DESC LIMIT $5",
    )
    .bind(project_id)
    .bind(before_id)
    .bind(kind)
    .bind(since)
    .bind(clamp(limit))
    .bind(target_id)
    .fetch_all(pool)
    .await?)
}

/// The newest changes of the assets under one target (see the SQL function `target_assets`).
pub async fn target_change_events(
    pool: &PgPool,
    project_id: i64,
    target_id: i64,
    limit: i64,
) -> Result<Vec<ChangeEventRow>, DbError> {
    Ok(sqlx::query_as(
        "SELECT e.id, e.kind, e.asset_id, a.value AS asset_value, e.severity, e.title, e.detail,
                e.created_at::text AS created_at
         FROM change_events e JOIN assets a ON a.project_id = e.project_id AND a.id = e.asset_id
         WHERE e.project_id = $1
           AND e.asset_id IN (SELECT m.asset_id FROM target_assets($1, $2) m)
         ORDER BY e.created_at DESC, e.id DESC LIMIT $3",
    )
    .bind(project_id)
    .bind(target_id)
    .bind(clamp(limit))
    .fetch_all(pool)
    .await?)
}

/// The value of a fact before and after a change event about it.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct FactValues {
    pub event_id: i64,
    /// `None` for a new fact.
    pub before: Option<Value>,
    /// `None` for a fact that is gone, and when the value was replaced without a record.
    pub after: Option<Value>,
}

/// The values behind the fact events among `event_ids`. A change writes the old value to the history just
/// before its event, so the newest history entry up to the event is the value it replaced.
pub async fn fact_values(
    pool: &PgPool,
    project_id: i64,
    event_ids: &[i64],
) -> Result<Vec<FactValues>, DbError> {
    Ok(sqlx::query_as(
        "SELECT e.id AS event_id, old.value AS before,
                CASE WHEN e.kind = 'fact_removed' THEN NULL ELSE COALESCE(next.value, now_known.value) END AS after
         FROM change_events e
         LEFT JOIN LATERAL (
             SELECT h.value FROM asset_fact_history h
             WHERE h.project_id = e.project_id AND h.asset_id = e.asset_id AND h.kind = e.detail->>'fact_kind'
               AND h.key = e.detail->>'key' AND h.valid_to <= e.created_at
             ORDER BY h.valid_to DESC, h.id DESC LIMIT 1
         ) old ON e.kind <> 'fact_new'
         LEFT JOIN LATERAL (
             SELECT h.value FROM asset_fact_history h
             WHERE h.project_id = e.project_id AND h.asset_id = e.asset_id AND h.kind = e.detail->>'fact_kind'
               AND h.key = e.detail->>'key' AND h.valid_to > e.created_at
             ORDER BY h.valid_to, h.id LIMIT 1
         ) next ON true
         LEFT JOIN asset_facts now_known
             ON now_known.project_id = e.project_id AND now_known.asset_id = e.asset_id
            AND now_known.kind = e.detail->>'fact_kind' AND now_known.key = e.detail->>'key'
         WHERE e.project_id = $1 AND e.id = ANY($2) AND e.kind IN ('fact_new', 'fact_changed', 'fact_removed')",
    )
    .bind(project_id)
    .bind(event_ids)
    .fetch_all(pool)
    .await?)
}

#[derive(Debug, Clone, sqlx::FromRow)]
pub struct AttackPathRow {
    pub finding_id: i64,
    pub rule_id: String,
    pub title: String,
    pub why_it_matters: String,
    pub remediation: String,
    pub severity: i16,
    pub status: String,
    pub asset_id: i64,
    pub asset_value: String,
    pub node_count: i32,
    pub edge_count: i32,
    pub contributing_finding_ids: Vec<i64>,
    pub evaluated_at: String,
}

/// Attack paths in finding id order after `after_finding_id`. `unresolved_only` keeps open and regressed ones.
pub async fn attack_paths_page(
    pool: &PgPool,
    project_id: i64,
    unresolved_only: bool,
    after_finding_id: i64,
    limit: i64,
) -> Result<Vec<AttackPathRow>, DbError> {
    Ok(sqlx::query_as(
        "SELECT p.finding_id, p.rule_id, d.title, d.why_it_matters, d.remediation, f.severity, f.status,
                a.id AS asset_id, a.value AS asset_value,
                cardinality(p.node_ids) AS node_count, cardinality(p.edge_ids) AS edge_count,
                p.contributing_finding_ids, p.evaluated_at::text AS evaluated_at
         FROM attack_paths p
         JOIN findings f ON f.project_id = p.project_id AND f.id = p.finding_id
         JOIN assets a ON a.project_id = f.project_id AND a.id = f.asset_id
         JOIN finding_definitions d ON d.id = f.definition_id
         WHERE p.project_id = $1 AND p.finding_id > $2
           AND (NOT $3 OR f.status IN ('open', 'regressed'))
         ORDER BY p.finding_id LIMIT $4",
    )
    .bind(project_id)
    .bind(after_finding_id)
    .bind(unresolved_only)
    .bind(clamp(limit))
    .fetch_all(pool)
    .await?)
}

#[derive(Debug, Clone, sqlx::FromRow)]
pub struct SightingPageRow {
    pub id: i64,
    pub root: String,
    pub names: Vec<String>,
    pub other_names: i32,
    pub wildcard: bool,
    pub issuer: Option<String>,
    pub not_after: Option<String>,
    pub first_seen_at: String,
}

/// Certificate Transparency sightings, newest first, below `before_id` (`i64::MAX` for the first page).
pub async fn sightings_page(
    pool: &PgPool,
    project_id: i64,
    before_id: i64,
    limit: i64,
) -> Result<Vec<SightingPageRow>, DbError> {
    Ok(sqlx::query_as(
        "SELECT c.id, a.value AS root, c.names, c.other_names, c.wildcard, c.issuer,
                c.not_after::text AS not_after, c.first_seen_at::text AS first_seen_at
         FROM cert_sightings c JOIN assets a ON a.project_id = c.project_id AND a.id = c.asset_id
         WHERE c.project_id = $1 AND c.id < $2 ORDER BY c.id DESC LIMIT $3",
    )
    .bind(project_id)
    .bind(before_id)
    .bind(clamp(limit))
    .fetch_all(pool)
    .await?)
}

#[derive(Debug, Clone, sqlx::FromRow)]
pub struct AssetHit {
    pub id: i64,
    pub kind: String,
    pub value: String,
    pub scope_tier: String,
    /// The address that matched, when the asset's own value did not. Only [`search_assets`] fills it.
    #[sqlx(default)]
    pub address: Option<String>,
}

/// Whether the text can be part of an IP address, so that a search for a name does not read the facts.
fn is_address_part(term: &str) -> bool {
    term.contains(['.', ':'])
        && term
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() || matches!(byte, b'.' | b':'))
}

/// Assets whose value contains `term` (case-insensitive, matched literally), by id, and after them the ones that
/// resolve to or were scanned on an address that contains it.
pub async fn search_assets(
    pool: &PgPool,
    project_id: i64,
    term: &str,
    limit: i64,
) -> Result<Vec<AssetHit>, DbError> {
    Ok(sqlx::query_as(
        "SELECT a.id, a.kind, a.value, a.scope_tier, seen.address
         FROM assets a
         LEFT JOIN LATERAL (
             SELECT t.address FROM asset_facts f
             CROSS JOIN LATERAL (VALUES (f.value -> 'addresses'), (f.value -> 'a'), (f.value -> 'aaaa'),
                                        (jsonb_build_array(f.value -> 'address'))) AS l (list)
             CROSS JOIN LATERAL jsonb_array_elements_text(
                 CASE WHEN jsonb_typeof(l.list) = 'array' THEN l.list ELSE '[]' END) AS t (address)
             WHERE $4 AND f.project_id = a.project_id AND f.asset_id = a.id
               AND ((f.kind = 'dns' AND f.key IN ('resolution', 'addresses')) OR f.kind = 'ports')
               AND t.address ILIKE '%' || $2 || '%' ESCAPE '\\'
               AND a.value NOT ILIKE '%' || $2 || '%' ESCAPE '\\'
             ORDER BY t.address LIMIT 1
         ) seen ON true
         WHERE a.project_id = $1
           AND (a.value ILIKE '%' || $2 || '%' ESCAPE '\\' OR seen.address IS NOT NULL)
         ORDER BY seen.address IS NOT NULL, a.id LIMIT $3",
    )
    .bind(project_id)
    .bind(escape_like(term))
    .bind(clamp(limit))
    .bind(is_address_part(term))
    .fetch_all(pool)
    .await?)
}

#[derive(Debug, Clone, sqlx::FromRow)]
pub struct FindingHit {
    pub id: i64,
    pub asset_id: i64,
    pub asset_value: String,
    pub title: String,
    pub severity: i16,
    pub status: String,
}

/// Findings whose definition title contains `term`, most severe first.
pub async fn search_findings(
    pool: &PgPool,
    project_id: i64,
    term: &str,
    limit: i64,
) -> Result<Vec<FindingHit>, DbError> {
    Ok(sqlx::query_as(
        "SELECT f.id, f.asset_id, a.value AS asset_value, d.title, f.severity, f.status
         FROM findings f
         JOIN assets a ON a.project_id = f.project_id AND a.id = f.asset_id
         JOIN finding_definitions d ON d.id = f.definition_id
         WHERE f.project_id = $1 AND d.title ILIKE '%' || $2 || '%' ESCAPE '\\'
         ORDER BY f.severity DESC, f.id LIMIT $3",
    )
    .bind(project_id)
    .bind(escape_like(term))
    .bind(clamp(limit))
    .fetch_all(pool)
    .await?)
}

#[derive(Debug, Clone, sqlx::FromRow)]
pub struct FindingChange {
    pub id: i64,
    pub asset_value: String,
    pub title: String,
    pub severity: i16,
    /// `new` (first seen since the time) or `regressed` (reopened and seen since).
    pub change: String,
    pub first_seen: String,
    pub last_seen: String,
}

/// Unresolved findings first seen since `since`, and regressed ones seen since then, most severe first.
pub async fn findings_changed_since(
    pool: &PgPool,
    project_id: i64,
    since: &str,
    limit: i64,
) -> Result<Vec<FindingChange>, DbError> {
    let sql = format!(
        "SELECT f.id, a.value AS asset_value, d.title, f.severity,
                CASE WHEN f.first_seen >= $2::timestamptz THEN 'new' ELSE 'regressed' END AS change,
                f.first_seen::text AS first_seen, f.last_seen::text AS last_seen
         FROM findings f
         JOIN assets a ON a.project_id = f.project_id AND a.id = f.asset_id
         JOIN finding_definitions d ON d.id = f.definition_id
         {lateral}
         WHERE f.project_id = $1 AND f.status IN ('open', 'regressed') AND active_waiver.kind IS NULL
           AND (f.first_seen >= $2::timestamptz
                OR (f.status = 'regressed' AND f.last_seen >= $2::timestamptz))
         ORDER BY f.severity DESC, f.id LIMIT $3",
        lateral = waiver_lateral("now()")
    );
    Ok(sqlx::query_as(sqlx::AssertSqlSafe(sql))
        .bind(project_id)
        .bind(since)
        .bind(clamp(limit))
        .fetch_all(pool)
        .await?)
}

/// Finding counts by stored status.
pub async fn status_counts(pool: &PgPool, project_id: i64) -> Result<Vec<(String, i64)>, DbError> {
    Ok(sqlx::query_as(
        "SELECT status, count(*) FROM findings WHERE project_id = $1 GROUP BY status ORDER BY status",
    )
    .bind(project_id)
    .fetch_all(pool)
    .await?)
}

/// Candidate assets that wait for a person's decision: how many, and the first few.
pub async fn assets_needing_review(
    pool: &PgPool,
    project_id: i64,
    limit: i64,
) -> Result<(i64, Vec<AssetHit>), DbError> {
    let total = sqlx::query_scalar(
        "SELECT count(*) FROM assets WHERE project_id = $1 AND scope_tier = 'candidate' AND state = 'active'",
    )
    .bind(project_id)
    .fetch_one(pool)
    .await?;
    let rows = sqlx::query_as(
        "SELECT id, kind, value, scope_tier FROM assets
         WHERE project_id = $1 AND scope_tier = 'candidate' AND state = 'active' ORDER BY id LIMIT $2",
    )
    .bind(project_id)
    .bind(clamp(limit))
    .fetch_all(pool)
    .await?;
    Ok((total, rows))
}

#[derive(Debug, Clone, sqlx::FromRow)]
pub struct ScanCoverage {
    pub active_assets: i64,
    pub scannable_roots: i64,
    pub assets_due_for_scan: i64,
    pub runs_in_flight: i64,
    pub last_run_at: Option<String>,
    pub last_successful_run_at: Option<String>,
}

pub async fn scan_coverage(pool: &PgPool, project_id: i64) -> Result<ScanCoverage, DbError> {
    Ok(sqlx::query_as(
        "SELECT
            (SELECT count(*) FROM assets WHERE project_id = $1 AND state = 'active'
                AND scope_tier IN ('owned_root', 'owned_host')) AS active_assets,
            (SELECT count(*) FROM assets WHERE project_id = $1 AND kind = 'root_domain'
                AND scope_tier = 'owned_root' AND state = 'active') AS scannable_roots,
            (SELECT count(*) FROM assets WHERE project_id = $1 AND state = 'active' AND active_authorized
                AND cadence_tier <> 'off' AND next_scan_at IS NOT NULL AND next_scan_at < now()) AS assets_due_for_scan,
            (SELECT count(*) FROM scan_runs WHERE project_id = $1
                AND status IN ('queued', 'running', 'cancelling')) AS runs_in_flight,
            (SELECT max(created_at)::text FROM scan_runs WHERE project_id = $1) AS last_run_at,
            (SELECT max(finished_at)::text FROM scan_runs WHERE project_id = $1
                AND status IN ('succeeded', 'partial')) AS last_successful_run_at",
    )
    .bind(project_id)
    .fetch_one(pool)
    .await?)
}

#[derive(Debug, Clone, sqlx::FromRow)]
pub struct Neighbour {
    /// `out` when the asset is the source of the edge, `in` when it is the target.
    pub direction: String,
    pub edge_kind: String,
    pub confidence: f32,
    pub node_kind: String,
    pub asset_id: Option<i64>,
    /// The neighbour's asset value, or its technology or external value.
    pub label: Option<String>,
}

/// Active graph edges touching the asset's node, strongest first.
pub async fn asset_neighbours(
    pool: &PgPool,
    project_id: i64,
    asset_id: i64,
    limit: i64,
) -> Result<Vec<Neighbour>, DbError> {
    Ok(sqlx::query_as(
        "WITH me AS (SELECT id FROM graph_nodes WHERE project_id = $1 AND kind = 'asset' AND asset_id = $2)
         SELECT CASE WHEN e.src_node_id = me.id THEN 'out' ELSE 'in' END AS direction,
                e.kind AS edge_kind, e.confidence, n.kind AS node_kind, n.asset_id,
                COALESCE(a.value, n.value) AS label
         FROM me
         JOIN graph_edges e ON e.project_id = $1 AND e.state = 'active'
                           AND (e.src_node_id = me.id OR e.dst_node_id = me.id)
         JOIN graph_nodes n ON n.project_id = e.project_id
                           AND n.id = CASE WHEN e.src_node_id = me.id THEN e.dst_node_id ELSE e.src_node_id END
         LEFT JOIN assets a ON a.project_id = n.project_id AND a.id = n.asset_id
         ORDER BY e.confidence DESC, e.id LIMIT $3",
    )
    .bind(project_id)
    .bind(asset_id)
    .bind(clamp(limit))
    .fetch_all(pool)
    .await?)
}

/// Open findings of one asset (waivers applied), most severe first.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct AssetFinding {
    pub id: i64,
    pub title: String,
    pub severity: i16,
    pub status: String,
    pub location: String,
    pub source: String,
}

pub async fn asset_findings(
    pool: &PgPool,
    project_id: i64,
    asset_id: i64,
    limit: i64,
) -> Result<Vec<AssetFinding>, DbError> {
    Ok(sqlx::query_as(
        "SELECT f.id, d.title, f.severity, f.status, f.location, d.source
         FROM findings f JOIN finding_definitions d ON d.id = f.definition_id
         WHERE f.project_id = $1 AND f.asset_id = $2 AND f.status IN ('open', 'regressed')
         ORDER BY f.severity DESC, f.id LIMIT $3",
    )
    .bind(project_id)
    .bind(asset_id)
    .bind(clamp(limit))
    .fetch_all(pool)
    .await?)
}

/// The distinct event kinds the project has produced, for the filter of the change list.
pub async fn known_event_kinds(pool: &PgPool, project_id: i64) -> Result<Vec<String>, DbError> {
    Ok(sqlx::query_scalar(
        "SELECT DISTINCT kind FROM change_events WHERE project_id = $1 ORDER BY kind LIMIT 100",
    )
    .bind(project_id)
    .fetch_all(pool)
    .await?)
}
