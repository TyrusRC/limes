//! Findings repository. Every function takes the project id and filters on it; the composite foreign keys make the
//! database refuse a row that points at another project's asset or finding.
//!
//! Functions that take a `&mut PgConnection` are meant to run inside the caller's transaction (ingestion writes
//! findings, sightings, closures and coverage together).

use crate::{DbError, briefing::escape_like, record_audit_event_with_detail, remediation_rules};
use limes_core::finding::{
    self, Category, Confidence, CoverageStatus, Severity, Source, Status, WaiverKind,
};
use limes_scoring as scoring;
use serde_json::{Value, json};
use sqlx::{PgConnection, PgPool};
use std::collections::BTreeMap;

/// Largest page a caller may ask for.
pub const MAX_PAGE_SIZE: i64 = 200;
const MAX_JUSTIFICATION_LEN: usize = 2000;

/// Active waivers covering the finding `f`, strongest first, at the instant `{now}` (a SQL expression chosen in
/// this file, never caller text). A waiver covers a finding of its definition when it names that finding, is
/// definition-wide (assets added later included) or lists the finding's asset.
const WAIVER_LATERAL: &str = "LEFT JOIN LATERAL (
        SELECT w.kind, w.expires_at FROM waivers w
        WHERE w.project_id = f.project_id AND w.definition_id = f.definition_id
          AND w.revoked_at IS NULL AND w.approved_at IS NOT NULL
          AND (w.expires_at IS NULL OR w.expires_at > {now})
          AND (w.scope = 'definition_all_assets'
               OR (w.scope = 'finding' AND w.finding_id = f.id)
               OR (w.scope = 'definition_selected_assets' AND EXISTS (
                      SELECT 1 FROM waiver_assets wa WHERE wa.waiver_id = w.id AND wa.asset_id = f.asset_id)))
        ORDER BY (w.kind = 'false_positive') DESC, w.expires_at DESC NULLS FIRST
        LIMIT 1
    ) active_waiver ON true";

pub(crate) fn waiver_lateral(now_expression: &str) -> String {
    WAIVER_LATERAL.replace("{now}", now_expression)
}

#[derive(Debug, Clone)]
pub struct NewDefinition<'a> {
    pub id: &'a str,
    pub source: Source,
    pub category: Category,
    pub labels: &'a [String],
    pub title: &'a str,
    pub description: &'a str,
    pub why_it_matters: &'a str,
    pub remediation: &'a str,
    pub default_severity: Severity,
    pub scored: bool,
    pub provisional: bool,
    pub informational: bool,
    pub cwe: &'a [String],
    pub cve: &'a [String],
    pub version: i32,
}

/// Creates a definition or refreshes it from a newer or equal `version`; an older version never overwrites.
pub async fn upsert_definition(
    connection: &mut PgConnection,
    definition: &NewDefinition<'_>,
) -> Result<(), DbError> {
    sqlx::query(
        "INSERT INTO finding_definitions
            (id, source, category, labels, title, description, why_it_matters, remediation, default_severity,
             scored, provisional, informational, cwe, cve, version)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15)
         ON CONFLICT (id) DO UPDATE SET
            source = excluded.source, category = excluded.category, labels = excluded.labels,
            title = excluded.title, description = excluded.description,
            why_it_matters = excluded.why_it_matters, remediation = excluded.remediation,
            default_severity = excluded.default_severity, scored = excluded.scored,
            provisional = excluded.provisional, informational = excluded.informational,
            cwe = excluded.cwe, cve = excluded.cve, version = excluded.version
         WHERE finding_definitions.version <= excluded.version",
    )
    .bind(definition.id)
    .bind(definition.source.as_str())
    .bind(definition.category.as_str())
    .bind(definition.labels)
    .bind(definition.title)
    .bind(definition.description)
    .bind(definition.why_it_matters)
    .bind(definition.remediation)
    .bind(definition.default_severity.as_i16())
    .bind(definition.scored)
    .bind(definition.provisional)
    .bind(definition.informational)
    .bind(definition.cwe)
    .bind(definition.cve)
    .bind(definition.version)
    .execute(connection)
    .await?;
    Ok(())
}

/// Creates the definition when it does not exist yet and leaves an existing one untouched. For definitions that
/// several scanners report (`cve:` ids): whichever reports first names the definition and later reports from another
/// source never flip its `source`.
pub async fn insert_definition_if_absent(
    connection: &mut PgConnection,
    definition: &NewDefinition<'_>,
) -> Result<(), DbError> {
    sqlx::query(
        "INSERT INTO finding_definitions
            (id, source, category, labels, title, description, why_it_matters, remediation, default_severity,
             scored, provisional, informational, cwe, cve, version)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15)
         ON CONFLICT (id) DO NOTHING",
    )
    .bind(definition.id)
    .bind(definition.source.as_str())
    .bind(definition.category.as_str())
    .bind(definition.labels)
    .bind(definition.title)
    .bind(definition.description)
    .bind(definition.why_it_matters)
    .bind(definition.remediation)
    .bind(definition.default_severity.as_i16())
    .bind(definition.scored)
    .bind(definition.provisional)
    .bind(definition.informational)
    .bind(definition.cwe)
    .bind(definition.cve)
    .bind(definition.version)
    .execute(connection)
    .await?;
    Ok(())
}

/// One observation of an issue. `location` must already be normalised (`limes_core::finding`).
#[derive(Debug, Clone)]
pub struct Observation<'a> {
    pub asset_id: i64,
    pub definition_id: &'a str,
    pub location: &'a str,
    pub severity: Severity,
    pub confidence: Confidence,
    pub evidence: &'a Value,
    pub run_id: Option<i64>,
}

/// What recording an observation did to the finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FindingChange {
    New,
    Seen,
    Regressed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RecordedFinding {
    pub id: i64,
    pub change: FindingChange,
    pub fingerprint: [u8; 32],
}

/// Inserts the finding or refreshes it. A finding in `fixed` that is seen again becomes `regressed` with
/// `reopened_count + 1` and its `first_seen` resets; `waived` and `false_positive` keep their status. The asset
/// must belong to the project, otherwise `DbError::Invalid`.
///
/// Does not group the finding: before committing, and after the last finding write of the transaction, the caller
/// passes every `New` and `Regressed` id to [`remediation_rules::apply_rules`].
pub async fn record_finding(
    connection: &mut PgConnection,
    project_id: i64,
    observation: &Observation<'_>,
) -> Result<RecordedFinding, DbError> {
    record_keyed_finding(connection, project_id, observation, observation.location).await
}

/// [`record_finding`] for a scanner that identifies its findings itself: `key` takes the place of the location in the
/// finding's identity, and the stored location follows what the scanner reported last.
pub async fn record_keyed_finding(
    connection: &mut PgConnection,
    project_id: i64,
    observation: &Observation<'_>,
    key: &str,
) -> Result<RecordedFinding, DbError> {
    let fingerprint = finding::fingerprint(observation.asset_id, observation.definition_id, key);
    // Read the current status under a row lock first: inside the upsert statement itself the old row is not
    // reliably visible after the update.
    let prior_status: Option<String> = sqlx::query_scalar(
        "SELECT status FROM findings WHERE project_id = $1 AND fingerprint = $2 FOR UPDATE",
    )
    .bind(project_id)
    .bind(fingerprint.as_slice())
    .fetch_optional(&mut *connection)
    .await?;
    let row: Option<(i64, bool)> = sqlx::query_as(
        "INSERT INTO findings (project_id, asset_id, definition_id, location, fingerprint, severity, confidence,
                               evidence, last_run_id)
         SELECT a.project_id, a.id, $3, $5, $4, $6, $7, $8, $9
         FROM assets a WHERE a.project_id = $1 AND a.id = $2
         ON CONFLICT (project_id, fingerprint) DO UPDATE SET
            status = CASE WHEN findings.status = 'fixed' THEN 'regressed' ELSE findings.status END,
            reopened_count = findings.reopened_count + (findings.status = 'fixed')::int,
            first_seen = CASE WHEN findings.status = 'fixed' THEN now() ELSE findings.first_seen END,
            fixed_at = CASE WHEN findings.status = 'fixed' THEN NULL ELSE findings.fixed_at END,
            last_seen = now(), severity = excluded.severity, confidence = excluded.confidence,
            evidence = excluded.evidence, last_run_id = excluded.last_run_id, location = excluded.location
         RETURNING id, (xmax = 0)",
    )
    .bind(project_id)
    .bind(observation.asset_id)
    .bind(observation.definition_id)
    .bind(fingerprint.as_slice())
    .bind(observation.location)
    .bind(observation.severity.as_i16())
    .bind(observation.confidence.as_str())
    .bind(observation.evidence)
    .bind(observation.run_id)
    .fetch_optional(&mut *connection)
    .await?;
    let (id, inserted) = row.ok_or(DbError::Invalid)?;
    let change = match (inserted, prior_status.as_deref()) {
        (true, _) => FindingChange::New,
        (false, Some("fixed")) => FindingChange::Regressed,
        (false, _) => FindingChange::Seen,
    };
    let event_kind = match change {
        FindingChange::New => Some("finding.new"),
        FindingChange::Regressed => Some("finding.regressed"),
        FindingChange::Seen => None,
    };
    if let Some(event_kind) = event_kind {
        // The title is the definition title and the asset value only: alert payloads never carry evidence.
        sqlx::query(
            "INSERT INTO change_events (project_id, kind, asset_id, finding_id, severity, title)
             SELECT f.project_id, $3, f.asset_id, f.id, f.severity, left(d.title || ' on ' || a.value, 300)
             FROM findings f
             JOIN finding_definitions d ON d.id = f.definition_id
             JOIN assets a ON a.project_id = f.project_id AND a.id = f.asset_id
             WHERE f.project_id = $1 AND f.id = $2",
        )
        .bind(project_id)
        .bind(id)
        .bind(event_kind)
        .execute(&mut *connection)
        .await?;
    }
    Ok(RecordedFinding {
        id,
        change,
        fingerprint,
    })
}

/// Writes one `change_events` row per finding in `finding_ids`, of `kind`, for a lifecycle transition that already
/// happened to the stored row (a decision or a proven fix). Mirrors the insert [`record_keyed_finding`] does for
/// `finding.new` and `finding.regressed`, generalised to a list of ids so bulk transitions write one event each in a
/// single statement. No-op for an empty list.
pub(crate) async fn record_finding_events(
    connection: &mut PgConnection,
    project_id: i64,
    kind: &str,
    finding_ids: &[i64],
) -> Result<(), DbError> {
    if finding_ids.is_empty() {
        return Ok(());
    }
    sqlx::query(
        // Alert messages and the changes feed show this title, so a manual finding says so in it.
        "INSERT INTO change_events (project_id, kind, asset_id, finding_id, severity, title)
         SELECT f.project_id, $3, f.asset_id, f.id, f.severity,
                left(CASE WHEN d.source = 'manual' THEN 'Manual: ' ELSE '' END || d.title || ' on ' || a.value, 300)
         FROM findings f
         JOIN finding_definitions d ON d.id = f.definition_id
         JOIN assets a ON a.project_id = f.project_id AND a.id = f.asset_id
         WHERE f.project_id = $1 AND f.id = ANY($2)",
    )
    .bind(project_id)
    .bind(finding_ids)
    .bind(kind)
    .execute(connection)
    .await?;
    Ok(())
}

/// The lifecycle events of one finding, oldest first: when it was first seen, came back, was fixed, waived or
/// reopened. Read from `change_events`, the same table the alerting feed and the dashboard's "last 7 days" use.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct FindingEvent {
    pub kind: String,
    pub created_at: String,
}

pub async fn finding_timeline(
    pool: &PgPool,
    project_id: i64,
    finding_id: i64,
) -> Result<Vec<FindingEvent>, DbError> {
    Ok(sqlx::query_as(
        "SELECT kind, created_at::text AS created_at FROM change_events
         WHERE project_id = $1 AND finding_id = $2 AND kind LIKE 'finding.%'
         ORDER BY id",
    )
    .bind(project_id)
    .bind(finding_id)
    .fetch_all(pool)
    .await?)
}

/// The stored evidence of the finding with this fingerprint, for merging in what another tool reports.
pub async fn evidence_by_fingerprint(
    connection: &mut PgConnection,
    project_id: i64,
    fingerprint: &[u8; 32],
) -> Result<Option<Value>, DbError> {
    Ok(sqlx::query_scalar(
        "SELECT evidence FROM findings WHERE project_id = $1 AND fingerprint = $2",
    )
    .bind(project_id)
    .bind(fingerprint.as_slice())
    .fetch_optional(connection)
    .await?)
}

/// A finding stored before its scanner had an identity of its own (`evidence.fingerprint`).
#[derive(Debug, Clone, PartialEq, Eq, sqlx::FromRow)]
pub struct UnkeyedFinding {
    pub id: i64,
    pub definition_id: String,
    pub location: String,
    pub is_open: bool,
    /// What the scanner called it, and what it saw.
    pub title: String,
    pub evidence: String,
}

/// The findings of an asset from `source` that carry no scanner identity yet, open ones first, then oldest first.
/// Shared `cve:` findings are left out: a CVE at a port is its own identity.
pub async fn unkeyed_findings(
    connection: &mut PgConnection,
    project_id: i64,
    asset_id: i64,
    source: Source,
) -> Result<Vec<UnkeyedFinding>, DbError> {
    Ok(sqlx::query_as(
        "SELECT f.id, f.definition_id, f.location, f.status IN ('open', 'regressed') AS is_open,
                COALESCE(f.evidence ->> 'title', '') AS title, COALESCE(f.evidence ->> 'evidence', '') AS evidence
         FROM findings f JOIN finding_definitions d ON d.id = f.definition_id
         WHERE f.project_id = $1 AND f.asset_id = $2 AND d.source = $3 AND d.id NOT LIKE 'cve:%'
           AND NOT (f.evidence ? 'fingerprint')
         ORDER BY is_open DESC, f.first_seen, f.id
         FOR UPDATE OF f",
    )
    .bind(project_id)
    .bind(asset_id)
    .bind(source.as_str())
    .fetch_all(connection)
    .await?)
}

/// Gives a stored finding the identity its scanner now reports for it, so its history, notes, requests and waivers go
/// on. An active waiver of its old definition keeps covering this finding, but not others of the new definition, which
/// can be broader. The definition must exist and no finding may have the new identity yet.
pub async fn rekey_finding(
    connection: &mut PgConnection,
    project_id: i64,
    finding_id: i64,
    asset_id: i64,
    definition_id: &str,
    key: &str,
) -> Result<(), DbError> {
    sqlx::query(
        "INSERT INTO waivers (project_id, kind, scope, definition_id, finding_id, justification, requested_by,
                              approver_id, approved_at, expires_at, created_at)
         SELECT w.project_id, w.kind, 'finding', $3, f.id, w.justification, w.requested_by, w.approver_id,
                w.approved_at, w.expires_at, w.created_at
         FROM findings f JOIN waivers w ON w.project_id = f.project_id AND w.definition_id = f.definition_id
         WHERE f.project_id = $1 AND f.id = $2 AND f.definition_id <> $3 AND w.revoked_at IS NULL
           AND (w.expires_at IS NULL OR w.expires_at > now())
           AND (w.scope = 'definition_all_assets'
                OR (w.scope = 'definition_selected_assets' AND EXISTS (
                       SELECT 1 FROM waiver_assets wa WHERE wa.waiver_id = w.id AND wa.asset_id = f.asset_id)))",
    )
    .bind(project_id)
    .bind(finding_id)
    .bind(definition_id)
    .execute(&mut *connection)
    .await?;
    sqlx::query("UPDATE waivers SET definition_id = $3 WHERE project_id = $1 AND finding_id = $2")
        .bind(project_id)
        .bind(finding_id)
        .bind(definition_id)
        .execute(&mut *connection)
        .await?;
    let fingerprint = finding::fingerprint(asset_id, definition_id, key);
    let updated = sqlx::query(
        "UPDATE findings SET definition_id = $4, fingerprint = $5
         WHERE project_id = $1 AND id = $2 AND asset_id = $3",
    )
    .bind(project_id)
    .bind(finding_id)
    .bind(asset_id)
    .bind(definition_id)
    .bind(fingerprint.as_slice())
    .execute(connection)
    .await?;
    if updated.rows_affected() == 0 {
        return Err(DbError::Invalid);
    }
    Ok(())
}

/// Drops stored findings that the scanner now reports as part of another one. One that people worked on is closed
/// instead of deleted, so their notes, waivers and requests stay.
pub async fn drop_merged_findings(
    connection: &mut PgConnection,
    project_id: i64,
    finding_ids: &[i64],
) -> Result<(), DbError> {
    if finding_ids.is_empty() {
        return Ok(());
    }
    sqlx::query(
        "DELETE FROM findings f WHERE f.project_id = $1 AND f.id = ANY($2)
           AND NOT EXISTS (SELECT 1 FROM waivers w WHERE w.finding_id = f.id)
           AND NOT EXISTS (SELECT 1 FROM notes n WHERE n.finding_id = f.id)
           AND NOT EXISTS (SELECT 1 FROM remediation_items r WHERE r.finding_id = f.id)",
    )
    .bind(project_id)
    .bind(finding_ids)
    .execute(&mut *connection)
    .await?;
    sqlx::query(
        "UPDATE findings SET status = 'fixed', fixed_at = now()
         WHERE project_id = $1 AND id = ANY($2) AND status IN ('open', 'regressed')",
    )
    .bind(project_id)
    .bind(finding_ids)
    .execute(connection)
    .await?;
    Ok(())
}

/// An open finding that a tool reported, with what is needed to tell whether a later scan looked for it again.
#[derive(Debug, Clone, PartialEq, Eq, sqlx::FromRow)]
pub struct OpenToolFinding {
    pub fingerprint: [u8; 32],
    pub definition_id: String,
    pub location: String,
    /// The id the tool gave it last; for nuclei, the template.
    pub report_id: Option<String>,
    /// The title the tool gave it last.
    pub report_title: Option<String>,
}

/// The open and regressed findings of an asset that `tool` attests: its own definitions and shared `cve:` ones.
pub async fn open_tool_findings(
    connection: &mut PgConnection,
    project_id: i64,
    asset_id: i64,
    tool: &str,
) -> Result<Vec<OpenToolFinding>, DbError> {
    Ok(sqlx::query_as(
        "SELECT f.fingerprint, f.definition_id, f.location,
                COALESCE(f.evidence #>> ARRAY['tools', $3, 'report', 'id'], f.evidence ->> 'id') AS report_id,
                COALESCE(f.evidence #>> ARRAY['tools', $3, 'report', 'title'], f.evidence ->> 'title') AS report_title
         FROM findings f JOIN finding_definitions d ON d.id = f.definition_id
         WHERE f.project_id = $1 AND f.asset_id = $2 AND f.status IN ('open', 'regressed')
           AND CASE WHEN d.id LIKE 'cve:%' THEN (f.evidence -> 'attested_by') ? $3 ELSE d.source = $3 END",
    )
    .bind(project_id)
    .bind(asset_id)
    .bind(tool)
    .fetch_all(connection)
    .await?)
}

/// Links a finding to a CVE (idempotent).
pub async fn record_finding_cve(
    connection: &mut PgConnection,
    project_id: i64,
    finding_id: i64,
    cve: &str,
) -> Result<(), DbError> {
    sqlx::query(
        "INSERT INTO finding_cves (project_id, finding_id, cve) VALUES ($1, $2, $3)
         ON CONFLICT (finding_id, cve) DO NOTHING",
    )
    .bind(project_id)
    .bind(finding_id)
    .bind(cve)
    .execute(connection)
    .await?;
    Ok(())
}

/// Merges what a scanner reported about a CVE into the global intelligence row. A scanner can only add: `kev` is
/// never cleared (a scan without the catalog cannot say "not exploited") and a missing score keeps the stored one.
pub async fn merge_cve_intel(
    connection: &mut PgConnection,
    cve: &str,
    cvss: Option<f32>,
    epss: Option<f32>,
    epss_percentile: Option<f32>,
    kev: bool,
) -> Result<(), DbError> {
    sqlx::query(
        "INSERT INTO cve_intel (cve, cvss, epss, epss_pct, kev) VALUES ($1, $2, $3, $4, $5)
         ON CONFLICT (cve) DO UPDATE SET
            cvss = COALESCE(excluded.cvss, cve_intel.cvss),
            epss = COALESCE(excluded.epss, cve_intel.epss),
            epss_pct = COALESCE(excluded.epss_pct, cve_intel.epss_pct),
            kev = cve_intel.kev OR excluded.kev,
            updated_at = now()",
    )
    .bind(cve)
    .bind(cvss)
    .bind(epss)
    .bind(epss_percentile)
    .bind(kev)
    .execute(connection)
    .await?;
    Ok(())
}

/// Notes that a finding of this project was seen again in a run. Idempotent per (finding, run); `false` when the
/// sighting already existed or the finding is not in this project.
pub async fn record_sighting(
    connection: &mut PgConnection,
    project_id: i64,
    finding_id: i64,
    run_id: i64,
) -> Result<bool, DbError> {
    let result = sqlx::query(
        "INSERT INTO finding_sightings (project_id, finding_id, run_id, evidence_hash)
         SELECT project_id, id, $3, sha256(convert_to(evidence::text, 'UTF8'))
         FROM findings WHERE project_id = $1 AND id = $2
         ON CONFLICT (finding_id, run_id) DO NOTHING",
    )
    .bind(project_id)
    .bind(finding_id)
    .bind(run_id)
    .execute(connection)
    .await?;
    Ok(result.rows_affected() > 0)
}

/// "Fixed only when proven": closes the open or regressed findings of an asset whose definition source is in
/// `covered_sources` and that this run did not see (neither by fingerprint nor by `last_run_id`).
///
/// The caller passes the sources of a stage that **succeeded**. A failed or partial stage passes an empty slice,
/// which closes nothing. Returns the number of findings closed.
pub async fn mark_fixed_if_covered(
    connection: &mut PgConnection,
    project_id: i64,
    asset_id: i64,
    covered_sources: &[Source],
    run_id: i64,
    seen_fingerprints: &[[u8; 32]],
) -> Result<u64, DbError> {
    if covered_sources.is_empty() {
        return Ok(0);
    }
    let sources: Vec<&str> = covered_sources
        .iter()
        .map(|source| source.as_str())
        .collect();
    let seen: Vec<&[u8]> = seen_fingerprints
        .iter()
        .map(|print| print.as_slice())
        .collect();
    let fixed: Vec<(i64,)> = sqlx::query_as(
        "UPDATE findings f SET status = 'fixed', fixed_at = now()
         FROM finding_definitions d
         WHERE f.project_id = $1 AND f.asset_id = $2 AND d.id = f.definition_id
           AND d.source = ANY($3) AND d.source <> 'manual' AND f.status IN ('open', 'regressed')
           AND d.id NOT LIKE 'cve:%'
           AND f.last_run_id IS DISTINCT FROM $4 AND NOT (f.fingerprint = ANY($5))
         RETURNING f.id",
    )
    .bind(project_id)
    .bind(asset_id)
    .bind(&sources)
    .bind(run_id)
    .bind(&seen)
    .fetch_all(&mut *connection)
    .await?;
    let ids: Vec<i64> = fixed.into_iter().map(|(id,)| id).collect();
    record_finding_events(connection, project_id, "finding.fixed", &ids).await?;
    Ok(ids.len() as u64)
}

/// "Fixed only when proven" for findings that several scanners can report (`cve:` definitions). Each finding lists the
/// tools that currently attest it in `evidence.attested_by`. A successful stage of `tool` that covered the asset
/// and did not see the finding withdraws that tool's attestation; the finding is closed only when no tool attests it
/// any more, so a vulnerability another scanner still reports does not flap. Returns the number of findings closed.
pub async fn withdraw_attestations(
    connection: &mut PgConnection,
    project_id: i64,
    asset_id: i64,
    tool: &str,
    seen_fingerprints: &[[u8; 32]],
) -> Result<u64, DbError> {
    let seen: Vec<&[u8]> = seen_fingerprints
        .iter()
        .map(|print| print.as_slice())
        .collect();
    let rows: Vec<(i64, bool)> = sqlx::query_as(
        "UPDATE findings f SET
            evidence = jsonb_set(
                jsonb_set(f.evidence, '{attested_by}', COALESCE(f.evidence -> 'attested_by', '[]'::jsonb) - $3::text),
                '{tools}', COALESCE(f.evidence -> 'tools', '{}'::jsonb) - $3::text),
            status = CASE WHEN (f.evidence -> 'attested_by') - $3::text = '[]'::jsonb THEN 'fixed' ELSE f.status END,
            fixed_at = CASE WHEN (f.evidence -> 'attested_by') - $3::text = '[]'::jsonb THEN now() ELSE f.fixed_at END
         FROM finding_definitions d
         WHERE f.project_id = $1 AND f.asset_id = $2 AND d.id = f.definition_id AND d.id LIKE 'cve:%'
           AND f.status IN ('open', 'regressed') AND (f.evidence -> 'attested_by') ? $3::text
           AND NOT (f.fingerprint = ANY($4))
         RETURNING f.id, ((f.evidence -> 'attested_by') - $3::text = '[]'::jsonb)",
    )
    .bind(project_id)
    .bind(asset_id)
    .bind(tool)
    .bind(&seen)
    .fetch_all(&mut *connection)
    .await?;
    let closed: Vec<i64> = rows
        .into_iter()
        .filter(|(_, closed)| *closed)
        .map(|(id, _)| id)
        .collect();
    record_finding_events(connection, project_id, "finding.fixed", &closed).await?;
    Ok(closed.len() as u64)
}

/// "Fixed only when proven", per category: closes the open or regressed findings of an asset whose definition is of
/// `source` and in one of the `assessed_categories`, and whose fingerprint is not in `seen_fingerprints`. A category
/// the evaluation could not assess closes nothing. The caller records the seen findings in the same transaction.
/// Page change findings are never closed here: they do not come from the facts (see [`crate::page_watch`]).
pub async fn mark_fixed_in_categories(
    connection: &mut PgConnection,
    project_id: i64,
    asset_id: i64,
    source: Source,
    assessed_categories: &[Category],
    seen_fingerprints: &[[u8; 32]],
) -> Result<u64, DbError> {
    if assessed_categories.is_empty() {
        return Ok(0);
    }
    let categories: Vec<&str> = assessed_categories
        .iter()
        .map(|category| category.as_str())
        .collect();
    let seen: Vec<&[u8]> = seen_fingerprints
        .iter()
        .map(|print| print.as_slice())
        .collect();
    let fixed: Vec<(i64,)> = sqlx::query_as(
        "UPDATE findings f SET status = 'fixed', fixed_at = now()
         FROM finding_definitions d
         WHERE f.project_id = $1 AND f.asset_id = $2 AND d.id = f.definition_id
           AND d.source = $3 AND d.source <> 'manual' AND d.category = ANY($4)
           AND f.status IN ('open', 'regressed')
           AND NOT (f.fingerprint = ANY($5)) AND d.id <> $6
         RETURNING f.id",
    )
    .bind(project_id)
    .bind(asset_id)
    .bind(source.as_str())
    .bind(&categories)
    .bind(&seen)
    .bind(limes_core::finding::PAGE_CHANGED_DEFINITION)
    .fetch_all(&mut *connection)
    .await?;
    let ids: Vec<i64> = fixed.into_iter().map(|(id,)| id).collect();
    record_finding_events(connection, project_id, "finding.fixed", &ids).await?;
    Ok(ids.len() as u64)
}

/// Records what a successful job established for one category of an asset. Run it in the same transaction as the
/// findings of that job. The asset must belong to the project, otherwise `DbError::Invalid`.
pub async fn upsert_coverage(
    connection: &mut PgConnection,
    project_id: i64,
    asset_id: i64,
    category: Category,
    status: CoverageStatus,
    job_id: Option<i64>,
) -> Result<(), DbError> {
    let result = sqlx::query(
        "INSERT INTO asset_category_coverage (project_id, asset_id, category, status, job_id)
         SELECT project_id, id, $3, $4, $5 FROM assets WHERE project_id = $1 AND id = $2
         ON CONFLICT (asset_id, category) DO UPDATE SET
            status = excluded.status, job_id = excluded.job_id, last_covered_at = now()",
    )
    .bind(project_id)
    .bind(asset_id)
    .bind(category.as_str())
    .bind(status.as_str())
    .bind(job_id)
    .execute(connection)
    .await?;
    if result.rows_affected() == 0 {
        return Err(DbError::Invalid);
    }
    Ok(())
}

/// What a waiver covers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WaiverScope {
    /// One finding.
    Finding(i64),
    /// A definition on every asset of the project, assets added later included.
    DefinitionAllAssets(String),
    /// A definition on the listed assets only.
    DefinitionSelectedAssets {
        definition_id: String,
        asset_ids: Vec<i64>,
    },
}

#[derive(Debug, Clone)]
pub struct NewWaiver<'a> {
    pub kind: WaiverKind,
    pub scope: WaiverScope,
    pub justification: &'a str,
    pub actor_id: i64,
    /// Unix seconds; must lie in the future. Waivers always expire.
    pub expires_at: i64,
}

/// Creates an approved waiver (the actor is requester and approver until an approval flow exists). Findings of the
/// project are "waived" by the computed query from then until expiry or revocation. Unknown findings, assets or
/// definitions, an empty or oversized justification and a past expiry are `DbError::Invalid`.
pub async fn create_waiver(
    pool: &PgPool,
    project_id: i64,
    waiver: &NewWaiver<'_>,
) -> Result<i64, DbError> {
    let justification = waiver.justification.trim();
    if justification.is_empty() || justification.chars().count() > MAX_JUSTIFICATION_LEN {
        return Err(DbError::Invalid);
    }
    let mut transaction = pool.begin().await?;
    let (scope, definition_id, finding_id, asset_ids): (&str, String, Option<i64>, &[i64]) =
        match &waiver.scope {
            WaiverScope::Finding(finding_id) => {
                let definition: Option<(String,)> = sqlx::query_as(
                    "SELECT definition_id FROM findings WHERE project_id = $1 AND id = $2",
                )
                .bind(project_id)
                .bind(finding_id)
                .fetch_optional(&mut *transaction)
                .await?;
                let (definition_id,) = definition.ok_or(DbError::Invalid)?;
                ("finding", definition_id, Some(*finding_id), &[])
            }
            WaiverScope::DefinitionAllAssets(definition_id) => {
                ("definition_all_assets", definition_id.clone(), None, &[])
            }
            WaiverScope::DefinitionSelectedAssets {
                definition_id,
                asset_ids,
            } => (
                "definition_selected_assets",
                definition_id.clone(),
                None,
                asset_ids,
            ),
        };
    // A standing decision would silence every later replacement of the page: it is accepted instead
    // ([`crate::page_watch::accept`]).
    if definition_id == limes_core::finding::PAGE_CHANGED_DEFINITION {
        return Err(DbError::Invalid);
    }
    let (waiver_id,): (i64,) = sqlx::query_as(
        "INSERT INTO waivers (project_id, kind, scope, definition_id, finding_id, justification, requested_by,
                              approver_id, approved_at, expires_at)
         SELECT $1, $2, $3, $4, $5, $6, $7, $7, now(), to_timestamp($8) WHERE to_timestamp($8) > now()
         RETURNING id",
    )
    .bind(project_id)
    .bind(waiver.kind.as_str())
    .bind(scope)
    .bind(&definition_id)
    .bind(finding_id)
    .bind(justification)
    .bind(waiver.actor_id)
    .bind(waiver.expires_at as f64)
    .fetch_optional(&mut *transaction)
    .await?
    .ok_or(DbError::Invalid)?;
    if scope == "definition_selected_assets" {
        let mut distinct = asset_ids.to_vec();
        distinct.sort_unstable();
        distinct.dedup();
        let inserted = sqlx::query(
            "INSERT INTO waiver_assets (project_id, waiver_id, asset_id)
             SELECT project_id, $2, id FROM assets WHERE project_id = $1 AND id = ANY($3)",
        )
        .bind(project_id)
        .bind(waiver_id)
        .bind(&distinct)
        .execute(&mut *transaction)
        .await?
        .rows_affected();
        if distinct.is_empty() || inserted != distinct.len() as u64 {
            return Err(DbError::Invalid);
        }
    }
    // A decision about a whole definition names no one finding yet (and may cover findings not reported yet), so
    // only the single-finding scope writes a timeline event.
    if let Some(finding_id) = finding_id {
        record_finding_events(
            &mut transaction,
            project_id,
            waived_event_kind(waiver.kind),
            &[finding_id],
        )
        .await?;
    }
    transaction.commit().await?;
    Ok(waiver_id)
}

/// The `change_events` kind a waiver decision of this kind writes to a finding's timeline.
fn waived_event_kind(kind: WaiverKind) -> &'static str {
    match kind {
        WaiverKind::FalsePositive => "finding.false_positive",
        WaiverKind::AcceptedRisk => "finding.waived",
    }
}

/// What recording a claim did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClaimOutcome {
    Recorded,
    NotFound,
    /// The finding is not open or regressed, so there is nothing to claim fixed.
    NotOpen,
}

pub const FINDING_FIX_CLAIMED_ACTION: &str = "finding_fix_claimed";

/// Records that someone believes a finding is fixed. This **never** changes `findings.status`: the only thing that
/// closes a finding is a scan that no longer sees it (`mark_fixed_if_covered` and its siblings). Queue a re-check
/// (the existing `check`-mode scan, which goes through the same scope gate as any other active scan) after this;
/// only its result can prove the claim and close the finding.
pub async fn claim_fix(
    pool: &PgPool,
    project_id: i64,
    finding_id: i64,
    actor_id: i64,
    note: &str,
) -> Result<ClaimOutcome, DbError> {
    let note = note.trim();
    if note.is_empty() || note.chars().count() > crate::remediation::MAX_BODY_CHARS {
        return Err(DbError::Invalid);
    }
    let mut transaction = pool.begin().await?;
    let inserted = sqlx::query(
        "INSERT INTO finding_claims (project_id, finding_id, actor_id, note)
         SELECT $1, f.id, $3, $4 FROM findings f
         WHERE f.project_id = $1 AND f.id = $2 AND f.status IN ('open', 'regressed')
           AND f.definition_id NOT LIKE 'manual:%'",
    )
    .bind(project_id)
    .bind(finding_id)
    .bind(actor_id)
    .bind(note)
    .execute(&mut *transaction)
    .await?
    .rows_affected();
    if inserted == 0 {
        let exists: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM findings WHERE project_id = $1 AND id = $2)",
        )
        .bind(project_id)
        .bind(finding_id)
        .fetch_one(&mut *transaction)
        .await?;
        return Ok(if exists {
            ClaimOutcome::NotOpen
        } else {
            ClaimOutcome::NotFound
        });
    }
    record_finding_events(
        &mut transaction,
        project_id,
        "finding.fix_claimed",
        &[finding_id],
    )
    .await?;
    transaction.commit().await?;
    Ok(ClaimOutcome::Recorded)
}

/// The claims made of this finding, oldest first.
pub async fn list_claims(
    pool: &PgPool,
    project_id: i64,
    finding_id: i64,
) -> Result<Vec<crate::remediation::MessageRow>, DbError> {
    Ok(sqlx::query_as(
        "SELECT COALESCE(u.username::text, 'deleted user') AS author, c.note AS body,
                c.created_at::text AS created_at
         FROM finding_claims c LEFT JOIN users u ON u.id = c.actor_id
         WHERE c.project_id = $1 AND c.finding_id = $2 ORDER BY c.id",
    )
    .bind(project_id)
    .bind(finding_id)
    .fetch_all(pool)
    .await?)
}

/// The asset a `check`-mode re-scan should target to re-probe this finding: the asset itself when it is already a
/// scannable root or standalone host, otherwise the owned root domain it falls under. `None` when nothing here is
/// in scope for an active scan (a candidate asset, or one outside the owned estate) — the caller falls back to
/// the general scan picker, which refuses the same way [`crate::scans::ensure_can_start_run`] does.
pub async fn recheck_target(
    pool: &PgPool,
    project_id: i64,
    asset_id: i64,
) -> Result<Option<i64>, DbError> {
    Ok(sqlx::query_scalar(
        "SELECT CASE
            WHEN a.kind = 'root_domain' AND a.scope_tier = 'owned_root' THEN a.id
            WHEN a.kind = 'hostname' AND a.scope_tier = 'owned_host' THEN
                COALESCE(a.parent_id, (SELECT r.id FROM assets r
                    WHERE r.project_id = a.project_id AND r.kind = 'root_domain' AND r.scope_tier = 'owned_root'
                      AND right(a.value, length(r.value) + 1) = '.' || r.value
                    ORDER BY length(r.value) DESC LIMIT 1))
            WHEN a.kind = 'hostname' AND a.scope_tier = 'co_brand' AND a.active_authorized THEN a.id
            WHEN a.kind IN ('ip', 'cidr') AND a.scope_tier = 'owned_host' AND a.active_authorized THEN
                CASE WHEN a.derived_from_network THEN a.parent_id ELSE a.id END
         END
         FROM assets a WHERE a.project_id = $1 AND a.id = $2 AND a.state <> 'retired'",
    )
    .bind(project_id)
    .bind(asset_id)
    .fetch_optional(pool)
    .await?
    .flatten())
}

/// Most findings one bulk decision may cover.
pub const MAX_BULK_WAIVERS: usize = 200;
pub const FINDING_WAIVED_ACTION: &str = "finding_waived";

/// One decision about several findings.
#[derive(Debug, Clone)]
pub struct BulkWaiver<'a> {
    pub kind: WaiverKind,
    pub finding_ids: &'a [i64],
    pub justification: &'a str,
    pub actor_id: i64,
    /// Unix seconds; must lie in the future.
    pub expires_at: i64,
}

/// What a bulk decision did. It is all or nothing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BulkOutcome {
    /// Every finding got its own waiver, so each can be reopened alone.
    Waived(usize),
    /// This many of the findings are fixed or already covered by a decision; nothing was changed.
    NotOpen(usize),
}

/// Waives several open findings of one project with the same decision and records an audit event for each, in one
/// transaction. `Invalid`, and nothing changed, when the list is empty or too long, a finding is not in this
/// project, the justification is empty or too long, or the expiry has passed.
pub async fn waive_findings(
    pool: &PgPool,
    project_id: i64,
    waiver: &BulkWaiver<'_>,
) -> Result<BulkOutcome, DbError> {
    let justification = waiver.justification.trim();
    if justification.is_empty() || justification.chars().count() > MAX_JUSTIFICATION_LEN {
        return Err(DbError::Invalid);
    }
    let mut ids = waiver.finding_ids.to_vec();
    ids.sort_unstable();
    ids.dedup();
    if ids.is_empty() || ids.len() > MAX_BULK_WAIVERS {
        return Err(DbError::Invalid);
    }
    let mut transaction = pool.begin().await?;
    let is_future: bool = sqlx::query_scalar("SELECT to_timestamp($1) > now()")
        .bind(waiver.expires_at as f64)
        .fetch_one(&mut *transaction)
        .await?;
    if !is_future {
        return Err(DbError::Invalid);
    }
    // The lock makes a second decision about the same findings wait, and then see this one.
    let locked: Vec<i64> = sqlx::query_scalar(
        "SELECT id FROM findings WHERE project_id = $1 AND id = ANY($2) ORDER BY id FOR UPDATE",
    )
    .bind(project_id)
    .bind(&ids)
    .fetch_all(&mut *transaction)
    .await?;
    if locked.len() != ids.len() {
        return Err(DbError::Invalid);
    }
    let sql = format!(
        "INSERT INTO waivers (project_id, kind, scope, definition_id, finding_id, justification, requested_by,
                              approver_id, approved_at, expires_at)
         SELECT f.project_id, $3, 'finding', f.definition_id, f.id, $4, $5, $5, now(), to_timestamp($6)
         FROM findings f {lateral}
         WHERE f.project_id = $1 AND f.id = ANY($2) AND f.status IN ('open', 'regressed')
           AND active_waiver.kind IS NULL",
        lateral = waiver_lateral("now()")
    );
    let waived = sqlx::query(sqlx::AssertSqlSafe(sql))
        .bind(project_id)
        .bind(&ids)
        .bind(waiver.kind.as_str())
        .bind(justification)
        .bind(waiver.actor_id)
        .bind(waiver.expires_at as f64)
        .execute(&mut *transaction)
        .await?
        .rows_affected() as usize;
    if waived != ids.len() {
        transaction.rollback().await?;
        return Ok(BulkOutcome::NotOpen(ids.len() - waived));
    }
    for id in &ids {
        record_audit_event_with_detail(
            &mut *transaction,
            Some(waiver.actor_id),
            Some(project_id),
            FINDING_WAIVED_ACTION,
            &format!("{id}:{}", waiver.kind.as_str()),
            &serde_json::json!({"kind": waiver.kind.as_str(), "justification": justification,
                                "expires_at_unix": waiver.expires_at}),
        )
        .await?;
    }
    record_finding_events(
        &mut transaction,
        project_id,
        waived_event_kind(waiver.kind),
        &ids,
    )
    .await?;
    transaction.commit().await?;
    Ok(BulkOutcome::Waived(waived))
}

/// Revokes a waiver of this project. `false` when it does not exist here or was already revoked.
pub async fn revoke_waiver(
    pool: &PgPool,
    project_id: i64,
    waiver_id: i64,
    actor_id: i64,
) -> Result<bool, DbError> {
    let mut transaction = pool.begin().await?;
    let revoked: Option<(String, bool)> = sqlx::query_as(
        "UPDATE waivers SET revoked_at = now(), revoked_by = $3
         WHERE project_id = $1 AND id = $2 AND revoked_at IS NULL
         RETURNING definition_id, approved_at IS NOT NULL AND (expires_at IS NULL OR expires_at > now())",
    )
    .bind(project_id)
    .bind(waiver_id)
    .bind(actor_id)
    .fetch_optional(&mut *transaction)
    .await?;
    if let Some((definition_id, true)) = &revoked {
        // The findings the waiver covered are open again; rules group the ones no other waiver covers.
        let ids: Vec<i64> = sqlx::query_scalar(
            "SELECT f.id FROM findings f JOIN waivers w ON w.project_id = f.project_id AND w.id = $2
             WHERE f.project_id = $1 AND f.definition_id = $3 AND f.status IN ('open', 'regressed')
               AND (w.scope = 'definition_all_assets'
                    OR (w.scope = 'finding' AND w.finding_id = f.id)
                    OR (w.scope = 'definition_selected_assets' AND EXISTS (
                           SELECT 1 FROM waiver_assets wa WHERE wa.waiver_id = w.id AND wa.asset_id = f.asset_id)))
             ORDER BY f.id",
        )
        .bind(project_id)
        .bind(waiver_id)
        .bind(definition_id)
        .fetch_all(&mut *transaction)
        .await?;
        remediation_rules::apply_rules(&mut transaction, project_id, &ids).await?;
    }
    transaction.commit().await?;
    Ok(revoked.is_some())
}

#[derive(Debug, Clone, Default)]
pub struct FindingFilter {
    /// Matches the effective status: an open finding under an active waiver is `waived` (or `false_positive`).
    pub status: Option<Status>,
    pub min_severity: Option<Severity>,
    /// Exactly this severity.
    pub severity: Option<Severity>,
    pub asset_id: Option<i64>,
    /// Only findings of assets under this root domain or network.
    pub target_id: Option<i64>,
    /// Only findings of assets that belong to this subsidiary.
    pub subsidiary_id: Option<i64>,
    pub category: Option<Category>,
    pub definition_id: Option<String>,
    pub finding_id: Option<i64>,
    /// Only findings that are open or regressed after waivers (the ones that count as issues).
    pub unresolved_only: bool,
    pub source: Option<Source>,
    /// Text the asset's value contains, matched literally and without regard to case.
    pub asset_contains: Option<String>,
    /// Text found in the title, the location, the asset's value or a CVE id.
    pub text: Option<String>,
    /// Carries exactly this CVE.
    pub cve: Option<String>,
    /// Carries any CVE.
    pub has_cve: bool,
    /// Carries a CVE known to be exploited (CISA KEV).
    pub kev_only: bool,
    /// Carries a CVE with at least this EPSS (0 to 1).
    pub min_epss: Option<f32>,
    /// First seen within this many days.
    pub first_seen_within_days: Option<i32>,
    /// First seen more than this many days ago.
    pub older_than_days: Option<i32>,
    /// Open or regressed, and past its SLA due date. A waived or fixed finding is never overdue: its clock is
    /// paused (waived) or stopped (fixed), whatever its age.
    pub overdue_only: bool,
}

/// The order of a findings page. Every order ends with the id, so paging never skips or repeats a row.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum FindingSort {
    #[default]
    Severity,
    /// Known exploited first, then by EPSS.
    Exploitation,
    Cvss,
    Newest,
    Oldest,
    LastSeen,
}

impl FindingSort {
    /// The SQL of the sort key, highest first. Fixed text, never caller input.
    fn key(self) -> &'static str {
        match self {
            Self::Severity => "f.severity::float8",
            // EPSS is at most 1, so any known-exploited finding sorts above every other one.
            Self::Exploitation => {
                "(CASE WHEN intel.kev THEN 10 ELSE 0 END + COALESCE(intel.epss, -1))::float8"
            }
            Self::Cvss => "COALESCE(intel.cvss, -1)::float8",
            Self::Newest => "extract(epoch FROM f.first_seen)::float8",
            Self::Oldest => "-extract(epoch FROM f.first_seen)::float8",
            Self::LastSeen => "extract(epoch FROM f.last_seen)::float8",
        }
    }
}

/// Position after the last row of a page in any [`FindingSort`]; it only makes sense with the sort it came from.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct SortCursor {
    pub key: f64,
    pub id: i64,
}

/// Position after the last row of a page: severity descending, then id ascending.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FindingCursor {
    pub severity: i16,
    pub id: i64,
}

#[derive(Debug, Clone, sqlx::FromRow)]
pub struct FindingRow {
    pub id: i64,
    pub asset_id: i64,
    pub asset_value: String,
    pub definition_id: String,
    pub definition_title: String,
    /// The definition's source; `manual` for a finding a person recorded.
    pub source: String,
    /// Who recorded a manual finding.
    pub author: Option<String>,
    pub category: String,
    pub location: String,
    pub severity: i16,
    pub confidence: String,
    /// The stored lifecycle status.
    pub status: String,
    /// The status after applying active waivers.
    pub effective_status: String,
    pub first_seen: String,
    pub last_seen: String,
    pub reopened_count: i32,
    pub evidence: Value,
    /// The worst values over the finding's CVEs; `None` without a CVE or without intelligence about it.
    pub cvss: Option<f32>,
    pub epss: Option<f32>,
    pub kev: bool,
    /// `first_seen` plus the SLA policy's days for this severity (the project's own, else the built-in default).
    pub due_at: String,
    /// Open or regressed, past `due_at`. Always `false` while a waiver covers the finding.
    pub is_overdue: bool,
    pub sort_key: f64,
}

impl FindingRow {
    pub fn sort_cursor(&self) -> SortCursor {
        SortCursor {
            key: self.sort_key,
            id: self.id,
        }
    }

    pub fn cursor(&self) -> FindingCursor {
        FindingCursor {
            severity: self.severity,
            id: self.id,
        }
    }
}

/// One page of the project's findings, most severe first, after `after` (keyset paging).
pub async fn list_findings(
    pool: &PgPool,
    project_id: i64,
    filter: &FindingFilter,
    after: Option<FindingCursor>,
    limit: i64,
) -> Result<Vec<FindingRow>, DbError> {
    let after = after.map(|cursor| SortCursor {
        key: f64::from(cursor.severity),
        id: cursor.id,
    });
    list_findings_sorted(
        pool,
        project_id,
        filter,
        FindingSort::Severity,
        after,
        limit,
    )
    .await
}

/// The findings `filter` selects, as a subquery with the parameters $1 to $21 of [`filter_arguments`].
fn selected_findings(columns: &str, page_columns: &str) -> String {
    format!(
        "SELECT {columns} FROM (
             SELECT f.id, {page_columns}
                    CASE WHEN f.status IN ('open', 'regressed') AND active_waiver.kind IS NOT NULL
                         THEN CASE active_waiver.kind WHEN 'false_positive' THEN 'false_positive' ELSE 'waived' END
                         ELSE f.status END AS effective_status,
                    (f.first_seen + make_interval(days => COALESCE(sp.days, {default_days})))::text AS due_at
             FROM findings f
             JOIN assets a ON a.project_id = f.project_id AND a.id = f.asset_id
             JOIN finding_definitions d ON d.id = f.definition_id
             LEFT JOIN sla_policies sp ON sp.project_id = f.project_id AND sp.severity = f.severity
             {lateral}
             CROSS JOIN LATERAL (
                 SELECT max(ci.cvss) AS cvss, max(ci.epss) AS epss, COALESCE(bool_or(ci.kev), false) AS kev,
                        array_agg(fc.cve) AS cves
                 FROM finding_cves fc LEFT JOIN cve_intel ci ON ci.cve = fc.cve
                 WHERE fc.project_id = f.project_id AND fc.finding_id = f.id
             ) intel
             WHERE f.project_id = $1 AND ($2::bigint IS NULL OR f.asset_id = $2)
               AND ($3::smallint IS NULL OR f.severity >= $3)
               AND ($5::text IS NULL OR d.category = $5) AND ($6::bigint IS NULL OR f.id = $6)
               AND ($7::smallint IS NULL OR f.severity = $7)
               AND ($8::text IS NULL OR f.definition_id = $8)
               AND ($10::text IS NULL OR d.source = $10)
               AND ($11::text IS NULL OR a.value ILIKE '%' || $11 || '%' ESCAPE '\\')
               AND ($12::text IS NULL OR d.title ILIKE '%' || $12 || '%' ESCAPE '\\'
                    OR f.location ILIKE '%' || $12 || '%' ESCAPE '\\'
                    OR a.value ILIKE '%' || $12 || '%' ESCAPE '\\'
                    OR array_to_string(intel.cves, ' ') ILIKE '%' || $12 || '%' ESCAPE '\\')
               AND ($13::text IS NULL OR $13 = ANY(intel.cves))
               AND (NOT $14 OR intel.cves IS NOT NULL)
               AND (NOT $15 OR intel.kev)
               AND ($16::real IS NULL OR intel.epss >= $16)
               AND ($17::int IS NULL OR f.first_seen >= now() - make_interval(days => $17))
               AND ($18::int IS NULL OR f.first_seen < now() - make_interval(days => $18))
               AND ($20::bigint IS NULL OR f.asset_id IN
                    (SELECT m.asset_id FROM target_assets($1, $20) m))
               AND ($21::bigint IS NULL OR f.asset_id IN
                    (SELECT m.asset_id FROM subsidiary_members($1) m WHERE m.subsidiary_id = $21))
         ) page
         WHERE ($4::text IS NULL OR effective_status = $4)
           AND (NOT $9 OR effective_status IN ('open', 'regressed'))
           AND (NOT $19 OR (effective_status IN ('open', 'regressed') AND due_at::timestamptz < now()))",
        lateral = waiver_lateral("now()"),
        default_days = crate::sla::default_days_case("f.severity"),
    )
}

/// `*` plus whether the row is overdue, for [`list_findings_sorted`] (not for [`count_findings`], which never
/// returns the column).
fn is_overdue_column() -> &'static str {
    "*, (effective_status IN ('open', 'regressed') AND due_at::timestamptz < now()) AS is_overdue"
}

/// The parameters $1 to $21 of [`selected_findings`].
fn filter_arguments(
    project_id: i64,
    filter: &FindingFilter,
) -> Result<sqlx::postgres::PgArguments, DbError> {
    use sqlx::Arguments;
    let mut arguments = sqlx::postgres::PgArguments::default();
    let mut add = || -> Result<(), sqlx::error::BoxDynError> {
        arguments.add(project_id)?;
        arguments.add(filter.asset_id)?;
        arguments.add(filter.min_severity.map(Severity::as_i16))?;
        arguments.add(filter.status.map(Status::as_str))?;
        arguments.add(filter.category.map(Category::as_str))?;
        arguments.add(filter.finding_id)?;
        arguments.add(filter.severity.map(Severity::as_i16))?;
        arguments.add(filter.definition_id.as_deref())?;
        arguments.add(filter.unresolved_only)?;
        arguments.add(filter.source.map(Source::as_str))?;
        arguments.add(filter.asset_contains.as_deref().map(escape_like))?;
        arguments.add(filter.text.as_deref().map(escape_like))?;
        arguments.add(filter.cve.as_deref())?;
        arguments.add(filter.has_cve)?;
        arguments.add(filter.kev_only)?;
        arguments.add(filter.min_epss)?;
        arguments.add(filter.first_seen_within_days)?;
        arguments.add(filter.older_than_days)?;
        arguments.add(filter.overdue_only)?;
        arguments.add(filter.target_id)?;
        arguments.add(filter.subsidiary_id)?;
        Ok(())
    };
    add().map_err(|error| DbError::from(sqlx::Error::Encode(error)))?;
    Ok(arguments)
}

/// Like [`list_findings`], in the order of `sort`.
pub async fn list_findings_sorted(
    pool: &PgPool,
    project_id: i64,
    filter: &FindingFilter,
    sort: FindingSort,
    after: Option<SortCursor>,
    limit: i64,
) -> Result<Vec<FindingRow>, DbError> {
    let columns = format!(
        "f.asset_id, a.value AS asset_value, f.definition_id, d.title AS definition_title, d.category, f.location,
         d.source, CASE WHEN d.source = 'manual' THEN COALESCE(
             (SELECT u.username::text FROM users u WHERE u.id = d.created_by), 'deleted user') END AS author,
         f.severity, f.confidence, f.status, f.first_seen::text AS first_seen, f.last_seen::text AS last_seen,
         f.reopened_count, f.evidence, intel.cvss, intel.epss, intel.kev, {sort_key} AS sort_key,",
        sort_key = sort.key()
    );
    let sql = format!(
        "{selected} AND ($22::float8 IS NULL OR sort_key < $22 OR (sort_key = $22 AND id > $23))
         ORDER BY sort_key DESC, id ASC LIMIT $24",
        selected = selected_findings(is_overdue_column(), &columns)
    );
    Ok(sqlx::query_as_with(
        sqlx::AssertSqlSafe(sql),
        filter_arguments(project_id, filter)?,
    )
    .bind(after.map(|cursor| cursor.key))
    .bind(after.map_or(0, |cursor| cursor.id))
    .bind(limit.clamp(1, MAX_PAGE_SIZE))
    .fetch_all(pool)
    .await?)
}

/// How many findings `filter` selects, on all pages.
pub async fn count_findings(
    pool: &PgPool,
    project_id: i64,
    filter: &FindingFilter,
) -> Result<i64, DbError> {
    let sql = selected_findings("count(*)", "");
    Ok(sqlx::query_scalar_with(
        sqlx::AssertSqlSafe(sql),
        filter_arguments(project_id, filter)?,
    )
    .fetch_one(pool)
    .await?)
}

/// What a definition says about an issue, for the detail page.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct DefinitionText {
    pub description: String,
    pub why_it_matters: String,
    pub remediation: String,
    pub informational: bool,
    pub provisional: bool,
    pub cwe: Vec<String>,
    pub cve: Vec<String>,
}

pub async fn definition_text(
    pool: &PgPool,
    definition_id: &str,
) -> Result<Option<DefinitionText>, DbError> {
    Ok(sqlx::query_as(
        "SELECT description, why_it_matters, remediation, informational, provisional, cwe, cve
         FROM finding_definitions WHERE id = $1",
    )
    .bind(definition_id)
    .fetch_optional(pool)
    .await?)
}

/// A waiver that currently covers a finding.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct ActiveWaiver {
    pub id: i64,
    pub kind: String,
    pub scope: String,
    pub justification: String,
    pub expires_at: Option<String>,
}

/// One waiver of a project with the text a detail page shows.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct WaiverDetail {
    pub id: i64,
    pub kind: String,
    pub scope: String,
    pub definition_id: String,
    pub definition_title: String,
    pub finding_id: Option<i64>,
    pub justification: String,
    pub requested_by: String,
    pub created_at: String,
    pub expires_at: Option<String>,
    /// `active`, `pending`, `expired` or `revoked`.
    pub state: String,
}

/// One waiver of this project; `None` when it does not exist here, whatever other projects hold.
pub async fn find_waiver(
    pool: &PgPool,
    project_id: i64,
    waiver_id: i64,
) -> Result<Option<WaiverDetail>, DbError> {
    Ok(sqlx::query_as(
        "SELECT w.id, w.kind, w.scope, w.definition_id, d.title AS definition_title, w.finding_id,
                w.justification, COALESCE(u.username::text, 'deleted user') AS requested_by,
                w.created_at::text AS created_at, w.expires_at::text AS expires_at,
                CASE WHEN w.revoked_at IS NOT NULL THEN 'revoked'
                     WHEN w.approved_at IS NULL THEN 'pending'
                     WHEN w.expires_at IS NOT NULL AND w.expires_at <= now() THEN 'expired'
                     ELSE 'active' END AS state
         FROM waivers w
         JOIN finding_definitions d ON d.id = w.definition_id
         LEFT JOIN users u ON u.id = w.requested_by
         WHERE w.project_id = $1 AND w.id = $2",
    )
    .bind(project_id)
    .bind(waiver_id)
    .fetch_optional(pool)
    .await?)
}

/// The waivers of one project, at most `limit`: the ones in force first (soonest to expire first), then pending,
/// expired and revoked.
pub async fn list_waivers(
    pool: &PgPool,
    project_id: i64,
    limit: i64,
) -> Result<Vec<WaiverDetail>, DbError> {
    Ok(sqlx::query_as(
        "SELECT * FROM (
             SELECT w.id, w.kind, w.scope, w.definition_id, d.title AS definition_title, w.finding_id,
                    w.justification, COALESCE(u.username::text, 'deleted user') AS requested_by,
                    w.created_at::text AS created_at, w.expires_at::text AS expires_at,
                    CASE WHEN w.revoked_at IS NOT NULL THEN 'revoked'
                         WHEN w.approved_at IS NULL THEN 'pending'
                         WHEN w.expires_at IS NOT NULL AND w.expires_at <= now() THEN 'expired'
                         ELSE 'active' END AS state
             FROM waivers w
             JOIN finding_definitions d ON d.id = w.definition_id
             LEFT JOIN users u ON u.id = w.requested_by
             WHERE w.project_id = $1) listed
         ORDER BY array_position(ARRAY['active', 'pending', 'expired', 'revoked'], state),
                  expires_at NULLS LAST, id DESC
         LIMIT $2",
    )
    .bind(project_id)
    .bind(limit)
    .fetch_all(pool)
    .await?)
}

/// The active waivers that cover this finding, strongest first (empty when the finding is not in this project).
pub async fn active_waivers_for_finding(
    pool: &PgPool,
    project_id: i64,
    finding_id: i64,
) -> Result<Vec<ActiveWaiver>, DbError> {
    Ok(sqlx::query_as(
        "SELECT w.id, w.kind, w.scope, w.justification, w.expires_at::text AS expires_at
         FROM findings f JOIN waivers w ON w.project_id = f.project_id AND w.definition_id = f.definition_id
         WHERE f.project_id = $1 AND f.id = $2
           AND w.revoked_at IS NULL AND w.approved_at IS NOT NULL
           AND (w.expires_at IS NULL OR w.expires_at > now())
           AND (w.scope = 'definition_all_assets'
                OR (w.scope = 'finding' AND w.finding_id = f.id)
                OR (w.scope = 'definition_selected_assets' AND EXISTS (
                       SELECT 1 FROM waiver_assets wa WHERE wa.waiver_id = w.id AND wa.asset_id = f.asset_id)))
         ORDER BY (w.kind = 'false_positive') DESC, w.expires_at DESC NULLS FIRST",
    )
    .bind(project_id)
    .bind(finding_id)
    .fetch_all(pool)
    .await?)
}

/// Revokes the active waivers that name exactly this finding. Returns how many; wider waivers (a whole
/// definition) are left alone, so reopening one finding never lifts a decision about others.
pub async fn reopen_finding(
    pool: &PgPool,
    project_id: i64,
    finding_id: i64,
    actor_id: i64,
) -> Result<u64, DbError> {
    revoke_finding_waivers(pool, project_id, finding_id, actor_id, true).await
}

/// [`reopen_finding`] with `record_event` false when the caller has already put the reopening on the timeline.
pub async fn revoke_finding_waivers(
    pool: &PgPool,
    project_id: i64,
    finding_id: i64,
    actor_id: i64,
    record_event: bool,
) -> Result<u64, DbError> {
    let mut transaction = pool.begin().await?;
    // Each row says whether the revoked waiver was in force, so that only a finding that really reopens is grouped.
    let revoked: Vec<bool> = sqlx::query_scalar(
        "UPDATE waivers SET revoked_at = now(), revoked_by = $3
         WHERE project_id = $1 AND finding_id = $2 AND scope = 'finding' AND revoked_at IS NULL
         RETURNING approved_at IS NOT NULL AND (expires_at IS NULL OR expires_at > now())",
    )
    .bind(project_id)
    .bind(finding_id)
    .bind(actor_id)
    .fetch_all(&mut *transaction)
    .await?;
    if revoked.contains(&true) {
        remediation_rules::apply_rules(&mut transaction, project_id, &[finding_id]).await?;
    }
    let revoked = revoked.len() as u64;
    if revoked > 0 && record_event {
        record_finding_events(
            &mut transaction,
            project_id,
            "finding.reopened",
            &[finding_id],
        )
        .await?;
    }
    transaction.commit().await?;
    Ok(revoked)
}

/// Whether the project has an open or regressed finding of this definition. A waiver for a whole definition is only
/// offered for an issue the project actually has, so a made-up id cannot create a standing waiver.
pub async fn has_unresolved_finding_of_definition(
    pool: &PgPool,
    project_id: i64,
    definition_id: &str,
) -> Result<bool, DbError> {
    Ok(sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM findings
                        WHERE project_id = $1 AND definition_id = $2 AND status IN ('open', 'regressed'))",
    )
    .bind(project_id)
    .bind(definition_id)
    .fetch_one(pool)
    .await?)
}

/// Open issues of one definition: how many findings on how many assets.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct IssueGroup {
    pub definition_id: String,
    pub title: String,
    pub category: String,
    pub informational: bool,
    pub provisional: bool,
    pub worst_severity: i16,
    pub finding_count: i64,
    pub asset_count: i64,
    /// Recorded by a person.
    pub manual: bool,
}

const MAX_ISSUE_GROUPS: i64 = 500;

/// Where a page of issue groups ended: the sort key of its last group. The next page holds the groups after it in
/// the order worst severity, most findings, definition id.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IssueCursor {
    pub severity: i16,
    pub finding_count: i64,
    pub definition_id: String,
}

impl IssueGroup {
    pub fn cursor(&self) -> IssueCursor {
        IssueCursor {
            severity: self.worst_severity,
            finding_count: self.finding_count,
            definition_id: self.definition_id.clone(),
        }
    }
}

/// The project's open or regressed findings that no active waiver covers, grouped by definition, worst first.
pub async fn list_issue_groups(pool: &PgPool, project_id: i64) -> Result<Vec<IssueGroup>, DbError> {
    list_issue_groups_page(pool, project_id, None, MAX_ISSUE_GROUPS).await
}

/// One keyset page of [`list_issue_groups`]: the groups after `after` (all of them when `None`), at most `limit`.
pub async fn list_issue_groups_page(
    pool: &PgPool,
    project_id: i64,
    after: Option<&IssueCursor>,
    limit: i64,
) -> Result<Vec<IssueGroup>, DbError> {
    let sql = format!(
        "SELECT d.id AS definition_id, d.title, d.category, d.informational, d.provisional,
                max(f.severity) AS worst_severity, count(*) AS finding_count,
                count(DISTINCT f.asset_id) AS asset_count, d.source = 'manual' AS manual
         FROM findings f
         JOIN finding_definitions d ON d.id = f.definition_id
         {lateral}
         WHERE f.project_id = $1 AND f.status IN ('open', 'regressed') AND active_waiver.kind IS NULL
         GROUP BY d.id
         HAVING $3::smallint IS NULL
             OR max(f.severity) < $3
             OR (max(f.severity) = $3 AND (count(*) < $4 OR (count(*) = $4 AND d.id > $5)))
         ORDER BY max(f.severity) DESC, count(*) DESC, d.id
         LIMIT $2",
        lateral = waiver_lateral("now()")
    );
    Ok(sqlx::query_as(sqlx::AssertSqlSafe(sql))
        .bind(project_id)
        .bind(limit.min(MAX_ISSUE_GROUPS))
        .bind(after.map(|cursor| cursor.severity))
        .bind(after.map(|cursor| cursor.finding_count))
        .bind(after.map(|cursor| cursor.definition_id.as_str()))
        .fetch_all(pool)
        .await?)
}

/// Open findings by severity (waived ones excluded), index 0 = info up to 4 = critical.
pub async fn severity_counts(pool: &PgPool, project_id: i64) -> Result<[i64; 5], DbError> {
    severity_counts_of(pool, project_id, None).await
}

/// [`severity_counts`] of one asset.
pub async fn asset_severity_counts(
    pool: &PgPool,
    project_id: i64,
    asset_id: i64,
) -> Result<[i64; 5], DbError> {
    severity_counts_of(pool, project_id, Some(asset_id)).await
}

async fn severity_counts_of(
    pool: &PgPool,
    project_id: i64,
    asset_id: Option<i64>,
) -> Result<[i64; 5], DbError> {
    let sql = format!(
        "SELECT f.severity, count(*) FROM findings f {lateral}
         WHERE f.project_id = $1 AND f.status IN ('open', 'regressed') AND active_waiver.kind IS NULL
           AND ($2::bigint IS NULL OR f.asset_id = $2)
         GROUP BY f.severity",
        lateral = waiver_lateral("now()")
    );
    let rows: Vec<(i16, i64)> = sqlx::query_as(sqlx::AssertSqlSafe(sql))
        .bind(project_id)
        .bind(asset_id)
        .fetch_all(pool)
        .await?;
    let mut counts = [0; 5];
    for (severity, count) in rows {
        if let Some(slot) = usize::try_from(severity)
            .ok()
            .and_then(|index| counts.get_mut(index))
        {
            *slot = count;
        }
    }
    Ok(counts)
}

/// Open findings by category (waived ones excluded), counted as [`severity_counts`] does, so both add up to the same
/// total. A category without an open finding is missing.
pub async fn category_counts(
    pool: &PgPool,
    project_id: i64,
) -> Result<Vec<(String, i64)>, DbError> {
    let sql = format!(
        "SELECT d.category, count(*) FROM findings f
         JOIN finding_definitions d ON d.id = f.definition_id {lateral}
         WHERE f.project_id = $1 AND f.status IN ('open', 'regressed') AND active_waiver.kind IS NULL
         GROUP BY d.category",
        lateral = waiver_lateral("now()")
    );
    Ok(sqlx::query_as(sqlx::AssertSqlSafe(sql))
        .bind(project_id)
        .fetch_all(pool)
        .await?)
}

/// The scoring input of a project plus the definition ids behind the model's numeric ones.
#[derive(Debug, Clone)]
pub struct ScoringInput {
    pub input: scoring::ProjectInput,
    /// The same assets and findings as the shadow model v3 sees them.
    pub estate: scoring::v3::Estate,
    /// `definitions[n]` is the `finding_definitions.id` the model sees as `DefinitionId` `n`.
    pub definitions: Vec<String>,
}

fn scoring_category(category: Category) -> scoring::Category {
    match category {
        Category::Website => scoring::Category::Website,
        Category::Encryption => scoring::Category::Encryption,
        Category::Email => scoring::Category::Email,
        Category::Dns => scoring::Category::Dns,
        Category::Network => scoring::Category::Network,
        Category::Vulnerabilities => scoring::Category::Vulnerabilities,
        Category::Reputation => scoring::Category::Reputation,
        Category::Brand => scoring::Category::Brand,
        Category::Leakage => scoring::Category::Leakage,
    }
}

pub(crate) fn category_name(category: scoring::Category) -> &'static str {
    match category {
        scoring::Category::Website => Category::Website,
        scoring::Category::Encryption => Category::Encryption,
        scoring::Category::Email => Category::Email,
        scoring::Category::Dns => Category::Dns,
        scoring::Category::Network => Category::Network,
        scoring::Category::Vulnerabilities => Category::Vulnerabilities,
        scoring::Category::Reputation => Category::Reputation,
        scoring::Category::Brand => Category::Brand,
        scoring::Category::Leakage => Category::Leakage,
    }
    .as_str()
}

fn scoring_severity(severity: Severity) -> scoring::Severity {
    match severity {
        Severity::Info => scoring::Severity::Info,
        Severity::Low => scoring::Severity::Low,
        Severity::Medium => scoring::Severity::Medium,
        Severity::High => scoring::Severity::High,
        Severity::Critical => scoring::Severity::Critical,
    }
}

fn parse_stored<T: std::str::FromStr>(text: &str) -> Result<T, DbError> {
    text.parse().map_err(|_| DbError::Invalid)
}

#[derive(sqlx::FromRow)]
struct ScoringFindingRow {
    asset_id: i64,
    definition_id: String,
    source: String,
    category: String,
    scored: bool,
    provisional: bool,
    informational: bool,
    severity: i16,
    confidence: String,
    is_kev: bool,
    epss: Option<f32>,
    waiver_kind: Option<String>,
    waiver_expires_at: Option<i64>,
}

#[derive(sqlx::FromRow)]
struct ScoringAssetRow {
    id: i64,
    domain: Option<i64>,
    is_live: bool,
}

fn definition_class(row: &ScoringFindingRow) -> scoring::DefinitionClass {
    if row.source == Source::Graph.as_str() {
        scoring::DefinitionClass::GraphCombination
    } else if row.provisional {
        scoring::DefinitionClass::Provisional
    } else if row.informational || !row.scored {
        scoring::DefinitionClass::Informational
    } else {
        scoring::DefinitionClass::Scored
    }
}

/// Loads what the score model needs: the project's owned, non-retired addresses and names with their open or
/// regressed findings (waivers as of `now`, a Unix timestamp, so a result can be reproduced) and the coverage
/// rows. The model itself applies the 30 day freshness rule to `last_covered_at`. Findings stored as `waived` or
/// `false_positive` are not open and are left out.
pub async fn load_scoring_input(
    connection: &mut PgConnection,
    project_id: i64,
    now: i64,
) -> Result<ScoringInput, DbError> {
    // A host added by hand has no parent, so its domain is found by name.
    // A name is live when its newest lookup found an address or, with no lookup on record, when a service answered.
    let asset_rows: Vec<ScoringAssetRow> = sqlx::query_as(
        "SELECT a.id,
                CASE a.kind WHEN 'root_domain' THEN a.id WHEN 'hostname' THEN COALESCE(a.parent_id,
                    (SELECT r.id FROM assets r
                     WHERE r.project_id = a.project_id AND r.kind = 'root_domain' AND r.scope_tier = 'owned_root'
                       AND right(a.value, length(r.value) + 1) = '.' || r.value
                     ORDER BY length(r.value) DESC LIMIT 1)) END AS domain,
                a.state = 'active' AND (a.kind = 'ip' OR COALESCE(
                    (SELECT COALESCE(f.value -> 'addresses', '[]') <> '[]' OR COALESCE(f.value -> 'a', '[]') <> '[]'
                            OR COALESCE(f.value -> 'aaaa', '[]') <> '[]'
                     FROM asset_facts f
                     WHERE f.project_id = a.project_id AND f.asset_id = a.id AND f.kind = 'dns'
                       AND f.key IN ('resolution', 'addresses')
                       AND f.last_seen >= to_timestamp($2) - interval '30 days'
                     ORDER BY f.last_seen DESC, f.key DESC LIMIT 1),
                    EXISTS (SELECT 1 FROM asset_facts f
                            WHERE f.project_id = a.project_id AND f.asset_id = a.id
                              AND f.kind IN ('http', 'tls', 'ports') AND f.key NOT LIKE 'url:%'
                              AND f.last_seen >= to_timestamp($2) - interval '30 days'))) AS is_live
         FROM assets a
         WHERE a.project_id = $1 AND a.scope_tier IN ('owned_root', 'owned_host')
           AND a.kind IN ('root_domain', 'hostname', 'ip') AND a.state <> 'retired'
         ORDER BY a.id",
    )
    .bind(project_id)
    .bind(now as f64)
    .fetch_all(&mut *connection)
    .await?;
    let finding_sql = format!(
        "SELECT f.asset_id, f.definition_id, d.source, d.category, d.scored, d.provisional, d.informational,
                f.severity, f.confidence,
                EXISTS (SELECT 1 FROM finding_cves fc JOIN cve_intel ci ON ci.cve = fc.cve
                        WHERE fc.finding_id = f.id AND ci.kev) AS is_kev,
                (SELECT max(ci.epss) FROM finding_cves fc JOIN cve_intel ci ON ci.cve = fc.cve
                 WHERE fc.finding_id = f.id) AS epss,
                active_waiver.kind AS waiver_kind,
                floor(extract(epoch FROM active_waiver.expires_at))::bigint AS waiver_expires_at
         FROM findings f
         JOIN finding_definitions d ON d.id = f.definition_id
         JOIN assets a ON a.project_id = f.project_id AND a.id = f.asset_id
         {lateral}
         WHERE f.project_id = $1 AND f.status IN ('open', 'regressed') AND d.source <> 'manual'
         ORDER BY f.id",
        lateral = waiver_lateral("to_timestamp($2)")
    );
    let finding_rows: Vec<ScoringFindingRow> = sqlx::query_as(sqlx::AssertSqlSafe(finding_sql))
        .bind(project_id)
        .bind(now as f64)
        .fetch_all(&mut *connection)
        .await?;
    let coverage_rows: Vec<(i64, String, String, i64)> = sqlx::query_as(
        "SELECT asset_id, category, status, floor(extract(epoch FROM last_covered_at))::bigint
         FROM asset_category_coverage WHERE project_id = $1 ORDER BY asset_id, category",
    )
    .bind(project_id)
    .fetch_all(&mut *connection)
    .await?;

    let mut definitions: Vec<String> = finding_rows
        .iter()
        .map(|row| row.definition_id.clone())
        .collect();
    definitions.sort();
    definitions.dedup();
    let mut assets: BTreeMap<i64, scoring::AssetInput> = asset_rows
        .iter()
        .map(|row| (row.id, empty_asset(row.id)))
        .collect();
    let mut hosts: BTreeMap<i64, scoring::v3::Host> = asset_rows
        .iter()
        .map(|row| {
            let host = scoring::v3::Host {
                id: row.id as u64,
                domain: row.domain.map(|id| id as u64),
                is_live: row.is_live,
                risks: Vec::new(),
            };
            (row.id, host)
        })
        .collect();
    for row in &finding_rows {
        let (Some(asset), Some(host)) =
            (assets.get_mut(&row.asset_id), hosts.get_mut(&row.asset_id))
        else {
            continue;
        };
        let definition_index = definitions
            .binary_search(&row.definition_id)
            .expect("definition ids were collected from these rows");
        let finding = scoring::Finding {
            definition_id: definition_index as u64,
            class: definition_class(row),
            category: scoring_category(parse_stored(&row.category)?),
            severity: scoring_severity(
                Severity::from_i16(row.severity).map_err(|_| DbError::Invalid)?,
            ),
            is_kev: row.is_kev,
            confidence: match parse_stored::<Confidence>(&row.confidence)? {
                Confidence::Verified => scoring::Confidence::Verified,
                Confidence::Likely => scoring::Confidence::Likely,
                Confidence::Unverified => scoring::Confidence::Unverified,
            },
            waiver: match &row.waiver_kind {
                None => None,
                Some(kind) => Some(scoring::Waiver {
                    kind: match parse_stored::<WaiverKind>(kind)? {
                        WaiverKind::AcceptedRisk => scoring::WaiverKind::AcceptedRisk,
                        WaiverKind::FalsePositive => scoring::WaiverKind::FalsePositive,
                    },
                    expires_at: row.waiver_expires_at,
                }),
            },
        };
        asset.findings.push(finding);
        host.risks.push(scoring::v3::Risk {
            finding,
            epss: row.epss,
        });
    }
    for (asset_id, category, status, covered_at) in coverage_rows {
        let Some(asset) = assets.get_mut(&asset_id) else {
            continue;
        };
        asset.coverage.push(scoring::CategoryCoverage {
            category: scoring_category(parse_stored(&category)?),
            status: match parse_stored::<CoverageStatus>(&status)? {
                CoverageStatus::Assessed => scoring::CoverageStatus::Assessed,
                CoverageStatus::NotApplicable => scoring::CoverageStatus::NotApplicable,
            },
            checked_at: covered_at,
        });
    }
    Ok(ScoringInput {
        input: scoring::ProjectInput {
            now,
            assets: assets.into_values().collect(),
        },
        estate: scoring::v3::Estate {
            now,
            hosts: hosts.into_values().collect(),
        },
        definitions,
    })
}

fn empty_asset(id: i64) -> scoring::AssetInput {
    scoring::AssetInput {
        id: id as u64,
        findings: Vec::new(),
        coverage: Vec::new(),
    }
}

/// A scored project and the definition ids behind its penalties.
#[derive(Debug, Clone)]
pub struct ProjectScore {
    pub output: scoring::ScoreOutput,
    pub definitions: Vec<String>,
}

fn grade_text(grade: Option<scoring::Grade>) -> Option<String> {
    grade.map(|grade| format!("{grade:?}"))
}

fn categories_json(categories: &[scoring::CategoryScore]) -> Value {
    categories
        .iter()
        .map(|entry| {
            json!({
                "category": category_name(entry.category),
                "score": entry.score,
                "open_issues": entry.open_issues,
            })
        })
        .collect()
}

/// Scores the project as of `now` and stores each asset's current score (`NULL` score means "Not assessed").
/// Rows of assets that left the scoring scope are removed. Run it in the transaction that changed the findings.
pub async fn recompute_asset_scores(
    connection: &mut PgConnection,
    project_id: i64,
    now: i64,
) -> Result<ProjectScore, DbError> {
    let loaded = load_scoring_input(connection, project_id, now).await?;
    let output = scoring::score(&loaded.input);
    let ids: Vec<i64> = output
        .assets
        .iter()
        .map(|asset| asset.asset_id as i64)
        .collect();
    let scores: Vec<Option<i16>> = output
        .assets
        .iter()
        .map(|a| a.score.map(|s| s as i16))
        .collect();
    let raw_scores: Vec<Option<i16>> = output
        .assets
        .iter()
        .map(|a| a.raw_score.map(|s| s as i16))
        .collect();
    let grades: Vec<Option<String>> = output
        .assets
        .iter()
        .map(|a| grade_text(a.score.map(scoring::Grade::from_score)))
        .collect();
    let coverages: Vec<i16> = output
        .assets
        .iter()
        .map(|a| a.coverage_permille as i16)
        .collect();
    let categories: Vec<Value> = output
        .assets
        .iter()
        .map(|a| categories_json(&a.categories))
        .collect();
    sqlx::query(
        "INSERT INTO asset_scores (project_id, asset_id, model_version, score, raw_score, grade,
                                   coverage_permille, categories, updated_at)
         SELECT $1, asset_id, $2, score, raw_score, grade, coverage, categories, to_timestamp($8)
         FROM unnest($3::bigint[], $4::smallint[], $5::smallint[], $6::text[], $7::smallint[], $9::jsonb[])
              AS t(asset_id, score, raw_score, grade, coverage, categories)
         ON CONFLICT (asset_id) DO UPDATE SET
            model_version = excluded.model_version, score = excluded.score, raw_score = excluded.raw_score,
            grade = excluded.grade, coverage_permille = excluded.coverage_permille,
            categories = excluded.categories, updated_at = excluded.updated_at",
    )
    .bind(project_id)
    .bind(scoring::MODEL_VERSION)
    .bind(&ids)
    .bind(&scores)
    .bind(&raw_scores)
    .bind(&grades)
    .bind(&coverages)
    .bind(now as f64)
    .bind(&categories)
    .execute(&mut *connection)
    .await?;
    sqlx::query("DELETE FROM asset_scores WHERE project_id = $1 AND NOT (asset_id = ANY($2))")
        .bind(project_id)
        .bind(&ids)
        .execute(connection)
        .await?;
    Ok(ProjectScore {
        output,
        definitions: loaded.definitions,
    })
}

/// Rescores the whole project at the current time and stores the asset scores and today's snapshot in one
/// transaction. Call it whenever something that feeds the score changed outside a run: a waiver, a reaped run.
pub async fn recompute_project_scores(pool: &PgPool, project_id: i64) -> Result<(), DbError> {
    let now = i64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |elapsed| elapsed.as_secs()),
    )
    .unwrap_or(i64::MAX);
    let mut transaction = pool.begin().await?;
    let score = recompute_asset_scores(&mut transaction, project_id, now).await?;
    write_score_snapshot(&mut transaction, project_id, now, &score).await?;
    transaction.commit().await?;
    Ok(())
}

/// Stores the project's score for the UTC day of `now`, replacing an earlier snapshot of the same day. The same
/// input always writes the same row.
pub async fn write_score_snapshot(
    connection: &mut PgConnection,
    project_id: i64,
    now: i64,
    score: &ProjectScore,
) -> Result<(), DbError> {
    let output = &score.output;
    let penalties: Value = output
        .penalties
        .iter()
        .map(|penalty| {
            json!({
                "asset_id": penalty.asset_id,
                "definition_id": score.definitions.get(penalty.definition_id as usize),
                "category": category_name(penalty.category),
                "points": penalty.points,
            })
        })
        .collect();
    sqlx::query(
        "INSERT INTO score_snapshots (project_id, date, model_version, score, raw_score, grade,
                                      coverage_permille, unscored_assets, open_issues, categories, top_penalties)
         VALUES ($1, (to_timestamp($2) AT TIME ZONE 'UTC')::date, $3, $4, $5, $6, $7, $8, $9, $10, $11)
         ON CONFLICT (project_id, date) DO UPDATE SET
            model_version = excluded.model_version, score = excluded.score, raw_score = excluded.raw_score,
            grade = excluded.grade, coverage_permille = excluded.coverage_permille,
            unscored_assets = excluded.unscored_assets, open_issues = excluded.open_issues,
            categories = excluded.categories, top_penalties = excluded.top_penalties",
    )
    .bind(project_id)
    .bind(now as f64)
    .bind(output.model_version)
    .bind(output.score.map(|value| value as i16))
    .bind(output.raw_score.map(|value| value as i16))
    .bind(grade_text(output.grade))
    .bind(output.coverage.ratio_permille as i16)
    .bind(output.coverage.unscored_assets as i32)
    .bind(output.open_issues as i32)
    .bind(categories_json(&output.categories))
    .bind(penalties)
    .execute(connection)
    .await?;
    Ok(())
}

/// One finding with the text of its definition, for a detail view.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct FindingDetail {
    pub id: i64,
    pub asset_id: i64,
    pub definition_id: String,
    pub location: String,
    pub severity: i16,
    pub confidence: String,
    pub status: String,
    pub effective_status: String,
    pub first_seen: String,
    pub last_seen: String,
    pub reopened_count: i32,
    pub evidence: Value,
    pub title: String,
    pub category: String,
    pub description: String,
    pub why_it_matters: String,
    pub remediation: String,
}

/// `None` when the finding does not exist in this project, whatever project it may belong to.
pub async fn get_finding(
    pool: &PgPool,
    project_id: i64,
    finding_id: i64,
) -> Result<Option<FindingDetail>, DbError> {
    let sql = format!(
        "SELECT f.id, f.asset_id, f.definition_id, f.location, f.severity, f.confidence, f.status,
                CASE WHEN f.status IN ('open', 'regressed') AND active_waiver.kind IS NOT NULL
                     THEN CASE active_waiver.kind WHEN 'false_positive' THEN 'false_positive' ELSE 'waived' END
                     ELSE f.status END AS effective_status,
                f.first_seen::text AS first_seen, f.last_seen::text AS last_seen, f.reopened_count, f.evidence,
                d.title, d.category, d.description, d.why_it_matters, d.remediation
         FROM findings f
         JOIN finding_definitions d ON d.id = f.definition_id
         {lateral}
         WHERE f.project_id = $1 AND f.id = $2",
        lateral = waiver_lateral("now()")
    );
    Ok(sqlx::query_as(sqlx::AssertSqlSafe(sql))
        .bind(project_id)
        .bind(finding_id)
        .fetch_optional(pool)
        .await?)
}

/// The newest stored score of a project.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct ScoreSnapshot {
    pub date: String,
    pub model_version: String,
    pub score: Option<i16>,
    pub raw_score: Option<i16>,
    pub grade: Option<String>,
    pub coverage_permille: i16,
    pub unscored_assets: i32,
    pub open_issues: i32,
    pub categories: Value,
}

pub async fn latest_score_snapshot(
    pool: &PgPool,
    project_id: i64,
) -> Result<Option<ScoreSnapshot>, DbError> {
    Ok(sqlx::query_as(
        "SELECT date::text AS date, model_version, score, raw_score, grade, coverage_permille,
                unscored_assets, open_issues, categories
         FROM score_snapshots WHERE project_id = $1 ORDER BY date DESC LIMIT 1",
    )
    .bind(project_id)
    .fetch_optional(pool)
    .await?)
}
