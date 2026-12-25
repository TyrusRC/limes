//! The `checks` stage: runs the pure checks of `limes-checks` over an asset's stored facts and records the result
//! in one transaction (findings, sightings, coverage and "fixed only when proven").

use crate::error::PipelineError;
use limes_checks::{
    AssetFacts, CheckFinding, Fact, auto_tags, coverage, definition, evaluate, geo, unjudged,
};
use limes_core::finding::{Category, CoverageStatus, Source, fingerprint, normalise_location};
use limes_db::findings::{self, FindingChange, NewDefinition, Observation};
use limes_db::{remediation_rules, tags};
use sqlx::{PgConnection, PgPool};

/// Where an evaluation belongs: the run and stage job that triggered it, if any.
#[derive(Debug, Clone, Copy, Default)]
pub struct CheckContext {
    pub run_id: Option<i64>,
    pub scan_job_id: Option<i64>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CheckOutcome {
    pub new: u64,
    pub seen: u64,
    pub regressed: u64,
    pub fixed: u64,
}

/// Loads the asset's facts, runs the checks, and stores the findings and coverage in one transaction.
///
/// A finding disappears (becomes `fixed`) only in a category this evaluation assessed; a category the facts say
/// nothing about is left alone. A category that does not apply (no HTTP service, no MX) is recorded as
/// `not_applicable` and closes what was open in it. An asset of another project is `DbError::Invalid`.
pub async fn evaluate_checks(
    pool: &PgPool,
    project_id: i64,
    asset_id: i64,
    context: CheckContext,
) -> Result<CheckOutcome, PipelineError> {
    let mut transaction = pool.begin().await?;
    let outcome = evaluate_in_transaction(&mut transaction, project_id, asset_id, context).await?;
    transaction.commit().await?;
    Ok(outcome)
}

/// The body of [`evaluate_checks`], for a caller that owns the transaction.
pub async fn evaluate_in_transaction(
    connection: &mut PgConnection,
    project_id: i64,
    asset_id: i64,
    context: CheckContext,
) -> Result<CheckOutcome, PipelineError> {
    let asset = load(connection, project_id, asset_id).await?;
    let found = evaluate(&asset);
    let derived = auto_tags(&asset, &geo::shared().0);
    let derived: Vec<&str> = derived.iter().map(String::as_str).collect();
    tags::set_auto(connection, project_id, asset_id, &derived).await?;
    let mut outcome = CheckOutcome::default();
    let mut seen = Vec::with_capacity(found.len());
    let mut opened = Vec::new();
    for finding in &found {
        let recorded = record(connection, project_id, asset_id, context, finding).await?;
        if recorded.change != FindingChange::Seen {
            opened.push(recorded.id);
        }
        match recorded.change {
            FindingChange::New => outcome.new += 1,
            FindingChange::Seen => outcome.seen += 1,
            FindingChange::Regressed => outcome.regressed += 1,
        }
        seen.push(recorded.fingerprint);
    }
    // What cannot be judged counts as still there, so that it is not closed below.
    for (definition_id, location) in unjudged(&asset) {
        let location = normalise_location(Source::Check, &location, None)
            .map_err(|_| PipelineError::InvalidPayload)?;
        seen.push(fingerprint(asset_id, definition_id, &location));
    }
    let mut assessed: Vec<Category> = Vec::new();
    let mut entries = coverage(&asset);
    // A port stage that ran and found nothing leaves no `ports` fact, but it did assess the network category.
    if !entries
        .iter()
        .any(|(category, _)| *category == Category::Network)
    {
        let scanned: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM asset_category_coverage
                            WHERE project_id = $1 AND asset_id = $2 AND category = 'network' AND status = 'assessed')",
        )
        .bind(project_id)
        .bind(asset_id)
        .fetch_one(&mut *connection)
        .await?;
        if scanned {
            entries.push((Category::Network, CoverageStatus::Assessed));
        }
    }
    for (category, status) in entries {
        findings::upsert_coverage(
            connection,
            project_id,
            asset_id,
            category,
            status,
            context.scan_job_id,
        )
        .await?;
        // A category that does not apply any more (no HTTP service, no MX) has nothing left to see: what was open
        // there is closed, exactly as for an assessed category with no findings.
        assessed.push(category);
    }
    outcome.fixed = findings::mark_fixed_in_categories(
        connection,
        project_id,
        asset_id,
        Source::Check,
        &assessed,
        &seen,
    )
    .await?;
    // Last, so that the grouping lock is not held while finding rows are still being locked.
    remediation_rules::apply_rules(connection, project_id, &opened).await?;
    Ok(outcome)
}

async fn load(
    connection: &mut PgConnection,
    project_id: i64,
    asset_id: i64,
) -> Result<AssetFacts, PipelineError> {
    let (hostname, now_unix): (String, i64) = sqlx::query_as(
        "SELECT value, extract(epoch FROM now())::bigint FROM assets WHERE project_id = $1 AND id = $2",
    )
    .bind(project_id)
    .bind(asset_id)
    .fetch_optional(&mut *connection)
    .await?
    .ok_or(limes_db::DbError::Invalid)?;
    let rows: Vec<(String, String, serde_json::Value)> = sqlx::query_as(
        "SELECT kind, key, value FROM asset_facts WHERE project_id = $1 AND asset_id = $2 ORDER BY kind, key",
    )
    .bind(project_id)
    .bind(asset_id)
    .fetch_all(connection)
    .await?;
    let facts = rows
        .into_iter()
        .map(|(kind, key, value)| Fact { kind, key, value })
        .collect();
    Ok(AssetFacts {
        hostname,
        facts,
        now_unix,
    })
}

async fn record(
    connection: &mut PgConnection,
    project_id: i64,
    asset_id: i64,
    context: CheckContext,
    finding: &CheckFinding,
) -> Result<findings::RecordedFinding, PipelineError> {
    let catalogued = definition(finding.definition_id).ok_or(PipelineError::InvalidPayload)?;
    seed_definition(connection, catalogued).await?;
    let location = normalise_location(Source::Check, &finding.location, None)
        .map_err(|_| PipelineError::InvalidPayload)?;
    let recorded = findings::record_finding(
        connection,
        project_id,
        &Observation {
            asset_id,
            definition_id: finding.definition_id,
            location: &location,
            severity: finding.severity,
            confidence: finding.confidence,
            evidence: &finding.evidence,
            run_id: context.run_id,
        },
    )
    .await?;
    if let Some(run_id) = context.run_id {
        findings::record_sighting(connection, project_id, recorded.id, run_id).await?;
    }
    Ok(recorded)
}

/// Writes one catalogue entry into `finding_definitions` (idempotent; a newer stored version is kept).
pub async fn seed_definition(
    connection: &mut PgConnection,
    definition: &limes_checks::Definition,
) -> Result<(), PipelineError> {
    let labels: Vec<String> = definition
        .labels
        .iter()
        .map(|label| label.as_str().to_owned())
        .collect();
    findings::upsert_definition(
        connection,
        &NewDefinition {
            id: definition.id,
            source: Source::Check,
            category: definition.category,
            labels: &labels,
            title: definition.title,
            description: definition.description,
            why_it_matters: definition.why_it_matters,
            remediation: definition.remediation,
            default_severity: definition.default_severity,
            scored: true,
            provisional: false,
            informational: false,
            cwe: &[],
            cve: &[],
            version: 1,
        },
    )
    .await?;
    Ok(())
}
