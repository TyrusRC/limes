//! The finding sink that stores vigil findings through `limes_db::findings` and recomputes scores when a run ends.

use std::collections::HashMap;
use std::time::{SystemTime, UNIX_EPOCH};

use limes_core::finding::{self, Category, Confidence, CoverageStatus, Severity, Source};
use limes_db::DbError;
use limes_db::findings::{self, NewDefinition, Observation as FindingObservation};
use limes_scanners::{Observation, Severity as ScannerSeverity};
use serde_json::json;
use sqlx::{PgConnection, PgPool};

use crate::sink::{BoxFuture, FindingBatch, FindingSink, SinkError};

/// What a successful vigil stage establishes for an asset: it looked for these categories.
const VIGIL_COVERED_CATEGORIES: [Category; 2] = [Category::Vulnerabilities, Category::Leakage];
/// Class names that mean "something that should not be public" rather than an exploitable flaw (plan section 4.7).
const EXPOSURE_CLASS_MARKERS: [&str; 6] = [
    "exposure",
    "exposed",
    "secret",
    "source-map",
    "sourcemap",
    "git",
];
const MAX_CLASS_CHARS: usize = 120;
const UNKNOWN_CLASS: &str = "unknown";
const DEFINITION_VERSION: i32 = 1;

/// Stores findings in the database and recomputes asset and project scores after a run.
pub struct DatabaseFindingSink {
    pool: PgPool,
}

impl DatabaseFindingSink {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

impl FindingSink for DatabaseFindingSink {
    fn submit<'a>(&'a self, batch: FindingBatch) -> BoxFuture<'a, Result<(), SinkError>> {
        Box::pin(async move {
            store_batch(&self.pool, &batch).await.map_err(|error| {
                tracing::error!(%error, run_id = batch.run_id, "storing findings failed");
                SinkError
            })
        })
    }

    fn run_finished<'a>(
        &'a self,
        project_id: i64,
        _run_id: i64,
    ) -> BoxFuture<'a, Result<(), SinkError>> {
        Box::pin(async move {
            recompute_scores(&self.pool, project_id)
                .await
                .map_err(|error| {
                    tracing::error!(%error, project_id, "recomputing scores failed");
                    SinkError
                })
        })
    }
}

async fn recompute_scores(pool: &PgPool, project_id: i64) -> Result<(), DbError> {
    let now = i64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |elapsed| elapsed.as_secs()),
    )
    .unwrap_or(i64::MAX);
    let mut transaction = pool.begin().await?;
    let score = findings::recompute_asset_scores(&mut transaction, project_id, now).await?;
    findings::write_score_snapshot(&mut transaction, project_id, now, &score).await?;
    transaction.commit().await?;
    Ok(())
}

/// Lower-cases a vigil class and keeps `[a-z0-9._-]`, so it is safe inside a definition id.
fn class_slug(class: &str) -> String {
    let slug: String = class
        .trim()
        .chars()
        .take(MAX_CLASS_CHARS)
        .map(|character| {
            let lower = character.to_ascii_lowercase();
            if lower.is_ascii_alphanumeric() || matches!(lower, '.' | '_' | '-') {
                lower
            } else {
                '_'
            }
        })
        .collect();
    if slug.is_empty() {
        UNKNOWN_CLASS.to_owned()
    } else {
        slug
    }
}

fn category_of(slug: &str) -> Category {
    if EXPOSURE_CLASS_MARKERS
        .iter()
        .any(|marker| slug.contains(marker))
    {
        Category::Leakage
    } else {
        Category::Vulnerabilities
    }
}

fn title_of(slug: &str) -> String {
    let mut title = slug.replace(['-', '_', '.'], " ");
    if let Some(first) = title.get_mut(0..1) {
        first.make_ascii_uppercase();
    }
    title
}

fn severity_of(severity: ScannerSeverity) -> Severity {
    match severity {
        ScannerSeverity::Unknown | ScannerSeverity::Info => Severity::Info,
        ScannerSeverity::Low => Severity::Low,
        ScannerSeverity::Medium => Severity::Medium,
        ScannerSeverity::High => Severity::High,
        ScannerSeverity::Critical => Severity::Critical,
    }
}

/// The host of a normalised `scheme://host[:port]/...` location (brackets kept off IPv6 literals).
fn host_of_location(location: &str) -> Option<&str> {
    let authority = location.split_once("://")?.1.split(['/', '?']).next()?;
    let host = match authority.strip_prefix('[') {
        Some(rest) => rest.split_once(']')?.0,
        None => authority.split(':').next()?,
    };
    (!host.is_empty()).then_some(host)
}

async fn covered_assets_by_value(
    connection: &mut PgConnection,
    project_id: i64,
    asset_ids: &[i64],
) -> Result<HashMap<String, i64>, DbError> {
    let rows: Vec<(String, i64)> = sqlx::query_as(
        "SELECT value, id FROM assets WHERE project_id = $1 AND id = ANY($2) AND kind IN ('root_domain', 'hostname', 'ip')",
    )
    .bind(project_id)
    .bind(asset_ids)
    .fetch_all(connection)
    .await?;
    Ok(rows.into_iter().collect())
}

/// One transaction: definitions, findings and sightings, then closure and coverage of the covered assets.
async fn store_batch(pool: &PgPool, batch: &FindingBatch) -> Result<(), DbError> {
    let mut transaction = pool.begin().await?;
    let assets =
        covered_assets_by_value(&mut transaction, batch.project_id, &batch.covered_asset_ids)
            .await?;
    let mut seen: Vec<[u8; 32]> = Vec::new();
    for observation in &batch.observations {
        let Observation::Finding {
            id,
            class,
            severity,
            title,
            url,
            evidence,
            references,
            ..
        } = observation
        else {
            continue;
        };
        let Ok(location) = finding::normalise_location(Source::Vigil, url, None) else {
            tracing::warn!("dropping a vigil finding with an unusable URL");
            continue;
        };
        let Some(asset_id) = host_of_location(&location).and_then(|host| assets.get(host)) else {
            tracing::warn!("dropping a vigil finding for a host that was not tested");
            continue;
        };
        let slug = class_slug(class);
        let definition_id = format!("vigil:{slug}");
        let severity = severity_of(*severity);
        let class_title = title_of(&slug);
        findings::upsert_definition(
            &mut transaction,
            &NewDefinition {
                id: &definition_id,
                source: Source::Vigil,
                category: category_of(&slug),
                labels: &[],
                title: &class_title,
                description: "",
                why_it_matters: "",
                remediation: "",
                default_severity: severity,
                scored: true,
                provisional: false,
                informational: false,
                cwe: &[],
                cve: &[],
                version: DEFINITION_VERSION,
            },
        )
        .await?;
        let evidence = json!({
            "tool": "vigil",
            "id": id,
            "title": title,
            "url": url,
            "evidence": evidence,
            "references": references,
        });
        let recorded = findings::record_finding(
            &mut transaction,
            batch.project_id,
            &FindingObservation {
                asset_id: *asset_id,
                definition_id: &definition_id,
                location: &location,
                severity,
                confidence: Confidence::Likely,
                evidence: &evidence,
                run_id: Some(batch.run_id),
            },
        )
        .await?;
        findings::record_sighting(
            &mut transaction,
            batch.project_id,
            recorded.id,
            batch.run_id,
        )
        .await?;
        seen.push(recorded.fingerprint);
    }
    for asset_id in &batch.covered_asset_ids {
        findings::mark_fixed_if_covered(
            &mut transaction,
            batch.project_id,
            *asset_id,
            &[Source::Vigil],
            batch.run_id,
            &seen,
        )
        .await?;
        for category in VIGIL_COVERED_CATEGORIES {
            findings::upsert_coverage(
                &mut transaction,
                batch.project_id,
                *asset_id,
                category,
                CoverageStatus::Assessed,
                Some(batch.scan_job_id),
            )
            .await?;
        }
    }
    transaction.commit().await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classes_become_safe_definition_ids_and_titles() {
        assert_eq!(class_slug("SQL Injection;'"), "sql_injection__");
        assert_eq!(class_slug("  "), "unknown");
        assert_eq!(title_of("sql-injection"), "Sql injection");
        assert_eq!(category_of("exposure.git-config"), Category::Leakage);
        assert_eq!(category_of("sql-injection"), Category::Vulnerabilities);
    }

    #[test]
    fn the_host_is_read_from_a_normalised_location() {
        assert_eq!(
            host_of_location("https://a.example.com/x?y"),
            Some("a.example.com")
        );
        assert_eq!(
            host_of_location("http://a.example.com:8080/"),
            Some("a.example.com")
        );
        assert_eq!(
            host_of_location("https://[2001:db8::1]:8443/"),
            Some("2001:db8::1")
        );
        assert_eq!(host_of_location("nonsense"), None);
    }
}
