//! Exploit intelligence per CVE (`cve_intel`, a global catalogue) and the project's view of its open CVEs.

use sqlx::PgPool;

use crate::DbError;

/// Intelligence older than this is read again.
const MAX_AGE_HOURS: i32 = 24;

/// What the feeds say about one CVE. `None` scores keep whatever is stored.
#[derive(Debug, Clone, PartialEq)]
pub struct FeedEntry {
    pub cve: String,
    pub epss: Option<f32>,
    pub epss_percentile: Option<f32>,
    /// Whether the CVE is in the KEV catalogue.
    pub kev: bool,
    /// `YYYY-MM-DD`, a real calendar date, when the catalogue gives one.
    pub kev_added: Option<String>,
}

/// Whether any CVE on a finding has no intelligence yet, or only old intelligence.
pub async fn sync_is_due(pool: &PgPool) -> Result<bool, DbError> {
    Ok(sqlx::query_scalar(
        "SELECT EXISTS (
            SELECT 1 FROM finding_cves fc LEFT JOIN cve_intel ci ON ci.cve = fc.cve
            WHERE ci.synced_at IS NULL OR ci.synced_at < now() - make_interval(hours => $1))",
    )
    .bind(MAX_AGE_HOURS)
    .fetch_one(pool)
    .await?)
}

/// Every CVE some finding carries.
pub async fn tracked_cves(pool: &PgPool) -> Result<Vec<String>, DbError> {
    Ok(
        sqlx::query_scalar("SELECT DISTINCT cve FROM finding_cves ORDER BY cve")
            .fetch_all(pool)
            .await?,
    )
}

/// Stores what the feeds say, which for KEV is authoritative in both directions. Returns every project holding
/// one of these CVEs, to be scored again: all of them, so a rescore that failed is repeated by the next sync.
pub async fn store_feed(pool: &PgPool, entries: &[FeedEntry]) -> Result<Vec<i64>, DbError> {
    let cves: Vec<&str> = entries.iter().map(|entry| entry.cve.as_str()).collect();
    let epss: Vec<Option<f32>> = entries.iter().map(|entry| entry.epss).collect();
    let percentiles: Vec<Option<f32>> = entries.iter().map(|entry| entry.epss_percentile).collect();
    let kev: Vec<bool> = entries.iter().map(|entry| entry.kev).collect();
    let added: Vec<Option<&str>> = entries
        .iter()
        .map(|entry| entry.kev_added.as_deref())
        .collect();
    let mut transaction = pool.begin().await?;
    sqlx::query(
        "INSERT INTO cve_intel (cve, epss, epss_pct, kev, kev_added, synced_at)
         SELECT cve, epss, epss_pct, kev, kev_added::date, now()
         FROM unnest($1::text[], $2::real[], $3::real[], $4::bool[], $5::text[])
              AS n (cve, epss, epss_pct, kev, kev_added)
         ON CONFLICT (cve) DO UPDATE SET
            epss = coalesce(excluded.epss, cve_intel.epss),
            epss_pct = coalesce(excluded.epss_pct, cve_intel.epss_pct),
            kev = excluded.kev,
            kev_added = excluded.kev_added,
            synced_at = excluded.synced_at,
            updated_at = now()",
    )
    .bind(&cves)
    .bind(&epss)
    .bind(&percentiles)
    .bind(&kev)
    .bind(&added)
    .execute(&mut *transaction)
    .await?;
    let projects = sqlx::query_scalar(
        "SELECT DISTINCT project_id FROM finding_cves WHERE cve = ANY($1) ORDER BY project_id",
    )
    .bind(&cves)
    .fetch_all(&mut *transaction)
    .await?;
    transaction.commit().await?;
    Ok(projects)
}

/// One CVE with open findings in a project.
#[derive(Debug, sqlx::FromRow)]
pub struct ProjectCve {
    pub cve: String,
    pub cvss: Option<f32>,
    pub epss: Option<f32>,
    pub kev: bool,
    pub kev_added: Option<String>,
    pub asset_count: i64,
    /// False when every finding rests on a version number alone.
    pub confirmed: bool,
}

/// Exploited ones first, then by EPSS, then by CVSS. Waived and fixed findings do not count.
pub async fn list_project_cves(pool: &PgPool, project_id: i64) -> Result<Vec<ProjectCve>, DbError> {
    let sql = format!(
        "SELECT fc.cve, ci.cvss, ci.epss, coalesce(ci.kev, false) AS kev,
                ci.kev_added::text AS kev_added,
                count(DISTINCT f.asset_id) AS asset_count,
                bool_or(f.confidence <> 'unverified') AS confirmed
         FROM findings f
         JOIN finding_cves fc ON fc.project_id = f.project_id AND fc.finding_id = f.id
         JOIN assets a ON a.project_id = f.project_id AND a.id = f.asset_id
         LEFT JOIN cve_intel ci ON ci.cve = fc.cve
         {lateral}
         WHERE f.project_id = $1 AND f.status IN ('open', 'regressed') AND a.state <> 'retired'
           AND active_waiver.kind IS NULL
         GROUP BY fc.cve, ci.cvss, ci.epss, ci.kev, ci.kev_added
         ORDER BY kev DESC, ci.epss DESC NULLS LAST, ci.cvss DESC NULLS LAST, fc.cve",
        lateral = crate::findings::waiver_lateral("now()")
    );
    Ok(sqlx::query_as(sqlx::AssertSqlSafe(sql))
        .bind(project_id)
        .fetch_all(pool)
        .await?)
}

/// One CVE of a finding with what is known about it.
#[derive(Debug, sqlx::FromRow)]
pub struct FindingCve {
    pub cve: String,
    pub cvss: Option<f32>,
    pub epss: Option<f32>,
    pub kev: bool,
    pub kev_added: Option<String>,
}

/// The CVEs of one finding of this project, exploited ones first.
pub async fn finding_cves(
    pool: &PgPool,
    project_id: i64,
    finding_id: i64,
) -> Result<Vec<FindingCve>, DbError> {
    Ok(sqlx::query_as(
        "SELECT fc.cve, ci.cvss, ci.epss, coalesce(ci.kev, false) AS kev, ci.kev_added::text AS kev_added
         FROM finding_cves fc LEFT JOIN cve_intel ci ON ci.cve = fc.cve
         WHERE fc.project_id = $1 AND fc.finding_id = $2
         ORDER BY kev DESC, ci.epss DESC NULLS LAST, ci.cvss DESC NULLS LAST, fc.cve",
    )
    .bind(project_id)
    .bind(finding_id)
    .fetch_all(pool)
    .await?)
}
