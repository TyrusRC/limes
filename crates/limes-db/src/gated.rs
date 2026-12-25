//! The once-per-service limit of templates with side effects (`gated_template_runs`, migration 0220).

use crate::DbError;
use sqlx::{PgConnection, PgPool};

/// Records that a run is about to run this template against this service. `false`, with the skip recorded, when it
/// already ran there and no person has resolved its finding since.
pub async fn claim(
    pool: &PgPool,
    project_id: i64,
    run_id: i64,
    service: &str,
    template_id: &str,
) -> Result<bool, DbError> {
    let claimed = sqlx::query(
        "INSERT INTO gated_template_runs AS g (project_id, service, template_id, run_id) VALUES ($1, $2, $3, $4)
         ON CONFLICT (project_id, service, template_id) DO UPDATE
            SET run_id = excluded.run_id, claimed_at = now(), released = false, outcome = 'unknown'
            WHERE g.released",
    )
    .bind(project_id)
    .bind(service)
    .bind(template_id)
    .bind(run_id)
    .execute(pool)
    .await?
    .rows_affected()
        == 1;
    if !claimed {
        sqlx::query(
            "INSERT INTO gated_template_skips (project_id, run_id, service, template_id) VALUES ($1, $2, $3, $4)
             ON CONFLICT DO NOTHING",
        )
        .bind(project_id)
        .bind(run_id)
        .bind(service)
        .bind(template_id)
        .execute(pool)
        .await?;
    }
    Ok(claimed)
}

/// Notes which finding a gated template produced. Nothing for a template that is not gated.
pub async fn link_finding(
    connection: &mut PgConnection,
    project_id: i64,
    service: &str,
    template_id: &str,
    finding_id: i64,
) -> Result<(), DbError> {
    sqlx::query(
        "INSERT INTO gated_finding_links (project_id, finding_id, service, template_id)
         SELECT project_id, $4, service, template_id FROM gated_template_runs
         WHERE project_id = $1 AND service = $2 AND template_id = $3
         ON CONFLICT DO NOTHING",
    )
    .bind(project_id)
    .bind(service)
    .bind(template_id)
    .bind(finding_id)
    .execute(connection)
    .await?;
    Ok(())
}

/// Whether a gated template produced this finding, so that only a person can resolve it.
pub async fn produced(pool: &PgPool, project_id: i64, finding_id: i64) -> Result<bool, DbError> {
    Ok(sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM gated_finding_links WHERE project_id = $1 AND finding_id = $2)",
    )
    .bind(project_id)
    .bind(finding_id)
    .fetch_one(pool)
    .await?)
}

/// Locks the attempts that produced this finding until the transaction ends, so that two people resolving two
/// findings of one attempt cannot each see the other's as still open.
pub(crate) async fn lock_attempts(
    connection: &mut PgConnection,
    project_id: i64,
    finding_id: i64,
) -> Result<(), DbError> {
    // `NO KEY`: a scan adding a link at the same time is not blocked.
    sqlx::query(
        "SELECT 1 FROM gated_template_runs g
         WHERE g.project_id = $1 AND EXISTS (
             SELECT 1 FROM gated_finding_links l
             WHERE l.project_id = g.project_id AND l.service = g.service AND l.template_id = g.template_id
               AND l.finding_id = $2)
         ORDER BY g.service, g.template_id
         FOR NO KEY UPDATE",
    )
    .bind(project_id)
    .bind(finding_id)
    .execute(connection)
    .await?;
    Ok(())
}

/// Allows one more run of each attempt that produced this finding and has no finding left open.
pub(crate) async fn release(
    connection: &mut PgConnection,
    project_id: i64,
    finding_id: i64,
) -> Result<(), DbError> {
    sqlx::query(
        "UPDATE gated_template_runs g SET released = true
         WHERE g.project_id = $1
           AND EXISTS (
               SELECT 1 FROM gated_finding_links l
               WHERE l.project_id = g.project_id AND l.service = g.service AND l.template_id = g.template_id
                 AND l.finding_id = $2)
           AND NOT EXISTS (
               SELECT 1 FROM gated_finding_links l
               JOIN findings f ON f.project_id = l.project_id AND f.id = l.finding_id
               WHERE l.project_id = g.project_id AND l.service = g.service AND l.template_id = g.template_id
                 AND f.status IN ('open', 'regressed'))",
    )
    .bind(project_id)
    .bind(finding_id)
    .execute(connection)
    .await?;
    Ok(())
}

/// Notes that the attempts of this run on these `(service, template id)` pairs gave a result.
pub async fn complete(
    connection: &mut PgConnection,
    project_id: i64,
    run_id: i64,
    attempts: &[(String, &str)],
) -> Result<(), DbError> {
    for (service, template_id) in attempts {
        sqlx::query(
            "UPDATE gated_template_runs SET outcome = 'completed'
             WHERE project_id = $1 AND run_id = $2 AND service = $3 AND template_id = $4",
        )
        .bind(project_id)
        .bind(run_id)
        .bind(service)
        .bind(template_id)
        .execute(&mut *connection)
        .await?;
    }
    Ok(())
}

/// `(service, template id)` pairs a run tried without getting a result, in order. Only meaningful once the run has
/// ended.
pub async fn unknown(
    pool: &PgPool,
    project_id: i64,
    run_id: i64,
) -> Result<Vec<(String, String)>, DbError> {
    Ok(sqlx::query_as(
        "SELECT service, template_id FROM gated_template_runs
         WHERE project_id = $1 AND run_id = $2 AND outcome = 'unknown' ORDER BY service, template_id LIMIT 500",
    )
    .bind(project_id)
    .bind(run_id)
    .fetch_all(pool)
    .await?)
}

/// `(service, template id)` pairs a run left out, in order.
pub async fn skipped(
    pool: &PgPool,
    project_id: i64,
    run_id: i64,
) -> Result<Vec<(String, String)>, DbError> {
    Ok(sqlx::query_as(
        "SELECT service, template_id FROM gated_template_skips
         WHERE project_id = $1 AND run_id = $2 ORDER BY service, template_id LIMIT 500",
    )
    .bind(project_id)
    .bind(run_id)
    .fetch_all(pool)
    .await?)
}
