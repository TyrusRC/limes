//! Storage of the page change watch: the accepted page of each web service and what was seen last.

use sqlx::{PgConnection, PgPool};

use crate::findings::record_finding_events;
use crate::{DbError, record_audit_event};

pub const PAGE_ACCEPTED_ACTION: &str = "page_change_accepted";

/// The accepted page of one service, and the finding raised for it, if any.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Watch {
    pub accepted_title: String,
    pub accepted_simhash: u64,
    pub finding_id: Option<i64>,
}

// PostgreSQL has no unsigned integers: the simhash is stored as the same 64 bits.
fn stored(simhash: u64) -> i64 {
    i64::from_ne_bytes(simhash.to_ne_bytes())
}

fn loaded(simhash: i64) -> u64 {
    u64::from_ne_bytes(simhash.to_ne_bytes())
}

/// Records what a probe saw. The first page seen of a service becomes the accepted one. `None` when the asset is not
/// of this project.
pub async fn observe(
    connection: &mut PgConnection,
    project_id: i64,
    asset_id: i64,
    service: &str,
    title: &str,
    simhash: u64,
) -> Result<Option<Watch>, DbError> {
    let row: Option<(String, i64, Option<i64>)> = sqlx::query_as(
        "INSERT INTO page_watch (project_id, asset_id, service, baseline_title, baseline_simhash, current_title,
                                 current_simhash)
         SELECT project_id, id, $3, $4, $5, $4, $5 FROM assets WHERE project_id = $1 AND id = $2
         ON CONFLICT (asset_id, service) DO UPDATE SET
            current_title = excluded.current_title, current_simhash = excluded.current_simhash, current_at = now()
         RETURNING baseline_title, baseline_simhash, finding_id",
    )
    .bind(project_id)
    .bind(asset_id)
    .bind(service)
    .bind(title)
    .bind(stored(simhash))
    .fetch_optional(connection)
    .await?;
    Ok(row.map(|(accepted_title, simhash, finding_id)| Watch {
        accepted_title,
        accepted_simhash: loaded(simhash),
        finding_id,
    }))
}

/// Remembers which finding belongs to a service's page.
pub async fn link(
    connection: &mut PgConnection,
    project_id: i64,
    asset_id: i64,
    service: &str,
    finding_id: i64,
) -> Result<(), DbError> {
    sqlx::query(
        "UPDATE page_watch SET finding_id = $4 WHERE project_id = $1 AND asset_id = $2 AND service = $3",
    )
    .bind(project_id)
    .bind(asset_id)
    .bind(service)
    .bind(finding_id)
    .execute(connection)
    .await?;
    Ok(())
}

/// Marks the finding fixed if it is open.
pub async fn close(
    connection: &mut PgConnection,
    project_id: i64,
    finding_id: i64,
) -> Result<bool, DbError> {
    let closed = sqlx::query(
        "UPDATE findings SET status = 'fixed', fixed_at = now()
         WHERE project_id = $1 AND id = $2 AND status IN ('open', 'regressed')",
    )
    .bind(project_id)
    .bind(finding_id)
    .execute(&mut *connection)
    .await?
    .rows_affected()
        > 0;
    if closed {
        record_finding_events(connection, project_id, "finding.fixed", &[finding_id]).await?;
    }
    Ok(closed)
}

/// The simhash of the page that [`accept`] would accept for this finding.
pub async fn pending(
    pool: &PgPool,
    project_id: i64,
    finding_id: i64,
) -> Result<Option<u64>, DbError> {
    let simhash: Option<i64> = sqlx::query_scalar(
        "SELECT current_simhash FROM page_watch WHERE project_id = $1 AND finding_id = $2",
    )
    .bind(project_id)
    .bind(finding_id)
    .fetch_optional(pool)
    .await?;
    Ok(simhash.map(loaded))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AcceptOutcome {
    Accepted,
    /// No page is watched for this finding.
    NothingToAccept,
    /// The page changed again after the person looked at it, so nothing was accepted.
    Changed,
    NotOpen,
}

/// For an asset whose probe removed `http` facts: closes the open finding of each watched service that is gone. The
/// watch row keeps its accepted page, so a page that comes back defaced is still compared against the baseline.
/// Runs in the caller's transaction.
pub async fn close_vanished(
    connection: &mut PgConnection,
    project_id: i64,
    asset_id: i64,
) -> Result<(), DbError> {
    let gone: Vec<(String, i64)> = sqlx::query_as(
        "SELECT w.service, w.finding_id FROM page_watch w
         WHERE w.project_id = $1 AND w.asset_id = $2 AND w.finding_id IS NOT NULL
           AND NOT EXISTS (SELECT 1 FROM asset_facts f
                           WHERE f.project_id = w.project_id AND f.asset_id = w.asset_id
                             AND f.kind = 'http' AND f.key = w.service)
         FOR UPDATE OF w",
    )
    .bind(project_id)
    .bind(asset_id)
    .fetch_all(&mut *connection)
    .await?;
    for (service, finding_id) in gone {
        close(connection, project_id, finding_id).await?;
        sqlx::query(
            "UPDATE page_watch SET finding_id = NULL WHERE project_id = $1 AND asset_id = $2 AND service = $3",
        )
        .bind(project_id)
        .bind(asset_id)
        .bind(service)
        .execute(&mut *connection)
        .await?;
    }
    Ok(())
}

/// Makes the last seen page the accepted one and closes its finding. `seen` is the page the person looked at: a
/// later one is never accepted unseen. The audit event is written in the same transaction.
pub async fn accept(
    pool: &PgPool,
    project_id: i64,
    finding_id: i64,
    actor_id: i64,
    seen: u64,
) -> Result<AcceptOutcome, DbError> {
    let mut transaction = pool.begin().await?;
    // The watch row is locked first, the order a probe uses, so the two cannot deadlock.
    let current: Option<i64> = sqlx::query_scalar(
        "SELECT current_simhash FROM page_watch WHERE project_id = $1 AND finding_id = $2 FOR UPDATE",
    )
    .bind(project_id)
    .bind(finding_id)
    .fetch_optional(&mut *transaction)
    .await?;
    let Some(current) = current else {
        return Ok(AcceptOutcome::NothingToAccept);
    };
    if loaded(current) != seen {
        return Ok(AcceptOutcome::Changed);
    }
    if !close(&mut transaction, project_id, finding_id).await? {
        return Ok(AcceptOutcome::NotOpen);
    }
    sqlx::query(
        "UPDATE page_watch SET baseline_title = current_title, baseline_simhash = current_simhash,
                accepted_at = now(), accepted_by = $3
         WHERE project_id = $1 AND finding_id = $2",
    )
    .bind(project_id)
    .bind(finding_id)
    .bind(actor_id)
    .execute(&mut *transaction)
    .await?;
    record_audit_event(
        &mut *transaction,
        Some(actor_id),
        Some(project_id),
        PAGE_ACCEPTED_ACTION,
        &finding_id.to_string(),
    )
    .await?;
    transaction.commit().await?;
    Ok(AcceptOutcome::Accepted)
}
