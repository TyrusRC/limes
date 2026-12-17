//! The `graph.evaluate_combinations` job: derive edges for the touched assets, then evaluate the rules for them
//! and for the assets that point at them (a bucket change re-evaluates the hosts that reference it).

use crate::evaluate::{EvaluateStats, MAX_ANCHORS, evaluate_combinations};
use crate::{GraphError, derive_edges, sql};
use limes_jobs::{Job, NewJob, Queue};
use serde::{Deserialize, Serialize};
use sqlx::{PgConnection, PgPool};
use std::collections::BTreeSet;

pub const EVALUATE_JOB_KIND: &str = "graph.evaluate_combinations";
const JOB_PRIORITY: i16 = 0;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct GraphJobPayload {
    pub asset_ids: Vec<i64>,
}

/// Enqueues evaluation jobs for the touched assets, at most [`MAX_ANCHORS`] per job, inside the caller's
/// transaction (the outbox rule of plan 4.4). A job for the same chunk that is already queued is not duplicated.
pub async fn enqueue_evaluate(
    connection: &mut PgConnection,
    project_id: i64,
    asset_ids: &[i64],
    run_id: Option<i64>,
) -> Result<u64, GraphError> {
    let unique: BTreeSet<i64> = asset_ids.iter().copied().collect();
    let ordered: Vec<i64> = unique.into_iter().collect();
    let mut enqueued = 0;
    for chunk in ordered.chunks(MAX_ANCHORS) {
        let mut job = NewJob::new(Queue::Scan, EVALUATE_JOB_KIND, project_id);
        job.run_id = run_id;
        job.priority = JOB_PRIORITY;
        job.payload = serde_json::to_value(GraphJobPayload {
            asset_ids: chunk.to_vec(),
        })
        .map_err(|_| GraphError::InvalidPayload)?;
        job.dedupe_key = Some(format!("graph:{project_id}:{}:{}", chunk[0], chunk.len()));
        if limes_jobs::enqueue(&mut *connection, &job).await?.is_some() {
            enqueued += 1;
        }
    }
    Ok(enqueued)
}

/// Runs one claimed evaluation job. The caller completes or fails the queue row.
pub async fn run_evaluate_job(pool: &PgPool, job: &Job) -> Result<EvaluateStats, GraphError> {
    let payload: GraphJobPayload =
        serde_json::from_value(job.payload.clone()).map_err(|_| GraphError::InvalidPayload)?;
    if payload.asset_ids.len() > MAX_ANCHORS {
        return Err(GraphError::InvalidPayload);
    }
    derive_edges(pool, job.project_id, &payload.asset_ids, job.run_id).await?;
    let mut anchors: BTreeSet<i64> = payload.asset_ids.iter().copied().collect();
    let neighbours: Vec<(i64,)> = sqlx::query_as(sql::INCOMING_NEIGHBOUR_ASSETS)
        .bind(job.project_id)
        .bind(&payload.asset_ids)
        .fetch_all(pool)
        .await?;
    anchors.extend(neighbours.into_iter().map(|(asset,)| asset));
    let anchors: Vec<i64> = anchors.into_iter().take(MAX_ANCHORS).collect();
    evaluate_combinations(pool, job.project_id, &anchors).await
}
