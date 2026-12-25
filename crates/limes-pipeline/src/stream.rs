//! Reads a tool's stdout lines, parses them and applies the observations in batches.

use crate::error::PipelineError;
use crate::ingest::{self, BATCH_SIZE, IngestContext};
use crate::intake::Fence;
use crate::observation_redaction::redact_observation;
use crate::plan::Parser;
use limes_scanners::{Observation, Scope};
use sqlx::PgPool;
use std::time::Duration;
use tokio::sync::mpsc;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

/// Most of a report kept in memory for the document parsers.
const MAX_DOCUMENT_BYTES: usize = 16 * 1024 * 1024;

pub(crate) struct Streamed {
    /// Parsed but not yet applied: the caller applies them together with the job's completion.
    pub leftover: Vec<Observation>,
    /// The whole stdout, only for tools that print one report.
    pub document: String,
    /// Part of stdout was dropped because it was too large.
    pub truncated: bool,
    pub parse_errors: u64,
}

pub(crate) struct StreamSettings<'a> {
    pub pool: &'a PgPool,
    pub fence: &'a Fence,
    pub context: &'a IngestContext<'a>,
    pub parser: Parser,
    pub scope: &'a Scope,
    pub batch_interval: Duration,
    /// Cancelled when a batch fails, so the tool stops instead of producing output nobody stores.
    pub abort_tool: &'a CancellationToken,
    pub redactor: &'a limes_exec::Redactor,
}

/// Applies a batch every [`BATCH_SIZE`] observations or `batch_interval`, each in its own transaction. A failing
/// batch writes nothing and ends the stream with an error.
pub(crate) async fn consume(
    mut lines: mpsc::Receiver<String>,
    settings: StreamSettings<'_>,
) -> Result<Streamed, PipelineError> {
    let collect_document = settings.parser.reads_stdout_document();
    let mut batch: Vec<Observation> = Vec::new();
    let mut document = String::new();
    let mut truncated = false;
    let mut parse_errors = 0u64;
    let mut last_flush = Instant::now();
    loop {
        let received =
            tokio::time::timeout_at(last_flush + settings.batch_interval, lines.recv()).await;
        let line = match received {
            Ok(Some(line)) => line,
            Ok(None) => break,
            Err(_) => {
                flush(&settings, &mut batch).await?;
                last_flush = Instant::now();
                continue;
            }
        };
        if collect_document {
            if document.len() + line.len() < MAX_DOCUMENT_BYTES {
                document.push_str(&line);
                document.push('\n');
            } else {
                truncated = true;
            }
            continue;
        }
        match settings.parser.parse_line(&line, settings.scope) {
            Ok(Some(mut observation)) => {
                redact_observation(settings.redactor, &mut observation);
                batch.push(observation);
            }
            Ok(None) => {}
            Err(_) => parse_errors += 1,
        }
        if batch.len() >= BATCH_SIZE {
            flush(&settings, &mut batch).await?;
            last_flush = Instant::now();
        }
    }
    Ok(Streamed {
        leftover: batch,
        document,
        truncated,
        parse_errors,
    })
}

async fn flush(
    settings: &StreamSettings<'_>,
    batch: &mut Vec<Observation>,
) -> Result<(), PipelineError> {
    if batch.is_empty() {
        return Ok(());
    }
    let result = apply(settings.pool, settings.fence, settings.context, batch).await;
    if result.is_err() {
        settings.abort_tool.cancel();
        return result;
    }
    batch.clear();
    Ok(())
}

/// One batch, one transaction: dropping the transaction on an error rolls everything back. A batch of an attempt
/// that no longer owns the job is refused.
pub(crate) async fn apply(
    pool: &PgPool,
    fence: &Fence,
    context: &IngestContext<'_>,
    batch: &[Observation],
) -> Result<(), PipelineError> {
    let mut transaction = pool.begin().await?;
    if !fence.holds(&mut transaction).await? {
        return Err(PipelineError::Superseded);
    }
    ingest::apply_batch(&mut transaction, context, batch).await?;
    transaction.commit().await?;
    Ok(())
}
