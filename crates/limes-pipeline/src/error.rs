use limes_db::DbError;
use limes_db::scans::ScanError;
use limes_exec::ExecError;
use limes_jobs::JobsError;

/// Failures inside the worker. Messages never echo tool output or target values: both are attacker-controlled.
#[derive(Debug, thiserror::Error)]
pub enum PipelineError {
    #[error("database error: {0}")]
    Db(#[from] DbError),
    #[error("scan repository error: {0}")]
    Scans(#[from] ScanError),
    #[error("queue error: {0}")]
    Jobs(#[from] JobsError),
    #[error("database error: {0}")]
    Sql(#[from] sqlx::Error),
    #[error("graph error: {0}")]
    Graph(#[from] limes_graph::GraphError),
    #[error("supervisor error: {0}")]
    Exec(#[from] ExecError),
    #[error("i/o error: {0}")]
    Io(#[from] std::io::Error),
    #[error("tool binary `{0}` is missing or not executable in the tools directory")]
    ToolMissing(&'static str),
    #[error("the nuclei template bundle is missing or empty in the tools directory")]
    TemplatesMissing,
    #[error("no vetted template matches the tags and severities of this custom scan")]
    NothingSelected,
    #[error("a newer attempt owns this job")]
    Superseded,
    #[error("the job payload is invalid")]
    InvalidPayload,
    #[error("a target or identity header was refused by validation")]
    InvalidTarget,
    #[error("a monitoring dependency is unavailable or rate limiting; retrying later")]
    ProviderUnavailable,
    #[error("the monitoring provider refused the request or sent an unusable answer")]
    ProviderRejected,
}
