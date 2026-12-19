//! The external attack-surface graph (plan 4.8): edges derived from stored facts, toxic-combination rules as data
//! with a fixed-query interpreter, attack paths, and a bounded blast-radius query.
//!
//! Every query takes a project id and filters on it in each part of the statement, and the composite foreign keys
//! of the migration refuse a cross-project row (invariant 26). All SQL lives in [`sql`], where a test checks that.

mod blast;
mod derive;
mod edge;
mod evaluate;
mod job;
mod path;
mod rules;
pub mod sql;
mod technology;

pub use blast::{BlastNode, BlastRadius, MAX_DEPTH, MAX_EDGES, MAX_NODES, blast_radius};
pub use derive::{DeriveStats, derive_edges};
pub use edge::{EdgeKind, NodeKind};
pub use evaluate::{EvaluateStats, MAX_ANCHORS, evaluate_combinations, seed_rule_definitions};
pub use job::{EVALUATE_JOB_KIND, GraphJobPayload, enqueue_evaluate, run_evaluate_job};
pub use path::{PathEdgeView, PathFinding, PathNodeView, PathView, attack_path_view};
pub use rules::{Anchor, Condition, Escalation, Rule, builtin_rules, parse_rules};
pub use technology::labels_for as technology_labels;

#[derive(Debug, thiserror::Error)]
pub enum GraphError {
    #[error("unknown {0}")]
    Unknown(&'static str),
    #[error("invalid rule: {0}")]
    InvalidRule(&'static str),
    #[error("too many anchors in one evaluation")]
    TooManyAnchors,
    #[error("the job payload is invalid")]
    InvalidPayload,
    #[error("database error: {0}")]
    Db(#[from] limes_db::DbError),
    #[error("database error: {0}")]
    Sql(#[from] sqlx::Error),
    #[error("queue error: {0}")]
    Jobs(#[from] limes_jobs::JobsError),
}
