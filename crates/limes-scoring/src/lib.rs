//! `limes-score-v2`: the pure risk score model (see `docs/ARCHITECTURE-PLAN.md`, section 4.7).
//!
//! The crate does no I/O and uses integer arithmetic only, so a given [`ProjectInput`] always produces the same
//! [`ScoreOutput`] on every platform, whatever the order of assets, findings and coverage rows.
//!
//! # Readings of the plan where it is ambiguous
//!
//! The most conservative reading (the one that never flatters a score) was chosen each time.
//!
//! - **Ceilings ignore coverage.** A confident critical or high caps the asset score even when its category is not
//!   assessed. Findings of a zero-weight category (brand) never cap.
//! - **Deduplication keeps the costliest.** Findings of one definition on one asset collapse to the highest
//!   `confidence factor * points(effective severity)`; the ceiling uses the highest confident effective severity.
//!   A KEV flag raises that finding's severity, so informational findings on a scored definition become low.
//! - **Coverage rows must be fresh and unanimous.** A category counts as assessed or not applicable only if every
//!   row for it is no older than 30 days (and not dated in the future), is not `NotAssessed`, and all rows agree.
//!   `NotApplicable` rows must be fresh too.
//! - **Waiver expiry is exclusive.** A waiver with `expires_at <= now` no longer applies.
//! - **Category roll-up.** The project category score is the P10 over every asset that assessed the category, scored
//!   or not, as the plan words it.
//! - **Per-asset category score** is `950 * S_c / 100`, rounded half up and capped by that category's own ceiling.
//! - **Rounding.** All divisions round half up; the asset score is rounded once, from exact integer arithmetic.
//! - **Top penalties** are the five issues (over all assets) whose removal raises their asset's headline score
//!   the most; issues with no marginal effect, for example masked by a ceiling, are omitted. Ties order by asset,
//!   definition and category.
//! - **Open issue counts** count distinct (asset, definition, category) triples that are not under an active waiver,
//!   including zero-cost classes, so they reconcile with the Issues page (invariant 13).
//! - **Project coverage** is the mean over all input assets; assets with no coverage rows count as 0.
//! - **Duplicate asset ids** are not merged: each entry is scored independently.

mod asset;
mod curve;
mod model;
mod project;
pub mod v3;
mod weights;

pub use model::*;
pub use project::score;
pub use weights::MODEL_VERSION;
