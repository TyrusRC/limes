//! Read models of the project overview page: the live score and the stored history of snapshots.

use std::collections::HashMap;
use std::time::{SystemTime, UNIX_EPOCH};

use limes_scoring as scoring;
use sqlx::PgPool;

use crate::DbError;
use crate::findings::{category_name, load_scoring_input};

const MAX_SNAPSHOTS: i64 = 365;
const MAX_PENALTIES_SHOWN: usize = 5;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CategoryView {
    pub category: &'static str,
    /// `None` means "Not assessed".
    pub score: Option<u16>,
    pub open_issues: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PenaltyView {
    pub asset_value: String,
    pub definition_id: String,
    pub definition_title: String,
    pub category: &'static str,
    pub points: u16,
}

/// The score of the project as of now, computed from the open findings, waivers and coverage.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScoreView {
    pub model_version: &'static str,
    /// `None` means "Not assessed"; a score is never invented.
    pub score: Option<u16>,
    pub grade: Option<String>,
    pub coverage_permille: u16,
    pub unscored_assets: u32,
    pub open_issues: u32,
    pub categories: Vec<CategoryView>,
    pub top_penalties: Vec<PenaltyView>,
}

fn unix_now() -> i64 {
    i64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |elapsed| elapsed.as_secs()),
    )
    .unwrap_or(i64::MAX)
}

/// Scores the project now. Nothing is written.
pub async fn current_score(pool: &PgPool, project_id: i64) -> Result<ScoreView, DbError> {
    let mut connection = pool.acquire().await?;
    let loaded = load_scoring_input(&mut connection, project_id, unix_now()).await?;
    drop(connection);
    let output = scoring::score(&loaded.input);

    let penalty_asset_ids: Vec<i64> = output
        .penalties
        .iter()
        .take(MAX_PENALTIES_SHOWN)
        .map(|penalty| penalty.asset_id as i64)
        .collect();
    let asset_values = crate::assets::values_by_id(pool, project_id, &penalty_asset_ids).await?;
    let definition_ids: Vec<String> = output
        .penalties
        .iter()
        .take(MAX_PENALTIES_SHOWN)
        .filter_map(|penalty| {
            loaded
                .definitions
                .get(penalty.definition_id as usize)
                .cloned()
        })
        .collect();
    let titles: HashMap<String, String> =
        sqlx::query_as("SELECT id, title FROM finding_definitions WHERE id = ANY($1)")
            .bind(&definition_ids)
            .fetch_all(pool)
            .await?
            .into_iter()
            .collect();

    let top_penalties = output
        .penalties
        .iter()
        .take(MAX_PENALTIES_SHOWN)
        .filter_map(|penalty| {
            let definition_id = loaded.definitions.get(penalty.definition_id as usize)?;
            Some(PenaltyView {
                asset_value: asset_values.get(&(penalty.asset_id as i64))?.clone(),
                definition_id: definition_id.clone(),
                definition_title: titles.get(definition_id).cloned().unwrap_or_default(),
                category: category_name(penalty.category),
                points: penalty.points,
            })
        })
        .collect();
    Ok(ScoreView {
        model_version: output.model_version,
        score: output.score,
        grade: output.grade.map(|grade| format!("{grade:?}")),
        coverage_permille: output.coverage.ratio_permille,
        unscored_assets: output.coverage.unscored_assets,
        open_issues: output.open_issues,
        categories: output
            .categories
            .iter()
            .map(|entry| CategoryView {
                category: category_name(entry.category),
                score: entry.score,
                open_issues: entry.open_issues,
            })
            .collect(),
        top_penalties,
    })
}

/// One stored daily score of the project.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct SnapshotRow {
    pub date: String,
    pub score: Option<i16>,
    pub grade: Option<String>,
    pub open_issues: i32,
    pub coverage_permille: i16,
}

/// The newest snapshots first.
pub async fn snapshots(
    pool: &PgPool,
    project_id: i64,
    limit: i64,
) -> Result<Vec<SnapshotRow>, DbError> {
    Ok(sqlx::query_as(
        "SELECT date::text AS date, score, grade, open_issues, coverage_permille
         FROM score_snapshots WHERE project_id = $1 ORDER BY date DESC LIMIT $2",
    )
    .bind(project_id)
    .bind(limit.clamp(1, MAX_SNAPSHOTS))
    .fetch_all(pool)
    .await?)
}
