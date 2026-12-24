//! Read models of the project overview page: the live score and the stored history of snapshots.

use std::collections::{BTreeSet, HashMap};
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
    pub preview: PreviewView,
}

/// What the shadow model would say about the same findings. It is not the rating and is never stored.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreviewView {
    pub model_version: &'static str,
    pub score: Option<u16>,
    pub included_assets: u32,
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
    let preview = scoring::v3::project_rating(&loaded.estate);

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
        preview: PreviewView {
            model_version: scoring::v3::MODEL_VERSION,
            score: preview.score,
            included_assets: preview.included_hosts,
        },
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

/// What fixing every finding of one definition would give back.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IssueGain {
    /// Points the project score gains. Often zero: the project score follows its weakest assets.
    pub project: u16,
    /// Points gained over all assets together, which still ranks issues when the project score does not move.
    pub assets: u32,
}

/// The gain of fixing each definition that has an open finding. The project is scored again without it, so it is
/// the model's own answer and not an estimate. Empty when the project is not assessed.
pub async fn issue_gains(
    pool: &PgPool,
    project_id: i64,
) -> Result<HashMap<String, IssueGain>, DbError> {
    let mut connection = pool.acquire().await?;
    let loaded = load_scoring_input(&mut connection, project_id, unix_now()).await?;
    drop(connection);
    Ok(gains(&loaded.input)
        .into_iter()
        .filter_map(|(definition, gain)| {
            let definition = usize::try_from(definition).ok()?;
            Some((loaded.definitions.get(definition)?.clone(), gain))
        })
        .collect())
}

/// The rating of one asset and what fixing its findings would change.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AssetRating {
    /// `None` means "Not assessed".
    pub score: Option<u16>,
    pub grade: Option<String>,
    pub coverage_permille: u16,
    /// The asset's score with every open finding fixed.
    pub score_if_all_fixed: Option<u16>,
    /// Per definition: `assets` is what this asset gains when it is fixed here, `project` what the rating gains.
    pub fixes: HashMap<String, IssueGain>,
}

/// Scores one asset as of now, by the same model as the project. `None` when the asset is not rated at all, such as
/// a candidate.
pub async fn asset_rating(
    pool: &PgPool,
    project_id: i64,
    asset_id: i64,
) -> Result<Option<AssetRating>, DbError> {
    let mut connection = pool.acquire().await?;
    let loaded = load_scoring_input(&mut connection, project_id, unix_now()).await?;
    drop(connection);
    let Ok(id) = scoring::AssetId::try_from(asset_id) else {
        return Ok(None);
    };
    Ok(
        rate_asset(&loaded.input, id).map(|(rating, fixes)| AssetRating {
            fixes: fixes
                .into_iter()
                .filter_map(|(definition, gain)| {
                    let definition = usize::try_from(definition).ok()?;
                    Some((loaded.definitions.get(definition)?.clone(), gain))
                })
                .collect(),
            ..rating
        }),
    )
}

/// The rating without its `fixes`, and those by definition.
fn rate_asset(
    input: &scoring::ProjectInput,
    id: scoring::AssetId,
) -> Option<(AssetRating, Vec<(scoring::DefinitionId, IssueGain)>)> {
    let position = input.assets.iter().position(|asset| asset.id == id)?;
    let rate = |input: &scoring::ProjectInput| {
        let output = scoring::score(input);
        let asset = output.assets.into_iter().find(|asset| asset.asset_id == id);
        (output.score, asset)
    };
    let without = |is_fixed: &dyn Fn(scoring::DefinitionId) -> bool| {
        let mut fixed = input.clone();
        fixed.assets[position]
            .findings
            .retain(|finding| !is_fixed(finding.definition_id));
        rate(&fixed)
    };
    let gain = |new: Option<u16>, old: Option<u16>| {
        new.zip(old).map_or(0, |(new, old)| new.saturating_sub(old))
    };
    let (project_score, asset) = rate(input);
    let asset = asset?;
    let definitions: BTreeSet<scoring::DefinitionId> = input.assets[position]
        .findings
        .iter()
        .map(|finding| finding.definition_id)
        .collect();
    let fixes = if asset.score.is_some() {
        definitions
            .into_iter()
            .map(|definition| {
                let (project, fixed) = without(&|other| other == definition);
                let assets = gain(fixed.and_then(|asset| asset.score), asset.score);
                let project = gain(project, project_score);
                (
                    definition,
                    IssueGain {
                        project,
                        assets: u32::from(assets),
                    },
                )
            })
            .collect()
    } else {
        Vec::new()
    };
    let rating = AssetRating {
        score: asset.score,
        grade: asset
            .score
            .map(|score| format!("{:?}", scoring::Grade::from_score(score))),
        coverage_permille: asset.coverage_permille,
        score_if_all_fixed: without(&|_| true).1.and_then(|asset| asset.score),
        fixes: HashMap::new(),
    };
    Some((rating, fixes))
}

fn gains(input: &scoring::ProjectInput) -> Vec<(scoring::DefinitionId, IssueGain)> {
    let before = scoring::score(input);
    let Some(score) = before.score else {
        return Vec::new();
    };
    let definitions: BTreeSet<scoring::DefinitionId> = input
        .assets
        .iter()
        .flat_map(|asset| asset.findings.iter().map(|finding| finding.definition_id))
        .collect();
    definitions
        .into_iter()
        .map(|definition| {
            let mut without = input.clone();
            for asset in &mut without.assets {
                asset
                    .findings
                    .retain(|finding| finding.definition_id != definition);
            }
            let after = scoring::score(&without);
            // Both lists are ordered by asset id and hold the same assets.
            let assets = before
                .assets
                .iter()
                .zip(&after.assets)
                .filter_map(|(old, new)| Some(u32::from(new.score?.saturating_sub(old.score?))))
                .sum();
            let project = after.score.unwrap_or(score).saturating_sub(score);
            (definition, IssueGain { project, assets })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn finding(definition_id: u64, severity: scoring::Severity) -> scoring::Finding {
        scoring::Finding {
            definition_id,
            class: scoring::DefinitionClass::Scored,
            category: scoring::Category::Website,
            severity,
            is_kev: false,
            confidence: scoring::Confidence::Verified,
            waiver: None,
        }
    }

    fn asset(id: u64, findings: Vec<scoring::Finding>, assessed: bool) -> scoring::AssetInput {
        let status = if assessed {
            scoring::CoverageStatus::Assessed
        } else {
            scoring::CoverageStatus::NotAssessed
        };
        scoring::AssetInput {
            id,
            findings,
            coverage: scoring::Category::ALL
                .into_iter()
                .map(|category| scoring::CategoryCoverage {
                    category,
                    status,
                    checked_at: 1_000_000,
                })
                .collect(),
        }
    }

    fn project(assets: Vec<scoring::AssetInput>) -> scoring::ProjectInput {
        scoring::ProjectInput {
            now: 1_000_000,
            assets,
        }
    }

    #[test]
    fn the_worse_issue_is_worth_more_to_fix() {
        let findings = vec![
            finding(0, scoring::Severity::Low),
            finding(1, scoring::Severity::Critical),
        ];
        let gains: HashMap<_, _> = gains(&project(vec![asset(1, findings, true)]))
            .into_iter()
            .collect();
        assert!(gains[&1].project > gains[&0].project, "{gains:?}");
        assert!(gains[&1].assets > gains[&0].assets, "{gains:?}");
    }

    #[test]
    fn an_issue_off_the_weakest_assets_still_shows_what_it_gives_back() {
        let mut assets: Vec<_> = (1..=20)
            .map(|id| asset(id, vec![finding(0, scoring::Severity::Critical)], true))
            .collect();
        assets.push(asset(21, vec![finding(1, scoring::Severity::Low)], true));
        let gains: HashMap<_, _> = gains(&project(assets)).into_iter().collect();
        assert_eq!(gains[&1].project, 0);
        assert!(gains[&1].assets > 0);
    }

    #[test]
    fn an_asset_rating_says_what_each_fix_on_that_asset_gives_back() {
        let findings = vec![
            finding(0, scoring::Severity::Low),
            finding(1, scoring::Severity::Critical),
        ];
        let input = project(vec![
            asset(1, findings.clone(), true),
            asset(2, findings, true),
        ]);
        let (rating, fixes) = rate_asset(&input, 1).expect("the asset is rated");
        let fixes: HashMap<_, _> = fixes.into_iter().collect();
        let score = rating.score.expect("the asset is assessed");
        assert!(fixes[&1].assets > fixes[&0].assets, "{fixes:?}");
        let best = rating.score_if_all_fixed.expect("still assessed");
        assert!(u32::from(best) >= u32::from(score) + fixes[&1].assets);
        // The other asset keeps its findings, and the rating follows the weakest.
        assert_eq!(fixes[&1].project, 0);
        assert!(rate_asset(&input, 3).is_none());
    }

    #[test]
    fn an_unassessed_asset_has_no_score_and_no_gains() {
        let input = project(vec![asset(
            1,
            vec![finding(0, scoring::Severity::High)],
            false,
        )]);
        let (rating, fixes) = rate_asset(&input, 1).expect("the asset is known");
        assert_eq!((rating.score, rating.score_if_all_fixed), (None, None));
        assert!(fixes.is_empty());
    }

    #[test]
    fn an_unassessed_project_has_no_gains() {
        let findings = vec![finding(0, scoring::Severity::High)];
        assert!(gains(&project(vec![asset(1, findings, false)])).is_empty());
    }
}
