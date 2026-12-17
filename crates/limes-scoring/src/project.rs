//! The project roll-up: nearest-rank P10 over asset scores.

use crate::asset::{AssetEvaluation, evaluate};
use crate::model::{
    AssetScore, Category, CategoryScore, Grade, Penalty, ProjectCoverage, ProjectInput, ScoreOutput,
};
use crate::weights::{MODEL_VERSION, ROLL_UP_PERCENT, TOP_PENALTY_COUNT};

/// Scores a project. `None` scores mean "Not assessed", never a clean result.
pub fn score(input: &ProjectInput) -> ScoreOutput {
    let evaluations: Vec<AssetEvaluation> = input
        .assets
        .iter()
        .map(|asset| evaluate(asset, input.now))
        .collect();
    let mut assets: Vec<AssetScore> = evaluations
        .iter()
        .map(|evaluation| evaluation.score.clone())
        .collect();
    assets.sort();
    let mut penalties: Vec<Penalty> = evaluations
        .into_iter()
        .flat_map(|evaluation| evaluation.penalties)
        .collect();
    penalties.sort_by_key(|penalty| {
        (
            std::cmp::Reverse(penalty.points),
            penalty.asset_id,
            penalty.definition_id,
            penalty.category,
        )
    });
    penalties.truncate(TOP_PENALTY_COUNT);

    let score = roll_up(assets.iter().filter_map(|asset| asset.score));
    ScoreOutput {
        model_version: MODEL_VERSION,
        score,
        grade: score.map(Grade::from_score),
        raw_score: roll_up(assets.iter().filter_map(|asset| asset.raw_score)),
        categories: category_scores(&assets),
        penalties,
        coverage: coverage(&assets),
        open_issues: assets
            .iter()
            .flat_map(|asset| &asset.categories)
            .map(|category| category.open_issues)
            .sum(),
        assets,
    }
}

/// Nearest-rank P10: the weakest assets drive it and duplicating the estate changes nothing.
fn roll_up(scores: impl Iterator<Item = u16>) -> Option<u16> {
    let mut ordered: Vec<u16> = scores.collect();
    ordered.sort_unstable();
    let rank = (ordered.len() * ROLL_UP_PERCENT).div_ceil(100);
    rank.checked_sub(1).map(|index| ordered[index])
}

fn category_scores(assets: &[AssetScore]) -> Vec<CategoryScore> {
    Category::ALL
        .into_iter()
        .map(|category| {
            let per_asset = assets
                .iter()
                .flat_map(|asset| &asset.categories)
                .filter(|entry| entry.category == category);
            CategoryScore {
                category,
                score: roll_up(per_asset.clone().filter_map(|entry| entry.score)),
                open_issues: per_asset.map(|entry| entry.open_issues).sum(),
            }
        })
        .collect()
}

fn coverage(assets: &[AssetScore]) -> ProjectCoverage {
    let total_permille: usize = assets
        .iter()
        .map(|asset| usize::from(asset.coverage_permille))
        .sum();
    let ratio = total_permille.checked_div(assets.len()).unwrap_or(0);
    ProjectCoverage {
        ratio_permille: u16::try_from(ratio)
            .expect("a mean of values at most 1000 is at most 1000"),
        unscored_assets: u32::try_from(assets.iter().filter(|asset| asset.score.is_none()).count())
            .expect("asset count fits in u32"),
    }
}
