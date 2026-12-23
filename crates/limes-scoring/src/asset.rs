//! Scoring of one asset: issues, coverage standing, category scores, ceilings and penalties.

use std::collections::{BTreeMap, BTreeSet};

use crate::curve::{SUBSCORE_MAX_MILLI, subscore_milli};
use crate::model::{
    AssetInput, AssetScore, Category, CategoryCoverage, CategoryScore, Confidence, CoverageStatus,
    DefinitionClass, DefinitionId, Finding, Penalty, Severity, Timestamp, WaiverKind,
};
use crate::weights::{
    CEILING_WITH_CRITICAL, CEILING_WITH_HIGH, COVERAGE_FRESH_SECONDS, MAX_SCORE,
    MIN_COVERAGE_DENOMINATOR, MIN_COVERAGE_NUMERATOR, TOTAL_WEIGHT,
};

/// Which waivers take findings out of the score.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum View {
    /// Every active waiver counts.
    Headline,
    /// Only false positives count; accepted risks stay in.
    Raw,
}

/// The cost of one issue (a definition on an asset), after deduplication across locations.
#[derive(Clone, Copy)]
struct Issue {
    /// Penalty in half points: severity points times the confidence factor, doubled.
    half_points: u32,
    /// Effective severity when it is high or critical and confident enough to cap the score.
    ceiling_severity: Option<Severity>,
}

type IssueKey = (DefinitionId, Category);
type Issues = BTreeMap<IssueKey, Issue>;

const FULL_CONFIDENCE_HALVES: u32 = 2;
const UNVERIFIED_CONFIDENCE_HALVES: u32 = 1;

/// Which categories are assessed and how much of the weight is covered, from the fresh coverage rows.
struct Standing {
    assessed: Vec<Category>,
    covered_weight: u32,
}

impl Standing {
    fn new(rows: &[CategoryCoverage], now: Timestamp) -> Self {
        let mut assessed = Vec::new();
        let mut covered_weight = 0;
        for category in Category::ALL
            .into_iter()
            .filter(|category| category.weight() > 0)
        {
            match settled_status(rows, category, now) {
                Some(CoverageStatus::Assessed) => {
                    assessed.push(category);
                    covered_weight += category.weight();
                }
                Some(CoverageStatus::NotApplicable) => covered_weight += category.weight(),
                Some(CoverageStatus::NotAssessed) | None => {}
            }
        }
        Self {
            assessed,
            covered_weight,
        }
    }

    /// Scored only with at least half the weight covered and something actually assessed.
    fn is_scored(&self) -> bool {
        !self.assessed.is_empty()
            && self.covered_weight * MIN_COVERAGE_DENOMINATOR
                >= TOTAL_WEIGHT * MIN_COVERAGE_NUMERATOR
    }

    fn coverage_permille(&self) -> u16 {
        u16::try_from(self.covered_weight * 1000 / TOTAL_WEIGHT).expect("coverage is at most 1000")
    }
}

/// The status of a category when every row for it is fresh, decided and in agreement; `None` otherwise. Requiring
/// agreement keeps the result independent of row order.
fn settled_status(
    rows: &[CategoryCoverage],
    category: Category,
    now: Timestamp,
) -> Option<CoverageStatus> {
    let mut statuses = rows
        .iter()
        .filter(|row| row.category == category)
        .map(|row| {
            (is_fresh(row.checked_at, now) && row.status != CoverageStatus::NotAssessed)
                .then_some(row.status)
        });
    let first = statuses.next()??;
    statuses
        .all(|status| status == Some(first))
        .then_some(first)
}

fn is_fresh(checked_at: Timestamp, now: Timestamp) -> bool {
    checked_at <= now && now - checked_at <= COVERAGE_FRESH_SECONDS
}

pub(crate) fn is_waived(finding: &Finding, now: Timestamp, view: View) -> bool {
    let Some(waiver) = finding.waiver else {
        return false;
    };
    let is_active = waiver.expires_at.is_none_or(|expires_at| expires_at > now);
    is_active && (view == View::Headline || waiver.kind == WaiverKind::FalsePositive)
}

fn issue_of(finding: &Finding) -> Issue {
    let severity = if finding.is_kev {
        finding.severity.raised()
    } else {
        finding.severity
    };
    let confidence_halves = match finding.confidence {
        Confidence::Verified | Confidence::Likely => FULL_CONFIDENCE_HALVES,
        Confidence::Unverified => UNVERIFIED_CONFIDENCE_HALVES,
    };
    let is_confident = finding.confidence != Confidence::Unverified;
    Issue {
        half_points: severity.points() * confidence_halves,
        ceiling_severity: (is_confident && severity >= Severity::High).then_some(severity),
    }
}

/// Deduplicated scored issues: one per definition, at the costliest of its findings.
fn scored_issues(findings: &[Finding], now: Timestamp, view: View) -> Issues {
    let mut issues = Issues::new();
    let scored = findings.iter().filter(|finding| {
        finding.class == DefinitionClass::Scored
            && finding.category.weight() > 0
            && !is_waived(finding, now, view)
    });
    for finding in scored {
        let issue = issue_of(finding);
        issues
            .entry((finding.definition_id, finding.category))
            .and_modify(|known| {
                known.half_points = known.half_points.max(issue.half_points);
                known.ceiling_severity = known.ceiling_severity.max(issue.ceiling_severity);
            })
            .or_insert(issue);
    }
    issues
}

/// The highest score the issues allow: a confident critical caps at C, a confident high at B.
fn ceiling<'a>(issues: impl Iterator<Item = &'a Issue>) -> u16 {
    let worst = issues.filter_map(|issue| issue.ceiling_severity).max();
    match worst {
        Some(Severity::Critical) => CEILING_WITH_CRITICAL,
        Some(_) => CEILING_WITH_HIGH,
        None => MAX_SCORE,
    }
}

fn round_div(numerator: u64, denominator: u64) -> u64 {
    (2 * numerator + denominator) / (2 * denominator)
}

fn category_milli(issues: &Issues, category: Category) -> u32 {
    let penalty = issues
        .iter()
        .filter(|((_, issue_category), _)| *issue_category == category)
        .map(|(_, issue)| u64::from(issue.half_points))
        .sum();
    subscore_milli(penalty)
}

fn category_score(issues: &Issues, category: Category) -> u16 {
    let scaled = round_div(
        u64::from(MAX_SCORE) * u64::from(category_milli(issues, category)),
        u64::from(SUBSCORE_MAX_MILLI),
    );
    let category_ceiling = ceiling(
        issues
            .iter()
            .filter(|((_, issue_category), _)| *issue_category == category)
            .map(|(_, issue)| issue),
    );
    u16::try_from(scaled)
        .expect("a scaled subscore is at most the maximum score")
        .min(category_ceiling)
}

/// The weighted mean of the assessed categories, capped by the ceiling; `None` when the asset is not scored.
fn asset_score(issues: &Issues, standing: &Standing) -> Option<u16> {
    if !standing.is_scored() {
        return None;
    }
    let weight_sum: u64 = standing
        .assessed
        .iter()
        .map(|category| u64::from(category.weight()))
        .sum();
    let weighted_milli: u64 = standing
        .assessed
        .iter()
        .map(|category| u64::from(category.weight()) * u64::from(category_milli(issues, *category)))
        .sum();
    let base = round_div(
        u64::from(MAX_SCORE) * weighted_milli,
        u64::from(SUBSCORE_MAX_MILLI) * weight_sum,
    );
    let base = u16::try_from(base).expect("a weighted mean is at most the maximum score");
    Some(base.min(ceiling(issues.values())))
}

/// How much each issue costs: the score gain from removing just that issue.
fn penalties(asset_id: u64, issues: &Issues, standing: &Standing, score: u16) -> Vec<Penalty> {
    issues
        .keys()
        .filter_map(|&(definition_id, category)| {
            let mut without = issues.clone();
            without.remove(&(definition_id, category));
            let points = asset_score(&without, standing)?.saturating_sub(score);
            (points > 0).then_some(Penalty {
                asset_id,
                definition_id,
                category,
                points,
            })
        })
        .collect()
}

fn open_issue_counts(findings: &[Finding], now: Timestamp) -> BTreeMap<Category, u32> {
    let open: BTreeSet<IssueKey> = findings
        .iter()
        .filter(|finding| !is_waived(finding, now, View::Headline))
        .map(|finding| (finding.definition_id, finding.category))
        .collect();
    let mut counts = BTreeMap::new();
    for (_, category) in open {
        *counts.entry(category).or_insert(0) += 1;
    }
    counts
}

/// The score of one asset and the penalties behind it.
pub(crate) struct AssetEvaluation {
    pub score: AssetScore,
    pub penalties: Vec<Penalty>,
}

pub(crate) fn evaluate(asset: &AssetInput, now: Timestamp) -> AssetEvaluation {
    let standing = Standing::new(&asset.coverage, now);
    let headline_issues = scored_issues(&asset.findings, now, View::Headline);
    let raw_issues = scored_issues(&asset.findings, now, View::Raw);
    let score = asset_score(&headline_issues, &standing);
    let open_counts = open_issue_counts(&asset.findings, now);
    let categories = Category::ALL
        .into_iter()
        .map(|category| CategoryScore {
            category,
            score: standing
                .assessed
                .contains(&category)
                .then(|| category_score(&headline_issues, category)),
            open_issues: open_counts.get(&category).copied().unwrap_or(0),
        })
        .collect();
    AssetEvaluation {
        penalties: score.map_or_else(Vec::new, |score| {
            penalties(asset.id, &headline_issues, &standing, score)
        }),
        score: AssetScore {
            asset_id: asset.id,
            score,
            raw_score: asset_score(&raw_issues, &standing),
            coverage_permille: standing.coverage_permille(),
            categories,
        },
    }
}
