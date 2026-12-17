//! Property tests for the 13 invariants of the plan (section 4.7) plus severity monotonicity.

mod common;

use std::collections::BTreeSet;

use common::*;
use limes_scoring::{
    AssetInput, Category, CategoryCoverage, Confidence, CoverageStatus, DefinitionClass, Finding,
    ProjectInput, ScoreOutput, Severity, Waiver, WaiverKind, score,
};
use proptest::prelude::*;

const MAX_SCORE: u16 = 950;

fn severity_strategy() -> impl Strategy<Value = Severity> {
    prop_oneof![
        Just(Severity::Info),
        Just(Severity::Low),
        Just(Severity::Medium),
        Just(Severity::High),
        Just(Severity::Critical),
    ]
}

fn class_strategy() -> impl Strategy<Value = DefinitionClass> {
    prop_oneof![
        8 => Just(DefinitionClass::Scored),
        1 => Just(DefinitionClass::Provisional),
        1 => Just(DefinitionClass::Informational),
        1 => Just(DefinitionClass::GraphCombination),
    ]
}

fn confidence_strategy() -> impl Strategy<Value = Confidence> {
    prop_oneof![
        Just(Confidence::Verified),
        Just(Confidence::Likely),
        Just(Confidence::Unverified)
    ]
}

fn waiver_strategy() -> impl Strategy<Value = Option<Waiver>> {
    let kind = prop_oneof![
        Just(WaiverKind::AcceptedRisk),
        Just(WaiverKind::FalsePositive)
    ];
    let expiry = prop::option::of((-5i64..5).prop_map(|days| NOW + days * DAY));
    prop::option::weighted(
        0.25,
        (kind, expiry).prop_map(|(kind, expires_at)| Waiver { kind, expires_at }),
    )
}

/// A definition always belongs to one category, as in the real catalogue.
fn category_of(definition_id: u64) -> Category {
    Category::ALL[usize::try_from(definition_id).unwrap() % Category::ALL.len()]
}

fn finding_strategy() -> impl Strategy<Value = Finding> {
    (
        0u64..9,
        class_strategy(),
        severity_strategy(),
        any::<bool>(),
        confidence_strategy(),
        waiver_strategy(),
    )
        .prop_map(
            |(definition_id, class, severity, is_kev, confidence, waiver)| Finding {
                definition_id,
                class,
                category: category_of(definition_id),
                severity,
                is_kev,
                confidence,
                waiver,
            },
        )
}

fn scored_open_finding_strategy() -> impl Strategy<Value = Finding> {
    finding_strategy().prop_map(|finding| Finding {
        class: DefinitionClass::Scored,
        waiver: None,
        ..finding
    })
}

fn coverage_strategy() -> impl Strategy<Value = Vec<CategoryCoverage>> {
    prop::array::uniform8((0u8..5, 0i64..40, prop::bool::weighted(0.9))).prop_map(|rows| {
        WEIGHTED
            .iter()
            .zip(rows)
            .filter(|(_, (_, _, is_present))| *is_present)
            .map(|(category, (status, age_days, _))| {
                let status = match status {
                    0..=2 => CoverageStatus::Assessed,
                    3 => CoverageStatus::NotApplicable,
                    _ => CoverageStatus::NotAssessed,
                };
                coverage(*category, status, age_days)
            })
            .collect()
    })
}

fn project_strategy() -> impl Strategy<Value = ProjectInput> {
    prop::collection::vec(
        (
            prop::collection::vec(finding_strategy(), 0..8),
            coverage_strategy(),
        ),
        0..5,
    )
    .prop_map(|assets| {
        let assets = assets
            .into_iter()
            .zip(1u64..)
            .map(|((findings, coverage), id)| AssetInput {
                id,
                findings,
                coverage,
            })
            .collect();
        ProjectInput { now: NOW, assets }
    })
}

/// A project with at least one asset, and the index of one of its assets.
fn project_with_asset_strategy() -> impl Strategy<Value = (ProjectInput, usize)> {
    (project_strategy(), any::<prop::sample::Index>()).prop_filter_map(
        "needs an asset",
        |(project, pick)| {
            (!project.assets.is_empty()).then(|| {
                let index = pick.index(project.assets.len());
                (project, index)
            })
        },
    )
}

fn headline_numbers(output: &ScoreOutput) -> Vec<Option<u16>> {
    let mut numbers = vec![output.score];
    numbers.extend(output.categories.iter().map(|entry| entry.score));
    for asset in &output.assets {
        numbers.push(asset.score);
        numbers.extend(asset.categories.iter().map(|entry| entry.score));
    }
    numbers
}

fn all_numbers(output: &ScoreOutput) -> Vec<Option<u16>> {
    let mut numbers = headline_numbers(output);
    numbers.push(output.raw_score);
    numbers.extend(output.assets.iter().map(|asset| asset.raw_score));
    numbers
}

fn is_no_higher(after: &[Option<u16>], before: &[Option<u16>]) -> bool {
    after.len() == before.len()
        && after.iter().zip(before).all(|pair| match pair {
            (Some(after), Some(before)) => after <= before,
            (after, before) => after == before,
        })
}

/// Everything in the output that is about scores, not about issue counts.
fn score_view(output: &ScoreOutput) -> (Vec<Option<u16>>, Vec<limes_scoring::Penalty>, u16, u32) {
    (
        all_numbers(output),
        output.penalties.clone(),
        output.coverage.ratio_permille,
        output.coverage.unscored_assets,
    )
}

fn is_waived_at(finding: &Finding, now: i64) -> bool {
    finding
        .waiver
        .is_some_and(|waiver| waiver.expires_at.is_none_or(|expires_at| expires_at > now))
}

proptest! {
    // 1. Bounds.
    #[test]
    fn scores_stay_within_bounds(project in project_strategy()) {
        let output = score(&project);
        for number in all_numbers(&output).into_iter().flatten() {
            prop_assert!(number <= MAX_SCORE);
        }
    }

    // 2. Monotonicity: adding a scored open finding never raises any score.
    #[test]
    fn adding_a_finding_never_raises_a_score(
        (project, index) in project_with_asset_strategy(),
        extra in scored_open_finding_strategy(),
    ) {
        let before = score(&project);
        let mut worse = project.clone();
        worse.assets[index].findings.push(extra);
        prop_assert!(is_no_higher(&all_numbers(&score(&worse)), &all_numbers(&before)));
    }

    // 2. Monotonicity: fixing a finding never lowers the headline.
    #[test]
    fn fixing_a_finding_never_lowers_the_headline(
        (project, index) in project_with_asset_strategy(),
        pick in any::<prop::sample::Index>(),
    ) {
        let findings = &project.assets[index].findings;
        prop_assume!(!findings.is_empty());
        let mut fixed = project.clone();
        fixed.assets[index].findings.remove(pick.index(findings.len()));
        prop_assert!(is_no_higher(&headline_numbers(&score(&project)), &headline_numbers(&score(&fixed))));
    }

    // 2. Monotonicity: waiving a finding never lowers the headline.
    #[test]
    fn waiving_a_finding_never_lowers_the_headline(
        (project, index) in project_with_asset_strategy(),
        pick in any::<prop::sample::Index>(),
        kind in prop_oneof![Just(WaiverKind::AcceptedRisk), Just(WaiverKind::FalsePositive)],
    ) {
        let findings = &project.assets[index].findings;
        prop_assume!(!findings.is_empty());
        let mut waived = project.clone();
        let target = pick.index(findings.len());
        waived.assets[index].findings[target].waiver = Some(Waiver { kind, expires_at: None });
        prop_assert!(is_no_higher(&headline_numbers(&score(&project)), &headline_numbers(&score(&waived))));
    }

    // Monotonicity in severity: a more severe finding never raises a score.
    #[test]
    fn a_more_severe_finding_never_raises_a_score(
        (project, index) in project_with_asset_strategy(),
        pick in any::<prop::sample::Index>(),
        severity in severity_strategy(),
    ) {
        let findings = &project.assets[index].findings;
        prop_assume!(!findings.is_empty());
        let target = pick.index(findings.len());
        let severity = severity.max(findings[target].severity);
        let mut worse = project.clone();
        worse.assets[index].findings[target].severity = severity;
        prop_assert!(is_no_higher(&all_numbers(&score(&worse)), &all_numbers(&score(&project))));
    }

    // 3. Dedup: the same finding at N locations scores like N = 1 (the whole output, counts included).
    #[test]
    fn repeating_a_finding_changes_nothing(
        (project, index) in project_with_asset_strategy(),
        pick in any::<prop::sample::Index>(),
        copies in 1usize..6,
    ) {
        let findings = &project.assets[index].findings;
        prop_assume!(!findings.is_empty());
        let repeated = findings[pick.index(findings.len())];
        let mut repeating = project.clone();
        repeating.assets[index].findings.extend(std::iter::repeat_n(repeated, copies));
        prop_assert_eq!(score(&repeating), score(&project));
    }

    // 4. Ceilings: a confident critical caps the asset at 599, a confident high at 799.
    #[test]
    fn confident_critical_and_high_findings_cap_the_asset(project in project_strategy()) {
        let output = score(&project);
        for (asset, result) in project.assets.iter().zip(&output.assets) {
            let Some(asset_score) = result.score else { continue };
            let worst_confident = asset
                .findings
                .iter()
                .filter(|finding| {
                    finding.class == DefinitionClass::Scored
                        && finding.category != Category::Brand
                        && finding.confidence != Confidence::Unverified
                        && !is_waived_at(finding, NOW)
                })
                .map(|finding| finding.severity)
                .max();
            if worst_confident == Some(Severity::Critical) {
                prop_assert!(asset_score <= 599);
            } else if worst_confident == Some(Severity::High) {
                prop_assert!(asset_score <= 799);
            }
        }
    }

    // 5. No fake clean: a score exists exactly when half the weight is covered and something is assessed.
    #[test]
    fn unassessed_assets_have_no_score(project in project_strategy()) {
        let output = score(&project);
        for (asset, result) in project.assets.iter().zip(&output.assets) {
            let weight_of = |category: &Category| category.weight();
            let covered = |wanted: CoverageStatus| -> u32 {
                asset.coverage.iter()
                    .filter(|row| row.status == wanted && NOW - row.checked_at <= 30 * DAY)
                    .map(|row| weight_of(&row.category))
                    .sum()
            };
            let assessed = covered(CoverageStatus::Assessed);
            let is_expected = assessed > 0 && (assessed + covered(CoverageStatus::NotApplicable)) * 2 >= 100;
            prop_assert_eq!(result.score.is_some(), is_expected);
        }
        let any_scored = output.assets.iter().any(|asset| asset.score.is_some());
        prop_assert_eq!(output.score.is_some(), any_scored);
        prop_assert_eq!(output.grade.is_some(), any_scored);
    }

    // 6. Locality: a finding changes only its own category of its own asset (plus that asset's total).
    #[test]
    fn a_finding_changes_only_its_own_category_and_asset(
        (project, index) in project_with_asset_strategy(),
        extra in scored_open_finding_strategy(),
    ) {
        let before = score(&project);
        let mut after_project = project.clone();
        after_project.assets[index].findings.push(extra);
        let after = score(&after_project);
        for (position, (old, new)) in before.assets.iter().zip(&after.assets).enumerate() {
            if position != index {
                prop_assert_eq!(old, new);
                continue;
            }
            for (old_category, new_category) in old.categories.iter().zip(&new.categories) {
                if old_category.category != extra.category {
                    prop_assert_eq!(old_category, new_category);
                }
            }
        }
    }

    // 7. Zero-cost classes: provisional, informational, graph combination and brand never change a score.
    #[test]
    fn zero_cost_findings_never_change_a_score(
        (project, index) in project_with_asset_strategy(),
        extra in finding_strategy(),
        class in prop_oneof![
            Just(DefinitionClass::Provisional),
            Just(DefinitionClass::Informational),
            Just(DefinitionClass::GraphCombination),
            Just(DefinitionClass::Scored),
        ],
    ) {
        // A scored class only costs nothing in the brand category (definition 8).
        let definition_id = if class == DefinitionClass::Scored { 8 } else { extra.definition_id };
        let extra = Finding { class, definition_id, category: category_of(definition_id), ..extra };
        let mut with_extra = project.clone();
        with_extra.assets[index].findings.push(extra);
        prop_assert_eq!(score_view(&score(&with_extra)), score_view(&score(&project)));
    }

    // 8. Duplication invariance: duplicating every asset leaves the project score unchanged.
    #[test]
    fn duplicating_the_estate_changes_no_project_number(project in project_strategy()) {
        let mut doubled = project.clone();
        let offset = 1_000;
        doubled.assets.extend(project.assets.iter().map(|asset| AssetInput { id: asset.id + offset, ..asset.clone() }));
        let (before, after) = (score(&project), score(&doubled));
        prop_assert_eq!(before.score, after.score);
        prop_assert_eq!(before.raw_score, after.raw_score);
        prop_assert_eq!(before.grade, after.grade);
        let category_scores = |output: &ScoreOutput| output.categories.iter().map(|entry| entry.score).collect::<Vec<_>>();
        prop_assert_eq!(category_scores(&before), category_scores(&after));
        prop_assert_eq!(before.coverage.ratio_permille, after.coverage.ratio_permille);
    }

    // 9. Immediate recovery: fixing every finding of a definition restores exactly the score without it.
    #[test]
    fn a_fix_recovers_the_reported_penalty_at_once(project in project_strategy()) {
        let output = score(&project);
        for penalty in &output.penalties {
            let position = project.assets.iter().position(|asset| asset.id == penalty.asset_id).unwrap();
            let mut fixed = project.clone();
            fixed.assets[position]
                .findings
                .retain(|finding| !(finding.definition_id == penalty.definition_id && finding.class == DefinitionClass::Scored));
            let before = output.assets.iter().find(|asset| asset.asset_id == penalty.asset_id).unwrap().score.unwrap();
            let after = score(&fixed).assets.iter().find(|asset| asset.asset_id == penalty.asset_id).unwrap().score.unwrap();
            prop_assert_eq!(after, before + penalty.points);
        }
    }

    // 10. Waiver expiry: once expires_at has passed, the waiver behaves as if it never existed.
    #[test]
    fn an_expired_waiver_no_longer_applies(
        (project, index) in project_with_asset_strategy(),
        pick in any::<prop::sample::Index>(),
        kind in prop_oneof![Just(WaiverKind::AcceptedRisk), Just(WaiverKind::FalsePositive)],
        days_ago in 0i64..5,
    ) {
        let findings = &project.assets[index].findings;
        prop_assume!(!findings.is_empty());
        let target = pick.index(findings.len());
        let mut expired = project.clone();
        expired.assets[index].findings[target].waiver = Some(Waiver { kind, expires_at: Some(NOW - days_ago * DAY) });
        let mut never_waived = project.clone();
        never_waived.assets[index].findings[target].waiver = None;
        prop_assert_eq!(score(&expired), score(&never_waived));
    }

    // 11. Raw vs headline: the headline is never below the raw score.
    #[test]
    fn the_headline_is_never_below_the_raw_score(project in project_strategy()) {
        let output = score(&project);
        prop_assert_eq!(output.score.is_some(), output.raw_score.is_some());
        if let (Some(headline), Some(raw)) = (output.score, output.raw_score) {
            prop_assert!(headline >= raw);
        }
        for asset in &output.assets {
            if let (Some(headline), Some(raw)) = (asset.score, asset.raw_score) {
                prop_assert!(headline >= raw);
            }
        }
    }

    // 12. Determinism: the result does not depend on input order.
    #[test]
    fn the_result_does_not_depend_on_input_order(project in project_strategy(), rotation in 0usize..8) {
        let mut shuffled = project.clone();
        shuffled.assets.reverse();
        for asset in &mut shuffled.assets {
            let shift = rotation % asset.findings.len().max(1);
            asset.findings.rotate_left(shift);
            asset.coverage.reverse();
        }
        prop_assert_eq!(score(&shuffled), score(&project));
        prop_assert_eq!(score(&project), score(&project));
    }

    // 13. Reconciliation: category counts add up to the open issues listed on the Issues page.
    #[test]
    fn category_counts_add_up_to_the_open_issues(project in project_strategy()) {
        let output = score(&project);
        let listed: usize = project
            .assets
            .iter()
            .map(|asset| {
                asset.findings.iter()
                    .filter(|finding| !is_waived_at(finding, NOW))
                    .map(|finding| (finding.definition_id, finding.category))
                    .collect::<BTreeSet<_>>()
                    .len()
            })
            .sum();
        let by_category: u32 = output.categories.iter().map(|entry| entry.open_issues).sum();
        prop_assert_eq!(usize::try_from(by_category).unwrap(), listed);
        prop_assert_eq!(usize::try_from(output.open_issues).unwrap(), listed);
    }
}
