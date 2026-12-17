//! Golden tests: fixed inputs with expected numbers worked out by hand.
//!
//! Notation: `S(p) = 100 * exp(-p / 160)` for a category penalty of `p` points, and an asset score is
//! `950 * sum(w * S) / (100 * sum(w))` over the assessed categories, capped by the ceiling, rounded once.
//! Weights: vulnerabilities 25, network 15, website 15, leakage 12, encryption 12, email 8, dns 8, reputation 5.

mod common;

use common::*;
use limes_scoring::{
    Category, Confidence, CoverageStatus, DefinitionClass, Grade, MODEL_VERSION, Penalty,
    ScoreOutput, Severity, Waiver, WaiverKind, score,
};

fn asset_score(output: &ScoreOutput) -> Option<u16> {
    output.assets[0].score
}

fn category_score(output: &ScoreOutput, category: Category) -> Option<u16> {
    output
        .categories
        .iter()
        .find(|entry| entry.category == category)
        .and_then(|entry| entry.score)
}

#[test]
fn a_clean_fully_assessed_asset_scores_the_maximum() {
    let output = score(&fully_assessed(vec![]));
    assert_eq!(output.model_version, "limes-score-v2");
    assert_eq!(MODEL_VERSION, "limes-score-v2");
    assert_eq!((output.score, output.raw_score), (Some(950), Some(950)));
    assert_eq!(output.grade, Some(Grade::A));
    assert_eq!(output.coverage.ratio_permille, 1000);
    assert!(output.penalties.is_empty());
}

#[test]
fn a_medium_in_one_category_moves_the_asset_by_its_weight() {
    // Website medium: p = 25, S = 100 * exp(-25/160) = 85.53.
    // Asset: 950 * (85 + 15 * 0.8553) / 100 = 929.39, which rounds to 929.
    // Category score: 950 * 0.8553 = 812.58, rounds to 813. No ceiling for a medium.
    let output = score(&fully_assessed(vec![finding(
        1,
        Category::Website,
        Severity::Medium,
    )]));
    assert_eq!(asset_score(&output), Some(929));
    assert_eq!(category_score(&output, Category::Website), Some(813));
    assert_eq!(category_score(&output, Category::Network), Some(950));
    assert_eq!(output.grade, Some(Grade::A));
}

#[test]
fn a_verified_high_is_capped_at_799_and_costs_151_points() {
    // Vulnerabilities high: p = 80, S = 60.65. Uncapped asset: 950 * (75 + 25 * 0.6065) / 100 = 856.55.
    // The ceiling for a confident high is 799. Removing the issue returns 950, so it costs 151 points.
    // The category score 950 * 0.6065 = 576.2 rounds to 576 and is below the ceiling.
    let output = score(&fully_assessed(vec![finding(
        7,
        Category::Vulnerabilities,
        Severity::High,
    )]));
    assert_eq!(asset_score(&output), Some(799));
    assert_eq!(output.grade, Some(Grade::B));
    assert_eq!(
        category_score(&output, Category::Vulnerabilities),
        Some(576)
    );
    assert_eq!(
        output.penalties,
        vec![Penalty {
            asset_id: 1,
            definition_id: 7,
            category: Category::Vulnerabilities,
            points: 151
        }]
    );
}

#[test]
fn an_unverified_critical_costs_half_and_never_caps() {
    // Unverified: k = 0.5, so p = 100, S = 100 * exp(-100/160) = 53.53.
    // Asset: 950 * (75 + 25 * 0.5353) / 100 = 839.62, rounds to 840, and no ceiling applies.
    let mut unverified = finding(1, Category::Vulnerabilities, Severity::Critical);
    unverified.confidence = Confidence::Unverified;
    assert_eq!(
        asset_score(&score(&fully_assessed(vec![unverified]))),
        Some(840)
    );
}

#[test]
fn a_likely_critical_caps_at_599() {
    let mut likely = finding(1, Category::Dns, Severity::Critical);
    likely.confidence = Confidence::Likely;
    // Dns critical: S = 28.65, asset = 950 * (92 + 8 * 0.2865) / 100 = 893.1, capped to 599 (grade C).
    let output = score(&fully_assessed(vec![likely]));
    assert_eq!(asset_score(&output), Some(599));
    assert_eq!(output.grade, Some(Grade::C));
}

#[test]
fn kev_raises_the_severity_one_level() {
    // A KEV medium is scored as a high: same 799 as the verified high above.
    let mut kev_medium = finding(7, Category::Vulnerabilities, Severity::Medium);
    kev_medium.is_kev = true;
    assert_eq!(
        asset_score(&score(&fully_assessed(vec![kev_medium]))),
        Some(799)
    );
    // A KEV critical stays critical.
    let mut kev_critical = finding(7, Category::Vulnerabilities, Severity::Critical);
    kev_critical.is_kev = true;
    assert_eq!(
        asset_score(&score(&fully_assessed(vec![kev_critical]))),
        Some(599)
    );
}

#[test]
fn many_locations_of_one_definition_cost_once() {
    let one = fully_assessed(vec![finding(3, Category::Website, Severity::Low)]);
    let eight = fully_assessed(
        (0..8)
            .map(|_| finding(3, Category::Website, Severity::Low))
            .collect(),
    );
    assert_eq!(score(&one), score(&eight));
}

#[test]
fn distinct_issues_in_one_category_add_up_before_the_curve() {
    // Ten distinct lows in website: p = 50, S = 73.17, category score 950 * 0.7317 = 695.03 -> 695.
    let lows = (0..10)
        .map(|id| finding(id, Category::Website, Severity::Low))
        .collect();
    let output = score(&fully_assessed(lows));
    assert_eq!(category_score(&output, Category::Website), Some(695));
    // Asset: 950 * (85 + 15 * 0.7317) / 100 = 911.8, which rounds to 912.
    assert_eq!(asset_score(&output), Some(912));
}

#[test]
fn a_critical_encryption_issue_and_a_high_website_issue_hit_the_critical_ceiling() {
    // Uncapped asset score is 812.59, but the critical ceiling wins: 599.
    let output = score(&fully_assessed(vec![
        finding(1, Category::Encryption, Severity::Critical),
        finding(2, Category::Website, Severity::High),
    ]));
    assert_eq!(asset_score(&output), Some(599));
    // The category score is capped by the category's own issues: encryption critical -> 950 * 0.2865 = 272.
    assert_eq!(category_score(&output, Category::Encryption), Some(272));
}

#[test]
fn a_category_without_a_fresh_assessment_has_no_score() {
    let mut rows = assessed(&[
        Category::Vulnerabilities,
        Category::Network,
        Category::Website,
    ]);
    rows.push(coverage(Category::Email, CoverageStatus::Assessed, 31));
    rows.push(coverage(Category::Dns, CoverageStatus::NotAssessed, 1));
    let output = score(&project(vec![asset(1, vec![], rows)]));
    // Covered weight 25 + 15 + 15 = 55 of 100: scored, over the three assessed categories only.
    assert_eq!(asset_score(&output), Some(950));
    assert_eq!(category_score(&output, Category::Email), None);
    assert_eq!(category_score(&output, Category::Dns), None);
    assert_eq!(output.coverage.ratio_permille, 550);
}

#[test]
fn coverage_below_half_is_not_assessed_never_950() {
    // 25 + 15 = 40 < 50.
    let output = score(&project(vec![asset(
        1,
        vec![],
        assessed(&[Category::Vulnerabilities, Category::Network]),
    )]));
    assert_eq!(
        (output.score, output.grade, output.raw_score),
        (None, None, None)
    );
    assert_eq!(output.coverage.unscored_assets, 1);
    assert_eq!(output.coverage.ratio_permille, 400);
}

#[test]
fn not_applicable_categories_count_towards_coverage_but_not_the_score() {
    // Vulnerabilities assessed (25) + email and website not applicable (8 + 15) + dns, network assessed
    // (8 + 15): 71 covered. The low in email is ignored for the base because email is not assessed.
    let mut rows = assessed(&[Category::Vulnerabilities, Category::Dns, Category::Network]);
    rows.push(coverage(Category::Email, CoverageStatus::NotApplicable, 2));
    rows.push(coverage(
        Category::Website,
        CoverageStatus::NotApplicable,
        2,
    ));
    let output = score(&project(vec![asset(
        1,
        vec![finding(1, Category::Email, Severity::Low)],
        rows,
    )]));
    assert_eq!(asset_score(&output), Some(950));
    assert_eq!(output.coverage.ratio_permille, 710);
}

#[test]
fn an_assessed_asset_with_only_not_applicable_rows_has_no_score() {
    let rows = WEIGHTED
        .iter()
        .map(|category| coverage(*category, CoverageStatus::NotApplicable, 1))
        .collect();
    assert_eq!(score(&project(vec![asset(1, vec![], rows)])).score, None);
}

#[test]
fn accepted_risk_leaves_the_headline_but_not_the_raw_score() {
    let mut accepted = finding(7, Category::Vulnerabilities, Severity::High);
    accepted.waiver = Some(Waiver {
        kind: WaiverKind::AcceptedRisk,
        expires_at: Some(NOW + DAY),
    });
    let output = score(&fully_assessed(vec![accepted]));
    assert_eq!((output.score, output.raw_score), (Some(950), Some(799)));
}

#[test]
fn a_false_positive_leaves_both_scores_and_an_expired_waiver_applies_again() {
    let mut false_positive = finding(7, Category::Vulnerabilities, Severity::High);
    false_positive.waiver = Some(Waiver {
        kind: WaiverKind::FalsePositive,
        expires_at: None,
    });
    let output = score(&fully_assessed(vec![false_positive]));
    assert_eq!((output.score, output.raw_score), (Some(950), Some(950)));

    let mut expired = false_positive;
    expired.waiver = Some(Waiver {
        kind: WaiverKind::FalsePositive,
        expires_at: Some(NOW),
    });
    let output = score(&fully_assessed(vec![expired]));
    assert_eq!((output.score, output.raw_score), (Some(799), Some(799)));
}

#[test]
fn zero_cost_classes_and_brand_never_cost_points() {
    let mut provisional = finding(1, Category::Website, Severity::Critical);
    provisional.class = DefinitionClass::Provisional;
    let mut informational = finding(2, Category::Website, Severity::High);
    informational.class = DefinitionClass::Informational;
    let mut combination = finding(3, Category::Vulnerabilities, Severity::Critical);
    combination.class = DefinitionClass::GraphCombination;
    let brand = finding(4, Category::Brand, Severity::Critical);
    let output = score(&fully_assessed(vec![
        provisional,
        informational,
        combination,
        brand,
    ]));
    assert_eq!(output.score, Some(950));
    assert_eq!(output.open_issues, 4);
}

#[test]
fn the_project_score_is_the_nearest_rank_tenth_percentile() {
    // Three assets (950, 929, 799): rank = ceil(3 * 10 / 100) = 1, the weakest.
    let assets = vec![
        asset(1, vec![], assessed(&WEIGHTED)),
        asset(
            2,
            vec![finding(1, Category::Website, Severity::Medium)],
            assessed(&WEIGHTED),
        ),
        asset(
            3,
            vec![finding(2, Category::Vulnerabilities, Severity::High)],
            assessed(&WEIGHTED),
        ),
    ];
    assert_eq!(score(&project(assets)).score, Some(799));

    // Eleven assets: rank = ceil(11 * 10 / 100) = 2, the second weakest. One high (799), ten clean (950).
    let mut assets = vec![asset(
        0,
        vec![finding(2, Category::Vulnerabilities, Severity::High)],
        assessed(&WEIGHTED),
    )];
    assets.extend((1..=10).map(|id| asset(id, vec![], assessed(&WEIGHTED))));
    assert_eq!(score(&project(assets)).score, Some(950));
}

#[test]
fn unscored_assets_are_left_out_of_the_roll_up_and_counted() {
    let output = score(&project(vec![
        asset(
            1,
            vec![finding(1, Category::Website, Severity::Medium)],
            assessed(&WEIGHTED),
        ),
        asset(2, vec![], vec![]),
    ]));
    assert_eq!(output.score, Some(929));
    assert_eq!(output.coverage.unscored_assets, 1);
    assert_eq!(output.coverage.ratio_permille, 500);
}

#[test]
fn a_project_without_assets_is_not_assessed() {
    let output = score(&project(vec![]));
    assert_eq!(
        (output.score, output.grade, output.raw_score),
        (None, None, None)
    );
    assert_eq!(output.coverage.ratio_permille, 0);
}

#[test]
fn grade_bands_follow_the_legacy_thresholds() {
    for (points, grade) in [
        (950, Grade::A),
        (800, Grade::A),
        (799, Grade::B),
        (600, Grade::B),
        (599, Grade::C),
        (400, Grade::C),
        (399, Grade::D),
        (200, Grade::D),
        (199, Grade::F),
        (0, Grade::F),
    ] {
        assert_eq!(Grade::from_score(points), grade, "{points}");
    }
}

#[test]
fn top_penalties_are_ordered_by_marginal_effect_and_capped_at_five() {
    // Mediums and a low only, so no ceiling applies and each issue's effect is its category weight times its drop.
    // The sixth issue (a low in reputation, weight 5) is the cheapest and falls off the list.
    let findings = vec![
        finding(1, Category::Vulnerabilities, Severity::Medium), // largest weight, 25 points
        finding(2, Category::Network, Severity::Medium),
        finding(3, Category::Website, Severity::Medium),
        finding(4, Category::Leakage, Severity::Medium),
        finding(5, Category::Encryption, Severity::Medium),
        finding(6, Category::Reputation, Severity::Low),
    ];
    let output = score(&fully_assessed(findings));
    assert_eq!(output.penalties.len(), 5);
    assert_eq!(output.penalties[0].definition_id, 1);
    assert!(
        output
            .penalties
            .windows(2)
            .all(|pair| pair[0].points >= pair[1].points)
    );
    assert!(
        output
            .penalties
            .iter()
            .all(|penalty| penalty.definition_id != 6)
    );
}
