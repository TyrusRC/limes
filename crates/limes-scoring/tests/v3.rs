//! The shadow model `limes-score-v3`: worked examples and property tests.

mod common;

use common::*;
use limes_scoring::v3::{
    Estate, Host, Rating, Risk, category_rating, domain_rating, gains, host_score, project_rating,
};
use limes_scoring::{Category, Confidence, DefinitionClass, Severity, Waiver, WaiverKind};
use proptest::prelude::*;

fn risk(definition_id: u64, severity: Severity) -> Risk {
    Risk {
        finding: finding(definition_id, Category::Website, severity),
        epss: None,
    }
}

fn host(id: u64, risks: Vec<Risk>) -> Host {
    Host {
        id,
        domain: Some(1),
        is_live: true,
        risks,
    }
}

fn dead(id: u64, risks: Vec<Risk>) -> Host {
    Host {
        is_live: false,
        ..host(id, risks)
    }
}

fn estate(hosts: Vec<Host>) -> Estate {
    Estate { now: NOW, hosts }
}

fn rated(hosts: Vec<Host>) -> Option<u16> {
    project_rating(&estate(hosts)).score
}

fn clean_hosts(count: u64) -> Vec<Host> {
    (1..=count).map(|id| host(id, Vec::new())).collect()
}

#[test]
fn one_risk_costs_a_host_what_the_formula_says() {
    let score = |risk| host_score(&host(1, vec![risk]), NOW);
    assert_eq!(score(risk(1, Severity::Info)), 950);
    assert_eq!(score(risk(1, Severity::Low)), 935);
    assert_eq!(score(risk(1, Severity::Medium)), 879);
    assert_eq!(score(risk(1, Severity::High)), 740);
    assert_eq!(score(risk(1, Severity::Critical)), 508);
}

#[test]
fn confidence_and_threat_scale_the_points() {
    let high = risk(1, Severity::High);
    let score = |risk| host_score(&host(1, vec![risk]), NOW);
    let mut unconfirmed = high;
    unconfirmed.finding.confidence = Confidence::Unverified;
    assert_eq!(score(unconfirmed), 838, "40 points");
    let epss = |epss| Risk {
        epss: Some(epss),
        ..high
    };
    assert_eq!(score(epss(0.1)), 653, "120 points from the threshold on");
    assert_eq!(score(epss(0.09)), 740);
    let mut kev = epss(0.9);
    kev.finding.is_kev = true;
    assert_eq!(score(kev), 576, "160 points: KEV replaces EPSS");
}

#[test]
fn one_critical_among_many_clean_hosts_is_visible_and_capped() {
    let mut hosts = clean_hosts(250);
    assert_eq!(rated(hosts.clone()), Some(950));
    hosts[0].risks = vec![risk(1, Severity::High)];
    assert_eq!(rated(hosts.clone()), Some(897));
    hosts[0].risks = vec![risk(1, Severity::Critical)];
    assert_eq!(rated(hosts.clone()), Some(799));
    hosts[0].risks[0].finding.is_kev = true;
    assert_eq!(rated(hosts.clone()), Some(599));
    hosts[0].risks[0].finding.confidence = Confidence::Unverified;
    assert!(
        rated(hosts) > Some(799),
        "an unconfirmed critical never caps"
    );
}

#[test]
fn a_dead_name_counts_only_through_its_risks() {
    let mut hosts = clean_hosts(10);
    hosts.push(dead(11, Vec::new()));
    let clean = project_rating(&estate(hosts.clone()));
    assert_eq!((clean.score, clean.included_hosts), (Some(950), 10));
    hosts.push(dead(12, vec![risk(1, Severity::High)]));
    let dangling = project_rating(&estate(hosts));
    assert!(dangling.score < clean.score);
    assert_eq!(dangling.included_hosts, 11);
}

#[test]
fn an_estate_of_dead_names_rates_like_its_worst_one() {
    let nothing = Rating {
        score: None,
        included_hosts: 0,
    };
    assert_eq!(project_rating(&estate(Vec::new())), nothing);
    assert_eq!(project_rating(&estate(vec![dead(1, Vec::new())])), nothing);
    let names = vec![
        dead(1, vec![risk(1, Severity::High)]),
        dead(2, vec![risk(1, Severity::Low)]),
    ];
    assert_eq!(rated(names), Some(740));
}

#[test]
fn a_domain_and_a_category_see_only_their_own_risks() {
    let mut other = host(2, vec![risk(1, Severity::High)]);
    other.domain = Some(2);
    let mut address = host(3, Vec::new());
    address.domain = None;
    let estate = estate(vec![host(1, Vec::new()), other, address]);
    assert_eq!(domain_rating(&estate, 1).score, Some(950));
    assert_eq!(domain_rating(&estate, 2).score, Some(740));
    assert_eq!(category_rating(&estate, Category::Dns).score, Some(950));
    let website = category_rating(&estate, Category::Website);
    assert_eq!(website, project_rating(&estate));
}

fn severity_strategy() -> impl Strategy<Value = Severity> {
    prop::sample::select(vec![
        Severity::Info,
        Severity::Low,
        Severity::Medium,
        Severity::High,
        Severity::Critical,
    ])
}

fn risk_strategy() -> impl Strategy<Value = Risk> {
    let confidence = prop::sample::select(vec![
        Confidence::Verified,
        Confidence::Likely,
        Confidence::Unverified,
    ]);
    let waiver = prop::option::weighted(
        0.2,
        (-5i64..5).prop_map(|days| Waiver {
            kind: WaiverKind::AcceptedRisk,
            expires_at: Some(NOW + days * DAY),
        }),
    );
    let class = prop_oneof![
        8 => Just(DefinitionClass::Scored),
        1 => Just(DefinitionClass::Provisional),
        1 => Just(DefinitionClass::Informational),
    ];
    (
        0usize..18,
        class,
        severity_strategy(),
        prop::bool::weighted(0.2),
        confidence,
        waiver,
        prop::option::of(0.0f32..1.0),
    )
        .prop_map(
            |(definition, class, severity, is_kev, confidence, waiver, epss)| {
                // A definition always belongs to one category, as in the real catalogue.
                let category = Category::ALL[definition % Category::ALL.len()];
                let mut finding = finding(definition as u64, category, severity);
                finding.class = class;
                finding.is_kev = is_kev;
                finding.confidence = confidence;
                finding.waiver = waiver;
                Risk { finding, epss }
            },
        )
}

fn estate_strategy() -> impl Strategy<Value = Estate> {
    let host = (
        prop::collection::vec(risk_strategy(), 0..6),
        prop::bool::weighted(0.7),
        1u64..4,
    );
    prop::collection::vec(host, 1..12).prop_map(|hosts| {
        let hosts = hosts
            .into_iter()
            .zip(1u64..)
            .map(|((risks, is_live, domain), id)| Host {
                id,
                domain: Some(domain),
                is_live,
                risks,
            })
            .collect();
        estate(hosts)
    })
}

/// Every score of the estate, with "nothing to rate" as a full score.
fn all_scores(estate: &Estate) -> Vec<u16> {
    let ratings = std::iter::once(project_rating(estate))
        .chain((1..4).map(|domain| domain_rating(estate, domain)))
        .chain(
            Category::ALL
                .into_iter()
                .map(|category| category_rating(estate, category)),
        );
    ratings
        .map(|rating| rating.score.unwrap_or(950))
        .chain(estate.hosts.iter().map(|host| host_score(host, NOW)))
        .collect()
}

fn is_no_higher(after: &[u16], before: &[u16]) -> bool {
    after.len() == before.len()
        && after
            .iter()
            .zip(before)
            .all(|(after, before)| after <= before)
}

proptest! {
    #[test]
    fn scores_stay_between_the_worst_host_and_the_maximum(estate in estate_strategy()) {
        prop_assert!(all_scores(&estate).into_iter().all(|score| score <= 950));
        let worst = estate.hosts.iter().map(|host| host_score(host, NOW)).min().unwrap();
        if let Some(score) = project_rating(&estate).score {
            prop_assert!(score >= worst);
        }
    }

    #[test]
    fn adding_a_risk_never_raises_a_score(
        estate in estate_strategy(),
        pick in any::<prop::sample::Index>(),
        extra in risk_strategy(),
    ) {
        let mut worse = estate.clone();
        let index = pick.index(worse.hosts.len());
        worse.hosts[index].risks.push(extra);
        prop_assert!(is_no_higher(&all_scores(&worse), &all_scores(&estate)));
    }

    #[test]
    fn a_worse_risk_never_raises_a_score(
        estate in estate_strategy(),
        pick in any::<prop::sample::Index>(),
        base in risk_strategy(),
        severity in severity_strategy(),
    ) {
        let index = pick.index(estate.hosts.len());
        let with = |risk: Risk| {
            let mut changed = estate.clone();
            changed.hosts[index].risks.push(risk);
            all_scores(&changed)
        };
        let before = with(base);
        let mut severer = base;
        severer.finding.severity = severity.max(base.finding.severity);
        let mut exploited = base;
        exploited.finding.is_kev = true;
        let mut confirmed = base;
        confirmed.finding.confidence = Confidence::Verified;
        for worse in [severer, exploited, confirmed, Risk { epss: Some(1.0), ..base }] {
            prop_assert!(is_no_higher(&with(worse), &before));
        }
    }

    #[test]
    fn repeats_and_order_change_nothing(estate in estate_strategy(), copies in 1usize..4) {
        let mut shuffled = estate.clone();
        for host in &mut shuffled.hosts {
            host.risks = host.risks.repeat(copies);
            host.risks.reverse();
        }
        shuffled.hosts.reverse();
        prop_assert_eq!(project_rating(&shuffled), project_rating(&estate));
        prop_assert_eq!(gains(&shuffled), gains(&estate));
    }

    #[test]
    fn duplicating_the_estate_keeps_the_score(estate in estate_strategy()) {
        let mut doubled = estate.clone();
        doubled.hosts.extend(estate.hosts.iter().cloned());
        prop_assert_eq!(project_rating(&doubled).score, project_rating(&estate).score);
    }

    #[test]
    fn clean_dead_names_change_nothing_and_clean_live_hosts_never_hurt(
        estate in estate_strategy(),
        count in 1u64..20,
    ) {
        let before = project_rating(&estate);
        let mut padded = estate.clone();
        padded.hosts.extend((0..count).map(|id| dead(100 + id, Vec::new())));
        prop_assert_eq!(project_rating(&padded), before);
        let mut grown = estate;
        grown.hosts.extend((0..count).map(|id| host(100 + id, Vec::new())));
        prop_assert!(project_rating(&grown).score >= before.score);
    }

    #[test]
    fn a_confirmed_critical_caps_the_project(
        mut estate in estate_strategy(),
        clean in 0u64..300,
        is_kev in any::<bool>(),
    ) {
        estate.hosts.extend((0..clean).map(|id| host(100 + id, Vec::new())));
        let mut critical = risk(99, Severity::Critical);
        critical.finding.is_kev = is_kev;
        estate.hosts[0].risks.push(critical);
        let cap = if is_kev { 599 } else { 799 };
        prop_assert!(project_rating(&estate).score <= Some(cap));
        prop_assert!(category_rating(&estate, Category::Website).score <= Some(cap));
    }

    #[test]
    fn zero_cost_and_waived_risks_change_nothing(
        estate in estate_strategy(),
        pick in any::<prop::sample::Index>(),
        extra in risk_strategy(),
    ) {
        let mut provisional = extra;
        provisional.finding.class = DefinitionClass::Provisional;
        let mut brand = extra;
        brand.finding.category = Category::Brand;
        let mut waived = extra;
        waived.finding.waiver = Some(Waiver { kind: WaiverKind::AcceptedRisk, expires_at: None });
        let mut with = estate.clone();
        let index = pick.index(with.hosts.len());
        with.hosts[index].risks.extend([provisional, brand, waived]);
        prop_assert_eq!(all_scores(&with), all_scores(&estate));
        prop_assert_eq!(project_rating(&with), project_rating(&estate));
    }

    #[test]
    fn a_gain_is_the_score_without_the_issue(estate in estate_strategy()) {
        let before = project_rating(&estate).score;
        for (definition, gain) in gains(&estate) {
            let mut fixed = estate.clone();
            for host in &mut fixed.hosts {
                host.risks.retain(|risk| risk.finding.definition_id != definition);
            }
            let after = project_rating(&fixed).score.unwrap_or(950);
            prop_assert_eq!(before.map(|score| score + gain), Some(after));
        }
    }
}
