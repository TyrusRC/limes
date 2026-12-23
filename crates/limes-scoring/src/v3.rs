//! `limes-score-v3`, a candidate model that runs in shadow beside v2: it is shown as a preview and never stored.
//!
//! Every live host counts, whether or not its categories were assessed, and every risk costs its host points. The
//! project follows its worst hosts through a power mean instead of a percentile, so one bad host stays visible.
//!
//! - Host: `R = sum(points * confidence * threat)` over distinct open risks, `loss = 1 - exp(-R / 320)`,
//!   `score = 950 * (1 - loss)`.
//! - Project, domain and category: `950 * (1 - mean(loss^4)^(1/4))`, over all hosts, the hosts of the domain, or all
//!   hosts with only the risks of the category.
//! - A confirmed critical caps the result at 799, and at 599 when it is also in CISA KEV.
//!
//! # Readings where the formula leaves room
//!
//! - **Dead names.** The mean divides by the live hosts only. A dead name that carries a risk (a dangling record)
//!   still adds its loss, and the mean never exceeds the worst host's loss. So a dead name can lower a score but
//!   never dilute it.
//! - **Confirmed** means verified or likely, as in v2.
//! - **Distinct** means one definition on one host, at the costliest of its findings, as in v2. Provisional,
//!   informational, graph combination and brand findings cost nothing, as in v2.
//! - **KEV** doubles the points; it does not also raise the severity, as it does in v2.
//!
//! Losses are summed as integers, so the result does not depend on the order of hosts or findings.

use std::collections::{BTreeMap, BTreeSet};

use crate::asset::{View, is_waived};
use crate::model::{
    AssetId, Category, Confidence, DefinitionClass, DefinitionId, Finding, Severity, Timestamp,
};
use crate::weights::MAX_SCORE;

pub const MODEL_VERSION: &str = "limes-score-v3";
/// The decay constant of the loss curve, in points.
const TAU: f64 = 320.0;
/// From this EPSS probability on, a CVE counts as likely to be exploited.
const EPSS_THRESHOLD: f32 = 0.1;
const CAP_WITH_CRITICAL: u16 = 799;
const CAP_WITH_KEV_CRITICAL: u16 = 599;

/// Confidence and threat are both carried in halves, so a cost is a whole number of quarter points.
const QUARTERS_PER_POINT: f64 = 4.0;
/// Fixed-point scale of `loss^4`: 52 fractional bits.
const FIXED_ONE: f64 = (1u64 << 52) as f64;

/// An open finding with the exploit prediction of its CVEs.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Risk {
    pub finding: Finding,
    /// The highest EPSS probability among the finding's CVEs.
    pub epss: Option<f32>,
}

/// An owned host with its open findings.
#[derive(Clone, Debug, PartialEq)]
pub struct Host {
    pub id: AssetId,
    /// The root domain the host belongs to (itself for a root); `None` for an address.
    pub domain: Option<AssetId>,
    /// `false` for a name that does not resolve.
    pub is_live: bool,
    pub risks: Vec<Risk>,
}

/// Every owned host of a project, with the clock passed in.
#[derive(Clone, Debug, PartialEq)]
pub struct Estate {
    pub now: Timestamp,
    pub hosts: Vec<Host>,
}

/// A score and how many hosts are behind it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Rating {
    /// `None` when no host is included.
    pub score: Option<u16>,
    /// Live hosts, and dead names that carry a risk.
    pub included_hosts: u32,
}

/// What the risks of one host add up to.
struct Exposure {
    quarter_points: u64,
    cap: u16,
}

/// The score of one host, live or not.
pub fn host_score(host: &Host, now: Timestamp) -> u16 {
    let exposure = exposure(host, now, &|_| true);
    to_score(loss(exposure.quarter_points), exposure.cap)
}

pub fn project_rating(estate: &Estate) -> Rating {
    rate(estate.now, estate.hosts.iter(), &|_| true)
}

pub fn domain_rating(estate: &Estate, domain: AssetId) -> Rating {
    let hosts = estate
        .hosts
        .iter()
        .filter(|host| host.domain == Some(domain));
    rate(estate.now, hosts, &|_| true)
}

pub fn category_rating(estate: &Estate, category: Category) -> Rating {
    rate(estate.now, estate.hosts.iter(), &|finding| {
        finding.category == category
    })
}

/// The points the project gains if one definition alone is fixed everywhere: the project scored without it.
pub fn gains(estate: &Estate) -> BTreeMap<DefinitionId, u16> {
    let Some(score) = project_rating(estate).score else {
        return BTreeMap::new();
    };
    let definitions: BTreeSet<DefinitionId> = estate
        .hosts
        .iter()
        .flat_map(|host| host.risks.iter().map(|risk| risk.finding.definition_id))
        .collect();
    definitions
        .into_iter()
        .map(|definition| {
            let without = rate(estate.now, estate.hosts.iter(), &|finding| {
                finding.definition_id != definition
            });
            // Nothing left to rate means nothing left to lose.
            let after = without.score.unwrap_or(MAX_SCORE);
            (definition, after.saturating_sub(score))
        })
        .collect()
}

fn rate<'a>(
    now: Timestamp,
    hosts: impl Iterator<Item = &'a Host>,
    is_counted: &dyn Fn(&Finding) -> bool,
) -> Rating {
    let mut total: u128 = 0;
    let mut worst: u64 = 0;
    let mut live_hosts: u32 = 0;
    let mut included_hosts: u32 = 0;
    let mut cap = MAX_SCORE;
    for host in hosts {
        let exposure = exposure(host, now, is_counted);
        if !host.is_live && exposure.quarter_points == 0 {
            continue;
        }
        let powered = (loss(exposure.quarter_points).powi(4) * FIXED_ONE).round() as u64;
        total += u128::from(powered);
        worst = worst.max(powered);
        live_hosts += u32::from(host.is_live);
        included_hosts += 1;
        cap = cap.min(exposure.cap);
    }
    // Without a live host the quotient is infinite (or not a number), and `min` picks the worst host.
    let mean = (total as f64 / f64::from(live_hosts)).min(worst as f64) / FIXED_ONE;
    Rating {
        score: (included_hosts > 0).then(|| to_score(mean.sqrt().sqrt(), cap)),
        included_hosts,
    }
}

fn exposure(host: &Host, now: Timestamp, is_counted: &dyn Fn(&Finding) -> bool) -> Exposure {
    let mut costs: BTreeMap<(DefinitionId, Category), u32> = BTreeMap::new();
    let mut cap = MAX_SCORE;
    let counted = host.risks.iter().filter(|risk| {
        let finding = &risk.finding;
        finding.class == DefinitionClass::Scored
            && finding.category.weight() > 0
            && !is_waived(finding, now, View::Headline)
            && is_counted(finding)
    });
    for risk in counted {
        let cost = costs
            .entry((risk.finding.definition_id, risk.finding.category))
            .or_default();
        *cost = (*cost).max(quarter_points(risk));
        cap = cap.min(cap_of(&risk.finding));
    }
    Exposure {
        quarter_points: costs.values().copied().map(u64::from).sum(),
        cap,
    }
}

fn quarter_points(risk: &Risk) -> u32 {
    let confidence_halves = if is_confirmed(&risk.finding) { 2 } else { 1 };
    let threat_halves = if risk.finding.is_kev {
        4
    } else if risk.epss.is_some_and(|epss| epss >= EPSS_THRESHOLD) {
        3
    } else {
        2
    };
    risk.finding.severity.points() * confidence_halves * threat_halves
}

fn is_confirmed(finding: &Finding) -> bool {
    finding.confidence != Confidence::Unverified
}

fn cap_of(finding: &Finding) -> u16 {
    match (finding.severity, is_confirmed(finding), finding.is_kev) {
        (Severity::Critical, true, true) => CAP_WITH_KEV_CRITICAL,
        (Severity::Critical, true, false) => CAP_WITH_CRITICAL,
        _ => MAX_SCORE,
    }
}

/// The share of the score a host loses, from 0 to 1.
fn loss(quarter_points: u64) -> f64 {
    -(-(quarter_points as f64) / (QUARTERS_PER_POINT * TAU)).exp_m1()
}

fn to_score(loss: f64, cap: u16) -> u16 {
    let score = (f64::from(MAX_SCORE) * (1.0 - loss)).round() as u16;
    score.min(cap)
}
