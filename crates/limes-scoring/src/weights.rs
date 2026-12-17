//! Constants of the `limes-score-v2` model version. Changing any of them bumps [`MODEL_VERSION`].

use crate::model::{Category, Grade, Severity};

pub const MODEL_VERSION: &str = "limes-score-v2";
pub const MAX_SCORE: u16 = 950;
/// Assets need at least this share of the category weight covered to be scored (one half).
pub const MIN_COVERAGE_NUMERATOR: u32 = 1;
pub const MIN_COVERAGE_DENOMINATOR: u32 = 2;
/// A coverage row older than this no longer counts.
pub const COVERAGE_FRESH_SECONDS: i64 = 30 * 24 * 60 * 60;
/// Number of penalties reported in the output.
pub const TOP_PENALTY_COUNT: usize = 5;
/// Nearest-rank percentile of the project roll-up: the 10th.
pub const ROLL_UP_PERCENT: usize = 10;

pub const CEILING_WITH_CRITICAL: u16 = 599;
pub const CEILING_WITH_HIGH: u16 = 799;

impl Category {
    pub const ALL: [Self; 9] = [
        Self::Vulnerabilities,
        Self::Network,
        Self::Website,
        Self::Leakage,
        Self::Encryption,
        Self::Email,
        Self::Dns,
        Self::Reputation,
        Self::Brand,
    ];

    /// The category weight; brand is shown but never scored.
    pub const fn weight(self) -> u32 {
        match self {
            Self::Vulnerabilities => 25,
            Self::Network | Self::Website => 15,
            Self::Leakage | Self::Encryption => 12,
            Self::Email | Self::Dns => 8,
            Self::Reputation => 5,
            Self::Brand => 0,
        }
    }
}

/// Sum of all category weights.
pub const TOTAL_WEIGHT: u32 = {
    let mut total = 0;
    let mut index = 0;
    while index < Category::ALL.len() {
        total += Category::ALL[index].weight();
        index += 1;
    }
    total
};
const _: () = assert!(TOTAL_WEIGHT == 100, "category weights must sum to 100");

impl Severity {
    /// Penalty points of one issue at this severity.
    pub const fn points(self) -> u32 {
        match self {
            Self::Info => 0,
            Self::Low => 5,
            Self::Medium => 25,
            Self::High => 80,
            Self::Critical => 200,
        }
    }
}

impl Grade {
    pub const fn from_score(score: u16) -> Self {
        match score {
            800.. => Self::A,
            600..=799 => Self::B,
            400..=599 => Self::C,
            200..=399 => Self::D,
            0..=199 => Self::F,
        }
    }
}
