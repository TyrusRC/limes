//! Input and output types of the score model.

/// Identifier of an asset, opaque to the model.
pub type AssetId = u64;
/// Identifier of a finding definition, opaque to the model.
pub type DefinitionId = u64;
/// Seconds since the Unix epoch.
pub type Timestamp = i64;

/// Finding severity, ordered from least to most severe.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    /// One level up, capped at critical (the CISA KEV bump).
    pub(crate) fn raised(self) -> Self {
        match self {
            Self::Info => Self::Low,
            Self::Low => Self::Medium,
            Self::Medium => Self::High,
            Self::High | Self::Critical => Self::Critical,
        }
    }
}

/// How sure the scanners are about a finding.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Confidence {
    Verified,
    Likely,
    Unverified,
}

/// Score categories, in display order.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Category {
    Vulnerabilities,
    Network,
    Website,
    Leakage,
    Encryption,
    Email,
    Dns,
    Reputation,
    Brand,
}

/// Which kind of definition a finding instantiates. Only `Scored` findings can cost points; the others are shown
/// but never change a score.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum DefinitionClass {
    Scored,
    Provisional,
    Informational,
    /// A security-graph combination: its constituents are already scored.
    GraphCombination,
}

/// The kind of an exception granted for a finding.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum WaiverKind {
    /// A known risk someone accepted: out of the headline, still in the raw score.
    AcceptedRisk,
    /// Not a risk at all: out of both scores.
    FalsePositive,
}

/// A waiver on one finding. It stops applying at `expires_at`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Waiver {
    pub kind: WaiverKind,
    pub expires_at: Option<Timestamp>,
}

/// One open or regressed finding on an asset.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Finding {
    pub definition_id: DefinitionId,
    pub class: DefinitionClass,
    pub category: Category,
    pub severity: Severity,
    /// The finding carries a CVE listed in CISA KEV.
    pub is_kev: bool,
    pub confidence: Confidence,
    pub waiver: Option<Waiver>,
}

/// What the latest check run established for one category of one asset.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum CoverageStatus {
    Assessed,
    /// The category does not exist for this asset, for example email on a host that is not a root domain.
    NotApplicable,
    NotAssessed,
}

/// One `asset_category_coverage` row.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct CategoryCoverage {
    pub category: Category,
    pub status: CoverageStatus,
    pub checked_at: Timestamp,
}

/// An owned, in-scope asset with its findings and coverage rows.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AssetInput {
    pub id: AssetId,
    pub findings: Vec<Finding>,
    pub coverage: Vec<CategoryCoverage>,
}

/// Everything the model needs, with the clock passed in so the function stays pure.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProjectInput {
    pub now: Timestamp,
    pub assets: Vec<AssetInput>,
}

/// Letter grade of a score.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Grade {
    F,
    D,
    C,
    B,
    A,
}

/// Score of one category, `None` when the category was not assessed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CategoryScore {
    pub category: Category,
    pub score: Option<u16>,
    /// Distinct open issues (definition per asset) in the category, waived ones excluded, whatever their cost.
    pub open_issues: u32,
}

/// Score of one asset.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AssetScore {
    pub asset_id: AssetId,
    pub score: Option<u16>,
    pub raw_score: Option<u16>,
    /// Share of category weight that is assessed or not applicable, in thousandths.
    pub coverage_permille: u16,
    pub categories: Vec<CategoryScore>,
}

/// One issue and the points it costs one asset, for the "top penalties" list.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Penalty {
    pub asset_id: AssetId,
    pub definition_id: DefinitionId,
    pub category: Category,
    /// How much higher the asset score would be without this issue.
    pub points: u16,
}

/// Project-wide coverage shown next to the score.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ProjectCoverage {
    /// Mean asset coverage in thousandths, rounded down.
    pub ratio_permille: u16,
    pub unscored_assets: u32,
}

/// The result of [`crate::score`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScoreOutput {
    pub model_version: &'static str,
    /// Headline score; `None` means "Not assessed".
    pub score: Option<u16>,
    pub grade: Option<Grade>,
    /// Score that ignores accepted-risk waivers (false positives still count as no risk).
    pub raw_score: Option<u16>,
    pub categories: Vec<CategoryScore>,
    /// The costliest issues, highest first.
    pub penalties: Vec<Penalty>,
    pub coverage: ProjectCoverage,
    pub open_issues: u32,
    /// Per-asset results, ordered for determinism.
    pub assets: Vec<AssetScore>,
}
