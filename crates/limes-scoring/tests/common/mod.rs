//! Builders shared by the golden and property tests.
#![allow(dead_code)]

use limes_scoring::{
    AssetInput, Category, CategoryCoverage, Confidence, CoverageStatus, DefinitionClass, Finding,
    ProjectInput, Severity,
};

pub const NOW: i64 = 1_800_000_000;
pub const DAY: i64 = 86_400;

/// Every category that carries weight.
pub const WEIGHTED: [Category; 8] = [
    Category::Vulnerabilities,
    Category::Network,
    Category::Website,
    Category::Leakage,
    Category::Encryption,
    Category::Email,
    Category::Dns,
    Category::Reputation,
];

pub fn coverage(category: Category, status: CoverageStatus, age_days: i64) -> CategoryCoverage {
    CategoryCoverage {
        category,
        status,
        checked_at: NOW - age_days * DAY,
    }
}

/// Fresh `Assessed` rows for the given categories.
pub fn assessed(categories: &[Category]) -> Vec<CategoryCoverage> {
    categories
        .iter()
        .map(|category| coverage(*category, CoverageStatus::Assessed, 1))
        .collect()
}

pub fn finding(definition_id: u64, category: Category, severity: Severity) -> Finding {
    Finding {
        definition_id,
        class: DefinitionClass::Scored,
        category,
        severity,
        is_kev: false,
        confidence: Confidence::Verified,
        waiver: None,
    }
}

pub fn asset(id: u64, findings: Vec<Finding>, coverage: Vec<CategoryCoverage>) -> AssetInput {
    AssetInput {
        id,
        findings,
        coverage,
    }
}

pub fn project(assets: Vec<AssetInput>) -> ProjectInput {
    ProjectInput { now: NOW, assets }
}

/// A project of one fully assessed asset.
pub fn fully_assessed(findings: Vec<Finding>) -> ProjectInput {
    project(vec![asset(1, findings, assessed(&WEIGHTED))])
}
