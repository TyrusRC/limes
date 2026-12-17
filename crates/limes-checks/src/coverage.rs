//! Which categories an evaluation of these facts actually assessed, and which do not apply to the asset. Scoring
//! only trusts these rows, and a finding is only closed in a category that was assessed ("fixed only when proven").

use crate::facts::{AssetFacts, texts};
use limes_core::finding::{Category, CoverageStatus};

/// One entry per category the facts say something about. A category with no entry is unknown, not covered.
pub fn coverage(asset: &AssetFacts) -> Vec<(Category, CoverageStatus)> {
    use CoverageStatus::{Assessed, NotApplicable};
    let has_https = asset
        .of_kind("http")
        .any(|fact| fact.key.starts_with("https:"));
    let has_http = has_https
        || asset
            .of_kind("http")
            .any(|fact| fact.key.starts_with("http:"));
    let has_tls = has_https || asset.of_kind("tls").next().is_some();
    let mut entries = vec![
        (
            Category::Website,
            if has_http { Assessed } else { NotApplicable },
        ),
        (
            Category::Encryption,
            if has_tls { Assessed } else { NotApplicable },
        ),
    ];
    if let Some(email) = asset.get("dns", "email") {
        let receives_mail = !texts(email, "mx").is_empty();
        entries.push((
            Category::Email,
            if receives_mail {
                Assessed
            } else {
                NotApplicable
            },
        ));
    }
    if asset.get("dns", "resolution").is_some() {
        entries.push((Category::Dns, Assessed));
    }
    if asset.of_kind("ports").next().is_some() {
        entries.push((Category::Network, Assessed));
    }
    entries
}
