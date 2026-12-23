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
        // SPF and DMARC are only collected where they matter: a mail name, or the root.
        let mail_checked = !texts(email, "mx").is_empty()
            || email.get("spf").is_some()
            || email.get("dmarc").is_some();
        entries.push((
            Category::Email,
            if mail_checked {
                Assessed
            } else {
                NotApplicable
            },
        ));
    }
    // Any of these means the name was looked up; a root with no address has only its zone records.
    let dns_looked_up = ["resolution", "addresses", "cname_target", "zone"]
        .iter()
        .any(|key| asset.get("dns", key).is_some());
    if dns_looked_up {
        entries.push((Category::Dns, Assessed));
    }
    if asset.of_kind("ports").next().is_some() {
        entries.push((Category::Network, Assessed));
    }
    entries
}
