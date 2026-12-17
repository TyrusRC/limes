//! The small technology catalogue in code: which technology names count as a WAF or a CDN. Graph rules match the
//! label, never the name.

use limes_core::finding::Label;

const WAF: &[&str] = &[
    "cloudflare",
    "akamai",
    "imperva",
    "incapsula",
    "sucuri",
    "barracuda",
    "fortiweb",
    "aws waf",
    "f5 big-ip asm",
];
const CDN: &[&str] = &[
    "cloudflare",
    "akamai",
    "fastly",
    "cloudfront",
    "amazon cloudfront",
    "azure front door",
    "stackpath",
    "bunnycdn",
    "keycdn",
    "cdn77",
];

/// The labels a technology name carries (matched case-insensitively, on the whole name).
pub fn labels_for(name: &str) -> Vec<Label> {
    let name = name.trim().to_ascii_lowercase();
    let mut labels = Vec::new();
    if WAF.contains(&name.as_str()) {
        labels.push(Label::Waf);
    }
    if CDN.contains(&name.as_str()) {
        labels.push(Label::Cdn);
    }
    labels
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_map_to_labels() {
        assert_eq!(labels_for("Cloudflare"), [Label::Waf, Label::Cdn]);
        assert_eq!(labels_for("fastly"), [Label::Cdn]);
        assert!(labels_for("nginx").is_empty());
    }
}
