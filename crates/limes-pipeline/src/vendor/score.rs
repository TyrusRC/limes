//! The vendor score: 100 minus a fixed cost for every finding in what could be read from outside. It is not the risk
//! score of owned assets, and it says nothing about what was not read.

use serde_json::Value;

/// Every signal a full check reads.
pub const SIGNALS: [&str; 9] = [
    "spf", "dmarc", "mx", "ns", "caa", "dnssec", "ct", "tls", "headers",
];
/// Fewer signals than this give no score.
const MIN_SIGNALS: usize = 5;

/// The signal that judges a finding definition; `None` for checks a passive visit cannot make.
pub(crate) fn signal_of(definition_id: &str) -> Option<&'static str> {
    Some(match definition_id {
        "email.spf_missing" | "email.spf_permissive" => "spf",
        "email.dmarc_missing" | "email.dmarc_none" => "dmarc",
        "dns.caa_missing" => "caa",
        "dns.dnssec_missing" => "dnssec",
        id if id.starts_with("tls.") => "tls",
        id if id.starts_with("web.")
            && !id.starts_with("web.http")
            && !id.starts_with("web.cookie") =>
        {
            "headers"
        }
        _ => return None,
    })
}

/// `findings` carry a `severity` from 0 (information) to 4 (critical).
pub fn score(signals_read: &[&str], findings: &[Value]) -> Option<i16> {
    if signals_read.len() < MIN_SIGNALS {
        return None;
    }
    let cost: i64 = findings
        .iter()
        .map(|finding| match finding["severity"].as_i64() {
            Some(4) => 40,
            Some(3) => 25,
            Some(2) => 12,
            Some(1) => 5,
            _ => 0,
        })
        .sum();
    i16::try_from((100 - cost).max(0)).ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn little_coverage_gives_no_score_and_costs_add_up() {
        assert_eq!(score(&SIGNALS[..4], &[]), None);
        assert_eq!(score(&SIGNALS, &[]), Some(100));
        let findings = [json!({"severity": 3}), json!({"severity": 1})];
        assert_eq!(score(&SIGNALS, &findings), Some(70));
        assert_eq!(score(&SIGNALS, &vec![json!({"severity": 4}); 5]), Some(0));
    }
}
