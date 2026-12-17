/// True when `host` is exactly one label in front of one of `suffixes` (`api.example.com` for `example.com`).
///
/// The apex itself and deeper names (`a.b.example.com`) do not match, and neither does a lookalike such as
/// `evilexample.com`: the match is on a `.` boundary.
pub fn host_matches_allowlist(host: &str, suffixes: &[&str]) -> bool {
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    suffixes.iter().any(|suffix| {
        let suffix = suffix.trim_matches('.').to_ascii_lowercase();
        host.strip_suffix(&suffix)
            .and_then(|prefix| prefix.strip_suffix('.'))
            .is_some_and(|label| !label.is_empty() && !label.contains('.'))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exactly_one_label_in_front_of_the_suffix_matches() {
        assert!(host_matches_allowlist("api.example.com", &["example.com"]));
        assert!(host_matches_allowlist("API.Example.COM.", &["example.com"]));
    }

    #[test]
    fn apex_deeper_names_and_lookalikes_do_not_match() {
        for host in [
            "example.com",
            "a.b.example.com",
            "evilexample.com",
            "example.com.evil.net",
            ".example.com",
            "",
        ] {
            assert!(!host_matches_allowlist(host, &["example.com"]), "{host:?}");
        }
    }

    #[test]
    fn an_empty_allowlist_matches_nothing() {
        assert!(!host_matches_allowlist("api.example.com", &[]));
    }
}
