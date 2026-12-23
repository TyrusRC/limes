//! Cloud providers whose unclaimed names anyone can register, so a CNAME that points into one and no longer
//! resolves can be taken over. A small curated list; extend it with a test per row.

const PROVIDERS: &[(&str, &[&str])] = &[
    ("github_pages", &["github.io"]),
    ("heroku", &["herokuapp.com", "herokudns.com"]),
    (
        "azure",
        &[
            "azurewebsites.net",
            "cloudapp.azure.com",
            "cloudapp.net",
            "trafficmanager.net",
            "blob.core.windows.net",
            "azureedge.net",
        ],
    ),
    ("fastly", &["fastly.net"]),
    ("shopify", &["myshopify.com"]),
    ("netlify", &["netlify.app", "netlify.com"]),
    ("surge", &["surge.sh"]),
    ("bitbucket", &["bitbucket.io"]),
    ("ghost", &["ghost.io"]),
    ("pantheon", &["pantheonsite.io"]),
];

/// What a provider answers for a name nobody has claimed: the status and a sentence of its error page. Only
/// providers whose page is unambiguous are listed; a CNAME to any other provider is judged by DNS alone.
const FINGERPRINTS: &[(&str, u16, &str)] = &[
    ("github_pages", 404, "There isn't a GitHub Pages site here"),
    ("s3_bucket", 404, "<Code>NoSuchBucket</Code>"),
    ("heroku", 404, "herokucdn.com/error-pages/no-such-app.html"),
    ("fastly", 500, "Fastly error: unknown domain"),
    ("surge", 404, "project not found"),
    ("bitbucket", 404, "Repository not found"),
    ("pantheon", 404, "404 - Unknown site!"),
];

/// Whether [`is_unclaimed`] can tell anything about this provider.
pub fn can_fingerprint(provider: &str) -> bool {
    FINGERPRINTS.iter().any(|(id, _, _)| *id == provider)
}

/// Whether a page is the provider's "nothing is here" answer. The status must match too, so a site that merely
/// quotes the sentence does not count.
pub fn is_unclaimed(provider: &str, status: u16, body: &str) -> bool {
    FINGERPRINTS
        .iter()
        .any(|(id, code, text)| *id == provider && *code == status && body.contains(text))
}

/// The provider id a CNAME target belongs to, if it is a takeover-capable one.
pub fn provider_for(target: &str) -> Option<&'static str> {
    let target = target.trim().trim_end_matches('.').to_ascii_lowercase();
    if target.ends_with(".amazonaws.com") && target.split('.').any(|label| label.starts_with("s3"))
    {
        return Some("s3_bucket");
    }
    PROVIDERS.iter().find_map(|(id, suffixes)| {
        suffixes
            .iter()
            .any(|suffix| target == *suffix || target.ends_with(&format!(".{suffix}")))
            .then_some(*id)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_fingerprint_needs_the_provider_the_status_and_the_sentence() {
        let page = "<p>There isn't a GitHub Pages site here.</p>";
        assert!(is_unclaimed("github_pages", 404, page));
        assert!(!is_unclaimed("github_pages", 200, page));
        assert!(!is_unclaimed("heroku", 404, page));
        assert!(!is_unclaimed("github_pages", 404, "Not here"));
        assert!(!can_fingerprint("azure"));
    }

    #[test]
    fn matches_suffixes_on_label_boundaries() {
        assert_eq!(provider_for("acme.github.io."), Some("github_pages"));
        assert_eq!(provider_for("ACME.Azurewebsites.net"), Some("azure"));
        assert_eq!(
            provider_for("bucket.s3-website-eu-west-1.amazonaws.com"),
            Some("s3_bucket")
        );
        assert_eq!(provider_for("evilgithub.io"), None);
        assert_eq!(provider_for("cdn.example.com"), None);
    }
}
