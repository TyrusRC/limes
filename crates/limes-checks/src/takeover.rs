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
