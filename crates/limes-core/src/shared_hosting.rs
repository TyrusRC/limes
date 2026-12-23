//! Platforms that give every customer a name under one shared domain. Such a domain belongs to the platform, so it can
//! never be a root domain, and the addresses behind the names under it serve many customers, so those are only ever
//! tested as web sites.
//!
//! The Public Suffix List has most of these (its "private" part), but not all, and it also holds registries such as
//! `uk.com` under which people do own whole domains. This list is what the rules use.

use crate::asset::is_within_root;

const SHARED_HOSTING_DOMAINS: &[&str] = &[
    "amazonaws.com",
    "amplifyapp.com",
    "appspot.com",
    "awsapprunner.com",
    "azure-api.net",
    "azurecontainerapps.io",
    "azureedge.net",
    "azurefd.net",
    "azurestaticapps.net",
    "azurewebsites.net",
    "base44.app",
    "bitbucket.io",
    "blogspot.com",
    "bolt.host",
    "bubbleapps.io",
    "carrd.co",
    "cloudapp.net",
    "cloudfront.net",
    "cloudfunctions.net",
    "csb.app",
    "deno.dev",
    "elasticbeanstalk.com",
    "firebaseapp.com",
    "fly.dev",
    "framer.app",
    "framer.website",
    "github.io",
    "gitlab.io",
    "glitch.me",
    "herokuapp.com",
    "hf.space",
    "lovable.app",
    "lovableproject.com",
    "myshopify.com",
    "netlify.app",
    "ngrok-free.app",
    "ngrok-free.dev",
    "ngrok.app",
    "ngrok.dev",
    "ngrok.io",
    "notion.site",
    "on-fleek.app",
    "ondigitalocean.app",
    "onrender.com",
    "pages.dev",
    "pantheonsite.io",
    "pythonanywhere.com",
    "r2.dev",
    "repl.co",
    "replit.app",
    "replit.dev",
    "run.app",
    "squarespace.com",
    "streamlit.app",
    "stackblitz.io",
    "surge.sh",
    "trafficmanager.net",
    "trycloudflare.com",
    "up.railway.app",
    "vercel.app",
    "vercel.dev",
    "vusercontent.net",
    "web.app",
    "webcontainer.io",
    "webflow.io",
    "weebly.com",
    "windows.net",
    "wixsite.com",
    "wordpress.com",
    "workers.dev",
];

/// Whether `name` (normalised) is the platform's own domain, such as `vercel.app`.
pub fn is_platform_domain(name: &str) -> bool {
    SHARED_HOSTING_DOMAINS.contains(&name)
}

/// Whether `name` (normalised) is a platform domain or anything under one, such as `demo.vercel.app`.
pub fn is_on_platform(name: &str) -> bool {
    SHARED_HOSTING_DOMAINS
        .iter()
        .any(|domain| is_within_root(name, domain))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::asset::{AssetError, normalise_hostname, normalise_root_domain};

    #[test]
    fn no_platform_domain_and_no_name_under_one_is_a_root_domain() {
        for domain in SHARED_HOSTING_DOMAINS {
            assert_eq!(normalise_hostname(domain).as_deref(), Ok(*domain));
            for name in [(*domain).to_owned(), format!("demo.{domain}")] {
                assert_eq!(
                    normalise_root_domain(&name),
                    Err(AssetError::SharedHosting),
                    "{name}"
                );
            }
        }
    }

    #[test]
    fn names_are_matched_on_a_label_boundary() {
        assert!(is_platform_domain("vercel.app") && !is_platform_domain("demo.vercel.app"));
        assert!(is_on_platform("vercel.app") && is_on_platform("a.demo.vercel.app"));
        for own in ["notvercel.app", "vercel.app.example.com", "example.com"] {
            assert!(!is_on_platform(own), "{own}");
        }
        // Registries on the Public Suffix List still sell whole domains.
        assert!(normalise_root_domain("example.uk.com").is_ok());
    }
}
