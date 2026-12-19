//! Login pages and admin panels, recognised from what a probe saw: the landing path and the page title. The tables
//! are deliberately short and conservative; a wrong guess here only adds an informational label, but graph rules
//! combine these labels with serious findings, so a name must clearly say what the page is.

use crate::CheckFinding;
use crate::facts::{AssetFacts, text};
use limes_core::finding::Confidence;
use serde_json::{Value, json};

const ADMIN_PATH_PREFIXES: &[&str] = &[
    "/admin",
    "/administrator",
    "/wp-admin",
    "/phpmyadmin",
    "/adminer",
    "/manager/html",
];
const ADMIN_TITLE_MARKERS: &[&str] = &[
    "phpmyadmin",
    "adminer",
    "admin panel",
    "admin console",
    "admin login",
    "administration",
];
const LOGIN_PATHS: &[&str] = &[
    "/login",
    "/signin",
    "/sign-in",
    "/wp-login.php",
    "/user/login",
    "/account/login",
];
const LOGIN_TITLE_PREFIXES: &[&str] = &["login", "log in", "sign in", "signin"];

pub(crate) fn check(asset: &AssetFacts) -> Vec<CheckFinding> {
    let mut findings = Vec::new();
    for fact in asset.of_kind("http") {
        let Some((scheme, port)) = fact.key.split_once(':') else {
            continue;
        };
        if !matches!(scheme, "http" | "https") || port.parse::<u16>().is_err() {
            continue;
        }
        if !was_served(&fact.value) {
            continue;
        }
        let path = landing_path(&fact.value);
        let title = text(&fact.value, "title")
            .map(|title| title.trim().to_ascii_lowercase())
            .unwrap_or_default();
        if is_admin(&path, &title) {
            findings.push(CheckFinding::new(
                "web.admin_panel",
                &fact.key,
                Confidence::Likely,
                json!({ "path": path, "title": text(&fact.value, "title") }),
            ));
        }
        if is_login(&path, &title) {
            findings.push(CheckFinding::new(
                "web.login_surface",
                &fact.key,
                Confidence::Likely,
                json!({ "path": path, "title": text(&fact.value, "title") }),
            ));
        }
    }
    findings
}

/// A page that answered with content or a challenge; a 404 or a server error is not a panel.
fn was_served(value: &Value) -> bool {
    value
        .get("status")
        .and_then(Value::as_u64)
        .is_some_and(|status| matches!(status, 200..=299 | 401 | 403))
}

/// The path the probe ended on: the final URL after redirects when known, otherwise the probed URL.
fn landing_path(value: &Value) -> String {
    let url = text(value, "final_url")
        .or_else(|| text(value, "url"))
        .unwrap_or_default();
    let rest = url.split_once("://").map_or("", |(_, rest)| rest);
    let path = rest.find('/').map_or("/", |start| &rest[start..]);
    let path = path.split(['?', '#']).next().unwrap_or("/");
    path.to_ascii_lowercase()
}

fn path_is_under(path: &str, prefix: &str) -> bool {
    path == prefix
        || path
            .strip_prefix(prefix)
            .is_some_and(|rest| rest.starts_with('/'))
}

fn is_admin(path: &str, title: &str) -> bool {
    ADMIN_PATH_PREFIXES
        .iter()
        .any(|prefix| path_is_under(path, prefix))
        || ADMIN_TITLE_MARKERS
            .iter()
            .any(|marker| title.contains(marker))
}

fn is_login(path: &str, title: &str) -> bool {
    LOGIN_PATHS.iter().any(|login| path_is_under(path, login))
        || LOGIN_TITLE_PREFIXES.iter().any(|prefix| {
            title
                .strip_prefix(prefix)
                .is_some_and(|rest| rest.is_empty() || rest.starts_with([' ', '-', '|', ':']))
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::facts::Fact;

    fn ids(url: &str, title: &str, status: u16) -> Vec<&'static str> {
        let asset = AssetFacts {
            hostname: "a.example.com".into(),
            facts: vec![Fact::new(
                "http",
                "https:443",
                json!({ "url": url, "title": title, "status": status }),
            )],
            now_unix: 0,
        };
        check(&asset).iter().map(|f| f.definition_id).collect()
    }

    #[test]
    fn paths_and_titles_are_matched_conservatively() {
        assert_eq!(
            ids("https://a.example.com/wp-admin/", "x", 200),
            ["web.admin_panel"]
        );
        assert_eq!(
            ids("https://a.example.com/", "phpMyAdmin", 200),
            ["web.admin_panel"]
        );
        assert_eq!(
            ids("https://a.example.com/login?next=/", "Welcome", 200),
            ["web.login_surface"]
        );
        assert_eq!(
            ids("https://a.example.com/", "Sign in - Acme", 200),
            ["web.login_surface"]
        );
        assert_eq!(
            ids("https://a.example.com/admin/", "Sign in", 200),
            ["web.admin_panel", "web.login_surface"]
        );
    }

    #[test]
    fn lookalikes_errors_and_ordinary_pages_do_not_match() {
        assert!(ids("https://a.example.com/administrative", "Home", 200).is_empty());
        assert!(ids("https://a.example.com/blog", "Why we log in to docs", 200).is_empty());
        assert!(ids("https://a.example.com/admin", "Not found", 404).is_empty());
        assert!(ids("https://a.example.com/", "Example Domain", 200).is_empty());
    }
}
