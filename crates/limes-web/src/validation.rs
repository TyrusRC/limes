//! Validation of text typed into forms. Every rule here mirrors a database constraint, so the database never has
//! to be the one to say no.

use limes_core::role::Role;

const MAX_SLUG_CHARS: usize = 63;
const MAX_PROJECT_NAME_CHARS: usize = 200;

/// `^[a-z0-9][a-z0-9-]{0,62}$`, the `projects.slug` constraint.
pub fn is_valid_slug(slug: &str) -> bool {
    let mut bytes = slug.bytes();
    let starts_well = bytes
        .next()
        .is_some_and(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit());
    starts_well
        && slug.len() <= MAX_SLUG_CHARS
        && bytes.all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
}

/// A name of 1 to 200 characters, without control characters. Surrounding spaces are not part of it.
pub fn clean_project_name(name: &str) -> Option<&str> {
    let name = name.trim();
    let is_valid = (1..=MAX_PROJECT_NAME_CHARS).contains(&name.chars().count())
        && !name.chars().any(char::is_control);
    is_valid.then_some(name)
}

/// The role a form field names; anything unknown is refused.
pub fn parse_role(text: &str) -> Option<Role> {
    text.parse().ok()
}

/// A login `next` value that stays on this site: it starts with one `/`, has no `//`, backslash or control
/// character, and is at most 500 characters. Anything else becomes `None` (callers then use `/`).
pub fn safe_next(next: &str) -> Option<&str> {
    const MAX_NEXT_CHARS: usize = 500;
    let is_safe = next.starts_with('/')
        && next.chars().count() <= MAX_NEXT_CHARS
        && !next.contains("//")
        && !next.contains('\\')
        && !next.chars().any(char::is_control);
    is_safe.then_some(next)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slugs_follow_the_database_rule() {
        for ok in ["a", "alpha-1", "0x", &"a".repeat(63)] {
            assert!(is_valid_slug(ok), "{ok}");
        }
        for bad in ["", "-a", "A", "a_b", "a b", "a/b", "é", &"a".repeat(64)] {
            assert!(!is_valid_slug(bad), "{bad}");
        }
    }

    #[test]
    fn project_names_are_trimmed_and_bounded() {
        assert_eq!(clean_project_name("  Acme  "), Some("Acme"));
        assert_eq!(clean_project_name("   "), None);
        assert_eq!(clean_project_name("a\nb"), None);
        assert_eq!(clean_project_name(&"x".repeat(201)), None);
        assert!(clean_project_name(&"x".repeat(200)).is_some());
    }

    #[test]
    fn next_must_be_a_same_site_path() {
        for ok in ["/", "/projects/alpha", "/a?b=c&d=e"] {
            assert_eq!(safe_next(ok), Some(ok));
        }
        let too_long = format!("/{}", "a".repeat(500));
        for bad in [
            "",
            "projects",
            "//evil.example",
            "/\\evil",
            "/a//b",
            "https://evil.example",
            "javascript:alert(1)",
            "/a\nb",
            "/a\tb",
            "/\u{7f}",
            too_long.as_str(),
        ] {
            assert_eq!(safe_next(bad), None, "{bad:?}");
        }
    }
}
