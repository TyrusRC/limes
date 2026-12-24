//! Page change watch: is a page so different from the accepted one that it looks replaced (defacement, a takeover
//! of the server) rather than updated? Pure comparison; the caller keeps the baseline.
//!
//! Both the title and the body must have changed. Editing a site moves a few bits of the body simhash, or changes
//! the title and leaves the body close; a replaced page changes both.

/// The catalogue id of the finding a replaced page raises.
pub use limes_core::finding::PAGE_CHANGED_DEFINITION as PAGE_CHANGED;

/// Differing bits of the 64-bit body simhash from which two bodies are unrelated. Edits of one page move a handful of
/// bits at most, two unrelated pages differ in about 32.
pub const FAR_BITS: u32 = 16;

const MAX_TITLE_CHARS: usize = 256;

/// A title as compared and stored: whitespace collapsed and length capped. It stays untrusted text.
pub fn normalise_title(title: &str) -> String {
    title
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .chars()
        .filter(|character| !character.is_control())
        .take(MAX_TITLE_CHARS)
        .collect()
}

/// What the watch knows about one page.
#[derive(Debug, Clone, Copy)]
pub struct Page<'a> {
    pub title: &'a str,
    pub body_simhash: u64,
}

pub fn differing_bits(left: u64, right: u64) -> u32 {
    (left ^ right).count_ones()
}

pub fn is_replaced(accepted: Page<'_>, current: Page<'_>) -> bool {
    normalise_title(accepted.title) != normalise_title(current.title)
        && differing_bits(accepted.body_simhash, current.body_simhash) >= FAR_BITS
}

#[cfg(test)]
mod tests {
    use super::*;

    fn page(title: &str, body_simhash: u64) -> Page<'_> {
        Page {
            title,
            body_simhash,
        }
    }

    const FAR: u64 = 0xffff;
    const NEAR: u64 = 0x7fff;

    #[test]
    fn only_a_new_title_on_a_far_body_counts() {
        assert!(is_replaced(page("Acme", 0), page("Hacked", FAR)));
        assert!(is_replaced(page("Acme", 0), page("", FAR)));
        assert!(!is_replaced(page("Acme", 0), page("Acme", u64::MAX)));
        assert!(!is_replaced(page("Acme", 0), page("Acme 2", NEAR)));
        assert!(!is_replaced(page("Acme  Inc", 0), page("Acme Inc\n", FAR)));
    }

    #[test]
    fn titles_are_capped_and_stripped_of_control_characters() {
        assert_eq!(normalise_title("a\u{0}b"), "ab");
        assert_eq!(normalise_title(&"x".repeat(5000)).chars().count(), 256);
    }
}
