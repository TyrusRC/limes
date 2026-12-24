//! Neutralises hostile text (titles, evidence, banners) before it leaves a parser.

pub(crate) const MAX_LINE_BYTES: usize = 1024 * 1024;
pub(crate) const MAX_DOCUMENT_BYTES: usize = 64 * 1024 * 1024;
pub(crate) const MAX_URL_CHARS: usize = 2048;
pub(crate) const MAX_TITLE_CHARS: usize = 256;
pub(crate) const MAX_LABEL_CHARS: usize = 128;
pub(crate) const MAX_EVIDENCE_CHARS: usize = 4096;
pub(crate) const MAX_ITEMS_PER_FIELD: usize = 64;

/// Zero-width, bidirectional and other invisible formatting characters used to spoof text.
fn is_invisible_formatting(character: char) -> bool {
    matches!(character,
        '\u{00AD}' | '\u{061C}' | '\u{200B}'..='\u{200F}' | '\u{202A}'..='\u{202E}'
        | '\u{2060}'..='\u{2064}' | '\u{2066}'..='\u{2069}' | '\u{FEFF}')
}

/// Turns any whitespace into a single space, drops control and invisible characters, trims, and caps the
/// result at `max_chars` characters.
pub(crate) fn clean_text(raw: &str, max_chars: usize) -> String {
    clean_text_flagged(raw, max_chars).0
}

/// [`clean_text`] that also says whether the cap cut anything off. The flag is taken before trimming, so it does not
/// depend on the length of the result.
pub(crate) fn clean_text_flagged(raw: &str, max_chars: usize) -> (String, bool) {
    let mut characters = raw.chars().filter_map(|character| {
        if character.is_whitespace() {
            Some(' ')
        } else if character.is_control() || is_invisible_formatting(character) {
            None
        } else {
            Some(character)
        }
    });
    let cleaned: String = characters.by_ref().take(max_chars).collect();
    let cut = characters.next().is_some();
    (cleaned.trim().to_owned(), cut)
}

/// Cleans every item, drops the ones that end up empty and keeps at most `MAX_ITEMS_PER_FIELD`.
pub(crate) fn clean_list(items: &[String], max_chars: usize) -> Vec<String> {
    items
        .iter()
        .map(|item| clean_text(item, max_chars))
        .filter(|item| !item.is_empty())
        .take(MAX_ITEMS_PER_FIELD)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strips_control_and_bidi_characters() {
        let hostile = "Log\u{202E}in\u{0000}\u{001B}[31m\u{200B}page\r\nnext";
        assert_eq!(clean_text(hostile, 100), "Login[31mpage  next");
    }

    #[test]
    fn caps_length_in_characters_not_bytes() {
        let cleaned = clean_text(&"é".repeat(1000), 10);
        assert_eq!(cleaned.chars().count(), 10);
    }

    #[test]
    fn list_drops_empty_items_and_caps_count() {
        let items: Vec<String> = (0..200).map(|index| format!(" item{index} ")).collect();
        assert_eq!(clean_list(&items, 20).len(), MAX_ITEMS_PER_FIELD);
        assert!(clean_list(&["\u{200B}".to_owned()], 20).is_empty());
    }
}
