//! Names that look like a domain: what a person squatting on it might register. Pure text, no network. The names
//! belong to whoever registered them; they are only ever looked up in DNS, never contacted.

use std::collections::HashSet;

use crate::shared_hosting;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Technique {
    Typo,
    Homoglyph,
    /// A letter replaced by one of another script that looks the same, shown in its `xn--` form.
    Idn,
    TldSwap,
    Hyphen,
    Combosquat,
}

impl Technique {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Typo => "typo",
            Self::Homoglyph => "homoglyph",
            Self::Idn => "idn",
            Self::TldSwap => "tld",
            Self::Hyphen => "hyphen",
            Self::Combosquat => "combo",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Candidate {
    pub domain: String,
    pub technique: Technique,
}

/// Longer names are left alone: the list grows with the length, and nobody mistypes such a name into a squat.
const MAX_LABEL_CHARS: usize = 30;
const SUFFIXES: [&str; 20] = [
    "com", "net", "org", "io", "co", "app", "dev", "info", "biz", "online", "site", "shop",
    "cloud", "xyz", "top", "ai", "me", "tech", "support", "cc",
];
const WORDS: [&str; 14] = [
    "login", "secure", "support", "account", "verify", "portal", "mail", "app", "help", "online",
    "pay", "sso", "vpn", "careers",
];
const ASCII_LOOKALIKES: [(&str, &str); 10] = [
    ("o", "0"),
    ("0", "o"),
    ("l", "1"),
    ("1", "l"),
    ("i", "l"),
    ("l", "i"),
    ("m", "rn"),
    ("rn", "m"),
    ("w", "vv"),
    ("d", "cl"),
];
/// Cyrillic letters drawn like Latin ones.
const SCRIPT_LOOKALIKES: [(char, char); 9] = [
    ('a', '\u{0430}'),
    ('c', '\u{0441}'),
    ('e', '\u{0435}'),
    ('i', '\u{0456}'),
    ('o', '\u{043e}'),
    ('p', '\u{0440}'),
    ('s', '\u{0455}'),
    ('x', '\u{0445}'),
    ('y', '\u{0443}'),
];
const KEY_ROWS: [&str; 4] = ["1234567890", "qwertyuiop", "asdfghjkl", "zxcvbnm"];

fn neighbours(key: char) -> Vec<char> {
    KEY_ROWS
        .iter()
        .find_map(|row| {
            let at = row.find(key)?;
            let row = row.as_bytes();
            let mut near = Vec::new();
            if at > 0 {
                near.push(row[at - 1] as char);
            }
            if let Some(next) = row.get(at + 1) {
                near.push(*next as char);
            }
            Some(near)
        })
        .unwrap_or_default()
}

fn is_label(label: &str) -> bool {
    !label.is_empty()
        && label.len() <= 63
        && !label.starts_with('-')
        && !label.ends_with('-')
        && label
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
}

/// The registrable domain of `host` split into its name and public suffix. `None` for hosting platforms (a name
/// there is not a registration) and for anything without a registrable part.
pub fn registrable(host: &str) -> Option<(String, String)> {
    let domain = psl::domain_str(host)?;
    if shared_hosting::is_platform_domain(domain) || shared_hosting::is_platform_domain(host) {
        return None;
    }
    let suffix = psl::suffix_str(domain)?;
    // A private suffix such as `github.io` is a platform, not a registry.
    if !psl::suffix(domain.as_bytes())?.is_known()
        || psl::suffix(domain.as_bytes())?.typ() == Some(psl::Type::Private)
    {
        return None;
    }
    let label = domain.strip_suffix(suffix)?.strip_suffix('.')?;
    Some((label.to_owned(), suffix.to_owned()))
}

/// Every candidate for the registrable domain of `root`, in a stable order and without repeats.
pub fn candidates(root: &str) -> Vec<Candidate> {
    let Some((label, suffix)) = registrable(root) else {
        return Vec::new();
    };
    if !is_label(&label) || label.len() > MAX_LABEL_CHARS || label.starts_with("xn--") {
        return Vec::new();
    }
    let own = format!("{label}.{suffix}");
    let mut seen = HashSet::from([own]);
    let mut found = Vec::new();
    let mut add = |domain: String, technique: Technique| {
        if seen.insert(domain.clone()) {
            found.push(Candidate { domain, technique });
        }
    };
    let mut named = |name: String, technique: Technique| {
        if is_label(&name) {
            add(format!("{name}.{suffix}"), technique);
        }
    };

    for (from, to) in ASCII_LOOKALIKES {
        for (at, _) in label.match_indices(from) {
            let name = format!("{}{to}{}", &label[..at], &label[at + from.len()..]);
            named(name, Technique::Homoglyph);
        }
    }
    // The label is ASCII from here on, so every byte index is a character boundary.
    for at in 0..label.len() {
        let (head, tail) = label.split_at(at);
        let current = tail.as_bytes()[0] as char;
        let rest = &tail[1..];
        named(format!("{head}{rest}"), Technique::Typo);
        named(format!("{head}{current}{current}{rest}"), Technique::Typo);
        if let Some(next) = rest.chars().next() {
            named(
                format!("{head}{next}{current}{}", &rest[1..]),
                Technique::Typo,
            );
        }
        for near in neighbours(current) {
            named(format!("{head}{near}{rest}"), Technique::Typo);
        }
        if at > 0 {
            named(format!("{head}-{tail}"), Technique::Hyphen);
        }
    }
    if label.contains('-') {
        named(label.replace('-', ""), Technique::Hyphen);
    }
    for word in WORDS {
        named(format!("{label}-{word}"), Technique::Combosquat);
        named(format!("{label}{word}"), Technique::Combosquat);
        named(format!("{word}-{label}"), Technique::Combosquat);
    }
    for other in SUFFIXES {
        if other != suffix {
            add(format!("{label}.{other}"), Technique::TldSwap);
        }
    }
    for (at, current) in label.char_indices() {
        for (latin, other) in SCRIPT_LOOKALIKES {
            if current == latin {
                let name = format!("{}{other}{}", &label[..at], &label[at + 1..]);
                if let Ok(ascii) = idna::domain_to_ascii(&format!("{name}.{suffix}")) {
                    add(ascii, Technique::Idn);
                }
            }
        }
    }
    found
}

#[cfg(test)]
mod tests {
    use super::*;

    fn technique_of(list: &[Candidate], domain: &str) -> Option<Technique> {
        list.iter()
            .find(|candidate| candidate.domain == domain)
            .map(|candidate| candidate.technique)
    }

    #[test]
    fn each_technique_makes_its_names_once_and_never_the_domain_itself() {
        let list = candidates("www.example.com");
        for (domain, technique) in [
            ("exmple.com", Technique::Typo),
            ("exapmle.com", Technique::Typo),
            ("examp1e.com", Technique::Homoglyph),
            ("exarnple.com", Technique::Homoglyph),
            ("exam-ple.com", Technique::Hyphen),
            ("example-login.com", Technique::Combosquat),
            ("example.net", Technique::TldSwap),
        ] {
            assert_eq!(technique_of(&list, domain), Some(technique), "{domain}");
        }
        assert!(list.iter().any(|candidate| {
            candidate.technique == Technique::Idn && candidate.domain.starts_with("xn--")
        }));
        assert_eq!(technique_of(&list, "example.com"), None);
        let unique: HashSet<&str> = list.iter().map(|c| c.domain.as_str()).collect();
        assert_eq!(unique.len(), list.len());
    }

    #[test]
    fn a_second_level_suffix_stays_whole_and_platform_names_are_left_alone() {
        let list = candidates("example.co.uk");
        assert_eq!(technique_of(&list, "exmple.co.uk"), Some(Technique::Typo));
        assert!(candidates("demo.vercel.app").is_empty());
        assert!(candidates("someone.github.io").is_empty());
        assert!(candidates("localhost").is_empty());
    }
}
