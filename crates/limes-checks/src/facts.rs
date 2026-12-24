//! The input of every check: an asset's current facts, already loaded. Checks never touch the network or the
//! database, and they never trust the shape of a fact: a missing or mistyped field means "unknown", which produces
//! no finding.
//!
//! Fact shapes the checks read (kind / key: value):
//! - `tls` / `<port>`: `{issuer_cn, subject_cn, not_after, sans?, self_signed?, protocol?, protocols?}`
//! - `http` / `<scheme>:<port>`: `{status, redirect_location, headers?, cookies?}` (`headers` keys are lowercase; `cookies` is
//!   `[{name, secure, http_only}]`, only those lacking a flag)
//! - `dns` / `email`: `{mx: [host], spf: string | null, dmarc: string | null}`
//! - `dns` / `cname_target`: `{target, nxdomain}`
//! - `dns` / `resolution`: `{addresses, cnames}`
//! - `ports` / `tcp:<port>`: `{address}`

use serde_json::Value;

#[derive(Debug, Clone, PartialEq)]
pub struct Fact {
    pub kind: String,
    pub key: String,
    pub value: Value,
}

impl Fact {
    pub fn new(kind: &str, key: &str, value: Value) -> Self {
        Self {
            kind: kind.to_owned(),
            key: key.to_owned(),
            value,
        }
    }
}

/// Everything the checks may look at for one asset.
#[derive(Debug, Clone, PartialEq)]
pub struct AssetFacts {
    /// The asset's own name, used to match certificate names.
    pub hostname: String,
    pub facts: Vec<Fact>,
    /// The evaluation instant (seconds since the Unix epoch), passed in so checks stay pure and testable.
    pub now_unix: i64,
}

impl AssetFacts {
    pub fn of_kind<'a>(&'a self, kind: &'a str) -> impl Iterator<Item = &'a Fact> {
        self.facts.iter().filter(move |fact| fact.kind == kind)
    }

    pub fn get(&self, kind: &str, key: &str) -> Option<&Value> {
        self.facts
            .iter()
            .find(|fact| fact.kind == kind && fact.key == key)
            .map(|fact| &fact.value)
    }
}

pub(crate) fn text<'a>(value: &'a Value, field: &str) -> Option<&'a str> {
    value.get(field)?.as_str()
}

pub(crate) fn texts<'a>(value: &'a Value, field: &str) -> Vec<&'a str> {
    value
        .get(field)
        .and_then(Value::as_array)
        .map(|items| items.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default()
}
