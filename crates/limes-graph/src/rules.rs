//! Combination rules as data: embedded TOML compiled into typed [`Rule`]s. Everything a rule can say is parsed into
//! closed enums here, so the interpreter never sees free text.

use crate::GraphError;
use crate::edge::{EdgeKind, NodeKind};
use limes_core::finding::{Category, Label, Severity};
use serde::Deserialize;
use serde_json::Value;
use std::collections::BTreeSet;
use std::str::FromStr;
use std::sync::LazyLock;

const RULES_TOML: &str = include_str!("rules.toml");
const MAX_HOPS: u8 = 3;
const DEFAULT_HOPS: u8 = 2;
const CADENCE_TIERS: &[&str] = &["crown_jewel", "standard", "inactive"];
/// Rule ids are definition ids and finding locations.
const RULE_PREFIX: &str = "combo.";

/// The asset kind a rule anchors on. Anchors are always owned, active assets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Anchor {
    Hostname,
}

impl Anchor {
    pub fn asset_kind(self) -> &'static str {
        match self {
            Self::Hostname => "hostname",
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum Condition {
    /// An open finding whose definition carries any of the labels, on the anchor or (over `via`) a neighbour.
    FindingLabel {
        labels: Vec<Label>,
        via: Vec<EdgeKind>,
        neighbour_only: bool,
    },
    /// An open finding with a CVE that is in KEV or has an EPSS score of at least `epss_min`.
    Cve {
        kev: bool,
        epss_min: Option<f32>,
        via: Vec<EdgeKind>,
    },
    /// A fact of the anchor whose key starts with `key_prefix` and whose value contains `contains`.
    Fact {
        kind: String,
        key_prefix: String,
        contains: Value,
    },
    /// An active edge of `kind` from the anchor, optionally to a node of a kind that carries a label.
    Edge {
        kind: EdgeKind,
        to: Option<(NodeKind, Label)>,
    },
    /// The anchor asset's cadence tier.
    CadenceTier(String),
    /// The anchor is business-critical: the crown-jewel cadence tier or one of the critical tags.
    CriticalHost,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Escalation {
    pub severity: Severity,
    pub evidence_key: String,
    pub evidence_equals: String,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Rule {
    pub id: String,
    pub version: i32,
    pub severity: Severity,
    pub category: Category,
    pub anchor: Anchor,
    pub hops: u8,
    pub title: String,
    pub description: String,
    pub why_it_matters: String,
    pub remediation: String,
    pub all: Vec<Condition>,
    pub none: Vec<Condition>,
    pub escalate: Option<Escalation>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawFile {
    rule: Vec<RawRule>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawRule {
    id: String,
    version: i32,
    severity: String,
    category: String,
    anchor: String,
    hops: Option<u8>,
    title: String,
    description: String,
    why_it_matters: String,
    remediation: String,
    all: Vec<RawCondition>,
    #[serde(default)]
    none: Vec<RawCondition>,
    escalate: Option<RawEscalation>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawEscalation {
    severity: String,
    evidence_key: String,
    evidence_equals: String,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum OneOrMany {
    One(String),
    Many(Vec<String>),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawCve {
    kev: Option<bool>,
    epss_min: Option<f32>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawFact {
    kind: String,
    key_prefix: String,
    contains: toml::Value,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawCondition {
    finding_label: Option<OneOrMany>,
    cve: Option<RawCve>,
    fact: Option<RawFact>,
    edge: Option<String>,
    to_tech_label: Option<String>,
    to_external_label: Option<String>,
    cadence_tier: Option<String>,
    critical_host: Option<bool>,
    #[serde(default)]
    via: Vec<String>,
    #[serde(default)]
    neighbour_only: bool,
}

fn invalid(reason: &'static str) -> GraphError {
    GraphError::InvalidRule(reason)
}

impl TryFrom<RawCondition> for Condition {
    type Error = GraphError;

    fn try_from(raw: RawCondition) -> Result<Self, GraphError> {
        let primaries = [
            raw.finding_label.is_some(),
            raw.cve.is_some(),
            raw.fact.is_some(),
            raw.edge.is_some(),
            raw.cadence_tier.is_some(),
            raw.critical_host.is_some(),
        ];
        if primaries.iter().filter(|set| **set).count() != 1 {
            return Err(invalid("a condition needs exactly one kind"));
        }
        let via = raw
            .via
            .iter()
            .map(|kind| EdgeKind::from_str(kind))
            .collect::<Result<Vec<_>, _>>()?;
        if let Some(labels) = raw.finding_label {
            let names = match labels {
                OneOrMany::One(name) => vec![name],
                OneOrMany::Many(names) => names,
            };
            let labels = names
                .iter()
                .map(|name| Label::from_str(name).map_err(|_| GraphError::Unknown("label")))
                .collect::<Result<Vec<_>, _>>()?;
            if labels.is_empty() {
                return Err(invalid("finding_label needs a label"));
            }
            return Ok(Self::FindingLabel {
                labels,
                via,
                neighbour_only: raw.neighbour_only,
            });
        }
        if let Some(cve) = raw.cve {
            let kev = cve.kev.unwrap_or(false);
            if !kev && cve.epss_min.is_none() {
                return Err(invalid("a cve condition needs kev or epss_min"));
            }
            if cve
                .epss_min
                .is_some_and(|score| !(0.0..=1.0).contains(&score))
            {
                return Err(invalid("epss_min is outside 0..1"));
            }
            return Ok(Self::Cve {
                kev,
                epss_min: cve.epss_min,
                via,
            });
        }
        if let Some(fact) = raw.fact {
            let contains =
                serde_json::to_value(&fact.contains).map_err(|_| invalid("fact value"))?;
            return Ok(Self::Fact {
                kind: fact.kind,
                key_prefix: fact.key_prefix,
                contains,
            });
        }
        if let Some(edge) = raw.edge {
            let to = match (raw.to_tech_label, raw.to_external_label) {
                (None, None) => None,
                (Some(label), None) => Some((NodeKind::Tech, parse_label(&label)?)),
                (None, Some(label)) => Some((NodeKind::External, parse_label(&label)?)),
                (Some(_), Some(_)) => return Err(invalid("one target label per edge condition")),
            };
            return Ok(Self::Edge {
                kind: EdgeKind::from_str(&edge)?,
                to,
            });
        }
        if let Some(critical) = raw.critical_host {
            return if critical {
                Ok(Self::CriticalHost)
            } else {
                Err(invalid("critical_host must be true"))
            };
        }
        let tier = raw.cadence_tier.unwrap_or_default();
        if !CADENCE_TIERS.contains(&tier.as_str()) {
            return Err(invalid("unknown cadence tier"));
        }
        Ok(Self::CadenceTier(tier))
    }
}

fn parse_label(name: &str) -> Result<Label, GraphError> {
    Label::from_str(name).map_err(|_| GraphError::Unknown("label"))
}

fn conditions(raw: Vec<RawCondition>) -> Result<Vec<Condition>, GraphError> {
    raw.into_iter().map(Condition::try_from).collect()
}

impl TryFrom<RawRule> for Rule {
    type Error = GraphError;

    fn try_from(raw: RawRule) -> Result<Self, GraphError> {
        if !raw.id.starts_with(RULE_PREFIX) || raw.version < 1 || raw.all.is_empty() {
            return Err(invalid("rule id, version or conditions"));
        }
        let anchor = match raw.anchor.as_str() {
            "hostname" => Anchor::Hostname,
            _ => return Err(GraphError::Unknown("anchor")),
        };
        let hops = raw.hops.unwrap_or(DEFAULT_HOPS);
        if hops == 0 || hops > MAX_HOPS {
            return Err(invalid("hops outside 1..=3"));
        }
        let escalate = raw
            .escalate
            .map(|escalation| {
                Ok::<_, GraphError>(Escalation {
                    severity: Severity::from_str(&escalation.severity)
                        .map_err(|_| GraphError::Unknown("severity"))?,
                    evidence_key: escalation.evidence_key,
                    evidence_equals: escalation.evidence_equals,
                })
            })
            .transpose()?;
        Ok(Self {
            id: raw.id,
            version: raw.version,
            severity: Severity::from_str(&raw.severity)
                .map_err(|_| GraphError::Unknown("severity"))?,
            category: Category::from_str(&raw.category)
                .map_err(|_| GraphError::Unknown("category"))?,
            anchor,
            hops,
            title: raw.title,
            description: raw.description,
            why_it_matters: raw.why_it_matters,
            remediation: raw.remediation,
            all: conditions(raw.all)?,
            none: conditions(raw.none)?,
            escalate,
        })
    }
}

/// Parses a rule file. Duplicate ids are refused.
pub fn parse_rules(text: &str) -> Result<Vec<Rule>, GraphError> {
    let file: RawFile =
        toml::from_str(text).map_err(|_| invalid("the rule file does not parse"))?;
    let rules = file
        .rule
        .into_iter()
        .map(Rule::try_from)
        .collect::<Result<Vec<_>, _>>()?;
    let ids: BTreeSet<&str> = rules.iter().map(|rule| rule.id.as_str()).collect();
    if ids.len() != rules.len() {
        return Err(invalid("duplicate rule id"));
    }
    Ok(rules)
}

static BUILTIN: LazyLock<Option<Vec<Rule>>> = LazyLock::new(|| parse_rules(RULES_TOML).ok());

/// The rules compiled into the binary. A test parses them, so an error here is a build defect.
pub fn builtin_rules() -> Result<&'static [Rule], GraphError> {
    BUILTIN
        .as_deref()
        .ok_or(GraphError::InvalidRule("the built-in rule file is invalid"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_five_mvp_rules_parse_with_the_plan_severities() {
        let rules = builtin_rules().unwrap();
        let found: Vec<(&str, Severity)> = rules
            .iter()
            .map(|rule| (rule.id.as_str(), rule.severity))
            .collect();
        assert_eq!(
            found,
            [
                ("combo.exposed_admin_kev_no_waf", Severity::Critical),
                ("combo.dangling_takeover", Severity::Critical),
                ("combo.expired_cert_login", Severity::High),
                ("combo.public_bucket_linked", Severity::High),
                ("combo.exposed_db_exploitable", Severity::Critical),
            ]
        );
        assert_eq!(
            rules[3]
                .escalate
                .as_ref()
                .map(|escalation| escalation.severity),
            Some(Severity::Critical)
        );
    }

    #[test]
    fn unknown_or_ambiguous_conditions_are_refused() {
        let base = |condition: &str| {
            format!(
                "[[rule]]\nid='combo.x'\nversion=1\nseverity='high'\ncategory='dns'\nanchor='hostname'\ntitle='t'\n\
                 description='d'\nwhy_it_matters='w'\nremediation='r'\nall=[{condition}]\n"
            )
        };
        assert!(parse_rules(&base("{ finding_label = 'admin_panel' }")).is_ok());
        for bad in [
            "{ finding_label = 'not_a_label' }",
            "{ finding_label = 'admin_panel', edge = 'cname' }",
            "{ edge = 'teleports' }",
            "{ cve = {} }",
            "{ sql = 'DROP TABLE findings' }",
            "{ cadence_tier = 'weekly' }",
            "{ critical_host = false }",
            "{ critical_host = true, cadence_tier = 'standard' }",
            "{ edge = 'cname', to_tech_label = 'waf', to_external_label = 'waf' }",
        ] {
            assert!(parse_rules(&base(bad)).is_err(), "{bad}");
        }
        assert!(
            parse_rules(&base("{ finding_label = 'admin_panel' }").replace("combo.x", "other.x"))
                .is_err()
        );
    }
}
