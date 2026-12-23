//! DNS record queries (TXT, MX, CNAME, NS, address existence) for the `dns` stage.
//!
//! Answers are **data only**: nothing here connects to a name it learned. A CNAME target or an MX host that a later
//! stage wants to contact must go through [`crate::resolve_vetted`] first, which refuses any non-public address.
//! Every failure other than "the name or record does not exist" is an error, so a caller never mistakes an outage
//! for absence (fail closed).

use hickory_resolver::TokioResolver;
use hickory_resolver::proto::rr::{RData, RecordType};
use std::io;
use std::time::Duration;

const QUERY_TIMEOUT: Duration = Duration::from_secs(5);
/// Answers kept per query and the length kept per value: a hostile zone cannot bloat what is stored.
pub const MAX_RECORDS: usize = 20;
pub const MAX_RECORD_CHARS: usize = 512;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RecordKind {
    Txt,
    Mx,
    Cname,
    Ns,
    /// CAA and DS: only whether there is one.
    Caa,
    Ds,
    /// A or AAAA: only whether the name exists, never the addresses.
    Address,
}

/// What the zone said. `NoData` is "the name exists but has no such record"; `NxDomain` is "the name does not
/// exist". Values are lower-case names without the trailing dot (TXT keeps its text).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RecordAnswer {
    Records(Vec<String>),
    NoData,
    NxDomain,
}

fn record_type(kind: RecordKind) -> RecordType {
    match kind {
        RecordKind::Txt => RecordType::TXT,
        RecordKind::Mx => RecordType::MX,
        RecordKind::Cname => RecordType::CNAME,
        RecordKind::Ns => RecordType::NS,
        RecordKind::Caa => RecordType::CAA,
        RecordKind::Ds => RecordType::DS,
        RecordKind::Address => RecordType::A,
    }
}

fn name_text(name: &impl ToString) -> String {
    name.to_string().trim_end_matches('.').to_ascii_lowercase()
}

fn cap(text: String) -> String {
    text.chars().take(MAX_RECORD_CHARS).collect()
}

fn values_of(kind: RecordKind, records: &[hickory_resolver::proto::rr::Record]) -> Vec<String> {
    let mut values = Vec::new();
    for record in records {
        // By type, not by data: DS data is only parsed with the resolver's DNSSEC feature.
        if matches!(kind, RecordKind::Caa | RecordKind::Ds) {
            if record.record_type() == record_type(kind) && values.is_empty() {
                values.push(String::from("present"));
            }
            continue;
        }
        let value = match (&record.data, kind) {
            (RData::TXT(txt), RecordKind::Txt) => cap(txt
                .txt_data
                .iter()
                .map(|part| String::from_utf8_lossy(part))
                .collect::<String>()),
            (RData::MX(mx), RecordKind::Mx) => name_text(&mx.exchange),
            (RData::CNAME(cname), RecordKind::Cname) => name_text(&cname.0),
            (RData::NS(ns), RecordKind::Ns) => name_text(&ns.0),
            (RData::A(_) | RData::AAAA(_), RecordKind::Address) => String::from("address"),
            _ => continue,
        };
        if values.len() < MAX_RECORDS {
            values.push(value);
        }
    }
    values.sort();
    values.dedup();
    values
}

/// The system's recursive resolver for record queries.
pub struct SystemRecordResolver(TokioResolver);

impl SystemRecordResolver {
    pub fn new() -> io::Result<Self> {
        let builder = TokioResolver::builder_tokio().map_err(io::Error::other)?;
        Ok(Self(builder.build().map_err(io::Error::other)?))
    }

    pub async fn query(&self, name: &str, kind: RecordKind) -> io::Result<RecordAnswer> {
        // A trailing dot makes the query absolute, so the host's search domains are never appended.
        let absolute = format!("{}.", name.trim_end_matches('.'));
        let lookup = tokio::time::timeout(
            QUERY_TIMEOUT,
            self.0.lookup(absolute.as_str(), record_type(kind)),
        )
        .await
        .map_err(|_| io::Error::from(io::ErrorKind::TimedOut))?;
        match lookup {
            Ok(found) => {
                let values = values_of(kind, found.answers());
                Ok(if values.is_empty() {
                    RecordAnswer::NoData
                } else {
                    RecordAnswer::Records(values)
                })
            }
            Err(error) if error.is_nx_domain() => Ok(RecordAnswer::NxDomain),
            Err(error) if error.is_no_records_found() => Ok(RecordAnswer::NoData),
            Err(error) => Err(io::Error::other(error)),
        }
    }
}

#[cfg(test)]
mod live {
    use super::*;

    #[tokio::test]
    #[ignore = "needs the network"]
    async fn caa_and_ds_answers_are_recognised() {
        let resolver = SystemRecordResolver::new().unwrap();
        for kind in [RecordKind::Caa, RecordKind::Ds] {
            let answer = resolver.query("cloudflare.com", kind).await.unwrap();
            assert_eq!(
                answer,
                RecordAnswer::Records(vec!["present".into()]),
                "{kind:?}"
            );
        }
    }
}
