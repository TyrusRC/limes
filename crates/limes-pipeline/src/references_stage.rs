//! What the DNS records of a host still point at: a provider page saying the resource is gone, and NS, MX or SPF
//! `include` names that no longer exist. Runs after the `dns` stage, over the facts it stored.
//!
//! The only connection made is one GET to the asset's **own** name, carrying its scan identity. A lookup or request
//! that fails leaves the earlier fact as it was, so an outage never looks like a fix.

use crate::error::PipelineError;
use crate::scope::VettedTargets;
use crate::sink::{BoxFuture, IdentityHeader, IdentityProvider};
use limes_checks::takeover;
use limes_core::scope_exclusion::{ExclusionRule, is_excluded_address};
use limes_db::{assets, scope_rules};
use limes_net::{
    FetchLimits, RecordAnswer, RecordKind, Resolve, pinned_get_unless, resolve_vetted,
};
use serde_json::{Value, json};
use sqlx::PgPool;
use std::sync::Arc;

const SOURCE: &str = "dns";
const MAX_INCLUDES: usize = 10;

/// Reads the front page of a host. `None` means "could not tell".
pub trait PageProbe: Send + Sync {
    /// Must not connect to a host that has an address covered by `exclusions`.
    fn get<'a>(
        &'a self,
        url: &'a str,
        headers: &'a [(&'a str, &'a str)],
        exclusions: &'a [ExclusionRule],
    ) -> BoxFuture<'a, Option<(u16, String)>>;
}

/// The guarded fetcher: public addresses only, redirects reported and not followed, size and time capped.
pub struct SystemPageProbe;

impl PageProbe for SystemPageProbe {
    fn get<'a>(
        &'a self,
        url: &'a str,
        headers: &'a [(&'a str, &'a str)],
        exclusions: &'a [ExclusionRule],
    ) -> BoxFuture<'a, Option<(u16, String)>> {
        Box::pin(async move {
            let is_excluded = |address| is_excluded_address(exclusions, address);
            let page = pinned_get_unless(url, &FetchLimits::default(), headers, &is_excluded)
                .await
                .ok()?;
            Some((
                page.status,
                String::from_utf8_lossy(&page.body).into_owned(),
            ))
        })
    }
}

/// https first; plain http only for a host with no identity headers, which must never travel in cleartext and
/// without which the request would be unidentified.
async fn front_page(
    probe: &dyn PageProbe,
    host: &str,
    headers: &[IdentityHeader],
    exclusions: &[ExclusionRule],
) -> Option<(u16, String)> {
    let pairs: Vec<(&str, &str)> = headers
        .iter()
        .map(|header| (header.name.as_str(), header.value.as_str()))
        .collect();
    if let Some(page) = probe
        .get(&format!("https://{host}/"), &pairs, exclusions)
        .await
    {
        return Some(page);
    }
    if pairs.is_empty() {
        return probe.get(&format!("http://{host}/"), &[], exclusions).await;
    }
    None
}

/// The dns stage is not an active one, so the gate has looked no address up: the one request made here checks the
/// address rules itself. A failed lookup counts as excluded.
async fn may_connect<R: Resolve>(resolver: &R, host: &str, exclusions: &[ExclusionRule]) -> bool {
    resolve_vetted(resolver, host).await.is_ok_and(|addresses| {
        !addresses
            .iter()
            .any(|address| is_excluded_address(exclusions, *address))
    })
}

/// `Some(true)` when the name does not exist; `None` when the lookup failed.
async fn is_gone<R: Resolve>(resolver: &R, name: &str, kind: RecordKind) -> Option<bool> {
    match resolver.records(name, kind).await {
        Ok(RecordAnswer::NxDomain) => Some(true),
        Ok(_) => Some(false),
        Err(_) => None,
    }
}

/// The names among `names` that do not exist; `None` if any of them could not be looked up.
/// `kind` is the record the name is used for. Some resolvers answer "no such name" for a name that only lacks the
/// record asked for, and an SPF include has no address.
async fn gone_among<R: Resolve>(
    resolver: &R,
    names: &[String],
    kind: RecordKind,
) -> Option<Vec<String>> {
    let mut gone = Vec::new();
    for name in names {
        if is_gone(resolver, name, kind).await? {
            gone.push(name.clone());
        }
    }
    Some(gone)
}

/// The domains an SPF record includes. Names with macros are skipped: they cannot be looked up as written.
fn spf_includes(record: &str) -> Vec<String> {
    record
        .split_whitespace()
        .filter_map(|term| {
            let term = term.to_ascii_lowercase();
            let name = term
                .trim_start_matches(['+', '-', '~', '?'])
                .strip_prefix("include:")
                .or_else(|| term.strip_prefix("redirect="))?
                .trim_end_matches('.')
                .to_owned();
            (!name.is_empty() && !name.contains('%')).then_some(name)
        })
        .take(MAX_INCLUDES)
        .collect()
}

fn strings(value: Option<&Value>) -> Vec<String> {
    value
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|item| item.as_str().map(str::to_owned))
        .collect()
}

pub(crate) async fn run<R>(
    pool: &PgPool,
    resolver: &Arc<R>,
    probe: &dyn PageProbe,
    identity: &dyn IdentityProvider,
    project_id: i64,
    targets: &VettedTargets,
) -> Result<(), PipelineError>
where
    R: Resolve + Send + Sync + 'static,
{
    let exclusions = scope_rules::active_rules(pool, project_id).await?;
    for host in &targets.hosts {
        let facts: Vec<(String, Value)> = sqlx::query_as(
            "SELECT key, value FROM asset_facts WHERE project_id = $1 AND asset_id = $2 AND kind = 'dns'",
        )
        .bind(project_id)
        .bind(host.asset_id)
        .fetch_all(pool)
        .await?;
        let fact = |key: &str| facts.iter().find(|(k, _)| k == key).map(|(_, v)| v);

        let cname = fact("cname_target").filter(|cname| cname["nxdomain"] == json!(false));
        if let Some(target) = cname.and_then(|cname| cname["target"].as_str())
            && let Some(provider) = takeover::provider_for(target)
            && takeover::can_fingerprint(provider)
            && may_connect(resolver.as_ref(), &host.name.to_string(), &exclusions).await
        {
            // Without the identity the request cannot be made as agreed, so it is not made.
            let page = match identity.headers(project_id, host.asset_id).await {
                Ok(headers) => {
                    front_page(probe, &host.name.to_string(), &headers, &exclusions).await
                }
                Err(error) => {
                    tracing::warn!(%error, "no scan identity, so the provider page was not read");
                    None
                }
            };
            if let Some((status, body)) = page {
                let value = json!({
                    "target": target,
                    "provider": provider,
                    "unclaimed": takeover::is_unclaimed(provider, status, &body),
                    "status": status,
                });
                let mut connection = pool.acquire().await?;
                assets::record_fact(
                    &mut connection,
                    project_id,
                    host.asset_id,
                    "dns",
                    "takeover_probe",
                    &value,
                    SOURCE,
                )
                .await?;
            }
        }

        let nameservers = strings(fact("ns").and_then(|ns| ns.get("servers")));
        let email = fact("email");
        let exchanges: Vec<String> = strings(email.and_then(|email| email.get("mx")))
            .into_iter()
            // "." is the null MX of RFC 7505: the domain says it takes no mail.
            .filter(|name| !name.is_empty() && name != ".")
            .collect();
        let includes = email
            .and_then(|email| email["spf"].as_str())
            .map(spf_includes)
            .unwrap_or_default();
        if nameservers.is_empty() && exchanges.is_empty() && includes.is_empty() && email.is_none()
        {
            continue;
        }
        let (Some(ns), Some(mx), Some(spf_include)) = (
            gone_among(resolver.as_ref(), &nameservers, RecordKind::Address).await,
            gone_among(resolver.as_ref(), &exchanges, RecordKind::Address).await,
            gone_among(resolver.as_ref(), &includes, RecordKind::Txt).await,
        ) else {
            continue;
        };
        let value = json!({ "ns": ns, "mx": mx, "spf_include": spf_include });
        let mut connection = pool.acquire().await?;
        assets::record_fact(
            &mut connection,
            project_id,
            host.asset_id,
            "dns",
            "dangling_references",
            &value,
            SOURCE,
        )
        .await?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spf_includes_and_redirects_are_read_without_macros() {
        assert_eq!(
            spf_includes(
                "v=spf1 include:_spf.example.com ~include:B.test. include:%{d}.x redirect=c.test -all"
            ),
            ["_spf.example.com", "b.test", "c.test"]
        );
        assert!(spf_includes("v=spf1 ip4:192.0.2.1 -all").is_empty());
    }
}
