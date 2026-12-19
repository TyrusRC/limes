//! The `dns` stage: A/AAAA, TXT, MX, CNAME and NS lookups for the vetted hosts through the guarded resolver, stored as
//! `dns` facts in the shape `limes-checks` reads. The answers are data only; nothing here connects to a name it
//! learned. A lookup that fails (as opposed to "no such record") leaves the host's earlier facts untouched, so an
//! outage never looks like a fix.

use crate::error::PipelineError;
use crate::scope::{VettedHost, VettedTargets};
use limes_db::assets;
use limes_net::{RecordAnswer, RecordKind, Resolve, resolve_vetted};
use serde_json::json;
use sqlx::PgPool;
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;
use tokio::task::JoinSet;

const SOURCE: &str = "dns";
const LOOKUP_CONCURRENCY: usize = 16;
const SPF_PREFIX: &str = "v=spf1";
const DMARC_PREFIX: &str = "v=dmarc1";
/// CNAME target suffix -> CDN name, as spelled in the graph's technology catalogue. Short and conservative.
const CDN_CNAME_SUFFIXES: &[(&str, &str)] = &[
    ("cloudfront.net", "cloudfront"),
    ("cdn.cloudflare.net", "cloudflare"),
    ("akamaiedge.net", "akamai"),
    ("akamai.net", "akamai"),
    ("edgekey.net", "akamai"),
    ("edgesuite.net", "akamai"),
    ("fastly.net", "fastly"),
    ("b-cdn.net", "bunnycdn"),
    ("kxcdn.com", "keycdn"),
    ("stackpathdns.com", "stackpath"),
];
const DMARC_LABEL: &str = "_dmarc";

/// What a lookup established: a value, "there is none", or "could not tell".
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Finding<T> {
    Found(T),
    Absent,
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CnameTarget {
    pub target: String,
    pub nxdomain: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Email {
    pub mx: Vec<String>,
    /// `Absent` is an explicit "looked and found none"; `Unknown` leaves the key out.
    pub spf: Finding<String>,
    pub dmarc: Finding<String>,
}

/// The CDN a CNAME target points into, if it is on the list.
pub(crate) fn cdn_for_cname(target: &str) -> Option<&'static str> {
    let target = target.trim().trim_end_matches('.').to_ascii_lowercase();
    CDN_CNAME_SUFFIXES.iter().find_map(|(suffix, name)| {
        (target == *suffix || target.ends_with(&format!(".{suffix}"))).then_some(*name)
    })
}

/// The addresses of a host, split by family and sorted, as stored in the `dns` fact `addresses`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Addresses {
    pub a: Vec<String>,
    pub aaaa: Vec<String>,
}

impl Addresses {
    fn from_ips(addresses: impl IntoIterator<Item = IpAddr>) -> Self {
        let mut found = Self::default();
        for address in addresses {
            match address {
                IpAddr::V4(_) => found.a.push(address.to_string()),
                IpAddr::V6(_) => found.aaaa.push(address.to_string()),
            }
        }
        found.a.sort();
        found.a.dedup();
        found.aaaa.sort();
        found.aaaa.dedup();
        found
    }

    pub(crate) fn from_texts(texts: &[String]) -> Self {
        Self::from_ips(texts.iter().filter_map(|text| text.parse::<IpAddr>().ok()))
    }

    fn is_empty(&self) -> bool {
        self.a.is_empty() && self.aaaa.is_empty()
    }
}

pub(crate) struct HostRecords {
    pub asset_id: i64,
    pub addresses: Finding<Addresses>,
    pub cname: Finding<CnameTarget>,
    pub email: Finding<Email>,
    pub nameservers: Finding<Vec<String>>,
}

/// `reused` are the addresses the resolve stage of this run already stored for the host: no second lookup then.
pub(crate) async fn collect<R>(
    resolver: &Arc<R>,
    host: &VettedHost,
    is_root: bool,
    reused: Option<Addresses>,
) -> HostRecords
where
    R: Resolve + Send + Sync + 'static,
{
    let name = host.name.as_str();
    HostRecords {
        asset_id: host.asset_id,
        addresses: match reused {
            Some(addresses) => Finding::Found(addresses),
            None => addresses_of(resolver, name).await,
        },
        cname: cname_of(resolver, name).await,
        email: email_of(resolver, name).await,
        nameservers: if is_root {
            match resolver.records(name, RecordKind::Ns).await {
                Ok(RecordAnswer::Records(servers)) => Finding::Found(servers),
                Ok(_) => Finding::Absent,
                Err(_) => Finding::Unknown,
            }
        } else {
            Finding::Unknown
        },
    }
}

/// A and AAAA through the guarded lookup: a name that resolves to anything internal is refused as a whole, and a
/// refusal or failure is "could not tell", never "no addresses".
async fn addresses_of<R: Resolve>(resolver: &Arc<R>, name: &str) -> Finding<Addresses> {
    match resolve_vetted(resolver.as_ref(), name).await {
        Ok(addresses) => Finding::Found(Addresses::from_ips(addresses)),
        Err(_) => Finding::Unknown,
    }
}

async fn cname_of<R: Resolve>(resolver: &Arc<R>, name: &str) -> Finding<CnameTarget> {
    let target = match resolver.records(name, RecordKind::Cname).await {
        Ok(RecordAnswer::Records(targets)) => match targets.into_iter().next() {
            Some(target) => target,
            None => return Finding::Absent,
        },
        Ok(_) => return Finding::Absent,
        Err(_) => return Finding::Unknown,
    };
    match resolver.records(&target, RecordKind::Address).await {
        Ok(RecordAnswer::NxDomain) => Finding::Found(CnameTarget {
            target,
            nxdomain: true,
        }),
        Ok(_) => Finding::Found(CnameTarget {
            target,
            nxdomain: false,
        }),
        Err(_) => Finding::Unknown,
    }
}

async fn email_of<R: Resolve>(resolver: &Arc<R>, name: &str) -> Finding<Email> {
    let mx = match resolver.records(name, RecordKind::Mx).await {
        Ok(RecordAnswer::Records(hosts)) => hosts,
        Ok(_) => Vec::new(),
        Err(_) => return Finding::Unknown,
    };
    if mx.is_empty() {
        return Finding::Found(Email {
            mx,
            spf: Finding::Unknown,
            dmarc: Finding::Unknown,
        });
    }
    let spf = txt_with_prefix(resolver, name, SPF_PREFIX).await;
    let dmarc = txt_with_prefix(resolver, &format!("{DMARC_LABEL}.{name}"), DMARC_PREFIX).await;
    Finding::Found(Email { mx, spf, dmarc })
}

async fn txt_with_prefix<R: Resolve>(
    resolver: &Arc<R>,
    name: &str,
    prefix: &str,
) -> Finding<String> {
    match resolver.records(name, RecordKind::Txt).await {
        Ok(RecordAnswer::Records(texts)) => texts
            .into_iter()
            .find(|text| text.trim().to_ascii_lowercase().starts_with(prefix))
            .map_or(Finding::Absent, Finding::Found),
        Ok(_) => Finding::Absent,
        Err(_) => Finding::Unknown,
    }
}

/// Looks the hosts up with bounded concurrency. A lookup that panics contributes nothing, which leaves that host's
/// facts as they were.
pub(crate) async fn collect_all<R>(
    resolver: &Arc<R>,
    targets: &VettedTargets,
    reusable: &HashMap<i64, Addresses>,
) -> Vec<HostRecords>
where
    R: Resolve + Send + Sync + 'static,
{
    let mut collected = Vec::with_capacity(targets.hosts.len());
    let mut pending = targets.hosts.iter();
    loop {
        let mut lookups = JoinSet::new();
        for host in pending.by_ref().take(LOOKUP_CONCURRENCY) {
            let resolver = Arc::clone(resolver);
            let host = host.clone();
            let is_root = host.asset_id == targets.root.id;
            let reused = reusable.get(&host.asset_id).cloned();
            lookups.spawn(async move { collect(&resolver, &host, is_root, reused).await });
        }
        if lookups.is_empty() {
            return collected;
        }
        while let Some(joined) = lookups.join_next().await {
            if let Ok(records) = joined {
                collected.push(records);
            }
        }
    }
}

/// Looks the hosts up and stores the facts, one transaction for the whole stage.
pub(crate) async fn run<R>(
    pool: &PgPool,
    resolver: &Arc<R>,
    project_id: i64,
    run_id: i64,
    targets: &VettedTargets,
) -> Result<(), PipelineError>
where
    R: Resolve + Send + Sync + 'static,
{
    let reusable = resolved_in_this_run(pool, project_id, run_id, targets).await?;
    let collected = collect_all(resolver, targets, &reusable).await;
    let mut transaction = pool.begin().await?;
    for records in &collected {
        store(&mut transaction, project_id, records).await?;
    }
    transaction.commit().await?;
    Ok(())
}

/// The addresses the resolve stage stored for these hosts since this run started, so the dns stage does not look
/// the same names up again.
async fn resolved_in_this_run(
    pool: &PgPool,
    project_id: i64,
    run_id: i64,
    targets: &VettedTargets,
) -> Result<HashMap<i64, Addresses>, PipelineError> {
    let asset_ids: Vec<i64> = targets.hosts.iter().map(|host| host.asset_id).collect();
    let rows: Vec<(i64, serde_json::Value)> = sqlx::query_as(
        "SELECT f.asset_id, f.value -> 'addresses'
         FROM asset_facts f
         JOIN scan_runs r ON r.project_id = f.project_id AND r.id = $3
         WHERE f.project_id = $1 AND f.asset_id = ANY($2) AND f.kind = 'dns' AND f.key = 'resolution'
           AND f.last_seen >= COALESCE(r.started_at, r.created_at)",
    )
    .bind(project_id)
    .bind(&asset_ids)
    .bind(run_id)
    .fetch_all(pool)
    .await?;
    Ok(rows
        .into_iter()
        .filter_map(|(asset_id, value)| {
            let texts: Vec<String> = serde_json::from_value(value).ok()?;
            let addresses = Addresses::from_texts(&texts);
            (!addresses.is_empty()).then_some((asset_id, addresses))
        })
        .collect())
}

pub(crate) async fn store(
    connection: &mut sqlx::PgConnection,
    project_id: i64,
    records: &HostRecords,
) -> Result<(), PipelineError> {
    let asset_id = records.asset_id;
    if let Finding::Found(addresses) = &records.addresses {
        let value = json!({ "a": addresses.a, "aaaa": addresses.aaaa });
        assets::record_fact(
            connection,
            project_id,
            asset_id,
            "dns",
            "addresses",
            &value,
            SOURCE,
        )
        .await?;
    }
    match &records.cname {
        Finding::Found(cname) => {
            let value = json!({ "target": cname.target, "nxdomain": cname.nxdomain });
            assets::record_fact(
                connection,
                project_id,
                asset_id,
                "dns",
                "cname_target",
                &value,
                SOURCE,
            )
            .await?;
            if let Some(name) = cdn_for_cname(&cname.target) {
                let value = json!({ "name": name });
                assets::record_fact(
                    connection, project_id, asset_id, "cdn", name, &value, SOURCE,
                )
                .await?;
            }
        }
        Finding::Absent => {
            assets::remove_fact(connection, project_id, asset_id, "dns", "cname_target").await?;
        }
        Finding::Unknown => {}
    }
    if let Finding::Found(email) = &records.email {
        let mut value = json!({ "mx": email.mx });
        if let Some(object) = value.as_object_mut() {
            for (key, found) in [("spf", &email.spf), ("dmarc", &email.dmarc)] {
                match found {
                    Finding::Found(text) => object.insert(key.to_owned(), json!(text)),
                    Finding::Absent => object.insert(key.to_owned(), serde_json::Value::Null),
                    Finding::Unknown => None,
                };
            }
        }
        assets::record_fact(
            connection, project_id, asset_id, "dns", "email", &value, SOURCE,
        )
        .await?;
    }
    if let Finding::Found(servers) = &records.nameservers {
        let value = json!({ "servers": servers });
        assets::record_fact(
            connection, project_id, asset_id, "dns", "ns", &value, SOURCE,
        )
        .await?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use limes_scanners::Hostname;

    struct CountingResolver(std::sync::atomic::AtomicUsize);

    impl Resolve for CountingResolver {
        async fn lookup(&self, _host: &str) -> std::io::Result<Vec<IpAddr>> {
            self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Ok(vec![
                "93.184.216.34".parse().unwrap(),
                "2606:2800:21f:cb07:6820:80da:af6b:8b2c".parse().unwrap(),
            ])
        }
    }

    fn host() -> VettedHost {
        VettedHost {
            asset_id: 1,
            name: Hostname::parse("www.example.com").unwrap(),
            addresses: Vec::new(),
        }
    }

    #[tokio::test]
    async fn addresses_come_from_the_guarded_lookup_unless_the_resolve_stage_already_stored_them() {
        let resolver = Arc::new(CountingResolver(Default::default()));
        let looked_up = collect(&resolver, &host(), false, None).await;
        assert_eq!(resolver.0.load(std::sync::atomic::Ordering::SeqCst), 1);
        let Finding::Found(found) = looked_up.addresses else {
            panic!("addresses expected");
        };
        assert_eq!(found.a, ["93.184.216.34"]);
        assert_eq!(found.aaaa, ["2606:2800:21f:cb07:6820:80da:af6b:8b2c"]);

        let stored = Addresses::from_texts(&["198.51.100.7".into()]);
        let reused = collect(&resolver, &host(), false, Some(stored.clone())).await;
        assert_eq!(resolver.0.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert_eq!(reused.addresses, Finding::Found(stored));
    }

    #[tokio::test]
    async fn an_internal_address_is_refused_so_nothing_is_stored() {
        struct Internal;
        impl Resolve for Internal {
            async fn lookup(&self, _host: &str) -> std::io::Result<Vec<IpAddr>> {
                Ok(vec!["10.0.0.5".parse().unwrap()])
            }
        }
        let records = collect(&Arc::new(Internal), &host(), false, None).await;
        assert_eq!(records.addresses, Finding::Unknown);
    }

    #[test]
    fn addresses_are_split_by_family_sorted_and_deduplicated() {
        let found = Addresses::from_texts(&[
            "93.184.216.35".into(),
            "2606:2800:21f:cb07:6820:80da:af6b:8b2c".into(),
            "93.184.216.34".into(),
            "93.184.216.34".into(),
            "not an address".into(),
        ]);
        assert_eq!(found.a, ["93.184.216.34", "93.184.216.35"]);
        assert_eq!(found.aaaa, ["2606:2800:21f:cb07:6820:80da:af6b:8b2c"]);
    }

    #[test]
    fn cdn_cnames_match_on_label_boundaries() {
        assert_eq!(cdn_for_cname("d111.CloudFront.net."), Some("cloudfront"));
        assert_eq!(cdn_for_cname("x.edgekey.net"), Some("akamai"));
        assert_eq!(cdn_for_cname("evilcloudfront.net"), None);
        assert_eq!(cdn_for_cname("app.example.com"), None);
    }
}
