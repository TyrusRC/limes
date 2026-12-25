//! The `dns` stage: A/AAAA, TXT, MX, CNAME and NS lookups for the vetted hosts through the guarded resolver, stored as
//! `dns` facts in the shape `limes-checks` reads. The answers are data only; nothing here connects to a name it
//! learned. A lookup that fails (as opposed to "no such record") leaves the host's earlier facts untouched, so an
//! outage never looks like a fix.

use crate::error::PipelineError;
use crate::scope::{VettedHost, VettedTargets};
use limes_checks::waf::cdn_for_cname;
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
    /// Set when `dmarc` is the root domain's record, which a name without its own record inherits.
    pub dmarc_from: Option<String>,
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
    /// Only for a root that is a zone of its own, and only when both lookups answered.
    pub zone: Option<Zone>,
}

pub(crate) struct Zone {
    pub caa: bool,
    pub ds: bool,
}

/// `reused` are the addresses the resolve stage of this run already stored for the host: no second lookup then.
pub(crate) async fn collect<R>(
    resolver: &Arc<R>,
    host: &VettedHost,
    root: &str,
    is_root: bool,
    reused: Option<Addresses>,
) -> HostRecords
where
    R: Resolve + Send + Sync + 'static,
{
    let name = host.name.to_string();
    let name = name.as_str();
    let nameservers = if is_root {
        match resolver.records(name, RecordKind::Ns).await {
            Ok(RecordAnswer::Records(servers)) => Finding::Found(servers),
            Ok(_) => Finding::Absent,
            Err(_) => Finding::Unknown,
        }
    } else {
        Finding::Unknown
    };
    let zone = match nameservers {
        Finding::Found(_) => zone_of(resolver, name).await,
        _ => None,
    };
    HostRecords {
        asset_id: host.asset_id,
        addresses: match reused {
            Some(addresses) => Finding::Found(addresses),
            None => addresses_of(resolver, name).await,
        },
        cname: cname_of(resolver, name).await,
        email: email_of(resolver, name, root, is_root).await,
        nameservers,
        zone,
    }
}

async fn zone_of<R: Resolve>(resolver: &Arc<R>, name: &str) -> Option<Zone> {
    let present = |answer| matches!(answer, RecordAnswer::Records(_));
    Some(Zone {
        caa: present(resolver.records(name, RecordKind::Caa).await.ok()?),
        ds: present(resolver.records(name, RecordKind::Ds).await.ok()?),
    })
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

/// SPF and DMARC of a name that receives mail, and of the root either way: a domain with no mail can still be
/// forged as a sender.
async fn email_of<R: Resolve>(
    resolver: &Arc<R>,
    name: &str,
    root: &str,
    is_root: bool,
) -> Finding<Email> {
    let mx = match resolver.records(name, RecordKind::Mx).await {
        Ok(RecordAnswer::Records(hosts)) => hosts,
        Ok(_) => Vec::new(),
        Err(_) => return Finding::Unknown,
    };
    if mx.is_empty() && !is_root {
        return Finding::Found(Email {
            mx,
            spf: Finding::Unknown,
            dmarc: Finding::Unknown,
            dmarc_from: None,
        });
    }
    let spf = txt_with_prefix(resolver, name, SPF_PREFIX).await;
    let mut dmarc = dmarc_of(resolver, name).await;
    let mut dmarc_from = None;
    if !is_root && matches!(dmarc, Finding::Absent) && name.ends_with(&format!(".{root}")) {
        dmarc = dmarc_of(resolver, root).await;
        if matches!(dmarc, Finding::Found(_)) {
            dmarc_from = Some(root.to_owned());
        }
    }
    // The fact is stored whole: a missing half would close its open finding without proof.
    if matches!(spf, Finding::Unknown) || matches!(dmarc, Finding::Unknown) {
        return Finding::Unknown;
    }
    Finding::Found(Email {
        mx,
        spf,
        dmarc,
        dmarc_from,
    })
}

async fn dmarc_of<R: Resolve>(resolver: &Arc<R>, name: &str) -> Finding<String> {
    txt_with_prefix(resolver, &format!("{DMARC_LABEL}.{name}"), DMARC_PREFIX).await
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
    // A hostname that is a target on its own is no mail or DNS zone: its domain is the registrable one above it.
    let root_is_zone = targets.root.kind == "root_domain";
    let zone_name = if root_is_zone {
        targets.root.value.clone()
    } else {
        limes_core::asset::registrable_domain(&targets.root.value)
            .unwrap_or(&targets.root.value)
            .to_owned()
    };
    let mut collected = Vec::with_capacity(targets.hosts.len());
    let mut pending = targets.hosts.iter();
    loop {
        let mut lookups = JoinSet::new();
        for host in pending.by_ref().take(LOOKUP_CONCURRENCY) {
            let resolver = Arc::clone(resolver);
            let host = host.clone();
            let is_root = root_is_zone && host.asset_id == targets.root.id;
            let reused = reusable.get(&host.asset_id).cloned();
            let root = zone_name.clone();
            lookups.spawn(async move { collect(&resolver, &host, &root, is_root, reused).await });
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
    if reusable.is_empty() && !targets.hosts.is_empty() {
        tracing::warn!(
            "the resolve stage stored no address for any host; check that dnsx can reach a resolver"
        );
    }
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
            let cdn = cdn_for_cname(&cname.target);
            if let Some(name) = cdn {
                let value = json!({ "name": name });
                assets::record_fact(
                    connection, project_id, asset_id, "cdn", name, &value, SOURCE,
                )
                .await?;
            }
            assets::own_cdn_facts(connection, project_id, asset_id, SOURCE, cdn).await?;
        }
        Finding::Absent => {
            assets::remove_fact(connection, project_id, asset_id, "dns", "cname_target").await?;
            assets::own_cdn_facts(connection, project_id, asset_id, SOURCE, None).await?;
        }
        Finding::Unknown => {}
    }
    if let Some(zone) = &records.zone {
        let value = json!({ "caa": zone.caa, "ds": zone.ds });
        assets::record_fact(
            connection, project_id, asset_id, "dns", "zone", &value, SOURCE,
        )
        .await?;
    }
    if let Finding::Found(email) = &records.email {
        let mut value = json!({ "mx": email.mx });
        if let Some(object) = value.as_object_mut() {
            if let Some(from) = &email.dmarc_from {
                object.insert("dmarc_from".to_owned(), json!(from));
            }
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
            partly_excluded: false,
            asset_id: 1,
            name: limes_scanners::Host::Name(Hostname::parse("www.example.com").unwrap()),
            addresses: Vec::new(),
        }
    }

    /// The probe runs after the dns stage and does not see what the CNAME shows: its cleanup must leave that alone,
    /// also for a fact the probe itself reported first.
    #[sqlx::test(migrator = "limes_db::MIGRATOR")]
    async fn the_probe_cleanup_keeps_the_cdn_the_cname_shows(pool: sqlx::PgPool) {
        let project: i64 =
            sqlx::query_scalar("INSERT INTO projects (slug, name) VALUES ('p', 'P') RETURNING id")
                .fetch_one(&pool)
                .await
                .unwrap();
        let asset: i64 = sqlx::query_scalar(
            "INSERT INTO assets (project_id, kind, value, scope_tier)
             VALUES ($1, 'hostname', 'a.example.com', 'owned_host') RETURNING id",
        )
        .bind(project)
        .fetch_one(&pool)
        .await
        .unwrap();
        let mut connection = pool.acquire().await.unwrap();
        for name in ["cloudfront", "cloudflare"] {
            let value = json!({ "name": name });
            assets::record_fact(
                &mut connection,
                project,
                asset,
                "cdn",
                name,
                &value,
                "httpx",
            )
            .await
            .unwrap();
        }
        let mut records = HostRecords {
            asset_id: asset,
            addresses: Finding::Unknown,
            cname: Finding::Found(CnameTarget {
                target: "d1.cloudfront.net".into(),
                nxdomain: false,
            }),
            email: Finding::Unknown,
            nameservers: Finding::Unknown,
            zone: None,
        };
        store(&mut connection, project, &records).await.unwrap();

        let cdns = async || -> Vec<String> {
            sqlx::query_scalar("SELECT key FROM asset_facts WHERE kind = 'cdn' ORDER BY key")
                .fetch_all(&pool)
                .await
                .unwrap()
        };
        let later: f64 =
            sqlx::query_scalar("SELECT extract(epoch FROM now() + interval '1 second')::float8")
                .fetch_one(&pool)
                .await
                .unwrap();
        let removal = crate::ingest::Removal {
            asset_ids: vec![asset],
            started_epoch: later,
            scanned_ports: limes_scanners::PortSpec::parse("1-65535").unwrap(),
        };
        crate::ingest::remove_unreported(
            &mut connection,
            project,
            crate::stage::Stage::Probe,
            &removal,
        )
        .await
        .unwrap();
        assert_eq!(cdns().await, ["cloudfront"]);

        // The record goes away: the stage that owns the fact removes it.
        records.cname = Finding::Absent;
        store(&mut connection, project, &records).await.unwrap();
        assert!(cdns().await.is_empty());
    }

    #[tokio::test]
    async fn addresses_come_from_the_guarded_lookup_unless_the_resolve_stage_already_stored_them() {
        let resolver = Arc::new(CountingResolver(Default::default()));
        let looked_up = collect(&resolver, &host(), "example.com", false, None).await;
        assert_eq!(resolver.0.load(std::sync::atomic::Ordering::SeqCst), 1);
        let Finding::Found(found) = looked_up.addresses else {
            panic!("addresses expected");
        };
        assert_eq!(found.a, ["93.184.216.34"]);
        assert_eq!(found.aaaa, ["2606:2800:21f:cb07:6820:80da:af6b:8b2c"]);

        let stored = Addresses::from_texts(&["198.51.100.7".into()]);
        let reused = collect(
            &resolver,
            &host(),
            "example.com",
            false,
            Some(stored.clone()),
        )
        .await;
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
        let records = collect(&Arc::new(Internal), &host(), "example.com", false, None).await;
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

    /// MX and SPF answer; the DMARC lookup fails.
    struct NoDmarcAnswer;

    impl Resolve for NoDmarcAnswer {
        async fn lookup(&self, _host: &str) -> std::io::Result<Vec<IpAddr>> {
            Ok(Vec::new())
        }

        async fn records(&self, name: &str, kind: RecordKind) -> std::io::Result<RecordAnswer> {
            match kind {
                _ if name.starts_with("_dmarc.") => Err(std::io::ErrorKind::TimedOut.into()),
                RecordKind::Mx => Ok(RecordAnswer::Records(vec!["mx.example.com".into()])),
                _ => Ok(RecordAnswer::NoData),
            }
        }
    }

    #[tokio::test]
    async fn a_failed_mail_lookup_keeps_the_old_fact() {
        let resolver = Arc::new(NoDmarcAnswer);
        for (name, is_root) in [("example.com", true), ("mail.example.com", false)] {
            let email = email_of(&resolver, name, "example.com", is_root).await;
            assert!(matches!(email, Finding::Unknown), "{name}");
        }
    }
}
