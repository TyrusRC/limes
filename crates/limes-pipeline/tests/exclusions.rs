//! Scope exclusion rules at the gate and in the stages: what is excluded receives nothing, and is not taken to be
//! fixed. Fake tools and a fake resolver only; nothing reaches the network.

mod support;

use limes_core::scope_exclusion::{ExclusionRule, MATCH_KIND_CIDR, MATCH_KIND_HOSTNAME};
use limes_db::scans::RunMode;
use limes_db::scope_rules;
use limes_net::{RecordAnswer, RecordKind};
use limes_pipeline::scope::{ScopeRefusal, authorise};
use limes_pipeline::{BoxFuture, NoIdentity, PageProbe, Stage, Worker};
use sqlx::PgPool;
use std::sync::{Arc, Mutex};
use support::{CollectingSink, FakeResolver, Lab, PUBLIC_IP, answering_on_443};

const OTHER_IP: &str = "93.184.216.35";
const ALL_STAGES: [Stage; 10] = [
    Stage::Discovery,
    Stage::Resolve,
    Stage::Dns,
    Stage::Network,
    Stage::NmapFallback,
    Stage::Probe,
    Stage::Checks,
    Stage::Nuclei,
    Stage::Crawl,
    Stage::Dast,
];

async fn exclude(lab: &Lab, match_kind: &str, pattern: &str) {
    scope_rules::add_rule(&lab.pool, lab.project, match_kind, pattern, None, lab.user)
        .await
        .unwrap();
}

async fn add_host(lab: &Lab, name: &str) {
    sqlx::query(
        "INSERT INTO assets (project_id, kind, value, scope_tier)
         VALUES ($1, 'hostname', $2, 'owned_host')",
    )
    .bind(lab.project)
    .bind(name)
    .execute(&lab.pool)
    .await
    .unwrap();
}

async fn names(lab: &Lab, resolver: &Arc<FakeResolver>, stage: Stage) -> Vec<String> {
    let mut names: Vec<String> = authorise(&lab.pool, resolver, lab.project, lab.root, stage)
        .await
        .unwrap()
        .hosts
        .iter()
        .map(|host| host.name.to_string())
        .collect();
    names.sort();
    names
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn an_excluded_root_is_refused_at_every_stage(pool: PgPool) {
    let lab = Lab::new(pool).await;
    exclude(&lab, MATCH_KIND_HOSTNAME, "Example.com.").await;
    let resolver = Arc::new(FakeResolver::public());
    for stage in ALL_STAGES {
        let refused = authorise(&lab.pool, &resolver, lab.project, lab.root, stage).await;
        assert_eq!(refused.err(), Some(ScopeRefusal::Excluded), "{stage:?}");
    }
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn an_excluded_name_is_left_out_of_every_stage(pool: PgPool) {
    let lab = Lab::new(pool).await;
    add_host(&lab, "www.example.com").await;
    add_host(&lab, "db.internal.example.com").await;
    exclude(&lab, MATCH_KIND_HOSTNAME, "*.internal.example.com").await;
    let resolver = Arc::new(FakeResolver::public());
    for stage in ALL_STAGES {
        assert_eq!(
            names(&lab, &resolver, stage).await,
            ["example.com", "www.example.com"],
            "{stage:?}"
        );
    }
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn a_host_with_an_excluded_address_is_only_port_scanned_on_the_others(pool: PgPool) {
    let lab = Lab::new(pool).await;
    add_host(&lab, "www.example.com").await;
    exclude(&lab, MATCH_KIND_CIDR, OTHER_IP).await;
    let resolver = Arc::new(FakeResolver::public().with("www.example.com", &[PUBLIC_IP, OTHER_IP]));
    for stage in [Stage::Probe, Stage::Nuclei, Stage::Crawl, Stage::Dast] {
        assert_eq!(
            names(&lab, &resolver, stage).await,
            ["example.com"],
            "{stage:?}"
        );
    }
    for stage in [Stage::Network, Stage::NmapFallback] {
        let targets = authorise(&lab.pool, &resolver, lab.project, lab.root, stage)
            .await
            .unwrap();
        assert_eq!(
            targets.addresses(),
            [PUBLIC_IP.parse::<std::net::IpAddr>().unwrap()]
        );
        let partly: Vec<(String, bool)> = targets
            .hosts
            .iter()
            .map(|host| (host.name.to_string(), host.partly_excluded))
            .collect();
        assert!(
            partly.contains(&("www.example.com".into(), true)),
            "{partly:?}"
        );
        assert!(
            partly.contains(&("example.com".into(), false)),
            "{partly:?}"
        );
    }
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn when_every_address_is_excluded_the_active_stage_is_refused(pool: PgPool) {
    let lab = Lab::new(pool).await;
    exclude(&lab, MATCH_KIND_CIDR, "93.184.216.0/24").await;
    let resolver = Arc::new(FakeResolver::public());
    for stage in ALL_STAGES.into_iter().filter(|stage| stage.is_active()) {
        let refused = authorise(&lab.pool, &resolver, lab.project, lab.root, stage).await;
        assert_eq!(refused.err(), Some(ScopeRefusal::Excluded), "{stage:?}");
    }
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn a_rule_that_cannot_be_read_refuses_the_job(pool: PgPool) {
    let lab = Lab::new(pool).await;
    sqlx::query(
        "INSERT INTO scope_rules (project_id, match_kind, pattern) VALUES ($1, 'cidr', 'garbage')",
    )
    .bind(lab.project)
    .execute(&lab.pool)
    .await
    .unwrap();
    let resolver = Arc::new(FakeResolver::public());
    let refused = authorise(&lab.pool, &resolver, lab.project, lab.root, Stage::Probe).await;
    assert_eq!(refused.err(), Some(ScopeRefusal::CheckFailed));
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn rules_are_validated_deduplicated_and_belong_to_one_project(pool: PgPool) {
    let lab = Lab::new(pool).await;
    let add = |kind: &'static str, pattern: &'static str| {
        scope_rules::add_rule(&lab.pool, lab.project, kind, pattern, None, lab.user)
    };
    let rule = add(MATCH_KIND_CIDR, "192.0.2.9/24").await.unwrap();
    assert_eq!(rule.pattern, "192.0.2.0/24");
    assert!(
        add(MATCH_KIND_CIDR, "192.0.2.0/24").await.is_err(),
        "duplicate"
    );
    assert!(add(MATCH_KIND_HOSTNAME, "192.0.2.1").await.is_err());
    assert!(add("other", "a.example.com").await.is_err());
    assert_eq!(
        scope_rules::remove_rule(&lab.pool, lab.project + 1, rule.id)
            .await
            .unwrap(),
        None
    );
    let rules = scope_rules::active_rules(&lab.pool, lab.project)
        .await
        .unwrap();
    assert_eq!(
        rules,
        [ExclusionRule::parse(MATCH_KIND_CIDR, "192.0.2.0/24").unwrap()]
    );
}

/// A host is not fully tested when one of its addresses is excluded, so nothing on it may be closed.
#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn a_partly_excluded_host_is_not_covered_by_the_port_scan(pool: PgPool) {
    let lab = Lab::new(pool).await;
    lab.tool("subfinder", "true");
    lab.tool("dnsx", "true");
    lab.tool("httpx", "true");
    lab.groma_report(&answering_on_443());
    exclude(&lab, MATCH_KIND_CIDR, OTHER_IP).await;
    let sink = Arc::new(CollectingSink(Mutex::new(Vec::new())));
    let worker = lab.worker_with(
        lab.config(),
        FakeResolver::public().with("example.com", &[PUBLIC_IP, OTHER_IP]),
        Arc::new(NoIdentity),
        sink.clone(),
    );
    lab.start(RunMode::Asm).await;
    lab.drain(&worker).await;

    let batches = sink.0.lock().unwrap();
    let network = batches.iter().find(|batch| batch.tool == "groma").unwrap();
    assert_eq!(network.tested_asset_ids, [lab.root]);
    assert!(network.covered_asset_ids.is_empty());
}

#[derive(Default)]
struct RecordingPages(Mutex<Vec<String>>);

impl PageProbe for RecordingPages {
    fn get<'a>(
        &'a self,
        url: &'a str,
        _headers: &'a [(&'a str, &'a str)],
        _exclusions: &'a [ExclusionRule],
    ) -> BoxFuture<'a, Option<(u16, String)>> {
        self.0.lock().unwrap().push(url.to_owned());
        Box::pin(async { None })
    }
}

/// The dns stage is not an active one, yet it asks for a provider page: that request follows the address rules too.
async fn takeover_requests(pool: PgPool, excluded: Option<&str>) -> Vec<String> {
    let lab = Lab::new(pool).await;
    lab.install_fixture_tools();
    if let Some(range) = excluded {
        exclude(&lab, MATCH_KIND_CIDR, range).await;
    }
    let target = "owner.github.io";
    let resolver = FakeResolver::public()
        .with_record(
            "example.com",
            RecordKind::Cname,
            RecordAnswer::Records(vec![target.into()]),
        )
        .with_record(target, RecordKind::Address, RecordAnswer::NoData);
    let pages = Arc::new(RecordingPages::default());
    let worker = Worker::new(
        lab.pool.clone(),
        lab.config(),
        resolver,
        Arc::new(NoIdentity),
        Arc::new(limes_pipeline::LoggingFindingSink),
    )
    .unwrap()
    .with_page_probe(pages.clone());
    lab.start(RunMode::Asm).await;
    lab.drain(&worker).await;
    pages.0.lock().unwrap().clone()
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn the_takeover_page_is_read_when_nothing_is_excluded(pool: PgPool) {
    let requests = takeover_requests(pool, None).await;
    assert!(
        requests.contains(&"https://example.com/".to_owned()),
        "{requests:?}"
    );
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn the_takeover_page_is_not_read_from_an_excluded_address(pool: PgPool) {
    let requests = takeover_requests(pool, Some(PUBLIC_IP)).await;
    assert!(requests.is_empty(), "{requests:?}");
}
