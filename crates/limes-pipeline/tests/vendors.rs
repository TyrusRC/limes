//! Vendors are never scan targets, and a vendor check does nothing but the passive look.

use std::io;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::SystemTime;

use limes_db::vendors::{self, SaveOutcome, VendorFields};
use limes_net::{Certificate, HomeVisit, NetError, RecordAnswer, RecordKind, Resolve};
use limes_pipeline::monitor::CtResponse;
use limes_pipeline::scope::{self, ScopeRefusal};
use limes_pipeline::vendor::{VendorDomain, VendorSources, check_vendor};
use limes_pipeline::{BoxFuture, JobControl, SchedulerOptions, Stage, enqueue_due_scans};
use sqlx::PgPool;
use tokio_util::sync::CancellationToken;

struct Public;

impl Resolve for Public {
    async fn lookup(&self, _host: &str) -> io::Result<Vec<IpAddr>> {
        Ok(vec!["93.184.216.34".parse().unwrap()])
    }
}

#[derive(Default)]
struct Fake(Mutex<Vec<String>>);

impl Fake {
    fn log(&self, call: String) {
        self.0.lock().unwrap().push(call);
    }
}

impl VendorSources for Fake {
    fn records<'a>(
        &'a self,
        name: &'a str,
        kind: RecordKind,
    ) -> BoxFuture<'a, io::Result<RecordAnswer>> {
        self.log(format!("dns {name} {kind:?}"));
        Box::pin(async { Ok(RecordAnswer::NoData) })
    }

    fn certificates<'a>(&'a self, url: &'a str) -> BoxFuture<'a, Result<CtResponse, NetError>> {
        self.log(format!("ct {url}"));
        Box::pin(async {
            Ok(CtResponse {
                status: 200,
                retry_after_seconds: None,
                body: b"[]".to_vec(),
            })
        })
    }

    fn home_page<'a>(
        &'a self,
        host: &'a VendorDomain,
    ) -> BoxFuture<'a, Result<HomeVisit, NetError>> {
        self.log(format!("visit {}", host.as_str()));
        Box::pin(async {
            Ok(HomeVisit::Answered {
                tls_version: "TLSv1.3",
                certificate: Certificate {
                    not_after: "2099-01-01T00:00:00Z".into(),
                    sans: vec!["vendor.example".into()],
                    ..Certificate::default()
                },
                status: 200,
                headers: Vec::new(),
            })
        })
    }
}

fn control() -> JobControl {
    JobControl::new(&CancellationToken::new())
}

async fn project(pool: &PgPool) -> (i64, i64) {
    let user = sqlx::query_scalar(
        "INSERT INTO users (username, password_hash) VALUES ('u', 'x') RETURNING id",
    )
    .fetch_one(pool)
    .await
    .unwrap();
    let project =
        sqlx::query_scalar("INSERT INTO projects (name, slug) VALUES ('P', 'p') RETURNING id")
            .fetch_one(pool)
            .await
            .unwrap();
    (project, user)
}

async fn save(pool: &PgPool, project: i64, user: i64, domain: &str) -> SaveOutcome {
    let fields = VendorFields {
        name: format!("vendor of {domain}"),
        tier: "high".into(),
        ..VendorFields::default()
    };
    vendors::save(
        pool,
        project,
        None,
        &fields,
        &[domain.to_owned()],
        user,
        true,
    )
    .await
    .unwrap()
}

async fn asset(pool: &PgPool, project: i64, kind: &str, value: &str, tier: &str) -> i64 {
    sqlx::query_scalar(
        "INSERT INTO assets (project_id, kind, value, scope_tier, active_authorized)
         VALUES ($1, $2, $3, $4, true) RETURNING id",
    )
    .bind(project)
    .bind(kind)
    .bind(value)
    .bind(tier)
    .fetch_one(pool)
    .await
    .unwrap()
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn a_vendor_is_no_asset_and_every_stage_refuses_its_domain(pool: PgPool) {
    let (project, user) = project(&pool).await;
    assert!(matches!(
        save(&pool, project, user, "vendor.example").await,
        SaveOutcome::Saved(_)
    ));
    let assets: i64 = sqlx::query_scalar("SELECT count(*) FROM assets")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(assets, 0);
    let runs = enqueue_due_scans(&pool, SystemTime::now(), &SchedulerOptions::default())
        .await
        .unwrap();
    assert!(runs.is_empty());

    // Even when somebody later declares the same names their own, the gate refuses them.
    let root = asset(
        &pool,
        project,
        "root_domain",
        "vendor.example",
        "owned_root",
    )
    .await;
    let resolver = Arc::new(Public);
    for stage in [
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
    ] {
        let refused = scope::authorise(&pool, &resolver, project, root, stage).await;
        match refused {
            Err(ScopeRefusal::Excluded | ScopeRefusal::WebOnlyTarget) => {}
            Err(ScopeRefusal::UnsupportedTarget) => {}
            Ok(targets) => assert!(targets.hosts.is_empty(), "{stage:?}"),
            Err(other) => panic!("{stage:?}: {other}"),
        }
    }
    assert!(matches!(
        scope::dns_targets(&pool, &resolver, project, root).await,
        Err(ScopeRefusal::Excluded)
    ));
    // A name below the vendor's domain, inside a root the project does own elsewhere, is left out too.
    let below = asset(
        &pool,
        project,
        "root_domain",
        "api.vendor.example",
        "owned_root",
    )
    .await;
    assert!(matches!(
        scope::authorise(&pool, &resolver, project, below, Stage::Probe).await,
        Err(ScopeRefusal::Excluded)
    ));
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn an_owned_name_cannot_be_listed_as_a_vendor(pool: PgPool) {
    let (project, user) = project(&pool).await;
    asset(&pool, project, "root_domain", "mine.example", "owned_root").await;
    for domain in ["mine.example", "status.mine.example"] {
        assert_eq!(
            save(&pool, project, user, domain).await,
            SaveOutcome::Owned(domain.to_owned())
        );
    }
    assert!(matches!(
        save(&pool, project, user, "notmine.example").await,
        SaveOutcome::Saved(_)
    ));
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn a_check_is_off_by_default_passive_and_at_most_daily(pool: PgPool) {
    let (project, user) = project(&pool).await;
    let SaveOutcome::Saved(vendor) = save(&pool, project, user, "vendor.example").await else {
        panic!("not saved");
    };
    let sources = Fake::default();
    let looked = check_vendor(&pool, &sources, 100, project, vendor, &control())
        .await
        .unwrap();
    assert_eq!(looked, 0);
    assert!(sources.0.lock().unwrap().is_empty());

    vendors::set_checks_enabled(&pool, project, true, user)
        .await
        .unwrap();
    assert_eq!(
        check_vendor(&pool, &sources, 100, project, vendor, &control())
            .await
            .unwrap(),
        1
    );
    assert_eq!(
        check_vendor(&pool, &sources, 100, project, vendor, &control())
            .await
            .unwrap(),
        0
    );
    let calls = sources.0.lock().unwrap().clone();
    assert_eq!(
        calls,
        [
            "dns vendor.example Txt",
            "dns _dmarc.vendor.example Txt",
            "dns vendor.example Mx",
            "dns vendor.example Ns",
            "dns vendor.example Caa",
            "dns vendor.example Ds",
            "visit vendor.example",
            "ct https://api.certspotter.com/v1/issuances?domain=vendor.example&expand=issuer",
        ]
    );
    let history = vendors::history(&pool, project, vendor, 10).await.unwrap();
    assert_eq!(history.len(), 1);
    assert_eq!(history[0].signals_read.len(), 9);
    assert!(history[0].score.is_some_and(|score| score < 100));
    // The first reading is the baseline.
    assert!(
        vendors::changes(&pool, project, vendor)
            .await
            .unwrap()
            .is_empty()
    );
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn a_change_reaches_the_alert_rules_and_a_shared_domain_is_retried(pool: PgPool) {
    let (project, user) = project(&pool).await;
    let other: i64 =
        sqlx::query_scalar("INSERT INTO projects (name, slug) VALUES ('Q', 'q') RETURNING id")
            .fetch_one(&pool)
            .await
            .unwrap();
    let mut ids = Vec::new();
    for project in [project, other] {
        let SaveOutcome::Saved(vendor) = save(&pool, project, user, "vendor.example").await else {
            panic!("not saved");
        };
        vendors::set_checks_enabled(&pool, project, true, user)
            .await
            .unwrap();
        ids.push((project, vendor));
    }
    limes_db::alerts::create_rule(
        &pool,
        project,
        &limes_db::alerts::NewRule {
            name: "vendors",
            min_severity: 0,
            event_kinds: &["vendor_change".to_owned()],
            integration_id: None,
            digest_mode: "immediate",
        },
        user,
    )
    .await
    .unwrap();
    let sources = Fake::default();
    let (first, vendor) = ids[0];
    check_vendor(&pool, &sources, 100, first, vendor, &control())
        .await
        .unwrap();

    // The second project lists the same domain: no second visit today, but it is due again tomorrow.
    assert_eq!(vendors::enqueue_due(&pool, 10).await.unwrap(), 2);
    let (second, their_vendor) = ids[1];
    assert_eq!(
        check_vendor(&pool, &sources, 100, second, their_vendor, &control())
            .await
            .unwrap(),
        0
    );
    let is_soon: bool = sqlx::query_scalar(
        "SELECT next_check_at <= now() + interval '1 day' FROM vendors WHERE id = $1",
    )
    .bind(their_vendor)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(is_soon);

    sqlx::query("UPDATE vendor_domains SET state = jsonb_set(state, '{mx,value}', '[\"old\"]')")
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("DELETE FROM vendor_domain_visits")
        .execute(&pool)
        .await
        .unwrap();
    check_vendor(&pool, &sources, 100, first, vendor, &control())
        .await
        .unwrap();
    let changes = vendors::changes(&pool, first, vendor).await.unwrap();
    assert_eq!(changes.len(), 1, "{changes:?}");
    assert!(changes[0].title.contains("MX"));
    let notified: i64 =
        sqlx::query_scalar("SELECT count(*) FROM in_app_notifications WHERE project_id = $1")
            .bind(first)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(notified, 1);
}

/// While the feed is asked, the domain's row must be free for others.
struct LockProbe {
    fake: Fake,
    pool: PgPool,
    free: Mutex<Option<bool>>,
}

impl VendorSources for LockProbe {
    fn records<'a>(
        &'a self,
        name: &'a str,
        kind: RecordKind,
    ) -> BoxFuture<'a, io::Result<RecordAnswer>> {
        self.fake.records(name, kind)
    }

    fn certificates<'a>(&'a self, url: &'a str) -> BoxFuture<'a, Result<CtResponse, NetError>> {
        Box::pin(async move {
            let locked = sqlx::query("SELECT 1 FROM vendor_domains FOR UPDATE NOWAIT")
                .execute(&self.pool)
                .await;
            *self.free.lock().unwrap() = Some(locked.is_ok());
            self.fake.certificates(url).await
        })
    }

    fn home_page<'a>(
        &'a self,
        host: &'a VendorDomain,
    ) -> BoxFuture<'a, Result<HomeVisit, NetError>> {
        self.fake.home_page(host)
    }
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn the_feed_is_asked_without_a_lock_and_a_stopped_check_looks_at_nothing(pool: PgPool) {
    let (project, user) = project(&pool).await;
    let SaveOutcome::Saved(vendor) = save(&pool, project, user, "vendor.example").await else {
        panic!("not saved");
    };
    vendors::set_checks_enabled(&pool, project, true, user)
        .await
        .unwrap();
    let probe = LockProbe {
        fake: Fake::default(),
        pool: pool.clone(),
        free: Mutex::default(),
    };

    let token = CancellationToken::new();
    token.cancel();
    let looked = check_vendor(
        &pool,
        &probe,
        100,
        project,
        vendor,
        &JobControl::new(&token),
    )
    .await
    .unwrap();
    assert_eq!(looked, 0);
    assert!(probe.fake.0.lock().unwrap().is_empty());

    let looked = check_vendor(&pool, &probe, 100, project, vendor, &control())
        .await
        .unwrap();
    assert_eq!(looked, 1);
    assert_eq!(*probe.free.lock().unwrap(), Some(true));
}

#[test]
fn a_public_suffix_or_a_hosting_platform_is_no_vendor_domain() {
    for bad in ["co.uk", "com.au", "github.io", "vercel.app"] {
        assert!(VendorDomain::parse(bad).is_none(), "{bad}");
    }
    for good in ["vendor.co.uk", "status.vendor.example", "vendor.github.io"] {
        assert!(VendorDomain::parse(good).is_some(), "{good}");
    }
}
