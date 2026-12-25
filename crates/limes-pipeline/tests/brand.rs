//! The lookalike-domain watch and the leaked-credential check, with a fake resolver and a fake HIBP. No test reaches
//! the network.

mod support;

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::Duration;

use limes_core::asset::AssetKind;
use limes_crypto::{KEY_LEN, Key, SecretBox};
use limes_db::{assets, leaks, lookalikes};
use limes_net::{RecordAnswer, RecordKind};
use limes_pipeline::leaks::{HibpReply, HibpTransport, check_project};
use limes_pipeline::lookalikes::{MAX_CONSECUTIVE_FAILURES, WatchLimits, watch_project};
use limes_pipeline::{BoxFuture, JobControl, Stage, enqueue_due_scans, scope};
use sqlx::PgPool;
use support::{FakeResolver, Lab};
use tokio_util::sync::CancellationToken;

const SQUAT: &str = "exmple.com";
const PARKED: &str = "example-login.com";

fn fast() -> WatchLimits {
    WatchLimits {
        pause: Duration::ZERO,
        deadline: Duration::from_secs(600),
    }
}

fn control() -> JobControl {
    JobControl::new(&CancellationToken::new())
}

fn stopped() -> JobControl {
    let token = CancellationToken::new();
    token.cancel();
    JobControl::new(&token)
}

async fn count(pool: &PgPool, sql: &'static str) -> i64 {
    sqlx::query_scalar(sql).fetch_one(pool).await.unwrap()
}

/// One name with mail and a web address, one only registered; every other lookup says "no such name".
struct Dns(FakeResolver);

impl limes_net::Resolve for Dns {
    async fn records(&self, name: &str, kind: RecordKind) -> std::io::Result<RecordAnswer> {
        if name == SQUAT || name == PARKED {
            return limes_net::Resolve::records(&self.0, name, kind).await;
        }
        Ok(RecordAnswer::NxDomain)
    }

    async fn lookup(&self, host: &str) -> std::io::Result<Vec<std::net::IpAddr>> {
        limes_net::Resolve::lookup(&self.0, host).await
    }
}

fn dns() -> Dns {
    let records = |value: &str| RecordAnswer::Records(vec![value.to_owned()]);
    Dns(FakeResolver::public()
        .with_record(SQUAT, RecordKind::Ns, records("ns.squatter.net"))
        .with_record(SQUAT, RecordKind::Address, records("address"))
        .with_record(SQUAT, RecordKind::Mx, records("mail.squatter.net"))
        .with_record(PARKED, RecordKind::Ns, records("ns.parking.net"))
        .with_record(PARKED, RecordKind::Address, RecordAnswer::NoData)
        .with_record(PARKED, RecordKind::Mx, RecordAnswer::NoData))
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn the_watch_records_names_and_never_makes_them_targets(pool: PgPool) {
    let lab = Lab::new(pool).await;
    let assets_before = count(&lab.pool, "SELECT count(*) FROM assets").await;

    let off = watch_project(&lab.pool, &dns(), lab.project, fast(), &control())
        .await
        .unwrap();
    assert_eq!(off.looked_up, 0, "off by default");

    lookalikes::set_enabled(&lab.pool, lab.project, lab.user, true)
        .await
        .unwrap();
    let outcome = watch_project(&lab.pool, &dns(), lab.project, fast(), &control())
        .await
        .unwrap();
    assert_eq!((outcome.found, outcome.failed), (2, 0));
    let found = lookalikes::list(&lab.pool, lab.project).await.unwrap();
    assert_eq!(found[0].domain, SQUAT);
    assert!(found[0].has_mail && found[0].has_web && found[0].state == "new");
    assert_eq!(found[1].domain, PARKED);
    assert!(!found[1].has_mail && !found[1].has_web);
    let events = "SELECT count(*) FROM change_events WHERE kind = 'lookalike_found'";
    assert_eq!(count(&lab.pool, events).await, 2);

    // A second round finds nothing new, and a dismissed name stays dismissed.
    assert!(
        lookalikes::set_state(&lab.pool, lab.project, found[1].id, "dismissed", lab.user)
            .await
            .unwrap()
    );
    let again = watch_project(&lab.pool, &dns(), lab.project, fast(), &control())
        .await
        .unwrap();
    assert_eq!(again.found, 0);
    assert_eq!(count(&lab.pool, events).await, 2);

    // Nothing became an asset, and nothing was queued against them.
    assert_eq!(
        count(&lab.pool, "SELECT count(*) FROM assets").await,
        assets_before
    );
    enqueue_due_scans(&lab.pool, std::time::SystemTime::now(), &Default::default())
        .await
        .unwrap();
    assert_eq!(
        count(
            &lab.pool,
            "SELECT count(*) FROM jobs j JOIN assets a ON a.id::text = j.payload ->> 'asset_id'
             WHERE a.value IN ('exmple.com', 'example-login.com')"
        )
        .await,
        0
    );

    // Even added by hand as a host, such a name is only a candidate, which the scope gate refuses.
    let added = assets::add_manual(&lab.pool, lab.project, AssetKind::Hostname, SQUAT, lab.user)
        .await
        .unwrap();
    assert_eq!(added.scope_tier, "candidate");
    let resolver = std::sync::Arc::new(dns().0);
    for stage in [
        Stage::Resolve,
        Stage::Network,
        Stage::Probe,
        Stage::Nuclei,
        Stage::Dast,
    ] {
        let refused = scope::authorise(&lab.pool, &resolver, lab.project, added.id, stage).await;
        assert!(refused.is_err(), "{stage:?}: {refused:?}");
    }
}

/// Answers by path and remembers what was asked and whether the key came along.
struct FakeHibp {
    answers: HashMap<String, (u16, &'static str)>,
    asked: Mutex<Vec<(String, Option<String>)>>,
}

impl HibpTransport for FakeHibp {
    fn get<'a>(&'a self, path: &'a str, key: Option<&'a str>) -> BoxFuture<'a, Option<HibpReply>> {
        self.asked
            .lock()
            .unwrap()
            .push((path.to_owned(), key.map(str::to_owned)));
        let answer = self.answers.get(path).map(|(status, body)| HibpReply {
            status: *status,
            body: body.as_bytes().to_vec(),
        });
        Box::pin(async move { answer })
    }
}

fn hibp(domain_status: u16, domain_body: &'static str) -> FakeHibp {
    FakeHibp {
        answers: HashMap::from([
            (
                "/breacheddomain/example.com".to_owned(),
                (domain_status, domain_body),
            ),
            (
                "/breaches".to_owned(),
                (
                    200,
                    r#"[{"Name":"Adobe","BreachDate":"2013-10-04","DataClasses":["Email addresses","Passwords"]},
                        {"Name":"Broken","BreachDate":"2013-02-31","DataClasses":[]}]"#,
                ),
            ),
        ]),
        asked: Mutex::default(),
    }
}

const KEY: &str = "0123456789abcdef0123456789abcdef";

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn leaked_accounts_are_stored_without_any_secret_and_age_out(pool: PgPool) {
    let lab = Lab::new(pool).await;
    let secrets = SecretBox::new(vec![Key::new(1, &[7; KEY_LEN]).unwrap()]).unwrap();
    let fake = hibp(200, r#"{"jane":["Adobe","Broken"],"joe":["Adobe"]}"#);
    let check = async |fake: &FakeHibp| {
        check_project(
            &lab.pool,
            &secrets,
            fake,
            lab.project,
            Duration::ZERO,
            &control(),
        )
        .await
        .unwrap()
    };

    assert_eq!(check(&fake).await, None, "off by default");
    assert!(fake.asked.lock().unwrap().is_empty());
    let sealed = secrets
        .encrypt(KEY.as_bytes(), &leaks::seal_context(lab.project))
        .unwrap();
    leaks::save_settings(&lab.pool, lab.project, lab.user, Some(&sealed), true, 30)
        .await
        .unwrap();

    let status = check(&fake).await.unwrap();
    assert!(
        status.starts_with("1 of 1 domains checked, 3 new records."),
        "{status}"
    );
    assert_eq!(
        *fake.asked.lock().unwrap(),
        [
            (
                "/breacheddomain/example.com".to_owned(),
                Some(KEY.to_owned())
            ),
            ("/breaches".to_owned(), None),
        ]
    );
    let (records, total) = leaks::view(&lab.pool, lab.project, lab.user).await.unwrap();
    assert_eq!(total, 3);
    assert_eq!(records[0].breach_date.as_deref(), Some("2013-10-04"));
    assert_eq!(records[0].data_classes, ["Email addresses", "Passwords"]);
    // Neither the alias nor the key is in the audit trail or the alert.
    let spread: String = sqlx::query_scalar(
        "SELECT string_agg(t, ' ') FROM (
             SELECT target || COALESCE(detail::text, '') AS t FROM audit_events
             UNION ALL SELECT title || detail::text FROM change_events) s",
    )
    .fetch_one(&lab.pool)
    .await
    .unwrap();
    assert!(
        !spread.contains("jane") && !spread.contains(KEY),
        "{spread}"
    );

    // What HIBP no longer reports goes; a refusal leaves what is stored.
    check(&hibp(200, r#"{"jane":["Adobe"]}"#)).await;
    assert_eq!(
        count(&lab.pool, "SELECT count(*) FROM leaked_accounts").await,
        1
    );
    for status in [401, 403, 429, 500] {
        check(&hibp(status, "")).await;
    }
    assert_eq!(
        count(&lab.pool, "SELECT count(*) FROM leaked_accounts").await,
        1
    );

    limes_db::retention::sweep(&lab.pool).await.unwrap();
    assert_eq!(
        count(&lab.pool, "SELECT count(*) FROM leaked_accounts").await,
        1
    );
    sqlx::query("UPDATE leaked_accounts SET last_seen_at = now() - interval '31 days'")
        .execute(&lab.pool)
        .await
        .unwrap();
    limes_db::retention::sweep(&lab.pool).await.unwrap();
    assert_eq!(
        count(&lab.pool, "SELECT count(*) FROM leaked_accounts").await,
        0
    );

    check(&hibp(404, "")).await;
    leaks::delete_all(&lab.pool, lab.project, lab.user)
        .await
        .unwrap();
    assert_eq!(check(&fake).await, None);
    // An answer that arrives after the records were deleted is not stored.
    let late = [leaks::Leak {
        alias: "jane".to_owned(),
        breach_name: "Adobe".to_owned(),
        breach_date: None,
        data_classes: Vec::new(),
    }];
    let stored = leaks::replace_domain(&lab.pool, lab.project, "example.com", &late, true)
        .await
        .unwrap();
    assert_eq!(stored, 0);
    assert_eq!(
        count(&lab.pool, "SELECT count(*) FROM leaked_accounts").await,
        0
    );
}

/// A resolver that is down.
struct Down;

impl limes_net::Resolve for Down {
    async fn records(&self, _name: &str, _kind: RecordKind) -> std::io::Result<RecordAnswer> {
        Err(std::io::Error::other("down"))
    }

    async fn lookup(&self, _host: &str) -> std::io::Result<Vec<std::net::IpAddr>> {
        Err(std::io::Error::other("down"))
    }
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn a_run_stops_at_its_limits_and_goes_on_from_there(pool: PgPool) {
    let lab = Lab::new(pool).await;
    lookalikes::set_enabled(&lab.pool, lab.project, lab.user, true)
        .await
        .unwrap();
    let watched = async || lookalikes::watch(&lab.pool, lab.project).await.unwrap();

    let late = WatchLimits {
        deadline: Duration::ZERO,
        ..fast()
    };
    let outcome = watch_project(&lab.pool, &dns(), lab.project, late, &control())
        .await
        .unwrap();
    assert_eq!((outcome.looked_up, watched().await.next_offset), (0, 0));
    let note = watched().await.last_note.unwrap();
    assert!(note.contains("time limit"), "{note}");

    let outcome = watch_project(&lab.pool, &dns(), lab.project, fast(), &stopped())
        .await
        .unwrap();
    assert_eq!((outcome.looked_up, watched().await.next_offset), (0, 0));

    let outcome = watch_project(&lab.pool, &Down, lab.project, fast(), &control())
        .await
        .unwrap();
    assert_eq!(outcome.looked_up, MAX_CONSECUTIVE_FAILURES);
    let first = watched().await;
    assert_eq!(
        usize::try_from(first.next_offset).unwrap(),
        MAX_CONSECUTIVE_FAILURES
    );
    assert!(first.last_note.unwrap().contains("DNS kept failing"));
    watch_project(&lab.pool, &Down, lab.project, fast(), &control())
        .await
        .unwrap();
    assert_eq!(watched().await.next_offset, 2 * first.next_offset);

    // A lost lease writes nothing more.
    let lost = control();
    lost.lose_lease();
    let before = watched().await.next_offset;
    watch_project(&lab.pool, &dns(), lab.project, fast(), &lost)
        .await
        .unwrap();
    assert_eq!(watched().await.next_offset, before);
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn co_brand_names_are_ours_and_cut_roots_are_said(pool: PgPool) {
    let lab = Lab::new(pool).await;
    lookalikes::set_enabled(&lab.pool, lab.project, lab.user, true)
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO assets (project_id, kind, value, scope_tier)
         VALUES ($1, 'hostname', $2, 'co_brand')",
    )
    .bind(lab.project)
    .bind(SQUAT)
    .execute(&lab.pool)
    .await
    .unwrap();
    let outcome = watch_project(&lab.pool, &dns(), lab.project, fast(), &control())
        .await
        .unwrap();
    assert_eq!(outcome.found, 1, "only the name that is not ours");

    for number in 0..lookalikes::MAX_ROOTS {
        assets::add_manual(
            &lab.pool,
            lab.project,
            AssetKind::RootDomain,
            &format!("root{number}.org"),
            lab.user,
        )
        .await
        .unwrap();
    }
    watch_project(&lab.pool, &dns(), lab.project, fast(), &stopped())
        .await
        .unwrap();
    let watch = lookalikes::watch(&lab.pool, lab.project).await.unwrap();
    let note = watch.last_note.unwrap();
    assert!(note.contains("Only the first 20 of 21"), "{note}");
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn a_stopped_leak_check_asks_nothing(pool: PgPool) {
    let lab = Lab::new(pool).await;
    let secrets = SecretBox::new(vec![Key::new(1, &[7; KEY_LEN]).unwrap()]).unwrap();
    let sealed = secrets
        .encrypt(KEY.as_bytes(), &leaks::seal_context(lab.project))
        .unwrap();
    leaks::save_settings(&lab.pool, lab.project, lab.user, Some(&sealed), true, 30)
        .await
        .unwrap();
    let fake = hibp(200, "{}");
    let status = check_project(
        &lab.pool,
        &secrets,
        &fake,
        lab.project,
        Duration::ZERO,
        &stopped(),
    )
    .await
    .unwrap()
    .unwrap();
    assert!(status.contains("stopped"), "{status}");
    assert!(fake.asked.lock().unwrap().is_empty());
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn background_checks_leave_a_slot_for_scans(pool: PgPool) {
    let lab = Lab::new(pool).await;
    let other: i64 = sqlx::query_scalar(
        "INSERT INTO projects (name, slug) VALUES ('Other', 'other') RETURNING id",
    )
    .fetch_one(&lab.pool)
    .await
    .unwrap();
    for project in [lab.project, other] {
        lookalikes::set_enabled(&lab.pool, project, lab.user, true)
            .await
            .unwrap();
        assert!(
            lookalikes::request(&lab.pool, project, None, 0)
                .await
                .unwrap()
        );
    }
    let mut config = lab.config();
    config.slots = 2;
    let worker = lab.worker_with(
        config,
        FakeResolver::public(),
        std::sync::Arc::new(limes_pipeline::NoIdentity),
        std::sync::Arc::new(support::CollectingSink(Default::default())),
    );
    worker.register().await.unwrap();
    assert_eq!(worker.claim_batch(2).await.unwrap().len(), 1);
    assert!(worker.claim_batch(1).await.unwrap().is_empty());
}
