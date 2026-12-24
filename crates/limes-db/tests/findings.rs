//! Findings behaviour against a real Postgres (`DATABASE_URL`); each test gets its own database.

use limes_core::asset::AssetKind;
use limes_core::finding::{
    Category, Confidence, CoverageStatus, Severity, Source, Status, WaiverKind, fingerprint,
    web_location,
};
use limes_db::findings::{
    self, BulkOutcome, BulkWaiver, FindingChange, FindingFilter, FindingSort, NewDefinition,
    NewWaiver, Observation, WaiverScope,
};
use limes_db::users::{self, NewUser};
use limes_db::{DbError, assets, dashboard, overview, projects};
use serde_json::json;
use sqlx::PgPool;

async fn project(pool: &PgPool, name: &str) -> (i64, i64) {
    let new_user = NewUser {
        username: name,
        email: None,
        password_hash: None,
        is_global_admin: false,
    };
    let user = users::create(pool, &new_user).await.unwrap().id;
    let project = projects::create(pool, name, name, user).await.unwrap().id;
    (project, user)
}

async fn asset(pool: &PgPool, project_id: i64, user: i64, kind: AssetKind, value: &str) -> i64 {
    let created = assets::add_manual(pool, project_id, kind, value, user)
        .await
        .unwrap();
    // Scoring only covers owned assets; make hostnames owned without adding a root asset to the project.
    sqlx::query(
        "UPDATE assets SET scope_tier = 'owned_host' WHERE id = $1 AND scope_tier = 'candidate'",
    )
    .bind(created.id)
    .execute(pool)
    .await
    .unwrap();
    created.id
}

async fn definition(
    pool: &PgPool,
    id: &str,
    source: Source,
    category: Category,
    severity: Severity,
) {
    let no_text: &[String] = &[];
    let mut connection = pool.acquire().await.unwrap();
    findings::upsert_definition(
        &mut connection,
        &NewDefinition {
            id,
            source,
            category,
            labels: no_text,
            title: id,
            description: "",
            why_it_matters: "",
            remediation: "",
            default_severity: severity,
            scored: source != Source::Graph,
            provisional: false,
            informational: false,
            cwe: no_text,
            cve: no_text,
            version: 1,
        },
    )
    .await
    .unwrap();
}

async fn observe(
    pool: &PgPool,
    project_id: i64,
    asset_id: i64,
    definition_id: &str,
    location: &str,
    run_id: i64,
) -> findings::RecordedFinding {
    let evidence = json!({"run": run_id});
    let mut connection = pool.acquire().await.unwrap();
    findings::record_finding(
        &mut connection,
        project_id,
        &Observation {
            asset_id,
            definition_id,
            location,
            severity: Severity::High,
            confidence: Confidence::Verified,
            evidence: &evidence,
            run_id: Some(run_id),
        },
    )
    .await
    .unwrap()
}

async fn status_of(pool: &PgPool, finding_id: i64) -> (String, i32) {
    sqlx::query_as("SELECT status, reopened_count FROM findings WHERE id = $1")
        .bind(finding_id)
        .fetch_one(pool)
        .await
        .unwrap()
}

async fn close(
    pool: &PgPool,
    project_id: i64,
    asset_id: i64,
    sources: &[Source],
    run: i64,
    seen: &[[u8; 32]],
) -> u64 {
    let mut connection = pool.acquire().await.unwrap();
    findings::mark_fixed_if_covered(&mut connection, project_id, asset_id, sources, run, seen)
        .await
        .unwrap()
}

async fn list(pool: &PgPool, project_id: i64, filter: &FindingFilter) -> Vec<findings::FindingRow> {
    findings::list_findings(pool, project_id, filter, None, 100)
        .await
        .unwrap()
}

async fn now(pool: &PgPool) -> i64 {
    sqlx::query_scalar("SELECT extract(epoch FROM now())::bigint")
        .fetch_one(pool)
        .await
        .unwrap()
}

fn waiver<'a>(scope: WaiverScope, user: i64, expires_at: i64) -> NewWaiver<'a> {
    NewWaiver {
        kind: WaiverKind::AcceptedRisk,
        scope,
        justification: "accepted by the owner",
        actor_id: user,
        expires_at,
    }
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn open_fixed_seen_again_is_regressed(pool: PgPool) {
    let (project_id, user) = project(&pool, "alice").await;
    let host = asset(
        &pool,
        project_id,
        user,
        AssetKind::Hostname,
        "a.example.com",
    )
    .await;
    definition(
        &pool,
        "vigil:git",
        Source::Vigil,
        Category::Leakage,
        Severity::High,
    )
    .await;

    let first = observe(
        &pool,
        project_id,
        host,
        "vigil:git",
        "https://a.example.com/.git",
        1,
    )
    .await;
    assert_eq!(first.change, FindingChange::New);
    let again = observe(
        &pool,
        project_id,
        host,
        "vigil:git",
        "https://a.example.com/.git",
        2,
    )
    .await;
    assert_eq!((again.id, again.change), (first.id, FindingChange::Seen));

    assert_eq!(
        close(&pool, project_id, host, &[Source::Vigil], 3, &[]).await,
        1
    );
    assert_eq!(status_of(&pool, first.id).await, ("fixed".into(), 0));

    let back = observe(
        &pool,
        project_id,
        host,
        "vigil:git",
        "https://a.example.com/.git",
        4,
    )
    .await;
    assert_eq!((back.id, back.change), (first.id, FindingChange::Regressed));
    assert_eq!(status_of(&pool, first.id).await, ("regressed".into(), 1));
    let seen_after = observe(
        &pool,
        project_id,
        host,
        "vigil:git",
        "https://a.example.com/.git",
        5,
    )
    .await;
    assert_eq!(seen_after.change, FindingChange::Seen);
    assert_eq!(status_of(&pool, first.id).await, ("regressed".into(), 1));
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn finding_timeline_lists_every_transition_in_order_and_stays_in_its_project(pool: PgPool) {
    let (alice, user) = project(&pool, "alice").await;
    let (bob, _) = project(&pool, "bob").await;
    let host = asset(&pool, alice, user, AssetKind::Hostname, "a.example.com").await;
    definition(
        &pool,
        "vigil:git",
        Source::Vigil,
        Category::Leakage,
        Severity::High,
    )
    .await;

    let first = observe(
        &pool,
        alice,
        host,
        "vigil:git",
        "https://a.example.com/.git",
        1,
    )
    .await;
    assert_eq!(close(&pool, alice, host, &[Source::Vigil], 2, &[]).await, 1);
    observe(
        &pool,
        alice,
        host,
        "vigil:git",
        "https://a.example.com/.git",
        3,
    )
    .await;
    let expires = now(&pool).await + 3600;
    findings::create_waiver(
        &pool,
        alice,
        &waiver(WaiverScope::Finding(first.id), user, expires),
    )
    .await
    .unwrap();
    assert_eq!(
        findings::reopen_finding(&pool, alice, first.id, user)
            .await
            .unwrap(),
        1
    );

    let kinds = |events: Vec<findings::FindingEvent>| -> Vec<String> {
        events.into_iter().map(|event| event.kind).collect()
    };
    assert_eq!(
        kinds(
            findings::finding_timeline(&pool, alice, first.id)
                .await
                .unwrap()
        ),
        vec![
            "finding.new",
            "finding.fixed",
            "finding.regressed",
            "finding.waived",
            "finding.reopened",
        ],
        "oldest first, one event per transition"
    );

    // Another project never sees this finding's timeline.
    assert!(
        findings::finding_timeline(&pool, bob, first.id)
            .await
            .unwrap()
            .is_empty()
    );

    // Reopening again revokes nothing (there is no active waiver any more), so it writes no further event.
    assert_eq!(
        findings::reopen_finding(&pool, alice, first.id, user)
            .await
            .unwrap(),
        0
    );
    assert_eq!(
        findings::finding_timeline(&pool, alice, first.id)
            .await
            .unwrap()
            .len(),
        5,
        "a no-op reopen writes no event"
    );
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn waived_and_false_positive_keep_their_status_when_seen_again(pool: PgPool) {
    let (project_id, user) = project(&pool, "alice").await;
    let host = asset(
        &pool,
        project_id,
        user,
        AssetKind::Hostname,
        "a.example.com",
    )
    .await;
    definition(
        &pool,
        "check:tls",
        Source::Check,
        Category::Encryption,
        Severity::Medium,
    )
    .await;
    let recorded = observe(&pool, project_id, host, "check:tls", "port:443", 1).await;
    for stored in ["waived", "false_positive"] {
        sqlx::query("UPDATE findings SET status = $2 WHERE id = $1")
            .bind(recorded.id)
            .bind(stored)
            .execute(&pool)
            .await
            .unwrap();
        observe(&pool, project_id, host, "check:tls", "port:443", 2).await;
        assert_eq!(status_of(&pool, recorded.id).await.0, stored);
        assert_eq!(
            close(&pool, project_id, host, &[Source::Check], 9, &[]).await,
            0
        );
    }
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn findings_close_only_when_their_source_was_covered_and_not_seen(pool: PgPool) {
    let (project_id, user) = project(&pool, "alice").await;
    let host = asset(
        &pool,
        project_id,
        user,
        AssetKind::Hostname,
        "a.example.com",
    )
    .await;
    definition(
        &pool,
        "nuclei:one",
        Source::Nuclei,
        Category::Vulnerabilities,
        Severity::High,
    )
    .await;
    definition(
        &pool,
        "nuclei:two",
        Source::Nuclei,
        Category::Vulnerabilities,
        Severity::High,
    )
    .await;
    definition(
        &pool,
        "check:port",
        Source::Check,
        Category::Network,
        Severity::Medium,
    )
    .await;
    let one = observe(
        &pool,
        project_id,
        host,
        "nuclei:one",
        "https://a.example.com/",
        1,
    )
    .await;
    let two = observe(
        &pool,
        project_id,
        host,
        "nuclei:two",
        "https://a.example.com/",
        1,
    )
    .await;
    let check = observe(&pool, project_id, host, "check:port", "port:22", 1).await;

    // A failed or partial stage reports no covered source and closes nothing.
    assert_eq!(close(&pool, project_id, host, &[], 2, &[]).await, 0);
    // The nuclei stage succeeded and saw only `one`: `two` closes, the uncovered check stays open.
    assert_eq!(
        close(
            &pool,
            project_id,
            host,
            &[Source::Nuclei],
            2,
            &[one.fingerprint]
        )
        .await,
        1
    );
    assert_eq!(status_of(&pool, one.id).await.0, "open");
    assert_eq!(status_of(&pool, two.id).await.0, "fixed");
    assert_eq!(status_of(&pool, check.id).await.0, "open");

    // Seen in this very run (by last_run_id) also protects a finding even if the caller forgot its fingerprint.
    observe(
        &pool,
        project_id,
        host,
        "nuclei:one",
        "https://a.example.com/",
        3,
    )
    .await;
    assert_eq!(
        close(&pool, project_id, host, &[Source::Nuclei], 3, &[]).await,
        0
    );
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn the_same_issue_on_fifty_urls_is_one_finding(pool: PgPool) {
    let (project_id, user) = project(&pool, "alice").await;
    let host = asset(
        &pool,
        project_id,
        user,
        AssetKind::Hostname,
        "a.example.com",
    )
    .await;
    definition(
        &pool,
        "nuclei:xss",
        Source::Nuclei,
        Category::Vulnerabilities,
        Severity::High,
    )
    .await;
    let mut ids = std::collections::BTreeSet::new();
    for index in 0..50 {
        let url = format!("https://A.example.com:443/search?q=v{index}&page={index}");
        let location = web_location(&url, None).unwrap();
        ids.insert(
            observe(&pool, project_id, host, "nuclei:xss", &location, 1)
                .await
                .id,
        );
    }
    assert_eq!(ids.len(), 1);
    assert_eq!(
        list(&pool, project_id, &FindingFilter::default())
            .await
            .len(),
        1
    );
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn definition_wide_waivers_cover_assets_added_later_and_expire(pool: PgPool) {
    let (project_id, user) = project(&pool, "alice").await;
    let first = asset(
        &pool,
        project_id,
        user,
        AssetKind::Hostname,
        "a.example.com",
    )
    .await;
    definition(
        &pool,
        "check:tls",
        Source::Check,
        Category::Encryption,
        Severity::Medium,
    )
    .await;
    let on_first = observe(&pool, project_id, first, "check:tls", "port:443", 1).await;

    let expires = now(&pool).await + 3600;
    let waiver_id = findings::create_waiver(
        &pool,
        project_id,
        &waiver(
            WaiverScope::DefinitionAllAssets("check:tls".into()),
            user,
            expires,
        ),
    )
    .await
    .unwrap();
    let later = asset(
        &pool,
        project_id,
        user,
        AssetKind::Hostname,
        "b.example.com",
    )
    .await;
    let on_later = observe(&pool, project_id, later, "check:tls", "port:443", 2).await;

    let waived = FindingFilter {
        status: Some(Status::Waived),
        ..FindingFilter::default()
    };
    let rows = list(&pool, project_id, &waived).await;
    assert_eq!(rows.len(), 2, "both the old and the later asset are waived");
    assert!(rows.iter().all(|row| row.status == "open"));
    let open = FindingFilter {
        status: Some(Status::Open),
        ..FindingFilter::default()
    };
    assert!(list(&pool, project_id, &open).await.is_empty());

    // Expiry: move the expiry into the past and the findings are open again.
    sqlx::query("UPDATE waivers SET expires_at = now() - interval '1 second' WHERE id = $1")
        .bind(waiver_id)
        .execute(&pool)
        .await
        .unwrap();
    assert_eq!(list(&pool, project_id, &open).await.len(), 2);

    // Selected assets and single findings cover only what they name; a revoked waiver covers nothing.
    let selected = findings::create_waiver(
        &pool,
        project_id,
        &waiver(
            WaiverScope::DefinitionSelectedAssets {
                definition_id: "check:tls".into(),
                asset_ids: vec![first],
            },
            user,
            expires,
        ),
    )
    .await
    .unwrap();
    let waived_ids: Vec<i64> = list(&pool, project_id, &waived)
        .await
        .iter()
        .map(|r| r.id)
        .collect();
    assert_eq!(waived_ids, vec![on_first.id]);
    assert!(
        findings::revoke_waiver(&pool, project_id, selected, user)
            .await
            .unwrap()
    );
    assert!(
        !findings::revoke_waiver(&pool, project_id, selected, user)
            .await
            .unwrap()
    );
    assert!(list(&pool, project_id, &waived).await.is_empty());
    findings::create_waiver(
        &pool,
        project_id,
        &waiver(WaiverScope::Finding(on_later.id), user, expires),
    )
    .await
    .unwrap();
    let waived_ids: Vec<i64> = list(&pool, project_id, &waived)
        .await
        .iter()
        .map(|r| r.id)
        .collect();
    assert_eq!(waived_ids, vec![on_later.id]);
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn waivers_reject_bad_input(pool: PgPool) {
    let (project_id, user) = project(&pool, "alice").await;
    let host = asset(
        &pool,
        project_id,
        user,
        AssetKind::Hostname,
        "a.example.com",
    )
    .await;
    definition(
        &pool,
        "check:tls",
        Source::Check,
        Category::Encryption,
        Severity::Medium,
    )
    .await;
    let future = now(&pool).await + 3600;
    let scope = || WaiverScope::DefinitionAllAssets("check:tls".into());
    let mut blank = waiver(scope(), user, future);
    blank.justification = "   ";
    for bad in [blank, waiver(scope(), user, future - 7200)] {
        assert!(matches!(
            findings::create_waiver(&pool, project_id, &bad).await,
            Err(DbError::Invalid)
        ));
    }
    let unknown_finding = waiver(WaiverScope::Finding(9999), user, future);
    assert!(matches!(
        findings::create_waiver(&pool, project_id, &unknown_finding).await,
        Err(DbError::Invalid)
    ));
    let unknown_asset = waiver(
        WaiverScope::DefinitionSelectedAssets {
            definition_id: "check:tls".into(),
            asset_ids: vec![host, 9999],
        },
        user,
        future,
    );
    assert!(matches!(
        findings::create_waiver(&pool, project_id, &unknown_asset).await,
        Err(DbError::Invalid)
    ));
    let unknown_definition = waiver(
        WaiverScope::DefinitionAllAssets("nope".into()),
        user,
        future,
    );
    assert!(matches!(
        findings::create_waiver(&pool, project_id, &unknown_definition).await,
        Err(DbError::Invalid)
    ));
    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM waivers")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(count, 0, "a refused waiver leaves nothing behind");
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn listing_pages_by_keyset_and_filters(pool: PgPool) {
    let (project_id, user) = project(&pool, "alice").await;
    let host = asset(
        &pool,
        project_id,
        user,
        AssetKind::Hostname,
        "a.example.com",
    )
    .await;
    let other = asset(
        &pool,
        project_id,
        user,
        AssetKind::Hostname,
        "b.example.com",
    )
    .await;
    definition(
        &pool,
        "check:port",
        Source::Check,
        Category::Network,
        Severity::Medium,
    )
    .await;
    for port in 1..=5 {
        observe(
            &pool,
            project_id,
            host,
            "check:port",
            &format!("port:{port}"),
            1,
        )
        .await;
    }
    observe(&pool, project_id, other, "check:port", "port:1", 1).await;

    let filter = FindingFilter::default();
    let mut seen = Vec::new();
    let mut after = None;
    loop {
        let page = findings::list_findings(&pool, project_id, &filter, after, 4)
            .await
            .unwrap();
        let Some(last) = page.last() else { break };
        after = Some(last.cursor());
        seen.extend(page.iter().map(|row| row.id));
    }
    assert_eq!(seen.len(), 6);
    assert_eq!(
        seen.iter().collect::<std::collections::BTreeSet<_>>().len(),
        6
    );
    let on_other = FindingFilter {
        asset_id: Some(other),
        ..FindingFilter::default()
    };
    assert_eq!(list(&pool, project_id, &on_other).await.len(), 1);
    let critical = FindingFilter {
        min_severity: Some(Severity::Critical),
        ..FindingFilter::default()
    };
    assert!(list(&pool, project_id, &critical).await.is_empty());
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn every_function_is_isolated_between_projects(pool: PgPool) {
    let (alice, alice_user) = project(&pool, "alice").await;
    let (bob, bob_user) = project(&pool, "bob").await;
    let alice_host = asset(
        &pool,
        alice,
        alice_user,
        AssetKind::Hostname,
        "a.example.com",
    )
    .await;
    let bob_host = asset(&pool, bob, bob_user, AssetKind::Hostname, "a.example.com").await;
    definition(
        &pool,
        "check:tls",
        Source::Check,
        Category::Encryption,
        Severity::High,
    )
    .await;
    let alice_finding = observe(&pool, alice, alice_host, "check:tls", "port:443", 1).await;
    let evidence = json!({});

    // Recording against another project's asset is refused.
    let mut connection = pool.acquire().await.unwrap();
    let foreign = Observation {
        asset_id: alice_host,
        definition_id: "check:tls",
        location: "port:443",
        severity: Severity::High,
        confidence: Confidence::Verified,
        evidence: &evidence,
        run_id: Some(1),
    };
    assert!(matches!(
        findings::record_finding(&mut connection, bob, &foreign).await,
        Err(DbError::Invalid)
    ));
    // Same fingerprint inputs under another asset id stay separate rows.
    let bob_finding = observe(&pool, bob, bob_host, "check:tls", "port:443", 1).await;
    assert_ne!(bob_finding.id, alice_finding.id);
    assert_ne!(
        bob_finding.fingerprint,
        fingerprint(alice_host, "check:tls", "port:443")
    );

    // Sightings, closing, coverage and waivers do not cross over.
    assert!(
        !findings::record_sighting(&mut connection, bob, alice_finding.id, 1)
            .await
            .unwrap()
    );
    assert!(
        findings::record_sighting(&mut connection, alice, alice_finding.id, 1)
            .await
            .unwrap()
    );
    assert!(
        !findings::record_sighting(&mut connection, alice, alice_finding.id, 1)
            .await
            .unwrap()
    );
    assert_eq!(
        findings::mark_fixed_if_covered(&mut connection, bob, alice_host, &[Source::Check], 5, &[])
            .await
            .unwrap(),
        0
    );
    assert!(matches!(
        findings::upsert_coverage(
            &mut connection,
            bob,
            alice_host,
            Category::Dns,
            CoverageStatus::Assessed,
            None
        )
        .await,
        Err(DbError::Invalid)
    ));
    let expires = now(&pool).await + 3600;
    assert!(matches!(
        findings::create_waiver(
            &pool,
            bob,
            &waiver(WaiverScope::Finding(alice_finding.id), bob_user, expires)
        )
        .await,
        Err(DbError::Invalid)
    ));
    let alice_waiver = findings::create_waiver(
        &pool,
        alice,
        &waiver(
            WaiverScope::DefinitionAllAssets("check:tls".into()),
            alice_user,
            expires,
        ),
    )
    .await
    .unwrap();
    assert!(
        !findings::revoke_waiver(&pool, bob, alice_waiver, bob_user)
            .await
            .unwrap()
    );

    // Alice's definition-wide waiver does not hide Bob's finding.
    let bob_rows = list(&pool, bob, &FindingFilter::default()).await;
    assert_eq!(
        bob_rows.iter().map(|r| r.id).collect::<Vec<_>>(),
        vec![bob_finding.id]
    );
    assert_eq!(bob_rows[0].effective_status, "open");
    assert_eq!(
        list(
            &pool,
            alice,
            &FindingFilter {
                asset_id: Some(bob_host),
                ..Default::default()
            }
        )
        .await
        .len(),
        0
    );
    assert_eq!(status_of(&pool, alice_finding.id).await.0, "open");

    // Scoring input and scores only contain the project's own assets.
    findings::upsert_coverage(
        &mut connection,
        alice,
        alice_host,
        Category::Dns,
        CoverageStatus::Assessed,
        None,
    )
    .await
    .unwrap();
    let at = now(&pool).await;
    let bob_input = findings::load_scoring_input(&mut connection, bob, at)
        .await
        .unwrap();
    assert_eq!(bob_input.input.assets.len(), 1);
    assert_eq!(bob_input.input.assets[0].id, bob_host as u64);
    assert!(bob_input.input.assets[0].coverage.is_empty());
    assert_eq!(bob_input.input.assets[0].findings.len(), 1);
    assert!(bob_input.input.assets[0].findings[0].waiver.is_none());
    findings::recompute_asset_scores(&mut connection, alice, at)
        .await
        .unwrap();
    let rows: i64 = sqlx::query_scalar("SELECT count(*) FROM asset_scores WHERE project_id = $1")
        .bind(bob)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(rows, 0);
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn definitions_only_move_forward_in_version(pool: PgPool) {
    definition(
        &pool,
        "check:tls",
        Source::Check,
        Category::Encryption,
        Severity::High,
    )
    .await;
    let no_text: &[String] = &[];
    let mut connection = pool.acquire().await.unwrap();
    let mut older = NewDefinition {
        id: "check:tls",
        source: Source::Check,
        category: Category::Encryption,
        labels: no_text,
        title: "newer title",
        description: "",
        why_it_matters: "",
        remediation: "",
        default_severity: Severity::High,
        scored: true,
        provisional: false,
        informational: false,
        cwe: no_text,
        cve: no_text,
        version: 2,
    };
    findings::upsert_definition(&mut connection, &older)
        .await
        .unwrap();
    older.title = "stale title";
    older.version = 1;
    findings::upsert_definition(&mut connection, &older)
        .await
        .unwrap();
    let title: String =
        sqlx::query_scalar("SELECT title FROM finding_definitions WHERE id = 'check:tls'")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(title, "newer title");
}

/// Assesses every scored category of the asset.
async fn assess_everything(pool: &PgPool, project_id: i64, asset_id: i64) {
    let mut connection = pool.acquire().await.unwrap();
    for category in Category::ALL {
        findings::upsert_coverage(
            &mut connection,
            project_id,
            asset_id,
            *category,
            CoverageStatus::Assessed,
            Some(7),
        )
        .await
        .unwrap();
    }
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn scores_follow_findings_waivers_and_coverage_and_snapshots_reproduce(pool: PgPool) {
    let (project_id, user) = project(&pool, "alice").await;
    let covered = asset(
        &pool,
        project_id,
        user,
        AssetKind::Hostname,
        "a.example.com",
    )
    .await;
    let unassessed = asset(
        &pool,
        project_id,
        user,
        AssetKind::Hostname,
        "b.example.com",
    )
    .await;
    definition(
        &pool,
        "nuclei:rce",
        Source::Nuclei,
        Category::Vulnerabilities,
        Severity::Critical,
    )
    .await;
    assess_everything(&pool, project_id, covered).await;
    let at = now(&pool).await;

    let mut transaction = pool.begin().await.unwrap();
    let clean = findings::recompute_asset_scores(&mut transaction, project_id, at)
        .await
        .unwrap();
    transaction.commit().await.unwrap();
    let clean_asset = |score: &findings::ProjectScore, id: i64| {
        score
            .output
            .assets
            .iter()
            .find(|a| a.asset_id == id as u64)
            .unwrap()
            .clone()
    };
    assert_eq!(clean_asset(&clean, covered).score, Some(950));
    assert_eq!(
        clean_asset(&clean, unassessed).score,
        None,
        "no coverage means Not assessed, never 950"
    );
    assert_eq!(clean.output.score, Some(950));

    let recorded = observe(
        &pool,
        project_id,
        covered,
        "nuclei:rce",
        "https://a.example.com/",
        1,
    )
    .await;
    sqlx::query("UPDATE findings SET severity = 4 WHERE id = $1")
        .bind(recorded.id)
        .execute(&pool)
        .await
        .unwrap();
    let mut connection = pool.acquire().await.unwrap();
    let hit = findings::recompute_asset_scores(&mut connection, project_id, at)
        .await
        .unwrap();
    assert!(
        clean_asset(&hit, covered).score.unwrap() <= 599,
        "a critical caps the asset"
    );
    let stored: (Option<i16>, Option<String>) =
        sqlx::query_as("SELECT score, grade FROM asset_scores WHERE asset_id = $1")
            .bind(covered)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(stored.0.map(|s| s as u16), clean_asset(&hit, covered).score);
    assert!(stored.1.is_some());
    let unscored: (Option<i16>,) =
        sqlx::query_as("SELECT score FROM asset_scores WHERE asset_id = $1")
            .bind(unassessed)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(unscored.0, None);

    // An accepted-risk waiver lifts the headline but not the raw score.
    findings::create_waiver(
        &pool,
        project_id,
        &waiver(WaiverScope::Finding(recorded.id), user, at + 3600),
    )
    .await
    .unwrap();
    let waived = findings::recompute_asset_scores(&mut connection, project_id, at)
        .await
        .unwrap();
    let waived_asset = clean_asset(&waived, covered);
    assert_eq!(waived_asset.score, Some(950));
    assert!(waived_asset.raw_score.unwrap() <= 599);

    // Snapshots: one row per project and day, written twice with the same input gives the same row.
    findings::write_score_snapshot(&mut connection, project_id, at, &waived)
        .await
        .unwrap();
    let read = || async {
        sqlx::query_as::<_, (String, Option<i16>, Option<i16>, String, i32, serde_json::Value, serde_json::Value)>(
            "SELECT model_version, score, raw_score, date::text, open_issues, categories, top_penalties
             FROM score_snapshots WHERE project_id = $1",
        )
        .bind(project_id)
        .fetch_all(&pool)
        .await
        .unwrap()
    };
    let first = read().await;
    let again = findings::recompute_asset_scores(&mut connection, project_id, at)
        .await
        .unwrap();
    findings::write_score_snapshot(&mut connection, project_id, at, &again)
        .await
        .unwrap();
    assert_eq!(read().await, first);
    assert_eq!(first.len(), 1);
    assert_eq!(first[0].0, limes_scoring::MODEL_VERSION);
    assert_eq!(first[0].1, Some(950));
    // A later snapshot on another day adds a row.
    findings::write_score_snapshot(&mut connection, project_id, at + 2 * 86_400, &again)
        .await
        .unwrap();
    assert_eq!(read().await.len(), 2);
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn stale_coverage_leaves_the_asset_unassessed(pool: PgPool) {
    let (project_id, user) = project(&pool, "alice").await;
    let host = asset(
        &pool,
        project_id,
        user,
        AssetKind::Hostname,
        "a.example.com",
    )
    .await;
    assess_everything(&pool, project_id, host).await;
    sqlx::query("UPDATE asset_category_coverage SET last_covered_at = now() - interval '31 days'")
        .execute(&pool)
        .await
        .unwrap();
    let mut connection = pool.acquire().await.unwrap();
    let at = now(&pool).await;
    let score = findings::recompute_asset_scores(&mut connection, project_id, at)
        .await
        .unwrap();
    assert_eq!(score.output.assets[0].score, None);
    assert_eq!(score.output.score, None);
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn deleting_a_project_removes_everything_it_owns(pool: PgPool) {
    let (project_id, user) = project(&pool, "alice").await;
    let host = asset(
        &pool,
        project_id,
        user,
        AssetKind::Hostname,
        "a.example.com",
    )
    .await;
    definition(
        &pool,
        "check:tls",
        Source::Check,
        Category::Encryption,
        Severity::High,
    )
    .await;
    let recorded = observe(&pool, project_id, host, "check:tls", "port:443", 1).await;
    let mut connection = pool.acquire().await.unwrap();
    findings::record_sighting(&mut connection, project_id, recorded.id, 1)
        .await
        .unwrap();
    assess_everything(&pool, project_id, host).await;
    let at = now(&pool).await;
    findings::create_waiver(
        &pool,
        project_id,
        &waiver(
            WaiverScope::DefinitionSelectedAssets {
                definition_id: "check:tls".into(),
                asset_ids: vec![host],
            },
            user,
            at + 3600,
        ),
    )
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO finding_cves (project_id, finding_id, cve) VALUES ($1, $2, 'CVE-2024-1234')",
    )
    .bind(project_id)
    .bind(recorded.id)
    .execute(&pool)
    .await
    .unwrap();
    let score = findings::recompute_asset_scores(&mut connection, project_id, at)
        .await
        .unwrap();
    findings::write_score_snapshot(&mut connection, project_id, at, &score)
        .await
        .unwrap();

    sqlx::query("DELETE FROM projects WHERE id = $1")
        .bind(project_id)
        .execute(&pool)
        .await
        .unwrap();
    for table in [
        "findings",
        "finding_sightings",
        "finding_cves",
        "waivers",
        "waiver_assets",
        "asset_category_coverage",
        "asset_scores",
        "score_snapshots",
    ] {
        let count: i64 =
            sqlx::query_scalar(sqlx::AssertSqlSafe(format!("SELECT count(*) FROM {table}")))
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(count, 0, "{table}");
    }
    let definitions: i64 = sqlx::query_scalar("SELECT count(*) FROM finding_definitions")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(definitions, 1, "definitions are global and stay");
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn the_shadow_model_sees_liveness_domains_and_exploit_data(pool: PgPool) {
    let (project_id, user) = project(&pool, "alice").await;
    let root = asset(
        &pool,
        project_id,
        user,
        AssetKind::RootDomain,
        "example.com",
    )
    .await;
    let mut ids = Vec::new();
    for name in ["live", "gone", "service", "never", "old"] {
        let value = format!("{name}.example.com");
        ids.push(asset(&pool, project_id, user, AssetKind::Hostname, &value).await);
    }
    let [live, gone, service, never, old] = ids[..] else {
        unreachable!("five hosts were added")
    };
    let mut connection = pool.acquire().await.unwrap();
    for (id, kind, key, value) in [
        (
            live,
            "dns",
            "addresses",
            json!({"a": ["203.0.113.7"], "aaaa": []}),
        ),
        (
            gone,
            "dns",
            "addresses",
            json!({"a": ["203.0.113.8"], "aaaa": []}),
        ),
        (
            gone,
            "dns",
            "resolution",
            json!({"addresses": [], "cnames": []}),
        ),
        (service, "http", "https:443", json!({"status": 200})),
        (
            never,
            "http",
            "url:abc",
            json!({"url": "https://never.example.com/"}),
        ),
        (
            old,
            "dns",
            "resolution",
            json!({"addresses": ["203.0.113.9"]}),
        ),
    ] {
        assets::record_fact(&mut connection, project_id, id, kind, key, &value, "test")
            .await
            .unwrap();
    }
    sqlx::query(
        "UPDATE asset_facts SET last_seen = now() - interval '31 days' WHERE asset_id = $1",
    )
    .bind(old)
    .execute(&pool)
    .await
    .unwrap();
    definition(
        &pool,
        "cve:CVE-2024-1234",
        Source::Groma,
        Category::Vulnerabilities,
        Severity::High,
    )
    .await;
    let recorded = observe(&pool, project_id, gone, "cve:CVE-2024-1234", "h:22", 1).await;
    sqlx::query(
        "INSERT INTO finding_cves (project_id, finding_id, cve)
         VALUES ($1, $2, 'CVE-2024-1234'), ($1, $2, 'CVE-2024-1235')",
    )
    .bind(project_id)
    .bind(recorded.id)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO cve_intel (cve, epss) VALUES ('CVE-2024-1234', 0.1), ('CVE-2024-1235', 0.02)",
    )
    .execute(&pool)
    .await
    .unwrap();

    let at = now(&pool).await;
    let loaded = findings::load_scoring_input(&mut connection, project_id, at)
        .await
        .unwrap();
    let is_live = |id: i64| {
        let host = loaded.estate.hosts.iter().find(|h| h.id == id as u64);
        host.unwrap().is_live
    };
    assert!(is_live(live) && is_live(service));
    assert!(!is_live(gone), "the newest lookup wins");
    assert!(!is_live(never) && !is_live(old) && !is_live(root));
    assert!(
        loaded
            .estate
            .hosts
            .iter()
            .all(|host| host.domain == Some(root as u64))
    );
    // No category was assessed: v2 has no score, while v3 counts the two live hosts and the finding.
    assert_eq!(limes_scoring::score(&loaded.input).score, None);
    let rating = limes_scoring::v3::project_rating(&loaded.estate);
    assert_eq!(rating.included_hosts, 3);
    // 120 points on the dead name: 950 * (1 - loss / 2^(1/4)).
    assert_eq!(rating.score, Some(700));
}

async fn give_cve(pool: &PgPool, project_id: i64, finding: i64, cve: &str) {
    let mut connection = pool.acquire().await.unwrap();
    findings::record_finding_cve(&mut connection, project_id, finding, cve)
        .await
        .unwrap();
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn every_sort_pages_through_all_findings_once_and_filters_use_the_intelligence(pool: PgPool) {
    let (project_id, user) = project(&pool, "alice").await;
    let host = asset(
        &pool,
        project_id,
        user,
        AssetKind::Hostname,
        "a1.example.com",
    )
    .await;
    definition(
        &pool,
        "nuclei:x",
        Source::Nuclei,
        Category::Vulnerabilities,
        Severity::High,
    )
    .await;
    let mut ids = Vec::new();
    for number in 0..5 {
        let path = format!("https://a1.example.com/{number}");
        ids.push(
            observe(&pool, project_id, host, "nuclei:x", &path, 1)
                .await
                .id,
        );
    }
    // 0: exploited with a low EPSS; 1: a high EPSS; 2: a CVE nothing is known about; 3 and 4: no CVE.
    give_cve(&pool, project_id, ids[0], "CVE-2024-0001").await;
    give_cve(&pool, project_id, ids[1], "CVE-2024-0002").await;
    give_cve(&pool, project_id, ids[2], "CVE-2024-0003").await;
    sqlx::query(
        "INSERT INTO cve_intel (cve, cvss, epss, kev)
         VALUES ('CVE-2024-0001', 5.0, 0.01, true), ('CVE-2024-0002', 9.8, 0.9, false)",
    )
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query("UPDATE findings SET first_seen = now() - interval '40 days' WHERE id = $1")
        .bind(ids[4])
        .execute(&pool)
        .await
        .unwrap();

    for (sort, first) in [
        (FindingSort::Severity, ids[0]),
        (FindingSort::Exploitation, ids[0]),
        (FindingSort::Cvss, ids[1]),
        (FindingSort::Newest, ids[3]),
        (FindingSort::Oldest, ids[4]),
        (FindingSort::LastSeen, ids[4]),
    ] {
        let mut seen = Vec::new();
        let mut after = None;
        loop {
            let page = findings::list_findings_sorted(
                &pool,
                project_id,
                &FindingFilter::default(),
                sort,
                after,
                2,
            )
            .await
            .unwrap();
            let Some(last) = page.last() else { break };
            after = Some(last.sort_cursor());
            seen.extend(page.iter().map(|row| row.id));
        }
        assert_eq!(seen[0], first, "{sort:?}: {seen:?}");
        seen.sort_unstable();
        assert_eq!(seen, ids, "{sort:?} shows every finding exactly once");
    }

    let base = FindingFilter::default;
    for (filter, expected) in [
        (
            FindingFilter {
                kev_only: true,
                ..base()
            },
            vec![ids[0]],
        ),
        (
            FindingFilter {
                min_epss: Some(0.1),
                ..base()
            },
            vec![ids[1]],
        ),
        (
            FindingFilter {
                has_cve: true,
                ..base()
            },
            ids[..3].to_vec(),
        ),
        (
            FindingFilter {
                cve: Some("CVE-2024-0003".to_owned()),
                ..base()
            },
            vec![ids[2]],
        ),
        (
            FindingFilter {
                text: Some("cve-2024-0002".to_owned()),
                ..base()
            },
            vec![ids[1]],
        ),
        (
            FindingFilter {
                first_seen_within_days: Some(30),
                ..base()
            },
            ids[..4].to_vec(),
        ),
        (
            FindingFilter {
                older_than_days: Some(30),
                ..base()
            },
            vec![ids[4]],
        ),
        (
            FindingFilter {
                source: Some(Source::Vigil),
                ..base()
            },
            vec![],
        ),
        (
            FindingFilter {
                asset_contains: Some("A1.EX".to_owned()),
                ..base()
            },
            ids.clone(),
        ),
        // The wildcards of LIKE are plain text.
        (
            FindingFilter {
                asset_contains: Some("a_.ex".to_owned()),
                ..base()
            },
            vec![],
        ),
    ] {
        let mut found: Vec<i64> = list(&pool, project_id, &filter)
            .await
            .iter()
            .map(|row| row.id)
            .collect();
        found.sort_unstable();
        assert_eq!(found, expected, "{filter:?}");
    }
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn a_bulk_waiver_is_all_or_nothing_and_never_leaves_its_project(pool: PgPool) {
    let (alice, user) = project(&pool, "alice").await;
    let (bob, bob_user) = project(&pool, "bob").await;
    definition(
        &pool,
        "vigil:git",
        Source::Vigil,
        Category::Leakage,
        Severity::High,
    )
    .await;
    let host = asset(&pool, alice, user, AssetKind::Hostname, "a.example.com").await;
    let other = asset(&pool, bob, bob_user, AssetKind::Hostname, "b.example.com").await;
    let one = observe(
        &pool,
        alice,
        host,
        "vigil:git",
        "https://a.example.com/1",
        1,
    )
    .await
    .id;
    let two = observe(
        &pool,
        alice,
        host,
        "vigil:git",
        "https://a.example.com/2",
        1,
    )
    .await
    .id;
    let foreign = observe(&pool, bob, other, "vigil:git", "https://b.example.com/", 1)
        .await
        .id;
    let later = now(&pool).await + 86_400;
    let decide = async |finding_ids: &[i64], justification: &str, expires_at: i64| {
        findings::waive_findings(
            &pool,
            alice,
            &BulkWaiver {
                kind: WaiverKind::AcceptedRisk,
                finding_ids,
                justification,
                actor_id: user,
                expires_at,
            },
        )
        .await
    };
    let stored = async || -> (i64, i64, i64) {
        sqlx::query_as(
            "SELECT (SELECT count(*) FROM waivers),
                    (SELECT count(*) FROM audit_events WHERE action = 'finding_waived'),
                    (SELECT count(*) FROM change_events WHERE kind = 'finding.waived')",
        )
        .fetch_one(&pool)
        .await
        .unwrap()
    };

    for (ids, why, expires) in [
        (vec![one, foreign], "tracked", later),
        (vec![], "tracked", later),
        (vec![one], "  ", later),
        (vec![one], "tracked", later - 2 * 86_400),
    ] {
        assert!(
            matches!(decide(&ids, why, expires).await, Err(DbError::Invalid)),
            "{ids:?} {why} {expires}"
        );
    }
    assert_eq!(stored().await, (0, 0, 0));

    assert_eq!(
        decide(&[one, one], "tracked", later).await.unwrap(),
        BulkOutcome::Waived(1)
    );
    // One of the two is covered already, so the other is left alone too; the rollback this causes must not have
    // left behind a timeline event for either finding.
    assert_eq!(
        decide(&[one, two], "tracked", later).await.unwrap(),
        BulkOutcome::NotOpen(1)
    );
    assert_eq!(stored().await, (1, 1, 1));
    assert_eq!(
        findings::finding_timeline(&pool, alice, one)
            .await
            .unwrap()
            .into_iter()
            .map(|event| event.kind)
            .collect::<Vec<_>>(),
        vec!["finding.new", "finding.waived"],
        "only the successful decision wrote a timeline event, once"
    );
    assert!(
        findings::finding_timeline(&pool, alice, two)
            .await
            .unwrap()
            .into_iter()
            .all(|event| event.kind != "finding.waived"),
        "the finding left alone by the rollback got no event either"
    );
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn category_and_severity_counts_have_the_same_total(pool: PgPool) {
    let (project_id, user) = project(&pool, "alpha").await;
    let host = asset(
        &pool,
        project_id,
        user,
        AssetKind::Hostname,
        "a.example.com",
    )
    .await;
    for (id, category) in [
        ("cve:CVE-2023-44487", Category::Vulnerabilities),
        ("tls.expired_cert", Category::Encryption),
    ] {
        definition(&pool, id, Source::Check, category, Severity::High).await;
    }
    // Two ports of one host are two findings in the list, so they are two here.
    observe(&pool, project_id, host, "cve:CVE-2023-44487", "a:443", 1).await;
    observe(&pool, project_id, host, "cve:CVE-2023-44487", "a:8443", 1).await;
    observe(&pool, project_id, host, "tls.expired_cert", "tcp:443", 1).await;
    let mut counts = findings::category_counts(&pool, project_id).await.unwrap();
    counts.sort();
    assert_eq!(
        counts,
        [
            ("encryption".to_owned(), 1),
            ("vulnerabilities".to_owned(), 2)
        ]
    );
    let by_severity = findings::severity_counts(&pool, project_id).await.unwrap();
    assert_eq!(by_severity.iter().sum::<i64>(), 3);
}

/// Migration 0180 on data of an older version: the copy of a certificate on a plain http port goes, the rest stays.
#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn the_certificate_cleanup_removes_only_copies_on_plain_http_ports(pool: PgPool) {
    let (project_id, user) = project(&pool, "alpha").await;
    let host = asset(
        &pool,
        project_id,
        user,
        AssetKind::Hostname,
        "a.example.com",
    )
    .await;
    let noted = asset(
        &pool,
        project_id,
        user,
        AssetKind::Hostname,
        "b.example.com",
    )
    .await;
    definition(
        &pool,
        "tls.expired_cert",
        Source::Check,
        Category::Encryption,
        Severity::High,
    )
    .await;
    let mut connection = pool.acquire().await.unwrap();
    for asset_id in [host, noted] {
        // 8443 has a certificate and no web fact: nothing says it is a copy.
        for (kind, key) in [
            ("http", "http:80"),
            ("http", "https:443"),
            ("tls", "80"),
            ("tls", "443"),
            ("tls", "8443"),
        ] {
            assets::record_fact(
                &mut connection,
                project_id,
                asset_id,
                kind,
                key,
                &json!({}),
                "test",
            )
            .await
            .unwrap();
        }
    }
    drop(connection);
    let definition_id = "tls.expired_cert";
    let kept = observe(&pool, project_id, host, definition_id, "tcp:443", 1).await;
    observe(&pool, project_id, host, definition_id, "tcp:80", 1).await;
    let discussed = observe(&pool, project_id, noted, definition_id, "tcp:80", 1).await;
    sqlx::query(
        "INSERT INTO notes (project_id, finding_id, author_id, body) VALUES ($1, $2, $3, 'seen')",
    )
    .bind(project_id)
    .bind(discussed.id)
    .bind(user)
    .execute(&pool)
    .await
    .unwrap();

    let mut transaction = pool.begin().await.unwrap();
    sqlx::raw_sql(include_str!(
        "../migrations/0180_plain_http_certificates.sql"
    ))
    .execute(&mut *transaction)
    .await
    .unwrap();
    transaction.commit().await.unwrap();

    let keys: Vec<String> = sqlx::query_scalar(
        "SELECT key FROM asset_facts WHERE asset_id = $1 AND kind = 'tls' ORDER BY key",
    )
    .bind(host)
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(keys, ["443", "8443"]);
    let left: Vec<(i64, String)> = sqlx::query_as("SELECT id, status FROM findings ORDER BY id")
        .fetch_all(&pool)
        .await
        .unwrap();
    assert_eq!(
        left,
        [
            (kept.id, "open".to_owned()),
            (discussed.id, "fixed".to_owned())
        ]
    );
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn an_asset_knows_its_score_its_findings_and_what_a_fix_gives(pool: PgPool) {
    let (project_id, user) = project(&pool, "alice").await;
    let (other_project, _) = project(&pool, "bob").await;
    let host = |value: &'static str| asset(&pool, project_id, user, AssetKind::Hostname, value);
    let (bad, good, unchecked) = (
        host("a.example.com").await,
        host("b.example.com").await,
        host("c.example.com").await,
    );
    let network = Category::Network;
    definition(
        &pool,
        "check:port",
        Source::Check,
        network,
        Severity::Medium,
    )
    .await;
    for port in ["port:1", "port:2"] {
        observe(&pool, project_id, bad, "check:port", port, 1).await;
    }
    for id in [bad, good] {
        assess_everything(&pool, project_id, id).await;
    }
    let mut connection = pool.acquire().await.unwrap();
    let at = now(&pool).await;
    findings::recompute_asset_scores(&mut connection, project_id, at)
        .await
        .unwrap();

    let rating = overview::asset_rating(&pool, project_id, bad)
        .await
        .unwrap()
        .expect("a rated asset");
    let (score, fixed) = (rating.score.unwrap(), rating.score_if_all_fixed.unwrap());
    assert!(score < fixed && fixed == 950, "{score} {fixed}");
    assert_eq!(rating.fixes["check:port"].assets, u32::from(fixed - score));
    let clean = overview::asset_rating(&pool, project_id, good)
        .await
        .unwrap();
    assert!(clean.unwrap().fixes.is_empty());
    let unknown = overview::asset_rating(&pool, project_id, unchecked).await;
    assert_eq!(unknown.unwrap().unwrap().score, None);
    let foreign = overview::asset_rating(&pool, other_project, bad).await;
    assert!(foreign.unwrap().is_none());

    let risks = dashboard::asset_risks(&pool, project_id, &[bad, good, unchecked])
        .await
        .unwrap();
    let of = |id: i64| risks.iter().find(|risk| risk.asset_id == id).unwrap();
    assert_eq!(of(bad).open_findings, 2);
    assert_eq!(of(bad).score, i16::try_from(score).ok());
    assert!(of(bad).worst_severity.is_some());
    assert_eq!((of(good).open_findings, of(good).worst_severity), (0, None));
    assert_eq!(of(unchecked).score, None);
    let foreign = dashboard::asset_risks(&pool, other_project, &[bad]).await;
    assert!(foreign.unwrap().is_empty());

    let counts = findings::asset_severity_counts(&pool, project_id, bad)
        .await
        .unwrap();
    assert_eq!(counts.iter().sum::<i64>(), 2);
    let filter = FindingFilter::default();
    for (project, count) in [(project_id, 2), (other_project, 0)] {
        let counted = findings::count_findings(&pool, project, &filter).await;
        assert_eq!(counted.unwrap(), count);
    }

    let cards = dashboard::project_summaries(&pool, &[project_id, other_project])
        .await
        .unwrap();
    let card = cards
        .iter()
        .find(|card| card.project_id == project_id)
        .unwrap();
    assert_eq!((card.assets, card.urgent_findings), (3, 2));
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn claiming_a_fix_never_changes_status_and_only_a_recheck_does(pool: PgPool) {
    let (project_id, user) = project(&pool, "alice").await;
    let host = asset(
        &pool,
        project_id,
        user,
        AssetKind::Hostname,
        "a.example.com",
    )
    .await;
    definition(
        &pool,
        "vigil:git",
        Source::Vigil,
        Category::Leakage,
        Severity::High,
    )
    .await;
    let first = observe(
        &pool,
        project_id,
        host,
        "vigil:git",
        "https://a.example.com/.git",
        1,
    )
    .await;

    assert_eq!(
        findings::claim_fix(&pool, project_id, first.id, user, "patched and redeployed")
            .await
            .unwrap(),
        findings::ClaimOutcome::Recorded
    );
    // The claim alone never flips the finding's status.
    assert_eq!(status_of(&pool, first.id).await.0, "open");
    let claims = findings::list_claims(&pool, project_id, first.id)
        .await
        .unwrap();
    assert_eq!(claims.len(), 1);
    assert_eq!(claims[0].body, "patched and redeployed");
    assert_eq!(
        findings::finding_timeline(&pool, project_id, first.id)
            .await
            .unwrap()
            .into_iter()
            .map(|event| event.kind)
            .collect::<Vec<_>>(),
        vec!["finding.new", "finding.fix_claimed"],
        "the claim is on the timeline, but closed nothing"
    );

    // Only a re-check (the same mark_fixed_if_covered a scan's own pipeline calls) can prove the claim.
    assert_eq!(
        close(&pool, project_id, host, &[Source::Vigil], 2, &[]).await,
        1
    );
    assert_eq!(status_of(&pool, first.id).await.0, "fixed");

    // A finding that is not open or regressed cannot be claimed fixed again.
    assert_eq!(
        findings::claim_fix(&pool, project_id, first.id, user, "already fixed")
            .await
            .unwrap(),
        findings::ClaimOutcome::NotOpen
    );
    assert_eq!(
        findings::claim_fix(&pool, project_id, 999_999_999, user, "no such finding")
            .await
            .unwrap(),
        findings::ClaimOutcome::NotFound
    );
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn recheck_target_resolves_to_the_owned_root_or_nothing(pool: PgPool) {
    let (project_id, user) = project(&pool, "alice").await;
    let root: i64 = sqlx::query_scalar(
        "INSERT INTO assets (project_id, kind, value, scope_tier, added_by)
         VALUES ($1, 'root_domain', 'example.com', 'owned_root', $2) RETURNING id",
    )
    .bind(project_id)
    .bind(user)
    .fetch_one(&pool)
    .await
    .unwrap();
    // No parent_id set: recheck_target falls back to a suffix match against the owned root.
    let host = asset(
        &pool,
        project_id,
        user,
        AssetKind::Hostname,
        "a.example.com",
    )
    .await;
    let candidate: i64 = sqlx::query_scalar(
        "INSERT INTO assets (project_id, kind, value, scope_tier, added_by)
         VALUES ($1, 'hostname', 'other.net', 'candidate', $2) RETURNING id",
    )
    .bind(project_id)
    .bind(user)
    .fetch_one(&pool)
    .await
    .unwrap();

    assert_eq!(
        findings::recheck_target(&pool, project_id, root)
            .await
            .unwrap(),
        Some(root)
    );
    assert_eq!(
        findings::recheck_target(&pool, project_id, host)
            .await
            .unwrap(),
        Some(root)
    );
    assert_eq!(
        findings::recheck_target(&pool, project_id, candidate)
            .await
            .unwrap(),
        None,
        "a candidate is not in scope for an active scan"
    );
}
