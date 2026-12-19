//! Golden tests for the five MVP combination rules: positive, negative and cross-project isolation.

mod support;

use serde_json::json;
use sqlx::PgPool;
use support::{Scene, dangling_facts};

const ADMIN_KEV: &str = "combo.exposed_admin_kev_no_waf";
const TAKEOVER: &str = "combo.dangling_takeover";
const CERT_LOGIN: &str = "combo.expired_cert_login";
const BUCKET: &str = "combo.public_bucket_linked";
const DB_EXPLOIT: &str = "combo.exposed_db_exploitable";
const CRITICAL: i16 = 4;
const HIGH: i16 = 3;

async fn admin_kev_scene(scene: &Scene, host: &str) -> i64 {
    let asset = scene.host(host).await;
    scene
        .finding(asset, "web.admin_panel", &["admin_panel"], json!({}))
        .await;
    let vulnerable = scene.finding(asset, "vuln.kev", &[], json!({})).await;
    scene.cve(vulnerable, "CVE-2024-0001", true, 0.9).await;
    asset
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn admin_panel_with_kev_and_no_waf_is_critical(pool: PgPool) {
    let scene = Scene::new(pool, "alice").await;
    let asset = admin_kev_scene(&scene, "admin.example.com").await;
    let stats = scene.derive_and_evaluate(&[asset]).await;
    assert_eq!(stats.matched, 1);
    assert_eq!(
        scene.combination(asset, ADMIN_KEV).await,
        Some(("open".into(), CRITICAL))
    );
    let (nodes, _edges, contributing) = scene.attack_path(asset, ADMIN_KEV).await.unwrap();
    assert_eq!(contributing.len(), 2);
    assert!(!nodes.is_empty());
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn a_waf_in_front_or_a_missing_constituent_prevents_the_match(pool: PgPool) {
    let scene = Scene::new(pool, "alice").await;
    let fronted = admin_kev_scene(&scene, "fronted.example.com").await;
    scene
        .fact(
            fronted,
            "http",
            "https:443",
            json!({ "status": 200, "technologies": ["Cloudflare"] }),
        )
        .await;
    let no_kev = scene.host("plain.example.com").await;
    scene
        .finding(no_kev, "web.admin_panel", &["admin_panel"], json!({}))
        .await;
    let not_exploited = scene.finding(no_kev, "vuln.old", &[], json!({})).await;
    scene.cve(not_exploited, "CVE-2020-0002", false, 0.9).await;
    scene.derive_and_evaluate(&[fronted, no_kev]).await;
    assert_eq!(scene.combination(fronted, ADMIN_KEV).await, None);
    assert_eq!(scene.combination(no_kev, ADMIN_KEV).await, None);
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn a_cdn_alone_also_counts_as_fronting(pool: PgPool) {
    let scene = Scene::new(pool, "alice").await;
    let asset = admin_kev_scene(&scene, "cdn.example.com").await;
    scene
        .fact(asset, "cdn", "fastly", json!({ "name": "Fastly" }))
        .await;
    scene.derive_and_evaluate(&[asset]).await;
    assert_eq!(scene.combination(asset, ADMIN_KEV).await, None);
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn a_combination_never_crosses_projects(pool: PgPool) {
    let first = Scene::new(pool, "alice").await;
    let second = first.sibling("bob").await;
    let theirs = admin_kev_scene(&first, "admin.example.com").await;
    let ours = second.host("admin.example.com").await;
    second
        .finding(ours, "web.admin_panel", &["admin_panel"], json!({}))
        .await;
    // The second project has the panel but no KEV finding: the first project's KEV finding must not leak in.
    second.derive_and_evaluate(&[ours]).await;
    first.derive_and_evaluate(&[theirs]).await;
    assert_eq!(second.combination(ours, ADMIN_KEV).await, None);
    assert!(first.combination(theirs, ADMIN_KEV).await.is_some());
    // Naming the other project's asset id evaluates nothing and writes nothing.
    let stats = limes_graph::evaluate_combinations(&second.pool, second.project, &[theirs])
        .await
        .unwrap();
    assert_eq!(stats.anchors, 0);
    let on_theirs: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM findings WHERE asset_id = $1 AND definition_id = $2",
    )
    .bind(theirs)
    .bind(ADMIN_KEV)
    .fetch_one(&first.pool)
    .await
    .unwrap();
    assert_eq!(on_theirs, 1);
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn a_dangling_cname_to_a_claimable_provider_is_a_takeover(pool: PgPool) {
    let scene = Scene::new(pool, "alice").await;
    let asset = scene.host("blog.example.com").await;
    scene
        .fact(asset, "dns", "resolution", dangling_facts())
        .await;
    scene
        .finding(
            asset,
            "dns.takeover_candidate",
            &["dangling_dns", "takeover_capable"],
            json!({}),
        )
        .await;
    scene.derive_and_evaluate(&[asset]).await;
    assert_eq!(
        scene.combination(asset, TAKEOVER).await,
        Some(("open".into(), CRITICAL))
    );
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn a_dangling_cname_to_an_ordinary_target_or_without_a_finding_is_not(pool: PgPool) {
    let scene = Scene::new(pool, "alice").await;
    let ordinary = scene.host("old.example.com").await;
    scene
        .fact(
            ordinary,
            "dns",
            "resolution",
            json!({ "cnames": ["legacy.example.net"] }),
        )
        .await;
    scene
        .finding(ordinary, "dns.dangling_cname", &["dangling_dns"], json!({}))
        .await;
    let no_finding = scene.host("fine.example.com").await;
    scene
        .fact(no_finding, "dns", "resolution", dangling_facts())
        .await;
    scene.derive_and_evaluate(&[ordinary, no_finding]).await;
    assert_eq!(scene.combination(ordinary, TAKEOVER).await, None);
    assert_eq!(scene.combination(no_finding, TAKEOVER).await, None);
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn takeover_matching_is_isolated_per_project(pool: PgPool) {
    let first = Scene::new(pool, "alice").await;
    let second = first.sibling("bob").await;
    let theirs = first.host("blog.example.com").await;
    first
        .fact(theirs, "dns", "resolution", dangling_facts())
        .await;
    let ours = second.host("blog.example.com").await;
    second
        .fact(ours, "dns", "resolution", dangling_facts())
        .await;
    first
        .finding(
            theirs,
            "dns.takeover_candidate",
            &["dangling_dns"],
            json!({}),
        )
        .await;
    first.derive_and_evaluate(&[theirs]).await;
    second.derive_and_evaluate(&[ours]).await;
    assert!(first.combination(theirs, TAKEOVER).await.is_some());
    assert_eq!(second.combination(ours, TAKEOVER).await, None);
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn an_invalid_certificate_and_login_on_a_crown_jewel_is_high(pool: PgPool) {
    let scene = Scene::new(pool, "alice").await;
    let asset = scene.host("login.example.com").await;
    sqlx::query("UPDATE assets SET cadence_tier = 'crown_jewel' WHERE id = $1")
        .bind(asset)
        .execute(&scene.pool)
        .await
        .unwrap();
    scene
        .finding(asset, "tls.expired_cert", &["invalid_cert"], json!({}))
        .await;
    scene
        .finding(asset, "web.login", &["login_surface"], json!({}))
        .await;
    scene.derive_and_evaluate(&[asset]).await;
    assert_eq!(
        scene.combination(asset, CERT_LOGIN).await,
        Some(("open".into(), HIGH))
    );
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn a_standard_host_or_a_valid_certificate_is_not_a_cert_login_combination(pool: PgPool) {
    let scene = Scene::new(pool, "alice").await;
    let standard = scene.host("standard.example.com").await;
    scene
        .finding(standard, "tls.expired_cert", &["invalid_cert"], json!({}))
        .await;
    scene
        .finding(standard, "web.login", &["login_surface"], json!({}))
        .await;
    let valid = scene.host("valid.example.com").await;
    sqlx::query("UPDATE assets SET cadence_tier = 'crown_jewel' WHERE id = $1")
        .bind(valid)
        .execute(&scene.pool)
        .await
        .unwrap();
    scene
        .finding(valid, "web.login", &["login_surface"], json!({}))
        .await;
    scene.derive_and_evaluate(&[standard, valid]).await;
    assert_eq!(scene.combination(standard, CERT_LOGIN).await, None);
    assert_eq!(scene.combination(valid, CERT_LOGIN).await, None);
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn cert_login_is_isolated_per_project(pool: PgPool) {
    let first = Scene::new(pool, "alice").await;
    let second = first.sibling("bob").await;
    let theirs = first.host("login.example.com").await;
    sqlx::query("UPDATE assets SET cadence_tier = 'crown_jewel' WHERE id = $1")
        .bind(theirs)
        .execute(&first.pool)
        .await
        .unwrap();
    first
        .finding(theirs, "tls.expired_cert", &["invalid_cert"], json!({}))
        .await;
    first
        .finding(theirs, "web.login", &["login_surface"], json!({}))
        .await;
    let ours = second.host("login.example.com").await;
    sqlx::query("UPDATE assets SET cadence_tier = 'crown_jewel' WHERE id = $1")
        .bind(ours)
        .execute(&second.pool)
        .await
        .unwrap();
    second
        .finding(ours, "web.login", &["login_surface"], json!({}))
        .await;
    first.derive_and_evaluate(&[theirs]).await;
    second.derive_and_evaluate(&[ours]).await;
    assert!(first.combination(theirs, CERT_LOGIN).await.is_some());
    assert_eq!(second.combination(ours, CERT_LOGIN).await, None);
}

async fn bucket_scene(scene: &Scene, access: &str) -> (i64, i64) {
    let host = scene.host("www.example.com").await;
    let bucket = scene.bucket("assets-example").await;
    scene
        .finding(
            bucket,
            "cloud.public_bucket",
            &["public_bucket"],
            json!({ "access": access }),
        )
        .await;
    scene.edge(host, bucket, "references_backend").await;
    (host, bucket)
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn a_linked_public_bucket_is_high_for_read_and_critical_for_write(pool: PgPool) {
    let scene = Scene::new(pool, "alice").await;
    let (host, _) = bucket_scene(&scene, "read").await;
    scene.derive_and_evaluate(&[host]).await;
    assert_eq!(
        scene.combination(host, BUCKET).await,
        Some(("open".into(), HIGH))
    );

    let writable = Scene::new(scene.pool.clone(), "bob").await;
    let (write_host, _) = bucket_scene(&writable, "write").await;
    writable.derive_and_evaluate(&[write_host]).await;
    assert_eq!(
        writable.combination(write_host, BUCKET).await,
        Some(("open".into(), CRITICAL))
    );
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn an_unlinked_ended_or_inactive_host_is_not_a_bucket_combination(pool: PgPool) {
    let scene = Scene::new(pool, "alice").await;
    let unlinked = scene.host("unlinked.example.com").await;
    let (linked, _) = bucket_scene(&scene, "read").await;
    let ended = scene.host("ended.example.com").await;
    let bucket = scene.bucket("other-bucket").await;
    scene
        .finding(bucket, "cloud.public_bucket", &["public_bucket"], json!({}))
        .await;
    let edge = scene.edge(ended, bucket, "references_backend").await;
    sqlx::query("UPDATE graph_edges SET state = 'ended', ended_at = now() WHERE id = $1")
        .bind(edge)
        .execute(&scene.pool)
        .await
        .unwrap();
    sqlx::query("UPDATE assets SET state = 'missing' WHERE id = $1")
        .bind(linked)
        .execute(&scene.pool)
        .await
        .unwrap();
    scene.derive_and_evaluate(&[unlinked, linked, ended]).await;
    for asset in [unlinked, linked, ended] {
        assert_eq!(scene.combination(asset, BUCKET).await, None);
    }
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn a_bucket_linked_in_another_project_does_not_count(pool: PgPool) {
    let first = Scene::new(pool, "alice").await;
    let second = first.sibling("bob").await;
    let (_, _) = bucket_scene(&first, "read").await;
    let ours = second.host("www.example.com").await;
    second.bucket("assets-example").await;
    second.derive_and_evaluate(&[ours]).await;
    assert_eq!(second.combination(ours, BUCKET).await, None);
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn an_exposed_database_with_an_exploitable_cve_is_critical(pool: PgPool) {
    let scene = Scene::new(pool, "alice").await;
    let kev = scene.host("db1.example.com").await;
    scene
        .finding(
            kev,
            "network.exposed_postgres",
            &["database_service"],
            json!({}),
        )
        .await;
    let by_kev = scene.finding(kev, "vuln.pg", &[], json!({})).await;
    scene.cve(by_kev, "CVE-2024-1111", true, 0.0).await;
    let epss = scene.host("db2.example.com").await;
    scene
        .finding(
            epss,
            "network.exposed_rdp",
            &["management_service"],
            json!({}),
        )
        .await;
    let by_epss = scene.finding(epss, "vuln.rdp", &[], json!({})).await;
    scene.cve(by_epss, "CVE-2024-2222", false, 0.25).await;
    scene.derive_and_evaluate(&[kev, epss]).await;
    assert_eq!(
        scene.combination(kev, DB_EXPLOIT).await,
        Some(("open".into(), CRITICAL))
    );
    assert_eq!(
        scene.combination(epss, DB_EXPLOIT).await,
        Some(("open".into(), CRITICAL))
    );
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn a_low_epss_non_kev_cve_or_a_closed_service_is_not_an_exploitable_database(pool: PgPool) {
    let scene = Scene::new(pool, "alice").await;
    let low = scene.host("low.example.com").await;
    scene
        .finding(
            low,
            "network.exposed_mysql",
            &["database_service"],
            json!({}),
        )
        .await;
    let weak = scene.finding(low, "vuln.mysql", &[], json!({})).await;
    scene.cve(weak, "CVE-2023-3333", false, 0.05).await;
    let no_service = scene.host("none.example.com").await;
    let hot = scene
        .finding(no_service, "vuln.other", &[], json!({}))
        .await;
    scene.cve(hot, "CVE-2023-4444", true, 0.9).await;
    scene.derive_and_evaluate(&[low, no_service]).await;
    assert_eq!(scene.combination(low, DB_EXPLOIT).await, None);
    assert_eq!(scene.combination(no_service, DB_EXPLOIT).await, None);
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn database_matching_is_isolated_per_project(pool: PgPool) {
    let first = Scene::new(pool, "alice").await;
    let second = first.sibling("bob").await;
    let theirs = first.host("db.example.com").await;
    first
        .finding(
            theirs,
            "network.exposed_redis",
            &["database_service"],
            json!({}),
        )
        .await;
    let their_cve = first.finding(theirs, "vuln.redis", &[], json!({})).await;
    first.cve(their_cve, "CVE-2022-5555", true, 0.9).await;
    let ours = second.host("db.example.com").await;
    second
        .finding(
            ours,
            "network.exposed_redis",
            &["database_service"],
            json!({}),
        )
        .await;
    first.derive_and_evaluate(&[theirs]).await;
    second.derive_and_evaluate(&[ours]).await;
    assert!(first.combination(theirs, DB_EXPLOIT).await.is_some());
    assert_eq!(second.combination(ours, DB_EXPLOIT).await, None);
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn a_combination_is_fixed_only_when_a_constituent_is_gone_and_regresses_when_it_returns(
    pool: PgPool,
) {
    let scene = Scene::new(pool, "alice").await;
    let asset = scene.host("db.example.com").await;
    scene
        .finding(
            asset,
            "network.exposed_redis",
            &["database_service"],
            json!({}),
        )
        .await;
    let vulnerable = scene.finding(asset, "vuln.redis", &[], json!({})).await;
    scene.cve(vulnerable, "CVE-2022-6666", true, 0.9).await;
    scene.derive_and_evaluate(&[asset]).await;
    assert_eq!(
        scene.combination(asset, DB_EXPLOIT).await.unwrap().0,
        "open"
    );

    // Re-evaluating with nothing changed keeps it open.
    scene.derive_and_evaluate(&[asset]).await;
    assert_eq!(
        scene.combination(asset, DB_EXPLOIT).await.unwrap().0,
        "open"
    );

    sqlx::query("UPDATE findings SET status = 'fixed' WHERE id = $1")
        .bind(vulnerable)
        .execute(&scene.pool)
        .await
        .unwrap();
    scene.derive_and_evaluate(&[asset]).await;
    assert_eq!(
        scene.combination(asset, DB_EXPLOIT).await.unwrap().0,
        "fixed"
    );

    sqlx::query("UPDATE findings SET status = 'open' WHERE id = $1")
        .bind(vulnerable)
        .execute(&scene.pool)
        .await
        .unwrap();
    scene.derive_and_evaluate(&[asset]).await;
    assert_eq!(
        scene.combination(asset, DB_EXPLOIT).await.unwrap().0,
        "regressed"
    );
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn a_false_positive_waiver_removes_a_constituent_but_accepted_risk_does_not(pool: PgPool) {
    use limes_core::finding::WaiverKind;
    use limes_db::findings::{NewWaiver, WaiverScope, create_waiver};
    let scene = Scene::new(pool, "alice").await;
    let asset = scene.host("db.example.com").await;
    let exposed = scene
        .finding(
            asset,
            "network.exposed_redis",
            &["database_service"],
            json!({}),
        )
        .await;
    let vulnerable = scene.finding(asset, "vuln.redis", &[], json!({})).await;
    scene.cve(vulnerable, "CVE-2022-7777", true, 0.9).await;
    let waive = |kind, finding| NewWaiver {
        kind,
        scope: WaiverScope::Finding(finding),
        justification: "reviewed",
        actor_id: scene.user,
        expires_at: 4_102_444_800,
    };
    create_waiver(
        &scene.pool,
        scene.project,
        &waive(WaiverKind::AcceptedRisk, exposed),
    )
    .await
    .unwrap();
    scene.derive_and_evaluate(&[asset]).await;
    assert_eq!(
        scene.combination(asset, DB_EXPLOIT).await.unwrap().0,
        "open"
    );
    create_waiver(
        &scene.pool,
        scene.project,
        &waive(WaiverKind::FalsePositive, vulnerable),
    )
    .await
    .unwrap();
    scene.derive_and_evaluate(&[asset]).await;
    assert_eq!(
        scene.combination(asset, DB_EXPLOIT).await.unwrap().0,
        "fixed"
    );
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn combination_definitions_are_seeded_unscored_from_the_graph_source(pool: PgPool) {
    let scene = Scene::new(pool, "alice").await;
    let asset = scene.host("x.example.com").await;
    scene.derive_and_evaluate(&[asset]).await;
    let rows: Vec<(String, String, bool)> = sqlx::query_as(
        "SELECT id, source, scored FROM finding_definitions WHERE id LIKE 'combo.%' ORDER BY id",
    )
    .fetch_all(&scene.pool)
    .await
    .unwrap();
    assert_eq!(rows.len(), 5);
    assert!(
        rows.iter()
            .all(|(_, source, scored)| source == "graph" && !scored)
    );
}

async fn tag_host(scene: &Scene, asset: i64, name: &str) {
    let tag = limes_db::tags::create(&scene.pool, scene.project, name, Some(scene.user))
        .await
        .unwrap()
        .tag;
    limes_db::tags::assign(&scene.pool, scene.project, asset, tag.id, Some(scene.user))
        .await
        .unwrap();
}

async fn broken_login(scene: &Scene, host: &str) -> i64 {
    let asset = scene.host(host).await;
    scene
        .finding(asset, "tls.expired_cert", &["invalid_cert"], json!({}))
        .await;
    scene
        .finding(asset, "web.login", &["login_surface"], json!({}))
        .await;
    asset
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn a_production_or_crown_jewel_tag_makes_a_host_critical_for_the_cert_login_rule(
    pool: PgPool,
) {
    let scene = Scene::new(pool, "alice").await;
    let production = broken_login(&scene, "prod.example.com").await;
    let jewel = broken_login(&scene, "jewel.example.com").await;
    let other = broken_login(&scene, "other.example.com").await;
    let untagged = broken_login(&scene, "plain.example.com").await;
    tag_host(&scene, production, "production").await;
    tag_host(&scene, jewel, "crown-jewel").await;
    tag_host(&scene, other, "staging").await;
    scene
        .derive_and_evaluate(&[production, jewel, other, untagged])
        .await;
    assert_eq!(
        scene.combination(production, CERT_LOGIN).await,
        Some(("open".into(), HIGH))
    );
    assert_eq!(
        scene.combination(jewel, CERT_LOGIN).await,
        Some(("open".into(), HIGH))
    );
    assert_eq!(scene.combination(other, CERT_LOGIN).await, None);
    assert_eq!(scene.combination(untagged, CERT_LOGIN).await, None);
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn removing_the_tag_closes_the_combination_and_a_tag_of_another_project_never_counts(
    pool: PgPool,
) {
    let first = Scene::new(pool, "alice").await;
    let second = first.sibling("bob").await;
    let mine = broken_login(&first, "login.example.com").await;
    let theirs = broken_login(&second, "login.example.com").await;
    tag_host(&first, mine, "production").await;
    first.derive_and_evaluate(&[mine]).await;
    second.derive_and_evaluate(&[theirs]).await;
    assert!(first.combination(mine, CERT_LOGIN).await.is_some());
    assert_eq!(second.combination(theirs, CERT_LOGIN).await, None);

    sqlx::query("DELETE FROM asset_tags WHERE asset_id = $1")
        .bind(mine)
        .execute(&first.pool)
        .await
        .unwrap();
    first.derive_and_evaluate(&[mine]).await;
    assert_eq!(
        first.combination(mine, CERT_LOGIN).await,
        Some(("fixed".into(), HIGH))
    );
}
