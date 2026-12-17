//! Edge derivation, graph scoping (plan section 7 item 26), blast radius and the evaluation job.

mod support;

use limes_graph::{EdgeKind, blast_radius, derive_edges};
use limes_jobs::{ClaimOptions, Queue};
use serde_json::json;
use sqlx::PgPool;
use support::Scene;

async fn edge_kinds(scene: &Scene, asset: i64) -> Vec<(String, String)> {
    sqlx::query_as(
        "SELECT e.kind, e.state FROM graph_edges e
         JOIN graph_nodes s ON s.project_id = e.project_id AND s.id = e.src_node_id
         WHERE e.project_id = $1 AND (s.asset_id = $2 OR e.evidence ->> 'asset_id' = $2::text)
         ORDER BY e.kind, e.id",
    )
    .bind(scene.project)
    .bind(asset)
    .fetch_all(&scene.pool)
    .await
    .unwrap()
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn facts_derive_edges_and_an_unsupported_edge_is_ended(pool: PgPool) {
    let scene = Scene::new(pool, "alice").await;
    let host = scene.host("www.example.com").await;
    scene
        .fact(
            host,
            "dns",
            "resolution",
            json!({ "addresses": ["203.0.113.7"], "cnames": ["cdn.example.net"] }),
        )
        .await;
    scene
        .fact(
            host,
            "ports",
            "tcp:443",
            json!({ "address": "203.0.113.7" }),
        )
        .await;
    scene
        .fact(
            host,
            "http",
            "https:443",
            json!({ "technologies": ["Nginx"] }),
        )
        .await;
    let stats = derive_edges(&scene.pool, scene.project, &[host], None)
        .await
        .unwrap();
    assert_eq!(stats.edges_active, 5);
    let kinds: Vec<String> = edge_kinds(&scene, host)
        .await
        .into_iter()
        .map(|(kind, _)| kind)
        .collect();
    assert_eq!(kinds, ["cname", "resolves_to", "runs", "serves", "serves"]);

    // Deriving again changes nothing.
    let again = derive_edges(&scene.pool, scene.project, &[host], None)
        .await
        .unwrap();
    assert_eq!((again.edges_ended, again.edges_active), (0, 5));
    let total: i64 = sqlx::query_scalar("SELECT count(*) FROM graph_edges WHERE project_id = $1")
        .bind(scene.project)
        .fetch_one(&scene.pool)
        .await
        .unwrap();
    assert_eq!(total, 5);

    // The address changes: the old resolves_to edge is ended, the new one is active.
    scene
        .fact(
            host,
            "dns",
            "resolution",
            json!({ "addresses": ["203.0.113.9"], "cnames": ["cdn.example.net"] }),
        )
        .await;
    let moved = derive_edges(&scene.pool, scene.project, &[host], None)
        .await
        .unwrap();
    assert_eq!(moved.edges_ended, 1);
    let resolves: Vec<(String,)> = sqlx::query_as(
        "SELECT e.state FROM graph_edges e WHERE e.project_id = $1 AND e.kind = 'resolves_to' ORDER BY e.id",
    )
    .bind(scene.project)
    .fetch_all(&scene.pool)
    .await
    .unwrap();
    assert_eq!(resolves, [("ended".to_owned(),), ("active".to_owned(),)]);
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn the_database_refuses_an_edge_between_projects(pool: PgPool) {
    let first = Scene::new(pool, "alice").await;
    let second = first.sibling("bob").await;
    let theirs = first.host("a.example.com").await;
    let ours = second.host("a.example.com").await;
    let their_node = first.node_of(theirs).await;
    let our_node = second.node_of(ours).await;
    let refused = sqlx::query(
        "INSERT INTO graph_edges (project_id, src_node_id, dst_node_id, kind, source) VALUES ($1, $2, $3, 'cname', 't')",
    )
    .bind(second.project)
    .bind(our_node)
    .bind(their_node)
    .execute(&second.pool)
    .await;
    assert!(refused.is_err());
    let node_for_foreign_asset = sqlx::query(
        "INSERT INTO graph_nodes (project_id, kind, asset_id) VALUES ($1, 'asset', $2)",
    )
    .bind(second.project)
    .bind(theirs)
    .execute(&second.pool)
    .await;
    assert!(node_for_foreign_asset.is_err());
    let path_for_foreign_finding = sqlx::query("INSERT INTO attack_paths (project_id, finding_id, rule_id, rule_version) VALUES ($1, 1, 'combo.x', 1)")
        .bind(second.project)
        .execute(&second.pool)
        .await;
    assert!(path_for_foreign_finding.is_err());
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn blast_radius_follows_propagating_edges_within_depth_and_stays_in_the_project(
    pool: PgPool,
) {
    let first = Scene::new(pool, "alice").await;
    let second = first.sibling("bob").await;
    let a = first.host("a.example.com").await;
    let b = first.host("b.example.com").await;
    let c = first.host("c.example.com").await;
    let foreign = second.host("a.example.com").await;
    let shared = json!({ "addresses": ["203.0.113.7"] });
    first.fact(a, "dns", "resolution", shared.clone()).await;
    first.fact(b, "dns", "resolution", shared.clone()).await;
    // The same address in another project is another node: it must not appear in the first project's radius.
    second.fact(foreign, "dns", "resolution", shared).await;
    first.finding(b, "web.something", &[], json!({})).await;
    derive_edges(&first.pool, first.project, &[a, b], None)
        .await
        .unwrap();
    derive_edges(&second.pool, second.project, &[foreign], None)
        .await
        .unwrap();
    // c hangs off b through an attribution-only edge, which a compromise does not follow.
    first.edge(b, c, "shares_cert").await;

    let near = blast_radius(&first.pool, first.project, a, 1, &[], None)
        .await
        .unwrap();
    assert_eq!(near.reached_asset_ids(a), Vec::<i64>::new());
    let reached = blast_radius(&first.pool, first.project, a, 2, &[], None)
        .await
        .unwrap();
    assert_eq!(reached.reached_asset_ids(a), [b]);
    assert!(!reached.truncated);
    let host_b = reached
        .nodes
        .iter()
        .find(|node| node.asset_id == Some(b))
        .unwrap();
    assert_eq!(
        (host_b.hop, host_b.via.as_deref(), host_b.open_findings),
        (2, Some("resolves_to"), 1)
    );
    assert!(
        reached
            .nodes
            .iter()
            .all(|node| node.asset_id != Some(foreign) && node.asset_id != Some(c))
    );

    // Asking for the attribution kind explicitly does not make it propagate either.
    let only_attribution = blast_radius(
        &first.pool,
        first.project,
        b,
        3,
        &[EdgeKind::SharesCert],
        None,
    )
    .await
    .unwrap();
    assert_eq!(only_attribution.reached_asset_ids(b), Vec::<i64>::new());

    // The other project's asset sees only its own graph, and a foreign asset id yields nothing.
    let theirs = blast_radius(&second.pool, second.project, foreign, 4, &[], None)
        .await
        .unwrap();
    assert_eq!(theirs.reached_asset_ids(foreign), Vec::<i64>::new());
    let stolen = blast_radius(&second.pool, second.project, a, 4, &[], None)
        .await
        .unwrap();
    assert!(stolen.nodes.is_empty());
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn depth_is_clamped_and_low_confidence_edges_are_not_followed(pool: PgPool) {
    let scene = Scene::new(pool, "alice").await;
    let a = scene.host("a.example.com").await;
    let b = scene.host("b.example.com").await;
    let edge = scene.edge(a, b, "serves").await;
    let reached = blast_radius(&scene.pool, scene.project, a, 200, &[], None)
        .await
        .unwrap();
    assert_eq!(reached.reached_asset_ids(a), [b]);
    sqlx::query("UPDATE graph_edges SET confidence = 0.2 WHERE id = $1")
        .bind(edge)
        .execute(&scene.pool)
        .await
        .unwrap();
    let weak = blast_radius(&scene.pool, scene.project, a, 2, &[], None)
        .await
        .unwrap();
    assert!(weak.reached_asset_ids(a).is_empty());
    let permissive = blast_radius(&scene.pool, scene.project, a, 2, &[], Some(0.1))
        .await
        .unwrap();
    assert_eq!(permissive.reached_asset_ids(a), [b]);
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn the_evaluation_job_derives_edges_and_reevaluates_referencing_hosts(pool: PgPool) {
    let scene = Scene::new(pool, "alice").await;
    let host = scene.host("www.example.com").await;
    let bucket = scene.bucket("assets-example").await;
    scene.edge(host, bucket, "references_backend").await;
    scene
        .finding(bucket, "cloud.public_bucket", &["public_bucket"], json!({}))
        .await;
    scene
        .fact(
            host,
            "dns",
            "resolution",
            json!({ "addresses": ["203.0.113.7"] }),
        )
        .await;

    // Only the bucket changed; the host that references it is the one that gets a combination.
    let mut connection = scene.pool.acquire().await.unwrap();
    assert_eq!(
        limes_graph::enqueue_evaluate(&mut connection, scene.project, &[bucket, bucket], None)
            .await
            .unwrap(),
        1
    );
    assert_eq!(
        limes_graph::enqueue_evaluate(&mut connection, scene.project, &[bucket], None)
            .await
            .unwrap(),
        0,
        "deduplicated while queued"
    );
    drop(connection);
    let jobs = limes_jobs::claim(
        &scene.pool,
        Queue::Scan,
        &ClaimOptions {
            worker_id: "t".into(),
            batch: 5,
            lease_seconds: 60,
            per_project_cap: 5,
        },
    )
    .await
    .unwrap();
    assert_eq!(jobs.len(), 1);
    assert_eq!(jobs[0].kind, limes_graph::EVALUATE_JOB_KIND);
    let stats = limes_graph::run_evaluate_job(&scene.pool, &jobs[0])
        .await
        .unwrap();
    assert_eq!(stats.matched, 1);
    assert!(
        scene
            .combination(host, "combo.public_bucket_linked")
            .await
            .is_some()
    );
}
