//! The read models behind the project pages (filters, candidate decisions, issue groups, overview), against a real
//! Postgres (`DATABASE_URL`).

use limes_core::asset::AssetKind;
use limes_core::finding::{Category, Confidence, Severity, Source, Status, WaiverKind};
use limes_db::assets::{self, AssetFilter, CandidateDecision};
use limes_db::findings::{self, FindingFilter, NewDefinition, NewWaiver, Observation, WaiverScope};
use limes_db::users::{self, NewUser};
use limes_db::{overview, projects};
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

async fn finding(
    pool: &PgPool,
    project_id: i64,
    asset_id: i64,
    definition: &str,
    category: Category,
    severity: Severity,
) -> i64 {
    let no_text: &[String] = &[];
    let mut connection = pool.acquire().await.unwrap();
    findings::upsert_definition(
        &mut connection,
        &NewDefinition {
            id: definition,
            source: Source::Vigil,
            category,
            labels: no_text,
            title: definition,
            description: "",
            why_it_matters: "",
            remediation: "",
            default_severity: severity,
            scored: true,
            provisional: false,
            informational: false,
            cwe: no_text,
            cve: no_text,
            version: 1,
        },
    )
    .await
    .unwrap();
    let evidence = json!({"note": "x"});
    findings::record_finding(
        &mut connection,
        project_id,
        &Observation {
            asset_id,
            definition_id: definition,
            location: "https://a.example.com/",
            severity,
            confidence: Confidence::Likely,
            evidence: &evidence,
            run_id: None,
        },
    )
    .await
    .unwrap()
    .id
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn asset_filters_and_candidate_decisions_stay_inside_the_project(pool: PgPool) {
    let (alpha, user) = project(&pool, "alpha").await;
    let (beta, _) = project(&pool, "beta").await;
    assets::add_manual(&pool, alpha, AssetKind::RootDomain, "example.com", user)
        .await
        .unwrap();
    let candidate = assets::add_manual(&pool, alpha, AssetKind::Hostname, "x.other.org", user)
        .await
        .unwrap();
    assert_eq!(candidate.scope_tier, "candidate");

    let only_candidates = AssetFilter {
        scope_tier: Some("candidate".to_owned()),
        ..AssetFilter::default()
    };
    let listed = assets::list_filtered(&pool, alpha, &only_candidates, 0, 50)
        .await
        .unwrap();
    assert_eq!(listed.len(), 1);
    assert!(
        assets::list_filtered(&pool, beta, &only_candidates, 0, 50)
            .await
            .unwrap()
            .is_empty()
    );

    // Another project cannot decide this candidate; the right one can, once.
    assert!(
        !assets::decide_candidate(&pool, beta, candidate.id, CandidateDecision::Accept, "x")
            .await
            .unwrap()
    );
    assert!(
        assets::decide_candidate(
            &pool,
            alpha,
            candidate.id,
            CandidateDecision::Accept,
            "ours"
        )
        .await
        .unwrap()
    );
    assert!(
        !assets::decide_candidate(
            &pool,
            alpha,
            candidate.id,
            CandidateDecision::Reject,
            "again"
        )
        .await
        .unwrap()
    );
    let accepted = assets::find(&pool, alpha, candidate.id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(accepted.scope_tier, "co_brand");
    let authorised: bool = sqlx::query_scalar("SELECT active_authorized FROM assets WHERE id = $1")
        .bind(candidate.id)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert!(!authorised, "accepting never allows active testing");
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn issues_counts_filters_and_reopen_follow_waivers(pool: PgPool) {
    let (project_id, user) = project(&pool, "alpha").await;
    let root = assets::add_manual(
        &pool,
        project_id,
        AssetKind::RootDomain,
        "example.com",
        user,
    )
    .await
    .unwrap()
    .id;
    let waived = finding(
        &pool,
        project_id,
        root,
        "vigil:xss",
        Category::Vulnerabilities,
        Severity::Medium,
    )
    .await;
    finding(
        &pool,
        project_id,
        root,
        "vigil:exposed-git",
        Category::Leakage,
        Severity::High,
    )
    .await;

    let groups = findings::list_issue_groups(&pool, project_id)
        .await
        .unwrap();
    assert_eq!(groups.len(), 2);
    assert_eq!(groups[0].definition_id, "vigil:exposed-git", "worst first");
    assert_eq!(
        findings::severity_counts(&pool, project_id).await.unwrap(),
        [0, 0, 1, 1, 0]
    );

    let by_category = FindingFilter {
        category: Some(Category::Leakage),
        ..FindingFilter::default()
    };
    let rows = findings::list_findings(&pool, project_id, &by_category, None, 50)
        .await
        .unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].asset_value, "example.com");
    assert_eq!(rows[0].category, "leakage");

    let expires = sqlx::query_scalar::<_, i64>(
        "SELECT extract(epoch FROM now() + interval '30 days')::bigint",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    findings::create_waiver(
        &pool,
        project_id,
        &NewWaiver {
            kind: WaiverKind::AcceptedRisk,
            scope: WaiverScope::Finding(waived),
            justification: "known",
            actor_id: user,
            expires_at: expires,
        },
    )
    .await
    .unwrap();
    assert_eq!(
        findings::list_issue_groups(&pool, project_id)
            .await
            .unwrap()
            .len(),
        1
    );
    assert_eq!(
        findings::severity_counts(&pool, project_id).await.unwrap(),
        [0, 0, 0, 1, 0]
    );
    let waivers = findings::active_waivers_for_finding(&pool, project_id, waived)
        .await
        .unwrap();
    assert_eq!(waivers.len(), 1);
    let waived_filter = FindingFilter {
        status: Some(Status::Waived),
        finding_id: Some(waived),
        ..FindingFilter::default()
    };
    assert_eq!(
        findings::list_findings(&pool, project_id, &waived_filter, None, 5)
            .await
            .unwrap()
            .len(),
        1
    );

    // Another project cannot reopen it; the owner can.
    let (other, other_user) = project(&pool, "beta").await;
    let before_noop = findings::finding_timeline(&pool, project_id, waived)
        .await
        .unwrap();
    assert_eq!(
        findings::reopen_finding(&pool, other, waived, other_user)
            .await
            .unwrap(),
        0
    );
    assert_eq!(
        findings::finding_timeline(&pool, project_id, waived)
            .await
            .unwrap()
            .len(),
        before_noop.len(),
        "a no-op reopen (nothing revoked, let alone in the wrong project) writes no event"
    );
    assert_eq!(
        findings::reopen_finding(&pool, project_id, waived, user)
            .await
            .unwrap(),
        1
    );
    assert_eq!(
        findings::finding_timeline(&pool, project_id, waived)
            .await
            .unwrap()
            .into_iter()
            .map(|event| event.kind)
            .collect::<Vec<_>>(),
        vec!["finding.new", "finding.waived", "finding.reopened"]
    );
    assert_eq!(
        findings::severity_counts(&pool, project_id).await.unwrap(),
        [0, 0, 1, 1, 0]
    );
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn an_unassessed_project_has_no_score_and_no_history(pool: PgPool) {
    let (project_id, _) = project(&pool, "alpha").await;
    let view = overview::current_score(&pool, project_id).await.unwrap();
    assert_eq!(view.score, None, "never an invented score");
    assert_eq!(view.grade, None);
    assert!(
        overview::snapshots(&pool, project_id, 10)
            .await
            .unwrap()
            .is_empty()
    );
}
