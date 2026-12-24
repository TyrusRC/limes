//! Subsidiaries (inheritance from roots, project scope) and portfolios (only what the caller can see).

use limes_core::{finding::Severity, role::Role};
use limes_db::{
    assets::{self, AssetFilter},
    findings::{self, FindingFilter},
    portfolios, projects, subsidiaries, targets,
    users::{self, NewUser},
};
use sqlx::PgPool;

async fn user(pool: &PgPool, name: &str) -> i64 {
    users::create(
        pool,
        &NewUser {
            username: name,
            email: None,
            password_hash: None,
            is_global_admin: false,
        },
    )
    .await
    .unwrap()
    .id
}

async fn asset(pool: &PgPool, project: i64, kind: &str, value: &str, tier: &str) -> i64 {
    sqlx::query_scalar(
        "INSERT INTO assets (project_id, kind, value, scope_tier) VALUES ($1, $2, $3, $4) RETURNING id",
    )
    .bind(project)
    .bind(kind)
    .bind(value)
    .bind(tier)
    .fetch_one(pool)
    .await
    .unwrap()
}

async fn open_finding(pool: &PgPool, project: i64, asset: i64, severity: Severity) {
    sqlx::query(
        "INSERT INTO finding_definitions (id, source, category, title, default_severity)
         VALUES ('t.x', 'check', 'network', 'X', 2) ON CONFLICT DO NOTHING",
    )
    .execute(pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO findings (project_id, asset_id, definition_id, location, fingerprint, severity, confidence)
         VALUES ($1, $2, 't.x', '', sha256(($2::bigint)::text::bytea), $3, 'verified')",
    )
    .bind(project)
    .bind(asset)
    .bind(severity.as_i16())
    .execute(pool)
    .await
    .unwrap();
}

async fn members_of(pool: &PgPool, project: i64, unit: i64) -> Vec<i64> {
    let filter = AssetFilter {
        subsidiary_id: Some(unit),
        ..AssetFilter::default()
    };
    assets::list_filtered(pool, project, &filter, 0, 100)
        .await
        .unwrap()
        .into_iter()
        .map(|asset| asset.id)
        .collect()
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn a_subsidiary_is_inherited_from_the_closest_assigned_root(pool: PgPool) {
    let admin = user(&pool, "u").await;
    let alpha = projects::create(&pool, "alpha", "Alpha", admin)
        .await
        .unwrap()
        .id;
    let beta = projects::create(&pool, "beta", "Beta", admin)
        .await
        .unwrap()
        .id;
    let root = asset(&pool, alpha, "root_domain", "example.com", "owned_root").await;
    let host = asset(&pool, alpha, "hostname", "a.example.com", "owned_host").await;
    let inner = asset(&pool, alpha, "root_domain", "eu.example.com", "owned_root").await;
    let inner_host = asset(&pool, alpha, "hostname", "a.eu.example.com", "owned_host").await;
    let twin = asset(&pool, beta, "root_domain", "example.com", "owned_root").await;
    for name in ["One", "Two"] {
        assert!(
            subsidiaries::create(&pool, alpha, name, admin)
                .await
                .unwrap()
        );
    }
    assert!(
        !subsidiaries::create(&pool, alpha, "one", admin)
            .await
            .unwrap()
    );
    let units = subsidiaries::list(&pool, alpha).await.unwrap();
    let (one, two) = (units[0].id, units[1].id);

    // Not a root, a root of another project, or a unit of another project: nothing changes.
    for (project, target, unit) in [(alpha, host, one), (alpha, twin, one), (beta, twin, one)] {
        assert!(
            !subsidiaries::assign(&pool, project, target, Some(unit), admin)
                .await
                .unwrap()
        );
    }
    assert!(
        subsidiaries::assign(&pool, alpha, root, Some(one), admin)
            .await
            .unwrap()
    );
    assert_eq!(
        members_of(&pool, alpha, one).await,
        [root, host, inner, inner_host]
    );
    assert!(
        subsidiaries::assign(&pool, alpha, inner, Some(two), admin)
            .await
            .unwrap()
    );
    assert_eq!(members_of(&pool, alpha, one).await, [root, host]);
    assert_eq!(members_of(&pool, alpha, two).await, [inner, inner_host]);
    assert!(members_of(&pool, beta, one).await.is_empty());

    open_finding(&pool, alpha, host, Severity::High).await;
    open_finding(&pool, alpha, inner_host, Severity::Low).await;
    let totals = subsidiaries::totals(&pool, alpha).await.unwrap();
    assert_eq!(
        (
            totals[&one].roots,
            totals[&one].assets,
            totals[&one].severities
        ),
        (1, 2, [0, 0, 0, 1, 0])
    );
    assert_eq!(totals[&two].severities, [0, 1, 0, 0, 0]);
    let filter = FindingFilter {
        subsidiary_id: Some(two),
        ..FindingFilter::default()
    };
    assert_eq!(
        findings::count_findings(&pool, alpha, &filter)
            .await
            .unwrap(),
        1
    );
    let listed = targets::list(&pool, alpha, Some(two), 0, 10).await.unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].id, inner);

    // Deleting a unit unassigns its roots; what was below falls back to the root above.
    assert!(!subsidiaries::delete(&pool, beta, two, admin).await.unwrap());
    assert!(
        subsidiaries::delete(&pool, alpha, two, admin)
            .await
            .unwrap()
    );
    assert_eq!(
        members_of(&pool, alpha, one).await,
        [root, host, inner, inner_host]
    );
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn a_portfolio_shows_and_counts_only_the_projects_the_caller_can_see(pool: PgPool) {
    let owner = user(&pool, "owner").await;
    let reader = user(&pool, "reader").await;
    let alpha = projects::create(&pool, "alpha", "Alpha", owner)
        .await
        .unwrap()
        .id;
    let beta = projects::create(&pool, "beta", "Beta", owner)
        .await
        .unwrap()
        .id;
    projects::set_member_role(&pool, alpha, reader, Role::ReadOnly)
        .await
        .unwrap();
    for project in [alpha, beta] {
        let root = asset(&pool, project, "root_domain", "example.com", "owned_root").await;
        open_finding(&pool, project, root, Severity::Critical).await;
    }
    let both = portfolios::create(&pool, "Both", owner)
        .await
        .unwrap()
        .unwrap();
    let hidden = portfolios::create(&pool, "Hidden", owner)
        .await
        .unwrap()
        .unwrap();
    assert!(
        portfolios::create(&pool, "both", owner)
            .await
            .unwrap()
            .is_none()
    );
    for (portfolio, project) in [(both, alpha), (both, beta), (hidden, beta)] {
        assert!(
            portfolios::add_project(&pool, portfolio, project, owner)
                .await
                .unwrap()
        );
    }

    let seen = portfolios::list(&pool, reader, false).await.unwrap();
    assert_eq!(seen.len(), 1);
    assert_eq!((seen[0].id, seen[0].project_count), (both, 1));
    assert!(
        portfolios::find(&pool, reader, false, hidden)
            .await
            .unwrap()
            .is_none()
    );
    let members = portfolios::members(&pool, reader, false, both)
        .await
        .unwrap();
    assert_eq!(members.len(), 1);
    assert_eq!(
        (members[0].id, members[0].severities),
        (alpha, [0, 0, 0, 0, 1])
    );

    assert_eq!(
        portfolios::list(&pool, reader, true).await.unwrap().len(),
        2
    );
    assert_eq!(
        portfolios::members(&pool, reader, true, both)
            .await
            .unwrap()
            .len(),
        2
    );
    assert!(
        portfolios::remove_project(&pool, both, alpha, owner)
            .await
            .unwrap()
    );
    assert!(
        portfolios::list(&pool, reader, false)
            .await
            .unwrap()
            .is_empty()
    );
}
