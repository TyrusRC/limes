//! Sorted lists and their keyset paging, and the overview's target and weekly aggregates.

use limes_core::asset::AssetKind;
use limes_db::users::{self, NewUser};
use limes_db::{
    assets::{self, AssetFilter},
    audit::{self, AuditFilter, AuditScope},
    briefing, dashboard, projects, record_audit_event,
    remediation::{self},
    scans,
};
use sqlx::PgPool;

const ASSET_KEYS: [&str; 8] = [
    "",
    "value",
    "kind",
    "scope",
    "state",
    "score",
    "findings",
    "last_seen",
];

async fn seed(pool: &PgPool) -> (i64, i64) {
    let user = users::create(
        pool,
        &NewUser {
            username: "u",
            email: None,
            password_hash: None,
            is_global_admin: false,
        },
    )
    .await
    .unwrap()
    .id;
    let project = projects::create(pool, "alpha", "Alpha", user)
        .await
        .unwrap()
        .id;
    assets::add_manual(pool, project, AssetKind::RootDomain, "example.com", user)
        .await
        .unwrap();
    for name in ["d", "b", "e", "a", "c"] {
        let host = format!("{name}.example.com");
        assets::add_manual(pool, project, AssetKind::Hostname, &host, user)
            .await
            .unwrap();
    }
    (user, project)
}

/// Reads a whole list two rows at a time, each page starting after the last row of the one before.
macro_rules! walk {
    ($first:expr, $cursor:ident, $page:expr) => {{
        let mut $cursor: i64 = $first;
        let mut seen: Vec<i64> = Vec::new();
        loop {
            let page = $page;
            let Some(last) = page.last() else { break };
            $cursor = last.id;
            seen.extend(page.iter().map(|row| row.id));
            assert!(seen.len() <= 100, "paging does not end");
        }
        seen
    }};
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn every_asset_order_pages_through_each_asset_once(pool: PgPool) {
    let (_, project) = seed(&pool).await;
    let filter = AssetFilter::default();
    for key in ASSET_KEYS {
        let whole: Vec<i64> = assets::list_sorted(&pool, project, &filter, key, 0, 100)
            .await
            .unwrap()
            .iter()
            .map(|asset| asset.id)
            .collect();
        assert_eq!(whole.len(), 6, "{key}");
        let paged = walk!(0, after, {
            assets::list_sorted(&pool, project, &filter, key, after, 2)
                .await
                .unwrap()
        });
        assert_eq!(paged, whole, "{key}");
    }
    let values: Vec<String> = assets::list_sorted(&pool, project, &filter, "value", 0, 3)
        .await
        .unwrap()
        .into_iter()
        .map(|asset| asset.value)
        .collect();
    assert_eq!(values, ["a.example.com", "b.example.com", "c.example.com"]);
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn a_cursor_row_that_left_the_filter_still_marks_the_place(pool: PgPool) {
    let (_, project) = seed(&pool).await;
    let filter = AssetFilter {
        state: Some("active".to_owned()),
        ..AssetFilter::default()
    };
    let first = assets::list_sorted(&pool, project, &filter, "value", 0, 2)
        .await
        .unwrap();
    let cursor = first[1].id;
    sqlx::query("UPDATE assets SET state = 'retired' WHERE id = $1")
        .bind(cursor)
        .execute(&pool)
        .await
        .unwrap();
    let next = assets::list_sorted(&pool, project, &filter, "value", cursor, 1)
        .await
        .unwrap();
    assert_eq!(next[0].value, "c.example.com");
    // An id that is not in the project starts again instead of answering from another one.
    let again = assets::list_sorted(&pool, project, &filter, "value", i64::MAX, 1)
        .await
        .unwrap();
    assert_eq!(again[0].value, "a.example.com");
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn audit_changes_remediation_and_scans_page_in_every_order(pool: PgPool) {
    let (user, project) = seed(&pool).await;
    for (index, name) in ["beta", "alpha", "gamma", "alpha", "beta"]
        .iter()
        .enumerate()
    {
        record_audit_event(&pool, Some(user), Some(project), name, &index.to_string())
            .await
            .unwrap();
        sqlx::query(
            "INSERT INTO change_events (project_id, kind, severity, title) VALUES ($1, 'k', $2, $3)",
        )
        .bind(project)
        .bind(i16::try_from(index % 3).unwrap())
        .bind(name)
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO remediation_requests (project_id, title, owner_name, due_date)
             VALUES ($1, $2, $3, CASE WHEN $4 THEN current_date END)",
        )
        .bind(project)
        .bind(name)
        .bind((index % 2 == 0).then_some(name))
        .bind(index % 2 == 1)
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO scan_runs (project_id, mode, status, trigger) VALUES ($1, 'asm', $2, 'manual')",
        )
        .bind(project)
        .bind(if index % 2 == 0 { "failed" } else { "succeeded" })
        .execute(&pool)
        .await
        .unwrap();
    }
    let scope = AuditScope::Project(project);
    let filter = AuditFilter::default();
    for key in ["", "at", "actor", "project", "action", "target"] {
        let whole: Vec<i64> = audit::list_events_sorted(&pool, scope, &filter, key, i64::MAX, 100)
            .await
            .unwrap()
            .iter()
            .map(|row| row.id)
            .collect();
        assert_eq!(whole.len(), 5, "{key}");
        let paged = walk!(i64::MAX, cursor, {
            audit::list_events_sorted(&pool, scope, &filter, key, cursor, 2)
                .await
                .unwrap()
        });
        assert_eq!(paged, whole, "audit {key}");
    }
    for key in ["", "at", "severity", "title", "asset"] {
        let paged = walk!(i64::MAX, cursor, {
            briefing::change_events_sorted(&pool, project, None, None, key, cursor, 2)
                .await
                .unwrap()
        });
        assert_eq!(paged.len(), 5, "changes {key}");
    }
    for key in ["", "title", "status", "owner", "due", "fixed"] {
        let paged = walk!(0, after, {
            remediation::list_requests_sorted(&pool, project, None, key, after, 2)
                .await
                .unwrap()
        });
        assert_eq!(paged.len(), 5, "remediation {key}");
    }
    for key in ["", "run", "target", "mode", "status", "finished"] {
        let paged = walk!(i64::MAX, cursor, {
            scans::list_runs_sorted(&pool, project, &Default::default(), key, cursor, 2)
                .await
                .unwrap()
        });
        assert_eq!(paged.len(), 5, "scans {key}");
    }
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn targets_that_need_a_look_and_weekly_totals(pool: PgPool) {
    let (_, project) = seed(&pool).await;
    // New and scheduled: nothing to say.
    assert!(
        dashboard::target_problems(&pool, project, None)
            .await
            .unwrap()
            .is_empty()
    );
    sqlx::query("UPDATE assets SET first_seen = now() - interval '40 days'")
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO scan_runs (project_id, root_asset_id, mode, status, trigger)
         SELECT project_id, id, 'asm', 'failed', 'manual' FROM assets WHERE kind = 'root_domain'",
    )
    .execute(&pool)
    .await
    .unwrap();
    let problems = dashboard::target_problems(&pool, project, None)
        .await
        .unwrap();
    assert_eq!(problems.len(), 1, "hosts under the root are not targets");
    assert!(problems[0].is_stale && !problems[0].is_unscheduled);
    assert!(problems[0].failed_run_id.is_some());
    sqlx::query("UPDATE assets SET cadence_tier = 'off'")
        .execute(&pool)
        .await
        .unwrap();
    let problems = dashboard::target_problems(&pool, project, None)
        .await
        .unwrap();
    assert!(problems[0].is_unscheduled && !problems[0].is_stale);

    let weeks = dashboard::weekly_totals(&pool, project, 12).await.unwrap();
    assert!((6..=7).contains(&weeks.len()), "{weeks:?}");
    assert_eq!(weeks.last().map(|week| week.assets), Some(6));
    assert_eq!(
        dashboard::weekly_totals(&pool, project, 3)
            .await
            .unwrap()
            .len(),
        3
    );
}
