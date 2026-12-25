//! Tags: project-scoped names, limits, the composite foreign keys and the asset list filter.

use limes_core::asset::AssetKind;
use limes_core::tag::{MAX_TAGS_LISTED, MAX_TAGS_PER_ASSET, MAX_TAGS_PER_PROJECT};
use limes_db::assets::{self, AssetFilter};
use limes_db::tags::{self, Assigned};
use limes_db::users::{self, NewUser};
use limes_db::{DbError, projects};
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

async fn host(pool: &PgPool, project_id: i64, user: i64, value: &str) -> i64 {
    assets::add_manual(pool, project_id, AssetKind::RootDomain, value, user)
        .await
        .unwrap()
        .id
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn a_tag_name_is_unique_per_project_and_create_is_idempotent(pool: PgPool) {
    let (alpha, user) = project(&pool, "alpha").await;
    let (beta, _) = project(&pool, "beta").await;
    let first = tags::create(&pool, alpha, "production", Some(user))
        .await
        .unwrap();
    assert!(first.is_new);
    let again = tags::create(&pool, alpha, "production", Some(user))
        .await
        .unwrap();
    assert!(!again.is_new && again.tag.id == first.tag.id);
    let other = tags::create(&pool, beta, "production", None).await.unwrap();
    assert!(other.is_new && other.tag.id != first.tag.id);

    // The database refuses a name the application would have normalised.
    for bad in ["Production", "has space", "", "-x", &"a".repeat(33)] {
        assert!(
            matches!(
                tags::create(&pool, alpha, bad, None).await,
                Err(DbError::Invalid)
            ),
            "{bad}"
        );
    }
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn tags_attach_once_detach_and_never_cross_projects(pool: PgPool) {
    let (alpha, user) = project(&pool, "alpha").await;
    let (beta, beta_user) = project(&pool, "beta").await;
    let mine = host(&pool, alpha, user, "example.com").await;
    let theirs = host(&pool, beta, beta_user, "example.org").await;
    let tag = tags::create(&pool, alpha, "production", None)
        .await
        .unwrap()
        .tag;
    let foreign_tag = tags::create(&pool, beta, "production", None)
        .await
        .unwrap()
        .tag;

    assert_eq!(
        tags::assign(&pool, alpha, mine, tag.id, Some(user))
            .await
            .unwrap(),
        Assigned::Added
    );
    assert_eq!(
        tags::assign(&pool, alpha, mine, tag.id, Some(user))
            .await
            .unwrap(),
        Assigned::AlreadyThere
    );
    // A tag or asset of another project is "missing", and nothing is stored.
    assert_eq!(
        tags::assign(&pool, alpha, mine, foreign_tag.id, None)
            .await
            .unwrap(),
        Assigned::Missing
    );
    assert_eq!(
        tags::assign(&pool, alpha, theirs, tag.id, None)
            .await
            .unwrap(),
        Assigned::Missing
    );
    let names = tags::names_for_assets(&pool, alpha, &[mine, theirs])
        .await
        .unwrap();
    assert_eq!(names.get(&mine), Some(&vec!["production".to_owned()]));
    assert!(!names.contains_key(&theirs));
    assert_eq!(tags::list(&pool, alpha).await.unwrap()[0].asset_count, 1);

    // The composite foreign keys refuse a direct cross-project row as well.
    let direct =
        sqlx::query("INSERT INTO asset_tags (project_id, asset_id, tag_id) VALUES ($1, $2, $3)")
            .bind(alpha)
            .bind(mine)
            .bind(foreign_tag.id)
            .execute(&pool)
            .await;
    assert!(direct.is_err());

    assert!(!tags::unassign(&pool, beta, mine, tag.id).await.unwrap());
    assert!(tags::unassign(&pool, alpha, mine, tag.id).await.unwrap());
    assert!(!tags::unassign(&pool, alpha, mine, tag.id).await.unwrap());
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn the_asset_list_filters_by_tag_inside_the_project_only(pool: PgPool) {
    let (alpha, user) = project(&pool, "alpha").await;
    let (beta, beta_user) = project(&pool, "beta").await;
    let tagged = host(&pool, alpha, user, "example.com").await;
    let plain = host(&pool, alpha, user, "example.net").await;
    let theirs = host(&pool, beta, beta_user, "example.org").await;
    for (project_id, asset) in [(alpha, tagged), (beta, theirs)] {
        let tag = tags::create(&pool, project_id, "production", None)
            .await
            .unwrap()
            .tag;
        tags::assign(&pool, project_id, asset, tag.id, None)
            .await
            .unwrap();
    }
    let filter = AssetFilter {
        tag: Some("production".to_owned()),
        ..AssetFilter::default()
    };
    let found = assets::list_filtered(&pool, alpha, &filter, 0, 50)
        .await
        .unwrap();
    assert_eq!(found.iter().map(|a| a.id).collect::<Vec<_>>(), vec![tagged]);
    assert!(found.iter().all(|a| a.id != plain && a.id != theirs));
    let unknown = AssetFilter {
        tag: Some("nothing".to_owned()),
        ..AssetFilter::default()
    };
    assert!(
        assets::list_filtered(&pool, alpha, &unknown, 0, 50)
            .await
            .unwrap()
            .is_empty()
    );
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn the_number_of_tags_per_project_and_per_asset_is_limited(pool: PgPool) {
    let (alpha, user) = project(&pool, "alpha").await;
    let asset = host(&pool, alpha, user, "example.com").await;
    for index in 0..MAX_TAGS_PER_ASSET {
        let tag = tags::create(&pool, alpha, &format!("t{index}"), None)
            .await
            .unwrap()
            .tag;
        assert_eq!(
            tags::assign(&pool, alpha, asset, tag.id, None)
                .await
                .unwrap(),
            Assigned::Added
        );
    }
    let extra = tags::create(&pool, alpha, "extra", None).await.unwrap().tag;
    assert_eq!(
        tags::assign(&pool, alpha, asset, extra.id, None)
            .await
            .unwrap(),
        Assigned::TooMany
    );
    let existing = tags::for_asset(&pool, alpha, asset).await.unwrap();
    assert_eq!(existing.len() as i64, MAX_TAGS_PER_ASSET);

    let created: i64 = tags::list(&pool, alpha).await.unwrap().len() as i64;
    for index in created..MAX_TAGS_PER_PROJECT {
        tags::create(&pool, alpha, &format!("p{index}"), None)
            .await
            .unwrap();
    }
    assert!(matches!(
        tags::create(&pool, alpha, "one-too-many", None).await,
        Err(DbError::Invalid)
    ));
    // Deleting the asset removes its links.
    sqlx::query("DELETE FROM assets WHERE id = $1")
        .bind(asset)
        .execute(&pool)
        .await
        .unwrap();
    assert_eq!(
        tags::list(&pool, alpha)
            .await
            .unwrap()
            .iter()
            .map(|t| t.asset_count)
            .sum::<i64>(),
        0
    );
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn scan_tags_follow_the_scan_and_leave_the_person_s_tags_alone(pool: PgPool) {
    let (alpha, user) = project(&pool, "alpha").await;
    let asset = host(&pool, alpha, user, "example.com").await;
    let held = async || -> Vec<(String, bool)> {
        tags::for_asset(&pool, alpha, asset)
            .await
            .unwrap()
            .into_iter()
            .map(|tag| (tag.name, tag.auto))
            .collect()
    };
    let mine = tags::create(&pool, alpha, "cdn", Some(user))
        .await
        .unwrap()
        .tag;
    tags::assign(&pool, alpha, asset, mine.id, Some(user))
        .await
        .unwrap();
    let mut connection = pool.acquire().await.unwrap();

    tags::set_auto(&mut connection, alpha, asset, &["cdn", "waf"])
        .await
        .unwrap();
    assert_eq!(held().await, [("cdn".into(), false), ("waf".into(), true)]);

    // A scan's tag becomes the person's when they put it there.
    let waf = tags::find_by_name(&pool, alpha, "waf")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        tags::assign(&pool, alpha, asset, waf.id, Some(user))
            .await
            .unwrap(),
        Assigned::Added
    );
    tags::set_auto(&mut connection, alpha, asset, &["mail"])
        .await
        .unwrap();
    assert_eq!(
        held().await,
        [
            ("cdn".into(), false),
            ("mail".into(), true),
            ("waf".into(), false)
        ]
    );
    tags::set_auto(&mut connection, alpha, asset, &[])
        .await
        .unwrap();
    assert_eq!(held().await, [("cdn".into(), false), ("waf".into(), false)]);

    // An address tag is offered only while some asset carries it.
    let offered = || async {
        let listed = tags::list(&pool, alpha).await.unwrap();
        listed.iter().any(|tag| tag.name == "country-de")
    };
    tags::set_auto(&mut connection, alpha, asset, &["country-de"])
        .await
        .unwrap();
    assert!(offered().await);
    tags::set_auto(&mut connection, alpha, asset, &[])
        .await
        .unwrap();
    assert!(!offered().await);

    // However many address tags there are, a person's own tag is listed.
    tags::create(&pool, alpha, "zz-mine", Some(user))
        .await
        .unwrap();
    let names: Vec<String> = (1..=MAX_TAGS_LISTED).map(|n| format!("as{n}")).collect();
    let names: Vec<&str> = names.iter().map(String::as_str).collect();
    tags::set_auto(&mut connection, alpha, asset, &names)
        .await
        .unwrap();
    let listed = tags::list(&pool, alpha).await.unwrap();
    assert_eq!(listed.len() as i64, MAX_TAGS_LISTED);
    assert!(listed.iter().any(|tag| tag.name == "zz-mine"));
    assert!(listed.is_sorted_by(|a, b| a.name <= b.name));
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn a_scan_tag_is_not_pinned_past_the_limit_and_can_be_taken_off(pool: PgPool) {
    let (alpha, user) = project(&pool, "alpha").await;
    let asset = host(&pool, alpha, user, "example.com").await;
    let mut connection = pool.acquire().await.unwrap();
    tags::set_auto(&mut connection, alpha, asset, &["waf"])
        .await
        .unwrap();
    for number in 0..MAX_TAGS_PER_ASSET {
        let tag = tags::create(&pool, alpha, &format!("t{number}"), Some(user))
            .await
            .unwrap()
            .tag;
        tags::assign(&pool, alpha, asset, tag.id, Some(user))
            .await
            .unwrap();
    }
    let waf = tags::find_by_name(&pool, alpha, "waf")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        tags::assign(&pool, alpha, asset, waf.id, Some(user))
            .await
            .unwrap(),
        Assigned::TooMany
    );
    assert!(tags::unassign(&pool, alpha, asset, waf.id).await.unwrap());
}
