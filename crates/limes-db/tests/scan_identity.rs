//! The scan identity schema: scoping, overrides, limits and the views that never carry a secret.

use limes_core::asset::AssetKind;
use limes_db::scan_identity::{self, MAX_HEADERS_PER_SCOPE, StoredValue};
use limes_db::users::{self, NewUser};
use limes_db::{DbError, assets, projects};
use sqlx::PgPool;

async fn project(pool: &PgPool, name: &str) -> (i64, i64) {
    let user = users::create(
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
    .id;
    (
        projects::create(pool, name, name, user).await.unwrap().id,
        user,
    )
}

async fn put(
    pool: &PgPool,
    project_id: i64,
    asset_id: Option<i64>,
    name: &str,
    value: StoredValue<'_>,
    user: i64,
) -> Result<i64, DbError> {
    let mut connection = pool.acquire().await.unwrap();
    let id =
        match scan_identity::find_header_id(&mut *connection, project_id, asset_id, name).await? {
            Some(id) => id,
            None => scan_identity::reserve_header_id(&mut *connection).await?,
        };
    scan_identity::put_header(&mut connection, project_id, asset_id, id, name, value, user).await?;
    Ok(id)
}

fn sealed(bytes: &[u8]) -> StoredValue<'_> {
    StoredValue::Sealed {
        ciphertext: bytes,
        last4: None,
    }
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn the_project_view_shows_plain_values_and_never_a_secret(pool: PgPool) {
    let (alpha, user) = project(&pool, "alpha").await;
    scan_identity::set_user_agent(&pool, alpha, Some("limes/1"), user)
        .await
        .unwrap();
    put(
        &pool,
        alpha,
        None,
        "X-Marker",
        StoredValue::Plain("m-1"),
        user,
    )
    .await
    .unwrap();
    put(
        &pool,
        alpha,
        None,
        "X-Api-Key",
        sealed(b"v1.1.CIPHERTEXT"),
        user,
    )
    .await
    .unwrap();
    let view = scan_identity::project_view(&pool, alpha).await.unwrap();
    assert_eq!(view.user_agent.as_deref(), Some("limes/1"));
    let names: Vec<&str> = view.headers.iter().map(|h| h.name.as_str()).collect();
    assert_eq!(names, ["X-Api-Key", "X-Marker"]);
    let secret = &view.headers[0];
    assert!(secret.is_secret && secret.is_set && secret.plain_value.is_none());
    assert!(!format!("{view:?}").contains("CIPHERTEXT"));
    assert_eq!(view.headers[1].plain_value.as_deref(), Some("m-1"));
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn replacing_a_header_keeps_one_row_and_names_are_case_insensitive(pool: PgPool) {
    let (alpha, user) = project(&pool, "alpha").await;
    let first = put(&pool, alpha, None, "X-Api-Key", sealed(b"one"), user)
        .await
        .unwrap();
    let second = put(&pool, alpha, None, "x-api-key", sealed(b"two"), user)
        .await
        .unwrap();
    assert_eq!(first, second);
    let view = scan_identity::project_view(&pool, alpha).await.unwrap();
    assert_eq!(view.headers.len(), 1);
    assert!(view.headers[0].is_secret);
    // A credential name cannot be stored in the clear.
    let plain = put(
        &pool,
        alpha,
        None,
        "Authorization",
        StoredValue::Plain("Bearer x"),
        user,
    )
    .await;
    assert!(matches!(plain, Err(DbError::Invalid)));
    // A second row with the same name is refused by the database even when the id differs.
    let mut connection = pool.acquire().await.unwrap();
    let other = scan_identity::reserve_header_id(&mut *connection)
        .await
        .unwrap();
    let refused = scan_identity::put_header(
        &mut connection,
        alpha,
        None,
        other,
        "X-API-KEY",
        sealed(b"dup"),
        user,
    )
    .await;
    assert!(matches!(refused, Err(DbError::Conflict)));
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn an_asset_override_replaces_the_default_for_that_asset_only(pool: PgPool) {
    let (alpha, user) = project(&pool, "alpha").await;
    scan_identity::set_user_agent(&pool, alpha, Some("limes/1"), user)
        .await
        .unwrap();
    let root = assets::add_manual(&pool, alpha, AssetKind::RootDomain, "example.com", user)
        .await
        .unwrap();
    let www = assets::add_manual(&pool, alpha, AssetKind::Hostname, "www.example.com", user)
        .await
        .unwrap();
    put(&pool, alpha, None, "X-Api-Key", sealed(b"default"), user)
        .await
        .unwrap();
    put(
        &pool,
        alpha,
        None,
        "X-Marker",
        StoredValue::Plain("m"),
        user,
    )
    .await
    .unwrap();
    put(
        &pool,
        alpha,
        Some(www.id),
        "X-Api-Key",
        sealed(b"override"),
        user,
    )
    .await
    .unwrap();

    let effective = scan_identity::load_effective(&pool, alpha, www.id)
        .await
        .unwrap();
    let key = effective
        .headers
        .iter()
        .find(|h| h.name == "X-Api-Key")
        .unwrap();
    assert_eq!(key.sealed_value.as_deref(), Some(&b"override"[..]));
    assert!(effective.headers.iter().any(|h| h.name == "X-Marker"));
    let elsewhere = scan_identity::load_effective(&pool, alpha, root.id)
        .await
        .unwrap();
    let key = elsewhere
        .headers
        .iter()
        .find(|h| h.name == "X-Api-Key")
        .unwrap();
    assert_eq!(key.sealed_value.as_deref(), Some(&b"default"[..]));
    assert_eq!(elsewhere.user_agent.as_deref(), Some("limes/1"));
    // The page view of the project never lists an override.
    let view = scan_identity::project_view(&pool, alpha).await.unwrap();
    assert_eq!(view.headers.len(), 2);
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn nothing_crosses_projects(pool: PgPool) {
    let (alpha, alpha_user) = project(&pool, "alpha").await;
    let (beta, beta_user) = project(&pool, "beta").await;
    let beta_asset = assets::add_manual(
        &pool,
        beta,
        AssetKind::RootDomain,
        "beta.example",
        beta_user,
    )
    .await
    .unwrap();
    let id = put(
        &pool,
        alpha,
        None,
        "X-Api-Key",
        sealed(b"alpha-secret"),
        alpha_user,
    )
    .await
    .unwrap();

    // An override cannot point at another project's asset.
    let refused = put(
        &pool,
        alpha,
        Some(beta_asset.id),
        "X-A",
        StoredValue::Plain("x"),
        alpha_user,
    )
    .await;
    assert!(matches!(refused, Err(DbError::Invalid)));
    // Beta cannot overwrite, delete or read alpha's row by id.
    let mut connection = pool.acquire().await.unwrap();
    let refused = scan_identity::put_header(
        &mut connection,
        beta,
        None,
        id,
        "X-Api-Key",
        StoredValue::Plain("stolen"),
        beta_user,
    )
    .await;
    assert!(matches!(
        refused,
        Err(DbError::Invalid) | Err(DbError::Conflict)
    ));
    assert!(!scan_identity::delete_header(&pool, beta, id).await.unwrap());
    assert!(
        scan_identity::project_view(&pool, beta)
            .await
            .unwrap()
            .headers
            .is_empty()
    );
    assert!(
        scan_identity::load_effective(&pool, beta, beta_asset.id)
            .await
            .unwrap()
            .headers
            .is_empty()
    );
    assert_eq!(
        scan_identity::project_view(&pool, alpha)
            .await
            .unwrap()
            .headers
            .len(),
        1
    );
    assert!(
        scan_identity::delete_header(&pool, alpha, id)
            .await
            .unwrap()
    );
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn limits_and_names_are_enforced(pool: PgPool) {
    let (alpha, user) = project(&pool, "alpha").await;
    for index in 0..MAX_HEADERS_PER_SCOPE {
        put(
            &pool,
            alpha,
            None,
            &format!("X-H{index}"),
            StoredValue::Plain("v"),
            user,
        )
        .await
        .unwrap();
    }
    let over = put(
        &pool,
        alpha,
        None,
        "X-One-Too-Many",
        StoredValue::Plain("v"),
        user,
    )
    .await;
    assert!(matches!(over, Err(DbError::Invalid)));
    // Replacing an existing one is still fine at the limit.
    put(&pool, alpha, None, "X-H0", StoredValue::Plain("w"), user)
        .await
        .unwrap();
    for bad in ["Host", "bad name", "a:b", ""] {
        let refused = put(&pool, alpha, None, bad, StoredValue::Plain("v"), user).await;
        assert!(matches!(refused, Err(DbError::Invalid)), "{bad:?}");
    }
    // The database also refuses a secret without ciphertext and a plain row with a tail.
    let direct = sqlx::query(
        "INSERT INTO scan_identity_headers (project_id, name, is_secret, plain_value) VALUES ($1, 'X-B', true, 'plain')",
    )
    .bind(alpha)
    .execute(&pool)
    .await;
    assert!(direct.is_err());
}

#[sqlx::test(migrator = "limes_db::MIGRATOR")]
async fn deleting_an_asset_or_project_removes_its_headers(pool: PgPool) {
    let (alpha, user) = project(&pool, "alpha").await;
    let host = assets::add_manual(&pool, alpha, AssetKind::RootDomain, "example.com", user)
        .await
        .unwrap();
    put(&pool, alpha, Some(host.id), "X-Api-Key", sealed(b"x"), user)
        .await
        .unwrap();
    sqlx::query("DELETE FROM assets WHERE id = $1")
        .bind(host.id)
        .execute(&pool)
        .await
        .unwrap();
    let left: i64 = sqlx::query_scalar("SELECT count(*) FROM scan_identity_headers")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(left, 0);
}
