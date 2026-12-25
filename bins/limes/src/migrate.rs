//! `limes migrate`: applies the embedded migrations and reports what changed.

use std::collections::HashSet;

use sqlx::PgPool;
use sqlx::migrate::Migrate;

/// Applies every pending migration and returns the versions and descriptions that were newly applied.
pub async fn apply(pool: &PgPool) -> Result<Vec<(i64, String)>, sqlx::migrate::MigrateError> {
    let mut connection = pool.acquire().await?;
    connection
        .ensure_migrations_table(&limes_db::MIGRATOR.table_name)
        .await?;
    let already_applied: HashSet<i64> = connection
        .list_applied_migrations(&limes_db::MIGRATOR.table_name)
        .await?
        .into_iter()
        .map(|migration| migration.version)
        .collect();
    drop(connection);

    limes_db::MIGRATOR.run(pool).await?;

    Ok(limes_db::MIGRATOR
        .iter()
        .filter(|migration| !migration.migration_type.is_down_migration())
        .filter(|migration| !already_applied.contains(&migration.version))
        .map(|migration| (migration.version, migration.description.to_string()))
        .collect())
}

/// How the database schema compares with the migrations of this build.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Status {
    pub pending: usize,
    /// Applied, but not part of this build: the database was migrated by a newer one.
    pub unknown: usize,
    /// Applied with another content than this build has.
    pub changed: usize,
    /// Started and not finished.
    pub failed: usize,
}

/// Reads the migration state without changing the database (the bookkeeping table is not created).
pub async fn status(pool: &PgPool) -> Result<Status, sqlx::Error> {
    let exists: bool = sqlx::query_scalar("SELECT to_regclass('_sqlx_migrations') IS NOT NULL")
        .fetch_one(pool)
        .await?;
    let applied: Vec<(i64, bool, Vec<u8>)> = if exists {
        sqlx::query_as("SELECT version, success, checksum FROM _sqlx_migrations")
            .fetch_all(pool)
            .await?
    } else {
        Vec::new()
    };
    let known: Vec<_> = limes_db::MIGRATOR
        .iter()
        .filter(|migration| !migration.migration_type.is_down_migration())
        .collect();
    let mut status = Status {
        pending: known
            .iter()
            .filter(|migration| !applied.iter().any(|row| row.0 == migration.version))
            .count(),
        ..Status::default()
    };
    for (version, success, checksum) in &applied {
        match known.iter().find(|migration| migration.version == *version) {
            None => status.unknown += 1,
            Some(_) if !success => status.failed += 1,
            Some(migration) if migration.checksum.as_ref() != checksum.as_slice() => {
                status.changed += 1;
            }
            Some(_) => {}
        }
    }
    Ok(status)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[sqlx::test]
    async fn the_first_run_applies_everything_and_the_second_nothing(pool: PgPool) {
        let first = apply(&pool).await.unwrap();
        assert_eq!(first.len(), limes_db::MIGRATOR.iter().count());
        assert!(first.windows(2).all(|pair| pair[0].0 < pair[1].0));
        assert!(apply(&pool).await.unwrap().is_empty());
    }

    #[sqlx::test]
    async fn the_status_follows_the_database(pool: PgPool) {
        let all = limes_db::MIGRATOR.iter().count();
        assert_eq!(status(&pool).await.unwrap().pending, all);
        apply(&pool).await.unwrap();
        assert_eq!(status(&pool).await.unwrap(), Status::default());
        sqlx::query("UPDATE _sqlx_migrations SET version = 999999 WHERE version = (SELECT max(version) FROM _sqlx_migrations)")
            .execute(&pool)
            .await
            .unwrap();
        let newer = status(&pool).await.unwrap();
        assert_eq!((newer.pending, newer.unknown), (1, 1));
    }
}
