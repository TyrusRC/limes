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
}
