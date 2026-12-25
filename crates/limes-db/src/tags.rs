//! Tags on assets. Every function takes the project id and filters on it; the composite foreign keys of the
//! migration refuse a link across projects as well.

use std::collections::HashMap;

use limes_core::tag::{
    AUTO_TAGS, IP_TAG_PATTERN, MAX_TAGS_LISTED, MAX_TAGS_PER_ASSET, MAX_TAGS_PER_PROJECT,
};
use sqlx::{PgConnection, PgPool};

use crate::DbError;

#[derive(Debug, Clone, PartialEq, Eq, sqlx::FromRow)]
pub struct Tag {
    pub id: i64,
    pub name: String,
    /// Put on the asset by a scan, not by a person. `false` where no asset is involved.
    pub auto: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, sqlx::FromRow)]
pub struct TagCount {
    pub id: i64,
    pub name: String,
    pub asset_count: i64,
}

/// What [`create`] did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Created {
    pub tag: Tag,
    pub is_new: bool,
}

/// Creates the tag, or returns the existing one with that name. `name` must already be normalised by
/// `limes_core::tag::normalise` (the database `CHECK` refuses anything else). [`DbError::Invalid`] when the project
/// already has the most tags it may have.
pub async fn create(
    pool: &PgPool,
    project_id: i64,
    name: &str,
    created_by: Option<i64>,
) -> Result<Created, DbError> {
    let inserted: Option<Tag> = sqlx::query_as(
        "INSERT INTO tags (project_id, name, created_by)
         SELECT $1, $2, $3
         WHERE (SELECT count(*) FROM tags WHERE project_id = $1 AND name <> ALL($5)
                AND NOT (created_by IS NULL AND name ~ $6)) < $4 OR $2 = ANY($5)
         ON CONFLICT (project_id, name) DO NOTHING RETURNING id, name, false AS auto",
    )
    .bind(project_id)
    .bind(name)
    .bind(created_by)
    .bind(MAX_TAGS_PER_PROJECT)
    .bind(&AUTO_TAGS[..])
    .bind(IP_TAG_PATTERN)
    .fetch_optional(pool)
    .await?;
    if let Some(tag) = inserted {
        return Ok(Created { tag, is_new: true });
    }
    match find_by_name(pool, project_id, name).await? {
        Some(tag) => Ok(Created { tag, is_new: false }),
        None => Err(DbError::Invalid),
    }
}

pub async fn find_by_name(
    pool: &PgPool,
    project_id: i64,
    name: &str,
) -> Result<Option<Tag>, DbError> {
    Ok(sqlx::query_as(
        "SELECT id, name, false AS auto FROM tags WHERE project_id = $1 AND name = $2",
    )
    .bind(project_id)
    .bind(name)
    .fetch_optional(pool)
    .await?)
}

/// The project's tags by name, with how many assets carry each. Where there are more than [`MAX_TAGS_LISTED`], the
/// address tags only scans use are the ones left out.
pub async fn list(pool: &PgPool, project_id: i64) -> Result<Vec<TagCount>, DbError> {
    let mut listed: Vec<TagCount> = sqlx::query_as(
        "SELECT t.id, t.name, count(a.asset_id) AS asset_count
         FROM tags t LEFT JOIN asset_tags a ON a.project_id = t.project_id AND a.tag_id = t.id
         WHERE t.project_id = $1 GROUP BY t.id, t.name
         -- An address tag no asset carries any more is not worth offering.
         HAVING count(a.asset_id) > 0 OR t.created_by IS NOT NULL OR t.name !~ $3
         ORDER BY (t.created_by IS NULL AND t.name ~ $3 AND COALESCE(bool_and(a.auto), true)), t.name
         LIMIT $2",
    )
    .bind(project_id)
    .bind(MAX_TAGS_LISTED)
    .bind(IP_TAG_PATTERN)
    .fetch_all(pool)
    .await?;
    listed.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(listed)
}

/// What [`assign`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Assigned {
    Added,
    AlreadyThere,
    /// The asset or the tag is not in this project.
    Missing,
    /// The asset already has the most tags it may have.
    TooMany,
}

/// Puts a tag on an asset of the same project. A tag a scan had put there becomes the person's, and stays.
pub async fn assign(
    pool: &PgPool,
    project_id: i64,
    asset_id: i64,
    tag_id: i64,
    tagged_by: Option<i64>,
) -> Result<Assigned, DbError> {
    let promoted = sqlx::query(
        "UPDATE asset_tags SET auto = false, tagged_by = $4, tagged_at = now()
         WHERE project_id = $1 AND asset_id = $2 AND tag_id = $3 AND auto
           AND (SELECT count(*) FROM asset_tags WHERE project_id = $1 AND asset_id = $2 AND NOT auto) < $5",
    )
    .bind(project_id)
    .bind(asset_id)
    .bind(tag_id)
    .bind(tagged_by)
    .bind(MAX_TAGS_PER_ASSET)
    .execute(pool)
    .await?;
    if promoted.rows_affected() == 1 {
        return Ok(Assigned::Added);
    }
    let attached = sqlx::query(
        "INSERT INTO asset_tags (project_id, asset_id, tag_id, tagged_by)
         SELECT a.project_id, a.id, t.id, $4 FROM assets a, tags t
         WHERE a.project_id = $1 AND a.id = $2 AND t.project_id = $1 AND t.id = $3
           AND (SELECT count(*) FROM asset_tags WHERE project_id = $1 AND asset_id = $2 AND NOT auto) < $5
         ON CONFLICT DO NOTHING",
    )
    .bind(project_id)
    .bind(asset_id)
    .bind(tag_id)
    .bind(tagged_by)
    .bind(MAX_TAGS_PER_ASSET)
    .execute(pool)
    .await?;
    if attached.rows_affected() == 1 {
        return Ok(Assigned::Added);
    }
    // Nothing was inserted: say why.
    let (both_exist, already, tag_count): (bool, bool, i64) = sqlx::query_as(
        "SELECT EXISTS (SELECT 1 FROM assets WHERE project_id = $1 AND id = $2)
                AND EXISTS (SELECT 1 FROM tags WHERE project_id = $1 AND id = $3),
                EXISTS (SELECT 1 FROM asset_tags WHERE project_id = $1 AND asset_id = $2 AND tag_id = $3 AND NOT auto),
                (SELECT count(*) FROM asset_tags WHERE project_id = $1 AND asset_id = $2 AND NOT auto)",
    )
    .bind(project_id)
    .bind(asset_id)
    .bind(tag_id)
    .fetch_one(pool)
    .await?;
    Ok(
        match (both_exist, already, tag_count >= MAX_TAGS_PER_ASSET) {
            (false, ..) => Assigned::Missing,
            (true, true, _) => Assigned::AlreadyThere,
            (true, false, true) => Assigned::TooMany,
            (true, false, false) => Assigned::AlreadyThere,
        },
    )
}

/// Takes a tag off an asset. `false` when it was not there. A scan's tag comes back with the next scan while the
/// facts still support it.
pub async fn unassign(
    pool: &PgPool,
    project_id: i64,
    asset_id: i64,
    tag_id: i64,
) -> Result<bool, DbError> {
    Ok(sqlx::query(
        "DELETE FROM asset_tags WHERE project_id = $1 AND asset_id = $2 AND tag_id = $3",
    )
    .bind(project_id)
    .bind(asset_id)
    .bind(tag_id)
    .execute(pool)
    .await?
    .rows_affected()
        == 1)
}

/// Makes `names` the tags scans have put on the asset. Tags a person put there are left as they are. `names` must be
/// valid tag names.
pub async fn set_auto(
    connection: &mut PgConnection,
    project_id: i64,
    asset_id: i64,
    names: &[&str],
) -> Result<(), DbError> {
    sqlx::query(
        "INSERT INTO tags (project_id, name) SELECT $1, name FROM unnest($2::text[]) AS name
         ON CONFLICT (project_id, name) DO NOTHING",
    )
    .bind(project_id)
    .bind(names)
    .execute(&mut *connection)
    .await?;
    sqlx::query(
        "INSERT INTO asset_tags (project_id, asset_id, tag_id, auto)
         SELECT $1, $2, id, true FROM tags WHERE project_id = $1 AND name = ANY($3)
         ON CONFLICT DO NOTHING",
    )
    .bind(project_id)
    .bind(asset_id)
    .bind(names)
    .execute(&mut *connection)
    .await?;
    sqlx::query(
        "DELETE FROM asset_tags link USING tags t
         WHERE link.project_id = $1 AND link.asset_id = $2 AND link.auto
           AND t.project_id = link.project_id AND t.id = link.tag_id AND NOT (t.name = ANY($3))",
    )
    .bind(project_id)
    .bind(asset_id)
    .bind(names)
    .execute(&mut *connection)
    .await?;
    Ok(())
}

/// The tags of one asset, by name.
pub async fn for_asset(pool: &PgPool, project_id: i64, asset_id: i64) -> Result<Vec<Tag>, DbError> {
    Ok(sqlx::query_as(
        "SELECT t.id, t.name, a.auto FROM asset_tags a
         JOIN tags t ON t.project_id = a.project_id AND t.id = a.tag_id
         WHERE a.project_id = $1 AND a.asset_id = $2 ORDER BY t.name",
    )
    .bind(project_id)
    .bind(asset_id)
    .fetch_all(pool)
    .await?)
}

/// The tag names of many assets at once, for lists. Assets without tags are absent from the map.
pub async fn names_for_assets(
    pool: &PgPool,
    project_id: i64,
    asset_ids: &[i64],
) -> Result<HashMap<i64, Vec<String>>, DbError> {
    let rows: Vec<(i64, String)> = sqlx::query_as(
        "SELECT a.asset_id, t.name FROM asset_tags a
         JOIN tags t ON t.project_id = a.project_id AND t.id = a.tag_id
         WHERE a.project_id = $1 AND a.asset_id = ANY($2) ORDER BY a.asset_id, t.name",
    )
    .bind(project_id)
    .bind(asset_ids)
    .fetch_all(pool)
    .await?;
    let mut by_asset: HashMap<i64, Vec<String>> = HashMap::new();
    for (asset_id, name) in rows {
        by_asset.entry(asset_id).or_default().push(name);
    }
    Ok(by_asset)
}
