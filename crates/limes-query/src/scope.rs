//! Who is calling and what they may see: the caller, the project scope and the checks that guard every query.
//! Every query in this crate takes a [`Scope`], and filters on the project id inside it.

use limes_core::role::Role;
use limes_db::projects::{self, Project};
use sqlx::PgPool;

use crate::{Caller, failure::ToolFailure};

const MAX_SLUG_CHARS: usize = 63;

/// A project the caller may see, with their effective role in it.
#[derive(Clone)]
pub struct ProjectAccess {
    pub project: Project,
    pub role: Role,
}

pub struct Scope {
    pub pool: PgPool,
    pub caller: Caller,
    pub project: Option<ProjectAccess>,
    pub remote_workers: bool,
}

impl Scope {
    pub(crate) fn access(&self) -> Result<&ProjectAccess, ToolFailure> {
        self.project.as_ref().ok_or(ToolFailure::Internal)
    }

    pub(crate) fn project_id(&self) -> Result<i64, ToolFailure> {
        Ok(self.access()?.project.id)
    }
}

/// `^[a-z0-9][a-z0-9-]{0,62}$`, the shape of `projects.slug`.
pub fn is_valid_slug(slug: &str) -> bool {
    let mut bytes = slug.bytes();
    let starts_well = bytes
        .next()
        .is_some_and(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit());
    starts_well
        && slug.len() <= MAX_SLUG_CHARS
        && bytes.all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
}

/// The caller's access to the project with this slug. A project that does not exist and one the caller is not a
/// member of both give `NotFound`; a global admin counts as admin everywhere. The two queries run in every case.
pub async fn resolve_project(
    pool: &PgPool,
    caller: &Caller,
    slug: &str,
) -> Result<ProjectAccess, ToolFailure> {
    if !is_valid_slug(slug) {
        return Err(ToolFailure::Invalid("project must be a project slug"));
    }
    let project = projects::find_by_slug(pool, slug).await?;
    let member_role = projects::member_role(pool, caller.user_id, slug).await?;
    let effective = if caller.is_global_admin {
        Some(Role::Admin)
    } else {
        member_role
    };
    match (project, effective) {
        (Some(project), Some(role)) => Ok(ProjectAccess { project, role }),
        _ => Err(ToolFailure::NotFound),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slugs_follow_the_database_rule() {
        for ok in ["a", "alpha-1", "0x", &"a".repeat(63)] {
            assert!(is_valid_slug(ok), "{ok}");
        }
        for bad in [
            "",
            "-a",
            "A",
            "a_b",
            "a b",
            "a/b",
            "a\0",
            "é",
            &"a".repeat(64),
        ] {
            assert!(!is_valid_slug(bad), "{bad:?}");
        }
    }
}
