//! Rights from the identity provider's groups, applied at each single sign-on (optional, off by default).
//!
//! The mapping gives global admin and project roles, and takes back only what it gave: rights set by hand in Limes
//! stay as they are, and so does a demotion or removal by hand. A sign-in with a password takes the rights back too
//! ([`withdraw_all`]), because it says nothing about the groups. The last global admin and the last admin of a project always keep their role.

use serde_json::json;
use std::collections::BTreeMap;

use limes_core::role::Role;
use limes_db::{DbError, account_links, projects, record_audit_event_with_detail, users};
use sqlx::{Acquire, PgConnection, PgPool};

const ADMIN_GRANTED_ACTION: &str = "sso_global_admin_granted";
const ADMIN_WITHDRAWN_ACTION: &str = "sso_global_admin_withdrawn";
const PROJECT_GRANTED_ACTION: &str = "sso_project_role_granted";
const PROJECT_WITHDRAWN_ACTION: &str = "sso_project_role_withdrawn";
/// The mapping would have taken a role from a last admin, and did not.
const KEPT_ACTION: &str = "sso_last_admin_kept";

/// Members of `group` get `role` in the project `slug`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProjectGrant {
    pub group: String,
    pub slug: String,
    pub role: Role,
}

/// The operator's mapping from group names (exact, case-sensitive) to rights.
#[derive(Debug, Clone, Default)]
pub struct GroupMapping {
    pub admin_groups: Vec<String>,
    pub project_grants: Vec<ProjectGrant>,
}

impl GroupMapping {
    fn gives_global_admin(&self, groups: &[String]) -> bool {
        self.admin_groups.iter().any(|group| groups.contains(group))
    }

    /// The role per project; the highest one when several groups name the same project.
    fn project_roles(&self, groups: &[String]) -> BTreeMap<&str, Role> {
        let mut roles = BTreeMap::new();
        for grant in &self.project_grants {
            if groups.contains(&grant.group) {
                let role = roles.entry(grant.slug.as_str()).or_insert(grant.role);
                *role = (*role).max(grant.role);
            }
        }
        roles
    }
}

/// `None` when a last admin would have lost the role: the statement is undone and the transaction goes on.
fn unless_last_admin<T>(result: Result<T, DbError>) -> Result<Option<T>, DbError> {
    match result {
        Ok(value) => Ok(Some(value)),
        Err(DbError::LastAdmin | DbError::LastGlobalAdmin) => Ok(None),
        Err(error) => Err(error),
    }
}

/// Brings the user's mapped rights in line with `groups`, in one transaction. Every change is audited.
pub async fn apply(
    pool: &PgPool,
    mapping: &GroupMapping,
    user: &users::User,
    groups: &[String],
) -> Result<(), DbError> {
    let mut transaction = pool.begin().await?;
    apply_global_admin(&mut transaction, mapping.gives_global_admin(groups), user).await?;
    apply_projects(&mut transaction, &mapping.project_roles(groups), user).await?;
    transaction.commit().await?;
    Ok(())
}

/// Takes back every right the mapping gave, except a last admin's. Used when someone signs in with a password: the
/// provider has not confirmed their groups, and may have closed their account. The next single sign-on gives the
/// rights again.
pub(crate) async fn withdraw_all(
    connection: &mut PgConnection,
    user: &users::User,
) -> Result<(), DbError> {
    apply_global_admin(connection, false, user).await?;
    apply_projects(connection, &BTreeMap::new(), user).await
}

async fn apply_global_admin(
    connection: &mut PgConnection,
    is_wanted: bool,
    user: &users::User,
) -> Result<(), DbError> {
    let action = if is_wanted {
        let is_granted = users::grant_admin_from_sso(&mut *connection, user.id).await?;
        if is_granted {
            // A password link handed out for an ordinary account must not open an admin's.
            account_links::delete_for_user(&mut *connection, user.id).await?;
        }
        is_granted.then_some(ADMIN_GRANTED_ACTION)
    } else {
        let mut savepoint = connection.begin().await?;
        let result = users::withdraw_admin_from_sso(&mut *savepoint, user.id).await;
        match unless_last_admin(result)? {
            Some(is_changed) => {
                savepoint.commit().await?;
                is_changed.then_some(ADMIN_WITHDRAWN_ACTION)
            }
            None => {
                savepoint.rollback().await?;
                Some(KEPT_ACTION)
            }
        }
    };
    if let Some(action) = action {
        record_audit_event_with_detail(
            connection,
            Some(user.id),
            None,
            action,
            &user.username,
            &json!({"user_id": user.id, "source": "sso_groups"}),
        )
        .await?;
    }
    Ok(())
}

async fn apply_projects(
    connection: &mut PgConnection,
    wanted: &BTreeMap<&str, Role>,
    user: &users::User,
) -> Result<(), DbError> {
    let current = projects::sso_memberships(&mut *connection, user.id).await?;
    for (project_id, slug) in current {
        if wanted.contains_key(slug.as_str()) {
            continue;
        }
        let mut savepoint = connection.begin().await?;
        let result = projects::withdraw_role_from_sso(&mut *savepoint, project_id, user.id).await;
        let action = if unless_last_admin(result)?.is_some() {
            savepoint.commit().await?;
            PROJECT_WITHDRAWN_ACTION
        } else {
            savepoint.rollback().await?;
            KEPT_ACTION
        };
        record_audit_event_with_detail(
            &mut *connection,
            Some(user.id),
            Some(project_id),
            action,
            &user.username,
            &json!({"user_id": user.id, "source": "sso_groups"}),
        )
        .await?;
    }
    for (slug, role) in wanted {
        // A name that is not a project gives nothing.
        let Some(project) = projects::find_by_slug(&mut *connection, slug).await? else {
            continue;
        };
        let mut savepoint = connection.begin().await?;
        let result =
            projects::grant_role_from_sso(&mut *savepoint, project.id, user.id, *role).await;
        let (action, target) = match unless_last_admin(result)? {
            Some(is_changed) => {
                savepoint.commit().await?;
                if !is_changed {
                    continue;
                }
                let target = format!("{}:{}", user.username, role.as_str());
                (PROJECT_GRANTED_ACTION, target)
            }
            None => {
                savepoint.rollback().await?;
                (KEPT_ACTION, user.username.clone())
            }
        };
        record_audit_event_with_detail(
            &mut *connection,
            Some(user.id),
            Some(project.id),
            action,
            &target,
            &json!({"user_id": user.id, "role": role.as_str(), "source": "sso_groups"}),
        )
        .await?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn groups_match_exactly_and_the_highest_role_wins() {
        let grant = |group: &str, slug: &str, role| ProjectGrant {
            group: group.into(),
            slug: slug.into(),
            role,
        };
        let mapping = GroupMapping {
            admin_groups: vec!["admins".into()],
            project_grants: vec![
                grant("ops", "alpha", Role::Admin),
                grant("staff", "alpha", Role::ReadOnly),
                grant("staff", "beta", Role::Standard),
            ],
        };
        let groups = |names: &[&str]| names.iter().map(|n| (*n).to_owned()).collect::<Vec<_>>();
        assert!(mapping.gives_global_admin(&groups(&["x", "admins"])));
        for near in ["Admins", "admins ", "admin", "admins2"] {
            assert!(!mapping.gives_global_admin(&groups(&[near])), "{near}");
        }
        assert_eq!(
            mapping.project_roles(&groups(&["staff", "ops"])),
            BTreeMap::from([("alpha", Role::Admin), ("beta", Role::Standard)])
        );
        assert!(mapping.project_roles(&[]).is_empty());
    }
}
