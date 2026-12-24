//! Authorization. Every route declares a [`Policy`]; the guard built from it runs before the handler and
//! decides, deny by default:
//!
//! * no live session, or an inactive user: sign-in redirect (GET) or 401;
//! * a project the caller cannot see answers 404, with exactly the same body and the same database work as a
//!   project that does not exist (invariant 1);
//! * a visible project with too low a role answers 403.
//!
//! A [`ProjectScope`] can only be made by [`authorize`], so a handler that needs one cannot forget the check.

use axum::{
    extract::{FromRequestParts, RawPathParams, Request, State},
    http::{Method, StatusCode, request::Parts},
    middleware::Next,
    response::{IntoResponse, Redirect, Response},
};
use limes_core::role::Role;
use limes_db::{
    DbError, alerts,
    projects::{self, Project},
    system, users,
};
use sqlx::PgPool;

use std::sync::Arc;

use crate::{
    AppState,
    error::AppError,
    flash::{self, Flash},
    session::SessionContext,
    validation::safe_next,
    views::{self, Page, ProjectLink, Section},
};

/// Name of the path parameter that holds a project's slug in every project route.
pub const SLUG_PARAM: &str = "slug";

/// Who may call a route.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Policy {
    /// Anyone, signed in or not. Reserved for health, sign-in and static files.
    Public,
    /// Any active signed-in user.
    Authenticated,
    /// A signed-in global administrator.
    GlobalAdmin,
    /// A signed-in global administrator or auditor. Only for read-only instance pages.
    InstanceRead,
    /// A member of the project in the path with at least this role (a global admin counts as `Admin`).
    ProjectRole(Role),
}

/// The signed-in, active user behind a request. Only the policy guard creates one.
#[derive(Clone)]
pub struct Principal {
    user_id: i64,
    username: String,
    is_global_admin: bool,
    is_auditor: bool,
    csrf_token: String,
    flash: Option<Flash>,
    projects: Arc<Vec<ProjectLink>>,
}

/// The switcher lists at most this many projects; a global admin may see far more than fit in a menu.
const MAX_SWITCHER_PROJECTS: usize = 50;

impl Principal {
    pub fn user_id(&self) -> i64 {
        self.user_id
    }

    pub fn username(&self) -> &str {
        &self.username
    }

    pub fn is_global_admin(&self) -> bool {
        self.is_global_admin
    }

    /// Whose projects may be named to this user on instance pages: `None` for all of them.
    pub fn member_filter(&self) -> Option<i64> {
        (!self.is_global_admin).then_some(self.user_id)
    }

    /// What the page layout needs for this user.
    pub fn page(&self) -> Page {
        Page {
            csrf_token: self.csrf_token.clone(),
            username: Some(self.username.clone()),
            flash: self.flash,
            projects: Arc::clone(&self.projects),
            project: None,
            no_worker: false,
            is_global_admin: self.is_global_admin,
            reads_instance: self.is_global_admin || self.is_auditor,
            here: "",
        }
    }

    /// The layout of a page inside `scope`'s project, with `section` marked as current.
    pub fn page_in(&self, scope: &ProjectScope, section: Section) -> Page {
        let project = scope.project();
        let mut nav = section.nav(
            &project.name,
            &project.slug,
            scope.role().allows(Role::Admin),
            scope.unread_notifications,
        );
        nav.is_archived = project.is_archived;
        Page {
            project: Some(nav),
            no_worker: scope.no_worker,
            ..self.page()
        }
    }
}

/// Counting stops here: the badge shows `99+` beyond it, so a flood of notifications never makes the count slow.
const NAV_BADGE_CAP: i64 = 100;

/// Proof that the caller may act on one project with at least the role the route asked for. The fields are
/// private and [`authorize`] is the only constructor.
#[derive(Clone)]
pub struct ProjectScope {
    project: Project,
    role: Role,
    /// The caller's unread in-app notifications in this project, for the navigation badge. Zero until the guard
    /// has loaded it (only page requests do).
    unread_notifications: i64,
    /// No worker is alive. `false` until the guard has looked (only page requests do).
    no_worker: bool,
}

impl ProjectScope {
    pub fn project(&self) -> &Project {
        &self.project
    }

    /// The caller's effective role (`Admin` for a global admin).
    pub fn role(&self) -> Role {
        self.role
    }

    fn with_page_state(mut self, unread_notifications: i64, no_worker: bool) -> Self {
        self.unread_notifications = unread_notifications;
        self.no_worker = no_worker;
        self
    }
}

/// Why [`authorize`] said no.
#[derive(Debug, PartialEq, Eq)]
pub enum Denied {
    /// The project does not exist or the caller cannot see it; the two are indistinguishable.
    NotFound,
    /// A member, but with too low a role.
    Forbidden,
}

/// The only way to get a [`ProjectScope`]. It always runs the same two queries, whether or not the project
/// exists, so the answer's timing does not tell the cases apart.
pub async fn authorize(
    pool: &PgPool,
    principal: &Principal,
    slug: &str,
    required: Role,
) -> Result<Result<ProjectScope, Denied>, DbError> {
    let project = projects::find_by_slug(pool, slug).await?;
    let member_role = projects::member_role(pool, principal.user_id, slug).await?;
    let effective = if principal.is_global_admin {
        Some(Role::Admin)
    } else {
        member_role
    };
    Ok(match (project, effective) {
        (Some(project), Some(role)) if role.allows(required) => Ok(ProjectScope {
            project,
            role,
            unread_notifications: 0,
            no_worker: false,
        }),
        (Some(_), Some(_)) => Err(Denied::Forbidden),
        _ => Err(Denied::NotFound),
    })
}

/// What a route's guard needs to know.
#[derive(Clone)]
pub struct Guard {
    pub policy: Policy,
    pub state: AppState,
}

/// The middleware that enforces a route's policy and hands the handler its `Principal` / `ProjectScope`.
pub async fn enforce(State(guard): State<Guard>, request: Request, next: Next) -> Response {
    if guard.policy == Policy::Public {
        return next.run(request).await;
    }
    let is_secure = guard.state.config.cookie_secure;
    let (mut parts, body) = request.into_parts();
    let slug = RawPathParams::from_request_parts(&mut parts, &())
        .await
        .ok()
        .and_then(|params| {
            params
                .iter()
                .find(|(name, _)| *name == SLUG_PARAM)
                .map(|(_, value)| value.to_owned())
        });

    let principal = match resolve_principal(&guard.state, &parts).await {
        Ok(Some(principal)) => principal,
        Ok(None) => return not_signed_in(&parts),
        Err(error) => return error.into_response(),
    };

    match guard.policy {
        Policy::Public | Policy::Authenticated => {}
        Policy::GlobalAdmin => {
            if !principal.is_global_admin {
                return views::forbidden(principal.page());
            }
        }
        Policy::InstanceRead => {
            if !principal.is_global_admin && !principal.is_auditor {
                return views::forbidden(principal.page());
            }
        }
        Policy::ProjectRole(required) => {
            let Some(slug) = slug else {
                tracing::error!("a project route has no {SLUG_PARAM} path parameter");
                return AppError::MissingPolicy.into_response();
            };
            match authorize(&guard.state.pool, &principal, &slug, required).await {
                Ok(Ok(scope)) => {
                    // One indexed count per page view feeds the navigation badge; writes do not render it.
                    let scope = if parts.method == Method::GET {
                        let unread = alerts::unread_count_up_to(
                            &guard.state.pool,
                            scope.project().id,
                            principal.user_id,
                            NAV_BADGE_CAP,
                        )
                        .await
                        .unwrap_or_else(|error| {
                            tracing::warn!(%error, "could not count unread notifications");
                            0
                        });
                        let has_worker = system::has_online_worker(&guard.state.pool)
                            .await
                            .unwrap_or_else(|error| {
                                tracing::warn!(%error, "could not look for a live worker");
                                true
                            });
                        scope.with_page_state(unread, !has_worker)
                    } else {
                        scope
                    };
                    parts.extensions.insert(scope);
                }
                Ok(Err(Denied::NotFound)) => return views::not_found(principal.page()),
                Ok(Err(Denied::Forbidden)) => return views::forbidden(principal.page()),
                Err(error) => return AppError::from(error).into_response(),
            }
        }
    }
    let had_flash = principal.flash.is_some();
    parts.extensions.insert(principal);
    let mut response = next.run(Request::from_parts(parts, body)).await;
    if had_flash {
        flash::clear(&mut response, is_secure);
    }
    response
}

/// The active user of the request's live session, if any. A deactivated user is the same as nobody.
async fn resolve_principal(state: &AppState, parts: &Parts) -> Result<Option<Principal>, AppError> {
    let Some(context) = parts.extensions.get::<SessionContext>() else {
        return Ok(None);
    };
    let Some(user_id) = context.session.user_id else {
        return Ok(None);
    };
    let Some(user) = users::find_by_id(&state.pool, user_id).await? else {
        return Ok(None);
    };
    if !user.is_active {
        return Ok(None);
    }
    let mut visible = if user.is_global_admin {
        projects::list_all(&state.pool).await?
    } else {
        projects::list_for_user(&state.pool, user.id).await?
    };
    visible.truncate(MAX_SWITCHER_PROJECTS);
    let is_auditor = !user.is_global_admin
        && users::global_role(&state.pool, user.id).await?.as_deref() == Some("auditor");
    Ok(Some(Principal {
        user_id: user.id,
        username: user.username,
        is_global_admin: user.is_global_admin,
        is_auditor,
        csrf_token: context.session.csrf_token.clone(),
        flash: flash::from_headers(&parts.headers, state.config.cookie_secure),
        projects: Arc::new(visible.into_iter().map(ProjectLink::from).collect()),
    }))
}

/// A GET goes to the sign-in page and comes back afterwards; anything else is plainly 401.
fn not_signed_in(parts: &Parts) -> Response {
    if parts.method != Method::GET {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    let target = parts
        .uri
        .path_and_query()
        .map(|path| path.as_str())
        .and_then(safe_next);
    match target {
        Some(next) => {
            let encoded: String = form_urlencoded::byte_serialize(next.as_bytes()).collect();
            Redirect::to(&format!("/login?next={encoded}")).into_response()
        }
        None => Redirect::to("/login").into_response(),
    }
}

impl<S: Send + Sync> FromRequestParts<S> for Principal {
    type Rejection = AppError;

    async fn from_request_parts(parts: &mut Parts, _: &S) -> Result<Self, Self::Rejection> {
        parts
            .extensions
            .get::<Principal>()
            .cloned()
            .ok_or(AppError::MissingPolicy)
    }
}

impl<S: Send + Sync> FromRequestParts<S> for ProjectScope {
    type Rejection = AppError;

    async fn from_request_parts(parts: &mut Parts, _: &S) -> Result<Self, Self::Rejection> {
        parts
            .extensions
            .get::<ProjectScope>()
            .cloned()
            .ok_or(AppError::MissingPolicy)
    }
}
