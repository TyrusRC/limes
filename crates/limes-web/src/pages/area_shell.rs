//! Routes of area A: the shell, the dashboard, search and notifications.
//!
//! A new page module of this area is declared here and lives in `pages/area_shell/`.

use limes_core::role::Role;

use super::{health, home, notifications, overview, portfolios, projects, search};
use crate::{policy::Policy, routing::PolicyRouter};

pub(super) fn routes(router: PolicyRouter) -> PolicyRouter {
    let read_only = Policy::ProjectRole(Role::ReadOnly);
    router
        .get("/healthz", Policy::Public, health::healthz)
        .get("/", Policy::Authenticated, home::index)
        .post("/projects", Policy::GlobalAdmin, projects::create)
        .get("/projects/{slug}", read_only, overview::show)
        .get("/projects/{slug}/search", read_only, search::show)
        .get("/portfolios", Policy::Authenticated, portfolios::list)
        .post("/portfolios", Policy::GlobalAdmin, portfolios::create)
        .get(
            "/portfolios/{portfolio_id}",
            Policy::Authenticated,
            portfolios::show,
        )
        .post(
            "/portfolios/{portfolio_id}/delete",
            Policy::GlobalAdmin,
            portfolios::delete,
        )
        .post(
            "/portfolios/{portfolio_id}/projects",
            Policy::GlobalAdmin,
            portfolios::add_project,
        )
        .post(
            "/portfolios/{portfolio_id}/projects/{project_id}/remove",
            Policy::GlobalAdmin,
            portfolios::remove_project,
        )
        .get(
            "/projects/{slug}/notifications",
            read_only,
            notifications::list,
        )
        .post(
            "/projects/{slug}/notifications/read-all",
            read_only,
            notifications::read_all,
        )
        .post(
            "/projects/{slug}/notifications/{notification_id}/read",
            read_only,
            notifications::read_one,
        )
}
