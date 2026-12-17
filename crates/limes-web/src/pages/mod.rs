//! The pages. Each submodule adds its routes through the [`PolicyRouter`]; nothing here may call axum's
//! `Router::route` directly (a test enforces that).

mod admin;
mod health;
mod home;
mod login;
mod members;
mod projects;

use limes_core::role::Role;

use crate::{policy::Policy, routing::PolicyRouter};

const STATIC_URL_PREFIX: &str = "/static";
const STATIC_DIRECTORY: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/static");

pub fn routes(router: PolicyRouter) -> PolicyRouter {
    let router = router
        .get("/healthz", Policy::Public, health::healthz)
        .get("/login", Policy::Public, login::form)
        .post("/login", Policy::Public, login::submit)
        .post("/logout", Policy::Authenticated, login::logout)
        .get("/", Policy::Authenticated, home::index)
        .post("/projects", Policy::Authenticated, projects::create)
        .get(
            "/projects/{slug}",
            Policy::ProjectRole(Role::ReadOnly),
            projects::dashboard,
        )
        .get(
            "/projects/{slug}/members",
            Policy::ProjectRole(Role::Admin),
            members::list,
        )
        .post(
            "/projects/{slug}/members",
            Policy::ProjectRole(Role::Admin),
            members::add,
        )
        .post(
            "/projects/{slug}/members/{user_id}/role",
            Policy::ProjectRole(Role::Admin),
            members::change_role,
        )
        .post(
            "/projects/{slug}/members/{user_id}/remove",
            Policy::ProjectRole(Role::Admin),
            members::remove,
        )
        .get("/admin/users", Policy::GlobalAdmin, admin::users);
    router.public_static_files(STATIC_URL_PREFIX, STATIC_DIRECTORY)
}
