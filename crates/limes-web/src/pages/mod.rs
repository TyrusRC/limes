//! The pages. Each submodule adds its routes through the [`PolicyRouter`]; nothing here may call axum's
//! `Router::route` directly (a test enforces that).

mod admin;
mod assets;
mod findings;
mod health;
mod home;
mod issues;
mod login;
mod members;
mod overview;
mod projects;
mod remediation;
mod review;
mod scans;
mod sso;
mod support;
mod tokens;

use limes_core::role::Role;

use crate::{policy::Policy, routing::PolicyRouter};

const STATIC_URL_PREFIX: &str = "/static";
const STATIC_DIRECTORY: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/static");

pub fn routes(router: PolicyRouter) -> PolicyRouter {
    let read_only = Policy::ProjectRole(Role::ReadOnly);
    let standard = Policy::ProjectRole(Role::Standard);
    let router = router
        .get("/healthz", Policy::Public, health::healthz)
        .get("/login", Policy::Public, login::form)
        .post("/login", Policy::Public, login::submit)
        .get("/login/oidc", Policy::Public, sso::start)
        .get("/login/oidc/callback", Policy::Public, sso::callback)
        .post("/logout", Policy::Authenticated, login::logout)
        .get("/", Policy::Authenticated, home::index)
        .post("/projects", Policy::GlobalAdmin, projects::create)
        .get("/projects/{slug}", read_only, overview::show)
        .get("/projects/{slug}/assets", read_only, assets::list)
        .post("/projects/{slug}/assets", standard, assets::add)
        .get(
            "/projects/{slug}/assets/{asset_id}",
            read_only,
            assets::show,
        )
        .post(
            "/projects/{slug}/assets/{asset_id}/accept",
            standard,
            assets::accept,
        )
        .post(
            "/projects/{slug}/assets/{asset_id}/reject",
            standard,
            assets::reject,
        )
        .post(
            "/projects/{slug}/assets/{asset_id}/active-testing",
            standard,
            assets::active_testing,
        )
        .post(
            "/projects/{slug}/assets/{asset_id}/cadence",
            standard,
            assets::cadence,
        )
        .get("/projects/{slug}/review", read_only, review::list)
        .post("/projects/{slug}/review", standard, review::decide)
        .get("/projects/{slug}/scans", read_only, scans::list)
        .post("/projects/{slug}/scans", standard, scans::start)
        .get("/projects/{slug}/scans/{run_id}", read_only, scans::show)
        .get(
            "/projects/{slug}/scans/{run_id}/status",
            read_only,
            scans::status,
        )
        .post(
            "/projects/{slug}/scans/{run_id}/stop",
            standard,
            scans::stop,
        )
        .get("/projects/{slug}/findings", read_only, findings::list)
        .get(
            "/projects/{slug}/findings/{finding_id}",
            read_only,
            findings::show,
        )
        .post(
            "/projects/{slug}/findings/{finding_id}/waive",
            standard,
            findings::waive,
        )
        .post(
            "/projects/{slug}/findings/{finding_id}/reopen",
            standard,
            findings::reopen,
        )
        .get("/projects/{slug}/issues", read_only, issues::list)
        .post("/projects/{slug}/issues/waive", standard, issues::waive)
        .post(
            "/projects/{slug}/findings/{finding_id}/notes",
            standard,
            findings::add_note,
        )
        .post(
            "/projects/{slug}/assets/{asset_id}/notes",
            standard,
            assets::add_note,
        )
        .get("/projects/{slug}/remediation", read_only, remediation::list)
        .post(
            "/projects/{slug}/remediation",
            standard,
            remediation::create,
        )
        .get(
            "/projects/{slug}/remediation/{request_id}",
            read_only,
            remediation::show,
        )
        .post(
            "/projects/{slug}/remediation/{request_id}/messages",
            standard,
            remediation::add_message,
        )
        .post(
            "/projects/{slug}/remediation/{request_id}/status",
            standard,
            remediation::change_status,
        )
        .post(
            "/projects/{slug}/remediation/{request_id}/owner",
            standard,
            remediation::update,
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
        .get("/settings/tokens", Policy::Authenticated, tokens::list)
        .post("/settings/tokens", Policy::Authenticated, tokens::create)
        .post(
            "/settings/tokens/{token_id}/revoke",
            Policy::Authenticated,
            tokens::revoke,
        )
        .get("/admin/users", Policy::GlobalAdmin, admin::users);
    router.public_static_files(STATIC_URL_PREFIX, STATIC_DIRECTORY)
}
