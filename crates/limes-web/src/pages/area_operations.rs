//! Routes of area D: job runs, tools, workers, integrations, settings, administration and signing in.
//!
//! A new page module of this area is declared here and lives in `pages/area_operations/`.

use limes_core::role::Role;

use super::{
    ACCOUNT_URL, PASSWORD_LINK_PATH, account, account_link, admin, alerts, audit, exclusions,
    login, login_code, members, scan_identity, scans, settings, siem, sso, sso_settings, tokens,
    users, workers, zones,
};
use crate::{policy::Policy, routing::PolicyRouter};

pub(super) fn routes(router: PolicyRouter) -> PolicyRouter {
    let read_only = Policy::ProjectRole(Role::ReadOnly);
    let standard = Policy::ProjectRole(Role::Standard);
    router
        .get("/login", Policy::Public, login::form)
        .post("/login", Policy::Public, login::submit)
        .get("/login/code", Policy::Public, login_code::form)
        .post("/login/code", Policy::Public, login_code::submit)
        .get("/login/oidc", Policy::Public, sso::start)
        .get("/login/oidc/callback", Policy::Public, sso::callback)
        .get(PASSWORD_LINK_PATH, Policy::Public, account_link::form)
        .post(PASSWORD_LINK_PATH, Policy::Public, account_link::submit)
        .post("/logout", Policy::Authenticated, login::logout)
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
        .post(
            "/projects/{slug}/scans/{run_id}/retry",
            standard,
            scans::retry,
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
        .get(
            "/projects/{slug}/settings",
            Policy::ProjectRole(Role::Admin),
            settings::page,
        )
        .post(
            "/projects/{slug}/settings/screenshots",
            Policy::ProjectRole(Role::Admin),
            settings::set_screenshots,
        )
        .post(
            "/projects/{slug}/settings/oob",
            Policy::ProjectRole(Role::Admin),
            settings::set_oob,
        )
        .post(
            "/projects/{slug}/settings/name",
            Policy::ProjectRole(Role::Admin),
            settings::rename,
        )
        .post(
            "/projects/{slug}/settings/archive",
            Policy::ProjectRole(Role::Admin),
            settings::archive,
        )
        .post(
            "/projects/{slug}/settings/restore",
            Policy::ProjectRole(Role::Admin),
            settings::restore,
        )
        .post(
            "/projects/{slug}/settings/delete",
            Policy::ProjectRole(Role::Admin),
            settings::delete,
        )
        .get(ACCOUNT_URL, Policy::Authenticated, account::show)
        .post(
            "/settings/account/password",
            Policy::Authenticated,
            account::change_password,
        )
        .post(
            "/settings/account/sessions/end",
            Policy::Authenticated,
            account::end_other_sessions,
        )
        .post(
            "/settings/account/totp/start",
            Policy::Authenticated,
            account::start_totp,
        )
        .post(
            "/settings/account/totp/confirm",
            Policy::Authenticated,
            account::confirm_totp,
        )
        .post(
            "/settings/account/totp/codes",
            Policy::Authenticated,
            account::new_recovery_codes,
        )
        .post(
            "/settings/account/totp/disable",
            Policy::Authenticated,
            account::disable_totp,
        )
        .get("/settings/tokens", Policy::Authenticated, tokens::list)
        .post("/settings/tokens", Policy::Authenticated, tokens::create)
        .post(
            "/settings/tokens/{token_id}/revoke",
            Policy::Authenticated,
            tokens::revoke,
        )
        .get(
            "/projects/{slug}/integrations",
            Policy::ProjectRole(Role::Admin),
            alerts::integrations,
        )
        .post(
            "/projects/{slug}/integrations",
            Policy::ProjectRole(Role::Admin),
            alerts::create_integration,
        )
        .get(
            "/projects/{slug}/integrations/{integration_id}/edit",
            Policy::ProjectRole(Role::Admin),
            alerts::edit_integration,
        )
        .post(
            "/projects/{slug}/integrations/{integration_id}/edit",
            Policy::ProjectRole(Role::Admin),
            alerts::update_integration,
        )
        .post(
            "/projects/{slug}/integrations/{integration_id}/test",
            Policy::ProjectRole(Role::Admin),
            alerts::test_integration,
        )
        .post(
            "/projects/{slug}/integrations/{integration_id}/delete",
            Policy::ProjectRole(Role::Admin),
            alerts::delete_integration,
        )
        .get(
            "/projects/{slug}/scan-identity",
            Policy::ProjectRole(Role::Admin),
            scan_identity::page,
        )
        .post(
            "/projects/{slug}/scan-identity",
            Policy::ProjectRole(Role::Admin),
            scan_identity::save_user_agent,
        )
        .post(
            "/projects/{slug}/scan-identity/headers",
            Policy::ProjectRole(Role::Admin),
            scan_identity::save_header,
        )
        .post(
            "/projects/{slug}/scan-identity/headers/{header_id}/delete",
            Policy::ProjectRole(Role::Admin),
            scan_identity::delete_header,
        )
        .get(
            "/projects/{slug}/scan-identity/override",
            Policy::ProjectRole(Role::Admin),
            scan_identity::override_page,
        )
        .post(
            "/projects/{slug}/scan-identity/override/headers",
            Policy::ProjectRole(Role::Admin),
            scan_identity::save_override_header,
        )
        .post(
            "/projects/{slug}/scan-identity/override/headers/{header_id}/delete",
            Policy::ProjectRole(Role::Admin),
            scan_identity::delete_override_header,
        )
        .get(
            "/projects/{slug}/exclusions",
            Policy::ProjectRole(Role::Admin),
            exclusions::page,
        )
        .post(
            "/projects/{slug}/exclusions",
            Policy::ProjectRole(Role::Admin),
            exclusions::add,
        )
        .post(
            "/projects/{slug}/exclusions/{exclusion_id}/delete",
            Policy::ProjectRole(Role::Admin),
            exclusions::remove,
        )
        .get(
            "/projects/{slug}/zones",
            Policy::ProjectRole(Role::Admin),
            zones::page,
        )
        .post(
            "/projects/{slug}/zones/{zone_id}/networks",
            Policy::ProjectRole(Role::Admin),
            zones::approve_network,
        )
        .post(
            "/projects/{slug}/zones/{zone_id}/networks/{network_id}/revoke",
            Policy::ProjectRole(Role::Admin),
            zones::revoke_network,
        )
        .post("/admin/zones", Policy::GlobalAdmin, zones::create)
        .post(
            "/admin/zones/{zone_id}/state",
            Policy::GlobalAdmin,
            zones::set_state,
        )
        .post(
            "/admin/zones/{zone_id}/workers",
            Policy::GlobalAdmin,
            zones::create_enrolment,
        )
        .post(
            "/admin/worker-enrolments/{enrolment_id}/revoke",
            Policy::GlobalAdmin,
            zones::revoke_enrolment,
        )
        .post(
            "/admin/remote-workers/{remote_worker_id}/approve",
            Policy::GlobalAdmin,
            zones::approve_worker,
        )
        .post(
            "/admin/remote-workers/{remote_worker_id}/revoke",
            Policy::GlobalAdmin,
            zones::revoke_worker,
        )
        .get(
            "/projects/{slug}/alert-rules",
            Policy::ProjectRole(Role::Admin),
            alerts::rules,
        )
        .post(
            "/projects/{slug}/alert-rules",
            Policy::ProjectRole(Role::Admin),
            alerts::create_rule,
        )
        .post(
            "/projects/{slug}/alert-rules/{rule_id}/toggle",
            Policy::ProjectRole(Role::Admin),
            alerts::toggle_rule,
        )
        .post(
            "/projects/{slug}/alert-rules/{rule_id}/delete",
            Policy::ProjectRole(Role::Admin),
            alerts::delete_rule,
        )
        .get("/admin/users", Policy::GlobalAdmin, users::list)
        .post("/admin/users", Policy::GlobalAdmin, users::create)
        .post(
            "/admin/users/{user_id}/role",
            Policy::GlobalAdmin,
            users::change_role,
        )
        .post(
            "/admin/users/{user_id}/disable",
            Policy::GlobalAdmin,
            users::disable,
        )
        .post(
            "/admin/users/{user_id}/enable",
            Policy::GlobalAdmin,
            users::enable,
        )
        .post(
            "/admin/users/{user_id}/sessions/end",
            Policy::GlobalAdmin,
            users::end_sessions,
        )
        .post(
            "/admin/users/{user_id}/link",
            Policy::GlobalAdmin,
            users::issue_link,
        )
        .post(
            "/admin/users/{user_id}/totp/reset",
            Policy::GlobalAdmin,
            users::reset_totp,
        )
        .get("/admin/sso", Policy::GlobalAdmin, sso_settings::show)
        .post("/admin/sso", Policy::GlobalAdmin, sso_settings::save)
        .post(
            "/admin/sso/discover",
            Policy::GlobalAdmin,
            sso_settings::discover,
        )
        .post(
            "/admin/sso/remove",
            Policy::GlobalAdmin,
            sso_settings::remove,
        )
        .get("/admin/workers", Policy::InstanceRead, workers::list)
        .get(
            "/admin/workers/{worker_id}",
            Policy::InstanceRead,
            workers::show,
        )
        .get("/admin/tools", Policy::InstanceRead, workers::tools)
        .get("/admin/system", Policy::GlobalAdmin, admin::system)
        .post(
            "/admin/system/jobs/{job_id}/retry",
            Policy::GlobalAdmin,
            admin::retry_job,
        )
        .get(
            "/projects/{slug}/audit",
            Policy::ProjectRole(Role::Admin),
            audit::project,
        )
        .get(
            "/projects/{slug}/audit.csv",
            Policy::ProjectRole(Role::Admin),
            audit::project_csv,
        )
        .get("/admin/audit", Policy::GlobalAdmin, audit::instance)
        .get("/admin/audit.csv", Policy::GlobalAdmin, audit::instance_csv)
        .get(
            "/admin/audit.ndjson",
            Policy::GlobalAdmin,
            audit::instance_ndjson,
        )
        .get("/admin/siem", Policy::GlobalAdmin, siem::show)
        .post("/admin/siem", Policy::GlobalAdmin, siem::save)
        .post("/admin/siem/remove", Policy::GlobalAdmin, siem::remove)
        .get(
            "/projects/{slug}/audit/{event_id}",
            Policy::ProjectRole(Role::Admin),
            audit::project_event,
        )
        .get(
            "/admin/audit/{event_id}",
            Policy::GlobalAdmin,
            audit::instance_event,
        )
}
