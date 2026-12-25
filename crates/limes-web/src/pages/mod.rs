//! The pages. Each submodule adds its routes through the [`PolicyRouter`]; nothing here may call axum's
//! `Router::route` directly (a test enforces that).

mod account;
mod account_link;
mod admin;
mod alerts;
mod assets;
mod attack_paths;
mod audit;
mod changes;
mod cves;
mod exclusions;
mod finding_list;
mod findings;
mod graph;
mod health;
mod home;
mod inventory;
mod issues;
mod legacy;
mod login;
mod login_code;
mod manual_findings;
mod members;
mod monitoring;
mod notifications;
mod overview;
mod portfolios;
mod projects;
mod remediation;
mod remediation_rules;
mod reports;
mod review;
mod roots;
mod scan_identity;
mod scan_level;
mod scans;
mod screenshots;
mod search;
mod settings;
mod siem;
mod sla;
mod sso;
mod sso_settings;
mod subsidiaries;
pub(crate) mod support;
mod targets;
mod tokens;
mod users;
mod waivers;
mod workers;
mod zones;

use limes_core::role::Role;

use crate::{policy::Policy, routing::PolicyRouter};
pub use support::{run_state_class, unix_now};

/// Where a person sets a password with a one-time link. The code is in the fragment, so it reaches no server log.
pub const PASSWORD_LINK_PATH: &str = "/account/link";
const ACCOUNT_URL: &str = "/settings/account";
const STATIC_URL_PREFIX: &str = "/static";

pub fn routes(router: PolicyRouter) -> PolicyRouter {
    let read_only = Policy::ProjectRole(Role::ReadOnly);
    let standard = Policy::ProjectRole(Role::Standard);
    let router = router
        .get("/healthz", Policy::Public, health::healthz)
        .get("/login", Policy::Public, login::form)
        .post("/login", Policy::Public, login::submit)
        .get("/login/code", Policy::Public, login_code::form)
        .post("/login/code", Policy::Public, login_code::submit)
        .get("/login/oidc", Policy::Public, sso::start)
        .get("/login/oidc/callback", Policy::Public, sso::callback)
        .get(PASSWORD_LINK_PATH, Policy::Public, account_link::form)
        .post(PASSWORD_LINK_PATH, Policy::Public, account_link::submit)
        .post("/logout", Policy::Authenticated, login::logout)
        .get("/", Policy::Authenticated, home::index)
        .post("/projects", Policy::GlobalAdmin, projects::create)
        .get("/projects/{slug}", read_only, overview::show)
        .get("/projects/{slug}/search", read_only, search::show)
        .get("/projects/{slug}/assets", read_only, assets::list)
        .post("/projects/{slug}/assets", standard, assets::add)
        .post("/projects/{slug}/assets/bulk", standard, targets::add_bulk)
        .get("/projects/{slug}/changes", read_only, changes::list)
        .get("/projects/{slug}/targets", read_only, roots::list)
        .get(
            "/projects/{slug}/targets/{target_id}",
            read_only,
            roots::show,
        )
        .get(
            "/projects/{slug}/subsidiaries",
            read_only,
            subsidiaries::list,
        )
        .post(
            "/projects/{slug}/subsidiaries",
            Policy::ProjectRole(Role::Admin),
            subsidiaries::create,
        )
        .post(
            "/projects/{slug}/subsidiaries/{subsidiary_id}/delete",
            Policy::ProjectRole(Role::Admin),
            subsidiaries::delete,
        )
        .post(
            "/projects/{slug}/targets/{target_id}/subsidiary",
            Policy::ProjectRole(Role::Admin),
            subsidiaries::assign,
        )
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
            "/projects/{slug}/assets/services",
            read_only,
            inventory::services,
        )
        .get(
            "/projects/{slug}/assets/services.csv",
            read_only,
            inventory::services_csv,
        )
        .get(
            "/projects/{slug}/assets/waf",
            read_only,
            inventory::waf_page,
        )
        .get(
            "/projects/{slug}/assets/waf.csv",
            read_only,
            inventory::waf_csv,
        )
        .post(
            "/projects/{slug}/assets/waf/audit",
            standard,
            inventory::waf_audit_run,
        )
        .post(
            "/projects/{slug}/assets/waf/audit-switch",
            Policy::ProjectRole(Role::Admin),
            inventory::waf_audit_switch,
        )
        .get("/projects/{slug}/assets/ports", read_only, inventory::ports)
        .get(
            "/projects/{slug}/assets/ports.csv",
            read_only,
            inventory::ports_csv,
        )
        .get(
            "/projects/{slug}/assets/technologies",
            read_only,
            inventory::technologies,
        )
        .get(
            "/projects/{slug}/assets/technologies.csv",
            read_only,
            inventory::technologies_csv,
        )
        .get(
            "/projects/{slug}/assets/certificates",
            read_only,
            inventory::certificates,
        )
        .get(
            "/projects/{slug}/assets/certificates.csv",
            read_only,
            inventory::certificates_csv,
        )
        .get("/projects/{slug}/assets/ips", read_only, inventory::ips)
        .get(
            "/projects/{slug}/assets/ips.csv",
            read_only,
            inventory::ips_csv,
        )
        .get(
            "/projects/{slug}/assets/{asset_id}",
            read_only,
            assets::show,
        )
        .get(
            "/projects/{slug}/screenshots/{screenshot_id}",
            read_only,
            screenshots::show,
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
        .post("/projects/{slug}/tags", standard, assets::create_tag)
        .post(
            "/projects/{slug}/assets/{asset_id}/tags",
            standard,
            assets::add_tag,
        )
        .post(
            "/projects/{slug}/assets/{asset_id}/tags/{tag_id}/remove",
            standard,
            assets::remove_tag,
        )
        .get("/projects/{slug}/review", read_only, review::list)
        .post("/projects/{slug}/review", standard, review::decide)
        .post(
            "/projects/{slug}/review/auto-approval",
            Policy::ProjectRole(Role::Admin),
            review::set_auto_approval,
        )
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
        .get("/projects/{slug}/findings", read_only, finding_list::list)
        .post(
            "/projects/{slug}/findings/waive",
            standard,
            finding_list::waive_selected,
        )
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
        .post(
            "/projects/{slug}/findings/{finding_id}/claim-fix",
            standard,
            findings::claim_fix,
        )
        .post(
            "/projects/{slug}/findings/{finding_id}/resolve",
            standard,
            findings::resolve,
        )
        .get(
            "/projects/{slug}/assets/{asset_id}/findings/new",
            standard,
            manual_findings::form,
        )
        .post(
            "/projects/{slug}/assets/{asset_id}/findings",
            standard,
            manual_findings::create,
        )
        .post(
            "/projects/{slug}/findings/{finding_id}/accept-page",
            standard,
            findings::accept_page,
        )
        .get("/projects/{slug}/attack-paths", read_only, graph::show)
        .get("/projects/{slug}/findings/issues", read_only, issues::list)
        .post(
            "/projects/{slug}/findings/issues/waive",
            standard,
            issues::waive,
        )
        .get("/projects/{slug}/findings/cves", read_only, cves::list)
        .get(
            "/projects/{slug}/findings/waivers",
            read_only,
            waivers::list,
        )
        .get("/projects/{slug}/issues", read_only, legacy::issues)
        .get(
            "/projects/{slug}/vulnerabilities",
            read_only,
            legacy::vulnerabilities,
        )
        .get("/projects/{slug}/waivers", read_only, legacy::waivers)
        .get(
            "/projects/{slug}/waivers/{waiver_id}",
            read_only,
            legacy::waiver,
        )
        .get("/projects/{slug}/monitoring", read_only, monitoring::show)
        .post(
            "/projects/{slug}/monitoring/{asset_id}",
            standard,
            monitoring::toggle,
        )
        .post(
            "/projects/{slug}/findings/{finding_id}/notes",
            standard,
            findings::add_note,
        )
        .get(
            "/projects/{slug}/findings/waivers/{waiver_id}",
            read_only,
            waivers::show,
        )
        .post(
            "/projects/{slug}/findings/waivers/{waiver_id}/notes",
            standard,
            waivers::add_note,
        )
        .post(
            "/projects/{slug}/remediation/{request_id}/notes",
            standard,
            remediation::add_note,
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
        .post(
            "/projects/{slug}/remediation/{request_id}/priority",
            standard,
            remediation::set_priority,
        )
        .post(
            "/projects/{slug}/remediation/{request_id}/findings",
            standard,
            remediation::add_finding,
        )
        .post(
            "/projects/{slug}/remediation/{request_id}/findings/{finding_id}/remove",
            standard,
            remediation::remove_finding,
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
        .post(
            "/projects/{slug}/reports/{report_id}/delete",
            Policy::ProjectRole(Role::Admin),
            reports::delete,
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
            "/projects/{slug}/sla",
            Policy::ProjectRole(Role::Admin),
            sla::page,
        )
        .post(
            "/projects/{slug}/sla",
            Policy::ProjectRole(Role::Admin),
            sla::save,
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
            "/projects/{slug}/remediation-rules",
            Policy::ProjectRole(Role::Admin),
            remediation_rules::page,
        )
        .post(
            "/projects/{slug}/remediation-rules",
            Policy::ProjectRole(Role::Admin),
            remediation_rules::create,
        )
        .post(
            "/projects/{slug}/remediation-rules/{remediation_rule_id}/toggle",
            Policy::ProjectRole(Role::Admin),
            remediation_rules::toggle,
        )
        .post(
            "/projects/{slug}/remediation-rules/{remediation_rule_id}/delete",
            Policy::ProjectRole(Role::Admin),
            remediation_rules::delete,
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
        .get("/projects/{slug}/reports", read_only, reports::list)
        .post("/projects/{slug}/reports", standard, reports::generate)
        .get(
            "/projects/{slug}/reports/findings.csv",
            read_only,
            reports::findings_csv,
        )
        .get(
            "/projects/{slug}/reports/assets.csv",
            read_only,
            reports::assets_csv,
        )
        .get(
            "/projects/{slug}/reports/findings.xlsx",
            read_only,
            reports::findings_xlsx,
        )
        .get(
            "/projects/{slug}/reports/assets.xlsx",
            read_only,
            reports::assets_xlsx,
        )
        .get(
            "/projects/{slug}/reports/{report_id}",
            read_only,
            reports::show,
        )
        .post(
            "/projects/{slug}/reports/schedules",
            Policy::ProjectRole(Role::Admin),
            reports::save_schedule,
        )
        .post(
            "/projects/{slug}/reports/schedules/{schedule_id}/delete",
            Policy::ProjectRole(Role::Admin),
            reports::delete_schedule,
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
        );
    router.public_static_files(STATIC_URL_PREFIX)
}
