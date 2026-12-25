//! Routes of area B: targets, inventory and service detail.
//!
//! A new page module of this area is declared here and lives in `pages/area_inventory/`.

use limes_core::role::Role;

use super::{
    assets, changes, graph, inventory, monitoring, review, roots, screenshots, subsidiaries,
    targets, vendors,
};
use crate::{policy::Policy, routing::PolicyRouter};

pub(super) fn routes(router: PolicyRouter) -> PolicyRouter {
    let read_only = Policy::ProjectRole(Role::ReadOnly);
    let standard = Policy::ProjectRole(Role::Standard);
    router
        .get("/projects/{slug}/vendors", read_only, vendors::list)
        .post(
            "/projects/{slug}/vendors",
            Policy::ProjectRole(Role::Admin),
            vendors::create,
        )
        .get("/projects/{slug}/vendors.csv", read_only, vendors::export)
        .post(
            "/projects/{slug}/vendors/settings",
            Policy::ProjectRole(Role::Admin),
            vendors::settings,
        )
        .get(
            "/projects/{slug}/vendors/{vendor_id}",
            read_only,
            vendors::show,
        )
        .post(
            "/projects/{slug}/vendors/{vendor_id}",
            Policy::ProjectRole(Role::Standard),
            vendors::update,
        )
        .post(
            "/projects/{slug}/vendors/{vendor_id}/delete",
            Policy::ProjectRole(Role::Admin),
            vendors::delete,
        )
        .post(
            "/projects/{slug}/vendors/{vendor_id}/check",
            Policy::ProjectRole(Role::Standard),
            vendors::check,
        )
        .post(
            "/projects/{slug}/vendors/{vendor_id}/questionnaires",
            Policy::ProjectRole(Role::Standard),
            vendors::create_questionnaire,
        )
        .get(
            "/projects/{slug}/vendors/{vendor_id}/questionnaires/{questionnaire_id}",
            read_only,
            vendors::show_questionnaire,
        )
        .post(
            "/projects/{slug}/vendors/{vendor_id}/questionnaires/{questionnaire_id}",
            Policy::ProjectRole(Role::Standard),
            vendors::save_questionnaire,
        )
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
        .get("/projects/{slug}/attack-paths", read_only, graph::show)
        .get("/projects/{slug}/monitoring", read_only, monitoring::show)
        .post(
            "/projects/{slug}/monitoring/{asset_id}",
            standard,
            monitoring::toggle,
        )
        .post(
            "/projects/{slug}/assets/{asset_id}/notes",
            standard,
            assets::add_note,
        )
}
