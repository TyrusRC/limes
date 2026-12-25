//! The pages. Routes are registered per area (`area_*.rs`) through the [`PolicyRouter`]; nothing here may call axum's
//! `Router::route` directly (a test enforces that).

mod account;
mod account_link;
mod admin;
mod alerts;
mod area_findings;
mod area_inventory;
mod area_operations;
mod area_shell;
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
mod leaks;
mod legacy;
mod login;
mod login_code;
mod lookalikes;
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
mod vendors;
mod waivers;
mod workers;
mod zones;

use crate::routing::PolicyRouter;
pub use support::{run_state_class, unix_now};

/// Where a person sets a password with a one-time link. The code is in the fragment, so it reaches no server log.
pub const PASSWORD_LINK_PATH: &str = "/account/link";
const ACCOUNT_URL: &str = "/settings/account";
const STATIC_URL_PREFIX: &str = "/static";

pub fn routes(router: PolicyRouter) -> PolicyRouter {
    let router = area_shell::routes(router);
    let router = area_inventory::routes(router);
    let router = area_findings::routes(router);
    let router = area_operations::routes(router);
    router.public_static_files(STATIC_URL_PREFIX)
}
