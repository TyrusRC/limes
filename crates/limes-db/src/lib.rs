//! Database access for Limes: the schema (all migrations live here) and repositories.
//!
//! Repositories take a pool or an open transaction and never build SQL from caller text: every value is a bound
//! parameter.

pub mod account_links;
pub mod alerts;
pub mod api_tokens;
pub mod assets;
pub mod audit;
pub mod briefing;
pub mod dashboard;
mod error;
pub mod findings;
pub mod gated;
pub mod graph_view;
pub mod intel;
pub mod inventory;
pub mod leaks;
pub mod lookalikes;
pub mod manual_findings;
pub mod monitoring;
pub mod oidc_identities;
pub mod oidc_providers;
pub mod oob;
pub mod overview;
pub mod page_watch;
pub mod portfolios;
pub mod projects;
pub mod remediation;
pub mod remediation_rules;
pub mod reports;
pub mod request_origin;
pub mod retention;
pub mod scan_identity;
pub mod scans;
pub mod scope_rules;
pub mod screenshots;
pub mod sessions;
pub mod siem;
pub mod sla;
pub mod subsidiaries;
pub mod system;
pub mod tags;
pub mod targets;
pub mod totp;
pub mod users;
pub mod vendors;
pub mod waf_audit;
pub mod zones;

pub use audit::{record_audit_event, record_audit_event_with_detail};
pub use error::DbError;

/// Every migration of the application. One set for the whole database, because sqlx tracks versions in one table.
pub static MIGRATOR: sqlx::migrate::Migrator = sqlx::migrate!();
