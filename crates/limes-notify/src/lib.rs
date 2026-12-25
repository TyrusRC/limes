//! Alert delivery: turns outbox rows (`deliveries`) into webhook, Slack, Teams, Jira and email messages,
//! and into GitHub, GitLab and Azure DevOps issues.
//!
//! * Rule matching and outbox enqueue happen inside the database, in the transaction that records the change event
//!   (`0050_alerts.sql`), so a rolled-back event never alerts.
//! * Every outbound HTTP request goes through [`transport::HttpTransport`]; the production implementation is
//!   `limes_net::pinned_post` (public hosts only, pinned address, no redirects, https only).
//! * Messages carry ids, titles, severities and links only: the event `detail` and finding evidence are never read.
//! * Errors are short machine codes ([`SendError`]); URLs, headers, secrets and response bodies never appear.

mod azure;
mod channels;
mod config;
mod error;
mod message;
mod secrets;
mod siem;
mod tracker;
pub mod transport;
mod worker;

pub use channels::{
    Attempt, MIN_SIGNING_KEY_CHARS, validate_config, validate_secret, webhook_storage,
};
pub use config::{SmtpConfig, parse_public_url};
pub use error::{NotifyError, SendError};
pub use message::{Item, Message, single_line};
pub use secrets::{MIN_SECRET_CHARS_FOR_TAIL, seal_secret, secret_context};
pub use siem::{
    SIEM_BATCH, SIEM_SECRET_CONTEXT, siem_tick, validate_siem_config, validate_siem_secret,
};
pub use transport::{GuardedHttp, HttpTransport, MailTransport, SmtpMailer};
pub use worker::{DEFAULT_HOURLY_CAP, Deps, Outcome, deliver, digest_tick, process_one, run};
