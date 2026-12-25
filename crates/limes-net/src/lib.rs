//! Guarded outbound HTTP for Limes: every request to a user-supplied target goes through this crate.
//!
//! The rules (see SECURITY.md): only http(s); no credentials in the URL; no internal names; every resolved address
//! must be public and the connection is pinned to the vetted address; redirects are never followed; no proxies, no
//! cookies; one deadline; a response size cap; TLS verification is always on.

mod allowlist;
mod error;
mod fetch;
mod records;
mod resolve;
mod url_policy;
mod visit;

pub use allowlist::host_matches_allowlist;
pub use error::NetError;
pub use fetch::{
    FetchLimits, Fetched, allowlisted_get, pinned_get, pinned_get_at, pinned_get_unless,
    pinned_post,
};
pub use records::{MAX_RECORD_CHARS, MAX_RECORDS, RecordAnswer, RecordKind, SystemRecordResolver};
pub use resolve::{Resolve, SystemResolver, resolve_vetted};
pub use url_policy::{vet_oob_origin, vet_url};
pub use visit::{Certificate, CertificateProblem, HomeVisit, visit_home_page};
