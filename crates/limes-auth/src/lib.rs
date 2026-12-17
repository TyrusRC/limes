//! OpenID Connect sign-in (authorization code + PKCE) on top of the `openidconnect` crate.
//!
//! All outbound traffic to the identity provider goes through an [`HttpTransport`]; production code uses
//! [`GuardedTransport`], which is built on the guarded fetching of `limes-net`. On top of what the crate verifies
//! we restrict ID-token algorithms to RS256 and ES256, refuse RSA keys under 2048 bits, cap every response at
//! 32 KB and require a matching `azp` (see `docs/spikes/oidc.md`).

mod oidc;
mod transport;

pub use oidc::{Identity, OidcError, OidcProvider, OidcSettings, PendingLogin};
pub use transport::{GuardedTransport, HttpTransport, MAX_RESPONSE_BYTES, TransportError};
