//! Authentication for Limes: OpenID Connect sign-in, and the local-login core (passwords, server-side sessions,
//! CSRF tokens, login throttling and the credential check that combines them). There are no HTTP routes here; the
//! web crate wires these pieces into the router.
//!
//! OpenID Connect sign-in (authorization code + PKCE) on top of the `openidconnect` crate.
//!
//! All outbound traffic to the identity provider goes through an [`HttpTransport`]; production code uses
//! [`GuardedTransport`], which is built on the guarded fetching of `limes-net`. On top of what the crate verifies
//! we restrict ID-token algorithms to RS256 and ES256, refuse RSA keys under 2048 bits, cap every response at
//! 32 KB and require a matching `azp` (see `docs/spikes/oidc.md`).

pub mod accounts;
pub mod api_tokens;
pub mod client_ip;
pub mod csrf;
pub mod groups;
mod key_limiter;
pub mod login;
mod oidc;
pub mod password;
pub mod request_guard;
pub mod session;
pub mod sso;
pub mod throttle;
pub mod totp;
mod transport;

pub use key_limiter::KeyedRateLimiter;
pub use oidc::{
    ClaimMapping, Identity, OidcError, OidcProvider, OidcSettings, PendingLogin, ProviderEndpoints,
    StoredLogin,
};
pub use transport::{GuardedTransport, HttpTransport, MAX_RESPONSE_BYTES, TransportError};
