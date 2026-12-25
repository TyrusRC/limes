//! State that both machine interfaces must share, so that one token cannot get a second budget by switching from
//! `/mcp` to `/api` (or the other way round): the per-token limits, the token verifier with its attempt limiter and
//! the per-address request limiter. Build it once at start-up and hand it to both routers.

use std::{sync::Arc, time::Duration};

use limes_auth::{KeyedRateLimiter, api_tokens::TokenVerifier};

use crate::limits::{LimitConfig, Limits};

/// Requests one client address may send to `/mcp` and `/api` together per minute, counted before any token is
/// looked at.
const REQUESTS_PER_MINUTE_PER_ADDRESS: usize = 300;
const ADDRESS_WINDOW: Duration = Duration::from_secs(60);

#[derive(Clone)]
pub struct Shared {
    pub limits: Arc<Limits>,
    pub verifier: Arc<TokenVerifier>,
    pub address_limiter: Arc<KeyedRateLimiter>,
    /// Whether remote workers are on (`LIMES_REMOTE_WORKERS`); without them no scan of an internal zone starts.
    pub remote_workers: bool,
}

impl Shared {
    pub fn new(config: LimitConfig) -> Self {
        Self {
            limits: Limits::new(config),
            verifier: Arc::new(TokenVerifier::default()),
            address_limiter: Arc::new(KeyedRateLimiter::new(
                REQUESTS_PER_MINUTE_PER_ADDRESS,
                ADDRESS_WINDOW,
            )),
            remote_workers: false,
        }
    }

    pub fn with_remote_workers(mut self, remote_workers: bool) -> Self {
        self.remote_workers = remote_workers;
        self
    }
}
