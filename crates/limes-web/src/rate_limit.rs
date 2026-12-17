//! A small in-process request limiter keyed by client address, for the unauthenticated login endpoints. One web
//! process holds all state (plan section 3, rate limiting); it refuses when it cannot decide, so it fails closed.

use std::{
    collections::{HashMap, VecDeque},
    net::IpAddr,
    sync::Mutex,
    time::{Duration, Instant},
};

/// Requests allowed per address in one window on the login endpoints (GET and POST together).
pub const LOGIN_REQUESTS_PER_WINDOW: usize = 60;
pub const LOGIN_REQUEST_WINDOW: Duration = Duration::from_secs(60);
/// Distinct addresses remembered at once; a flood from more addresses than this is refused outright.
const MAX_TRACKED_ADDRESSES: usize = 10_000;

pub struct RequestRateLimiter {
    limit: usize,
    window: Duration,
    seen: Mutex<HashMap<IpAddr, VecDeque<Instant>>>,
}

impl RequestRateLimiter {
    pub fn new(limit: usize, window: Duration) -> Self {
        Self {
            limit,
            window,
            seen: Mutex::new(HashMap::new()),
        }
    }

    /// Counts one request from `ip`; false when it must be refused.
    pub fn allow(&self, ip: IpAddr) -> bool {
        self.allow_at(ip, Instant::now())
    }

    fn allow_at(&self, ip: IpAddr, now: Instant) -> bool {
        let Ok(mut seen) = self.seen.lock() else {
            return false;
        };
        if seen.len() >= MAX_TRACKED_ADDRESSES && !seen.contains_key(&ip) {
            seen.retain(|_, times| {
                times
                    .back()
                    .is_some_and(|last| now.duration_since(*last) < self.window)
            });
            if seen.len() >= MAX_TRACKED_ADDRESSES {
                return false;
            }
        }
        let times = seen.entry(ip).or_default();
        while times
            .front()
            .is_some_and(|first| now.duration_since(*first) >= self.window)
        {
            times.pop_front();
        }
        if times.len() >= self.limit {
            return false;
        }
        times.push_back(now);
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const WINDOW: Duration = Duration::from_secs(10);

    #[test]
    fn the_limit_applies_per_address_and_expires() {
        let limiter = RequestRateLimiter::new(2, WINDOW);
        let (first, second): (IpAddr, IpAddr) =
            ("192.0.2.1".parse().unwrap(), "192.0.2.2".parse().unwrap());
        let start = Instant::now();
        assert!(limiter.allow_at(first, start));
        assert!(limiter.allow_at(first, start));
        assert!(!limiter.allow_at(first, start));
        assert!(limiter.allow_at(second, start));
        assert!(limiter.allow_at(first, start + WINDOW));
    }
}
