//! Per-token limits on tool calls: calls per minute, write calls per minute and calls in flight. All in memory
//! (one process), all fail closed.

use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
    time::Duration,
};

use limes_auth::KeyedRateLimiter;

const WINDOW: Duration = Duration::from_secs(60);
/// Plan section 7, item 20.
pub const DEFAULT_CALLS_PER_MINUTE: usize = 60;
pub const DEFAULT_WRITES_PER_MINUTE: usize = 10;
pub const DEFAULT_MAX_IN_FLIGHT: usize = 4;

#[derive(Debug, Clone, Copy)]
pub struct LimitConfig {
    pub calls_per_minute: usize,
    pub writes_per_minute: usize,
    pub max_in_flight: usize,
}

impl Default for LimitConfig {
    fn default() -> Self {
        Self {
            calls_per_minute: DEFAULT_CALLS_PER_MINUTE,
            writes_per_minute: DEFAULT_WRITES_PER_MINUTE,
            max_in_flight: DEFAULT_MAX_IN_FLIGHT,
        }
    }
}

pub struct Limits {
    calls: KeyedRateLimiter,
    writes: KeyedRateLimiter,
    in_flight: Mutex<HashMap<String, usize>>,
    max_in_flight: usize,
}

/// Proof that a call may run; dropping it frees the in-flight slot.
pub struct InFlight {
    limits: Arc<Limits>,
    token: String,
}

impl Drop for InFlight {
    fn drop(&mut self) {
        if let Ok(mut in_flight) = self.limits.in_flight.lock() {
            if let Some(count) = in_flight.get_mut(&self.token) {
                *count = count.saturating_sub(1);
                if *count == 0 {
                    in_flight.remove(&self.token);
                }
            }
        }
    }
}

impl Limits {
    pub fn new(config: LimitConfig) -> Arc<Self> {
        Arc::new(Self {
            calls: KeyedRateLimiter::new(config.calls_per_minute, WINDOW),
            writes: KeyedRateLimiter::new(config.writes_per_minute, WINDOW),
            in_flight: Mutex::new(HashMap::new()),
            max_in_flight: config.max_in_flight,
        })
    }

    /// Admits one call of `token` (its public id), or `None` when a limit is reached. A write counts against the
    /// call limit and the write limit.
    pub fn admit(self: &Arc<Self>, token: &str, is_write: bool) -> Option<InFlight> {
        {
            let mut in_flight = self.in_flight.lock().ok()?;
            let count = in_flight.entry(token.to_owned()).or_insert(0);
            if *count >= self.max_in_flight {
                return None;
            }
            *count += 1;
        }
        let guard = InFlight {
            limits: self.clone(),
            token: token.to_owned(),
        };
        let allowed = self.calls.allow(token) && (!is_write || self.writes.allow(token));
        allowed.then_some(guard)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn limits(calls: usize, writes: usize, in_flight: usize) -> Arc<Limits> {
        Limits::new(LimitConfig {
            calls_per_minute: calls,
            writes_per_minute: writes,
            max_in_flight: in_flight,
        })
    }

    #[test]
    fn calls_are_limited_per_token() {
        let limits = limits(2, 10, 10);
        assert!(limits.admit("a", false).is_some());
        assert!(limits.admit("a", false).is_some());
        assert!(limits.admit("a", false).is_none());
        assert!(limits.admit("b", false).is_some());
    }

    #[test]
    fn writes_have_their_own_tighter_limit() {
        let limits = limits(10, 1, 10);
        assert!(limits.admit("a", true).is_some());
        assert!(limits.admit("a", true).is_none());
        assert!(limits.admit("a", false).is_some());
    }

    #[test]
    fn in_flight_slots_are_freed_when_the_call_ends() {
        let limits = limits(100, 100, 2);
        let first = limits.admit("a", false).unwrap();
        let _second = limits.admit("a", false).unwrap();
        assert!(limits.admit("a", false).is_none());
        drop(first);
        assert!(limits.admit("a", false).is_some());
    }
}
