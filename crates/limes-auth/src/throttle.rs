//! Login rate limiting, in memory (one web process). Failures are counted in a sliding window per client address
//! and, separately, per lower-cased username. Once a key reaches its limit it is locked until enough old failures
//! age out. A success clears the username counter only: it must not let an attacker reset the address counter by
//! logging in to an account of their own.
//!
//! The limiter fails closed: if its state cannot be read, the attempt is refused.

use std::collections::{HashMap, VecDeque};
use std::hash::Hash;
use std::net::{IpAddr, Ipv6Addr};
use std::sync::Mutex;
use std::time::{Duration, Instant};

pub const MAX_FAILURES_PER_IP: usize = 10;
pub const MAX_FAILURES_PER_USERNAME: usize = 5;
pub const FAILURE_WINDOW: Duration = Duration::from_secs(15 * 60);
/// Upper bound on tracked keys in each table, so spraying many addresses or names cannot exhaust memory.
pub const MAX_TRACKED_KEYS: usize = 10_000;
/// Longer names cannot exist (the `users` table limits them), so a longer key adds nothing but memory.
const MAX_USERNAME_KEY_CHARS: usize = 150;
/// IPv6 clients usually control a whole /64, so that is the unit counted.
const IPV6_NETWORK_BITS: u32 = 64;

/// Too many recent failures, or the limiter could not decide.
#[derive(Debug, thiserror::Error)]
#[error("too many failed login attempts")]
pub struct Throttled;

#[derive(Debug, Clone, Copy)]
pub struct ThrottleConfig {
    pub max_failures_per_ip: usize,
    pub max_failures_per_username: usize,
    pub window: Duration,
    pub max_tracked_keys: usize,
}

impl Default for ThrottleConfig {
    fn default() -> Self {
        Self {
            max_failures_per_ip: MAX_FAILURES_PER_IP,
            max_failures_per_username: MAX_FAILURES_PER_USERNAME,
            window: FAILURE_WINDOW,
            max_tracked_keys: MAX_TRACKED_KEYS,
        }
    }
}

/// Failure times per key, oldest first.
struct FailureLog<Key> {
    failures: HashMap<Key, VecDeque<Instant>>,
}

impl<Key: Hash + Eq + Clone> FailureLog<Key> {
    fn new() -> Self {
        Self {
            failures: HashMap::new(),
        }
    }

    fn recent_failures(&mut self, key: &Key, now: Instant, window: Duration) -> usize {
        let Some(times) = self.failures.get_mut(key) else {
            return 0;
        };
        drop_expired(times, now, window);
        let count = times.len();
        if count == 0 {
            self.failures.remove(key);
        }
        count
    }

    fn record(&mut self, key: Key, now: Instant, window: Duration, max_keys: usize) {
        if !self.failures.contains_key(&key) && self.failures.len() >= max_keys {
            self.make_room(now, window, max_keys);
        }
        self.failures.entry(key).or_default().push_back(now);
    }

    /// Drops keys whose failures have all expired; if the table is still full, drops the key that failed longest
    /// ago, which is the one closest to being forgotten anyway.
    fn make_room(&mut self, now: Instant, window: Duration, max_keys: usize) {
        self.failures.retain(|_, times| {
            drop_expired(times, now, window);
            !times.is_empty()
        });
        if self.failures.len() < max_keys {
            return;
        }
        let stalest = self
            .failures
            .iter()
            .min_by_key(|(_, times)| times.back().copied())
            .map(|(key, _)| key.clone());
        if let Some(key) = stalest {
            self.failures.remove(&key);
        }
    }

    fn clear(&mut self, key: &Key) {
        self.failures.remove(key);
    }
}

fn drop_expired(times: &mut VecDeque<Instant>, now: Instant, window: Duration) {
    while times
        .front()
        .is_some_and(|&failed_at| now.saturating_duration_since(failed_at) >= window)
    {
        times.pop_front();
    }
}

struct State {
    by_ip: FailureLog<IpAddr>,
    by_username: FailureLog<String>,
}

pub struct LoginThrottle {
    config: ThrottleConfig,
    state: Mutex<State>,
}

impl Default for LoginThrottle {
    fn default() -> Self {
        Self::new(ThrottleConfig::default())
    }
}

impl LoginThrottle {
    pub fn new(config: ThrottleConfig) -> Self {
        Self {
            config,
            state: Mutex::new(State {
                by_ip: FailureLog::new(),
                by_username: FailureLog::new(),
            }),
        }
    }

    /// `Ok` when this address and username may try a password now.
    pub fn check(&self, ip: IpAddr, username: &str) -> Result<(), Throttled> {
        self.check_at(ip, username, Instant::now())
    }

    pub fn record_failure(&self, ip: IpAddr, username: &str) {
        self.record_failure_at(ip, username, Instant::now());
    }

    /// Forgets the failures of this username (not of the address).
    pub fn record_success(&self, username: &str) {
        if let Ok(mut state) = self.state.lock() {
            state.by_username.clear(&username_key(username));
        }
    }

    fn check_at(&self, ip: IpAddr, username: &str, now: Instant) -> Result<(), Throttled> {
        let mut state = self.state.lock().map_err(|_| Throttled)?;
        let window = self.config.window;
        let ip_failures = state.by_ip.recent_failures(&ip_key(ip), now, window);
        let username_failures =
            state
                .by_username
                .recent_failures(&username_key(username), now, window);
        let is_locked = ip_failures >= self.config.max_failures_per_ip
            || username_failures >= self.config.max_failures_per_username;
        if is_locked { Err(Throttled) } else { Ok(()) }
    }

    fn record_failure_at(&self, ip: IpAddr, username: &str, now: Instant) {
        // A poisoned lock cannot be written, but `check` refuses on it as well, so nothing slips through.
        let Ok(mut state) = self.state.lock() else {
            return;
        };
        let (window, max_keys) = (self.config.window, self.config.max_tracked_keys);
        state.by_ip.record(ip_key(ip), now, window, max_keys);
        state
            .by_username
            .record(username_key(username), now, window, max_keys);
    }
}

fn ip_key(ip: IpAddr) -> IpAddr {
    match ip.to_canonical() {
        IpAddr::V6(v6) => {
            let network_mask = u128::MAX << (128 - IPV6_NETWORK_BITS);
            IpAddr::V6(Ipv6Addr::from(u128::from(v6) & network_mask))
        }
        v4 => v4,
    }
}

fn username_key(username: &str) -> String {
    username
        .to_lowercase()
        .chars()
        .take(MAX_USERNAME_KEY_CHARS)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const ALICE: &str = "alice";

    fn ip(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    fn fail_times(
        throttle: &LoginThrottle,
        ip: IpAddr,
        username: &str,
        times: usize,
        now: Instant,
    ) {
        for _ in 0..times {
            throttle.record_failure_at(ip, username, now);
        }
    }

    #[test]
    fn a_username_is_locked_after_its_limit_and_other_names_are_not() {
        let (throttle, now) = (LoginThrottle::default(), Instant::now());
        // Different addresses each time, so only the username counter reaches its limit.
        for index in 0..MAX_FAILURES_PER_USERNAME {
            assert!(
                throttle
                    .check_at(ip(&format!("10.0.0.{index}")), ALICE, now)
                    .is_ok()
            );
            throttle.record_failure_at(ip(&format!("10.0.0.{index}")), ALICE, now);
        }
        assert!(throttle.check_at(ip("10.9.9.9"), ALICE, now).is_err());
        assert!(throttle.check_at(ip("10.9.9.9"), "bob", now).is_ok());
    }

    #[test]
    fn an_address_is_locked_after_its_limit_whatever_the_username() {
        let (throttle, now) = (LoginThrottle::default(), Instant::now());
        for index in 0..MAX_FAILURES_PER_IP {
            assert!(
                throttle
                    .check_at(ip("203.0.113.1"), &format!("user{index}"), now)
                    .is_ok()
            );
            throttle.record_failure_at(ip("203.0.113.1"), &format!("user{index}"), now);
        }
        assert!(throttle.check_at(ip("203.0.113.1"), "fresh", now).is_err());
        assert!(throttle.check_at(ip("203.0.113.2"), "fresh", now).is_ok());
    }

    #[test]
    fn usernames_are_compared_case_insensitively() {
        let (throttle, now) = (LoginThrottle::default(), Instant::now());
        for name in ["Alice", "ALICE", "alice", "aLiCe", "AlIcE"] {
            throttle.record_failure_at(ip("10.0.0.1"), name, now);
        }
        assert!(throttle.check_at(ip("10.0.0.2"), "alice", now).is_err());
    }

    #[test]
    fn the_lock_lifts_as_failures_leave_the_window() {
        let (throttle, start) = (LoginThrottle::default(), Instant::now());
        fail_times(
            &throttle,
            ip("10.0.0.1"),
            ALICE,
            MAX_FAILURES_PER_USERNAME,
            start,
        );
        let almost = start + FAILURE_WINDOW - Duration::from_secs(1);
        assert!(throttle.check_at(ip("10.0.0.2"), ALICE, almost).is_err());
        assert!(
            throttle
                .check_at(ip("10.0.0.2"), ALICE, start + FAILURE_WINDOW)
                .is_ok()
        );
    }

    #[test]
    fn the_window_slides_so_one_old_failure_alone_does_not_keep_a_lock() {
        let (throttle, start) = (LoginThrottle::default(), Instant::now());
        let step = FAILURE_WINDOW / 10;
        // One failure per step: the window never holds more than the limit's worth for long.
        for index in 0..MAX_FAILURES_PER_USERNAME as u32 {
            throttle.record_failure_at(ip("10.0.0.1"), ALICE, start + step * index);
        }
        let first_expires = start + FAILURE_WINDOW;
        assert!(
            throttle
                .check_at(
                    ip("10.0.0.2"),
                    ALICE,
                    first_expires - Duration::from_secs(1)
                )
                .is_err()
        );
        assert!(
            throttle
                .check_at(ip("10.0.0.2"), ALICE, first_expires)
                .is_ok()
        );
    }

    #[test]
    fn success_clears_the_username_but_not_the_address() {
        let (throttle, now) = (LoginThrottle::default(), Instant::now());
        fail_times(
            &throttle,
            ip("10.0.0.1"),
            ALICE,
            MAX_FAILURES_PER_USERNAME,
            now,
        );
        throttle.record_success("ALICE");
        assert!(throttle.check_at(ip("10.0.0.2"), ALICE, now).is_ok());
        // The five failures from 10.0.0.1 still count against that address.
        fail_times(
            &throttle,
            ip("10.0.0.1"),
            "other",
            MAX_FAILURES_PER_IP - MAX_FAILURES_PER_USERNAME,
            now,
        );
        assert!(throttle.check_at(ip("10.0.0.1"), "someone", now).is_err());
    }

    #[test]
    fn ipv6_addresses_in_one_slash_64_share_a_counter() {
        let (throttle, now) = (LoginThrottle::default(), Instant::now());
        for index in 0..MAX_FAILURES_PER_IP {
            throttle.record_failure_at(ip(&format!("2001:db8:1:2::{index:x}")), "x", now);
        }
        assert!(
            throttle
                .check_at(ip("2001:db8:1:2:ffff::1"), "y", now)
                .is_err()
        );
        assert!(throttle.check_at(ip("2001:db8:1:3::1"), "y", now).is_ok());
    }

    #[test]
    fn tracked_keys_are_capped_and_stale_keys_go_first() {
        let config = ThrottleConfig {
            max_tracked_keys: 3,
            ..ThrottleConfig::default()
        };
        let (throttle, start) = (LoginThrottle::new(config), Instant::now());
        for index in 0..20u64 {
            let at = start + Duration::from_secs(index);
            throttle.record_failure_at(ip(&format!("10.0.0.{index}")), &format!("user{index}"), at);
            let state = throttle.state.lock().unwrap();
            assert!(state.by_ip.failures.len() <= 3);
            assert!(state.by_username.failures.len() <= 3);
        }
        // The most recent offenders are still remembered; the oldest were evicted.
        let state = throttle.state.lock().unwrap();
        assert!(state.by_ip.failures.contains_key(&ip("10.0.0.19")));
        assert!(!state.by_ip.failures.contains_key(&ip("10.0.0.0")));
    }

    #[test]
    fn expired_keys_are_dropped_before_live_ones_are_evicted() {
        let config = ThrottleConfig {
            max_tracked_keys: 2,
            ..ThrottleConfig::default()
        };
        let (throttle, start) = (LoginThrottle::new(config), Instant::now());
        throttle.record_failure_at(ip("10.0.0.1"), "a", start);
        throttle.record_failure_at(
            ip("10.0.0.2"),
            "b",
            start + FAILURE_WINDOW - Duration::from_secs(1),
        );
        throttle.record_failure_at(ip("10.0.0.3"), "c", start + FAILURE_WINDOW);
        let state = throttle.state.lock().unwrap();
        assert!(!state.by_ip.failures.contains_key(&ip("10.0.0.1")));
        assert!(state.by_ip.failures.contains_key(&ip("10.0.0.2")));
        assert!(state.by_ip.failures.contains_key(&ip("10.0.0.3")));
    }

    #[test]
    fn very_long_usernames_are_bounded_in_memory() {
        assert_eq!(
            username_key(&"A".repeat(10_000)).len(),
            MAX_USERNAME_KEY_CHARS
        );
    }

    #[test]
    fn an_unreadable_state_refuses_the_attempt() {
        let throttle = LoginThrottle::default();
        let poisoning = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _guard = throttle.state.lock().unwrap();
            panic!("poison the lock");
        }));
        assert!(poisoning.is_err());
        assert!(throttle.check(ip("10.0.0.1"), ALICE).is_err());
    }
}
