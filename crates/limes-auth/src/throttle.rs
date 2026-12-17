//! Login rate limiting, in memory (one web process).
//!
//! Every attempt is counted when it starts ([`LoginThrottle::check`] reserves it under the lock), not when it
//! fails, so parallel requests cannot all slip past a counter that is only updated after the slow password check.
//! A success releases its reservation; a failure simply keeps it.
//!
//! Four sliding-window counters apply, and an attempt is refused when any is full:
//! - per client address (IPv6 by /64) and per network (IPv6 /48): stops one source from guessing at scale;
//! - per (address, username) pair, strict: stops guessing at one account from one source;
//! - per username across all addresses, looser: stops a botnet spread over many addresses.
//!
//! Trade-off: a username is deliberately not hard-locked by a small counter, or anyone could lock any user out
//! by failing against their name. An attacker can now only exhaust the loose global limit (which needs many
//! attempts per window and lasts only that long) or the strict pair limit for their own address.
//!
//! The tables are bounded. When one is full, only keys with at most half their allowance used are evicted; if
//! none qualifies the new key is refused, because evicting a near-limit key would hand its attacker a reset.
//!
//! The limiter fails closed: if its state cannot be read, the attempt is refused. It also bounds how many password
//! hashes run at once ([`LoginThrottle::try_acquire_hashing`]), since each takes about 19 MiB.

use std::collections::{HashMap, VecDeque};
use std::hash::Hash;
use std::net::{IpAddr, Ipv6Addr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

pub const MAX_FAILURES_PER_IP: usize = 10;
pub const MAX_FAILURES_PER_IP_AND_USERNAME: usize = 5;
pub const MAX_FAILURES_PER_USERNAME: usize = 50;
pub const MAX_FAILURES_PER_NETWORK: usize = 50;
pub const FAILURE_WINDOW: Duration = Duration::from_secs(15 * 60);
/// Upper bound on tracked keys in each table, so spraying many addresses or names cannot exhaust memory.
pub const MAX_TRACKED_KEYS: usize = 10_000;
/// Usernames are at most this long (see `login`), so a longer key adds nothing but memory.
const MAX_USERNAME_KEY_CHARS: usize = 100;
/// IPv6 clients usually control a whole /64, and a site a whole /48.
const IPV6_ADDRESS_BITS: u32 = 64;
const IPV6_NETWORK_BITS: u32 = 48;

/// Too many recent attempts, or the limiter could not decide.
#[derive(Debug, thiserror::Error)]
#[error("too many login attempts")]
pub struct Throttled;

#[derive(Debug, Clone, Copy)]
pub struct ThrottleConfig {
    pub max_failures_per_ip: usize,
    pub max_failures_per_ip_and_username: usize,
    pub max_failures_per_username: usize,
    pub max_failures_per_network: usize,
    pub window: Duration,
    pub max_tracked_keys: usize,
    /// Password hashes allowed to run at the same time.
    pub max_concurrent_hashes: usize,
}

impl Default for ThrottleConfig {
    fn default() -> Self {
        Self {
            max_failures_per_ip: MAX_FAILURES_PER_IP,
            max_failures_per_ip_and_username: MAX_FAILURES_PER_IP_AND_USERNAME,
            max_failures_per_username: MAX_FAILURES_PER_USERNAME,
            max_failures_per_network: MAX_FAILURES_PER_NETWORK,
            window: FAILURE_WINDOW,
            max_tracked_keys: MAX_TRACKED_KEYS,
            max_concurrent_hashes: std::thread::available_parallelism().map_or(1, usize::from),
        }
    }
}

/// Attempt times per key, oldest first, with the number allowed per window.
struct AttemptLog<Key> {
    limit: usize,
    attempts: HashMap<Key, VecDeque<Instant>>,
}

impl<Key: Hash + Eq + Clone> AttemptLog<Key> {
    fn new(limit: usize) -> Self {
        Self {
            limit,
            attempts: HashMap::new(),
        }
    }

    fn recent_attempts(&mut self, key: &Key, now: Instant, window: Duration) -> usize {
        let Some(times) = self.attempts.get_mut(key) else {
            return 0;
        };
        drop_expired(times, now, window);
        let count = times.len();
        if count == 0 {
            self.attempts.remove(key);
        }
        count
    }

    /// True when one more attempt for this key would be allowed, and the table has (or can make) room for it.
    fn admits(&mut self, key: &Key, now: Instant, window: Duration, max_keys: usize) -> bool {
        if self.recent_attempts(key, now, window) >= self.limit {
            return false;
        }
        self.attempts.contains_key(key)
            || self.attempts.len() < max_keys
            || self.make_room(now, window, max_keys)
    }

    fn push(&mut self, key: Key, now: Instant) {
        self.attempts.entry(key).or_default().push_back(now);
    }

    /// Drops keys whose attempts have all expired; if the table is still full, evicts the stalest key that has
    /// used at most half its allowance. Returns false when no key may be evicted.
    fn make_room(&mut self, now: Instant, window: Duration, max_keys: usize) -> bool {
        self.attempts.retain(|_, times| {
            drop_expired(times, now, window);
            !times.is_empty()
        });
        if self.attempts.len() < max_keys {
            return true;
        }
        let limit = self.limit;
        let stalest = self
            .attempts
            .iter()
            .filter(|(_, times)| times.len() * 2 <= limit)
            .min_by_key(|(_, times)| times.back().copied())
            .map(|(key, _)| key.clone());
        match stalest {
            Some(key) => self.attempts.remove(&key).is_some(),
            None => false,
        }
    }

    fn clear(&mut self, key: &Key) {
        self.attempts.remove(key);
    }

    /// Gives back the newest reservation of a key.
    fn release_one(&mut self, key: &Key) {
        let Some(times) = self.attempts.get_mut(key) else {
            return;
        };
        times.pop_back();
        if times.is_empty() {
            self.attempts.remove(key);
        }
    }
}

fn drop_expired(times: &mut VecDeque<Instant>, now: Instant, window: Duration) {
    while times
        .front()
        .is_some_and(|&attempted_at| now.saturating_duration_since(attempted_at) >= window)
    {
        times.pop_front();
    }
}

struct State {
    by_ip: AttemptLog<IpAddr>,
    by_network: AttemptLog<IpAddr>,
    by_ip_and_username: AttemptLog<(IpAddr, String)>,
    by_username: AttemptLog<String>,
}

pub struct LoginThrottle {
    config: ThrottleConfig,
    state: Mutex<State>,
    hashing: Arc<Semaphore>,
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
                by_ip: AttemptLog::new(config.max_failures_per_ip),
                by_network: AttemptLog::new(config.max_failures_per_network),
                by_ip_and_username: AttemptLog::new(config.max_failures_per_ip_and_username),
                by_username: AttemptLog::new(config.max_failures_per_username),
            }),
            hashing: Arc::new(Semaphore::new(config.max_concurrent_hashes)),
        }
    }

    /// Admits one attempt and counts it right away, or refuses. Call it once per password attempt, before the
    /// password is checked; [`Self::record_success`] gives the attempt back.
    pub fn check(&self, ip: IpAddr, username: &str) -> Result<(), Throttled> {
        self.check_at(ip, username, Instant::now())
    }

    /// Releases the reservation of a successful attempt and forgets this address's failures for this username.
    /// Other addresses' counters are kept, so a login to an account of one's own resets nothing that matters.
    pub fn record_success(&self, ip: IpAddr, username: &str) {
        let Ok(mut state) = self.state.lock() else {
            return;
        };
        let username = username_key(username);
        state.by_ip.release_one(&address_key(ip));
        state.by_network.release_one(&network_key(ip));
        state.by_username.release_one(&username);
        state.by_ip_and_username.clear(&(address_key(ip), username));
    }

    /// A permit to run one password hash, or [`Throttled`] right away when too many are running. The permit is
    /// held until dropped; there is no queue, so a flood cannot pile up memory.
    pub fn try_acquire_hashing(&self) -> Result<OwnedSemaphorePermit, Throttled> {
        Arc::clone(&self.hashing)
            .try_acquire_owned()
            .map_err(|_| Throttled)
    }

    fn check_at(&self, ip: IpAddr, username: &str, now: Instant) -> Result<(), Throttled> {
        let mut state = self.state.lock().map_err(|_| Throttled)?;
        let (window, max_keys) = (self.config.window, self.config.max_tracked_keys);
        let (address, network) = (address_key(ip), network_key(ip));
        let username = username_key(username);
        let pair = (address, username.clone());

        let is_admitted = state.by_ip.admits(&address, now, window, max_keys)
            && state.by_network.admits(&network, now, window, max_keys)
            && state
                .by_ip_and_username
                .admits(&pair, now, window, max_keys)
            && state.by_username.admits(&username, now, window, max_keys);
        if !is_admitted {
            return Err(Throttled);
        }
        state.by_ip.push(address, now);
        state.by_network.push(network, now);
        state.by_ip_and_username.push(pair, now);
        state.by_username.push(username, now);
        Ok(())
    }
}

fn mask_ipv6(address: Ipv6Addr, kept_bits: u32) -> IpAddr {
    let mask = u128::MAX << (128 - kept_bits);
    IpAddr::V6(Ipv6Addr::from(u128::from(address) & mask))
}

fn address_key(ip: IpAddr) -> IpAddr {
    match ip.to_canonical() {
        IpAddr::V6(v6) => mask_ipv6(v6, IPV6_ADDRESS_BITS),
        v4 => v4,
    }
}

fn network_key(ip: IpAddr) -> IpAddr {
    match ip.to_canonical() {
        IpAddr::V6(v6) => mask_ipv6(v6, IPV6_NETWORK_BITS),
        v4 => v4,
    }
}

/// Valid usernames are ASCII (see `login`), so ASCII lowercasing is the whole normalisation.
fn username_key(username: &str) -> String {
    username
        .chars()
        .take(MAX_USERNAME_KEY_CHARS)
        .map(|character| character.to_ascii_lowercase())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const ALICE: &str = "alice";

    fn ip(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    fn attempts(
        throttle: &LoginThrottle,
        from: IpAddr,
        username: &str,
        times: usize,
        now: Instant,
    ) {
        for _ in 0..times {
            throttle.check_at(from, username, now).unwrap();
        }
    }

    fn small_tables(max_tracked_keys: usize) -> LoginThrottle {
        LoginThrottle::new(ThrottleConfig {
            max_tracked_keys,
            ..ThrottleConfig::default()
        })
    }

    #[test]
    fn attempts_are_counted_when_they_start_so_unfinished_ones_still_count() {
        // No success or failure is ever reported: the sixth attempt is refused anyway.
        let (throttle, now) = (LoginThrottle::default(), Instant::now());
        attempts(
            &throttle,
            ip("10.0.0.1"),
            ALICE,
            MAX_FAILURES_PER_IP_AND_USERNAME,
            now,
        );
        assert!(throttle.check_at(ip("10.0.0.1"), ALICE, now).is_err());
    }

    #[test]
    fn parallel_attempts_cannot_exceed_the_limit() {
        let throttle = LoginThrottle::default();
        let admitted: usize = std::thread::scope(|scope| {
            let workers: Vec<_> = (0..64)
                .map(|_| scope.spawn(|| throttle.check(ip("10.0.0.1"), ALICE).is_ok()))
                .collect();
            workers
                .into_iter()
                .map(|worker| usize::from(worker.join().unwrap()))
                .sum()
        });
        assert_eq!(admitted, MAX_FAILURES_PER_IP_AND_USERNAME);
    }

    #[test]
    fn one_address_cannot_lock_a_user_out_from_another_address() {
        let (throttle, now) = (LoginThrottle::default(), Instant::now());
        attempts(
            &throttle,
            ip("203.0.113.1"),
            ALICE,
            MAX_FAILURES_PER_IP_AND_USERNAME,
            now,
        );
        assert!(throttle.check_at(ip("203.0.113.1"), ALICE, now).is_err());
        assert!(throttle.check_at(ip("198.51.100.2"), ALICE, now).is_ok());
        assert!(throttle.check_at(ip("203.0.113.1"), "bob", now).is_ok());
    }

    #[test]
    fn many_addresses_together_hit_the_global_username_limit() {
        let (throttle, now) = (LoginThrottle::default(), Instant::now());
        for index in 0..MAX_FAILURES_PER_USERNAME {
            let from = ip(&format!("10.{}.{}.1", index / 200, index % 200));
            throttle.check_at(from, ALICE, now).unwrap();
        }
        assert!(throttle.check_at(ip("192.0.2.200"), ALICE, now).is_err());
        assert!(throttle.check_at(ip("192.0.2.200"), "bob", now).is_ok());
    }

    #[test]
    fn an_address_is_limited_whatever_the_username() {
        let (throttle, now) = (LoginThrottle::default(), Instant::now());
        for index in 0..MAX_FAILURES_PER_IP {
            throttle
                .check_at(ip("203.0.113.1"), &format!("user{index}"), now)
                .unwrap();
        }
        assert!(throttle.check_at(ip("203.0.113.1"), "fresh", now).is_err());
        assert!(throttle.check_at(ip("203.0.113.2"), "fresh", now).is_ok());
    }

    #[test]
    fn usernames_are_compared_case_insensitively() {
        let (throttle, now) = (LoginThrottle::default(), Instant::now());
        for name in ["Alice", "ALICE", "alice", "aLiCe", "AlIcE"] {
            throttle.check_at(ip("10.0.0.1"), name, now).unwrap();
        }
        assert!(throttle.check_at(ip("10.0.0.1"), "alice", now).is_err());
    }

    #[test]
    fn the_lock_lifts_as_attempts_leave_the_window() {
        let (throttle, start) = (LoginThrottle::default(), Instant::now());
        let step = FAILURE_WINDOW / 10;
        for index in 0..MAX_FAILURES_PER_IP_AND_USERNAME as u32 {
            throttle
                .check_at(ip("10.0.0.1"), ALICE, start + step * index)
                .unwrap();
        }
        let last_step = start + step * 4;
        assert!(throttle.check_at(ip("10.0.0.1"), ALICE, last_step).is_err());
        assert!(
            throttle
                .check_at(
                    ip("10.0.0.1"),
                    ALICE,
                    start + FAILURE_WINDOW - Duration::from_secs(1)
                )
                .is_err()
        );
        assert!(
            throttle
                .check_at(ip("10.0.0.1"), ALICE, start + FAILURE_WINDOW)
                .is_ok()
        );
    }

    #[test]
    fn success_clears_the_pair_and_releases_one_address_attempt() {
        let (throttle, now) = (LoginThrottle::default(), Instant::now());
        attempts(
            &throttle,
            ip("10.0.0.1"),
            ALICE,
            MAX_FAILURES_PER_IP_AND_USERNAME,
            now,
        );
        throttle.record_success(ip("10.0.0.1"), "ALICE");
        attempts(
            &throttle,
            ip("10.0.0.1"),
            ALICE,
            MAX_FAILURES_PER_IP_AND_USERNAME,
            now,
        );
        // The address counter kept the earlier attempts: 5 + 5 - 1 released = 9, so one more is allowed, not two.
        assert!(throttle.check_at(ip("10.0.0.1"), "bob", now).is_ok());
        assert!(throttle.check_at(ip("10.0.0.1"), "carol", now).is_err());
    }

    #[test]
    fn ipv6_addresses_share_counters_by_slash_64_and_slash_48() {
        let (throttle, now) = (LoginThrottle::default(), Instant::now());
        for index in 0..MAX_FAILURES_PER_IP {
            throttle
                .check_at(
                    ip(&format!("2001:db8:1:2::{index:x}")),
                    &format!("u{index}"),
                    now,
                )
                .unwrap();
        }
        assert!(
            throttle
                .check_at(ip("2001:db8:1:2:ffff::1"), "y", now)
                .is_err()
        );
        assert!(throttle.check_at(ip("2001:db8:1:3::1"), "y", now).is_ok());

        // Distinct /64s inside one /48 add up to the coarser limit.
        let throttle = LoginThrottle::default();
        for index in 0..MAX_FAILURES_PER_NETWORK {
            throttle
                .check_at(ip(&format!("2001:db8:7:{index:x}::1")), "x", now)
                .unwrap();
        }
        assert!(
            throttle
                .check_at(ip("2001:db8:7:ffff::1"), "y", now)
                .is_err()
        );
        assert!(throttle.check_at(ip("2001:db8:8::1"), "y", now).is_ok());
    }

    #[test]
    fn tracked_keys_are_capped_and_stale_keys_go_first() {
        let (throttle, start) = (small_tables(3), Instant::now());
        for index in 0..20u64 {
            let at = start + Duration::from_secs(index);
            throttle
                .check_at(ip(&format!("10.0.0.{index}")), &format!("user{index}"), at)
                .unwrap();
            let state = throttle.state.lock().unwrap();
            assert!(state.by_ip.attempts.len() <= 3);
            assert!(state.by_username.attempts.len() <= 3);
        }
        let state = throttle.state.lock().unwrap();
        assert!(state.by_ip.attempts.contains_key(&ip("10.0.0.19")));
        assert!(!state.by_ip.attempts.contains_key(&ip("10.0.0.0")));
    }

    #[test]
    fn eviction_cannot_reset_a_key_that_is_near_its_limit() {
        let (throttle, start) = (small_tables(2), Instant::now());
        let victim = ip("203.0.113.9");
        // Uses more than half of the per-address allowance of 10.
        for index in 0..=MAX_FAILURES_PER_IP / 2 {
            throttle
                .check_at(victim, &format!("v{index}"), start)
                .unwrap();
        }
        // An attacker rotates through fresh keys to try to push the victim out.
        for index in 0..20u64 {
            let at = start + Duration::from_secs(index);
            let _ = throttle.check_at(ip(&format!("10.0.0.{index}")), "x", at);
        }
        let state = throttle.state.lock().unwrap();
        assert_eq!(
            state.by_ip.attempts[&victim].len(),
            MAX_FAILURES_PER_IP / 2 + 1
        );
    }

    #[test]
    fn a_table_full_of_protected_keys_refuses_new_keys() {
        let (throttle, now) = (small_tables(2), Instant::now());
        for source in ["10.0.0.1", "10.0.0.2"] {
            for index in 0..=MAX_FAILURES_PER_IP / 2 {
                throttle
                    .check_at(ip(source), &format!("u{index}"), now)
                    .unwrap();
            }
        }
        assert!(throttle.check_at(ip("10.0.0.3"), "new", now).is_err());
        // Known keys keep working until they hit their own limits.
        assert!(throttle.check_at(ip("10.0.0.1"), "again", now).is_ok());
    }

    #[test]
    fn expired_keys_are_dropped_before_live_ones_are_evicted() {
        let (throttle, start) = (small_tables(2), Instant::now());
        throttle.check_at(ip("10.0.0.1"), "a", start).unwrap();
        throttle
            .check_at(
                ip("10.0.0.2"),
                "b",
                start + FAILURE_WINDOW - Duration::from_secs(1),
            )
            .unwrap();
        throttle
            .check_at(ip("10.0.0.3"), "c", start + FAILURE_WINDOW)
            .unwrap();
        let state = throttle.state.lock().unwrap();
        assert!(!state.by_ip.attempts.contains_key(&ip("10.0.0.1")));
        assert!(state.by_ip.attempts.contains_key(&ip("10.0.0.2")));
        assert!(state.by_ip.attempts.contains_key(&ip("10.0.0.3")));
    }

    #[test]
    fn very_long_usernames_are_bounded_in_memory() {
        assert_eq!(
            username_key(&"A".repeat(10_000)).len(),
            MAX_USERNAME_KEY_CHARS
        );
    }

    #[test]
    fn hashing_permits_are_limited_and_never_queue() {
        let throttle = LoginThrottle::new(ThrottleConfig {
            max_concurrent_hashes: 2,
            ..ThrottleConfig::default()
        });
        let first = throttle.try_acquire_hashing().unwrap();
        let _second = throttle.try_acquire_hashing().unwrap();
        assert!(throttle.try_acquire_hashing().is_err());
        drop(first);
        assert!(throttle.try_acquire_hashing().is_ok());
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
