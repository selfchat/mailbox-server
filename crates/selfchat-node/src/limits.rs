//! Abuse limits on what anyone may do without being an owner: deposit
//! mail, claim key packages, try a pairing code.
//!
//! Each sender gets a bucket that refills at a steady rate: over HTTP the
//! sender is the client's IP address, over iroh the connecting endpoint.
//! Buckets live in memory only, so nothing about senders is written down.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::Instant;

/// What a request costs from the sender's bucket.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Action {
    Deposit,
    ClaimKeyPackages,
    Pair,
    /// A friend's GIF search (or GIF) through this mailbox.
    FriendGifs,
}

/// Requests per minute each sender may make, by action. Zero turns a
/// limit off. Each bucket holds up to half a minute's worth for bursts.
#[derive(Debug, Clone, Copy)]
pub struct RateLimits {
    pub deposits_per_minute: u32,
    pub claims_per_minute: u32,
    pub pair_attempts_per_minute: u32,
    /// GIF searches and GIFs per minute for each friend's inbox.
    pub friend_gifs_per_minute: u32,
}

impl Default for RateLimits {
    fn default() -> Self {
        Self { deposits_per_minute: 120, claims_per_minute: 30, pair_attempts_per_minute: 10, friend_gifs_per_minute: 120 }
    }
}

impl RateLimits {
    fn per_minute(&self, a: Action) -> u32 {
        match a {
            Action::Deposit => self.deposits_per_minute,
            Action::ClaimKeyPackages => self.claims_per_minute,
            Action::Pair => self.pair_attempts_per_minute,
            Action::FriendGifs => self.friend_gifs_per_minute,
        }
    }
}

struct Bucket {
    tokens: f64,
    at: Instant,
}

pub struct Limiter {
    limits: RateLimits,
    buckets: Mutex<HashMap<(Action, String), Bucket>>,
}

/// Forget senders idle this long; their bucket would be full anyway.
const IDLE_SECS: f64 = 120.0;

impl Limiter {
    pub fn new(limits: RateLimits) -> Self {
        Self { limits, buckets: Mutex::new(HashMap::new()) }
    }

    /// Takes one request from `sender`'s bucket for `action`. False if it's
    /// empty: refuse the request.
    pub fn allow(&self, action: Action, sender: &str) -> bool {
        self.allow_at(action, sender, Instant::now())
    }

    fn allow_at(&self, action: Action, sender: &str, now: Instant) -> bool {
        let per_minute = self.limits.per_minute(action);
        if per_minute == 0 {
            return true;
        }
        let rate = per_minute as f64 / 60.0;
        let cap = (per_minute as f64 / 2.0).max(1.0);
        let mut buckets = self.buckets.lock().expect("limiter lock");
        if buckets.len() > 10_000 {
            buckets.retain(|_, b| now.duration_since(b.at).as_secs_f64() < IDLE_SECS);
        }
        let b = buckets.entry((action, sender.to_owned())).or_insert(Bucket { tokens: cap, at: now });
        b.tokens = (b.tokens + now.duration_since(b.at).as_secs_f64() * rate).min(cap);
        b.at = now;
        if b.tokens >= 1.0 {
            b.tokens -= 1.0;
            true
        } else {
            false
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn bursts_then_refills() {
        let l = Limiter::new(RateLimits { deposits_per_minute: 60, claims_per_minute: 0, pair_attempts_per_minute: 5, friend_gifs_per_minute: 0 });
        let t = Instant::now();
        let allowed = (0..100).filter(|_| l.allow_at(Action::Deposit, "a", t)).count();
        assert_eq!(allowed, 30, "half a minute's worth at once");
        assert!(l.allow_at(Action::Deposit, "b", t), "senders are separate");
        assert!(!l.allow_at(Action::Deposit, "a", t + Duration::from_millis(500)));
        assert!(l.allow_at(Action::Deposit, "a", t + Duration::from_secs(2)), "one a second comes back");
        assert!((0..1000).all(|_| l.allow_at(Action::ClaimKeyPackages, "a", t)), "zero is off");
        assert_eq!((0..10).filter(|_| l.allow_at(Action::Pair, "a", t)).count(), 2);
    }
}
