//! Abuse limits on what anyone may do without being an owner: deposit
//! mail, claim key packages, try a pairing code.
//!
//! Each sender gets a bucket that refills at a steady rate: over HTTP the
//! sender is the client's IP address, over iroh the connecting endpoint.
//! Buckets live in memory only, so nothing about senders is written down.
//!
//! The table has a fixed size: once it's full, new senders share one
//! bucket, so making up senders can't use up memory or push out anyone
//! already counted. IPv6 addresses count per /64, which one home or
//! server usually gets whole.

use std::collections::HashMap;
use std::net::Ipv6Addr;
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
    /// A later part of a GIF for a friend.
    FriendGifParts,
    /// Collecting or acknowledging an inbox's mail.
    Inbox,
    /// Asking for a locked copy of someone's recovery words.
    LockedWords,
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
            Action::Pair | Action::LockedWords => self.pair_attempts_per_minute,
            Action::FriendGifs => self.friend_gifs_per_minute,
            // A GIF comes in a handful of parts.
            Action::FriendGifParts => self.friend_gifs_per_minute.saturating_mul(8),
            Action::Inbox => self.deposits_per_minute,
        }
    }
}

struct Bucket {
    tokens: f64,
    at: Instant,
}

pub struct Limiter {
    limits: RateLimits,
    table: Mutex<Table>,
}

struct Table {
    buckets: HashMap<(Action, String), Bucket>,
    /// When idle senders were last forgotten.
    swept: Option<Instant>,
}

/// Forget senders idle this long; their bucket would be full anyway.
const IDLE_SECS: f64 = 120.0;
/// Most senders counted one by one.
const MAX_SENDERS: usize = 10_000;
/// Where new senders go while the table is full.
const OVERFLOW: &str = "(everyone else)";

/// The sender as counted: IPv6 addresses by their /64.
fn sender_key(sender: &str) -> String {
    match sender.parse::<Ipv6Addr>() {
        Ok(ip) if ip.to_ipv4_mapped().is_none() => {
            let s = ip.segments();
            format!("{:x}:{:x}:{:x}:{:x}::/64", s[0], s[1], s[2], s[3])
        }
        _ => sender.to_owned(),
    }
}

impl Limiter {
    pub fn new(limits: RateLimits) -> Self {
        Self { limits, table: Mutex::new(Table { buckets: HashMap::new(), swept: None }) }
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
        let mut table = self.table.lock().expect("limiter lock");
        let mut key = (action, sender_key(sender));
        if !table.buckets.contains_key(&key) && table.buckets.len() >= MAX_SENDERS {
            // Forget idle senders, at most once a second.
            if table.swept.is_none_or(|t| now.duration_since(t).as_secs_f64() >= 1.0) {
                table.buckets.retain(|_, b| now.duration_since(b.at).as_secs_f64() < IDLE_SECS);
                table.swept = Some(now);
            }
            if table.buckets.len() >= MAX_SENDERS {
                key = (action, OVERFLOW.to_owned());
            }
        }
        let b = table.buckets.entry(key).or_insert(Bucket { tokens: cap, at: now });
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

    #[test]
    fn ipv6_counts_per_64() {
        let l = Limiter::new(RateLimits { deposits_per_minute: 2, ..Default::default() });
        let t = Instant::now();
        assert!(l.allow_at(Action::Deposit, "2001:db8:1:2::1", t));
        assert!(!l.allow_at(Action::Deposit, "2001:db8:1:2::ffff", t), "same /64, same bucket");
        assert!(l.allow_at(Action::Deposit, "2001:db8:1:3::1", t));
    }

    #[test]
    fn the_table_stays_the_same_size() {
        let l = Limiter::new(RateLimits { deposits_per_minute: 2, ..Default::default() });
        let t = Instant::now();
        assert!(l.allow_at(Action::Deposit, "known", t));
        for i in 0..MAX_SENDERS + 500 {
            l.allow_at(Action::Deposit, &format!("made-up-{i}"), t);
        }
        assert!(l.table.lock().unwrap().buckets.len() <= MAX_SENDERS + 1);
        // Made-up senders share one bucket, which is empty now...
        assert!(!l.allow_at(Action::Deposit, "another-made-up", t));
        // ...and a sender counted before isn't pushed out.
        assert!(l.table.lock().unwrap().buckets.contains_key(&(Action::Deposit, "known".to_owned())));
    }
}
