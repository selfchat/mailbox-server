//! How often the relay lets a phone be woken: per device token, and overall.

use std::collections::{HashMap, VecDeque};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use selfchat_proto::push::WakeKind;

#[derive(Debug, Clone)]
pub struct Limits {
    /// The least time between two mail wake-ups of one token.
    pub mail_gap: Duration,
    /// Call wake-ups one token may get within `call_window`.
    pub call_burst: usize,
    pub call_window: Duration,
    /// Wake-ups the whole relay sends each second.
    pub overall_per_second: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self { mail_gap: Duration::from_secs(5), call_burst: 5, call_window: Duration::from_secs(30), overall_per_second: 500 }
    }
}

#[derive(Default)]
struct TokenState {
    last_mail: Option<Instant>,
    calls: VecDeque<Instant>,
}

#[derive(Default)]
struct Inner {
    tokens: HashMap<String, TokenState>,
    recent: VecDeque<Instant>,
}

/// Tokens are kept in memory only, and forgotten once they can't matter.
pub struct Limiter {
    limits: Limits,
    inner: Mutex<Inner>,
}

impl Default for Limiter {
    fn default() -> Self {
        Self::new(Limits::default())
    }
}

/// Most tokens remembered at once; the relay refuses more until some expire.
const MAX_TOKENS: usize = 100_000;

impl Limiter {
    pub fn new(limits: Limits) -> Self {
        Self { limits, inner: Mutex::new(Inner::default()) }
    }

    /// Counts one wake-up of `token`, or says it's too soon.
    pub fn allow(&self, token: &str, kind: WakeKind) -> bool {
        let now = Instant::now();
        let l = &self.limits;
        let mut g = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        while g.recent.front().is_some_and(|t| now.duration_since(*t) >= Duration::from_secs(1)) {
            g.recent.pop_front();
        }
        if g.recent.len() >= l.overall_per_second {
            return false;
        }
        let keep = l.mail_gap.max(l.call_window);
        if g.tokens.len() >= MAX_TOKENS / 2 {
            g.tokens.retain(|_, s| {
                s.calls.retain(|t| now.duration_since(*t) < l.call_window);
                s.last_mail.is_some_and(|t| now.duration_since(t) < keep) || !s.calls.is_empty()
            });
            if g.tokens.len() >= MAX_TOKENS {
                return false;
            }
        }
        let state = g.tokens.entry(token.to_owned()).or_default();
        let ok = if kind == WakeKind::Call {
            state.calls.retain(|t| now.duration_since(*t) < l.call_window);
            if state.calls.len() >= l.call_burst {
                false
            } else {
                state.calls.push_back(now);
                true
            }
        } else if state.last_mail.is_some_and(|t| now.duration_since(t) < l.mail_gap) {
            false
        } else {
            state.last_mail = Some(now);
            true
        };
        if ok {
            g.recent.push_back(now);
        }
        ok
    }
}
