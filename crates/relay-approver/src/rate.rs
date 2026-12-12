//! The per-client rate limit (spec: "Check every request"; docs/keychain-extension-plan.md,
//! step 2 and Decision 1). Checked after every other check passes and before a request is
//! shown, for relayed and local requests alike. Counts live in memory: a restarted app starts
//! from zero.
//!
//! Two limits per client:
//! - **shown in the last minute:** requests that passed every check, in a sliding 60 s window;
//! - **waiting:** shown requests not yet approved or denied and not yet expired.
//!
//! A refused request counts toward neither, so a client over its limit gets back in as soon as
//! older requests age out. Only the first refusal per client in a minute is meant for the log.

use std::collections::{HashMap, VecDeque};

/// The sliding window for [`RateLimit::per_minute`].
pub const WINDOW_SECS: u64 = 60;

/// How many requests one client may have shown.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RateLimit {
    /// Requests shown in any 60 s.
    pub per_minute: u32,
    /// Requests shown and still waiting for the person.
    pub waiting: u32,
}

impl Default for RateLimit {
    /// 10 a minute and 4 waiting (Brian, 2026-11-23: Mail's draft saves are about 2 a minute).
    fn default() -> Self {
        RateLimit {
            per_minute: 10,
            waiting: 4,
        }
    }
}

/// A refusal: why, for the local log, and whether it repeats one already logged for this
/// client within the last minute.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Over {
    pub why: String,
    pub quiet: bool,
}

#[derive(Default)]
pub(crate) struct RateState {
    /// Client id -> when each request in the window was shown, oldest first.
    shown: HashMap<String, VecDeque<u64>>,
    /// Request id -> client id and `expires_at`, for shown requests not yet decided.
    waiting: HashMap<[u8; 16], (String, u64)>,
    /// Client id -> when a refusal was last logged.
    logged: HashMap<String, u64>,
}

impl RateState {
    fn prune(&mut self, now: u64) {
        let recent = |t: &u64| now.saturating_sub(*t) < WINDOW_SECS;
        self.shown.retain(|_, times| {
            while times.front().is_some_and(|t| !recent(t)) {
                times.pop_front();
            }
            !times.is_empty()
        });
        self.waiting.retain(|_, (_, expires_at)| *expires_at > now);
        self.logged.retain(|_, t| recent(t));
    }

    /// Admit a request about to be shown, or refuse it. An admitted request counts as shown
    /// now and waits until [`finish`](Self::finish) or its `expires_at`.
    pub(crate) fn admit(
        &mut self,
        limit: &RateLimit,
        client_id: &str,
        req_id: [u8; 16],
        expires_at: u64,
        now: u64,
    ) -> Result<(), Over> {
        self.prune(now);
        let shown = self.shown.get(client_id).map_or(0, |t| t.len());
        let waiting = self
            .waiting
            .values()
            .filter(|(c, _)| c == client_id)
            .count();
        let why = if waiting >= limit.waiting as usize {
            Some(format!(
                "rate limit: {waiting} requests from {client_id} already waiting (limit {})",
                limit.waiting
            ))
        } else if shown >= limit.per_minute as usize {
            Some(format!(
                "rate limit: {shown} requests from {client_id} in the last minute (limit {})",
                limit.per_minute
            ))
        } else {
            None
        };
        if let Some(why) = why {
            let quiet = self.logged.contains_key(client_id);
            if !quiet {
                self.logged.insert(client_id.to_string(), now);
            }
            return Err(Over { why, quiet });
        }
        self.shown
            .entry(client_id.to_string())
            .or_default()
            .push_back(now);
        self.waiting
            .insert(req_id, (client_id.to_string(), expires_at));
        Ok(())
    }

    /// The person approved or denied the request: it no longer waits.
    pub(crate) fn finish(&mut self, req_id: &[u8; 16]) {
        self.waiting.remove(req_id);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const T: u64 = 1_800_000_000;

    fn id(n: u8) -> [u8; 16] {
        [n; 16]
    }

    fn admit(s: &mut RateState, client: &str, n: u8, now: u64) -> Result<(), Over> {
        s.admit(&RateLimit::default(), client, id(n), now + 90, now)
    }

    #[test]
    fn ten_a_minute_then_refused_until_the_oldest_ages_out() {
        let mut s = RateState::default();
        for n in 0..10 {
            admit(&mut s, "pi5", n, T + n as u64).unwrap();
            s.finish(&id(n));
        }
        let over = admit(&mut s, "pi5", 10, T + 30).unwrap_err();
        assert!(
            over.why.contains("in the last minute (limit 10)"),
            "{}",
            over.why
        );
        assert!(!over.quiet, "the first refusal is logged");
        // The first was shown at T: it leaves the window at T + 60.
        assert!(admit(&mut s, "pi5", 11, T + 59).is_err());
        admit(&mut s, "pi5", 12, T + 60).unwrap();
        assert!(
            admit(&mut s, "pi5", 13, T + 60).is_err(),
            "only one slot freed"
        );
    }

    #[test]
    fn four_waiting_then_refused_until_one_is_decided_or_expires() {
        let mut s = RateState::default();
        for n in 0..4 {
            admit(&mut s, "pi5", n, T).unwrap();
        }
        let over = admit(&mut s, "pi5", 4, T + 1).unwrap_err();
        assert!(
            over.why.contains("already waiting (limit 4)"),
            "{}",
            over.why
        );
        s.finish(&id(0));
        admit(&mut s, "pi5", 5, T + 2).unwrap();
        assert!(admit(&mut s, "pi5", 6, T + 3).is_err());
        // Ids 1–3 expire at T + 90; id 5 at T + 92.
        admit(&mut s, "pi5", 7, T + 90).unwrap();
    }

    #[test]
    fn refusals_count_toward_nothing() {
        let mut s = RateState::default();
        for n in 0..4 {
            admit(&mut s, "pi5", n, T).unwrap();
        }
        for n in 4..40 {
            assert!(admit(&mut s, "pi5", n, T + 1).is_err());
        }
        for n in 0..4 {
            s.finish(&id(n));
        }
        // Four shown so far: six more fit in this minute.
        for n in 40..46 {
            admit(&mut s, "pi5", n, T + 2).unwrap();
            s.finish(&id(n));
        }
        assert!(admit(&mut s, "pi5", 46, T + 2).is_err());
    }

    #[test]
    fn one_refusal_a_minute_is_logged() {
        let mut s = RateState::default();
        for n in 0..4 {
            admit(&mut s, "pi5", n, T).unwrap();
        }
        assert!(!admit(&mut s, "pi5", 4, T + 1).unwrap_err().quiet);
        assert!(admit(&mut s, "pi5", 5, T + 2).unwrap_err().quiet);
        assert!(admit(&mut s, "pi5", 6, T + 60).unwrap_err().quiet);
        assert!(!admit(&mut s, "pi5", 7, T + 61).unwrap_err().quiet);
    }

    #[test]
    fn clients_are_counted_apart() {
        let mut s = RateState::default();
        for n in 0..4 {
            admit(&mut s, "pi5", n, T).unwrap();
        }
        assert!(admit(&mut s, "pi5", 4, T).is_err());
        admit(&mut s, "laptop", 5, T).unwrap();
        // The other client's first refusal is logged too.
        for n in 6..9 {
            admit(&mut s, "laptop", n, T).unwrap();
        }
        assert!(!admit(&mut s, "laptop", 9, T).unwrap_err().quiet);
    }

    #[test]
    fn nothing_is_kept_once_it_has_aged_out() {
        let mut s = RateState::default();
        admit(&mut s, "pi5", 0, T).unwrap();
        s.prune(T + 90);
        assert!(s.shown.is_empty() && s.waiting.is_empty() && s.logged.is_empty());
    }
}
