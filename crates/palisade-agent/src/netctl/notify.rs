//! Blocked-connection messages and their throttling (#176).

use std::collections::{HashMap, HashSet};

use palisade_policy::netapp::NotifyThrottle;

/// Most applications tracked per session before the oldest are forgotten.
pub const MAX_TRACKED: usize = 4_096;

/// Decides whether a blocked connection shows a message.
#[derive(Debug, Default)]
pub struct NotifyThrottler {
    /// `once_per_app_per_session`: the (session, app) pairs already told.
    told: HashSet<(u32, String)>,
    /// `at_most_every_n_seconds`: when each (session, app) was last told,
    /// in monotonic ms.
    last: HashMap<(u32, String), u64>,
}

impl NotifyThrottler {
    /// A throttler that has told nobody anything.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Whether to show a message for a block of `app` (folded) in
    /// `session` at monotonic time `now_ms`, and records it if so.
    pub fn should_notify(
        &mut self,
        throttle: NotifyThrottle,
        session: u32,
        app: &str,
        now_ms: u64,
    ) -> bool {
        let key = (session, app.to_lowercase());
        match throttle {
            NotifyThrottle::EveryAttempt => true,
            NotifyThrottle::OncePerAppPerSession => {
                if self.told.len() >= MAX_TRACKED && !self.told.contains(&key) {
                    self.told.clear();
                }
                self.told.insert(key)
            }
            NotifyThrottle::AtMostEveryNSeconds(n) => {
                let gap = u64::from(n.max(1)) * 1000;
                match self.last.get(&key) {
                    Some(t) if now_ms.saturating_sub(*t) < gap => false,
                    _ => {
                        if self.last.len() >= MAX_TRACKED {
                            self.last.retain(|_, t| now_ms.saturating_sub(*t) < gap);
                        }
                        self.last.insert(key, now_ms);
                        true
                    }
                }
            }
        }
    }

    /// Forgets a logon session that ended.
    pub fn session_ended(&mut self, session: u32) {
        self.told.retain(|(s, _)| *s != session);
        self.last.retain(|(s, _), _| *s != session);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_attempt() {
        let mut t = NotifyThrottler::new();
        assert!((0..5).all(|i| t.should_notify(NotifyThrottle::EveryAttempt, 1, "a.exe", i)));
    }

    #[test]
    fn once_per_app_per_session() {
        let mut t = NotifyThrottler::new();
        let p = NotifyThrottle::OncePerAppPerSession;
        assert!(t.should_notify(p, 1, "A.exe", 0));
        assert!(!t.should_notify(p, 1, "a.exe", 10));
        assert!(t.should_notify(p, 1, "b.exe", 10));
        assert!(t.should_notify(p, 2, "a.exe", 10));
        t.session_ended(1);
        assert!(t.should_notify(p, 1, "a.exe", 20));
    }

    #[test]
    fn at_most_every_n_seconds() {
        let mut t = NotifyThrottler::new();
        let p = NotifyThrottle::AtMostEveryNSeconds(30);
        assert!(t.should_notify(p, 1, "a.exe", 0));
        assert!(!t.should_notify(p, 1, "a.exe", 29_999));
        assert!(t.should_notify(p, 1, "b.exe", 29_999));
        assert!(t.should_notify(p, 1, "a.exe", 30_000));
        assert!(!t.should_notify(p, 1, "a.exe", 45_000));
    }
}
