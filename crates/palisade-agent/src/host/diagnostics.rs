//! The running tracing filter. Verbose events require an active signed policy
//! and a clock anchored by this service's authenticated check-in.

use std::{
    sync::{Arc, Weak},
    time::{Duration, Instant},
};

use arc_swap::{ArcSwap, ArcSwapOption};
use palisade_proto::events::Timestamp;
use tracing::Level;
use tracing_subscriber::filter::LevelFilter;

use crate::policy_cache::PolicyCache;

/// Maximum local debug-level override duration (24 hours, #67).
pub(crate) const MAX_LOCAL_OVERRIDE_SECS: u32 = 86_400;

#[derive(Clone, Debug, PartialEq, Eq)]
struct LocalOverride {
    level: LevelFilter,
    subsystem: Option<String>,
    expires_at: Instant,
}

pub(crate) struct LogFilter {
    base: ArcSwap<LevelFilter>,
    source: ArcSwapOption<DebugSource>,
    local_override: ArcSwapOption<LocalOverride>,
}

impl LogFilter {
    pub(crate) fn new(base: LevelFilter) -> Self {
        Self {
            base: ArcSwap::from_pointee(base),
            source: ArcSwapOption::empty(),
            local_override: ArcSwapOption::empty(),
        }
    }

    pub(crate) fn layer(
        self: &Arc<Self>,
    ) -> impl tracing_subscriber::Layer<tracing_subscriber::Registry> {
        let logging = Arc::clone(self);
        tracing_subscriber::filter::dynamic_filter_fn(move |meta, _| {
            logging.enabled(meta.level(), meta.target())
        })
        .with_max_level_hint(LevelFilter::TRACE)
    }

    pub(crate) fn set_base(&self, level: LevelFilter) {
        self.base.store(Arc::new(level));
    }

    /// Sets a bounded temporary log-level override (default 1 h, max 24 h)
    /// that automatically reverts once `duration` elapses (#67).
    pub(crate) fn set_temporary_override(
        &self,
        level: LevelFilter,
        subsystem: Option<String>,
        duration: Duration,
        now: Instant,
    ) -> Instant {
        let capped = duration.min(Duration::from_secs(u64::from(MAX_LOCAL_OVERRIDE_SECS)));
        let expires_at = now.checked_add(capped).unwrap_or(now);
        self.local_override.store(Some(Arc::new(LocalOverride {
            level,
            subsystem: subsystem.filter(|s| !s.is_empty()),
            expires_at,
        })));
        expires_at
    }

    pub(crate) fn attach(&self, source: Arc<DebugSource>) {
        self.source.store(Some(source));
    }

    pub(crate) fn enabled(&self, level: &Level, target: &str) -> bool {
        self.enabled_at(level, target, Instant::now)
    }

    pub(crate) fn enabled_at(
        &self,
        level: &Level,
        target: &str,
        now: impl FnOnce() -> Instant,
    ) -> bool {
        if *level <= **self.base.load() {
            return true;
        }
        let mut cached_now: Option<Instant> = None;
        let mut now_opt = Some(now);
        let mut get_now =
            || *cached_now.get_or_insert_with(|| now_opt.take().map_or_else(Instant::now, |f| f()));
        let observed = self.local_override.load();
        if let Some(ov) = observed.as_ref() {
            if get_now() < ov.expires_at {
                let scope_ok = match &ov.subsystem {
                    None => true,
                    Some(sub) => target
                        .strip_prefix("palisade_agent::")
                        .and_then(|t| t.split("::").next())
                        .is_some_and(|scope| scope == sub),
                };
                if scope_ok && *level <= ov.level {
                    return true;
                }
            } else {
                // Another IPC request may already have replaced this override.
                self.local_override.compare_and_swap(&observed, None);
            }
        }
        self.source
            .load()
            .as_ref()
            .is_some_and(|source| source.enabled(level, target, get_now))
    }

    pub(crate) fn forget_server_time(&self) {
        if let Some(source) = self.source.load().as_ref() {
            source.anchor.rcu(|previous| {
                previous.as_ref().map(|p| {
                    Arc::new(Anchor {
                        confirmed: false,
                        ..**p
                    })
                })
            });
        }
    }
}

#[derive(Clone, Copy)]
struct Anchor {
    // Time from before a power resume is a floor, never an active lease clock.
    confirmed: bool,
    utc_micros: i64,
    received: Instant,
}

impl Anchor {
    fn at(&self, now: Instant) -> i64 {
        let elapsed = now.saturating_duration_since(self.received).as_micros();
        self.utc_micros
            .saturating_add(i64::try_from(elapsed).unwrap_or(i64::MAX))
    }
}

pub(crate) struct DebugSource {
    policy: Weak<PolicyCache>,
    anchor: ArcSwapOption<Anchor>,
}

impl DebugSource {
    pub(crate) fn new(policy: &Arc<PolicyCache>) -> Self {
        Self {
            policy: Arc::downgrade(policy),
            anchor: ArcSwapOption::empty(),
        }
    }

    pub(crate) fn server_time(&self, timestamp: Timestamp, now: Instant) {
        self.anchor.rcu(|previous| {
            let utc = timestamp.unix_micros();
            let utc_micros = previous.as_ref().map_or(utc, |p| utc.max(p.at(now)));
            Some(Arc::new(Anchor {
                confirmed: true,
                utc_micros,
                received: now,
            }))
        });
    }

    pub(crate) fn enabled(
        &self,
        level: &Level,
        target: &str,
        now: impl FnOnce() -> Instant,
    ) -> bool {
        let Some(scope) = target
            .strip_prefix("palisade_agent::")
            .and_then(|t| t.split("::").next())
        else {
            return false;
        };
        let Some(policy) = self.policy.upgrade() else {
            return false;
        };
        let Some(window) = policy.current().diagnostic_window() else {
            return false;
        };
        if scope != window.subsystem || (*level == Level::TRACE && !window.trace) {
            return false;
        }
        self.anchor.load().as_ref().is_some_and(|anchor| {
            anchor.confirmed && (window.starts_at..window.ends_at).contains(&anchor.at(now()))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn expiring_an_override_preserves_a_concurrent_replacement() {
        let filter = LogFilter::new(LevelFilter::INFO);
        let start = Instant::now();
        let duration = Duration::from_secs(1);
        let deadline = filter.set_temporary_override(LevelFilter::DEBUG, None, duration, start);
        // The reader has loaded the old override when it asks for the time.
        filter.enabled_at(&Level::DEBUG, "palisade_agent::comms", || {
            filter.set_temporary_override(LevelFilter::TRACE, None, duration, deadline);
            deadline
        });
        assert!(filter.enabled_at(&Level::TRACE, "palisade_agent::comms", || deadline));
    }

    #[test]
    fn temporary_debug_override_reverts_automatically_at_expiry() {
        let filter = LogFilter::new(LevelFilter::INFO);
        let t0 = Instant::now();
        assert!(!filter.enabled_at(&Level::DEBUG, "palisade_agent::comms::checkin", || t0));

        // Scoped override to DEBUG on `comms` for 60 s.
        let expires = filter.set_temporary_override(
            LevelFilter::DEBUG,
            Some("comms".into()),
            Duration::from_secs(60),
            t0,
        );
        assert_eq!(expires, t0 + Duration::from_secs(60));
        assert!(
            filter.enabled_at(&Level::DEBUG, "palisade_agent::comms::checkin", || t0
                + Duration::from_secs(30),)
        );
        // Other subsystems stay at base level.
        assert!(
            !filter.enabled_at(&Level::DEBUG, "palisade_agent::inventory::engine", || t0
                + Duration::from_secs(30),)
        );
        // TRACE stays off when override is DEBUG.
        assert!(
            !filter.enabled_at(&Level::TRACE, "palisade_agent::comms::checkin", || t0
                + Duration::from_secs(30),)
        );

        // At expiry, debug level automatically reverts to INFO.
        assert!(
            !filter.enabled_at(&Level::DEBUG, "palisade_agent::comms::checkin", || t0
                + Duration::from_secs(60),)
        );
        // And the override slot was cleared.
        assert!(filter.local_override.load().is_none());
    }
}
