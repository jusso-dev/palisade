//! The running tracing filter. Verbose events require an active signed policy
//! and a clock anchored by this service's authenticated check-in.

use std::{
    sync::{Arc, Weak},
    time::Instant,
};

use arc_swap::{ArcSwap, ArcSwapOption};
use palisade_proto::events::Timestamp;
use tracing::Level;
use tracing_subscriber::filter::LevelFilter;

use crate::policy_cache::PolicyCache;

pub(crate) struct LogFilter {
    base: ArcSwap<LevelFilter>,
    source: ArcSwapOption<DebugSource>,
}

impl LogFilter {
    pub(crate) fn new(base: LevelFilter) -> Self {
        Self {
            base: ArcSwap::from_pointee(base),
            source: ArcSwapOption::empty(),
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

    pub(crate) fn attach(&self, source: Arc<DebugSource>) {
        self.source.store(Some(source));
    }

    pub(crate) fn enabled(&self, level: &Level, target: &str) -> bool {
        if *level <= **self.base.load() {
            return true;
        }
        self.source
            .load()
            .as_ref()
            .is_some_and(|source| source.enabled(level, target, Instant::now))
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
