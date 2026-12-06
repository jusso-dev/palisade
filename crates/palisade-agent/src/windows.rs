//! Agent-side multi-window runtime evaluator (#122, ADR 0018).
//!
//! Evaluates scheduled, conditional (`Armed`), and active maintenance/update/
//! learning/install/elevation/tamper-off windows locally against the agent's
//! anchored [`TrustedTime`]:
//!
//! - **Fail-closed on untrusted time (ADR 0018 rule 1 & 2):** when [`TrustedTime`]
//!   is unanchored (after a service restart, reboot, or uncounted sleep prior to
//!   the next authenticated check-in) or when the monotonic clock moves
//!   backwards, **no scheduled windows apply** (`EffectiveWindows::default()`).
//! - **Fail-closed on clock rollback:** a monotonic high-water floor ensures
//!   that setting the wall clock backwards can never revive an expired window.
//! - **Local auto-expiry offline:** once anchored, [`TrustedTime`] advances
//!   strictly by [`MonotonicTime`], so a 60-minute window automatically expires
//!   at minute 61 even while disconnected from the server.
//! - **Blocklist invariance (#125):** no window ever weakens mandatory blocklists.

#![forbid(unsafe_code)]

use std::fmt;
use std::sync::Arc;

use palisade_core::platform::MonotonicTime;
use palisade_policy::exceptions::{
    ActiveWindowInstance, AuthorisedChange, ChangeEvent, DwellTimeConfig, EffectiveWindows,
    WindowDwellAlert, WindowKind, WindowStatus, check_dwell_time, reconcile_change,
};
use palisade_policy::model::Timestamp as PolicyTimestamp;

use crate::mode::TrustedTime;

/// Clock-skew threshold at window receipt: 1 hour (#122).
pub const RECEIPT_CLOCK_SKEW_SECS: i64 = 3600;

/// Event emitted when a window changes runtime state on the endpoint.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WindowRuntimeEvent {
    /// A conditional `Armed` window matched its trigger and became `Active`.
    Triggered {
        /// Window identifier.
        window_id: String,
        /// Window kind.
        kind: WindowKind,
        /// Trusted instant when activation occurred.
        activated_at: PolicyTimestamp,
        /// Hard auto-expiry instant.
        not_after: PolicyTimestamp,
    },
    /// A window expired locally (at `not_after` or `arm_expires_at`).
    Expired {
        /// Window identifier.
        window_id: String,
        /// Window kind.
        kind: WindowKind,
        /// Trusted instant when expiry was observed.
        expired_at: PolicyTimestamp,
    },
    /// A window was ended early by an admin or permitted user.
    EndedEarly {
        /// Window identifier.
        window_id: String,
        /// Window kind.
        kind: WindowKind,
        /// Whether an end user ended it from the tray.
        by_user: bool,
        /// Trusted instant when ended, if available.
        ended_at: Option<PolicyTimestamp>,
    },
    /// Window receipt detected wall-clock skew exceeding 1 hour (#122).
    ClockSkewFlagged {
        /// Window identifier.
        window_id: String,
        /// Absolute skew in seconds between agent wall clock and server time.
        skew_secs: i64,
    },
}

/// Why an early-end request for a window failed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WindowEndError {
    /// Window ID was not found in the runtime set.
    NotFound(String),
    /// End-user attempted to stop a window where `user_can_end == false`.
    UserCannotEnd(String),
    /// Window is already ended, expired, or cancelled.
    AlreadyClosed(String),
}

impl fmt::Display for WindowEndError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotFound(id) => write!(f, "window '{id}' not found"),
            Self::UserCannotEnd(id) => write!(f, "user is not permitted to end window '{id}'"),
            Self::AlreadyClosed(id) => write!(f, "window '{id}' is already closed"),
        }
    }
}

impl std::error::Error for WindowEndError {}

/// Runtime state and evaluator for concurrent maintenance windows on an endpoint (#122).
#[derive(Debug)]
pub struct WindowRuntime {
    trusted_time: Arc<TrustedTime>,
    windows: Vec<ActiveWindowInstance>,
    /// High-water trusted timestamp floor (seconds); prevents rollback revival.
    floor_secs: Option<i64>,
    /// Earliest trusted instant the endpoint entered a continuous non-secured window streak.
    non_secured_since: Option<PolicyTimestamp>,
    dwell_config: DwellTimeConfig,
}

impl WindowRuntime {
    /// Creates an empty runtime backed by the agent's shared [`TrustedTime`].
    #[must_use]
    pub fn new(trusted_time: Arc<TrustedTime>) -> Self {
        Self {
            trusted_time,
            windows: Vec::new(),
            floor_secs: None,
            non_secured_since: None,
            dwell_config: DwellTimeConfig::default(),
        }
    }

    /// Overrides the dwell-time alert configuration.
    #[must_use]
    pub const fn with_dwell_config(mut self, cfg: DwellTimeConfig) -> Self {
        self.dwell_config = cfg;
        self
    }

    /// Returns the currently loaded window instances.
    #[must_use]
    pub fn windows(&self) -> &[ActiveWindowInstance] {
        &self.windows
    }

    /// Loads or updates a window pushed from the server or policy bundle (#122).
    ///
    /// If the agent's local wall clock (`local_wall_secs`) differs from the
    /// server's receipt timestamp (`server_time_secs`) by more than
    /// [`RECEIPT_CLOCK_SKEW_SECS`] (1 hour), the window's bounds are computed
    /// relative to trusted time at receipt (if anchored) or server time and a
    /// [`WindowRuntimeEvent::ClockSkewFlagged`] event is emitted.
    pub fn upsert_window(
        &mut self,
        mut window: ActiveWindowInstance,
        server_time_secs: Option<i64>,
        local_wall_secs: Option<i64>,
        mono: MonotonicTime,
    ) -> Option<WindowRuntimeEvent> {
        let mut skew_event = None;
        if let (Some(srv), Some(wall)) = (server_time_secs, local_wall_secs) {
            let skew = wall.saturating_sub(srv).abs();
            if skew > RECEIPT_CLOCK_SKEW_SECS {
                // Re-anchor bounds to trusted receipt time when available so a
                // skewed wall clock cannot shift or extend the window.
                let receipt_base = self.trusted_now(mono).map_or(srv, |t| t.0);
                let dur_secs = i64::from(window.duration_minutes).saturating_mul(60);
                if window.not_before.0 <= srv {
                    let remaining = window.not_after.0.saturating_sub(srv).clamp(0, dur_secs);
                    window.not_before = PolicyTimestamp(receipt_base);
                    window.not_after = PolicyTimestamp(receipt_base.saturating_add(remaining));
                }
                skew_event = Some(WindowRuntimeEvent::ClockSkewFlagged {
                    window_id: window.window_id.clone(),
                    skew_secs: skew,
                });
            }
        }

        if let Some(existing) = self
            .windows
            .iter_mut()
            .find(|w| w.window_id == window.window_id)
        {
            *existing = window;
        } else {
            self.windows.push(window);
        }
        skew_event
    }

    /// Handles a system resume from an uncounted sleep or service restart by
    /// invalidating trusted time (ADR 0018 rule 2): all scheduled windows stay
    /// closed until the next authenticated check-in re-anchors time.
    pub fn on_untrusted_transition(&mut self) {
        self.trusted_time.invalidate();
        self.non_secured_since = None;
    }

    /// Reads trusted time if anchored and never below the observed monotonic floor.
    ///
    /// Returns `None` (fail-closed) if unanchored or if trusted time regressed
    /// below the previously observed floor.
    fn trusted_now(&mut self, mono: MonotonicTime) -> Option<PolicyTimestamp> {
        let secs = self.trusted_time.now_secs(mono)?;
        if let Some(floor) = self.floor_secs
            && secs < floor
        {
            // Clock regression detected: invalidate anchor and fail closed.
            self.trusted_time.invalidate();
            return None;
        }
        self.floor_secs = Some(secs);
        Some(PolicyTimestamp(secs))
    }

    /// Advances window states at `mono`, locally auto-expiring any window whose
    /// `not_after` or `arm_expires_at` has elapsed.
    ///
    /// Fails closed (returns no events and leaves scheduled windows inactive)
    /// whenever [`TrustedTime`] is unanchored or rolled back.
    pub fn tick(&mut self, mono: MonotonicTime) -> Vec<WindowRuntimeEvent> {
        let Some(now) = self.trusted_now(mono) else {
            self.non_secured_since = None;
            return Vec::new();
        };

        let mut events = Vec::new();
        let mut any_non_secured = false;

        for w in &mut self.windows {
            match w.status {
                WindowStatus::Scheduled => {
                    if now.0 >= w.not_after.0 {
                        w.status = WindowStatus::Expired;
                        events.push(WindowRuntimeEvent::Expired {
                            window_id: w.window_id.clone(),
                            kind: w.kind,
                            expired_at: now,
                        });
                    } else if now.0 >= w.not_before.0 {
                        w.status = WindowStatus::Active;
                        any_non_secured = true;
                    }
                }
                WindowStatus::Armed => {
                    let expired_arm = w
                        .condition
                        .as_ref()
                        .is_some_and(|c| now.0 >= c.arm_expires_at.0);
                    if expired_arm || now.0 >= w.not_after.0 {
                        w.status = WindowStatus::Expired;
                        events.push(WindowRuntimeEvent::Expired {
                            window_id: w.window_id.clone(),
                            kind: w.kind,
                            expired_at: now,
                        });
                    }
                }
                WindowStatus::Active => {
                    if now.0 >= w.not_after.0 {
                        w.status = WindowStatus::Expired;
                        events.push(WindowRuntimeEvent::Expired {
                            window_id: w.window_id.clone(),
                            kind: w.kind,
                            expired_at: now,
                        });
                    } else {
                        any_non_secured = true;
                    }
                }
                WindowStatus::Ended | WindowStatus::Expired | WindowStatus::Cancelled => {}
            }
        }

        if any_non_secured {
            self.non_secured_since.get_or_insert(now);
        } else {
            self.non_secured_since = None;
        }

        events
    }

    /// Evaluates active concurrent windows for `user_sid` at `mono`.
    ///
    /// **Fail-closed:** if [`TrustedTime`] is unanchored or rolled back, returns
    /// an empty [`EffectiveWindows`] (with `blocklists_enforced = true`).
    pub fn effective_windows(
        &mut self,
        mono: MonotonicTime,
        user_sid: Option<&str>,
    ) -> EffectiveWindows {
        let _ = self.tick(mono);
        let Some(now) = self.trusted_now(mono) else {
            return EffectiveWindows {
                blocklists_enforced: true,
                ..EffectiveWindows::default()
            };
        };
        EffectiveWindows::evaluate(&self.windows, now, user_sid)
    }

    /// Observes process/file execution or write activity to trigger any matching
    /// conditional `Armed` windows (#122).
    ///
    /// Fails closed when trusted time is unavailable.
    pub fn observe_activity(
        &mut self,
        process_path: Option<&str>,
        file_path: Option<&str>,
        sha256: Option<&str>,
        mono: MonotonicTime,
    ) -> Vec<WindowRuntimeEvent> {
        let mut events = self.tick(mono);
        let Some(now) = self.trusted_now(mono) else {
            return events;
        };
        for w in &mut self.windows {
            if w.status == WindowStatus::Armed
                && w.try_trigger(now, process_path, file_path, sha256)
            {
                self.non_secured_since.get_or_insert(now);
                events.push(WindowRuntimeEvent::Triggered {
                    window_id: w.window_id.clone(),
                    kind: w.kind,
                    activated_at: now,
                    not_after: w.not_after,
                });
            }
        }
        events
    }

    /// Ends a window early (console/API admin, or tray user if `user_can_end`).
    ///
    /// # Errors
    ///
    /// Returns [`WindowEndError`] if the window does not exist, is already
    /// closed, or a user tries to end a window where `user_can_end == false`.
    pub fn end_window(
        &mut self,
        window_id: &str,
        by_user: bool,
        mono: MonotonicTime,
    ) -> Result<WindowRuntimeEvent, WindowEndError> {
        let now = self.trusted_now(mono);
        let Some(w) = self.windows.iter_mut().find(|w| w.window_id == window_id) else {
            return Err(WindowEndError::NotFound(window_id.to_owned()));
        };
        if matches!(
            w.status,
            WindowStatus::Ended | WindowStatus::Expired | WindowStatus::Cancelled
        ) {
            return Err(WindowEndError::AlreadyClosed(window_id.to_owned()));
        }
        if by_user && !w.user_can_end {
            return Err(WindowEndError::UserCannotEnd(window_id.to_owned()));
        }
        w.status = WindowStatus::Ended;
        w.ended_at = now;
        Ok(WindowRuntimeEvent::EndedEarly {
            window_id: w.window_id.clone(),
            kind: w.kind,
            by_user,
            ended_at: now,
        })
    }

    /// Checks whether the endpoint has been continuously inside non-secured
    /// windows longer than `dwell_config.max_continuous_secs`.
    pub fn check_dwell(&mut self, mono: MonotonicTime) -> Option<WindowDwellAlert> {
        let eff = self.effective_windows(mono, None);
        let now = self.trusted_now(mono)?;
        let since = self.non_secured_since?;
        check_dwell_time(since, now, &eff.active_window_ids, &self.dwell_config)
    }

    /// Reconciles a local change event against the loaded windows (#122).
    #[must_use]
    pub fn reconcile(&self, event: &ChangeEvent) -> AuthorisedChange {
        reconcile_change(event, &self.windows)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use palisade_policy::exceptions::{ConditionTrigger, StartCondition};
    use palisade_proto::events::Timestamp as ProtoTimestamp;

    fn proto_ts(secs: i64) -> ProtoTimestamp {
        ProtoTimestamp::from_unix_micros(secs * 1_000_000).unwrap()
    }

    fn mono_secs(s: u64) -> MonotonicTime {
        MonotonicTime(s * 1_000_000)
    }

    fn update_window(id: &str, start: i64, mins: u32) -> ActiveWindowInstance {
        ActiveWindowInstance {
            window_id: id.to_owned(),
            kind: WindowKind::Update,
            not_before: PolicyTimestamp(start),
            not_after: PolicyTimestamp(start + i64::from(mins) * 60),
            duration_minutes: mins,
            condition: None,
            user_scope: None,
            learning_target: None,
            user_can_end: true,
            ticket_ref: Some("CHG-42".to_owned()),
            status: WindowStatus::Scheduled,
            triggered_at: None,
            ended_at: None,
        }
    }

    #[test]
    fn offline_auto_expiry_at_minute_61_and_fail_closed_when_unanchored() {
        let trusted = Arc::new(TrustedTime::new());
        let mut rt = WindowRuntime::new(Arc::clone(&trusted));
        let t0: i64 = 1_780_000_000;

        // Load a 60-minute update window while still unanchored.
        rt.upsert_window(
            update_window("w-upd-60", t0, 60),
            Some(t0),
            Some(t0),
            mono_secs(10),
        );

        // Fail-closed: unanchored -> no windows active!
        let unanchored = rt.effective_windows(mono_secs(10), None);
        assert!(unanchored.is_empty());
        assert!(unanchored.blocklists_enforced);

        // Anchor via authenticated check-in at t0, mono=10s.
        trusted.anchor(proto_ts(t0), mono_secs(10));

        // Active at minute 30 offline (mono = 10 + 1800).
        let mid = rt.effective_windows(mono_secs(10 + 1800), None);
        assert!(mid.has_kind(WindowKind::Update));
        assert!(mid.tags_written_files());
        assert!(mid.blocklists_enforced);

        // At minute 61 offline (mono = 10 + 3660), auto-expires locally!
        let events = rt.tick(mono_secs(10 + 3660));
        assert!(matches!(
            events.as_slice(),
            [WindowRuntimeEvent::Expired { window_id, .. }] if window_id == "w-upd-60"
        ));
        let after = rt.effective_windows(mono_secs(10 + 3660), None);
        assert!(after.is_empty());
    }

    #[test]
    fn clock_rollback_fails_closed_and_cannot_revive_expired_window() {
        let trusted = Arc::new(TrustedTime::new());
        let t0: i64 = 1_780_000_000;
        trusted.anchor(proto_ts(t0), mono_secs(100));

        let mut rt = WindowRuntime::new(Arc::clone(&trusted));
        rt.upsert_window(
            update_window("w-1", t0, 60),
            Some(t0),
            Some(t0),
            mono_secs(100),
        );
        assert!(
            rt.effective_windows(mono_secs(160), None)
                .has_kind(WindowKind::Update)
        );

        // Monotonic clock goes backwards -> anchor invalidated -> fails closed!
        assert!(rt.effective_windows(mono_secs(50), None).is_empty());

        // Even if a re-anchor tried to jump backwards behind our recorded floor, fail closed!
        trusted.anchor(proto_ts(t0 - 1000), mono_secs(200));
        assert!(rt.effective_windows(mono_secs(200), None).is_empty());
    }

    #[test]
    fn conditional_armed_learning_window_triggers_on_setup_process() {
        let trusted = Arc::new(TrustedTime::new());
        let t0: i64 = 1_780_000_000;
        trusted.anchor(proto_ts(t0), mono_secs(0));

        let mut rt = WindowRuntime::new(Arc::clone(&trusted));
        let armed = ActiveWindowInstance {
            window_id: "w-learn-cond".to_owned(),
            kind: WindowKind::Learning,
            not_before: PolicyTimestamp(t0),
            not_after: PolicyTimestamp(t0 + 7 * 86_400),
            duration_minutes: 60,
            condition: Some(StartCondition {
                triggers: vec![ConditionTrigger::ProcessPath(
                    r"*\vendor_setup.exe".to_owned(),
                )],
                arm_expires_at: PolicyTimestamp(t0 + 7 * 86_400),
            }),
            user_scope: None,
            learning_target: None,
            user_can_end: false,
            ticket_ref: Some("CHG-99".to_owned()),
            status: WindowStatus::Armed,
            triggered_at: None,
            ended_at: None,
        };
        rt.upsert_window(armed, Some(t0), Some(t0), mono_secs(0));

        // Unrelated process does not trigger.
        assert!(
            rt.observe_activity(Some(r"C:\Windows\notepad.exe"), None, None, mono_secs(10))
                .is_empty()
        );
        assert!(rt.effective_windows(mono_secs(10), None).is_empty());

        // Matching vendor_setup.exe triggers 60-minute learning window!
        let evs = rt.observe_activity(
            Some(r"C:\Temp\VENDOR_SETUP.EXE"),
            None,
            None,
            mono_secs(300),
        );
        assert!(matches!(
            evs.as_slice(),
            [WindowRuntimeEvent::Triggered { window_id, kind: WindowKind::Learning, .. }]
            if window_id == "w-learn-cond"
        ));
        assert!(
            rt.effective_windows(mono_secs(360), None)
                .has_kind(WindowKind::Learning)
        );

        // user_can_end == false rejects user stop, allows admin stop.
        assert_eq!(
            rt.end_window("w-learn-cond", true, mono_secs(400)),
            Err(WindowEndError::UserCannotEnd("w-learn-cond".to_owned()))
        );
        assert!(rt.end_window("w-learn-cond", false, mono_secs(400)).is_ok());
        assert!(rt.effective_windows(mono_secs(401), None).is_empty());
    }

    #[test]
    fn receipt_skew_over_one_hour_is_flagged_and_dwell_alert_fires() {
        let trusted = Arc::new(TrustedTime::new());
        let t0: i64 = 1_780_000_000;
        trusted.anchor(proto_ts(t0), mono_secs(0));

        let mut rt = WindowRuntime::new(Arc::clone(&trusted)).with_dwell_config(DwellTimeConfig {
            max_continuous_secs: 1800,
            max_recurring_ratio_pct: 25,
        });
        // Wall clock is 2 hours off server time -> skew flagged.
        let skew = rt.upsert_window(
            update_window("w-skew", t0, 60),
            Some(t0),
            Some(t0 + 7200),
            mono_secs(0),
        );
        assert!(matches!(
            skew,
            Some(WindowRuntimeEvent::ClockSkewFlagged {
                skew_secs: 7200,
                ..
            })
        ));
        assert!(
            rt.effective_windows(mono_secs(10), None)
                .has_kind(WindowKind::Update)
        );
        // After 31 minutes (> 1800s threshold), dwell alert fires.
        let alert = rt.check_dwell(mono_secs(10 + 1860)).unwrap();
        assert_eq!(alert.code, "window_dwell_exceeded");
    }
}
