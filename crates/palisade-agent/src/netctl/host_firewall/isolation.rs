//! Host isolation and lockdown (#177).
//!
//! **Isolation** blocks all traffic except to the management server, DNS
//! to the configured resolvers, DHCP and the administrator's allow tag
//! ([`super::wfp_plan::plan_isolation`]). Its state is persisted before the
//! filters are installed, and the filters themselves are persistent and
//! boot-time, so isolation survives an agent crash and a reboot until it
//! is released. Release needs either an operator with the release
//! permission and a reason, or a valid offline override code.
//!
//! **Lockdown** forces the most restrictive execution mode: enforce, with
//! every maintenance and learning window cancelled. The prior mode and
//! windows are saved and restored on release. A device that receives a
//! lockdown while offline keeps a cached "lockdown pending" flag and locks
//! down on its next policy evaluation.
//!
//! [`EmergencyLockdown`] is the tenant-wide button: it records every
//! device's prior mode so "restore previous modes" round-trips them.

use std::collections::BTreeMap;

use palisade_core::Mode;
use palisade_policy::host_firewall::event_names::{
    ISOLATION_RELEASED, ISOLATION_STARTED, LOCKDOWN_RELEASED, LOCKDOWN_STARTED,
};
use serde::{Deserialize, Serialize};

use super::wfp_plan::{IsolationAllow, WfpPlan, plan_isolation};

/// What started an isolation or lockdown.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Trigger {
    /// An operator, from the console or API.
    Manual,
    /// An alert rule (#201).
    AlertRule,
    /// A ransomware detection (#180).
    Ransomware,
    /// A tamper detection (#180).
    Tamper,
    /// The tenant-wide emergency lockdown.
    Emergency,
}

/// An active isolation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IsolationRecord {
    /// When it started (Unix seconds).
    pub started_at: i64,
    /// What started it.
    pub trigger: Trigger,
    /// Who or what, for the audit trail.
    pub actor: String,
}

/// The mode state a lockdown replaced, to restore on release.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SavedModes {
    /// The base mode before lockdown.
    pub mode: Mode,
    /// The maintenance window IDs that were open.
    pub maintenance_windows: Vec<String>,
    /// The learning window IDs that were open.
    pub learning_windows: Vec<String>,
}

/// An active lockdown.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LockdownRecord {
    /// When it started.
    pub started_at: i64,
    /// What started it.
    pub trigger: Trigger,
    /// What to restore.
    pub saved: SavedModes,
}

/// The persisted response state.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResponseState {
    /// Present while isolated.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub isolation: Option<IsolationRecord>,
    /// Present while locked down.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lockdown: Option<LockdownRecord>,
    /// A lockdown received while offline, applied at the next evaluation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lockdown_pending: Option<Trigger>,
}

/// Where the response state is persisted. Production agents back this with
/// the tamper-protected state store.
pub trait ResponseStateStore {
    /// Loads the state.
    ///
    /// # Errors
    ///
    /// Returns why it cannot be read.
    fn load(&self) -> Result<ResponseState, String>;
    /// Durably saves the state.
    ///
    /// # Errors
    ///
    /// Returns why it cannot be written.
    fn save(&mut self, state: &ResponseState) -> Result<(), String>;
}

/// An in-memory store, for tests and the simulator.
#[derive(Clone, Debug, Default)]
pub struct MemoryResponseStore {
    /// The stored state.
    pub state: ResponseState,
    /// Fail the next save.
    pub fail_next_save: bool,
}

impl ResponseStateStore for MemoryResponseStore {
    fn load(&self) -> Result<ResponseState, String> {
        Ok(self.state.clone())
    }

    fn save(&mut self, state: &ResponseState) -> Result<(), String> {
        if std::mem::take(&mut self.fail_next_save) {
            return Err("simulated persistence failure".to_owned());
        }
        self.state = state.clone();
        Ok(())
    }
}

/// How a release is authorised.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ReleaseAuth<'a> {
    /// An operator with the release permission, and a reason.
    Operator {
        /// The operator.
        actor: &'a str,
        /// Whether they hold the release permission.
        has_permission: bool,
        /// Why.
        reason: &'a str,
    },
    /// An offline override code (E09), checked by the caller's verifier.
    OverrideCode(&'a str),
}

/// Why something was refused.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ResponseError {
    /// The device is not in that state.
    NotActive,
    /// The operator lacks the release permission.
    PermissionDenied,
    /// A release needs a non-empty reason.
    ReasonRequired,
    /// The override code is not valid.
    BadOverrideCode,
    /// The state could not be persisted; nothing changed.
    Persist(String),
}

/// A `network.isolation.*` or `endpoint.lockdown.*` event.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResponseEvent {
    /// The event name.
    pub name: &'static str,
    /// When.
    pub at: i64,
    /// What started it, for start events.
    pub trigger: Option<Trigger>,
    /// Who released it, or `override_code`.
    pub actor: Option<String>,
    /// The release reason.
    pub reason: Option<String>,
}

/// What the agent must do after a change.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Effect {
    /// The event to send.
    pub event: ResponseEvent,
    /// For isolation start: the filters to install. For isolation release:
    /// an empty plan, meaning remove the isolation filters.
    pub plan: Option<WfpPlan>,
    /// For lockdown: the mode to apply.
    pub mode: Option<Mode>,
    /// For lockdown: the windows to cancel (start) or reopen (release).
    pub windows: Option<SavedModes>,
}

/// The device's isolation and lockdown controller.
#[derive(Debug)]
pub struct ResponseController<S> {
    store: S,
    state: ResponseState,
}

impl<S: ResponseStateStore> ResponseController<S> {
    /// Loads the persisted state. A device that was isolated stays so: the
    /// caller reinstalls [`Self::restore_plan`].
    ///
    /// # Errors
    ///
    /// Returns why the state cannot be read.
    pub fn load(store: S) -> Result<Self, String> {
        let state = store.load()?;
        Ok(Self { store, state })
    }

    /// The current state.
    #[must_use]
    pub const fn state(&self) -> &ResponseState {
        &self.state
    }

    /// The store.
    #[must_use]
    pub const fn store(&self) -> &S {
        &self.store
    }

    /// The filters to reinstall after a restart, if isolated.
    #[must_use]
    pub fn restore_plan(&self, allow: &IsolationAllow) -> Option<WfpPlan> {
        self.state.isolation.as_ref().map(|_| plan_isolation(allow))
    }

    fn commit(&mut self, next: ResponseState) -> Result<(), ResponseError> {
        self.store.save(&next).map_err(ResponseError::Persist)?;
        self.state = next;
        Ok(())
    }

    /// Isolates the device. Persists first, then returns the filters.
    /// Isolating an isolated device changes nothing and returns `None`.
    ///
    /// # Errors
    ///
    /// Returns [`ResponseError::Persist`] if the state cannot be saved.
    pub fn isolate(
        &mut self,
        trigger: Trigger,
        actor: &str,
        allow: &IsolationAllow,
        now: i64,
    ) -> Result<Option<Effect>, ResponseError> {
        if self.state.isolation.is_some() {
            return Ok(None);
        }
        let mut next = self.state.clone();
        next.isolation = Some(IsolationRecord {
            started_at: now,
            trigger,
            actor: actor.to_owned(),
        });
        self.commit(next)?;
        Ok(Some(Effect {
            event: ResponseEvent {
                name: ISOLATION_STARTED,
                at: now,
                trigger: Some(trigger),
                actor: Some(actor.to_owned()),
                reason: None,
            },
            plan: Some(plan_isolation(allow)),
            mode: None,
            windows: None,
        }))
    }

    /// Releases isolation.
    ///
    /// # Errors
    ///
    /// Returns why the release was refused; the device stays isolated.
    pub fn release_isolation(
        &mut self,
        auth: &ReleaseAuth<'_>,
        verify_code: &dyn Fn(&str) -> bool,
        now: i64,
    ) -> Result<Effect, ResponseError> {
        if self.state.isolation.is_none() {
            return Err(ResponseError::NotActive);
        }
        let (actor, reason) = authorise(auth, verify_code)?;
        let mut next = self.state.clone();
        next.isolation = None;
        self.commit(next)?;
        Ok(Effect {
            event: ResponseEvent {
                name: ISOLATION_RELEASED,
                at: now,
                trigger: None,
                actor: Some(actor),
                reason,
            },
            plan: Some(WfpPlan::default()),
            mode: None,
            windows: None,
        })
    }

    /// Records a lockdown received while offline; it applies at the next
    /// [`Self::evaluate_pending`].
    ///
    /// # Errors
    ///
    /// Returns [`ResponseError::Persist`] if the flag cannot be saved.
    pub fn mark_lockdown_pending(&mut self, trigger: Trigger) -> Result<(), ResponseError> {
        let mut next = self.state.clone();
        next.lockdown_pending = Some(trigger);
        self.commit(next)
    }

    /// Applies a pending lockdown, at policy evaluation.
    ///
    /// # Errors
    ///
    /// Returns [`ResponseError::Persist`] if the state cannot be saved.
    pub fn evaluate_pending(
        &mut self,
        current: &SavedModes,
        now: i64,
    ) -> Result<Option<Effect>, ResponseError> {
        match self.state.lockdown_pending {
            Some(trigger) => self.lockdown(trigger, current, now),
            None => Ok(None),
        }
    }

    /// Locks the device down: saves `current`, forces enforce, and cancels
    /// every open maintenance and learning window. Locking down a
    /// locked-down device changes nothing and returns `None`.
    ///
    /// # Errors
    ///
    /// Returns [`ResponseError::Persist`] if the state cannot be saved.
    pub fn lockdown(
        &mut self,
        trigger: Trigger,
        current: &SavedModes,
        now: i64,
    ) -> Result<Option<Effect>, ResponseError> {
        if self.state.lockdown.is_some() {
            if self.state.lockdown_pending.is_some() {
                let mut next = self.state.clone();
                next.lockdown_pending = None;
                self.commit(next)?;
            }
            return Ok(None);
        }
        let mut next = self.state.clone();
        next.lockdown = Some(LockdownRecord {
            started_at: now,
            trigger,
            saved: current.clone(),
        });
        next.lockdown_pending = None;
        self.commit(next)?;
        Ok(Some(Effect {
            event: ResponseEvent {
                name: LOCKDOWN_STARTED,
                at: now,
                trigger: Some(trigger),
                actor: None,
                reason: None,
            },
            plan: None,
            mode: Some(Mode::Enforce),
            windows: Some(current.clone()),
        }))
    }

    /// Releases lockdown, restoring the saved mode and windows.
    ///
    /// # Errors
    ///
    /// Returns why the release was refused; the device stays locked down.
    pub fn release_lockdown(
        &mut self,
        auth: &ReleaseAuth<'_>,
        verify_code: &dyn Fn(&str) -> bool,
        now: i64,
    ) -> Result<Effect, ResponseError> {
        let Some(record) = self.state.lockdown.clone() else {
            return Err(ResponseError::NotActive);
        };
        let (actor, reason) = authorise(auth, verify_code)?;
        let mut next = self.state.clone();
        next.lockdown = None;
        self.commit(next)?;
        Ok(Effect {
            event: ResponseEvent {
                name: LOCKDOWN_RELEASED,
                at: now,
                trigger: None,
                actor: Some(actor),
                reason,
            },
            plan: None,
            mode: Some(record.saved.mode),
            windows: Some(record.saved),
        })
    }
}

fn authorise(
    auth: &ReleaseAuth<'_>,
    verify_code: &dyn Fn(&str) -> bool,
) -> Result<(String, Option<String>), ResponseError> {
    match auth {
        ReleaseAuth::Operator {
            actor,
            has_permission,
            reason,
        } => {
            if !has_permission {
                return Err(ResponseError::PermissionDenied);
            }
            let reason = reason.trim();
            if reason.is_empty() {
                return Err(ResponseError::ReasonRequired);
            }
            Ok(((*actor).to_owned(), Some(reason.to_owned())))
        }
        ReleaseAuth::OverrideCode(code) => {
            if verify_code(code) {
                Ok(("override_code".to_owned(), None))
            } else {
                Err(ResponseError::BadOverrideCode)
            }
        }
    }
}

/// The tenant-wide emergency lockdown: every device's prior mode, so the
/// button's "restore previous modes" round-trips them.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EmergencyLockdown {
    /// Device ID to its mode before the lockdown.
    pub saved: BTreeMap<String, Mode>,
    /// When it started, while active.
    pub started_at: Option<i64>,
}

impl EmergencyLockdown {
    /// Starts the lockdown. `confirmed` is the console's confirmation; it
    /// is refused without it. Returns the mode each device must take.
    ///
    /// # Errors
    ///
    /// Returns `Err` when unconfirmed or already active.
    pub fn start(
        &mut self,
        confirmed: bool,
        devices: &BTreeMap<String, Mode>,
        now: i64,
    ) -> Result<BTreeMap<String, Mode>, &'static str> {
        if !confirmed {
            return Err("emergency lockdown needs confirmation");
        }
        if self.started_at.is_some() {
            return Err("emergency lockdown is already active");
        }
        self.saved.clone_from(devices);
        self.started_at = Some(now);
        Ok(devices.keys().map(|d| (d.clone(), Mode::Enforce)).collect())
    }

    /// Ends the lockdown and returns each device's prior mode.
    ///
    /// # Errors
    ///
    /// Returns `Err` when not active.
    pub fn restore(&mut self) -> Result<BTreeMap<String, Mode>, &'static str> {
        if self.started_at.take().is_none() {
            return Err("emergency lockdown is not active");
        }
        Ok(std::mem::take(&mut self.saved))
    }
}
