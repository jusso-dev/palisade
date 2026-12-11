//! Driver/agent ABI version negotiation and fail-safe pass-through (#112, #113).
//!
//! Within one major ABI version the driver supports exact-match and `N-1`
//! minor agent versions (see [`palisade_core::driver_abi::check_abi_compatibility`]).
//! On a major mismatch or unsupported minor gap, the driver **stays loaded**
//! and enters fail-safe pass-through until the agent upgrades, emitting
//! structured telemetry events for every transition.

#![forbid(unsafe_code)]

use palisade_core::driver_abi::{
    ABI_VERSION, AbiCompatibility, check_abi_compatibility, split_abi_version,
};

/// Maximum structured ABI telemetry events retained in the fixed-size ring.
pub const MAX_ABI_TELEMETRY_EVENTS: usize = 32;

/// How a compatible handshake was negotiated.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum CompatibilityMode {
    /// Driver and agent speak the exact same `(major, minor)` ABI version.
    ExactMatch,
    /// Agent is one minor version behind (`driver_minor - 1`, `N-1` window).
    NMinusOne,
}

/// Specific reason an ABI handshake was rejected.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum AbiMismatchReason {
    /// Major ABI versions differ.
    MajorMismatch {
        /// Driver major version.
        driver_major: u16,
        /// Agent major version.
        agent_major: u16,
    },
    /// Same major version, but agent minor version is older than `N-1`.
    MinorTooOld {
        /// Driver minor version.
        driver_minor: u16,
        /// Agent minor version.
        agent_minor: u16,
    },
    /// Same major version, but agent minor version is newer than the driver supports.
    MinorTooNew {
        /// Driver minor version.
        driver_minor: u16,
        /// Agent minor version.
        agent_minor: u16,
    },
}

/// Live ABI enforcement state of the loaded driver.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AbiOperatingState {
    /// No agent has completed a handshake since driver start.
    AwaitingHandshake,
    /// Driver and agent share a compatible ABI and live enforcement is active.
    Enforcing {
        /// Agent ABI version accepted during the handshake.
        agent_version: u32,
        /// Whether this was an exact match or `N-1` compatibility.
        mode: CompatibilityMode,
    },
    /// Driver stays loaded in fail-safe pass-through until a compatible agent connects.
    FailSafePassThrough {
        /// Driver's ABI version.
        driver_version: u32,
        /// Incompatible agent ABI version that triggered pass-through.
        agent_version: u32,
        /// Exact mismatch classification.
        reason: AbiMismatchReason,
    },
}

/// Action the driver's verdict path should take given the current ABI state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AbiEnforcementAction {
    /// Forward verdict requests to the connected compatible agent.
    EnforceWithAgent,
    /// Allow operations through in fail-safe pass-through while awaiting an agent upgrade.
    FailSafePassThrough,
    /// No agent handshake has completed yet; defer to the driver's unconnected failure mode.
    Unconnected,
}

/// Kind of structured ABI telemetry event emitted by [`AbiNegotiator`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AbiTelemetryKind {
    /// Handshake succeeded with exact version match.
    HandshakeExactMatch,
    /// Handshake succeeded in `N-1` compatibility mode.
    HandshakeNMinusOne,
    /// Handshake failed; driver remained loaded and entered fail-safe pass-through.
    MismatchEnteredPassThrough(AbiMismatchReason),
    /// Previously mismatched driver recovered to enforcing after an agent upgrade.
    RecoveredAfterUpgrade(CompatibilityMode),
    /// Agent disconnected; driver awaits a new handshake.
    AgentDisconnected,
}

/// One structured telemetry record emitted during ABI negotiation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AbiTelemetryEvent {
    /// Monotonic event sequence number.
    pub sequence: u64,
    /// Driver packed ABI version.
    pub driver_version: u32,
    /// Agent packed ABI version (`0` on disconnect).
    pub agent_version: u32,
    /// Whether the driver remains loaded in kernel memory (always `true`).
    pub driver_stays_loaded: bool,
    /// Event discriminator and details.
    pub kind: AbiTelemetryKind,
}

/// Summary counters for ABI negotiation telemetry.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AbiTelemetryCounters {
    /// Total handshake attempts processed.
    pub handshakes_total: u64,
    /// Successful exact-version handshakes.
    pub exact_matches: u64,
    /// Successful `N-1` compatibility handshakes.
    pub n_minus_one_matches: u64,
    /// Rejected major-version mismatches.
    pub major_mismatches: u64,
    /// Rejected minor-version mismatches (too old or too new).
    pub minor_mismatches: u64,
    /// Number of times the driver recovered from pass-through after an agent upgrade.
    pub recoveries_after_upgrade: u64,
    /// Enforcement checks allowed via fail-safe pass-through while mismatched.
    pub passthrough_allows: u64,
}

/// Result returned by [`AbiNegotiator::negotiate`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NegotiationResult {
    /// Resulting operating state of the driver.
    pub state: AbiOperatingState,
    /// Confirms the driver stays loaded (never unloads on ABI mismatch).
    pub driver_stays_loaded: bool,
    /// Structured telemetry event emitted for this handshake.
    pub event: AbiTelemetryEvent,
}

/// Stateful driver-side ABI version negotiator with structured telemetry.
#[derive(Clone, Copy, Debug)]
pub struct AbiNegotiator {
    driver_version: u32,
    state: AbiOperatingState,
    counters: AbiTelemetryCounters,
    next_seq: u64,
    events: [Option<AbiTelemetryEvent>; MAX_ABI_TELEMETRY_EVENTS],
    event_head: usize,
    event_count: usize,
}

impl Default for AbiNegotiator {
    fn default() -> Self {
        Self::new(ABI_VERSION)
    }
}

impl AbiNegotiator {
    /// Creates a new negotiator advertising `driver_version`.
    #[must_use]
    pub const fn new(driver_version: u32) -> Self {
        Self {
            driver_version,
            state: AbiOperatingState::AwaitingHandshake,
            counters: AbiTelemetryCounters {
                handshakes_total: 0,
                exact_matches: 0,
                n_minus_one_matches: 0,
                major_mismatches: 0,
                minor_mismatches: 0,
                recoveries_after_upgrade: 0,
                passthrough_allows: 0,
            },
            next_seq: 1,
            events: [None; MAX_ABI_TELEMETRY_EVENTS],
            event_head: 0,
            event_count: 0,
        }
    }

    /// Packed ABI version advertised by this driver.
    #[must_use]
    pub const fn driver_version(&self) -> u32 {
        self.driver_version
    }

    /// Current ABI operating state.
    #[must_use]
    pub const fn state(&self) -> AbiOperatingState {
        self.state
    }

    /// Returns `true` when the driver is currently in fail-safe pass-through due
    /// to an ABI mismatch.
    #[must_use]
    pub const fn is_pass_through(&self) -> bool {
        matches!(self.state, AbiOperatingState::FailSafePassThrough { .. })
    }

    /// Cumulative telemetry counters.
    #[must_use]
    pub const fn counters(&self) -> &AbiTelemetryCounters {
        &self.counters
    }

    /// Negotiates compatibility with an agent advertising `agent_version`.
    ///
    /// - Exact match or `N-1` minor within the same major version enters
    ///   [`AbiOperatingState::Enforcing`].
    /// - Any major mismatch or unsupported minor gap keeps the driver loaded
    ///   and enters [`AbiOperatingState::FailSafePassThrough`] until a
    ///   compatible agent upgrades and reconnects.
    pub fn negotiate(&mut self, agent_version: u32) -> NegotiationResult {
        self.counters.handshakes_total = self.counters.handshakes_total.saturating_add(1);
        let was_pass_through = self.is_pass_through();
        let (_, driver_minor) = split_abi_version(self.driver_version);
        let (_, agent_minor) = split_abi_version(agent_version);

        let kind = match check_abi_compatibility(self.driver_version, agent_version) {
            AbiCompatibility::Compatible => {
                let mode = if agent_minor == driver_minor {
                    self.counters.exact_matches = self.counters.exact_matches.saturating_add(1);
                    CompatibilityMode::ExactMatch
                } else {
                    self.counters.n_minus_one_matches =
                        self.counters.n_minus_one_matches.saturating_add(1);
                    CompatibilityMode::NMinusOne
                };
                self.state = AbiOperatingState::Enforcing {
                    agent_version,
                    mode,
                };
                if was_pass_through {
                    self.counters.recoveries_after_upgrade =
                        self.counters.recoveries_after_upgrade.saturating_add(1);
                    AbiTelemetryKind::RecoveredAfterUpgrade(mode)
                } else {
                    match mode {
                        CompatibilityMode::ExactMatch => AbiTelemetryKind::HandshakeExactMatch,
                        CompatibilityMode::NMinusOne => AbiTelemetryKind::HandshakeNMinusOne,
                    }
                }
            }
            AbiCompatibility::MajorMismatch {
                driver_major,
                agent_major,
            } => {
                self.counters.major_mismatches = self.counters.major_mismatches.saturating_add(1);
                let reason = AbiMismatchReason::MajorMismatch {
                    driver_major,
                    agent_major,
                };
                self.state = AbiOperatingState::FailSafePassThrough {
                    driver_version: self.driver_version,
                    agent_version,
                    reason,
                };
                AbiTelemetryKind::MismatchEnteredPassThrough(reason)
            }
            AbiCompatibility::MinorIncompatible {
                driver_minor,
                agent_minor,
            } => {
                self.counters.minor_mismatches = self.counters.minor_mismatches.saturating_add(1);
                let reason = if agent_minor > driver_minor {
                    AbiMismatchReason::MinorTooNew {
                        driver_minor,
                        agent_minor,
                    }
                } else {
                    AbiMismatchReason::MinorTooOld {
                        driver_minor,
                        agent_minor,
                    }
                };
                self.state = AbiOperatingState::FailSafePassThrough {
                    driver_version: self.driver_version,
                    agent_version,
                    reason,
                };
                AbiTelemetryKind::MismatchEnteredPassThrough(reason)
            }
        };

        let event = self.record_event(agent_version, kind);
        NegotiationResult {
            state: self.state,
            driver_stays_loaded: true,
            event,
        }
    }

    /// Evaluates what the enforcement path should do for an incoming operation.
    pub fn enforcement_action(&mut self) -> AbiEnforcementAction {
        match self.state {
            AbiOperatingState::Enforcing { .. } => AbiEnforcementAction::EnforceWithAgent,
            AbiOperatingState::FailSafePassThrough { .. } => {
                self.counters.passthrough_allows =
                    self.counters.passthrough_allows.saturating_add(1);
                AbiEnforcementAction::FailSafePassThrough
            }
            AbiOperatingState::AwaitingHandshake => AbiEnforcementAction::Unconnected,
        }
    }

    /// Marks the agent port disconnected while keeping the driver loaded.
    pub fn on_agent_disconnect(&mut self) -> AbiTelemetryEvent {
        self.state = AbiOperatingState::AwaitingHandshake;
        self.record_event(0, AbiTelemetryKind::AgentDisconnected)
    }

    /// Returns the most recently emitted telemetry event, if any.
    #[must_use]
    pub fn last_event(&self) -> Option<AbiTelemetryEvent> {
        if self.event_count == 0 {
            return None;
        }
        let idx = (self.event_head + self.event_count - 1) % MAX_ABI_TELEMETRY_EVENTS;
        self.events[idx]
    }

    /// Number of telemetry events currently buffered in the ring.
    #[must_use]
    pub const fn buffered_event_count(&self) -> usize {
        self.event_count
    }

    fn record_event(&mut self, agent_version: u32, kind: AbiTelemetryKind) -> AbiTelemetryEvent {
        let event = AbiTelemetryEvent {
            sequence: self.next_seq,
            driver_version: self.driver_version,
            agent_version,
            driver_stays_loaded: true,
            kind,
        };
        self.next_seq = self.next_seq.saturating_add(1);

        if self.event_count < MAX_ABI_TELEMETRY_EVENTS {
            let slot = (self.event_head + self.event_count) % MAX_ABI_TELEMETRY_EVENTS;
            self.events[slot] = Some(event);
            self.event_count += 1;
        } else {
            self.events[self.event_head] = Some(event);
            self.event_head = (self.event_head + 1) % MAX_ABI_TELEMETRY_EVENTS;
        }
        event
    }
}
