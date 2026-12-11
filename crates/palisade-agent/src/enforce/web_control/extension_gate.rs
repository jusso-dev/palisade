//! The `require_extension` fail-closed state machine (#184).
//!
//! With `require_extension = true`, a managed browser process may only
//! reach the network once its Palisade extension has connected to the
//! agent over native messaging, completed the handshake, and kept sending
//! heartbeats. Until then, and whenever the connection is lost, the
//! browser is denied network access (or, with `block_launch`, not allowed
//! to start), and the user is told why.
//!
//! The machine is per browser process. It is driven by events and a
//! monotonic clock (milliseconds), so it is deterministic and testable:
//!
//! ```text
//!   Launched ──connect──▶ Handshaking ──hello ok──▶ Connected
//!      │                       │                      │  ▲
//!      │                  bad hello              timeout │ heartbeat
//!      ▼                       ▼                      ▼  │
//!   (grace over) ─────────▶ Blocked ◀──────────── Lost ──┘ (re-hello)
//! ```
//!
//! A short start-up grace (`launch_grace_ms`) lets the browser load its
//! extension; network access is still denied during it, but the user is
//! not yet shown the failure message.

use palisade_policy::web_control::model::RequireExtensionAction;

/// Timing of the gate, in milliseconds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GateTiming {
    /// How long a new browser has to connect before it is reported blocked.
    pub launch_grace_ms: u64,
    /// The longest gap between heartbeats before the connection counts as lost.
    pub heartbeat_timeout_ms: u64,
}

impl Default for GateTiming {
    fn default() -> Self {
        Self {
            launch_grace_ms: 15_000,
            heartbeat_timeout_ms: 30_000,
        }
    }
}

/// Where one browser process is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GateState {
    /// Started; no extension yet.
    Launched {
        /// When it started.
        since_ms: u64,
    },
    /// The native host connected; waiting for a valid `hello`.
    Handshaking {
        /// When it started.
        launched_ms: u64,
    },
    /// The extension is connected and healthy.
    Connected {
        /// The last heartbeat.
        last_seen_ms: u64,
    },
    /// The connection went quiet or closed.
    Lost,
    /// The extension did not connect in time, or failed the handshake.
    Blocked,
}

/// An input to the machine.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GateEvent {
    /// The native messaging host for this browser connected.
    HostConnected,
    /// The extension's `hello` was valid (protocol version, ID allowed).
    HelloAccepted,
    /// The `hello` was refused (unknown extension, bad version).
    HelloRejected,
    /// A heartbeat or any valid message arrived.
    Heartbeat,
    /// The native messaging pipe closed.
    Disconnected,
    /// Time passed (the caller ticks the machine).
    Tick,
}

/// What the agent enforces for the browser right now.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GateVerdict {
    /// Not gated (`require_extension` is off, or the extension is connected).
    Open,
    /// No network access; the user is not yet told (start-up grace).
    HoldNetwork,
    /// No network access, and the user is told the extension is missing.
    DenyNetwork,
    /// The browser must not start (or is stopped).
    BlockLaunch,
}

/// The gate for one browser process.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExtensionGate {
    required: bool,
    action: RequireExtensionAction,
    timing: GateTiming,
    state: GateState,
}

impl ExtensionGate {
    /// A gate for a browser that started at `now_ms`.
    #[must_use]
    pub const fn new(
        required: bool,
        action: RequireExtensionAction,
        timing: GateTiming,
        now_ms: u64,
    ) -> Self {
        Self {
            required,
            action,
            timing,
            state: GateState::Launched { since_ms: now_ms },
        }
    }

    /// The current state.
    #[must_use]
    pub const fn state(&self) -> GateState {
        self.state
    }

    /// Feeds one event at `now_ms` and returns the verdict after it.
    pub fn step(&mut self, event: GateEvent, now_ms: u64) -> GateVerdict {
        let grace_over = |since: u64| now_ms.saturating_sub(since) >= self.timing.launch_grace_ms;
        self.state = match (self.state, event) {
            (GateState::Launched { since_ms }, GateEvent::HostConnected) => {
                GateState::Handshaking {
                    launched_ms: since_ms,
                }
            }
            (GateState::Lost | GateState::Blocked, GateEvent::HostConnected) => {
                GateState::Handshaking {
                    launched_ms: now_ms.saturating_sub(self.timing.launch_grace_ms),
                }
            }
            (GateState::Handshaking { .. }, GateEvent::HelloAccepted) => GateState::Connected {
                last_seen_ms: now_ms,
            },
            (GateState::Handshaking { .. }, GateEvent::HelloRejected) => GateState::Blocked,
            (GateState::Connected { .. }, GateEvent::Heartbeat) => GateState::Connected {
                last_seen_ms: now_ms,
            },
            (GateState::Connected { .. }, GateEvent::Disconnected)
            | (GateState::Handshaking { .. }, GateEvent::Disconnected) => GateState::Lost,
            (GateState::Connected { last_seen_ms }, GateEvent::Tick)
                if now_ms.saturating_sub(last_seen_ms) > self.timing.heartbeat_timeout_ms =>
            {
                GateState::Lost
            }
            (GateState::Launched { since_ms }, GateEvent::Tick) if grace_over(since_ms) => {
                GateState::Blocked
            }
            (GateState::Handshaking { launched_ms }, GateEvent::Tick)
                if grace_over(launched_ms) =>
            {
                GateState::Blocked
            }
            (state, _) => state,
        };
        self.verdict(now_ms)
    }

    /// The verdict in the current state.
    #[must_use]
    pub fn verdict(&self, now_ms: u64) -> GateVerdict {
        if !self.required {
            return GateVerdict::Open;
        }
        let failed = match self.action {
            RequireExtensionAction::DenyNetwork => GateVerdict::DenyNetwork,
            RequireExtensionAction::BlockLaunch => GateVerdict::BlockLaunch,
        };
        match self.state {
            GateState::Connected { .. } => GateVerdict::Open,
            GateState::Launched { since_ms }
            | GateState::Handshaking {
                launched_ms: since_ms,
            } if now_ms.saturating_sub(since_ms) < self.timing.launch_grace_ms => {
                GateVerdict::HoldNetwork
            }
            // A lost connection never stops a running browser: it loses
            // the network until the extension reconnects.
            GateState::Lost => GateVerdict::DenyNetwork,
            _ => failed,
        }
    }
}

/// The message shown to the user when the gate denies a browser.
#[must_use]
pub const fn user_message(verdict: GateVerdict) -> Option<&'static str> {
    match verdict {
        GateVerdict::Open | GateVerdict::HoldNetwork => None,
        GateVerdict::DenyNetwork => Some(
            "This browser cannot reach the internet because the Palisade browser extension is not connected. Restart the browser, or contact your help desk.",
        ),
        GateVerdict::BlockLaunch => Some(
            "This browser is blocked because the Palisade browser extension is not installed. Contact your help desk.",
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const T: GateTiming = GateTiming {
        launch_grace_ms: 1_000,
        heartbeat_timeout_ms: 5_000,
    };

    /// Acceptance: without the extension and with `require_extension`, the
    /// browser cannot reach the internet.
    #[test]
    fn fails_closed_without_extension() {
        let mut g = ExtensionGate::new(true, RequireExtensionAction::DenyNetwork, T, 0);
        assert_eq!(g.verdict(0), GateVerdict::HoldNetwork);
        assert_eq!(g.step(GateEvent::Tick, 500), GateVerdict::HoldNetwork);
        assert_eq!(g.step(GateEvent::Tick, 1_000), GateVerdict::DenyNetwork);
        assert_eq!(g.state(), GateState::Blocked);
        assert!(user_message(g.verdict(1_000)).is_some());
        // A late connection still opens it.
        g.step(GateEvent::HostConnected, 2_000);
        assert_eq!(g.step(GateEvent::HelloAccepted, 2_001), GateVerdict::Open);
    }

    #[test]
    fn block_launch_variant() {
        let mut g = ExtensionGate::new(true, RequireExtensionAction::BlockLaunch, T, 0);
        assert_eq!(g.step(GateEvent::Tick, 1_000), GateVerdict::BlockLaunch);
    }

    #[test]
    fn connects_and_loses_heartbeat() {
        let mut g = ExtensionGate::new(true, RequireExtensionAction::BlockLaunch, T, 0);
        assert_eq!(
            g.step(GateEvent::HostConnected, 100),
            GateVerdict::HoldNetwork
        );
        assert_eq!(g.step(GateEvent::HelloAccepted, 200), GateVerdict::Open);
        assert_eq!(g.step(GateEvent::Heartbeat, 4_000), GateVerdict::Open);
        assert_eq!(g.step(GateEvent::Tick, 9_000), GateVerdict::Open);
        assert_eq!(g.step(GateEvent::Tick, 9_001), GateVerdict::DenyNetwork);
        assert_eq!(g.state(), GateState::Lost);
        g.step(GateEvent::HostConnected, 9_500);
        assert_eq!(g.state(), GateState::Handshaking { launched_ms: 8_500 });
        assert_eq!(g.verdict(9_500), GateVerdict::BlockLaunch);
        assert_eq!(g.step(GateEvent::HelloAccepted, 9_600), GateVerdict::Open);
        assert_eq!(
            g.step(GateEvent::Disconnected, 9_700),
            GateVerdict::DenyNetwork
        );
    }

    #[test]
    fn rejected_hello_blocks() {
        let mut g = ExtensionGate::new(true, RequireExtensionAction::DenyNetwork, T, 0);
        g.step(GateEvent::HostConnected, 10);
        assert_eq!(
            g.step(GateEvent::HelloRejected, 20),
            GateVerdict::DenyNetwork
        );
        assert_eq!(g.state(), GateState::Blocked);
        // Heartbeats without a handshake do nothing.
        assert_eq!(g.step(GateEvent::Heartbeat, 30), GateVerdict::DenyNetwork);
    }

    #[test]
    fn not_required_is_open() {
        let mut g = ExtensionGate::new(false, RequireExtensionAction::DenyNetwork, T, 0);
        assert_eq!(g.step(GateEvent::Tick, 1_000_000), GateVerdict::Open);
        assert_eq!(user_message(GateVerdict::Open), None);
    }
}
