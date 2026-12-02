//! AV/EDR coexistence and ETW-session-limit interop health check (#65).
//!
//! Windows caps the number of concurrent ETW logger sessions (64 by default;
//! `ERROR_NO_SYSTEM_RESOURCES` once exhausted) and allows only a single legacy
//! `NT Kernel Logger` session. Palisade uses its own named session
//! (`Palisade-Agent-Trace`) rather than the global kernel logger, but when
//! multiple security or monitoring tools run side by side the system-wide
//! session table can still approach exhaustion.
//!
//! [`EtwSessionProbe`] abstracts querying active ETW sessions so interop
//! health checks run deterministically in unit tests on every OS and surface
//! actionable warnings through agent health diagnostics without leaking
//! third-party session names or paths.

use crate::subsystem::Health;

/// Standard Windows maximum concurrent ETW logger sessions.
pub const DEFAULT_MAX_ETW_SESSIONS: usize = 64;

/// Default headroom margin below `max_sessions` at which a warning is raised
/// (`56` of `64` sessions active).
pub const DEFAULT_WARN_HEADROOM: usize = 8;

/// Summary of the machine's active ETW trace sessions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EtwSessionSnapshot {
    /// Total active ETW sessions currently registered on the host.
    pub active_sessions: usize,
    /// Configured or default maximum ETW sessions supported by the OS.
    pub max_sessions: usize,
    /// Whether Palisade's own trace session (`Palisade-Agent-Trace`) is active.
    pub palisade_session_active: bool,
    /// Whether another consumer currently holds the legacy `NT Kernel Logger`
    /// session.
    pub kernel_logger_active: bool,
}

impl EtwSessionSnapshot {
    /// Creates a snapshot with [`DEFAULT_MAX_ETW_SESSIONS`].
    #[must_use]
    pub const fn new(
        active_sessions: usize,
        palisade_session_active: bool,
        kernel_logger_active: bool,
    ) -> Self {
        Self {
            active_sessions,
            max_sessions: DEFAULT_MAX_ETW_SESSIONS,
            palisade_session_active,
            kernel_logger_active,
        }
    }
}

/// Outcome of the ETW coexistence health check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EtwInteropStatus {
    /// Sufficient ETW session headroom is available.
    Healthy {
        /// Active session count.
        active: usize,
        /// Maximum session count.
        max: usize,
    },
    /// Active ETW sessions are approaching the OS limit.
    NearSessionLimit {
        /// Active session count.
        active: usize,
        /// Maximum session count.
        max: usize,
        /// Whether the legacy `NT Kernel Logger` is also held.
        kernel_logger_active: bool,
    },
    /// Active ETW sessions have reached or exceeded the OS limit.
    SessionLimitReached {
        /// Active session count.
        active: usize,
        /// Maximum session count.
        max: usize,
        /// Whether Palisade's own session is currently missing.
        palisade_missing: bool,
    },
}

impl EtwInteropStatus {
    /// Evaluates `snapshot` against `warn_headroom`.
    #[must_use]
    pub const fn assess(snapshot: EtwSessionSnapshot, warn_headroom: usize) -> Self {
        let max = if snapshot.max_sessions == 0 {
            DEFAULT_MAX_ETW_SESSIONS
        } else {
            snapshot.max_sessions
        };
        if snapshot.active_sessions >= max {
            return Self::SessionLimitReached {
                active: snapshot.active_sessions,
                max,
                palisade_missing: !snapshot.palisade_session_active,
            };
        }
        let warn_at = max.saturating_sub(warn_headroom);
        if snapshot.active_sessions >= warn_at {
            return Self::NearSessionLimit {
                active: snapshot.active_sessions,
                max,
                kernel_logger_active: snapshot.kernel_logger_active,
            };
        }
        Self::Healthy {
            active: snapshot.active_sessions,
            max,
        }
    }

    /// Converts this status into an agent subsystem [`Health`] value.
    #[must_use]
    pub fn to_health(&self) -> Health {
        match self {
            Self::Healthy { .. } => Health::Healthy,
            Self::NearSessionLimit {
                active,
                max,
                kernel_logger_active,
            } => {
                let extra = if *kernel_logger_active {
                    "; legacy NT Kernel Logger is also held by another consumer"
                } else {
                    ""
                };
                Health::Degraded(format!(
                    "EtwSessionLimit: {active}/{max} ETW trace sessions active{extra}; review coexisting security tools"
                ))
            }
            Self::SessionLimitReached {
                active,
                max,
                palisade_missing,
            } => {
                let impact = if *palisade_missing {
                    "Palisade trace session is not running"
                } else {
                    "no spare ETW session slots remain"
                };
                Health::Degraded(format!(
                    "EtwSessionLimit: {active}/{max} ETW trace sessions active ({impact}); review coexisting security tools"
                ))
            }
        }
    }
}

/// Queries the host's active ETW sessions for coexistence diagnostics.
pub trait EtwSessionProbe: Send + Sync {
    /// Reads a snapshot of active ETW sessions, or `None` when not supported
    /// on this platform or if the query is unavailable.
    fn snapshot(&self) -> Option<EtwSessionSnapshot>;
}

/// Probe returning `None` on non-Windows platforms.
#[derive(Debug, Default, Clone, Copy)]
pub struct NoEtwSessionProbe;

impl EtwSessionProbe for NoEtwSessionProbe {
    fn snapshot(&self) -> Option<EtwSessionSnapshot> {
        None
    }
}

/// Windows ETW session probe backed by `QueryAllTracesW`.
#[cfg(windows)]
#[derive(Debug, Default, Clone, Copy)]
pub struct WindowsEtwSessionProbe;

#[cfg(windows)]
impl EtwSessionProbe for WindowsEtwSessionProbe {
    fn snapshot(&self) -> Option<EtwSessionSnapshot> {
        match crate::ffi::etw::query_active_sessions(crate::telemetry::SESSION_NAME) {
            Ok(info) => Some(EtwSessionSnapshot {
                active_sessions: info.active,
                max_sessions: DEFAULT_MAX_ETW_SESSIONS,
                palisade_session_active: info.palisade_active,
                kernel_logger_active: info.kernel_logger_active,
            }),
            Err(error) => {
                tracing::debug!(%error, "could not query active ETW sessions");
                None
            }
        }
    }
}

/// Returns the default [`EtwSessionProbe`] for the running platform.
#[must_use]
pub fn platform_etw_probe() -> std::sync::Arc<dyn EtwSessionProbe> {
    #[cfg(windows)]
    {
        std::sync::Arc::new(WindowsEtwSessionProbe)
    }
    #[cfg(not(windows))]
    {
        std::sync::Arc::new(NoEtwSessionProbe)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn assesses_healthy_near_limit_and_exhausted_etw_sessions() {
        let ok = EtwInteropStatus::assess(EtwSessionSnapshot::new(24, true, false), 8);
        assert_eq!(
            ok,
            EtwInteropStatus::Healthy {
                active: 24,
                max: 64
            }
        );
        assert_eq!(ok.to_health(), Health::Healthy);

        let near = EtwInteropStatus::assess(EtwSessionSnapshot::new(56, true, true), 8);
        assert_eq!(
            near,
            EtwInteropStatus::NearSessionLimit {
                active: 56,
                max: 64,
                kernel_logger_active: true,
            }
        );
        let Health::Degraded(msg) = near.to_health() else {
            panic!("expected degraded health near ETW limit");
        };
        assert!(msg.starts_with("EtwSessionLimit: 56/64"));
        assert!(msg.contains("NT Kernel Logger"));

        let full = EtwInteropStatus::assess(EtwSessionSnapshot::new(64, false, true), 8);
        assert_eq!(
            full,
            EtwInteropStatus::SessionLimitReached {
                active: 64,
                max: 64,
                palisade_missing: true,
            }
        );
        let Health::Degraded(msg) = full.to_health() else {
            panic!("expected degraded health at ETW limit");
        };
        assert!(msg.contains("64/64"));
        assert!(msg.contains("Palisade trace session is not running"));

        assert_eq!(NoEtwSessionProbe.snapshot(), None);
    }
}
