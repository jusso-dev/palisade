//! Portable ETW session selection, `Kernel-File` toggle, and NT kernel logger
//! fallback (#59).
//!
//! Modern Windows builds use a named real-time session (`Palisade-Agent-Trace`)
//! with the manifest kernel process provider (`KERNEL_PROCESS`) and, when
//! enabled by policy, the kernel file provider (`KERNEL_FILE`). When enabling
//! `KERNEL_PROCESS` fails with [`ProviderEnableError::Unavailable`] on an older
//! build, [`ActiveSession::open`] cleanly tears down the named session and
//! falls back to the classic `NT Kernel Logger` session with
//! `EVENT_TRACE_FLAG_PROCESS | EVENT_TRACE_FLAG_IMAGE_LOAD`.
//!
//! Keeping this state machine portable (`#![forbid(unsafe_code)]`) allows
//! deterministic unit tests of modern setup, policy toggling, fallback
//! selection, error handling, and session shutdown on every OS.

#![forbid(unsafe_code)]

use std::fmt;
use std::io;

use super::kernel::{
    KERNEL_FILE, KERNEL_PROCESS, KEYWORD_FILE_MONITOR, KEYWORD_IMAGE, KEYWORD_PROCESS,
};
use super::monitor::MonitorSettings;

/// The classic NT kernel logger session name (`KERNEL_LOGGER_NAMEW`).
pub const NT_KERNEL_LOGGER_NAME: &str = "NT Kernel Logger";

/// `SystemTraceControlGuid` (`{9E814AAD-3204-11D2-9A82-006008A86939}`),
/// required as `Wnode.Guid` when starting `NT Kernel Logger`.
pub const SYSTEM_TRACE_CONTROL_GUID: u128 = 0x9e81_4aad_3204_11d2_9a82_0060_08a8_6939;

/// `EVENT_TRACE_FLAG_PROCESS` for the classic NT kernel logger.
pub const KERNEL_FLAG_PROCESS: u32 = 0x0000_0001;

/// `EVENT_TRACE_FLAG_IMAGE_LOAD` for the classic NT kernel logger.
pub const KERNEL_FLAG_IMAGE_LOAD: u32 = 0x0000_0004;

/// Default classic NT kernel logger flags: process start/stop and image loads.
pub const FALLBACK_KERNEL_FLAGS: u32 = KERNEL_FLAG_PROCESS | KERNEL_FLAG_IMAGE_LOAD;

/// Buffer sizing for a trace session, in KiB and counts (#59: 64 KiB, 16..=256).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TraceBuffers {
    /// Size of each buffer in KiB.
    pub size_kb: u32,
    /// Minimum number of buffers.
    pub min: u32,
    /// Maximum number of buffers.
    pub max: u32,
}

impl Default for TraceBuffers {
    fn default() -> Self {
        Self {
            size_kb: 64,
            min: 16,
            max: 256,
        }
    }
}

/// Loss counters reported by a running trace session.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TraceStats {
    /// Events lost by the OS.
    pub events_lost: u32,
    /// Real-time buffers lost.
    pub realtime_buffers_lost: u32,
    /// Log buffers lost.
    pub log_buffers_lost: u32,
}

impl TraceStats {
    /// Total lost events and buffers across all counters.
    #[must_use]
    pub fn total_lost(self) -> u64 {
        u64::from(self.events_lost)
            + u64::from(self.realtime_buffers_lost)
            + u64::from(self.log_buffers_lost)
    }
}

/// Classified error from enabling a manifest ETW provider.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ProviderEnableError {
    /// The provider is not registered or not supported on this OS build.
    Unavailable(String),
    /// The caller lacks privilege to enable the provider (never falls back).
    AccessDenied(String),
    /// Any other OS failure.
    Other(String),
}

impl fmt::Display for ProviderEnableError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unavailable(msg) => write!(f, "provider unavailable: {msg}"),
            Self::AccessDenied(msg) => write!(f, "provider access denied: {msg}"),
            Self::Other(msg) => f.write_str(msg),
        }
    }
}

impl std::error::Error for ProviderEnableError {}

impl ProviderEnableError {
    fn into_io(self) -> io::Error {
        match self {
            Self::AccessDenied(msg) => io::Error::new(io::ErrorKind::PermissionDenied, msg),
            Self::Unavailable(msg) => io::Error::new(io::ErrorKind::Unsupported, msg),
            Self::Other(msg) => io::Error::other(msg),
        }
    }
}

/// Which ETW session mode was selected.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SessionMode {
    /// Modern named trace session (`Palisade-Agent-Trace`) using manifest
    /// kernel providers.
    Modern {
        /// The active named session.
        session_name: String,
        /// Whether `Kernel-File` is currently subscribed.
        kernel_file_enabled: bool,
    },
    /// Fallback classic `NT Kernel Logger` session for older OS builds where
    /// the modern kernel process provider is unavailable.
    NtKernelLogger {
        /// `EVENT_TRACE_PROPERTIES.EnableFlags` used to start the logger.
        enable_flags: u32,
        /// Why the modern session fell back.
        reason: String,
    },
}

/// OS backend for starting modern or fallback ETW sessions.
pub trait TraceBackend {
    /// Running session handle.
    type Handle: TraceSession;

    /// Starts a named modern trace session, reclaiming any stale session of the
    /// same name.
    ///
    /// # Errors
    ///
    /// Returns an I/O error if the session cannot be started.
    fn start_modern(&self, name: &str, buffers: TraceBuffers) -> io::Result<Self::Handle>;

    /// Starts the classic `NT Kernel Logger` fallback session with
    /// `enable_flags`.
    ///
    /// # Errors
    ///
    /// Returns an I/O error if the fallback session cannot be started.
    fn start_kernel_logger(
        &self,
        buffers: TraceBuffers,
        enable_flags: u32,
    ) -> io::Result<Self::Handle>;
}

/// Operations on a running trace session.
pub trait TraceSession {
    /// Enables a manifest provider with `keywords`.
    ///
    /// # Errors
    ///
    /// Classified [`ProviderEnableError`].
    fn enable_provider(&self, provider: u128, keywords: u64) -> Result<(), ProviderEnableError>;

    /// Disables a previously enabled manifest provider.
    ///
    /// # Errors
    ///
    /// Returns an I/O error if the OS refuses to disable the provider.
    fn disable_provider(&self, provider: u128) -> io::Result<()>;

    /// Queries the session's loss counters.
    ///
    /// # Errors
    ///
    /// Returns an I/O error if the session cannot be queried.
    fn stats(&self) -> io::Result<TraceStats>;

    /// Stops the session.
    ///
    /// # Errors
    ///
    /// Returns an I/O error if stopping fails.
    fn stop(&self) -> io::Result<()>;
}

/// An active ETW session with its resolved [`SessionMode`].
#[derive(Debug)]
pub struct ActiveSession<H: TraceSession> {
    handle: H,
    mode: SessionMode,
}

impl<H: TraceSession> ActiveSession<H> {
    /// Opens the trace session: tries modern named setup first (`KERNEL_PROCESS`
    /// plus optional `KERNEL_FILE`), falling back to `NT Kernel Logger` only
    /// when `KERNEL_PROCESS` reports [`ProviderEnableError::Unavailable`].
    ///
    /// # Errors
    ///
    /// Returns an I/O error if neither modern nor fallback setup succeeds, or
    /// if a permission error occurs (which never triggers fallback).
    pub fn open<B: TraceBackend<Handle = H>>(
        backend: &B,
        session_name: &str,
        buffers: TraceBuffers,
        settings: &MonitorSettings,
    ) -> io::Result<Self> {
        let modern = backend.start_modern(session_name, buffers)?;
        match modern.enable_provider(KERNEL_PROCESS, KEYWORD_PROCESS | KEYWORD_IMAGE) {
            Ok(()) => {
                let kernel_file_enabled = if settings.file_writes {
                    match modern.enable_provider(KERNEL_FILE, KEYWORD_FILE_MONITOR) {
                        Ok(()) => true,
                        Err(ProviderEnableError::Unavailable(reason)) => {
                            tracing::warn!(
                                %reason,
                                "kernel file provider unavailable; continuing with process monitoring only"
                            );
                            false
                        }
                        Err(err) => {
                            let _ = modern.stop();
                            return Err(err.into_io());
                        }
                    }
                } else {
                    false
                };
                Ok(Self {
                    handle: modern,
                    mode: SessionMode::Modern {
                        session_name: session_name.to_owned(),
                        kernel_file_enabled,
                    },
                })
            }
            Err(ProviderEnableError::Unavailable(reason)) => {
                tracing::warn!(
                    %reason,
                    "modern kernel process provider unavailable; falling back to NT Kernel Logger"
                );
                let _ = modern.stop();
                drop(modern);
                let fallback = backend.start_kernel_logger(buffers, FALLBACK_KERNEL_FLAGS)?;
                Ok(Self {
                    handle: fallback,
                    mode: SessionMode::NtKernelLogger {
                        enable_flags: FALLBACK_KERNEL_FLAGS,
                        reason,
                    },
                })
            }
            Err(err) => {
                let _ = modern.stop();
                Err(err.into_io())
            }
        }
    }

    /// The resolved session mode.
    #[must_use]
    pub const fn mode(&self) -> &SessionMode {
        &self.mode
    }

    /// The session name to pass to `OpenTraceW` / `ProcessTrace`.
    #[must_use]
    pub fn session_name(&self) -> &str {
        match &self.mode {
            SessionMode::Modern { session_name, .. } => session_name,
            SessionMode::NtKernelLogger { .. } => NT_KERNEL_LOGGER_NAME,
        }
    }

    /// Whether the `Kernel-File` provider is currently subscribed.
    #[must_use]
    pub const fn kernel_file_enabled(&self) -> bool {
        matches!(
            self.mode,
            SessionMode::Modern {
                kernel_file_enabled: true,
                ..
            }
        )
    }

    /// The underlying session handle.
    #[must_use]
    pub const fn handle(&self) -> &H {
        &self.handle
    }

    /// Dynamically toggles the `Kernel-File` provider subscription in modern
    /// mode. Returns the resulting subscription state (`false` in fallback
    /// mode, where the manifest provider is unavailable).
    ///
    /// # Errors
    ///
    /// Returns an I/O error if enabling or disabling fails for reasons other
    /// than provider unavailability.
    pub fn set_file_writes(&mut self, enabled: bool) -> io::Result<bool> {
        let SessionMode::Modern {
            kernel_file_enabled,
            ..
        } = &mut self.mode
        else {
            return Ok(false);
        };
        if *kernel_file_enabled == enabled {
            return Ok(*kernel_file_enabled);
        }
        if enabled {
            match self
                .handle
                .enable_provider(KERNEL_FILE, KEYWORD_FILE_MONITOR)
            {
                Ok(()) => *kernel_file_enabled = true,
                Err(ProviderEnableError::Unavailable(reason)) => {
                    tracing::warn!(%reason, "kernel file provider unavailable");
                    *kernel_file_enabled = false;
                }
                Err(err) => return Err(err.into_io()),
            }
        } else {
            self.handle.disable_provider(KERNEL_FILE)?;
            *kernel_file_enabled = false;
        }
        Ok(*kernel_file_enabled)
    }

    /// Queries the session's loss counters.
    ///
    /// # Errors
    ///
    /// Returns an I/O error if the session cannot be queried.
    pub fn stats(&self) -> io::Result<TraceStats> {
        self.handle.stats()
    }

    /// Stops the active session.
    ///
    /// # Errors
    ///
    /// Returns an I/O error if stopping fails.
    pub fn stop(&self) -> io::Result<()> {
        self.handle.stop()
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use super::*;

    #[derive(Clone, Debug, PartialEq, Eq)]
    enum Call {
        StartModern(String, TraceBuffers),
        StartKernelLogger(TraceBuffers, u32),
        Enable(String, u128, u64),
        Disable(String, u128),
        Stats(String),
        Stop(String),
    }

    #[derive(Debug, Default)]
    struct MockState {
        calls: Vec<Call>,
        process_enable_error: Option<ProviderEnableError>,
        file_enable_error: Option<ProviderEnableError>,
        stats: TraceStats,
    }

    #[derive(Clone, Debug)]
    struct MockBackend {
        state: Arc<Mutex<MockState>>,
    }

    impl MockBackend {
        fn new() -> Self {
            Self {
                state: Arc::new(Mutex::new(MockState::default())),
            }
        }

        fn calls(&self) -> Vec<Call> {
            self.state.lock().unwrap().calls.clone()
        }
    }

    #[derive(Debug)]
    struct MockHandle {
        name: String,
        state: Arc<Mutex<MockState>>,
    }

    impl TraceBackend for MockBackend {
        type Handle = MockHandle;

        fn start_modern(&self, name: &str, buffers: TraceBuffers) -> io::Result<MockHandle> {
            self.state
                .lock()
                .unwrap()
                .calls
                .push(Call::StartModern(name.to_owned(), buffers));
            Ok(MockHandle {
                name: name.to_owned(),
                state: Arc::clone(&self.state),
            })
        }

        fn start_kernel_logger(
            &self,
            buffers: TraceBuffers,
            enable_flags: u32,
        ) -> io::Result<MockHandle> {
            self.state
                .lock()
                .unwrap()
                .calls
                .push(Call::StartKernelLogger(buffers, enable_flags));
            Ok(MockHandle {
                name: NT_KERNEL_LOGGER_NAME.to_owned(),
                state: Arc::clone(&self.state),
            })
        }
    }

    impl TraceSession for MockHandle {
        fn enable_provider(
            &self,
            provider: u128,
            keywords: u64,
        ) -> Result<(), ProviderEnableError> {
            let mut st = self.state.lock().unwrap();
            st.calls
                .push(Call::Enable(self.name.clone(), provider, keywords));
            if provider == KERNEL_PROCESS
                && let Some(err) = &st.process_enable_error
            {
                return Err(err.clone());
            }
            if provider == KERNEL_FILE
                && let Some(err) = &st.file_enable_error
            {
                return Err(err.clone());
            }
            Ok(())
        }

        fn disable_provider(&self, provider: u128) -> io::Result<()> {
            self.state
                .lock()
                .unwrap()
                .calls
                .push(Call::Disable(self.name.clone(), provider));
            Ok(())
        }

        fn stats(&self) -> io::Result<TraceStats> {
            let mut st = self.state.lock().unwrap();
            st.calls.push(Call::Stats(self.name.clone()));
            Ok(st.stats)
        }

        fn stop(&self) -> io::Result<()> {
            self.state
                .lock()
                .unwrap()
                .calls
                .push(Call::Stop(self.name.clone()));
            Ok(())
        }
    }

    #[test]
    fn modern_session_subscribes_kernel_file_only_when_enabled_and_toggles() {
        let backend = MockBackend::new();
        let buffers = TraceBuffers::default();
        let settings = MonitorSettings {
            file_writes: false,
            ..MonitorSettings::default()
        };
        let mut active =
            ActiveSession::open(&backend, "Palisade-Agent-Trace", buffers, &settings).unwrap();
        assert_eq!(active.session_name(), "Palisade-Agent-Trace");
        assert!(!active.kernel_file_enabled());
        assert_eq!(
            backend.calls(),
            [
                Call::StartModern("Palisade-Agent-Trace".into(), buffers),
                Call::Enable(
                    "Palisade-Agent-Trace".into(),
                    KERNEL_PROCESS,
                    KEYWORD_PROCESS | KEYWORD_IMAGE,
                ),
            ]
        );

        // Toggle on, idempotent on, then toggle off.
        assert!(active.set_file_writes(true).unwrap());
        assert!(active.kernel_file_enabled());
        assert!(active.set_file_writes(true).unwrap());
        assert!(!active.set_file_writes(false).unwrap());
        assert!(!active.kernel_file_enabled());
        active.stop().unwrap();

        let calls = backend.calls();
        assert_eq!(
            calls[2..],
            [
                Call::Enable(
                    "Palisade-Agent-Trace".into(),
                    KERNEL_FILE,
                    KEYWORD_FILE_MONITOR,
                ),
                Call::Disable("Palisade-Agent-Trace".into(), KERNEL_FILE),
                Call::Stop("Palisade-Agent-Trace".into()),
            ]
        );
    }

    #[test]
    fn modern_session_enables_kernel_file_by_default_and_degrades_if_unavailable() {
        let backend = MockBackend::new();
        backend.state.lock().unwrap().file_enable_error =
            Some(ProviderEnableError::Unavailable("not registered".into()));
        let active = ActiveSession::open(
            &backend,
            "Palisade-Agent-Trace",
            TraceBuffers::default(),
            &MonitorSettings::default(),
        )
        .unwrap();
        assert_eq!(
            active.mode(),
            &SessionMode::Modern {
                session_name: "Palisade-Agent-Trace".into(),
                kernel_file_enabled: false,
            }
        );
    }

    #[test]
    fn unavailable_kernel_process_falls_back_to_nt_kernel_logger() {
        let backend = MockBackend::new();
        backend.state.lock().unwrap().process_enable_error = Some(
            ProviderEnableError::Unavailable("ERROR_WMI_GUID_NOT_FOUND".into()),
        );
        backend.state.lock().unwrap().stats = TraceStats {
            events_lost: 2,
            realtime_buffers_lost: 1,
            log_buffers_lost: 0,
        };
        let buffers = TraceBuffers::default();
        let mut active = ActiveSession::open(
            &backend,
            "Palisade-Agent-Trace",
            buffers,
            &MonitorSettings::default(),
        )
        .unwrap();
        assert_eq!(active.session_name(), NT_KERNEL_LOGGER_NAME);
        assert!(!active.kernel_file_enabled());
        assert!(matches!(
            active.mode(),
            SessionMode::NtKernelLogger {
                enable_flags: FALLBACK_KERNEL_FLAGS,
                ..
            }
        ));
        // Toggling file_writes in fallback mode is a no-op returning false.
        assert!(!active.set_file_writes(true).unwrap());
        let stats = active.stats().unwrap();
        assert_eq!(stats.total_lost(), 3);
        active.stop().unwrap();

        assert_eq!(
            backend.calls(),
            [
                Call::StartModern("Palisade-Agent-Trace".into(), buffers),
                Call::Enable(
                    "Palisade-Agent-Trace".into(),
                    KERNEL_PROCESS,
                    KEYWORD_PROCESS | KEYWORD_IMAGE,
                ),
                Call::Stop("Palisade-Agent-Trace".into()),
                Call::StartKernelLogger(buffers, FALLBACK_KERNEL_FLAGS),
                Call::Stats(NT_KERNEL_LOGGER_NAME.into()),
                Call::Stop(NT_KERNEL_LOGGER_NAME.into()),
            ]
        );
    }

    #[test]
    fn access_denied_never_falls_back_and_stops_modern_session() {
        let backend = MockBackend::new();
        backend.state.lock().unwrap().process_enable_error =
            Some(ProviderEnableError::AccessDenied("denied".into()));
        let err = ActiveSession::open(
            &backend,
            "Palisade-Agent-Trace",
            TraceBuffers::default(),
            &MonitorSettings::default(),
        )
        .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
        // Stopped the modern session and never started NT Kernel Logger.
        assert!(
            backend
                .calls()
                .contains(&Call::Stop("Palisade-Agent-Trace".into()))
        );
        assert!(
            !backend
                .calls()
                .iter()
                .any(|c| matches!(c, Call::StartKernelLogger(..)))
        );
    }
}
