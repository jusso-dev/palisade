//! Modular platform signal probes for the adaptive scheduler (#65).
//!
//! Each interactive/power signal is behind its own small, mockable trait so
//! deterministic unit tests on any OS can drive pause, throttle, and resume
//! transitions without touching OS APIs:
//!
//! - [`BatteryProbe`]: AC/battery power and charge level (`GetSystemPowerStatus`
//!   on Windows).
//! - [`PresentationProbe`]: fullscreen and presentation mode
//!   (`SHQueryUserNotificationState` on Windows).
//! - [`UserIdleProbe`]: time since the most recent user input
//!   (WTS active-session last input with `GetLastInputInfo` fallback on Windows).

use std::sync::Arc;
use std::time::Duration;

use super::governor::{Probe, Sample};

/// Power and battery reading for the device.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BatteryState {
    /// `true` when running on battery power (`ACLineStatus == 0`); `false` on AC
    /// power.
    pub on_battery: bool,
    /// Remaining charge percentage (`0..=100`), if known.
    pub charge_pct: Option<u8>,
}

impl BatteryState {
    /// Device running on AC power.
    #[must_use]
    pub const fn ac() -> Self {
        Self {
            on_battery: false,
            charge_pct: None,
        }
    }

    /// Device running on battery with `percent` remaining (`0..=100`).
    #[must_use]
    pub const fn on_battery(percent: u8) -> Self {
        Self {
            on_battery: true,
            charge_pct: Some(percent),
        }
    }

    /// The battery percentage when running on battery, or `None` on AC power or
    /// when unknown.
    #[must_use]
    pub const fn discharging_pct(self) -> Option<u8> {
        if self.on_battery {
            match self.charge_pct {
                Some(pct) if pct <= 100 => Some(pct),
                _ => None,
            }
        } else {
            None
        }
    }
}

/// Reads the device's battery state.
pub trait BatteryProbe: Send + Sync {
    /// Current battery state, or `None` when unavailable on this platform.
    fn battery_state(&self) -> Option<BatteryState>;
}

/// Windows `QUERY_USER_NOTIFICATION_STATE` values returned by
/// `SHQueryUserNotificationState`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum UserNotificationState {
    /// `QUNS_NOT_PRESENT` (1): screensaver, locked workstation, or fast user
    /// switching.
    NotPresent,
    /// `QUNS_BUSY` (2): full-screen application or presentation settings active.
    Busy,
    /// `QUNS_RUNNING_D3D_FULL_SCREEN` (3): full-screen Direct3D application.
    RunningD3dFullScreen,
    /// `QUNS_PRESENTATION_MODE` (4): Windows presentation mode active.
    PresentationMode,
    /// `QUNS_ACCEPTS_NOTIFICATIONS` (5): normal interactive state.
    AcceptsNotifications,
    /// `QUNS_QUIET_TIME` (6): quiet time during initial user logon.
    QuietTime,
    /// `QUNS_APP` (7): Windows Store app running.
    App,
}

impl UserNotificationState {
    /// Decodes a raw Win32 `QUERY_USER_NOTIFICATION_STATE` integer (`1..=7`).
    #[must_use]
    pub const fn from_raw(raw: i32) -> Option<Self> {
        match raw {
            1 => Some(Self::NotPresent),
            2 => Some(Self::Busy),
            3 => Some(Self::RunningD3dFullScreen),
            4 => Some(Self::PresentationMode),
            5 => Some(Self::AcceptsNotifications),
            6 => Some(Self::QuietTime),
            7 => Some(Self::App),
            _ => None,
        }
    }

    /// Whether background scans should pause for fullscreen or presentation
    /// activity.
    #[must_use]
    pub const fn is_presenting(self) -> bool {
        matches!(
            self,
            Self::Busy | Self::RunningD3dFullScreen | Self::PresentationMode
        )
    }
}

/// Queries whether the interactive session is in fullscreen or presentation
/// mode.
pub trait PresentationProbe: Send + Sync {
    /// Current notification state, or `None` when unavailable.
    fn notification_state(&self) -> Option<UserNotificationState>;
}

/// Queries how long the user has been idle since the last input event.
pub trait UserIdleProbe: Send + Sync {
    /// Time elapsed since the last interactive input event, or `None` when
    /// unavailable (for example, no interactive session).
    fn idle_duration(&self) -> Option<Duration>;
}

/// Battery probe returning `None` (no platform power API).
#[derive(Debug, Default, Clone, Copy)]
pub struct NoBatteryProbe;

impl BatteryProbe for NoBatteryProbe {
    fn battery_state(&self) -> Option<BatteryState> {
        None
    }
}

/// Presentation probe returning `None` (no platform shell API).
#[derive(Debug, Default, Clone, Copy)]
pub struct NoPresentationProbe;

impl PresentationProbe for NoPresentationProbe {
    fn notification_state(&self) -> Option<UserNotificationState> {
        None
    }
}

/// User idle probe returning `None` (no platform input API).
#[derive(Debug, Default, Clone, Copy)]
pub struct NoUserIdleProbe;

impl UserIdleProbe for NoUserIdleProbe {
    fn idle_duration(&self) -> Option<Duration> {
        None
    }
}

/// Windows battery probe backed by `GetSystemPowerStatus`.
#[cfg(windows)]
#[derive(Debug, Default, Clone, Copy)]
pub struct WindowsBatteryProbe;

#[cfg(windows)]
impl BatteryProbe for WindowsBatteryProbe {
    fn battery_state(&self) -> Option<BatteryState> {
        crate::ffi::battery_state().map(|(on_battery, charge_pct)| BatteryState {
            on_battery,
            charge_pct,
        })
    }
}

/// Windows presentation/fullscreen probe backed by
/// `SHQueryUserNotificationState`.
#[cfg(windows)]
#[derive(Debug, Default, Clone, Copy)]
pub struct WindowsPresentationProbe;

#[cfg(windows)]
impl PresentationProbe for WindowsPresentationProbe {
    fn notification_state(&self) -> Option<UserNotificationState> {
        crate::ffi::user_notification_state().and_then(UserNotificationState::from_raw)
    }
}

/// Windows user idle probe backed by active WTS sessions' `LastInputTime` with
/// `GetLastInputInfo` fallback.
#[cfg(windows)]
#[derive(Debug, Default, Clone, Copy)]
pub struct WindowsUserIdleProbe;

#[cfg(windows)]
impl UserIdleProbe for WindowsUserIdleProbe {
    fn idle_duration(&self) -> Option<Duration> {
        crate::ffi::user_idle()
    }
}

/// Bundle of adaptive scheduler signal probes that can be composed with any
/// base [`Probe`].
pub struct AdaptiveSignalProbes {
    battery: Option<Arc<dyn BatteryProbe>>,
    presentation: Option<Arc<dyn PresentationProbe>>,
    user_idle: Option<Arc<dyn UserIdleProbe>>,
}

impl std::fmt::Debug for AdaptiveSignalProbes {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AdaptiveSignalProbes")
            .field("has_battery", &self.battery.is_some())
            .field("has_presentation", &self.presentation.is_some())
            .field("has_user_idle", &self.user_idle.is_some())
            .finish()
    }
}

impl Default for AdaptiveSignalProbes {
    fn default() -> Self {
        Self::none()
    }
}

impl AdaptiveSignalProbes {
    /// No extra signal probes; leaves base [`Sample`] fields untouched.
    #[must_use]
    pub fn none() -> Self {
        Self {
            battery: None,
            presentation: None,
            user_idle: None,
        }
    }

    /// Default signal probes for the running platform.
    #[must_use]
    pub fn for_platform() -> Self {
        #[cfg(windows)]
        {
            Self {
                battery: Some(Arc::new(WindowsBatteryProbe)),
                presentation: Some(Arc::new(WindowsPresentationProbe)),
                user_idle: Some(Arc::new(WindowsUserIdleProbe)),
            }
        }
        #[cfg(not(windows))]
        {
            Self::none()
        }
    }

    /// Attaches a [`BatteryProbe`].
    #[must_use]
    pub fn with_battery(mut self, probe: Arc<dyn BatteryProbe>) -> Self {
        self.battery = Some(probe);
        self
    }

    /// Attaches a [`PresentationProbe`].
    #[must_use]
    pub fn with_presentation(mut self, probe: Arc<dyn PresentationProbe>) -> Self {
        self.presentation = Some(probe);
        self
    }

    /// Attaches a [`UserIdleProbe`].
    #[must_use]
    pub fn with_user_idle(mut self, probe: Arc<dyn UserIdleProbe>) -> Self {
        self.user_idle = Some(probe);
        self
    }

    /// Overlays readings from attached probes onto `sample`.
    pub fn apply_to(&self, sample: &mut Sample) {
        if let Some(battery) = &self.battery
            && let Some(state) = battery.battery_state()
        {
            sample.battery_pct = state.discharging_pct();
        }
        if let Some(pres) = &self.presentation
            && let Some(state) = pres.notification_state()
        {
            sample.presentation = Some(state.is_presenting());
        }
        if let Some(idle) = &self.user_idle {
            sample.interactive_idle = idle.idle_duration();
        }
    }
}

/// Composes a base [`Probe`] with modular [`AdaptiveSignalProbes`].
pub struct CompositeProbe {
    base: Arc<dyn Probe>,
    signals: AdaptiveSignalProbes,
}

impl std::fmt::Debug for CompositeProbe {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CompositeProbe")
            .field("signals", &self.signals)
            .finish_non_exhaustive()
    }
}

impl CompositeProbe {
    /// Wraps `base` with `signals`.
    #[must_use]
    pub fn new(base: Arc<dyn Probe>, signals: AdaptiveSignalProbes) -> Self {
        Self { base, signals }
    }
}

impl Probe for CompositeProbe {
    fn sample(&self) -> Sample {
        let mut sample = self.base.sample();
        self.signals.apply_to(&mut sample);
        sample
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn notification_state_decodes_all_known_quns_values() {
        let cases = [
            (1, Some((UserNotificationState::NotPresent, false))),
            (2, Some((UserNotificationState::Busy, true))),
            (3, Some((UserNotificationState::RunningD3dFullScreen, true))),
            (4, Some((UserNotificationState::PresentationMode, true))),
            (
                5,
                Some((UserNotificationState::AcceptsNotifications, false)),
            ),
            (6, Some((UserNotificationState::QuietTime, false))),
            (7, Some((UserNotificationState::App, false))),
            (0, None),
            (8, None),
            (-1, None),
        ];
        for (raw, expected) in cases {
            let decoded = UserNotificationState::from_raw(raw);
            assert_eq!(decoded.map(|s| (s, s.is_presenting())), expected, "{raw}");
        }
    }

    #[test]
    fn battery_state_reports_percentage_only_when_discharging() {
        assert_eq!(BatteryState::ac().discharging_pct(), None);
        assert_eq!(BatteryState::on_battery(15).discharging_pct(), Some(15));
        assert_eq!(BatteryState::on_battery(100).discharging_pct(), Some(100));
        assert_eq!(
            BatteryState {
                on_battery: true,
                charge_pct: Some(255)
            }
            .discharging_pct(),
            None
        );
        assert_eq!(
            BatteryState {
                on_battery: false,
                charge_pct: Some(10)
            }
            .discharging_pct(),
            None
        );
        assert_eq!(NoBatteryProbe.battery_state(), None);
        assert_eq!(NoPresentationProbe.notification_state(), None);
        assert_eq!(NoUserIdleProbe.idle_duration(), None);
    }
}
