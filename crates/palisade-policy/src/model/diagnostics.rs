//! Time-bounded subsystem logging settings carried by the signed policy.

use super::{AdvancedValue, PolicySettings};

const SCOPE: &str = "diagnostics.subsystem";
const START: &str = "diagnostics.start_unix_secs";
const DURATION: &str = "diagnostics.duration_secs";
const LEVEL: &str = "diagnostics.level";

pub(crate) const KEYS: &[&str] = &[SCOPE, START, DURATION, LEVEL];

/// A subsystem at debug or trace level for an absolute UTC interval.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DiagnosticWindow {
    /// Agent module whose events can be raised.
    pub subsystem: &'static str,
    /// Whether to include trace events in addition to debug.
    pub trace: bool,
    /// Inclusive UTC start, microseconds since the epoch.
    pub starts_at: i64,
    /// Exclusive UTC deadline, microseconds since the epoch.
    pub ends_at: i64,
}

impl DiagnosticWindow {
    /// Decodes the recognised engineering settings. No request means ordinary logging.
    ///
    /// # Errors
    ///
    /// An incomplete window, an unknown target or level, or a time outside the limits.
    pub fn from_settings(settings: &PolicySettings) -> Result<Option<Self>, &'static str> {
        let values = &settings.advanced;
        if !KEYS.iter().any(|key| values.contains_key(*key)) {
            return Ok(None);
        }
        let scopes = [
            "clock",
            "comms",
            "health",
            "inventory",
            "perf",
            "pipeline",
            "policy_cache",
            "telemetry",
        ];
        let Some(AdvancedValue::Text(name)) = values.get(SCOPE) else {
            return Err("diagnostics.subsystem must name an agent subsystem");
        };
        let subsystem = scopes
            .into_iter()
            .find(|s| *s == name)
            .ok_or("unsupported diagnostics.subsystem")?;
        let Some(AdvancedValue::Int(start)) = values.get(START) else {
            return Err("diagnostics.start_unix_secs must be an integer UTC timestamp");
        };
        let duration = match values.get(DURATION) {
            None => 3_600,
            Some(AdvancedValue::Int(n @ 1..=86_400)) => *n,
            _ => return Err("diagnostics.duration_secs must be from 1 to 86400"),
        };
        let trace = match values.get(LEVEL) {
            None => false,
            Some(AdvancedValue::Text(s)) if s == "debug" => false,
            Some(AdvancedValue::Text(s)) if s == "trace" => true,
            _ => return Err("diagnostics.level must be debug or trace"),
        };
        let ends_at = start
            .checked_add(duration)
            .and_then(|n| n.checked_mul(1_000_000))
            .filter(|_| *start >= 0)
            .ok_or("diagnostic window outside supported UTC range")?;
        Ok(Some(Self {
            subsystem,
            trace,
            starts_at: start * 1_000_000,
            ends_at,
        }))
    }
}
