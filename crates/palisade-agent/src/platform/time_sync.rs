//! Operating system time-synchronisation health check (`w32tm` on Windows, #197).
//!
//! Reads time-service status through [`palisade_core::platform::TimeSync`] so
//! the pipeline's drift threshold (> 5 s → `agent.clock_unsynced`) is tested
//! cross-platform with [`palisade_core::test_util::MockTimeSync`].

#![forbid(unsafe_code)]

use palisade_core::platform::{ErrorKind, PlatformError, Result, TimeSync, TimeSyncStatus};

/// Parses the textual output of `w32tm /query /status` into a
/// [`TimeSyncStatus`].
///
/// Recognises `Local CMOS Clock`, `Free-running System Clock`, and `Stratum: 0`
/// as unsynchronised, and parses `Phase Offset:` (in signed fractional seconds)
/// into integer milliseconds without floating-point rounding drift.
#[must_use]
pub fn parse_w32tm_status(output: &str) -> TimeSyncStatus {
    let mut source: Option<String> = None;
    let mut drift_ms: Option<i64> = None;
    let mut stratum_zero = false;
    let mut saw_field = false;

    for raw_line in output.lines() {
        let Some((raw_key, raw_val)) = raw_line.split_once(':') else {
            continue;
        };
        let key = raw_key.trim();
        let val = raw_val.trim();
        if key.eq_ignore_ascii_case("source") {
            saw_field = true;
            if !val.is_empty() {
                source = Some(val.to_owned());
            }
        } else if key.eq_ignore_ascii_case("phase offset") {
            saw_field = true;
            drift_ms = parse_phase_offset_ms(val);
        } else if key.eq_ignore_ascii_case("stratum") {
            saw_field = true;
            let first = val.split_whitespace().next().unwrap_or_default();
            if first == "0" {
                stratum_zero = true;
            }
        }
    }

    let source_unsynced = source.as_deref().is_none_or(|s| {
        let lower = s.to_ascii_lowercase();
        lower.contains("local cmos clock")
            || lower.contains("free-running")
            || lower.contains("nosync")
            || lower.is_empty()
    });

    TimeSyncStatus {
        synced: saw_field && !stratum_zero && !source_unsynced,
        drift_ms,
        source,
    }
}

/// Parses a `w32tm` phase offset such as `+0.0123456s`, `-6.5000000s`, or
/// `0.0000000s` into signed milliseconds.
fn parse_phase_offset_ms(raw: &str) -> Option<i64> {
    let token = raw.split_whitespace().next()?;
    let trimmed = token.strip_suffix('s').unwrap_or(token);
    let (neg, rest) = if let Some(r) = trimmed.strip_prefix('-') {
        (true, r)
    } else if let Some(r) = trimmed.strip_prefix('+') {
        (false, r)
    } else {
        (false, trimmed)
    };
    let (secs_str, frac_str) = rest.split_once('.').unwrap_or((rest, ""));
    if secs_str.is_empty() || !secs_str.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    if !frac_str.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let secs: i64 = secs_str.parse().ok()?;
    let mut frac_ms: i64 = 0;
    let mut scale = 100i64;
    for b in frac_str.bytes().take(3) {
        frac_ms += i64::from(b - b'0') * scale;
        scale /= 10;
    }
    let total = secs.checked_mul(1_000)?.checked_add(frac_ms)?;
    Some(if neg { total.saturating_neg() } else { total })
}

/// Operating-system time-service probe (`w32tm` + `W32Time` registry on
/// Windows; returns [`ErrorKind::Unsupported`] elsewhere).
#[derive(Clone, Copy, Debug, Default)]
pub struct OsTimeSync;

impl TimeSync for OsTimeSync {
    fn status(&self) -> Result<TimeSyncStatus> {
        #[cfg(windows)]
        {
            windows_time_sync_status()
        }
        #[cfg(not(windows))]
        {
            Err(PlatformError::new(
                ErrorKind::Unsupported,
                "OS time-service health check is only implemented on Windows",
            ))
        }
    }
}

#[cfg(windows)]
fn windows_time_sync_status() -> Result<TimeSyncStatus> {
    // Check W32Time registry configuration first: `Type = NoSync` explicitly
    // disables OS clock synchronisation even before spawning `w32tm.exe`.
    if let Ok(key) = windows_registry::LOCAL_MACHINE
        .open(r"SYSTEM\CurrentControlSet\Services\W32Time\Parameters")
        && let Ok(kind) = key.get_string("Type")
        && kind.trim().eq_ignore_ascii_case("NoSync")
    {
        return Ok(TimeSyncStatus {
            synced: false,
            drift_ms: None,
            source: Some("NoSync".to_owned()),
        });
    }

    let system_root = std::env::var_os("SystemRoot")
        .filter(|v| !v.is_empty())
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| std::path::PathBuf::from(r"C:\Windows"));
    let exe = system_root.join("System32").join("w32tm.exe");
    let output = std::process::Command::new(&exe)
        .args(["/query", "/status"])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .spawn()
        .and_then(|child| {
            crate::telemetry::own::started(child.id());
            child.wait_with_output()
        })
        .map_err(|e| PlatformError::new(ErrorKind::Other, format!("w32tm query failed: {e}")))?;
    if !output.status.success() {
        return Ok(TimeSyncStatus {
            synced: false,
            drift_ms: None,
            source: None,
        });
    }
    let text = String::from_utf8_lossy(&output.stdout);
    Ok(parse_w32tm_status(&text))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_synced_w32tm_output_with_small_offset() {
        let sample = "\
Leap Indicator: 0(no warning)
Stratum: 3 (secondary reference - syncd by (S)NTP)
Precision: -23 (119.209ns per tick)
Root Delay: 0.0312500s
Root Dispersion: 7.7760010s
ReferenceId: 0x0A000001 (source IP:  10.0.0.1)
Last Successful Sync Time: 2026-12-02 00:00:00
Source: time.corp.example
Poll Interval: 10 (1024s)
Phase Offset: +0.0427890s
";
        let status = parse_w32tm_status(sample);
        assert!(status.synced);
        assert_eq!(status.drift_ms, Some(42));
        assert_eq!(status.source.as_deref(), Some("time.corp.example"));
    }

    #[test]
    fn parses_large_negative_drift_and_unsynced_sources() {
        let drifted = "\
Stratum: 4 (secondary reference)
Source: dc01.corp.example
Phase Offset: -6.2500000s
";
        let status = parse_w32tm_status(drifted);
        assert!(status.synced);
        assert_eq!(status.drift_ms, Some(-6_250));

        let cmos = "\
Stratum: 1 (primary reference)
Source: Local CMOS Clock
Phase Offset: 0.0000000s
";
        let status = parse_w32tm_status(cmos);
        assert!(!status.synced);
        assert_eq!(status.drift_ms, Some(0));

        let free_running = "\
Stratum: 0 (unspecified)
Source: Free-running System Clock
";
        assert!(!parse_w32tm_status(free_running).synced);
        assert!(!parse_w32tm_status("").synced);
    }

    #[test]
    fn phase_offset_parser_handles_edge_cases() {
        assert_eq!(parse_phase_offset_ms("0.0000000s"), Some(0));
        assert_eq!(parse_phase_offset_ms("+5.001s"), Some(5_001));
        assert_eq!(parse_phase_offset_ms("-12.5s"), Some(-12_500));
        assert_eq!(parse_phase_offset_ms("not-a-number"), None);
    }
}
