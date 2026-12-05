//! Event-log channel configuration management (`ci_verbose` &
//! `ci_channel_min_size_mb`; #58).
//!
//! When policy enables `ci_verbose` or sets `ci_channel_min_size_mb` (default
//! 64 MiB), [`ChannelManager`] updates the resolved OS Code Integrity channels
//! through the testable [`ChannelConfigBackend`] trait and persists the
//! pre-Palisade settings in [`ChannelStateStore`]. Uninstall calls
//! [`ChannelManager::restore_all`] to return every modified channel to its
//! original enablement and size cleanly.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::io::{self, Read as _};
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::config::EventLogConfig;

/// Suffix of the Code Integrity Operational channel.
pub const CI_OPERATIONAL_SUFFIX: &str = "-Windows-CodeIntegrity/Operational";
/// Suffix of the Code Integrity Verbose channel.
pub const CI_VERBOSE_SUFFIX: &str = "-Windows-CodeIntegrity/Verbose";
/// Maximum channel state file size accepted when loading from disk (64 KiB).
const MAX_STATE_FILE_BYTES: u64 = 64 * 1024;
/// Bytes per mebibyte.
const MIB: u64 = 1024 * 1024;

/// Current configuration of one OS event-log channel.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ChannelConfig {
    /// Whether the channel is currently enabled.
    pub enabled: bool,
    /// Maximum log file size in bytes.
    pub max_size_bytes: u64,
}

/// Platform abstraction for reading and updating OS event-log channel settings (#58).
///
/// Object-safe so unit tests run on every OS against an in-memory backend while
/// Windows uses the native `Evt*ChannelConfig*` APIs.
pub trait ChannelConfigBackend: Send + Sync {
    /// Enumerates all installed event-log channel names.
    ///
    /// # Errors
    ///
    /// Returns an I/O error if enumeration fails.
    fn list_channels(&self) -> io::Result<Vec<String>>;

    /// Reads the current enablement and maximum size of `channel`.
    /// Returns `Ok(None)` when the channel does not exist.
    ///
    /// # Errors
    ///
    /// Returns an I/O error if reading channel metadata fails.
    fn read_channel(&self, channel: &str) -> io::Result<Option<ChannelConfig>>;

    /// Enables or disables `channel` and saves the channel configuration.
    ///
    /// # Errors
    ///
    /// Returns an I/O error if saving the channel configuration fails.
    fn set_enabled(&self, channel: &str, enabled: bool) -> io::Result<()>;

    /// Sets the maximum log size of `channel` in bytes and saves the configuration.
    ///
    /// # Errors
    ///
    /// Returns an I/O error if saving the channel configuration fails.
    fn set_max_size_bytes(&self, channel: &str, max_size_bytes: u64) -> io::Result<()>;
}

/// Pre-Palisade settings captured before the agent modified a channel, so
/// uninstall can restore the host to its original state (#58).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChannelChangeRecord {
    /// Full resolved channel name.
    pub channel: String,
    /// Original `enabled` state prior to Palisade toggling it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub original_enabled: Option<bool>,
    /// Original maximum channel size in bytes prior to Palisade raising it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub original_max_size_bytes: Option<u64>,
}

impl ChannelChangeRecord {
    fn is_empty(&self) -> bool {
        self.original_enabled.is_none() && self.original_max_size_bytes.is_none()
    }
}

/// Persistent table of pre-Palisade channel states keyed by resolved channel name.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChannelStateStore {
    /// Original settings for each channel modified by Palisade.
    pub records: BTreeMap<String, ChannelChangeRecord>,
}

impl ChannelStateStore {
    /// Loads the recorded channel state from `path`. Returns an empty store if
    /// the file does not exist yet.
    ///
    /// # Errors
    ///
    /// Returns an I/O error on read failure, oversized file, or corrupt JSON.
    pub fn load(path: &Path) -> io::Result<Self> {
        let file = match std::fs::File::open(path) {
            Ok(f) => f,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Self::default()),
            Err(e) => return Err(e),
        };
        let mut bytes = Vec::new();
        file.take(MAX_STATE_FILE_BYTES + 1)
            .read_to_end(&mut bytes)?;
        if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > MAX_STATE_FILE_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "channel state file exceeds size limit",
            ));
        }
        serde_json::from_slice(&bytes).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
    }

    /// Atomically persists the recorded channel state to `path`.
    /// Removes `path` when no records remain.
    ///
    /// # Errors
    ///
    /// Returns an I/O error if writing or renaming fails.
    pub fn save(&self, path: &Path) -> io::Result<()> {
        if self.records.is_empty() {
            return match std::fs::remove_file(path) {
                Ok(()) => Ok(()),
                Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
                Err(e) => Err(e),
            };
        }
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let json = serde_json::to_vec_pretty(self).map_err(io::Error::other)?;
        let tmp = path.with_extension("json.tmp");
        std::fs::write(&tmp, json)?;
        std::fs::rename(&tmp, path)
    }
}

/// Summary of one [`ChannelManager::apply`] call.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ChannelApplyReport {
    /// Channels whose `enabled` flag was changed.
    pub enabled_changed: Vec<(String, bool)>,
    /// Channels whose maximum size was raised, with `(channel, new_bytes)`.
    pub resized: Vec<(String, u64)>,
    /// Non-fatal warnings (for example, an absent optional verbose channel).
    pub warnings: Vec<String>,
}

/// Summary of one [`ChannelManager::restore_all`] call (used on uninstall).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ChannelRestoreReport {
    /// Channels fully restored to their recorded pre-Palisade settings.
    pub restored: Vec<String>,
    /// Channels that could not be restored, with reasons; their records remain
    /// stored so a retry can complete cleanup.
    pub failed: Vec<(String, String)>,
}

/// Applies `ci_verbose` and `ci_channel_min_size_mb` policy settings to OS
/// Code Integrity channels and tracks original settings for clean restore (#58).
#[derive(Clone, Debug, Default)]
pub struct ChannelManager {
    state: ChannelStateStore,
}

impl ChannelManager {
    /// Creates a manager from an existing [`ChannelStateStore`].
    #[must_use]
    pub const fn new(state: ChannelStateStore) -> Self {
        Self { state }
    }

    /// Loads persisted channel state from `path` (or starts empty if absent).
    ///
    /// # Errors
    ///
    /// Returns an I/O error if `path` exists but cannot be read or parsed.
    pub fn load(path: &Path) -> io::Result<Self> {
        Ok(Self {
            state: ChannelStateStore::load(path)?,
        })
    }

    /// Saves the current pre-Palisade channel state to `path`.
    ///
    /// # Errors
    ///
    /// Returns an I/O error if saving fails.
    pub fn save(&self, path: &Path) -> io::Result<()> {
        self.state.save(path)
    }

    /// Returns the recorded original channel states.
    #[must_use]
    pub const fn state(&self) -> &ChannelStateStore {
        &self.state
    }

    /// Applies `config.ci_verbose` and `config.ci_channel_min_size_mb` to the
    /// resolved Code Integrity channels via `backend`.
    ///
    /// Never overwrites an already-recorded original setting, so repeated
    /// policy changes still preserve the true pre-Palisade values for uninstall.
    ///
    /// # Errors
    ///
    /// Returns an I/O error if enumerating channels or applying a required
    /// channel change fails.
    pub fn apply(
        &mut self,
        backend: &dyn ChannelConfigBackend,
        config: &EventLogConfig,
    ) -> io::Result<ChannelApplyReport> {
        let channels = backend.list_channels()?;
        let mut report = ChannelApplyReport::default();
        let min_bytes = u64::from(config.ci_channel_min_size_mb).saturating_mul(MIB);

        let operational = find_channel_by_suffix(&channels, CI_OPERATIONAL_SUFFIX);
        let verbose = find_channel_by_suffix(&channels, CI_VERBOSE_SUFFIX);

        if let Some(op_name) = operational {
            if min_bytes > 0 {
                self.ensure_min_size(backend, op_name, min_bytes, &mut report)?;
            }
        } else {
            report
                .warnings
                .push("Code Integrity Operational channel not found".to_owned());
        }

        if let Some(verb_name) = verbose {
            if let Some(current) = backend.read_channel(verb_name)? {
                if config.ci_verbose {
                    if !current.enabled {
                        let rec = self.record_mut(verb_name);
                        if rec.original_enabled.is_none() {
                            rec.original_enabled = Some(false);
                        }
                        backend.set_enabled(verb_name, true)?;
                        report.enabled_changed.push((verb_name.to_owned(), true));
                    }
                    if min_bytes > 0 {
                        self.ensure_min_size(backend, verb_name, min_bytes, &mut report)?;
                    }
                } else if let Some(orig_enabled) = self
                    .state
                    .records
                    .get(verb_name)
                    .and_then(|r| r.original_enabled)
                {
                    if current.enabled != orig_enabled {
                        backend.set_enabled(verb_name, orig_enabled)?;
                        report
                            .enabled_changed
                            .push((verb_name.to_owned(), orig_enabled));
                    }
                    if let Some(rec) = self.state.records.get_mut(verb_name) {
                        rec.original_enabled = None;
                        if rec.is_empty() {
                            self.state.records.remove(verb_name);
                        }
                    }
                }
            }
        } else if config.ci_verbose {
            report
                .warnings
                .push("Code Integrity Verbose channel not found".to_owned());
        }

        Ok(report)
    }

    /// Restores every channel modified by Palisade back to its recorded
    /// pre-Palisade enablement and maximum size (called on uninstall; #58).
    ///
    /// # Errors
    ///
    /// Only returns `Err` for fatal internal errors; per-channel backend
    /// failures are recorded in [`ChannelRestoreReport::failed`] while keeping
    /// their records so a subsequent retry can finish restoring them.
    pub fn restore_all(
        &mut self,
        backend: &dyn ChannelConfigBackend,
    ) -> io::Result<ChannelRestoreReport> {
        let mut report = ChannelRestoreReport::default();
        let names: Vec<String> = self.state.records.keys().cloned().collect();
        for name in names {
            let Some(rec) = self.state.records.get(&name).cloned() else {
                continue;
            };
            let current = match backend.read_channel(&name) {
                Ok(Some(cfg)) => cfg,
                Ok(None) => {
                    // Channel no longer exists on the host; nothing left to restore.
                    self.state.records.remove(&name);
                    report.restored.push(name);
                    continue;
                }
                Err(e) => {
                    report.failed.push((name, e.to_string()));
                    continue;
                }
            };
            let mut channel_ok = true;
            if let Some(orig_enabled) = rec.original_enabled {
                if current.enabled != orig_enabled
                    && let Err(e) = backend.set_enabled(&name, orig_enabled)
                {
                    report.failed.push((name.clone(), e.to_string()));
                    channel_ok = false;
                } else if let Some(entry) = self.state.records.get_mut(&name) {
                    entry.original_enabled = None;
                }
            }
            if let Some(orig_size) = rec.original_max_size_bytes {
                if current.max_size_bytes != orig_size
                    && let Err(e) = backend.set_max_size_bytes(&name, orig_size)
                {
                    report.failed.push((name.clone(), e.to_string()));
                    channel_ok = false;
                } else if let Some(entry) = self.state.records.get_mut(&name) {
                    entry.original_max_size_bytes = None;
                }
            }
            if channel_ok {
                self.state.records.remove(&name);
                report.restored.push(name);
            }
        }
        Ok(report)
    }

    /// Loads persisted channel state from `state_path`, restores every channel
    /// Palisade modified via `backend`, and saves/removes the state file (#58).
    ///
    /// # Errors
    ///
    /// Returns an I/O error if loading or persisting the state file fails.
    pub fn restore_saved(
        state_path: &Path,
        backend: &dyn ChannelConfigBackend,
    ) -> io::Result<ChannelRestoreReport> {
        let mut mgr = Self::load(state_path)?;
        if mgr.state.records.is_empty() {
            return Ok(ChannelRestoreReport::default());
        }
        let report = mgr.restore_all(backend)?;
        mgr.save(state_path)?;
        Ok(report)
    }

    fn ensure_min_size(
        &mut self,
        backend: &dyn ChannelConfigBackend,
        channel: &str,
        min_bytes: u64,
        report: &mut ChannelApplyReport,
    ) -> io::Result<()> {
        let Some(current) = backend.read_channel(channel)? else {
            return Ok(());
        };
        if current.max_size_bytes < min_bytes {
            let rec = self.record_mut(channel);
            if rec.original_max_size_bytes.is_none() {
                rec.original_max_size_bytes = Some(current.max_size_bytes);
            }
            backend.set_max_size_bytes(channel, min_bytes)?;
            report.resized.push((channel.to_owned(), min_bytes));
        }
        Ok(())
    }

    fn record_mut(&mut self, channel: &str) -> &mut ChannelChangeRecord {
        self.state
            .records
            .entry(channel.to_owned())
            .or_insert_with(|| ChannelChangeRecord {
                channel: channel.to_owned(),
                original_enabled: None,
                original_max_size_bytes: None,
            })
    }
}

fn find_channel_by_suffix<'a>(channels: &'a [String], suffix: &str) -> Option<&'a str> {
    let lower_suffix = suffix.to_ascii_lowercase();
    channels
        .iter()
        .find(|ch| ch.to_ascii_lowercase().ends_with(&lower_suffix))
        .map(String::as_str)
}

/// Windows implementation of [`ChannelConfigBackend`] backed by native
/// `EvtOpenChannelConfig` / `EvtGetChannelConfigProperty` /
/// `EvtSetChannelConfigProperty` / `EvtSaveChannelConfig` FFI calls.
#[cfg(windows)]
#[derive(Clone, Copy, Debug, Default)]
pub struct WindowsChannelConfigBackend;

#[cfg(windows)]
impl ChannelConfigBackend for WindowsChannelConfigBackend {
    fn list_channels(&self) -> io::Result<Vec<String>> {
        crate::ffi::eventlog::channels()
    }

    fn read_channel(&self, channel: &str) -> io::Result<Option<ChannelConfig>> {
        crate::ffi::eventlog::read_channel_config(channel)
    }

    fn set_enabled(&self, channel: &str, enabled: bool) -> io::Result<()> {
        crate::ffi::eventlog::set_channel_enabled(channel, enabled)
    }

    fn set_max_size_bytes(&self, channel: &str, max_size_bytes: u64) -> io::Result<()> {
        crate::ffi::eventlog::set_channel_max_size(channel, max_size_bytes)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use super::*;

    #[derive(Default)]
    pub(crate) struct MockChannelBackend {
        channels: Mutex<BTreeMap<String, ChannelConfig>>,
    }

    impl MockChannelBackend {
        pub(crate) fn with(entries: &[(&str, bool, u64)]) -> Self {
            let map = entries
                .iter()
                .map(|&(name, enabled, max_size_bytes)| {
                    (
                        name.to_owned(),
                        ChannelConfig {
                            enabled,
                            max_size_bytes,
                        },
                    )
                })
                .collect();
            Self {
                channels: Mutex::new(map),
            }
        }

        pub(crate) fn get(&self, name: &str) -> Option<ChannelConfig> {
            self.channels.lock().unwrap().get(name).copied()
        }
    }

    impl ChannelConfigBackend for MockChannelBackend {
        fn list_channels(&self) -> io::Result<Vec<String>> {
            Ok(self.channels.lock().unwrap().keys().cloned().collect())
        }

        fn read_channel(&self, channel: &str) -> io::Result<Option<ChannelConfig>> {
            Ok(self.channels.lock().unwrap().get(channel).copied())
        }

        fn set_enabled(&self, channel: &str, enabled: bool) -> io::Result<()> {
            let mut guard = self.channels.lock().unwrap();
            let entry = guard
                .get_mut(channel)
                .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "channel absent"))?;
            entry.enabled = enabled;
            Ok(())
        }

        fn set_max_size_bytes(&self, channel: &str, max_size_bytes: u64) -> io::Result<()> {
            let mut guard = self.channels.lock().unwrap();
            let entry = guard
                .get_mut(channel)
                .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "channel absent"))?;
            entry.max_size_bytes = max_size_bytes;
            Ok(())
        }
    }

    const OP: &str = "X-Windows-CodeIntegrity/Operational";
    const VERB: &str = "X-Windows-CodeIntegrity/Verbose";

    #[test]
    fn raises_ci_channel_size_enables_verbose_and_restores_originals_on_uninstall() {
        let backend = MockChannelBackend::with(&[(OP, true, MIB), (VERB, false, MIB)]);
        let dir = std::env::temp_dir().join(format!("palisade-chmgmt-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let state_file = dir.join("channel-state.json");

        // 1. Apply default 64 MiB + ci_verbose = true.
        let mut mgr = ChannelManager::load(&state_file).unwrap();
        let cfg = EventLogConfig {
            ci_verbose: true,
            ..Default::default()
        };
        let r1 = mgr.apply(&backend, &cfg).unwrap();
        assert_eq!(r1.enabled_changed, vec![(VERB.to_owned(), true)]);
        assert_eq!(
            r1.resized,
            vec![(OP.to_owned(), 64 * MIB), (VERB.to_owned(), 64 * MIB)]
        );
        assert_eq!(backend.get(OP).unwrap().max_size_bytes, 64 * MIB);
        assert_eq!(
            backend.get(VERB).unwrap(),
            ChannelConfig {
                enabled: true,
                max_size_bytes: 64 * MIB
            }
        );

        // 2. Raise again to 128 MiB: true original (1 MiB) must NOT be overwritten!
        let cfg_larger = EventLogConfig {
            ci_channel_min_size_mb: 128,
            ..cfg
        };
        let r2 = mgr.apply(&backend, &cfg_larger).unwrap();
        assert!(r2.enabled_changed.is_empty());
        assert_eq!(
            r2.resized,
            vec![(OP.to_owned(), 128 * MIB), (VERB.to_owned(), 128 * MIB)]
        );
        assert_eq!(mgr.state().records[OP].original_max_size_bytes, Some(MIB));
        assert_eq!(mgr.state().records[VERB].original_enabled, Some(false));
        mgr.save(&state_file).unwrap();

        // 3. Reload from disk after simulated restart, disable ci_verbose -> restores Verbose enabled=false.
        let mut mgr = ChannelManager::load(&state_file).unwrap();
        let cfg_off = EventLogConfig {
            ci_verbose: false,
            ci_channel_min_size_mb: 64,
            ..cfg
        };
        let r3 = mgr.apply(&backend, &cfg_off).unwrap();
        assert_eq!(r3.enabled_changed, vec![(VERB.to_owned(), false)]);
        assert!(!backend.get(VERB).unwrap().enabled);
        assert_eq!(mgr.state().records[VERB].original_enabled, None);
        // Size record still present for uninstall restore.
        assert_eq!(mgr.state().records[VERB].original_max_size_bytes, Some(MIB));

        // 4. Uninstall restores EVERY modified channel back to 1 MiB and cleans state file.
        let restored = mgr.restore_all(&backend).unwrap();
        assert!(restored.failed.is_empty());
        assert_eq!(restored.restored.len(), 2);
        assert_eq!(
            backend.get(OP).unwrap(),
            ChannelConfig {
                enabled: true,
                max_size_bytes: MIB
            }
        );
        assert_eq!(
            backend.get(VERB).unwrap(),
            ChannelConfig {
                enabled: false,
                max_size_bytes: MIB
            }
        );
        mgr.save(&state_file).unwrap();
        assert!(!state_file.exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn already_large_channel_is_not_modified_and_missing_channels_warn() {
        let backend = MockChannelBackend::with(&[(OP, true, 128 * MIB)]);
        let mut mgr = ChannelManager::default();
        let cfg = EventLogConfig {
            ci_verbose: true,
            ..Default::default()
        };
        let report = mgr.apply(&backend, &cfg).unwrap();
        assert!(report.resized.is_empty());
        assert!(report.enabled_changed.is_empty());
        assert_eq!(report.warnings.len(), 1);
        assert!(mgr.state().records.is_empty());
    }

    #[test]
    fn restore_saved_restores_modified_channels_and_cleans_up_state_file() {
        let dir =
            std::env::temp_dir().join(format!("palisade-chan-restore-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let state_file = dir.join("channel-state.json");
        let backend = MockChannelBackend::with(&[(OP, true, MIB), (VERB, false, MIB)]);
        let mut mgr = ChannelManager::default();
        let cfg = EventLogConfig {
            ci_verbose: true,
            ci_channel_min_size_mb: 64,
            ..Default::default()
        };
        mgr.apply(&backend, &cfg).unwrap();
        mgr.save(&state_file).unwrap();
        assert!(state_file.exists());

        let restored = ChannelManager::restore_saved(&state_file, &backend).unwrap();
        assert!(restored.failed.is_empty());
        assert_eq!(restored.restored.len(), 2);
        assert!(!state_file.exists());
        assert_eq!(
            backend.get(VERB).unwrap(),
            ChannelConfig {
                enabled: false,
                max_size_bytes: MIB
            }
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
