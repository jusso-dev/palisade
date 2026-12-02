//! Local 20-entry update history ring, external-update detection, and
//! `block_external_updates` enforcement (#66).
//!
//! Persists the last [`MAX_LOCAL_HISTORY`] (20) update records locally in
//! `<data_dir>/update/history.json`, along with the last known running agent
//! version, the last accepted manifest ([`Accepted`]) for replay/rollback
//! protection, and any terminal [`UpdateReport`] still awaiting server
//! acknowledgement.
//!
//! At startup, [`UpdateHistoryStore::detect_external_update`] compares the
//! running version with `last_known_version`. If the version changed without a
//! matching recorded Palisade self-update, it records an [`UpdateSource::External`]
//! entry and emits an [`ExternalUpdateEvent`].

#![forbid(unsafe_code)]

use std::collections::VecDeque;
use std::fmt;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use palisade_proto::events::{Sha256Hex, Text, Timestamp, Uuid7};
use palisade_proto::update::{Accepted, AgentVersion, UpdateReport, UpdateState};
use serde::{Deserialize, Serialize};

use super::UpdatePolicy;
use super::snapshot::write_atomic;

/// Maximum number of local update history entries retained on the device (#66).
pub const MAX_LOCAL_HISTORY: usize = 20;

/// How an update was initiated.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UpdateSource {
    /// Initiated and verified by Palisade's own self-update workflow.
    SelfUpdate,
    /// Detected at startup after an external tool (such as software deployment
    /// tooling or a manual MSI run) changed the installed agent binary.
    External,
}

/// Phase timings recorded for one update attempt, in milliseconds.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateTimings {
    /// Total elapsed wall/monotonic time for the update attempt.
    pub total_ms: u64,
    /// Time spent downloading and hashing the package.
    pub download_ms: u64,
    /// Time spent stopping services and running `msiexec`.
    pub install_ms: u64,
    /// Time spent waiting for health-verified commit (or rollback).
    pub commit_ms: u64,
}

impl UpdateTimings {
    /// Compact human-readable summary suitable for [`UpdateReport::reason`].
    #[must_use]
    pub fn summary(&self) -> String {
        format!(
            "total={}ms (download={}ms, install={}ms, commit={}ms)",
            self.total_ms, self.download_ms, self.install_ms, self.commit_ms
        )
    }
}

/// One record in the device's local 20-entry update history ring.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalUpdateRecord {
    /// Version running prior to this transition.
    pub from_version: AgentVersion,
    /// Target or resulting version.
    pub to_version: AgentVersion,
    /// Outcome state.
    pub state: UpdateState,
    /// Whether Palisade or an external actor performed the update.
    pub source: UpdateSource,
    /// Timestamp when the update began (or was detected, for external updates).
    pub started_at: Timestamp,
    /// Timestamp when the update reached this state.
    pub finished_at: Timestamp,
    /// Phase timings in milliseconds.
    #[serde(default)]
    pub timings: UpdateTimings,
    /// Optional rollout identifier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rollout: Option<Uuid7>,
    /// Optional verified package SHA-256 digest.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub package_sha256: Option<Sha256Hex>,
    /// Optional detail or failure reason.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// Structured update event emitted on terminal outcomes and external updates.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum UpdateEvent {
    /// A Palisade self-update committed cleanly.
    UpdateSucceeded {
        /// Previous agent version.
        from_version: AgentVersion,
        /// New committed version.
        to_version: AgentVersion,
        /// Phase timings.
        timings: UpdateTimings,
        /// Verified package SHA-256, if available.
        package_sha256: Option<Sha256Hex>,
        /// Timestamp of commit.
        at: Timestamp,
    },
    /// A Palisade self-update failed (e.g. verification failure, install error).
    UpdateFailed {
        /// Running agent version.
        from_version: AgentVersion,
        /// Target version that failed.
        to_version: AgentVersion,
        /// Phase timings.
        timings: UpdateTimings,
        /// Why it failed.
        reason: String,
        /// Timestamp of failure.
        at: Timestamp,
    },
    /// A Palisade self-update failed health checks and rolled back.
    UpdateRolledBack {
        /// Restored previous agent version.
        from_version: AgentVersion,
        /// Broken target version that was rolled back.
        to_version: AgentVersion,
        /// Phase timings.
        timings: UpdateTimings,
        /// Why commit failed and triggered rollback.
        reason: String,
        /// Timestamp of rollback completion.
        at: Timestamp,
    },
    /// The running agent version changed outside Palisade's self-update path.
    ExternalUpdateDetected(ExternalUpdateEvent),
    /// An externally initiated update was refused because `block_external_updates`
    /// is enabled and no authorised unlock/update token was provided.
    ExternalUpdateBlocked {
        /// Running version.
        running_version: AgentVersion,
        /// Timestamp of refusal.
        at: Timestamp,
    },
}

/// Details of an externally pushed agent version change detected at startup.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExternalUpdateEvent {
    /// Previously recorded running version.
    pub previous_version: AgentVersion,
    /// Newly observed running version.
    pub running_version: AgentVersion,
    /// Whether the external change moved to an older version.
    pub is_downgrade: bool,
    /// Timestamp when detected.
    pub detected_at: Timestamp,
}

impl fmt::Display for ExternalUpdateEvent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let direction = if self.is_downgrade {
            "downgrade"
        } else {
            "upgrade"
        };
        write!(
            f,
            "external agent {direction} detected without a Palisade self-update record ({} -> {})",
            self.previous_version, self.running_version
        )
    }
}

/// Error returned when `update.block_external_updates` refuses an unauthenticated
/// external upgrade or reinstall.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExternalUpdateBlocked;

impl fmt::Display for ExternalUpdateBlocked {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(
            "external updates are blocked by policy (update.block_external_updates): \
             an authorised unlock token is required",
        )
    }
}

impl std::error::Error for ExternalUpdateBlocked {}

/// Enforces `update.block_external_updates`: when enabled, an externally
/// initiated update is allowed only when accompanied by a verified unlock or
/// update authorisation token.
///
/// # Errors
///
/// Returns [`ExternalUpdateBlocked`] when `policy.block_external_updates` is
/// `true` and `has_authorised_token` is `false`.
pub const fn check_external_update_allowed(
    policy: &UpdatePolicy,
    has_authorised_token: bool,
) -> Result<(), ExternalUpdateBlocked> {
    if policy.block_external_updates && !has_authorised_token {
        return Err(ExternalUpdateBlocked);
    }
    Ok(())
}

/// Serializable mirror of [`Accepted`] for local persistence.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct StoredAccepted {
    manifest_version: u64,
    payload_sha256: Sha256Hex,
}

impl From<Accepted> for StoredAccepted {
    fn from(a: Accepted) -> Self {
        Self {
            manifest_version: a.manifest_version,
            payload_sha256: a.payload_sha256,
        }
    }
}

impl From<StoredAccepted> for Accepted {
    fn from(a: StoredAccepted) -> Self {
        Self {
            manifest_version: a.manifest_version,
            payload_sha256: a.payload_sha256,
        }
    }
}

/// On-disk state persisted in `<data_dir>/update/history.json`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PersistedUpdateState {
    /// Last agent version observed running by Palisade.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_known_version: Option<AgentVersion>,
    /// Last verified manifest accepted (for rollback/equivocation protection).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    last_accepted: Option<StoredAccepted>,
    /// Pending [`UpdateReport`] to attach to the next check-in.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending_report: Option<UpdateReport>,
    /// Ring buffer of at most [`MAX_LOCAL_HISTORY`] (20) local update records,
    /// oldest first.
    #[serde(default)]
    pub entries: VecDeque<LocalUpdateRecord>,
}

impl PersistedUpdateState {
    /// Returns the last accepted manifest marker, if any.
    #[must_use]
    pub fn last_accepted(&self) -> Option<Accepted> {
        self.last_accepted.map(Into::into)
    }

    /// Sets the last accepted manifest marker.
    pub fn set_last_accepted(&mut self, accepted: Accepted) {
        self.last_accepted = Some(accepted.into());
    }

    /// Appends `record` to the local history ring, evicting the oldest entry
    /// when the ring exceeds [`MAX_LOCAL_HISTORY`] (20).
    pub fn push_record(&mut self, record: LocalUpdateRecord) {
        while self.entries.len() >= MAX_LOCAL_HISTORY {
            self.entries.pop_front();
        }
        self.entries.push_back(record);
    }
}

/// Durable local store for the 20-entry update history ring and version tracking.
#[derive(Clone, Debug)]
pub struct UpdateHistoryStore {
    path: PathBuf,
}

impl UpdateHistoryStore {
    /// Creates a store backed by `<data_dir>/update/history.json`.
    #[must_use]
    pub fn in_dir(data_dir: &Path) -> Self {
        Self {
            path: data_dir.join("update").join("history.json"),
        }
    }

    /// Path to the backing JSON file.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Loads the persisted state, returning defaults if the file does not exist.
    ///
    /// # Errors
    ///
    /// Returns an I/O error if reading or parsing fails.
    pub fn load(&self) -> io::Result<PersistedUpdateState> {
        match fs::read(&self.path) {
            Ok(bytes) => {
                let mut state: PersistedUpdateState = serde_json::from_slice(&bytes)
                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
                while state.entries.len() > MAX_LOCAL_HISTORY {
                    state.entries.pop_front();
                }
                Ok(state)
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(PersistedUpdateState::default()),
            Err(e) => Err(e),
        }
    }

    /// Persists `state` atomically to disk.
    ///
    /// # Errors
    ///
    /// Returns an I/O error if serialisation or atomic write fails.
    pub fn save(&self, state: &PersistedUpdateState) -> io::Result<()> {
        let bytes = serde_json::to_vec_pretty(state)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        write_atomic(&self.path, &bytes)
    }

    /// Appends one update record, updates `last_known_version` on commit, and
    /// sets `pending_report` if provided.
    ///
    /// # Errors
    ///
    /// Returns an I/O error if loading or saving fails.
    pub fn record(
        &self,
        entry: LocalUpdateRecord,
        report: Option<UpdateReport>,
    ) -> io::Result<PersistedUpdateState> {
        let mut state = self.load()?;
        if entry.state == UpdateState::Succeeded {
            state.last_known_version = Some(entry.to_version);
        } else if entry.state == UpdateState::RolledBack {
            state.last_known_version = Some(entry.from_version);
        }
        if let Some(report) = report {
            state.pending_report = Some(report);
        }
        state.push_record(entry);
        self.save(&state)?;
        Ok(state)
    }

    /// Records the last accepted manifest version/hash for anti-rollback.
    ///
    /// # Errors
    ///
    /// Returns an I/O error if loading or saving fails.
    pub fn set_accepted(&self, accepted: Accepted) -> io::Result<()> {
        let mut state = self.load()?;
        state.set_last_accepted(accepted);
        self.save(&state)
    }

    /// Sets or clears the pending [`UpdateReport`].
    ///
    /// # Errors
    ///
    /// Returns an I/O error if loading or saving fails.
    pub fn set_pending_report(&self, report: Option<UpdateReport>) -> io::Result<()> {
        let mut state = self.load()?;
        state.pending_report = report;
        self.save(&state)
    }

    /// Checks at agent startup whether `running` differs from the last known
    /// version without a matching Palisade self-update record.
    ///
    /// - On first run (`last_known_version` is `None`), seeds `last_known_version`
    ///   with `running` and returns `Ok(None)`.
    /// - If `running == last_known_version`, returns `Ok(None)`.
    /// - If `running != last_known_version` and the latest self-update record
    ///   did not transition to `running` (`UpdateState::Succeeded` or
    ///   `UpdateState::Installing`), logs a warning, appends an
    ///   [`UpdateSource::External`] record to the local 20-entry ring, queues an
    ///   [`UpdateReport`] so the server copy of update history records it too,
    ///   updates `last_known_version`, and returns `Ok(Some(event))`.
    ///
    /// # Errors
    ///
    /// Returns an I/O error if loading or saving fails.
    pub fn detect_external_update(
        &self,
        running: AgentVersion,
        now: Timestamp,
    ) -> io::Result<Option<ExternalUpdateEvent>> {
        let mut state = self.load()?;
        let Some(previous) = state.last_known_version else {
            state.last_known_version = Some(running);
            self.save(&state)?;
            return Ok(None);
        };
        if previous == running {
            return Ok(None);
        }
        let explained_by_self_update = state.entries.back().is_some_and(|last| {
            last.source == UpdateSource::SelfUpdate
                && last.to_version == running
                && matches!(last.state, UpdateState::Succeeded | UpdateState::Installing)
        });
        if explained_by_self_update {
            state.last_known_version = Some(running);
            self.save(&state)?;
            return Ok(None);
        }

        let event = ExternalUpdateEvent {
            previous_version: previous,
            running_version: running,
            is_downgrade: running < previous,
            detected_at: now,
        };
        tracing::warn!(
            event = "update.external_detected",
            previous_version = %previous,
            running_version = %running,
            is_downgrade = event.is_downgrade,
            "{event}"
        );
        let reason_text = event.to_string();
        state.push_record(LocalUpdateRecord {
            from_version: previous,
            to_version: running,
            state: UpdateState::Succeeded,
            source: UpdateSource::External,
            started_at: now,
            finished_at: now,
            timings: UpdateTimings::default(),
            rollout: None,
            package_sha256: None,
            reason: Some(reason_text.clone()),
        });
        state.last_known_version = Some(running);
        state.pending_report = Some(UpdateReport {
            version: running,
            state: UpdateState::Succeeded,
            reason: clip_reason(&reason_text),
        });
        self.save(&state)?;
        Ok(Some(event))
    }
}

/// Clips a reason string to the 256-byte wire bound of [`UpdateReport::reason`].
#[must_use]
pub fn clip_reason(text: &str) -> Option<Text<256>> {
    if text.is_empty() {
        return None;
    }
    let mut end = text.len().min(256);
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    let cleaned: String = text[..end]
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    Text::new(cleaned).ok()
}
