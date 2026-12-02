//! Durable update transaction journal for power-loss recovery (#66).
//!
//! Every phase transition of an agent self-update is persisted atomically to
//! `<data_dir>/update/transaction.json` before executing the side effect. If
//! power is lost or the host reboots mid-update, the recovery state machine
//! inspects the persisted phase and ensures the device converges to either the
//! previous version (`N`) or the new version (`N+1`), never leaving the host
//! without a running agent.

#![forbid(unsafe_code)]

use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::time::Duration;

use palisade_proto::events::{Sha256Hex, Timestamp, Uuid7};
use palisade_proto::update::{AgentVersion, UpdateManifest};
use serde::{Deserialize, Serialize};

use crate::policy_cache::store::write_atomic;

/// An interrupted store publication must finish before opening the store.
/// Once published, N can start while the helper finishes the journal.
#[cfg(any(windows, test))]
#[derive(PartialEq, Eq, Debug)]
pub(crate) enum StoreBoot {
    Start,
    RecoverFirst,
    FinishRestart,
}

#[cfg(windows)]
pub(crate) fn store_at_boot() -> io::Result<(PathBuf, StoreBoot)> {
    let dir = crate::comms::data_dir(|k| std::env::var(k).ok()).map_err(io::Error::other)?;
    let boot = TransactionJournal::in_dir(&dir).store_boot()?;
    Ok((dir, boot))
}

/// Durable phase of an in-progress update transaction.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "phase", rename_all = "snake_case")]
pub enum TransactionPhase {
    /// Package is being staged/verified; installation has not begun. Service N may be stopped for capture.
    Staging,
    /// Pre-update store snapshot taken and previous MSI verified; service still running.
    Snapshotted,
    /// Tamper unlock issued and agent service is being stopped.
    StoppingService,
    /// `msiexec` is actively installing the target MSI.
    Installing,
    /// New version installed and service started; waiting for health-verified commit.
    VerifyingCommit {
        /// Timestamp when the new service was started.
        installed_at: Timestamp,
        /// Commit timeout in seconds from policy.
        commit_timeout_secs: u32,
    },
    /// Commit failed or timed out; rolling back to cached previous MSI + store snapshot.
    RollingBack {
        /// Why rollback was initiated.
        reason: String,
    },
    /// Previous binaries installed. Stop writers and (re)apply the immutable snapshot.
    RestoringStore {
        /// Original reason for rollback.
        reason: String,
    },
    /// Store publication finished. Recovery need only restart the previous agent.
    StoreRestored {
        /// Original reason for rollback.
        reason: String,
    },
    /// New version passed all commit checks.
    Committed,
    /// Rollback completed and previous version is running.
    RolledBack {
        /// Why rollback was initiated.
        reason: String,
    },
    /// Update failed before commit or rollback could complete.
    Failed {
        /// Failure detail.
        reason: String,
    },
}

/// Original candidate verification window, shared by the service and detached helper.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct CommitWindow {
    pub installed_at: Timestamp,
    pub timeout_secs: u32,
}

impl CommitWindow {
    pub fn remaining(self, now: Timestamp) -> Duration {
        let elapsed = now.unix_micros() - self.installed_at.unix_micros();
        u64::try_from(elapsed).map_or(Duration::ZERO, |elapsed| {
            Duration::from_secs(self.timeout_secs.into())
                .saturating_sub(Duration::from_micros(elapsed))
        })
    }
}

/// Complete durable record of one self-update transaction.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateTransaction {
    /// Independently established device transaction and verified release identities.
    /// Older plans and journals omit this field.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recovery_scope: Option<palisade_proto::pki::unlock::recovery::RecoveryScope>,
    /// Fresh when a helper starts a new plan, retained only across retries of this journal.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recovery_instance: Option<[u8; 16]>,
    /// Publisher policy used for both signed releases at handoff.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub publisher_pin: Option<super::PublisherPin>,
    /// Version installed before the update started (`N`).
    pub from_version: AgentVersion,
    /// Target version being installed (`N+1`).
    pub to_version: AgentVersion,
    /// Signed-release binding from preflight. Absent in pre-binding journals.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rollback_manifest: Option<UpdateManifest>,
    /// Rollout identifier, if from a staged rollout.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rollout: Option<Uuid7>,
    /// Path to the verified staged MSI for `to_version`.
    pub staged_msi: PathBuf,
    /// Verified SHA-256 of the staged MSI.
    pub package_sha256: Sha256Hex,
    /// When the transaction started.
    pub started_at: Timestamp,
    /// Signed timeout for recovery if installation completed before verification was journaled.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub commit_timeout_secs: Option<u32>,
    /// Current durable phase.
    pub phase: TransactionPhase,
}

impl UpdateTransaction {
    pub(crate) fn commit_window(&self) -> Option<CommitWindow> {
        match self.phase {
            TransactionPhase::VerifyingCommit {
                installed_at,
                commit_timeout_secs,
            } => Some(CommitWindow {
                installed_at,
                timeout_secs: commit_timeout_secs,
            }),
            _ => None,
        }
    }

    /// Whether this transaction has reached a terminal state.
    #[must_use]
    pub const fn is_terminal(&self) -> bool {
        matches!(
            self.phase,
            TransactionPhase::Committed
                | TransactionPhase::RolledBack { .. }
                | TransactionPhase::Failed { .. }
        )
    }
}

/// Persistent journal at `<data_dir>/update/transaction.json`.
#[derive(Clone, Debug)]
pub struct TransactionJournal {
    path: PathBuf,
}

impl TransactionJournal {
    /// Opens the journal path inside `data_dir`.
    #[must_use]
    pub fn in_dir(data_dir: &Path) -> Self {
        Self {
            path: data_dir.join("update").join("transaction.json"),
        }
    }

    /// Excludes another helper across journal decisions and all store mutations.
    pub(super) fn lock(&self) -> io::Result<fs::File> {
        let file = self.lock_file("transaction.lock")?;
        file.try_lock().map_err(io::Error::from)?;
        Ok(file)
    }

    // The helper owns transaction.lock across msiexec. The installed custom
    // action takes this shorter lock, also held by every phase writer.
    pub(super) fn phase_lock(&self) -> io::Result<fs::File> {
        let file = self.lock_file("transaction-phase.lock")?;
        file.lock()?;
        Ok(file)
    }

    fn lock_file(&self, name: &str) -> io::Result<fs::File> {
        let dir = self
            .path
            .parent()
            .ok_or_else(|| io::Error::other("missing journal parent"))?;
        fs::create_dir_all(dir)?;
        fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(dir.join(name))
    }

    /// Path to the backing file.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Loads the current transaction, or `Ok(None)` if no transaction is active.
    ///
    /// # Errors
    ///
    /// Returns an I/O error if the journal file is unreadable or corrupt.
    pub fn load(&self) -> io::Result<Option<UpdateTransaction>> {
        match fs::read(&self.path) {
            Ok(bytes) => serde_json::from_slice(&bytes)
                .map(Some)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e)),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e),
        }
    }

    /// A booting service must defer opening the store until its publication completes.
    /// Inspect only the phase tag so an older service can start during installs
    /// with additional journal fields or candidate verification phases.
    #[cfg(any(windows, test))]
    pub(crate) fn store_boot(&self) -> io::Result<StoreBoot> {
        #[derive(Deserialize)]
        struct Header {
            phase: Phase,
        }
        #[derive(Deserialize)]
        struct Phase {
            phase: String,
        }
        match fs::File::open(&self.path) {
            Ok(file) => {
                let header: Header = serde_json::from_reader(file).map_err(io::Error::other)?;
                match header.phase.phase.as_str() {
                    "restoring_store" => Ok(StoreBoot::RecoverFirst),
                    "store_restored" => match self.lock() {
                        // The helper normally holds this lease until N starts.
                        Ok(_) => Ok(StoreBoot::FinishRestart),
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => Ok(StoreBoot::Start),
                        Err(e) => Err(e),
                    },
                    _ => Ok(StoreBoot::Start),
                }
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(StoreBoot::Start),
            Err(e) => Err(e),
        }
    }

    /// Atomically persists `tx` to disk.
    ///
    /// # Errors
    ///
    /// Returns an I/O error if serialisation or atomic write fails.
    pub fn save(&self, tx: &UpdateTransaction) -> io::Result<()> {
        let _phase = self.phase_lock()?;
        let bytes = serde_json::to_vec_pretty(tx)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        let dir = self
            .path
            .parent()
            .ok_or_else(|| io::Error::other("missing journal directory"))?;
        fs::create_dir_all(dir)?;
        write_atomic(dir, &self.path, &bytes)
    }

    /// Removes the transaction file once it is no longer needed.
    ///
    /// # Errors
    ///
    /// Returns an I/O error if removal fails for any reason other than NotFound.
    pub fn clear(&self) -> io::Result<()> {
        let _phase = self.phase_lock()?;
        match fs::remove_file(&self.path) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e),
        }
    }
}
