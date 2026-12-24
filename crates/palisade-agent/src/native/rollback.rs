//! 3-generation Last-Known-Good (LKG) native policy store, dead-man switch
//! rollback timer, and safe-mode behaviour (#91, #85).

#![forbid(unsafe_code)]

use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};

use palisade_core::Guid;
use palisade_core::codeintegrity::VersionEx;
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

/// Maximum number of Last-Known-Good generations retained on disk (#91).
pub const MAX_LKG_GENERATIONS: usize = 3;

/// Default dead-man switch soak window in seconds (30 minutes, #91).
pub const DEFAULT_DEADMAN_SOAK_SECS: u64 = 30 * 60;

/// Safe-mode behaviour when the endpoint boots into Windows Safe Mode (#91).
#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum SafeModePolicy {
    /// Leave installed OS-native code integrity policies unchanged (default).
    #[default]
    KeepNativePolicy,
    /// Serve offline override break-glass codes while leaving signed policies intact.
    ServeBreakGlassOverride,
}

/// Reason an automatic or operator rollback was triggered (#91).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "trigger", rename_all = "snake_case")]
pub enum RollbackTrigger {
    /// Policy refresh/activation failed immediately.
    ActivationFailed {
        /// Underlying failure message.
        reason: String,
    },
    /// Dead-man timer expired without a healthy post-deploy check-in / probe.
    DeadManTimeout {
        /// Elapsed seconds since deployment.
        elapsed_secs: u64,
        /// Configured soak deadline in seconds.
        timeout_secs: u64,
    },
    /// OS fell back to audit mode via Option 10 (`EnabledBootAuditOnFailure`).
    Option10BootAuditFallback,
    /// Boot-loop or critical service health failure detected during soak.
    CriticalServiceOrBootLoop {
        /// Detail describing the detected failure.
        detail: String,
    },
    /// Explicit operator rollback command.
    OperatorCommand {
        /// Operator identity.
        operator: String,
    },
}

/// One stored policy binary inside an LKG generation (#91).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LkgUnitRecord {
    /// Policy GUID.
    pub policy_id: Guid,
    /// Base policy GUID.
    pub base_policy_id: Guid,
    /// Policy `VersionEx`.
    pub version: VersionEx,
    /// Target deployment filename (`{GUID}.cip` or `SiPolicy.p7b`).
    pub filename: String,
    /// Whether this unit was signed.
    pub signed: bool,
    /// Expected lowercase SHA-256 hex digest of the stored binary payload.
    pub sha256: String,
    /// Optional pre-staged re-signed roll-forward binary bytes for signed rollback (#85, #91).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub roll_forward_filename: Option<String>,
}

/// One complete LKG snapshot generation persisted on disk (#91).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LkgGeneration {
    /// Monotonic generation sequence number (`1, 2, 3, ...`).
    pub generation: u64,
    /// Creation timestamp (Unix seconds).
    pub created_at_unix: i64,
    /// Optional companion legacy rule-collection XML SHA-256.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rulecoll_sha256: Option<String>,
    /// Stored policy unit records in this generation.
    pub units: Vec<LkgUnitRecord>,
}

/// Loaded unit payload verified against its recorded SHA-256 digest.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedLkgUnit {
    /// Metadata record.
    pub record: LkgUnitRecord,
    /// Verified binary bytes.
    pub bytes: Vec<u8>,
}

/// Error returned by [`LkgStore`] or rollback logic (#91).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RollbackError {
    /// Filesystem I/O failure.
    Io(String),
    /// Serialization or deserialization error.
    Codec(String),
    /// Stored LKG file failed SHA-256 integrity verification (tampered or corrupt).
    IntegrityMismatch {
        /// File name or path.
        file: String,
        /// Expected SHA-256 hex.
        expected: String,
        /// Observed SHA-256 hex.
        actual: String,
    },
    /// No LKG generation is available to restore.
    NoLkgAvailable,
    /// Signed unit cannot be rolled back to a lower version without a pre-staged
    /// re-signed roll-forward artifact (#85, #91).
    SignedRollbackRequiresRollForward {
        /// Signed policy GUID.
        policy_id: Guid,
        /// Active version on the endpoint.
        active_version: VersionEx,
        /// LKG version that cannot be directly restored.
        lkg_version: VersionEx,
    },
}

impl fmt::Display for RollbackError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(msg) => write!(f, "LKG store I/O error: {msg}"),
            Self::Codec(msg) => write!(f, "LKG manifest codec error: {msg}"),
            Self::IntegrityMismatch {
                file,
                expected,
                actual,
            } => write!(
                f,
                "LKG integrity verification failed for `{file}`: expected sha256 {expected}, got {actual}"
            ),
            Self::NoLkgAvailable => f.write_str("no last-known-good native policy snapshot exists"),
            Self::SignedRollbackRequiresRollForward {
                policy_id,
                active_version,
                lkg_version,
            } => write!(
                f,
                "cannot roll back signed policy {} from {} to lower LKG version {} without a pre-staged re-signed roll-forward binary",
                policy_id.to_braced_upper(),
                active_version,
                lkg_version
            ),
        }
    }
}

impl std::error::Error for RollbackError {}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct LkgIndex {
    next_generation: u64,
    generations: Vec<LkgGeneration>,
}

/// 3-generation atomic Last-Known-Good (LKG) store with SHA-256 verification (#91).
#[derive(Clone, Debug)]
pub struct LkgStore {
    root: PathBuf,
    max_generations: usize,
}

impl LkgStore {
    /// Opens or initializes an [`LkgStore`] rooted at `root`.
    #[must_use]
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self {
            root: root.into(),
            max_generations: MAX_LKG_GENERATIONS,
        }
    }

    /// Root directory of this LKG store.
    #[must_use]
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Saves a new LKG generation atomically (temp file + sync + rename),
    /// computing SHA-256 digests and pruning generations beyond 3. One with
    /// no units records that Palisade had no policy, and rolling back to it
    /// removes what was deployed since.
    pub fn save_generation(
        &self,
        created_at_unix: i64,
        units: &[(LkgUnitRecord, Vec<u8>)],
        rulecoll_xml: Option<&[u8]>,
    ) -> Result<LkgGeneration, RollbackError> {
        fs::create_dir_all(&self.root).map_err(|e| RollbackError::Io(e.to_string()))?;
        let mut index = self.load_index()?;
        let gen_id = index.next_generation.saturating_add(1);
        let gen_dir = self.generation_dir(gen_id);
        fs::create_dir_all(&gen_dir).map_err(|e| RollbackError::Io(e.to_string()))?;

        let mut stored_records = Vec::with_capacity(units.len());
        for (rec, bytes) in units {
            let digest = sha256_lower(bytes);
            if !rec.sha256.is_empty() && !rec.sha256.eq_ignore_ascii_case(&digest) {
                return Err(RollbackError::IntegrityMismatch {
                    file: rec.filename.clone(),
                    expected: rec.sha256.clone(),
                    actual: digest,
                });
            }
            let safe_name = sanitize_filename(&rec.filename);
            atomic_write(&gen_dir.join(&safe_name), bytes)?;
            let mut finalized = rec.clone();
            finalized.sha256 = digest;
            stored_records.push(finalized);
        }

        let rulecoll_sha256 = if let Some(xml) = rulecoll_xml {
            let digest = sha256_lower(xml);
            atomic_write(&gen_dir.join("rulecoll.xml"), xml)?;
            Some(digest)
        } else {
            None
        };

        let generation = LkgGeneration {
            generation: gen_id,
            created_at_unix,
            rulecoll_sha256,
            units: stored_records,
        };

        index.next_generation = gen_id;
        index.generations.push(generation.clone());

        // Prune oldest generations beyond max_generations (3)
        while index.generations.len() > self.max_generations {
            let removed = index.generations.remove(0);
            let old_dir = self.generation_dir(removed.generation);
            let _ = fs::remove_dir_all(old_dir);
        }

        self.save_index(&index)?;
        Ok(generation)
    }

    /// Lists all retained LKG generations from oldest to newest.
    pub fn list_generations(&self) -> Result<Vec<LkgGeneration>, RollbackError> {
        Ok(self.load_index()?.generations)
    }

    /// Loads and SHA-256-verifies all units from the newest retained LKG generation.
    pub fn load_latest(&self) -> Result<(LkgGeneration, Vec<VerifiedLkgUnit>), RollbackError> {
        let index = self.load_index()?;
        let latest = index
            .generations
            .last()
            .cloned()
            .ok_or(RollbackError::NoLkgAvailable)?;
        let units = self.load_generation_units(&latest)?;
        Ok((latest, units))
    }

    /// Loads and SHA-256-verifies all units from a specific `generation`.
    pub fn load_generation_units(
        &self,
        generation: &LkgGeneration,
    ) -> Result<Vec<VerifiedLkgUnit>, RollbackError> {
        let gen_dir = self.generation_dir(generation.generation);
        let mut out = Vec::with_capacity(generation.units.len());
        for rec in &generation.units {
            let safe_name = sanitize_filename(&rec.filename);
            let path = gen_dir.join(&safe_name);
            let bytes = fs::read(&path).map_err(|e| {
                RollbackError::Io(format!("reading LKG file `{}`: {e}", path.display()))
            })?;
            let actual = sha256_lower(&bytes);
            if !actual.eq_ignore_ascii_case(&rec.sha256) {
                return Err(RollbackError::IntegrityMismatch {
                    file: rec.filename.clone(),
                    expected: rec.sha256.clone(),
                    actual,
                });
            }
            out.push(VerifiedLkgUnit {
                record: rec.clone(),
                bytes,
            });
        }
        Ok(out)
    }

    /// Checks whether rolling back from `active_version` to `lkg_unit` is safe
    /// for signed units (#85, #91). Unsigned units may always roll back directly;
    /// signed units must have `lkg_version >= active_version` (i.e. a re-signed
    /// roll-forward artifact).
    pub fn verify_signed_rollback_safety(
        lkg_unit: &LkgUnitRecord,
        active_version: VersionEx,
    ) -> Result<(), RollbackError> {
        if lkg_unit.signed && lkg_unit.version < active_version {
            return Err(RollbackError::SignedRollbackRequiresRollForward {
                policy_id: lkg_unit.policy_id,
                active_version,
                lkg_version: lkg_unit.version,
            });
        }
        Ok(())
    }

    fn generation_dir(&self, gen_id: u64) -> PathBuf {
        self.root.join(format!("gen-{gen_id:06}"))
    }

    fn index_path(&self) -> PathBuf {
        self.root.join("lkg-index.json")
    }

    fn load_index(&self) -> Result<LkgIndex, RollbackError> {
        let path = self.index_path();
        if !path.exists() {
            return Ok(LkgIndex::default());
        }
        let raw = fs::read(&path).map_err(|e| RollbackError::Io(e.to_string()))?;
        serde_json::from_slice(&raw).map_err(|e| RollbackError::Codec(e.to_string()))
    }

    fn save_index(&self, index: &LkgIndex) -> Result<(), RollbackError> {
        let bytes =
            serde_json::to_vec_pretty(index).map_err(|e| RollbackError::Codec(e.to_string()))?;
        atomic_write(&self.index_path(), &bytes)
    }
}

/// Post-deploy health probe input evaluated by [`DeadManRollbackTimer`] (#91).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PostDeployHealth {
    /// True once the agent successfully checked in with the server / passed probes.
    pub healthy_checkin_confirmed: bool,
    /// True if Event 3099 / boot telemetry reported Option 10 audit fallback.
    pub option10_audit_fallback_detected: bool,
    /// Consecutive unexpected crashes or boot loops observed during soak.
    pub boot_loop_or_crash_count: u32,
    /// Optional critical service failure detail.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub critical_service_failure: Option<String>,
}

/// Outcome of evaluating [`DeadManRollbackTimer`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RollbackDecision {
    /// Post-deploy health confirmed; dead-man switch disarmed.
    HealthyConfirmed,
    /// Still within soak window waiting for confirmation.
    Waiting {
        /// Remaining seconds until automatic rollback triggers.
        remaining_secs: u64,
    },
    /// Automatic rollback MUST execute immediately.
    TriggerRollback(RollbackTrigger),
}

/// Dead-man switch rollback timer for enforcing native deployments (#91).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeadManRollbackTimer {
    /// Deployment timestamp (Unix seconds).
    pub deployed_at_unix: i64,
    /// Soak window duration in seconds (default 1800 = 30 min).
    pub soak_timeout_secs: u64,
    /// Whether this timer is armed (only armed for enforce-mode deployments).
    pub armed: bool,
    /// Maximum allowed boot-loop / crash count before triggering rollback (default 2).
    pub max_boot_loops: u32,
}

impl DeadManRollbackTimer {
    /// Creates an armed dead-man timer starting at `deployed_at_unix`.
    #[must_use]
    pub fn arm(deployed_at_unix: i64, soak_timeout_secs: u64, is_enforce: bool) -> Self {
        Self {
            deployed_at_unix,
            soak_timeout_secs: if soak_timeout_secs == 0 {
                DEFAULT_DEADMAN_SOAK_SECS
            } else {
                soak_timeout_secs
            },
            armed: is_enforce,
            max_boot_loops: 2,
        }
    }

    /// Evaluates current wall/monotonic time and [`PostDeployHealth`], returning
    /// whether to disarm, keep waiting, or immediately trigger rollback.
    pub fn evaluate(&mut self, now_unix: i64, health: &PostDeployHealth) -> RollbackDecision {
        if !self.armed {
            return RollbackDecision::HealthyConfirmed;
        }
        if health.option10_audit_fallback_detected {
            self.armed = false;
            return RollbackDecision::TriggerRollback(RollbackTrigger::Option10BootAuditFallback);
        }
        if let Some(detail) = &health.critical_service_failure {
            self.armed = false;
            return RollbackDecision::TriggerRollback(RollbackTrigger::CriticalServiceOrBootLoop {
                detail: detail.clone(),
            });
        }
        if health.boot_loop_or_crash_count >= self.max_boot_loops {
            self.armed = false;
            return RollbackDecision::TriggerRollback(RollbackTrigger::CriticalServiceOrBootLoop {
                detail: format!(
                    "observed {} unexpected boot/service restarts during soak",
                    health.boot_loop_or_crash_count
                ),
            });
        }
        if health.healthy_checkin_confirmed {
            self.armed = false;
            return RollbackDecision::HealthyConfirmed;
        }

        let elapsed = u64::try_from(now_unix.saturating_sub(self.deployed_at_unix)).unwrap_or(0);
        if elapsed >= self.soak_timeout_secs {
            self.armed = false;
            return RollbackDecision::TriggerRollback(RollbackTrigger::DeadManTimeout {
                elapsed_secs: elapsed,
                timeout_secs: self.soak_timeout_secs,
            });
        }

        RollbackDecision::Waiting {
            remaining_secs: self.soak_timeout_secs.saturating_sub(elapsed),
        }
    }
}

pub(crate) fn sha256_lower(bytes: &[u8]) -> String {
    const TABLE: &[u8; 16] = b"0123456789abcdef";
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for &b in &digest {
        out.push(TABLE[(b >> 4) as usize] as char);
        out.push(TABLE[(b & 0x0f) as usize] as char);
    }
    out
}

pub(crate) fn sanitize_filename(name: &str) -> String {
    name.rsplit(['\\', '/'])
        .next()
        .unwrap_or("policy.cip")
        .replace("..", "_")
}

pub(crate) fn atomic_write(path: &Path, bytes: &[u8]) -> Result<(), RollbackError> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| RollbackError::Io(e.to_string()))?;
    }
    let tmp = path.with_extension(format!("tmp-{}", std::process::id()));
    {
        use std::io::Write as _;
        let mut f = fs::File::create(&tmp).map_err(|e| RollbackError::Io(e.to_string()))?;
        f.write_all(bytes)
            .map_err(|e| RollbackError::Io(e.to_string()))?;
        f.sync_all().map_err(|e| RollbackError::Io(e.to_string()))?;
    }
    fs::rename(&tmp, path).map_err(|e| {
        let _ = fs::remove_file(&tmp);
        RollbackError::Io(e.to_string())
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use palisade_policy::native::ci::ir::deterministic_guid;

    fn temp_dir(tag: &str) -> PathBuf {
        use std::sync::atomic::{AtomicU64, Ordering};
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "palisade-native-lkg-{tag}-{}-{seq}",
            std::process::id(),
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn lkg_store_keeps_three_generations_and_verifies_sha256() {
        let dir = temp_dir("three-gen");
        let store = LkgStore::new(&dir);
        let guid = deterministic_guid("lkg-unit");

        for g in 1..=4_u16 {
            let payload = format!("policy-bytes-v{g}").into_bytes();
            let rec = LkgUnitRecord {
                policy_id: guid,
                base_policy_id: guid,
                version: VersionEx::new(10, 1, 0, g),
                filename: format!("{}.cip", guid.to_braced_upper()),
                signed: false,
                sha256: String::new(),
                roll_forward_filename: None,
            };
            store
                .save_generation(1_700_000_000 + i64::from(g), &[(rec, payload)], None)
                .unwrap();
        }

        let gens = store.list_generations().unwrap();
        assert_eq!(gens.len(), 3);
        assert_eq!(gens[0].generation, 2);
        assert_eq!(gens[2].generation, 4);

        let (latest, units) = store.load_latest().unwrap();
        assert_eq!(latest.generation, 4);
        assert_eq!(units[0].bytes, b"policy-bytes-v4");

        // Tamper with stored file on disk -> integrity mismatch!
        let tampered_path = dir
            .join("gen-000004")
            .join(format!("{}.cip", guid.to_braced_upper()));
        fs::write(&tampered_path, b"corrupted").unwrap();
        assert!(matches!(
            store.load_latest(),
            Err(RollbackError::IntegrityMismatch { .. })
        ));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn signed_rollback_safety_and_deadman_timer_triggers() {
        let guid = deterministic_guid("signed-lkg");
        let signed_rec = LkgUnitRecord {
            policy_id: guid,
            base_policy_id: guid,
            version: VersionEx::new(10, 1, 0, 2),
            filename: format!("{}.cip", guid.to_braced_upper()),
            signed: true,
            sha256: "aa".repeat(32),
            roll_forward_filename: None,
        };
        // Downgrading signed policy from v3 to v2 must fail
        assert!(matches!(
            LkgStore::verify_signed_rollback_safety(&signed_rec, VersionEx::new(10, 1, 0, 3)),
            Err(RollbackError::SignedRollbackRequiresRollForward { .. })
        ));
        // Rolling forward (or same version) succeeds
        assert!(
            LkgStore::verify_signed_rollback_safety(&signed_rec, VersionEx::new(10, 1, 0, 2))
                .is_ok()
        );

        // Dead-man timer: waiting -> timeout triggers rollback
        let mut timer = DeadManRollbackTimer::arm(1000, 600, true);
        assert_eq!(
            timer.evaluate(1200, &PostDeployHealth::default()),
            RollbackDecision::Waiting {
                remaining_secs: 400
            }
        );
        assert!(matches!(
            timer.evaluate(1600, &PostDeployHealth::default()),
            RollbackDecision::TriggerRollback(RollbackTrigger::DeadManTimeout { .. })
        ));

        // Option 10 fallback triggers immediately
        let mut timer2 = DeadManRollbackTimer::arm(1000, 600, true);
        assert_eq!(
            timer2.evaluate(
                1010,
                &PostDeployHealth {
                    option10_audit_fallback_detected: true,
                    ..PostDeployHealth::default()
                }
            ),
            RollbackDecision::TriggerRollback(RollbackTrigger::Option10BootAuditFallback)
        );

        // Healthy check-in disarms timer
        let mut timer3 = DeadManRollbackTimer::arm(1000, 600, true);
        assert_eq!(
            timer3.evaluate(
                1050,
                &PostDeployHealth {
                    healthy_checkin_confirmed: true,
                    ..PostDeployHealth::default()
                }
            ),
            RollbackDecision::HealthyConfirmed
        );
        assert!(!timer3.armed);
    }
}
