//! Agent runtime for ephemeral build-output trust creation, evaluation,
//! invalidation, revocation, self-authorisation, telemetry, and promotion (#168).

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::path::PathBuf;
use std::sync::Arc;

use palisade_core::platform::Clock;
use palisade_policy::elevation_risk::DeviceRiskLevel;
use palisade_policy::ephemeral_trust::{
    ALLOW_REASON_EPHEMERAL_BUILD_TRUST, BuilderProcess, EphemeralTrustDecision,
    EphemeralTrustDenyReason, EphemeralTrustEntry, EphemeralTrustPolicy, EphemeralTrustRequest,
    EphemeralTrustSource, ExecutionKind, FileId, FileOrigin, SECONDS_PER_HOUR,
    SelfAuthoriseRemember, ToolchainTrustMode, evaluate_ephemeral_trust,
    is_path_in_output_locations,
};
use palisade_policy::model::Timestamp;
use serde::{Deserialize, Serialize};

use super::store::{
    EphemeralTrustStore, EphemeralTrustStoreError, PostCloseDigest, UpsertOutcome,
    hash_bytes_post_close, hash_file_post_close,
};

/// Maximum number of sample SHA-256 digests carried in an aggregated
/// `devtrust.created` or `devtrust.expired` summary (#168).
pub const MAX_AGGREGATED_SAMPLE_HASHES: usize = 20;

/// Source of file bytes for post-close hashing or execution verification.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FileContentInput {
    /// Read and hash the file directly from disk after close.
    DiskPath(PathBuf),
    /// Hash in-memory bytes (used by tests and stream-captured fixtures).
    Bytes(Vec<u8>),
}

/// Builder file-close observation delivered by the agent's process/file monitor.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BuilderFileClosedEvent {
    /// Identifier grouping all outputs created during one builder invocation.
    pub builder_run_id: String,
    /// Stable file-system identifier `(volume, id)`.
    pub file_id: FileId,
    /// Logical path where the file was written.
    pub path: String,
    /// Content source used for post-close flat + Authenticode hashing.
    pub content: FileContentInput,
    /// Builder process identity, digest, and optional signer.
    pub builder_process: BuilderProcess,
    /// Root approved toolchain identifier.
    pub builder_root_toolchain_id: String,
    /// Version string of the toolchain definition.
    pub toolchain_version: String,
    /// Configured trust mode of the matching toolchain.
    pub trust_mode: ToolchainTrustMode,
    /// Ancestry depth from the root toolchain (`0` = direct compiler/linker).
    pub depth: u16,
    /// Canonical SID of the user running the builder.
    pub user_sid: String,
    /// Provenance origin reported by the network-origin guard (`Local` unless tainted).
    pub origin: FileOrigin,
}

/// Result of processing a [`BuilderFileClosedEvent`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TrustCreationOutcome {
    /// Ephemeral trust was created for the newly built file; origin tagged `built`.
    Created {
        /// Store-local entry identifier.
        entry_id: u64,
        /// Computed post-close digest.
        digest: PostCloseDigest,
        /// Assigned file origin tag (`FileOrigin::Built`).
        tagged_origin: FileOrigin,
        /// Whether this refreshed an existing entry on the same `file_id` (`/INCREMENTAL`).
        refreshed: bool,
    },
    /// Toolchain mode does not mint ephemeral trust.
    IgnoredToolchainMode,
    /// File extension is not in `policy.output_types`.
    IgnoredOutputType,
    /// File path is outside `policy.output_locations`.
    OutsideOutputLocations,
    /// File origin was blocked by the network-fetched or external-source guard.
    BlockedOrigin(FileOrigin),
    /// Developer mode is required by policy but no dev-mode session is active.
    DevModeRequired,
    /// Device risk is `High`; ephemeral trust minting is suspended.
    HighDeviceRisk,
    /// File exceeded `policy.max_file_size_bytes`; not hashed or trusted.
    Oversized {
        /// Observed size in bytes.
        size: u64,
        /// Configured byte limit.
        limit: u64,
    },
    /// Post-close hashing failed.
    HashError(String),
}

/// Request to evaluate execution or DLL image load against ephemeral trust.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExecutionCheckRequest {
    /// Optional `file_id` for immediate byte-mutation invalidation checks.
    pub file_id: Option<FileId>,
    /// Execution or image-load path.
    pub path: String,
    /// Current file content to verify digest on execute.
    pub content: FileContentInput,
    /// Canonical SID of the executing user.
    pub user_sid: String,
    /// Current origin tag of the file.
    pub origin: FileOrigin,
    /// Process creation vs DLL/image load.
    pub execution_kind: ExecutionKind,
    /// Optional product name (for frequently-trusted promotion aggregation).
    pub product_name: Option<String>,
    /// Whether the binary carries a valid internal signature (enables publisher+product promotion).
    pub internally_signed: bool,
}

/// Result of [`EphemeralTrustRuntime::evaluate_execution`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExecutionCheckResult {
    /// Policy evaluation decision.
    pub decision: EphemeralTrustDecision,
    /// Digest verified at execution time (when hashing succeeded).
    pub observed_digest: Option<PostCloseDigest>,
    /// `true` when an existing entry for `file_id` was invalidated due to byte mutation.
    pub mutated_entry_invalidated: bool,
}

/// Reason ephemeral trust entries were invalidated or revoked.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InvalidationReason {
    /// File was written to after close by a non-builder process.
    WriteAfterClose,
    /// Another file was renamed over the trusted file by a non-builder process.
    RenameOver,
    /// Re-hashing on execute observed different bytes than recorded at build time.
    ByteMutation,
    /// Developer mode session ended.
    DevModeEnded,
    /// Device risk level escalated to `High` (#157).
    HighDeviceRisk,
    /// Administrator triggered a manual purge (`pal devtrust purge`).
    AdminPurge,
    /// Toolchain definition version was bumped.
    ToolchainVersionChanged,
}

/// Scope filter for [`EphemeralTrustRuntime::admin_purge`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AdminPurgeFilter {
    /// Purge all entries belonging to one user (`pal devtrust purge --user <sid>`).
    User(String),
    /// Purge all entries produced by one toolchain.
    Toolchain(String),
    /// Purge every ephemeral trust entry on the device.
    All,
}

/// Forensic quarantine upload request produced during self-authorisation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QuarantineUploadRequest {
    /// SHA-256 of the self-authorised binary.
    pub sha256: String,
    /// Original file path.
    pub path: String,
    /// User SID who self-authorised the file.
    pub user_sid: String,
    /// Developer-provided justification.
    pub justification: String,
    /// Raw binary bytes to upload for forensic review.
    pub bytes: Vec<u8>,
}

/// Receipt returned by [`QuarantineArchiveHook::archive`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuarantineReceipt {
    /// Server-side archive object identifier.
    pub archive_id: String,
    /// Number of bytes archived.
    pub bytes_archived: u64,
}

/// Optional forensic quarantine archive hook invoked on developer self-authorisation.
pub trait QuarantineArchiveHook: Send + Sync {
    /// Uploads a copy of the self-authorised binary to the forensic quarantine archive.
    ///
    /// # Errors
    ///
    /// Returns an error description if the upload fails.
    fn archive(&self, req: &QuarantineUploadRequest) -> Result<QuarantineReceipt, String>;
}

/// Request to self-authorise an unrecognised local build output.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SelfAuthoriseRequest {
    /// File system `(volume, id)` of the binary.
    pub file_id: FileId,
    /// Path to the binary inside a configured `output_locations` folder.
    pub path: String,
    /// File bytes or disk path for post-close hashing and optional quarantine archiving.
    pub content: FileContentInput,
    /// Canonical SID of the developer self-authorising the file.
    pub user_sid: String,
    /// Current file origin (must not be `Internet`, `Email`, `Removable`, or `Fetched`).
    pub origin: FileOrigin,
    /// User-supplied justification from the self-authorisation prompt (#156).
    pub justification: String,
    /// Whether the user completed MFA during the prompt.
    pub mfa_verified: bool,
    /// Requested retention duration (`ThisRun`, `Session`, or `Ttl`).
    pub remember: SelfAuthoriseRemember,
    /// Developer session identifier when `remember == Session`.
    pub session_id: Option<String>,
}

/// Error returned when [`EphemeralTrustRuntime::self_authorise`] rejects a request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SelfAuthoriseError {
    /// `self_authorise_build_outputs` is disabled by policy.
    Disabled,
    /// Origin is `internet`, `email`, `removable`, or `fetched`.
    DisallowedOrigin(FileOrigin),
    /// Target path is outside `policy.output_locations`.
    OutsideOutputLocations,
    /// Prompt justification was blank.
    MissingJustification,
    /// Policy requires MFA for self-authorisation and it was not satisfied.
    MfaRequired,
    /// Device risk is `High`.
    HighDeviceRisk,
    /// File exceeded `policy.max_file_size_bytes`.
    FileTooLarge {
        /// Observed size in bytes.
        size: u64,
        /// Configured byte limit.
        limit: u64,
    },
    /// Reading or hashing the target failed.
    HashFailed(String),
    /// Forensic quarantine archiving failed or exceeded configured limit.
    QuarantineFailed(String),
}

impl fmt::Display for SelfAuthoriseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Disabled => f.write_str("self_authorise_build_outputs is disabled by policy"),
            Self::DisallowedOrigin(o) => {
                write!(f, "self-authorisation is never permitted for origin `{o}`")
            }
            Self::OutsideOutputLocations => {
                f.write_str("self-authorisation target is outside configured output_locations")
            }
            Self::MissingJustification => {
                f.write_str("self-authorisation requires a non-empty justification")
            }
            Self::MfaRequired => {
                f.write_str("self-authorisation requires multi-factor authentication")
            }
            Self::HighDeviceRisk => {
                f.write_str("self-authorisation is suspended while device risk is high")
            }
            Self::FileTooLarge { size, limit } => {
                write!(f, "file size {size} exceeds limit {limit}")
            }
            Self::HashFailed(msg) => write!(f, "self-authorisation hashing failed: {msg}"),
            Self::QuarantineFailed(msg) => write!(f, "forensic quarantine upload failed: {msg}"),
        }
    }
}

impl std::error::Error for SelfAuthoriseError {}

/// Successful outcome of [`EphemeralTrustRuntime::self_authorise`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SelfAuthoriseResult {
    /// Store-local entry identifier.
    pub entry_id: u64,
    /// Computed digest of the self-authorised binary.
    pub digest: PostCloseDigest,
    /// Effective retention mode recorded on the entry.
    pub remember: SelfAuthoriseRemember,
    /// Optional forensic quarantine receipt if archiving was configured.
    pub quarantine_receipt: Option<QuarantineReceipt>,
}

/// Aggregated `devtrust.created` batch per builder run (counts + first 20 hashes).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreatedRunSummary {
    /// Builder run identifier.
    pub builder_run_id: String,
    /// Root toolchain identifier.
    pub toolchain_id: String,
    /// User SID that ran the build.
    pub user_sid: String,
    /// Total number of ephemeral trust entries created/refreshed in this run.
    pub total_count: u64,
    /// First up to [`MAX_AGGREGATED_SAMPLE_HASHES`] SHA-256 digests from this run.
    pub sample_sha256s: Vec<String>,
    /// Timestamp when the batch was flushed.
    pub flushed_at: Timestamp,
}

/// Aggregated `devtrust.expired` summary.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExpiredSummary {
    /// Total expired entries swept since the last flush.
    pub total_count: u64,
    /// First up to [`MAX_AGGREGATED_SAMPLE_HASHES`] expired SHA-256 digests.
    pub sample_sha256s: Vec<String>,
    /// Timestamp when the summary was flushed.
    pub flushed_at: Timestamp,
}

/// Telemetry events emitted by [`EphemeralTrustRuntime`] (`devtrust.*`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "event_type")]
pub enum DevTrustTelemetryEvent {
    /// `devtrust.created` (aggregated per builder run).
    #[serde(rename = "devtrust.created")]
    Created(CreatedRunSummary),
    /// `devtrust.used` (every execution/image-load allow).
    #[serde(rename = "devtrust.used")]
    Used {
        /// Stable allow reason (`"ephemeral_build_trust"`).
        allow_reason: String,
        /// Executed file SHA-256.
        sha256: String,
        /// Execution path.
        path: String,
        /// Executing user SID.
        user_sid: String,
        /// Entry source (`toolchain_built` or `self_authorised`).
        source: EphemeralTrustSource,
        /// Root toolchain identifier.
        builder_root_toolchain_id: String,
        /// Process execution vs DLL/image load.
        execution_kind: ExecutionKind,
        /// Timestamp of execution.
        timestamp: Timestamp,
    },
    /// `devtrust.invalidated` (mutation or revocation).
    #[serde(rename = "devtrust.invalidated")]
    Invalidated {
        /// Why entries were invalidated or revoked.
        reason: InvalidationReason,
        /// Number of entries removed.
        affected_count: u64,
        /// Sample SHA-256 digests (up to [`MAX_AGGREGATED_SAMPLE_HASHES`]).
        sample_sha256s: Vec<String>,
        /// Additional context (e.g. admin actor, toolchain ID, or session ID).
        detail: String,
        /// Timestamp of invalidation.
        timestamp: Timestamp,
    },
    /// `devtrust.expired` (aggregated expiry summary).
    #[serde(rename = "devtrust.expired")]
    Expired(ExpiredSummary),
    /// `devtrust.self_authorised` (audit record for interactive self-authorisation).
    #[serde(rename = "devtrust.self_authorised")]
    SelfAuthorised {
        /// Developer SID.
        user_sid: String,
        /// Authorised binary SHA-256.
        sha256: String,
        /// Authorised binary path.
        path: String,
        /// Retention mode chosen.
        remember: SelfAuthoriseRemember,
        /// Developer justification.
        justification: String,
        /// Whether MFA was verified.
        mfa_verified: bool,
        /// Forensic quarantine receipt, if uploaded.
        quarantine_receipt: Option<QuarantineReceipt>,
        /// Timestamp of authorisation.
        timestamp: Timestamp,
    },
    /// Oversized build output skipped without hashing (`> max_file_size_bytes`).
    #[serde(rename = "devtrust.oversized_skipped")]
    OversizedSkipped {
        /// Path of the oversized build output.
        path: String,
        /// Observed size in bytes.
        size: u64,
        /// Configured byte limit.
        limit: u64,
        /// User SID running the builder.
        user_sid: String,
        /// Timestamp of observation.
        timestamp: Timestamp,
    },
}

/// Recommended promotion action for a frequently-trusted local build output (#168).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PromotionAction {
    /// Move the binary to the internal CI/code-signing pipeline (#166, #167).
    MoveToSigningPipeline,
    /// Create a publisher + product allow rule (available when internally signed).
    CreatePublisherProductRule,
    /// Create an expiring hash rule as a last resort.
    CreateExpiringHashRule,
}

/// One frequently-trusted local build output surfaced for promotion (#168).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PromotionCandidate {
    /// Normalised product or binary key (e.g. `"mytool.exe"` or `"Acme.Service"`).
    pub binary_key: String,
    /// Total ephemeral-trust executions recorded.
    pub total_uses: u64,
    /// Distinct SHA-256 digests observed across rebuilds.
    pub distinct_hashes: usize,
    /// Distinct developer SIDs who ran this output.
    pub distinct_developers: usize,
    /// Whether the output has been observed with a valid internal signature.
    pub internally_signed: bool,
    /// Recommended actions ordered from most to least preferred.
    pub recommended_actions: Vec<PromotionAction>,
    /// Most recent execution timestamp.
    pub last_seen_at: Timestamp,
}

#[derive(Default)]
struct PendingCreatedRun {
    toolchain_id: String,
    user_sid: String,
    total_count: u64,
    sample_sha256s: Vec<String>,
}

#[derive(Default)]
struct PendingExpired {
    total_count: u64,
    sample_sha256s: Vec<String>,
}

struct PromotionStats {
    total_uses: u64,
    hashes: BTreeSet<String>,
    developers: BTreeSet<String>,
    internally_signed: bool,
    last_seen_at: Timestamp,
}

/// Stateful endpoint runtime managing ephemeral build trust (#168).
pub struct EphemeralTrustRuntime {
    device_id: String,
    policy: EphemeralTrustPolicy,
    store: EphemeralTrustStore,
    clock: Arc<dyn Clock + Send + Sync>,
    active_dev_mode_session_id: Option<String>,
    active_toolchain_versions: BTreeMap<String, String>,
    device_risk: DeviceRiskLevel,
    quarantine_hook: Option<Arc<dyn QuarantineArchiveHook>>,
    pending_created: BTreeMap<String, PendingCreatedRun>,
    pending_expired: PendingExpired,
    telemetry: Vec<DevTrustTelemetryEvent>,
    promotion_stats: BTreeMap<String, PromotionStats>,
}

impl fmt::Debug for EphemeralTrustRuntime {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EphemeralTrustRuntime")
            .field("device_id", &self.device_id)
            .field("store", &self.store)
            .field("device_risk", &self.device_risk)
            .field(
                "active_dev_mode_session_id",
                &self.active_dev_mode_session_id,
            )
            .finish_non_exhaustive()
    }
}

impl EphemeralTrustRuntime {
    /// Creates a new [`EphemeralTrustRuntime`] bound to `device_id`, `policy`,
    /// sealed `store`, and deterministic `clock`.
    #[must_use]
    pub fn new(
        device_id: impl Into<String>,
        policy: EphemeralTrustPolicy,
        store: EphemeralTrustStore,
        clock: Arc<dyn Clock + Send + Sync>,
    ) -> Self {
        Self {
            device_id: device_id.into(),
            policy,
            store,
            clock,
            active_dev_mode_session_id: None,
            active_toolchain_versions: BTreeMap::new(),
            device_risk: DeviceRiskLevel::Low,
            quarantine_hook: None,
            pending_created: BTreeMap::new(),
            pending_expired: PendingExpired::default(),
            telemetry: Vec::new(),
            promotion_stats: BTreeMap::new(),
        }
    }

    /// Attaches an optional forensic quarantine archive hook for self-authorisation.
    #[must_use]
    pub fn with_quarantine_hook(mut self, hook: Arc<dyn QuarantineArchiveHook>) -> Self {
        self.quarantine_hook = Some(hook);
        self
    }

    /// Returns the active [`EphemeralTrustPolicy`].
    #[must_use]
    pub const fn policy(&self) -> &EphemeralTrustPolicy {
        &self.policy
    }

    /// Returns a reference to the underlying sealed [`EphemeralTrustStore`].
    #[must_use]
    pub const fn store(&self) -> &EphemeralTrustStore {
        &self.store
    }

    /// Returns a mutable reference to the underlying sealed [`EphemeralTrustStore`].
    pub const fn store_mut(&mut self) -> &mut EphemeralTrustStore {
        &mut self.store
    }

    /// Persists the sealed trust store to its backend.
    ///
    /// # Errors
    ///
    /// Returns [`EphemeralTrustStoreError`] on sealing or backend I/O failure.
    pub fn persist_store(&mut self) -> Result<(), EphemeralTrustStoreError> {
        self.store.persist()
    }

    /// Starts or updates the active developer-mode session.
    pub fn start_dev_mode_session(&mut self, session_id: impl Into<String>) {
        self.active_dev_mode_session_id = Some(session_id.into());
    }

    /// Ends the active developer-mode session and immediately revokes all entries
    /// bound to that session (or any dev-mode session when `requires_dev_mode` is set).
    pub fn end_dev_mode_session(&mut self) -> usize {
        let ended = self.active_dev_mode_session_id.take();
        let removed = self.store.remove_matching(|s| {
            if self.policy.requires_dev_mode {
                return true;
            }
            match (&ended, &s.entry.dev_mode_session_id) {
                (Some(ended_id), Some(entry_id)) => ended_id == entry_id,
                _ => false,
            }
        });
        let count = removed.len();
        if count > 0 {
            self.emit_invalidation(
                InvalidationReason::DevModeEnded,
                &removed,
                ended.unwrap_or_else(|| "dev_mode_ended".to_owned()),
            );
        }
        count
    }

    /// Registers an active toolchain version without revoking existing entries.
    pub fn register_toolchain_version(
        &mut self,
        toolchain_id: impl Into<String>,
        version: impl Into<String>,
    ) {
        self.active_toolchain_versions
            .insert(toolchain_id.into(), version.into());
    }

    /// Bumps `toolchain_id` to `new_version`, revoking all entries created under
    /// any previous version of that toolchain.
    pub fn on_toolchain_version_bumped(
        &mut self,
        toolchain_id: &str,
        new_version: impl Into<String>,
    ) -> usize {
        let new_ver = new_version.into();
        self.active_toolchain_versions
            .insert(toolchain_id.to_owned(), new_ver.clone());
        let removed = self.store.remove_matching(|s| {
            s.entry.source == EphemeralTrustSource::ToolchainBuilt
                && s.entry.builder_root_toolchain_id == toolchain_id
                && s.entry.toolchain_version != new_ver
        });
        let count = removed.len();
        if count > 0 {
            self.emit_invalidation(
                InvalidationReason::ToolchainVersionChanged,
                &removed,
                format!("{toolchain_id} -> {new_ver}"),
            );
        }
        count
    }

    /// Updates the current endpoint [`DeviceRiskLevel`]. Escalating to
    /// [`DeviceRiskLevel::High`] immediately revokes all ephemeral trust entries.
    pub fn on_device_risk_changed(&mut self, risk: DeviceRiskLevel) -> usize {
        self.device_risk = risk;
        if risk != DeviceRiskLevel::High {
            return 0;
        }
        let removed = self.store.remove_matching(|_| true);
        let count = removed.len();
        if count > 0 {
            self.emit_invalidation(
                InvalidationReason::HighDeviceRisk,
                &removed,
                "device_risk=high".to_owned(),
            );
        }
        count
    }

    /// Executes an administrative purge (`pal devtrust purge ...`).
    pub fn admin_purge(&mut self, filter: &AdminPurgeFilter, admin_actor: &str) -> usize {
        let removed = match filter {
            AdminPurgeFilter::User(sid) => self
                .store
                .remove_matching(|s| s.entry.user_sid.eq_ignore_ascii_case(sid)),
            AdminPurgeFilter::Toolchain(tc) => self
                .store
                .remove_matching(|s| s.entry.builder_root_toolchain_id == *tc),
            AdminPurgeFilter::All => self.store.remove_matching(|_| true),
        };
        let count = removed.len();
        if count > 0 {
            self.emit_invalidation(
                InvalidationReason::AdminPurge,
                &removed,
                format!("actor={admin_actor}"),
            );
        }
        count
    }

    /// Handles a post-close file write notification from a builder process.
    pub fn on_builder_file_closed(
        &mut self,
        event: BuilderFileClosedEvent,
    ) -> TrustCreationOutcome {
        if !event.trust_mode.grants_ephemeral_trust() {
            return TrustCreationOutcome::IgnoredToolchainMode;
        }
        if !self.policy.matches_output_type(&event.path) {
            return TrustCreationOutcome::IgnoredOutputType;
        }
        if !is_path_in_output_locations(&event.path, &self.policy.output_locations) {
            return TrustCreationOutcome::OutsideOutputLocations;
        }
        if event.origin.is_blocked_for_ephemeral_trust() {
            return TrustCreationOutcome::BlockedOrigin(event.origin);
        }
        if self.device_risk == DeviceRiskLevel::High {
            return TrustCreationOutcome::HighDeviceRisk;
        }
        if self.policy.requires_dev_mode && self.active_dev_mode_session_id.is_none() {
            return TrustCreationOutcome::DevModeRequired;
        }

        let now = self.now();
        let digest = match self.compute_post_close_digest(&event.content) {
            Ok(d) => d,
            Err(EphemeralTrustStoreError::FileTooLarge { size, limit }) => {
                self.telemetry
                    .push(DevTrustTelemetryEvent::OversizedSkipped {
                        path: event.path,
                        size,
                        limit,
                        user_sid: event.user_sid,
                        timestamp: now,
                    });
                return TrustCreationOutcome::Oversized { size, limit };
            }
            Err(e) => return TrustCreationOutcome::HashError(e.to_string()),
        };

        self.active_toolchain_versions
            .entry(event.builder_root_toolchain_id.clone())
            .or_insert_with(|| event.toolchain_version.clone());

        let (expires_at, max_expires_at) = self.policy.compute_expiry(now);
        let entry = EphemeralTrustEntry {
            sha256: digest.sha256.clone(),
            authenticode_sha256: digest.authenticode_sha256.clone(),
            file_id: event.file_id,
            path: event.path,
            size: digest.size,
            builder_process: event.builder_process,
            builder_root_toolchain_id: event.builder_root_toolchain_id.clone(),
            toolchain_version: event.toolchain_version,
            depth: event.depth,
            user_sid: event.user_sid.clone(),
            device_id: self.device_id.clone(),
            created_at: now,
            expires_at,
            max_expires_at,
            dev_mode_session_id: self.active_dev_mode_session_id.clone(),
            source: EphemeralTrustSource::ToolchainBuilt,
        };

        let outcome = match self.store.upsert_entry(
            entry,
            now,
            self.policy.max_entries_per_user,
            self.policy.max_file_size_bytes,
            None,
        ) {
            Ok(o) => o,
            Err(EphemeralTrustStoreError::FileTooLarge { size, limit }) => {
                return TrustCreationOutcome::Oversized { size, limit };
            }
            Err(e) => return TrustCreationOutcome::HashError(e.to_string()),
        };

        let (entry_id, refreshed, evicted_expired) = match outcome {
            UpsertOutcome::Inserted {
                entry_id,
                evicted_expired,
                ..
            } => (entry_id, false, evicted_expired),
            UpsertOutcome::Refreshed {
                entry_id,
                evicted_expired,
                ..
            } => (entry_id, true, evicted_expired),
        };

        if evicted_expired > 0 {
            self.pending_expired.total_count = self
                .pending_expired
                .total_count
                .saturating_add(u64::try_from(evicted_expired).unwrap_or(u64::MAX));
        }

        let run = self
            .pending_created
            .entry(event.builder_run_id)
            .or_insert_with(|| PendingCreatedRun {
                toolchain_id: event.builder_root_toolchain_id,
                user_sid: event.user_sid,
                total_count: 0,
                sample_sha256s: Vec::new(),
            });
        run.total_count = run.total_count.saturating_add(1);
        if run.sample_sha256s.len() < MAX_AGGREGATED_SAMPLE_HASHES {
            run.sample_sha256s.push(digest.sha256.clone());
        }

        TrustCreationOutcome::Created {
            entry_id,
            digest,
            tagged_origin: FileOrigin::Built,
            refreshed,
        }
    }

    /// Evaluates execution or DLL image load against the local ephemeral trust store.
    ///
    /// Re-hashes the target file on execute, immediately invalidates any stale
    /// entry whose `file_id` underwent byte mutation, applies sliding TTL extension
    /// when configured, consumes single-run self-authorisations, emits
    /// `devtrust.used`, and tracks frequently-trusted promotion candidates.
    pub fn evaluate_execution(&mut self, req: &ExecutionCheckRequest) -> ExecutionCheckResult {
        let now = self.now();
        let Ok(digest) = self.compute_post_close_digest(&req.content) else {
            return ExecutionCheckResult {
                decision: EphemeralTrustDecision::Deny {
                    reason: EphemeralTrustDenyReason::NoMatchingEntry,
                },
                observed_digest: None,
                mutated_entry_invalidated: false,
            };
        };

        // Detect unobserved byte mutation on a known file_id immediately.
        let mut mutated_entry_invalidated = false;
        if let Some(fid) = req.file_id
            && let Some(existing) = self.store.get_by_file_id(fid)
            && !existing.entry.sha256.eq_ignore_ascii_case(&digest.sha256)
            && let Some(removed) = self.store.remove_by_file_id(fid)
        {
            mutated_entry_invalidated = true;
            self.emit_invalidation(
                InvalidationReason::ByteMutation,
                &[removed],
                format!("observed_sha256={}", digest.sha256),
            );
        }

        let stored_candidates = self
            .store
            .lookup_candidates(&digest.sha256, digest.authenticode_sha256.as_deref());
        let policy_candidates: Vec<EphemeralTrustEntry> =
            stored_candidates.iter().map(|s| s.entry.clone()).collect();

        let eval_req = EphemeralTrustRequest {
            sha256: digest.sha256.clone(),
            authenticode_sha256: digest.authenticode_sha256.clone(),
            path: req.path.clone(),
            user_sid: req.user_sid.clone(),
            device_id: self.device_id.clone(),
            now,
            origin: req.origin,
            active_dev_mode_session_id: self.active_dev_mode_session_id.clone(),
            active_toolchain_versions: self.active_toolchain_versions.clone(),
            execution_kind: req.execution_kind,
        };

        let decision = evaluate_ephemeral_trust(&self.policy, &eval_req, &policy_candidates);

        match &decision {
            EphemeralTrustDecision::Allow {
                matched_index,
                source,
                builder_root_toolchain_id,
                sliding_new_expires_at,
                ..
            } => {
                if let Some(matched) = stored_candidates.get(*matched_index) {
                    if matched.self_auth_remember == Some(SelfAuthoriseRemember::ThisRun) {
                        self.store.remove_by_id(matched.id);
                    } else {
                        self.store
                            .record_use(matched.id, now, *sliding_new_expires_at);
                    }
                }
                self.telemetry.push(DevTrustTelemetryEvent::Used {
                    allow_reason: ALLOW_REASON_EPHEMERAL_BUILD_TRUST.to_owned(),
                    sha256: digest.sha256.clone(),
                    path: req.path.clone(),
                    user_sid: req.user_sid.clone(),
                    source: *source,
                    builder_root_toolchain_id: builder_root_toolchain_id.clone(),
                    execution_kind: req.execution_kind,
                    timestamp: now,
                });
                self.record_promotion_use(
                    req.product_name.as_deref(),
                    &req.path,
                    &digest.sha256,
                    &req.user_sid,
                    req.internally_signed,
                    now,
                );
            }
            EphemeralTrustDecision::Deny {
                reason: EphemeralTrustDenyReason::Expired,
            } => {
                // Lazily sweep expired candidates and aggregate into devtrust.expired.
                for cand in &stored_candidates {
                    if cand.entry.is_expired_at(now)
                        && let Some(removed) = self.store.remove_by_id(cand.id)
                    {
                        self.record_expired_entry(&removed.entry.sha256);
                    }
                }
            }
            EphemeralTrustDecision::Deny { .. } => {}
        }

        ExecutionCheckResult {
            decision,
            observed_digest: Some(digest),
            mutated_entry_invalidated,
        }
    }

    /// Invalidates ephemeral trust when a non-builder modifies a file after close.
    pub fn on_file_write_after_close(
        &mut self,
        file_id: FileId,
        writer_is_approved_builder: bool,
    ) -> bool {
        if writer_is_approved_builder {
            return false;
        }
        let Some(removed) = self.store.remove_by_file_id(file_id) else {
            return false;
        };
        self.emit_invalidation(
            InvalidationReason::WriteAfterClose,
            &[removed],
            format!("file_id={}:{}", file_id.volume, file_id.id),
        );
        true
    }

    /// Invalidates ephemeral trust when a non-builder renames another file over a trusted target.
    pub fn on_file_rename_over(
        &mut self,
        target_file_id: Option<FileId>,
        target_path: &str,
        actor_is_approved_builder: bool,
    ) -> usize {
        if actor_is_approved_builder {
            return 0;
        }
        let mut removed = Vec::new();
        if let Some(fid) = target_file_id
            && let Some(r) = self.store.remove_by_file_id(fid)
        {
            removed.push(r);
        }
        removed.extend(self.store.remove_by_path(target_path));
        let count = removed.len();
        if count > 0 {
            self.emit_invalidation(
                InvalidationReason::RenameOver,
                &removed,
                format!("target={target_path}"),
            );
        }
        count
    }

    /// Processes an interactive developer self-authorisation workflow (#168).
    ///
    /// # Errors
    ///
    /// Returns [`SelfAuthoriseError`] if self-authorisation is disabled, the
    /// origin is external (`internet`, `email`, `removable`, `fetched`), the
    /// path is outside `output_locations`, justification/MFA requirements fail,
    /// device risk is `High`, or forensic quarantine archiving fails.
    pub fn self_authorise(
        &mut self,
        req: &SelfAuthoriseRequest,
    ) -> Result<SelfAuthoriseResult, SelfAuthoriseError> {
        if !self.policy.self_authorise_build_outputs {
            return Err(SelfAuthoriseError::Disabled);
        }
        if req.origin.is_blocked_for_ephemeral_trust() {
            return Err(SelfAuthoriseError::DisallowedOrigin(req.origin));
        }
        if !is_path_in_output_locations(&req.path, &self.policy.output_locations) {
            return Err(SelfAuthoriseError::OutsideOutputLocations);
        }
        if req.justification.trim().is_empty() {
            return Err(SelfAuthoriseError::MissingJustification);
        }
        if self.policy.self_authorise_require_mfa && !req.mfa_verified {
            return Err(SelfAuthoriseError::MfaRequired);
        }
        if self.device_risk == DeviceRiskLevel::High {
            return Err(SelfAuthoriseError::HighDeviceRisk);
        }

        let digest = match self.compute_post_close_digest(&req.content) {
            Ok(d) => d,
            Err(EphemeralTrustStoreError::FileTooLarge { size, limit }) => {
                return Err(SelfAuthoriseError::FileTooLarge { size, limit });
            }
            Err(e) => return Err(SelfAuthoriseError::HashFailed(e.to_string())),
        };

        // Optional forensic quarantine upload before minting trust.
        let quarantine_receipt = if let Some(hook) = &self.quarantine_hook {
            if let Some(max_q) = self.policy.self_authorise_quarantine_max_bytes
                && digest.size > max_q
            {
                return Err(SelfAuthoriseError::QuarantineFailed(format!(
                    "binary size {} exceeds quarantine archive limit {max_q}",
                    digest.size
                )));
            }
            let bytes = match &req.content {
                FileContentInput::Bytes(b) => b.clone(),
                FileContentInput::DiskPath(p) => std::fs::read(p)
                    .map_err(|e| SelfAuthoriseError::QuarantineFailed(e.to_string()))?,
            };
            let receipt = hook
                .archive(&QuarantineUploadRequest {
                    sha256: digest.sha256.clone(),
                    path: req.path.clone(),
                    user_sid: req.user_sid.clone(),
                    justification: req.justification.clone(),
                    bytes,
                })
                .map_err(SelfAuthoriseError::QuarantineFailed)?;
            Some(receipt)
        } else {
            None
        };

        let now = self.now();
        let (expires_at, max_expires_at) = match req.remember {
            SelfAuthoriseRemember::ThisRun => {
                let short = Timestamp(now.0.saturating_add(SECONDS_PER_HOUR));
                (short, short)
            }
            SelfAuthoriseRemember::Session | SelfAuthoriseRemember::Ttl => {
                self.policy.compute_expiry(now)
            }
        };
        let dev_mode_session_id = match req.remember {
            SelfAuthoriseRemember::Session => req
                .session_id
                .clone()
                .or_else(|| self.active_dev_mode_session_id.clone()),
            SelfAuthoriseRemember::ThisRun | SelfAuthoriseRemember::Ttl => {
                if self.policy.requires_dev_mode {
                    self.active_dev_mode_session_id.clone()
                } else {
                    None
                }
            }
        };

        let entry = EphemeralTrustEntry {
            sha256: digest.sha256.clone(),
            authenticode_sha256: digest.authenticode_sha256.clone(),
            file_id: req.file_id,
            path: req.path.clone(),
            size: digest.size,
            builder_process: BuilderProcess {
                identity: "self_authorised".to_owned(),
                sha256: String::new(),
                signer: None,
            },
            builder_root_toolchain_id: "self_authorised".to_owned(),
            toolchain_version: "self".to_owned(),
            depth: 0,
            user_sid: req.user_sid.clone(),
            device_id: self.device_id.clone(),
            created_at: now,
            expires_at,
            max_expires_at,
            dev_mode_session_id,
            source: EphemeralTrustSource::SelfAuthorised,
        };

        let outcome = self
            .store
            .upsert_entry(
                entry,
                now,
                self.policy.max_entries_per_user,
                self.policy.max_file_size_bytes,
                Some(req.remember),
            )
            .map_err(|e| SelfAuthoriseError::HashFailed(e.to_string()))?;

        let entry_id = match outcome {
            UpsertOutcome::Inserted { entry_id, .. }
            | UpsertOutcome::Refreshed { entry_id, .. } => entry_id,
        };

        self.telemetry.push(DevTrustTelemetryEvent::SelfAuthorised {
            user_sid: req.user_sid.clone(),
            sha256: digest.sha256.clone(),
            path: req.path.clone(),
            remember: req.remember,
            justification: req.justification.clone(),
            mfa_verified: req.mfa_verified,
            quarantine_receipt: quarantine_receipt.clone(),
            timestamp: now,
        });

        Ok(SelfAuthoriseResult {
            entry_id,
            digest,
            remember: req.remember,
            quarantine_receipt,
        })
    }

    /// Sweeps all expired entries from the store and aggregates them into `devtrust.expired`.
    pub fn sweep_expired(&mut self) -> usize {
        let now = self.now();
        let expired = self.store.sweep_expired(now);
        let count = expired.len();
        for item in expired {
            self.record_expired_entry(&item.entry.sha256);
        }
        count
    }

    /// Flushes all pending aggregated `devtrust.created` and `devtrust.expired`
    /// batches and drains the telemetry event queue.
    pub fn drain_telemetry(&mut self) -> Vec<DevTrustTelemetryEvent> {
        let now = self.now();
        let pending_created = std::mem::take(&mut self.pending_created);
        for (builder_run_id, run) in pending_created {
            self.telemetry
                .push(DevTrustTelemetryEvent::Created(CreatedRunSummary {
                    builder_run_id,
                    toolchain_id: run.toolchain_id,
                    user_sid: run.user_sid,
                    total_count: run.total_count,
                    sample_sha256s: run.sample_sha256s,
                    flushed_at: now,
                }));
        }
        if self.pending_expired.total_count > 0 {
            let expired = std::mem::take(&mut self.pending_expired);
            self.telemetry
                .push(DevTrustTelemetryEvent::Expired(ExpiredSummary {
                    total_count: expired.total_count,
                    sample_sha256s: expired.sample_sha256s,
                    flushed_at: now,
                }));
        }
        std::mem::take(&mut self.telemetry)
    }

    /// Returns binaries trusted ephemerally more than `min_uses` times OR by
    /// more than `min_developers` distinct developers, sorted by highest usage.
    #[must_use]
    pub fn promotion_candidates(
        &self,
        min_uses: u64,
        min_developers: usize,
    ) -> Vec<PromotionCandidate> {
        let mut out: Vec<PromotionCandidate> = self
            .promotion_stats
            .iter()
            .filter(|(_, s)| s.total_uses > min_uses || s.developers.len() > min_developers)
            .map(|(binary_key, s)| {
                let mut actions = vec![PromotionAction::MoveToSigningPipeline];
                if s.internally_signed {
                    actions.push(PromotionAction::CreatePublisherProductRule);
                }
                actions.push(PromotionAction::CreateExpiringHashRule);
                PromotionCandidate {
                    binary_key: binary_key.clone(),
                    total_uses: s.total_uses,
                    distinct_hashes: s.hashes.len(),
                    distinct_developers: s.developers.len(),
                    internally_signed: s.internally_signed,
                    recommended_actions: actions,
                    last_seen_at: s.last_seen_at,
                }
            })
            .collect();
        out.sort_by(|a, b| {
            b.total_uses
                .cmp(&a.total_uses)
                .then_with(|| a.binary_key.cmp(&b.binary_key))
        });
        out
    }

    fn now(&self) -> Timestamp {
        Timestamp(self.clock.now_utc().unix_secs())
    }

    fn compute_post_close_digest(
        &self,
        content: &FileContentInput,
    ) -> Result<PostCloseDigest, EphemeralTrustStoreError> {
        match content {
            FileContentInput::DiskPath(p) => {
                hash_file_post_close(p, self.policy.max_file_size_bytes)
            }
            FileContentInput::Bytes(b) => hash_bytes_post_close(b, self.policy.max_file_size_bytes),
        }
    }

    fn emit_invalidation(
        &mut self,
        reason: InvalidationReason,
        removed: &[super::store::StoredEntry],
        detail: String,
    ) {
        let now = self.now();
        let sample_sha256s: Vec<String> = removed
            .iter()
            .take(MAX_AGGREGATED_SAMPLE_HASHES)
            .map(|s| s.entry.sha256.clone())
            .collect();
        self.telemetry.push(DevTrustTelemetryEvent::Invalidated {
            reason,
            affected_count: u64::try_from(removed.len()).unwrap_or(u64::MAX),
            sample_sha256s,
            detail,
            timestamp: now,
        });
    }

    fn record_expired_entry(&mut self, sha256: &str) {
        self.pending_expired.total_count = self.pending_expired.total_count.saturating_add(1);
        if self.pending_expired.sample_sha256s.len() < MAX_AGGREGATED_SAMPLE_HASHES {
            self.pending_expired.sample_sha256s.push(sha256.to_owned());
        }
    }

    fn record_promotion_use(
        &mut self,
        product_name: Option<&str>,
        path: &str,
        sha256: &str,
        user_sid: &str,
        internally_signed: bool,
        now: Timestamp,
    ) {
        let key = product_name
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map_or_else(|| basename_key(path), str::to_ascii_lowercase);
        let entry = self
            .promotion_stats
            .entry(key)
            .or_insert_with(|| PromotionStats {
                total_uses: 0,
                hashes: BTreeSet::new(),
                developers: BTreeSet::new(),
                internally_signed: false,
                last_seen_at: now,
            });
        entry.total_uses = entry.total_uses.saturating_add(1);
        entry.hashes.insert(sha256.to_owned());
        entry.developers.insert(user_sid.to_ascii_lowercase());
        entry.internally_signed |= internally_signed;
        entry.last_seen_at = now;
    }
}

fn basename_key(path: &str) -> String {
    path.trim()
        .rsplit(['\\', '/'])
        .next()
        .unwrap_or(path)
        .to_ascii_lowercase()
}
