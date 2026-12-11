//! Protected local agent store for offline elevation challenge/response (#159).
//!
//! # Security properties
//!
//! - **Sealed agent store, NEVER NTFS extended attributes (EAs)**: valid
//!   multi-use authorisations (`session` and `until`) are persisted in the
//!   agent's sealed local store encrypted through [`Protector`] (machine-scope
//!   DPAPI on Windows, [`crate::policy_cache::MemoryProtector`] in portable
//!   tests), explicitly NOT in file extended attributes. NTFS EAs can be copied
//!   with the file and are user-visible; the sealed store is SYSTEM-only and
//!   bound to file identity + exact SHA-256 hash. If the file hash changes,
//!   the authorisation is immediately void.
//! - **Challenge persistence across cancel**: cancelling the prompt retains the
//!   active challenge for `challenge_ttl_secs` (default 30 minutes) so the user
//!   can call the helpdesk and retry without regenerating a new challenge.
//! - **Strict lockout enforcement**: `max_attempts` (default 3) failed attempts
//!   trigger a `lockout_minutes` (default 60 minutes) lockout per
//!   `(user_sid, target_sha256)` and emit [`ElevationCrEvent::LockoutTriggered`].
//!   During lockout, **even a valid response code is rejected**.
//! - **Single-use replay protection**: Mode S nonces are kept for
//!   `challenge_ttl + max_period`; Mode L/P/T `jti` values are recorded on use
//!   (blocking replay of `once` codes).
//! - **Clock-rollback protection**: tracks both the monotonic clock and last
//!   known server time + persisted UTC high-water floor. Rolling the wall clock
//!   backward NEVER extends an `until` authorisation, NEVER revives an expired
//!   challenge, and NEVER shortens a lockout.
//! - **Reconnect upload queue**: every offline authorisation redemption and
//!   persisted-grant use is recorded in the sealed upload queue for server
//!   reconciliation on reconnect (#162).

use std::collections::BTreeMap;
use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use palisade_core::elevation_cr::{
    AttemptLimit, AuthorisationPeriod, ChildrenPolicy, ElevationAction, ElevationCrError,
    ElevationCrMode, ElevationCrPolicy, ElevationProfileId, ModeSChallenge, ModeSContext,
    ModeSExpectedPeriod, ModeSPeriodSpec, ModeSResponse, SignedAuthorisationClaims,
    SignedAuthorisationEnvelope,
};
use palisade_core::platform::{MonotonicTime, UtcTime};
use palisade_proto::approvals::elevation_cr_crypto as prim;
use serde::{Deserialize, Serialize};

use crate::policy_cache::Protector;

use super::crypto::{
    CrCryptoError, DeviceCrKeyRing, PinnedSigningKeySet, VerificationContext,
    generate_mode_s_challenge, verify_mode_s_response, verify_signed_authorisation,
};

/// Domain-separated [`Protector`] purpose binding the sealed offline elevation
/// store blobs.
pub const ELEVATION_CR_STORE_PURPOSE: &[u8] = b"palisade-elevation-cr-store-v1";

/// Persistence backend for the sealed offline elevation C/R store bytes.
///
/// Backends store ONLY already-sealed bytes produced by [`Protector::protect`];
/// plaintext state is never written to disk or to NTFS extended attributes.
pub trait ElevationCrStoreBackend: Send + Sync {
    /// Loads the latest sealed blob, or `Ok(None)` if not yet initialized.
    ///
    /// # Errors
    ///
    /// Returns an error description if reading fails.
    fn load_sealed(&self) -> Result<Option<Vec<u8>>, String>;

    /// Durably writes `sealed` bytes atomically.
    ///
    /// # Errors
    ///
    /// Returns an error description if persistence fails.
    fn save_sealed(&mut self, sealed: &[u8]) -> Result<(), String>;
}

/// In-memory sealed backend for unit tests and simulations.
#[derive(Clone, Debug, Default)]
pub struct InMemorySealedBackend {
    blob: Option<Vec<u8>>,
    fail_next_save: bool,
}

impl InMemorySealedBackend {
    /// Returns the raw sealed bytes currently persisted (to verify encryption
    /// at rest in tests).
    #[must_use]
    pub fn raw_sealed_bytes(&self) -> Option<&[u8]> {
        self.blob.as_deref()
    }

    /// Forces the next [`ElevationCrStoreBackend::save_sealed`] call to fail.
    pub const fn fail_next_save(&mut self) {
        self.fail_next_save = true;
    }
}

impl ElevationCrStoreBackend for InMemorySealedBackend {
    fn load_sealed(&self) -> Result<Option<Vec<u8>>, String> {
        Ok(self.blob.clone())
    }

    fn save_sealed(&mut self, sealed: &[u8]) -> Result<(), String> {
        if self.fail_next_save {
            self.fail_next_save = false;
            return Err("simulated sealed store persistence failure".to_owned());
        }
        self.blob = Some(sealed.to_vec());
        Ok(())
    }
}

/// File-backed sealed store inside the agent's protected SYSTEM-only data
/// directory (never in file NTFS extended attributes).
#[derive(Clone, Debug)]
pub struct FileSealedBackend {
    path: PathBuf,
}

impl FileSealedBackend {
    /// Creates a file backend pointing to `path` inside the agent's protected
    /// data directory.
    #[must_use]
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }

    /// Returns the store file path.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl ElevationCrStoreBackend for FileSealedBackend {
    fn load_sealed(&self) -> Result<Option<Vec<u8>>, String> {
        match fs::read(&self.path) {
            Ok(bytes) => Ok(Some(bytes)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(format!("read sealed elevation C/R store failed: {e}")),
        }
    }

    fn save_sealed(&mut self, sealed: &[u8]) -> Result<(), String> {
        if let Some(parent) = self.path.parent() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("create sealed store directory failed: {e}"))?;
        }
        let tmp = self.path.with_extension("sealed.tmp");
        fs::write(&tmp, sealed).map_err(|e| format!("write temp sealed store failed: {e}"))?;
        fs::rename(&tmp, &self.path)
            .map_err(|e| format!("atomic rename sealed store failed: {e}"))?;
        Ok(())
    }
}

/// Active pending challenge preserved across prompt cancel/retry (#159).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingChallengeRecord {
    /// Target user SID.
    pub user_sid: String,
    /// Lowercase hex SHA-256 of the target file.
    pub target_sha256_hex: String,
    /// 8-digit Mode S challenge (`DDDDDDDD`).
    pub mode_s_digits: String,
    /// 128-bit Mode L/T request nonce (hex).
    pub request_nonce_hex: String,
    /// Profile requested when the challenge was created.
    pub profile_id: ElevationProfileId,
    /// Creation wall-clock timestamp (Unix seconds UTC).
    pub created_utc_secs: i64,
    /// Creation monotonic timestamp (microseconds; `None` if restored across reboot).
    #[serde(skip)]
    pub created_mono_micros: Option<u64>,
    /// Hard expiry wall-clock timestamp (`created_utc_secs + challenge_ttl_secs`).
    pub expires_utc_secs: i64,
    /// Hard expiry monotonic timestamp (microseconds; `None` if restored across reboot).
    #[serde(skip)]
    pub expires_mono_micros: Option<u64>,
    /// Number of times the user cancelled and kept this challenge.
    pub cancel_count: u32,
}

impl PendingChallengeRecord {
    /// Parses the stored Mode S challenge.
    ///
    /// # Errors
    ///
    /// Returns [`ElevationCrError::Malformed`] if corrupt.
    pub fn mode_s_challenge(&self) -> Result<ModeSChallenge, ElevationCrError> {
        ModeSChallenge::parse(&self.mode_s_digits)
    }

    /// Parses the stored 16-byte Mode L/T request nonce.
    ///
    /// # Errors
    ///
    /// Returns [`ElevationCrError::Malformed`] if corrupt.
    pub fn request_nonce(&self) -> Result<[u8; 16], ElevationCrError> {
        decode_hex_array::<16>(&self.request_nonce_hex)
            .ok_or(ElevationCrError::Malformed("corrupt request_nonce_hex"))
    }
}

/// Per-`(user_sid, target_sha256)` failure and lockout record (#159).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LockoutRecord {
    /// Consecutive failed verification attempts.
    pub failed_attempts: u32,
    /// Persisted lockout expiry in Unix seconds UTC (survives restart).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub locked_until_utc_secs: Option<i64>,
    /// Monotonic lockout expiry in microseconds (in-process rollback immunity).
    #[serde(skip)]
    pub locked_until_mono_micros: Option<u64>,
}

/// Persisted multi-use offline authorisation stored in the agent's sealed local
/// store (NEVER in NTFS extended attributes, #159).
///
/// Keyed to file identity (`file_identity`) and exact SHA-256 digest
/// (`target_sha256_hex`). If the file hash changes, the authorisation is void.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PersistedAuthorisation {
    /// Unique local grant identifier.
    pub auth_id: String,
    /// Mode that issued this authorisation.
    pub mode: ElevationCrMode,
    /// Optional 16-byte `jti` hex (present for Mode L / P / T).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jti_hex: Option<String>,
    /// Bound user SID (`None` only for Mode P "any user on device").
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_sid: Option<String>,
    /// File identity (canonical path or package identifier; `None` for Mode P
    /// wildcard "any app").
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file_identity: Option<String>,
    /// Exact lowercase SHA-256 hex of the authorised file (`None` only for
    /// break-glass Mode P "any app"). Any hash change voids the grant.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_sha256_hex: Option<String>,
    /// Granted token profile.
    pub profile_id: ElevationProfileId,
    /// Granted action (`run` or `elevate`).
    pub action: ElevationAction,
    /// Child-process inheritance policy.
    pub children: ChildrenPolicy,
    /// Original authorisation period.
    pub period: AuthorisationPeriod,
    /// Logon session ID bound to `Session` authorisations.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
    /// Issuance timestamp (Unix seconds UTC).
    pub issued_at_utc_secs: i64,
    /// Hard UTC expiry for time-bounded grants (`Until` / `HelpdeskDefined`
    /// timed / `not_after`), enforced against the monotonic-protected clock.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at_utc_secs: Option<i64>,
    /// Monotonic hard deadline (microseconds) computed on redemption so
    /// wall-clock rollback can never extend an `until` authorisation.
    #[serde(skip)]
    pub expires_at_mono_micros: Option<u64>,
    /// Admin/helpdesk generator identity for audit reconciliation.
    pub issuer_id: String,
    /// Whether subsequent prompts should be suppressed once authorised.
    pub suppress_messages: bool,
}

/// Offline elevation audit record queued for server upload and reconciliation
/// upon reconnect (#159, #162).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OfflineElevationRecord {
    /// Unique record ID for idempotent upload/acknowledgement.
    pub record_id: String,
    /// Device identifier.
    pub device_id: String,
    /// User SID that redeemed or used the authorisation.
    pub user_sid: String,
    /// Lowercase hex SHA-256 of the executed file.
    pub target_sha256_hex: String,
    /// Canonical file identity/path executed.
    pub target_path: String,
    /// Protocol mode (`mode_s`, `mode_l`, `mode_p`, `mode_t`).
    pub mode: ElevationCrMode,
    /// Granted token profile.
    pub profile_id: ElevationProfileId,
    /// Granted action (`run` or `elevate`).
    pub action: ElevationAction,
    /// Child-process inheritance policy.
    pub children: ChildrenPolicy,
    /// Authorisation period.
    pub period: AuthorisationPeriod,
    /// Optional `jti` hex (for Mode L/P/T correlation with server log).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jti_hex: Option<String>,
    /// Optional Mode S 8-digit challenge (for Mode S correlation with server log).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub challenge_code: Option<String>,
    /// Generator/helpdesk identity (`None` for Mode S until server reconciles
    /// by challenge code; populated directly from signed claims for Mode L/P/T).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub issuer_id: Option<String>,
    /// Issuance timestamp (Unix seconds UTC).
    pub issued_at_utc_secs: i64,
    /// Effective UTC timestamp when the elevation was used on the endpoint.
    pub used_at_utc_secs: i64,
    /// `true` if this execution reused a persisted multi-use authorisation from
    /// the sealed store rather than a fresh code entry.
    pub reused_persisted_grant: bool,
}

/// Monotonic + server-time rollback detector persisted in the sealed store (#159).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClockRollbackGuard {
    /// Highest trusted UTC timestamp ever observed (Unix seconds).
    pub high_water_utc_secs: i64,
    /// Last server-authoritative UTC timestamp observed on check-in.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_known_server_utc_secs: Option<i64>,
    /// In-process monotonic reading at the last server-time sync.
    #[serde(skip)]
    pub server_sync_mono_micros: Option<u64>,
    /// In-process monotonic anchor paired with `anchor_utc_secs`.
    #[serde(skip)]
    pub anchor_mono_micros: Option<u64>,
    /// Effective UTC seconds at `anchor_mono_micros`.
    #[serde(skip)]
    pub anchor_utc_secs: Option<i64>,
}

impl ClockRollbackGuard {
    /// Records an authoritative server UTC timestamp observed on check-in.
    pub fn record_server_time(&mut self, server_utc: UtcTime, now_mono: MonotonicTime) {
        let secs = server_utc.unix_secs();
        self.last_known_server_utc_secs = Some(secs);
        self.server_sync_mono_micros = Some(now_mono.0);
        if secs > self.high_water_utc_secs {
            self.high_water_utc_secs = secs;
        }
        self.anchor_mono_micros = Some(now_mono.0);
        self.anchor_utc_secs = Some(self.high_water_utc_secs);
    }

    /// Computes the rollback-resistant effective UTC timestamp (seconds) from
    /// `(now_mono, now_utc)` and returns `(effective_utc_secs, rollback_detected)`.
    ///
    /// Rolling the OS wall clock backward can never decrease the returned
    /// effective timestamp below either:
    /// 1. the persisted `high_water_utc_secs`,
    /// 2. `anchor_utc + monotonic_elapsed`, or
    /// 3. `last_known_server_utc + monotonic_elapsed_since_sync`.
    pub fn observe(
        &mut self,
        now_mono: MonotonicTime,
        now_utc: UtcTime,
        clock_skew_secs: i64,
    ) -> (i64, bool) {
        let wall = now_utc.unix_secs();
        let mut floor = self.high_water_utc_secs;

        if let (Some(anchor_mono), Some(anchor_utc)) =
            (self.anchor_mono_micros, self.anchor_utc_secs)
        {
            let elapsed_secs =
                i64::try_from(now_mono.0.saturating_sub(anchor_mono) / 1_000_000).unwrap_or(0);
            floor = floor.max(anchor_utc.saturating_add(elapsed_secs));
        }

        if let (Some(srv_utc), Some(srv_mono)) = (
            self.last_known_server_utc_secs,
            self.server_sync_mono_micros,
        ) {
            let elapsed_secs =
                i64::try_from(now_mono.0.saturating_sub(srv_mono) / 1_000_000).unwrap_or(0);
            floor = floor.max(srv_utc.saturating_add(elapsed_secs));
        }

        let skew = clock_skew_secs.max(0);
        let rollback_detected = floor > 0 && wall.saturating_add(skew) < floor;
        let effective = wall.max(floor);

        self.high_water_utc_secs = self.high_water_utc_secs.max(effective);
        if self.anchor_mono_micros.is_none() || effective > self.anchor_utc_secs.unwrap_or(i64::MIN)
        {
            self.anchor_mono_micros = Some(now_mono.0);
            self.anchor_utc_secs = Some(effective);
        }

        (effective, rollback_detected)
    }
}

/// Telemetry and security audit events emitted by [`ElevationCrStore`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ElevationCrEvent {
    /// A verification attempt failed (before reaching lockout).
    AttemptFailed {
        /// Requesting user SID.
        user_sid: String,
        /// Lowercase hex SHA-256 of the target file.
        target_sha256_hex: String,
        /// Consecutive failures recorded so far.
        failed_attempts: u32,
    },
    /// Failed attempts reached `max_attempts`, locking out `(user, target)`.
    LockoutTriggered {
        /// Requesting user SID.
        user_sid: String,
        /// Lowercase hex SHA-256 of the target file.
        target_sha256_hex: String,
        /// Total consecutive failures that tripped the lockout.
        failed_attempts: u32,
        /// UTC timestamp when the lockout lifts.
        locked_until_utc_secs: i64,
    },
    /// Replay of a previously redeemed nonce or `jti` was blocked.
    ReplayRejected {
        /// User SID attempting the replay.
        user_sid: String,
        /// Replayed nonce or `jti` identifier.
        token_ref: String,
    },
    /// Wall clock moved backward relative to monotonic / server time floor.
    ClockRollbackDetected {
        /// Untrusted OS wall clock (Unix seconds UTC).
        wall_utc_secs: i64,
        /// Authoritative monotonic-enforced floor (Unix seconds UTC).
        effective_utc_secs: i64,
    },
    /// A persisted multi-use authorisation was voided because the file SHA-256
    /// changed.
    PersistedAuthorisationVoidedHashChanged {
        /// Voided authorisation ID.
        auth_id: String,
        /// File identity whose hash changed.
        file_identity: String,
    },
    /// An offline elevation authorisation was granted (fresh or reused).
    AuthorisationGranted {
        /// Record ID queued for server reconciliation.
        record_id: String,
        /// Protocol mode.
        mode: ElevationCrMode,
        /// Granted profile.
        profile_id: ElevationProfileId,
        /// Granted period.
        period: AuthorisationPeriod,
    },
}

/// Result of redeeming an offline challenge/response code.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GrantedElevation {
    /// Mode used (`ModeS`, `ModeL`, `ModeP`, or `ModeT`).
    pub mode: ElevationCrMode,
    /// Granted elevation profile.
    pub profile_id: ElevationProfileId,
    /// Granted action (`Run` or `Elevate`).
    pub action: ElevationAction,
    /// Child-process inheritance policy.
    pub children: ChildrenPolicy,
    /// Granted period (`Once`, `Session`, `Until`, or `HelpdeskDefined`).
    pub period: AuthorisationPeriod,
    /// Hard expiry timestamp (Unix seconds UTC), if time-bounded.
    pub expires_at_utc_secs: Option<i64>,
    /// Whether this grant was persisted in the sealed store for subsequent runs.
    pub persisted_multi_use: bool,
    /// Whether subsequent elevation messages should be suppressed.
    pub suppress_messages: bool,
    /// Issuer/generator identity when known locally (Mode L/P/T).
    pub issuer_id: Option<String>,
    /// Audit record queued for server upload on reconnect.
    pub audit_record: OfflineElevationRecord,
}

/// Errors returned by [`ElevationCrStore`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ElevationCrStoreError {
    /// Entry is locked out after exceeding `max_attempts`; even correct codes
    /// are rejected until the lockout lifts.
    LockedOut {
        /// Remaining lockout duration in seconds.
        remaining_secs: u64,
    },
    /// Requested token profile is disallowed by policy.
    ProfileNotAllowed(String),
    /// Cryptographic verification failed.
    Crypto(CrCryptoError),
    /// Canonical or policy validation error.
    Core(ElevationCrError),
    /// Single-use nonce or `jti` was already redeemed.
    ReplayDetected,
    /// Sealed store persistence or unsealing failed.
    Persistence(String),
    /// Authorisation period exceeds the tenant `max_until_days` limit.
    PeriodExceedsPolicyMax,
}

impl fmt::Display for ElevationCrStoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::LockedOut { remaining_secs } => {
                write!(f, "elevation code entry locked out for {remaining_secs}s")
            }
            Self::ProfileNotAllowed(p) => {
                write!(
                    f,
                    "elevation profile `{p}` is not allowed for offline challenge/response"
                )
            }
            Self::Crypto(e) => write!(f, "{e}"),
            Self::Core(e) => write!(f, "{e}"),
            Self::ReplayDetected => {
                f.write_str("authorisation code nonce or jti has already been redeemed")
            }
            Self::Persistence(msg) => write!(f, "sealed store error: {msg}"),
            Self::PeriodExceedsPolicyMax => {
                f.write_str("authorisation period exceeds policy maximum duration")
            }
        }
    }
}

impl std::error::Error for ElevationCrStoreError {}

impl From<CrCryptoError> for ElevationCrStoreError {
    fn from(value: CrCryptoError) -> Self {
        Self::Crypto(value)
    }
}

impl From<ElevationCrError> for ElevationCrStoreError {
    fn from(value: ElevationCrError) -> Self {
        Self::Core(value)
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct PersistedElevationCrState {
    pending_challenges: BTreeMap<String, PendingChallengeRecord>,
    lockouts: BTreeMap<String, LockoutRecord>,
    redeemed_mode_s_nonces: BTreeMap<String, i64>,
    redeemed_jtis: BTreeMap<String, i64>,
    persisted_authorisations: Vec<PersistedAuthorisation>,
    clock_guard: ClockRollbackGuard,
    upload_queue: Vec<OfflineElevationRecord>,
    next_seq: u64,
}

/// Sealed, rollback-resistant agent store for offline challenge/response
/// elevation (#159).
pub struct ElevationCrStore<B> {
    device_id: String,
    policy: ElevationCrPolicy,
    protector: Arc<dyn Protector>,
    backend: B,
    state: PersistedElevationCrState,
    events: Vec<ElevationCrEvent>,
}

impl<B: ElevationCrStoreBackend> ElevationCrStore<B> {
    /// Opens (or initializes) the sealed offline elevation C/R store.
    ///
    /// # Errors
    ///
    /// Returns [`ElevationCrStoreError::Persistence`] if loading or unsealing
    /// an existing store blob fails (fail-closed; never silently resets on
    /// tamper/corruption).
    pub fn open(
        device_id: impl Into<String>,
        policy: ElevationCrPolicy,
        protector: Arc<dyn Protector>,
        backend: B,
    ) -> Result<Self, ElevationCrStoreError> {
        let state = match backend
            .load_sealed()
            .map_err(ElevationCrStoreError::Persistence)?
        {
            Some(sealed) => {
                let plain = protector
                    .unprotect(&sealed, ELEVATION_CR_STORE_PURPOSE)
                    .map_err(|e| {
                        ElevationCrStoreError::Persistence(format!("unseal failed: {e}"))
                    })?;
                serde_json::from_slice(&plain).map_err(|e| {
                    ElevationCrStoreError::Persistence(format!("decode state failed: {e}"))
                })?
            }
            None => PersistedElevationCrState::default(),
        };
        Ok(Self {
            device_id: device_id.into(),
            policy,
            protector,
            backend,
            state,
            events: Vec::new(),
        })
    }

    /// Returns a reference to the active [`ElevationCrPolicy`].
    #[must_use]
    pub const fn policy(&self) -> &ElevationCrPolicy {
        &self.policy
    }

    /// Updates the active policy.
    pub fn set_policy(&mut self, policy: ElevationCrPolicy) {
        self.policy = policy;
    }

    /// Returns a reference to the underlying sealed backend (for diagnostics
    /// and tests).
    #[must_use]
    pub const fn backend(&self) -> &B {
        &self.backend
    }

    /// Records the last known authoritative server UTC time on check-in to
    /// strengthen clock-rollback detection.
    ///
    /// # Errors
    ///
    /// Returns [`ElevationCrStoreError::Persistence`] if saving the updated
    /// floor fails.
    pub fn record_server_time(
        &mut self,
        server_utc: UtcTime,
        now_mono: MonotonicTime,
    ) -> Result<(), ElevationCrStoreError> {
        self.state
            .clock_guard
            .record_server_time(server_utc, now_mono);
        self.persist()
    }

    /// Computes the rollback-protected effective UTC timestamp, emitting
    /// [`ElevationCrEvent::ClockRollbackDetected`] if wall-clock rollback is
    /// observed.
    pub fn effective_utc_secs(&mut self, now_mono: MonotonicTime, now_utc: UtcTime) -> i64 {
        let (effective, rollback) =
            self.state
                .clock_guard
                .observe(now_mono, now_utc, self.policy.clock_skew_secs);
        if rollback {
            self.events.push(ElevationCrEvent::ClockRollbackDetected {
                wall_utc_secs: now_utc.unix_secs(),
                effective_utc_secs: effective,
            });
        }
        effective
    }

    /// Returns the existing unexpired challenge for `(user_sid, target_digest)`
    /// — preserving the same challenge across prompt cancels for
    /// `challenge_ttl_secs` (default 30m) — or generates and seals a fresh one.
    ///
    /// # Errors
    ///
    /// Returns [`ElevationCrStoreError`] if the profile is disallowed, CSPRNG
    /// fails, or sealing fails.
    pub fn get_or_create_challenge(
        &mut self,
        user_sid: &str,
        target_digest: &[u8; 32],
        profile_id: &ElevationProfileId,
        now_mono: MonotonicTime,
        now_utc: UtcTime,
    ) -> Result<PendingChallengeRecord, ElevationCrStoreError> {
        self.policy
            .allowed_profiles
            .check(profile_id)
            .map_err(|_| ElevationCrStoreError::ProfileNotAllowed(profile_id.to_string()))?;

        let effective_now = self.effective_utc_secs(now_mono, now_utc);
        let key = scope_key(user_sid, target_digest);

        if let Some(existing) = self.state.pending_challenges.get(&key) {
            let utc_valid = effective_now < existing.expires_utc_secs;
            let mono_valid = existing
                .expires_mono_micros
                .is_none_or(|exp| now_mono.0 < exp);
            if utc_valid && mono_valid && &existing.profile_id == profile_id {
                return Ok(existing.clone());
            }
        }

        let ctx = ModeSContext {
            device_id: self.device_id.clone(),
            user_sid: user_sid.to_owned(),
            target_digest: *target_digest,
            profile_id: profile_id.clone(),
        };
        let challenge = generate_mode_s_challenge(&ctx)?;
        let mut req_nonce = [0u8; 16];
        prim::fill_random(&mut req_nonce).map_err(CrCryptoError::from)?;

        let ttl_secs = i64::try_from(self.policy.challenge_ttl_secs).unwrap_or(1_800);
        let ttl_micros = self.policy.challenge_ttl_secs.saturating_mul(1_000_000);
        let record = PendingChallengeRecord {
            user_sid: user_sid.to_owned(),
            target_sha256_hex: encode_hex(target_digest),
            mode_s_digits: challenge.as_digits(),
            request_nonce_hex: encode_hex(&req_nonce),
            profile_id: profile_id.clone(),
            created_utc_secs: effective_now,
            created_mono_micros: Some(now_mono.0),
            expires_utc_secs: effective_now.saturating_add(ttl_secs),
            expires_mono_micros: Some(now_mono.0.saturating_add(ttl_micros)),
            cancel_count: 0,
        };
        self.state.pending_challenges.insert(key, record.clone());
        self.persist()?;
        Ok(record)
    }

    /// Marks the active prompt as cancelled without invalidating the pending
    /// challenge, so the user receives the exact same challenge when retrying
    /// within `challenge_ttl_secs`.
    ///
    /// # Errors
    ///
    /// Returns [`ElevationCrStoreError::Persistence`] if sealing fails.
    pub fn cancel_prompt(
        &mut self,
        user_sid: &str,
        target_digest: &[u8; 32],
    ) -> Result<bool, ElevationCrStoreError> {
        let key = scope_key(user_sid, target_digest);
        if let Some(pending) = self.state.pending_challenges.get_mut(&key) {
            pending.cancel_count = pending.cancel_count.saturating_add(1);
            self.persist()?;
            Ok(true)
        } else {
            Ok(false)
        }
    }

    /// Verifies and redeems a Mode S 8-digit response code offline (#159).
    ///
    /// Enforces:
    /// 1. `allowed_profiles` policy check (`reduced_admin` default; `full_admin`
    ///    and `support` require explicit opt-in).
    /// 2. Lockout check BEFORE verifying the code — **even a correct code is
    ///    rejected during lockout**.
    /// 3. 2-key rotation overlap + ±10m clock-skew window + constant-time HMAC
    ///    verification across `once | session | until | helpdesk_defined`.
    /// 4. Single-use nonce replay protection.
    /// 5. Sealed multi-use persistence (for `session` / `until` / timed
    ///    `helpdesk_defined`, NEVER `once`, NEVER NTFS EAs).
    /// 6. Reconnect audit queue recording.
    ///
    /// # Errors
    ///
    /// Returns [`ElevationCrStoreError`] on lockout, policy denial, invalid
    /// code, replay, or persistence failure.
    #[allow(clippy::too_many_arguments)]
    pub fn redeem_mode_s(
        &mut self,
        keyring: &DeviceCrKeyRing,
        challenge: ModeSChallenge,
        candidate: ModeSResponse,
        user_sid: &str,
        target_digest: &[u8; 32],
        target_path: &str,
        profile_id: &ElevationProfileId,
        expected_period: ModeSExpectedPeriod,
        session_id: Option<&str>,
        now_mono: MonotonicTime,
        now_utc: UtcTime,
    ) -> Result<GrantedElevation, ElevationCrStoreError> {
        self.policy
            .allowed_profiles
            .check(profile_id)
            .map_err(|_| ElevationCrStoreError::ProfileNotAllowed(profile_id.to_string()))?;

        let effective_now = self.effective_utc_secs(now_mono, now_utc);
        let scope = scope_key(user_sid, target_digest);
        self.prune_expired_replay_entries(effective_now);

        // Check lockout FIRST so even a correct code is rejected during lockout.
        self.check_not_locked(&scope, now_mono, effective_now)?;

        let ctx = ModeSContext {
            device_id: self.device_id.clone(),
            user_sid: user_sid.to_owned(),
            target_digest: *target_digest,
            profile_id: profile_id.clone(),
        };

        let verified = match verify_mode_s_response(
            keyring,
            challenge,
            candidate,
            &ctx,
            expected_period,
            effective_now,
            self.policy.clock_skew_secs,
        ) {
            Ok(v) => v,
            Err(err) => {
                self.record_failed_attempt(
                    &scope,
                    user_sid,
                    target_digest,
                    now_mono,
                    effective_now,
                )?;
                return Err(ElevationCrStoreError::Crypto(err));
            }
        };

        // Resolve expiry and check tenant max_until_days + rollback-safe expiry.
        let period = verified.period.to_authorisation_period();
        let expires_at_utc = self.resolve_mode_s_expiry(verified.period, effective_now)?;

        // Single-use nonce replay check (per device, kept for challenge_ttl + max_period).
        let nonce_key = format!("s:{}:{}", challenge.as_digits(), verified.issued_window);
        if self.state.redeemed_mode_s_nonces.contains_key(&nonce_key) {
            self.events.push(ElevationCrEvent::ReplayRejected {
                user_sid: user_sid.to_owned(),
                token_ref: challenge.formatted(),
            });
            return Err(ElevationCrStoreError::ReplayDetected);
        }

        // Compute retention horizon: challenge_ttl + max_period.
        let retention_secs = i64::try_from(self.policy.challenge_ttl_secs)
            .unwrap_or(1_800)
            .saturating_add(i64::from(self.policy.max_until_days) * 86_400);
        let retain_until = effective_now.saturating_add(retention_secs);

        // Mutate state and persist BEFORE returning grant (redeem-before-use).
        let mut next = self.state.clone();
        next.redeemed_mode_s_nonces.insert(nonce_key, retain_until);
        next.lockouts.remove(&scope);
        next.pending_challenges.remove(&scope);

        let persisted_multi_use = period.is_multi_use();
        let auth_id = self.allocate_id(&mut next, "ecr-s");
        if persisted_multi_use {
            let expires_mono = expires_at_utc.map(|exp| {
                let rem = u64::try_from(exp.saturating_sub(effective_now).max(0)).unwrap_or(0);
                now_mono.0.saturating_add(rem.saturating_mul(1_000_000))
            });
            next.persisted_authorisations.push(PersistedAuthorisation {
                auth_id: auth_id.clone(),
                mode: ElevationCrMode::ModeS,
                jti_hex: None,
                user_sid: Some(user_sid.to_owned()),
                file_identity: Some(target_path.to_owned()),
                target_sha256_hex: Some(encode_hex(target_digest)),
                profile_id: profile_id.clone(),
                action: ElevationAction::Elevate,
                children: ChildrenPolicy::None,
                period,
                session_id: matches!(
                    period,
                    AuthorisationPeriod::Session
                        | AuthorisationPeriod::HelpdeskDefined {
                            selected: palisade_core::elevation_cr::HelpdeskDefinedPeriod::Session
                        }
                )
                .then(|| session_id.unwrap_or("default-session").to_owned()),
                issued_at_utc_secs: effective_now,
                expires_at_utc_secs: expires_at_utc,
                expires_at_mono_micros: expires_mono,
                issuer_id: String::new(),
                suppress_messages: self.policy.suppress_messages_after_authorisation,
            });
        }

        let record_id = self.allocate_id(&mut next, "rec");
        let audit_record = OfflineElevationRecord {
            record_id: record_id.clone(),
            device_id: self.device_id.clone(),
            user_sid: user_sid.to_owned(),
            target_sha256_hex: encode_hex(target_digest),
            target_path: target_path.to_owned(),
            mode: ElevationCrMode::ModeS,
            profile_id: profile_id.clone(),
            action: ElevationAction::Elevate,
            children: ChildrenPolicy::None,
            period,
            jti_hex: None,
            challenge_code: Some(challenge.formatted()),
            issuer_id: None,
            issued_at_utc_secs: effective_now,
            used_at_utc_secs: effective_now,
            reused_persisted_grant: false,
        };
        next.upload_queue.push(audit_record.clone());

        self.commit_state(next)?;
        self.events.push(ElevationCrEvent::AuthorisationGranted {
            record_id,
            mode: ElevationCrMode::ModeS,
            profile_id: profile_id.clone(),
            period,
        });

        Ok(GrantedElevation {
            mode: ElevationCrMode::ModeS,
            profile_id: profile_id.clone(),
            action: ElevationAction::Elevate,
            children: ChildrenPolicy::None,
            period,
            expires_at_utc_secs: expires_at_utc,
            persisted_multi_use,
            suppress_messages: self.policy.suppress_messages_after_authorisation,
            issuer_id: None,
            audit_record,
        })
    }

    /// Verifies and redeems a signed Mode L, Mode P, or Mode T authorisation
    /// envelope offline (#159).
    ///
    /// # Errors
    ///
    /// Returns [`ElevationCrStoreError`] on lockout, unpinned key, invalid
    /// signature, profile disallowance, clock-rollback expiry, `jti` replay,
    /// or sealed-store persistence failure.
    #[allow(clippy::too_many_arguments)]
    pub fn redeem_signed_authorisation(
        &mut self,
        envelope: &SignedAuthorisationEnvelope,
        pinned_keys: &PinnedSigningKeySet,
        user_sid: &str,
        target_digest: &[u8; 32],
        target_path: &str,
        expected_request_nonce: Option<&[u8; 16]>,
        session_id: Option<&str>,
        now_mono: MonotonicTime,
        now_utc: UtcTime,
    ) -> Result<GrantedElevation, ElevationCrStoreError> {
        let effective_now = self.effective_utc_secs(now_mono, now_utc);
        let scope = scope_key(user_sid, target_digest);
        self.prune_expired_replay_entries(effective_now);

        // Lockout check FIRST so even a valid signed authorisation is rejected during lockout.
        self.check_not_locked(&scope, now_mono, effective_now)?;

        let verify_ctx = VerificationContext {
            device_id: &self.device_id,
            user_sid,
            target_sha256: target_digest,
            expected_request_nonce,
            effective_now_unix_secs: effective_now,
            skew_secs: self.policy.clock_skew_secs,
        };

        let claims = match verify_signed_authorisation(envelope, pinned_keys, &verify_ctx) {
            Ok(c) => c,
            Err(err) => {
                self.record_failed_attempt(
                    &scope,
                    user_sid,
                    target_digest,
                    now_mono,
                    effective_now,
                )?;
                return Err(ElevationCrStoreError::Crypto(err));
            }
        };

        // Check allowed_profiles policy.
        self.policy
            .allowed_profiles
            .check(&claims.profile_id)
            .map_err(|_| ElevationCrStoreError::ProfileNotAllowed(claims.profile_id.to_string()))?;

        // Check jti replay cache.
        let jti_hex = encode_hex(&claims.jti);
        if self.state.redeemed_jtis.contains_key(&jti_hex) {
            self.events.push(ElevationCrEvent::ReplayRejected {
                user_sid: user_sid.to_owned(),
                token_ref: jti_hex,
            });
            return Err(ElevationCrStoreError::ReplayDetected);
        }

        let expires_at_utc = resolve_signed_expiry(&claims);
        let retention_secs = i64::try_from(self.policy.challenge_ttl_secs).unwrap_or(1_800);
        let retain_until = claims
            .not_after_unix_secs
            .max(effective_now.saturating_add(retention_secs))
            .saturating_add(self.policy.clock_skew_secs.max(0));

        let mut next = self.state.clone();
        next.redeemed_jtis.insert(jti_hex.clone(), retain_until);
        next.lockouts.remove(&scope);
        next.pending_challenges.remove(&scope);

        let persisted_multi_use = claims.period.is_multi_use();
        let auth_id = self.allocate_id(&mut next, "ecr-a");
        if persisted_multi_use {
            let expires_mono = expires_at_utc.map(|exp| {
                let rem = u64::try_from(exp.saturating_sub(effective_now).max(0)).unwrap_or(0);
                now_mono.0.saturating_add(rem.saturating_mul(1_000_000))
            });
            next.persisted_authorisations.push(PersistedAuthorisation {
                auth_id,
                mode: claims.mode,
                jti_hex: Some(jti_hex.clone()),
                user_sid: claims.user_sid.clone(),
                file_identity: claims.target_sha256.map(|_| target_path.to_owned()),
                target_sha256_hex: claims.target_sha256.map(|h| encode_hex(&h)),
                profile_id: claims.profile_id.clone(),
                action: claims.action,
                children: claims.children,
                period: claims.period,
                session_id: matches!(
                    claims.period,
                    AuthorisationPeriod::Session
                        | AuthorisationPeriod::HelpdeskDefined {
                            selected: palisade_core::elevation_cr::HelpdeskDefinedPeriod::Session
                        }
                )
                .then(|| session_id.unwrap_or("default-session").to_owned()),
                issued_at_utc_secs: claims.issued_at_unix_secs,
                expires_at_utc_secs: expires_at_utc,
                expires_at_mono_micros: expires_mono,
                issuer_id: claims.issuer_id.clone(),
                suppress_messages: self.policy.suppress_messages_after_authorisation,
            });
        }

        let record_id = self.allocate_id(&mut next, "rec");
        let audit_record = OfflineElevationRecord {
            record_id: record_id.clone(),
            device_id: self.device_id.clone(),
            user_sid: user_sid.to_owned(),
            target_sha256_hex: encode_hex(target_digest),
            target_path: target_path.to_owned(),
            mode: claims.mode,
            profile_id: claims.profile_id.clone(),
            action: claims.action,
            children: claims.children,
            period: claims.period,
            jti_hex: Some(jti_hex),
            challenge_code: None,
            issuer_id: Some(claims.issuer_id.clone()),
            issued_at_utc_secs: claims.issued_at_unix_secs,
            used_at_utc_secs: effective_now,
            reused_persisted_grant: false,
        };
        next.upload_queue.push(audit_record.clone());

        self.commit_state(next)?;
        self.events.push(ElevationCrEvent::AuthorisationGranted {
            record_id,
            mode: claims.mode,
            profile_id: claims.profile_id.clone(),
            period: claims.period,
        });

        Ok(GrantedElevation {
            mode: claims.mode,
            profile_id: claims.profile_id,
            action: claims.action,
            children: claims.children,
            period: claims.period,
            expires_at_utc_secs: expires_at_utc,
            persisted_multi_use,
            suppress_messages: self.policy.suppress_messages_after_authorisation,
            issuer_id: Some(claims.issuer_id),
            audit_record,
        })
    }

    /// Checks whether a valid persisted multi-use authorisation exists in the
    /// sealed agent store for `(user_sid, file_identity, current_target_digest)`.
    ///
    /// - Keyed to file identity + exact SHA-256 hash: if a grant exists for
    ///   `file_identity` whose hash no longer matches `current_target_digest`,
    ///   the grant is **immediately voided** and removed from the sealed store.
    /// - Enforces rollback-resistant `effective_utc_secs` and monotonic
    ///   deadlines so rolling the wall clock back NEVER extends an `until`
    ///   authorisation.
    /// - Enqueues an [`OfflineElevationRecord`] for reconnect upload on every
    ///   authorised launch.
    ///
    /// # Errors
    ///
    /// Returns [`ElevationCrStoreError::Persistence`] if persisting voided
    /// grants or the audit record fails.
    pub fn check_persisted_authorisation(
        &mut self,
        user_sid: &str,
        file_identity: &str,
        current_target_digest: &[u8; 32],
        session_id: Option<&str>,
        now_mono: MonotonicTime,
        now_utc: UtcTime,
    ) -> Result<Option<GrantedElevation>, ElevationCrStoreError> {
        let effective_now = self.effective_utc_secs(now_mono, now_utc);
        let current_hash_hex = encode_hex(current_target_digest);

        let mut voided_events = Vec::new();
        let mut matched: Option<PersistedAuthorisation> = None;
        let mut retained = Vec::with_capacity(self.state.persisted_authorisations.len());
        let mut state_dirty = false;

        for auth in &self.state.persisted_authorisations {
            // Expiry check against BOTH rollback-protected UTC floor and monotonic deadline.
            let expired_utc = auth
                .expires_at_utc_secs
                .is_some_and(|exp| effective_now >= exp);
            let expired_mono = auth
                .expires_at_mono_micros
                .is_some_and(|exp| now_mono.0 >= exp);
            if expired_utc || expired_mono {
                state_dirty = true;
                continue;
            }

            let user_matches = auth
                .user_sid
                .as_deref()
                .is_none_or(|u| u.eq_ignore_ascii_case(user_sid));

            // If bound to this file_identity, verify the SHA-256 hash has NOT changed.
            if user_matches
                && let Some(bound_path) = &auth.file_identity
                && bound_path.eq_ignore_ascii_case(file_identity)
                && let Some(bound_hash) = &auth.target_sha256_hex
                && !bound_hash.eq_ignore_ascii_case(&current_hash_hex)
            {
                voided_events.push(ElevationCrEvent::PersistedAuthorisationVoidedHashChanged {
                    auth_id: auth.auth_id.clone(),
                    file_identity: bound_path.clone(),
                });
                state_dirty = true;
                continue;
            }

            retained.push(auth.clone());

            if matched.is_none() && user_matches {
                let file_matches = match (&auth.file_identity, &auth.target_sha256_hex) {
                    (Some(p), Some(h)) => {
                        p.eq_ignore_ascii_case(file_identity)
                            && h.eq_ignore_ascii_case(&current_hash_hex)
                    }
                    (None, Some(h)) => h.eq_ignore_ascii_case(&current_hash_hex),
                    (None, None) => auth.mode == ElevationCrMode::ModeP,
                    (Some(_), None) => false,
                };
                let session_matches = match &auth.session_id {
                    None => true,
                    Some(bound_sid) => session_id.is_some_and(|s| s == bound_sid),
                };
                if file_matches && session_matches {
                    matched = Some(auth.clone());
                }
            }
        }

        if let Some(auth) = matched {
            let mut next = self.state.clone();
            next.persisted_authorisations = retained;
            let record_id = self.allocate_id(&mut next, "rec");
            let audit_record = OfflineElevationRecord {
                record_id: record_id.clone(),
                device_id: self.device_id.clone(),
                user_sid: user_sid.to_owned(),
                target_sha256_hex: current_hash_hex,
                target_path: file_identity.to_owned(),
                mode: auth.mode,
                profile_id: auth.profile_id.clone(),
                action: auth.action,
                children: auth.children,
                period: auth.period,
                jti_hex: auth.jti_hex.clone(),
                challenge_code: None,
                issuer_id: (!auth.issuer_id.is_empty()).then(|| auth.issuer_id.clone()),
                issued_at_utc_secs: auth.issued_at_utc_secs,
                used_at_utc_secs: effective_now,
                reused_persisted_grant: true,
            };
            next.upload_queue.push(audit_record.clone());
            self.commit_state(next)?;
            self.events.extend(voided_events);
            self.events.push(ElevationCrEvent::AuthorisationGranted {
                record_id,
                mode: auth.mode,
                profile_id: auth.profile_id.clone(),
                period: auth.period,
            });
            Ok(Some(GrantedElevation {
                mode: auth.mode,
                profile_id: auth.profile_id,
                action: auth.action,
                children: auth.children,
                period: auth.period,
                expires_at_utc_secs: auth.expires_at_utc_secs,
                persisted_multi_use: true,
                suppress_messages: auth.suppress_messages,
                issuer_id: (!auth.issuer_id.is_empty()).then_some(auth.issuer_id),
                audit_record,
            }))
        } else {
            if state_dirty {
                let mut next = self.state.clone();
                next.persisted_authorisations = retained;
                self.commit_state(next)?;
            }
            self.events.extend(voided_events);
            Ok(None)
        }
    }

    /// Invalidates all `Session`-scoped persisted authorisations when the user
    /// logs off (or locks the workstation when configured).
    ///
    /// # Errors
    ///
    /// Returns [`ElevationCrStoreError::Persistence`] if saving fails.
    pub fn on_session_ended(&mut self, session_id: &str) -> Result<usize, ElevationCrStoreError> {
        let before = self.state.persisted_authorisations.len();
        self.state
            .persisted_authorisations
            .retain(|a| a.session_id.as_deref() != Some(session_id));
        let removed = before - self.state.persisted_authorisations.len();
        if removed > 0 {
            self.persist()?;
        }
        Ok(removed)
    }

    /// Returns all offline elevation records queued for server reconciliation
    /// on reconnect (#159, #162).
    #[must_use]
    pub fn pending_uploads(&self) -> &[OfflineElevationRecord] {
        &self.state.upload_queue
    }

    /// Removes acknowledged record IDs from the reconnect upload queue once the
    /// server confirms reconciliation.
    ///
    /// # Errors
    ///
    /// Returns [`ElevationCrStoreError::Persistence`] if saving fails.
    pub fn acknowledge_uploads(
        &mut self,
        acknowledged_record_ids: &[String],
    ) -> Result<usize, ElevationCrStoreError> {
        let before = self.state.upload_queue.len();
        self.state
            .upload_queue
            .retain(|r| !acknowledged_record_ids.iter().any(|id| id == &r.record_id));
        let removed = before - self.state.upload_queue.len();
        if removed > 0 {
            self.persist()?;
        }
        Ok(removed)
    }

    /// Returns currently persisted multi-use authorisations (for inspection).
    #[must_use]
    pub fn persisted_authorisations(&self) -> &[PersistedAuthorisation] {
        &self.state.persisted_authorisations
    }

    /// Drains accumulated [`ElevationCrEvent`] telemetry/audit events.
    pub fn drain_events(&mut self) -> Vec<ElevationCrEvent> {
        std::mem::take(&mut self.events)
    }

    fn check_not_locked(
        &mut self,
        scope: &str,
        now_mono: MonotonicTime,
        effective_now: i64,
    ) -> Result<(), ElevationCrStoreError> {
        if let Some(lock) = self.state.lockouts.get_mut(scope) {
            let was_locked =
                lock.locked_until_mono_micros.is_some() || lock.locked_until_utc_secs.is_some();
            if !was_locked {
                return Ok(());
            }
            let mut rem_secs = 0u64;
            if let Some(until_mono) = lock.locked_until_mono_micros
                && now_mono.0 < until_mono
            {
                rem_secs = rem_secs.max(until_mono.saturating_sub(now_mono.0).div_ceil(1_000_000));
            }
            if let Some(until_utc) = lock.locked_until_utc_secs
                && effective_now < until_utc
            {
                let diff = u64::try_from(until_utc.saturating_sub(effective_now)).unwrap_or(0);
                rem_secs = rem_secs.max(diff);
            }
            if rem_secs > 0 {
                return Err(ElevationCrStoreError::LockedOut {
                    remaining_secs: rem_secs,
                });
            }
            // Active lockout window has elapsed; reset failure counter.
            lock.failed_attempts = 0;
            lock.locked_until_utc_secs = None;
            lock.locked_until_mono_micros = None;
        }
        Ok(())
    }

    fn record_failed_attempt(
        &mut self,
        scope: &str,
        user_sid: &str,
        target_digest: &[u8; 32],
        now_mono: MonotonicTime,
        effective_now: i64,
    ) -> Result<(), ElevationCrStoreError> {
        let target_hex = encode_hex(target_digest);
        let limit = match self.policy.attempt_limit {
            AttemptLimit::Max(n) => Some(n.max(1)),
            AttemptLimit::Unlimited => None,
        };
        let entry = self.state.lockouts.entry(scope.to_owned()).or_default();
        entry.failed_attempts = entry.failed_attempts.saturating_add(1);
        let attempts = entry.failed_attempts;

        if let Some(max_attempts) = limit
            && attempts >= max_attempts
        {
            let lock_secs = i64::from(self.policy.lockout_minutes.max(1)) * 60;
            let lock_micros = u64::from(self.policy.lockout_minutes.max(1))
                .saturating_mul(60)
                .saturating_mul(1_000_000);
            let until_utc = effective_now.saturating_add(lock_secs);
            entry.locked_until_utc_secs = Some(until_utc);
            entry.locked_until_mono_micros = Some(now_mono.0.saturating_add(lock_micros));
            self.events.push(ElevationCrEvent::LockoutTriggered {
                user_sid: user_sid.to_owned(),
                target_sha256_hex: target_hex,
                failed_attempts: attempts,
                locked_until_utc_secs: until_utc,
            });
        } else {
            self.events.push(ElevationCrEvent::AttemptFailed {
                user_sid: user_sid.to_owned(),
                target_sha256_hex: target_hex,
                failed_attempts: attempts,
            });
        }
        self.persist()
    }

    fn resolve_mode_s_expiry(
        &self,
        period: ModeSPeriodSpec,
        effective_now: i64,
    ) -> Result<Option<i64>, ElevationCrStoreError> {
        let max_secs = i64::from(self.policy.max_until_days.max(1)) * 86_400;
        match period {
            ModeSPeriodSpec::Once | ModeSPeriodSpec::Session => Ok(None),
            ModeSPeriodSpec::Until {
                expires_at_unix_secs,
            } => {
                if expires_at_unix_secs <= effective_now {
                    return Err(ElevationCrStoreError::Crypto(
                        CrCryptoError::OutsideValidityWindow("Mode S until timestamp has elapsed"),
                    ));
                }
                if expires_at_unix_secs.saturating_sub(effective_now) > max_secs {
                    return Err(ElevationCrStoreError::PeriodExceedsPolicyMax);
                }
                Ok(Some(expires_at_unix_secs))
            }
            ModeSPeriodSpec::HelpdeskDefined { selected } => Ok(selected
                .duration_secs()
                .map(|d| effective_now.saturating_add(d))),
        }
    }

    fn prune_expired_replay_entries(&mut self, effective_now: i64) {
        self.state
            .redeemed_mode_s_nonces
            .retain(|_, retain_until| *retain_until > effective_now);
        self.state
            .redeemed_jtis
            .retain(|_, retain_until| *retain_until > effective_now);
    }

    fn allocate_id(&self, state: &mut PersistedElevationCrState, prefix: &str) -> String {
        state.next_seq = state.next_seq.saturating_add(1);
        format!("{prefix}-{}-{}", self.device_id, state.next_seq)
    }

    fn commit_state(
        &mut self,
        next: PersistedElevationCrState,
    ) -> Result<(), ElevationCrStoreError> {
        let plain = serde_json::to_vec(&next)
            .map_err(|e| ElevationCrStoreError::Persistence(format!("encode state failed: {e}")))?;
        let sealed = self
            .protector
            .protect(&plain, ELEVATION_CR_STORE_PURPOSE)
            .map_err(|e| ElevationCrStoreError::Persistence(format!("seal failed: {e}")))?;
        self.backend
            .save_sealed(&sealed)
            .map_err(ElevationCrStoreError::Persistence)?;
        self.state = next;
        Ok(())
    }

    fn persist(&mut self) -> Result<(), ElevationCrStoreError> {
        let snapshot = self.state.clone();
        self.commit_state(snapshot)
    }
}

fn resolve_signed_expiry(claims: &SignedAuthorisationClaims) -> Option<i64> {
    match claims.period {
        AuthorisationPeriod::Once => None,
        AuthorisationPeriod::Session => Some(claims.not_after_unix_secs),
        AuthorisationPeriod::Until {
            expires_at_unix_secs,
        } => Some(expires_at_unix_secs.min(claims.not_after_unix_secs)),
        AuthorisationPeriod::HelpdeskDefined { selected } => match selected.duration_secs() {
            Some(dur) => Some(
                claims
                    .issued_at_unix_secs
                    .saturating_add(dur)
                    .min(claims.not_after_unix_secs),
            ),
            None => Some(claims.not_after_unix_secs),
        },
    }
}

fn scope_key(user_sid: &str, target_digest: &[u8; 32]) -> String {
    format!(
        "{}|{}",
        user_sid.to_ascii_uppercase(),
        encode_hex(target_digest)
    )
}

fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(char::from(HEX[usize::from(b >> 4)]));
        out.push(char::from(HEX[usize::from(b & 0x0f)]));
    }
    out
}

fn decode_hex_array<const N: usize>(hex: &str) -> Option<[u8; N]> {
    if hex.len() != N * 2 {
        return None;
    }
    let mut out = [0u8; N];
    for (i, slot) in out.iter_mut().enumerate() {
        let pair = hex.get(i * 2..i * 2 + 2)?;
        *slot = u8::from_str_radix(pair, 16).ok()?;
    }
    Some(out)
}
