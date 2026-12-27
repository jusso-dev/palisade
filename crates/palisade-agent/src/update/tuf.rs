//! TUF-style 4-role update verification and Authenticode publisher SPKI pin
//! enforcement for the endpoint agent (#66, #226).
//!
//! Every check fails closed and leaves the running agent and active policy
//! enforcement untouched (ADR 0018). Expired `timestamp` metadata refuses the
//! update and raises [`EVENT_METADATA_STALE`] (`update.metadata_stale`).

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use palisade_proto::events::{Hex, HostId, Sha256Hex, TenantId, Timestamp};
use palisade_proto::pki::unlock::UnlockToken;
use palisade_proto::pki::{SkewTolerance, TrustSet};
use palisade_proto::update::publisher::{PublisherPinError, VerifiedPublisher};
use palisade_proto::update::tuf::{
    EVENT_METADATA_STALE, MAX_CONSUMED_DOWNGRADE_NONCES, RootMetadata, TargetEntry, TufChannel,
    TufClientState, TufDowngradeBinding, TufError, TufMetadataBundle, TufPlatform,
    VerifiedDowngradeGrant, decide_target, verify_downgrade_token,
};
use palisade_proto::update::{
    AgentVersion, Arch, Channel, Decision, PACKAGE_CHUNK, UpdateError, UpdateManifest, UpdateOffer,
    UpdateState, in_rollout,
};

use super::{Blocked, DeviceState, Downloader, Installer, Mode, Staging, UpdatePolicy, preflight};

/// Security signals emitted by the agent's TUF update verification path.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum UpdateSignal {
    /// Short-lived TUF `timestamp` metadata is expired (`update.metadata_stale`).
    /// Enforcement continues while updates are refused.
    MetadataStale {
        /// Last accepted timestamp version before expiry.
        last_timestamp_version: u64,
        /// Trusted time when staleness was observed.
        observed_at: Timestamp,
    },
    /// A staged package failed Authenticode publisher SPKI pin verification.
    PublisherPinRejected {
        /// Target artefact name.
        target: String,
        /// Human-readable rejection reason.
        reason: String,
    },
}

impl UpdateSignal {
    /// Canonical event name for telemetry and alert rules.
    #[must_use]
    pub const fn event_name(&self) -> &'static str {
        match self {
            Self::MetadataStale { .. } => EVENT_METADATA_STALE,
            Self::PublisherPinRejected { .. } => "update.publisher_pin_rejected",
        }
    }
}

/// Sink that captures [`UpdateSignal`] events emitted during update checks.
pub trait UpdateSignalSink {
    /// Records one security signal.
    fn record(&mut self, signal: UpdateSignal);
}

/// In-memory signal sink for callers and tests.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RecordingSignalSink {
    signals: Vec<UpdateSignal>,
}

impl RecordingSignalSink {
    /// Creates an empty recording sink.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            signals: Vec::new(),
        }
    }

    /// Returns all recorded signals in order.
    #[must_use]
    pub fn signals(&self) -> &[UpdateSignal] {
        &self.signals
    }

    /// Returns `true` if a signal with `event_name` was recorded.
    #[must_use]
    pub fn has_event(&self, event_name: &str) -> bool {
        self.signals.iter().any(|s| s.event_name() == event_name)
    }
}

impl UpdateSignalSink for RecordingSignalSink {
    fn record(&mut self, signal: UpdateSignal) {
        self.signals.push(signal);
    }
}

/// No-op sink when the caller only needs `tracing` output.
#[derive(Clone, Copy, Debug, Default)]
pub struct NullSignalSink;

impl UpdateSignalSink for NullSignalSink {
    fn record(&mut self, _signal: UpdateSignal) {}
}

/// Inputs for [`plan_tuf`].
#[derive(Debug)]
pub struct TufPlanInput<'a> {
    /// The offer from check-in.
    pub offer: &'a UpdateOffer,
    /// Whether an administrator explicitly requested this device update.
    pub requested: bool,
    /// This device's ID.
    pub device: HostId,
    /// This device's tenant ID (for `#222` downgrade token binding).
    pub tenant: TenantId,
    /// Currently running agent version.
    pub running: AgentVersion,
    /// This device's architecture.
    pub arch: Option<Arch>,
    /// The update channel configured for this device.
    pub channel: TufChannel,
    /// Raw TUF metadata bundle served by the server, relay, or mirror.
    pub bundle: TufMetadataBundle<'a>,
    /// Active trust set (required to verify a `#222` downgrade unlock token).
    pub trust_set: Option<&'a TrustSet>,
    /// Optional `#222` break-glass unlock token for authorizing a downgrade.
    pub downgrade_token: Option<&'a UnlockToken>,
    /// Trusted time from the agent clock.
    pub now: Timestamp,
}

/// A verified TUF update ready for download and Authenticode pin verification.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlannedTufUpdate {
    /// The verified active TUF root metadata (after any chained rotation).
    pub root: RootMetadata,
    /// The verified target entry selected for this device.
    pub target: TargetEntry,
    /// Verified `targets` metadata version (used as manifest version for installer handoff).
    pub targets_version: u64,
    /// Verified `timestamp` issue time.
    pub issued_at: Timestamp,
    /// Verified `timestamp` expiry time.
    pub expires_at: Timestamp,
    /// Verified single-use, target-bound downgrade grant when this plan authorizes a downgrade.
    pub downgrade_grant: Option<VerifiedDowngradeGrant>,
}

/// Durable store tracking consumed single-use TUF downgrade nonces across restarts.
pub trait DowngradeNonceStore {
    /// Returns `true` if `nonce` has already been consumed or revoked.
    fn is_nonce_consumed(&self, nonce: &[u8; 16]) -> bool;

    /// Durably records `grant.nonce` as consumed until at least `grant.expires`.
    ///
    /// Fails closed if `grant.nonce` is already consumed, if capacity is full
    /// of unexpired nonces, or if durable persistence fails.
    ///
    /// # Errors
    ///
    /// Returns a human-readable error message when consumption or persistence fails.
    fn consume_nonce(
        &mut self,
        grant: VerifiedDowngradeGrant,
        now: Timestamp,
    ) -> Result<(), String>;
}

/// File-backed atomic durable store for consumed single-use TUF downgrade nonces.
#[derive(Clone, Debug)]
pub struct FileDowngradeNonceStore {
    path: PathBuf,
    consumed: BTreeMap<Hex<16>, Timestamp>,
}

impl FileDowngradeNonceStore {
    /// Opens (or initializes an empty) durable downgrade nonce store at `path`.
    ///
    /// Fails closed if an existing store file cannot be read or contains corrupt JSON.
    ///
    /// # Errors
    ///
    /// Returns an [`io::Error`] if reading or parsing the existing store fails.
    pub fn open(path: impl Into<PathBuf>) -> io::Result<Self> {
        let path = path.into();
        let consumed = match fs::read(&path) {
            Ok(bytes) => serde_json::from_slice(&bytes).map_err(|e| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("corrupt downgrade nonce store: {e}"),
                )
            })?,
            Err(e) if e.kind() == io::ErrorKind::NotFound => BTreeMap::new(),
            Err(e) => return Err(e),
        };
        Ok(Self { path, consumed })
    }

    /// Path of the durable backing file.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    fn persist(path: &Path, consumed: &BTreeMap<Hex<16>, Timestamp>) -> io::Result<()> {
        let bytes = serde_json::to_vec(consumed)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
        }
        let mut tmp_name = path
            .file_name()
            .map(ToOwned::to_owned)
            .unwrap_or_else(|| std::ffi::OsString::from("tuf-downgrade-nonces"));
        tmp_name.push(format!(".tmp.{}", std::process::id()));
        let tmp_path = path.with_file_name(tmp_name);
        let mut file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(&tmp_path)?;
        file.write_all(&bytes)?;
        file.sync_all()?;
        drop(file);
        fs::rename(&tmp_path, path)?;
        Ok(())
    }
}

impl DowngradeNonceStore for FileDowngradeNonceStore {
    fn is_nonce_consumed(&self, nonce: &[u8; 16]) -> bool {
        self.consumed.contains_key(&Hex::from_bytes(*nonce))
    }

    fn consume_nonce(
        &mut self,
        grant: VerifiedDowngradeGrant,
        now: Timestamp,
    ) -> Result<(), String> {
        let mut next = self.consumed.clone();
        next.retain(|_, exp| *exp > now);
        let key = Hex::from_bytes(grant.nonce);
        if next.contains_key(&key) {
            return Err("downgrade token nonce already consumed".to_owned());
        }
        if next.len() >= MAX_CONSUMED_DOWNGRADE_NONCES {
            return Err("downgrade nonce store saturated with unexpired nonces".to_owned());
        }
        next.insert(key, grant.expires);
        Self::persist(&self.path, &next)
            .map_err(|e| format!("failed to persist consumed downgrade nonce: {e}"))?;
        self.consumed = next;
        Ok(())
    }
}

impl PlannedTufUpdate {
    /// Converts this verified TUF target into an [`UpdateManifest`] for
    /// [`Installer`] implementations that take a manifest.
    #[must_use]
    pub fn to_manifest(&self) -> UpdateManifest {
        let channel = match self.target.channel {
            TufChannel::Stable => Channel::Stable,
            TufChannel::Beta | TufChannel::Canary => Channel::Preview,
        };
        UpdateManifest {
            manifest_version: self.targets_version,
            version: self.target.version,
            channel,
            arch: self.target.platform.to_arch(),
            min_from_version: self.target.min_from_version,
            requires_reboot: self.target.requires_reboot,
            sha256: self.target.sha256,
            sha512: self.target.sha512,
            size: self.target.length,
            release_notes_url: self.target.release_notes_url.clone(),
            issued_at: self.issued_at,
            expires_at: self.expires_at,
        }
    }
}

/// Why a TUF-verified update was blocked or refused.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TufBlocked {
    /// Policy mode, rollout bucket, decision rule, or pre-flight check blocked it.
    Policy(Blocked),
    /// Short-lived `timestamp` metadata is expired; `update.metadata_stale`
    /// was raised and enforcement continues uninterrupted.
    MetadataStale,
    /// TUF chain verification failed (signature, rollback, mix-and-match,
    /// endless-data, root chain gap, etc.).
    Tuf(TufError),
    /// The offered version/platform/channel is not listed in verified `targets`.
    TargetNotFound,
}

impl fmt::Display for TufBlocked {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Policy(b) => b.fmt(f),
            Self::MetadataStale => write!(
                f,
                "TUF timestamp metadata is expired ({EVENT_METADATA_STALE}); update refused while enforcement continues"
            ),
            Self::Tuf(e) => e.fmt(f),
            Self::TargetNotFound => {
                f.write_str("offered version, platform and channel not found in TUF targets")
            }
        }
    }
}

/// Plans an update using the full 4-role TUF chain (`root` rotation ->
/// `timestamp` -> `snapshot` -> `targets`).
///
/// On expired `timestamp` metadata, this refuses the update with
/// [`TufBlocked::MetadataStale`], logs `update.metadata_stale`, records
/// [`UpdateSignal::MetadataStale`] in `sink`, and leaves `tuf_state` unchanged.
///
/// # Errors
///
/// Returns [`TufBlocked`] if policy, TUF verification, decision rules, or
/// pre-flight checks block the update.
pub fn plan_tuf(
    policy: &UpdatePolicy,
    state: &DeviceState,
    tuf_state: &mut TufClientState,
    input: &TufPlanInput<'_>,
    sink: &mut impl UpdateSignalSink,
) -> Result<Option<PlannedTufUpdate>, TufBlocked> {
    plan_tuf_inner(policy, state, tuf_state, input, sink, |_| false)
}

/// Plans an update like [`plan_tuf`], also consulting an external durable
/// [`DowngradeNonceStore`] so downgrade tokens already consumed before a
/// restart are rejected during planning.
///
/// # Errors
///
/// Returns [`TufBlocked`] if policy, TUF verification, downgrade replay/target
/// checks, decision rules, or pre-flight checks block the update.
pub fn plan_tuf_with_nonce_store(
    policy: &UpdatePolicy,
    state: &DeviceState,
    tuf_state: &mut TufClientState,
    nonce_store: &impl DowngradeNonceStore,
    input: &TufPlanInput<'_>,
    sink: &mut impl UpdateSignalSink,
) -> Result<Option<PlannedTufUpdate>, TufBlocked> {
    plan_tuf_inner(policy, state, tuf_state, input, sink, |nonce| {
        nonce_store.is_nonce_consumed(nonce)
    })
}

fn plan_tuf_inner(
    policy: &UpdatePolicy,
    state: &DeviceState,
    tuf_state: &mut TufClientState,
    input: &TufPlanInput<'_>,
    sink: &mut impl UpdateSignalSink,
    external_nonce_unavailable: impl Fn(&[u8; 16]) -> bool,
) -> Result<Option<PlannedTufUpdate>, TufBlocked> {
    match policy.mode {
        Mode::Off => return Err(TufBlocked::Policy(Blocked::Off)),
        Mode::Manual if !input.requested => return Err(TufBlocked::Policy(Blocked::NotRequested)),
        Mode::Manual => {}
        Mode::Auto => {
            if !input.requested
                && !in_rollout(input.device, input.offer.rollout, input.offer.percent)
            {
                return Err(TufBlocked::Policy(Blocked::NotInRollout));
            }
        }
    }

    let verified =
        match tuf_state.verify_and_advance(&input.bundle, input.now, SkewTolerance::DEFAULT) {
            Ok(v) => v,
            Err(TufError::MetadataStale) => {
                tracing::warn!(
                    event = EVENT_METADATA_STALE,
                    last_timestamp_version = tuf_state.timestamp_version,
                    "TUF timestamp metadata expired; refusing update while enforcement continues"
                );
                sink.record(UpdateSignal::MetadataStale {
                    last_timestamp_version: tuf_state.timestamp_version,
                    observed_at: input.now,
                });
                return Err(TufBlocked::MetadataStale);
            }
            Err(e) => return Err(TufBlocked::Tuf(e)),
        };

    let Some(platform) = input.arch.map(TufPlatform::from_arch) else {
        return Err(TufBlocked::Policy(Blocked::Refused(UpdateError::WrongArch)));
    };

    let Some(target) = verified
        .targets
        .find(input.offer.version, platform, input.channel)
    else {
        return Err(TufBlocked::TargetNotFound);
    };

    let verified_downgrade = if target.version < input.running && target.allow_downgrade {
        match (input.downgrade_token, input.trust_set) {
            (Some(token), Some(trust_set)) => verify_downgrade_token(
                token,
                trust_set,
                input.device,
                input.tenant,
                target,
                input.now,
                SkewTolerance::DEFAULT,
                |nonce| {
                    tuf_state.is_downgrade_nonce_consumed(nonce)
                        || external_nonce_unavailable(nonce)
                },
            )
            .ok(),
            _ => None,
        }
    } else {
        None
    };

    match decide_target(
        target,
        input.offer.version,
        input.running,
        Some(platform),
        input.channel,
        verified_downgrade.as_ref(),
    ) {
        Decision::Current => Ok(None),
        Decision::Refuse(e) => Err(TufBlocked::Policy(Blocked::Refused(e))),
        Decision::Install => {
            preflight(policy, state, target.length).map_err(TufBlocked::Policy)?;
            if let Some(grant) = verified_downgrade {
                tuf_state
                    .consume_downgrade_nonce(grant, input.now)
                    .map_err(|e| TufBlocked::Policy(Blocked::Refused(e)))?;
            }
            Ok(Some(PlannedTufUpdate {
                root: verified.root,
                target: target.clone(),
                targets_version: verified.targets.version,
                issued_at: verified.timestamp.issued_at,
                expires_at: verified.timestamp.expires_at,
                downgrade_grant: verified_downgrade,
            }))
        }
    }
}

/// Extension of [`Staging`] that can read staged bytes back for Authenticode
/// publisher SPKI pin verification.
pub trait TufStaging: Staging {
    /// Reads the staged package bytes, bounded to `max_bytes`.
    ///
    /// # Errors
    ///
    /// Returns an I/O error if reading fails or the staged file exceeds `max_bytes`.
    fn read_staged_bytes(&self, max_bytes: u64) -> std::io::Result<Vec<u8>>;
}

/// How a TUF package download and Authenticode pin verification ended.
#[derive(Debug, PartialEq, Eq)]
pub enum TufDownloadOutcome {
    /// Package length, SHA-256, SHA-512, and Authenticode publisher SPKI pin
    /// all verified.
    Verified(VerifiedPublisher),
    /// Download was interrupted; the next attempt resumes.
    Interrupted(String),
    /// Server sent more bytes than `target.length` (endless-data attack);
    /// staged file was cleared.
    EndlessData,
    /// Package length or SHA-256/SHA-512 digest did not match; staged file
    /// was cleared.
    Corrupt,
    /// Authenticode signature or publisher SPKI pin check failed; staged file
    /// was cleared.
    PublisherPinRejected(PublisherPinError),
}

/// Downloads the package for `planned`, enforcing the declared length cap
/// (endless-data protection), checking SHA-256 and SHA-512, and verifying the
/// Authenticode signature against pinned publisher SPKIs (from `planned.root`,
/// `planned.target`, and any `extra_publisher_pins`).
pub async fn download_and_verify_tuf(
    planned: &PlannedTufUpdate,
    extra_publisher_pins: &[Sha256Hex],
    staging: &mut impl TufStaging,
    from: &impl Downloader,
    sink: &mut impl UpdateSignalSink,
) -> TufDownloadOutcome {
    let target = &planned.target;
    if staging.len() > target.length {
        staging.clear();
    }
    while staging.len() < target.length {
        let offset = staging.len();
        let want = usize::try_from(target.length - offset)
            .unwrap_or(usize::MAX)
            .min(PACKAGE_CHUNK);
        let bytes = match from.fetch(offset, want).await {
            Ok(b) => b,
            Err(e) => return TufDownloadOutcome::Interrupted(e),
        };
        if bytes.is_empty() {
            return TufDownloadOutcome::Interrupted("the server sent no bytes".to_owned());
        }
        if bytes.len() > want {
            staging.clear();
            return TufDownloadOutcome::EndlessData;
        }
        if let Err(e) = staging.append(&bytes) {
            return TufDownloadOutcome::Interrupted(e.to_string());
        }
    }

    match staging.digests() {
        Ok(d) => match target.check_package(&d) {
            Ok(()) => {}
            Err(TufError::EndlessData(_)) => {
                staging.clear();
                return TufDownloadOutcome::EndlessData;
            }
            Err(_) => {
                staging.clear();
                return TufDownloadOutcome::Corrupt;
            }
        },
        Err(e) => return TufDownloadOutcome::Interrupted(e.to_string()),
    }

    let bytes = match staging.read_staged_bytes(target.length) {
        Ok(b) => b,
        Err(e) => return TufDownloadOutcome::Interrupted(e.to_string()),
    };

    match target.verify_package_bytes(&bytes, &planned.root, extra_publisher_pins) {
        Ok(publisher) => TufDownloadOutcome::Verified(publisher),
        Err(TufError::PublisherPin(err)) => {
            staging.clear();
            tracing::warn!(
                event = "update.publisher_pin_rejected",
                target = target.name.as_str(),
                reason = %err,
                "staged update package rejected by Authenticode publisher SPKI pin check"
            );
            sink.record(UpdateSignal::PublisherPinRejected {
                target: target.name.as_str().to_owned(),
                reason: err.to_string(),
            });
            TufDownloadOutcome::PublisherPinRejected(err)
        }
        Err(TufError::EndlessData(_)) => {
            staging.clear();
            TufDownloadOutcome::EndlessData
        }
        Err(_) => {
            staging.clear();
            TufDownloadOutcome::Corrupt
        }
    }
}

/// Re-verifies hashes and Authenticode publisher SPKI pins immediately before
/// invoking `installer` (T-update-04).
///
/// # Errors
///
/// Returns `(UpdateState::Failed, reason)` and clears staging on any mismatch.
pub fn install_tuf(
    planned: &PlannedTufUpdate,
    extra_publisher_pins: &[Sha256Hex],
    staging: &mut impl TufStaging,
    installer: &mut impl Installer,
) -> Result<VerifiedPublisher, (UpdateState, String)> {
    install_tuf_inner(planned, extra_publisher_pins, staging, installer, None)
}

/// Re-verifies hashes, Authenticode publisher SPKI pins, downgrade target
/// binding, and token expiry, then durably consumes any single-use downgrade
/// nonce in `nonce_store` immediately before invoking `installer` (T-update-04).
///
/// # Errors
///
/// Returns `(UpdateState::Failed, reason)` and clears staging on any mismatch,
/// replay, expiry, or persistence failure.
pub fn install_tuf_with_nonce_store(
    planned: &PlannedTufUpdate,
    extra_publisher_pins: &[Sha256Hex],
    staging: &mut impl TufStaging,
    installer: &mut impl Installer,
    nonce_store: &mut impl DowngradeNonceStore,
    now: Timestamp,
) -> Result<VerifiedPublisher, (UpdateState, String)> {
    install_tuf_inner(
        planned,
        extra_publisher_pins,
        staging,
        installer,
        Some((nonce_store, now)),
    )
}

fn install_tuf_inner(
    planned: &PlannedTufUpdate,
    extra_publisher_pins: &[Sha256Hex],
    staging: &mut impl TufStaging,
    installer: &mut impl Installer,
    durable_nonce: Option<(&mut dyn DowngradeNonceStore, Timestamp)>,
) -> Result<VerifiedPublisher, (UpdateState, String)> {
    let bytes = match staging.read_staged_bytes(planned.target.length) {
        Ok(b) => b,
        Err(e) => {
            staging.clear();
            return Err((
                UpdateState::Failed,
                format!("cannot read staged package: {e}"),
            ));
        }
    };
    let publisher =
        match planned
            .target
            .verify_package_bytes(&bytes, &planned.root, extra_publisher_pins)
        {
            Ok(p) => p,
            Err(e) => {
                staging.clear();
                return Err((
                    UpdateState::Failed,
                    format!("staged package failed pre-install verification: {e}"),
                ));
            }
        };
    if let Some(grant) = planned.downgrade_grant {
        let expected = TufDowngradeBinding::from_target(&planned.target);
        if grant.binding != expected {
            staging.clear();
            return Err((
                UpdateState::Failed,
                "downgrade grant target binding does not match staged package".to_owned(),
            ));
        }
        if let Some((store, now)) = durable_nonce {
            if now >= grant.expires {
                staging.clear();
                return Err((
                    UpdateState::Failed,
                    "downgrade grant expired before install".to_owned(),
                ));
            }
            if let Err(reason) = store.consume_nonce(grant, now) {
                staging.clear();
                return Err((UpdateState::Failed, reason));
            }
        }
    }
    let manifest = planned.to_manifest();
    installer
        .install(&manifest)
        .map_err(|e| (UpdateState::Failed, e))?;
    Ok(publisher)
}

#[cfg(test)]
mod tests {
    use super::*;
    use palisade_proto::events::{BoundedVec, Text, Uuid7};
    use palisade_proto::pki::unlock::{Claims, Operation, Operations};
    use palisade_proto::pki::{
        KeyPurpose, KeyStatus, SignatureAlgorithm, Signer as _, SoftwareSigner, TrustedKey,
        Validity,
    };
    use palisade_proto::update::tuf::{
        MetaFileRef, RoleDelegation, RootRoles, SignedTufMetadata, SnapshotMetadata,
        TargetsMetadata, TimestampMetadata, TufKeyPair, TufRole,
    };
    use palisade_proto::update::{PackageDigests, Sha512Hex};

    fn ts(days: i64) -> Timestamp {
        Timestamp::from_unix_micros(1_800_000_000_000_000 + days * 86_400 * 1_000_000).unwrap()
    }

    fn uuid7(seed: u8) -> Uuid7 {
        let mut b = [seed; 16];
        b[6] = 0x70 | (seed & 0x0f);
        b[8] = 0x80 | (seed & 0x3f);
        Uuid7::from_bytes(b).unwrap()
    }

    fn ver(s: &str) -> AgentVersion {
        s.parse().unwrap()
    }

    struct MiniRepo {
        root_doc: RootMetadata,
        targets_key: TufKeyPair,
        snapshot_key: TufKeyPair,
        timestamp_key: TufKeyPair,
    }

    impl MiniRepo {
        fn new() -> Self {
            let root_key = TufKeyPair::generate(SignatureAlgorithm::Ed25519).unwrap();
            let targets_key = TufKeyPair::generate(SignatureAlgorithm::Ed25519).unwrap();
            let snapshot_key = TufKeyPair::generate(SignatureAlgorithm::Ed25519).unwrap();
            let timestamp_key = TufKeyPair::generate(SignatureAlgorithm::Ed25519).unwrap();
            let all_pub = vec![
                root_key.public_key().clone(),
                targets_key.public_key().clone(),
                snapshot_key.public_key().clone(),
                timestamp_key.public_key().clone(),
            ];
            let roles = RootRoles {
                root: RoleDelegation::new(&[root_key.kid()], 1).unwrap(),
                targets: RoleDelegation::new(&[targets_key.kid()], 1).unwrap(),
                snapshot: RoleDelegation::new(&[snapshot_key.kid()], 1).unwrap(),
                timestamp: RoleDelegation::new(&[timestamp_key.kid()], 1).unwrap(),
            };
            let root_doc =
                RootMetadata::new(1, ts(0), ts(365), &all_pub, roles, Vec::new()).unwrap();
            Self {
                root_doc,
                targets_key,
                snapshot_key,
                timestamp_key,
            }
        }

        fn publish(&self, version: u64, targets: Vec<TargetEntry>) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
            let targets_doc = TargetsMetadata {
                spec_version: 1,
                role: TufRole::Targets,
                version,
                issued_at: ts(0),
                expires_at: ts(30),
                targets: BoundedVec::new(targets).unwrap(),
            };
            let targets_bytes =
                SignedTufMetadata::sign(TufRole::Targets, &targets_doc, &[&self.targets_key])
                    .unwrap()
                    .encode(TufRole::Targets)
                    .unwrap();
            let snap_doc = SnapshotMetadata {
                spec_version: 1,
                role: TufRole::Snapshot,
                version,
                issued_at: ts(0),
                expires_at: ts(30),
                targets: MetaFileRef::of(TufRole::Targets, version, &targets_bytes).unwrap(),
            };
            let snap_bytes =
                SignedTufMetadata::sign(TufRole::Snapshot, &snap_doc, &[&self.snapshot_key])
                    .unwrap()
                    .encode(TufRole::Snapshot)
                    .unwrap();
            let ts_doc = TimestampMetadata {
                spec_version: 1,
                role: TufRole::Timestamp,
                version,
                issued_at: ts(0),
                expires_at: ts(7),
                snapshot: MetaFileRef::of(TufRole::Snapshot, version, &snap_bytes).unwrap(),
            };
            let ts_bytes =
                SignedTufMetadata::sign(TufRole::Timestamp, &ts_doc, &[&self.timestamp_key])
                    .unwrap()
                    .encode(TufRole::Timestamp)
                    .unwrap();
            (ts_bytes, snap_bytes, targets_bytes)
        }
    }

    fn make_target(
        name: &str,
        version: &str,
        digest_byte: u8,
        allow_downgrade: bool,
    ) -> TargetEntry {
        TargetEntry {
            name: Text::new(name).unwrap(),
            length: 1024,
            sha256: Sha256Hex::from_bytes([digest_byte; 32]),
            sha512: Sha512Hex::from_bytes([digest_byte; 64]),
            version: ver(version),
            platform: TufPlatform::WindowsX64,
            channel: TufChannel::Stable,
            min_from_version: ver("0.1.0"),
            allow_downgrade,
            requires_reboot: false,
            release_notes_url: None,
            publisher_spki_pins: BoundedVec::new(Vec::new()).unwrap(),
        }
    }

    #[test]
    fn plan_tuf_enforces_target_binding_and_burns_downgrade_nonce_against_replay() {
        let repo = MiniRepo::new();
        let target_020 = make_target("Palisade-0.2.0-x64.msi", "0.2.0", 0xaa, true);
        let target_010 = make_target("Palisade-0.1.0-x64.msi", "0.1.0", 0xbb, true);
        let (ts_bytes, snap_bytes, targets_bytes) =
            repo.publish(1, vec![target_020.clone(), target_010.clone()]);
        let bundle = TufMetadataBundle {
            root_chain: &[],
            timestamp: &ts_bytes,
            snapshot: &snap_bytes,
            targets: &targets_bytes,
        };

        let mut signer = SoftwareSigner::new();
        let root_ca = signer
            .generate(KeyPurpose::RootCa, SignatureAlgorithm::EcdsaP384Sha384)
            .unwrap();
        let unlock_kid = signer
            .generate(KeyPurpose::UnlockToken, SignatureAlgorithm::Ed25519)
            .unwrap();
        let validity = Validity::new(ts(-10), ts(365)).unwrap();
        let mut trust = TrustSet::new(
            1,
            ts(0),
            &[
                SignatureAlgorithm::EcdsaP384Sha384,
                SignatureAlgorithm::Ed25519,
            ],
        )
        .unwrap();
        trust
            .add_trust_key(
                TrustedKey::new(
                    signer.public_key(&root_ca).unwrap(),
                    KeyPurpose::RootCa,
                    SignatureAlgorithm::EcdsaP384Sha384,
                    KeyStatus::Active,
                    validity,
                )
                .unwrap(),
            )
            .unwrap();
        trust
            .add_unlock_key(
                TrustedKey::new(
                    signer.public_key(&unlock_kid).unwrap(),
                    KeyPurpose::UnlockToken,
                    SignatureAlgorithm::Ed25519,
                    KeyStatus::Active,
                    validity,
                )
                .unwrap(),
            )
            .unwrap();

        let device = HostId(uuid7(2));
        let tenant = TenantId(uuid7(3));
        let binding_020 = TufDowngradeBinding::from_target(&target_020);
        let token_020 = UnlockToken::sign(
            Claims {
                kid: unlock_kid,
                device,
                tenant,
                ops: Operations::DOWNGRADE,
                not_before: ts(0),
                expires: ts(5),
                nonce: [0x42; 16],
                issuer: uuid7(9),
                reason: binding_020.canonical_reason(),
                ticket: None,
                single_use: true,
            },
            &signer,
        )
        .unwrap();
        let multi_op_token = UnlockToken::sign(
            Claims {
                kid: unlock_kid,
                device,
                tenant,
                ops: Operations::new(&[Operation::Downgrade, Operation::Stop]).unwrap(),
                not_before: ts(0),
                expires: ts(5),
                nonce: [0x43; 16],
                issuer: uuid7(9),
                reason: binding_020.canonical_reason(),
                ticket: None,
                single_use: true,
            },
            &signer,
        )
        .unwrap();

        let policy = UpdatePolicy {
            mode: Mode::Auto,
            ..UpdatePolicy::default()
        };
        let device_state = DeviceState {
            local_time: Some((1, 10)),
            free_disk: 1024 * 1024 * 1024,
            battery_pct: Some(90),
            on_mains: true,
            reboot_pending: false,
            do_not_disturb: false,
        };
        let offer_010 = UpdateOffer {
            version: ver("0.1.0"),
            rollout: uuid7(10),
            percent: 100,
        };
        let offer_020 = UpdateOffer {
            version: ver("0.2.0"),
            rollout: uuid7(11),
            percent: 100,
        };

        let mut client = TufClientState::new(repo.root_doc.clone()).unwrap();
        let mut sink = RecordingSignalSink::new();

        // Multi-op token MUST be rejected.
        let multi_input = TufPlanInput {
            offer: &offer_020,
            requested: true,
            device,
            tenant,
            running: ver("0.3.0"),
            arch: Some(Arch::X86_64),
            channel: TufChannel::Stable,
            bundle,
            trust_set: Some(&trust),
            downgrade_token: Some(&multi_op_token),
            now: ts(1),
        };
        assert_eq!(
            plan_tuf(&policy, &device_state, &mut client, &multi_input, &mut sink),
            Err(TufBlocked::Policy(Blocked::Refused(UpdateError::Downgrade)))
        );

        // Token bound to 0.2.0 MUST NOT authorize downgrade to 0.1.0 (and MUST NOT burn its nonce).
        let wrong_target_input = TufPlanInput {
            offer: &offer_010,
            requested: true,
            device,
            tenant,
            running: ver("0.3.0"),
            arch: Some(Arch::X86_64),
            channel: TufChannel::Stable,
            bundle,
            trust_set: Some(&trust),
            downgrade_token: Some(&token_020),
            now: ts(1),
        };
        assert_eq!(
            plan_tuf(
                &policy,
                &device_state,
                &mut client,
                &wrong_target_input,
                &mut sink
            ),
            Err(TufBlocked::Policy(Blocked::Refused(UpdateError::Downgrade)))
        );
        assert!(!client.is_downgrade_nonce_consumed(&[0x42; 16]));

        // Token bound to 0.2.0 succeeds ONCE for 0.2.0...
        let good_input = TufPlanInput {
            offer: &offer_020,
            requested: true,
            device,
            tenant,
            running: ver("0.3.0"),
            arch: Some(Arch::X86_64),
            channel: TufChannel::Stable,
            bundle,
            trust_set: Some(&trust),
            downgrade_token: Some(&token_020),
            now: ts(1),
        };
        let planned = plan_tuf(&policy, &device_state, &mut client, &good_input, &mut sink)
            .unwrap()
            .unwrap();
        assert_eq!(planned.target.version, ver("0.2.0"));
        assert_eq!(planned.downgrade_grant.unwrap().nonce, [0x42; 16]);
        assert!(client.is_downgrade_nonce_consumed(&[0x42; 16]));

        // ...and replaying the exact same unexpired token is REJECTED!
        assert_eq!(
            plan_tuf(&policy, &device_state, &mut client, &good_input, &mut sink),
            Err(TufBlocked::Policy(Blocked::Refused(UpdateError::Downgrade)))
        );
    }

    #[test]
    fn file_downgrade_nonce_store_persists_across_restarts_and_blocks_replay() {
        let tmp_dir =
            std::env::temp_dir().join(format!("palisade-tuf-nonce-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp_dir);
        let store_path = tmp_dir.join("downgrade_nonces.json");

        let grant = VerifiedDowngradeGrant {
            nonce: [0x99; 16],
            expires: ts(10),
            binding: TufDowngradeBinding {
                version: ver("0.2.0"),
                platform: TufPlatform::WindowsX64,
                sha256: Sha256Hex::from_bytes([0xaa; 32]),
            },
        };

        let mut store = FileDowngradeNonceStore::open(&store_path).unwrap();
        assert!(!store.is_nonce_consumed(&grant.nonce));
        store.consume_nonce(grant, ts(1)).unwrap();
        assert!(store.is_nonce_consumed(&grant.nonce));
        assert!(store.consume_nonce(grant, ts(2)).is_err());

        // Re-open after simulated restart: nonce remains durably consumed.
        let mut reopened = FileDowngradeNonceStore::open(&store_path).unwrap();
        assert!(reopened.is_nonce_consumed(&grant.nonce));
        assert!(reopened.consume_nonce(grant, ts(3)).is_err());

        // Dummy check that PackageDigests / Sha512Hex remain unused-free.
        let _ = PackageDigests::of(b"ok");
        let _ = fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn plan_tuf_with_nonce_store_blocks_replay_across_restarts() {
        let tmp_dir = std::env::temp_dir().join(format!(
            "palisade-tuf-plan-nonce-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&tmp_dir);
        let store_path = tmp_dir.join("downgrade_nonces.json");

        let repo = MiniRepo::new();
        let target_020 = make_target("Palisade-0.2.0-x64.msi", "0.2.0", 0xaa, true);
        let (ts_bytes, snap_bytes, targets_bytes) = repo.publish(1, vec![target_020.clone()]);
        let bundle = TufMetadataBundle {
            root_chain: &[],
            timestamp: &ts_bytes,
            snapshot: &snap_bytes,
            targets: &targets_bytes,
        };

        let mut signer = SoftwareSigner::new();
        let root_ca = signer
            .generate(KeyPurpose::RootCa, SignatureAlgorithm::EcdsaP384Sha384)
            .unwrap();
        let unlock_kid = signer
            .generate(KeyPurpose::UnlockToken, SignatureAlgorithm::Ed25519)
            .unwrap();
        let validity = Validity::new(ts(-10), ts(365)).unwrap();
        let mut trust = TrustSet::new(
            1,
            ts(0),
            &[
                SignatureAlgorithm::EcdsaP384Sha384,
                SignatureAlgorithm::Ed25519,
            ],
        )
        .unwrap();
        trust
            .add_trust_key(
                TrustedKey::new(
                    signer.public_key(&root_ca).unwrap(),
                    KeyPurpose::RootCa,
                    SignatureAlgorithm::EcdsaP384Sha384,
                    KeyStatus::Active,
                    validity,
                )
                .unwrap(),
            )
            .unwrap();
        trust
            .add_unlock_key(
                TrustedKey::new(
                    signer.public_key(&unlock_kid).unwrap(),
                    KeyPurpose::UnlockToken,
                    SignatureAlgorithm::Ed25519,
                    KeyStatus::Active,
                    validity,
                )
                .unwrap(),
            )
            .unwrap();

        let device = HostId(uuid7(2));
        let tenant = TenantId(uuid7(3));
        let binding = TufDowngradeBinding::from_target(&target_020);
        let token = UnlockToken::sign(
            Claims {
                kid: unlock_kid,
                device,
                tenant,
                ops: Operations::DOWNGRADE,
                not_before: ts(0),
                expires: ts(5),
                nonce: [0x55; 16],
                issuer: uuid7(9),
                reason: binding.canonical_reason(),
                ticket: None,
                single_use: true,
            },
            &signer,
        )
        .unwrap();

        let policy = UpdatePolicy {
            mode: Mode::Auto,
            ..UpdatePolicy::default()
        };
        let device_state = DeviceState {
            local_time: Some((1, 10)),
            free_disk: 1024 * 1024 * 1024,
            battery_pct: Some(90),
            on_mains: true,
            reboot_pending: false,
            do_not_disturb: false,
        };
        let offer = UpdateOffer {
            version: ver("0.2.0"),
            rollout: uuid7(12),
            percent: 100,
        };
        let input = TufPlanInput {
            offer: &offer,
            requested: true,
            device,
            tenant,
            running: ver("0.3.0"),
            arch: Some(Arch::X86_64),
            channel: TufChannel::Stable,
            bundle,
            trust_set: Some(&trust),
            downgrade_token: Some(&token),
            now: ts(1),
        };

        let mut store = FileDowngradeNonceStore::open(&store_path).unwrap();
        let mut client1 = TufClientState::new(repo.root_doc.clone()).unwrap();
        let mut sink = RecordingSignalSink::new();
        let planned = plan_tuf_with_nonce_store(
            &policy,
            &device_state,
            &mut client1,
            &store,
            &input,
            &mut sink,
        )
        .unwrap()
        .unwrap();
        store
            .consume_nonce(planned.downgrade_grant.unwrap(), ts(1))
            .unwrap();

        // Simulated restart: fresh TufClientState + reloaded FileDowngradeNonceStore blocks replay.
        let reloaded = FileDowngradeNonceStore::open(&store_path).unwrap();
        let mut client2 = TufClientState::new(repo.root_doc.clone()).unwrap();
        assert_eq!(
            plan_tuf_with_nonce_store(
                &policy,
                &device_state,
                &mut client2,
                &reloaded,
                &input,
                &mut sink,
            ),
            Err(TufBlocked::Policy(Blocked::Refused(UpdateError::Downgrade)))
        );

        let _ = fs::remove_dir_all(&tmp_dir);
    }
}
