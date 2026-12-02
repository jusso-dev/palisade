//! TUF-style 4-role update verification and Authenticode publisher SPKI pin
//! enforcement for the endpoint agent (#66, #226).
//!
//! Every check fails closed and leaves the running agent and active policy
//! enforcement untouched (ADR 0018). Expired `timestamp` metadata refuses the
//! update and raises [`EVENT_METADATA_STALE`] (`update.metadata_stale`).

#![forbid(unsafe_code)]

use std::fmt;

use palisade_proto::events::{HostId, Sha256Hex, TenantId, Timestamp};
use palisade_proto::pki::unlock::UnlockToken;
use palisade_proto::pki::{SkewTolerance, TrustSet};
use palisade_proto::update::publisher::{PublisherPinError, VerifiedPublisher};
use palisade_proto::update::tuf::{
    EVENT_METADATA_STALE, RootMetadata, TargetEntry, TufChannel, TufClientState, TufError,
    TufMetadataBundle, TufPlatform, decide_target, verify_downgrade_token,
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

    let downgrade_token_verified = match (input.downgrade_token, input.trust_set) {
        (Some(token), Some(trust_set)) => verify_downgrade_token(
            token,
            trust_set,
            input.device,
            input.tenant,
            input.now,
            SkewTolerance::DEFAULT,
        )
        .is_ok(),
        _ => false,
    };

    match decide_target(
        target,
        input.offer.version,
        input.running,
        Some(platform),
        input.channel,
        downgrade_token_verified,
    ) {
        Decision::Current => Ok(None),
        Decision::Refuse(e) => Err(TufBlocked::Policy(Blocked::Refused(e))),
        Decision::Install => {
            preflight(policy, state, target.length).map_err(TufBlocked::Policy)?;
            Ok(Some(PlannedTufUpdate {
                root: verified.root,
                target: target.clone(),
                targets_version: verified.targets.version,
                issued_at: verified.timestamp.issued_at,
                expires_at: verified.timestamp.expires_at,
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
    let manifest = planned.to_manifest();
    installer
        .install(&manifest)
        .map_err(|e| (UpdateState::Failed, e))?;
    Ok(publisher)
}
