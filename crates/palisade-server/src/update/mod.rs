//! Server-side agent self-update rollouts, rings, health gates, batch
//! throttling, update history and signed package serving (#66).
//!
//! The server never holds `update-signing` keys: it stores release artefacts
//! (`UpdateRoot`, `SignedManifest`, and installer package bytes) produced by
//! the release pipeline, verifies their structure and digests when uploaded,
//! assigns devices to staged rollout rings (`canary`, `early`, `broad`),
//! enforces `max_concurrent_pct` and `max_per_hour` throttling, tracks the
//! last 20 update history entries per device, halts active rollouts immediately
//! when an incoming report trips a health gate, and evaluates ring promotion
//! when an update-capable device checks in or an operator requests evaluation.
//! Each evaluation advances at most one ring, after soak time, outstanding
//! reservations and health criteria have been checked.

#![forbid(unsafe_code)]

mod persistence;
pub mod routes;
pub(crate) mod source;

use std::collections::{BTreeMap, VecDeque};
use std::fmt;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use palisade_proto::events::{HostId, Sha256Hex, TenantId, Timestamp, Uuid7};
use palisade_proto::pki::{SkewTolerance, UpdateRootPointer};
use palisade_proto::update::{
    AgentVersion, Arch, Channel, MAX_MANIFEST_BYTES, MAX_PACKAGE, MAX_ROOT_BYTES, PackageDigests,
    SignedManifest, UpdateManifest, UpdateOffer, UpdateReport, UpdateRoot, UpdateState, in_rollout,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

/// Maximum update history entries kept per device (matching #66).
pub const MAX_DEVICE_HISTORY: usize = 20;
/// Default TTL (in seconds) for an unacknowledged offer reservation before its
/// concurrency slot is reclaimed for other devices.
pub const DEFAULT_OFFER_RESERVATION_TTL_SECS: u64 = 3_600;
/// Duration of the per-hour offer throttle window, in microseconds.
const ONE_HOUR_MICROS: i64 = 3_600_000_000;
/// Microseconds per hour for soak duration calculations.
const HOUR_MICROS: i64 = 3_600_000_000;

const fn default_offer_reservation_ttl_secs() -> u64 {
    DEFAULT_OFFER_RESERVATION_TTL_SECS
}

/// Staged rollout ring, ordered from earliest to broadest.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RolloutRing {
    /// First small cohort verifying the release before wider adoption.
    Canary,
    /// Intermediate cohort after the canary soak passes.
    Early,
    /// Full fleet rollout.
    Broad,
}

impl RolloutRing {
    /// The next ring in the progression, or `None` after [`Self::Broad`].
    #[must_use]
    pub const fn next(self) -> Option<Self> {
        match self {
            Self::Canary => Some(Self::Early),
            Self::Early => Some(Self::Broad),
            Self::Broad => None,
        }
    }
}

/// Percentage share offered to each ring.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RingSchedule {
    /// Percentage of devices in the canary ring (0..=100).
    pub canary_percent: u8,
    /// Percentage of devices in the early ring (0..=100).
    pub early_percent: u8,
    /// Percentage of devices in the broad ring (1..=100).
    pub broad_percent: u8,
}

impl Default for RingSchedule {
    fn default() -> Self {
        Self {
            canary_percent: 5,
            early_percent: 25,
            broad_percent: 100,
        }
    }
}

impl RingSchedule {
    /// Validates monotonic ring percentages within `0..=100`.
    ///
    /// # Errors
    ///
    /// [`UpdateStoreError::InvalidConfig`] if percentages exceed 100, decrease
    /// across rings, or leave `broad_percent` at 0.
    pub const fn validate(self) -> Result<(), UpdateStoreError> {
        if self.canary_percent > self.early_percent
            || self.early_percent > self.broad_percent
            || self.broad_percent == 0
            || self.broad_percent > 100
        {
            return Err(UpdateStoreError::InvalidConfig(
                "ring percentages must satisfy canary <= early <= broad and 1 <= broad <= 100",
            ));
        }
        Ok(())
    }

    /// The rollout percentage for `ring`.
    #[must_use]
    pub const fn percent_for(self, ring: RolloutRing) -> u8 {
        match ring {
            RolloutRing::Canary => self.canary_percent,
            RolloutRing::Early => self.early_percent,
            RolloutRing::Broad => self.broad_percent,
        }
    }
}

/// Health gate criteria that govern automatic ring promotion and halt (#66).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HealthGate {
    /// Hours a ring must soak before automatic promotion.
    pub soak_hours: u32,
    /// Minimum distinct devices that must succeed since the last cohort expansion.
    pub min_succeeded: usize,
    /// Maximum allowed failure/rollback share in basis points (`0..=10_000`; 500 = 5%).
    pub max_failure_rate_bps: u16,
    /// Immediately halt the rollout if any device rolls back.
    pub halt_on_any_rollback: bool,
}

impl Default for HealthGate {
    fn default() -> Self {
        Self {
            soak_hours: 24,
            min_succeeded: 1,
            max_failure_rate_bps: 500,
            halt_on_any_rollback: true,
        }
    }
}

impl HealthGate {
    /// Validates health gate bounds.
    ///
    /// # Errors
    ///
    /// [`UpdateStoreError::InvalidConfig`] if `max_failure_rate_bps > 10_000`.
    pub const fn validate(self) -> Result<(), UpdateStoreError> {
        if self.max_failure_rate_bps > 10_000 {
            return Err(UpdateStoreError::InvalidConfig(
                "max_failure_rate_bps must be at most 10000",
            ));
        }
        Ok(())
    }
}

/// Server-enforced batch throttling for update offers (#66).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ThrottlePolicy {
    /// Maximum percentage of the fleet allowed in-flight concurrently (0..=100;
    /// 100 means no concurrency cap).
    pub max_concurrent_pct: u8,
    /// Maximum new offers granted per rolling hour (`0` means unlimited).
    pub max_per_hour: u32,
    /// Seconds before an unacknowledged offer reservation (where the device has
    /// never reported progress) is reclaimed so offline devices cannot starve
    /// concurrency slots (`0` disables expiry; default 3600).
    #[serde(default = "default_offer_reservation_ttl_secs")]
    pub offer_reservation_ttl_secs: u64,
}

impl Default for ThrottlePolicy {
    fn default() -> Self {
        Self {
            max_concurrent_pct: 10,
            max_per_hour: 100,
            offer_reservation_ttl_secs: DEFAULT_OFFER_RESERVATION_TTL_SECS,
        }
    }
}

impl ThrottlePolicy {
    /// Validates throttle settings.
    ///
    /// # Errors
    ///
    /// [`UpdateStoreError::InvalidConfig`] if `max_concurrent_pct > 100`.
    pub const fn validate(self) -> Result<(), UpdateStoreError> {
        if self.max_concurrent_pct > 100 {
            return Err(UpdateStoreError::InvalidConfig(
                "max_concurrent_pct must be between 0 and 100",
            ));
        }
        Ok(())
    }
}

/// Lifecycle state of a rollout.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum RolloutStatus {
    /// Actively offering updates to eligible devices in the current ring.
    Active,
    /// Paused by an administrator; no new offers are handed out until resumed.
    Paused,
    /// Halted automatically by a health gate or manually by an administrator.
    Halted {
        /// Why the rollout was halted.
        reason: String,
    },
    /// Completed broad ring soak and finished successfully.
    Completed,
}

/// One historical update report recorded for a device (last [`MAX_DEVICE_HISTORY`] kept).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateHistoryEntry {
    /// Target version reported.
    pub version: AgentVersion,
    /// Reported update state.
    pub state: UpdateState,
    /// Optional detail or failure reason.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// When the server recorded the report.
    pub at: Timestamp,
}

/// Latest reported status for one device within a rollout.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceRolloutState {
    /// Current state reported by the device.
    pub state: UpdateState,
    /// Optional detail or failure reason.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// When the state was last updated.
    pub updated_at: Timestamp,
}

/// A verified release bundle stored on the server for serving to agents.
#[derive(Clone, Debug)]
pub struct StoredRelease {
    manifest_sha256: Sha256Hex,
    /// Parsed manifest fields.
    pub manifest: UpdateManifest,
    /// Raw signed manifest JSON bytes (served verbatim on `/v1/update/manifest`).
    pub manifest_bytes: Arc<[u8]>,
    /// Raw installer package bytes (served in chunks on `/v1/update/package`).
    pub package_bytes: Arc<[u8]>,
}

/// Public snapshot of a rollout and its aggregate counters.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RolloutSummary {
    /// Rollout identifier (carried in [`UpdateOffer::rollout`]).
    pub id: Uuid7,
    /// Owning tenant.
    pub tenant: TenantId,
    /// Target agent version.
    pub target_version: AgentVersion,
    /// Target CPU architecture.
    pub arch: Arch,
    /// Release channel.
    pub channel: Channel,
    /// Current rollout ring.
    pub ring: RolloutRing,
    /// Current percentage offered within the ring.
    pub percent: u8,
    /// When the current ring started soaking.
    pub ring_started_at: Timestamp,
    /// Current status.
    pub status: RolloutStatus,
    /// Ring percentage schedule.
    pub schedule: RingSchedule,
    /// Health gate criteria.
    pub health_gate: HealthGate,
    /// Batch throttling settings.
    pub throttle: ThrottlePolicy,
    /// Explicit device-group-to-ring assignments.
    pub group_rings: BTreeMap<Uuid7, RolloutRing>,
    /// Number of devices currently in-flight (`Downloading`/`Staged`/`Installing`).
    pub in_flight: usize,
    /// Number of devices that reported [`UpdateState::Succeeded`].
    pub succeeded: usize,
    /// Number of devices that reported [`UpdateState::RolledBack`].
    pub rolled_back: usize,
    /// Number of devices that reported [`UpdateState::Failed`].
    pub failed: usize,
}

/// Outcome of evaluating a rollout's soak period and health gate.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum PromotionOutcome {
    /// Promoted to the next ring.
    Promoted {
        /// New active ring.
        ring: RolloutRing,
        /// New active percentage.
        percent: u8,
    },
    /// Broad ring finished soaking and passed the health gate.
    Completed,
    /// Rollout was automatically halted by the health gate.
    Halted {
        /// Why the gate failed.
        reason: String,
    },
    /// Waiting for soak time, minimum successes, or outstanding reservations.
    Soaking {
        /// Remaining soak seconds (`0` once elapsed).
        remaining_secs: u64,
        /// Current succeeded device count.
        succeeded: usize,
        /// Required minimum succeeded devices.
        min_succeeded: usize,
    },
    /// Rollout is paused, already halted, or already completed.
    NotActive {
        /// Current rollout status.
        status: RolloutStatus,
    },
}

/// Outcome of recording an agent's [`UpdateReport`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReportOutcome {
    /// True when this observation added a history entry.
    pub recorded: bool,
    /// Whether the report matched an active rollout for the target version.
    pub matched_rollout: Option<Uuid7>,
    /// If the report tripped a health gate, the halt reason.
    pub halted_reason: Option<String>,
}

/// Errors returned by [`MemoryUpdateStore`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum UpdateStoreError {
    /// Reading or committing rollout decisions failed.
    Persistence(String),
    /// Configuration or input validation failed.
    InvalidConfig(&'static str),
    /// The update root failed parsing or size validation.
    InvalidRoot(String),
    /// No update root has been published yet.
    NoRoot,
    /// The signed manifest or package failed verification against the root.
    InvalidRelease(String),
    /// Requested release does not exist.
    ReleaseNotFound,
    /// Requested rollout does not exist.
    RolloutNotFound,
    /// Rollout cannot transition from its current state.
    InvalidState(&'static str),
}

impl fmt::Display for UpdateStoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Persistence(msg) => write!(f, "update decision storage: {msg}"),
            Self::InvalidConfig(msg) => f.write_str(msg),
            Self::InvalidRoot(msg) => write!(f, "invalid update root: {msg}"),
            Self::NoRoot => f.write_str("no update root has been published"),
            Self::InvalidRelease(msg) => write!(f, "invalid update release: {msg}"),
            Self::ReleaseNotFound => f.write_str("update release not found"),
            Self::RolloutNotFound => f.write_str("update rollout not found"),
            Self::InvalidState(msg) => f.write_str(msg),
        }
    }
}

impl std::error::Error for UpdateStoreError {}

#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
struct Reservation {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    running_version: Option<AgentVersion>,
    last_activity_at: Timestamp,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct RolloutRecord {
    manifest_sha256: Sha256Hex,
    id: Uuid7,
    tenant: TenantId,
    target_version: AgentVersion,
    min_from_version: AgentVersion,
    arch: Arch,
    channel: Channel,
    ring: RolloutRing,
    percent: u8,
    ring_started_at: Timestamp,
    successes_before_expansion: usize,
    status: RolloutStatus,
    schedule: RingSchedule,
    health_gate: HealthGate,
    throttle: ThrottlePolicy,
    group_rings: BTreeMap<Uuid7, RolloutRing>,
    devices: BTreeMap<HostId, DeviceRolloutState>,
    in_flight: BTreeMap<HostId, Reservation>,
    recent_offers: VecDeque<Timestamp>,
}

impl RolloutRecord {
    fn release_available(&self, releases: &Releases) -> bool {
        releases
            .get(&(self.target_version, arch_key(self.arch)))
            .is_some_and(|release| release.manifest_sha256 == self.manifest_sha256)
    }

    fn evaluate_promotion(&mut self, now: Timestamp) -> PromotionOutcome {
        if self.status != RolloutStatus::Active {
            return PromotionOutcome::NotActive {
                status: self.status.clone(),
            };
        }
        if let Some(reason) = self.check_health_gate_failure() {
            self.status = RolloutStatus::Halted {
                reason: reason.clone(),
            };
            return PromotionOutcome::Halted { reason };
        }
        let (total_succeeded, _, _) = self.counts();
        let succeeded = total_succeeded.saturating_sub(self.successes_before_expansion);
        let remaining_micros = self.remaining_soak_micros(now);
        self.reclaim_stale_offers(now);
        if remaining_micros > 0
            || succeeded < self.health_gate.min_succeeded
            || !self.in_flight.is_empty()
        {
            let remaining_secs = remaining_micros.unsigned_abs().div_ceil(1_000_000);
            return PromotionOutcome::Soaking {
                remaining_secs,
                succeeded,
                min_succeeded: self.health_gate.min_succeeded,
            };
        }
        if let Some(next_ring) = self.ring.next() {
            let next_percent = self.schedule.percent_for(next_ring);
            if next_percent > self.percent
                || self.group_rings.values().any(|&ring| ring == next_ring)
            {
                self.successes_before_expansion = total_succeeded;
            }
            self.ring = next_ring;
            self.percent = next_percent;
            self.ring_started_at = now;
            PromotionOutcome::Promoted {
                ring: next_ring,
                percent: self.percent,
            }
        } else {
            self.status = RolloutStatus::Completed;
            PromotionOutcome::Completed
        }
    }

    fn remaining_soak_micros(&self, now: Timestamp) -> i64 {
        let required_micros = i64::from(self.health_gate.soak_hours).saturating_mul(HOUR_MICROS);
        let elapsed_micros = now
            .unix_micros()
            .saturating_sub(self.ring_started_at.unix_micros());
        required_micros.saturating_sub(elapsed_micros).max(0)
    }

    fn counts(&self) -> (usize, usize, usize) {
        let mut succeeded = 0usize;
        let mut rolled_back = 0usize;
        let mut failed = 0usize;
        for d in self.devices.values() {
            match d.state {
                UpdateState::Succeeded => succeeded += 1,
                UpdateState::RolledBack => rolled_back += 1,
                UpdateState::Failed => failed += 1,
                UpdateState::Blocked
                | UpdateState::Downloading
                | UpdateState::Staged
                | UpdateState::Installing => {}
            }
        }
        (succeeded, rolled_back, failed)
    }

    fn summary(&self) -> RolloutSummary {
        let (succeeded, rolled_back, failed) = self.counts();
        RolloutSummary {
            id: self.id,
            tenant: self.tenant,
            target_version: self.target_version,
            arch: self.arch,
            channel: self.channel,
            ring: self.ring,
            percent: self.percent,
            ring_started_at: self.ring_started_at,
            status: self.status.clone(),
            schedule: self.schedule,
            health_gate: self.health_gate,
            throttle: self.throttle,
            group_rings: self.group_rings.clone(),
            in_flight: self.in_flight.len(),
            succeeded,
            rolled_back,
            failed,
        }
    }

    fn check_health_gate_failure(&self) -> Option<String> {
        let (succeeded, rolled_back, failed) = self.counts();
        if self.health_gate.halt_on_any_rollback && rolled_back > 0 {
            return Some(format!(
                "{rolled_back} device(s) rolled back in {:?} ring",
                self.ring
            ));
        }
        let failures = rolled_back.saturating_add(failed);
        let terminal = succeeded.saturating_add(failures);
        if terminal == 0 {
            return None;
        }
        let rate_bps = u128::try_from(failures)
            .unwrap_or(u128::MAX)
            .saturating_mul(10_000)
            / u128::try_from(terminal).unwrap_or(1).max(1);
        if rate_bps > u128::from(self.health_gate.max_failure_rate_bps) {
            return Some(format!(
                "failure rate {rate_bps} bps exceeded threshold {} bps ({failures}/{terminal} terminal devices)",
                self.health_gate.max_failure_rate_bps
            ));
        }
        None
    }

    fn prune_offers(&mut self, now: Timestamp) {
        let cutoff = now.unix_micros().saturating_sub(ONE_HOUR_MICROS);
        while self
            .recent_offers
            .front()
            .is_some_and(|t| t.unix_micros() <= cutoff)
        {
            self.recent_offers.pop_front();
        }
    }

    fn reclaim_stale_offers(&mut self, now: Timestamp) {
        if self.throttle.offer_reservation_ttl_secs == 0 {
            return;
        }
        let ttl_micros = i64::try_from(self.throttle.offer_reservation_ttl_secs)
            .unwrap_or(i64::MAX)
            .saturating_mul(1_000_000);
        let now_us = now.unix_micros();
        self.in_flight.retain(|_, res| {
            now_us.saturating_sub(res.last_activity_at.unix_micros()) < ttl_micros
        });
    }

    fn device_eligible(&self, device: HostId, group: Option<Uuid7>) -> bool {
        if let Some(g) = group
            && let Some(&assigned_ring) = self.group_rings.get(&g)
        {
            return self.ring >= assigned_ring;
        }
        in_rollout(device, self.id, self.percent)
    }
}

const fn arch_key(arch: Arch) -> u8 {
    match arch {
        Arch::X86_64 => 0,
        Arch::Aarch64 => 1,
    }
}

#[derive(Default)]
struct Inner {
    root: Option<(UpdateRoot, Vec<u8>)>,
    releases: Releases,
    decisions: persistence::Backend,
}

type Releases = BTreeMap<(AgentVersion, u8), StoredRelease>;

#[derive(Default, Serialize, Deserialize)]
struct Decisions {
    rollouts: BTreeMap<Uuid7, RolloutRecord>,
    active_offers: BTreeMap<HostId, BTreeMap<AgentVersion, Uuid7>>,
    history: BTreeMap<HostId, VecDeque<UpdateHistoryEntry>>,
}

/// Context for deciding whether to offer an update to a checking-in device.
#[derive(Clone, Copy, Debug)]
pub struct DeviceOfferContext {
    /// Owning tenant.
    pub tenant: TenantId,
    /// Checking-in device identifier.
    pub device: HostId,
    /// Optional device group identifier (for explicit group-to-ring assignment).
    pub group: Option<Uuid7>,
    /// Agent version currently running on the device.
    pub running_version: AgentVersion,
    /// CPU architecture of the device.
    pub arch: Arch,
    /// Known tenant fleet size (used to compute `max_concurrent_pct`).
    pub fleet_size: usize,
    /// Current server time.
    pub now: Timestamp,
}

/// Parameters for creating a new staged rollout.
#[derive(Clone, Debug)]
pub struct CreateRollout {
    /// Rollout identifier.
    pub id: Uuid7,
    /// Owning tenant.
    pub tenant: TenantId,
    /// Target version (must already be published for `arch`).
    pub target_version: AgentVersion,
    /// Target architecture.
    pub arch: Arch,
    /// Ring percentages.
    pub schedule: RingSchedule,
    /// Health gate criteria.
    pub health_gate: HealthGate,
    /// Concurrency and hourly batching limits.
    pub throttle: ThrottlePolicy,
    /// Optional explicit group-to-ring assignments.
    pub group_rings: BTreeMap<Uuid7, RolloutRing>,
}

/// Verified release cache and rollout decisions (#66). The default store is
/// ephemeral. The development server opens a durable decision backend and
/// repopulates the release cache from its verified source at startup.
#[derive(Default)]
pub struct MemoryUpdateStore {
    inner: Mutex<Inner>,
}

impl fmt::Debug for MemoryUpdateStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let inner = self.lock();
        f.debug_struct("MemoryUpdateStore")
            .field("has_root", &inner.root.is_some())
            .field("releases", &inner.releases.len())
            .finish_non_exhaustive()
    }
}

impl MemoryUpdateStore {
    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Opens durable rollout decisions and loads the signed releases named by the operator.
    /// The source must match the update root in the ceremony-signed trust set.
    ///
    /// # Errors
    ///
    /// Fails on unreadable storage or source, or a mismatched root.
    pub fn open_verified(
        state: &std::path::Path,
        source: &std::path::Path,
        expected: UpdateRootPointer,
        now: Timestamp,
    ) -> Result<Self, String> {
        let store = Self::open(state).map_err(|e| e.to_string())?;
        if source::load(&store, source, now)? != expected {
            return Err("configured update source differs from ceremony update root".into());
        }
        Ok(store)
    }

    pub(crate) fn open(path: &std::path::Path) -> Result<Self, UpdateStoreError> {
        Ok(Self {
            inner: Mutex::new(Inner {
                decisions: persistence::Backend::open(path)?,
                ..Inner::default()
            }),
        })
    }

    fn change<T>(
        &self,
        tenant: TenantId,
        apply: impl FnOnce(&mut Decisions, &Releases) -> T,
    ) -> Result<T, UpdateStoreError> {
        let mut inner = self.lock();
        let Inner {
            decisions,
            releases,
            ..
        } = &mut *inner;
        decisions.change(tenant, |state| apply(state, releases))
    }

    /// Publishes an `UpdateRoot` document after verifying it against `pointer`.
    ///
    /// # Errors
    ///
    /// [`UpdateStoreError::InvalidRoot`] if the root exceeds [`MAX_ROOT_BYTES`]
    /// or fails [`UpdateRoot::open`].
    pub fn set_root(
        &self,
        root_bytes: Vec<u8>,
        pointer: &UpdateRootPointer,
    ) -> Result<UpdateRoot, UpdateStoreError> {
        if root_bytes.len() > MAX_ROOT_BYTES {
            return Err(UpdateStoreError::InvalidRoot(
                "update root exceeds maximum size".to_owned(),
            ));
        }
        let parsed = UpdateRoot::open(&root_bytes, Some(*pointer))
            .map_err(|e| UpdateStoreError::InvalidRoot(e.to_string()))?;
        self.lock().root = Some((parsed.clone(), root_bytes));
        Ok(parsed)
    }

    /// Returns the raw published `UpdateRoot` bytes, if any.
    #[must_use]
    pub fn root_bytes(&self) -> Option<Vec<u8>> {
        self.lock().root.as_ref().map(|(_, bytes)| bytes.clone())
    }

    /// Publishes a signed manifest and its installer package after verifying
    /// signatures against the stored update root and checking package digests.
    ///
    /// # Errors
    ///
    /// [`UpdateStoreError::NoRoot`] if no root has been set,
    /// [`UpdateStoreError::InvalidRelease`] if the manifest or package fails
    /// verification, or [`UpdateStoreError::InvalidState`] if a different
    /// release is already published for the same `(version, arch)`.
    pub fn publish_release(
        &self,
        manifest_bytes: Vec<u8>,
        package_bytes: Vec<u8>,
        now: Timestamp,
    ) -> Result<UpdateManifest, UpdateStoreError> {
        if manifest_bytes.len() > MAX_MANIFEST_BYTES {
            return Err(UpdateStoreError::InvalidRelease(
                "manifest exceeds maximum size".to_owned(),
            ));
        }
        if package_bytes.is_empty() || (package_bytes.len() as u64) > MAX_PACKAGE {
            return Err(UpdateStoreError::InvalidRelease(
                "package size is out of bounds".to_owned(),
            ));
        }
        let mut inner = self.lock();
        let Some((root, _)) = inner.root.as_ref() else {
            return Err(UpdateStoreError::NoRoot);
        };
        let signed = SignedManifest::decode(&manifest_bytes)
            .map_err(|e| UpdateStoreError::InvalidRelease(e.to_string()))?;
        let manifest = signed
            .verify(root, now, SkewTolerance::DEFAULT, None)
            .map_err(|e| UpdateStoreError::InvalidRelease(e.to_string()))?;
        manifest
            .check_package(&PackageDigests::of(&package_bytes))
            .map_err(|e| UpdateStoreError::InvalidRelease(e.to_string()))?;
        let key = (manifest.version, arch_key(manifest.arch));
        if let Some(existing) = inner.releases.get(&key) {
            if existing.manifest_bytes.as_ref() == manifest_bytes.as_slice()
                && existing.package_bytes.as_ref() == package_bytes.as_slice()
            {
                return Ok(existing.manifest.clone());
            }
            return Err(UpdateStoreError::InvalidState(
                "a different release is already published for this version and architecture",
            ));
        }
        inner.releases.insert(
            key,
            StoredRelease {
                manifest: manifest.clone(),
                manifest_sha256: palisade_proto::comms::repo::content_sha256(&manifest_bytes),
                manifest_bytes: Arc::from(manifest_bytes),
                package_bytes: Arc::from(package_bytes),
            },
        );
        Ok(manifest)
    }

    /// Reads a stored release by `(version, arch)`.
    #[must_use]
    pub fn release(&self, version: AgentVersion, arch: Arch) -> Option<StoredRelease> {
        self.lock()
            .releases
            .get(&(version, arch_key(arch)))
            .cloned()
    }

    /// Returns the latest published release for `arch` (by version), if any.
    #[must_use]
    pub fn latest_release(&self, arch: Arch) -> Option<StoredRelease> {
        let ak = arch_key(arch);
        self.lock()
            .releases
            .iter()
            .filter(|((_, a), _)| *a == ak)
            .max_by_key(|((v, _), _)| *v)
            .map(|(_, rel)| rel.clone())
    }

    /// Creates a new rollout starting in [`RolloutRing::Canary`].
    ///
    /// # Errors
    ///
    /// [`UpdateStoreError::InvalidConfig`] if schedule/gate/throttle settings
    /// are invalid (including a zero-percent canary with `min_succeeded > 0`
    /// and no explicit canary group), [`UpdateStoreError::ReleaseNotFound`] if
    /// the target `(version, arch)` release has not been published, or
    /// [`UpdateStoreError::InvalidState`] if `(tenant, id)` already exists.
    pub fn create_rollout(
        &self,
        req: CreateRollout,
        now: Timestamp,
    ) -> Result<RolloutSummary, UpdateStoreError> {
        req.schedule.validate()?;
        req.health_gate.validate()?;
        req.throttle.validate()?;
        if req.schedule.canary_percent == 0
            && req.health_gate.min_succeeded > 0
            && !req
                .group_rings
                .values()
                .any(|&ring| ring == RolloutRing::Canary)
        {
            return Err(UpdateStoreError::InvalidConfig(
                "canary_percent is 0 with min_succeeded > 0 and no canary group assigned",
            ));
        }
        self.change(req.tenant, |inner, releases| {
            if inner.rollouts.contains_key(&req.id) {
                return Err(UpdateStoreError::InvalidState("rollout ID already exists"));
            }
            let Some(rel) = releases.get(&(req.target_version, arch_key(req.arch))) else {
                return Err(UpdateStoreError::ReleaseNotFound);
            };
            let channel = rel.manifest.channel;
            let min_from_version = rel.manifest.min_from_version;
            let record = RolloutRecord {
                manifest_sha256: rel.manifest_sha256,
                id: req.id,
                tenant: req.tenant,
                target_version: req.target_version,
                min_from_version,
                arch: req.arch,
                channel,
                ring: RolloutRing::Canary,
                percent: req.schedule.percent_for(RolloutRing::Canary),
                ring_started_at: now,
                successes_before_expansion: 0,
                status: RolloutStatus::Active,
                schedule: req.schedule,
                health_gate: req.health_gate,
                throttle: req.throttle,
                group_rings: req.group_rings,
                devices: BTreeMap::new(),
                in_flight: BTreeMap::new(),
                recent_offers: VecDeque::new(),
            };
            let summary = record.summary();
            inner.rollouts.insert(req.id, record);
            Ok(summary)
        })?
    }

    /// Lists all rollouts for `tenant`.
    pub fn list_rollouts(&self, tenant: TenantId) -> Result<Vec<RolloutSummary>, UpdateStoreError> {
        self.lock().decisions.read(tenant, |state| {
            state
                .rollouts
                .values()
                .map(RolloutRecord::summary)
                .collect()
        })
    }

    /// Reads one rollout for `tenant`, or returns [`UpdateStoreError::RolloutNotFound`].
    pub fn rollout(&self, tenant: TenantId, id: Uuid7) -> Result<RolloutSummary, UpdateStoreError> {
        self.lock().decisions.read(tenant, |state| {
            state
                .rollouts
                .get(&id)
                .map(RolloutRecord::summary)
                .ok_or(UpdateStoreError::RolloutNotFound)
        })?
    }

    /// Reserves capacity and evaluates eligible rollouts atomically.
    pub fn offer_for_device(
        &self,
        ctx: &DeviceOfferContext,
    ) -> Result<Option<UpdateOffer>, UpdateStoreError> {
        self.change(ctx.tenant, |state, releases| {
            state.offer(ctx, releases, None)
        })
    }

    /// Checks the device's committed reservation and both currently verified releases.
    pub(crate) fn matches_recovery_offer(
        &self,
        tenant: TenantId,
        device: HostId,
        scope: &palisade_proto::pki::unlock::recovery::RecoveryScope,
    ) -> Result<bool, UpdateStoreError> {
        use palisade_proto::pki::unlock::recovery::{RecoveryRelease, rollout_transaction};
        let inner = self.lock();
        inner.decisions.read(tenant, |state| {
            let assigned = state
                .active_offers
                .get(&device)
                .and_then(|offers| offers.get(&scope.source.version))
                .and_then(|id| state.rollouts.get(id));
            assigned.is_some_and(|r| {
                r.status == RolloutStatus::Active
                    && r.arch == scope.arch
                    && r.in_flight.get(&device).and_then(|res| res.running_version)
                        == Some(scope.destination.version)
                    && rollout_transaction(r.id, device) == scope.transaction
                    && r.release_available(&inner.releases)
            }) && [scope.source, scope.destination].iter().all(|release| {
                inner
                    .releases
                    .get(&(release.version, arch_key(scope.arch)))
                    .is_some_and(|r| RecoveryRelease::from(&r.manifest) == *release)
            })
        })
    }

    /// Records one observation and applies its health gate in the same commit.
    pub fn record_report(
        &self,
        tenant: TenantId,
        device: HostId,
        report: &UpdateReport,
        now: Timestamp,
    ) -> Result<ReportOutcome, UpdateStoreError> {
        self.change(tenant, |state, _| state.report(device, report, now))
    }

    /// Commit a heartbeat's report, promotion and reservation before replying.
    pub(crate) fn check_in(
        &self,
        tenant: TenantId,
        device: HostId,
        now: Timestamp,
        report: Option<&UpdateReport>,
        ctx: Option<&DeviceOfferContext>,
    ) -> Result<(Option<ReportOutcome>, Option<UpdateOffer>), UpdateStoreError> {
        if ctx.is_none() && report.is_none() {
            return Ok((None, None));
        }
        self.change(tenant, |state, releases| {
            let outcome = report.map(|r| state.report(device, r, now));
            // A failed report identifies only its version. Until the device
            // acknowledges this reply, its retry could otherwise count as a
            // failure of a newly assigned rollout for the same version.
            let failed_version = report
                .filter(|r| r.state == UpdateState::Failed)
                .map(|r| r.version);
            let offer = ctx.and_then(|c| state.offer(c, releases, failed_version));
            (outcome, offer)
        })
    }

    /// Evaluates soak duration and health gates on `rollout_id`, automatically
    /// promoting `canary -> early -> broad -> completed` or halting on failure.
    ///
    /// # Errors
    ///
    /// [`UpdateStoreError::RolloutNotFound`] if the rollout does not exist.
    pub fn evaluate_promotion(
        &self,
        tenant: TenantId,
        rollout_id: Uuid7,
        now: Timestamp,
    ) -> Result<PromotionOutcome, UpdateStoreError> {
        self.change(tenant, |inner, releases| {
            let Some(rollout) = inner.rollouts.get_mut(&rollout_id) else {
                return Err(UpdateStoreError::RolloutNotFound);
            };
            if rollout.status == RolloutStatus::Active && !rollout.release_available(releases) {
                return Err(UpdateStoreError::ReleaseNotFound);
            }
            Ok(rollout.evaluate_promotion(now))
        })?
    }

    /// Pauses an active rollout.
    ///
    /// # Errors
    ///
    /// [`UpdateStoreError::RolloutNotFound`] or [`UpdateStoreError::InvalidState`].
    pub fn pause_rollout(
        &self,
        tenant: TenantId,
        rollout_id: Uuid7,
    ) -> Result<RolloutSummary, UpdateStoreError> {
        self.change(tenant, |inner, _| {
            let Some(rollout) = inner.rollouts.get_mut(&rollout_id) else {
                return Err(UpdateStoreError::RolloutNotFound);
            };
            if rollout.status != RolloutStatus::Active {
                return Err(UpdateStoreError::InvalidState(
                    "only an active rollout can be paused",
                ));
            }
            rollout.status = RolloutStatus::Paused;
            Ok(rollout.summary())
        })?
    }

    /// Resumes a paused rollout.
    ///
    /// If reports recorded while paused tripped the health gate, the rollout
    /// transitions directly to [`RolloutStatus::Halted`] and returns
    /// [`UpdateStoreError::InvalidState`].
    ///
    /// # Errors
    ///
    /// [`UpdateStoreError::RolloutNotFound`] or [`UpdateStoreError::InvalidState`].
    pub fn resume_rollout(
        &self,
        tenant: TenantId,
        rollout_id: Uuid7,
    ) -> Result<RolloutSummary, UpdateStoreError> {
        self.change(tenant, |inner, _| {
            let Some(rollout) = inner.rollouts.get_mut(&rollout_id) else {
                return Err(UpdateStoreError::RolloutNotFound);
            };
            if rollout.status != RolloutStatus::Paused {
                return Err(UpdateStoreError::InvalidState(
                    "only a paused rollout can be resumed",
                ));
            }
            if let Some(reason) = rollout.check_health_gate_failure() {
                rollout.status = RolloutStatus::Halted { reason };
                return Err(UpdateStoreError::InvalidState(
                    "rollout failed health gate while paused and has been halted",
                ));
            }
            rollout.status = RolloutStatus::Active;
            Ok(rollout.summary())
        })?
    }

    /// Manually halts a rollout with `reason`.
    ///
    /// # Errors
    ///
    /// [`UpdateStoreError::RolloutNotFound`] or [`UpdateStoreError::InvalidState`].
    pub fn halt_rollout(
        &self,
        tenant: TenantId,
        rollout_id: Uuid7,
        reason: String,
    ) -> Result<RolloutSummary, UpdateStoreError> {
        self.change(tenant, |inner, _| {
            let Some(rollout) = inner.rollouts.get_mut(&rollout_id) else {
                return Err(UpdateStoreError::RolloutNotFound);
            };
            if rollout.status == RolloutStatus::Completed {
                return Err(UpdateStoreError::InvalidState(
                    "a completed rollout cannot be halted",
                ));
            }
            rollout.status = RolloutStatus::Halted { reason };
            Ok(rollout.summary())
        })?
    }

    /// Returns the last [`MAX_DEVICE_HISTORY`] update reports recorded for `device`.
    pub fn device_history(
        &self,
        tenant: TenantId,
        device: HostId,
    ) -> Result<Vec<UpdateHistoryEntry>, UpdateStoreError> {
        self.lock().decisions.read(tenant, |state| {
            state
                .history
                .get(&device)
                .map(|q| q.iter().cloned().collect())
                .unwrap_or_default()
        })
    }
}

impl Decisions {
    fn offer(
        &mut self,
        ctx: &DeviceOfferContext,
        releases: &Releases,
        failed_version: Option<AgentVersion>,
    ) -> Option<UpdateOffer> {
        // Evaluate before testing ring membership: the first heartbeat from a
        // wider ring after the soak can receive the offer in this response.
        for rollout in self.rollouts.values_mut().filter(|r| {
            r.release_available(releases)
                && r.arch == ctx.arch
                && r.status == RolloutStatus::Active
                && r.remaining_soak_micros(ctx.now) == 0
        }) {
            rollout.evaluate_promotion(ctx.now);
        }
        // Reports identify a version, not a rollout. While a reservation
        // exists, a competing rollout of the same version cannot take it.
        let assigned = self.active_offers.get(&ctx.device);
        if let Some(offers) = assigned {
            for owner in offers.values() {
                if let Some(r) = self.rollouts.get_mut(owner) {
                    r.reclaim_stale_offers(ctx.now);
                }
            }
        }
        // Pick the highest target version among active rollouts matching tenant + arch
        // where the device can legally upgrade (min_from_version <= running < target).
        let candidate_key = self
            .rollouts
            .iter()
            .filter(|(_, r)| {
                r.release_available(releases)
                    && r.arch == ctx.arch
                    && r.status == RolloutStatus::Active
                    && ctx.running_version >= r.min_from_version
                    && Some(r.target_version) != failed_version
                    && ctx.running_version < r.target_version
                    && r.device_eligible(ctx.device, ctx.group)
            })
            .filter(|(id, r)| {
                assigned
                    .and_then(|offers| offers.get(&r.target_version))
                    .is_none_or(|owner| {
                        owner == *id
                            || !self.rollouts.get(owner).is_some_and(|previous| {
                                previous.in_flight.contains_key(&ctx.device)
                            })
                    })
            })
            .max_by_key(|(_, r)| r.target_version)
            .map(|(k, _)| *k)?;

        let offer = {
            let rollout = self.rollouts.get_mut(&candidate_key)?;
            // Devices that already completed or failed this rollout are not re-offered.
            if let Some(st) = rollout.devices.get(&ctx.device)
                && matches!(
                    st.state,
                    UpdateState::Succeeded | UpdateState::RolledBack | UpdateState::Failed
                )
            {
                return None;
            }
            // Reclaim stale unacknowledged offer reservations before checking capacity.
            rollout.reclaim_stale_offers(ctx.now);

            // Devices already granted an in-flight offer keep receiving it without
            // consuming an extra concurrency or hourly quota slot.
            if let Some(res) = rollout.in_flight.get_mut(&ctx.device) {
                res.last_activity_at = ctx.now;
                res.running_version = Some(ctx.running_version);
            } else {
                // Enforce max_concurrent_pct against fleet_size (100 means uncapped).
                if rollout.throttle.max_concurrent_pct < 100 {
                    let concurrent_cap = if rollout.throttle.max_concurrent_pct == 0 {
                        0
                    } else {
                        let pct = usize::from(rollout.throttle.max_concurrent_pct);
                        ctx.fleet_size
                            .max(1)
                            .saturating_mul(pct)
                            .div_ceil(100)
                            .max(1)
                    };
                    if rollout.in_flight.len() >= concurrent_cap {
                        return None;
                    }
                }

                // Enforce max_per_hour rolling window.
                rollout.prune_offers(ctx.now);
                if rollout.throttle.max_per_hour > 0
                    && rollout.recent_offers.len() >= rollout.throttle.max_per_hour as usize
                {
                    return None;
                }

                rollout.in_flight.insert(
                    ctx.device,
                    Reservation {
                        running_version: Some(ctx.running_version),
                        last_activity_at: ctx.now,
                    },
                );
                rollout.recent_offers.push_back(ctx.now);
            }
            // The agent also checks the percentage locally. A group admitted
            // explicitly is already eligible, irrespective of its hash bucket.
            let assigned_group = ctx
                .group
                .is_some_and(|group| rollout.group_rings.contains_key(&group));
            UpdateOffer {
                version: rollout.target_version,
                rollout: rollout.id,
                percent: if assigned_group { 100 } else { rollout.percent },
            }
        };
        self.active_offers
            .entry(ctx.device)
            .or_default()
            .insert(offer.version, offer.rollout);
        Some(offer)
    }

    fn clear_offer(&mut self, device: HostId, version: AgentVersion) {
        if let Some(offers) = self.active_offers.get_mut(&device) {
            offers.remove(&version);
            if offers.is_empty() {
                self.active_offers.remove(&device);
            }
        }
    }

    fn report(&mut self, device: HostId, report: &UpdateReport, now: Timestamp) -> ReportOutcome {
        let entry = UpdateHistoryEntry {
            version: report.version,
            state: report.state,
            reason: report.reason.as_ref().map(|r| r.as_str().to_owned()),
            at: now,
        };
        let rollout_id = self
            .active_offers
            .get(&device)
            .and_then(|offers| offers.get(&report.version))
            .copied();
        let terminal = matches!(
            report.state,
            UpdateState::Succeeded | UpdateState::RolledBack | UpdateState::Failed
        );
        let hist = self.history.entry(device).or_default();
        // Check-in retries carry no report ID. Compare the last observation
        // within its rollout so a new assignment can record the same state.
        let same_observation = hist.back().is_some_and(|last| {
            last.version == entry.version
                && last.state == entry.state
                && last.reason == entry.reason
        });
        let already_recorded = rollout_id.is_none_or(|id| {
            self.rollouts
                .get(&id)
                .and_then(|r| r.devices.get(&device))
                .is_some_and(|last| last.state == entry.state && last.reason == entry.reason)
        });
        if same_observation && already_recorded {
            return ReportOutcome {
                matched_rollout: rollout_id,
                halted_reason: None,
                recorded: false,
            };
        }
        if hist.len() >= MAX_DEVICE_HISTORY {
            hist.pop_front();
        }
        hist.push_back(entry);
        let Some(rollout_id) = rollout_id else {
            return ReportOutcome {
                recorded: true,
                matched_rollout: None,
                halted_reason: None,
            };
        };

        let halted_reason = {
            let Some(rollout) = self.rollouts.get_mut(&rollout_id) else {
                self.clear_offer(device, report.version);
                return ReportOutcome {
                    recorded: true,
                    matched_rollout: None,
                    halted_reason: None,
                };
            };

            rollout.devices.insert(
                device,
                DeviceRolloutState {
                    state: report.state,
                    reason: report.reason.as_ref().map(|r| r.as_str().to_owned()),
                    updated_at: now,
                },
            );
            if terminal {
                rollout.in_flight.remove(&device);
            } else {
                rollout
                    .in_flight
                    .entry(device)
                    .and_modify(|res| res.last_activity_at = now)
                    .or_insert(Reservation {
                        running_version: None,
                        last_activity_at: now,
                    });
            }

            if rollout.status == RolloutStatus::Active {
                if let Some(reason) = rollout.check_health_gate_failure() {
                    rollout.status = RolloutStatus::Halted {
                        reason: reason.clone(),
                    };
                    Some(reason)
                } else {
                    None
                }
            } else {
                None
            }
        };

        if terminal {
            self.clear_offer(device, report.version);
        }

        ReportOutcome {
            recorded: true,
            matched_rollout: Some(rollout_id),
            halted_reason,
        }
    }
}

/// Computes the [`UpdateRootPointer`] for raw `root_bytes` at `version`.
#[must_use]
pub fn root_pointer(version: u64, root_bytes: &[u8]) -> UpdateRootPointer {
    let hash: [u8; 32] = Sha256::digest(root_bytes).into();
    UpdateRootPointer {
        version,
        sha256: Sha256Hex::from_bytes(hash),
    }
}

#[cfg(test)]
mod tests {
    use palisade_proto::events::Text;
    use palisade_proto::pki::{KeyPurpose, SignatureAlgorithm, Signer as _, SoftwareSigner};
    use palisade_proto::update::{PackageDigests, UpdateManifest};

    use super::*;

    fn uuid(n: u8) -> Uuid7 {
        let mut b = [0u8; 16];
        b[15] = n;
        b[6] = 0x70;
        b[8] = 0x80;
        Uuid7::from_bytes(b).unwrap()
    }

    fn ts(secs_offset: i64) -> Timestamp {
        let base = Timestamp::parse_utc("2026-11-30T12:00:00Z").unwrap();
        Timestamp::from_unix_micros(base.unix_micros() + secs_offset * 1_000_000).unwrap()
    }

    fn publish_signed_test_release(
        store: &MemoryUpdateStore,
        version: &str,
        arch: Arch,
        package: &[u8],
    ) {
        let mut signer = SoftwareSigner::new();
        let kid = signer
            .generate(
                KeyPurpose::UpdateSigning,
                SignatureAlgorithm::EcdsaP384Sha384,
            )
            .unwrap();
        let pub_key = signer.public_key(&kid).unwrap();
        let root = UpdateRoot::new(1, 1, vec![pub_key]).unwrap();
        let root_bytes = root.encode().unwrap();
        let ptr = root_pointer(1, &root_bytes);
        store.set_root(root_bytes, &ptr).unwrap();

        let digests = PackageDigests::of(package);
        let manifest = UpdateManifest {
            manifest_version: 1,
            version: version.parse().unwrap(),
            channel: Channel::Stable,
            arch,
            min_from_version: "0.1.0".parse().unwrap(),
            requires_reboot: false,
            size: digests.size,
            sha256: digests.sha256,
            sha512: digests.sha512,
            issued_at: ts(-60),
            expires_at: ts(86_400 * 30),
            release_notes_url: None,
        };
        let signed = SignedManifest::sign(&manifest, &signer, &[kid]).unwrap();
        let manifest_bytes = serde_json::to_vec(&signed).unwrap();
        store
            .publish_release(manifest_bytes, package.to_vec(), ts(0))
            .unwrap();
    }

    #[test]
    fn canary_ring_promotes_through_early_and_broad_after_soak() {
        let store = MemoryUpdateStore::default();
        let tenant = TenantId(uuid(1));
        let target: AgentVersion = "0.2.0".parse().unwrap();
        let running: AgentVersion = "0.1.0".parse().unwrap();
        publish_signed_test_release(&store, "0.2.0", Arch::X86_64, b"fake-msi-payload-0.2.0");

        let canary_group = uuid(50);
        let early_group = uuid(51);
        let broad_group = uuid(52);
        let group_rings = BTreeMap::from([
            (canary_group, RolloutRing::Canary),
            (early_group, RolloutRing::Early),
            (broad_group, RolloutRing::Broad),
        ]);

        let rollout_id = uuid(2);
        store
            .create_rollout(
                CreateRollout {
                    id: rollout_id,
                    tenant,
                    target_version: target,
                    arch: Arch::X86_64,
                    schedule: RingSchedule::default(),
                    health_gate: HealthGate {
                        soak_hours: 24,
                        min_succeeded: 10,
                        max_failure_rate_bps: 500,
                        halt_on_any_rollback: true,
                    },
                    throttle: ThrottlePolicy {
                        max_concurrent_pct: 100,
                        max_per_hour: 0,
                        ..ThrottlePolicy::default()
                    },
                    group_rings,
                },
                ts(0),
            )
            .unwrap();

        let report_cohort = |group, first: u8, at| {
            for i in 1..=10u8 {
                let dev = HostId(uuid(first + i));
                let offer = store
                    .offer_for_device(&DeviceOfferContext {
                        tenant,
                        device: dev,
                        group: Some(group),
                        running_version: running,
                        arch: Arch::X86_64,
                        fleet_size: 100,
                        now: ts(at),
                    })
                    .unwrap()
                    .expect("eligible cohort should receive offer");
                assert!(in_rollout(dev, offer.rollout, offer.percent));
                assert_eq!(offer.version, target);
                assert_eq!(offer.rollout, rollout_id);
                let outcome = store
                    .record_report(
                        tenant,
                        dev,
                        &UpdateReport {
                            version: target,
                            state: UpdateState::Succeeded,
                            reason: None,
                        },
                        ts(at),
                    )
                    .unwrap();
                assert_eq!(outcome.matched_rollout, Some(rollout_id));
                assert!(outcome.halted_reason.is_none());
            }
        };
        report_cohort(canary_group, 100, 60);

        // Before 24h soak finishes, stays in Soaking.
        let early_eval = store
            .evaluate_promotion(tenant, rollout_id, ts(3600))
            .unwrap();
        assert!(matches!(early_eval, PromotionOutcome::Soaking { .. }));

        // An already updated canary keeps checking in. Its heartbeat advances
        // at most one ring after each soak, without consuming a new offer.
        let heartbeat = |hours: i64| {
            assert!(
                store
                    .offer_for_device(&DeviceOfferContext {
                        tenant,
                        device: HostId(uuid(101)),
                        group: Some(canary_group),
                        running_version: target,
                        arch: Arch::X86_64,
                        fleet_size: 100,
                        now: ts(hours * 3600),
                    })
                    .unwrap()
                    .is_none()
            );
            store.rollout(tenant, rollout_id).unwrap()
        };
        assert_eq!(heartbeat(23).ring, RolloutRing::Canary);
        assert_eq!(heartbeat(24).ring, RolloutRing::Early);
        assert_eq!(heartbeat(24).ring, RolloutRing::Early);
        // Retrying canaries cannot vouch for a wider stage.
        assert_eq!(heartbeat(48).ring, RolloutRing::Early);
        report_cohort(early_group, 110, 48 * 3600);
        assert_eq!(heartbeat(48).ring, RolloutRing::Broad);
        assert_eq!(heartbeat(72).status, RolloutStatus::Active);
        report_cohort(broad_group, 120, 72 * 3600);
        assert_eq!(heartbeat(72).status, RolloutStatus::Completed);
    }

    #[test]
    fn broken_build_rollback_halts_rollout_and_stops_offers() {
        let store = MemoryUpdateStore::default();
        let tenant = TenantId(uuid(1));
        let target: AgentVersion = "0.2.0".parse().unwrap();
        let running: AgentVersion = "0.1.0".parse().unwrap();
        publish_signed_test_release(&store, "0.2.0", Arch::X86_64, b"broken-msi-payload");

        let rollout_id = uuid(3);
        store
            .create_rollout(
                CreateRollout {
                    id: rollout_id,
                    tenant,
                    target_version: target,
                    arch: Arch::X86_64,
                    schedule: RingSchedule {
                        canary_percent: 100,
                        early_percent: 100,
                        broad_percent: 100,
                    },
                    health_gate: HealthGate::default(),
                    throttle: ThrottlePolicy {
                        max_concurrent_pct: 100,
                        max_per_hour: 0,
                        ..ThrottlePolicy::default()
                    },
                    group_rings: BTreeMap::new(),
                },
                ts(0),
            )
            .unwrap();

        let dev1 = HostId(uuid(10));
        let dev2 = HostId(uuid(11));
        assert!(
            store
                .offer_for_device(&DeviceOfferContext {
                    tenant,
                    device: dev1,
                    group: None,
                    running_version: running,
                    arch: Arch::X86_64,
                    fleet_size: 10,
                    now: ts(1),
                })
                .unwrap()
                .is_some()
        );
        let outcome = store
            .record_report(
                tenant,
                dev1,
                &UpdateReport {
                    version: target,
                    state: UpdateState::RolledBack,
                    reason: Some(Text::new("ETW session failed during commit").unwrap()),
                },
                ts(120),
            )
            .unwrap();
        assert!(outcome.halted_reason.is_some());

        // No further devices receive the broken rollout, and promotion is blocked.
        assert!(
            store
                .offer_for_device(&DeviceOfferContext {
                    tenant,
                    device: dev2,
                    group: None,
                    running_version: running,
                    arch: Arch::X86_64,
                    fleet_size: 10,
                    now: ts(125),
                })
                .unwrap()
                .is_none()
        );
        let eval = store
            .evaluate_promotion(tenant, rollout_id, ts(48 * 3600))
            .unwrap();
        assert!(matches!(
            eval,
            PromotionOutcome::NotActive {
                status: RolloutStatus::Halted { .. }
            }
        ));
    }

    #[test]
    fn throttle_enforces_max_concurrent_pct_and_max_per_hour() {
        let store = MemoryUpdateStore::default();
        let tenant = TenantId(uuid(1));
        let target: AgentVersion = "0.2.0".parse().unwrap();
        let running: AgentVersion = "0.1.0".parse().unwrap();
        publish_signed_test_release(&store, "0.2.0", Arch::X86_64, b"msi-bytes");

        let rollout_id = uuid(4);
        store
            .create_rollout(
                CreateRollout {
                    id: rollout_id,
                    tenant,
                    target_version: target,
                    arch: Arch::X86_64,
                    schedule: RingSchedule {
                        canary_percent: 100,
                        early_percent: 100,
                        broad_percent: 100,
                    },
                    health_gate: HealthGate::default(),
                    throttle: ThrottlePolicy {
                        max_concurrent_pct: 10, // 10% of 20 = 2 concurrent
                        max_per_hour: 3,        // at most 3 new offers/hour
                        ..ThrottlePolicy::default()
                    },
                    group_rings: BTreeMap::new(),
                },
                ts(0),
            )
            .unwrap();

        let d1 = HostId(uuid(21));
        let d2 = HostId(uuid(22));
        let d3 = HostId(uuid(23));
        let d4 = HostId(uuid(24));
        let ctx = |device, at| DeviceOfferContext {
            tenant,
            device,
            group: None,
            running_version: running,
            arch: Arch::X86_64,
            fleet_size: 20,
            now: ts(at),
        };

        // First 2 devices admitted concurrently (10% of 20 = 2).
        assert!(store.offer_for_device(&ctx(d1, 1)).unwrap().is_some());
        assert!(store.offer_for_device(&ctx(d2, 2)).unwrap().is_some());
        // Third blocked by max_concurrent_pct while d1 & d2 are in-flight.
        assert!(store.offer_for_device(&ctx(d3, 3)).unwrap().is_none());
        // Already in-flight d1 still receives its offer on retry.
        assert!(store.offer_for_device(&ctx(d1, 4)).unwrap().is_some());

        // d1 finishes -> concurrency slot opens -> d3 admitted (3rd offer this hour).
        store
            .record_report(
                tenant,
                d1,
                &UpdateReport {
                    version: target,
                    state: UpdateState::Succeeded,
                    reason: None,
                },
                ts(5),
            )
            .unwrap();
        assert!(store.offer_for_device(&ctx(d3, 6)).unwrap().is_some());

        // d2 finishes -> concurrency slot opens, BUT max_per_hour=3 blocks d4 until +1h.
        store
            .record_report(
                tenant,
                d2,
                &UpdateReport {
                    version: target,
                    state: UpdateState::Succeeded,
                    reason: None,
                },
                ts(7),
            )
            .unwrap();
        assert!(store.offer_for_device(&ctx(d4, 8)).unwrap().is_none());
        // After 1 hour elapses, d4 is admitted.
        assert!(store.offer_for_device(&ctx(d4, 3602)).unwrap().is_some());
    }

    #[test]
    fn device_history_caps_at_twenty_entries() {
        let store = MemoryUpdateStore::default();
        let tenant = TenantId(uuid(1));
        let dev = HostId(uuid(30));
        let ver: AgentVersion = "0.2.0".parse().unwrap();

        for i in 0..25i64 {
            store
                .record_report(
                    tenant,
                    dev,
                    &UpdateReport {
                        version: ver,
                        state: UpdateState::Downloading,
                        reason: Some(Text::new(format!("step-{i}")).unwrap()),
                    },
                    ts(i),
                )
                .unwrap();
        }
        let history = store.device_history(tenant, dev).unwrap();
        assert_eq!(history.len(), MAX_DEVICE_HISTORY);
        assert_eq!(history.first().unwrap().reason.as_deref(), Some("step-5"));
        assert_eq!(history.last().unwrap().reason.as_deref(), Some("step-24"));
    }

    fn sign_release(
        signer: &SoftwareSigner,
        kid: &palisade_proto::pki::Kid,
        version: &str,
        min_from_version: &str,
        arch: Arch,
        package: &[u8],
    ) -> (Vec<u8>, Vec<u8>) {
        let digests = PackageDigests::of(package);
        let manifest = UpdateManifest {
            manifest_version: 1,
            version: version.parse().unwrap(),
            channel: Channel::Stable,
            arch,
            min_from_version: min_from_version.parse().unwrap(),
            requires_reboot: false,
            size: digests.size,
            sha256: digests.sha256,
            sha512: digests.sha512,
            issued_at: ts(-60),
            expires_at: ts(86_400 * 30),
            release_notes_url: None,
        };
        let signed = SignedManifest::sign(&manifest, signer, std::slice::from_ref(kid)).unwrap();
        (serde_json::to_vec(&signed).unwrap(), package.to_vec())
    }

    #[test]
    fn publish_release_is_immutable_and_create_rollout_validates_duplicates_and_canary() {
        let store = MemoryUpdateStore::default();
        let mut signer = SoftwareSigner::new();
        let kid = signer
            .generate(
                KeyPurpose::UpdateSigning,
                SignatureAlgorithm::EcdsaP384Sha384,
            )
            .unwrap();
        let root = UpdateRoot::new(1, 1, vec![signer.public_key(&kid).unwrap()]).unwrap();
        let root_bytes = root.encode().unwrap();
        let ptr = root_pointer(1, &root_bytes);
        store.set_root(root_bytes, &ptr).unwrap();

        let (m1, p1) = sign_release(&signer, &kid, "0.5.0", "0.2.0", Arch::X86_64, b"pkg-v1");
        store
            .publish_release(m1.clone(), p1.clone(), ts(0))
            .unwrap();
        // Idempotent re-publish of identical bytes succeeds.
        store.publish_release(m1, p1, ts(1)).unwrap();
        // Overwriting the same (version, arch) with different bytes is rejected.
        let (m2, p2) = sign_release(&signer, &kid, "0.5.0", "0.2.0", Arch::X86_64, b"pkg-v2");
        assert!(matches!(
            store.publish_release(m2, p2, ts(2)),
            Err(UpdateStoreError::InvalidState(_))
        ));

        let tenant = TenantId(uuid(1));
        let target: AgentVersion = "0.5.0".parse().unwrap();

        // Zero-percent canary with min_succeeded > 0 and no canary group is rejected.
        let err = store
            .create_rollout(
                CreateRollout {
                    id: uuid(60),
                    tenant,
                    target_version: target,
                    arch: Arch::X86_64,
                    schedule: RingSchedule {
                        canary_percent: 0,
                        early_percent: 25,
                        broad_percent: 100,
                    },
                    health_gate: HealthGate::default(),
                    throttle: ThrottlePolicy::default(),
                    group_rings: BTreeMap::new(),
                },
                ts(0),
            )
            .unwrap_err();
        assert!(matches!(err, UpdateStoreError::InvalidConfig(_)));

        // Duplicate rollout ID is rejected instead of overwriting.
        let dup_id = uuid(61);
        let req = CreateRollout {
            id: dup_id,
            tenant,
            target_version: target,
            arch: Arch::X86_64,
            schedule: RingSchedule::default(),
            health_gate: HealthGate::default(),
            throttle: ThrottlePolicy::default(),
            group_rings: BTreeMap::new(),
        };
        store.create_rollout(req.clone(), ts(0)).unwrap();
        assert!(matches!(
            store.create_rollout(req, ts(1)),
            Err(UpdateStoreError::InvalidState(_))
        ));
    }

    #[test]
    fn offer_skips_ineligible_versions_uncaps_at_100_pct_and_reclaims_stale_reservations() {
        let store = MemoryUpdateStore::default();
        let mut signer = SoftwareSigner::new();
        let kid = signer
            .generate(
                KeyPurpose::UpdateSigning,
                SignatureAlgorithm::EcdsaP384Sha384,
            )
            .unwrap();
        let root = UpdateRoot::new(1, 1, vec![signer.public_key(&kid).unwrap()]).unwrap();
        let root_bytes = root.encode().unwrap();
        let ptr = root_pointer(1, &root_bytes);
        store.set_root(root_bytes, &ptr).unwrap();

        let (m, p) = sign_release(&signer, &kid, "0.5.0", "0.2.0", Arch::X86_64, b"pkg-0.5");
        store.publish_release(m, p, ts(0)).unwrap();

        let tenant = TenantId(uuid(1));
        let target: AgentVersion = "0.5.0".parse().unwrap();
        let rollout_id = uuid(62);
        store
            .create_rollout(
                CreateRollout {
                    id: rollout_id,
                    tenant,
                    target_version: target,
                    arch: Arch::X86_64,
                    schedule: RingSchedule {
                        canary_percent: 100,
                        early_percent: 100,
                        broad_percent: 100,
                    },
                    health_gate: HealthGate::default(),
                    throttle: ThrottlePolicy {
                        max_concurrent_pct: 50, // 50% of 2 = 1 slot
                        max_per_hour: 0,
                        offer_reservation_ttl_secs: 60,
                    },
                    group_rings: BTreeMap::new(),
                },
                ts(0),
            )
            .unwrap();

        let d_old = HostId(uuid(70));
        let d_newer = HostId(uuid(71));
        let d_stale = HostId(uuid(72));
        let d_active = HostId(uuid(73));
        let d_waiter = HostId(uuid(74));

        // Running below min_from_version or above target_version must not be offered or consume a slot.
        assert!(
            store
                .offer_for_device(&DeviceOfferContext {
                    tenant,
                    device: d_old,
                    group: None,
                    running_version: "0.1.0".parse().unwrap(),
                    arch: Arch::X86_64,
                    fleet_size: 2,
                    now: ts(1),
                })
                .unwrap()
                .is_none()
        );
        assert!(
            store
                .offer_for_device(&DeviceOfferContext {
                    tenant,
                    device: d_newer,
                    group: None,
                    running_version: "0.6.0".parse().unwrap(),
                    arch: Arch::X86_64,
                    fleet_size: 2,
                    now: ts(1),
                })
                .unwrap()
                .is_none()
        );

        // d_stale takes the 1 concurrency slot and never reports back.
        assert!(
            store
                .offer_for_device(&DeviceOfferContext {
                    tenant,
                    device: d_stale,
                    group: None,
                    running_version: "0.2.0".parse().unwrap(),
                    arch: Arch::X86_64,
                    fleet_size: 2,
                    now: ts(10),
                })
                .unwrap()
                .is_some()
        );
        // Before TTL expires, d_active is blocked.
        assert!(
            store
                .offer_for_device(&DeviceOfferContext {
                    tenant,
                    device: d_active,
                    group: None,
                    running_version: "0.2.0".parse().unwrap(),
                    arch: Arch::X86_64,
                    fleet_size: 2,
                    now: ts(30),
                })
                .unwrap()
                .is_none()
        );
        // After TTL expires, d_stale's reservation is reclaimed and d_active is admitted.
        assert!(
            store
                .offer_for_device(&DeviceOfferContext {
                    tenant,
                    device: d_active,
                    group: None,
                    running_version: "0.2.0".parse().unwrap(),
                    arch: Arch::X86_64,
                    fleet_size: 2,
                    now: ts(71),
                })
                .unwrap()
                .is_some()
        );
        // Progress reports refresh the reservation TTL so active downloads keep holding the slot.
        store
            .record_report(
                tenant,
                d_active,
                &UpdateReport {
                    version: target,
                    state: UpdateState::Downloading,
                    reason: None,
                },
                ts(100),
            )
            .unwrap();
        assert!(
            store
                .offer_for_device(&DeviceOfferContext {
                    tenant,
                    device: d_waiter,
                    group: None,
                    running_version: "0.2.0".parse().unwrap(),
                    arch: Arch::X86_64,
                    fleet_size: 2,
                    now: ts(150),
                })
                .unwrap()
                .is_none()
        );
        // Once a non-terminal device stops reporting past TTL, its stale reservation is reclaimed
        // so silent/decommissioned devices cannot stall the rollout indefinitely.
        assert!(
            store
                .offer_for_device(&DeviceOfferContext {
                    tenant,
                    device: d_waiter,
                    group: None,
                    running_version: "0.2.0".parse().unwrap(),
                    arch: Arch::X86_64,
                    fleet_size: 2,
                    now: ts(161),
                })
                .unwrap()
                .is_some()
        );

        // max_concurrent_pct == 100 bypasses the concurrency cap even when fleet_size == 1.
        let uncapped_id = uuid(63);
        let (m_arm, p_arm) =
            sign_release(&signer, &kid, "0.5.0", "0.2.0", Arch::Aarch64, b"arm-0.5");
        store.publish_release(m_arm, p_arm, ts(0)).unwrap();
        store
            .create_rollout(
                CreateRollout {
                    id: uncapped_id,
                    tenant,
                    target_version: target,
                    arch: Arch::Aarch64,
                    schedule: RingSchedule {
                        canary_percent: 100,
                        early_percent: 100,
                        broad_percent: 100,
                    },
                    health_gate: HealthGate::default(),
                    throttle: ThrottlePolicy {
                        max_concurrent_pct: 100,
                        max_per_hour: 0,
                        offer_reservation_ttl_secs: 3600,
                    },
                    group_rings: BTreeMap::new(),
                },
                ts(0),
            )
            .unwrap();
        for i in 0..3u8 {
            assert!(
                store
                    .offer_for_device(&DeviceOfferContext {
                        tenant,
                        device: HostId(uuid(80 + i)),
                        group: None,
                        running_version: "0.2.0".parse().unwrap(),
                        arch: Arch::Aarch64,
                        fleet_size: 1,
                        now: ts(10),
                    })
                    .unwrap()
                    .is_some()
            );
        }
    }

    #[test]
    fn reports_attribute_strictly_to_offered_rollout_and_resume_checks_health_gate() {
        let store = MemoryUpdateStore::default();
        let mut signer = SoftwareSigner::new();
        let kid = signer
            .generate(
                KeyPurpose::UpdateSigning,
                SignatureAlgorithm::EcdsaP384Sha384,
            )
            .unwrap();
        let root = UpdateRoot::new(1, 1, vec![signer.public_key(&kid).unwrap()]).unwrap();
        let root_bytes = root.encode().unwrap();
        let ptr = root_pointer(1, &root_bytes);
        store.set_root(root_bytes, &ptr).unwrap();

        let (mx, px) = sign_release(&signer, &kid, "0.7.0", "0.1.0", Arch::X86_64, b"x64-pkg");
        let (ma, pa) = sign_release(&signer, &kid, "0.7.0", "0.1.0", Arch::Aarch64, b"arm-pkg");
        store.publish_release(mx, px, ts(0)).unwrap();
        store.publish_release(ma, pa, ts(0)).unwrap();

        let tenant = TenantId(uuid(1));
        let target: AgentVersion = "0.7.0".parse().unwrap();
        let x64_id = uuid(90);
        let arm_id = uuid(91);
        for (id, arch) in [(x64_id, Arch::X86_64), (arm_id, Arch::Aarch64)] {
            store
                .create_rollout(
                    CreateRollout {
                        id,
                        tenant,
                        target_version: target,
                        arch,
                        schedule: RingSchedule {
                            canary_percent: 100,
                            early_percent: 100,
                            broad_percent: 100,
                        },
                        health_gate: HealthGate::default(),
                        throttle: ThrottlePolicy {
                            max_concurrent_pct: 100,
                            max_per_hour: 0,
                            ..ThrottlePolicy::default()
                        },
                        group_rings: BTreeMap::new(),
                    },
                    ts(0),
                )
                .unwrap();
        }

        let dev_x64 = HostId(uuid(95));
        let dev_unsolicited = HostId(uuid(96));

        // Unsolicited report is stored in device history only and never mutates any rollout.
        let unsolicited = store
            .record_report(
                tenant,
                dev_unsolicited,
                &UpdateReport {
                    version: target,
                    state: UpdateState::RolledBack,
                    reason: Some(Text::new("unsolicited").unwrap()),
                },
                ts(5),
            )
            .unwrap();
        assert!(unsolicited.matched_rollout.is_none());
        assert!(unsolicited.halted_reason.is_none());
        assert_eq!(
            store.device_history(tenant, dev_unsolicited).unwrap().len(),
            1
        );
        assert_eq!(
            store.rollout(tenant, x64_id).unwrap().status,
            RolloutStatus::Active
        );
        assert_eq!(
            store.rollout(tenant, arm_id).unwrap().status,
            RolloutStatus::Active
        );

        // Offer x64_id to dev_x64, pause x64_id, then record a rollback while paused.
        let offer = store
            .offer_for_device(&DeviceOfferContext {
                tenant,
                device: dev_x64,
                group: None,
                running_version: "0.1.0".parse().unwrap(),
                arch: Arch::X86_64,
                fleet_size: 10,
                now: ts(10),
            })
            .unwrap()
            .unwrap();
        assert_eq!(offer.rollout, x64_id);
        store.pause_rollout(tenant, x64_id).unwrap();

        let reported = store
            .record_report(
                tenant,
                dev_x64,
                &UpdateReport {
                    version: target,
                    state: UpdateState::RolledBack,
                    reason: Some(Text::new("rollback while paused").unwrap()),
                },
                ts(20),
            )
            .unwrap();
        // Attributed strictly to x64_id (NOT arm_id even though arm_id > x64_id).
        assert_eq!(reported.matched_rollout, Some(x64_id));
        assert_eq!(store.rollout(tenant, arm_id).unwrap().rolled_back, 0);
        assert_eq!(store.rollout(tenant, x64_id).unwrap().rolled_back, 1);

        // Resuming x64_id detects the health-gate failure and halts instead of reactivating.
        assert!(matches!(
            store.resume_rollout(tenant, x64_id),
            Err(UpdateStoreError::InvalidState(_))
        ));
        assert!(matches!(
            store.rollout(tenant, x64_id).unwrap().status,
            RolloutStatus::Halted { .. }
        ));
    }

    #[test]
    fn canary_ring_of_ten_promotes_when_healthy_and_halts_on_broken_build_rollback() {
        let store = MemoryUpdateStore::default();
        let mut signer = SoftwareSigner::new();
        let kid = signer
            .generate(
                KeyPurpose::UpdateSigning,
                SignatureAlgorithm::EcdsaP384Sha384,
            )
            .unwrap();
        let root = UpdateRoot::new(1, 1, vec![signer.public_key(&kid).unwrap()]).unwrap();
        store
            .set_root(root.encode().unwrap(), &root.pointer().unwrap())
            .unwrap();
        let tenant = TenantId(uuid(10));
        let canary_group = uuid(20);
        let early_group = uuid(21);

        // 1. Good release 0.2.0: 10 canary devices update, commit cleanly, soak, and promote to Early.
        let (m_good, pkg_good) = sign_release(
            &signer,
            &kid,
            "0.2.0",
            "0.1.0",
            Arch::X86_64,
            b"msi-good-0.2.0",
        );
        store.publish_release(m_good, pkg_good, ts(10)).unwrap();
        let good_rollout = uuid(30);
        let mut group_rings = BTreeMap::new();
        group_rings.insert(canary_group, RolloutRing::Canary);
        group_rings.insert(early_group, RolloutRing::Early);
        store
            .create_rollout(
                CreateRollout {
                    id: good_rollout,
                    tenant,
                    target_version: "0.2.0".parse().unwrap(),
                    arch: Arch::X86_64,
                    schedule: RingSchedule {
                        canary_percent: 0,
                        early_percent: 25,
                        broad_percent: 100,
                    },
                    health_gate: HealthGate {
                        soak_hours: 1,
                        min_succeeded: 10,
                        max_failure_rate_bps: 500,
                        halt_on_any_rollback: true,
                    },
                    throttle: ThrottlePolicy {
                        max_concurrent_pct: 100,
                        max_per_hour: 0,
                        offer_reservation_ttl_secs: 3600,
                    },
                    group_rings: group_rings.clone(),
                },
                ts(20),
            )
            .unwrap();

        for i in 1u8..=10 {
            let dev = HostId(uuid(100 + i));
            let offer = store
                .offer_for_device(&DeviceOfferContext {
                    tenant,
                    device: dev,
                    group: Some(canary_group),
                    running_version: "0.1.0".parse().unwrap(),
                    arch: Arch::X86_64,
                    fleet_size: 100,
                    now: ts(30 + i64::from(i)),
                })
                .unwrap()
                .expect("canary device must receive offer");
            assert_eq!(offer.rollout, good_rollout);
            let outcome = store
                .record_report(
                    tenant,
                    dev,
                    &UpdateReport {
                        version: "0.2.0".parse().unwrap(),
                        state: UpdateState::Succeeded,
                        reason: Some(Text::new("committed: total=4200ms").unwrap()),
                    },
                    ts(100 + i64::from(i)),
                )
                .unwrap();
            assert!(outcome.recorded);
            assert!(outcome.halted_reason.is_none());
            assert_eq!(store.device_history(tenant, dev).unwrap().len(), 1);
        }
        // Before 1h soak finishes, still Soaking.
        assert!(matches!(
            store
                .evaluate_promotion(tenant, good_rollout, ts(20 + 1800))
                .unwrap(),
            PromotionOutcome::Soaking { succeeded: 10, .. }
        ));
        // After 1h soak, promotes Canary -> Early!
        assert_eq!(
            store
                .evaluate_promotion(tenant, good_rollout, ts(20 + 3600))
                .unwrap(),
            PromotionOutcome::Promoted {
                ring: RolloutRing::Early,
                percent: 25,
            }
        );

        // 2. Broken release 0.3.0: canary device rolls back within commit timeout -> rollout halts immediately!
        let (m_bad, pkg_bad) = sign_release(
            &signer,
            &kid,
            "0.3.0",
            "0.1.0",
            Arch::X86_64,
            b"msi-bad-0.3.0",
        );
        store.publish_release(m_bad, pkg_bad, ts(4000)).unwrap();
        let bad_rollout = uuid(31);
        store
            .create_rollout(
                CreateRollout {
                    id: bad_rollout,
                    tenant,
                    target_version: "0.3.0".parse().unwrap(),
                    arch: Arch::X86_64,
                    schedule: RingSchedule {
                        canary_percent: 0,
                        early_percent: 25,
                        broad_percent: 100,
                    },
                    health_gate: HealthGate {
                        soak_hours: 1,
                        min_succeeded: 10,
                        max_failure_rate_bps: 500,
                        halt_on_any_rollback: true,
                    },
                    throttle: ThrottlePolicy {
                        max_concurrent_pct: 100,
                        max_per_hour: 0,
                        offer_reservation_ttl_secs: 3600,
                    },
                    group_rings,
                },
                ts(4010),
            )
            .unwrap();
        let canary_dev = HostId(uuid(101));
        let offer_bad = store
            .offer_for_device(&DeviceOfferContext {
                tenant,
                device: canary_dev,
                group: Some(canary_group),
                running_version: "0.2.0".parse().unwrap(),
                arch: Arch::X86_64,
                fleet_size: 100,
                now: ts(4020),
            })
            .unwrap()
            .unwrap();
        assert_eq!(offer_bad.rollout, bad_rollout);
        let rollback = store
            .record_report(
                tenant,
                canary_dev,
                &UpdateReport {
                    version: "0.3.0".parse().unwrap(),
                    state: UpdateState::RolledBack,
                    reason: Some(Text::new("commit timed out: self-tests failed").unwrap()),
                },
                ts(4620),
            )
            .unwrap();
        assert!(rollback.halted_reason.is_some());
        assert!(matches!(
            store.rollout(tenant, bad_rollout).unwrap().status,
            RolloutStatus::Halted { .. }
        ));
        // Promotion is halted and no further devices receive offers.
        assert!(matches!(
            store
                .evaluate_promotion(tenant, bad_rollout, ts(9000))
                .unwrap(),
            PromotionOutcome::NotActive {
                status: RolloutStatus::Halted { .. }
            }
        ));
        assert!(
            store
                .offer_for_device(&DeviceOfferContext {
                    tenant,
                    device: HostId(uuid(102)),
                    group: Some(canary_group),
                    running_version: "0.2.0".parse().unwrap(),
                    arch: Arch::X86_64,
                    fleet_size: 100,
                    now: ts(4700),
                })
                .unwrap()
                .is_none()
        );
    }
}
