//! Server-side agent self-update rollouts, rings, health gates, batch
//! throttling, update history and signed package serving (#66).
//!
//! The server never holds `update-signing` keys: it stores release artefacts
//! (`UpdateRoot`, `SignedManifest`, and installer package bytes) produced by
//! the release pipeline, verifies their structure and digests when uploaded,
//! assigns devices to staged rollout rings (`canary`, `early`, `broad`),
//! enforces `max_concurrent_pct` and `max_per_hour` throttling, tracks the
//! last 20 update history entries per device, and automatically promotes or
//! halts rings based on soak time and health gates.

#![forbid(unsafe_code)]

pub mod routes;

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt;
use std::sync::{Mutex, MutexGuard, PoisonError};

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
/// Duration of the per-hour offer throttle window, in microseconds.
const ONE_HOUR_MICROS: i64 = 3_600_000_000;
/// Microseconds per hour for soak duration calculations.
const HOUR_MICROS: i64 = 3_600_000_000;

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
    /// Minimum devices that must report [`UpdateState::Succeeded`] before promotion.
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
}

impl Default for ThrottlePolicy {
    fn default() -> Self {
        Self {
            max_concurrent_pct: 10,
            max_per_hour: 100,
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
    /// Parsed manifest fields.
    pub manifest: UpdateManifest,
    /// Raw signed manifest JSON bytes (served verbatim on `/v1/update/manifest`).
    pub manifest_bytes: Vec<u8>,
    /// Raw installer package bytes (served in chunks on `/v1/update/package`).
    pub package_bytes: Vec<u8>,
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
    /// Still waiting for soak time or minimum successful devices.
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
    /// Whether the report matched an active rollout for the target version.
    pub matched_rollout: Option<Uuid7>,
    /// If the report tripped a health gate, the halt reason.
    pub halted_reason: Option<String>,
}

/// Errors returned by [`MemoryUpdateStore`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum UpdateStoreError {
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

#[derive(Clone, Debug)]
struct RolloutRecord {
    id: Uuid7,
    tenant: TenantId,
    target_version: AgentVersion,
    arch: Arch,
    channel: Channel,
    ring: RolloutRing,
    percent: u8,
    ring_started_at: Timestamp,
    status: RolloutStatus,
    schedule: RingSchedule,
    health_gate: HealthGate,
    throttle: ThrottlePolicy,
    group_rings: BTreeMap<Uuid7, RolloutRing>,
    devices: BTreeMap<HostId, DeviceRolloutState>,
    in_flight: BTreeSet<HostId>,
    recent_offers: VecDeque<Timestamp>,
}

impl RolloutRecord {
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
    releases: BTreeMap<(AgentVersion, u8), StoredRelease>,
    rollouts: BTreeMap<(TenantId, Uuid7), RolloutRecord>,
    history: BTreeMap<(TenantId, HostId), VecDeque<UpdateHistoryEntry>>,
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

/// In-memory store managing verified update releases, staged rollouts,
/// throttling, health gates and per-device update history (#66).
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
            .field("rollouts", &inner.rollouts.len())
            .finish()
    }
}

impl MemoryUpdateStore {
    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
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
    /// [`UpdateStoreError::NoRoot`] if no root has been set, or
    /// [`UpdateStoreError::InvalidRelease`] if the manifest or package fails
    /// verification.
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
        inner.releases.insert(
            key,
            StoredRelease {
                manifest: manifest.clone(),
                manifest_bytes,
                package_bytes,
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
    /// are invalid, or [`UpdateStoreError::ReleaseNotFound`] if the target
    /// `(version, arch)` release has not been published.
    pub fn create_rollout(
        &self,
        req: CreateRollout,
        now: Timestamp,
    ) -> Result<RolloutSummary, UpdateStoreError> {
        req.schedule.validate()?;
        req.health_gate.validate()?;
        req.throttle.validate()?;
        let mut inner = self.lock();
        let Some(rel) = inner
            .releases
            .get(&(req.target_version, arch_key(req.arch)))
        else {
            return Err(UpdateStoreError::ReleaseNotFound);
        };
        let channel = rel.manifest.channel;
        let record = RolloutRecord {
            id: req.id,
            tenant: req.tenant,
            target_version: req.target_version,
            arch: req.arch,
            channel,
            ring: RolloutRing::Canary,
            percent: req.schedule.percent_for(RolloutRing::Canary),
            ring_started_at: now,
            status: RolloutStatus::Active,
            schedule: req.schedule,
            health_gate: req.health_gate,
            throttle: req.throttle,
            group_rings: req.group_rings,
            devices: BTreeMap::new(),
            in_flight: BTreeSet::new(),
            recent_offers: VecDeque::new(),
        };
        let summary = record.summary();
        inner.rollouts.insert((req.tenant, req.id), record);
        Ok(summary)
    }

    /// Lists all rollouts for `tenant`.
    #[must_use]
    pub fn list_rollouts(&self, tenant: TenantId) -> Vec<RolloutSummary> {
        self.lock()
            .rollouts
            .iter()
            .filter(|((t, _), _)| *t == tenant)
            .map(|(_, r)| r.summary())
            .collect()
    }

    /// Reads one rollout for `tenant`.
    #[must_use]
    pub fn rollout(&self, tenant: TenantId, id: Uuid7) -> Option<RolloutSummary> {
        self.lock()
            .rollouts
            .get(&(tenant, id))
            .map(RolloutRecord::summary)
    }

    /// Computes an [`UpdateOffer`] for a checking-in device, enforcing ring
    /// membership (group assignment or stable percentage hash),
    /// `max_concurrent_pct`, and `max_per_hour` throttling (#66).
    #[must_use]
    pub fn offer_for_device(&self, ctx: &DeviceOfferContext) -> Option<UpdateOffer> {
        let mut inner = self.lock();
        // Pick the highest target version among active rollouts matching tenant + arch.
        let candidate_key = inner
            .rollouts
            .iter()
            .filter(|((t, _), r)| {
                *t == ctx.tenant
                    && r.arch == ctx.arch
                    && r.status == RolloutStatus::Active
                    && r.target_version != ctx.running_version
                    && r.device_eligible(ctx.device, ctx.group)
            })
            .max_by_key(|(_, r)| r.target_version)
            .map(|(k, _)| *k)?;

        let rollout = inner.rollouts.get_mut(&candidate_key)?;
        // Devices that already completed or failed this rollout are not re-offered.
        if let Some(st) = rollout.devices.get(&ctx.device)
            && matches!(
                st.state,
                UpdateState::Succeeded | UpdateState::RolledBack | UpdateState::Failed
            )
        {
            return None;
        }
        // Devices already granted an in-flight offer keep receiving it without
        // consuming an extra concurrency or hourly quota slot.
        if rollout.in_flight.contains(&ctx.device) {
            return Some(UpdateOffer {
                version: rollout.target_version,
                rollout: rollout.id,
                percent: rollout.percent,
            });
        }

        // Enforce max_concurrent_pct against fleet_size.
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

        // Enforce max_per_hour rolling window.
        rollout.prune_offers(ctx.now);
        if rollout.throttle.max_per_hour > 0
            && rollout.recent_offers.len() >= rollout.throttle.max_per_hour as usize
        {
            return None;
        }

        rollout.in_flight.insert(ctx.device);
        rollout.recent_offers.push_back(ctx.now);
        Some(UpdateOffer {
            version: rollout.target_version,
            rollout: rollout.id,
            percent: rollout.percent,
        })
    }

    /// Records an agent's [`UpdateReport`], appends it to the device's bounded
    /// update history (last [`MAX_DEVICE_HISTORY`]), and immediately halts any
    /// active rollout whose health gate fails.
    pub fn record_report(
        &self,
        tenant: TenantId,
        device: HostId,
        report: &UpdateReport,
        now: Timestamp,
    ) -> ReportOutcome {
        let mut inner = self.lock();
        let entry = UpdateHistoryEntry {
            version: report.version,
            state: report.state,
            reason: report.reason.as_ref().map(|r| r.as_str().to_owned()),
            at: now,
        };
        let hist = inner.history.entry((tenant, device)).or_default();
        if hist.len() >= MAX_DEVICE_HISTORY {
            hist.pop_front();
        }
        hist.push_back(entry);

        let matching_key = inner
            .rollouts
            .iter()
            .filter(|((t, _), r)| *t == tenant && r.target_version == report.version)
            .max_by_key(|((_, id), _)| *id)
            .map(|(k, _)| *k);

        let Some(key) = matching_key else {
            return ReportOutcome {
                matched_rollout: None,
                halted_reason: None,
            };
        };

        let Some(rollout) = inner.rollouts.get_mut(&key) else {
            return ReportOutcome {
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
        match report.state {
            UpdateState::Succeeded | UpdateState::RolledBack | UpdateState::Failed => {
                rollout.in_flight.remove(&device);
            }
            UpdateState::Blocked
            | UpdateState::Downloading
            | UpdateState::Staged
            | UpdateState::Installing => {
                rollout.in_flight.insert(device);
            }
        }

        let halted_reason = if rollout.status == RolloutStatus::Active {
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
        };

        ReportOutcome {
            matched_rollout: Some(rollout.id),
            halted_reason,
        }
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
        let mut inner = self.lock();
        let Some(rollout) = inner.rollouts.get_mut(&(tenant, rollout_id)) else {
            return Err(UpdateStoreError::RolloutNotFound);
        };
        if rollout.status != RolloutStatus::Active {
            return Ok(PromotionOutcome::NotActive {
                status: rollout.status.clone(),
            });
        }
        if let Some(reason) = rollout.check_health_gate_failure() {
            rollout.status = RolloutStatus::Halted {
                reason: reason.clone(),
            };
            return Ok(PromotionOutcome::Halted { reason });
        }
        let (succeeded, _, _) = rollout.counts();
        let required_micros = i64::from(rollout.health_gate.soak_hours).saturating_mul(HOUR_MICROS);
        let elapsed_micros = now
            .unix_micros()
            .saturating_sub(rollout.ring_started_at.unix_micros());
        if elapsed_micros < required_micros || succeeded < rollout.health_gate.min_succeeded {
            let remaining_micros =
                u64::try_from(required_micros.saturating_sub(elapsed_micros).max(0))
                    .unwrap_or(u64::MAX);
            let remaining_secs = remaining_micros.div_ceil(1_000_000);
            return Ok(PromotionOutcome::Soaking {
                remaining_secs,
                succeeded,
                min_succeeded: rollout.health_gate.min_succeeded,
            });
        }
        if let Some(next_ring) = rollout.ring.next() {
            rollout.ring = next_ring;
            rollout.percent = rollout.schedule.percent_for(next_ring);
            rollout.ring_started_at = now;
            Ok(PromotionOutcome::Promoted {
                ring: next_ring,
                percent: rollout.percent,
            })
        } else {
            rollout.status = RolloutStatus::Completed;
            Ok(PromotionOutcome::Completed)
        }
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
        let mut inner = self.lock();
        let Some(rollout) = inner.rollouts.get_mut(&(tenant, rollout_id)) else {
            return Err(UpdateStoreError::RolloutNotFound);
        };
        if rollout.status != RolloutStatus::Active {
            return Err(UpdateStoreError::InvalidState(
                "only an active rollout can be paused",
            ));
        }
        rollout.status = RolloutStatus::Paused;
        Ok(rollout.summary())
    }

    /// Resumes a paused rollout.
    ///
    /// # Errors
    ///
    /// [`UpdateStoreError::RolloutNotFound`] or [`UpdateStoreError::InvalidState`].
    pub fn resume_rollout(
        &self,
        tenant: TenantId,
        rollout_id: Uuid7,
    ) -> Result<RolloutSummary, UpdateStoreError> {
        let mut inner = self.lock();
        let Some(rollout) = inner.rollouts.get_mut(&(tenant, rollout_id)) else {
            return Err(UpdateStoreError::RolloutNotFound);
        };
        if rollout.status != RolloutStatus::Paused {
            return Err(UpdateStoreError::InvalidState(
                "only a paused rollout can be resumed",
            ));
        }
        rollout.status = RolloutStatus::Active;
        Ok(rollout.summary())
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
        let mut inner = self.lock();
        let Some(rollout) = inner.rollouts.get_mut(&(tenant, rollout_id)) else {
            return Err(UpdateStoreError::RolloutNotFound);
        };
        if rollout.status == RolloutStatus::Completed {
            return Err(UpdateStoreError::InvalidState(
                "a completed rollout cannot be halted",
            ));
        }
        rollout.status = RolloutStatus::Halted { reason };
        Ok(rollout.summary())
    }

    /// Returns the last [`MAX_DEVICE_HISTORY`] update reports recorded for `device`.
    #[must_use]
    pub fn device_history(&self, tenant: TenantId, device: HostId) -> Vec<UpdateHistoryEntry> {
        self.lock()
            .history
            .get(&(tenant, device))
            .map(|q| q.iter().cloned().collect())
            .unwrap_or_default()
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
        let mut group_rings = BTreeMap::new();
        group_rings.insert(canary_group, RolloutRing::Canary);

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
                    },
                    group_rings,
                },
                ts(0),
            )
            .unwrap();

        // 10 canary devices receive the offer and report Succeeded.
        for i in 1..=10u8 {
            let dev = HostId(uuid(100 + i));
            let offer = store
                .offer_for_device(&DeviceOfferContext {
                    tenant,
                    device: dev,
                    group: Some(canary_group),
                    running_version: running,
                    arch: Arch::X86_64,
                    fleet_size: 100,
                    now: ts(10),
                })
                .expect("canary device should receive offer");
            assert_eq!(offer.version, target);
            assert_eq!(offer.rollout, rollout_id);
            let outcome = store.record_report(
                tenant,
                dev,
                &UpdateReport {
                    version: target,
                    state: UpdateState::Succeeded,
                    reason: None,
                },
                ts(60),
            );
            assert_eq!(outcome.matched_rollout, Some(rollout_id));
            assert!(outcome.halted_reason.is_none());
        }

        // Before 24h soak finishes, stays in Soaking.
        let early_eval = store
            .evaluate_promotion(tenant, rollout_id, ts(3600))
            .unwrap();
        assert!(matches!(early_eval, PromotionOutcome::Soaking { .. }));

        // After 24h soak, promotes Canary -> Early (25%).
        let promoted = store
            .evaluate_promotion(tenant, rollout_id, ts(24 * 3600))
            .unwrap();
        assert_eq!(
            promoted,
            PromotionOutcome::Promoted {
                ring: RolloutRing::Early,
                percent: 25
            }
        );

        // After another 24h soak, promotes Early -> Broad (100%).
        let broad = store
            .evaluate_promotion(tenant, rollout_id, ts(48 * 3600))
            .unwrap();
        assert_eq!(
            broad,
            PromotionOutcome::Promoted {
                ring: RolloutRing::Broad,
                percent: 100
            }
        );

        // After final 24h soak, rollout completes.
        let completed = store
            .evaluate_promotion(tenant, rollout_id, ts(72 * 3600))
            .unwrap();
        assert_eq!(completed, PromotionOutcome::Completed);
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
                .is_some()
        );
        let outcome = store.record_report(
            tenant,
            dev1,
            &UpdateReport {
                version: target,
                state: UpdateState::RolledBack,
                reason: Some(Text::new("ETW session failed during commit").unwrap()),
            },
            ts(120),
        );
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
        assert!(store.offer_for_device(&ctx(d1, 1)).is_some());
        assert!(store.offer_for_device(&ctx(d2, 2)).is_some());
        // Third blocked by max_concurrent_pct while d1 & d2 are in-flight.
        assert!(store.offer_for_device(&ctx(d3, 3)).is_none());
        // Already in-flight d1 still receives its offer on retry.
        assert!(store.offer_for_device(&ctx(d1, 4)).is_some());

        // d1 finishes -> concurrency slot opens -> d3 admitted (3rd offer this hour).
        store.record_report(
            tenant,
            d1,
            &UpdateReport {
                version: target,
                state: UpdateState::Succeeded,
                reason: None,
            },
            ts(5),
        );
        assert!(store.offer_for_device(&ctx(d3, 6)).is_some());

        // d2 finishes -> concurrency slot opens, BUT max_per_hour=3 blocks d4 until +1h.
        store.record_report(
            tenant,
            d2,
            &UpdateReport {
                version: target,
                state: UpdateState::Succeeded,
                reason: None,
            },
            ts(7),
        );
        assert!(store.offer_for_device(&ctx(d4, 8)).is_none());
        // After 1 hour elapses, d4 is admitted.
        assert!(store.offer_for_device(&ctx(d4, 3602)).is_some());
    }

    #[test]
    fn device_history_caps_at_twenty_entries() {
        let store = MemoryUpdateStore::default();
        let tenant = TenantId(uuid(1));
        let dev = HostId(uuid(30));
        let ver: AgentVersion = "0.2.0".parse().unwrap();

        for i in 0..25i64 {
            store.record_report(
                tenant,
                dev,
                &UpdateReport {
                    version: ver,
                    state: UpdateState::Downloading,
                    reason: Some(Text::new(format!("step-{i}")).unwrap()),
                },
                ts(i),
            );
        }
        let history = store.device_history(tenant, dev);
        assert_eq!(history.len(), MAX_DEVICE_HISTORY);
        assert_eq!(history.first().unwrap().reason.as_deref(), Some("step-5"));
        assert_eq!(history.last().unwrap().reason.as_deref(), Some("step-24"));
    }
}
