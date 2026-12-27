//! Where enrolment state lives (#223): registration codes, enrolled devices
//! and their certificates, published policy.
//!
//! [`EnrolStore`] is the seam to the ADR 0006 database. Its rows belong in
//! tenant-scoped tables with row-level security (a `registration_code`,
//! `device` and `device_certificate` migration, #127). Until those exist,
//! [`MemoryStore`] keeps everything in process memory for development and
//! tests: a restart forgets every device, so agents must re-enrol.
//!
//! Every operation that decides something (consuming a code use, recording
//! a nonce) is a single call that checks and changes state under one lock,
//! so two concurrent enrolments cannot both take a code's last use.

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex, MutexGuard};

use palisade_proto::comms::overlay::Via;
use palisade_proto::comms::{KeyProtection, RenewResponse};
use palisade_proto::events::{HostId, Sha256Hex, TenantId, Timestamp, Uuid7};
use serde::Serialize;

/// A registration code as stored: only its peppered hash.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CodeRecord {
    /// The tenant the code enrols into.
    pub tenant: TenantId,
    /// The group the code enrols into.
    pub group: Uuid7,
    /// When the code stops working, if ever.
    pub expires_at: Option<Timestamp>,
    /// How many enrolments it allows, if limited.
    pub max_uses: Option<u32>,
    /// How many it has allowed.
    pub uses: u32,
    /// Whether an administrator revoked it.
    pub revoked: bool,
    /// Source networks allowed to enrol with it (`register restrictions`).
    /// Empty means any source.
    pub allowed_sources: Vec<IpNet>,
    /// Whether only hardware-protected keys may enrol with it
    /// (`enrol.require_hardware_key`).
    pub require_hardware_key: bool,
    /// VDI non-persistent mode: allow enrolling with a hostname already active
    /// in this group, retiring the prior record while keeping its history (#223).
    pub permit_replace: bool,
}

/// Stored code metadata paired with its peppered SHA-256 hash.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CodeEntry {
    /// Peppered SHA-256 hash identifying the code (never the plaintext code).
    pub hash: Sha256Hex,
    /// Code policy and usage metadata.
    pub record: CodeRecord,
}

/// Lifecycle status of an enrolled device (#223).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DeviceStatus {
    /// Enrolled and receiving normal group policy.
    Active,
    /// Enrolled and permitted to connect, but receiving only lockdown policy.
    Quarantined,
    /// Inactive past the stale threshold and pending deletion.
    Stale,
    /// Revoked and immediately refused on all agent endpoints.
    Revoked,
}

/// Why a device was flagged as a suspected clone / duplicate (#223).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DuplicateReason {
    /// The SMBIOS system UUID changed for an existing device certificate.
    SmbiosMismatch,
    /// Disjoint MAC address sets appeared for the same certificate within the
    /// duplicate detection window.
    MacMismatch,
    /// The same certificate was used from multiple source IP addresses within
    /// the duplicate detection window.
    ConcurrentIp,
}

impl DuplicateReason {
    /// Structured event label for audit logs.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SmbiosMismatch => "smbios_mismatch",
            Self::MacMismatch => "mac_mismatch",
            Self::ConcurrentIp => "concurrent_ip",
        }
    }
}

/// A revoked device certificate serial recorded for relay synchronisation (#223).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RevokedCertEntry {
    /// Owning tenant.
    pub tenant: TenantId,
    /// Device ID.
    pub device: HostId,
    /// Revoked certificate serial bytes.
    pub serial: Vec<u8>,
    /// Timestamp when the certificate was revoked.
    pub revoked_at: Timestamp,
}

/// Outcome of a stale-device cleanup sweep (#223).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct StaleCleanupReport {
    /// Devices newly marked stale in this sweep.
    pub marked_stale: Vec<HostId>,
    /// Devices deleted after exceeding the deletion threshold.
    pub deleted: Vec<HostId>,
}

/// An IP network: an address and a prefix length.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IpNet {
    addr: IpAddr,
    prefix: u8,
}

impl IpNet {
    /// A network, or `None` if the prefix is longer than the address.
    #[must_use]
    pub fn new(addr: IpAddr, prefix: u8) -> Option<Self> {
        let max = if addr.is_ipv4() { 32 } else { 128 };
        (prefix <= max).then_some(Self { addr, prefix })
    }

    /// Whether `ip` is in this network. An IPv4 address never matches an
    /// IPv6 network or the reverse, except that an IPv4-mapped IPv6
    /// address is compared as IPv4.
    #[must_use]
    pub fn contains(&self, ip: IpAddr) -> bool {
        let ip = match ip {
            IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(ip, IpAddr::V4),
            IpAddr::V4(_) => ip,
        };
        match (self.addr, ip) {
            (IpAddr::V4(net), IpAddr::V4(ip)) => {
                prefix_match(&net.octets(), &ip.octets(), self.prefix)
            }
            (IpAddr::V6(net), IpAddr::V6(ip)) => {
                prefix_match(&net.octets(), &ip.octets(), self.prefix)
            }
            _ => false,
        }
    }
}

fn prefix_match(net: &[u8], ip: &[u8], prefix: u8) -> bool {
    let mut left = usize::from(prefix);
    for (n, i) in net.iter().zip(ip) {
        if left == 0 {
            return true;
        }
        let bits = left.min(8);
        // `bits` is 1 to 8, so the shift is 0 to 7.
        let mask = 0xffu8 << (8 - bits);
        if n & mask != i & mask {
            return false;
        }
        left -= bits;
    }
    true
}

impl std::fmt::Display for IpNet {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}/{}", self.addr, self.prefix)
    }
}

impl std::str::FromStr for IpNet {
    type Err = String;

    /// Accepts an IP address, a CIDR network, or an overlay preset
    /// (`overlay-cgnat` for `100.64.0.0/10`, `overlay-ula` for `fc00::/7`,
    /// #239). A preset is stored as its network.
    fn from_str(s: &str) -> Result<Self, String> {
        let s = match palisade_proto::comms::overlay::preset(s) {
            Some([net]) => *net,
            _ => s,
        };
        let (addr, prefix) = match s.split_once('/') {
            Some((a, p)) => (a, Some(p)),
            None => (s, None),
        };
        let addr: IpAddr = addr
            .parse()
            .map_err(|_| format!("`{s}` is not an IP address or CIDR network"))?;
        let max = if addr.is_ipv4() { 32 } else { 128 };
        let prefix = match prefix {
            None => max,
            Some(p) => p
                .parse()
                .map_err(|_| format!("`{s}` has an invalid prefix length"))?,
        };
        Self::new(addr, prefix).ok_or_else(|| format!("`{s}` has a prefix longer than {max}"))
    }
}

/// Why a code was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CodeRefusal {
    /// No such code, revoked, expired or used up.
    Rejected,
    /// The source address is not allowed.
    Source,
    /// The code needs a hardware key.
    HardwareKey,
}

/// An enrolled device.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeviceRecord {
    /// The device ID.
    pub device: HostId,
    /// Its tenant.
    pub tenant: TenantId,
    /// Its group.
    pub group: Uuid7,
    /// The SHA-256 of its key's `SubjectPublicKeyInfo`.
    pub key_sha256: Sha256Hex,
    /// The serial of its current certificate.
    pub serial: Vec<u8>,
    /// How its key is protected.
    pub key_protection: KeyProtection,
    /// The hostname it reported.
    pub hostname: String,
    /// Whether the agent reports that it booted from a sealed image.
    pub vdi_clone: bool,
    /// The enrolled template, when first confirmed in this tenant and group.
    pub template_id: Option<HostId>,
    /// When it enrolled.
    pub enrolled_at: Timestamp,
    /// When it last checked in.
    pub last_seen: Option<Timestamp>,
    /// Whether an administrator revoked it. A revoked device is refused at
    /// once, whatever its certificate's lifetime.
    pub revoked: bool,
    /// Whether the device is quarantined (permitted to connect over mTLS, but
    /// served only a lockdown policy, #223).
    pub quarantined: bool,
    /// Whether clone / duplicate activity was detected for this device (#223).
    pub duplicate_suspected: bool,
    /// Recorded SMBIOS system UUID for clone detection (#223).
    pub smbios_uuid: Option<String>,
    /// Recorded MAC addresses for clone detection (#223).
    pub macs: Vec<String>,
    /// Source IP address observed on the last authenticated check-in (#223).
    pub last_ip: Option<IpAddr>,
    /// Expiry timestamp (`not_after`) of the current leaf certificate (#223).
    pub cert_expires_at: Option<Timestamp>,
    /// Timestamp when the device was marked stale by the cleanup policy (#223).
    pub stale_at: Option<Timestamp>,
    /// Replacement device ID when retired by VDI `permit_replace` (#223).
    pub replaced_by: Option<HostId>,
}

impl DeviceRecord {
    pub(super) fn check_fingerprint(
        &mut self,
        now: Timestamp,
        source_ip: IpAddr,
        smbios_uuid: Option<&str>,
        macs: &[String],
        window_micros: i64,
        auto_quarantine: bool,
    ) -> Option<DuplicateReason> {
        // Clear stale marker on successful check-in.
        self.stale_at = None;
        let in_window = self.last_seen.is_some_and(|prev| {
            now.unix_micros().saturating_sub(prev.unix_micros()).abs() <= window_micros
        });
        let mut reason = None;
        if let Some(incoming) = smbios_uuid {
            if let Some(existing) = &self.smbios_uuid {
                if !existing.eq_ignore_ascii_case(incoming) {
                    reason = Some(DuplicateReason::SmbiosMismatch);
                }
            } else {
                self.smbios_uuid = Some(incoming.to_owned());
            }
        }
        if reason.is_none() && !macs.is_empty() {
            if !self.macs.is_empty() && in_window {
                let overlaps = macs
                    .iter()
                    .any(|m| self.macs.iter().any(|old| old.eq_ignore_ascii_case(m)));
                if !overlaps {
                    reason = Some(DuplicateReason::MacMismatch);
                }
            } else if self.macs.is_empty() {
                self.macs = macs.to_vec();
            }
        }
        // Two source addresses on the same kind of route within the window
        // suggest two machines. A move between an overlay address and a
        // direct or relayed one is the failover in `comms.endpoints`, not a
        // clone, and overlay addresses can be identical across clones, so the
        // SMBIOS UUID and MAC checks above stay the primary signals (#239).
        if reason.is_none()
            && in_window
            && self.last_ip.is_some_and(|prev_ip| {
                prev_ip != source_ip && Via::of_source(prev_ip) == Via::of_source(source_ip)
            })
        {
            reason = Some(DuplicateReason::ConcurrentIp);
        }
        self.last_ip = Some(source_ip);
        if reason.is_some() {
            self.duplicate_suspected = true;
            if auto_quarantine {
                self.quarantined = true;
            }
        }
        reason
    }
    /// Current lifecycle status derived from revocation, quarantine and stale
    /// flags.
    #[must_use]
    pub const fn status(&self) -> DeviceStatus {
        if self.revoked {
            DeviceStatus::Revoked
        } else if self.quarantined {
            DeviceStatus::Quarantined
        } else if self.stale_at.is_some() {
            DeviceStatus::Stale
        } else {
            DeviceStatus::Active
        }
    }
}

/// Identity of the verified client leaf presented on this connection.
#[derive(Debug, PartialEq, Eq, Clone)]
pub struct PresentedCertificate {
    /// Device named by the certificate common name.
    pub device: HostId,
    /// Certificate serial number.
    pub serial: Vec<u8>,
    /// SHA-256 of the public key.
    pub key_sha256: Sha256Hex,
}

#[derive(Debug)]
struct RenewalReceipt {
    predecessor: PresentedCertificate,
    expires: Timestamp,
    response: Arc<RenewResponse>,
}

/// A published policy bundle envelope for a group.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Published {
    /// The bundle's `policy_version`.
    pub version: u64,
    /// The SHA-256 of the canonical bundle bytes.
    pub bundle_hash: Sha256Hex,
    /// The signed envelope, as agents store it.
    pub envelope: Arc<[u8]>,
}

/// Enrolment state. Implementations must make each method atomic.
pub trait EnrolStore: Send + Sync + std::fmt::Debug {
    /// Checks the code with hash `hash` for an enrolment from `source` with
    /// a key protected by `protection` at `now`, and on success takes one
    /// use and returns the code.
    ///
    /// # Errors
    ///
    /// The [`CodeRefusal`]; no use is taken.
    fn consume_code(
        &self,
        hash: &Sha256Hex,
        source: IpAddr,
        protection: KeyProtection,
        now: Timestamp,
    ) -> Result<CodeRecord, CodeRefusal>;

    /// Records an enrolment nonce until `expires`. Returns `false` if it was
    /// seen already (a replay). Expired nonces may be forgotten.
    fn remember_nonce(&self, nonce: &[u8], now: Timestamp, expires: Timestamp) -> bool;

    /// Stores a newly enrolled device.
    fn add_device(&self, device: DeviceRecord);

    /// The device with this ID, revoked or not.
    fn device(&self, device: HostId) -> Option<DeviceRecord>;

    /// The device whose current certificate has `serial` and certifies the
    /// key with hash `key_sha256`, if it is enrolled and not revoked.
    fn device_by_certificate(&self, serial: &[u8], key_sha256: &Sha256Hex) -> Option<DeviceRecord>;

    /// Retrieves the previous issuance only for its predecessor, verified
    /// replacement key, and active, unrevoked device within the recovery window.
    fn recover_renewal(
        &self,
        predecessor: &PresentedCertificate,
        replacement: &Sha256Hex,
        protection: KeyProtection,
        now: Timestamp,
    ) -> Option<Arc<RenewResponse>>;

    /// Compare-and-swap the authenticated predecessor and atomically record
    /// the response for a retry. Refuse a revoked, rebound or rotated device.
    fn rotate_certificate(
        &self,
        expected: &DeviceRecord,
        new_key_sha256: Sha256Hex,
        new_serial: Vec<u8>,
        key_protection: KeyProtection,
        expires: Timestamp,
        response: Arc<RenewResponse>,
    ) -> bool;

    /// Records a check-in.
    fn touch(&self, device: HostId, now: Timestamp);

    /// Records an authenticated check-in and its optional image provenance.
    fn touch_with_origin(
        &self,
        device: HostId,
        now: Timestamp,
        _origin: Option<palisade_proto::comms::ImageOrigin>,
    ) {
        self.touch(device, now);
    }

    /// Revokes a device.
    fn revoke_device(&self, device: HostId) -> bool;

    /// The policy published for a group, if any.
    fn published(&self, tenant: TenantId, group: Uuid7) -> Option<Published>;

    /// The current signed full policy, or a smaller delta when the agent
    /// names its exact base. A store without retained history serves full.
    fn policy_bytes(
        &self,
        tenant: TenantId,
        group: Uuid7,
        _base: Option<Sha256Hex>,
    ) -> Option<Arc<[u8]>> {
        self.published(tenant, group).map(|p| p.envelope)
    }

    /// Subscribe to committed group publication changes when supported by this store.
    fn publications(&self) -> Option<tokio::sync::broadcast::Receiver<(TenantId, Uuid7)>> {
        None
    }

    /// Number of enrolled, non-revoked devices in `tenant` (at least `1`).
    /// Used to compute percentage-based update rollout concurrency caps (#66).
    fn active_device_count(&self, _tenant: TenantId) -> usize {
        1
    }

    /// Registers a new hashed registration code (#223 admin API).
    fn register_code(&self, _hash: Sha256Hex, _record: CodeRecord) {}

    /// Lists registration codes belonging to `tenant` (metadata + hashes only).
    fn list_codes(&self, _tenant: TenantId) -> Vec<CodeEntry> {
        Vec::new()
    }

    /// Revokes a registration code within `tenant`. Returns `true` if found.
    fn revoke_code_in_tenant(&self, _tenant: TenantId, _hash: &Sha256Hex) -> bool {
        false
    }

    /// Lists all devices belonging to `tenant`.
    fn list_devices(&self, _tenant: TenantId) -> Vec<DeviceRecord> {
        Vec::new()
    }

    /// Revokes `device` at `now`, recording its serial in the relay revocation
    /// list and advancing the monotonic revocation version (#223).
    fn revoke_device_at(&self, device: HostId, _now: Timestamp) -> bool {
        self.revoke_device(device)
    }

    /// Sets or clears quarantine status on `device` inside `tenant` (#223).
    fn quarantine_device(&self, _tenant: TenantId, _device: HostId, _quarantined: bool) -> bool {
        false
    }

    /// Evaluates clone/duplicate signals (`smbios_uuid` change, disjoint MACs,
    /// or concurrent check-in from a different IP within `window_micros`) and
    /// updates stored fingerprint state (#223). Optionally auto-quarantines.
    #[allow(clippy::too_many_arguments)]
    fn record_checkin_fingerprint(
        &self,
        _device: HostId,
        _now: Timestamp,
        _source_ip: IpAddr,
        _smbios_uuid: Option<&str>,
        _macs: &[String],
        _window_micros: i64,
        _auto_quarantine: bool,
    ) -> Option<DuplicateReason> {
        None
    }

    /// VDI `permit_replace`: retires any existing active device(s) in
    /// `(tenant, group)` matching `hostname` (case-insensitive), recording
    /// `replaced_by = Some(replacement)` and adding their serials to the
    /// revocation list (#223). Returns the retired device IDs.
    fn replace_vdi_hostname(
        &self,
        _tenant: TenantId,
        _group: Uuid7,
        _hostname: &str,
        _replacement: HostId,
        _now: Timestamp,
    ) -> Vec<HostId> {
        Vec::new()
    }

    /// Expired-certificate grace re-enrolment (`enrol.allow_reenrol_on_expiry`,
    /// #223): atomically verifies the device is unrevoked, matches its
    /// previous `(serial, key_sha256)`, and is within `grace_micros` of its
    /// certificate expiry, then rotates to the new key and serial.
    #[allow(clippy::too_many_arguments)]
    fn reenrol_expired(
        &self,
        _device: HostId,
        _expected_serial: &[u8],
        _expected_key_sha256: &Sha256Hex,
        _new_key_sha256: Sha256Hex,
        _new_serial: Vec<u8>,
        _key_protection: KeyProtection,
        _new_expires_at: Timestamp,
        _now: Timestamp,
        _grace_micros: i64,
    ) -> Option<DeviceRecord> {
        None
    }

    /// Stale-device cleanup sweep (#223): marks devices inactive beyond
    /// `stale_after_micros` as stale and deletes devices inactive beyond
    /// `delete_after_micros`.
    fn sweep_stale(
        &self,
        _tenant: Option<TenantId>,
        _now: Timestamp,
        _stale_after_micros: i64,
        _delete_after_micros: i64,
    ) -> StaleCleanupReport {
        StaleCleanupReport::default()
    }

    /// Returns `(revocation_version, revoked_serials)` for relay sync (#223).
    fn revocation_snapshot(&self, _tenant: Option<TenantId>) -> (u64, Vec<RevokedCertEntry>) {
        (0, Vec::new())
    }

    /// Updates the stored leaf certificate expiry timestamp after a renewal (#223).
    fn update_cert_expiry(&self, _device: HostId, _expires_at: Timestamp) {}
}

#[derive(Debug)]
struct PublishedDelta {
    base: Sha256Hex,
    envelope: Arc<[u8]>,
}

#[derive(Debug, Default)]
struct State {
    codes: BTreeMap<Sha256Hex, CodeRecord>,
    nonces: BTreeMap<Vec<u8>, Timestamp>,
    devices: BTreeMap<HostId, DeviceRecord>,
    renewals: BTreeMap<HostId, RenewalReceipt>,
    policies: BTreeMap<(TenantId, Uuid7), Published>,
    deltas: BTreeMap<(TenantId, Uuid7), PublishedDelta>,
    // Authored JSON retains governance metadata stripped from agent bundles.
    sources: BTreeMap<(TenantId, Uuid7), Arc<palisade_policy::model::PolicyDocument>>,
    revocation_version: u64,
    revoked_serials: Vec<RevokedCertEntry>,
}

/// The in-memory development store.
#[derive(Debug, Default)]
pub struct MemoryStore {
    state: Mutex<State>,
    publications: std::sync::OnceLock<tokio::sync::broadcast::Sender<(TenantId, Uuid7)>>,
}

/// The most nonces kept. Past it, the oldest-expiring are dropped first;
/// the age check still refuses anything older than the window.
const MAX_NONCES: usize = 100_000;

impl MemoryStore {
    fn lock(&self) -> MutexGuard<'_, State> {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Adds a registration code by its hash.
    pub fn add_code(&self, hash: Sha256Hex, record: CodeRecord) {
        self.lock().codes.insert(hash, record);
    }

    /// Revokes a code. Returns whether it existed.
    pub fn revoke_code(&self, hash: &Sha256Hex) -> bool {
        self.lock()
            .codes
            .get_mut(hash)
            .map(|c| c.revoked = true)
            .is_some()
    }

    /// Publishes a policy envelope for a group.
    pub fn publish(&self, tenant: TenantId, group: Uuid7, published: Published) {
        self.publish_with_source(tenant, group, published, None);
    }

    pub(crate) fn published_source(
        &self,
        tenant: TenantId,
        group: Uuid7,
    ) -> Option<Arc<palisade_policy::model::PolicyDocument>> {
        self.lock().sources.get(&(tenant, group)).cloned()
    }

    pub(crate) fn publish_with_source(
        &self,
        tenant: TenantId,
        group: Uuid7,
        published: Published,
        source: Option<palisade_policy::model::PolicyDocument>,
    ) {
        let key = (tenant, group);
        let previous = self.published(tenant, group);
        // Compile once at publication, outside the store lock. A concurrent
        // publication can invalidate this optimization; the full envelope remains valid.
        let delta = previous
            .as_ref()
            .and_then(|old| publication_delta(old, &published));
        let mut state = self.lock();
        state.deltas.remove(&key);
        if let Some(delta) = delta
            && state
                .policies
                .get(&key)
                .is_some_and(|p| p.bundle_hash == delta.base)
        {
            state.deltas.insert(key, delta);
        }
        match source {
            Some(source) => {
                state.sources.insert(key, Arc::new(source));
            }
            None => {
                state.sources.remove(&key);
            }
        }
        state.policies.insert(key, published);
        drop(state);
        if let Some(tx) = self.publications.get() {
            let _ = tx.send(key);
        }
    }

    /// Latest check-in (or enrollment) for each unrevoked member of this group.
    pub(crate) fn group_activity(
        &self,
        tenant: TenantId,
        group: Uuid7,
    ) -> BTreeMap<HostId, Timestamp> {
        self.lock()
            .devices
            .values()
            .filter(|d| d.tenant == tenant && d.group == group && !d.revoked)
            .map(|d| (d.device, d.last_seen.unwrap_or(d.enrolled_at)))
            .collect()
    }

    /// Every enrolled device.
    #[must_use]
    pub fn devices(&self) -> Vec<DeviceRecord> {
        self.lock().devices.values().cloned().collect()
    }
}

fn publication_delta(old: &Published, new: &Published) -> Option<PublishedDelta> {
    use palisade_policy::bundle::{BundleLimits, PolicyBundle, diff, worth_sending};
    use palisade_proto::policy_bundle::envelope::{Envelope, Kind};
    let limits = &BundleLimits::DEFAULT;
    if old.version >= new.version {
        return None;
    }
    let before = Envelope::decode(&old.envelope, limits).ok()?;
    let after = Envelope::decode(&new.envelope, limits).ok()?;
    if before.kind() != Kind::Bundle || after.kind() != Kind::Bundle {
        return None;
    }
    let old_bundle = PolicyBundle::decode(before.payload(), limits).ok()?;
    let new_bundle = PolicyBundle::decode(after.payload(), limits).ok()?;
    let delta = diff(&old_bundle, &new_bundle).ok()?;
    let wire = Envelope::from_parts(
        Kind::Delta,
        delta.to_bytes().ok()?,
        after.signatures().to_vec(),
        limits,
    )
    .ok()?
    .encode();
    worth_sending(
        &delta,
        wire.len(),
        new.envelope.len(),
        old.bundle_hash.as_bytes(),
    )
    .then(|| PublishedDelta {
        base: old.bundle_hash,
        envelope: Arc::from(wire),
    })
}

impl EnrolStore for MemoryStore {
    fn publications(&self) -> Option<tokio::sync::broadcast::Receiver<(TenantId, Uuid7)>> {
        Some(
            self.publications
                .get_or_init(|| tokio::sync::broadcast::channel(256).0)
                .subscribe(),
        )
    }

    fn consume_code(
        &self,
        hash: &Sha256Hex,
        source: IpAddr,
        protection: KeyProtection,
        now: Timestamp,
    ) -> Result<CodeRecord, CodeRefusal> {
        let mut state = self.lock();
        let code = state.codes.get_mut(hash).ok_or(CodeRefusal::Rejected)?;
        if code.revoked
            || code.expires_at.is_some_and(|e| now >= e)
            || code.max_uses.is_some_and(|m| code.uses >= m)
        {
            return Err(CodeRefusal::Rejected);
        }
        if !code.allowed_sources.is_empty()
            && !code.allowed_sources.iter().any(|n| n.contains(source))
        {
            return Err(CodeRefusal::Source);
        }
        if code.require_hardware_key && protection != KeyProtection::Hardware {
            return Err(CodeRefusal::HardwareKey);
        }
        code.uses = code.uses.saturating_add(1);
        Ok(code.clone())
    }

    fn remember_nonce(&self, nonce: &[u8], now: Timestamp, expires: Timestamp) -> bool {
        let mut state = self.lock();
        state.nonces.retain(|_, e| *e > now);
        if state.nonces.contains_key(nonce) {
            return false;
        }
        if state.nonces.len() >= MAX_NONCES
            && let Some(oldest) = state
                .nonces
                .iter()
                .min_by_key(|(_, e)| **e)
                .map(|(k, _)| k.clone())
        {
            state.nonces.remove(&oldest);
        }
        state.nonces.insert(nonce.to_vec(), expires);
        true
    }

    fn add_device(&self, mut device: DeviceRecord) {
        let mut state = self.lock();
        device.template_id = device.template_id.filter(|id| {
            device.vdi_clone
                && *id != device.device
                && state.devices.get(id).is_some_and(|parent| {
                    parent.tenant == device.tenant && parent.group == device.group
                })
        });
        state.renewals.remove(&device.device);
        state.devices.insert(device.device, device);
    }

    fn device(&self, device: HostId) -> Option<DeviceRecord> {
        self.lock().devices.get(&device).cloned()
    }

    fn device_by_certificate(&self, serial: &[u8], key_sha256: &Sha256Hex) -> Option<DeviceRecord> {
        self.lock()
            .devices
            .values()
            .find(|d| !d.revoked && d.serial == serial && d.key_sha256 == *key_sha256)
            .cloned()
    }

    fn recover_renewal(
        &self,
        predecessor: &PresentedCertificate,
        replacement: &Sha256Hex,
        protection: KeyProtection,
        now: Timestamp,
    ) -> Option<Arc<RenewResponse>> {
        let state = self.lock();
        let device = state.devices.get(&predecessor.device)?;
        let receipt = state.renewals.get(&predecessor.device)?;
        (!device.revoked
            && device.key_sha256 == *replacement
            && device.key_protection == protection
            && receipt.predecessor == *predecessor
            && now < receipt.expires)
            .then(|| receipt.response.clone())
    }

    fn rotate_certificate(
        &self,
        expected: &DeviceRecord,
        new_key_sha256: Sha256Hex,
        new_serial: Vec<u8>,
        key_protection: KeyProtection,
        expires: Timestamp,
        response: Arc<RenewResponse>,
    ) -> bool {
        let mut state = self.lock();
        let Some(d) = state.devices.get_mut(&expected.device) else {
            return false;
        };
        if d.revoked
            || d.tenant != expected.tenant
            || d.key_sha256 != expected.key_sha256
            || d.serial != expected.serial
            || (d.key_protection == KeyProtection::Hardware
                && key_protection != KeyProtection::Hardware)
        {
            return false;
        }
        let predecessor = PresentedCertificate {
            device: d.device,
            serial: std::mem::replace(&mut d.serial, new_serial),
            key_sha256: std::mem::replace(&mut d.key_sha256, new_key_sha256),
        };
        d.key_protection = key_protection;
        state.renewals.insert(
            expected.device,
            RenewalReceipt {
                predecessor,
                expires,
                response,
            },
        );
        true
    }

    fn touch(&self, device: HostId, now: Timestamp) {
        self.touch_with_origin(device, now, None);
    }

    fn touch_with_origin(
        &self,
        device: HostId,
        now: Timestamp,
        origin: Option<palisade_proto::comms::ImageOrigin>,
    ) {
        let mut state = self.lock();
        let template = match origin {
            Some(palisade_proto::comms::ImageOrigin::Template(id)) if id != device => state
                .devices
                .get(&id)
                .map(|t| (t.tenant, t.group, t.device)),
            _ => None,
        };
        if let Some(child) = state.devices.get_mut(&device).filter(|d| !d.revoked) {
            child.last_seen = child.last_seen.max(Some(now));
            child.vdi_clone |= origin.is_some();
            if let Some((tenant, group, id)) = template
                && child.tenant == tenant
                && child.group == group
            {
                child.template_id.get_or_insert(id);
            }
        }
    }

    fn revoke_device(&self, device: HostId) -> bool {
        self.revoke_device_at(device, Timestamp::MIN)
    }

    fn revoke_device_at(&self, device: HostId, now: Timestamp) -> bool {
        let mut state = self.lock();
        state.renewals.remove(&device);
        let entry = match state.devices.get_mut(&device) {
            Some(d) => {
                let was_revoked = d.revoked;
                d.revoked = true;
                (!was_revoked).then(|| RevokedCertEntry {
                    tenant: d.tenant,
                    device: d.device,
                    serial: d.serial.clone(),
                    revoked_at: now,
                })
            }
            None => return false,
        };
        if let Some(entry) = entry {
            state.revocation_version = state.revocation_version.saturating_add(1);
            state.revoked_serials.push(entry);
        }
        true
    }

    fn published(&self, tenant: TenantId, group: Uuid7) -> Option<Published> {
        self.lock().policies.get(&(tenant, group)).cloned()
    }

    fn policy_bytes(
        &self,
        tenant: TenantId,
        group: Uuid7,
        base: Option<Sha256Hex>,
    ) -> Option<Arc<[u8]>> {
        let state = self.lock();
        let key = (tenant, group);
        if let Some(delta) = state.deltas.get(&key)
            && Some(delta.base) == base
        {
            return Some(Arc::clone(&delta.envelope));
        }
        state.policies.get(&key).map(|p| Arc::clone(&p.envelope))
    }

    fn active_device_count(&self, tenant: TenantId) -> usize {
        self.lock()
            .devices
            .values()
            .filter(|d| d.tenant == tenant && !d.revoked)
            .count()
            .max(1)
    }

    fn register_code(&self, hash: Sha256Hex, record: CodeRecord) {
        self.add_code(hash, record);
    }

    fn list_codes(&self, tenant: TenantId) -> Vec<CodeEntry> {
        self.lock()
            .codes
            .iter()
            .filter(|(_, record)| record.tenant == tenant)
            .map(|(hash, record)| CodeEntry {
                hash: *hash,
                record: record.clone(),
            })
            .collect()
    }

    fn revoke_code_in_tenant(&self, tenant: TenantId, hash: &Sha256Hex) -> bool {
        let mut state = self.lock();
        match state.codes.get_mut(hash) {
            Some(code) if code.tenant == tenant => {
                code.revoked = true;
                true
            }
            _ => false,
        }
    }

    fn list_devices(&self, tenant: TenantId) -> Vec<DeviceRecord> {
        self.lock()
            .devices
            .values()
            .filter(|d| d.tenant == tenant)
            .cloned()
            .collect()
    }

    fn quarantine_device(&self, tenant: TenantId, device: HostId, quarantined: bool) -> bool {
        let mut state = self.lock();
        match state.devices.get_mut(&device) {
            Some(d) if d.tenant == tenant && !d.revoked => {
                d.quarantined = quarantined;
                true
            }
            _ => false,
        }
    }

    fn record_checkin_fingerprint(
        &self,
        device: HostId,
        now: Timestamp,
        source_ip: IpAddr,
        smbios_uuid: Option<&str>,
        macs: &[String],
        window_micros: i64,
        auto_quarantine: bool,
    ) -> Option<DuplicateReason> {
        let mut state = self.lock();
        let d = state.devices.get_mut(&device)?;
        if d.revoked {
            return None;
        }
        d.check_fingerprint(
            now,
            source_ip,
            smbios_uuid,
            macs,
            window_micros,
            auto_quarantine,
        )
    }

    fn replace_vdi_hostname(
        &self,
        tenant: TenantId,
        group: Uuid7,
        hostname: &str,
        replacement: HostId,
        now: Timestamp,
    ) -> Vec<HostId> {
        let mut state = self.lock();
        let mut retired = Vec::new();
        let mut newly_revoked = Vec::new();
        for d in state.devices.values_mut() {
            if d.tenant == tenant
                && d.group == group
                && !d.revoked
                && d.device != replacement
                && d.hostname.eq_ignore_ascii_case(hostname)
            {
                d.revoked = true;
                d.replaced_by = Some(replacement);
                retired.push(d.device);
                newly_revoked.push(RevokedCertEntry {
                    tenant: d.tenant,
                    device: d.device,
                    serial: d.serial.clone(),
                    revoked_at: now,
                });
            }
        }
        for id in &retired {
            state.renewals.remove(id);
        }
        if !newly_revoked.is_empty() {
            state.revocation_version = state.revocation_version.saturating_add(1);
            state.revoked_serials.extend(newly_revoked);
        }
        retired
    }

    fn reenrol_expired(
        &self,
        device: HostId,
        expected_serial: &[u8],
        expected_key_sha256: &Sha256Hex,
        new_key_sha256: Sha256Hex,
        new_serial: Vec<u8>,
        key_protection: KeyProtection,
        new_expires_at: Timestamp,
        now: Timestamp,
        grace_micros: i64,
    ) -> Option<DeviceRecord> {
        let mut state = self.lock();
        let d = state.devices.get_mut(&device)?;
        if d.revoked
            || d.serial != expected_serial
            || d.key_sha256 != *expected_key_sha256
            || (d.key_protection == KeyProtection::Hardware
                && key_protection != KeyProtection::Hardware)
        {
            return None;
        }
        let expired_at = d.cert_expires_at?;
        // Must actually be expired (or past not_after) and within the grace window.
        let past_expiry = now.unix_micros().saturating_sub(expired_at.unix_micros());
        if past_expiry < 0 || past_expiry > grace_micros {
            return None;
        }
        d.key_sha256 = new_key_sha256;
        d.serial = new_serial;
        d.key_protection = key_protection;
        d.cert_expires_at = Some(new_expires_at);
        d.last_seen = Some(now);
        d.stale_at = None;
        let updated = d.clone();
        state.renewals.remove(&device);
        Some(updated)
    }

    fn sweep_stale(
        &self,
        tenant: Option<TenantId>,
        now: Timestamp,
        stale_after_micros: i64,
        delete_after_micros: i64,
    ) -> StaleCleanupReport {
        let mut state = self.lock();
        let mut report = StaleCleanupReport::default();
        let mut to_delete = Vec::new();
        for d in state.devices.values_mut() {
            if tenant.is_some_and(|t| d.tenant != t) || d.revoked {
                continue;
            }
            let last_activity = d.last_seen.unwrap_or(d.enrolled_at);
            let idle = now
                .unix_micros()
                .saturating_sub(last_activity.unix_micros());
            if idle >= delete_after_micros {
                to_delete.push(d.device);
            } else if idle >= stale_after_micros && d.stale_at.is_none() {
                d.stale_at = Some(now);
                report.marked_stale.push(d.device);
            }
        }
        for id in to_delete {
            state.devices.remove(&id);
            state.renewals.remove(&id);
            report.deleted.push(id);
        }
        report
    }

    fn revocation_snapshot(&self, tenant: Option<TenantId>) -> (u64, Vec<RevokedCertEntry>) {
        let state = self.lock();
        let entries = state
            .revoked_serials
            .iter()
            .filter(|e| tenant.is_none_or(|t| e.tenant == t))
            .cloned()
            .collect();
        (state.revocation_version, entries)
    }

    fn update_cert_expiry(&self, device: HostId, expires_at: Timestamp) {
        if let Some(d) = self.lock().devices.get_mut(&device) {
            d.cert_expires_at = Some(expires_at);
        }
    }
}

/// The IDs of every enrolled device, for tests.
#[cfg(test)]
pub(crate) fn ids(store: &MemoryStore) -> std::collections::BTreeSet<HostId> {
    store.devices().into_iter().map(|d| d.device).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::str::FromStr;

    fn ts(s: i64) -> Timestamp {
        Timestamp::from_unix_micros(s * 1_000_000).unwrap()
    }

    fn tenant() -> TenantId {
        TenantId(Uuid7::from_str("019a0000-0000-7000-8000-0000000000aa").unwrap())
    }

    fn group() -> Uuid7 {
        Uuid7::from_str("019a0000-0000-7000-8000-0000000000bb").unwrap()
    }

    fn code(max_uses: Option<u32>) -> CodeRecord {
        CodeRecord {
            tenant: tenant(),
            group: group(),
            expires_at: Some(ts(100)),
            max_uses,
            uses: 0,
            revoked: false,
            allowed_sources: Vec::new(),
            require_hardware_key: false,
            permit_replace: false,
        }
    }

    const IP: IpAddr = IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, 7));

    #[test]
    fn codes_are_refused_when_unknown_revoked_expired_or_used_up() {
        let s = MemoryStore::default();
        let h = Sha256Hex::from_bytes([1; 32]);
        let sw = KeyProtection::Software;
        assert_eq!(
            s.consume_code(&h, IP, sw, ts(1)),
            Err(CodeRefusal::Rejected)
        );
        s.add_code(h, code(Some(2)));
        assert_eq!(s.consume_code(&h, IP, sw, ts(1)).unwrap().uses, 1);
        assert_eq!(s.consume_code(&h, IP, sw, ts(1)).unwrap().uses, 2);
        assert_eq!(
            s.consume_code(&h, IP, sw, ts(1)),
            Err(CodeRefusal::Rejected)
        );

        let h2 = Sha256Hex::from_bytes([2; 32]);
        s.add_code(h2, code(None));
        assert_eq!(
            s.consume_code(&h2, IP, sw, ts(100)),
            Err(CodeRefusal::Rejected)
        );
        assert!(s.consume_code(&h2, IP, sw, ts(99)).is_ok());
        assert!(s.revoke_code(&h2));
        assert!(!s.revoke_code(&Sha256Hex::from_bytes([9; 32])));
        assert_eq!(
            s.consume_code(&h2, IP, sw, ts(1)),
            Err(CodeRefusal::Rejected)
        );
    }

    #[test]
    fn overlay_presets_restrict_enrolment_sources() {
        let cgnat = IpNet::from_str("overlay-cgnat").unwrap();
        assert_eq!(cgnat.to_string(), "100.64.0.0/10");
        let ula = IpNet::from_str("Overlay-ULA").unwrap();
        assert_eq!(ula.to_string(), "fc00::/7");
        for inside in ["100.64.0.1", "100.127.255.255", "::ffff:100.70.1.2"] {
            assert!(cgnat.contains(inside.parse().unwrap()), "{inside}");
        }
        for outside in ["100.128.0.1", "100.63.0.1", "10.0.0.1"] {
            assert!(!cgnat.contains(outside.parse().unwrap()), "{outside}");
        }
        assert!(ula.contains("fd7a:115c:a1e0::7".parse().unwrap()));
        assert!(!ula.contains("fe80::1".parse().unwrap()));
        assert!(IpNet::from_str("overlay").is_err());

        let s = MemoryStore::default();
        let h = Sha256Hex::from_bytes([7; 32]);
        let mut c = code(Some(2));
        c.allowed_sources = vec![cgnat, ula];
        s.add_code(h, c);
        let sw = KeyProtection::Software;
        assert_eq!(s.consume_code(&h, IP, sw, ts(1)), Err(CodeRefusal::Source));
        assert!(
            s.consume_code(&h, "100.64.3.4".parse().unwrap(), sw, ts(1))
                .is_ok()
        );
        assert!(
            s.consume_code(&h, "fd7a:115c:a1e0::9".parse().unwrap(), sw, ts(1))
                .is_ok()
        );
    }

    #[test]
    fn source_restrictions_and_hardware_keys_are_enforced_without_taking_a_use() {
        let s = MemoryStore::default();
        let h = Sha256Hex::from_bytes([3; 32]);
        let mut c = code(Some(1));
        c.allowed_sources = vec![IpNet::from_str("10.0.0.0/8").unwrap()];
        c.require_hardware_key = true;
        s.add_code(h, c);
        assert_eq!(
            s.consume_code(&h, IP, KeyProtection::Hardware, ts(1)),
            Err(CodeRefusal::Source)
        );
        let inside: IpAddr = "10.1.2.3".parse().unwrap();
        assert_eq!(
            s.consume_code(&h, inside, KeyProtection::Software, ts(1)),
            Err(CodeRefusal::HardwareKey)
        );
        // Neither refusal took the single use.
        assert!(
            s.consume_code(&h, inside, KeyProtection::Hardware, ts(1))
                .is_ok()
        );
    }

    #[test]
    fn networks_match_by_prefix() {
        let n = IpNet::from_str("192.0.2.0/25").unwrap();
        assert!(n.contains("192.0.2.127".parse().unwrap()));
        assert!(!n.contains("192.0.2.128".parse().unwrap()));
        assert!(n.contains("::ffff:192.0.2.1".parse().unwrap()));
        assert!(!n.contains("2001:db8::1".parse().unwrap()));
        let v6 = IpNet::from_str("2001:db8::/32").unwrap();
        assert!(v6.contains("2001:db8:1::1".parse().unwrap()));
        assert!(!v6.contains("2001:db9::1".parse().unwrap()));
        assert!(IpNet::from_str("0.0.0.0/0").unwrap().contains(IP));
        assert!(IpNet::from_str("192.0.2.7").unwrap().contains(IP));
        assert!(IpNet::from_str("192.0.2.0/33").is_err());
        assert!(IpNet::from_str("192.0.2.0/x").is_err());
        assert!(IpNet::from_str("host/8").is_err());
    }

    #[test]
    fn nonces_are_single_use_until_they_expire() {
        let s = MemoryStore::default();
        assert!(s.remember_nonce(b"n", ts(1), ts(10)));
        assert!(!s.remember_nonce(b"n", ts(2), ts(10)));
        assert!(s.remember_nonce(b"n", ts(10), ts(20)));
    }

    #[test]
    fn devices_are_found_by_serial_and_key_until_revoked() {
        let s = MemoryStore::default();
        let id = HostId(Uuid7::from_str("019a0000-0000-7000-8000-000000000001").unwrap());
        let key = Sha256Hex::from_bytes([4; 32]);
        s.add_device(DeviceRecord {
            device: id,
            tenant: tenant(),
            group: group(),
            key_sha256: key,
            serial: vec![1, 2],
            key_protection: KeyProtection::Software,
            hostname: "ws".to_owned(),
            vdi_clone: false,
            template_id: None,
            enrolled_at: ts(1),
            last_seen: None,
            revoked: false,
            quarantined: false,
            duplicate_suspected: false,
            smbios_uuid: None,
            macs: Vec::new(),
            last_ip: None,
            cert_expires_at: None,
            stale_at: None,
            replaced_by: None,
        });
        assert!(s.device_by_certificate(&[1, 2], &key).is_some());
        assert!(s.device_by_certificate(&[1, 3], &key).is_none());
        assert!(
            s.device_by_certificate(&[1, 2], &Sha256Hex::from_bytes([5; 32]))
                .is_none()
        );
        s.touch(id, ts(5));
        assert_eq!(s.devices()[0].last_seen, Some(ts(5)));
        assert_eq!(ids(&s).len(), 1);
        assert!(s.revoke_device(id));
        assert!(s.device_by_certificate(&[1, 2], &key).is_none());
        assert!(!s.revoke_device(HostId(group())));
        assert!(s.published(tenant(), group()).is_none());
        s.publish(
            tenant(),
            group(),
            Published {
                version: 1,
                bundle_hash: key,
                envelope: Arc::from(&b"x"[..]),
            },
        );
        assert_eq!(s.published(tenant(), group()).unwrap().version, 1);
    }

    fn fingerprint_device() -> DeviceRecord {
        DeviceRecord {
            device: HostId(group()),
            tenant: tenant(),
            group: group(),
            key_sha256: Sha256Hex::from_bytes([1; 32]),
            serial: vec![1],
            key_protection: KeyProtection::Software,
            hostname: "ws".into(),
            vdi_clone: false,
            template_id: None,
            enrolled_at: ts(0),
            last_seen: Some(ts(10)),
            revoked: false,
            quarantined: false,
            duplicate_suspected: false,
            smbios_uuid: None,
            macs: Vec::new(),
            last_ip: None,
            cert_expires_at: None,
            stale_at: None,
            replaced_by: None,
        }
    }

    #[test]
    fn clone_detection_does_not_trust_overlay_source_addresses() {
        const WINDOW: i64 = 300 * 1_000_000;
        let overlay: IpAddr = "100.64.0.7".parse().unwrap();
        let direct: IpAddr = "192.0.2.50".parse().unwrap();
        let uuid = "4C4C4544-0042-3510-8052-B4C04F4A4E31";

        // Failover between the overlay and a direct or relayed route is not
        // a duplicate.
        let mut d = fingerprint_device();
        d.last_ip = Some(overlay);
        assert_eq!(
            d.check_fingerprint(ts(11), direct, Some(uuid), &[], WINDOW, true),
            None
        );
        assert_eq!(
            d.check_fingerprint(ts(12), overlay, Some(uuid), &[], WINDOW, true),
            None
        );
        assert!(!d.duplicate_suspected && !d.quarantined);
        assert_eq!(d.last_ip, Some(overlay));

        // Two overlay addresses at once for one certificate are.
        let other_overlay: IpAddr = "100.64.0.8".parse().unwrap();
        assert_eq!(
            d.check_fingerprint(ts(13), other_overlay, Some(uuid), &[], WINDOW, false),
            Some(DuplicateReason::ConcurrentIp)
        );
        assert!(d.duplicate_suspected && !d.quarantined);

        // A clone that keeps the same overlay address is still caught by
        // its hardware identity, not its address.
        let mut d = fingerprint_device();
        d.last_ip = Some(overlay);
        assert_eq!(
            d.check_fingerprint(ts(11), overlay, Some(uuid), &[], WINDOW, false),
            None
        );
        assert_eq!(
            d.check_fingerprint(
                ts(12),
                overlay,
                Some("00000000-0000-0000-0000-000000000001"),
                &[],
                WINDOW,
                true
            ),
            Some(DuplicateReason::SmbiosMismatch)
        );
        assert!(d.duplicate_suspected && d.quarantined);
    }

    #[test]
    fn renewal_receipt_is_bound_to_one_generation_and_a_fixed_deadline() {
        let store = MemoryStore::default();
        let device = DeviceRecord {
            device: HostId(group()),
            tenant: tenant(),
            group: group(),
            key_sha256: Sha256Hex::from_bytes([1; 32]),
            serial: vec![1],
            key_protection: KeyProtection::Software,
            hostname: "ws".into(),
            vdi_clone: false,
            template_id: None,
            enrolled_at: ts(0),
            last_seen: None,
            revoked: false,
            quarantined: false,
            duplicate_suspected: false,
            smbios_uuid: None,
            macs: Vec::new(),
            last_ip: None,
            cert_expires_at: None,
            stale_at: None,
            replaced_by: None,
        };
        store.add_device(device.clone());
        let old = PresentedCertificate {
            device: device.device,
            key_sha256: device.key_sha256,
            serial: device.serial.clone(),
        };
        let replacement = Sha256Hex::from_bytes([2; 32]);
        let reply = Arc::new(RenewResponse {
            chain: Default::default(),
            trust_set: None,
        });
        let rotate = |expected: &DeviceRecord, serial, deadline| {
            store.rotate_certificate(
                expected,
                replacement,
                vec![serial],
                KeyProtection::Software,
                ts(deadline),
                reply.clone(),
            )
        };
        let recover =
            |leaf, now| store.recover_renewal(leaf, &replacement, KeyProtection::Software, ts(now));
        assert!(rotate(&device, 2, 30));
        assert!(recover(&old, 29).is_some());
        assert!(recover(&old, 30).is_none());
        assert!(!rotate(&device, 3, 60));
        assert!(recover(&old, 31).is_none());
        let mut current = store.device(device.device).unwrap();
        let mut foreign = current.clone();
        foreign.tenant = TenantId(group());
        assert_ne!(foreign.tenant, current.tenant);
        assert!(!rotate(&foreign, 3, 60));
        assert!(rotate(&current, 3, 60));
        assert!(recover(&old, 29).is_none());
        let newer_predecessor = PresentedCertificate {
            device: current.device,
            serial: current.serial.clone(),
            key_sha256: current.key_sha256,
        };
        assert!(recover(&newer_predecessor, 31).is_some());
        // Rebinding a host ID cannot carry a previous tenant's receipt forward.
        current.tenant = foreign.tenant;
        store.add_device(current);
        assert!(recover(&newer_predecessor, 31).is_none());
    }

    #[test]
    fn clones_only_link_another_device_in_their_own_tenant_and_group() {
        use palisade_proto::comms::ImageOrigin;
        let store = MemoryStore::default();
        let host = |n: u8| HostId(format!("019a0000-0000-7000-8000-{n:012x}").parse().unwrap());
        let template = DeviceRecord {
            device: host(1),
            tenant: tenant(),
            group: group(),
            key_sha256: Sha256Hex::from_bytes([4; 32]),
            serial: vec![1],
            key_protection: KeyProtection::Software,
            hostname: "template".into(),
            vdi_clone: false,
            template_id: None,
            enrolled_at: ts(1),
            last_seen: None,
            revoked: false,
            quarantined: false,
            duplicate_suspected: false,
            smbios_uuid: None,
            macs: Vec::new(),
            last_ip: None,
            cert_expires_at: None,
            stale_at: None,
            replaced_by: None,
        };
        store.add_device(template.clone());
        for (id, tenant, group) in [
            (host(2), template.tenant, host(10).0),
            (host(3), TenantId(host(11).0), template.group),
            (host(4), template.tenant, template.group),
        ] {
            store.add_device(DeviceRecord {
                device: id,
                tenant,
                group,
                ..template.clone()
            });
        }
        let child = host(4);
        for wrong in [child, host(2), host(3), host(99)] {
            store.touch_with_origin(child, ts(2), Some(ImageOrigin::Template(wrong)));
            let claim = store.device(child).unwrap();
            assert!(claim.vdi_clone);
            assert_eq!(claim.template_id, None);
        }
        store.touch_with_origin(child, ts(3), Some(ImageOrigin::Template(template.device)));
        store.touch(child, ts(4));
        store.touch(child, ts(2));
        assert_eq!(store.device(child).unwrap().last_seen, Some(ts(4)));
        assert_eq!(
            store.device(child).unwrap().template_id,
            Some(template.device)
        );
    }

    #[test]
    fn hardware_key_cannot_downgrade_to_software_on_rotate_or_reenrol() {
        let store = MemoryStore::default();
        let host = HostId("019a0000-0000-7000-8000-0000000000aa".parse().unwrap());
        let initial_key = Sha256Hex::from_bytes([1; 32]);
        let next_key = Sha256Hex::from_bytes([2; 32]);
        let third_key = Sha256Hex::from_bytes([3; 32]);
        let device = DeviceRecord {
            device: host,
            tenant: tenant(),
            group: group(),
            key_sha256: initial_key,
            serial: vec![10],
            key_protection: KeyProtection::Hardware,
            hostname: "hw-host".into(),
            vdi_clone: false,
            template_id: None,
            enrolled_at: ts(1),
            last_seen: Some(ts(1)),
            revoked: false,
            quarantined: false,
            duplicate_suspected: false,
            smbios_uuid: None,
            macs: Vec::new(),
            last_ip: None,
            cert_expires_at: Some(ts(100)),
            stale_at: None,
            replaced_by: None,
        };
        store.add_device(device.clone());
        let dummy_resp = Arc::new(RenewResponse {
            chain: palisade_proto::events::BoundedVec::default(),
            trust_set: None,
        });

        // Hardware -> Software downgrade via rotate_certificate is rejected.
        assert!(!store.rotate_certificate(
            &device,
            next_key,
            vec![11],
            KeyProtection::Software,
            ts(200),
            Arc::clone(&dummy_resp),
        ));
        assert_eq!(
            store.device(host).unwrap().key_protection,
            KeyProtection::Hardware
        );
        assert_eq!(store.device(host).unwrap().serial, vec![10]);

        // Hardware -> Hardware rotation succeeds.
        assert!(store.rotate_certificate(
            &device,
            next_key,
            vec![11],
            KeyProtection::Hardware,
            ts(200),
            dummy_resp,
        ));
        store.update_cert_expiry(host, ts(100));

        // Hardware -> Software downgrade via reenrol_expired is rejected.
        assert!(
            store
                .reenrol_expired(
                    host,
                    &[11],
                    &next_key,
                    third_key,
                    vec![12],
                    KeyProtection::Software,
                    ts(300),
                    ts(105),
                    50 * 1_000_000,
                )
                .is_none()
        );
        assert_eq!(
            store.device(host).unwrap().key_protection,
            KeyProtection::Hardware
        );

        // Hardware -> Hardware re-enrolment within grace succeeds.
        let updated = store
            .reenrol_expired(
                host,
                &[11],
                &next_key,
                third_key,
                vec![12],
                KeyProtection::Hardware,
                ts(300),
                ts(105),
                50 * 1_000_000,
            )
            .expect("hardware reenrol should succeed");
        assert_eq!(updated.key_protection, KeyProtection::Hardware);
        assert_eq!(updated.serial, vec![12]);
    }
}
