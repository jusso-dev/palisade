//! Multi-signal clone detection and non-persistent VDI support (#68).
//!
//! Some VDI platforms preserve the hostname or even the machine SID across
//! clones, so clone detection combines four independent signals and requires at
//! least [`MIN_CLONE_SIGNALS`] (2) to classify a host as a clone:
//!
//! 1. [`CloneSignal::SmbiosUuidChanged`] — SMBIOS system UUID changed.
//! 2. [`CloneSignal::MachineSidChanged`] — local machine SID changed.
//! 3. [`CloneSignal::AdComputerGuidChanged`] — Active Directory computer object
//!    GUID changed.
//! 4. [`CloneSignal::SealFlagPresent`] — golden-image seal marker (`image.sealed`)
//!    is present.
//!
//! All host inspection goes through testable traits ([`CloneSignalProvider`] and
//! [`VdiHintProvider`]) so every single-signal, multi-signal, fail-closed, and
//! VDI-mode transition is verified deterministically on every OS.

#![forbid(unsafe_code)]

use std::io;
use std::path::Path;
use std::time::Duration;

use palisade_core::platform::{Hive, Registry, RegistryValue};
use palisade_fileid::fsctx::Sid;
use palisade_policy::model::{VdiIdentityMode, VdiSettings};
use serde::{Deserialize, Serialize};

use super::{
    IDENTITY_FILE, IdentityState, SEAL_FILE, SEAL_IN_PROGRESS, machine_guid, write_marker,
};
use crate::profile::os_ids as os_keys;

/// Minimum number of clone signals required to classify a host as a clone (#68).
pub const MIN_CLONE_SIGNALS: usize = 2;

/// Maximum bounded wait for flushing audit events on non-persistent VDI logoff (#68).
pub const MAX_LOGOFF_FLUSH_TIMEOUT: Duration = Duration::from_secs(10);

/// Default bounded wait for flushing audit events on non-persistent VDI logoff (#68).
pub const DEFAULT_LOGOFF_FLUSH_TIMEOUT: Duration = Duration::from_secs(10);

/// Environment variable supplying a platform persistent ID for
/// [`VdiIdentityMode::ReuseByPersistentId`].
pub const VDI_PERSISTENT_ID_ENV: &str = "PALISADE_VDI_PERSISTENT_ID";

/// One clone-detection signal (#68).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CloneSignal {
    /// The SMBIOS system UUID differs from the recorded baseline.
    SmbiosUuidChanged,
    /// The local machine domain SID differs from the recorded baseline.
    MachineSidChanged,
    /// The Active Directory computer object GUID differs from the recorded baseline.
    AdComputerGuidChanged,
    /// The golden-image seal marker (`image.sealed`) is present on disk.
    SealFlagPresent,
}

/// Hardware and directory identity signals read from the host (#68).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MachineSignals {
    /// OS `MachineGuid` (retained for legacy single-line markers).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub machine_guid: Option<String>,
    /// SMBIOS system UUID.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub smbios_uuid: Option<String>,
    /// Local machine domain SID (`S-1-5-21-...`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub machine_sid: Option<String>,
    /// Active Directory computer object GUID.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ad_computer_guid: Option<String>,
}

impl MachineSignals {
    /// Returns a canonically trimmed and case-normalised copy.
    #[must_use]
    pub fn normalized(self) -> Self {
        Self {
            machine_guid: norm_lower(self.machine_guid),
            smbios_uuid: norm_lower(self.smbios_uuid),
            machine_sid: norm_upper(self.machine_sid),
            ad_computer_guid: norm_lower(self.ad_computer_guid),
        }
    }

    /// Whether at least one identity signal is present.
    #[must_use]
    pub const fn has_any(&self) -> bool {
        self.machine_guid.is_some()
            || self.smbios_uuid.is_some()
            || self.machine_sid.is_some()
            || self.ad_computer_guid.is_some()
    }

    /// Whether any of the three multi-signal identifiers (SMBIOS UUID, machine
    /// SID, or AD computer GUID) is present.
    #[must_use]
    pub const fn has_multi_signal(&self) -> bool {
        self.smbios_uuid.is_some() || self.machine_sid.is_some() || self.ad_computer_guid.is_some()
    }
}

fn norm_lower(value: Option<String>) -> Option<String> {
    value
        .map(|s| s.trim().trim_matches(['{', '}']).to_ascii_lowercase())
        .filter(|s| !s.is_empty())
}

fn norm_upper(value: Option<String>) -> Option<String> {
    value
        .map(|s| s.trim().to_ascii_uppercase())
        .filter(|s| !s.is_empty())
}

/// Reads host identity signals for multi-signal clone detection (#68).
pub trait CloneSignalProvider: Send + Sync {
    /// Reads all currently available clone-detection signals.
    fn read_signals(&self) -> MachineSignals;
}

/// Reads clone-detection signals through a [`Registry`].
pub struct RegistryCloneSignalProvider<'a> {
    registry: &'a (dyn Registry + Sync),
}

impl<'a> RegistryCloneSignalProvider<'a> {
    /// Creates a provider reading from `registry`.
    #[must_use]
    pub const fn new(registry: &'a (dyn Registry + Sync)) -> Self {
        Self { registry }
    }
}

impl CloneSignalProvider for RegistryCloneSignalProvider<'_> {
    fn read_signals(&self) -> MachineSignals {
        MachineSignals {
            machine_guid: machine_guid(self.registry).ok(),
            smbios_uuid: read_string(self.registry, os_keys::HARDWARE_CONFIG, "LastConfig"),
            machine_sid: read_machine_sid(self.registry),
            ad_computer_guid: read_string(
                self.registry,
                os_keys::NETLOGON_PARAMETERS,
                "ComputerObjectGuid",
            )
            .or_else(|| read_string(self.registry, os_keys::GROUP_POLICY_MACHINE, "ObjectGuid")),
        }
        .normalized()
    }
}

/// Platform [`CloneSignalProvider`]: reads the Windows registry on Windows and
/// returns empty signals elsewhere.
#[derive(Debug, Default, Clone, Copy)]
pub struct PlatformCloneSignalProvider;

impl CloneSignalProvider for PlatformCloneSignalProvider {
    fn read_signals(&self) -> MachineSignals {
        #[cfg(windows)]
        {
            RegistryCloneSignalProvider::new(&crate::platform::windows::WindowsRegistry)
                .read_signals()
        }
        #[cfg(not(windows))]
        {
            MachineSignals::default()
        }
    }
}

/// A fixed [`CloneSignalProvider`], for unit and integration tests.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct StaticCloneSignalProvider {
    signals: MachineSignals,
}

impl StaticCloneSignalProvider {
    /// Creates a provider returning `signals`.
    #[must_use]
    pub fn new(signals: MachineSignals) -> Self {
        Self {
            signals: signals.normalized(),
        }
    }
}

impl CloneSignalProvider for StaticCloneSignalProvider {
    fn read_signals(&self) -> MachineSignals {
        self.signals.clone()
    }
}

/// Outcome of multi-signal clone assessment (#68).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CloneAssessment {
    /// Resulting device identity state.
    pub state: IdentityState,
    /// Signals that fired during comparison against the recorded baseline.
    pub triggered: Vec<CloneSignal>,
    /// Whether the clone threshold (`>= 2` signals) was met.
    pub is_clone: bool,
}

/// Evaluates clone status by comparing the host's current signals against the
/// seal or identity marker in `data_dir` (#68).
///
/// Requires at least [`MIN_CLONE_SIGNALS`] (2) signals among SMBIOS UUID
/// change, machine SID change, AD computer GUID change, and the golden-image
/// seal flag to classify the machine as a clone. Fails closed
/// ([`IdentityState::Unknown`]) when a marker exists and no comparable signals
/// can be read.
///
/// # Errors
///
/// Returns any I/O error reading markers in `data_dir`.
pub fn assess_clone(
    provider: &dyn CloneSignalProvider,
    data_dir: &Path,
) -> io::Result<CloneAssessment> {
    if data_dir.join(SEAL_IN_PROGRESS).try_exists()? {
        return Ok(CloneAssessment {
            state: IdentityState::Unknown(
                "image seal incomplete; rerun --seal-image on the template".to_owned(),
            ),
            triggered: Vec::new(),
            is_clone: false,
        });
    }
    let sealed_raw = read_marker_raw(&data_dir.join(SEAL_FILE))?;
    let identity_raw = read_marker_raw(&data_dir.join(IDENTITY_FILE))?;
    if sealed_raw.is_none() && identity_raw.is_none() {
        return Ok(CloneAssessment {
            state: IdentityState::Normal,
            triggered: Vec::new(),
            is_clone: false,
        });
    }

    let current = provider.read_signals().normalized();
    if !current.has_any() {
        return Ok(CloneAssessment {
            state: IdentityState::Unknown("no machine identity signals could be read".to_owned()),
            triggered: Vec::new(),
            is_clone: false,
        });
    }

    if let Some(raw) = sealed_raw {
        let baseline = parse_signals_marker(&raw);
        let mut triggered = diff_signals(&baseline, &current);
        triggered.push(CloneSignal::SealFlagPresent);
        // Backwards compatibility with legacy single-GUID seal markers that
        // hold no multi-signal fields.
        let legacy_guid_changed = !baseline.has_multi_signal()
            && baseline.machine_guid.is_some()
            && baseline.machine_guid != current.machine_guid;
        let comparable = count_comparable(&baseline, &current);
        if comparable == 0 && !legacy_guid_changed {
            return Ok(CloneAssessment {
                state: IdentityState::Unknown(
                    "no comparable identity signals between seal marker and host".to_owned(),
                ),
                triggered,
                is_clone: false,
            });
        }
        let is_clone = triggered.len() >= MIN_CLONE_SIGNALS || legacy_guid_changed;
        let state = if is_clone {
            IdentityState::FirstBootClone
        } else {
            IdentityState::SealedTemplate
        };
        return Ok(CloneAssessment {
            state,
            triggered,
            is_clone,
        });
    }

    if let Some(raw) = identity_raw {
        let baseline = parse_signals_marker(&raw);
        if !baseline.has_multi_signal() {
            // Legacy single-GUID identity marker.
            let Some(current_guid) = current.machine_guid else {
                return Ok(CloneAssessment {
                    state: IdentityState::Unknown("MachineGuid is missing".to_owned()),
                    triggered: Vec::new(),
                    is_clone: false,
                });
            };
            let copied = baseline.machine_guid.as_deref() != Some(current_guid.as_str());
            return Ok(CloneAssessment {
                state: if copied {
                    IdentityState::CopiedIdentity
                } else {
                    IdentityState::Normal
                },
                triggered: Vec::new(),
                is_clone: copied,
            });
        }
        let comparable = count_comparable(&baseline, &current);
        if comparable == 0 {
            return Ok(CloneAssessment {
                state: IdentityState::Unknown(
                    "no comparable identity signals between identity marker and host".to_owned(),
                ),
                triggered: Vec::new(),
                is_clone: false,
            });
        }
        let triggered = diff_signals(&baseline, &current);
        let is_clone = triggered.len() >= MIN_CLONE_SIGNALS;
        return Ok(CloneAssessment {
            state: if is_clone {
                IdentityState::CopiedIdentity
            } else {
                IdentityState::Normal
            },
            triggered,
            is_clone,
        });
    }

    Ok(CloneAssessment {
        state: IdentityState::Normal,
        triggered: Vec::new(),
        is_clone: false,
    })
}

/// Writes a multi-signal golden-image seal marker (`image.sealed`) using
/// `provider` (#68).
///
/// # Errors
///
/// Fails if no identity signals can be read or the marker cannot be written.
pub fn write_sealed_signals(provider: &dyn CloneSignalProvider, data_dir: &Path) -> io::Result<()> {
    let signals = provider.read_signals().normalized();
    if !signals.has_any() {
        return Err(io::Error::other(
            "cannot seal image: no machine identity signals could be read",
        ));
    }
    let json = serde_json::to_string(&signals).map_err(io::Error::other)?;
    std::fs::create_dir_all(data_dir)?;
    write_marker(&data_dir.join(SEAL_FILE), &json)
}

/// Records the host's multi-signal identity baseline (`identity.machine`) (#68).
///
/// # Errors
///
/// Fails if no identity signals can be read or the marker cannot be written.
pub fn record_identity_signals(
    provider: &dyn CloneSignalProvider,
    data_dir: &Path,
) -> io::Result<()> {
    let signals = provider.read_signals().normalized();
    if !signals.has_any() {
        return Err(io::Error::other(
            "cannot record identity: no machine identity signals could be read",
        ));
    }
    let json = serde_json::to_string(&signals).map_err(io::Error::other)?;
    std::fs::create_dir_all(data_dir)?;
    write_marker(&data_dir.join(IDENTITY_FILE), &json)
}

/// Records the clone's new multi-signal identity baseline and removes the seal
/// marker (#68).
///
/// # Errors
///
/// Returns any I/O error; if recording fails, the seal marker stays intact.
pub fn finish_reidentify_signals(
    provider: &dyn CloneSignalProvider,
    data_dir: &Path,
) -> io::Result<()> {
    record_identity_signals(provider, data_dir)?;
    match std::fs::remove_file(data_dir.join(SEAL_FILE)) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
        _ => Ok(()),
    }
}

/// A hint indicating the host is a non-persistent VDI session (#68).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum VdiHint {
    /// Policy explicitly enabled `vdi.non_persistent`.
    PolicyEnabled,
    /// Volatile OS boot marker (`MiniNT`) is present.
    VolatileOs,
    /// Differencing / VHD boot key (`VhdBoot`) is present.
    DifferencingVhdBoot,
    /// OS virtualisation guest agent service (`RDVGuestAgent`) is enabled.
    VdiGuestAgentService,
}

/// Supplies local hints and persistent-ID values for VDI detection (#68).
pub trait VdiHintProvider: Send + Sync {
    /// Local OS hints suggesting a non-persistent VDI environment.
    fn local_hints(&self) -> Vec<VdiHint>;

    /// Optional platform-supplied persistent identifier for
    /// [`VdiIdentityMode::ReuseByPersistentId`].
    fn persistent_id(&self) -> Option<String>;
}

/// Reads VDI hints and persistent IDs from a [`Registry`] and environment
/// lookup closure.
pub struct RegistryVdiHintProvider<'a, F> {
    registry: &'a (dyn Registry + Sync),
    env: F,
}

impl<'a, F> RegistryVdiHintProvider<'a, F>
where
    F: Fn(&str) -> Option<String> + Send + Sync,
{
    /// Creates a hint provider backed by `registry` and `env`.
    #[must_use]
    pub const fn new(registry: &'a (dyn Registry + Sync), env: F) -> Self {
        Self { registry, env }
    }
}

impl<F> VdiHintProvider for RegistryVdiHintProvider<'_, F>
where
    F: Fn(&str) -> Option<String> + Send + Sync,
{
    fn local_hints(&self) -> Vec<VdiHint> {
        let mut hints = Vec::new();
        if self
            .registry
            .key_exists(Hive::LocalMachine, os_keys::MININT_CONTROL)
            .unwrap_or(false)
        {
            hints.push(VdiHint::VolatileOs);
        }
        if self
            .registry
            .key_exists(Hive::LocalMachine, os_keys::VHD_BOOT)
            .unwrap_or(false)
        {
            hints.push(VdiHint::DifferencingVhdBoot);
        }
        if matches!(
            self.registry
                .value(Hive::LocalMachine, os_keys::SVC_RDV_GUEST_AGENT, "Start"),
            Ok(Some(RegistryValue::Dword(start))) if start != 4
        ) {
            hints.push(VdiHint::VdiGuestAgentService);
        }
        hints
    }

    fn persistent_id(&self) -> Option<String> {
        read_string(self.registry, os_keys::AGENT_SETTINGS, "VdiPersistentId").or_else(|| {
            (self.env)(VDI_PERSISTENT_ID_ENV)
                .map(|s| s.trim().to_owned())
                .filter(|s| !s.is_empty())
        })
    }
}

/// Effective non-persistent VDI configuration resolved from policy and host
/// hints (#68).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VdiProfile {
    /// Whether non-persistent VDI behaviour (shorter spool uploads and bounded
    /// flush-on-logoff) is active.
    pub non_persistent: bool,
    /// Policy and OS hints that led to this determination.
    pub hints: Vec<VdiHint>,
    /// Server-side device record identity mode.
    pub identity_mode: VdiIdentityMode,
    /// Bounded wait for flush-on-logoff (always clamped to at most 10 s).
    pub logoff_flush_timeout: Duration,
    /// Resolved persistent identifier when `identity_mode` is
    /// [`VdiIdentityMode::ReuseByPersistentId`].
    pub persistent_id: Option<String>,
}

/// Resolves the effective [`VdiProfile`] from optional policy settings and
/// local host hints (#68).
#[must_use]
pub fn detect_vdi_profile(
    policy: Option<&VdiSettings>,
    hints_provider: &dyn VdiHintProvider,
) -> VdiProfile {
    let mut hints = Vec::new();
    let policy_enabled = policy.is_some_and(|p| p.non_persistent);
    if policy_enabled {
        hints.push(VdiHint::PolicyEnabled);
    }
    hints.extend(hints_provider.local_hints());
    let non_persistent = !hints.is_empty();
    let identity_mode = policy.map_or(VdiIdentityMode::PerClone, |p| p.identity_mode);
    let logoff_flush_timeout = policy.map_or(DEFAULT_LOGOFF_FLUSH_TIMEOUT, |p| {
        Duration::from_secs(u64::from(p.logoff_flush_timeout_secs.clamp(1, 10)))
    });
    let persistent_id = if identity_mode == VdiIdentityMode::ReuseByPersistentId {
        hints_provider.persistent_id()
    } else {
        None
    };
    VdiProfile {
        non_persistent,
        hints,
        identity_mode,
        logoff_flush_timeout,
        persistent_id,
    }
}

fn read_marker_raw(path: &Path) -> io::Result<Option<String>> {
    // Re-read with case preserved for JSON keys while reusing the size bound.
    use io::Read as _;
    let file = match std::fs::File::open(path) {
        Ok(file) => file,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    let mut text = String::new();
    // Multi-signal JSON markers hold four short identifiers (< 1 KiB).
    file.take(1024).read_to_string(&mut text)?;
    Ok(Some(text.trim().to_owned()))
}

fn parse_signals_marker(raw: &str) -> MachineSignals {
    if raw.starts_with('{')
        && let Ok(parsed) = serde_json::from_str::<MachineSignals>(raw)
    {
        return parsed.normalized();
    }
    MachineSignals {
        machine_guid: norm_lower(Some(raw.to_owned())),
        ..MachineSignals::default()
    }
}

fn count_comparable(baseline: &MachineSignals, current: &MachineSignals) -> usize {
    usize::from(baseline.smbios_uuid.is_some() && current.smbios_uuid.is_some())
        + usize::from(baseline.machine_sid.is_some() && current.machine_sid.is_some())
        + usize::from(baseline.ad_computer_guid.is_some() && current.ad_computer_guid.is_some())
        + usize::from(
            !baseline.has_multi_signal()
                && baseline.machine_guid.is_some()
                && current.machine_guid.is_some(),
        )
}

fn diff_signals(baseline: &MachineSignals, current: &MachineSignals) -> Vec<CloneSignal> {
    let mut triggered = Vec::new();
    if let (Some(a), Some(b)) = (&baseline.smbios_uuid, &current.smbios_uuid)
        && a != b
    {
        triggered.push(CloneSignal::SmbiosUuidChanged);
    }
    if let (Some(a), Some(b)) = (&baseline.machine_sid, &current.machine_sid)
        && a != b
    {
        triggered.push(CloneSignal::MachineSidChanged);
    }
    if let (Some(a), Some(b)) = (&baseline.ad_computer_guid, &current.ad_computer_guid)
        && a != b
    {
        triggered.push(CloneSignal::AdComputerGuidChanged);
    }
    triggered
}

fn read_string(registry: &dyn Registry, path: &str, name: &str) -> Option<String> {
    match registry.value(Hive::LocalMachine, path, name) {
        Ok(Some(RegistryValue::String(s))) if !s.trim().is_empty() => Some(s.trim().to_owned()),
        _ => None,
    }
}

pub(crate) fn read_machine_sid(registry: &dyn Registry) -> Option<String> {
    match registry.value(Hive::LocalMachine, os_keys::ACCOUNT_DOMAIN_SID, "") {
        Ok(Some(RegistryValue::String(s))) if !s.trim().is_empty() => Some(s.trim().to_owned()),
        Ok(Some(RegistryValue::Binary(bytes))) => parse_pol_account_dom_sid(&bytes),
        _ => None,
    }
}

/// Extracts the `S-1-5-21-...` account domain SID from the tail of Windows'
/// `PolAccountDomS` binary registry value, or directly if `bytes` is a raw SID.
fn parse_pol_account_dom_sid(bytes: &[u8]) -> Option<String> {
    if let Ok((sid, _)) = Sid::from_bytes(bytes) {
        return Some(sid.to_string());
    }
    // `PolAccountDomS` stores a header followed by the 24-byte `S-1-5-21-a-b-c`
    // SID (`[0x01, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x05, 0x15, 0x00, 0x00, 0x00, ...]`).
    const DOMAIN_SID_PREFIX: [u8; 12] = [1, 4, 0, 0, 0, 0, 0, 5, 21, 0, 0, 0];
    let pos = bytes
        .windows(DOMAIN_SID_PREFIX.len())
        .rposition(|w| w == DOMAIN_SID_PREFIX)?;
    let (sid, _) = Sid::from_bytes(&bytes[pos..]).ok()?;
    Some(sid.to_string())
}
