//! Kernel driver inventory, HVCI posture, pending-reboot block tracking, and
//! driver policy rule validation (#105, ISM-1658, ISM-1659).

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};

use palisade_core::ObjectType;
use palisade_fileid::pe::HvciReadinessReport;
use palisade_policy::model::{Field, Match, PolicyDocument, Rule};
use serde::{Deserialize, Serialize};

/// Windows service `Start` type for kernel and filesystem drivers (#105).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DriverStartType {
    /// `Start = 0`: loaded by the boot loader before the OS kernel starts.
    Boot,
    /// `Start = 1`: loaded during kernel initialisation.
    System,
    /// `Start = 2`: started automatically by the Service Control Manager.
    Auto,
    /// `Start = 3`: started on demand.
    Demand,
    /// `Start = 4`: disabled.
    Disabled,
    /// Start type could not be determined.
    #[default]
    Unknown,
}

impl DriverStartType {
    /// Converts a Windows registry `Start` DWORD into a [`DriverStartType`].
    #[must_use]
    pub const fn from_win32_start(raw: u32) -> Self {
        match raw {
            0 => Self::Boot,
            1 => Self::System,
            2 => Self::Auto,
            3 => Self::Demand,
            4 => Self::Disabled,
            _ => Self::Unknown,
        }
    }

    /// Whether this driver loads before the Palisade driver and therefore requires
    /// OS-native kernel-scenario enforcement (#105).
    #[must_use]
    pub const fn requires_native_boot_control(self) -> bool {
        matches!(self, Self::Boot | Self::System)
    }
}

/// Enumeration surface where a driver record was observed (#105).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DriverSource {
    /// Active kernel module (`NtQuerySystemInformation(SystemModuleInformation)` / `EnumDeviceDrivers`).
    LoadedModule,
    /// Service key under `HKLM\SYSTEM\CurrentControlSet\Services` with kernel/FS driver type.
    InstalledService,
    /// Staged driver package under `%WINDIR%\System32\DriverStore\FileRepository`.
    DriverStore,
    /// Active filesystem minifilter (`FltEnumerateFilters`).
    Minifilter,
}

/// Virtualization-Based Security (VBS) running state reported by the host (#105).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VbsState {
    /// VBS is not enabled.
    #[default]
    NotEnabled,
    /// VBS is configured but not currently running.
    EnabledNotRunning,
    /// VBS is running.
    Running,
}

/// Host VBS and Hypervisor-Protected Code Integrity (HVCI) posture (#105).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HvciPosture {
    /// VBS state from `Win32_DeviceGuard`.
    pub vbs_state: VbsState,
    /// Registry `HypervisorEnforcedCodeIntegrity\Enabled`.
    pub hvci_enabled: bool,
    /// Registry `HypervisorEnforcedCodeIntegrity\Locked` (UEFI lock).
    pub hvci_locked: bool,
    /// Live HVCI running state from `Win32_DeviceGuard`.
    pub hvci_running: bool,
    /// Registry `WasEnabledBy` code, if present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub was_enabled_by: Option<u32>,
    /// Native page-hash / HVCI failure event IDs observed (e.g. 3074, 3111).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub page_hash_failure_events: Vec<u32>,
}

/// Compact HVCI readiness summary stored on each [`DriverInventoryItem`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DriverHvciSummary {
    /// `true` when the driver passed static HVCI checks.
    pub compatible: bool,
    /// RWX section names.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rwx_sections: Vec<String>,
    /// Non-page-aligned section names.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub misaligned_sections: Vec<String>,
    /// Legacy executable/dynamic pool imports (`module!function`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dynamic_code_imports: Vec<String>,
}

impl From<&HvciReadinessReport> for DriverHvciSummary {
    fn from(report: &HvciReadinessReport) -> Self {
        Self {
            compatible: report.compatible,
            rwx_sections: report.rwx_sections.clone(),
            misaligned_sections: report.misaligned_sections.clone(),
            dynamic_code_imports: report.dynamic_code_imports.clone(),
        }
    }
}

/// One driver record collected across loaded, installed, DriverStore, and minifilter views (#105).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DriverInventoryItem {
    /// Driver service or base file name (e.g. `palisade.sys`).
    pub name: String,
    /// Canonical or device-resolved image path.
    pub image_path: String,
    /// Sources that observed this driver.
    pub sources: BTreeSet<DriverSource>,
    /// Whole-file SHA-256 hex digest, if hashed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256_hex: Option<String>,
    /// Authenticode SHA-256 hex digest, if hashed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authenticode_sha256_hex: Option<String>,
    /// Page-hash SHA-256 hex digest, if computed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub page_hash_sha256_hex: Option<String>,
    /// Leaf signer subject common name, if signed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signer: Option<String>,
    /// Whether the signer carries the hardware-certification EKU (#105).
    pub has_certification_eku: bool,
    /// Legacy cross-signed driver flag (modern OS driver policies reject cross-signed CAs).
    pub is_cross_signed: bool,
    /// Configured service start type.
    pub start_type: DriverStartType,
    /// Load order group (e.g. `FSFilter Activity Monitor`), if configured.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub load_order_group: Option<String>,
    /// Registered minifilter altitude, if this driver is a minifilter.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub altitude: Option<String>,
    /// Whether the driver is boot-critical (Start 0/1 or flagged by OS baseline).
    pub is_boot_critical: bool,
    /// Static HVCI compatibility summary, if PE analysis ran.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hvci: Option<DriverHvciSummary>,
}

/// Trait-abstracted platform probe for enumerating endpoint drivers and HVCI posture (#105).
pub trait DriverInventoryProbe: Send + Sync {
    /// Enumerates currently loaded kernel modules.
    fn enumerate_loaded(&self) -> Vec<DriverInventoryItem>;
    /// Enumerates installed kernel/filesystem driver services.
    fn enumerate_installed_services(&self) -> Vec<DriverInventoryItem>;
    /// Enumerates driver binaries staged in the DriverStore.
    fn enumerate_driver_store(&self) -> Vec<DriverInventoryItem>;
    /// Enumerates active filesystem minifilters and altitudes.
    fn enumerate_minifilters(&self) -> Vec<DriverInventoryItem>;
    /// Queries host VBS and HVCI configuration and running state.
    fn query_hvci_posture(&self) -> HvciPosture;
}

/// Safe fallback [`DriverInventoryProbe`] for non-Windows or offline tests.
#[derive(Clone, Copy, Debug, Default)]
pub struct NullDriverInventoryProbe;

impl DriverInventoryProbe for NullDriverInventoryProbe {
    fn enumerate_loaded(&self) -> Vec<DriverInventoryItem> {
        Vec::new()
    }
    fn enumerate_installed_services(&self) -> Vec<DriverInventoryItem> {
        Vec::new()
    }
    fn enumerate_driver_store(&self) -> Vec<DriverInventoryItem> {
        Vec::new()
    }
    fn enumerate_minifilters(&self) -> Vec<DriverInventoryItem> {
        Vec::new()
    }
    fn query_hvci_posture(&self) -> HvciPosture {
        HvciPosture::default()
    }
}

/// An already-loaded driver that now matches a deny/blocklist rule and requires
/// a reboot before unload takes effect (#105).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingDriverBlock {
    /// Driver name.
    pub name: String,
    /// Image path.
    pub image_path: String,
    /// Matching SHA-256 digest, if matched by hash.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256_hex: Option<String>,
    /// Reason or blocklist identifier that requires the reboot.
    pub reason: String,
}

/// Recommended driver allowlist rule level generated from a reference inventory (#105).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DriverRuleLevel {
    /// Hardware-certified driver publisher + file attributes (default for certified third-party drivers).
    CertifiedDriverFilePublisher,
    /// Hardware-certified driver publisher.
    CertifiedDriverPublisher,
    /// Hardware-certified driver signer.
    CertifiedDriver,
    /// Authenticode publisher + file attributes.
    FilePublisher,
    /// Authenticode publisher.
    Publisher,
    /// Explicit SHA-256 hash rule (used for unsigned or legacy cross-signed drivers).
    Hash,
}

/// One driver allowlist baseline recommendation (#105).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DriverBaselineRecommendation {
    /// Driver name.
    pub driver_name: String,
    /// Recommended rule level.
    pub level: DriverRuleLevel,
    /// Whether operator review is required (non-certified or cross-signed drivers).
    pub requires_operator_review: bool,
    /// Explanation shown to the operator.
    pub rationale: String,
}

/// Complete driver inventory, HVCI readiness, and pending-reboot snapshot (#105).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DriverInventorySnapshot {
    /// Merged, deduplicated drivers keyed by normalised image path.
    pub drivers: Vec<DriverInventoryItem>,
    /// Host VBS and HVCI posture.
    pub hvci_posture: HvciPosture,
    /// Drivers flagged as statically incompatible with HVCI.
    pub hvci_incompatible_drivers: Vec<String>,
    /// Legacy cross-signed drivers requiring explicit hash or signer rules.
    pub cross_signed_drivers: Vec<String>,
    /// Currently loaded drivers that match a deny/blocklist entry and stay loaded until reboot.
    pub pending_reboot_for_driver_block: Vec<PendingDriverBlock>,
}

/// Collects and merges driver inventory across all four #105 surfaces.
#[must_use]
pub fn collect_driver_inventory(
    probe: &dyn DriverInventoryProbe,
    blocked_hashes_hex: &BTreeSet<String>,
    blocked_signers: &BTreeSet<String>,
) -> DriverInventorySnapshot {
    let mut merged: BTreeMap<String, DriverInventoryItem> = BTreeMap::new();
    let all_items = probe
        .enumerate_loaded()
        .into_iter()
        .chain(probe.enumerate_installed_services())
        .chain(probe.enumerate_driver_store())
        .chain(probe.enumerate_minifilters());

    for item in all_items {
        let key = normalize_driver_key(&item.image_path, &item.name);
        match merged.get_mut(&key) {
            Some(existing) => merge_driver_item(existing, item),
            None => {
                merged.insert(key, item);
            }
        }
    }

    let mut drivers: Vec<DriverInventoryItem> = merged.into_values().collect();
    drivers.sort_by(|a, b| {
        a.name
            .to_ascii_lowercase()
            .cmp(&b.name.to_ascii_lowercase())
    });

    let hvci_incompatible_drivers = drivers
        .iter()
        .filter(|d| d.hvci.as_ref().is_some_and(|h| !h.compatible))
        .map(|d| d.name.clone())
        .collect();

    let cross_signed_drivers = drivers
        .iter()
        .filter(|d| d.is_cross_signed)
        .map(|d| d.name.clone())
        .collect();

    let pending_reboot_for_driver_block =
        compute_pending_reboot_blocks(&drivers, blocked_hashes_hex, blocked_signers);

    DriverInventorySnapshot {
        drivers,
        hvci_posture: probe.query_hvci_posture(),
        hvci_incompatible_drivers,
        cross_signed_drivers,
        pending_reboot_for_driver_block,
    }
}

/// Computes `pending_reboot_for_driver_block` for already-loaded drivers matching
/// any blocked SHA-256 hash or blocked signer (#105).
#[must_use]
pub fn compute_pending_reboot_blocks(
    drivers: &[DriverInventoryItem],
    blocked_hashes_hex: &BTreeSet<String>,
    blocked_signers: &BTreeSet<String>,
) -> Vec<PendingDriverBlock> {
    let blocked_hashes_lower: BTreeSet<String> = blocked_hashes_hex
        .iter()
        .map(|h| h.to_ascii_lowercase())
        .collect();
    let blocked_signers_lower: BTreeSet<String> = blocked_signers
        .iter()
        .map(|s| s.to_ascii_lowercase())
        .collect();

    let mut pending = Vec::new();
    for driver in drivers {
        if !driver.sources.contains(&DriverSource::LoadedModule) {
            continue;
        }
        let hash_hit = driver
            .sha256_hex
            .as_deref()
            .is_some_and(|h| blocked_hashes_lower.contains(&h.to_ascii_lowercase()))
            || driver
                .authenticode_sha256_hex
                .as_deref()
                .is_some_and(|h| blocked_hashes_lower.contains(&h.to_ascii_lowercase()));
        let signer_hit = driver
            .signer
            .as_deref()
            .is_some_and(|s| blocked_signers_lower.contains(&s.to_ascii_lowercase()));

        if hash_hit || signer_hit {
            let reason = if hash_hit {
                "loaded driver matches blocked driver hash; reboot required to enforce block"
            } else {
                "loaded driver matches blocked driver signer; reboot required to enforce block"
            };
            pending.push(PendingDriverBlock {
                name: driver.name.clone(),
                image_path: driver.image_path.clone(),
                sha256_hex: driver.sha256_hex.clone(),
                reason: reason.to_owned(),
            });
        }
    }
    pending
}

/// Generates a #105 driver allowlist baseline from a reference host's driver inventory.
#[must_use]
pub fn recommend_driver_baseline(
    drivers: &[DriverInventoryItem],
) -> Vec<DriverBaselineRecommendation> {
    drivers
        .iter()
        .map(|d| {
            if d.is_cross_signed {
                DriverBaselineRecommendation {
                    driver_name: d.name.clone(),
                    level: DriverRuleLevel::Hash,
                    requires_operator_review: true,
                    rationale: "legacy cross-signed driver requires explicit hash rule and review"
                        .into(),
                }
            } else if d.has_certification_eku && d.signer.is_some() {
                DriverBaselineRecommendation {
                    driver_name: d.name.clone(),
                    level: DriverRuleLevel::CertifiedDriverFilePublisher,
                    requires_operator_review: false,
                    rationale: "hardware-certified third-party driver".into(),
                }
            } else {
                DriverBaselineRecommendation {
                    driver_name: d.name.clone(),
                    level: DriverRuleLevel::Hash,
                    requires_operator_review: true,
                    rationale:
                        "non-certified driver requires explicit hash rule and operator review"
                            .into(),
                }
            }
        })
        .collect()
}

/// Policy validation error raised when a driver rule relies solely on `FilePath` (#105).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DriverPolicyViolation {
    /// Rule ID as text.
    pub rule_id: String,
    /// Rule display name.
    pub rule_name: String,
    /// Human-readable explanation.
    pub message: String,
}

/// Validates every rule in `doc` targeting [`ObjectType::Driver`] and rejects
/// any rule whose match tree relies solely on path/filename fields without a
/// cryptographic hash or signer identity anchor (#105).
///
/// Both the OS-native kernel scenario and the Palisade engine forbid
/// `FilePath`-only rules for drivers.
#[must_use]
pub fn validate_driver_policy_rules(doc: &PolicyDocument) -> Vec<DriverPolicyViolation> {
    let mut violations = Vec::new();
    for rule_set in &doc.rule_sets {
        for rule in &rule_set.rules {
            if let Some(violation) = validate_driver_rule(rule) {
                violations.push(violation);
            }
        }
    }
    violations
}

/// Validates a single [`Rule`] against the #105 no-`FilePath`-only-for-drivers invariant.
#[must_use]
pub fn validate_driver_rule(rule: &Rule) -> Option<DriverPolicyViolation> {
    if !rule.object_types.contains(&ObjectType::Driver) {
        return None;
    }
    let mut has_path_criterion = false;
    let mut has_crypto_anchor = false;
    inspect_match_fields(
        &rule.match_,
        &mut has_path_criterion,
        &mut has_crypto_anchor,
    );
    if has_path_criterion && !has_crypto_anchor {
        Some(DriverPolicyViolation {
            rule_id: rule.id.to_string(),
            rule_name: rule.name.clone(),
            message: "FilePath-only rules are forbidden for ObjectType::Driver; require a cryptographic hash or signer/publisher identity (#105)".into(),
        })
    } else {
        None
    }
}

fn inspect_match_fields(node: &Match, has_path: &mut bool, has_crypto_anchor: &mut bool) {
    match node {
        Match::All(children) | Match::Any(children) => {
            for child in children {
                inspect_match_fields(child, has_path, has_crypto_anchor);
            }
        }
        Match::Not(child) => inspect_match_fields(child, has_path, has_crypto_anchor),
        Match::Criterion(criterion) => {
            if is_path_field(criterion.field) {
                *has_path = true;
            }
            if is_driver_crypto_anchor(criterion.field) {
                *has_crypto_anchor = true;
            }
        }
        Match::Ref(_) => {}
    }
}

const fn is_path_field(field: Field) -> bool {
    matches!(
        field,
        Field::PathFull
            | Field::PathDirectory
            | Field::PathFileName
            | Field::PathExtension
            | Field::PathDriveType
            | Field::PathBus
    )
}

const fn is_driver_crypto_anchor(field: Field) -> bool {
    matches!(
        field,
        Field::HashSha256
            | Field::HashSha384
            | Field::HashSha512
            | Field::HashAuthenticodeSha256
            | Field::HashAuthenticodeSha1
            | Field::HashPageSha256
            | Field::HashPageSha1
            | Field::SignerPublisher
            | Field::SignerIssuer
            | Field::SignerLeafThumbprint
            | Field::SignerLeafThumbprintSha1
            | Field::SignerPca
            | Field::SignerRootThumbprint
            | Field::SignerRootThumbprintSha1
            | Field::SignerTbsHash
            | Field::SignerEku
            | Field::SignerSpkiSha256
    )
}

fn normalize_driver_key(image_path: &str, name: &str) -> String {
    let trimmed = image_path.trim();
    if trimmed.is_empty() {
        name.trim().to_ascii_lowercase()
    } else {
        trimmed.replace('/', "\\").to_ascii_lowercase()
    }
}

fn merge_driver_item(target: &mut DriverInventoryItem, incoming: DriverInventoryItem) {
    target.sources.extend(incoming.sources);
    if target.sha256_hex.is_none() {
        target.sha256_hex = incoming.sha256_hex;
    }
    if target.authenticode_sha256_hex.is_none() {
        target.authenticode_sha256_hex = incoming.authenticode_sha256_hex;
    }
    if target.page_hash_sha256_hex.is_none() {
        target.page_hash_sha256_hex = incoming.page_hash_sha256_hex;
    }
    if target.signer.is_none() {
        target.signer = incoming.signer;
    }
    target.has_certification_eku |= incoming.has_certification_eku;
    target.is_cross_signed |= incoming.is_cross_signed;
    if target.start_type == DriverStartType::Unknown {
        target.start_type = incoming.start_type;
    }
    if target.load_order_group.is_none() {
        target.load_order_group = incoming.load_order_group;
    }
    if target.altitude.is_none() {
        target.altitude = incoming.altitude;
    }
    target.is_boot_critical |= incoming.is_boot_critical;
    if target.hvci.is_none() {
        target.hvci = incoming.hvci;
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;
    use palisade_core::RuleId;
    use palisade_policy::model::{
        Action, Criterion, Effects, EnforcementOverride, Operator, RuleMetadata,
    };

    struct MockDriverProbe {
        loaded: Vec<DriverInventoryItem>,
        services: Vec<DriverInventoryItem>,
        store: Vec<DriverInventoryItem>,
        filters: Vec<DriverInventoryItem>,
        posture: HvciPosture,
    }

    impl DriverInventoryProbe for MockDriverProbe {
        fn enumerate_loaded(&self) -> Vec<DriverInventoryItem> {
            self.loaded.clone()
        }
        fn enumerate_installed_services(&self) -> Vec<DriverInventoryItem> {
            self.services.clone()
        }
        fn enumerate_driver_store(&self) -> Vec<DriverInventoryItem> {
            self.store.clone()
        }
        fn enumerate_minifilters(&self) -> Vec<DriverInventoryItem> {
            self.filters.clone()
        }
        fn query_hvci_posture(&self) -> HvciPosture {
            self.posture.clone()
        }
    }

    fn make_driver(name: &str, path: &str, src: DriverSource) -> DriverInventoryItem {
        DriverInventoryItem {
            name: name.into(),
            image_path: path.into(),
            sources: BTreeSet::from([src]),
            sha256_hex: Some("aa".repeat(32)),
            authenticode_sha256_hex: None,
            page_hash_sha256_hex: None,
            signer: Some("Example Vendor".into()),
            has_certification_eku: true,
            is_cross_signed: false,
            start_type: DriverStartType::Demand,
            load_order_group: None,
            altitude: None,
            is_boot_critical: false,
            hvci: None,
        }
    }

    #[test]
    fn merges_all_four_sources_tracks_pending_reboot_and_hvci_incompatibility() {
        let mut loaded = make_driver(
            "vuln.sys",
            r"C:\Windows\System32\drivers\vuln.sys",
            DriverSource::LoadedModule,
        );
        loaded.hvci = Some(DriverHvciSummary {
            compatible: false,
            rwx_sections: vec![".rwx".into()],
            misaligned_sections: vec![],
            dynamic_code_imports: vec!["ntoskrnl.exe!ExAllocatePool".into()],
        });

        let mut svc = make_driver(
            "vuln.sys",
            r"C:\Windows\System32\drivers\vuln.sys",
            DriverSource::InstalledService,
        );
        svc.start_type = DriverStartType::Boot;
        svc.is_boot_critical = true;

        let mut filter = make_driver(
            "legacyflt.sys",
            r"C:\Windows\System32\drivers\legacyflt.sys",
            DriverSource::Minifilter,
        );
        filter.sha256_hex = Some("bb".repeat(32));
        filter.is_cross_signed = true;
        filter.has_certification_eku = false;
        filter.altitude = Some("365000".into());

        let probe = MockDriverProbe {
            loaded: vec![loaded],
            services: vec![svc],
            store: vec![],
            filters: vec![filter],
            posture: HvciPosture {
                vbs_state: VbsState::Running,
                hvci_enabled: true,
                hvci_locked: true,
                hvci_running: true,
                was_enabled_by: Some(1),
                page_hash_failure_events: vec![3074],
            },
        };

        let blocked_hashes = BTreeSet::from(["aa".repeat(32)]);
        let snap = collect_driver_inventory(&probe, &blocked_hashes, &BTreeSet::new());

        assert_eq!(snap.drivers.len(), 2);
        assert_eq!(snap.hvci_incompatible_drivers, vec!["vuln.sys"]);
        assert_eq!(snap.cross_signed_drivers, vec!["legacyflt.sys"]);
        assert_eq!(snap.pending_reboot_for_driver_block.len(), 1);
        assert_eq!(snap.pending_reboot_for_driver_block[0].name, "vuln.sys");
        assert!(snap.hvci_posture.hvci_running);

        let recs = recommend_driver_baseline(&snap.drivers);
        assert_eq!(recs.len(), 2);
        assert!(
            recs.iter()
                .any(|r| r.driver_name == "legacyflt.sys" && r.level == DriverRuleLevel::Hash)
        );
    }

    #[test]
    fn rejects_filepath_only_rules_on_object_type_driver() {
        let path_only_rule = Rule {
            id: RuleId("019a0000-0000-7000-8000-000000000105".parse().unwrap()),
            display_id: None,
            name: "Allow drivers by path".into(),
            description: None,
            enabled: true,
            activates_at: None,
            expires_at: None,
            on_expire: Default::default(),
            object_types: vec![ObjectType::Driver],
            match_: Match::Criterion(Criterion::new(
                Field::PathFull,
                Operator::Wildcard,
                [r"C:\Windows\System32\drivers\*.sys"],
            )),
            catch_all: false,
            attribute: false,
            action: Action::Allow {},
            effects: Effects::default(),
            order: None,
            priority: None,
            enforcement_override: EnforcementOverride::Inherit,
            scope: None,
            metadata: RuleMetadata::default(),
        };
        assert!(validate_driver_rule(&path_only_rule).is_some());

        // Adding a signer or hash anchor makes the rule acceptable.
        let mut anchored = path_only_rule.clone();
        anchored.match_ = Match::All(vec![
            path_only_rule.match_,
            Match::Criterion(Criterion::new(
                Field::SignerPublisher,
                Operator::Equals,
                ["Certified Vendor"],
            )),
        ]);
        assert!(validate_driver_rule(&anchored).is_none());

        // Executable path-only rule is unaffected by the driver validator.
        let mut exe_rule = anchored;
        exe_rule.object_types = vec![ObjectType::Executable];
        exe_rule.match_ = Match::Criterion(Criterion::new(
            Field::PathFull,
            Operator::Wildcard,
            [r"C:\Program Files\App\*.exe"],
        ));
        assert!(validate_driver_rule(&exe_rule).is_none());
    }
}
