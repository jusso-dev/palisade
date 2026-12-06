//! Managed Installer configuration, companion legacy rule-collection fragment
//! generator, no-boot-trap validator, origin EA decoder, and reputation/age
//! promotion gate (#88).

#![forbid(unsafe_code)]

use std::fmt;

use palisade_core::codeintegrity::RuleOption;
use serde::{Deserialize, Serialize};

use crate::native::ci::ir::deterministic_guid;
use crate::native::ci::ir::{CertRoot, CiPolicy, FileRuleKind, SCENARIO_KERNEL, SCENARIO_USER};
use crate::native::os_ids::{OS_ORIGIN_CLAIM_EA_NAME, OS_VENDOR_SIGNER_CN, OS_WINDOWS_SIGNER_CN};
use crate::native::rulecoll::{
    CollectionType, EnforcementMode, FileHashEntry, HashAlgorithm, RuleAction, RuleCollection,
    RuleCollectionExtensions, RuleCollectionPolicy, RuleCollectionRule, RuleCondition,
    ServicesEnforcementMode, SystemAppsAllow, emit_fragment, emit_xml,
};

/// Benign non-existent placeholder path emitted in companion `Exe` and `Dll`
/// `AuditOnly` collections so the OS activates the `ManagedInstaller` collection
/// without locking out executables (#88).
pub const MI_PLACEHOLDER_PATH: &str = "%OSDRIVE%\\PalisadeMiPlaceholder.exe";

/// Mandatory acknowledgement text required before enabling Option 14
/// (`EnabledReputationAuthorization`) (#88).
pub const REPUTATION_ACKNOWLEDGEMENT_TEXT: &str = "Reputation-based authorization is not application control under ASD guidance; it may only supplement explicit rules.";

/// Boot-critical OS binaries and the Palisade agent that a code integrity
/// policy must NEVER explicitly deny (#88, #91, ADR 0018).
pub const BOOT_CRITICAL_BINARIES: &[&str] = &[
    "ntoskrnl.exe",
    "hal.dll",
    "ci.dll",
    "winload.efi",
    "winload.exe",
    "bootmgr",
    "bootmgfw.efi",
    "smss.exe",
    "csrss.exe",
    "lsass.exe",
    "services.exe",
    "wininit.exe",
    "palisade-agent.exe",
];

/// One approved installer designation inside the Managed Installer catalogue (#88).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManagedInstallerEntry {
    /// Short neutral identifier (for example `palisade-deploy`).
    pub id: String,
    /// Neutral operator description.
    pub description: String,
    /// Full X.509 subject DN for `<FilePublisherCondition PublisherName="...">`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub publisher_dn: Option<String>,
    /// Product name (`*` for any product by the publisher).
    pub product_name: String,
    /// Binary file name (for example `palisade-agent.exe`).
    pub binary_name: String,
    /// Minimum binary version (`LowSection`, for example `1.0.0.0` or `*`).
    pub min_version: String,
    /// Optional SHA-256 hash fallback (`0x`-prefixed or raw 64-char hex) when unsigned.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256_fallback: Option<String>,
}

/// Returns the data-driven built-in catalogue of neutral management/deployment
/// agent installer templates, including Palisade's own deployment component (#88).
#[must_use]
pub fn builtin_installer_catalogue() -> Vec<ManagedInstallerEntry> {
    vec![
        ManagedInstallerEntry {
            id: "palisade-deployer".to_owned(),
            description: "Palisade managed software deployment component".to_owned(),
            publisher_dn: Some("O=PALISADE PROJECT, L=SYDNEY, S=NSW, C=AU".to_owned()),
            product_name: "Palisade".to_owned(),
            binary_name: "palisade-agent.exe".to_owned(),
            min_version: "0.1.0.0".to_owned(),
            sha256_fallback: None,
        },
        ManagedInstallerEntry {
            id: "enterprise-mdm-agent".to_owned(),
            description: "Known management agent (MDM software distribution worker)".to_owned(),
            publisher_dn: Some("O=ENTERPRISE MANAGEMENT AGENT, C=US".to_owned()),
            product_name: "*".to_owned(),
            binary_name: "mgmt-extension.exe".to_owned(),
            min_version: "1.0.0.0".to_owned(),
            sha256_fallback: None,
        },
        ManagedInstallerEntry {
            id: "software-dist-client".to_owned(),
            description: "Known management agent (on-premises software distribution client)"
                .to_owned(),
            publisher_dn: Some("O=ENTERPRISE DISTRIBUTION CLIENT, C=US".to_owned()),
            product_name: "*".to_owned(),
            binary_name: "ccmexec.exe".to_owned(),
            min_version: "5.0.0.0".to_owned(),
            sha256_fallback: None,
        },
    ]
}

/// Configuration for Managed Installer generation (#88).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManagedInstallerConfig {
    /// Approved installer entries to emit into `RuleCollection Type="ManagedInstaller"`.
    pub installers: Vec<ManagedInstallerEntry>,
    /// Whether to set Option 13 (`EnabledManagedInstaller`) on the companion CI policy.
    pub enable_ci_option_13: bool,
    /// When `true`, allows converting an endpoint's existing empty `NotConfigured`
    /// `Exe`/`Dll` collection to `AuditOnly` instead of failing the no-boot trap guard.
    pub allow_convert_empty_to_audit_only: bool,
}

impl Default for ManagedInstallerConfig {
    fn default() -> Self {
        Self {
            installers: vec![builtin_installer_catalogue()[0].clone()],
            enable_ci_option_13: true,
            allow_convert_empty_to_audit_only: false,
        }
    }
}

/// Reason a boot-trap check refused a policy or merge (#88, #91).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MiError {
    /// No installers were configured for the Managed Installer collection.
    EmptyInstallerList,
    /// An installer entry had neither `publisher_dn` nor `sha256_fallback`.
    IncompleteInstallerEntry(String),
    /// Merging MI placeholder rules into an endpoint's empty `NotConfigured`
    /// `Exe` or `Dll` collection would silently enforce an empty allowlist (#88).
    MiMergeWouldEnforceEmptyCollection {
        /// Offending collection (`Exe` or `Dll`).
        collection: CollectionType,
    },
    /// The code integrity policy would block OS boot-critical binaries,
    /// `palisade-agent.exe`, or `C:\Windows\System32\*` without an OS signer.
    BootTrapDetected(String),
    /// Option 14 requested without the required ASD acknowledgement text.
    ReputationAcknowledgementRequired,
    /// Origin claim extended attribute bytes were truncated or invalid.
    InvalidOriginEa(String),
    /// XML emission failure.
    XmlEmit(String),
}

impl fmt::Display for MiError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyInstallerList => {
                f.write_str("managed installer policy requires at least one installer entry")
            }
            Self::IncompleteInstallerEntry(id) => write!(
                f,
                "managed installer entry `{id}` must specify publisher_dn or sha256_fallback"
            ),
            Self::MiMergeWouldEnforceEmptyCollection { collection } => write!(
                f,
                "MiMergeWouldEnforceEmptyCollection: endpoint has an empty NotConfigured `{}` collection; merging placeholder rules would turn it into an enforced allowlist and block boot unless converted to AuditOnly",
                collection.as_xml()
            ),
            Self::BootTrapDetected(msg) => write!(f, "boot-trap policy rejected: {msg}"),
            Self::ReputationAcknowledgementRequired => write!(
                f,
                "enabling Option 14 (reputation authorization) requires the exact acknowledgement: \"{REPUTATION_ACKNOWLEDGEMENT_TEXT}\""
            ),
            Self::InvalidOriginEa(msg) => {
                write!(
                    f,
                    "invalid {OS_ORIGIN_CLAIM_EA_NAME} extended attribute: {msg}"
                )
            }
            Self::XmlEmit(msg) => write!(f, "failed to emit managed installer XML: {msg}"),
        }
    }
}

impl std::error::Error for MiError {}

/// Generates the complete legacy [`RuleCollectionPolicy`] for Managed Installer
/// designation (`ManagedInstaller` + companion `Exe` and `Dll` collections set to
/// `AuditOnly` with placeholder deny rule and required extensions, #88).
pub fn generate_mi_rulecoll_policy(
    config: &ManagedInstallerConfig,
) -> Result<RuleCollectionPolicy, MiError> {
    if config.installers.is_empty() {
        return Err(MiError::EmptyInstallerList);
    }

    let mut mi_rules = Vec::with_capacity(config.installers.len());
    for entry in &config.installers {
        let condition = if let Some(pub_dn) = &entry.publisher_dn {
            RuleCondition::Publisher {
                publisher_name: pub_dn.clone(),
                product_name: entry.product_name.clone(),
                binary_name: entry.binary_name.clone(),
                low_section: entry.min_version.clone(),
                high_section: "*".to_owned(),
            }
        } else if let Some(hash) = &entry.sha256_fallback {
            let normalized = if hash.starts_with("0x") || hash.starts_with("0X") {
                format!("0x{}", hash[2..].to_ascii_uppercase())
            } else {
                format!("0x{}", hash.to_ascii_uppercase())
            };
            RuleCondition::Hash {
                hashes: vec![FileHashEntry {
                    algorithm: HashAlgorithm::Sha256,
                    data: normalized,
                    source_file_name: Some(entry.binary_name.clone()),
                    source_file_length: None,
                }],
            }
        } else {
            return Err(MiError::IncompleteInstallerEntry(entry.id.clone()));
        };

        mi_rules.push(RuleCollectionRule {
            id: deterministic_guid(&format!("palisade:mi:rule:{}", entry.id)),
            name: format!("Managed Installer: {}", entry.id),
            description: entry.description.clone(),
            user_or_group_sid: "S-1-1-0".to_owned(),
            action: RuleAction::Allow,
            condition,
            exceptions: Vec::new(),
            backref: None,
        });
    }

    let companion_ext = Some(RuleCollectionExtensions {
        services: ServicesEnforcementMode::Enabled,
        system_apps: SystemAppsAllow::Enabled,
    });

    let placeholder_rule = |col: CollectionType| RuleCollectionRule {
        id: deterministic_guid(&format!("palisade:mi:placeholder:{}", col.as_xml())),
        name: format!("Palisade MI companion placeholder ({})", col.as_xml()),
        description:
            "Benign deny on non-existent path required to activate ManagedInstaller tagging"
                .to_owned(),
        user_or_group_sid: "S-1-1-0".to_owned(),
        action: RuleAction::Deny,
        condition: RuleCondition::Path {
            path: MI_PLACEHOLDER_PATH.to_owned(),
        },
        exceptions: Vec::new(),
        backref: None,
    };

    Ok(RuleCollectionPolicy {
        version: 1,
        collections: vec![
            RuleCollection {
                collection_type: CollectionType::Exe,
                enforcement_mode: EnforcementMode::AuditOnly,
                rules: vec![placeholder_rule(CollectionType::Exe)],
                extensions: companion_ext,
            },
            RuleCollection {
                collection_type: CollectionType::Dll,
                enforcement_mode: EnforcementMode::AuditOnly,
                rules: vec![placeholder_rule(CollectionType::Dll)],
                extensions: companion_ext,
            },
            RuleCollection {
                collection_type: CollectionType::ManagedInstaller,
                enforcement_mode: EnforcementMode::Enabled,
                rules: mi_rules,
                extensions: None,
            },
        ],
        policy_extensions: Vec::new(),
    })
}

/// Emits the full Managed Installer legacy rule-collection XML document (#88).
pub fn generate_mi_rulecoll_xml(config: &ManagedInstallerConfig) -> Result<String, MiError> {
    let policy = generate_mi_rulecoll_policy(config)?;
    emit_xml(&policy).map_err(|e| MiError::XmlEmit(e.to_string()))
}

/// Emits only the `<RuleCollection Type="ManagedInstaller">` XML fragment
/// suitable for MDM CSP delivery (#88).
pub fn generate_mi_xml_fragment(config: &ManagedInstallerConfig) -> Result<String, MiError> {
    let policy = generate_mi_rulecoll_policy(config)?;
    let mi_col = policy
        .collections
        .iter()
        .find(|c| c.collection_type == CollectionType::ManagedInstaller)
        .ok_or(MiError::EmptyInstallerList)?;
    emit_fragment(mi_col).map_err(|e| MiError::XmlEmit(e.to_string()))
}

/// Enables Option 13 (`EnabledManagedInstaller`) on a base or supplemental
/// [`CiPolicy`] (#88).
pub fn apply_managed_installer_option(policy: &mut CiPolicy) {
    policy.options.insert(RuleOption::EnabledManagedInstaller);
}

/// **No-boot-trap validator** (#88, #91, ADR 0018):
///
/// 1. Checks the legacy merge trap: if `existing_endpoint_rulecoll` has an empty
///    `NotConfigured` `Exe` or `Dll` collection and `allow_convert_empty_to_audit_only`
///    is `false`, refuses with [`MiError::MiMergeWouldEnforceEmptyCollection`].
/// 2. Checks the code integrity policy `ci_policy`: refuses any policy that
///    explicitly denies a boot-critical binary (`BOOT_CRITICAL_BINARIES`),
///    explicitly denies `palisade-agent.exe`, or denies `C:\Windows\System32\*` /
///    `%SYSTEM32%\*` (or enforces kernel/user mode with zero OS signers and no
///    system allow rules).
pub fn validate_no_boot_trap(
    ci_policy: &CiPolicy,
    existing_endpoint_rulecoll: Option<&RuleCollectionPolicy>,
    allow_convert_empty_to_audit_only: bool,
) -> Result<(), MiError> {
    // 1. Legacy rule-collection merge trap check (#88)
    if let Some(existing) = existing_endpoint_rulecoll {
        for col in &existing.collections {
            if matches!(
                col.collection_type,
                CollectionType::Exe | CollectionType::Dll
            ) && col.enforcement_mode == EnforcementMode::NotConfigured
                && col.rules.is_empty()
                && !allow_convert_empty_to_audit_only
            {
                return Err(MiError::MiMergeWouldEnforceEmptyCollection {
                    collection: col.collection_type,
                });
            }
        }
    }

    // 2. Explicit deny of boot-critical binaries, palisade-agent.exe, or System32\*
    for rule in &ci_policy.file_rules {
        if rule.kind != FileRuleKind::Deny {
            continue;
        }
        if let Some(name) = &rule.file_name {
            let lower = name.to_ascii_lowercase();
            if BOOT_CRITICAL_BINARIES.iter().any(|b| lower == *b) {
                return Err(MiError::BootTrapDetected(format!(
                    "rule `{}` explicitly denies boot/agent-critical binary `{name}`",
                    rule.id
                )));
            }
        }
        if let Some(path) = &rule.file_path {
            let lower = path.to_ascii_lowercase().replace('/', "\\");
            if lower.contains("\\windows\\system32\\*")
                || lower == "%system32%\\*"
                || lower == "%windir%\\system32\\*"
                || BOOT_CRITICAL_BINARIES
                    .iter()
                    .any(|b| lower.ends_with(&format!("\\{b}")))
            {
                return Err(MiError::BootTrapDetected(format!(
                    "rule `{}` explicitly denies critical system/agent path `{path}`",
                    rule.id
                )));
            }
        }
    }

    // 3. Enforcing base with kernel or user rules must trust an OS signer or
    // allow-all (for standalone deny bases)
    let is_enforcing = !ci_policy.options.contains(&RuleOption::EnabledAuditMode);
    let has_allow_all = ci_policy
        .file_rules
        .iter()
        .any(|r| r.kind == FileRuleKind::Allow && r.file_name.as_deref() == Some("*"));
    if is_enforcing
        && !has_allow_all
        && ci_policy.policy_type == crate::native::ci::ir::PolicyType::Base
    {
        let has_os_signer = policy_trusts_os_signer(ci_policy);
        let has_system32_path_allow = ci_policy.file_rules.iter().any(|r| {
            r.kind == FileRuleKind::Allow
                && r.file_path.as_deref().is_some_and(|p| {
                    let l = p.to_ascii_lowercase();
                    l.contains("system32") || l.contains("%windir%")
                })
        });
        let has_kernel_or_user_rules = ci_policy.scenarios.iter().any(|s| {
            (s.value == SCENARIO_KERNEL || s.value == SCENARIO_USER)
                && (!s.product_signers.allowed_signers.is_empty()
                    || !s.product_signers.file_rules_ref.is_empty())
        });
        if has_kernel_or_user_rules && !has_os_signer && !has_system32_path_allow {
            return Err(MiError::BootTrapDetected(
                "enforcing base policy has no OS signer and no System32 allow rules; endpoint would fail to boot"
                    .to_owned(),
            ));
        }
    }

    Ok(())
}

/// Returns `true` if `policy` trusts at least one OS vendor signer (well-known
/// root `0x01..=0x16` or OS vendor CN in `Signer`).
#[must_use]
pub fn policy_trusts_os_signer(policy: &CiPolicy) -> bool {
    let allowed_signer_ids: std::collections::BTreeSet<&str> = policy
        .scenarios
        .iter()
        .flat_map(|s| s.product_signers.allowed_signers.iter())
        .map(|a| a.signer_id.as_str())
        .collect();
    policy.signers.iter().any(|s| {
        if !allowed_signer_ids.contains(s.id.as_str()) {
            return false;
        }
        let is_wellknown = matches!(s.cert_root, CertRoot::Wellknown(1..=0x16));
        let has_os_cn = s.name.contains(OS_WINDOWS_SIGNER_CN)
            || s.name.contains(OS_VENDOR_SIGNER_CN)
            || s.cert_publisher.as_deref().is_some_and(|p| {
                p.contains(OS_WINDOWS_SIGNER_CN) || p.contains(OS_VENDOR_SIGNER_CN)
            });
        is_wellknown || has_os_cn
    })
}

/// Decoded kind of an OS origin-claim extended attribute (`$KERNEL.SMARTLOCKER.ORIGINCLAIM`, #88).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OriginClaimKind {
    /// `ULONG1 == 0`: written by a designated Managed Installer.
    ManagedInstaller,
    /// `ULONG1 == 1`: authorized via OS cloud reputation check.
    Reputation,
    /// Unrecognised origin code.
    Unknown(u32),
}

/// Decoded inheritance depth of an origin-claim EA (`ULONG2`, #88).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OriginClaimDepth {
    /// `ULONG2 == 0`: written directly by the installer process.
    Direct,
    /// `ULONG2 == 2`: written by a child/descendant of the installer process.
    ChainedChild,
    /// Other depth code.
    Other(u32),
}

/// Decoded `$KERNEL.SMARTLOCKER.ORIGINCLAIM` extended attribute (#88).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OriginClaimEa {
    /// Structure version (`ULONG0`).
    pub version: u32,
    /// Origin kind (`ULONG1`: 0 = MI, 1 = Reputation).
    pub kind: OriginClaimKind,
    /// Process-tree inheritance depth (`ULONG2`: 0 = direct, 2 = child-of-child).
    pub depth: OriginClaimDepth,
}

/// Decodes raw little-endian bytes of `$KERNEL.SMARTLOCKER.ORIGINCLAIM` (at least 12 bytes, #88).
pub fn decode_origin_claim_ea(bytes: &[u8]) -> Result<OriginClaimEa, MiError> {
    if bytes.len() < 12 {
        return Err(MiError::InvalidOriginEa(format!(
            "expected at least 12 bytes (3 ULONGs), got {}",
            bytes.len()
        )));
    }
    let version = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    let raw_kind = u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
    let raw_depth = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);

    let kind = match raw_kind {
        0 => OriginClaimKind::ManagedInstaller,
        1 => OriginClaimKind::Reputation,
        other => OriginClaimKind::Unknown(other),
    };
    let depth = match raw_depth {
        0 => OriginClaimDepth::Direct,
        2 => OriginClaimDepth::ChainedChild,
        other => OriginClaimDepth::Other(other),
    };
    Ok(OriginClaimEa {
        version,
        kind,
        depth,
    })
}

/// Opt-in OS cloud reputation configuration (#88).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReputationConfig {
    /// Enable Option 14 (`EnabledReputationAuthorization`).
    pub enable_option_14: bool,
    /// Enable Option 15 (`EnabledInvalidateEasOnReboot`) alongside Option 14.
    pub invalidate_eas_on_reboot: bool,
    /// Operator acknowledgement (must equal [`REPUTATION_ACKNOWLEDGEMENT_TEXT`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub acknowledgement: Option<String>,
    /// Minimum soak age in hours before promoting an MI-tagged binary to static rules.
    pub min_soak_age_hours: u32,
    /// Minimum number of distinct endpoints that must observe the binary before promotion.
    pub min_prevalence_endpoints: u32,
}

/// Applies opt-in reputation options (Option 14 and optional Option 15) to
/// `policy` after verifying the mandatory ASD acknowledgement (#88).
pub fn apply_reputation_options(
    policy: &mut CiPolicy,
    config: &ReputationConfig,
) -> Result<(), MiError> {
    if !config.enable_option_14 {
        return Ok(());
    }
    let ack_ok = config
        .acknowledgement
        .as_deref()
        .is_some_and(|a| a.trim() == REPUTATION_ACKNOWLEDGEMENT_TEXT);
    if !ack_ok {
        return Err(MiError::ReputationAcknowledgementRequired);
    }
    policy
        .options
        .insert(RuleOption::EnabledReputationAuthorization);
    if config.invalidate_eas_on_reboot {
        policy
            .options
            .insert(RuleOption::EnabledInvalidateEasOnReboot);
    }
    Ok(())
}

/// Candidate binary evaluated by [`ReputationGate`] before promoting an
/// MI-tagged binary into static allow rules (#88, #125).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PromotionCandidate {
    /// SHA-256 hex digest of the file.
    pub sha256: String,
    /// Observed file age in hours since first seen on the fleet.
    pub observed_age_hours: u32,
    /// Distinct endpoints that observed the binary.
    pub observed_endpoints: u32,
    /// Whether the file resides on the OS volume (EAs are only trusted on the OS volume).
    pub on_os_volume: bool,
    /// Decoded origin claim EA, if present.
    pub origin_ea: Option<OriginClaimEa>,
    /// Whether the binary matches any active blocklist entry (blocklist ALWAYS wins).
    pub matches_blocklist: bool,
    /// Whether the binary is a kernel driver or packaged app (not covered by MI/reputation).
    pub is_kernel_driver_or_packaged: bool,
}

/// Decision produced by [`ReputationGate::evaluate`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PromotionDecision {
    /// Whether promotion is permitted.
    pub approved: bool,
    /// Whether executions authorized by this origin count toward Essential Eight compliance evidence.
    pub counts_for_essential_eight: bool,
    /// Human-readable reasons / gate failures.
    pub reasons: Vec<String>,
}

/// Policy gate checking age, prevalence, OS-volume origin validity, and
/// blocklist precedence before promoting MI-tagged binaries (#88).
#[derive(Clone, Debug)]
pub struct ReputationGate {
    config: ReputationConfig,
}

impl ReputationGate {
    /// Creates a new reputation/age gate from `config`.
    #[must_use]
    pub fn new(config: ReputationConfig) -> Self {
        Self { config }
    }

    /// Evaluates whether `candidate` passes the promotion gate.
    #[must_use]
    pub fn evaluate(&self, candidate: &PromotionCandidate) -> PromotionDecision {
        let mut reasons = Vec::new();
        let mut counts_for_e8 = false;

        if candidate.matches_blocklist {
            reasons.push(
                "file matches active blocklist; blocklist precedence forbids promotion (#125)"
                    .to_owned(),
            );
        }
        if candidate.is_kernel_driver_or_packaged {
            reasons.push(
                "kernel drivers and packaged apps cannot rely on managed installer or reputation claims; explicit static rules are required"
                    .to_owned(),
            );
        }
        if !candidate.on_os_volume {
            reasons.push(
                "origin extended attributes are only trusted on the OS system volume".to_owned(),
            );
        }
        match candidate.origin_ea {
            Some(ea) => match ea.kind {
                OriginClaimKind::ManagedInstaller => {
                    counts_for_e8 = true;
                }
                OriginClaimKind::Reputation => {
                    counts_for_e8 = false;
                    reasons.push(
                        "reputation origin claim does not satisfy Essential Eight application control and cannot be auto-promoted"
                            .to_owned(),
                    );
                }
                OriginClaimKind::Unknown(code) => {
                    reasons.push(format!("unrecognised origin EA kind code {code}"));
                }
            },
            None => {
                reasons.push(format!(
                    "missing {OS_ORIGIN_CLAIM_EA_NAME} extended attribute"
                ));
            }
        }
        if candidate.observed_age_hours < self.config.min_soak_age_hours {
            reasons.push(format!(
                "observed age ({}h) is below minimum soak requirement ({}h)",
                candidate.observed_age_hours, self.config.min_soak_age_hours
            ));
        }
        if candidate.observed_endpoints < self.config.min_prevalence_endpoints {
            reasons.push(format!(
                "endpoint prevalence ({}) is below minimum threshold ({})",
                candidate.observed_endpoints, self.config.min_prevalence_endpoints
            ));
        }

        PromotionDecision {
            approved: reasons.is_empty(),
            counts_for_essential_eight: counts_for_e8 && !candidate.matches_blocklist,
            reasons,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::native::ci::ir::{AllowedSigner, FileRule, Signer};
    use crate::native::rulecoll::parse_xml as parse_rulecoll_xml;

    #[test]
    fn generates_mi_policy_and_fragment_with_companion_collections() {
        let cfg = ManagedInstallerConfig::default();
        let pol = generate_mi_rulecoll_policy(&cfg).unwrap();
        assert_eq!(pol.collections.len(), 3);
        assert_eq!(pol.collections[0].collection_type, CollectionType::Exe);
        assert_eq!(
            pol.collections[0].enforcement_mode,
            EnforcementMode::AuditOnly
        );
        assert_eq!(pol.collections[1].collection_type, CollectionType::Dll);
        assert_eq!(
            pol.collections[2].collection_type,
            CollectionType::ManagedInstaller
        );

        let xml = generate_mi_rulecoll_xml(&cfg).unwrap();
        let reparsed = parse_rulecoll_xml(xml.as_bytes()).unwrap();
        assert_eq!(reparsed.collections.len(), 3);

        let frag = generate_mi_xml_fragment(&cfg).unwrap();
        assert!(frag.contains("Type=\"ManagedInstaller\""));
        assert!(frag.contains("palisade-agent.exe"));

        // Hash fallback installer entry
        let hash_cfg = ManagedInstallerConfig {
            installers: vec![ManagedInstallerEntry {
                id: "unsigned-installer".to_owned(),
                description: "Hash-pinned installer".to_owned(),
                publisher_dn: None,
                product_name: "*".to_owned(),
                binary_name: "deploy.exe".to_owned(),
                min_version: "*".to_owned(),
                sha256_fallback: Some("aa".repeat(32)),
            }],
            ..ManagedInstallerConfig::default()
        };
        let hash_pol = generate_mi_rulecoll_policy(&hash_cfg).unwrap();
        assert_eq!(hash_pol.collections[2].rules.len(), 1);
    }

    #[test]
    fn no_boot_trap_catches_empty_not_configured_and_critical_denies() {
        let mut ci = CiPolicy::new_base(deterministic_guid("mi-ci"), "Base");
        apply_managed_installer_option(&mut ci);
        assert!(ci.options.contains(&RuleOption::EnabledManagedInstaller));

        // Add OS signer so enforcing policy passes boot check
        ci.signers.push(Signer {
            id: "ID_SIGNER_OS".to_owned(),
            name: OS_WINDOWS_SIGNER_CN.to_owned(),
            sign_time_after: None,
            cert_root: CertRoot::Wellknown(0x0C),
            cert_ekus: vec![],
            cert_issuer: None,
            cert_publisher: Some(OS_WINDOWS_SIGNER_CN.to_owned()),
            cert_oem_id: None,
            file_attrib_refs: vec![],
            comment: None,
            origin: crate::native::ci::ir::Origin::UpstreamTemplate,
            backref: None,
        });
        ci.scenarios[0]
            .product_signers
            .allowed_signers
            .push(AllowedSigner {
                signer_id: "ID_SIGNER_OS".to_owned(),
                except_deny_rules: vec![],
            });

        // Empty NotConfigured Exe collection triggers MiMergeWouldEnforceEmptyCollection
        let existing_trap = RuleCollectionPolicy {
            version: 1,
            collections: vec![RuleCollection {
                collection_type: CollectionType::Exe,
                enforcement_mode: EnforcementMode::NotConfigured,
                rules: vec![],
                extensions: None,
            }],
            policy_extensions: Vec::new(),
        };
        let err = validate_no_boot_trap(&ci, Some(&existing_trap), false).unwrap_err();
        assert!(matches!(
            err,
            MiError::MiMergeWouldEnforceEmptyCollection {
                collection: CollectionType::Exe
            }
        ));
        assert!(validate_no_boot_trap(&ci, Some(&existing_trap), true).is_ok());

        // Denying palisade-agent.exe triggers BootTrapDetected
        let mut bad_agent_deny = ci.clone();
        let mut deny = FileRule::new("ID_DENY_AGENT", FileRuleKind::Deny);
        deny.file_name = Some("palisade-agent.exe".to_owned());
        bad_agent_deny.file_rules.push(deny);
        assert!(matches!(
            validate_no_boot_trap(&bad_agent_deny, None, false),
            Err(MiError::BootTrapDetected(_))
        ));

        // Denying C:\Windows\System32\* triggers BootTrapDetected
        let mut bad_sys32 = ci.clone();
        let mut deny_sys = FileRule::new("ID_DENY_SYS32", FileRuleKind::Deny);
        deny_sys.file_path = Some("C:\\Windows\\System32\\*".to_owned());
        bad_sys32.file_rules.push(deny_sys);
        assert!(matches!(
            validate_no_boot_trap(&bad_sys32, None, false),
            Err(MiError::BootTrapDetected(_))
        ));

        // Enforcing policy without OS signer fails boot-trap check
        let mut no_os = CiPolicy::new_base(deterministic_guid("no-os"), "No OS");
        let mut user_allow = FileRule::new("ID_ALLOW_APP", FileRuleKind::Allow);
        user_allow.hash = Some("11".repeat(32));
        no_os.file_rules.push(user_allow);
        no_os.scenarios[1]
            .product_signers
            .file_rules_ref
            .push("ID_ALLOW_APP".to_owned());
        assert!(matches!(
            validate_no_boot_trap(&no_os, None, false),
            Err(MiError::BootTrapDetected(_))
        ));
    }

    #[test]
    fn origin_ea_decoder_and_reputation_gate_enforce_rules() {
        // Direct MI claim: version=1, kind=0 (MI), depth=0 (Direct)
        let mut mi_bytes = Vec::new();
        mi_bytes.extend_from_slice(&1_u32.to_le_bytes());
        mi_bytes.extend_from_slice(&0_u32.to_le_bytes());
        mi_bytes.extend_from_slice(&0_u32.to_le_bytes());
        let ea = decode_origin_claim_ea(&mi_bytes).unwrap();
        assert_eq!(ea.kind, OriginClaimKind::ManagedInstaller);
        assert_eq!(ea.depth, OriginClaimDepth::Direct);

        // Chained Reputation claim: version=1, kind=1, depth=2
        let mut rep_bytes = Vec::new();
        rep_bytes.extend_from_slice(&1_u32.to_le_bytes());
        rep_bytes.extend_from_slice(&1_u32.to_le_bytes());
        rep_bytes.extend_from_slice(&2_u32.to_le_bytes());
        let rep_ea = decode_origin_claim_ea(&rep_bytes).unwrap();
        assert_eq!(rep_ea.kind, OriginClaimKind::Reputation);
        assert_eq!(rep_ea.depth, OriginClaimDepth::ChainedChild);

        assert!(decode_origin_claim_ea(&[1, 2, 3]).is_err());

        // Reputation option 14 requires exact acknowledgement
        let mut ci = CiPolicy::new_base(deterministic_guid("rep"), "Rep");
        let bad_rep = ReputationConfig {
            enable_option_14: true,
            invalidate_eas_on_reboot: true,
            acknowledgement: Some("yes".to_owned()),
            min_soak_age_hours: 24,
            min_prevalence_endpoints: 3,
        };
        assert!(matches!(
            apply_reputation_options(&mut ci, &bad_rep),
            Err(MiError::ReputationAcknowledgementRequired)
        ));
        let good_rep = ReputationConfig {
            acknowledgement: Some(REPUTATION_ACKNOWLEDGEMENT_TEXT.to_owned()),
            ..bad_rep
        };
        apply_reputation_options(&mut ci, &good_rep).unwrap();
        assert!(
            ci.options
                .contains(&RuleOption::EnabledReputationAuthorization)
        );
        assert!(
            ci.options
                .contains(&RuleOption::EnabledInvalidateEasOnReboot)
        );

        // Gate evaluation: passes for aged MI binary on OS volume
        let gate = ReputationGate::new(good_rep);
        let ok_cand = PromotionCandidate {
            sha256: "AA".repeat(32),
            observed_age_hours: 48,
            observed_endpoints: 5,
            on_os_volume: true,
            origin_ea: Some(ea),
            matches_blocklist: false,
            is_kernel_driver_or_packaged: false,
        };
        let dec = gate.evaluate(&ok_cand);
        assert!(dec.approved);
        assert!(dec.counts_for_essential_eight);

        // Gate blocks reputation origin & blocklisted files
        let bad_cand = PromotionCandidate {
            origin_ea: Some(rep_ea),
            matches_blocklist: true,
            observed_age_hours: 2,
            observed_endpoints: 1,
            on_os_volume: false,
            is_kernel_driver_or_packaged: true,
            ..ok_cand
        };
        let bad_dec = gate.evaluate(&bad_cand);
        assert!(!bad_dec.approved);
        assert!(!bad_dec.counts_for_essential_eight);
        assert!(bad_dec.reasons.len() >= 5);
    }

    #[test]
    fn mi_error_display_unknown_ea_codes_and_edge_cases() {
        for err in [
            MiError::EmptyInstallerList,
            MiError::IncompleteInstallerEntry("x".into()),
            MiError::MiMergeWouldEnforceEmptyCollection {
                collection: CollectionType::Dll,
            },
            MiError::BootTrapDetected("trap".into()),
            MiError::ReputationAcknowledgementRequired,
            MiError::InvalidOriginEa("bad".into()),
            MiError::XmlEmit("xml".into()),
        ] {
            assert!(!err.to_string().is_empty());
        }

        // Empty installer list and incomplete entry errors
        let empty_cfg = ManagedInstallerConfig {
            installers: vec![],
            ..ManagedInstallerConfig::default()
        };
        assert!(matches!(
            generate_mi_rulecoll_policy(&empty_cfg),
            Err(MiError::EmptyInstallerList)
        ));

        let incomplete_cfg = ManagedInstallerConfig {
            installers: vec![ManagedInstallerEntry {
                id: "broken".into(),
                description: "d".into(),
                publisher_dn: None,
                product_name: "*".into(),
                binary_name: "x.exe".into(),
                min_version: "*".into(),
                sha256_fallback: None,
            }],
            ..ManagedInstallerConfig::default()
        };
        assert!(matches!(
            generate_mi_rulecoll_policy(&incomplete_cfg),
            Err(MiError::IncompleteInstallerEntry(_))
        ));

        // 0x-prefixed hash fallback
        let prefixed_cfg = ManagedInstallerConfig {
            installers: vec![ManagedInstallerEntry {
                id: "prefixed".into(),
                description: "d".into(),
                publisher_dn: None,
                product_name: "*".into(),
                binary_name: "x.exe".into(),
                min_version: "*".into(),
                sha256_fallback: Some(format!("0x{}", "bb".repeat(32))),
            }],
            ..ManagedInstallerConfig::default()
        };
        assert!(generate_mi_rulecoll_policy(&prefixed_cfg).is_ok());

        // Unknown origin EA kind and depth + Missing EA in gate
        let mut unk_bytes = Vec::new();
        unk_bytes.extend_from_slice(&1_u32.to_le_bytes());
        unk_bytes.extend_from_slice(&9_u32.to_le_bytes());
        unk_bytes.extend_from_slice(&7_u32.to_le_bytes());
        let unk_ea = decode_origin_claim_ea(&unk_bytes).unwrap();
        assert_eq!(unk_ea.kind, OriginClaimKind::Unknown(9));
        assert_eq!(unk_ea.depth, OriginClaimDepth::Other(7));

        let gate = ReputationGate::new(ReputationConfig::default());
        let d_unk = gate.evaluate(&PromotionCandidate {
            sha256: "AA".repeat(32),
            observed_age_hours: 100,
            observed_endpoints: 10,
            on_os_volume: true,
            origin_ea: Some(unk_ea),
            matches_blocklist: false,
            is_kernel_driver_or_packaged: false,
        });
        assert!(!d_unk.approved);

        let d_none = gate.evaluate(&PromotionCandidate {
            sha256: "AA".repeat(32),
            observed_age_hours: 100,
            observed_endpoints: 10,
            on_os_volume: true,
            origin_ea: None,
            matches_blocklist: false,
            is_kernel_driver_or_packaged: false,
        });
        assert!(!d_none.approved);

        // apply_reputation_options no-op when disabled
        let mut ci = CiPolicy::new_base(deterministic_guid("noop-rep"), "Noop");
        apply_reputation_options(&mut ci, &ReputationConfig::default()).unwrap();
        assert!(
            !ci.options
                .contains(&RuleOption::EnabledReputationAuthorization)
        );
    }
}
