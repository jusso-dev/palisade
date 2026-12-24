//! Pre-deployment linter (`NAT001`–`NAT2xx`) for OS-native code integrity and
//! legacy rule-collection deployment plans (#91).
//!
//! Every finding carries a stable `NATxxx` code, severity (`Error`, `Warning`,
//! `Info`), unit attribution, and actionable remediation guidance. Hard errors
//! (`NAT001`–`NAT018`) block deployment unless explicitly overridden with a
//! signed, audited override (and non-overridable safety guards such as inbox
//! GUID removal can never be bypassed).

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};

use palisade_core::Guid;
use palisade_core::codeintegrity::{
    OptionStatus, RuleOption, is_reserved_policy_guid, reserved_guid_reason,
};
use serde::{Deserialize, Serialize};

use crate::native::ci::bin::compile_cip;
use crate::native::ci::ir::{CertRoot, FileRuleKind, PolicyFormat, SCENARIO_KERNEL, SCENARIO_USER};
use crate::native::ci::managed_installer::{
    BOOT_CRITICAL_BINARIES, MiError, policy_trusts_os_signer, validate_no_boot_trap,
};
use crate::native::ci::multi::{
    DEFAULT_ACTIVE_POLICY_CAP, MultiPolicyPlan, PolicyUnit, PolicyUnitKind, PolicyUnitRole,
    VersionFloorRegistry, is_allow_all_rule,
};
use crate::native::rulecoll::{CollectionType, EnforcementMode, RuleCollectionPolicy};
use crate::native::simulate::{SimulatedFile, simulate_single_policy};

/// Maximum binary payload size accepted by MDM custom CSP uploads (350,000 bytes, #89, #91).
pub const MDM_MAX_PAYLOAD_BYTES: usize = 350_000;

/// Hash rule count per policy unit above which `NAT101` warns about performance (#91).
pub const HASH_RULE_WARNING_LIMIT: usize = 10_000;

/// Severity of a native pre-deployment lint finding (#91).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LintSeverity {
    /// Blocks deployment (hard error, `NAT001`–`NAT018`).
    Error,
    /// Security or operational warning (`NAT101`–`NAT117`).
    Warning,
    /// Informational capability or sizing note (`NAT201`–`NAT204`).
    Info,
}

/// One finding emitted by [`lint_plan`] (#91).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LintFinding {
    /// Stable code (`NAT001`–`NAT2xx`).
    pub code: String,
    /// Finding severity.
    pub severity: LintSeverity,
    /// Policy unit name if scoped to a specific unit.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unit_name: Option<String>,
    /// Human-readable description.
    pub message: String,
    /// Actionable remediation guidance.
    pub remediation: String,
    /// Whether this finding may be overridden by a signed operator justification.
    pub overridable: bool,
}

impl LintFinding {
    fn error(
        code: &'static str,
        unit_name: Option<String>,
        message: impl Into<String>,
        remediation: impl Into<String>,
        overridable: bool,
    ) -> Self {
        Self {
            code: code.to_owned(),
            severity: LintSeverity::Error,
            unit_name,
            message: message.into(),
            remediation: remediation.into(),
            overridable,
        }
    }

    fn warning(
        code: &'static str,
        unit_name: Option<String>,
        message: impl Into<String>,
        remediation: impl Into<String>,
    ) -> Self {
        Self {
            code: code.to_owned(),
            severity: LintSeverity::Warning,
            unit_name,
            message: message.into(),
            remediation: remediation.into(),
            overridable: true,
        }
    }

    fn info(
        code: &'static str,
        unit_name: Option<String>,
        message: impl Into<String>,
        remediation: impl Into<String>,
    ) -> Self {
        Self {
            code: code.to_owned(),
            severity: LintSeverity::Info,
            unit_name,
            message: message.into(),
            remediation: remediation.into(),
            overridable: true,
        }
    }
}

/// Summary report returned by [`lint_plan`] (#91).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LintReport {
    /// Ordered findings.
    pub findings: Vec<LintFinding>,
}

impl LintReport {
    /// Returns `true` if any [`LintSeverity::Error`] finding is present.
    #[must_use]
    pub fn has_errors(&self) -> bool {
        self.findings
            .iter()
            .any(|f| f.severity == LintSeverity::Error)
    }

    /// Returns `true` if any non-overridable error finding is present.
    #[must_use]
    pub fn has_unoverridable_errors(&self) -> bool {
        self.findings
            .iter()
            .any(|f| f.severity == LintSeverity::Error && !f.overridable)
    }

    /// Count of `Error` findings.
    #[must_use]
    pub fn error_count(&self) -> usize {
        self.findings
            .iter()
            .filter(|f| f.severity == LintSeverity::Error)
            .count()
    }

    /// Count of `Warning` findings.
    #[must_use]
    pub fn warning_count(&self) -> usize {
        self.findings
            .iter()
            .filter(|f| f.severity == LintSeverity::Warning)
            .count()
    }

    /// Count of `Info` findings.
    #[must_use]
    pub fn info_count(&self) -> usize {
        self.findings
            .iter()
            .filter(|f| f.severity == LintSeverity::Info)
            .count()
    }

    /// Returns `true` if a finding with `code` is present.
    #[must_use]
    pub fn has_code(&self, code: &str) -> bool {
        self.findings.iter().any(|f| f.code == code)
    }
}

/// Endpoint driver inventory record for `NAT106` / `NAT107` lint checks (#91).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DriverInventoryEntry {
    /// Driver file name or path.
    pub name: String,
    /// Whether the driver carries a hardware-certification signature.
    pub is_hardware_certified: bool,
    /// Whether this driver is boot-start / boot-critical.
    pub is_boot_critical: bool,
    /// Whether the driver currently relies only on Managed Installer or Reputation.
    pub relies_only_on_mi_or_reputation: bool,
}

/// Additional endpoint/fleet context supplied to [`lint_plan`] (#91).
#[derive(Clone, Debug, Default)]
pub struct LintContext {
    /// Highest deployed versions per `PolicyID` for `NAT003` monotonicity checks.
    pub version_floors: VersionFloorRegistry,
    /// Policy GUIDs planned for removal (checked against inbox/reserved GUIDs in `NAT011`).
    pub planned_removals: Vec<Guid>,
    /// Set to `true` when deploying via MDM CSP (enforces `NAT012` 350,000-byte cap).
    pub mdm_target: bool,
    /// Companion legacy rule-collection policy being deployed (checked in `NAT013`).
    pub rulecoll_policy: Option<RuleCollectionPolicy>,
    /// Existing endpoint legacy rule-collection policy (checked for MI merge trap in `NAT014`).
    pub existing_endpoint_rulecoll: Option<RuleCollectionPolicy>,
    /// Signer IDs known to use ECC keys (rejected by `NAT016`).
    pub ecc_signer_ids: BTreeSet<String>,
    /// Agent executable metadata for `NAT017` self-lockout verification (ADR 0018).
    pub agent_identity: Option<SimulatedFile>,
    /// Paths identified by endpoint scans as user-writable (for `NAT102`).
    pub known_writable_paths: Vec<String>,
    /// Endpoint kernel driver inventory (for `NAT106` / `NAT107`).
    pub driver_inventory: Vec<DriverInventoryEntry>,
    /// Count of untranslatable Palisade rules skipped during compilation (`NAT111`).
    pub untranslatable_rule_count: usize,
    /// Whether this deployment targets the first rollout ring (enables `NAT203` advice).
    pub first_rollout_ring: bool,
    /// Whether custom kernel signers are supported on the target profile (`NAT204`).
    pub supports_custom_kernel_signers: bool,
}

/// Runs the complete `NAT001`–`NAT2xx` pre-deployment linter on `plan` (#91).
#[must_use]
pub fn lint_plan(plan: &MultiPolicyPlan, ctx: &LintContext) -> LintReport {
    let mut findings = Vec::new();

    // NAT002: 32-active-policy slot cap on capped endpoints
    if !plan.target.supports_unlimited_policies
        && plan.slot_usage.total_active > DEFAULT_ACTIVE_POLICY_CAP
    {
        findings.push(LintFinding::error(
            "NAT002",
            None,
            format!(
                "active policy count ({}) exceeds the 32-policy cap on target `{}` (Palisade={}, inbox={}, foreign={})",
                plan.slot_usage.total_active,
                plan.target.name,
                plan.slot_usage.palisade_units,
                plan.slot_usage.inbox_policies,
                plan.slot_usage.foreign_policies
            ),
            "Merge supplemental policies into fewer units or upgrade target endpoints to a build supporting unlimited active policies.",
            false,
        ));
    }

    // NAT011 on planned removals
    for guid in &ctx.planned_removals {
        if let Some(reason) = reserved_guid_reason(*guid) {
            findings.push(LintFinding::error(
                "NAT011",
                None,
                format!(
                    "planned removal targets reserved/inbox policy GUID {} ({reason})",
                    guid.to_braced_upper()
                ),
                "Inbox and reserved OS policies must never be removed.",
                false,
            ));
        }
    }

    // Index base units by PolicyID for supplemental cross-checks
    let bases_by_id: BTreeMap<Guid, &PolicyUnit> =
        plan.base_units().map(|u| (u.policy.policy_id, u)).collect();

    // Track PFN rules vs packaged-app signers per base family (NAT010)
    let mut family_has_pfn: BTreeMap<Guid, bool> = BTreeMap::new();
    let mut family_has_pkg_signer: BTreeMap<Guid, bool> = BTreeMap::new();

    let mut any_mi_enabled = false;

    for unit in &plan.units {
        let pol = &unit.policy;
        let uname = Some(unit.name.clone());
        let is_audit = pol.options.contains(&RuleOption::EnabledAuditMode);
        let is_enforcing = !is_audit;

        if pol.options.contains(&RuleOption::EnabledManagedInstaller) {
            any_mi_enabled = true;
        }

        // NAT001: Base doesn't trust OS signers / kernel boot binaries
        if unit.kind == PolicyUnitKind::Base && unit.role == PolicyUnitRole::AllowlistBase {
            let has_kernel_rules = pol.scenarios.iter().any(|s| {
                s.value == SCENARIO_KERNEL
                    && (!s.product_signers.allowed_signers.is_empty()
                        || !s.product_signers.file_rules_ref.is_empty())
            });
            let trusts_os = policy_trusts_os_signer(pol);
            if !trusts_os && (is_enforcing || has_kernel_rules) {
                findings.push(LintFinding::error(
                    "NAT001",
                    uname.clone(),
                    format!(
                        "allowlist base `{}` does not trust OS vendor signers; deploying in enforce mode risks boot failure",
                        unit.name
                    ),
                    "Start from an OS-baseline template or add OS vendor well-known root / Windows signers.",
                    true,
                ));
            }
        }

        // NAT003: Signed unit version <= highest deployed version
        if unit.signed
            && let Some(floor) = ctx.version_floors.floor_for(pol.policy_id)
            && pol.version <= floor
        {
            findings.push(LintFinding::error(
                "NAT003",
                uname.clone(),
                format!(
                    "signed unit `{}` ({}) version {} is <= highest deployed version {}",
                    unit.name,
                    pol.policy_id.to_braced_upper(),
                    pol.version,
                    floor
                ),
                "Increment VersionEx strictly above the highest deployed version; signed policy downgrades stop boot.",
                false,
            ));
        }

        // NAT004: Filename vs PolicyID mismatch, or nil PolicyID / invalid BasePolicyID
        let expected_filename = PolicyUnit::canonical_filename(pol);
        if pol.policy_id == Guid::NIL
            || pol.base_policy_id == Guid::NIL
            || unit.filename != expected_filename
            || (unit.kind == PolicyUnitKind::Base && pol.policy_id != pol.base_policy_id)
            || (unit.kind == PolicyUnitKind::Supplemental && pol.policy_id == pol.base_policy_id)
        {
            findings.push(LintFinding::error(
                "NAT004",
                uname.clone(),
                format!(
                    "unit `{}` has invalid PolicyID/BasePolicyID linkage or filename `{}` (expected `{expected_filename}`)",
                    unit.name, unit.filename
                ),
                "Ensure PolicyID and BasePolicyID are non-nil, properly linked, and the output filename matches `{PolicyID}.cip` (or `SiPolicy.p7b` for legacy format).",
                false,
            ));
        }

        // NAT005: Supplemental sets disallowed option, or its base lacks Option 17
        if unit.kind == PolicyUnitKind::Supplemental {
            for &opt in &pol.options {
                if !opt.allowed_in_supplemental() {
                    findings.push(LintFinding::error(
                        "NAT005",
                        uname.clone(),
                        format!(
                            "supplemental `{}` sets option {opt:?}, which is not permitted in supplemental policies",
                            unit.name
                        ),
                        "Remove base-only options from the supplemental policy.",
                        false,
                    ));
                }
            }
            match bases_by_id.get(&pol.base_policy_id) {
                Some(parent) => {
                    if !parent
                        .policy
                        .options
                        .contains(&RuleOption::EnabledAllowSupplementalPolicies)
                    {
                        findings.push(LintFinding::error(
                            "NAT005",
                            uname.clone(),
                            format!(
                                "supplemental `{}` targets base `{}` which lacks Option 17 (EnabledAllowSupplementalPolicies)",
                                unit.name, parent.name
                            ),
                            "Enable Option 17 on the parent base policy.",
                            false,
                        ));
                    }
                    // NAT006: Signed base has unsigned supplemental
                    if parent.signed && !unit.signed {
                        findings.push(LintFinding::error(
                            "NAT006",
                            uname.clone(),
                            format!(
                                "supplemental `{}` is unsigned, but its parent base `{}` is signed",
                                unit.name, parent.name
                            ),
                            "Sign all supplementals belonging to a signed base policy with an authorized SupplementalPolicySigner.",
                            false,
                        ));
                    }
                }
                None => {
                    findings.push(LintFinding::error(
                        "NAT005",
                        uname.clone(),
                        format!(
                            "supplemental `{}` references BasePolicyID {} which is not present in this plan",
                            unit.name,
                            pol.base_policy_id.to_braced_upper()
                        ),
                        "Include the referenced base policy in the plan or re-parent the supplemental with a new PolicyID.",
                        true,
                    ));
                }
            }

            // NAT018: Supplemental contains Deny rules
            let supp_deny_count = pol
                .file_rules
                .iter()
                .filter(|r| r.kind == FileRuleKind::Deny)
                .count()
                + pol
                    .scenarios
                    .iter()
                    .map(|s| s.product_signers.denied_signers.len())
                    .sum::<usize>();
            if supp_deny_count > 0 {
                findings.push(LintFinding::error(
                    "NAT018",
                    uname.clone(),
                    format!(
                        "supplemental `{}` contains {supp_deny_count} deny rule(s); OS code integrity ignores denies in supplemental policies",
                        unit.name
                    ),
                    "Hoist deny rules into the base policy or into a standalone blocklist base.",
                    false,
                ));
            }
        }

        // NAT006: Signed base signer checks
        if unit.kind == PolicyUnitKind::Base && unit.signed {
            if pol.update_policy_signers.is_empty() {
                findings.push(LintFinding::error(
                    "NAT006",
                    uname.clone(),
                    format!("signed base `{}` has no UpdatePolicySigner", unit.name),
                    "Inject at least one UpdatePolicySigner before signing the base policy.",
                    false,
                ));
            }
            if pol
                .options
                .contains(&RuleOption::EnabledAllowSupplementalPolicies)
                && pol.supplemental_policy_signers.is_empty()
            {
                findings.push(LintFinding::error(
                    "NAT006",
                    uname.clone(),
                    format!(
                        "signed base `{}` enables Option 17 (supplementals) without any SupplementalPolicySigner",
                        unit.name
                    ),
                    "Add at least one SupplementalPolicySigner or disable Option 17.",
                    false,
                ));
            }
        }

        // NAT007: FilePath rule in kernel scenario (131)
        let rule_map: BTreeMap<&str, &crate::native::ci::ir::FileRule> =
            pol.file_rules.iter().map(|r| (r.id.as_str(), r)).collect();
        for sc in &pol.scenarios {
            if sc.value == SCENARIO_KERNEL {
                for rid in &sc.product_signers.file_rules_ref {
                    if let Some(r) = rule_map.get(rid.as_str())
                        && r.file_path.is_some()
                    {
                        findings.push(LintFinding::error(
                            "NAT007",
                            uname.clone(),
                            format!(
                                "FilePath rule `{}` is referenced in kernel scenario (131) of `{}`",
                                r.id, unit.name
                            ),
                            "FilePath rules are only supported in user mode (scenario 12); use signer or hash rules for kernel drivers.",
                            false,
                        ));
                    }
                }
            }
            // NAT008: User-scenario rules without Option 0 (on base policies)
            if sc.value == SCENARIO_USER
                && unit.kind == PolicyUnitKind::Base
                && !pol.options.contains(&RuleOption::EnabledUmci)
                && (!sc.product_signers.allowed_signers.is_empty()
                    || !sc.product_signers.denied_signers.is_empty()
                    || !sc.product_signers.file_rules_ref.is_empty())
            {
                findings.push(LintFinding::error(
                    "NAT008",
                    uname.clone(),
                    format!(
                        "base `{}` has user-mode scenario (12) rules but lacks Option 0 (EnabledUmci)",
                        unit.name
                    ),
                    "Enable Option 0 (EnabledUmci) so user-mode rules take effect.",
                    true,
                ));
            }
        }

        // NAT009: Allowlist base contains allow-all rules. One that only the
        // kernel scenario uses leaves drivers to the OS and is deliberate.
        let drivers_only = |id: &String| {
            let uses = |s: &crate::native::ci::ir::SigningScenario| {
                [&s.product_signers, &s.test_signers, &s.test_signing_signers]
                    .iter()
                    .any(|set| set.file_rules_ref.contains(id))
            };
            pol.scenarios.iter().any(uses)
                && pol
                    .scenarios
                    .iter()
                    .all(|s| s.value == SCENARIO_KERNEL || !uses(s))
        };
        if unit.role == PolicyUnitRole::AllowlistBase
            && pol
                .file_rules
                .iter()
                .any(|r| is_allow_all_rule(r) && !drivers_only(&r.id))
        {
            findings.push(LintFinding::error(
                "NAT009",
                uname.clone(),
                format!(
                    "allowlist base `{}` contains an allow-all (`FileName=\"*\"`) rule (blocklist merge leftover)",
                    unit.name
                ),
                "Strip allow-all rules before merging blocklist rules into an allowlist base.",
                false,
            ));
        }

        // Accumulate NAT010 family PFN vs packaged-app signer state
        let family_id = pol.base_policy_id;
        if pol
            .file_rules
            .iter()
            .any(|r| r.package_family_name.is_some())
        {
            family_has_pfn.insert(family_id, true);
        }
        let has_pkg_signer = pol.signers.iter().any(|s| {
            s.cert_publisher
                .as_deref()
                .is_some_and(|p| p.contains("Store") || p.contains("Appx"))
        });
        if has_pkg_signer {
            family_has_pkg_signer.insert(family_id, true);
        }

        // NAT011: Inbox or reserved GUID used in multi-policy format
        if pol.format == PolicyFormat::Multiple && is_reserved_policy_guid(pol.policy_id) {
            findings.push(LintFinding::error(
                "NAT011",
                uname.clone(),
                format!(
                    "unit `{}` uses reserved/inbox GUID {} ({})",
                    unit.name,
                    pol.policy_id.to_braced_upper(),
                    reserved_guid_reason(pol.policy_id).unwrap_or("reserved")
                ),
                "Assign a fresh non-reserved PolicyID GUID.",
                false,
            ));
        }

        // NAT012 + NAT202: Binary size check (and MDM 350,000-byte limit)
        let compiled_size = compile_cip(pol).map(|b| b.len()).ok();
        if let Some(bytes) = compiled_size {
            if ctx.mdm_target && bytes > MDM_MAX_PAYLOAD_BYTES {
                findings.push(LintFinding::error(
                    "NAT012",
                    uname.clone(),
                    format!(
                        "unit `{}` compiled binary is {bytes} bytes, exceeding the MDM CSP limit of {MDM_MAX_PAYLOAD_BYTES} bytes",
                        unit.name
                    ),
                    "Split rules across smaller supplemental policies or deploy via the Palisade agent backend.",
                    false,
                ));
            }
            findings.push(LintFinding::info(
                "NAT202",
                uname.clone(),
                format!(
                    "unit `{}` estimated size: {bytes} bytes ({} file rules, {} signers, {} EKUs)",
                    unit.name,
                    pol.file_rules.len(),
                    pol.signers.len(),
                    pol.ekus.len()
                ),
                "Informational sizing estimate.",
            ));
        }

        // NAT015: Unsupported or reserved option set (1, 5, 7, 8, etc.)
        for &opt in &pol.options {
            if matches!(
                opt.status(),
                OptionStatus::Unsupported | OptionStatus::Reserved
            ) {
                findings.push(LintFinding::error(
                    "NAT015",
                    uname.clone(),
                    format!(
                        "unit `{}` sets unsupported or reserved option {opt:?}",
                        unit.name
                    ),
                    "Remove unsupported/reserved rule options (1, 5, 7, 8, conditional/trial lockdown).",
                    false,
                ));
            }
        }

        // NAT016: ECC signer used in a signer rule
        for s in &pol.signers {
            let is_ecc = ctx.ecc_signer_ids.contains(&s.id)
                || s.comment.as_deref().is_some_and(|c| {
                    c.to_ascii_lowercase().contains("ecc")
                        || c.to_ascii_lowercase().contains("ecdsa")
                });
            if is_ecc {
                findings.push(LintFinding::error(
                    "NAT016",
                    uname.clone(),
                    format!(
                        "signer `{}` in `{}` uses an ECC/ECDSA key, which is unsupported by OS code integrity signer rules",
                        s.id, unit.name
                    ),
                    "Replace ECC signer rules with SHA-256 Authenticode/page hash rules.",
                    false,
                ));
            }
        }

        // NAT017: Boot-critical deny or ADR 0018 self-lockout of palisade-agent
        if let Err(MiError::BootTrapDetected(msg)) = validate_no_boot_trap(pol, None, true) {
            findings.push(LintFinding::error(
                "NAT017",
                uname.clone(),
                format!(
                    "unit `{}` triggers boot/agent lockout guard: {msg}",
                    unit.name
                ),
                "Never deny OS boot binaries, System32, or palisade-agent.exe.",
                false,
            ));
        }
        if unit.kind == PolicyUnitKind::Base
            && unit.role == PolicyUnitRole::AllowlistBase
            && is_enforcing
            && pol.options.contains(&RuleOption::EnabledUmci)
            && let Some(agent_file) = &ctx.agent_identity
        {
            let sim = simulate_single_policy(pol, agent_file);
            if !sim.allowed {
                findings.push(LintFinding::error(
                    "NAT017",
                    uname.clone(),
                    format!(
                        "enforcing base `{}` would block palisade-agent ({}) — violates ADR 0018",
                        unit.name, agent_file.path
                    ),
                    "Add an explicit publisher or hash allow rule for palisade-agent before enforcing.",
                    false,
                ));
            }
        }

        // --- Warnings (NAT101 - NAT117) ---

        // NAT101: > 10,000 hash rules in one unit
        let hash_rule_count = pol.file_rules.iter().filter(|r| r.hash.is_some()).count();
        if hash_rule_count > HASH_RULE_WARNING_LIMIT {
            findings.push(LintFinding::warning(
                "NAT101",
                uname.clone(),
                format!(
                    "unit `{}` contains {hash_rule_count} hash rules (> {HASH_RULE_WARNING_LIMIT}), which may impact kernel load performance",
                    unit.name
                ),
                "Prefer FilePublisher or signer rules where signed binaries are available.",
            ));
        }

        // NAT102: Option 18 set or user-writable path rules (ISM-1392 / ISM-1746)
        if pol
            .options
            .contains(&RuleOption::DisabledRuntimeFilePathRuleProtection)
        {
            findings.push(LintFinding::warning(
                "NAT102",
                uname.clone(),
                format!(
                    "unit `{}` sets Option 18 (DisabledRuntimeFilePathRuleProtection), disabling OS writable-path bypass protection (ISM-1392)",
                    unit.name
                ),
                "Remove Option 18 unless required for legacy MSI path rules, and verify folder ACLs.",
            ));
        }
        for r in &pol.file_rules {
            if r.kind == FileRuleKind::Allow
                && let Some(fp) = &r.file_path
                && is_suspicious_writable_path(fp, &ctx.known_writable_paths)
            {
                findings.push(LintFinding::warning(
                    "NAT102",
                    uname.clone(),
                    format!(
                        "allow FilePath rule `{}` in `{}` targets a user-writable location `{fp}` (ISM-1392 / ISM-1746)",
                        r.id, unit.name
                    ),
                    "Replace user-writable path rules with FilePublisher or SHA-256 hash rules.",
                ));
            }
        }

        // NAT103: Option 11 (DisabledScriptEnforcement) — hard error on Server 2016 / build <= 14393
        if pol.options.contains(&RuleOption::DisabledScriptEnforcement) {
            if plan.target.os_build <= 14393 {
                findings.push(LintFinding::error(
                    "NAT103",
                    uname.clone(),
                    format!(
                        "unit `{}` sets Option 11 (DisabledScriptEnforcement), which is unsupported on target build {} (Server 2016 / 1607)",
                        unit.name, plan.target.os_build
                    ),
                    "Remove Option 11 for Server 2016 / Windows 10 1607 targets.",
                    false,
                ));
            } else {
                findings.push(LintFinding::warning(
                    "NAT103",
                    uname.clone(),
                    format!(
                        "unit `{}` sets Option 11 (DisabledScriptEnforcement), weakening Essential Eight script control",
                        unit.name
                    ),
                    "Remove Option 11 unless explicitly troubleshooting enlightened script hosts.",
                ));
            }
        }

        // NAT104: Audit-mode surprises
        if is_audit
            && pol.options.contains(&RuleOption::EnabledUmci)
            && !pol.options.contains(&RuleOption::DisabledScriptEnforcement)
        {
            let opt19_note = if pol
                .options
                .contains(&RuleOption::EnabledDynamicCodeSecurity)
                && plan.target.os_build < 26100
            {
                " Option 19 (DynamicCodeSecurity) is also enforced even in audit mode on builds before 24H2."
            } else {
                ""
            };
            findings.push(LintFinding::warning(
                "NAT104",
                uname.clone(),
                format!(
                    "audit-mode base `{}` enables script enforcement: PowerShell CLM and certain script/HTA hosts remain restricted even in audit mode.{opt19_note}",
                    unit.name
                ),
                "Validate interactive scripts and enlightened hosts during the audit soak window.",
            ));
        }

        // NAT105: HvciOptions set (enforced even in audit mode)
        if !pol.hvci_options.is_empty() {
            findings.push(LintFinding::warning(
                "NAT105",
                uname.clone(),
                format!(
                    "unit `{}` sets HvciOptions (0x{:x}); memory integrity is enforced even when the policy is in audit mode",
                    unit.name,
                    pol.hvci_options.bits()
                ),
                "Verify kernel driver HVCI compatibility before deploying to endpoints.",
            ));
        }

        // NAT106: Option 2 (RequiredCertifiedDrivers)
        if pol.options.contains(&RuleOption::RequiredCertifiedDrivers) {
            let uncertified: Vec<&str> = ctx
                .driver_inventory
                .iter()
                .filter(|d| !d.is_hardware_certified)
                .map(|d| d.name.as_str())
                .collect();
            findings.push(LintFinding::warning(
                "NAT106",
                uname.clone(),
                format!(
                    "unit `{}` sets Option 2 (RequiredCertifiedDrivers); {} driver(s) in inventory lack hardware certification ({})",
                    unit.name,
                    uncertified.len(),
                    if uncertified.is_empty() {
                        "none observed".to_owned()
                    } else {
                        uncertified.join(", ")
                    }
                ),
                "Audit non-certified drivers before enforcing Option 2.",
            ));
        }

        // NAT108: Mutable FileName-only / PFN-only / leaf-cert rules (ISM-1471)
        for r in &pol.file_rules {
            if r.kind == FileRuleKind::Allow
                && !is_allow_all_rule(r)
                && r.hash.is_none()
                && r.file_path.is_none()
                && (r.file_name.is_some() || r.package_family_name.is_some())
            {
                findings.push(LintFinding::warning(
                    "NAT108",
                    uname.clone(),
                    format!(
                        "allow rule `{}` in `{}` relies only on mutable filename or PackageFamilyName without signer/hash binding (ISM-1471)",
                        r.id, unit.name
                    ),
                    "Prefer FilePublisher or SHA-256 hash rules for Essential Eight compliance.",
                ));
                break;
            }
        }
        if pol.signers.iter().any(|s| {
            matches!(s.cert_root, CertRoot::Tbs(_))
                && s.cert_publisher.is_none()
                && s.cert_issuer.is_none()
        }) {
            findings.push(LintFinding::warning(
                "NAT108",
                uname.clone(),
                format!(
                    "unit `{}` includes leaf-certificate TBS signer rule(s) which break when the leaf certificate expires",
                    unit.name
                ),
                "Use PCA/intermediate certificate TBS + CertPublisher (FilePublisher/Publisher level) instead.",
            ));
        }

        // NAT109: Option 14 (reputation)
        if pol
            .options
            .contains(&RuleOption::EnabledReputationAuthorization)
        {
            findings.push(LintFinding::warning(
                "NAT109",
                uname.clone(),
                format!(
                    "unit `{}` enables Option 14 (cloud reputation authorization), which does not satisfy Essential Eight application control",
                    unit.name
                ),
                "Use explicit signer/hash rules for Essential Eight compliance; keep Option 14 opt-in only.",
            ));
        }

        // NAT110: MSI path rules on older OS builds (< 19041)
        if plan.target.os_build < 19041
            && pol.file_rules.iter().any(|r| {
                r.file_path
                    .as_deref()
                    .is_some_and(|p| p.to_ascii_lowercase().ends_with(".msi"))
            })
            && !pol
                .options
                .contains(&RuleOption::DisabledRuntimeFilePathRuleProtection)
        {
            findings.push(LintFinding::warning(
                "NAT110",
                uname.clone(),
                format!(
                    "unit `{}` has MSI FilePath rule(s) on build {}; older OS builds treat MSI paths as user-writable unless Option 18 is set",
                    unit.name, plan.target.os_build
                ),
                "Prefer publisher or hash rules for MSI installers rather than path rules.",
            ));
        }

        // NAT113: msiexec URL note when MSI rules exist
        if pol.file_rules.iter().any(|r| {
            r.file_name
                .as_deref()
                .or(r.file_path.as_deref())
                .is_some_and(|s| s.to_ascii_lowercase().contains(".msi"))
        }) {
            findings.push(LintFinding::warning(
                "NAT113",
                uname.clone(),
                format!(
                    "unit `{}` governs MSI installers; running msiexec directly from an HTTP(S) URL is blocked natively",
                    unit.name
                ),
                "Download MSI packages to a local path before invoking msiexec.",
            ));
        }

        // NAT114: Audit mode on Windows Server disables kernel EA caching
        if is_audit && plan.target.is_server && unit.kind == PolicyUnitKind::Base {
            findings.push(LintFinding::warning(
                "NAT114",
                uname.clone(),
                format!(
                    "audit-mode base `{}` targets Windows Server (`{}`); kernel EA caching is disabled in audit mode and may add I/O overhead",
                    unit.name, plan.target.name
                ),
                "Keep server audit soak periods bounded and promote to enforce mode once validated.",
            ));
        }

        // NAT115: Signed base on Win11 < 24H2 with HVCI requires reboot
        if unit.signed
            && unit.kind == PolicyUnitKind::Base
            && !pol.hvci_options.is_empty()
            && plan.target.os_build < 26100
        {
            findings.push(LintFinding::warning(
                "NAT115",
                uname.clone(),
                format!(
                    "signed base `{}` with HVCI enabled on build {} (< 26100) requires a reboot to activate",
                    unit.name, plan.target.os_build
                ),
                "Schedule a maintenance reboot window when rolling out this signed base.",
            ));
        }

        // NAT116: Option 19 (DynamicCodeSecurity)
        if pol
            .options
            .contains(&RuleOption::EnabledDynamicCodeSecurity)
        {
            findings.push(LintFinding::warning(
                "NAT116",
                uname.clone(),
                format!(
                    "unit `{}` enables Option 19 (DynamicCodeSecurity): unsigned runtime-emitted .NET assemblies will be blocked and cached native images invalidated",
                    unit.name
                ),
                "Test .NET workloads in audit mode and regenerate native images after policy deployment.",
            ));
        }

        // NAT117: UMCI .NET COM GUID silent refusal
        if unit.kind == PolicyUnitKind::Base
            && is_enforcing
            && pol.options.contains(&RuleOption::EnabledUmci)
        {
            findings.push(LintFinding::warning(
                "NAT117",
                uname.clone(),
                format!(
                    "enforcing UMCI base `{}` causes .NET to silently refuse COM objects whose registered CLSID does not match policy settings",
                    unit.name
                ),
                "Explicitly allow required COM CLSIDs in <Settings> and check troubleshooting docs if .NET COM activation fails silently.",
            ));
        }

        // NAT203: First-ring rollout safety defaults (Options 9 & 10)
        if ctx.first_rollout_ring
            && unit.kind == PolicyUnitKind::Base
            && is_enforcing
            && (!pol.options.contains(&RuleOption::EnabledBootAuditOnFailure)
                || !pol
                    .options
                    .contains(&RuleOption::EnabledAdvancedBootOptionsMenu))
        {
            findings.push(LintFinding::info(
                "NAT203",
                uname,
                format!(
                    "first-ring enforcing base `{}` is missing Option 9 (AdvancedBootOptionsMenu) and/or Option 10 (BootAuditOnFailure)",
                    unit.name
                ),
                "Enable Options 9 and 10 on ring-0 enforcing bases so boot-critical driver issues fall back to audit.",
            ));
        }
    }

    // NAT010: PFN mixed with packaged-app signers across a base family
    for base_id in family_has_pfn.keys() {
        if family_has_pkg_signer.get(base_id).copied().unwrap_or(false) {
            let name = bases_by_id.get(base_id).map(|b| b.name.clone());
            findings.push(LintFinding::error(
                "NAT010",
                name,
                format!(
                    "policy family {} mixes PackageFamilyName rules with packaged-app signer rules",
                    base_id.to_braced_upper()
                ),
                "Use either PackageFamilyName rules OR packaged-app signer rules consistently across a base and all of its supplementals.",
                false,
            ));
        }
    }

    // NAT013: Legacy rule-collection checks (enforced Exe without Appx, or NotConfigured with rules)
    if let Some(rc) = &ctx.rulecoll_policy {
        let mut exe_enforced = false;
        let mut appx_has_rules = false;
        for col in &rc.collections {
            if col.collection_type == CollectionType::Exe
                && col.enforcement_mode == EnforcementMode::Enabled
            {
                exe_enforced = true;
            }
            if col.collection_type == CollectionType::Appx && !col.rules.is_empty() {
                appx_has_rules = true;
            }
            if col.enforcement_mode == EnforcementMode::NotConfigured && !col.rules.is_empty() {
                findings.push(LintFinding::error(
                    "NAT013",
                    None,
                    format!(
                        "legacy rule-collection `{}` is NotConfigured but contains {} rule(s); the OS still enforces rules in NotConfigured collections",
                        col.collection_type.as_xml(),
                        col.rules.len()
                    ),
                    "Set EnforcementMode explicitly to Enabled or AuditOnly, or remove all rules from the NotConfigured collection.",
                    false,
                ));
            }
        }
        if exe_enforced && !appx_has_rules {
            findings.push(LintFinding::error(
                "NAT013",
                None,
                "legacy rule-collection enforces Exe with zero Appx rules; all packaged applications will be blocked",
                "Add signed packaged-app allow rules to the Appx collection before enforcing Exe.",
                false,
            ));
        }
    }

    // NAT014: Managed installer merge trap on existing endpoint rulecoll
    if any_mi_enabled && let Some(existing) = &ctx.existing_endpoint_rulecoll {
        for col in &existing.collections {
            if matches!(
                col.collection_type,
                CollectionType::Exe | CollectionType::Dll
            ) && col.enforcement_mode == EnforcementMode::NotConfigured
                && col.rules.is_empty()
            {
                findings.push(LintFinding::error(
                    "NAT014",
                    None,
                    format!(
                        "Managed Installer merge would populate an empty NotConfigured `{}` legacy collection, turning it into an enforced allowlist",
                        col.collection_type.as_xml()
                    ),
                    "Convert the existing empty NotConfigured collection to AuditOnly before merging Managed Installer placeholder rules.",
                    false,
                ));
            }
        }
    }

    // NAT107: Boot-critical driver authorized only by MI or reputation
    for drv in &ctx.driver_inventory {
        if drv.is_boot_critical && drv.relies_only_on_mi_or_reputation {
            findings.push(LintFinding::warning(
                "NAT107",
                None,
                format!(
                    "boot-critical driver `{}` relies only on Managed Installer or reputation, which are unavailable during early boot",
                    drv.name
                ),
                "Add an explicit static signer or hash rule in the kernel scenario (131) for this driver.",
            ));
        }
    }

    // NAT111: Untranslatable Palisade rules skipped
    if ctx.untranslatable_rule_count > 0 {
        findings.push(LintFinding::warning(
            "NAT111",
            None,
            format!(
                "{} Palisade rule(s) could not be translated natively and were skipped",
                ctx.untranslatable_rule_count
            ),
            "Review CompileReport::untranslatable and deploy the Palisade agent/driver for rules outside native CI semantics.",
        ));
    }

    // NAT112: Uncovered command/batch/unenlightened script hosts reminder
    if plan.units.iter().any(|u| {
        u.policy.options.contains(&RuleOption::EnabledUmci) && u.kind == PolicyUnitKind::Base
    }) {
        findings.push(LintFinding::warning(
            "NAT112",
            None,
            "native code integrity does not directly restrict cmd.exe batch files or unenlightened third-party script interpreters",
            "Pair native code integrity with Palisade script/interpreter controls or explicit deny rules for unneeded interpreters.",
        ));
    }

    // NAT201: OS capability summary
    findings.push(LintFinding::info(
        "NAT201",
        None,
        format!(
            "target `{}` (build {}): mid_path_wildcards={}, question_wildcard={}, pfn_wildcards={}, unlimited_policies={}, single_legacy={}",
            plan.target.name,
            plan.target.os_build,
            plan.target.supports_mid_path_wildcards,
            plan.target.supports_question_wildcard,
            plan.target.supports_pfn_wildcards,
            plan.target.supports_unlimited_policies,
            plan.target.single_legacy
        ),
        "Informational target OS capability profile.",
    ));

    // NAT204: Custom kernel signers awareness (#85)
    if ctx.supports_custom_kernel_signers {
        findings.push(LintFinding::info(
            "NAT204",
            None,
            "target profile declares supports_custom_kernel_signers=true; private-PKI kernel drivers require clean-install platform Secure Boot chain enrollment and are never enabled automatically",
            "Verify Secure Boot PK/KEK provisioning before relying on custom kernel signers.",
        ));
    }

    LintReport { findings }
}

fn is_suspicious_writable_path(path: &str, known_writable: &[String]) -> bool {
    let lower = path.to_ascii_lowercase().replace('/', "\\");
    if lower.contains("%temp%")
        || lower.contains("%tmp%")
        || lower.contains("%userprofile%")
        || lower.contains("\\users\\")
        || lower.contains("\\downloads\\")
        || lower.contains("\\windows\\temp\\")
        || lower.contains("\\windows\\tasks\\")
    {
        return true;
    }
    known_writable.iter().any(|w| {
        let wl = w.to_ascii_lowercase().replace('/', "\\");
        let prefix = wl.trim_end_matches('*');
        !prefix.is_empty() && lower.starts_with(prefix)
    })
}

/// Returns `true` if `path_or_name` matches a boot-critical binary list entry.
#[must_use]
pub fn is_boot_critical_binary(path_or_name: &str) -> bool {
    let base = path_or_name
        .rsplit(['\\', '/'])
        .next()
        .unwrap_or(path_or_name)
        .to_ascii_lowercase();
    BOOT_CRITICAL_BINARIES.iter().any(|b| *b == base)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::native::ci::ir::{
        AllowedSigner, CiPolicy, FileRule, Origin, Signer, deterministic_guid,
    };
    use crate::native::ci::multi::{
        ActivePolicyBudget, PlanStrategy, PolicyUnit, PolicyUnitKind, PolicyUnitRole,
    };
    use crate::native::ci::translate::TargetProfile;
    use crate::native::os_ids::OS_WINDOWS_SIGNER_CN;
    use crate::native::rulecoll::{RuleAction, RuleCollection, RuleCollectionRule, RuleCondition};
    use palisade_core::Mode;
    use palisade_core::codeintegrity::{HvciOptions, INBOX_POLICY_GUIDS, VersionEx};

    fn healthy_base_unit() -> PolicyUnit {
        let guid = deterministic_guid("lint-healthy-base");
        let mut pol = CiPolicy::new_base(guid, "Healthy Base");
        pol.version = VersionEx::new(10, 1, 0, 2);
        pol.options.insert(RuleOption::EnabledUmci);
        pol.options.insert(RuleOption::EnabledUnsignedPolicy);
        pol.options.insert(RuleOption::EnabledUpdatePolicyNoReboot);
        pol.options
            .insert(RuleOption::EnabledAllowSupplementalPolicies);
        pol.options.insert(RuleOption::EnabledBootAuditOnFailure);
        pol.options
            .insert(RuleOption::EnabledAdvancedBootOptionsMenu);

        pol.signers.push(Signer {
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
            origin: Origin::UpstreamTemplate,
            backref: None,
        });
        pol.scenarios[0]
            .product_signers
            .allowed_signers
            .push(AllowedSigner {
                signer_id: "ID_SIGNER_OS".to_owned(),
                except_deny_rules: vec![],
            });
        pol.scenarios[1]
            .product_signers
            .allowed_signers
            .push(AllowedSigner {
                signer_id: "ID_SIGNER_OS".to_owned(),
                except_deny_rules: vec![],
            });

        PolicyUnit {
            kind: PolicyUnitKind::Base,
            role: PolicyUnitRole::AllowlistBase,
            name: "healthy-base".to_owned(),
            filename: PolicyUnit::canonical_filename(&pol),
            policy: pol,
            mode: Mode::Enforce,
            signed: false,
            requires_reboot: false,
            target_profile: TargetProfile::win11_24h2(),
        }
    }

    fn plan_from(units: Vec<PolicyUnit>, target: TargetProfile, inbox: usize) -> MultiPolicyPlan {
        let cap = if target.supports_unlimited_policies {
            None
        } else {
            Some(DEFAULT_ACTIVE_POLICY_CAP)
        };
        let slot_usage = ActivePolicyBudget::compute(units.len(), inbox, 0, cap);
        MultiPolicyPlan {
            strategy: PlanStrategy::BasePlusSupplementals,
            target,
            units,
            slot_usage,
            diagnostics: Vec::new(),
            requires_reboot: false,
        }
    }

    #[test]
    fn healthy_plan_passes_with_zero_errors() {
        let base = healthy_base_unit();
        let plan = plan_from(vec![base], TargetProfile::win11_24h2(), 1);
        let agent = SimulatedFile {
            path: "C:\\Program Files\\Palisade\\palisade-agent.exe".to_owned(),
            wellknown_roots: vec![0x0C],
            publisher_cn: Some(OS_WINDOWS_SIGNER_CN.to_owned()),
            ..SimulatedFile::default()
        };
        let report = lint_plan(
            &plan,
            &LintContext {
                agent_identity: Some(agent),
                first_rollout_ring: true,
                ..LintContext::default()
            },
        );
        assert!(!report.has_errors(), "{:#?}", report.findings);
        assert!(report.has_code("NAT201"));
        assert!(report.has_code("NAT202"));
        assert!(is_boot_critical_binary(
            "C:\\Windows\\System32\\ntoskrnl.exe"
        ));
    }

    #[test]
    fn triggers_nat001_through_nat018_errors() {
        // Build a deliberately broken plan exercising every hard error NAT001..NAT018
        let mut base = healthy_base_unit();
        // NAT001: remove OS signer
        base.policy.signers.clear();
        base.policy.scenarios[0]
            .product_signers
            .allowed_signers
            .clear();
        base.policy.scenarios[1]
            .product_signers
            .allowed_signers
            .clear();
        // NAT003 + NAT006: mark signed without update/supp signers, version <= floor
        base.signed = true;
        // NAT004: bad filename
        base.filename = "wrong-name.cip".to_owned();
        // NAT007: FilePath rule in kernel scenario
        let mut kpath = FileRule::new("ID_ALLOW_KPATH", FileRuleKind::Allow);
        kpath.file_path = Some("C:\\Windows\\System32\\drivers\\foo.sys".to_owned());
        base.policy.file_rules.push(kpath);
        base.policy.scenarios[0]
            .product_signers
            .file_rules_ref
            .push("ID_ALLOW_KPATH".to_owned());
        // NAT008: remove UMCI while keeping user scenario rule
        base.policy.options.remove(&RuleOption::EnabledUmci);
        let mut uallow = FileRule::new("ID_ALLOW_ALL", FileRuleKind::Allow);
        uallow.file_name = Some("*".to_owned()); // NAT009 allow-all in allowlist base!
        base.policy.file_rules.push(uallow);
        base.policy.scenarios[1]
            .product_signers
            .file_rules_ref
            .push("ID_ALLOW_ALL".to_owned());
        // NAT010: PFN + Store signer
        let mut pfn = FileRule::new("ID_ALLOW_PFN", FileRuleKind::Allow);
        pfn.package_family_name = Some("Contoso.App_123".to_owned());
        base.policy.file_rules.push(pfn);
        base.policy.signers.push(Signer {
            id: "ID_SIGNER_ECC_STORE".to_owned(),
            name: "Store".to_owned(),
            sign_time_after: None,
            cert_root: CertRoot::Tbs("AA".repeat(32)),
            cert_ekus: vec![],
            cert_issuer: None,
            cert_publisher: Some("Store App Publisher".to_owned()),
            cert_oem_id: None,
            file_attrib_refs: vec![],
            comment: Some("ECC test signer".to_owned()), // NAT016
            origin: Origin::Palisade,
            backref: None,
        });
        // NAT015: unsupported option 1
        base.policy
            .options
            .insert(RuleOption::EnabledBootMenuProtection);
        // NAT014 trigger: enable MI
        base.policy
            .options
            .insert(RuleOption::EnabledManagedInstaller);
        // NAT017: explicit deny of palisade-agent.exe
        let mut deny_ag = FileRule::new("ID_DENY_AGENT", FileRuleKind::Deny);
        deny_ag.file_name = Some("palisade-agent.exe".to_owned());
        base.policy.file_rules.push(deny_ag);

        // Supplemental with NAT005 (disallowed option + base lacks opt 17), NAT006 (unsigned), NAT011 (inbox GUID), NAT018 (deny)
        base.policy
            .options
            .remove(&RuleOption::EnabledAllowSupplementalPolicies);
        let inbox_guid = INBOX_POLICY_GUIDS[0].0;
        let mut supp_pol =
            CiPolicy::new_supplemental(inbox_guid, base.policy.policy_id, "Broken Supp");
        supp_pol.options.insert(RuleOption::EnabledUmci); // disallowed in supplemental
        let mut sdeny = FileRule::new("ID_DENY_SUPP", FileRuleKind::Deny);
        sdeny.hash = Some("BB".repeat(32));
        supp_pol.file_rules.push(sdeny);
        let supp_unit = PolicyUnit {
            kind: PolicyUnitKind::Supplemental,
            role: PolicyUnitRole::Supplemental,
            name: "broken-supp".to_owned(),
            filename: PolicyUnit::canonical_filename(&supp_pol),
            policy: supp_pol,
            mode: Mode::Enforce,
            signed: false,
            requires_reboot: false,
            target_profile: TargetProfile::win10_22h2(),
        };

        // NAT002: win10-22h2 capped at 32, set inbox=31 so 2 + 31 = 33 > 32
        let plan = plan_from(
            vec![base.clone(), supp_unit],
            TargetProfile::win10_22h2(),
            31,
        );

        let mut floors = VersionFloorRegistry::new();
        floors.record_deployed(base.policy.policy_id, VersionEx::new(10, 9, 0, 0));

        // NAT013 + NAT014 legacy policies
        let bad_rc = RuleCollectionPolicy {
            version: 1,
            collections: vec![
                RuleCollection {
                    collection_type: CollectionType::Exe,
                    enforcement_mode: EnforcementMode::Enabled,
                    rules: vec![],
                    extensions: None,
                },
                RuleCollection {
                    collection_type: CollectionType::Dll,
                    enforcement_mode: EnforcementMode::NotConfigured,
                    rules: vec![RuleCollectionRule {
                        id: deterministic_guid("r1"),
                        name: "r1".to_owned(),
                        description: String::new(),
                        user_or_group_sid: "S-1-1-0".to_owned(),
                        action: RuleAction::Allow,
                        condition: RuleCondition::Path {
                            path: "%WINDIR%\\*".to_owned(),
                        },
                        exceptions: vec![],
                        backref: None,
                    }],
                    extensions: None,
                },
            ],
            policy_extensions: Vec::new(),
        };
        let existing_empty_rc = RuleCollectionPolicy {
            version: 1,
            collections: vec![RuleCollection {
                collection_type: CollectionType::Exe,
                enforcement_mode: EnforcementMode::NotConfigured,
                rules: vec![],
                extensions: None,
            }],
            policy_extensions: Vec::new(),
        };

        let ctx = LintContext {
            version_floors: floors,
            planned_removals: vec![inbox_guid],
            mdm_target: true,
            rulecoll_policy: Some(bad_rc),
            existing_endpoint_rulecoll: Some(existing_empty_rc),
            ecc_signer_ids: BTreeSet::from(["ID_SIGNER_ECC_STORE".to_owned()]),
            ..LintContext::default()
        };

        let report = lint_plan(&plan, &ctx);
        for code in [
            "NAT001", "NAT002", "NAT003", "NAT004", "NAT005", "NAT006", "NAT007", "NAT008",
            "NAT009", "NAT010", "NAT011", "NAT013", "NAT014", "NAT015", "NAT016", "NAT017",
            "NAT018",
        ] {
            assert!(
                report.has_code(code),
                "expected {code} in findings: {:#?}",
                report.findings
            );
        }
        assert!(report.has_unoverridable_errors());
        assert!(report.error_count() >= 17);
    }

    #[test]
    fn triggers_nat1xx_warnings_and_nat2xx_info() {
        let mut base = healthy_base_unit();
        base.signed = true;
        base.policy.options.insert(RuleOption::EnabledAuditMode);
        base.policy
            .options
            .insert(RuleOption::DisabledRuntimeFilePathRuleProtection);
        base.policy
            .options
            .insert(RuleOption::RequiredCertifiedDrivers);
        base.policy
            .options
            .insert(RuleOption::EnabledReputationAuthorization);
        base.policy
            .options
            .insert(RuleOption::EnabledDynamicCodeSecurity);
        base.policy.hvci_options = HvciOptions::ENABLED;

        let mut writable_path = FileRule::new("ID_ALLOW_WRITABLE", FileRuleKind::Allow);
        writable_path.file_path = Some("%TEMP%\\installer.msi".to_owned());
        base.policy.file_rules.push(writable_path);

        let mut fn_only = FileRule::new("ID_ALLOW_FN", FileRuleKind::Allow);
        fn_only.file_name = Some("tool.exe".to_owned());
        base.policy.file_rules.push(fn_only);

        let mut target = TargetProfile::server_2022();
        target.os_build = 18363; // triggers NAT110 + NAT115 + NAT114
        let plan = plan_from(vec![base], target, 1);

        let ctx = LintContext {
            known_writable_paths: vec!["C:\\Temp\\*".to_owned()],
            driver_inventory: vec![DriverInventoryEntry {
                name: "legacy_boot.sys".to_owned(),
                is_hardware_certified: false,
                is_boot_critical: true,
                relies_only_on_mi_or_reputation: true,
            }],
            untranslatable_rule_count: 2,
            supports_custom_kernel_signers: true,
            ..LintContext::default()
        };

        let report = lint_plan(&plan, &ctx);
        for code in [
            "NAT102", "NAT104", "NAT105", "NAT106", "NAT107", "NAT108", "NAT109", "NAT111",
            "NAT112", "NAT113", "NAT114", "NAT115", "NAT116", "NAT201", "NAT202", "NAT204",
        ] {
            assert!(
                report.has_code(code),
                "expected {code} in findings: {:#?}",
                report.findings
            );
        }
        // NAT110 fires when MSI path rule exists on build < 19041 WITHOUT Option 18
        let mut plan_no_opt18 = plan;
        plan_no_opt18.units[0]
            .policy
            .options
            .remove(&RuleOption::DisabledRuntimeFilePathRuleProtection);
        let report_no_opt18 = lint_plan(&plan_no_opt18, &ctx);
        assert!(report_no_opt18.has_code("NAT110"));
        assert!(report.warning_count() >= 13);
        assert!(report.info_count() >= 3);
    }

    #[test]
    fn nat012_flags_mdm_payload_over_350kb_and_nat103_errors_on_2016() {
        let mut base = healthy_base_unit();
        // Add enough file rules with long paths to exceed 350,000 bytes in binary .cip
        for i in 0..1600_u32 {
            let mut r = FileRule::new(format!("ID_ALLOW_A_{i}"), FileRuleKind::Allow);
            r.file_path = Some(format!(
                "C:\\Program Files\\VendorApp\\Module_{i:04}\\SubdirectoryWithLongPathName\\component_{i:04}.dll"
            ));
            base.policy.file_rules.push(r);
        }
        base.policy
            .options
            .insert(RuleOption::DisabledScriptEnforcement);
        let mut target_2016 = TargetProfile::server_2019_legacy();
        target_2016.os_build = 14393;

        let plan = plan_from(vec![base], target_2016, 1);
        let report = lint_plan(
            &plan,
            &LintContext {
                mdm_target: true,
                ..LintContext::default()
            },
        );
        assert!(report.has_code("NAT012"));
        assert!(report.has_code("NAT103"));
    }

    #[test]
    fn lint_covers_missing_parent_base_agent_lockout_leaf_cert_and_nat203() {
        let mut base = healthy_base_unit();
        base.policy
            .options
            .remove(&RuleOption::EnabledBootAuditOnFailure);
        base.policy
            .options
            .insert(RuleOption::DisabledScriptEnforcement);
        // Leaf-cert TBS signer without publisher/issuer triggers NAT108
        base.policy.signers.push(Signer {
            id: "ID_SIGNER_LEAF".into(),
            name: "Leaf".into(),
            sign_time_after: None,
            cert_root: CertRoot::Tbs("AA".repeat(32)),
            cert_ekus: vec![],
            cert_issuer: None,
            cert_publisher: None,
            cert_oem_id: None,
            file_attrib_refs: vec![],
            comment: None,
            origin: Origin::Palisade,
            backref: None,
        });
        // Orphan supplemental referencing missing base GUID triggers NAT005
        let orphan_pol = CiPolicy::new_supplemental(
            deterministic_guid("orphan-supp"),
            deterministic_guid("missing-parent-base"),
            "Orphan",
        );
        let orphan_unit = PolicyUnit {
            kind: PolicyUnitKind::Supplemental,
            role: PolicyUnitRole::Supplemental,
            name: "orphan".into(),
            filename: PolicyUnit::canonical_filename(&orphan_pol),
            policy: orphan_pol,
            mode: Mode::Enforce,
            signed: false,
            requires_reboot: false,
            target_profile: TargetProfile::win11_24h2(),
        };

        // Signed base with Option 17 and UpdatePolicySigner but no SupplementalPolicySigner triggers NAT006
        let mut signed_no_supp = healthy_base_unit();
        signed_no_supp.signed = true;
        signed_no_supp
            .policy
            .update_policy_signers
            .push("ID_SIGNER_OS".into());

        // Agent binary not allowed by enforcing base triggers NAT017
        let blocked_agent = SimulatedFile {
            path: "C:\\Program Files\\Palisade\\palisade-agent.exe".into(),
            hashes: vec!["99".repeat(32)],
            ..SimulatedFile::default()
        };

        let plan = plan_from(
            vec![base, signed_no_supp, orphan_unit],
            TargetProfile::win11_24h2(),
            1,
        );
        let report = lint_plan(
            &plan,
            &LintContext {
                agent_identity: Some(blocked_agent),
                first_rollout_ring: true,
                ..LintContext::default()
            },
        );
        assert!(report.has_code("NAT005"));
        assert!(report.has_code("NAT006"));
        assert!(report.has_code("NAT017"));
        assert!(report.has_code("NAT103"));
        assert!(report.has_code("NAT108"));
        assert!(report.has_code("NAT117"));
        assert!(report.has_code("NAT203"));
    }

    /// An allow of everything is deliberate only where the kernel scenario
    /// alone uses it, in any of its signer sets.
    #[test]
    fn an_allow_of_everything_for_user_mode_is_found_in_every_signer_set() {
        type Set = fn(&mut crate::native::ci::ir::SigningScenario) -> &mut Vec<String>;
        let user: [Set; 3] = [
            |s| &mut s.product_signers.file_rules_ref,
            |s| &mut s.test_signers.file_rules_ref,
            |s| &mut s.test_signing_signers.file_rules_ref,
        ];
        let found = |set: Option<Set>| {
            let mut plan = plan_from(vec![healthy_base_unit()], TargetProfile::win11_24h2(), 1);
            let policy = &mut plan.units[0].policy;
            let mut all = FileRule::new("ID_ALLOW_ALL", FileRuleKind::Allow);
            all.file_name = Some("*".to_owned());
            let kernel = &mut policy.scenarios[0].product_signers.file_rules_ref;
            kernel.push(all.id.clone());
            if let Some(set) = set {
                set(&mut policy.scenarios[1]).push(all.id.clone());
            }
            policy.file_rules.push(all);
            let report = lint_plan(&plan, &LintContext::default());
            report.findings.iter().any(|f| f.code == "NAT009")
        };
        assert!(!found(None));
        for set in user {
            assert!(found(Some(set)));
        }
    }
}
