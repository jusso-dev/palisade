//! Pure-Rust OS-native code integrity policy simulator (#91).
//!
//! Evaluates file/execution metadata against a [`MultiPolicyPlan`] (base
//! policies, supplemental policies, and blocklist bases) using OS Code
//! Integrity semantics:
//! - Base policies **intersect** (a file must be allowed by *every* base).
//! - Supplemental policies **union** with their matching `BasePolicyID`
//!   (widening allows only; denies inside supplementals are ignored by the OS).
//! - Explicit Deny beats Allow unless exempted by `ExceptDenyRule` / `ExceptAllowRule`.
//! - Supports hash, signer (+ `FileAttribRef` + EKU + version floor/cap),
//!   `FileName`/`OriginalFileName`/`InternalName`/`FileDescription`/`ProductName`,
//!   `FilePath` (with macro expansion & wildcards), `PackageFamilyName`, and
//!   Managed Installer / Reputation origin claims.
//! - Reports rule attribution (`deciding_policy_id`, `matched_rule_id`,
//!   `palisade_rule_id`) and detects parity divergences against expected
//!   Palisade engine verdicts.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;

use palisade_core::codeintegrity::{RuleOption, VersionEx};
use palisade_core::{Guid, RuleId};
use serde::{Deserialize, Serialize};

use crate::native::ci::ir::{
    CertRoot, CiPolicy, FileRule, FileRuleKind, SCENARIO_KERNEL, SCENARIO_USER, Signer, SignerSet,
};
use crate::native::ci::multi::{MultiPolicyPlan, PolicyUnit, PolicyUnitKind};
use crate::native::ci::translate::{NativeVersionRange, native_version_matches};

/// File / execution metadata evaluated by [`simulate_plan`] (#91).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SimulatedFile {
    /// Display or full path (e.g. `C:\Windows\System32\cmd.exe`).
    pub path: String,
    /// `true` for kernel-mode drivers (`Scenario 131`), `false` for user-mode (`Scenario 12`).
    #[serde(default)]
    pub is_kernel_mode: bool,
    /// All known cryptographic hashes for the file (Authenticode SHA-256/1, page, flat, SIP).
    #[serde(default)]
    pub hashes: Vec<String>,
    /// Signer certificate TBS hashes in the signature chain (leaf and intermediates).
    #[serde(default)]
    pub signer_tbs_hashes: Vec<String>,
    /// OS well-known root IDs (`0x01..=0x16`) matching the signature chain.
    #[serde(default)]
    pub wellknown_roots: Vec<u8>,
    /// Leaf certificate publisher CN (`CertPublisher`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub publisher_cn: Option<String>,
    /// Issuer certificate CN (`CertIssuer`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub issuer_cn: Option<String>,
    /// Encoded EKU hex values present on the signing certificate.
    #[serde(default)]
    pub eku_hex_values: Vec<String>,
    /// Version-resource `OriginalFileName`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub original_filename: Option<String>,
    /// Version-resource `InternalName`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub internal_name: Option<String>,
    /// Version-resource `FileDescription`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file_description: Option<String>,
    /// Version-resource `ProductName`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub product_name: Option<String>,
    /// Four-part `FileVersion`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file_version: Option<VersionEx>,
    /// Packaged app `PackageFamilyName`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub package_family_name: Option<String>,
    /// Packaged app `PackageVersion`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub package_version: Option<VersionEx>,
    /// Whether the file carries a valid OS Managed Installer origin claim EA.
    #[serde(default)]
    pub has_mi_origin_claim: bool,
    /// Whether the file carries a valid OS Cloud Reputation origin claim EA.
    #[serde(default)]
    pub has_reputation_claim: bool,
    /// Whether the file resides on the OS volume (origin claims only apply on OS volume).
    #[serde(default = "default_true")]
    pub on_os_volume: bool,
    /// Whether the path is user-writable (blocked by runtime path protection unless Option 18).
    #[serde(default)]
    pub user_writable_path: bool,
}

const fn default_true() -> bool {
    true
}

/// Predicted OS Code Integrity enforcement verdict (#91).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NativeVerdict {
    /// Execution permitted by all active base policy families.
    Allowed,
    /// Execution blocked by at least one enforcing base policy.
    Blocked,
    /// Execution would be blocked, but every failing base is in audit mode.
    AuditedWouldBlock,
}

/// Evaluation trace for one base policy family (base + its supplementals).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnitEvaluation {
    /// Base policy GUID.
    pub policy_id: Guid,
    /// Base unit name.
    pub unit_name: String,
    /// Whether this base family permitted the file.
    pub allowed: bool,
    /// Whether this base policy is in audit mode (Option 3).
    pub audit_mode: bool,
    /// Winning rule ID (or supplemental rule ID), if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub matched_rule_id: Option<String>,
    /// Winning signer ID, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub matched_signer_id: Option<String>,
    /// Producing Palisade rule ID from IR backref, if present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub palisade_rule_id: Option<RuleId>,
    /// Human-readable reason explaining this unit's outcome.
    pub reason: String,
}

/// Aggregated simulation result across an entire [`MultiPolicyPlan`] (#91).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SimulationResult {
    /// Simulated file path.
    pub path: String,
    /// Final predicted OS Code Integrity outcome.
    pub verdict: NativeVerdict,
    /// Per-base-family evaluation details.
    pub unit_results: Vec<UnitEvaluation>,
    /// Policy GUID that decided (first blocking base, or first allowing base).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deciding_policy_id: Option<Guid>,
    /// Winning native rule or signer ID.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub matched_rule_id: Option<String>,
    /// Attributed Palisade rule ID, if available.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub palisade_rule_id: Option<RuleId>,
    /// Human-readable explanation.
    pub reason: String,
    /// Set to `true` when compared against a Palisade engine verdict and a
    /// translation divergence was detected (#91).
    #[serde(default)]
    pub diverged_from_palisade: bool,
}

/// Evaluates `file` against all base and supplemental policies in `plan` (#91).
#[must_use]
pub fn simulate_plan(plan: &MultiPolicyPlan, file: &SimulatedFile) -> SimulationResult {
    let bases: Vec<&PolicyUnit> = plan.base_units().collect();
    if bases.is_empty() {
        return SimulationResult {
            path: file.path.clone(),
            verdict: NativeVerdict::Allowed,
            unit_results: Vec::new(),
            deciding_policy_id: None,
            matched_rule_id: None,
            palisade_rule_id: None,
            reason: "no active base policies in plan".to_owned(),
            diverged_from_palisade: false,
        };
    }

    let mut supp_by_base: BTreeMap<Guid, Vec<&PolicyUnit>> = BTreeMap::new();
    for supp in plan.supplemental_units() {
        supp_by_base
            .entry(supp.policy.base_policy_id)
            .or_default()
            .push(supp);
    }

    let mut unit_results = Vec::with_capacity(bases.len());
    for base in bases {
        let supps = supp_by_base
            .get(&base.policy.policy_id)
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        unit_results.push(evaluate_base_family(base, supps, file));
    }

    // Intersection semantics: any enforcing base denying => Blocked;
    // any audit base denying => AuditedWouldBlock; all allowing => Allowed.
    if let Some(blocker) = unit_results.iter().find(|u| !u.allowed && !u.audit_mode) {
        return SimulationResult {
            path: file.path.clone(),
            verdict: NativeVerdict::Blocked,
            deciding_policy_id: Some(blocker.policy_id),
            matched_rule_id: blocker
                .matched_rule_id
                .clone()
                .or_else(|| blocker.matched_signer_id.clone()),
            palisade_rule_id: blocker.palisade_rule_id,
            reason: blocker.reason.clone(),
            unit_results,
            diverged_from_palisade: false,
        };
    }
    if let Some(auditor) = unit_results.iter().find(|u| !u.allowed && u.audit_mode) {
        return SimulationResult {
            path: file.path.clone(),
            verdict: NativeVerdict::AuditedWouldBlock,
            deciding_policy_id: Some(auditor.policy_id),
            matched_rule_id: auditor
                .matched_rule_id
                .clone()
                .or_else(|| auditor.matched_signer_id.clone()),
            palisade_rule_id: auditor.palisade_rule_id,
            reason: auditor.reason.clone(),
            unit_results,
            diverged_from_palisade: false,
        };
    }

    let first = &unit_results[0];
    SimulationResult {
        path: file.path.clone(),
        verdict: NativeVerdict::Allowed,
        deciding_policy_id: Some(first.policy_id),
        matched_rule_id: first
            .matched_rule_id
            .clone()
            .or_else(|| first.matched_signer_id.clone()),
        palisade_rule_id: first.palisade_rule_id,
        reason: first.reason.clone(),
        unit_results,
        diverged_from_palisade: false,
    }
}

/// Evaluates a single [`CiPolicy`] directly (convenience wrapper).
#[must_use]
pub fn simulate_single_policy(policy: &CiPolicy, file: &SimulatedFile) -> UnitEvaluation {
    let unit = PolicyUnit {
        kind: PolicyUnitKind::Base,
        role: crate::native::ci::multi::PolicyUnitRole::AllowlistBase,
        name: policy.friendly_name.clone(),
        policy: policy.clone(),
        mode: if policy.options.contains(&RuleOption::EnabledAuditMode) {
            palisade_core::Mode::Audit
        } else {
            palisade_core::Mode::Enforce
        },
        signed: !policy.options.contains(&RuleOption::EnabledUnsignedPolicy),
        filename: PolicyUnit::canonical_filename(policy),
        requires_reboot: false,
        target_profile: crate::native::ci::translate::TargetProfile::win11_24h2(),
    };
    evaluate_base_family(&unit, &[], file)
}

/// Compares a [`SimulationResult`] against the expected Palisade engine verdict
/// (`expected_allowed`), flagging [`SimulationResult::diverged_from_palisade`]
/// on translation parity bugs (#91).
#[must_use]
pub fn compare_with_palisade_verdict(
    mut result: SimulationResult,
    expected_allowed: bool,
) -> SimulationResult {
    let native_allows = result.verdict == NativeVerdict::Allowed;
    result.diverged_from_palisade = native_allows != expected_allowed;
    result
}

fn evaluate_base_family(
    base: &PolicyUnit,
    supplementals: &[&PolicyUnit],
    file: &SimulatedFile,
) -> UnitEvaluation {
    let pol = &base.policy;
    let audit_mode = pol.options.contains(&RuleOption::EnabledAuditMode);

    // If user-mode file and base does NOT enable UMCI (Option 0), base does not restrict user mode.
    if !file.is_kernel_mode && !pol.options.contains(&RuleOption::EnabledUmci) {
        return UnitEvaluation {
            policy_id: pol.policy_id,
            unit_name: base.name.clone(),
            allowed: true,
            audit_mode,
            matched_rule_id: None,
            matched_signer_id: None,
            palisade_rule_id: None,
            reason: "user-mode code integrity (Option 0) is not enabled on this base".to_owned(),
        };
    }

    // 1. Check explicit denies in the base policy first (Deny always wins over Allow,
    //    including over supplementals and MI/reputation claims).
    if let Some((rule_id, signer_id, backref, reason)) = check_explicit_deny(pol, file) {
        return UnitEvaluation {
            policy_id: pol.policy_id,
            unit_name: base.name.clone(),
            allowed: false,
            audit_mode,
            matched_rule_id: rule_id,
            matched_signer_id: signer_id,
            palisade_rule_id: backref,
            reason,
        };
    }

    // 2. Check explicit allows in the base policy
    if let Some((rule_id, signer_id, backref, reason)) = check_explicit_allow(pol, file) {
        return UnitEvaluation {
            policy_id: pol.policy_id,
            unit_name: base.name.clone(),
            allowed: true,
            audit_mode,
            matched_rule_id: rule_id,
            matched_signer_id: signer_id,
            palisade_rule_id: backref,
            reason,
        };
    }

    // 3. If base enables Option 17, check supplemental policies (union of allows only!)
    if pol
        .options
        .contains(&RuleOption::EnabledAllowSupplementalPolicies)
    {
        for supp in supplementals {
            if let Some((rule_id, signer_id, backref, reason)) =
                check_explicit_allow(&supp.policy, file)
            {
                return UnitEvaluation {
                    policy_id: pol.policy_id,
                    unit_name: base.name.clone(),
                    allowed: true,
                    audit_mode,
                    matched_rule_id: rule_id,
                    matched_signer_id: signer_id,
                    palisade_rule_id: backref,
                    reason: format!("allowed via supplemental `{}`: {reason}", supp.name),
                };
            }
        }
    }

    // 4. Managed Installer (Option 13) or Cloud Reputation (Option 14) on user-mode OS-volume files
    let mi_enabled = pol.options.contains(&RuleOption::EnabledManagedInstaller)
        || (pol
            .options
            .contains(&RuleOption::EnabledAllowSupplementalPolicies)
            && supplementals.iter().any(|s| {
                s.policy
                    .options
                    .contains(&RuleOption::EnabledManagedInstaller)
            }));
    let rep_enabled = pol
        .options
        .contains(&RuleOption::EnabledReputationAuthorization)
        || (pol
            .options
            .contains(&RuleOption::EnabledAllowSupplementalPolicies)
            && supplementals.iter().any(|s| {
                s.policy
                    .options
                    .contains(&RuleOption::EnabledReputationAuthorization)
            }));

    if !file.is_kernel_mode && file.on_os_volume && file.package_family_name.is_none() {
        if mi_enabled && file.has_mi_origin_claim {
            return UnitEvaluation {
                policy_id: pol.policy_id,
                unit_name: base.name.clone(),
                allowed: true,
                audit_mode,
                matched_rule_id: None,
                matched_signer_id: None,
                palisade_rule_id: None,
                reason: "allowed by OS origin claim: managed installer (Option 13)".to_owned(),
            };
        }
        if rep_enabled && file.has_reputation_claim {
            return UnitEvaluation {
                policy_id: pol.policy_id,
                unit_name: base.name.clone(),
                allowed: true,
                audit_mode,
                matched_rule_id: None,
                matched_signer_id: None,
                palisade_rule_id: None,
                reason: "allowed by OS origin claim: cloud reputation (Option 14)".to_owned(),
            };
        }
    }

    // 5. Implicit deny
    UnitEvaluation {
        policy_id: pol.policy_id,
        unit_name: base.name.clone(),
        allowed: false,
        audit_mode,
        matched_rule_id: None,
        matched_signer_id: None,
        palisade_rule_id: None,
        reason: format!("implicit deny: no rule matched in base `{}`", base.name),
    }
}

fn scenario_for_file<'a>(policy: &'a CiPolicy, file: &SimulatedFile) -> Option<&'a SignerSet> {
    let target_val = if file.is_kernel_mode {
        SCENARIO_KERNEL
    } else {
        SCENARIO_USER
    };
    policy
        .scenarios
        .iter()
        .find(|s| s.value == target_val)
        .map(|s| &s.product_signers)
}

type MatchHit = (Option<String>, Option<String>, Option<RuleId>, String);

fn check_explicit_deny(policy: &CiPolicy, file: &SimulatedFile) -> Option<MatchHit> {
    let set = scenario_for_file(policy, file)?;
    let rules_by_id: BTreeMap<&str, &FileRule> = policy
        .file_rules
        .iter()
        .map(|r| (r.id.as_str(), r))
        .collect();
    let signers_by_id: BTreeMap<&str, &Signer> =
        policy.signers.iter().map(|s| (s.id.as_str(), s)).collect();
    let disable_path_prot = policy
        .options
        .contains(&RuleOption::DisabledRuntimeFilePathRuleProtection);

    // Check FileRuleRef Deny rules (global explicit denies are NEVER exempted by
    // AllowedSigner.except_deny_rules; ExceptDenyRule only narrows that AllowedSigner).
    for rid in &set.file_rules_ref {
        if let Some(rule) = rules_by_id.get(rid.as_str())
            && rule.kind == FileRuleKind::Deny
            && file_rule_matches(rule, file, disable_path_prot, true)
        {
            return Some((
                Some(rule.id.clone()),
                None,
                rule.backref.as_ref().map(|b| b.palisade_rule_id),
                format!("explicit deny by file rule `{}`", rule.id),
            ));
        }
    }

    // Check DeniedSigners (unless exempted by ExceptAllowRule)
    for denied in &set.denied_signers {
        if let Some(signer) = signers_by_id.get(denied.signer_id.as_str())
            && signer_matches(policy, signer, &rules_by_id, file, true)
        {
            let exempted = denied.except_allow_rules.iter().any(|aid| {
                rules_by_id
                    .get(aid.as_str())
                    .is_some_and(|r| file_rule_matches(r, file, disable_path_prot, false))
            });
            if !exempted {
                return Some((
                    None,
                    Some(signer.id.clone()),
                    signer.backref.as_ref().map(|b| b.palisade_rule_id),
                    format!("explicit deny by signer `{}`", signer.id),
                ));
            }
        }
    }

    None
}

fn check_explicit_allow(policy: &CiPolicy, file: &SimulatedFile) -> Option<MatchHit> {
    let set = scenario_for_file(policy, file)?;
    let rules_by_id: BTreeMap<&str, &FileRule> = policy
        .file_rules
        .iter()
        .map(|r| (r.id.as_str(), r))
        .collect();
    let signers_by_id: BTreeMap<&str, &Signer> =
        policy.signers.iter().map(|s| (s.id.as_str(), s)).collect();
    let disable_path_prot = policy
        .options
        .contains(&RuleOption::DisabledRuntimeFilePathRuleProtection);

    // FileRuleRef Allow rules
    for rid in &set.file_rules_ref {
        if let Some(rule) = rules_by_id.get(rid.as_str())
            && rule.kind == FileRuleKind::Allow
            && file_rule_matches(rule, file, disable_path_prot, false)
        {
            return Some((
                Some(rule.id.clone()),
                None,
                rule.backref.as_ref().map(|b| b.palisade_rule_id),
                format!("allowed by file rule `{}`", rule.id),
            ));
        }
    }

    // AllowedSigners (unless an ExceptDenyRule matches)
    for allowed in &set.allowed_signers {
        if let Some(signer) = signers_by_id.get(allowed.signer_id.as_str())
            && signer_matches(policy, signer, &rules_by_id, file, false)
        {
            let blocked_by_except = allowed.except_deny_rules.iter().any(|did| {
                rules_by_id
                    .get(did.as_str())
                    .is_some_and(|r| file_rule_matches(r, file, disable_path_prot, true))
            });
            if !blocked_by_except {
                return Some((
                    None,
                    Some(signer.id.clone()),
                    signer.backref.as_ref().map(|b| b.palisade_rule_id),
                    format!("allowed by signer `{}`", signer.id),
                ));
            }
        }
    }

    None
}

fn signer_matches(
    policy: &CiPolicy,
    signer: &Signer,
    rules_by_id: &BTreeMap<&str, &FileRule>,
    file: &SimulatedFile,
    is_deny: bool,
) -> bool {
    let root_ok = match &signer.cert_root {
        CertRoot::Tbs(tbs) => file
            .signer_tbs_hashes
            .iter()
            .any(|h| h.eq_ignore_ascii_case(tbs)),
        CertRoot::Wellknown(id) => file.wellknown_roots.contains(id),
    };
    if !root_ok {
        return false;
    }

    if let Some(pub_cn) = &signer.cert_publisher
        && !file
            .publisher_cn
            .as_deref()
            .is_some_and(|p| p.eq_ignore_ascii_case(pub_cn))
    {
        return false;
    }

    if let Some(iss_cn) = &signer.cert_issuer
        && !file
            .issuer_cn
            .as_deref()
            .is_some_and(|i| i.eq_ignore_ascii_case(iss_cn))
    {
        return false;
    }

    // Every required CertEKU must be present in file.eku_hex_values
    for eku_id in &signer.cert_ekus {
        let Some(eku) = policy.ekus.iter().find(|e| e.id == *eku_id) else {
            return false;
        };
        if !file
            .eku_hex_values
            .iter()
            .any(|v| v.eq_ignore_ascii_case(&eku.value_hex))
        {
            return false;
        }
    }

    // If FileAttribRefs are attached, at least one FileAttrib must match
    if !signer.file_attrib_refs.is_empty() {
        let any_fa = signer.file_attrib_refs.iter().any(|fa_id| {
            rules_by_id
                .get(fa_id.as_str())
                .is_some_and(|fa| file_rule_matches(fa, file, true, is_deny))
        });
        if !any_fa {
            return false;
        }
    }

    true
}

fn file_rule_matches(
    rule: &FileRule,
    file: &SimulatedFile,
    disable_path_prot: bool,
    is_deny: bool,
) -> bool {
    let mut has_any_predicate = false;

    if let Some(hash) = &rule.hash {
        has_any_predicate = true;
        if !file.hashes.iter().any(|h| h.eq_ignore_ascii_case(hash)) {
            return false;
        }
    }

    if let Some(pfn) = &rule.package_family_name {
        has_any_predicate = true;
        let Some(actual_pfn) = &file.package_family_name else {
            return false;
        };
        if !wildcard_match_ci(pfn, actual_pfn) {
            return false;
        }
        if let Some(min_pv) = rule.package_version
            && !file.package_version.is_some_and(|v| v >= min_pv)
        {
            return false;
        }
    }

    if let Some(path_pat) = &rule.file_path {
        has_any_predicate = true;
        // Runtime FilePath rule protection: Allow path rules do not apply to
        // user-writable locations unless Option 18 is set.
        if !is_deny && file.user_writable_path && !disable_path_prot {
            return false;
        }
        let norm_pat = expand_native_path_macros(path_pat);
        let norm_actual = file.path.replace('/', "\\");
        if !wildcard_match_ci(&norm_pat, &norm_actual) {
            return false;
        }
    }

    if let Some(fname) = &rule.file_name {
        has_any_predicate = true;
        if fname != "*" {
            let basename = file.path.rsplit(['\\', '/']).next().unwrap_or(&file.path);
            let matched = file
                .original_filename
                .as_deref()
                .is_some_and(|o| o.eq_ignore_ascii_case(fname))
                || basename.eq_ignore_ascii_case(fname);
            if !matched {
                return false;
            }
        }
    }

    if let Some(internal) = &rule.internal_name {
        has_any_predicate = true;
        if !file
            .internal_name
            .as_deref()
            .is_some_and(|i| i.eq_ignore_ascii_case(internal))
        {
            return false;
        }
    }

    if let Some(desc) = &rule.file_description {
        has_any_predicate = true;
        if !file
            .file_description
            .as_deref()
            .is_some_and(|d| d.eq_ignore_ascii_case(desc))
        {
            return false;
        }
    }

    if let Some(prod) = &rule.product_name {
        has_any_predicate = true;
        if !file
            .product_name
            .as_deref()
            .is_some_and(|p| p.eq_ignore_ascii_case(prod))
        {
            return false;
        }
    }

    let range = NativeVersionRange {
        min: rule.minimum_file_version,
        max: rule.maximum_file_version,
    };
    if range.min.is_some() || range.max.is_some() {
        has_any_predicate = true;
        // A deny's lone minimum of the highest version means any version, so
        // it also covers a file that has none.
        let any_version = is_deny && range.min == Some(VersionEx::MAX) && range.max.is_none();
        if !any_version
            && !file
                .file_version
                .is_some_and(|v| native_version_matches(range, is_deny, v))
        {
            return false;
        }
    }

    has_any_predicate
}

fn expand_native_path_macros(pattern: &str) -> String {
    pattern
        .replace('/', "\\")
        .replace("%SYSTEM32%", "C:\\Windows\\System32")
        .replace("%WINDIR%", "C:\\Windows")
        .replace("%OSDRIVE%", "C:")
}

/// Case-insensitive glob matcher supporting `*` and `?`. Characters are
/// folded as NTFS folds names, so `Ü` and `ü` are one letter.
#[must_use]
pub fn wildcard_match_ci(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = palisade_core::upcase::fold(pattern).chars().collect();
    let t: Vec<char> = palisade_core::upcase::fold(text).chars().collect();
    let (mut pi, mut ti) = (0_usize, 0_usize);
    let mut star_pi: Option<usize> = None;
    let mut star_ti = 0_usize;

    while ti < t.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star_pi = Some(pi);
            star_ti = ti;
            pi += 1;
        } else if let Some(sp) = star_pi {
            pi = sp + 1;
            star_ti += 1;
            ti = star_ti;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{
        Action, Criterion, Field, Match, Operator, Policy, PolicyDocument, Rule, RuleSet,
        RuleSetKind,
    };
    use crate::native::ci::ir::{AllowedSigner, Eku, Origin, deterministic_guid};
    use crate::native::ci::multi::{
        MultiPolicyPlanner, PlanStrategy, PlannerConfig, PolicyLayerInput,
        ensure_allow_all_for_blocklist_base,
    };
    use crate::native::ci::translate::EmptyFileIdentityStore;
    use palisade_core::{Mode, ObjectType, PolicyId, RuleSetId, SchemaVersion, Uuid7};

    fn test_uuid(n: u8) -> Uuid7 {
        let mut b = [0u8; 16];
        b[6] = 0x70;
        b[8] = 0x80;
        b[15] = n;
        Uuid7::from_bytes(b).unwrap()
    }

    fn make_hash_rule(n: u8, action: Action, hex: String) -> Rule {
        Rule {
            id: RuleId(test_uuid(n)),
            display_id: None,
            name: format!("rule-{n}"),
            description: None,
            enabled: true,
            activates_at: None,
            expires_at: None,
            on_expire: Default::default(),
            object_types: vec![ObjectType::Executable],
            match_: Match::Criterion(Criterion::new(
                Field::HashSha256,
                Operator::Equals,
                vec![hex],
            )),
            catch_all: false,
            attribute: false,
            enforcement_override: Default::default(),
            action,
            order: None,
            priority: None,
            scope: None,
            effects: Default::default(),
            metadata: Default::default(),
        }
    }

    fn make_doc(id_seed: u8, name: &str, rules: Vec<Rule>) -> PolicyDocument {
        let rsid = RuleSetId(test_uuid(id_seed.wrapping_add(100)));
        PolicyDocument {
            schema_version: SchemaVersion::new(1, 0, 0),
            policy: Policy {
                id: PolicyId(test_uuid(id_seed)),
                name: name.to_owned(),
                description: None,
                revision: 1,
                precedence_model: Default::default(),
                precedence_options: Default::default(),
                mode: Mode::Enforce,
                mode_options: Default::default(),
                settings: Default::default(),
                unknown: Default::default(),
                governance: Default::default(),
                perf: Default::default(),
                exclusions: Default::default(),
                rule_sets: vec![rsid],
                scope: None,
                rule_set_scopes: Vec::new(),
                location_profiles: Vec::new(),
                confirm_permit_all: None,
                metadata: Default::default(),
            },
            rule_sets: vec![RuleSet {
                id: rsid,
                name: name.to_owned(),
                description: None,
                version: None,
                kind: RuleSetKind::Mixed,
                mandatory: false,
                os: Default::default(),
                read_only: false,
                hidden: false,
                mode_override: None,
                allow_child_suppress: None,
                category_path: None,
                band: 0,
                rules,
                metadata: Default::default(),
            }],
        }
    }

    #[test]
    fn wildcards_fold_every_letter_as_file_names_are() {
        assert!(wildcard_match_ci("C:\\ÜBUNG\\*", "c:\\übung\\a.exe"));
        assert!(wildcard_match_ci("*\\Привет?.exe", "C:\\ПРИВЕТ1.EXE"));
        // Two names on disk stay two names.
        assert!(!wildcard_match_ci("SETUP.EXE", "\u{17f}etup.exe"));
    }

    #[test]
    fn a_lone_deny_version_is_an_upper_bound() {
        let deny = |min, max| {
            let mut p = CiPolicy::new_base(deterministic_guid("deny-version"), "D");
            p.options.insert(RuleOption::EnabledUmci);
            let mut fr = FileRule::new("ID_DENY_D_1", FileRuleKind::Deny);
            fr.file_name = Some("bad.exe".into());
            fr.minimum_file_version = min;
            fr.maximum_file_version = max;
            p.file_rules.push(fr);
            let mut all = FileRule::new("ID_ALLOW_A_1", FileRuleKind::Allow);
            all.file_name = Some("*".into());
            p.file_rules.push(all);
            for sc in &mut p.scenarios {
                sc.product_signers.file_rules_ref =
                    vec!["ID_DENY_D_1".into(), "ID_ALLOW_A_1".into()];
            }
            p
        };
        let file = |version| SimulatedFile {
            path: "C:\\bad.exe".into(),
            original_filename: Some("bad.exe".into()),
            file_version: version,
            ..Default::default()
        };
        let v = |major| VersionEx::new(major, 0, 0, 0);
        for (min, max, version, blocked) in [
            // Every version, and a file with none.
            (Some(VersionEx::MAX), None, Some(v(1)), true),
            (Some(VersionEx::MAX), None, None, true),
            // Up to and including the version.
            (Some(v(2)), None, Some(v(1)), true),
            (Some(v(2)), None, Some(v(3)), false),
            (Some(v(2)), Some(VersionEx::MAX), Some(v(3)), true),
            (Some(v(2)), Some(VersionEx::MAX), Some(v(1)), false),
        ] {
            let result = simulate_single_policy(&deny(min, max), &file(version));
            assert_eq!(!result.allowed, blocked, "{min:?} {max:?} {version:?}");
        }
    }

    #[test]
    fn simulates_base_intersection_supplemental_union_and_blocklist_precedence() {
        let h_base = "11".repeat(32);
        let h_supp = "22".repeat(32);
        let h_blocked = "33".repeat(32);

        let base_doc = make_doc(
            1,
            "Org",
            vec![
                make_hash_rule(1, Action::Allow {}, h_base.clone()),
                make_hash_rule(2, Action::Allow {}, h_blocked.clone()),
            ],
        );

        let supp_doc = make_doc(
            2,
            "Engineering",
            vec![make_hash_rule(3, Action::Allow {}, h_supp.clone())],
        );

        // Standalone blocklist base denying h_blocked
        let mut bl_ci = CiPolicy::new_base(deterministic_guid("sim-bl"), "Blocklist");
        bl_ci.options.insert(RuleOption::EnabledUmci);
        ensure_allow_all_for_blocklist_base(&mut bl_ci);
        let mut deny_rule = FileRule::new("ID_DENY_BL", FileRuleKind::Deny);
        deny_rule.hash = Some(h_blocked.clone());
        bl_ci.file_rules.push(deny_rule);
        bl_ci.scenarios[1]
            .product_signers
            .file_rules_ref
            .push("ID_DENY_BL".to_owned());

        let plan = MultiPolicyPlanner::new(PlannerConfig {
            strategy: PlanStrategy::BasePlusSupplementals,
            mode: Mode::Enforce,
            ..PlannerConfig::default()
        })
        .plan_hierarchy(
            &base_doc,
            &[
                PolicyLayerInput::from_document("eng", supp_doc, Mode::Enforce),
                PolicyLayerInput::from_ci_policy("bl", bl_ci, Mode::Enforce, true),
            ],
            &EmptyFileIdentityStore,
        )
        .unwrap();

        // 1. Base-allowed file passes
        let f_base = SimulatedFile {
            path: "C:\\Apps\\base.exe".to_owned(),
            hashes: vec![h_base],
            ..SimulatedFile::default()
        };
        let r_base = simulate_plan(&plan, &f_base);
        assert_eq!(r_base.verdict, NativeVerdict::Allowed);
        assert_eq!(r_base.palisade_rule_id, Some(RuleId(test_uuid(1))));

        // 2. Supplemental-allowed file passes via union
        let f_supp = SimulatedFile {
            path: "C:\\Apps\\supp.exe".to_owned(),
            hashes: vec![h_supp],
            ..SimulatedFile::default()
        };
        let r_supp = simulate_plan(&plan, &f_supp);
        assert_eq!(r_supp.verdict, NativeVerdict::Allowed);
        assert!(r_supp.reason.contains("supplemental"));

        // 3. Blocklisted file is BLOCKED even though org base allowed it!
        let f_blk = SimulatedFile {
            path: "C:\\Apps\\lolbin.exe".to_owned(),
            hashes: vec![h_blocked],
            ..SimulatedFile::default()
        };
        let r_blk = simulate_plan(&plan, &f_blk);
        assert_eq!(r_blk.verdict, NativeVerdict::Blocked);
        assert_eq!(r_blk.matched_rule_id.as_deref(), Some("ID_DENY_BL"));

        // 4. Unknown file is implicitly blocked; parity comparison flags divergence
        let f_unk = SimulatedFile {
            path: "C:\\Temp\\evil.exe".to_owned(),
            hashes: vec!["99".repeat(32)],
            ..SimulatedFile::default()
        };
        let r_unk = compare_with_palisade_verdict(simulate_plan(&plan, &f_unk), true);
        assert_eq!(r_unk.verdict, NativeVerdict::Blocked);
        assert!(r_unk.diverged_from_palisade);
    }

    #[test]
    fn simulates_signers_file_attribs_paths_pfn_and_origin_claims() {
        let mut pol = CiPolicy::new_base(deterministic_guid("sim-rich"), "Rich Policy");
        pol.options.insert(RuleOption::EnabledUmci);
        pol.options.insert(RuleOption::EnabledManagedInstaller);

        // Signer with EKU and FileAttrib (version floor)
        pol.ekus.push(Eku {
            id: "ID_EKU_1".to_owned(),
            friendly_name: Some("Code Signing".to_owned()),
            value_hex: "010A2B06".to_owned(),
            comment: None,
            origin: Origin::Palisade,
            backref: None,
        });
        let mut fa = FileRule::new("ID_FA_1", FileRuleKind::FileAttrib);
        fa.file_name = Some("app.exe".to_owned());
        fa.minimum_file_version = Some(VersionEx::new(2, 0, 0, 0));
        pol.file_rules.push(fa);

        pol.signers.push(Signer {
            id: "ID_SIGNER_1".to_owned(),
            name: "Vendor CA".to_owned(),
            sign_time_after: None,
            cert_root: CertRoot::Tbs("AA".repeat(32)),
            cert_ekus: vec!["ID_EKU_1".to_owned()],
            cert_issuer: Some("Vendor CA".to_owned()),
            cert_publisher: Some("Vendor Inc".to_owned()),
            cert_oem_id: None,
            file_attrib_refs: vec!["ID_FA_1".to_owned()],
            comment: None,
            origin: Origin::Palisade,
            backref: None,
        });
        pol.scenarios[1]
            .product_signers
            .allowed_signers
            .push(AllowedSigner {
                signer_id: "ID_SIGNER_1".to_owned(),
                except_deny_rules: vec![],
            });

        // Path rule with %SYSTEM32% macro
        let mut path_r = FileRule::new("ID_ALLOW_PATH", FileRuleKind::Allow);
        path_r.file_path = Some("%SYSTEM32%\\tools\\*.exe".to_owned());
        pol.file_rules.push(path_r);
        pol.scenarios[1]
            .product_signers
            .file_rules_ref
            .push("ID_ALLOW_PATH".to_owned());

        // PFN rule
        let mut pfn_r = FileRule::new("ID_ALLOW_PFN", FileRuleKind::Allow);
        pfn_r.package_family_name = Some("Contoso.App_*".to_owned());
        pfn_r.package_version = Some(VersionEx::new(1, 2, 0, 0));
        pol.file_rules.push(pfn_r);
        pol.scenarios[1]
            .product_signers
            .file_rules_ref
            .push("ID_ALLOW_PFN".to_owned());

        // Matching signed v2.1 app -> Allowed
        let signed_ok = SimulatedFile {
            path: "C:\\Program Files\\Vendor\\app.exe".to_owned(),
            signer_tbs_hashes: vec!["aa".repeat(32)],
            publisher_cn: Some("Vendor Inc".to_owned()),
            issuer_cn: Some("Vendor CA".to_owned()),
            eku_hex_values: vec!["010A2B06".to_owned()],
            original_filename: Some("app.exe".to_owned()),
            file_version: Some(VersionEx::new(2, 1, 0, 0)),
            ..SimulatedFile::default()
        };
        assert!(simulate_single_policy(&pol, &signed_ok).allowed);

        // Downgraded signed v1.5 app -> Blocked
        let signed_old = SimulatedFile {
            file_version: Some(VersionEx::new(1, 5, 0, 0)),
            ..signed_ok
        };
        assert!(!simulate_single_policy(&pol, &signed_old).allowed);

        // Path rule allowed when non-writable, blocked when user-writable
        let path_ok = SimulatedFile {
            path: "C:\\Windows\\System32\\tools\\helper.exe".to_owned(),
            user_writable_path: false,
            ..SimulatedFile::default()
        };
        assert!(simulate_single_policy(&pol, &path_ok).allowed);
        let path_writable = SimulatedFile {
            user_writable_path: true,
            ..path_ok
        };
        assert!(!simulate_single_policy(&pol, &path_writable).allowed);

        // PFN rule match
        let pfn_ok = SimulatedFile {
            path: "C:\\Program Files\\WindowsApps\\Contoso\\a.exe".to_owned(),
            package_family_name: Some("Contoso.App_8wekyb3d8bbwe".to_owned()),
            package_version: Some(VersionEx::new(1, 3, 0, 0)),
            ..SimulatedFile::default()
        };
        assert!(simulate_single_policy(&pol, &pfn_ok).allowed);

        // Managed installer origin claim on OS volume -> Allowed
        let mi_file = SimulatedFile {
            path: "C:\\Program Files\\Custom\\tool.exe".to_owned(),
            has_mi_origin_claim: true,
            on_os_volume: true,
            ..SimulatedFile::default()
        };
        assert!(simulate_single_policy(&pol, &mi_file).allowed);

        // Audit mode base yields AuditedWouldBlock
        let mut audit_pol = pol.clone();
        audit_pol.options.insert(RuleOption::EnabledAuditMode);
        let audit_plan = MultiPolicyPlan {
            strategy: PlanStrategy::SingleBase,
            target: crate::native::ci::translate::TargetProfile::win11_24h2(),
            units: vec![PolicyUnit {
                kind: PolicyUnitKind::Base,
                role: crate::native::ci::multi::PolicyUnitRole::AllowlistBase,
                name: "audit".to_owned(),
                policy: audit_pol,
                mode: Mode::Audit,
                signed: false,
                filename: "test.cip".to_owned(),
                requires_reboot: false,
                target_profile: crate::native::ci::translate::TargetProfile::win11_24h2(),
            }],
            slot_usage: crate::native::ci::multi::ActivePolicyBudget::compute(1, 0, 0, None),
            diagnostics: Vec::new(),
            requires_reboot: false,
        };
        let unk = SimulatedFile {
            path: "C:\\Temp\\x.exe".to_owned(),
            ..SimulatedFile::default()
        };
        assert_eq!(
            simulate_plan(&audit_plan, &unk).verdict,
            NativeVerdict::AuditedWouldBlock
        );
    }

    #[test]
    fn simulate_covers_empty_plan_no_umci_denied_signers_exceptions_and_reputation() {
        // Empty plan permits everything
        let empty_plan = MultiPolicyPlan {
            strategy: PlanStrategy::SingleBase,
            target: crate::native::ci::translate::TargetProfile::win11_24h2(),
            units: vec![],
            slot_usage: crate::native::ci::multi::ActivePolicyBudget::compute(0, 0, 0, None),
            diagnostics: vec![],
            requires_reboot: false,
        };
        assert_eq!(
            simulate_plan(&empty_plan, &SimulatedFile::default()).verdict,
            NativeVerdict::Allowed
        );

        // Policy without Option 0 permits user-mode files automatically
        let kernel_only = CiPolicy::new_base(deterministic_guid("sim-konly"), "Kernel Only");
        let user_f = SimulatedFile {
            path: "C:\\App\\u.exe".into(),
            is_kernel_mode: false,
            ..SimulatedFile::default()
        };
        assert!(simulate_single_policy(&kernel_only, &user_f).allowed);

        // Policy with DeniedSigner + ExceptAllowRule, AllowedSigner + ExceptDenyRule,
        // InternalName/FileDescription/ProductName/MaxVersion, and Reputation claim
        let mut pol = CiPolicy::new_base(deterministic_guid("sim-ex"), "Exceptions & Rep");
        pol.options.insert(RuleOption::EnabledUmci);
        pol.options
            .insert(RuleOption::EnabledReputationAuthorization);

        pol.signers.push(Signer {
            id: "ID_SIGNER_DENIED".into(),
            name: "Denied CA".into(),
            sign_time_after: None,
            cert_root: CertRoot::Wellknown(0x05),
            cert_ekus: vec![],
            cert_issuer: None,
            cert_publisher: Some("Denied Pub".into()),
            cert_oem_id: None,
            file_attrib_refs: vec![],
            comment: None,
            origin: Origin::Palisade,
            backref: None,
        });
        let mut ex_allow = FileRule::new("ID_ALLOW_EX", FileRuleKind::Allow);
        ex_allow.internal_name = Some("safe_internal".into());
        ex_allow.file_description = Some("Safe Tool".into());
        ex_allow.product_name = Some("Safe Suite".into());
        ex_allow.maximum_file_version = Some(VersionEx::new(3, 0, 0, 0));
        pol.file_rules.push(ex_allow);

        pol.scenarios[1]
            .product_signers
            .denied_signers
            .push(crate::native::ci::ir::DeniedSigner {
                signer_id: "ID_SIGNER_DENIED".into(),
                except_allow_rules: vec!["ID_ALLOW_EX".into()],
            });

        // Denied signer without matching ExceptAllowRule is blocked
        let blocked_by_signer = SimulatedFile {
            path: "C:\\App\\bad.exe".into(),
            wellknown_roots: vec![0x05],
            publisher_cn: Some("Denied Pub".into()),
            internal_name: Some("other".into()),
            ..SimulatedFile::default()
        };
        let eval_blocked = simulate_single_policy(&pol, &blocked_by_signer);
        assert!(!eval_blocked.allowed);
        assert_eq!(
            eval_blocked.matched_signer_id.as_deref(),
            Some("ID_SIGNER_DENIED")
        );

        // Denied signer WITH matching ExceptAllowRule + Reputation claim is allowed
        let exempted = SimulatedFile {
            path: "C:\\App\\good.exe".into(),
            wellknown_roots: vec![0x05],
            publisher_cn: Some("Denied Pub".into()),
            internal_name: Some("safe_internal".into()),
            file_description: Some("Safe Tool".into()),
            product_name: Some("Safe Suite".into()),
            file_version: Some(VersionEx::new(2, 5, 0, 0)),
            has_reputation_claim: true,
            on_os_volume: true,
            ..SimulatedFile::default()
        };
        assert!(simulate_single_policy(&pol, &exempted).allowed);

        // Wildcard `?` and trailing `*` edge cases
        assert!(wildcard_match_ci("a?c*.exe", "AbC123.EXE"));
        assert!(!wildcard_match_ci("a?c.exe", "abx.exe"));
        assert!(wildcard_match_ci("foo***", "FOO"));
    }

    #[test]
    fn allowed_signer_except_deny_rule_narrows_allow_and_never_exempts_global_deny() {
        let mut pol = CiPolicy::new_base(deterministic_guid("sim-except-deny"), "ExceptDeny");
        pol.options.insert(RuleOption::EnabledUmci);

        pol.signers.push(Signer {
            id: "ID_SIGNER_PUB".into(),
            name: "Vendor CA".into(),
            sign_time_after: None,
            cert_root: CertRoot::Tbs("AA".repeat(32)),
            cert_ekus: vec![],
            cert_issuer: None,
            cert_publisher: Some("Vendor Inc".into()),
            cert_oem_id: None,
            file_attrib_refs: vec![],
            comment: None,
            origin: Origin::Palisade,
            backref: None,
        });

        let mut deny_rule = FileRule::new("ID_DENY_BAD_TOOL", FileRuleKind::Deny);
        deny_rule.file_name = Some("badtool.exe".into());
        pol.file_rules.push(deny_rule);

        pol.scenarios[1]
            .product_signers
            .allowed_signers
            .push(AllowedSigner {
                signer_id: "ID_SIGNER_PUB".into(),
                except_deny_rules: vec!["ID_DENY_BAD_TOOL".into()],
            });

        let bad_signed = SimulatedFile {
            path: r"C:\Apps\badtool.exe".into(),
            signer_tbs_hashes: vec!["aa".repeat(32)],
            publisher_cn: Some("Vendor Inc".into()),
            original_filename: Some("badtool.exe".into()),
            ..SimulatedFile::default()
        };
        let good_signed = SimulatedFile {
            path: r"C:\Apps\goodtool.exe".into(),
            original_filename: Some("goodtool.exe".into()),
            ..bad_signed.clone()
        };

        // 1. ExceptDenyRule on AllowedSigner blocks badtool.exe while allowing goodtool.exe
        assert!(!simulate_single_policy(&pol, &bad_signed).allowed);
        assert!(simulate_single_policy(&pol, &good_signed).allowed);

        // 2. When ID_DENY_BAD_TOOL is ALSO a global FileRuleRef deny (even alongside an allow-all),
        //    AllowedSigner.except_deny_rules MUST NOT exempt it from check_explicit_deny!
        let mut allow_all = FileRule::new("ID_ALLOW_ALL", FileRuleKind::Allow);
        allow_all.file_name = Some("*".into());
        pol.file_rules.push(allow_all);
        pol.scenarios[1]
            .product_signers
            .file_rules_ref
            .extend(["ID_DENY_BAD_TOOL".into(), "ID_ALLOW_ALL".into()]);

        let eval = simulate_single_policy(&pol, &bad_signed);
        assert!(
            !eval.allowed,
            "global Deny must beat AllowedSigner ExceptDenyRule"
        );
        assert_eq!(eval.matched_rule_id.as_deref(), Some("ID_DENY_BAD_TOOL"));
    }
}
