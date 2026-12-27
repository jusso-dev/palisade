//! Upstream recommended block rules and vulnerable driver blocklist ingestion,
//! version tracking, diffing, tailoring overrides, and base merging (#87).
//!
//! Supports:
//! - parsing upstream OS code integrity XML blocklists via [`crate::native::ci::xml::parse_xml`],
//! - content SHA-256 and version/date tracking,
//! - verifying hash-rule to `FileRuleRef` completeness,
//! - per-item tailoring overrides with mandatory audit reason and bounded expiry (<= 365 days),
//! - standalone deny-base emission (preserving `ID_ALLOW_A_1`/`ID_ALLOW_A_2`) and
//!   merged allowlist-base emission (stripping allow-all rules first with zero loss of
//!   mandatory denies), and
//! - inbox vulnerable driver blocklist detection and loaded-driver reboot checks.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use palisade_core::codeintegrity::{RuleOption, VersionEx};
use palisade_core::{Guid, Mode};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

use crate::native::ci::ir::{
    CiPolicy, FileRule, FileRuleKind, Origin, PolicyFormat, PolicyType, SCENARIO_KERNEL,
    SCENARIO_USER,
};
use crate::native::ci::multi::{
    ensure_allow_all_for_blocklist_base, is_allow_all_rule, strip_allow_all_rules,
};
use crate::native::ci::xml::{merge_policies, parse_xml};
use crate::native::hex_encode_lower;
use crate::native::os_ids::OS_INBOX_DRIVER_BLOCKLIST_GUID;

/// Maximum allowed override lifetime in seconds (365 days, #87 / #124 / #125).
pub const MAX_OVERRIDE_LIFETIME_SECS: i64 = 365 * 86_400;

/// Kind of upstream or curated blocklist ruleset (#87).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BlocklistKind {
    /// OS vendor recommended user-mode application block rules (ISM-1544).
    UserModeRecommended,
    /// OS vendor vulnerable signed kernel driver blocklist (ISM-1659).
    VulnerableDriver,
    /// Palisade-maintained optional curated hardening blocklist.
    CuratedPalisade,
}

/// Display grouping for blocklist entries (#87).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BlocklistCategory {
    /// .NET and build tools (e.g. build engines, compiler hosts).
    DotNetAndBuildTools,
    /// Debugging tools.
    Debuggers,
    /// Linux subsystem helpers.
    LinuxSubsystem,
    /// Script and shell hosts.
    ScriptAndShellHosts,
    /// Version-capped libraries or utilities.
    VersionCappedLibraries,
    /// Script hashes.
    ScriptHashes,
    /// Shell automation library hashes.
    ShellAutomationHashes,
    /// Kernel-mode vulnerable drivers.
    VulnerableDrivers,
    /// Curated Palisade hardening entries.
    Curated,
    /// Other uncategorised entries.
    Other,
}

/// Rule matching mechanics of a blocklist entry (#87).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BlocklistMechanics {
    /// Cryptographic hash deny (Authenticode, page, or flat).
    Hash,
    /// File attribute deny (`FileName` / `OriginalFileName` / `InternalName`).
    FileAttribute,
    /// Version-capped attribute deny (`MaximumFileVersion`).
    VersionCappedAttribute,
    /// Signer-based deny (with optional `FileAttribRef`).
    SignerDeny,
}

/// One normalized entry extracted from a blocklist ruleset (#87).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlocklistEntry {
    /// Stable entry ID (the native `FileRule/@ID` or `Signer/@ID`).
    pub entry_id: String,
    /// Human-readable friendly name.
    pub friendly_name: String,
    /// Logical display category.
    pub category: BlocklistCategory,
    /// Rule matching mechanics.
    pub mechanics: BlocklistMechanics,
    /// Scenario value (`131` = kernel, `12` = user, `0` = global/unreferenced).
    pub scenario: u32,
    /// Optional matched file name / original file name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file_name: Option<String>,
    /// Optional maximum version cap (`MaximumFileVersion`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_version: Option<VersionEx>,
    /// Optional uppercase hex hash.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hash: Option<String>,
    /// Optional signer ID if this is a signer-based deny.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signer_id: Option<String>,
}

/// Parsed, versioned, and SHA-256-tracked blocklist ruleset (#87).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlocklistRuleset {
    /// Kind of blocklist.
    pub kind: BlocklistKind,
    /// Upstream version label (from XML `VersionEx` or explicit release label).
    pub upstream_version: String,
    /// Upstream publication date (RFC 3339 or YYYY-MM-DD).
    pub upstream_date: String,
    /// Lowercase SHA-256 hex digest of the raw source XML bytes.
    pub source_sha256: String,
    /// Extracted blocklist entries.
    pub entries: Vec<BlocklistEntry>,
    /// Parsed canonical [`CiPolicy`] IR preserving all rules, signers, and `FileAttribRef`s.
    pub source_policy: CiPolicy,
}

impl BlocklistRuleset {
    /// Returns the total number of active deny entries.
    #[must_use]
    pub fn entry_count(&self) -> usize {
        self.entries.len()
    }
}

/// Diff between two versions of a blocklist ruleset (#87).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlocklistDiff {
    /// Previous upstream version.
    pub old_version: String,
    /// New upstream version.
    pub new_version: String,
    /// Newly added entries.
    pub added: Vec<BlocklistEntry>,
    /// Removed entries.
    pub removed: Vec<BlocklistEntry>,
    /// Entries whose definition changed (same `entry_id`, different content).
    pub changed: Vec<(BlocklistEntry, BlocklistEntry)>,
}

/// Tailoring action for one blocklist entry (#87).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum TailoringAction {
    /// Explicitly keep the blocklist entry active.
    Keep,
    /// Allow the entry only on a narrow named scope (for example developer workstations).
    AllowOnScope {
        /// Target scope identifier (must be non-empty; tenant-wide is forbidden).
        scope: String,
    },
    /// Disable the specific entry (requires audit justification and expiry).
    Disable,
}

/// Mandatory-audited tailoring override for a specific blocklist entry (#87, #125).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TailoringOverride {
    /// Specific blocklist `entry_id` to tailor (never a whole pack).
    pub entry_id: String,
    /// Tailoring action.
    pub action: TailoringAction,
    /// Mandatory non-empty business/security justification.
    pub reason: String,
    /// Owner responsible for reviewing the exception.
    pub owner: String,
    /// Approver identity (mandatory for `AllowOnScope` / `Disable`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approved_by: Option<String>,
    /// Creation timestamp (Unix seconds).
    pub created_at_unix: i64,
    /// Mandatory expiry timestamp (Unix seconds, <= 365 days from creation).
    pub expires_at_unix: i64,
    /// Optional change/incident ticket reference.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ticket_ref: Option<String>,
}

/// Outcome of applying tailoring overrides to a blocklist ruleset (#87).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TailoringReport {
    /// Entry IDs actively removed/scoped by valid non-expired overrides.
    pub applied_overrides: Vec<String>,
    /// Entry IDs whose overrides had expired and were therefore kept blocked.
    pub expired_overrides: Vec<String>,
    /// Remaining active deny entry count after tailoring.
    pub remaining_deny_entries: usize,
}

/// Error returned during blocklist ingestion, tailoring, or merging (#87).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BlocklistError {
    /// Source XML failed to parse.
    XmlParse(String),
    /// Referenced deny hash rule count did not match `FileRuleRef` count (possible truncation).
    IntegrityMismatch {
        /// Number of Deny rules in `<FileRules>`.
        deny_rules: usize,
        /// Number of Deny rules actually referenced in `<SigningScenarios>`.
        referenced_denies: usize,
    },
    /// Invalid tailoring override (empty reason, missing owner/approver, bad expiry, or unknown scope).
    InvalidOverride {
        /// Offending entry ID.
        entry_id: String,
        /// Reason for rejection.
        reason: String,
    },
    /// Merging tailored blocklist into a base policy failed.
    MergeFailed(String),
}

impl fmt::Display for BlocklistError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::XmlParse(msg) => write!(f, "failed to parse blocklist XML: {msg}"),
            Self::IntegrityMismatch {
                deny_rules,
                referenced_denies,
            } => write!(
                f,
                "blocklist XML integrity mismatch: {deny_rules} Deny FileRule(s) declared, but {referenced_denies} referenced in SigningScenarios"
            ),
            Self::InvalidOverride { entry_id, reason } => {
                write!(f, "invalid tailoring override for `{entry_id}`: {reason}")
            }
            Self::MergeFailed(msg) => {
                write!(f, "failed to merge blocklist into base policy: {msg}")
            }
        }
    }
}

impl std::error::Error for BlocklistError {}

/// Parses and validates an upstream recommended block rules or vulnerable driver
/// blocklist XML document (#87).
pub fn ingest_blocklist_xml(
    xml: &[u8],
    kind: BlocklistKind,
    upstream_version: impl Into<String>,
    upstream_date: impl Into<String>,
) -> Result<BlocklistRuleset, BlocklistError> {
    let source_sha256 = hex_encode_lower(&Sha256::digest(xml));
    let mut policy = parse_xml(xml).map_err(|e| BlocklistError::XmlParse(e.to_string()))?;

    // Tag all rules and signers as ImportedBlocklist
    policy.origin = Origin::ImportedBlocklist;
    for r in &mut policy.file_rules {
        r.origin = Origin::ImportedBlocklist;
    }
    for s in &mut policy.signers {
        s.origin = Origin::ImportedBlocklist;
    }

    // Build map from FileRule ID -> scenario value
    let mut rule_scenario: BTreeMap<String, u32> = BTreeMap::new();
    for sc in &policy.scenarios {
        for rid in &sc.product_signers.file_rules_ref {
            rule_scenario.entry(rid.clone()).or_insert(sc.value);
        }
    }

    // Integrity check: every Deny FileRule must be referenced in a SigningScenario
    let deny_rules: Vec<&FileRule> = policy
        .file_rules
        .iter()
        .filter(|r| r.kind == FileRuleKind::Deny)
        .collect();
    let referenced_denies = deny_rules
        .iter()
        .filter(|r| rule_scenario.contains_key(&r.id))
        .count();
    if deny_rules.len() != referenced_denies {
        return Err(BlocklistError::IntegrityMismatch {
            deny_rules: deny_rules.len(),
            referenced_denies,
        });
    }

    let mut entries = Vec::with_capacity(deny_rules.len());
    for rule in deny_rules {
        let scenario = rule_scenario.get(&rule.id).copied().unwrap_or(0);
        let mechanics = if rule.hash.is_some() {
            BlocklistMechanics::Hash
        } else if rule.maximum_file_version.is_some() {
            BlocklistMechanics::VersionCappedAttribute
        } else {
            BlocklistMechanics::FileAttribute
        };
        let category = classify_entry(kind, scenario, rule, mechanics);
        entries.push(BlocklistEntry {
            entry_id: rule.id.clone(),
            friendly_name: rule
                .friendly_name
                .clone()
                .or_else(|| rule.file_name.clone())
                .unwrap_or_else(|| rule.id.clone()),
            category,
            mechanics,
            scenario,
            file_name: rule.file_name.clone(),
            max_version: rule.maximum_file_version,
            hash: rule.hash.clone(),
            signer_id: None,
        });
    }

    // Also record signer-based denies
    for sc in &policy.scenarios {
        for ds in &sc.product_signers.denied_signers {
            let signer_name = policy
                .signers
                .iter()
                .find(|s| s.id == ds.signer_id)
                .map(|s| s.name.clone())
                .unwrap_or_else(|| ds.signer_id.clone());
            let category = match kind {
                BlocklistKind::VulnerableDriver => BlocklistCategory::VulnerableDrivers,
                BlocklistKind::CuratedPalisade => BlocklistCategory::Curated,
                BlocklistKind::UserModeRecommended => BlocklistCategory::Other,
            };
            entries.push(BlocklistEntry {
                entry_id: ds.signer_id.clone(),
                friendly_name: signer_name,
                category,
                mechanics: BlocklistMechanics::SignerDeny,
                scenario: sc.value,
                file_name: None,
                max_version: None,
                hash: None,
                signer_id: Some(ds.signer_id.clone()),
            });
        }
    }

    let version_str = upstream_version.into();
    let effective_version = if version_str.trim().is_empty() {
        policy.version.to_string()
    } else {
        version_str
    };

    Ok(BlocklistRuleset {
        kind,
        upstream_version: effective_version,
        upstream_date: upstream_date.into(),
        source_sha256,
        entries,
        source_policy: policy,
    })
}

/// Computes the entry-level diff between two [`BlocklistRuleset`] versions (#87).
#[must_use]
pub fn diff_blocklists(old: &BlocklistRuleset, new: &BlocklistRuleset) -> BlocklistDiff {
    let old_map: BTreeMap<&str, &BlocklistEntry> = old
        .entries
        .iter()
        .map(|e| (e.entry_id.as_str(), e))
        .collect();
    let new_map: BTreeMap<&str, &BlocklistEntry> = new
        .entries
        .iter()
        .map(|e| (e.entry_id.as_str(), e))
        .collect();

    let mut added = Vec::new();
    let mut removed = Vec::new();
    let mut changed = Vec::new();

    for (id, entry) in &new_map {
        match old_map.get(id) {
            None => added.push((*entry).clone()),
            Some(prev) if *prev != *entry => changed.push(((*prev).clone(), (*entry).clone())),
            _ => {}
        }
    }
    for (id, entry) in &old_map {
        if !new_map.contains_key(id) {
            removed.push((*entry).clone());
        }
    }

    BlocklistDiff {
        old_version: old.upstream_version.clone(),
        new_version: new.upstream_version.clone(),
        added,
        removed,
        changed,
    }
}

/// Validates and applies tailoring overrides to `ruleset` at `now_unix` without a
/// target scope (so [`TailoringAction::AllowOnScope`] overrides fail closed and
/// remain blocked), returning the tailored [`CiPolicy`] and an audit
/// [`TailoringReport`] (#87).
///
/// Use [`apply_tailoring_for_scope`] when generating a policy for a specific named scope.
pub fn apply_tailoring(
    ruleset: &BlocklistRuleset,
    overrides: &[TailoringOverride],
    now_unix: i64,
) -> Result<(CiPolicy, TailoringReport), BlocklistError> {
    apply_tailoring_for_scope(ruleset, overrides, None, now_unix)
}

/// Validates and applies tailoring overrides to `ruleset` at `now_unix` for an
/// optional `target_scope`, returning the tailored [`CiPolicy`] and an audit
/// [`TailoringReport`] (#87).
///
/// Overrides that relax a block (`Disable` or `AllowOnScope`) require:
/// - non-empty audit `reason`,
/// - non-empty `owner`,
/// - non-empty `approved_by`,
/// - valid expiry (`expires_at_unix > created_at_unix` and lifetime <= 365 days), and
/// - for `AllowOnScope`, a non-empty non-tenant-wide scope name.
///
/// Fail-closed guarantees:
/// - Expired overrides are ignored (the block remains active) and recorded in
///   [`TailoringReport::expired_overrides`].
/// - [`TailoringAction::AllowOnScope`] overrides apply ONLY when `target_scope` is
///   `Some(s)` matching `scope` (trimmed ASCII case-insensitively); otherwise they
///   fail closed and the mandatory deny remains active.
/// - Removals are strictly restricted to actual [`FileRuleKind::Deny`] rules and
///   scenario `denied_signers` (never stripping Allow/FileAttrib rules or refs).
pub fn apply_tailoring_for_scope(
    ruleset: &BlocklistRuleset,
    overrides: &[TailoringOverride],
    target_scope: Option<&str>,
    now_unix: i64,
) -> Result<(CiPolicy, TailoringReport), BlocklistError> {
    let mut candidate_ids: Vec<String> = Vec::new();
    let mut candidate_set: BTreeSet<String> = BTreeSet::new();
    let mut report = TailoringReport::default();

    for ov in overrides {
        validate_override(ov)?;
        match &ov.action {
            TailoringAction::Keep => continue,
            TailoringAction::AllowOnScope { scope } => {
                if ov.expires_at_unix <= now_unix {
                    report.expired_overrides.push(ov.entry_id.clone());
                    continue;
                }
                let scope_matches = target_scope.is_some_and(|ts| {
                    let t = ts.trim();
                    !t.is_empty() && t.eq_ignore_ascii_case(scope.trim())
                });
                if !scope_matches {
                    continue;
                }
            }
            TailoringAction::Disable => {
                if ov.expires_at_unix <= now_unix {
                    report.expired_overrides.push(ov.entry_id.clone());
                    continue;
                }
            }
        }
        if candidate_set.insert(ov.entry_id.clone()) {
            candidate_ids.push(ov.entry_id.clone());
        }
    }

    let mut tailored = ruleset.source_policy.clone();
    if !candidate_set.is_empty() {
        let actual_deny_rule_ids: BTreeSet<String> = tailored
            .file_rules
            .iter()
            .filter(|r| r.kind == FileRuleKind::Deny && candidate_set.contains(&r.id))
            .map(|r| r.id.clone())
            .collect();
        let actual_denied_signer_ids: BTreeSet<String> = tailored
            .scenarios
            .iter()
            .flat_map(|sc| sc.product_signers.denied_signers.iter())
            .filter(|ds| candidate_set.contains(&ds.signer_id))
            .map(|ds| ds.signer_id.clone())
            .collect();

        if !actual_deny_rule_ids.is_empty() {
            tailored.file_rules.retain(|r| {
                !(r.kind == FileRuleKind::Deny && actual_deny_rule_ids.contains(&r.id))
            });
            for sc in &mut tailored.scenarios {
                sc.product_signers
                    .file_rules_ref
                    .retain(|rid| !actual_deny_rule_ids.contains(rid));
            }
        }
        if !actual_denied_signer_ids.is_empty() {
            for sc in &mut tailored.scenarios {
                sc.product_signers
                    .denied_signers
                    .retain(|ds| !actual_denied_signer_ids.contains(&ds.signer_id));
            }
        }
        for id in candidate_ids {
            if actual_deny_rule_ids.contains(&id) || actual_denied_signer_ids.contains(&id) {
                report.applied_overrides.push(id);
            }
        }
    }

    let remaining_file_denies = tailored
        .file_rules
        .iter()
        .filter(|r| r.kind == FileRuleKind::Deny)
        .count();
    let remaining_signer_denies: usize = tailored
        .scenarios
        .iter()
        .map(|s| s.product_signers.denied_signers.len())
        .sum();
    report.remaining_deny_entries = remaining_file_denies.saturating_add(remaining_signer_denies);

    Ok((tailored, report))
}

/// Builds a standalone deny-base [`CiPolicy`] (Native Mode A, #87) with
/// `ID_ALLOW_A_1` / `ID_ALLOW_A_2` allow-all rules intact so it intersects
/// cleanly with allowlist bases.
///
/// [`TailoringAction::AllowOnScope`] overrides fail closed (remain blocked); use
/// [`build_standalone_deny_base_for_scope`] when building for a specific named scope.
pub fn build_standalone_deny_base(
    ruleset: &BlocklistRuleset,
    overrides: &[TailoringOverride],
    policy_id: Guid,
    mode: Mode,
    now_unix: i64,
) -> Result<(CiPolicy, TailoringReport), BlocklistError> {
    build_standalone_deny_base_for_scope(ruleset, overrides, None, policy_id, mode, now_unix)
}

/// Builds a standalone deny-base [`CiPolicy`] for an optional `target_scope` (#87).
pub fn build_standalone_deny_base_for_scope(
    ruleset: &BlocklistRuleset,
    overrides: &[TailoringOverride],
    target_scope: Option<&str>,
    policy_id: Guid,
    mode: Mode,
    now_unix: i64,
) -> Result<(CiPolicy, TailoringReport), BlocklistError> {
    let (mut pol, report) = apply_tailoring_for_scope(ruleset, overrides, target_scope, now_unix)?;
    pol.policy_type = PolicyType::Base;
    pol.format = PolicyFormat::Multiple;
    pol.policy_id = policy_id;
    pol.base_policy_id = policy_id;
    pol.options.insert(RuleOption::EnabledUmci);
    pol.options.insert(RuleOption::EnabledUpdatePolicyNoReboot);
    pol.options.insert(RuleOption::EnabledUnsignedPolicy);
    match mode {
        Mode::Enforce => {
            pol.options.remove(&RuleOption::EnabledAuditMode);
        }
        _ => {
            pol.options.insert(RuleOption::EnabledAuditMode);
        }
    }
    ensure_allow_all_for_blocklist_base(&mut pol);
    pol.set_policy_info(&pol.friendly_name.clone(), &policy_id.to_braced_upper());
    Ok((pol, report))
}

/// Merges a tailored blocklist into an existing allowlist `base_policy`
/// (Native Mode B, #87), stripping allow-all (`FileName="*"`) rules from the
/// blocklist first and guaranteeing zero loss of mandatory non-overridden denies.
///
/// [`TailoringAction::AllowOnScope`] overrides fail closed (remain blocked); use
/// [`merge_into_allowlist_base_for_scope`] when building for a specific named scope.
pub fn merge_into_allowlist_base(
    base_policy: &mut CiPolicy,
    ruleset: &BlocklistRuleset,
    overrides: &[TailoringOverride],
    now_unix: i64,
) -> Result<TailoringReport, BlocklistError> {
    merge_into_allowlist_base_for_scope(base_policy, ruleset, overrides, None, now_unix)
}

/// Merges a tailored blocklist for an optional `target_scope` into `base_policy` (#87),
/// verifying that every surviving blocklist deny rule and denied signer is present in
/// the merged policy.
pub fn merge_into_allowlist_base_for_scope(
    base_policy: &mut CiPolicy,
    ruleset: &BlocklistRuleset,
    overrides: &[TailoringOverride],
    target_scope: Option<&str>,
    now_unix: i64,
) -> Result<TailoringReport, BlocklistError> {
    let (mut tailored, report) =
        apply_tailoring_for_scope(ruleset, overrides, target_scope, now_unix)?;
    strip_allow_all_rules(&mut tailored);

    let merged = merge_policies(&[base_policy.clone(), tailored.clone()])
        .map_err(|e| BlocklistError::MergeFailed(e.to_string()))?;

    verify_surviving_denies_present(&tailored, &merged)?;
    *base_policy = merged;
    Ok(report)
}

/// Detects whether the OS inbox vulnerable driver blocklist
/// (`{D2BDA982-CCF6-4344-AC5B-0B44427B6816}`) is present among `active_guids` (#87).
#[must_use]
pub fn detect_inbox_driver_blocklist(active_guids: &[Guid]) -> bool {
    let canonical = OS_INBOX_DRIVER_BLOCKLIST_GUID
        .trim_start_matches('{')
        .trim_end_matches('}')
        .to_ascii_lowercase();
    let Ok(inbox) = canonical.parse::<Guid>() else {
        return false;
    };
    active_guids.contains(&inbox)
}

/// Checks currently loaded kernel driver SHA-256 hashes against `ruleset`,
/// returning those that are newly blocked and require a reboot to unload (#87).
#[must_use]
pub fn check_loaded_drivers_against_blocklist(
    ruleset: &BlocklistRuleset,
    loaded_driver_hashes: &[String],
) -> Vec<String> {
    let blocked_hashes: BTreeSet<String> = ruleset
        .entries
        .iter()
        .filter(|e| {
            e.scenario == SCENARIO_KERNEL || ruleset.kind == BlocklistKind::VulnerableDriver
        })
        .filter_map(|e| e.hash.as_ref().map(|h| h.to_ascii_uppercase()))
        .collect();
    loaded_driver_hashes
        .iter()
        .filter(|h| blocked_hashes.contains(&h.to_ascii_uppercase()))
        .cloned()
        .collect()
}

fn verify_surviving_denies_present(
    tailored: &CiPolicy,
    merged: &CiPolicy,
) -> Result<(), BlocklistError> {
    // 1. Every surviving Deny FileRule in `tailored` (along with each scenario referencing it)
    //    must survive semantically in `merged` and be referenced in the same scenario.
    for sc in &tailored.scenarios {
        let merged_sc = merged.scenarios.iter().find(|s| s.value == sc.value);
        for rid in &sc.product_signers.file_rules_ref {
            let Some(req_rule) = tailored
                .file_rules
                .iter()
                .find(|r| r.id == *rid && r.kind == FileRuleKind::Deny)
            else {
                continue;
            };
            let present = merged_sc.is_some_and(|msc| {
                msc.product_signers.file_rules_ref.iter().any(|mrid| {
                    merged.file_rules.iter().any(|mr| {
                        mr.id == *mrid
                            && mr.kind == FileRuleKind::Deny
                            && mr.semantically_eq(req_rule)
                    })
                })
            });
            if !present {
                return Err(BlocklistError::MergeFailed(format!(
                    "surviving blocklist deny rule `{}` missing from scenario {} after merge",
                    req_rule.id, sc.value
                )));
            }
        }
        // 2. Every surviving DeniedSigner in `tailored` must survive in `merged` under the same scenario.
        for ds in &sc.product_signers.denied_signers {
            let Some(req_signer) = tailored.signers.iter().find(|s| s.id == ds.signer_id) else {
                continue;
            };
            let present = merged_sc.is_some_and(|msc| {
                msc.product_signers.denied_signers.iter().any(|mds| {
                    merged
                        .signers
                        .iter()
                        .any(|ms| ms.id == mds.signer_id && ms.same_identity(req_signer))
                })
            });
            if !present {
                return Err(BlocklistError::MergeFailed(format!(
                    "surviving blocklist denied signer `{}` missing from scenario {} after merge",
                    ds.signer_id, sc.value
                )));
            }
        }
    }
    Ok(())
}

fn validate_override(ov: &TailoringOverride) -> Result<(), BlocklistError> {
    if ov.entry_id.trim().is_empty() || ov.entry_id.trim() == "*" {
        return Err(BlocklistError::InvalidOverride {
            entry_id: ov.entry_id.clone(),
            reason: "override must name a specific blocklist entry_id, never empty or wildcard"
                .to_owned(),
        });
    }
    if ov.reason.trim().is_empty() {
        return Err(BlocklistError::InvalidOverride {
            entry_id: ov.entry_id.clone(),
            reason: "mandatory audit justification `reason` must not be empty".to_owned(),
        });
    }
    if ov.owner.trim().is_empty() {
        return Err(BlocklistError::InvalidOverride {
            entry_id: ov.entry_id.clone(),
            reason: "override `owner` must not be empty".to_owned(),
        });
    }
    if !matches!(ov.action, TailoringAction::Keep) {
        if ov
            .approved_by
            .as_deref()
            .is_none_or(|a| a.trim().is_empty())
        {
            return Err(BlocklistError::InvalidOverride {
                entry_id: ov.entry_id.clone(),
                reason: "relaxing a blocklist entry requires an `approved_by` approver".to_owned(),
            });
        }
        let lifetime = ov.expires_at_unix.saturating_sub(ov.created_at_unix);
        if lifetime <= 0 || lifetime > MAX_OVERRIDE_LIFETIME_SECS {
            return Err(BlocklistError::InvalidOverride {
                entry_id: ov.entry_id.clone(),
                reason: "override expiry must be positive and at most 365 days from creation"
                    .to_owned(),
            });
        }
        if let TailoringAction::AllowOnScope { scope } = &ov.action {
            let s = scope.trim();
            if s.is_empty()
                || s.eq_ignore_ascii_case("tenant")
                || s.eq_ignore_ascii_case("all")
                || s == "*"
            {
                return Err(BlocklistError::InvalidOverride {
                    entry_id: ov.entry_id.clone(),
                    reason: "AllowOnScope cannot be empty or tenant-wide".to_owned(),
                });
            }
        }
    }
    Ok(())
}

fn classify_entry(
    kind: BlocklistKind,
    scenario: u32,
    rule: &FileRule,
    mechanics: BlocklistMechanics,
) -> BlocklistCategory {
    if kind == BlocklistKind::VulnerableDriver || scenario == SCENARIO_KERNEL {
        return BlocklistCategory::VulnerableDrivers;
    }
    if kind == BlocklistKind::CuratedPalisade {
        return BlocklistCategory::Curated;
    }
    if mechanics == BlocklistMechanics::VersionCappedAttribute {
        return BlocklistCategory::VersionCappedLibraries;
    }
    let name = rule
        .file_name
        .as_deref()
        .or(rule.friendly_name.as_deref())
        .unwrap_or("")
        .to_ascii_lowercase();
    if name.contains("msbuild")
        || name.contains("dotnet")
        || name.contains("csc")
        || name.contains("installutil")
    {
        BlocklistCategory::DotNetAndBuildTools
    } else if name.contains("cdb") || name.contains("windbg") || name.contains("kd.exe") {
        BlocklistCategory::Debuggers
    } else if name.contains("wsl") || name.contains("bash") {
        BlocklistCategory::LinuxSubsystem
    } else if name.contains("mshta")
        || name.contains("wscript")
        || name.contains("cscript")
        || name.contains("wmic")
    {
        BlocklistCategory::ScriptAndShellHosts
    } else if mechanics == BlocklistMechanics::Hash && scenario == SCENARIO_USER {
        if name.contains("script") || name.contains(".ps1") || name.contains(".vbs") {
            BlocklistCategory::ScriptHashes
        } else if name.contains("automation") || name.contains("system.management") {
            BlocklistCategory::ShellAutomationHashes
        } else {
            BlocklistCategory::Other
        }
    } else {
        BlocklistCategory::Other
    }
}

/// Ensures an allowlist base does not accidentally retain allow-all rules.
#[must_use]
pub fn has_allow_all_leftover(policy: &CiPolicy) -> bool {
    policy.file_rules.iter().any(is_allow_all_rule)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::native::ci::ir::deterministic_guid;
    use crate::native::ci::xml::{XmlEmitOptions, emit_xml};

    fn synthetic_blocklist_xml(extra_hash: Option<&str>) -> Vec<u8> {
        let mut pol =
            CiPolicy::new_base(deterministic_guid("upstream-bl"), "Recommended Block Rules");
        pol.version = VersionEx::new(10, 0, 2026, 1);
        ensure_allow_all_for_blocklist_base(&mut pol);

        let mut r1 = FileRule::new("ID_DENY_D_MSBUILD", FileRuleKind::Deny);
        r1.friendly_name = Some("Block MSBuild".to_owned());
        r1.file_name = Some("MSBuild.exe".to_owned());

        let mut r2 = FileRule::new("ID_DENY_D_WSCRIPT_CAP", FileRuleKind::Deny);
        r2.friendly_name = Some("Block old wscript".to_owned());
        r2.file_name = Some("wscript.exe".to_owned());
        r2.maximum_file_version = Some(VersionEx::new(5, 8, 9999, 0));

        let mut r3 = FileRule::new("ID_DENY_D_HASH1", FileRuleKind::Deny);
        r3.friendly_name = Some("Block script hash".to_owned());
        r3.hash = Some("AA".repeat(32));

        let mut r4 = FileRule::new("ID_DENY_D_DRV1", FileRuleKind::Deny);
        r4.friendly_name = Some("Block vulnerable driver".to_owned());
        r4.hash = Some("BB".repeat(32));

        pol.file_rules.extend([r1, r2, r3, r4]);
        pol.scenarios[1].product_signers.file_rules_ref.extend([
            "ID_DENY_D_MSBUILD".to_owned(),
            "ID_DENY_D_WSCRIPT_CAP".to_owned(),
            "ID_DENY_D_HASH1".to_owned(),
        ]);
        pol.scenarios[0]
            .product_signers
            .file_rules_ref
            .push("ID_DENY_D_DRV1".to_owned());

        if let Some(h) = extra_hash {
            let mut r5 = FileRule::new("ID_DENY_D_EXTRA", FileRuleKind::Deny);
            r5.friendly_name = Some("Block extra debugger cdb.exe".to_owned());
            r5.hash = Some(h.to_owned());
            pol.file_rules.push(r5);
            pol.scenarios[1]
                .product_signers
                .file_rules_ref
                .push("ID_DENY_D_EXTRA".to_owned());
        }

        emit_xml(&pol, &XmlEmitOptions::default()).unwrap()
    }

    #[test]
    fn ingest_diff_tailor_and_deploy_modes() {
        let xml_v1 = synthetic_blocklist_xml(None);
        let rs_v1 = ingest_blocklist_xml(
            &xml_v1,
            BlocklistKind::UserModeRecommended,
            "2026.1",
            "2026-12-01",
        )
        .unwrap();
        assert_eq!(rs_v1.entry_count(), 4);
        assert_eq!(rs_v1.source_sha256.len(), 64);
        assert!(
            rs_v1
                .entries
                .iter()
                .any(|e| e.category == BlocklistCategory::DotNetAndBuildTools)
        );
        assert!(
            rs_v1
                .entries
                .iter()
                .any(|e| e.mechanics == BlocklistMechanics::VersionCappedAttribute)
        );

        let xml_v2 = synthetic_blocklist_xml(Some(&"CC".repeat(32)));
        let rs_v2 = ingest_blocklist_xml(
            &xml_v2,
            BlocklistKind::UserModeRecommended,
            "2026.2",
            "2026-12-06",
        )
        .unwrap();
        let diff = diff_blocklists(&rs_v1, &rs_v2);
        assert_eq!(diff.added.len(), 1);
        assert!(diff.removed.is_empty());

        // Tailoring with one valid override and one expired override
        let now = 1_700_000_000_i64;
        let overrides = vec![
            TailoringOverride {
                entry_id: "ID_DENY_D_MSBUILD".to_owned(),
                action: TailoringAction::AllowOnScope {
                    scope: "dev-workstations".to_owned(),
                },
                reason: "Required for developer CI builds".to_owned(),
                owner: "eng-lead".to_owned(),
                approved_by: Some("sec-lead".to_owned()),
                created_at_unix: now - 100,
                expires_at_unix: now + 86_400 * 30,
                ticket_ref: Some("SEC-42".to_owned()),
            },
            TailoringOverride {
                entry_id: "ID_DENY_D_HASH1".to_owned(),
                action: TailoringAction::Disable,
                reason: "Temporary test".to_owned(),
                owner: "eng-lead".to_owned(),
                approved_by: Some("sec-lead".to_owned()),
                created_at_unix: now - 10_000,
                expires_at_unix: now - 1, // expired!
                ticket_ref: None,
            },
        ];

        // Without matching target_scope, AllowOnScope FAILS CLOSED (keeps ID_DENY_D_MSBUILD blocked!)
        let (unscoped, unscoped_report) = build_standalone_deny_base(
            &rs_v1,
            &overrides,
            deterministic_guid("bl-unscoped"),
            Mode::Enforce,
            now,
        )
        .unwrap();
        assert!(unscoped_report.applied_overrides.is_empty());
        assert_eq!(unscoped_report.expired_overrides, vec!["ID_DENY_D_HASH1"]);
        assert_eq!(unscoped_report.remaining_deny_entries, 4);
        assert!(has_allow_all_leftover(&unscoped));

        // Non-matching target_scope also FAILS CLOSED
        let (_, other_scope_report) = build_standalone_deny_base_for_scope(
            &rs_v1,
            &overrides,
            Some("prod-servers"),
            deterministic_guid("bl-other-scope"),
            Mode::Enforce,
            now,
        )
        .unwrap();
        assert!(other_scope_report.applied_overrides.is_empty());
        assert_eq!(other_scope_report.remaining_deny_entries, 4);

        // Mode A: standalone deny base with matching target_scope applies AllowOnScope and keeps allow-all rules
        let (standalone, report) = build_standalone_deny_base_for_scope(
            &rs_v1,
            &overrides,
            Some("dev-workstations"),
            deterministic_guid("bl-standalone"),
            Mode::Enforce,
            now,
        )
        .unwrap();
        assert_eq!(report.applied_overrides, vec!["ID_DENY_D_MSBUILD"]);
        assert_eq!(report.expired_overrides, vec!["ID_DENY_D_HASH1"]);
        assert_eq!(report.remaining_deny_entries, 3);
        assert!(has_allow_all_leftover(&standalone));

        // Mode B: merge into allowlist base with matching scope strips allow-all and keeps all surviving denies
        let mut base = CiPolicy::new_base(deterministic_guid("org-allowlist"), "Org Allowlist");
        let merge_report = merge_into_allowlist_base_for_scope(
            &mut base,
            &rs_v1,
            &overrides,
            Some("dev-workstations"),
            now,
        )
        .unwrap();
        assert_eq!(merge_report.remaining_deny_entries, 3);
        assert!(!has_allow_all_leftover(&base));
        assert_eq!(
            base.file_rules
                .iter()
                .filter(|r| r.kind == FileRuleKind::Deny)
                .count(),
            3
        );

        // Unscoped merge_into_allowlist_base fails closed on AllowOnScope (keeps all 4 denies)
        let mut unscoped_base =
            CiPolicy::new_base(deterministic_guid("org-allowlist-2"), "Org Allowlist 2");
        let unscoped_merge =
            merge_into_allowlist_base(&mut unscoped_base, &rs_v1, &overrides, now).unwrap();
        assert_eq!(unscoped_merge.remaining_deny_entries, 4);
        assert_eq!(
            unscoped_base
                .file_rules
                .iter()
                .filter(|r| r.kind == FileRuleKind::Deny)
                .count(),
            4
        );
    }

    #[test]
    fn rejects_invalid_overrides_and_unreferenced_denies() {
        let xml = synthetic_blocklist_xml(None);
        let rs =
            ingest_blocklist_xml(&xml, BlocklistKind::VulnerableDriver, "", "2026-12-01").unwrap();
        let now = 1_700_000_000_i64;

        // Empty reason
        let bad_reason = TailoringOverride {
            entry_id: "ID_DENY_D_DRV1".to_owned(),
            action: TailoringAction::Disable,
            reason: "   ".to_owned(),
            owner: "ops".to_owned(),
            approved_by: Some("sec".to_owned()),
            created_at_unix: now,
            expires_at_unix: now + 3600,
            ticket_ref: None,
        };
        assert!(apply_tailoring(&rs, &[bad_reason], now).is_err());

        // Expiry > 365 days
        let too_long = TailoringOverride {
            entry_id: "ID_DENY_D_DRV1".to_owned(),
            action: TailoringAction::Disable,
            reason: "Long".to_owned(),
            owner: "ops".to_owned(),
            approved_by: Some("sec".to_owned()),
            created_at_unix: now,
            expires_at_unix: now + MAX_OVERRIDE_LIFETIME_SECS + 1,
            ticket_ref: None,
        };
        assert!(apply_tailoring(&rs, &[too_long], now).is_err());

        // Tenant-wide AllowOnScope rejected
        let tenant_wide = TailoringOverride {
            entry_id: "ID_DENY_D_DRV1".to_owned(),
            action: TailoringAction::AllowOnScope {
                scope: "tenant".to_owned(),
            },
            reason: "Too broad".to_owned(),
            owner: "ops".to_owned(),
            approved_by: Some("sec".to_owned()),
            created_at_unix: now,
            expires_at_unix: now + 3600,
            ticket_ref: None,
        };
        assert!(apply_tailoring(&rs, &[tenant_wide], now).is_err());

        // Inbox driver blocklist detection & loaded driver check
        let inbox_guid: Guid = OS_INBOX_DRIVER_BLOCKLIST_GUID
            .trim_start_matches('{')
            .trim_end_matches('}')
            .to_ascii_lowercase()
            .parse()
            .unwrap();
        assert!(detect_inbox_driver_blocklist(&[inbox_guid]));
        assert!(!detect_inbox_driver_blocklist(&[deterministic_guid(
            "other"
        )]));

        let pending =
            check_loaded_drivers_against_blocklist(&rs, &["bb".repeat(32), "00".repeat(32)]);
        assert_eq!(pending, vec!["bb".repeat(32)]);
    }

    #[test]
    fn blocklist_covers_categories_signer_denies_diff_changes_and_errors() {
        for err in [
            BlocklistError::XmlParse("bad".into()),
            BlocklistError::IntegrityMismatch {
                deny_rules: 2,
                referenced_denies: 1,
            },
            BlocklistError::InvalidOverride {
                entry_id: "ID_1".into(),
                reason: "empty".into(),
            },
            BlocklistError::MergeFailed("merge".into()),
        ] {
            assert!(!err.to_string().is_empty());
        }

        let mut unref = CiPolicy::new_base(deterministic_guid("unref-bl"), "Unref");
        let mut r = FileRule::new("ID_DENY_D_ORPHAN", FileRuleKind::Deny);
        r.hash = Some("11".repeat(32));
        unref.file_rules.push(r);
        let xml_unref = emit_xml(&unref, &XmlEmitOptions::default()).unwrap();
        assert!(matches!(
            ingest_blocklist_xml(
                &xml_unref,
                BlocklistKind::UserModeRecommended,
                "1",
                "2026-01-01"
            ),
            Err(BlocklistError::IntegrityMismatch { .. })
        ));
        assert!(matches!(
            ingest_blocklist_xml(b"<not-valid", BlocklistKind::UserModeRecommended, "1", "d"),
            Err(BlocklistError::XmlParse(_))
        ));

        let mut pol = CiPolicy::new_base(deterministic_guid("cats-bl"), "Categories");
        ensure_allow_all_for_blocklist_base(&mut pol);
        for (id, fname, hash) in [
            ("ID_DENY_DBG", Some("cdb.exe"), None),
            ("ID_DENY_WSL", Some("wsl.exe"), None),
            ("ID_DENY_HTA", Some("mshta.exe"), None),
            ("ID_DENY_PS", Some("evil.ps1"), Some("12".repeat(32))),
            (
                "ID_DENY_AUTO",
                Some("system.management.automation.dll"),
                Some("13".repeat(32)),
            ),
            ("ID_DENY_OTHER_H", Some("misc.bin"), Some("14".repeat(32))),
            ("ID_DENY_OTHER_N", Some("misc.exe"), None),
        ] {
            let mut fr = FileRule::new(id, FileRuleKind::Deny);
            fr.friendly_name = fname.map(str::to_owned);
            if hash.is_none() {
                fr.file_name = fname.map(str::to_owned);
            }
            fr.hash = hash;
            pol.file_rules.push(fr);
            pol.scenarios[1]
                .product_signers
                .file_rules_ref
                .push(id.to_owned());
        }
        pol.signers.push(crate::native::ci::ir::Signer {
            id: "ID_SIGNER_DENY_1".to_owned(),
            name: "Bad Signer".to_owned(),
            sign_time_after: None,
            cert_root: crate::native::ci::ir::CertRoot::Tbs("AA".repeat(32)),
            cert_ekus: vec![],
            cert_issuer: None,
            cert_publisher: Some("Bad".to_owned()),
            cert_oem_id: None,
            file_attrib_refs: vec![],
            comment: None,
            origin: Origin::ImportedBlocklist,
            backref: None,
        });
        pol.scenarios[1]
            .product_signers
            .denied_signers
            .push(crate::native::ci::ir::DeniedSigner {
                signer_id: "ID_SIGNER_DENY_1".to_owned(),
                except_allow_rules: vec![],
            });
        let xml1 = emit_xml(&pol, &XmlEmitOptions::default()).unwrap();
        let rs1 =
            ingest_blocklist_xml(&xml1, BlocklistKind::UserModeRecommended, "1.0", "d1").unwrap();
        assert!(
            rs1.entries
                .iter()
                .any(|e| e.category == BlocklistCategory::Debuggers)
        );
        assert!(
            rs1.entries
                .iter()
                .any(|e| e.category == BlocklistCategory::LinuxSubsystem)
        );
        assert!(
            rs1.entries
                .iter()
                .any(|e| e.category == BlocklistCategory::ScriptAndShellHosts)
        );
        assert!(
            rs1.entries
                .iter()
                .any(|e| e.category == BlocklistCategory::ScriptHashes)
        );
        assert!(
            rs1.entries
                .iter()
                .any(|e| e.category == BlocklistCategory::ShellAutomationHashes)
        );
        assert!(
            rs1.entries
                .iter()
                .any(|e| e.mechanics == BlocklistMechanics::SignerDeny)
        );

        let rs_cur =
            ingest_blocklist_xml(&xml1, BlocklistKind::CuratedPalisade, "1.0", "d1").unwrap();
        assert!(
            rs_cur
                .entries
                .iter()
                .all(|e| e.category == BlocklistCategory::Curated)
        );
        let (audit_base, _) = build_standalone_deny_base(
            &rs_cur,
            &[TailoringOverride {
                entry_id: "ID_DENY_DBG".to_owned(),
                action: TailoringAction::Keep,
                reason: "Explicitly keep debugger blocked".to_owned(),
                owner: "sec".to_owned(),
                approved_by: None,
                created_at_unix: 100,
                expires_at_unix: 200,
                ticket_ref: None,
            }],
            deterministic_guid("cur-audit"),
            Mode::Audit,
            150,
        )
        .unwrap();
        assert!(audit_base.options.contains(&RuleOption::EnabledAuditMode));

        pol.file_rules.retain(|r| r.id != "ID_DENY_WSL");
        pol.scenarios[1]
            .product_signers
            .file_rules_ref
            .retain(|id| id != "ID_DENY_WSL");
        if let Some(r) = pol.file_rules.iter_mut().find(|r| r.id == "ID_DENY_DBG") {
            r.friendly_name = Some("Changed Name".to_owned());
        }
        let xml2 = emit_xml(&pol, &XmlEmitOptions::default()).unwrap();
        let rs2 =
            ingest_blocklist_xml(&xml2, BlocklistKind::UserModeRecommended, "2.0", "d2").unwrap();
        let diff = diff_blocklists(&rs1, &rs2);
        assert_eq!(diff.removed.len(), 1);
        assert_eq!(diff.changed.len(), 1);

        let now = 1_000_i64;
        for bad in [
            TailoringOverride {
                entry_id: "*".into(),
                action: TailoringAction::Disable,
                reason: "r".into(),
                owner: "o".into(),
                approved_by: Some("a".into()),
                created_at_unix: now,
                expires_at_unix: now + 100,
                ticket_ref: None,
            },
            TailoringOverride {
                entry_id: "ID_1".into(),
                action: TailoringAction::Disable,
                reason: "r".into(),
                owner: " ".into(),
                approved_by: Some("a".into()),
                created_at_unix: now,
                expires_at_unix: now + 100,
                ticket_ref: None,
            },
            TailoringOverride {
                entry_id: "ID_1".into(),
                action: TailoringAction::Disable,
                reason: "r".into(),
                owner: "o".into(),
                approved_by: None,
                created_at_unix: now,
                expires_at_unix: now + 100,
                ticket_ref: None,
            },
        ] {
            assert!(apply_tailoring(&rs1, &[bad], now).is_err());
        }

        // Non-Deny rule ID (e.g. allow-all ID_ALLOW_A_1) MUST NOT be removed from file_rules_ref,
        // while an actual DeniedSigner ID IS removed cleanly.
        let non_deny_and_signer = vec![
            TailoringOverride {
                entry_id: "ID_ALLOW_A_1".into(),
                action: TailoringAction::Disable,
                reason: "Attempt to drop allow-all ref".into(),
                owner: "o".into(),
                approved_by: Some("a".into()),
                created_at_unix: now - 10,
                expires_at_unix: now + 100,
                ticket_ref: None,
            },
            TailoringOverride {
                entry_id: "ID_SIGNER_DENY_1".into(),
                action: TailoringAction::Disable,
                reason: "Disable signer deny".into(),
                owner: "o".into(),
                approved_by: Some("a".into()),
                created_at_unix: now - 10,
                expires_at_unix: now + 100,
                ticket_ref: None,
            },
            TailoringOverride {
                entry_id: "ID_DENY_DBG".into(),
                action: TailoringAction::AllowOnScope {
                    scope: "dev".into(),
                },
                reason: "Expired scoped".into(),
                owner: "o".into(),
                approved_by: Some("a".into()),
                created_at_unix: now - 100,
                expires_at_unix: now - 1,
                ticket_ref: None,
            },
        ];
        let (tailored_s, rep_s) = apply_tailoring(&rs1, &non_deny_and_signer, now).unwrap();
        assert_eq!(rep_s.applied_overrides, vec!["ID_SIGNER_DENY_1"]);
        assert_eq!(rep_s.expired_overrides, vec!["ID_DENY_DBG"]);
        assert!(tailored_s.scenarios.iter().any(|sc| {
            sc.product_signers
                .file_rules_ref
                .contains(&"ID_ALLOW_A_1".to_owned())
        }));
        assert!(
            tailored_s
                .scenarios
                .iter()
                .all(|sc| sc.product_signers.denied_signers.is_empty())
        );

        // Post-merge verification detects missing surviving file deny or missing denied signer
        let mut base_missing_file = CiPolicy::new_base(deterministic_guid("empty-m"), "Empty");
        assert!(verify_surviving_denies_present(&rs1.source_policy, &base_missing_file).is_err());

        // Copy file denies but omit denied_signer -> detects missing denied signer
        base_missing_file.file_rules = rs1.source_policy.file_rules.clone();
        base_missing_file.scenarios[1]
            .product_signers
            .file_rules_ref = rs1.source_policy.scenarios[1]
            .product_signers
            .file_rules_ref
            .clone();
        let err =
            verify_surviving_denies_present(&rs1.source_policy, &base_missing_file).unwrap_err();
        assert!(matches!(err, BlocklistError::MergeFailed(msg) if msg.contains("denied signer")));

        // Full merge with denied signer succeeds post-merge verification
        let mut base_with_signer = CiPolicy::new_base(deterministic_guid("full-m"), "Full");
        merge_into_allowlist_base(&mut base_with_signer, &rs1, &[], now).unwrap();
        assert!(verify_surviving_denies_present(&rs1.source_policy, &base_with_signer).is_ok());
    }
}
