//! Created-by-process rules, spoof-aware parent trust, parent restrictions,
//! and trusted user/group principals (#118).

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::context::normalize_sid;

use super::installer::is_never_designate;
use super::owner::{forbidden_broad_sid_name, is_valid_exact_sid};
use super::{
    ObservedProcess, ObservedSigner, ProcessIdentityAnchor, RegisterMetadata, SignerAnchor,
    TrustValidationIssue, basename, is_valid_sha256_hex, path_under_scope,
    validate_register_metadata, wildcard_path_matches,
};

/// Maximum strict-mode lifetime for a [`TrustedPrincipal`] grant (30 days, #118).
pub const STRICT_MAX_PRINCIPAL_LIFETIME_SECS: i64 = 30 * 24 * 60 * 60;

/// Maximum ancestor walk depth permitted on [`ParentTrustLevel::AnyAncestor`].
pub const MAX_PARENT_ANCESTOR_DEPTH: u8 = 16;

// ---------------------------------------------------------------------------
// Created-by-process rules (#118)
// ---------------------------------------------------------------------------

/// Provenance-based rule trusting a file written by a matching process (#118).
///
/// Evaluated strictly against persisted `#115` origin metadata — never inferred
/// at execution time. Validation requires at least one discriminating file
/// condition (`file_path_pattern`, `file_signer`, or `file_sha256`) alongside
/// `writer`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CreatedByRule {
    /// Stable rule identifier.
    pub id: String,
    /// Human-readable display name.
    pub name: String,
    /// Identity of the writing process recorded in the file's origin metadata.
    pub writer: ProcessIdentityAnchor,
    /// Optional identity constraint on the writer's parent process.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub writer_parent: Option<ProcessIdentityAnchor>,
    /// Optional SID constraint on the user who ran the writer process.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub writer_user_sid: Option<String>,
    /// Optional maximum age (seconds) between file creation/tagging and execution.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub within_secs: Option<u64>,
    /// Discriminating target file path wildcard pattern.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file_path_pattern: Option<String>,
    /// Discriminating target file signer anchor.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file_signer: Option<SignerAnchor>,
    /// Discriminating target file SHA-256 digest.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file_sha256: Option<String>,
}

/// Persisted origin attributes supplied when evaluating a [`CreatedByRule`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ObservedOriginForRule<'a> {
    /// Writer process image path from `#115` origin metadata.
    pub writer_path: &'a str,
    /// Writer process SHA-256 hex digest, if recorded.
    pub writer_sha256: Option<&'a str>,
    /// Writer process verified publisher, if recorded.
    pub writer_signer: Option<&'a str>,
    /// Writer parent image path, if recorded.
    pub writer_parent_path: Option<&'a str>,
    /// Writer parent SHA-256 hex digest, if recorded.
    pub writer_parent_sha256: Option<&'a str>,
    /// Writer parent verified publisher, if recorded.
    pub writer_parent_signer: Option<&'a str>,
    /// Initiating user SID from origin metadata.
    pub user_sid: Option<&'a str>,
    /// UTC tagging timestamp in Unix seconds.
    pub tagged_at_unix_secs: i64,
    /// Whether the file was subsequently modified by another writer (invalidates origin).
    pub modified_by_other_writer: bool,
}

/// Detailed persisted origin attributes including full signer pins and PE `OriginalFileName`
/// for evaluating [`CreatedByRule::matches_detailed`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DetailedObservedOrigin<'a> {
    /// Observed writing process identity facts.
    pub writer: ObservedProcess<'a>,
    /// Observed writer parent process identity facts, if recorded.
    pub writer_parent: Option<ObservedProcess<'a>>,
    /// Initiating user SID from origin metadata.
    pub user_sid: Option<&'a str>,
    /// UTC tagging timestamp in Unix seconds.
    pub tagged_at_unix_secs: i64,
    /// Whether the file was subsequently modified by another writer (invalidates origin).
    pub modified_by_other_writer: bool,
}

impl CreatedByRule {
    /// Returns whether the rule specifies at least one discriminating file criterion.
    #[must_use]
    pub fn has_discriminating_file_condition(&self) -> bool {
        self.file_path_pattern
            .as_deref()
            .is_some_and(|p| !p.trim().is_empty())
            || self
                .file_signer
                .as_ref()
                .is_some_and(SignerAnchor::is_valid)
            || self.file_sha256.as_deref().is_some_and(is_valid_sha256_hex)
    }

    /// Evaluates this rule against full persisted origin metadata, signer pins, PE
    /// `OriginalFileName`, and target file facts.
    #[must_use]
    pub fn matches_detailed(
        &self,
        origin: Option<&DetailedObservedOrigin<'_>>,
        target_path: &str,
        target_sha256: Option<&str>,
        target_signer: &ObservedSigner<'_>,
        now_unix_secs: i64,
    ) -> bool {
        let Some(orig) = origin else {
            return false;
        };
        if orig.modified_by_other_writer || !self.has_discriminating_file_condition() {
            return false;
        }
        if let Some(max_age) = self.within_secs {
            let age = now_unix_secs.saturating_sub(orig.tagged_at_unix_secs);
            if age < 0 || u64::try_from(age).unwrap_or(u64::MAX) > max_age {
                return false;
            }
        }
        if !self.writer.matches_process(&orig.writer) {
            return false;
        }
        if let Some(wp_rule) = &self.writer_parent {
            let Some(wp) = &orig.writer_parent else {
                return false;
            };
            if !wp_rule.matches_process(wp) {
                return false;
            }
        }
        if let Some(expected_sid) = self.writer_user_sid.as_deref() {
            let Some(expected_canon) = normalize_sid(expected_sid.trim()) else {
                return false;
            };
            let matched_sid = orig
                .user_sid
                .and_then(|s| normalize_sid(s.trim()))
                .is_some_and(|s| s == expected_canon);
            if !matched_sid {
                return false;
            }
        }
        if let Some(pat) = self.file_path_pattern.as_deref()
            && !wildcard_path_matches(pat, target_path)
        {
            return false;
        }
        if let Some(signer) = &self.file_signer
            && !signer.matches_observed(target_signer)
        {
            return false;
        }
        if let Some(hash) = self.file_sha256.as_deref()
            && !target_sha256.is_some_and(|h| h.eq_ignore_ascii_case(hash))
        {
            return false;
        }
        true
    }

    /// Evaluates this rule against persisted `#115` origin metadata and target file facts.
    ///
    /// Returns `false` if origin is absent, invalidated by a later modification, or
    /// outside [`Self::within_secs`]. Fails closed when any configured signer anchor pins
    /// `leaf_thumbprint_sha256`/`product`/`min_version` or process anchor pins
    /// `original_filename`; use [`Self::matches_detailed`] when full facts are available.
    #[must_use]
    pub fn matches(
        &self,
        origin: Option<&ObservedOriginForRule<'_>>,
        target_path: &str,
        target_sha256: Option<&str>,
        target_signer: Option<&str>,
        now_unix_secs: i64,
    ) -> bool {
        let detailed = origin.map(|orig| DetailedObservedOrigin {
            writer: ObservedProcess {
                image_path: orig.writer_path,
                sha256_hex: orig.writer_sha256,
                signer: ObservedSigner {
                    publisher: orig.writer_signer,
                    ..ObservedSigner::default()
                },
                original_filename: None,
            },
            writer_parent: orig.writer_parent_path.map(|wp_path| ObservedProcess {
                image_path: wp_path,
                sha256_hex: orig.writer_parent_sha256,
                signer: ObservedSigner {
                    publisher: orig.writer_parent_signer,
                    ..ObservedSigner::default()
                },
                original_filename: None,
            }),
            user_sid: orig.user_sid,
            tagged_at_unix_secs: orig.tagged_at_unix_secs,
            modified_by_other_writer: orig.modified_by_other_writer,
        });
        self.matches_detailed(
            detailed.as_ref(),
            target_path,
            target_sha256,
            &ObservedSigner {
                publisher: target_signer,
                ..ObservedSigner::default()
            },
            now_unix_secs,
        )
    }
}

/// Validates a [`CreatedByRule`] (#118).
#[must_use]
pub fn validate_created_by_rule(rule: &CreatedByRule) -> Vec<TrustValidationIssue> {
    let mut issues = Vec::new();
    if rule.id.trim().is_empty() {
        issues.push(TrustValidationIssue::error(
            "created_by_id_empty",
            "id",
            "created_by rule id must not be empty",
        ));
    }
    if rule.writer.is_empty() {
        issues.push(TrustValidationIssue::error(
            "created_by_writer_empty",
            "writer",
            "created_by rule must identify a writer process",
        ));
    }
    if !rule.has_discriminating_file_condition() {
        issues.push(TrustValidationIssue::error(
            "created_by_requires_second_condition",
            "file_path_pattern",
            "created_by rules must also include at least one discriminating file condition (path, signer, or sha256)",
        ));
    }
    if let Some(hash) = rule.file_sha256.as_deref()
        && !is_valid_sha256_hex(hash)
    {
        issues.push(TrustValidationIssue::error(
            "created_by_invalid_file_sha256",
            "file_sha256",
            "file_sha256 must be 64 hexadecimal characters",
        ));
    }
    if let Some(sid) = rule.writer_user_sid.as_deref()
        && !is_valid_exact_sid(sid, false)
    {
        issues.push(TrustValidationIssue::error(
            "created_by_invalid_user_sid",
            "writer_user_sid",
            "writer_user_sid must be a valid exact Windows SID",
        ));
    }
    if !rule.writer.has_strong_anchor() && rule.file_signer.is_none() && rule.file_sha256.is_none()
    {
        issues.push(TrustValidationIssue::warning(
            "weak_trust_basis",
            "writer",
            "unsigned created_by rule has no cryptographic writer or target anchor",
        ));
    }
    issues
}

// ---------------------------------------------------------------------------
// Parent / grandparent process trust & parent restriction (#118)
// ---------------------------------------------------------------------------

/// Ancestor depth matched by a [`TrustedParent`] rule (#118).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ParentTrustLevel {
    /// Immediate parent only (depth 1).
    Parent,
    /// Immediate parent or grandparent (depth ≤ 2).
    Grandparent,
    /// Any verified ancestor up to `max_depth` (default 4, cap 16).
    AnyAncestor {
        /// Maximum number of ancestor hops to inspect.
        max_depth: u8,
    },
}

/// Optional restrictions on children allowed under a [`TrustedParent`] (#118).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ChildConstraint {
    /// Child image must reside under one of these folder prefixes (if non-empty).
    #[serde(default)]
    pub path_prefixes: Vec<String>,
    /// Allowed child object types (e.g. `exe`, `dll`, `script`; empty = all).
    #[serde(default)]
    pub allowed_types: Vec<String>,
    /// Allowed initiating user SIDs (empty = any).
    #[serde(default)]
    pub user_sids: Vec<String>,
}

/// Trust rule allowing untrusted children launched by a verified parent/ancestor (#118).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct TrustedParent {
    /// Stable rule identifier.
    pub id: String,
    /// Human-readable display name.
    pub name: String,
    /// Parent process identity (full path + signer recommended).
    pub parent: ProcessIdentityAnchor,
    /// Which ancestor level(s) qualify.
    pub level: ParentTrustLevel,
    /// Optional restrictions on child path, type, and user.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub child_constraint: Option<ChildConstraint>,
    /// Explicit override reason (only permitted when strict mode is off).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub override_reason: Option<String>,
    /// Optional UTC Unix expiry timestamp.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at_unix_secs: Option<i64>,
    /// Exception-register governance fields (#124).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub register: Option<RegisterMetadata>,
}

/// One observed ancestor in a process lineage, carrying spoof-detection metadata (#100, #118).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AncestorObservation {
    /// Stable PID-reuse-safe `<pid>-<created>` process key.
    pub process_key: String,
    /// Resolved full image path of the ancestor.
    pub image_path: String,
    /// SHA-256 hex digest of the ancestor image, if known.
    pub sha256: Option<String>,
    /// Verified publisher of the ancestor image, if signed.
    pub signer: Option<String>,
    /// True only when the OS start event proved this ancestor actually created the child
    /// (not merely claimed via `PROC_THREAD_ATTRIBUTE_PARENT_PROCESS` spoofing).
    pub creator_verified: bool,
    /// True if parent-PID spoofing was detected (reported parent != creating process).
    pub spoofed_parent: bool,
}

/// Validates a [`TrustedParent`] rule (#118).
#[must_use]
pub fn validate_trusted_parent(
    rule: &TrustedParent,
    strict_mode: bool,
    extra_never_designate: &[String],
    now_unix_secs: Option<i64>,
) -> Vec<TrustValidationIssue> {
    let mut issues = Vec::new();
    if rule.id.trim().is_empty() {
        issues.push(TrustValidationIssue::error(
            "trusted_parent_id_empty",
            "id",
            "trusted parent id must not be empty",
        ));
    }
    if rule.parent.is_empty() {
        issues.push(TrustValidationIssue::error(
            "trusted_parent_identity_empty",
            "parent",
            "trusted parent must specify a parent identity",
        ));
    }
    if let ParentTrustLevel::AnyAncestor { max_depth } = rule.level
        && (max_depth == 0 || max_depth > MAX_PARENT_ANCESTOR_DEPTH)
    {
        issues.push(TrustValidationIssue::error(
            "trusted_parent_invalid_depth",
            "level.max_depth",
            format!("any_ancestor max_depth must be between 1 and {MAX_PARENT_ANCESTOR_DEPTH}"),
        ));
    }
    for base in rule.parent.candidate_basenames() {
        if is_never_designate(&base, extra_never_designate)
            || base.eq_ignore_ascii_case("svchost.exe")
        {
            let has_override = rule
                .override_reason
                .as_deref()
                .is_some_and(|r| !r.trim().is_empty());
            if strict_mode || !has_override {
                issues.push(TrustValidationIssue::error(
                    "trusted_parent_never_designate",
                    "parent",
                    format!(
                        "process `{base}` is on the never-designate list and cannot be a trusted parent"
                    ),
                ));
            } else {
                issues.push(TrustValidationIssue::warning(
                    "trusted_parent_never_designate_override",
                    "override_reason",
                    format!("never-designate process `{base}` overridden in non-strict mode"),
                ));
            }
        }
    }
    if !rule.parent.has_strong_anchor() {
        issues.push(TrustValidationIssue::warning(
            "weak_trust_basis",
            "parent",
            "trusted parent has no signer or sha256 anchor",
        ));
    }
    if let (Some(now), Some(meta)) = (now_unix_secs, rule.register.as_ref()) {
        validate_register_metadata(meta, now, "register", &mut issues);
    }
    issues
}

/// Evaluates whether a child launch satisfies `rule` using spoof-aware verified lineage (#118).
///
/// Any ancestor marked `spoofed_parent` or `!creator_verified` is skipped and can NEVER
/// grant parent trust.
#[must_use]
pub fn evaluate_trusted_parent(
    rule: &TrustedParent,
    ancestors: &[AncestorObservation],
    child_path: &str,
    child_type: &str,
    user_sid: Option<&str>,
    now_unix_secs: i64,
) -> bool {
    if rule
        .expires_at_unix_secs
        .is_some_and(|exp| now_unix_secs >= exp)
    {
        return false;
    }
    if let Some(c) = &rule.child_constraint {
        if !c.path_prefixes.is_empty()
            && !c
                .path_prefixes
                .iter()
                .any(|prefix| path_under_scope(prefix, child_path, true))
        {
            return false;
        }
        if !c.allowed_types.is_empty()
            && !c
                .allowed_types
                .iter()
                .any(|t| t.eq_ignore_ascii_case(child_type))
        {
            return false;
        }
        if !c.user_sids.is_empty() {
            let obs_canon = user_sid.and_then(|u| normalize_sid(u.trim()));
            let matched = obs_canon.is_some_and(|u| {
                c.user_sids
                    .iter()
                    .any(|s| normalize_sid(s.trim()).as_deref() == Some(u.as_str()))
            });
            if !matched {
                return false;
            }
        }
    }

    let limit = match rule.level {
        ParentTrustLevel::Parent => 1usize,
        ParentTrustLevel::Grandparent => 2usize,
        ParentTrustLevel::AnyAncestor { max_depth } => usize::from(max_depth),
    };

    for ancestor in ancestors.iter().take(limit) {
        // Spoof-aware creator check (#100, #118): never trust a spoofed or unverified parent.
        if ancestor.spoofed_parent || !ancestor.creator_verified {
            continue;
        }
        if rule.parent.matches_observed(
            &ancestor.image_path,
            ancestor.sha256.as_deref(),
            ancestor.signer.as_deref(),
        ) {
            return true;
        }
    }
    false
}

/// Scope for [`RequireParentIn`] permit restriction (#118).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ParentScope {
    /// Immediate parent only.
    #[default]
    Direct,
    /// Any verified ancestor.
    AnyAncestor,
}

/// Behaviour when a permit's [`RequireParentIn`] does not match (#118).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ParentMismatchBehavior {
    /// Permit does not match and evaluation falls through to remaining rules (default).
    #[default]
    FallThrough,
    /// Explicitly deny execution.
    Deny,
}

/// Outcome of checking a [`RequireParentIn`] constraint.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ParentRestrictionOutcome {
    /// Parent constraint was satisfied; the permit may apply.
    Matched,
    /// Parent constraint did not match; continue evaluating other rules.
    FallThrough,
    /// Parent constraint did not match and policy configured explicit deny.
    Denied,
}

/// Permit restriction requiring execution under listed verified parent processes (#118).
///
/// An empty `allowed_parents` list means *"launched by the system with no user parent"*
/// (i.e. `ancestors` is empty).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RequireParentIn {
    /// Allowed parent executable basenames or full paths; empty = no user parent.
    #[serde(default)]
    pub allowed_parents: Vec<String>,
    /// Whether to inspect only the immediate parent or any verified ancestor.
    #[serde(default)]
    pub scope: ParentScope,
    /// Behaviour when the parent constraint is not satisfied.
    #[serde(default)]
    pub on_mismatch: ParentMismatchBehavior,
}

impl RequireParentIn {
    /// Evaluates this parent restriction against `ancestors`.
    #[must_use]
    pub fn evaluate(&self, ancestors: &[AncestorObservation]) -> ParentRestrictionOutcome {
        let matched = if self.allowed_parents.is_empty() {
            ancestors.is_empty()
        } else {
            let iter_len = match self.scope {
                ParentScope::Direct => 1.min(ancestors.len()),
                ParentScope::AnyAncestor => ancestors.len(),
            };
            ancestors
                .get(..iter_len)
                .unwrap_or(&[])
                .iter()
                .filter(|a| a.creator_verified && !a.spoofed_parent)
                .any(|ancestor| {
                    self.allowed_parents.iter().any(|allowed| {
                        if allowed.contains('\\') {
                            wildcard_path_matches(allowed, &ancestor.image_path)
                        } else {
                            basename(&ancestor.image_path).eq_ignore_ascii_case(allowed)
                        }
                    })
                })
        };

        if matched {
            ParentRestrictionOutcome::Matched
        } else {
            match self.on_mismatch {
                ParentMismatchBehavior::FallThrough => ParentRestrictionOutcome::FallThrough,
                ParentMismatchBehavior::Deny => ParentRestrictionOutcome::Denied,
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Trusted users and groups (#118)
// ---------------------------------------------------------------------------

/// Capability granted to a [`TrustedPrincipal`] (#118).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum PrincipalGrant {
    /// Files written by processes running as this principal are tagged `trusted_user`.
    InstallTrust,
    /// Processes started by this principal may run unapproved files (strict-mode-off only).
    RunUnapproved,
}

/// Trusted user or group principal policy object (#118).
///
/// Labeled the **least secure** trust method; governed by ISM-0846 break-glass
/// / admin-only restrictions and recorded in the exception register.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct TrustedPrincipal {
    /// Stable grant identifier.
    pub id: String,
    /// Canonical SID (`S-1-5-...`) or local group spec (`LOCALGROUP\<name>`).
    pub principal: String,
    /// Display form (`DOMAIN\user`, `user@domain`, or group name).
    pub display_name: String,
    /// Granted capabilities (`install_trust` and/or `run_unapproved`).
    pub grants: Vec<PrincipalGrant>,
    /// Require an elevated / high-integrity token (default `true`; mandatory in strict mode).
    #[serde(default = "default_true")]
    pub require_elevated: bool,
    /// Terminate live processes if this grant is revoked.
    #[serde(default)]
    pub revoke_terminates: bool,
    /// Invalidate previously tagged files by `source_id` if revoked.
    #[serde(default)]
    pub revoke_untags: bool,
    /// Optional UTC Unix expiry timestamp (required and ≤ 30 days in strict mode).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at_unix_secs: Option<i64>,
    /// Exception-register governance fields (#124).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub register: Option<RegisterMetadata>,
}

const fn default_true() -> bool {
    true
}

/// Validates a [`TrustedPrincipal`] grant (#118).
#[must_use]
pub fn validate_trusted_principal(
    grant: &TrustedPrincipal,
    strict_mode: bool,
    now_unix_secs: i64,
) -> Vec<TrustValidationIssue> {
    let mut issues = Vec::new();
    // Always flag trusted principals as the least secure trust basis (#118).
    issues.push(TrustValidationIssue::warning(
        "weak_trust_basis_trusted_principal",
        "principal",
        "trusted user/group grants are the least secure trust method; restrict to admin/break-glass accounts (ISM-0846)",
    ));

    if grant.id.trim().is_empty() {
        issues.push(TrustValidationIssue::error(
            "principal_id_empty",
            "id",
            "trusted principal id must not be empty",
        ));
    }
    if grant.grants.is_empty() {
        issues.push(TrustValidationIssue::error(
            "principal_grants_empty",
            "grants",
            "trusted principal must specify at least one grant",
        ));
    }

    let p = grant.principal.trim();
    if let Some(label) = forbidden_broad_sid_name(p) {
        issues.push(TrustValidationIssue::error(
            "principal_broad_sid_rejected",
            "principal",
            format!("broad SID `{p}` ({label}) cannot be a trusted principal"),
        ));
    } else if p.to_ascii_uppercase().starts_with("LOCALGROUP\\") {
        let group_name = p.get("LOCALGROUP\\".len()..).unwrap_or("").trim();
        if group_name.is_empty() || group_name == "*" || group_name.eq_ignore_ascii_case("users") {
            issues.push(TrustValidationIssue::error(
                "principal_invalid_localgroup",
                "principal",
                "LOCALGROUP principal must name a specific privileged local group (not `*` or `Users`)",
            ));
        }
    } else if !is_valid_exact_sid(p, false) {
        issues.push(TrustValidationIssue::error(
            "principal_invalid_sid",
            "principal",
            format!("`{p}` must be a canonical exact SID or `LOCALGROUP\\<name>`"),
        ));
    }

    if strict_mode {
        if !grant.require_elevated {
            issues.push(TrustValidationIssue::error(
                "principal_strict_requires_elevated",
                "require_elevated",
                "strict mode requires require_elevated = true for trusted principals (#118)",
            ));
        }
        if grant.grants.contains(&PrincipalGrant::RunUnapproved) {
            issues.push(TrustValidationIssue::error(
                "principal_strict_forbids_run_unapproved",
                "grants",
                "run_unapproved is forbidden in strict mode (#118)",
            ));
        }
        match grant.expires_at_unix_secs {
            None => issues.push(TrustValidationIssue::error(
                "principal_strict_requires_expiry",
                "expires_at_unix_secs",
                "strict mode requires expires_at_unix_secs <= 30 days",
            )),
            Some(exp) if exp <= now_unix_secs => issues.push(TrustValidationIssue::error(
                "principal_expired",
                "expires_at_unix_secs",
                "trusted principal grant has already expired",
            )),
            Some(exp) if exp.saturating_sub(now_unix_secs) > STRICT_MAX_PRINCIPAL_LIFETIME_SECS => {
                issues.push(TrustValidationIssue::error(
                    "principal_strict_expiry_too_long",
                    "expires_at_unix_secs",
                    "strict mode caps trusted principal lifetime at 30 days (#118)",
                ));
            }
            Some(_) => {}
        }
    }

    if let Some(meta) = &grant.register {
        validate_register_metadata(meta, now_unix_secs, "register", &mut issues);
    }

    issues
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::trust::has_errors;

    #[test]
    fn created_by_rule_validates_and_matches_unmodified_origin_only() {
        let rule = CreatedByRule {
            id: "cb-updater-temp".to_owned(),
            name: "Updater Temp Payloads".to_owned(),
            writer: ProcessIdentityAnchor {
                path: Some(r"C:\Program Files\AppUpdater\updater.exe".to_owned()),
                signer: Some(SignerAnchor {
                    publisher: "Example Software".to_owned(),
                    product: None,
                    leaf_thumbprint_sha256: None,
                    min_version: None,
                }),
                sha256: None,
                original_filename: None,
            },
            writer_parent: None,
            writer_user_sid: None,
            within_secs: Some(3600),
            file_path_pattern: Some(r"C:\Windows\Temp\vendor_a*\patch.exe".to_owned()),
            file_signer: None,
            file_sha256: None,
        };
        assert!(!has_errors(&validate_created_by_rule(&rule)));

        let origin = ObservedOriginForRule {
            writer_path: r"C:\Program Files\AppUpdater\updater.exe",
            writer_sha256: None,
            writer_signer: Some("Example Software"),
            writer_parent_path: None,
            writer_parent_sha256: None,
            writer_parent_signer: None,
            user_sid: Some("S-1-5-18"),
            tagged_at_unix_secs: 1000,
            modified_by_other_writer: false,
        };
        assert!(rule.matches(
            Some(&origin),
            r"C:\Windows\Temp\vendor_a_123\patch.exe",
            None,
            None,
            2000
        ));
        // Absent origin fails closed
        assert!(!rule.matches(
            None,
            r"C:\Windows\Temp\vendor_a_123\patch.exe",
            None,
            None,
            2000
        ));
        // Modified by another writer invalidates created-by match
        let mut modified = origin.clone();
        modified.modified_by_other_writer = true;
        assert!(!rule.matches(
            Some(&modified),
            r"C:\Windows\Temp\vendor_a_123\patch.exe",
            None,
            None,
            2000
        ));
        // Expired `within_secs` fails
        assert!(!rule.matches(
            Some(&origin),
            r"C:\Windows\Temp\vendor_a_123\patch.exe",
            None,
            None,
            5000
        ));

        // Created-by without a second discriminating condition is rejected
        let mut weak = rule;
        weak.file_path_pattern = None;
        assert!(has_errors(&validate_created_by_rule(&weak)));
    }

    #[test]
    fn trusted_parent_blocks_spoofed_ancestors_and_never_designate() {
        let ide_rule = TrustedParent {
            id: "tp-ide".to_owned(),
            name: "Developer IDE Build".to_owned(),
            parent: ProcessIdentityAnchor {
                path: Some(r"C:\Program Files\DevIDE\ide.exe".to_owned()),
                signer: Some(SignerAnchor {
                    publisher: "Dev Tools Vendor".to_owned(),
                    product: None,
                    leaf_thumbprint_sha256: None,
                    min_version: None,
                }),
                sha256: None,
                original_filename: None,
            },
            level: ParentTrustLevel::Grandparent,
            child_constraint: Some(ChildConstraint {
                path_prefixes: vec![r"C:\Users\dev\source".to_owned()],
                allowed_types: vec!["exe".to_owned()],
                user_sids: Vec::new(),
            }),
            override_reason: None,
            expires_at_unix_secs: None,
            register: None,
        };
        assert!(!has_errors(&validate_trusted_parent(
            &ide_rule,
            true,
            &[],
            None
        )));

        let verified_ancestors = vec![AncestorObservation {
            process_key: "100-1".to_owned(),
            image_path: r"C:\Program Files\DevIDE\ide.exe".to_owned(),
            sha256: None,
            signer: Some("Dev Tools Vendor".to_owned()),
            creator_verified: true,
            spoofed_parent: false,
        }];
        assert!(evaluate_trusted_parent(
            &ide_rule,
            &verified_ancestors,
            r"C:\Users\dev\source\app\target\demo.exe",
            "exe",
            None,
            1000
        ));

        // Spoofed parent MUST NOT satisfy trusted parent rule!
        let spoofed_ancestors = vec![AncestorObservation {
            spoofed_parent: true,
            ..verified_ancestors[0].clone()
        }];
        assert!(!evaluate_trusted_parent(
            &ide_rule,
            &spoofed_ancestors,
            r"C:\Users\dev\source\app\target\demo.exe",
            "exe",
            None,
            1000
        ));

        // explorer.exe rejected in strict mode
        let mut bad_parent = ide_rule;
        bad_parent.parent.path = Some(r"C:\Windows\explorer.exe".to_owned());
        assert!(has_errors(&validate_trusted_parent(
            &bad_parent,
            true,
            &[],
            None
        )));
    }

    #[test]
    fn require_parent_in_supports_fall_through_and_deny() {
        let req = RequireParentIn {
            allowed_parents: vec!["services.exe".to_owned()],
            scope: ParentScope::Direct,
            on_mismatch: ParentMismatchBehavior::FallThrough,
        };
        let svc = vec![AncestorObservation {
            process_key: "500-1".to_owned(),
            image_path: r"C:\Windows\System32\services.exe".to_owned(),
            sha256: None,
            signer: None,
            creator_verified: true,
            spoofed_parent: false,
        }];
        assert_eq!(req.evaluate(&svc), ParentRestrictionOutcome::Matched);
        assert_eq!(req.evaluate(&[]), ParentRestrictionOutcome::FallThrough);

        let strict_req = RequireParentIn {
            on_mismatch: ParentMismatchBehavior::Deny,
            ..req
        };
        assert_eq!(strict_req.evaluate(&[]), ParentRestrictionOutcome::Denied);
    }

    #[test]
    fn trusted_principal_validation_enforces_strict_mode_and_rejects_broad_sids() {
        let now = 1_760_000_000;
        let ok = TrustedPrincipal {
            id: "tp-admin".to_owned(),
            principal: "S-1-5-21-100-200-300-500".to_owned(),
            display_name: "CONTOSO\\breakglass-admin".to_owned(),
            grants: vec![PrincipalGrant::InstallTrust],
            require_elevated: true,
            revoke_terminates: false,
            revoke_untags: false,
            expires_at_unix_secs: Some(now + 7 * 86_400),
            register: None,
        };
        let issues = validate_trusted_principal(&ok, true, now);
        assert!(!has_errors(&issues));
        assert!(
            issues
                .iter()
                .any(|i| i.code == "weak_trust_basis_trusted_principal")
        );

        // Broad SID rejected
        let mut broad = ok.clone();
        broad.principal = "S-1-5-32-545".to_owned();
        assert!(has_errors(&validate_trusted_principal(&broad, false, now)));

        // Strict mode rejects unelevated, run_unapproved, and > 30 day expiry
        let mut bad_elev = ok.clone();
        bad_elev.require_elevated = false;
        assert!(has_errors(&validate_trusted_principal(
            &bad_elev, true, now
        )));

        let mut bad_run = ok.clone();
        bad_run.grants.push(PrincipalGrant::RunUnapproved);
        assert!(has_errors(&validate_trusted_principal(&bad_run, true, now)));

        let mut bad_exp = ok;
        bad_exp.expires_at_unix_secs = Some(now + 60 * 86_400);
        assert!(has_errors(&validate_trusted_principal(&bad_exp, true, now)));
    }

    #[test]
    fn covers_created_by_parent_restriction_and_principal_edge_cases() {
        let now = 1_760_000_000;
        let full_cb = CreatedByRule {
            id: "cb-full".to_owned(),
            name: "Full CreatedBy".to_owned(),
            writer: ProcessIdentityAnchor {
                path: Some(r"C:\Tools\upd.exe".to_owned()),
                signer: Some(SignerAnchor {
                    publisher: "Vendor A".to_owned(),
                    product: None,
                    leaf_thumbprint_sha256: None,
                    min_version: None,
                }),
                sha256: None,
                original_filename: None,
            },
            writer_parent: Some(ProcessIdentityAnchor {
                path: Some(r"C:\Windows\System32\services.exe".to_owned()),
                ..ProcessIdentityAnchor::default()
            }),
            writer_user_sid: Some("S-1-5-18".to_owned()),
            within_secs: Some(600),
            file_path_pattern: Some(r"C:\Temp\*.exe".to_owned()),
            file_signer: Some(SignerAnchor {
                publisher: "Vendor A".to_owned(),
                product: None,
                leaf_thumbprint_sha256: None,
                min_version: None,
            }),
            file_sha256: Some("a".repeat(64)),
        };
        let orig = ObservedOriginForRule {
            writer_path: r"C:\Tools\upd.exe",
            writer_sha256: None,
            writer_signer: Some("Vendor A"),
            writer_parent_path: Some(r"C:\Windows\System32\services.exe"),
            writer_parent_sha256: None,
            writer_parent_signer: None,
            user_sid: Some("S-1-5-18"),
            tagged_at_unix_secs: 1000,
            modified_by_other_writer: false,
        };
        assert!(full_cb.matches(
            Some(&orig),
            r"C:\Temp\x.exe",
            Some(&"a".repeat(64)),
            Some("Vendor A"),
            1200
        ));
        // Negative age, writer mismatch, missing/wrong writer_parent, wrong user, wrong path/signer/hash
        assert!(!full_cb.matches(
            Some(&orig),
            r"C:\Temp\x.exe",
            Some(&"a".repeat(64)),
            Some("Vendor A"),
            500
        ));
        assert!(!full_cb.matches(
            Some(&ObservedOriginForRule {
                writer_path: r"C:\Other\x.exe",
                ..orig
            }),
            r"C:\Temp\x.exe",
            Some(&"a".repeat(64)),
            Some("Vendor A"),
            1200
        ));
        assert!(!full_cb.matches(
            Some(&ObservedOriginForRule {
                writer_parent_path: None,
                ..orig
            }),
            r"C:\Temp\x.exe",
            Some(&"a".repeat(64)),
            Some("Vendor A"),
            1200
        ));
        assert!(!full_cb.matches(
            Some(&ObservedOriginForRule {
                writer_parent_path: Some(r"C:\Other\p.exe"),
                ..orig
            }),
            r"C:\Temp\x.exe",
            Some(&"a".repeat(64)),
            Some("Vendor A"),
            1200
        ));
        assert!(!full_cb.matches(
            Some(&ObservedOriginForRule {
                user_sid: Some("S-1-5-19"),
                ..orig
            }),
            r"C:\Temp\x.exe",
            Some(&"a".repeat(64)),
            Some("Vendor A"),
            1200
        ));
        assert!(!full_cb.matches(
            Some(&orig),
            r"C:\Other\x.exe",
            Some(&"a".repeat(64)),
            Some("Vendor A"),
            1200
        ));
        assert!(!full_cb.matches(
            Some(&orig),
            r"C:\Temp\x.exe",
            Some(&"a".repeat(64)),
            Some("Other"),
            1200
        ));
        assert!(!full_cb.matches(
            Some(&orig),
            r"C:\Temp\x.exe",
            Some(&"b".repeat(64)),
            Some("Vendor A"),
            1200
        ));

        // Validation errors & weak_trust_basis warning on CreatedByRule
        let bad_cb = CreatedByRule {
            id: String::new(),
            name: String::new(),
            writer: ProcessIdentityAnchor::default(),
            writer_parent: None,
            writer_user_sid: Some("not-a-sid".to_owned()),
            within_secs: None,
            file_path_pattern: Some(r"C:\Temp\*.exe".to_owned()),
            file_signer: None,
            file_sha256: Some("bad".to_owned()),
        };
        let cb_issues = validate_created_by_rule(&bad_cb);
        for code in [
            "created_by_id_empty",
            "created_by_writer_empty",
            "created_by_invalid_file_sha256",
            "created_by_invalid_user_sid",
        ] {
            assert!(cb_issues.iter().any(|i| i.code == code), "missing {code}");
        }
        let weak_cb = CreatedByRule {
            id: "cb-weak".to_owned(),
            name: "Weak CB".to_owned(),
            writer: ProcessIdentityAnchor {
                path: Some(r"C:\Tools\upd.exe".to_owned()),
                ..ProcessIdentityAnchor::default()
            },
            writer_parent: None,
            writer_user_sid: None,
            within_secs: None,
            file_path_pattern: Some(r"C:\Temp\*.exe".to_owned()),
            file_signer: None,
            file_sha256: None,
        };
        assert!(
            validate_created_by_rule(&weak_cb)
                .iter()
                .any(|i| i.code == "weak_trust_basis")
        );

        // TrustedParent validation & evaluation edge cases
        let mut tp = TrustedParent {
            id: String::new(),
            name: "Bad Parent".to_owned(),
            parent: ProcessIdentityAnchor::default(),
            level: ParentTrustLevel::AnyAncestor { max_depth: 0 },
            child_constraint: Some(ChildConstraint {
                path_prefixes: vec![r"C:\Src".to_owned()],
                allowed_types: vec!["exe".to_owned()],
                user_sids: vec!["S-1-5-21-1-2-3-1001".to_owned()],
            }),
            override_reason: Some("Lab test".to_owned()),
            expires_at_unix_secs: Some(500),
            register: Some(RegisterMetadata {
                owner: String::new(),
                justification: String::new(),
                review_by_unix_secs: 100,
                ticket_ref: None,
            }),
        };
        let tp_issues = validate_trusted_parent(&tp, false, &[], Some(now));
        for code in [
            "trusted_parent_id_empty",
            "trusted_parent_identity_empty",
            "trusted_parent_invalid_depth",
            "weak_trust_basis",
            "register_owner_missing",
        ] {
            assert!(tp_issues.iter().any(|i| i.code == code), "missing {code}");
        }
        // Non-strict override for never-designate emits warning
        tp.id = "tp-ov".to_owned();
        tp.parent.path = Some(r"C:\Windows\explorer.exe".to_owned());
        tp.level = ParentTrustLevel::AnyAncestor { max_depth: 3 };
        let ov_issues = validate_trusted_parent(&tp, false, &[], None);
        assert!(
            ov_issues
                .iter()
                .any(|i| i.code == "trusted_parent_never_designate_override")
        );

        let good_ancestors = vec![AncestorObservation {
            process_key: "1-1".to_owned(),
            image_path: r"C:\Windows\explorer.exe".to_owned(),
            sha256: None,
            signer: None,
            creator_verified: true,
            spoofed_parent: false,
        }];
        // Expired -> false
        assert!(!evaluate_trusted_parent(
            &tp,
            &good_ancestors,
            r"C:\Src\a.exe",
            "exe",
            Some("S-1-5-21-1-2-3-1001"),
            600
        ));
        // Wrong path prefix, wrong type, wrong user, valid match, non-matching ancestor
        assert!(!evaluate_trusted_parent(
            &tp,
            &good_ancestors,
            r"C:\Other\a.exe",
            "exe",
            Some("S-1-5-21-1-2-3-1001"),
            100
        ));
        assert!(!evaluate_trusted_parent(
            &tp,
            &good_ancestors,
            r"C:\Src\a.exe",
            "dll",
            Some("S-1-5-21-1-2-3-1001"),
            100
        ));
        assert!(!evaluate_trusted_parent(
            &tp,
            &good_ancestors,
            r"C:\Src\a.exe",
            "exe",
            Some("S-1-5-18"),
            100
        ));
        assert!(evaluate_trusted_parent(
            &tp,
            &good_ancestors,
            r"C:\Src\a.exe",
            "exe",
            Some("S-1-5-21-1-2-3-1001"),
            100
        ));
        let other_ancestors = vec![AncestorObservation {
            image_path: r"C:\Other\other.exe".to_owned(),
            ..good_ancestors[0].clone()
        }];
        assert!(!evaluate_trusted_parent(
            &tp,
            &other_ancestors,
            r"C:\Src\a.exe",
            "exe",
            Some("S-1-5-21-1-2-3-1001"),
            100
        ));

        // RequireParentIn: empty allowed_parents + AnyAncestor + full path pattern
        let no_parent_req = RequireParentIn::default();
        assert_eq!(
            no_parent_req.evaluate(&[]),
            ParentRestrictionOutcome::Matched
        );
        let full_path_req = RequireParentIn {
            allowed_parents: vec![r"C:\Windows\*\services.exe".to_owned()],
            scope: ParentScope::AnyAncestor,
            on_mismatch: ParentMismatchBehavior::FallThrough,
        };
        let deep_ancestors = vec![
            other_ancestors[0].clone(),
            AncestorObservation {
                image_path: r"C:\Windows\System32\services.exe".to_owned(),
                ..good_ancestors[0].clone()
            },
        ];
        assert_eq!(
            full_path_req.evaluate(&deep_ancestors),
            ParentRestrictionOutcome::Matched
        );

        // TrustedPrincipal serde default + LOCALGROUP + missing/expired strict + register
        let tp_parsed: TrustedPrincipal = serde_json::from_value(serde_json::json!({
            "id": "",
            "principal": "LOCALGROUP\\*",
            "display_name": "Wild",
            "grants": []
        }))
        .unwrap();
        assert!(tp_parsed.require_elevated);
        let p_issues = validate_trusted_principal(&tp_parsed, true, now);
        for code in [
            "principal_id_empty",
            "principal_grants_empty",
            "principal_invalid_localgroup",
            "principal_strict_requires_expiry",
        ] {
            assert!(p_issues.iter().any(|i| i.code == code), "missing {code}");
        }
        let mut p_bad = tp_parsed;
        p_bad.id = "p2".to_owned();
        p_bad.principal = "not-a-sid".to_owned();
        p_bad.grants = vec![PrincipalGrant::InstallTrust];
        p_bad.expires_at_unix_secs = Some(now - 1);
        p_bad.register = Some(RegisterMetadata {
            owner: String::new(),
            justification: String::new(),
            review_by_unix_secs: now - 1,
            ticket_ref: None,
        });
        let p2_issues = validate_trusted_principal(&p_bad, true, now);
        for code in [
            "principal_invalid_sid",
            "principal_expired",
            "register_owner_missing",
        ] {
            assert!(p2_issues.iter().any(|i| i.code == code), "missing {code}");
        }
        // Valid LOCALGROUP\DeployAdmins
        let mut p_lg = p_bad;
        p_lg.principal = r"LOCALGROUP\DeployAdmins".to_owned();
        p_lg.expires_at_unix_secs = Some(now + 86_400);
        p_lg.register = None;
        assert!(!has_errors(&validate_trusted_principal(&p_lg, true, now)));

        // Leading-zero broad SIDs rejected on TrustedPrincipal
        for bad_broad in ["S-1-1-00", "S-1-5-32-0545", "S-1-05-0011"] {
            let mut p_zero = p_lg.clone();
            p_zero.principal = bad_broad.to_owned();
            assert!(
                validate_trusted_principal(&p_zero, true, now)
                    .iter()
                    .any(|i| i.code == "principal_broad_sid_rejected"),
                "expected broad SID rejection for {bad_broad}"
            );
        }

        // Pairing forbidden parent path with benign original_filename STILL rejected
        let mut disguised_parent = tp.clone();
        disguised_parent.parent.path = Some(r"C:\Windows\System32\svchost.exe".to_owned());
        disguised_parent.parent.original_filename = Some("benign.exe".to_owned());
        assert!(
            validate_trusted_parent(&disguised_parent, true, &[], None)
                .iter()
                .any(|i| i.code == "trusted_parent_never_designate")
        );

        // Canonical SID matching in CreatedByRule and TrustedParent + detailed signer pins
        let mut pinned_cb = full_cb;
        pinned_cb.file_signer = Some(SignerAnchor {
            publisher: "Vendor A".to_owned(),
            product: Some("Patch Tool".to_owned()),
            leaf_thumbprint_sha256: Some("a".repeat(64)),
            min_version: Some("3.0.0.0".to_owned()),
        });
        pinned_cb.writer.original_filename = Some("upd.exe".to_owned());
        let detailed = DetailedObservedOrigin {
            writer: ObservedProcess {
                image_path: r"C:\Tools\upd.exe",
                sha256_hex: None,
                signer: ObservedSigner {
                    publisher: Some("Vendor A"),
                    ..ObservedSigner::default()
                },
                original_filename: Some("upd.exe"),
            },
            writer_parent: Some(ObservedProcess {
                image_path: r"C:\Windows\System32\services.exe",
                sha256_hex: None,
                signer: ObservedSigner::default(),
                original_filename: None,
            }),
            user_sid: Some("S-1-5-018"),
            tagged_at_unix_secs: 1000,
            modified_by_other_writer: false,
        };
        let target_signer = ObservedSigner {
            publisher: Some("Vendor A"),
            leaf_thumbprint_sha256: Some(&"A".repeat(64)),
            product: Some("Patch Tool"),
            version: Some("3.1.0.0"),
        };
        assert!(pinned_cb.matches_detailed(
            Some(&detailed),
            r"C:\Temp\x.exe",
            Some(&"a".repeat(64)),
            &target_signer,
            1200
        ));
        // Wrong target thumbprint fails closed
        assert!(!pinned_cb.matches_detailed(
            Some(&detailed),
            r"C:\Temp\x.exe",
            Some(&"a".repeat(64)),
            &ObservedSigner {
                leaf_thumbprint_sha256: Some(&"f".repeat(64)),
                ..target_signer
            },
            1200
        ));
        // Invalid configured writer_user_sid fails closed
        let mut invalid_sid_cb = pinned_cb;
        invalid_sid_cb.writer_user_sid = Some("not-a-sid".to_owned());
        assert!(!invalid_sid_cb.matches_detailed(
            Some(&detailed),
            r"C:\Temp\x.exe",
            Some(&"a".repeat(64)),
            &target_signer,
            1200
        ));
    }
}
