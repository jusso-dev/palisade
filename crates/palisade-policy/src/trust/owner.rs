//! Owner-based trust policy model and exact-SID validator (#117).
//!
//! # Exact SID Matching
//!
//! Owner trust matches the file's NTFS owner SID by **exact equality only** (no
//! group expansion). A file owned by an individual administrator's own domain or
//! local SID is **not** trusted unless that exact SID is listed, even if the user
//! belongs to `BUILTIN\Administrators`. By default on Windows, files created by
//! elevated administrators are owned by `BUILTIN\Administrators` (`S-1-5-32-544`)
//! unless the OS setting *"System objects: Default owner for objects created by
//! members of the Administrators group"* is switched to *Object creator*.
//!
//! # Kernel Post-Write Ownership Change Dependency (#110)
//!
//! Safe owner-based trust depends on **ownership change on overwrite and rename**:
//! whenever a non-trusted principal writes to, overwrites, renames over, hard-links,
//! or replaces a trusted-owner file, the kernel minifilter (`palisade-driver`,
//! `#110`) must change the file's NTFS owner in post-operation via
//! `FltSetSecurityObject` using `SeRestorePrivilege`/`SeTakeOwnershipPrivilege`
//! in kernel context and invalidate any cached origin metadata (`#115`). This
//! cannot be performed safely in user mode. Without `#110` active, owner-based
//! trust is a heuristic only and must not be relied upon for writable paths.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use super::TrustValidationIssue;

/// `NT AUTHORITY\SYSTEM` (`S-1-5-18`).
pub const SID_SYSTEM: &str = "S-1-5-18";

/// `BUILTIN\Administrators` (`S-1-5-32-544`).
pub const SID_ADMINISTRATORS: &str = "S-1-5-32-544";

/// Per-endpoint local Administrator template (`%MACHINE%-500`).
pub const SID_MACHINE_ADMINISTRATOR_TEMPLATE: &str = "%MACHINE%-500";

/// `NT SERVICE\TrustedInstaller`.
pub const SID_TRUSTED_INSTALLER: &str =
    "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464";

/// Broad/untrusted well-known SIDs that are unconditionally forbidden in
/// [`OwnerTrustPolicy::trusted_owners`] and `TrustedPrincipal` rules (#117, #118).
pub const FORBIDDEN_BROAD_SIDS: &[(&str, &str)] = &[
    ("S-1-0-0", "NULL SID"),
    ("S-1-1-0", "Everyone"),
    ("S-1-3-0", "CREATOR OWNER"),
    ("S-1-3-1", "CREATOR GROUP"),
    ("S-1-3-2", "CREATOR OWNER SERVER"),
    ("S-1-3-3", "CREATOR GROUP SERVER"),
    ("S-1-3-4", "OWNER RIGHTS"),
    ("S-1-5-2", "NETWORK"),
    ("S-1-5-4", "INTERACTIVE"),
    ("S-1-5-7", "ANONYMOUS LOGON"),
    ("S-1-5-11", "Authenticated Users"),
    ("S-1-5-32-545", "BUILTIN\\Users"),
    ("S-1-5-32-546", "BUILTIN\\Guests"),
];

/// Returns whether `sid` is a syntactically valid Windows revision-1 SID string
/// (or the exact `%MACHINE%-<rid>` template when `allow_machine_template` is true).
#[must_use]
pub fn is_valid_exact_sid(sid: &str, allow_machine_template: bool) -> bool {
    let trimmed = sid.trim();
    if trimmed.contains(['*', '?']) {
        return false;
    }
    if allow_machine_template && let Some(rid) = trimmed.strip_prefix("%MACHINE%-") {
        return !rid.is_empty()
            && rid.len() <= 10
            && rid.bytes().all(|b| b.is_ascii_digit())
            && rid.parse::<u32>().is_ok();
    }
    let mut parts = trimmed.split('-');
    if !matches!(parts.next(), Some("S" | "s")) {
        return false;
    }
    if parts.next() != Some("1") {
        return false;
    }
    let Some(auth) = parts.next() else {
        return false;
    };
    if auth.is_empty() || !auth.bytes().all(|b| b.is_ascii_digit()) || auth.parse::<u64>().is_err()
    {
        return false;
    }
    let mut sub_count = 0usize;
    for sub in parts {
        sub_count += 1;
        if sub_count > 15
            || sub.is_empty()
            || !sub.bytes().all(|b| b.is_ascii_digit())
            || sub.parse::<u32>().is_err()
        {
            return false;
        }
    }
    sub_count >= 1
}

/// Returns the forbidden principal name if `sid` is a broad/non-privileged well-known SID.
#[must_use]
pub fn forbidden_broad_sid_name(sid: &str) -> Option<&'static str> {
    let trimmed = sid.trim();
    FORBIDDEN_BROAD_SIDS
        .iter()
        .find(|(forbidden, _)| trimmed.eq_ignore_ascii_case(forbidden))
        .map(|(_, label)| *label)
}

/// One trusted NTFS owner SID entry (#117).
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct TrustedOwnerEntry {
    /// Exact SID string (`S-1-5-...`) or `%MACHINE%-500`.
    pub sid: String,
    /// Human-readable display label (informational only; matching uses [`Self::sid`]).
    pub display_name: String,
}

/// Which volume types may satisfy owner-based trust (#117).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum OwnerLocationPolicy {
    /// Only fixed local NTFS volumes; non-NTFS, removable, and network shares never pass.
    #[default]
    LocalNtfsOnly,
}

/// Result of evaluating owner-based trust for one file (#117).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OwnerTrustVerdict {
    /// Owner trust is disabled in policy.
    Disabled,
    /// Location is non-NTFS, removable, or network — owner trust never applies.
    LocationIneligible,
    /// File owner SID exactly matched a configured trusted owner.
    Trusted {
        /// Matched canonical SID.
        matched_sid: String,
    },
    /// File owner SID did not exactly match any configured trusted owner.
    Untrusted,
}

/// Policy configuration for NTFS owner-based trust (#117).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct OwnerTrustPolicy {
    /// Disabled by default for new policies; opt-in quick-start baseline.
    #[serde(default)]
    pub enabled: bool,
    /// Exact trusted owner SIDs (no group expansion).
    #[serde(default)]
    pub trusted_owners: Vec<TrustedOwnerEntry>,
    /// Volume restriction (always fixed local NTFS only).
    #[serde(default)]
    pub location_policy: OwnerLocationPolicy,
    /// Kernel minifilter (`#110`) post-write ownership change on overwrite/rename by untrusted users.
    #[serde(default = "default_true")]
    pub take_ownership_on_modify: bool,
    /// Kernel minifilter (`#110`) extended overwrite checks (delete+recreate, ReplaceFile, ADS).
    #[serde(default = "default_true")]
    pub extended_overwrite_checks: bool,
    /// Admin-owned risky tools recommended for standard-user deny rules under owner-trust baseline.
    #[serde(default)]
    pub risky_tool_denies: Vec<String>,
}

const fn default_true() -> bool {
    true
}

impl Default for OwnerTrustPolicy {
    fn default() -> Self {
        Self {
            enabled: false,
            trusted_owners: Vec::new(),
            location_policy: OwnerLocationPolicy::LocalNtfsOnly,
            take_ownership_on_modify: true,
            extended_overwrite_checks: true,
            risky_tool_denies: Vec::new(),
        }
    }
}

impl OwnerTrustPolicy {
    /// Returns the default quick-start baseline when owner trust is enabled (#117).
    #[must_use]
    pub fn default_baseline() -> Self {
        Self {
            enabled: true,
            trusted_owners: vec![
                TrustedOwnerEntry {
                    sid: SID_SYSTEM.to_owned(),
                    display_name: "NT AUTHORITY\\SYSTEM".to_owned(),
                },
                TrustedOwnerEntry {
                    sid: SID_ADMINISTRATORS.to_owned(),
                    display_name: "BUILTIN\\Administrators".to_owned(),
                },
                TrustedOwnerEntry {
                    sid: SID_MACHINE_ADMINISTRATOR_TEMPLATE.to_owned(),
                    display_name: "Local Administrator".to_owned(),
                },
                TrustedOwnerEntry {
                    sid: SID_TRUSTED_INSTALLER.to_owned(),
                    display_name: "NT SERVICE\\TrustedInstaller".to_owned(),
                },
            ],
            location_policy: OwnerLocationPolicy::LocalNtfsOnly,
            take_ownership_on_modify: true,
            extended_overwrite_checks: true,
            risky_tool_denies: vec![
                "regedit.exe".to_owned(),
                "regedt32.exe".to_owned(),
                "mmc.exe".to_owned(),
                "eventvwr.exe".to_owned(),
                "ftp.exe".to_owned(),
            ],
        }
    }

    /// Evaluates whether `file_owner_sid` passes exact-SID owner trust on the given volume.
    ///
    /// Performs exact SID matching only (never expands groups). Resolves `%MACHINE%-<rid>`
    /// against `machine_sid` when supplied; fails closed when `machine_sid` is absent.
    /// Always returns [`OwnerTrustVerdict::LocationIneligible`] for non-NTFS, removable,
    /// or network locations.
    #[must_use]
    pub fn evaluate_owner(
        &self,
        file_owner_sid: &str,
        machine_sid: Option<&str>,
        is_local_ntfs: bool,
        is_removable_or_network: bool,
    ) -> OwnerTrustVerdict {
        if !self.enabled {
            return OwnerTrustVerdict::Disabled;
        }
        if !is_local_ntfs || is_removable_or_network {
            return OwnerTrustVerdict::LocationIneligible;
        }
        let target = file_owner_sid.trim();
        if !is_valid_exact_sid(target, false) {
            return OwnerTrustVerdict::Untrusted;
        }

        for entry in &self.trusted_owners {
            let expected = if let Some(rid) = entry.sid.trim().strip_prefix("%MACHINE%-") {
                match machine_sid {
                    Some(msid) if is_valid_exact_sid(msid, false) => format!("{msid}-{rid}"),
                    _ => continue,
                }
            } else {
                entry.sid.trim().to_owned()
            };
            if target.eq_ignore_ascii_case(&expected) {
                return OwnerTrustVerdict::Trusted {
                    matched_sid: expected,
                };
            }
        }
        OwnerTrustVerdict::Untrusted
    }
}

/// Validates an [`OwnerTrustPolicy`] (#117).
///
/// Rejects wildcard SIDs, malformed SIDs, and broad non-privileged SIDs
/// (`Everyone`, `Authenticated Users`, `BUILTIN\Users`, `INTERACTIVE`, etc.).
#[must_use]
pub fn validate_owner_trust(policy: &OwnerTrustPolicy) -> Vec<TrustValidationIssue> {
    let mut issues = Vec::new();

    if policy.enabled && policy.trusted_owners.is_empty() {
        issues.push(TrustValidationIssue::warning(
            "owner_trust_empty_owners",
            "trusted_owners",
            "owner trust is enabled with no trusted_owners; nothing will pass owner trust",
        ));
    }

    if policy.enabled && !policy.take_ownership_on_modify {
        issues.push(TrustValidationIssue::warning(
            "owner_trust_no_overwrite_reown",
            "take_ownership_on_modify",
            "take_ownership_on_modify is disabled; kernel post-write ownership change (#110) is required to prevent overwrite inheritance",
        ));
    }

    for (idx, entry) in policy.trusted_owners.iter().enumerate() {
        let field = format!("trusted_owners[{idx}].sid");
        let raw = entry.sid.trim();
        if raw.contains(['*', '?']) {
            issues.push(TrustValidationIssue::error(
                "owner_trust_wildcard_sid",
                field,
                "wildcard SIDs are forbidden in owner_trust.trusted_owners; exact SIDs only",
            ));
            continue;
        }
        if let Some(label) = forbidden_broad_sid_name(raw) {
            issues.push(TrustValidationIssue::error(
                "owner_trust_broad_sid_rejected",
                field,
                format!("broad SID `{raw}` ({label}) cannot be a trusted owner (#117)"),
            ));
            continue;
        }
        if !is_valid_exact_sid(raw, true) {
            issues.push(TrustValidationIssue::error(
                "owner_trust_invalid_sid",
                field,
                format!("`{raw}` is not a valid exact Windows SID or `%MACHINE%-<rid>` template"),
            ));
        }
    }

    issues
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::trust::has_errors;

    #[test]
    fn default_baseline_is_valid_and_matches_exact_sids_only() {
        let policy = OwnerTrustPolicy::default_baseline();
        assert!(!has_errors(&validate_owner_trust(&policy)));

        // Exact SYSTEM and Administrators match on local NTFS
        assert!(matches!(
            policy.evaluate_owner(SID_SYSTEM, None, true, false),
            OwnerTrustVerdict::Trusted { .. }
        ));
        assert!(matches!(
            policy.evaluate_owner(SID_ADMINISTRATORS, None, true, false),
            OwnerTrustVerdict::Trusted { .. }
        ));

        // %MACHINE%-500 resolves when machine SID is known
        let machine = "S-1-5-21-100-200-300";
        assert!(matches!(
            policy.evaluate_owner("S-1-5-21-100-200-300-500", Some(machine), true, false),
            OwnerTrustVerdict::Trusted { .. }
        ));
        // Individual admin RID 1001 does NOT match (no group expansion!)
        assert_eq!(
            policy.evaluate_owner("S-1-5-21-100-200-300-1001", Some(machine), true, false),
            OwnerTrustVerdict::Untrusted
        );
        // Removable media / non-NTFS / UNC never pass owner trust
        assert_eq!(
            policy.evaluate_owner(SID_SYSTEM, Some(machine), false, false),
            OwnerTrustVerdict::LocationIneligible
        );
        assert_eq!(
            policy.evaluate_owner(SID_SYSTEM, Some(machine), true, true),
            OwnerTrustVerdict::LocationIneligible
        );
    }

    #[test]
    fn rejects_wildcards_and_broad_sids() {
        for bad_sid in [
            "S-1-1-0",
            "S-1-5-11",
            "S-1-5-32-545",
            "S-1-5-4",
            "S-1-5-7",
            "S-1-5-32-546",
            "S-1-5-21-*",
            "*",
            "BUILTIN\\Administrators",
        ] {
            let mut p = OwnerTrustPolicy::default_baseline();
            p.trusted_owners.push(TrustedOwnerEntry {
                sid: bad_sid.to_owned(),
                display_name: "Bad".to_owned(),
            });
            let issues = validate_owner_trust(&p);
            assert!(
                has_errors(&issues),
                "expected error for forbidden/invalid SID {bad_sid:?}, got {issues:?}"
            );
        }
    }

    #[test]
    fn covers_default_disabled_warnings_and_sid_edge_cases() {
        let def = OwnerTrustPolicy::default();
        assert!(!def.enabled && def.take_ownership_on_modify && def.extended_overwrite_checks);
        assert_eq!(
            def.evaluate_owner(SID_SYSTEM, None, true, false),
            OwnerTrustVerdict::Disabled
        );

        // Serde defaults populate take_ownership_on_modify = true
        let parsed: OwnerTrustPolicy = serde_json::from_str("{}").unwrap();
        assert!(parsed.take_ownership_on_modify && parsed.extended_overwrite_checks);

        // Enabled with empty owners and take_ownership_on_modify = false emits both warnings
        let warn_policy = OwnerTrustPolicy {
            enabled: true,
            trusted_owners: Vec::new(),
            take_ownership_on_modify: false,
            ..OwnerTrustPolicy::default()
        };
        let warnings = validate_owner_trust(&warn_policy);
        assert!(!has_errors(&warnings));
        assert!(
            warnings
                .iter()
                .any(|i| i.code == "owner_trust_empty_owners")
        );
        assert!(
            warnings
                .iter()
                .any(|i| i.code == "owner_trust_no_overwrite_reown")
        );

        // Malformed file owner SID and unresolved %MACHINE% template fail closed
        let baseline = OwnerTrustPolicy::default_baseline();
        assert_eq!(
            baseline.evaluate_owner("not-a-sid", None, true, false),
            OwnerTrustVerdict::Untrusted
        );
        assert_eq!(
            baseline.evaluate_owner("S-1-5-21-1-2-3-500", None, true, false),
            OwnerTrustVerdict::Untrusted
        );

        // SID syntax edge cases
        assert!(is_valid_exact_sid("%MACHINE%-500", true));
        assert!(!is_valid_exact_sid("%MACHINE%-500", false));
        assert!(!is_valid_exact_sid("S-2-5-18", false));
        assert!(!is_valid_exact_sid("S-1", false));
        assert!(!is_valid_exact_sid("S-1-abc-18", false));
        assert!(!is_valid_exact_sid("S-1-5", false));
        assert!(!is_valid_exact_sid("S-1-5-notnum", false));
    }
}
