//! Endpoint native policy snapshot and drift reconciliation (#89).

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};

use palisade_core::Guid;
use palisade_core::codeintegrity::{VersionEx, is_inbox_policy_guid};
use palisade_policy::native::ci::bin::compile_cip;
use palisade_policy::native::ci::blocklist::detect_inbox_driver_blocklist;
use palisade_policy::native::ci::multi::MultiPolicyPlan;
use serde::{Deserialize, Serialize};

use crate::native::rollback::sha256_lower;

/// Observed state of one active or on-disk native policy reported by the endpoint (#89).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObservedPolicy {
    /// Policy GUID (`PolicyID`).
    pub policy_id: Guid,
    /// Base policy GUID (`BasePolicyID`).
    pub base_policy_id: Guid,
    /// Policy friendly name.
    pub friendly_name: String,
    /// Observed `VersionEx`.
    pub version: VersionEx,
    /// True if this is an OS inbox/system policy (never removed by Palisade).
    pub is_system_policy: bool,
    /// True if the policy binary is cryptographically signed.
    pub is_signed: bool,
    /// True if the `.cip`/`.p7b` file is present on disk.
    pub has_file_on_disk: bool,
    /// True if currently enforced (not audit mode).
    pub is_enforced: bool,
    /// True if authorized by the OS / token store.
    pub is_authorized: bool,
    /// True if currently effective in the kernel (false means pending reboot).
    pub is_effective: bool,
    /// Lowercase SHA-256 hex digest of the raw policy payload.
    pub raw_sha256: String,
    /// OS activation status code (`0` = OK).
    pub status: u32,
    /// True if the policy file says Palisade made it ([`is_marked`]).
    ///
    /// [`is_marked`]: crate::native::compile::is_marked
    #[serde(default)]
    pub is_owned: bool,
}

/// Complete endpoint snapshot of active OS-native policies (#89).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActivePolicySnapshot {
    /// Captured timestamp (Unix seconds).
    pub captured_at_unix: i64,
    /// Whether Secure Boot is enabled on the endpoint.
    pub secure_boot_enabled: bool,
    /// Whether the OS inbox vulnerable driver blocklist is active.
    pub inbox_driver_blocklist_active: bool,
    /// All observed policies (Palisade, inbox, and foreign).
    pub policies: Vec<ObservedPolicy>,
    /// Duplicate legacy/multi-policy file conflicts detected on disk.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub duplicate_file_warnings: Vec<String>,
}

impl ActivePolicySnapshot {
    /// Builds a snapshot from observed policies and derives `inbox_driver_blocklist_active`.
    #[must_use]
    pub fn from_observed(
        captured_at_unix: i64,
        secure_boot_enabled: bool,
        policies: Vec<ObservedPolicy>,
        duplicate_file_warnings: Vec<String>,
    ) -> Self {
        let guids: Vec<Guid> = policies.iter().map(|p| p.policy_id).collect();
        let inbox_driver_blocklist_active = detect_inbox_driver_blocklist(&guids);
        Self {
            captured_at_unix,
            secure_boot_enabled,
            inbox_driver_blocklist_active,
            policies,
            duplicate_file_warnings,
        }
    }
}

/// Drift classification for one policy unit during reconciliation (#89).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum DriftStatus {
    /// Observed policy matches desired version, hash, and effective state.
    InSync,
    /// Deployed with matching version/hash, awaiting reboot to become effective.
    PendingReboot,
    /// Desired unit is missing from the endpoint.
    Missing,
    /// Non-Palisade, non-inbox foreign policy active on the endpoint.
    UnexpectedForeignPolicy,
    /// Observed version differs from desired version.
    VersionMismatch {
        /// Desired version.
        desired: VersionEx,
        /// Observed version.
        observed: VersionEx,
    },
    /// Activation status returned a non-zero error code.
    Failed {
        /// OS status code.
        status: u32,
    },
    /// Version matched, but raw payload SHA-256 differs (tampered or drifted).
    DriftedHashMismatch {
        /// Expected raw SHA-256.
        expected_sha256: String,
        /// Observed raw SHA-256.
        observed_sha256: String,
    },
}

/// Per-policy reconciliation entry (#89).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyDriftEntry {
    /// Policy GUID.
    pub policy_id: Guid,
    /// Policy name.
    pub name: String,
    /// Computed drift status.
    pub status: DriftStatus,
}

/// Complete reconciliation diff between a desired [`MultiPolicyPlan`] and an
/// endpoint [`ActivePolicySnapshot`] (#89).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReconciliationReport {
    /// Per-policy reconciliation results.
    pub entries: Vec<PolicyDriftEntry>,
    /// Count of OS inbox policies observed (counted toward 32-slot cap).
    pub inbox_policy_count: usize,
    /// Count of unexpected foreign policies observed (counted toward 32-slot cap).
    pub foreign_policy_count: usize,
    /// Total active policies on the endpoint.
    pub total_active_policies: usize,
    /// True if every desired unit is `InSync` and no failures/drifts exist.
    pub fully_in_sync: bool,
}

/// Reconciles `desired` plan against `observed` host snapshot (#89).
#[must_use]
pub fn reconcile_plan(
    desired: &MultiPolicyPlan,
    observed: &ActivePolicySnapshot,
) -> ReconciliationReport {
    let observed_by_id: BTreeMap<Guid, &ObservedPolicy> =
        observed.policies.iter().map(|p| (p.policy_id, p)).collect();
    let desired_ids: BTreeSet<Guid> = desired.units.iter().map(|u| u.policy.policy_id).collect();

    let mut entries = Vec::new();
    let mut fully_in_sync = true;

    for unit in &desired.units {
        let pid = unit.policy.policy_id;
        let expected_sha = compile_cip(&unit.policy)
            .map(|b| sha256_lower(&b))
            .unwrap_or_default();

        let status = match observed_by_id.get(&pid) {
            None => {
                fully_in_sync = false;
                DriftStatus::Missing
            }
            Some(obs) if obs.status != 0 => {
                fully_in_sync = false;
                DriftStatus::Failed { status: obs.status }
            }
            Some(obs) if obs.version != unit.policy.version => {
                fully_in_sync = false;
                DriftStatus::VersionMismatch {
                    desired: unit.policy.version,
                    observed: obs.version,
                }
            }
            Some(obs)
                if !expected_sha.is_empty()
                    && !obs.raw_sha256.is_empty()
                    && !obs.raw_sha256.eq_ignore_ascii_case(&expected_sha) =>
            {
                fully_in_sync = false;
                DriftStatus::DriftedHashMismatch {
                    expected_sha256: expected_sha,
                    observed_sha256: obs.raw_sha256.clone(),
                }
            }
            Some(obs) if !obs.is_effective => {
                fully_in_sync = false;
                DriftStatus::PendingReboot
            }
            Some(_) => DriftStatus::InSync,
        };

        entries.push(PolicyDriftEntry {
            policy_id: pid,
            name: unit.name.clone(),
            status,
        });
    }

    let mut inbox_policy_count = 0_usize;
    let mut foreign_policy_count = 0_usize;
    for obs in &observed.policies {
        if obs.is_system_policy || is_inbox_policy_guid(obs.policy_id) {
            inbox_policy_count = inbox_policy_count.saturating_add(1);
        } else if !desired_ids.contains(&obs.policy_id) {
            foreign_policy_count = foreign_policy_count.saturating_add(1);
            entries.push(PolicyDriftEntry {
                policy_id: obs.policy_id,
                name: obs.friendly_name.clone(),
                status: DriftStatus::UnexpectedForeignPolicy,
            });
        }
    }

    ReconciliationReport {
        entries,
        inbox_policy_count,
        foreign_policy_count,
        total_active_policies: observed.policies.len(),
        fully_in_sync,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use palisade_core::Mode;
    use palisade_core::codeintegrity::{INBOX_POLICY_GUIDS, RuleOption};
    use palisade_policy::native::ci::ir::{CiPolicy, deterministic_guid};
    use palisade_policy::native::ci::multi::{
        ActivePolicyBudget, PlanStrategy, PolicyUnit, PolicyUnitKind, PolicyUnitRole,
    };
    use palisade_policy::native::ci::translate::TargetProfile;

    fn sample_plan() -> (MultiPolicyPlan, String) {
        let gid = deterministic_guid("rec-base");
        let mut pol = CiPolicy::new_base(gid, "Base");
        pol.options.insert(RuleOption::EnabledUmci);
        let raw_sha = sha256_lower(&compile_cip(&pol).unwrap());
        let unit = PolicyUnit {
            kind: PolicyUnitKind::Base,
            role: PolicyUnitRole::AllowlistBase,
            name: "base".to_owned(),
            filename: PolicyUnit::canonical_filename(&pol),
            policy: pol,
            mode: Mode::Enforce,
            signed: false,
            requires_reboot: false,
            target_profile: TargetProfile::win11_24h2(),
        };
        let plan = MultiPolicyPlan {
            strategy: PlanStrategy::SingleBase,
            target: TargetProfile::win11_24h2(),
            units: vec![unit],
            slot_usage: ActivePolicyBudget::compute(1, 1, 0, None),
            diagnostics: vec![],
            requires_reboot: false,
        };
        (plan, raw_sha)
    }

    #[test]
    fn reconciles_in_sync_drifted_missing_and_foreign() {
        let (plan, raw_sha) = sample_plan();
        let pid = plan.units[0].policy.policy_id;
        let ver = plan.units[0].policy.version;
        let inbox = INBOX_POLICY_GUIDS[0].0;
        let foreign = deterministic_guid("foreign-third-party");

        let snap = ActivePolicySnapshot::from_observed(
            1_700_000_000,
            true,
            vec![
                ObservedPolicy {
                    policy_id: pid,
                    base_policy_id: pid,
                    friendly_name: "Base".to_owned(),
                    version: ver,
                    is_system_policy: false,
                    is_signed: false,
                    has_file_on_disk: true,
                    is_enforced: true,
                    is_authorized: true,
                    is_effective: true,
                    raw_sha256: raw_sha.clone(),
                    status: 0,
                    is_owned: false,
                },
                ObservedPolicy {
                    policy_id: inbox,
                    base_policy_id: inbox,
                    friendly_name: "Inbox".to_owned(),
                    version: ver,
                    is_system_policy: true,
                    is_signed: true,
                    has_file_on_disk: true,
                    is_enforced: true,
                    is_authorized: true,
                    is_effective: true,
                    raw_sha256: String::new(),
                    status: 0,
                    is_owned: false,
                },
                ObservedPolicy {
                    policy_id: foreign,
                    base_policy_id: foreign,
                    friendly_name: "Foreign".to_owned(),
                    version: ver,
                    is_system_policy: false,
                    is_signed: false,
                    has_file_on_disk: true,
                    is_enforced: true,
                    is_authorized: true,
                    is_effective: true,
                    raw_sha256: String::new(),
                    status: 0,
                    is_owned: false,
                },
            ],
            vec![],
        );

        let rep = reconcile_plan(&plan, &snap);
        assert!(rep.fully_in_sync);
        assert_eq!(rep.inbox_policy_count, 1);
        assert_eq!(rep.foreign_policy_count, 1);
        assert!(
            rep.entries
                .iter()
                .any(|e| matches!(e.status, DriftStatus::UnexpectedForeignPolicy))
        );

        // Hash mismatch -> DriftedHashMismatch
        let mut drifted = snap.clone();
        drifted.policies[0].raw_sha256 = "00".repeat(32);
        let rep2 = reconcile_plan(&plan, &drifted);
        assert!(!rep2.fully_in_sync);
        assert!(matches!(
            rep2.entries[0].status,
            DriftStatus::DriftedHashMismatch { .. }
        ));

        // Pending reboot
        let mut reboot = snap.clone();
        reboot.policies[0].is_effective = false;
        let rep3 = reconcile_plan(&plan, &reboot);
        assert!(matches!(rep3.entries[0].status, DriftStatus::PendingReboot));
    }
}
