//! Post-creation suspended-process token verification (#149).
//!
//! After `CreateProcessAsUserW` creates a brokered process in the
//! `CREATE_SUSPENDED` state and **before** `ResumeThread` allows a single
//! user-mode instruction to run, the broker reads back the newly created
//! process's actual token and security attributes ([`ActualTokenSnapshot`]) and
//! passes them to [`verify_suspended_token`].
//!
//! Every security-relevant field is compared against the expected
//! [`TokenMintPlan`]:
//!
//! - User SID (must match requester and must NEVER be `S-1-5-18` / SYSTEM)
//! - Session ID (`TokenSessionId`)
//! - Logon SID (when planned)
//! - Mandatory integrity level
//! - `BUILTIN\Administrators` enabled vs deny-only state
//! - Required groups and absence of unexpected privileged groups
//! - Exact privilege set and enabled/disabled state
//! - Owner SID (`TokenOwner`)
//! - Default DACL (`TokenDefaultDacl`)
//! - Mandatory policy (`TokenMandatoryPolicy`)
//! - Anti-injection process DACL
//! - Reparented parent PID (`PROC_THREAD_ATTRIBUTE_PARENT_PROCESS`)
//!
//! **Fail-closed contract:** ANY mismatch causes the broker to terminate the
//! suspended process before resume, close and zeroize the minted token handle,
//! emit a structured security audit event, and fall back to the rule's
//! non-elevated outcome.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use palisade_core::platform::UtcTime;
use palisade_policy::context::IntegrityLevel;
use palisade_policy::elevation::{ADMINISTRATORS_SID, Privilege, PrivilegeState};
use palisade_policy::model::privilege::PrivilegedGroup;
use serde::{Deserialize, Serialize};

use super::request::LOCAL_SYSTEM_SID;
use super::token_plan::{
    AntiInjectionProcessDacl, DefaultDaclPolicy, MandatoryPolicy, TokenGroupEntry, TokenMintPlan,
    integrity_serde,
};

/// Actual token and process security attributes inspected from a newly created
/// suspended process prior to resuming its primary thread.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActualTokenSnapshot {
    /// Actual `TokenUser` SID on the suspended process.
    pub user_sid: String,
    /// Actual logon SID (`SE_GROUP_LOGON_ID`), if present.
    pub logon_sid: Option<String>,
    /// Actual `TokenSessionId`.
    pub session_id: u32,
    /// Actual mandatory integrity level.
    #[serde(with = "integrity_serde")]
    pub integrity: IntegrityLevel,
    /// Actual group memberships and attributes.
    pub groups: Vec<TokenGroupEntry>,
    /// Actual privileges and whether each is enabled.
    pub privileges: BTreeMap<Privilege, PrivilegeState>,
    /// Actual `TokenOwner` SID.
    pub owner_sid: String,
    /// Actual `TokenDefaultDacl` summary.
    pub default_dacl: DefaultDaclPolicy,
    /// Actual `TokenMandatoryPolicy`.
    pub mandatory_policy: MandatoryPolicy,
    /// Actual anti-injection DACL applied to the suspended process object.
    pub process_dacl: AntiInjectionProcessDacl,
    /// Observed parent PID recorded on the suspended process, if reported.
    pub actual_parent_pid: Option<u32>,
}

/// One concrete discrepancy detected between a [`TokenMintPlan`] and an
/// [`ActualTokenSnapshot`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "kind")]
pub enum TokenMismatch {
    /// Actual token runs as `NT AUTHORITY\SYSTEM` (`S-1-5-18`) — always forbidden.
    SystemUserSidForbidden,
    /// Actual user SID differs from the requesting user's SID.
    UserSidMismatch {
        /// Expected user SID.
        expected: String,
        /// Observed user SID.
        actual: String,
    },
    /// Actual `TokenSessionId` differs from the requester's session ID.
    SessionIdMismatch {
        /// Expected session ID.
        expected: u32,
        /// Observed session ID.
        actual: u32,
    },
    /// Planned interactive logon SID was missing or changed.
    LogonSidMismatch {
        /// Expected logon SID.
        expected: String,
        /// Observed logon SID.
        actual: Option<String>,
    },
    /// Actual integrity level differs from the plan.
    IntegrityMismatch {
        /// Expected integrity level.
        #[serde(with = "integrity_serde")]
        expected: IntegrityLevel,
        /// Observed integrity level.
        #[serde(with = "integrity_serde")]
        actual: IntegrityLevel,
    },
    /// `BUILTIN\Administrators` active-grant state differs from the plan.
    AdministratorsEnabledMismatch {
        /// Whether Administrators was expected to be enabled.
        expected: bool,
        /// Whether Administrators was actually enabled.
        actual: bool,
    },
    /// De-elevation plan required `BUILTIN\Administrators` to be marked
    /// deny-only (`SE_GROUP_USE_FOR_DENY_ONLY`), but it was not.
    AdministratorsDenyOnlyMissing,
    /// A planned group SID was absent (or lacked its required grant/deny state).
    MissingGroup {
        /// Missing group SID.
        sid: String,
    },
    /// An unexpected privileged local group was actively enabled in the token.
    UnexpectedPrivilegedGroup {
        /// Unexpected privileged group SID.
        sid: String,
    },
    /// A planned privilege was absent from the actual token.
    MissingPrivilege {
        /// Missing privilege.
        privilege: Privilege,
        /// Expected state.
        expected_state: PrivilegeState,
    },
    /// An unplanned privilege was present in the actual token.
    UnexpectedPrivilege {
        /// Unexpected privilege.
        privilege: Privilege,
        /// Observed state.
        actual_state: PrivilegeState,
    },
    /// A planned privilege had the wrong enabled/disabled state.
    PrivilegeStateMismatch {
        /// Privilege with wrong state.
        privilege: Privilege,
        /// Expected state.
        expected: PrivilegeState,
        /// Observed state.
        actual: PrivilegeState,
    },
    /// Actual `TokenOwner` SID differs from the plan.
    OwnerSidMismatch {
        /// Expected owner SID.
        expected: String,
        /// Observed owner SID.
        actual: String,
    },
    /// Actual `TokenDefaultDacl` differs from the plan.
    DefaultDaclMismatch {
        /// Expected default DACL policy.
        expected: DefaultDaclPolicy,
        /// Observed default DACL policy.
        actual: DefaultDaclPolicy,
    },
    /// Actual `TokenMandatoryPolicy` differs from the plan.
    MandatoryPolicyMismatch {
        /// Expected mandatory policy.
        expected: MandatoryPolicy,
        /// Observed mandatory policy.
        actual: MandatoryPolicy,
    },
    /// Anti-injection process DACL does not match the plan.
    AntiInjectionDaclMismatch {
        /// Expected anti-injection DACL.
        expected: AntiInjectionProcessDacl,
        /// Observed anti-injection DACL.
        actual: AntiInjectionProcessDacl,
    },
    /// Observed parent PID does not match the reparenting plan.
    ParentPidMismatch {
        /// Expected parent PID.
        expected: u32,
        /// Observed parent PID.
        actual: u32,
    },
}

impl fmt::Display for TokenMismatch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::SystemUserSidForbidden => {
                f.write_str("actual token user SID is SYSTEM (S-1-5-18)")
            }
            Self::UserSidMismatch { expected, actual } => {
                write!(
                    f,
                    "user SID mismatch (expected `{expected}`, got `{actual}`)"
                )
            }
            Self::SessionIdMismatch { expected, actual } => {
                write!(f, "session ID mismatch (expected {expected}, got {actual})")
            }
            Self::LogonSidMismatch { expected, actual } => {
                write!(
                    f,
                    "logon SID mismatch (expected `{expected}`, got `{actual:?}`)"
                )
            }
            Self::IntegrityMismatch { expected, actual } => {
                write!(
                    f,
                    "integrity mismatch (expected `{}`, got `{}`)",
                    expected.as_str(),
                    actual.as_str()
                )
            }
            Self::AdministratorsEnabledMismatch { expected, actual } => {
                write!(
                    f,
                    "Administrators enabled mismatch (expected {expected}, got {actual})"
                )
            }
            Self::AdministratorsDenyOnlyMissing => {
                f.write_str("de-elevated token missing deny-only BUILTIN\\Administrators entry")
            }
            Self::MissingGroup { sid } => write!(f, "planned group `{sid}` missing from token"),
            Self::UnexpectedPrivilegedGroup { sid } => {
                write!(f, "unexpected privileged group `{sid}` enabled in token")
            }
            Self::MissingPrivilege {
                privilege,
                expected_state,
            } => write!(
                f,
                "planned privilege `{privilege:?}` ({expected_state:?}) missing from token"
            ),
            Self::UnexpectedPrivilege {
                privilege,
                actual_state,
            } => write!(
                f,
                "unexpected privilege `{privilege:?}` ({actual_state:?}) present in token"
            ),
            Self::PrivilegeStateMismatch {
                privilege,
                expected,
                actual,
            } => write!(
                f,
                "privilege `{privilege:?}` state mismatch (expected {expected:?}, got {actual:?})"
            ),
            Self::OwnerSidMismatch { expected, actual } => {
                write!(
                    f,
                    "owner SID mismatch (expected `{expected}`, got `{actual}`)"
                )
            }
            Self::DefaultDaclMismatch { .. } => {
                f.write_str("default DACL does not match planned policy")
            }
            Self::MandatoryPolicyMismatch { .. } => {
                f.write_str("mandatory integrity policy does not match plan")
            }
            Self::AntiInjectionDaclMismatch { .. } => {
                f.write_str("anti-injection process DACL does not match plan")
            }
            Self::ParentPidMismatch { expected, actual } => {
                write!(f, "parent PID mismatch (expected {expected}, got {actual})")
            }
        }
    }
}

/// Complete outcome of post-creation suspended-process verification.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerificationReport {
    /// True iff `mismatches` is completely empty.
    pub passed: bool,
    /// All discrepancies found (empty when `passed` is true).
    pub mismatches: Vec<TokenMismatch>,
    /// Correlation ID for the elevation attempt.
    pub elevation_id: String,
    /// Suspended process PID.
    pub pid: u32,
    /// Suspended process creation timestamp.
    pub create_time: UtcTime,
}

/// Exhaustively verifies `actual` (inspected from the suspended process) against
/// `plan` prior to calling `ResumeThread`.
///
/// Collects every discrepancy rather than stopping at the first so security
/// audit events capture the full picture.
#[must_use]
pub fn verify_suspended_token(
    plan: &TokenMintPlan,
    actual: &ActualTokenSnapshot,
    pid: u32,
    create_time: UtcTime,
) -> VerificationReport {
    let mut mismatches = Vec::new();

    // 1. Hard ban on SYSTEM user SID, regardless of plan.
    if actual
        .user_sid
        .trim()
        .eq_ignore_ascii_case(LOCAL_SYSTEM_SID)
    {
        mismatches.push(TokenMismatch::SystemUserSidForbidden);
    }

    // 2. User SID exact match (case-insensitive canonical SID).
    if !actual
        .user_sid
        .trim()
        .eq_ignore_ascii_case(plan.user_sid.trim())
    {
        mismatches.push(TokenMismatch::UserSidMismatch {
            expected: plan.user_sid.clone(),
            actual: actual.user_sid.clone(),
        });
    }

    // 3. Session ID exact match (RDS multi-session isolation).
    if actual.session_id != plan.session_id {
        mismatches.push(TokenMismatch::SessionIdMismatch {
            expected: plan.session_id,
            actual: actual.session_id,
        });
    }

    // 4. Logon SID match when planned.
    if let Some(ref expected_logon) = plan.logon_sid {
        let matched = actual
            .logon_sid
            .as_deref()
            .is_some_and(|got| got.trim().eq_ignore_ascii_case(expected_logon.trim()));
        if !matched {
            mismatches.push(TokenMismatch::LogonSidMismatch {
                expected: expected_logon.clone(),
                actual: actual.logon_sid.clone(),
            });
        }
    }

    // 5. Mandatory integrity level exact match.
    if actual.integrity != plan.integrity {
        mismatches.push(TokenMismatch::IntegrityMismatch {
            expected: plan.integrity,
            actual: actual.integrity,
        });
    }

    // 6. BUILTIN\Administrators enabled & deny-only verification.
    let actual_admin_enabled = actual
        .groups
        .iter()
        .any(|g| g.sid.trim().eq_ignore_ascii_case(ADMINISTRATORS_SID) && g.is_active_grant());
    if actual_admin_enabled != plan.administrators_enabled {
        mismatches.push(TokenMismatch::AdministratorsEnabledMismatch {
            expected: plan.administrators_enabled,
            actual: actual_admin_enabled,
        });
    }
    if plan.administrators_deny_only {
        let has_deny_only = actual
            .groups
            .iter()
            .any(|g| g.sid.trim().eq_ignore_ascii_case(ADMINISTRATORS_SID) && g.is_deny_only());
        if !has_deny_only {
            mismatches.push(TokenMismatch::AdministratorsDenyOnlyMissing);
        }
    }

    // 7. Required planned groups must all be present with matching grant/deny semantics.
    let mut planned_enabled_sids: BTreeSet<String> = BTreeSet::new();
    for expected_group in &plan.groups {
        let sid_lower = expected_group.sid.trim().to_ascii_lowercase();
        if expected_group.is_active_grant() {
            planned_enabled_sids.insert(sid_lower.clone());
        }
        // Administrators was already checked with dedicated mismatch variants above.
        if sid_lower == ADMINISTRATORS_SID.to_ascii_lowercase() {
            continue;
        }
        let found = actual.groups.iter().any(|g| {
            g.sid.trim().eq_ignore_ascii_case(&expected_group.sid)
                && g.is_active_grant() == expected_group.is_active_grant()
                && g.is_deny_only() == expected_group.is_deny_only()
        });
        if !found {
            mismatches.push(TokenMismatch::MissingGroup {
                sid: expected_group.sid.clone(),
            });
        }
    }

    // 8. No unexpected privileged local group may be enabled in the actual token.
    let privileged_sids: BTreeSet<String> = PrivilegedGroup::ALL
        .iter()
        .map(|g| g.sid().to_ascii_lowercase())
        .collect();
    for actual_group in &actual.groups {
        let sid_lower = actual_group.sid.trim().to_ascii_lowercase();
        if sid_lower == ADMINISTRATORS_SID.to_ascii_lowercase() {
            continue; // Already covered by AdministratorsEnabledMismatch.
        }
        if actual_group.is_active_grant()
            && privileged_sids.contains(&sid_lower)
            && !planned_enabled_sids.contains(&sid_lower)
        {
            mismatches.push(TokenMismatch::UnexpectedPrivilegedGroup {
                sid: actual_group.sid.clone(),
            });
        }
    }

    // 9. Exact privilege map verification (presence and enabled/disabled state).
    for (priv_kind, expected_state) in &plan.privileges {
        match actual.privileges.get(priv_kind) {
            None => mismatches.push(TokenMismatch::MissingPrivilege {
                privilege: *priv_kind,
                expected_state: *expected_state,
            }),
            Some(actual_state) if actual_state != expected_state => {
                mismatches.push(TokenMismatch::PrivilegeStateMismatch {
                    privilege: *priv_kind,
                    expected: *expected_state,
                    actual: *actual_state,
                });
            }
            Some(_) => {}
        }
    }
    for (priv_kind, actual_state) in &actual.privileges {
        if !plan.privileges.contains_key(priv_kind) {
            mismatches.push(TokenMismatch::UnexpectedPrivilege {
                privilege: *priv_kind,
                actual_state: *actual_state,
            });
        }
    }

    // 10. Owner SID exact match.
    if !actual
        .owner_sid
        .trim()
        .eq_ignore_ascii_case(plan.owner_sid.trim())
    {
        mismatches.push(TokenMismatch::OwnerSidMismatch {
            expected: plan.owner_sid.clone(),
            actual: actual.owner_sid.clone(),
        });
    }

    // 11. Default DACL match.
    if actual.default_dacl != plan.default_dacl {
        mismatches.push(TokenMismatch::DefaultDaclMismatch {
            expected: plan.default_dacl,
            actual: actual.default_dacl,
        });
    }

    // 12. Mandatory policy match.
    if actual.mandatory_policy != plan.mandatory_policy {
        mismatches.push(TokenMismatch::MandatoryPolicyMismatch {
            expected: plan.mandatory_policy,
            actual: actual.mandatory_policy,
        });
    }

    // 13. Anti-injection process DACL match.
    if actual.process_dacl != plan.process_dacl {
        mismatches.push(TokenMismatch::AntiInjectionDaclMismatch {
            expected: plan.process_dacl,
            actual: actual.process_dacl,
        });
    }

    // 14. Reparented parent PID check (when observed on the suspended process).
    if let Some(actual_parent) = actual.actual_parent_pid
        && actual_parent != plan.reparent.parent_process.pid
    {
        mismatches.push(TokenMismatch::ParentPidMismatch {
            expected: plan.reparent.parent_process.pid,
            actual: actual_parent,
        });
    }

    VerificationReport {
        passed: mismatches.is_empty(),
        mismatches,
        elevation_id: plan.elevation_id.clone(),
        pid,
        create_time,
    }
}
