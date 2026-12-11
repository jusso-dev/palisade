//! Runtime token translation and fail-closed post-creation self-check (#150).
//!
//! Translates a [`TokenProfile`] plus a [`BaseUserToken`] into the exact Windows
//! token structures the elevation broker (#149) applies to a newly created
//! suspended process:
//!
//! - `TOKEN_GROUPS` ([`RuntimeTokenPlan::token_groups`])
//! - `TOKEN_PRIVILEGES` ([`RuntimeTokenPlan::token_privileges`])
//! - `TOKEN_MANDATORY_LABEL` ([`RuntimeTokenPlan::mandatory_label`])
//! - `TOKEN_OWNER` ([`RuntimeTokenPlan::token_owner`])
//! - `TOKEN_DEFAULT_DACL` ([`RuntimeTokenPlan::default_dacl`])
//! - Process/thread security descriptor ([`RuntimeTokenPlan::process_dacl`])
//!
//! After creating the token and applying the process security descriptor, the
//! broker dumps the actual token and calls [`verify_token_dump`]. Any mismatch
//! returns [`TokenVerificationResult::Mismatch`] with
//! [`FailClosedAction::TerminateProcess`] and an audit event payload.

use core::fmt;
use std::collections::{BTreeMap, BTreeSet};

use palisade_core::token::{
    ADMINISTRATORS_SID, AUTHENTICATED_USERS_SID, DefaultDacl, GroupAttributes, GroupEntry,
    GroupTarget, INTERACTIVE_SID, IntegrityLevel, LOCAL_SYSTEM_SID, MandatoryPolicy,
    PrivilegeState, ProcessAccessRight, TokenOwner, TokenProfile, TokenProfileBase, TokenProfileId,
    USERS_SID, WindowsPrivilege, is_logon_sid, is_privileged_local_group_sid, is_valid_sid_syntax,
};
use serde::{Deserialize, Serialize};

use super::builtins::content_hash;

/// Windows `ERROR_ACCESS_DENIED` status code (`5`).
pub const ERROR_ACCESS_DENIED: u32 = 5;

/// Effective state of a privilege present in a built Windows access token.
///
/// Privileges transitioned to [`PrivilegeState::Removed`] are absent from the map.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EffectivePrivilegeState {
    /// Present and enabled (`SE_PRIVILEGE_ENABLED`).
    Enabled,
    /// Present and disabled.
    Disabled,
}

/// Concrete mandatory integrity level of a built Windows access token (never `Keep`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EffectiveIntegrityLevel {
    /// `S-1-16-0` (`0x0000`).
    Untrusted,
    /// `S-1-16-4096` (`0x1000`).
    Low,
    /// `S-1-16-8192` (`0x2000`).
    Medium,
    /// `S-1-16-8448` (`0x2100`).
    MediumPlus,
    /// `S-1-16-12288` (`0x3000`).
    High,
    /// `S-1-16-16384` (`0x4000`).
    System,
}

impl EffectiveIntegrityLevel {
    /// Resolves a profile's [`IntegrityLevel`] against `fallback`.
    #[must_use]
    pub const fn from_profile(level: IntegrityLevel, fallback: Self) -> Self {
        match level {
            IntegrityLevel::Untrusted => Self::Untrusted,
            IntegrityLevel::Low => Self::Low,
            IntegrityLevel::Medium => Self::Medium,
            IntegrityLevel::MediumPlus => Self::MediumPlus,
            IntegrityLevel::High => Self::High,
            IntegrityLevel::System => Self::System,
            IntegrityLevel::Keep => fallback,
        }
    }

    /// Windows mandatory integrity SID (`S-1-16-*`).
    #[must_use]
    pub const fn sid(self) -> &'static str {
        match self {
            Self::Untrusted => "S-1-16-0",
            Self::Low => "S-1-16-4096",
            Self::Medium => "S-1-16-8192",
            Self::MediumPlus => "S-1-16-8448",
            Self::High => "S-1-16-12288",
            Self::System => "S-1-16-16384",
        }
    }

    /// Numeric Windows mandatory integrity RID.
    #[must_use]
    pub const fn rid(self) -> u32 {
        match self {
            Self::Untrusted => 0x0000,
            Self::Low => 0x1000,
            Self::Medium => 0x2000,
            Self::MediumPlus => 0x2100,
            Self::High => 0x3000,
            Self::System => 0x4000,
        }
    }
}

/// One resolved SID + attribute pair in a token's `TOKEN_GROUPS`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TokenGroupEntry {
    /// Canonical uppercase Windows SID.
    pub sid: String,
    /// `SE_GROUP_*` attributes.
    pub attributes: GroupAttributes,
}

/// Snapshot of the caller's existing Windows access token before profile translation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BaseUserToken {
    /// User account SID (e.g. `S-1-5-21-...-1001`).
    pub user_sid: String,
    /// Interactive session logon SID (e.g. `S-1-5-5-0-123456`).
    pub logon_sid: String,
    /// Initial `TOKEN_OWNER` SID.
    pub owner_sid: String,
    /// Initial `TOKEN_GROUPS` entries.
    pub groups: BTreeMap<String, GroupAttributes>,
    /// Initial `TOKEN_PRIVILEGES` entries.
    pub privileges: BTreeMap<WindowsPrivilege, EffectivePrivilegeState>,
    /// Initial mandatory integrity level.
    pub integrity: EffectiveIntegrityLevel,
}

fn canonical_sid(sid: &str) -> String {
    sid.trim().to_ascii_uppercase()
}

fn standard_user_privileges() -> BTreeMap<WindowsPrivilege, EffectivePrivilegeState> {
    let mut privileges = BTreeMap::new();
    for p in WindowsPrivilege::STANDARD_USER {
        privileges.insert(p, EffectivePrivilegeState::Disabled);
    }
    privileges.insert(
        WindowsPrivilege::SeChangeNotifyPrivilege,
        EffectivePrivilegeState::Enabled,
    );
    privileges
}

fn full_admin_privileges() -> BTreeMap<WindowsPrivilege, EffectivePrivilegeState> {
    let mut privileges = standard_user_privileges();
    for p in WindowsPrivilege::ADMIN_ADDED {
        privileges.insert(p, EffectivePrivilegeState::Disabled);
    }
    privileges
}

impl BaseUserToken {
    /// Constructs a realistic standard user's token (Medium integrity, no Administrators group).
    #[must_use]
    pub fn standard_user(user_sid: impl Into<String>, logon_sid: impl Into<String>) -> Self {
        let user = canonical_sid(&user_sid.into());
        let logon = canonical_sid(&logon_sid.into());
        let mut groups = BTreeMap::new();
        groups.insert(USERS_SID.to_owned(), GroupAttributes::Mandatory);
        groups.insert(
            AUTHENTICATED_USERS_SID.to_owned(),
            GroupAttributes::Mandatory,
        );
        groups.insert(INTERACTIVE_SID.to_owned(), GroupAttributes::Mandatory);
        groups.insert(logon.clone(), GroupAttributes::Mandatory);

        Self {
            owner_sid: user.clone(),
            user_sid: user,
            logon_sid: logon,
            groups,
            privileges: standard_user_privileges(),
            integrity: EffectiveIntegrityLevel::Medium,
        }
    }

    /// Constructs a realistic local administrator's elevated token (High integrity,
    /// `Administrators` enabled, full admin privilege set).
    #[must_use]
    pub fn admin_user(user_sid: impl Into<String>, logon_sid: impl Into<String>) -> Self {
        let mut token = Self::standard_user(user_sid, logon_sid);
        token
            .groups
            .insert(ADMINISTRATORS_SID.to_owned(), GroupAttributes::Enabled);
        token.owner_sid = ADMINISTRATORS_SID.to_owned();
        token.privileges = full_admin_privileges();
        token.integrity = EffectiveIntegrityLevel::High;
        token
    }
}

/// Concrete `TOKEN_MANDATORY_LABEL` and `TOKEN_MANDATORY_POLICY` settings.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TokenMandatoryLabel {
    /// Effective mandatory integrity level.
    pub integrity: EffectiveIntegrityLevel,
    /// Integrity SID (`S-1-16-*`).
    pub integrity_sid: String,
    /// Mandatory policy mode.
    pub policy: MandatoryPolicy,
    /// Windows `TOKEN_MANDATORY_POLICY_*` bitmask.
    pub policy_flags: u32,
}

/// Concrete `TOKEN_DEFAULT_DACL` policy for objects created by the process.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "kind")]
pub enum TokenDefaultDacl {
    /// Keep the default DACL inherited from the base token.
    KeepBase,
    /// Explicit full-control ACEs for the specified principal SIDs.
    Explicit {
        /// Canonical SIDs granted full control in the default DACL.
        allowed_sids: BTreeSet<String>,
    },
}

/// Caller security context for checking process/thread DACL enforcement.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CallerPrincipal {
    /// Non-elevated standard user process.
    StandardUser,
    /// Elevated local administrator process.
    ElevatedAdmin,
    /// `NT AUTHORITY\SYSTEM`.
    LocalSystem,
}

/// Result of checking a process or thread open request against [`ProcessSecurityDescriptor`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AccessCheckResult {
    /// Access right is allowed.
    Allowed,
    /// Access right is denied with Windows `ERROR_ACCESS_DENIED` (`5`).
    AccessDenied {
        /// The right that was blocked by the deny ACE.
        denied_right: ProcessAccessRight,
        /// Win32 error code (`5` = `ERROR_ACCESS_DENIED`).
        error_code: u32,
    },
}

/// Process and thread anti-injection security descriptor applied before resuming the main thread.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcessSecurityDescriptor {
    /// Access rights explicitly denied to non-elevated principals.
    pub denied_rights: BTreeSet<ProcessAccessRight>,
    /// Combined Win32 `ACCESS_MASK` denied on the process object.
    pub process_deny_mask: u32,
    /// Combined Win32 `ACCESS_MASK` denied on thread objects.
    pub thread_deny_mask: u32,
}

impl ProcessSecurityDescriptor {
    /// Checks whether `caller` may open the protected process or thread with `right`.
    #[must_use]
    pub fn check_access(
        &self,
        caller: CallerPrincipal,
        right: ProcessAccessRight,
    ) -> AccessCheckResult {
        match caller {
            CallerPrincipal::ElevatedAdmin | CallerPrincipal::LocalSystem => {
                AccessCheckResult::Allowed
            }
            CallerPrincipal::StandardUser => {
                if self.denied_rights.contains(&right) {
                    AccessCheckResult::AccessDenied {
                        denied_right: right,
                        error_code: ERROR_ACCESS_DENIED,
                    }
                } else {
                    AccessCheckResult::Allowed
                }
            }
        }
    }
}

/// Name-to-SID resolution tables supplied by the broker during translation.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TranslationContext {
    /// Local SAM group name (matched case-insensitively) to Windows SID.
    pub local_groups: BTreeMap<String, String>,
    /// Cached directory group reference to Windows SID.
    pub directory_sids: BTreeMap<String, String>,
}

impl TranslationContext {
    /// Adds a local group name to SID mapping.
    #[must_use]
    pub fn with_local_group(mut self, name: impl Into<String>, sid: impl Into<String>) -> Self {
        self.local_groups
            .insert(name.into().trim().to_ascii_lowercase(), sid.into());
        self
    }

    /// Adds a cached directory reference to SID mapping.
    #[must_use]
    pub fn with_directory_sid(
        mut self,
        reference: impl Into<String>,
        sid: impl Into<String>,
    ) -> Self {
        self.directory_sids.insert(reference.into(), sid.into());
        self
    }
}

/// Error returned when a [`TokenProfile`] cannot be translated into a [`RuntimeTokenPlan`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TranslationError {
    /// A `GroupTarget::Sid` value is malformed.
    InvalidSid(String),
    /// A `GroupTarget::LocalName` could not be resolved to a local SAM SID.
    UnresolvedLocalGroup(String),
    /// A `GroupTarget::DirectoryRef` was not present in the compiled SID cache.
    UnresolvedDirectoryRef(String),
    /// The profile attempted to remove the user's own SID or a logon session SID.
    ProtectedSidRemoval(String),
}

impl fmt::Display for TranslationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidSid(sid) => write!(f, "invalid Windows SID `{sid}`"),
            Self::UnresolvedLocalGroup(name) => write!(f, "unresolved local group `{name}`"),
            Self::UnresolvedDirectoryRef(r) => write!(f, "unresolved directory reference `{r}`"),
            Self::ProtectedSidRemoval(sid) => {
                write!(f, "refused to remove protected user/logon SID `{sid}`")
            }
        }
    }
}

impl std::error::Error for TranslationError {}

/// Exact expected Windows access token and process DACL plan produced by [`translate_profile`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuntimeTokenPlan {
    /// Stable profile UUID recorded on audit events.
    pub token_profile_id: TokenProfileId,
    /// Deterministic SHA-256 hex digest recorded on audit events.
    pub token_profile_hash: String,
    /// Expected `TOKEN_GROUPS` keyed by canonical uppercase SID.
    pub token_groups: BTreeMap<String, GroupAttributes>,
    /// Expected `TOKEN_PRIVILEGES`; removed privileges are absent.
    pub token_privileges: BTreeMap<WindowsPrivilege, EffectivePrivilegeState>,
    /// Expected `TOKEN_MANDATORY_LABEL` and `TOKEN_MANDATORY_POLICY`.
    pub mandatory_label: TokenMandatoryLabel,
    /// Expected `TOKEN_OWNER` SID.
    pub token_owner: String,
    /// Expected `TOKEN_DEFAULT_DACL`.
    pub default_dacl: TokenDefaultDacl,
    /// Expected process and thread security descriptor applied before resume.
    pub process_dacl: ProcessSecurityDescriptor,
    /// Expected `TokenUIAccess` flag.
    pub ui_access: bool,
    /// Whether the process is exempt from Palisade anti-tamper protection.
    pub anti_tamper_exempt: bool,
    /// Whether the process joins Palisade anti-tamper tracking.
    pub anti_tamper_tracking: bool,
    /// Whether the process joins parent/child lineage tracking.
    pub lineage_tracking: bool,
    /// Whether the native OS elevation path is blocked for this process.
    pub block_native_elevation: bool,
}

fn resolve_group_sid(
    entry: &GroupEntry,
    ctx: &TranslationContext,
) -> Result<String, TranslationError> {
    match &entry.target {
        GroupTarget::Sid(sid) => {
            if !is_valid_sid_syntax(sid.trim()) {
                return Err(TranslationError::InvalidSid(sid.clone()));
            }
            Ok(canonical_sid(sid))
        }
        GroupTarget::WellKnown(group) => Ok(group.sid().to_owned()),
        GroupTarget::LocalName(name) => {
            let key = name.trim().to_ascii_lowercase();
            let sid = ctx
                .local_groups
                .get(&key)
                .ok_or_else(|| TranslationError::UnresolvedLocalGroup(name.clone()))?;
            if !is_valid_sid_syntax(sid.trim()) {
                return Err(TranslationError::InvalidSid(sid.clone()));
            }
            Ok(canonical_sid(sid))
        }
        GroupTarget::DirectoryRef(reference) => {
            let sid = ctx
                .directory_sids
                .get(reference.trim())
                .ok_or_else(|| TranslationError::UnresolvedDirectoryRef(reference.clone()))?;
            if !is_valid_sid_syntax(sid.trim()) {
                return Err(TranslationError::InvalidSid(sid.clone()));
            }
            Ok(canonical_sid(sid))
        }
    }
}

/// Translates `profile` + `base` into the exact expected [`RuntimeTokenPlan`].
pub fn translate_profile(
    profile: &TokenProfile,
    base: &BaseUserToken,
    ctx: &TranslationContext,
) -> Result<RuntimeTokenPlan, TranslationError> {
    let user_sid = canonical_sid(&base.user_sid);
    let logon_sid = canonical_sid(&base.logon_sid);

    let (mut token_groups, mut token_privileges, base_integrity) = match profile.base {
        TokenProfileBase::Blank => {
            let mut groups = BTreeMap::new();
            groups.insert(logon_sid.clone(), GroupAttributes::Mandatory);
            (groups, BTreeMap::new(), base.integrity)
        }
        TokenProfileBase::Current => {
            let groups = base
                .groups
                .iter()
                .map(|(k, &v)| (canonical_sid(k), v))
                .collect();
            (groups, base.privileges.clone(), base.integrity)
        }
        TokenProfileBase::DropAdmin => {
            let groups = base
                .groups
                .iter()
                .map(|(k, &v)| {
                    let sid = canonical_sid(k);
                    let attrs = if is_privileged_local_group_sid(&sid) {
                        GroupAttributes::DenyOnly
                    } else {
                        v
                    };
                    (sid, attrs)
                })
                .collect();
            (
                groups,
                standard_user_privileges(),
                EffectiveIntegrityLevel::Medium,
            )
        }
        TokenProfileBase::AddAdmin => {
            let mut groups: BTreeMap<String, GroupAttributes> = base
                .groups
                .iter()
                .map(|(k, &v)| (canonical_sid(k), v))
                .collect();
            groups.insert(ADMINISTRATORS_SID.to_owned(), GroupAttributes::Enabled);
            (
                groups,
                full_admin_privileges(),
                EffectiveIntegrityLevel::High,
            )
        }
    };

    for entry in &profile.groups_add {
        let sid = resolve_group_sid(entry, ctx)?;
        token_groups.insert(sid, entry.attributes);
    }

    for entry in &profile.groups_remove {
        let sid = resolve_group_sid(entry, ctx)?;
        if sid == user_sid || sid == logon_sid || is_logon_sid(&sid) {
            return Err(TranslationError::ProtectedSidRemoval(sid));
        }
        if entry.attributes == GroupAttributes::DenyOnly {
            if token_groups.contains_key(&sid) {
                token_groups.insert(sid, GroupAttributes::DenyOnly);
            }
        } else {
            token_groups.remove(&sid);
        }
    }

    if profile.privileges.clear_all_first {
        token_privileges.clear();
    }

    for (&privilege, &state) in &profile.privileges.entries {
        match state {
            PrivilegeState::NoChange => {}
            PrivilegeState::Enabled => {
                token_privileges.insert(privilege, EffectivePrivilegeState::Enabled);
            }
            PrivilegeState::Disabled => {
                token_privileges.insert(privilege, EffectivePrivilegeState::Disabled);
            }
            PrivilegeState::Removed => {
                token_privileges.remove(&privilege);
            }
        }
    }

    let mut integrity = EffectiveIntegrityLevel::from_profile(profile.integrity, base_integrity);
    let has_enabled_admin = matches!(
        token_groups.get(ADMINISTRATORS_SID),
        Some(GroupAttributes::Enabled | GroupAttributes::Mandatory)
    );
    if profile.force_medium_for_admin && has_enabled_admin {
        integrity = EffectiveIntegrityLevel::Medium;
    }

    let mandatory_label = TokenMandatoryLabel {
        integrity,
        integrity_sid: integrity.sid().to_owned(),
        policy: profile.mandatory_policy,
        policy_flags: profile.mandatory_policy.win32_flags(),
    };

    let token_owner = match profile.owner {
        TokenOwner::User => user_sid.clone(),
        TokenOwner::Administrators => ADMINISTRATORS_SID.to_owned(),
        TokenOwner::Keep => canonical_sid(&base.owner_sid),
    };

    let default_dacl = match profile.default_dacl {
        DefaultDacl::Keep => TokenDefaultDacl::KeepBase,
        DefaultDacl::UserAndSystem => TokenDefaultDacl::Explicit {
            allowed_sids: [user_sid, LOCAL_SYSTEM_SID.to_owned()]
                .into_iter()
                .collect(),
        },
        DefaultDacl::AdminsAndSystem => TokenDefaultDacl::Explicit {
            allowed_sids: [ADMINISTRATORS_SID.to_owned(), LOCAL_SYSTEM_SID.to_owned()]
                .into_iter()
                .collect(),
        },
    };

    let process_dacl = ProcessSecurityDescriptor {
        denied_rights: profile.process_protection.effective_denied_rights(),
        process_deny_mask: profile.process_protection.process_deny_mask(),
        thread_deny_mask: profile.process_protection.thread_deny_mask(),
    };

    Ok(RuntimeTokenPlan {
        token_profile_id: profile.id,
        token_profile_hash: content_hash(profile).to_hex(),
        token_groups,
        token_privileges,
        mandatory_label,
        token_owner,
        default_dacl,
        process_dacl,
        ui_access: profile.ui_access,
        anti_tamper_exempt: profile.anti_tamper_exempt,
        anti_tamper_tracking: profile.anti_tamper_tracking,
        lineage_tracking: profile.lineage_tracking,
        block_native_elevation: profile.block_native_elevation,
    })
}

/// Observed token state read back from the suspended child process for fail-closed verification.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActualTokenDump {
    /// Observed `TOKEN_GROUPS`.
    pub token_groups: BTreeMap<String, GroupAttributes>,
    /// Observed `TOKEN_PRIVILEGES`.
    pub token_privileges: BTreeMap<WindowsPrivilege, EffectivePrivilegeState>,
    /// Observed `TOKEN_MANDATORY_LABEL` and `TOKEN_MANDATORY_POLICY`.
    pub mandatory_label: TokenMandatoryLabel,
    /// Observed `TOKEN_OWNER` SID.
    pub token_owner: String,
    /// Observed `TOKEN_DEFAULT_DACL`.
    pub default_dacl: TokenDefaultDacl,
    /// Observed process/thread security descriptor.
    pub process_dacl: ProcessSecurityDescriptor,
    /// Observed `TokenUIAccess` flag.
    pub ui_access: bool,
}

impl ActualTokenDump {
    /// Constructs an [`ActualTokenDump`] that matches `plan` exactly.
    #[must_use]
    pub fn from_plan(plan: &RuntimeTokenPlan) -> Self {
        Self {
            token_groups: plan.token_groups.clone(),
            token_privileges: plan.token_privileges.clone(),
            mandatory_label: plan.mandatory_label.clone(),
            token_owner: plan.token_owner.clone(),
            default_dacl: plan.default_dacl.clone(),
            process_dacl: plan.process_dacl.clone(),
            ui_access: plan.ui_access,
        }
    }
}

/// One discrepancy detected between an expected [`RuntimeTokenPlan`] and [`ActualTokenDump`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "kind")]
pub enum TokenMismatch {
    /// An expected group SID was absent from the actual token.
    GroupMissing {
        /// Missing group SID.
        sid: String,
        /// Expected group attributes.
        expected: GroupAttributes,
    },
    /// An unexpected group SID appeared in the actual token.
    GroupUnexpected {
        /// Unexpected group SID.
        sid: String,
        /// Observed attributes.
        actual: GroupAttributes,
    },
    /// A group SID was present with wrong `SE_GROUP_*` attributes.
    GroupAttributeMismatch {
        /// Group SID.
        sid: String,
        /// Expected attributes.
        expected: GroupAttributes,
        /// Observed attributes.
        actual: GroupAttributes,
    },
    /// An expected privilege was absent from the actual token.
    PrivilegeMissing {
        /// Missing privilege.
        privilege: WindowsPrivilege,
        /// Expected state.
        expected: EffectivePrivilegeState,
    },
    /// A privilege that should have been removed/absent appeared in the actual token.
    PrivilegeUnexpected {
        /// Unexpected privilege.
        privilege: WindowsPrivilege,
        /// Observed state.
        actual: EffectivePrivilegeState,
    },
    /// A privilege was present with the wrong enabled/disabled state.
    PrivilegeStateMismatch {
        /// Privilege with mismatched state.
        privilege: WindowsPrivilege,
        /// Expected state.
        expected: EffectivePrivilegeState,
        /// Observed state.
        actual: EffectivePrivilegeState,
    },
    /// Observed integrity level or SID did not match the plan.
    IntegrityMismatch {
        /// Expected integrity level.
        expected: EffectiveIntegrityLevel,
        /// Observed integrity level.
        actual: EffectiveIntegrityLevel,
    },
    /// Observed `TOKEN_MANDATORY_POLICY` did not match the plan.
    MandatoryPolicyMismatch {
        /// Expected policy.
        expected: MandatoryPolicy,
        /// Observed policy.
        actual: MandatoryPolicy,
    },
    /// Observed `TOKEN_OWNER` SID did not match the plan.
    OwnerMismatch {
        /// Expected owner SID.
        expected: String,
        /// Observed owner SID.
        actual: String,
    },
    /// Observed `TOKEN_DEFAULT_DACL` did not match the plan.
    DefaultDaclMismatch {
        /// Expected default DACL.
        expected: TokenDefaultDacl,
        /// Observed default DACL.
        actual: TokenDefaultDacl,
    },
    /// Observed process/thread security descriptor did not match the plan.
    ProcessDaclMismatch {
        /// Expected process deny mask.
        expected_process_mask: u32,
        /// Observed process deny mask.
        actual_process_mask: u32,
        /// Expected thread deny mask.
        expected_thread_mask: u32,
        /// Observed thread deny mask.
        actual_thread_mask: u32,
    },
    /// Observed `TokenUIAccess` flag did not match the plan.
    UiAccessMismatch {
        /// Expected `TokenUIAccess` value.
        expected: bool,
        /// Observed `TokenUIAccess` value.
        actual: bool,
    },
}

/// Mandatory fail-closed broker action when post-creation token verification fails.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FailClosedAction {
    /// Terminate the suspended child process immediately before resuming its main thread.
    TerminateProcess,
}

/// Audit event emitted when post-creation token self-check fails.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TokenSelfCheckEvent {
    /// Stable UUID of the token profile being enforced.
    pub token_profile_id: TokenProfileId,
    /// Deterministic SHA-256 content hash of the token profile.
    pub token_profile_hash: String,
    /// Action taken by the broker (`terminate_process`).
    pub action: FailClosedAction,
    /// Every mismatch between expected and actual token state.
    pub mismatches: Vec<TokenMismatch>,
}

/// Outcome of [`verify_token_dump`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "status")]
pub enum TokenVerificationResult {
    /// Actual token and process DACL match the expected [`RuntimeTokenPlan`] exactly.
    Verified,
    /// One or more mismatches were detected; the broker must fail closed and kill the process.
    Mismatch {
        /// Mandatory fail-closed action (`terminate_process`).
        action: FailClosedAction,
        /// Structured audit event ready to emit.
        event: TokenSelfCheckEvent,
    },
}

impl TokenVerificationResult {
    /// Returns `true` if verification succeeded without any mismatch.
    #[must_use]
    pub const fn is_verified(&self) -> bool {
        matches!(self, Self::Verified)
    }
}

/// Compares `actual` (read from the suspended process) against `expected` (the compiled plan).
///
/// Any difference in groups, privileges, integrity level, mandatory policy,
/// token owner, default DACL, process DACL, or `TokenUIAccess` produces
/// [`TokenVerificationResult::Mismatch`] directing the broker to terminate the
/// process before resuming it.
#[must_use]
pub fn verify_token_dump(
    expected: &RuntimeTokenPlan,
    actual: &ActualTokenDump,
) -> TokenVerificationResult {
    let mut mismatches = Vec::new();

    // 1. TOKEN_GROUPS comparison (case-insensitive canonicalisation on actual SIDs).
    let actual_groups: BTreeMap<String, GroupAttributes> = actual
        .token_groups
        .iter()
        .map(|(sid, &attrs)| (canonical_sid(sid), attrs))
        .collect();

    for (sid, &exp_attrs) in &expected.token_groups {
        match actual_groups.get(sid) {
            None => mismatches.push(TokenMismatch::GroupMissing {
                sid: sid.clone(),
                expected: exp_attrs,
            }),
            Some(&act_attrs) if act_attrs != exp_attrs => {
                mismatches.push(TokenMismatch::GroupAttributeMismatch {
                    sid: sid.clone(),
                    expected: exp_attrs,
                    actual: act_attrs,
                });
            }
            Some(_) => {}
        }
    }
    for (sid, &act_attrs) in &actual_groups {
        if !expected.token_groups.contains_key(sid) {
            mismatches.push(TokenMismatch::GroupUnexpected {
                sid: sid.clone(),
                actual: act_attrs,
            });
        }
    }

    // 2. TOKEN_PRIVILEGES comparison.
    for (&privilege, &exp_state) in &expected.token_privileges {
        match actual.token_privileges.get(&privilege) {
            None => mismatches.push(TokenMismatch::PrivilegeMissing {
                privilege,
                expected: exp_state,
            }),
            Some(&act_state) if act_state != exp_state => {
                mismatches.push(TokenMismatch::PrivilegeStateMismatch {
                    privilege,
                    expected: exp_state,
                    actual: act_state,
                });
            }
            Some(_) => {}
        }
    }
    for (&privilege, &act_state) in &actual.token_privileges {
        if !expected.token_privileges.contains_key(&privilege) {
            mismatches.push(TokenMismatch::PrivilegeUnexpected {
                privilege,
                actual: act_state,
            });
        }
    }

    // 3. TOKEN_MANDATORY_LABEL and TOKEN_MANDATORY_POLICY comparison.
    if expected.mandatory_label.integrity != actual.mandatory_label.integrity
        || !expected
            .mandatory_label
            .integrity_sid
            .eq_ignore_ascii_case(&actual.mandatory_label.integrity_sid)
    {
        mismatches.push(TokenMismatch::IntegrityMismatch {
            expected: expected.mandatory_label.integrity,
            actual: actual.mandatory_label.integrity,
        });
    }
    if expected.mandatory_label.policy != actual.mandatory_label.policy
        || expected.mandatory_label.policy_flags != actual.mandatory_label.policy_flags
    {
        mismatches.push(TokenMismatch::MandatoryPolicyMismatch {
            expected: expected.mandatory_label.policy,
            actual: actual.mandatory_label.policy,
        });
    }

    // 4. TOKEN_OWNER comparison.
    if !expected
        .token_owner
        .eq_ignore_ascii_case(actual.token_owner.trim())
    {
        mismatches.push(TokenMismatch::OwnerMismatch {
            expected: expected.token_owner.clone(),
            actual: actual.token_owner.clone(),
        });
    }

    // 5. TOKEN_DEFAULT_DACL comparison.
    if expected.default_dacl != actual.default_dacl {
        mismatches.push(TokenMismatch::DefaultDaclMismatch {
            expected: expected.default_dacl.clone(),
            actual: actual.default_dacl.clone(),
        });
    }

    // 6. Process/thread DACL comparison.
    if expected.process_dacl != actual.process_dacl {
        mismatches.push(TokenMismatch::ProcessDaclMismatch {
            expected_process_mask: expected.process_dacl.process_deny_mask,
            actual_process_mask: actual.process_dacl.process_deny_mask,
            expected_thread_mask: expected.process_dacl.thread_deny_mask,
            actual_thread_mask: actual.process_dacl.thread_deny_mask,
        });
    }

    // 7. TokenUIAccess comparison.
    if expected.ui_access != actual.ui_access {
        mismatches.push(TokenMismatch::UiAccessMismatch {
            expected: expected.ui_access,
            actual: actual.ui_access,
        });
    }

    if mismatches.is_empty() {
        TokenVerificationResult::Verified
    } else {
        TokenVerificationResult::Mismatch {
            action: FailClosedAction::TerminateProcess,
            event: TokenSelfCheckEvent {
                token_profile_id: expected.token_profile_id,
                token_profile_hash: expected.token_profile_hash.clone(),
                action: FailClosedAction::TerminateProcess,
                mismatches,
            },
        }
    }
}
