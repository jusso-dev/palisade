//! Token modification architecture, [`TokenMintPlan`], and [`TokenBuilder`] (#149).
//!
//! # Token Modification vs SYSTEM Relaunch
//!
//! Palisade elevates processes by **token modification in the user's own
//! context**, never by credential substitution (`RunAs`) and never by
//! relaunching as `NT AUTHORITY\SYSTEM`:
//!
//! - The minted primary token carries the requesting user's exact **user SID**,
//!   **logon SID**, and **session ID** (`TokenSessionId`).
//! - The user's profile hive (`HKCU`), rebuilt environment block
//!   (`CreateEnvironmentBlock`), and logon-session network credentials (mapped
//!   drives, SMB) remain intact.
//! - Only the elevated process tree receives the profile's added groups,
//!   privileges, and integrity level; the user's interactive session stays
//!   unprivileged (ISM-1508, ISM-1649).
//! - The newly created process is reparented under the original caller via
//!   `PROC_THREAD_ATTRIBUTE_PARENT_PROCESS` (requiring `PROCESS_CREATE_PROCESS`
//!   access on the caller handle) and hardened with an anti-injection process
//!   DACL.
//!
//! # Linked-Token Caveats
//!
//! A primary token minted post-logon (via `NtCreateToken` or `LsaLogonUser`
//! S4U) is a distinct token object from the user's original interactive logon
//! token and is **not** paired via a UAC split `TokenLinkedToken`. A small
//! number of legacy installers or COM elevation checks compare logon session
//! LUIDs or inspect `TokenLinkedToken` and may behave unexpectedly when
//! elevated with a post-logon minted token. Each [`TokenMintPlan`] carries a
//! [`LinkedTokenCaveat`] documenting this divergence and the recommended
//! operational workarounds (preserving logon SID + session ID + environment
//! block, and flagging COM/LUID-sensitive apps for policy review).
//!
//! # Token Handle Lifetime
//!
//! Minted token material is wrapped in [`SensitiveTokenMaterial`] (zeroized on
//! drop via `zeroize`), held only for the duration of `CreateProcessAsUserW`,
//! and immediately closed via [`TokenBuilder::close_token`] regardless of
//! whether launch succeeds or fails. Token handles are never duplicated into
//! untrusted processes.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

use palisade_core::platform::ProcessKey;
use palisade_policy::context::IntegrityLevel;
use palisade_policy::elevation::{
    ADMINISTRATORS_SID, Privilege, PrivilegeState, TokenProfile, TokenSpec,
};
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop};

use super::request::{
    ElevationDecision, ElevationRequest, InterceptionPath, LOCAL_SYSTEM_SID,
    is_valid_non_system_sid,
};
use super::verify::ActualTokenSnapshot;

/// Access right required on the original caller process handle when reparenting
/// via `PROC_THREAD_ATTRIBUTE_PARENT_PROCESS` (`0x0080`).
pub const PROCESS_CREATE_PROCESS_ACCESS: u32 = 0x0080;

/// Well-known SID for `Everyone` (`World`).
pub const EVERYONE_SID: &str = "S-1-1-0";

/// Well-known SID for `NT AUTHORITY\Authenticated Users`.
pub const AUTHENTICATED_USERS_SID: &str = "S-1-5-11";

/// Whether a [`TokenMintPlan`] elevates a standard user or de-elevates an admin.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TokenMintMode {
    /// Mint an elevated (or privilege-augmented) primary token from a
    /// [`TokenProfile`].
    Elevate,
    /// Mint a filtered/restricted token for an admin caller: drops
    /// `BUILTIN\Administrators` to deny-only, strips administrative privileges,
    /// and sets `Medium` integrity.
    DeElevate,
}

/// OS mechanism chosen to construct the primary token.
///
/// Recorded alongside trade-offs for logon session ID, linked token, profile,
/// Kerberos tickets, and network credentials:
///
/// - [`Self::NtCreateToken`]: Full control over groups, privileges, owner,
///   default DACL, and mandatory label; requires `SeCreateTokenPrivilege` in
///   the SYSTEM broker; does not establish a UAC `TokenLinkedToken`.
/// - [`Self::LsaLogonUserS4u`]: Supported LSA API with `TOKEN_GROUPS`
///   `LocalGroups` injection; more limited privilege/owner customization.
/// - [`Self::CreateRestrictedToken`]: Used for [`TokenMintMode::DeElevate`] to
///   filter an admin caller's token down to standard medium integrity with
///   `BUILTIN\Administrators` marked `SE_GROUP_USE_FOR_DENY_ONLY`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TokenMintStrategy {
    /// Direct primary token synthesis via `NtCreateToken` (full control).
    NtCreateToken,
    /// LSA S4U logon plus `LocalGroups` injection.
    LsaLogonUserS4u,
    /// Restricted/filtered token via `CreateRestrictedToken` (de-elevation).
    CreateRestrictedToken,
}

/// Group attributes applied to a [`TokenGroupEntry`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TokenGroupAttr {
    /// `SE_GROUP_ENABLED`
    Enabled,
    /// `SE_GROUP_ENABLED_BY_DEFAULT`
    EnabledByDefault,
    /// `SE_GROUP_MANDATORY`
    Mandatory,
    /// `SE_GROUP_USE_FOR_DENY_ONLY` (used for de-elevation filtering).
    UseForDenyOnly,
    /// `SE_GROUP_OWNER`
    Owner,
    /// `SE_GROUP_LOGON_ID`
    LogonId,
}

/// One group entry inside a minted or inspected access token.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TokenGroupEntry {
    /// Canonical SID text of the group.
    pub sid: String,
    /// Group attributes present on this SID.
    pub attributes: BTreeSet<TokenGroupAttr>,
}

impl TokenGroupEntry {
    /// Creates an enabled mandatory group entry.
    #[must_use]
    pub fn enabled_mandatory(sid: impl Into<String>) -> Self {
        let mut attributes = BTreeSet::new();
        attributes.insert(TokenGroupAttr::Enabled);
        attributes.insert(TokenGroupAttr::EnabledByDefault);
        attributes.insert(TokenGroupAttr::Mandatory);
        Self {
            sid: sid.into(),
            attributes,
        }
    }

    /// Creates a deny-only group entry (`SE_GROUP_USE_FOR_DENY_ONLY`).
    #[must_use]
    pub fn deny_only(sid: impl Into<String>) -> Self {
        let mut attributes = BTreeSet::new();
        attributes.insert(TokenGroupAttr::UseForDenyOnly);
        Self {
            sid: sid.into(),
            attributes,
        }
    }

    /// Creates a logon-ID group entry (`SE_GROUP_LOGON_ID | Enabled | EnabledByDefault | Mandatory`).
    #[must_use]
    pub fn logon_id(sid: impl Into<String>) -> Self {
        let mut attributes = BTreeSet::new();
        attributes.insert(TokenGroupAttr::Enabled);
        attributes.insert(TokenGroupAttr::EnabledByDefault);
        attributes.insert(TokenGroupAttr::Mandatory);
        attributes.insert(TokenGroupAttr::LogonId);
        Self {
            sid: sid.into(),
            attributes,
        }
    }

    /// Whether this group is active for granting access (enabled and NOT deny-only).
    #[must_use]
    pub fn is_active_grant(&self) -> bool {
        self.attributes.contains(&TokenGroupAttr::Enabled)
            && !self.attributes.contains(&TokenGroupAttr::UseForDenyOnly)
    }

    /// Whether this group is strictly deny-only (not enabled).
    #[must_use]
    pub fn is_deny_only(&self) -> bool {
        self.attributes.contains(&TokenGroupAttr::UseForDenyOnly)
            && !self.attributes.contains(&TokenGroupAttr::Enabled)
    }
}

/// Mandatory integrity policy (`TOKEN_MANDATORY_POLICY`) configured on the token.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct MandatoryPolicy {
    /// `TOKEN_MANDATORY_POLICY_NO_WRITE_UP`: blocks lower-integrity processes
    /// from writing to objects owned by this token.
    pub no_write_up: bool,
    /// `TOKEN_MANDATORY_POLICY_NEW_PROCESS_MIN`: caps newly created child
    /// processes at the minimum of the token's and executable's integrity level.
    pub new_process_min: bool,
}

impl Default for MandatoryPolicy {
    fn default() -> Self {
        Self {
            no_write_up: true,
            new_process_min: true,
        }
    }
}

/// Default DACL (`TOKEN_DEFAULT_DACL`) assigned to objects created by the
/// elevated process.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct DefaultDaclPolicy {
    /// Grants full control to the requesting user's SID.
    pub allow_user_full: bool,
    /// Grants full control to `BUILTIN\Administrators`.
    pub allow_admins_full: bool,
    /// Grants full control to `NT AUTHORITY\SYSTEM`.
    pub allow_system_full: bool,
    /// Explicitly ensures `Everyone` (`S-1-1-0`) has no write access.
    pub deny_everyone_write: bool,
}

impl Default for DefaultDaclPolicy {
    fn default() -> Self {
        Self {
            allow_user_full: true,
            allow_admins_full: true,
            allow_system_full: true,
            deny_everyone_write: true,
        }
    }
}

/// Anti-injection process DACL applied to the elevated process object itself
/// so unprivileged medium-integrity processes of the **same user** cannot open
/// the elevated process for code injection or handle theft.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct AntiInjectionProcessDacl {
    /// Denies `PROCESS_VM_WRITE` from non-elevated same-user callers.
    pub block_vm_write_from_medium: bool,
    /// Denies `PROCESS_VM_OPERATION` from non-elevated same-user callers.
    pub block_vm_operation_from_medium: bool,
    /// Denies `PROCESS_CREATE_THREAD` from non-elevated same-user callers.
    pub block_create_thread_from_medium: bool,
    /// Denies `PROCESS_DUP_HANDLE` from non-elevated same-user callers.
    pub block_dup_handle_from_medium: bool,
    /// Denies `WRITE_DAC` and `WRITE_OWNER` from non-elevated same-user callers.
    pub block_write_dac_and_owner: bool,
    /// Permits `SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION` for the parent
    /// process when waiting for exit code (`pal elevate --wait`).
    pub allow_parent_sync_and_query_limited: bool,
    /// Permits `NT AUTHORITY\SYSTEM` full control (for broker teardown/expiry).
    pub allow_system_full: bool,
    /// Permits the elevated process full control over its own handle.
    pub allow_self_full: bool,
}

impl AntiInjectionProcessDacl {
    /// Strict anti-injection DACL blocking all cross-integrity injection vectors.
    #[must_use]
    pub const fn strict(allow_parent_wait: bool) -> Self {
        Self {
            block_vm_write_from_medium: true,
            block_vm_operation_from_medium: true,
            block_create_thread_from_medium: true,
            block_dup_handle_from_medium: true,
            block_write_dac_and_owner: true,
            allow_parent_sync_and_query_limited: allow_parent_wait,
            allow_system_full: true,
            allow_self_full: true,
        }
    }
}

/// Reparenting and process-creation attribute plan
/// (`PROC_THREAD_ATTRIBUTE_PARENT_PROCESS`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReparentPlan {
    /// Original calling process under which the elevated process is reparented
    /// (for example Explorer or the caller's shell).
    pub parent_process: ProcessKey,
    /// Required access mask on the parent handle (`PROCESS_CREATE_PROCESS`).
    pub required_parent_access: u32,
    /// Whether the caller handle satisfies `PROCESS_CREATE_PROCESS`.
    pub caller_handle_verified: bool,
    /// Preserve console attachment when the caller is a console process.
    pub inherit_console: bool,
    /// Preserve standard handles (`stdin`/`stdout`/`stderr`) for console callers.
    pub inherit_std_handles: bool,
    /// Target desktop (`winsta0\default`).
    pub desktop: String,
    /// `STARTUPINFO::wShowWindow` preserved from the original launch.
    pub show_window: u16,
    /// Exact command line preserved verbatim without re-quoting.
    pub exact_cmdline: String,
    /// Working directory preserved from the original launch.
    pub cwd: String,
    /// Preserve exit code back to caller (`pal elevate --wait`).
    pub wait_for_exit: bool,
    /// Keep elevated console window open on exit until key press.
    pub keep_console_open_on_exit: bool,
}

/// Explicit documentation metadata attached to every minted token and active
/// session describing the post-logon linked-token caveat.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LinkedTokenCaveat {
    /// True when the token was minted post-logon rather than copied from a
    /// native UAC split-token pair.
    pub post_logon_minted: bool,
    /// True when no native `TokenLinkedToken` points back to the original
    /// filtered logon token.
    pub distinct_from_original_logon_token: bool,
    /// Concise explanation of compatibility impact and mitigation.
    pub summary: String,
}

impl LinkedTokenCaveat {
    /// Standard caveat for post-logon minted elevated tokens.
    #[must_use]
    pub fn post_logon_elevated() -> Self {
        Self {
            post_logon_minted: true,
            distinct_from_original_logon_token: true,
            summary: "Post-logon minted token preserves user SID, logon SID, session ID, HKCU \
                      profile, environment block, and network credentials, but is distinct from \
                      the original logon token and carries no UAC TokenLinkedToken pair; apps \
                      comparing logon LUID or TokenLinkedToken may require documented workarounds."
                .to_owned(),
        }
    }

    /// Standard caveat for restricted/filtered de-elevated tokens.
    #[must_use]
    pub fn restricted_de_elevated() -> Self {
        Self {
            post_logon_minted: false,
            distinct_from_original_logon_token: false,
            summary: "Restricted token derived via CreateRestrictedToken from the caller's logon \
                      session with BUILTIN\\Administrators marked SE_GROUP_USE_FOR_DENY_ONLY."
                .to_owned(),
        }
    }
}

/// Complete, auditable specification of the primary token to mint and the
/// process security attributes to apply before resuming the elevated process.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TokenMintPlan {
    /// Unique identifier for this elevation instance.
    pub elevation_id: String,
    /// Policy rule identifier that authorized this plan.
    pub rule_id: String,
    /// Name of the token profile (`"de_elevated_standard"` for de-elevation).
    pub profile_name: String,
    /// Elevate vs De-Elevate.
    pub mode: TokenMintMode,
    /// Chosen OS token construction strategy.
    pub strategy: TokenMintStrategy,
    /// Target user SID — strictly the requesting user's own SID, NEVER `SYSTEM`.
    pub user_sid: String,
    /// Preserved interactive logon SID from the caller's token.
    pub logon_sid: Option<String>,
    /// Preserved logon session LUID from the caller's token, if known.
    pub logon_id: Option<u64>,
    /// `TokenSessionId` — strictly equal to the requester's session ID.
    pub session_id: u32,
    /// Preserve the user's profile hive (`HKCU` writes land in the user's hive).
    pub preserve_user_profile: bool,
    /// Rebuild and pass the user's environment via `CreateEnvironmentBlock`.
    pub preserve_environment: bool,
    /// Preserve logon-session network credentials (mapped drives and SMB).
    pub preserve_network_credentials: bool,
    /// Target mandatory integrity level.
    pub integrity: IntegrityLevel,
    /// Whether `BUILTIN\Administrators` must be present and enabled.
    pub administrators_enabled: bool,
    /// Whether `BUILTIN\Administrators` must be present as deny-only (de-elevation).
    pub administrators_deny_only: bool,
    /// Complete planned token groups and their attributes.
    pub groups: Vec<TokenGroupEntry>,
    /// Exact planned privileges and enabled/disabled state.
    pub privileges: BTreeMap<Privilege, PrivilegeState>,
    /// `TokenOwner` SID (the requesting user's SID so created objects and HKCU
    /// keys remain owned by the user).
    pub owner_sid: String,
    /// `TokenDefaultDacl` policy.
    pub default_dacl: DefaultDaclPolicy,
    /// `TokenMandatoryPolicy`.
    pub mandatory_policy: MandatoryPolicy,
    /// Anti-injection DACL applied to the created process object.
    pub process_dacl: AntiInjectionProcessDacl,
    /// Process reparenting and startup parameters.
    pub reparent: ReparentPlan,
    /// Documented linked-token compatibility caveat.
    pub linked_token_caveat: LinkedTokenCaveat,
}

/// Errors that can occur while constructing a [`TokenMintPlan`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TokenPlanError {
    /// Policy decision required a token profile but none was supplied.
    MissingTokenProfile,
    /// Attempted to mint a token for `NT AUTHORITY\SYSTEM` (`S-1-5-18`), which
    /// is unconditionally forbidden.
    SystemUserForbidden,
    /// User SID was empty or malformed.
    InvalidUserSid(String),
    /// Session 0 is forbidden for interactive elevation.
    SessionZeroForbidden,
    /// Parent process handle lacked `PROCESS_CREATE_PROCESS` needed for
    /// reparenting.
    MissingParentCreateProcessHandle,
}

impl fmt::Display for TokenPlanError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingTokenProfile => {
                f.write_str("policy decision requested elevation without a token profile")
            }
            Self::SystemUserForbidden => {
                f.write_str("minting a token for SYSTEM (S-1-5-18) is forbidden")
            }
            Self::InvalidUserSid(sid) => write!(f, "invalid user SID `{sid}`"),
            Self::SessionZeroForbidden => {
                f.write_str("minting an interactive token for session 0 is forbidden")
            }
            Self::MissingParentCreateProcessHandle => f.write_str(
                "parent process handle lacks PROCESS_CREATE_PROCESS required for reparenting",
            ),
        }
    }
}

impl std::error::Error for TokenPlanError {}

impl TokenMintPlan {
    /// Builds a validated elevation [`TokenMintPlan`] from `request`,
    /// `decision`, and `profile`.
    ///
    /// # Errors
    ///
    /// Returns [`TokenPlanError`] if the user SID is `SYSTEM` or invalid, the
    /// session is 0, or the parent process handle cannot be used for
    /// reparenting.
    pub fn from_profile(
        elevation_id: impl Into<String>,
        request: &ElevationRequest,
        decision: &ElevationDecision,
        profile: &TokenProfile,
        strategy: TokenMintStrategy,
    ) -> Result<Self, TokenPlanError> {
        validate_plan_invariants(request)?;

        let spec = profile.build(decision.include_optional_groups);
        let groups = build_group_list(request, &spec, false);
        let reparent = build_reparent_plan(request);
        let wait = reparent.wait_for_exit;

        Ok(Self {
            elevation_id: elevation_id.into(),
            rule_id: decision.rule_id.clone(),
            profile_name: profile.name.clone(),
            mode: TokenMintMode::Elevate,
            strategy,
            user_sid: request.requester.user_sid.clone(),
            logon_sid: request.requester.logon_sid.clone(),
            logon_id: request.requester.logon_id,
            session_id: request.requester.session_id,
            preserve_user_profile: true,
            preserve_environment: true,
            preserve_network_credentials: true,
            integrity: spec.integrity,
            administrators_enabled: spec.administrators,
            administrators_deny_only: false,
            groups,
            privileges: spec.privileges,
            owner_sid: request.requester.user_sid.clone(),
            default_dacl: DefaultDaclPolicy::default(),
            mandatory_policy: MandatoryPolicy::default(),
            process_dacl: AntiInjectionProcessDacl::strict(wait),
            reparent,
            linked_token_caveat: LinkedTokenCaveat::post_logon_elevated(),
        })
    }

    /// Builds a validated de-elevation [`TokenMintPlan`] for an administrative
    /// caller: marks `BUILTIN\Administrators` as `SE_GROUP_USE_FOR_DENY_ONLY`,
    /// strips administrative privileges down to [`TokenSpec::standard`], and
    /// sets `Medium` integrity via [`TokenMintStrategy::CreateRestrictedToken`].
    ///
    /// # Errors
    ///
    /// Returns [`TokenPlanError`] if the user SID is `SYSTEM` or invalid, the
    /// session is 0, or the parent process handle cannot be used for
    /// reparenting.
    pub fn de_elevate(
        elevation_id: impl Into<String>,
        request: &ElevationRequest,
        decision: &ElevationDecision,
    ) -> Result<Self, TokenPlanError> {
        validate_plan_invariants(request)?;

        let spec = TokenSpec::standard();
        let groups = build_group_list(request, &spec, true);
        let reparent = build_reparent_plan(request);
        let wait = reparent.wait_for_exit;

        Ok(Self {
            elevation_id: elevation_id.into(),
            rule_id: decision.rule_id.clone(),
            profile_name: "de_elevated_standard".to_owned(),
            mode: TokenMintMode::DeElevate,
            strategy: TokenMintStrategy::CreateRestrictedToken,
            user_sid: request.requester.user_sid.clone(),
            logon_sid: request.requester.logon_sid.clone(),
            logon_id: request.requester.logon_id,
            session_id: request.requester.session_id,
            preserve_user_profile: true,
            preserve_environment: true,
            preserve_network_credentials: true,
            integrity: IntegrityLevel::Medium,
            administrators_enabled: false,
            administrators_deny_only: true,
            groups,
            privileges: spec.privileges,
            owner_sid: request.requester.user_sid.clone(),
            default_dacl: DefaultDaclPolicy {
                allow_user_full: true,
                allow_admins_full: false,
                allow_system_full: true,
                deny_everyone_write: true,
            },
            mandatory_policy: MandatoryPolicy::default(),
            process_dacl: AntiInjectionProcessDacl::strict(wait),
            reparent,
            linked_token_caveat: LinkedTokenCaveat::restricted_de_elevated(),
        })
    }

    /// Produces the expected [`ActualTokenSnapshot`] matching this plan,
    /// primarily for deterministic mocks and tests.
    #[must_use]
    pub fn expected_snapshot(&self) -> ActualTokenSnapshot {
        ActualTokenSnapshot {
            user_sid: self.user_sid.clone(),
            logon_sid: self.logon_sid.clone(),
            session_id: self.session_id,
            integrity: self.integrity,
            groups: self.groups.clone(),
            privileges: self.privileges.clone(),
            owner_sid: self.owner_sid.clone(),
            default_dacl: self.default_dacl,
            mandatory_policy: self.mandatory_policy,
            process_dacl: self.process_dacl,
            actual_parent_pid: Some(self.reparent.parent_process.pid),
        }
    }
}

fn validate_plan_invariants(request: &ElevationRequest) -> Result<(), TokenPlanError> {
    if request
        .requester
        .user_sid
        .trim()
        .eq_ignore_ascii_case(LOCAL_SYSTEM_SID)
    {
        return Err(TokenPlanError::SystemUserForbidden);
    }
    if !is_valid_non_system_sid(&request.requester.user_sid) {
        return Err(TokenPlanError::InvalidUserSid(
            request.requester.user_sid.clone(),
        ));
    }
    if request.requester.session_id == 0 {
        return Err(TokenPlanError::SessionZeroForbidden);
    }
    if !request.parent.has_create_process_handle {
        return Err(TokenPlanError::MissingParentCreateProcessHandle);
    }
    Ok(())
}

fn build_group_list(
    request: &ElevationRequest,
    spec: &TokenSpec,
    de_elevate: bool,
) -> Vec<TokenGroupEntry> {
    let mut seen: BTreeSet<String> = BTreeSet::new();
    let mut groups = Vec::new();

    // Preserve user's own baseline groups, never implicitly carrying
    // Administrators into a standard or de-elevated token.
    for sid in &request.requester.user_groups {
        let lower = sid.trim().to_ascii_lowercase();
        if lower.is_empty() || lower == ADMINISTRATORS_SID.to_ascii_lowercase() {
            continue;
        }
        if seen.insert(lower) {
            groups.push(TokenGroupEntry::enabled_mandatory(sid.trim()));
        }
    }

    // Preserve interactive logon SID for window-station / desktop ACL checks.
    if let Some(ref logon_sid) = request.requester.logon_sid {
        let lower = logon_sid.trim().to_ascii_lowercase();
        if !lower.is_empty() && seen.insert(lower) {
            groups.push(TokenGroupEntry::logon_id(logon_sid.trim()));
        }
    }

    // Handle BUILTIN\Administrators explicitly based on mode and TokenSpec.
    if de_elevate {
        seen.insert(ADMINISTRATORS_SID.to_ascii_lowercase());
        groups.push(TokenGroupEntry::deny_only(ADMINISTRATORS_SID));
    } else if spec.administrators {
        seen.insert(ADMINISTRATORS_SID.to_ascii_lowercase());
        let mut entry = TokenGroupEntry::enabled_mandatory(ADMINISTRATORS_SID);
        entry.attributes.insert(TokenGroupAttr::Owner);
        groups.push(entry);
    }

    // Add profile-specified groups (already stripped of Administrators by TokenProfile::build).
    for sid in &spec.added_groups {
        let lower = sid.trim().to_ascii_lowercase();
        if !lower.is_empty() && seen.insert(lower) {
            groups.push(TokenGroupEntry::enabled_mandatory(sid.trim()));
        }
    }

    groups
}

fn build_reparent_plan(request: &ElevationRequest) -> ReparentPlan {
    let (wait_for_exit, keep_console_open_on_exit) = match &request.path {
        InterceptionPath::PathC(ctx) => (ctx.wait_for_exit, ctx.keep_console_open),
        InterceptionPath::PathA(_) | InterceptionPath::PathB(_) => (false, false),
    };
    ReparentPlan {
        parent_process: request.parent.key,
        required_parent_access: PROCESS_CREATE_PROCESS_ACCESS,
        caller_handle_verified: request.parent.has_create_process_handle,
        inherit_console: request.parent.is_console,
        inherit_std_handles: request.parent.is_console,
        desktop: request.desktop.clone(),
        show_window: request.show_window,
        exact_cmdline: request.cmdline.clone(),
        cwd: request.cwd.clone(),
        wait_for_exit,
        keep_console_open_on_exit,
    }
}

// ---------------------------------------------------------------------------
// Token handle lifecycle, zeroization & TokenBuilder trait
// ---------------------------------------------------------------------------

/// Opaque identifier for a minted token handle owned by the broker.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct TokenHandleId(pub u64);

/// Sensitive token handle material zeroized automatically on drop so transient
/// token buffers are never left in heap memory.
#[derive(Clone, Debug)]
pub struct SensitiveTokenMaterial {
    /// Opaque raw handle/session buffer bytes (never logged or serialized).
    raw_bytes: Vec<u8>,
}

impl Zeroize for SensitiveTokenMaterial {
    fn zeroize(&mut self) {
        self.raw_bytes.zeroize();
    }
}

impl Drop for SensitiveTokenMaterial {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for SensitiveTokenMaterial {}

impl SensitiveTokenMaterial {
    /// Wraps raw token material bytes.
    #[must_use]
    pub fn new(raw_bytes: Vec<u8>) -> Self {
        Self { raw_bytes }
    }

    /// Length of the wrapped buffer, in bytes.
    #[must_use]
    pub fn len(&self) -> usize {
        self.raw_bytes.len()
    }

    /// Whether the wrapped buffer is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.raw_bytes.is_empty()
    }
}

/// A newly minted primary token held briefly by the broker until
/// `CreateProcessAsUserW` finishes, after which it is zeroized and closed.
#[derive(Clone, Debug)]
pub struct MintedToken {
    /// Broker handle identifier for [`TokenBuilder::close_token`].
    pub handle_id: TokenHandleId,
    /// Elevation ID for correlation.
    pub elevation_id: String,
    /// Strategy used to mint this token.
    pub strategy: TokenMintStrategy,
    /// Sensitive material wiped on drop.
    pub material: SensitiveTokenMaterial,
    /// Token attributes as constructed by the builder (verified again against
    /// the actual suspended process token before resume).
    pub snapshot: ActualTokenSnapshot,
}

/// Classification of token-minting failures.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TokenBuildErrorCode {
    /// Broker lacks `SeCreateTokenPrivilege` or required LSA right.
    PrivilegeUnavailable,
    /// Target logon session does not exist or cannot be queried.
    SessionNotFound,
    /// Plan violated an invariant (for example SYSTEM SID or Session 0).
    InvalidPlan,
    /// Underlying Win32 or NTSTATUS call failed.
    OsFailure,
    /// Handle could not be closed cleanly.
    CloseFailed,
}

/// Failure returned by [`TokenBuilder`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TokenBuildError {
    /// Structured error category.
    pub code: TokenBuildErrorCode,
    /// Optional Win32 error code (for broker-error audit events).
    pub win32_error: Option<u32>,
    /// Optional NTSTATUS code (for `NtCreateToken` / LSA failures).
    pub ntstatus: Option<i32>,
    /// Diagnostic message.
    pub message: String,
}

impl fmt::Display for TokenBuildError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:?}: {}", self.code, self.message)?;
        if let Some(w) = self.win32_error {
            write!(f, " (win32=0x{w:08x})")?;
        }
        if let Some(nt) = self.ntstatus {
            write!(f, " (ntstatus=0x{nt:08x})")?;
        }
        Ok(())
    }
}

impl std::error::Error for TokenBuildError {}

/// Safe OS seam for minting and closing primary access tokens.
///
/// The Windows implementation lives behind the allowlisted FFI boundary; all
/// broker orchestration and cross-platform tests operate exclusively against
/// this trait.
pub trait TokenBuilder: Send + Sync {
    /// Mints a new primary token conforming to `plan`.
    ///
    /// # Errors
    ///
    /// Returns [`TokenBuildError`] on invariant violation or OS failure.
    fn mint(&self, plan: &TokenMintPlan) -> Result<MintedToken, TokenBuildError>;

    /// Closes the minted token handle once `CreateProcessAsUserW` completes
    /// (or fails).
    ///
    /// # Errors
    ///
    /// Returns [`TokenBuildError`] if the handle cannot be closed.
    fn close_token(&self, handle_id: TokenHandleId) -> Result<(), TokenBuildError>;
}

/// Fault-injection modes supported by [`MockTokenBuilder`] to verify fail-closed
/// post-creation verification and error handling.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MockTokenFault {
    /// Mint an exact token matching the [`TokenMintPlan`].
    None,
    /// Return a mint error carrying Win32 / NTSTATUS codes.
    FailMint {
        /// Error category.
        code: TokenBuildErrorCode,
        /// Optional Win32 error code.
        win32_error: Option<u32>,
        /// Optional NTSTATUS code.
        ntstatus: Option<i32>,
        /// Error message.
        message: String,
    },
    /// Mutate the minted token's user SID (for example to `S-1-5-18`).
    TamperUserSid(String),
    /// Mutate the minted token's `TokenSessionId` (cross-session leak).
    TamperSessionId(u32),
    /// Mutate the minted token's integrity level.
    TamperIntegrity(IntegrityLevel),
    /// Inject an unexpected privilege (or alter a privilege state).
    InjectPrivilege(Privilege, PrivilegeState),
    /// Drop a privilege from the minted token.
    DropPrivilege(Privilege),
    /// Force `BUILTIN\Administrators` enabled even when not planned.
    InjectAdministratorsEnabled,
    /// Remove `BUILTIN\Administrators` even when planned.
    DropAdministrators,
    /// Mutate the minted token's owner SID.
    TamperOwnerSid(String),
    /// Weaken `DefaultDaclPolicy` to permit `Everyone` write.
    WeakenDefaultDacl,
    /// Weaken `MandatoryPolicy` by disabling `no_write_up`.
    WeakenMandatoryPolicy,
    /// Weaken `AntiInjectionProcessDacl` by allowing medium-integrity VM writes.
    WeakenAntiInjectionDacl,
    /// Tamper the reported parent PID.
    TamperParentPid(u32),
}

/// Deterministic in-memory [`TokenBuilder`] for unit and security-invariant tests.
#[derive(Debug)]
pub struct MockTokenBuilder {
    next_id: AtomicU64,
    fault: Mutex<MockTokenFault>,
    minted_handles: Mutex<Vec<TokenHandleId>>,
    closed_handles: Mutex<Vec<TokenHandleId>>,
}

impl Default for MockTokenBuilder {
    fn default() -> Self {
        Self::new()
    }
}

impl MockTokenBuilder {
    /// Creates a healthy deterministic mock token builder.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            next_id: AtomicU64::new(1),
            fault: Mutex::new(MockTokenFault::None),
            minted_handles: Mutex::new(Vec::new()),
            closed_handles: Mutex::new(Vec::new()),
        }
    }

    /// Configures a deterministic fault or token tamper for subsequent `mint` calls.
    pub fn set_fault(&self, fault: MockTokenFault) {
        if let Ok(mut guard) = self.fault.lock() {
            *guard = fault;
        }
    }

    /// Returns all handle IDs minted so far.
    #[must_use]
    pub fn minted_handles(&self) -> Vec<TokenHandleId> {
        self.minted_handles
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default()
    }

    /// Returns all handle IDs closed so far.
    #[must_use]
    pub fn closed_handles(&self) -> Vec<TokenHandleId> {
        self.closed_handles
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default()
    }

    /// Returns true if every minted token handle has been closed.
    #[must_use]
    pub fn all_handles_closed(&self) -> bool {
        let minted = self.minted_handles();
        let closed = self.closed_handles();
        minted.iter().all(|id| closed.contains(id))
    }
}

impl TokenBuilder for MockTokenBuilder {
    fn mint(&self, plan: &TokenMintPlan) -> Result<MintedToken, TokenBuildError> {
        // Hard safety rail even in mock: refuse malformed SYSTEM or Session 0 plans.
        if plan.user_sid.trim().eq_ignore_ascii_case(LOCAL_SYSTEM_SID) {
            return Err(TokenBuildError {
                code: TokenBuildErrorCode::InvalidPlan,
                win32_error: None,
                ntstatus: None,
                message: "refusing to mint SYSTEM token".to_owned(),
            });
        }
        if plan.session_id == 0 {
            return Err(TokenBuildError {
                code: TokenBuildErrorCode::InvalidPlan,
                win32_error: None,
                ntstatus: None,
                message: "refusing to mint interactive token in session 0".to_owned(),
            });
        }

        let fault = self
            .fault
            .lock()
            .map(|g| g.clone())
            .unwrap_or(MockTokenFault::None);

        let mut snapshot = plan.expected_snapshot();

        match fault {
            MockTokenFault::None => {}
            MockTokenFault::FailMint {
                code,
                win32_error,
                ntstatus,
                message,
            } => {
                return Err(TokenBuildError {
                    code,
                    win32_error,
                    ntstatus,
                    message,
                });
            }
            MockTokenFault::TamperUserSid(sid) => {
                snapshot.user_sid = sid;
            }
            MockTokenFault::TamperSessionId(session_id) => {
                snapshot.session_id = session_id;
            }
            MockTokenFault::TamperIntegrity(integrity) => {
                snapshot.integrity = integrity;
            }
            MockTokenFault::InjectPrivilege(priv_kind, state) => {
                snapshot.privileges.insert(priv_kind, state);
            }
            MockTokenFault::DropPrivilege(priv_kind) => {
                snapshot.privileges.remove(&priv_kind);
            }
            MockTokenFault::InjectAdministratorsEnabled => {
                snapshot
                    .groups
                    .retain(|g| !g.sid.eq_ignore_ascii_case(ADMINISTRATORS_SID));
                snapshot
                    .groups
                    .push(TokenGroupEntry::enabled_mandatory(ADMINISTRATORS_SID));
            }
            MockTokenFault::DropAdministrators => {
                snapshot
                    .groups
                    .retain(|g| !g.sid.eq_ignore_ascii_case(ADMINISTRATORS_SID));
            }
            MockTokenFault::TamperOwnerSid(owner) => {
                snapshot.owner_sid = owner;
            }
            MockTokenFault::WeakenDefaultDacl => {
                snapshot.default_dacl.deny_everyone_write = false;
            }
            MockTokenFault::WeakenMandatoryPolicy => {
                snapshot.mandatory_policy.no_write_up = false;
            }
            MockTokenFault::WeakenAntiInjectionDacl => {
                snapshot.process_dacl.block_vm_write_from_medium = false;
            }
            MockTokenFault::TamperParentPid(pid) => {
                snapshot.actual_parent_pid = Some(pid);
            }
        }

        let id = TokenHandleId(self.next_id.fetch_add(1, Ordering::Relaxed));
        if let Ok(mut guard) = self.minted_handles.lock() {
            guard.push(id);
        }

        let material = SensitiveTokenMaterial::new(
            format!("mock-token:{}:{}", id.0, plan.elevation_id).into_bytes(),
        );

        Ok(MintedToken {
            handle_id: id,
            elevation_id: plan.elevation_id.clone(),
            strategy: plan.strategy,
            material,
            snapshot,
        })
    }

    fn close_token(&self, handle_id: TokenHandleId) -> Result<(), TokenBuildError> {
        if let Ok(mut guard) = self.closed_handles.lock() {
            guard.push(handle_id);
        }
        Ok(())
    }
}

/// Serde adapter for [`IntegrityLevel`].
pub(crate) mod integrity_serde {
    use palisade_policy::context::IntegrityLevel;
    use serde::{Deserialize as _, Deserializer, Serializer};

    pub(crate) fn serialize<S: Serializer>(
        level: &IntegrityLevel,
        s: S,
    ) -> Result<S::Ok, S::Error> {
        s.serialize_str(level.as_str())
    }

    pub(crate) fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<IntegrityLevel, D::Error> {
        let name = String::deserialize(d)?;
        IntegrityLevel::from_name(&name)
            .ok_or_else(|| serde::de::Error::custom(format!("unknown integrity level `{name}`")))
    }
}
