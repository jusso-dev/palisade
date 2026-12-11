//! Continuous ACL and filesystem safety validator for development-folder roots (#164).
//!
//! Validates every registered development folder on policy apply, every 15 minutes
//! ([`ACL_RECHECK_INTERVAL_SECS`]), and immediately on ETW security-descriptor
//! change notifications. Any non-owner write, DACL-modify, or take-ownership right,
//! junction/symlink, untrusted ancestor reparse point, removable media, network
//! share, or hard-coded denied location immediately suspends the development folder
//! and raises an [`AclGuardAlert`].

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::fmt;

use palisade_core::platform::Clock;
use palisade_policy::dev_folders::{
    AclSafetyStatus, OwnerScope, is_hardcoded_denied_root, is_unc_path, normalize_path,
};
use serde::{Deserialize, Serialize};

/// Periodic ACL re-validation interval: 15 minutes (900 seconds).
pub const ACL_RECHECK_INTERVAL_SECS: i64 = 15 * 60;

/// Well-known security principal classification evaluated for effective rights.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PrincipalKind {
    /// Owning user of the per-user development folder.
    Owner,
    /// `NT AUTHORITY\SYSTEM` (`S-1-5-18`).
    System,
    /// Built-in `Administrators` (`S-1-5-32-544`).
    Administrators,
    /// Approved developer group (permitted to write only when `OwnerScope::SharedGroup`).
    ApprovedGroup(String),
    /// `Everyone` (`S-1-1-0`).
    Everyone,
    /// Built-in `Users` (`S-1-5-32-545`).
    Users,
    /// `Authenticated Users` (`S-1-5-11`).
    AuthenticatedUsers,
    /// `INTERACTIVE` (`S-1-5-4`).
    Interactive,
    /// Any other non-owner principal (SID or account name).
    OtherNonOwner(String),
}

impl PrincipalKind {
    /// Returns `true` if this principal is permitted write/modify rights under `scope`.
    #[must_use]
    pub fn may_write_under(&self, scope: OwnerScope) -> bool {
        match self {
            Self::Owner | Self::System | Self::Administrators => true,
            Self::ApprovedGroup(_) => scope == OwnerScope::SharedGroup,
            Self::Everyone
            | Self::Users
            | Self::AuthenticatedUsers
            | Self::Interactive
            | Self::OtherNonOwner(_) => false,
        }
    }
}

/// Effective NTFS rights evaluated for one principal (equivalent to `GetEffectiveRightsFromAcl` / `AuthzAccessCheck`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EffectiveRights {
    /// `FILE_WRITE_DATA` / `FILE_ADD_FILE`.
    pub write_data: bool,
    /// `FILE_APPEND_DATA` / `FILE_ADD_SUBDIRECTORY`.
    pub append_data: bool,
    /// `WRITE_DAC` (change permissions).
    pub write_dac: bool,
    /// `WRITE_OWNER` (take ownership).
    pub write_owner: bool,
    /// `DELETE` or `FILE_DELETE_CHILD`.
    pub delete: bool,
    /// `GENERIC_WRITE`.
    pub generic_write: bool,
    /// `GENERIC_ALL` / Full Control.
    pub generic_all: bool,
}

impl EffectiveRights {
    /// Returns `true` if any write, delete, permission-change, or take-ownership right is granted.
    #[must_use]
    pub const fn has_write_or_control(&self) -> bool {
        self.write_data
            || self.append_data
            || self.write_dac
            || self.write_owner
            || self.delete
            || self.generic_write
            || self.generic_all
    }
}

/// Effective rights reported for a single principal on a development-folder root.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrincipalRights {
    /// Security principal evaluated.
    pub principal: PrincipalKind,
    /// Computed effective access mask summary.
    pub rights: EffectiveRights,
}

/// Underlying storage volume class of a development-folder root.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VolumeKind {
    /// Fixed local NTFS volume.
    FixedNtfs,
    /// OS-level developer volume (filter still attaches; ACL validation still applies).
    DeveloperVolume,
    /// Removable media (USB / SD / external removable disk; rejected).
    Removable,
    /// Network share or mapped remote volume (rejected).
    NetworkShare,
    /// Unknown or unreadable volume type (fails closed).
    Unknown,
}

/// Filesystem and security-descriptor probe result returned by [`AclInspector`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PathSafetyProbe {
    /// True if the root path itself is a junction or symbolic link.
    pub is_junction_or_symlink: bool,
    /// If any ancestor directory is a reparse point controlled by a non-admin, its path.
    pub ancestor_untrusted_reparse: Option<String>,
    /// Underlying volume class.
    pub volume_kind: VolumeKind,
    /// Canonical SID of the folder owner.
    pub owner_sid: String,
    /// Computed effective permissions for `Everyone`, `Users`, `Authenticated Users`,
    /// `INTERACTIVE`, and any other principals present on the DACL.
    pub effective_rights: Vec<PrincipalRights>,
}

/// Failure returned by [`AclInspector::inspect`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AclInspectError {
    /// Human-readable error detail.
    pub message: String,
}

impl AclInspectError {
    /// Creates an inspection error with `message`.
    #[must_use]
    pub fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }
}

impl fmt::Display for AclInspectError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for AclInspectError {}

/// Trait seam abstracting OS effective-rights and reparse-point inspection.
///
/// Production Windows implementations back this with `GetEffectiveRightsFromAcl` /
/// `AuthzAccessCheck`, `GetFileAttributesW`, and volume-type queries; unit tests
/// supply deterministic in-memory probes across all platforms.
pub trait AclInspector {
    /// Inspects the resolved root folder and returns its filesystem and ACL safety facts.
    ///
    /// # Errors
    ///
    /// Returns [`AclInspectError`] if the root cannot be opened or queried (treated
    /// fail-closed by [`DevFolderAclGuard`]).
    fn inspect(&self, root_path: &str) -> Result<PathSafetyProbe, AclInspectError>;
}

/// Reason a development-folder root was suspended by [`DevFolderAclGuard`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AclViolationKind {
    /// A non-owner principal has write, delete, `WRITE_DAC`, or `WRITE_OWNER` access.
    NonOwnerWriteAccess {
        /// Offending security principal.
        principal: PrincipalKind,
        /// Observed effective rights.
        rights: EffectiveRights,
    },
    /// Root is a junction or symbolic link.
    JunctionOrSymlink,
    /// An ancestor path segment is a reparse point controlled by a non-admin.
    UntrustedAncestorReparse {
        /// Path of the offending ancestor.
        ancestor: String,
    },
    /// Root resides on removable media.
    RemovableMedia,
    /// Root resides on a network share or UNC path.
    NetworkShare,
    /// Volume type could not be verified as fixed NTFS or developer volume.
    UnsupportedVolume,
    /// Root resolves to a hard-coded denied folder (Downloads, Desktop, Temp, browser/email cache).
    HardcodedDeniedLocation {
        /// Denied location description.
        reason: String,
    },
    /// OS inspection failed (fail-closed suspension).
    InspectionFailed {
        /// Error detail.
        error: String,
    },
}

/// What triggered an ACL validation pass.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ValidationTrigger {
    /// Policy application or reload.
    PolicyApply,
    /// Periodic 15-minute continuous check.
    Periodic15Min,
    /// ETW security-descriptor change notification.
    SecurityDescriptorChange,
}

/// Event and console alert emitted whenever a development folder fails ACL/safety validation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AclGuardAlert {
    /// Event identifier (`dev_folder.acl_suspended`).
    pub event_type: String,
    /// Suspended development-folder policy identifier.
    pub dev_folder_id: String,
    /// Resolved root path that failed validation.
    pub root_path: String,
    /// Validation trigger that detected the violation.
    pub trigger: ValidationTrigger,
    /// One or more safety violations detected.
    pub violations: Vec<AclViolationKind>,
    /// Always `true`: violations immediately suspend the development folder.
    pub suspended: bool,
    /// UTC timestamp in whole seconds when the violation was detected.
    pub timestamp_secs: i64,
}

/// Result of a single validation pass on a development folder.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ValidationOutcome {
    /// Resulting ACL safety state for policy evaluation.
    pub status: AclSafetyStatus,
    /// Raised alert when suspended (`None` when safe).
    pub alert: Option<AclGuardAlert>,
}

/// Tracked per-folder guard state inside [`DevFolderAclGuard`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FolderGuardState {
    /// Resolved root path being monitored.
    pub root_path: String,
    /// Ownership scope (`per_user` or `shared_group`).
    pub owner_scope: OwnerScope,
    /// Current safety state consumed by `DevFolderEvaluator`.
    pub status: AclSafetyStatus,
    /// UTC timestamp (seconds) of the last completed validation.
    pub last_checked_secs: Option<i64>,
    /// Most recent suspension alert, if any.
    pub last_alert: Option<AclGuardAlert>,
}

/// Continuous ACL and filesystem safety monitor for registered development folders (#164).
pub struct DevFolderAclGuard<I: AclInspector> {
    inspector: I,
    folders: BTreeMap<String, FolderGuardState>,
}

impl<I: AclInspector> DevFolderAclGuard<I> {
    /// Creates a new guard backed by `inspector`.
    #[must_use]
    pub fn new(inspector: I) -> Self {
        Self {
            inspector,
            folders: BTreeMap::new(),
        }
    }

    /// Mutable access to the underlying inspector (useful in tests for simulating ACL mutations).
    pub fn inspector_mut(&mut self) -> &mut I {
        &mut self.inspector
    }

    /// Registers a development folder on policy apply and validates it immediately.
    pub fn on_policy_apply(
        &mut self,
        dev_folder_id: impl Into<String>,
        root_path: impl Into<String>,
        owner_scope: OwnerScope,
        clock: &dyn Clock,
    ) -> ValidationOutcome {
        let now_secs = clock.now_utc().unix_secs();
        let id = dev_folder_id.into();
        let root = normalize_path(&root_path.into());
        self.folders.insert(
            id.clone(),
            FolderGuardState {
                root_path: root,
                owner_scope,
                status: AclSafetyStatus::Unchecked,
                last_checked_secs: None,
                last_alert: None,
            },
        );
        self.validate_registered(&id, ValidationTrigger::PolicyApply, now_secs)
    }

    /// Handles an ETW security-descriptor change event for `dev_folder_id` immediately.
    pub fn on_security_descriptor_change(
        &mut self,
        dev_folder_id: &str,
        clock: &dyn Clock,
    ) -> Option<ValidationOutcome> {
        if !self.folders.contains_key(dev_folder_id) {
            return None;
        }
        let now_secs = clock.now_utc().unix_secs();
        Some(self.validate_registered(
            dev_folder_id,
            ValidationTrigger::SecurityDescriptorChange,
            now_secs,
        ))
    }

    /// Runs the periodic 15-minute continuous check for every due development folder.
    ///
    /// Returns alerts emitted during this tick.
    pub fn tick(&mut self, clock: &dyn Clock) -> Vec<AclGuardAlert> {
        let now_secs = clock.now_utc().unix_secs();
        let due_ids: Vec<String> = self
            .folders
            .iter()
            .filter(|(_, st)| match st.last_checked_secs {
                None => true,
                Some(last) => now_secs.saturating_sub(last) >= ACL_RECHECK_INTERVAL_SECS,
            })
            .map(|(id, _)| id.clone())
            .collect();

        let mut alerts = Vec::new();
        for id in due_ids {
            let outcome = self.validate_registered(&id, ValidationTrigger::Periodic15Min, now_secs);
            if let Some(alert) = outcome.alert {
                alerts.push(alert);
            }
        }
        alerts
    }

    /// Current ACL safety state for `dev_folder_id` (returns [`AclSafetyStatus::Unchecked`] if unknown).
    #[must_use]
    pub fn status(&self, dev_folder_id: &str) -> AclSafetyStatus {
        self.folders
            .get(dev_folder_id)
            .map_or(AclSafetyStatus::Unchecked, |s| s.status.clone())
    }

    /// Full tracked state for `dev_folder_id`, if registered.
    #[must_use]
    pub fn folder_state(&self, dev_folder_id: &str) -> Option<&FolderGuardState> {
        self.folders.get(dev_folder_id)
    }

    fn validate_registered(
        &mut self,
        dev_folder_id: &str,
        trigger: ValidationTrigger,
        now_secs: i64,
    ) -> ValidationOutcome {
        let Some((root_path, owner_scope)) = self
            .folders
            .get(dev_folder_id)
            .map(|s| (s.root_path.clone(), s.owner_scope))
        else {
            return ValidationOutcome {
                status: AclSafetyStatus::Unchecked,
                alert: None,
            };
        };

        let violations = evaluate_root_safety(&self.inspector, &root_path, owner_scope);
        let outcome = if violations.is_empty() {
            ValidationOutcome {
                status: AclSafetyStatus::Safe,
                alert: None,
            }
        } else {
            let summary = summarize_violations(&violations);
            let alert = AclGuardAlert {
                event_type: "dev_folder.acl_suspended".to_owned(),
                dev_folder_id: dev_folder_id.to_owned(),
                root_path,
                trigger,
                violations,
                suspended: true,
                timestamp_secs: now_secs,
            };
            ValidationOutcome {
                status: AclSafetyStatus::Suspended { reason: summary },
                alert: Some(alert),
            }
        };

        if let Some(state) = self.folders.get_mut(dev_folder_id) {
            state.status = outcome.status.clone();
            state.last_checked_secs = Some(now_secs);
            if outcome.alert.is_some() {
                state.last_alert.clone_from(&outcome.alert);
            }
        }
        outcome
    }
}

fn evaluate_root_safety<I: AclInspector>(
    inspector: &I,
    root_path: &str,
    owner_scope: OwnerScope,
) -> Vec<AclViolationKind> {
    let mut violations = Vec::new();

    if is_unc_path(root_path) {
        violations.push(AclViolationKind::NetworkShare);
    }
    if let Some(reason) = is_hardcoded_denied_root(root_path) {
        violations.push(AclViolationKind::HardcodedDeniedLocation {
            reason: reason.to_owned(),
        });
    }

    match inspector.inspect(root_path) {
        Ok(probe) => {
            if probe.is_junction_or_symlink {
                violations.push(AclViolationKind::JunctionOrSymlink);
            }
            if let Some(ancestor) = probe.ancestor_untrusted_reparse {
                violations.push(AclViolationKind::UntrustedAncestorReparse { ancestor });
            }
            match probe.volume_kind {
                VolumeKind::FixedNtfs | VolumeKind::DeveloperVolume => {}
                VolumeKind::Removable => violations.push(AclViolationKind::RemovableMedia),
                VolumeKind::NetworkShare => {
                    if !violations.contains(&AclViolationKind::NetworkShare) {
                        violations.push(AclViolationKind::NetworkShare);
                    }
                }
                VolumeKind::Unknown => violations.push(AclViolationKind::UnsupportedVolume),
            }
            for entry in probe.effective_rights {
                if !entry.principal.may_write_under(owner_scope)
                    && entry.rights.has_write_or_control()
                {
                    violations.push(AclViolationKind::NonOwnerWriteAccess {
                        principal: entry.principal,
                        rights: entry.rights,
                    });
                }
            }
        }
        Err(err) => {
            violations.push(AclViolationKind::InspectionFailed { error: err.message });
        }
    }

    violations
}

fn summarize_violations(violations: &[AclViolationKind]) -> String {
    violations
        .iter()
        .map(|v| match v {
            AclViolationKind::NonOwnerWriteAccess { principal, .. } => {
                format!("non-owner write/control access granted to {principal:?}")
            }
            AclViolationKind::JunctionOrSymlink => "root is a junction or symbolic link".to_owned(),
            AclViolationKind::UntrustedAncestorReparse { ancestor } => {
                format!("untrusted ancestor reparse point at {ancestor}")
            }
            AclViolationKind::RemovableMedia => "root resides on removable media".to_owned(),
            AclViolationKind::NetworkShare => "root resides on a network share".to_owned(),
            AclViolationKind::UnsupportedVolume => {
                "root volume type is unknown or unsupported".to_owned()
            }
            AclViolationKind::HardcodedDeniedLocation { reason } => {
                format!("hard-coded denied location: {reason}")
            }
            AclViolationKind::InspectionFailed { error } => {
                format!("ACL inspection failed: {error}")
            }
        })
        .collect::<Vec<_>>()
        .join("; ")
}

// ---------------------------------------------------------------------------
// Hardened per-user root provisioning helper plan (`pal devfolder provision`)
// ---------------------------------------------------------------------------

/// One explicit Access Control Entry in a hardened [`ProvisionPlan`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProvisionAce {
    /// Principal receiving this ACE.
    pub principal: PrincipalKind,
    /// Canonical Windows SID (for example `S-1-5-18`, `S-1-5-32-544`, or user SID).
    pub sid: String,
    /// Granted rights string (for example `"FullControl"`).
    pub rights: String,
    /// Inheritance flags (`"ContainerInherit,ObjectInherit"`).
    pub inheritance: String,
}

/// Hardened per-user development-folder provisioning plan (`owner + SYSTEM + Administrators`, inheritance disabled).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProvisionPlan {
    /// Normalized absolute directory path to create and harden.
    pub root_path: String,
    /// Owning user SID.
    pub owner_sid: String,
    /// Always `true`: disables NTFS DACL inheritance (`PROTECTED_DACL_SECURITY_INFORMATION`).
    pub disable_inheritance: bool,
    /// Always `true`: strips all inherited ACEs (including `Users` and `Authenticated Users`).
    pub remove_inherited_aces: bool,
    /// Explicit ACE list (strictly owner, SYSTEM, Administrators).
    pub aces: Vec<ProvisionAce>,
}

/// Error returned when constructing or executing a [`ProvisionPlan`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ProvisionError {
    /// Root path is empty, relative, UNC, or contains wildcards.
    InvalidRootPath(String),
    /// Root path targets a hard-coded denied location.
    DeniedLocation(String),
    /// Owner SID is empty or malformed.
    InvalidOwnerSid(String),
    /// OS provisioning executor reported an error.
    ExecutionFailed(String),
}

impl fmt::Display for ProvisionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidRootPath(p) => write!(f, "invalid provisioning root path: {p}"),
            Self::DeniedLocation(r) => write!(f, "refusing to provision denied location: {r}"),
            Self::InvalidOwnerSid(s) => write!(f, "invalid owner SID: {s}"),
            Self::ExecutionFailed(e) => write!(f, "provisioning execution failed: {e}"),
        }
    }
}

impl std::error::Error for ProvisionError {}

/// Builds a hardened per-user provisioning plan for `root_path` owned by `owner_sid`.
///
/// The plan enforces:
/// - `disable_inheritance = true`, `remove_inherited_aces = true`
/// - explicit ACEs strictly for `owner_sid`, `SYSTEM` (`S-1-5-18`), and
///   `Administrators` (`S-1-5-32-544`) — never `Users`, `Everyone`,
///   `Authenticated Users`, or `INTERACTIVE`.
///
/// # Errors
///
/// Rejects relative paths, UNC paths, wildcard paths, hard-coded denied locations,
/// and empty/malformed owner SIDs.
pub fn build_provision_plan(
    root_path: &str,
    owner_sid: &str,
) -> Result<ProvisionPlan, ProvisionError> {
    let norm = normalize_path(root_path);
    let bytes = norm.as_bytes();
    let is_abs_drive =
        bytes.len() >= 3 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' && bytes[2] == b'\\';
    if norm.is_empty()
        || is_unc_path(&norm)
        || !is_abs_drive
        || norm.contains('*')
        || norm.contains('?')
    {
        return Err(ProvisionError::InvalidRootPath(root_path.to_owned()));
    }
    if let Some(reason) = is_hardcoded_denied_root(&norm) {
        return Err(ProvisionError::DeniedLocation(reason.to_owned()));
    }
    let sid = owner_sid.trim();
    if sid.is_empty() || !sid.starts_with("S-1-") {
        return Err(ProvisionError::InvalidOwnerSid(owner_sid.to_owned()));
    }

    Ok(ProvisionPlan {
        root_path: norm,
        owner_sid: sid.to_owned(),
        disable_inheritance: true,
        remove_inherited_aces: true,
        aces: vec![
            ProvisionAce {
                principal: PrincipalKind::Owner,
                sid: sid.to_owned(),
                rights: "FullControl".to_owned(),
                inheritance: "ContainerInherit,ObjectInherit".to_owned(),
            },
            ProvisionAce {
                principal: PrincipalKind::System,
                sid: "S-1-5-18".to_owned(),
                rights: "FullControl".to_owned(),
                inheritance: "ContainerInherit,ObjectInherit".to_owned(),
            },
            ProvisionAce {
                principal: PrincipalKind::Administrators,
                sid: "S-1-5-32-544".to_owned(),
                rights: "FullControl".to_owned(),
                inheritance: "ContainerInherit,ObjectInherit".to_owned(),
            },
        ],
    })
}

/// Trait seam for applying a hardened [`ProvisionPlan`] on the host OS.
pub trait ProvisionExecutor {
    /// Creates `plan.root_path` (if missing), sets owner, disables inheritance, and applies `plan.aces`.
    ///
    /// # Errors
    ///
    /// Returns [`ProvisionError::ExecutionFailed`] if the host OS rejects directory creation or ACL hardening.
    fn apply(&self, plan: &ProvisionPlan) -> Result<(), ProvisionError>;
}
