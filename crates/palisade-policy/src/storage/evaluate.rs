//! Storage access evaluation (#178): policies, precedence, device-state
//! rules and the per-volume verdict the file-system filter caches.

use super::catalogue::{DeviceRules, DeviceState};
use super::model::{
    AccessKind, DeviceIdentity, LocalTime, ProgramIdentity, StorageAction, StorageInterface,
    StoragePolicy, StoragePolicyMode, StoragePrecedence, StorageSettings, VirtualDiskTreatment,
};
use crate::model::Timestamp;
use crate::native::simulate::wildcard_match_ci;

/// One access to evaluate.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StorageRequest {
    /// The classified interface.
    pub interface: StorageInterface,
    /// The device's identity.
    pub device: DeviceIdentity,
    /// A per-device override of the tenant's virtual disk treatment.
    pub virtual_override: Option<VirtualDiskTreatment>,
    /// Whether the volume is encrypted; `None` when unknown.
    pub encrypted: Option<bool>,
    /// The access asked for.
    pub access: AccessKind,
    /// The target path, when the access is about one file or folder.
    pub path: Option<String>,
    /// The program asking.
    pub program: ProgramIdentity,
    /// The user's SID.
    pub user: Option<String>,
    /// The computer name.
    pub computer: Option<String>,
    /// Trusted UTC time.
    pub now: Timestamp,
    /// The device's local time, for schedules; `None` when unknown.
    pub local_time: Option<LocalTime>,
}

/// The verdict.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StorageVerdict {
    /// The access proceeds.
    Allow,
    /// The access is refused.
    Deny,
    /// The access proceeds and is reported as one that would be refused.
    Audit,
}

/// Why the verdict was reached.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StorageReason {
    /// A policy decided.
    Policy(String),
    /// The device is banned.
    DeviceBanned,
    /// The device is not approved.
    DeviceUnapproved,
    /// Nothing matched; the access is allowed.
    Default,
}

/// The outcome of one evaluation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StorageDecision {
    /// The verdict.
    pub verdict: StorageVerdict,
    /// Why.
    pub reason: StorageReason,
    /// The device's catalogue state.
    pub device_state: DeviceState,
    /// Whether the user may request access through the approval workflow.
    pub can_request: bool,
    /// Whether a denied listing is shown empty instead of refused.
    pub hide_listing: bool,
    /// Whether the decision is logged.
    pub log: bool,
    /// Whether an allowed read is reported (`storage.read_reported`).
    pub report_read: bool,
}

impl StorageDecision {
    /// Whether the access proceeds.
    #[must_use]
    pub const fn allowed(&self) -> bool {
        !matches!(self.verdict, StorageVerdict::Deny)
    }
}

fn path_matches(patterns: &[String], path: Option<&str>) -> bool {
    patterns.is_empty()
        || path.is_some_and(|p| {
            let p = p.replace('/', "\\");
            patterns
                .iter()
                .any(|pat| wildcard_match_ci(&pat.replace('/', "\\"), &p))
        })
}

fn list_matches(list: &[String], value: Option<&str>) -> bool {
    list.is_empty() || value.is_some_and(|v| list.iter().any(|x| x.eq_ignore_ascii_case(v)))
}

/// Whether `policy` applies to `req` (access, scope and time; not the action).
///
/// A schedule fails closed for permits and open for denies when the local
/// time is unknown, so missing time never widens access.
#[must_use]
pub fn policy_applies(
    policy: &StoragePolicy,
    req: &StorageRequest,
    virtual_as: VirtualDiskTreatment,
) -> bool {
    policy.is_live(req.now)
        && policy.access.covers(req.access)
        && policy
            .interfaces
            .iter()
            .any(|i| i.covers(req.interface, virtual_as))
        && policy.devices.matches(&req.device)
        && policy.programs.matches(&req.program)
        && policy.encryption.matches(req.encrypted)
        && path_matches(&policy.paths, req.path.as_deref())
        && list_matches(&policy.users, req.user.as_deref())
        && list_matches(&policy.computers, req.computer.as_deref())
        && policy
            .schedule
            .as_ref()
            .is_none_or(|s| match req.local_time {
                Some(t) => s.is_open(t),
                None => policy.action == StorageAction::Deny,
            })
}

/// Evaluates one storage access.
///
/// Order: an enforced policy deny, then the banned-device rules, then the
/// unapproved-device rules (lifted only by a matching permit that names the
/// device, such as an approval grant), then permits, then allow.
#[must_use]
pub fn evaluate_storage(
    policies: &[StoragePolicy],
    settings: &StorageSettings,
    rules: &DeviceRules,
    req: &StorageRequest,
) -> StorageDecision {
    let virtual_as = req
        .virtual_override
        .unwrap_or(settings.treat_virtual_disks_as);
    let removable = req.interface.is_removable(virtual_as);
    let (state, _) = if removable || req.interface == StorageInterface::VirtualDisk {
        rules.resolve(&req.device)
    } else {
        (
            DeviceState::Approved,
            super::catalogue::StateSource::Default,
        )
    };

    let mut matching: Vec<&StoragePolicy> = policies
        .iter()
        .filter(|p| policy_applies(p, req, virtual_as))
        .collect();
    matching.sort_by(|a, b| a.priority.cmp(&b.priority).then_with(|| a.id.cmp(&b.id)));

    let decided = match settings.precedence {
        StoragePrecedence::FirstMatch => matching
            .iter()
            .copied()
            .find(|p| p.mode == StoragePolicyMode::Enforce)
            .or_else(|| {
                matching
                    .iter()
                    .copied()
                    .find(|p| p.action == StorageAction::Deny)
            })
            .or_else(|| matching.first().copied()),
        StoragePrecedence::DenyWins => matching
            .iter()
            .copied()
            .find(|p| p.action == StorageAction::Deny && p.mode == StoragePolicyMode::Enforce)
            .or_else(|| {
                matching
                    .iter()
                    .copied()
                    .find(|p| p.action == StorageAction::Deny)
            })
            .or_else(|| matching.first().copied()),
    };

    let base = |verdict, reason, can_request, policy: Option<&StoragePolicy>| StorageDecision {
        verdict,
        reason,
        device_state: state,
        can_request,
        hide_listing: policy.is_some_and(|p| p.hide_denied_listing)
            && matches!(verdict, StorageVerdict::Deny),
        log: policy.is_none_or(|p| p.log),
        report_read: false,
    };

    if let Some(p) = decided.filter(|p| p.action == StorageAction::Deny) {
        let verdict = match p.mode {
            StoragePolicyMode::Enforce => StorageVerdict::Deny,
            StoragePolicyMode::Audit => StorageVerdict::Audit,
        };
        if verdict == StorageVerdict::Deny {
            let can = p.allow_request && state != DeviceState::Banned;
            return base(verdict, StorageReason::Policy(p.id.clone()), can, Some(p));
        }
        // An audited deny does not stop the device-state rules below.
        if let Some(d) = state_rule(settings, state, removable, req.access, &matching) {
            return d;
        }
        return base(verdict, StorageReason::Policy(p.id.clone()), false, Some(p));
    }

    if let Some(d) = state_rule(settings, state, removable, req.access, &matching) {
        return d;
    }

    let mut out = match decided {
        Some(p) => base(
            StorageVerdict::Allow,
            StorageReason::Policy(p.id.clone()),
            false,
            Some(p),
        ),
        None => base(StorageVerdict::Allow, StorageReason::Default, false, None),
    };
    out.report_read = settings.report_reads && removable && req.access == AccessKind::Read;
    out
}

fn state_rule(
    settings: &StorageSettings,
    state: DeviceState,
    removable: bool,
    access: AccessKind,
    matching: &[&StoragePolicy],
) -> Option<StorageDecision> {
    let decision = |reason, can_request| StorageDecision {
        verdict: StorageVerdict::Deny,
        reason,
        device_state: state,
        can_request,
        hide_listing: false,
        log: true,
        report_read: false,
    };
    let banned_blocks = match access {
        AccessKind::Write => settings.block_write_banned,
        AccessKind::Execute => settings.block_execute_banned,
        AccessKind::Read => false,
    };
    if state == DeviceState::Banned && banned_blocks {
        return Some(decision(StorageReason::DeviceBanned, false));
    }
    let unapproved_blocks = match access {
        AccessKind::Write => settings.block_write_unapproved,
        AccessKind::Execute => settings.block_execute_unapproved,
        AccessKind::Read => false,
    };
    let device_permit = matching.iter().any(|p| {
        p.action == StorageAction::Permit
            && p.mode == StoragePolicyMode::Enforce
            && p.devices.is_selected()
    });
    if removable && state.is_unapproved() && unapproved_blocks && !device_permit {
        return Some(decision(
            StorageReason::DeviceUnapproved,
            settings.allow_request_unapproved,
        ));
    }
    None
}

/// The read, write and execute verdicts for a whole volume, which the
/// file-system filter caches at mount.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VolumeVerdict {
    /// Reads.
    pub read: StorageDecision,
    /// Writes.
    pub write: StorageDecision,
    /// Execution.
    pub execute: StorageDecision,
    /// Whether some live policy for this volume depends on per-check facts
    /// (path, program, user, expiry timestamp, or local-time schedule), so
    /// per-file re-evaluation is still needed.
    pub needs_per_file: bool,
}

impl VolumeVerdict {
    /// Whether the volume is mounted read-only: reads allowed, writes denied.
    #[must_use]
    pub const fn is_read_only(&self) -> bool {
        self.read.allowed() && !self.write.allowed()
    }
}

/// Evaluates a whole volume with no path and an unscoped program.
///
/// Policies that name paths or programs are skipped here; any live policy
/// targeting this volume's interface that depends on `paths`, `programs`,
/// `users`, `expires_at`, or `schedule` sets [`VolumeVerdict::needs_per_file`]
/// so callers re-evaluate each access instead of serving a stale cached verdict.
#[must_use]
pub fn evaluate_volume(
    policies: &[StoragePolicy],
    settings: &StorageSettings,
    rules: &DeviceRules,
    base: &StorageRequest,
) -> VolumeVerdict {
    let volume_wide: Vec<StoragePolicy> = policies
        .iter()
        .filter(|p| p.paths.is_empty() && matches!(p.programs, super::ProgramScope::All))
        .cloned()
        .collect();
    let virtual_as = base
        .virtual_override
        .unwrap_or(settings.treat_virtual_disks_as);
    let needs_per_file = policies.iter().any(|p| {
        let dynamic = !p.paths.is_empty()
            || !matches!(p.programs, super::ProgramScope::All)
            || !p.users.is_empty()
            || p.expires_at.is_some()
            || p.schedule.is_some();
        dynamic
            && p.is_live(base.now)
            && p.interfaces
                .iter()
                .any(|i| i.covers(base.interface, virtual_as))
    });
    let at = |access| {
        let req = StorageRequest {
            access,
            path: None,
            ..base.clone()
        };
        evaluate_storage(&volume_wide, settings, rules, &req)
    };
    VolumeVerdict {
        read: at(AccessKind::Read),
        write: at(AccessKind::Write),
        execute: at(AccessKind::Execute),
        needs_per_file,
    }
}
