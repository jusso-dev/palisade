//! Storage access requests and time-boxed approval grants (#178).
//!
//! A blocked user asks for access from the tray; the request is routed to
//! the approval workflow; on approval the server turns it into a scoped
//! permit policy (device serial + user + computer + expiry).

use serde::{Deserialize, Serialize};

use super::model::{
    AccessKind, DeviceIdentity, DevicePattern, DeviceScope, EncryptionFilter, MAX_STORAGE_TEXT,
    ProgramScope, StorageAccess, StorageAction, StorageInterface, StoragePolicy, StoragePolicyMode,
};
use crate::model::Timestamp;

/// Shortest grant: 5 minutes.
pub const MIN_GRANT_SECS: i64 = 5 * 60;

/// Longest grant: 30 days.
pub const MAX_GRANT_SECS: i64 = 30 * 86_400;

/// Priority given to grant policies, so they sort ahead of tenant permits.
pub const GRANT_PRIORITY: i32 = -1_000;

/// A user's request for storage access.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StorageAccessRequest {
    /// Request ID, assigned by the agent.
    pub id: String,
    /// The device.
    pub device: DeviceIdentity,
    /// The interface it is on.
    pub interface: StorageInterface,
    /// The access wanted.
    pub access: StorageAccess,
    /// The requested duration in seconds.
    pub duration_secs: i64,
    /// The user's reason.
    pub justification: String,
    /// The user's SID.
    pub user: String,
    /// The computer name.
    pub computer: String,
    /// When the request was made.
    pub requested_at: Timestamp,
}

/// Why a request or grant was refused.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ApprovalError {
    /// The device reports no serial, so a grant cannot be pinned to it.
    NoSerial,
    /// The device serial is too long or contains wildcard/control characters.
    BadSerial,
    /// A required text field is empty or too long.
    BadText(&'static str),
    /// The duration is outside [`MIN_GRANT_SECS`]..=[`MAX_GRANT_SECS`].
    BadDuration,
    /// Execute access cannot be granted through a storage request; it is an
    /// execution-control decision.
    ExecuteNotGrantable,
    /// The approver tried to widen the request.
    Widened,
    /// The expiry is out of range.
    BadExpiry,
}

impl core::fmt::Display for ApprovalError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::NoSerial => f.write_str("the device reports no serial number"),
            Self::BadSerial => {
                f.write_str("the device serial is too long or contains disallowed characters")
            }
            Self::BadText(field) => write!(f, "`{field}` is empty or too long"),
            Self::BadDuration => write!(
                f,
                "duration must be between {MIN_GRANT_SECS} and {MAX_GRANT_SECS} seconds"
            ),
            Self::ExecuteNotGrantable => {
                f.write_str("execute access is not granted through storage requests")
            }
            Self::Widened => f.write_str("an approval may narrow a request but not widen it"),
            Self::BadExpiry => f.write_str("the expiry is out of range"),
        }
    }
}

impl std::error::Error for ApprovalError {}

fn bounded(s: &str) -> bool {
    !s.trim().is_empty() && s.len() <= MAX_STORAGE_TEXT
}

impl StorageAccessRequest {
    /// Checks the request before it is queued.
    ///
    /// # Errors
    ///
    /// The first problem found.
    pub fn validate(&self) -> Result<(), ApprovalError> {
        let serial = self
            .device
            .serial
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .ok_or(ApprovalError::NoSerial)?;
        if serial.len() > MAX_STORAGE_TEXT
            || serial.chars().any(|c| {
                matches!(c, '*' | '?') || c.is_control() || crate::validate::is_bidi_control(c)
            })
        {
            return Err(ApprovalError::BadSerial);
        }
        for (field, value) in [
            ("id", &self.id),
            ("justification", &self.justification),
            ("user", &self.user),
            ("computer", &self.computer),
        ] {
            if !bounded(value) {
                return Err(ApprovalError::BadText(field));
            }
        }
        if !(MIN_GRANT_SECS..=MAX_GRANT_SECS).contains(&self.duration_secs) {
            return Err(ApprovalError::BadDuration);
        }
        if self.access == StorageAccess::Execute {
            return Err(ApprovalError::ExecuteNotGrantable);
        }
        Ok(())
    }
}

/// An approver's decision on a request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ApprovalDecision {
    /// The approver.
    pub approver: String,
    /// When the decision was made.
    pub decided_at: Timestamp,
    /// The access granted; `None` grants what was asked.
    pub access: Option<StorageAccess>,
    /// The duration granted; `None` grants what was asked.
    pub duration_secs: Option<i64>,
}

const fn narrower_or_equal(granted: StorageAccess, asked: StorageAccess) -> bool {
    matches!(
        (granted, asked),
        (
            StorageAccess::Read,
            StorageAccess::Read | StorageAccess::ReadWrite
        ) | (
            StorageAccess::Write,
            StorageAccess::Write | StorageAccess::ReadWrite
        ) | (StorageAccess::ReadWrite, StorageAccess::ReadWrite)
    )
}

/// Turns an approved request into a scoped permit policy that expires.
///
/// The policy is pinned to the device's vendor, product and serial, the
/// requesting user and computer, and the interface. The clock starts when
/// the approver decides, not when the user asked.
///
/// # Errors
///
/// When the request is invalid, or the approver widened the access or
/// the duration.
pub fn grant_policy(
    req: &StorageAccessRequest,
    decision: &ApprovalDecision,
) -> Result<StoragePolicy, ApprovalError> {
    req.validate()?;
    if !bounded(&decision.approver) {
        return Err(ApprovalError::BadText("approver"));
    }
    let access = decision.access.unwrap_or(req.access);
    if !narrower_or_equal(access, req.access) {
        return Err(ApprovalError::Widened);
    }
    let duration = decision.duration_secs.unwrap_or(req.duration_secs);
    if duration > req.duration_secs {
        return Err(ApprovalError::Widened);
    }
    if !(MIN_GRANT_SECS..=MAX_GRANT_SECS).contains(&duration) {
        return Err(ApprovalError::BadDuration);
    }
    let expires_at = decision
        .decided_at
        .0
        .checked_add(duration)
        .and_then(Timestamp::checked)
        .ok_or(ApprovalError::BadExpiry)?;
    let serial = req
        .device
        .serial
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or(ApprovalError::NoSerial)?
        .to_owned();
    Ok(StoragePolicy {
        id: format!("grant:{}", req.id),
        name: format!("Approved by {} for request {}", decision.approver, req.id),
        enabled: true,
        action: StorageAction::Permit,
        access,
        interfaces: vec![req.interface],
        devices: DeviceScope::Selected(vec![DevicePattern {
            vendor_id: req.device.vendor_id,
            product_id: req.device.product_id,
            serial: Some(serial),
            exact_serial: true,
            instance_id_pattern: None,
            friendly_name_pattern: None,
        }]),
        programs: ProgramScope::All,
        encryption: EncryptionFilter::Any,
        paths: Vec::new(),
        users: vec![req.user.clone()],
        computers: vec![req.computer.clone()],
        schedule: None,
        expires_at: Some(expires_at),
        log: true,
        allow_request: false,
        hide_denied_listing: false,
        priority: GRANT_PRIORITY,
        mode: StoragePolicyMode::Enforce,
    })
}

/// Whether `access` is one a request for `asked` would cover (for the tray).
#[must_use]
pub const fn request_covers(asked: StorageAccess, access: AccessKind) -> bool {
    asked.covers(access)
}

/// Drops grant policies that have expired at `now`. Returns how many went.
pub fn prune_expired(policies: &mut Vec<StoragePolicy>, now: Timestamp) -> usize {
    let before = policies.len();
    policies.retain(|p| !(p.id.starts_with("grant:") && p.expires_at.is_some_and(|t| now >= t)));
    before - policies.len()
}
