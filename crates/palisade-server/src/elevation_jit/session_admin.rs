//! Opt-in compatibility modes for JIT elevation (#158):
//!
//! 1. **Session-wide temporary admin** (Mode A): adds a user to local
//!    Administrators for `2m..=24h` with configurable extensions (`0..=5`,
//!    each `<= 1h`), optional user self-end, `preserve_during_screen_lock`
//!    toggle, T-5m / T-1m warnings, forced teardown & cleanup-failure
//!    alerting, and mandatory privileged-group protection & tamper-guard
//!    enforcement. One open request/session per user per device at a time.
//! 2. **One-time ephemeral local admin account** (Mode B): provisions a
//!    temporary `palisade-elev-<random>` local account with a random
//!    `>= 32`-character complex password (never stored in plaintext in
//!    grants or events), single-use/time-boxed, per-file targets ONLY
//!    (session-wide use is forbidden), with attribution to the requesting
//!    user and automatic disable + delete on expiry or exit.
//!
//! Both modes are **explicitly opt-in (disabled by default)** and every
//! grant and event is hard-stamped `e8_compliant = false` so compliance
//! evidence clearly separates them from compliant per-process JIT grants.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::fmt;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use super::grants::{
    DEFAULT_EXPIRY_WARNINGS_SECS, GrantTarget, validate_optional_text, validate_required_text,
};

/// Minimum session-admin duration: 2 minutes (#158).
pub const MIN_SESSION_ADMIN_DURATION_SECS: u64 = 120;
/// Maximum session-admin duration: 24 hours (#158).
pub const MAX_SESSION_ADMIN_DURATION_SECS: u64 = 24 * 3_600;
/// Default session-admin duration: 30 minutes.
pub const DEFAULT_SESSION_ADMIN_DURATION_SECS: u64 = 1_800;
/// Maximum allowed session extensions (#158).
pub const MAX_SESSION_EXTENSIONS: u8 = 5;
/// Maximum duration of a single session extension: 1 hour (#158).
pub const MAX_EXTENSION_SECS: u64 = 3_600;
/// Minimum ephemeral admin account password length (#158).
pub const MIN_EPHEMERAL_PASSWORD_LEN: usize = 32;
/// Maximum ephemeral admin grant duration: 24 hours.
pub const MAX_EPHEMERAL_DURATION_SECS: u64 = 24 * 3_600;
/// Default ephemeral admin grant duration: 1 hour.
pub const DEFAULT_EPHEMERAL_DURATION_SECS: u64 = 3_600;
/// Account name prefix matching `palisade-agent::privilege::EPHEMERAL_ACCOUNT_PREFIX`.
pub const EPHEMERAL_ACCOUNT_PREFIX: &str = "palisade-elev-";
/// Maximum number of compatibility-mode audit events retained per tenant in
/// persisted state.
pub const MAX_COMPAT_EVENTS_HISTORY: usize = 10_000;

/// Per-tenant opt-in policy for Compatibility Mode A (session-wide temporary
/// admin). Off by default (`enabled: false`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct SessionAdminPolicy {
    /// Explicitly opt-in (`allow_session_admin`); disabled by default.
    pub enabled: bool,
    /// Minimum session duration in seconds (`>= 120`).
    pub min_duration_secs: u64,
    /// Maximum session duration in seconds (`<= 86_400`).
    pub max_duration_secs: u64,
    /// Default session duration in seconds.
    pub default_duration_secs: u64,
    /// Maximum number of extensions allowed per session (`0..=5`).
    pub extensions_max: u8,
    /// Maximum length of each extension in seconds (`<= 3_600`).
    pub max_extension_secs: u64,
    /// Whether the user may end their own session early.
    pub user_can_end_early: bool,
    /// Whether temporary admin membership is preserved during screen lock.
    pub preserve_during_screen_lock: bool,
    /// Whether processes launched during the session are terminated at end.
    pub terminate_session_processes_at_end: bool,
    /// Whether forced logoff is triggered at session end/expiry.
    pub force_logoff_at_end: bool,
    /// Warning thresholds before expiry in seconds (default `[300, 60]`).
    pub warn_before_expiry_secs: Vec<u64>,
    /// Privileged-group protection always stays enforced during sessions.
    pub privileged_group_protection_enforced: bool,
    /// Agent tamper-guard always stays enforced during sessions.
    pub tamper_guard_enforced: bool,
}

impl Default for SessionAdminPolicy {
    fn default() -> Self {
        Self {
            enabled: false,
            min_duration_secs: MIN_SESSION_ADMIN_DURATION_SECS,
            max_duration_secs: MAX_SESSION_ADMIN_DURATION_SECS,
            default_duration_secs: DEFAULT_SESSION_ADMIN_DURATION_SECS,
            extensions_max: 2,
            max_extension_secs: MAX_EXTENSION_SECS,
            user_can_end_early: true,
            preserve_during_screen_lock: false,
            terminate_session_processes_at_end: true,
            force_logoff_at_end: false,
            warn_before_expiry_secs: DEFAULT_EXPIRY_WARNINGS_SECS.to_vec(),
            privileged_group_protection_enforced: true,
            tamper_guard_enforced: true,
        }
    }
}

impl SessionAdminPolicy {
    /// Validates bounds and enforces non-negotiable security invariants
    /// (privileged-group protection and tamper-guard cannot be turned off).
    ///
    /// # Errors
    ///
    /// Returns [`CompatError::InvalidPolicy`] if bounds are invalid or a
    /// caller attempts to disable privileged-group protection or tamper-guard.
    pub fn validate(&self) -> Result<(), CompatError> {
        if self.min_duration_secs < MIN_SESSION_ADMIN_DURATION_SECS {
            return Err(CompatError::InvalidPolicy(format!(
                "min_duration_secs must be at least {MIN_SESSION_ADMIN_DURATION_SECS}s (2m)"
            )));
        }
        if self.max_duration_secs > MAX_SESSION_ADMIN_DURATION_SECS
            || self.max_duration_secs < self.min_duration_secs
        {
            return Err(CompatError::InvalidPolicy(format!(
                "max_duration_secs must be between min_duration_secs and {MAX_SESSION_ADMIN_DURATION_SECS}s (24h)"
            )));
        }
        if self.default_duration_secs < self.min_duration_secs
            || self.default_duration_secs > self.max_duration_secs
        {
            return Err(CompatError::InvalidPolicy(
                "default_duration_secs must be within [min_duration_secs, max_duration_secs]"
                    .to_owned(),
            ));
        }
        if self.extensions_max > MAX_SESSION_EXTENSIONS {
            return Err(CompatError::InvalidPolicy(format!(
                "extensions_max cannot exceed {MAX_SESSION_EXTENSIONS}"
            )));
        }
        if self.max_extension_secs == 0 || self.max_extension_secs > MAX_EXTENSION_SECS {
            return Err(CompatError::InvalidPolicy(format!(
                "max_extension_secs must be between 1s and {MAX_EXTENSION_SECS}s (1h)"
            )));
        }
        if !self.privileged_group_protection_enforced {
            return Err(CompatError::InvalidPolicy(
                "privileged_group_protection_enforced cannot be disabled during session admin"
                    .to_owned(),
            ));
        }
        if !self.tamper_guard_enforced {
            return Err(CompatError::InvalidPolicy(
                "tamper_guard_enforced cannot be disabled during session admin".to_owned(),
            ));
        }
        Ok(())
    }
}

/// Per-tenant opt-in policy for Compatibility Mode B (one-time ephemeral local
/// admin account). Off by default (`enabled: false`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct EphemeralAdminPolicy {
    /// Explicitly opt-in; disabled by default.
    pub enabled: bool,
    /// Maximum lifetime of an ephemeral admin grant (default 1h, max 24h).
    pub max_duration_secs: u64,
    /// Minimum generated password length (`>= 32`).
    pub min_password_len: usize,
}

impl Default for EphemeralAdminPolicy {
    fn default() -> Self {
        Self {
            enabled: false,
            max_duration_secs: DEFAULT_EPHEMERAL_DURATION_SECS,
            min_password_len: MIN_EPHEMERAL_PASSWORD_LEN,
        }
    }
}

impl EphemeralAdminPolicy {
    /// Validates policy bounds.
    ///
    /// # Errors
    ///
    /// Returns [`CompatError::InvalidPolicy`] when bounds are out of range.
    pub fn validate(&self) -> Result<(), CompatError> {
        if self.max_duration_secs < 60 || self.max_duration_secs > MAX_EPHEMERAL_DURATION_SECS {
            return Err(CompatError::InvalidPolicy(format!(
                "ephemeral max_duration_secs must be between 60s and {MAX_EPHEMERAL_DURATION_SECS}s"
            )));
        }
        if self.min_password_len < MIN_EPHEMERAL_PASSWORD_LEN {
            return Err(CompatError::InvalidPolicy(format!(
                "ephemeral min_password_len must be at least {MIN_EPHEMERAL_PASSWORD_LEN}"
            )));
        }
        Ok(())
    }
}

/// Combined tenant compatibility-mode opt-in policies.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct CompatPolicies {
    /// Mode A: session-wide temporary local admin.
    pub session_admin: SessionAdminPolicy,
    /// Mode B: one-time ephemeral local admin account.
    pub ephemeral_admin: EphemeralAdminPolicy,
}

/// Lifecycle state of a session-wide temporary admin grant.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum SessionAdminStatus {
    /// Requested and awaiting administrator approval.
    Pending,
    /// Active: user has temporary local Administrators membership.
    Active,
    /// User ended their own session early.
    EndedByUser,
    /// Session expired and teardown completed cleanly.
    Expired,
    /// Revoked by an administrator and torn down cleanly.
    Revoked,
    /// Teardown attempted, but removal or verification failed (alert raised).
    CleanupFailed,
}

impl SessionAdminStatus {
    /// Whether this grant still counts as an open request or active session.
    #[must_use]
    pub const fn is_open(self) -> bool {
        matches!(self, Self::Pending | Self::Active)
    }
}

/// Session-wide temporary local admin grant (Compatibility Mode A, #158).
///
/// Always carries `e8_compliant == false`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct SessionAdminGrant {
    /// Unique grant identifier.
    pub id: String,
    /// Owning tenant identifier.
    pub tenant_id: String,
    /// User SID temporarily added to local Administrators.
    pub user_sid: String,
    /// Target enrolled device ID.
    pub device_id: String,
    /// Current lifecycle state.
    pub status: SessionAdminStatus,
    /// Initial approved duration in seconds (`120..=86_400`).
    pub duration_secs: u64,
    /// Timestamp when the session became active (UTC seconds).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub started_at: Option<i64>,
    /// Current expiry timestamp (UTC seconds).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<i64>,
    /// Number of extensions already granted.
    pub extensions_used: u8,
    /// Maximum extensions allowed for this session.
    pub extensions_max: u8,
    /// Maximum seconds per extension.
    pub max_extension_secs: u64,
    /// Whether the user may end the session early.
    pub user_can_end_early: bool,
    /// Whether membership is preserved while the workstation is locked.
    pub preserve_during_screen_lock: bool,
    /// Terminate processes launched during the session on teardown.
    pub terminate_session_processes_at_end: bool,
    /// Force logoff on teardown.
    pub force_logoff_at_end: bool,
    /// Expiry warning lead times (default `[300, 60]`).
    pub warn_before_expiry_secs: Vec<u64>,
    /// Always `true`: privileged-group protection stays active during session.
    pub privileged_group_protection_enforced: bool,
    /// Always `true`: tamper-guard stays active during session.
    pub tamper_guard_enforced: bool,
    /// Always `false`: session-wide admin does not satisfy ASD E8-RAP.
    pub e8_compliant: bool,
    /// Request justification.
    pub justification: String,
    /// Optional ticket reference.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ticket_ref: Option<String>,
    /// Requesting principal ID.
    pub requester_id: String,
    /// Approving administrator ID.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approver_id: Option<String>,
    /// Creation timestamp (UTC seconds).
    pub created_at: i64,
    /// Teardown/completion timestamp (UTC seconds).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ended_at: Option<i64>,
    /// Revocation reason, if revoked.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revocation_reason: Option<String>,
    /// Whether removal from Administrators was verified post-teardown.
    pub cleanup_verified: bool,
    /// Failure detail when teardown/cleanup fails.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cleanup_failure_reason: Option<String>,
}

/// Lifecycle state of an ephemeral one-time local admin account grant.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum EphemeralAdminStatus {
    /// Active and provisioned on the endpoint.
    Active,
    /// Disabled and deleted cleanly after use or expiry.
    DisabledAndDeleted,
    /// Revoked and scheduled/completed teardown.
    Revoked,
    /// Account disable/delete or verification failed (alert raised).
    CleanupFailed,
}

/// One-time ephemeral local admin account grant (Compatibility Mode B, #158).
///
/// Always carries `e8_compliant == false`, is strictly limited to per-file
/// targets (never session-wide), and never stores plaintext passwords.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct EphemeralAdminGrant {
    /// Unique grant identifier.
    pub id: String,
    /// Owning tenant identifier.
    pub tenant_id: String,
    /// Requesting user SID for attribution.
    pub requesting_user_sid: String,
    /// Target enrolled device ID.
    pub device_id: String,
    /// Deterministic prefix + random suffix (`palisade-elev-<id>`).
    pub account_name: String,
    /// Per-file target matcher (session-wide and bulk targets rejected).
    pub target: GrantTarget,
    /// Current lifecycle state.
    pub status: EphemeralAdminStatus,
    /// Always single-use / time-boxed.
    pub single_use: bool,
    /// Creation timestamp (UTC seconds).
    pub created_at: i64,
    /// Expiry timestamp (UTC seconds).
    pub expires_at: i64,
    /// Deletion timestamp (UTC seconds), once cleaned up.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deleted_at: Option<i64>,
    /// Request justification.
    pub justification: String,
    /// Approving administrator ID.
    pub approver_id: String,
    /// Minimum password length enforced by the agent (`>= 32`).
    pub min_password_len: usize,
    /// Always `false`: ephemeral local admin does not satisfy ASD E8-RAP.
    pub e8_compliant: bool,
    /// Whether disable + delete + profile removal were verified.
    pub cleanup_verified: bool,
    /// Failure detail when cleanup fails.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cleanup_failure_reason: Option<String>,
}

/// Audit/telemetry event emitted for compatibility-mode operations.
///
/// Every event is hard-stamped `e8_compliant = false`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct CompatEvent {
    /// Event kind (e.g., `session_admin.activated`, `session_admin.cleanup_failed`,
    /// `ephemeral_admin.provisioned`).
    pub event_type: String,
    /// Owning tenant ID.
    pub tenant_id: String,
    /// Associated grant ID.
    pub grant_id: String,
    /// Target device ID.
    pub device_id: String,
    /// Requesting / attributed user SID.
    pub user_sid: String,
    /// Optional ephemeral local account name (for Mode B attribution).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ephemeral_account: Option<String>,
    /// Always `false` for compatibility modes.
    pub e8_compliant: bool,
    /// Event timestamp (UTC seconds).
    pub occurred_at: i64,
    /// Human-readable detail.
    pub detail: String,
}

/// Errors produced by compatibility-mode operations.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CompatError {
    /// Requested compatibility mode is disabled (opt-in required).
    ModeDisabled(&'static str),
    /// Grant not found.
    NotFound,
    /// Policy settings failed validation.
    InvalidPolicy(String),
    /// Request field failed validation.
    InvalidRequest(String),
    /// User already has an open session-admin request or active session on
    /// this device (#158).
    AlreadyOpenForUserDevice,
    /// Operation not permitted in the grant's current state.
    InvalidState(String),
    /// Maximum number of extensions reached.
    ExtensionLimitReached,
    /// User self-end is disabled on this session-admin grant.
    SelfEndNotAllowed,
    /// Requester attempted to approve their own pending session-admin grant.
    SelfApprovalNotAllowed,
    /// Ephemeral admin accounts are limited to per-file targets only.
    PerFileTargetRequired,
}

impl fmt::Display for CompatError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ModeDisabled(mode) => write!(f, "{mode} compatibility mode is disabled"),
            Self::NotFound => write!(f, "compatibility grant not found"),
            Self::InvalidPolicy(m) => write!(f, "invalid compatibility policy: {m}"),
            Self::InvalidRequest(m) => write!(f, "invalid request: {m}"),
            Self::AlreadyOpenForUserDevice => {
                write!(
                    f,
                    "only one open session-admin request or active session is allowed per user per device"
                )
            }
            Self::InvalidState(m) => write!(f, "invalid state: {m}"),
            Self::ExtensionLimitReached => write!(f, "maximum session extensions reached"),
            Self::SelfEndNotAllowed => {
                write!(
                    f,
                    "user self-end is not enabled for this session-admin grant"
                )
            }
            Self::SelfApprovalNotAllowed => {
                write!(f, "requesters cannot approve their own session-admin grant")
            }
            Self::PerFileTargetRequired => {
                write!(
                    f,
                    "ephemeral admin accounts require a single per-file target; session-wide use is not allowed"
                )
            }
        }
    }
}

impl std::error::Error for CompatError {}

/// Request payload to create a session-admin grant.
#[derive(Clone, Debug)]
pub struct CreateSessionAdminInput {
    /// User SID.
    pub user_sid: String,
    /// Target device ID.
    pub device_id: String,
    /// Requested duration in seconds (defaults to policy default when `None`).
    pub duration_secs: Option<u64>,
    /// Mandatory justification.
    pub justification: String,
    /// Optional ticket reference.
    pub ticket_ref: Option<String>,
    /// Optional override for `preserve_during_screen_lock`.
    pub preserve_during_screen_lock: Option<bool>,
    /// If `true`, activate immediately as an admin-approved grant; otherwise
    /// create in [`SessionAdminStatus::Pending`].
    pub approve_immediately: bool,
}

/// Request payload to provision a one-time ephemeral local admin account.
#[derive(Clone, Debug)]
pub struct CreateEphemeralAdminInput {
    /// Requesting user SID for attribution.
    pub requesting_user_sid: String,
    /// Target device ID.
    pub device_id: String,
    /// Single per-file target matcher.
    pub target: GrantTarget,
    /// Duration in seconds (defaults to policy max/default).
    pub duration_secs: Option<u64>,
    /// Mandatory justification.
    pub justification: String,
}

/// Server-side in-memory store for compatibility-mode policies, grants, and
/// non-compliant audit events.
#[derive(Clone, Debug, Default, serde::Serialize, serde::Deserialize)]
pub struct SessionAdminStore {
    policies: BTreeMap<String, CompatPolicies>,
    sessions: BTreeMap<String, SessionAdminGrant>,
    ephemerals: BTreeMap<String, EphemeralAdminGrant>,
    events: Vec<CompatEvent>,
}

impl SessionAdminStore {
    /// Returns the tenant's compatibility policies (both modes disabled by
    /// default).
    #[must_use]
    pub fn policies(&self, tenant_id: &str) -> CompatPolicies {
        self.policies.get(tenant_id).cloned().unwrap_or_default()
    }

    /// Updates a tenant's compatibility policies after validating invariants.
    ///
    /// # Errors
    ///
    /// Returns [`CompatError::InvalidPolicy`] if any policy bound or
    /// security invariant is violated.
    pub fn set_policies(
        &mut self,
        tenant_id: &str,
        policies: CompatPolicies,
    ) -> Result<CompatPolicies, CompatError> {
        policies.session_admin.validate()?;
        policies.ephemeral_admin.validate()?;
        self.policies.insert(tenant_id.to_owned(), policies.clone());
        Ok(policies)
    }

    /// Requests or directly approves a session-wide temporary admin grant.
    ///
    /// # Errors
    ///
    /// Returns [`CompatError::ModeDisabled`] if `session_admin.enabled` is
    /// `false`, [`CompatError::AlreadyOpenForUserDevice`] if the user already
    /// has an open request/active session on that device, or
    /// [`CompatError::InvalidRequest`] on validation failures.
    pub fn create_session_admin(
        &mut self,
        tenant_id: &str,
        id: String,
        requester_id: &str,
        input: CreateSessionAdminInput,
        now_secs: i64,
    ) -> Result<SessionAdminGrant, CompatError> {
        let policy = self.policies(tenant_id).session_admin;
        if !policy.enabled {
            return Err(CompatError::ModeDisabled("session_admin"));
        }
        let user_sid = input.user_sid.trim().to_owned();
        let device_id = input.device_id.trim().to_owned();
        if user_sid.is_empty() || device_id.is_empty() {
            return Err(CompatError::InvalidRequest(
                "user_sid and device_id are required".to_owned(),
            ));
        }
        let justification = validate_required_text("justification", &input.justification)
            .map_err(|e| CompatError::InvalidRequest(e.to_string()))?;
        let ticket_ref = validate_optional_text("ticket_ref", input.ticket_ref)
            .map_err(|e| CompatError::InvalidRequest(e.to_string()))?;

        // Enforce one open request/session per user per device.
        let has_open = self.sessions.values().any(|g| {
            g.tenant_id == tenant_id
                && g.user_sid == user_sid
                && g.device_id == device_id
                && g.status.is_open()
        });
        if has_open {
            return Err(CompatError::AlreadyOpenForUserDevice);
        }

        let duration_secs = input.duration_secs.unwrap_or(policy.default_duration_secs);
        if duration_secs < policy.min_duration_secs || duration_secs > policy.max_duration_secs {
            return Err(CompatError::InvalidRequest(format!(
                "duration_secs must be between {}s and {}s",
                policy.min_duration_secs, policy.max_duration_secs
            )));
        }
        let dur_i64 = i64::try_from(duration_secs)
            .map_err(|_| CompatError::InvalidRequest("duration_secs overflow".to_owned()))?;

        let (status, started_at, expires_at, approver_id) = if input.approve_immediately {
            (
                SessionAdminStatus::Active,
                Some(now_secs),
                Some(now_secs.saturating_add(dur_i64)),
                Some(requester_id.to_owned()),
            )
        } else {
            (SessionAdminStatus::Pending, None, None, None)
        };

        let grant = SessionAdminGrant {
            id: id.clone(),
            tenant_id: tenant_id.to_owned(),
            user_sid: user_sid.clone(),
            device_id: device_id.clone(),
            status,
            duration_secs,
            started_at,
            expires_at,
            extensions_used: 0,
            extensions_max: policy.extensions_max,
            max_extension_secs: policy.max_extension_secs,
            user_can_end_early: policy.user_can_end_early,
            preserve_during_screen_lock: input
                .preserve_during_screen_lock
                .unwrap_or(policy.preserve_during_screen_lock),
            terminate_session_processes_at_end: policy.terminate_session_processes_at_end,
            force_logoff_at_end: policy.force_logoff_at_end,
            warn_before_expiry_secs: policy.warn_before_expiry_secs,
            privileged_group_protection_enforced: true,
            tamper_guard_enforced: true,
            e8_compliant: false,
            justification,
            ticket_ref,
            requester_id: requester_id.to_owned(),
            approver_id,
            created_at: now_secs,
            ended_at: None,
            revocation_reason: None,
            cleanup_verified: false,
            cleanup_failure_reason: None,
        };

        let event_type = if grant.status == SessionAdminStatus::Active {
            "session_admin.activated"
        } else {
            "session_admin.requested"
        };
        self.push_event(CompatEvent {
            event_type: event_type.to_owned(),
            tenant_id: tenant_id.to_owned(),
            grant_id: id.clone(),
            device_id,
            user_sid,
            ephemeral_account: None,
            e8_compliant: false,
            occurred_at: now_secs,
            detail: format!("session admin {event_type} (duration={duration_secs}s)"),
        });
        self.sessions.insert(id, grant.clone());
        Ok(grant)
    }

    /// Approves a pending session-admin grant, transitioning it to `Active`.
    ///
    /// # Errors
    ///
    /// Returns [`CompatError::ModeDisabled`] if `session_admin.enabled` is
    /// `false`, [`CompatError::SelfApprovalNotAllowed`] if `approver_id`
    /// matches the requester, [`CompatError::NotFound`],
    /// [`CompatError::InvalidRequest`], or [`CompatError::InvalidState`].
    pub fn approve_session_admin(
        &mut self,
        tenant_id: &str,
        id: &str,
        approver_id: &str,
        override_duration_secs: Option<u64>,
        now_secs: i64,
    ) -> Result<SessionAdminGrant, CompatError> {
        let policy = self.policies(tenant_id).session_admin;
        if !policy.enabled {
            return Err(CompatError::ModeDisabled("session_admin"));
        }
        let approver = approver_id.trim();
        if approver.is_empty() {
            return Err(CompatError::InvalidRequest(
                "approver_id is required".to_owned(),
            ));
        }
        let Some(grant) = self
            .sessions
            .get_mut(id)
            .filter(|g| g.tenant_id == tenant_id)
        else {
            return Err(CompatError::NotFound);
        };
        if grant.status != SessionAdminStatus::Pending {
            return Err(CompatError::InvalidState(format!(
                "cannot approve session-admin grant in state {:?}",
                grant.status
            )));
        }
        if grant.requester_id.trim().eq_ignore_ascii_case(approver) {
            return Err(CompatError::SelfApprovalNotAllowed);
        }
        let effective_dur = override_duration_secs.unwrap_or(grant.duration_secs);
        if effective_dur < policy.min_duration_secs || effective_dur > policy.max_duration_secs {
            return Err(CompatError::InvalidRequest(format!(
                "duration_secs must be between {}s and {}s",
                policy.min_duration_secs, policy.max_duration_secs
            )));
        }
        grant.duration_secs = effective_dur;
        let dur_i64 = i64::try_from(grant.duration_secs)
            .map_err(|_| CompatError::InvalidRequest("duration_secs overflow".to_owned()))?;
        grant.status = SessionAdminStatus::Active;
        grant.started_at = Some(now_secs);
        grant.expires_at = Some(now_secs.saturating_add(dur_i64));
        grant.approver_id = Some(approver.to_owned());
        grant.e8_compliant = false;
        let out = grant.clone();

        self.push_event(CompatEvent {
            event_type: "session_admin.activated".to_owned(),
            tenant_id: tenant_id.to_owned(),
            grant_id: out.id.clone(),
            device_id: out.device_id.clone(),
            user_sid: out.user_sid.clone(),
            ephemeral_account: None,
            e8_compliant: false,
            occurred_at: now_secs,
            detail: format!("approved by {approver} for {}s", out.duration_secs),
        });
        Ok(out)
    }

    /// Extends an active session-admin grant, respecting `extensions_max` and
    /// `max_extension_secs` (`<= 1h`).
    ///
    /// # Errors
    ///
    /// Returns [`CompatError::ModeDisabled`] if `session_admin.enabled` is
    /// `false`, [`CompatError::ExtensionLimitReached`],
    /// [`CompatError::InvalidRequest`], or [`CompatError::InvalidState`].
    pub fn extend_session_admin(
        &mut self,
        tenant_id: &str,
        id: &str,
        actor_id: &str,
        additional_secs: u64,
        now_secs: i64,
    ) -> Result<SessionAdminGrant, CompatError> {
        if !self.policies(tenant_id).session_admin.enabled {
            return Err(CompatError::ModeDisabled("session_admin"));
        }
        let Some(grant) = self
            .sessions
            .get_mut(id)
            .filter(|g| g.tenant_id == tenant_id)
        else {
            return Err(CompatError::NotFound);
        };
        if grant.status != SessionAdminStatus::Active {
            return Err(CompatError::InvalidState(
                "only active session-admin grants can be extended".to_owned(),
            ));
        }
        if grant.expires_at.is_some_and(|exp| now_secs >= exp) {
            return Err(CompatError::InvalidState(
                "session-admin grant has already expired".to_owned(),
            ));
        }
        if grant.extensions_used >= grant.extensions_max {
            return Err(CompatError::ExtensionLimitReached);
        }
        if additional_secs < 60 || additional_secs > grant.max_extension_secs {
            return Err(CompatError::InvalidRequest(format!(
                "extension duration must be between 60s and {}s",
                grant.max_extension_secs
            )));
        }
        let add_i64 = i64::try_from(additional_secs)
            .map_err(|_| CompatError::InvalidRequest("additional_secs overflow".to_owned()))?;
        let base_exp = grant.expires_at.unwrap_or(now_secs);
        grant.expires_at = Some(base_exp.saturating_add(add_i64));
        grant.extensions_used = grant.extensions_used.saturating_add(1);
        let out = grant.clone();

        self.push_event(CompatEvent {
            event_type: "session_admin.extended".to_owned(),
            tenant_id: tenant_id.to_owned(),
            grant_id: out.id.clone(),
            device_id: out.device_id.clone(),
            user_sid: out.user_sid.clone(),
            ephemeral_account: None,
            e8_compliant: false,
            occurred_at: now_secs,
            detail: format!(
                "extended by {actor_id} +{additional_secs}s ({}/{})",
                out.extensions_used, out.extensions_max
            ),
        });
        Ok(out)
    }

    /// Ends an active session-admin grant early (user self-end when
    /// `is_self_end == true`).
    ///
    /// # Errors
    ///
    /// Returns [`CompatError::SelfEndNotAllowed`] when a user requests
    /// self-end on a session where `user_can_end_early == false`.
    pub fn end_session_admin(
        &mut self,
        tenant_id: &str,
        id: &str,
        actor_id: &str,
        is_self_end: bool,
        now_secs: i64,
    ) -> Result<SessionAdminGrant, CompatError> {
        let Some(grant) = self
            .sessions
            .get_mut(id)
            .filter(|g| g.tenant_id == tenant_id)
        else {
            return Err(CompatError::NotFound);
        };
        if grant.status != SessionAdminStatus::Active {
            return Err(CompatError::InvalidState(
                "only active session-admin grants can be ended".to_owned(),
            ));
        }
        if is_self_end && !grant.user_can_end_early {
            return Err(CompatError::SelfEndNotAllowed);
        }
        grant.status = if is_self_end {
            SessionAdminStatus::EndedByUser
        } else {
            SessionAdminStatus::Revoked
        };
        grant.ended_at = Some(now_secs);
        grant.cleanup_verified = true;
        let out = grant.clone();

        self.push_event(CompatEvent {
            event_type: if is_self_end {
                "session_admin.ended_by_user".to_owned()
            } else {
                "session_admin.ended".to_owned()
            },
            tenant_id: tenant_id.to_owned(),
            grant_id: out.id.clone(),
            device_id: out.device_id.clone(),
            user_sid: out.user_sid.clone(),
            ephemeral_account: None,
            e8_compliant: false,
            occurred_at: now_secs,
            detail: format!("ended early by {actor_id}"),
        });
        Ok(out)
    }

    /// Force-revokes a pending or active session-admin grant.
    ///
    /// # Errors
    ///
    /// Returns [`CompatError::NotFound`] or [`CompatError::InvalidState`].
    pub fn revoke_session_admin(
        &mut self,
        tenant_id: &str,
        id: &str,
        actor_id: &str,
        reason: &str,
        now_secs: i64,
    ) -> Result<SessionAdminGrant, CompatError> {
        let reason_clean = validate_required_text("reason", reason)
            .map_err(|e| CompatError::InvalidRequest(e.to_string()))?;
        let Some(grant) = self
            .sessions
            .get_mut(id)
            .filter(|g| g.tenant_id == tenant_id)
        else {
            return Err(CompatError::NotFound);
        };
        if !grant.status.is_open() {
            return Err(CompatError::InvalidState(format!(
                "cannot revoke session-admin grant in state {:?}",
                grant.status
            )));
        }
        grant.status = SessionAdminStatus::Revoked;
        grant.ended_at = Some(now_secs);
        grant.revocation_reason = Some(reason_clean.clone());
        let out = grant.clone();

        self.push_event(CompatEvent {
            event_type: "session_admin.revoked".to_owned(),
            tenant_id: tenant_id.to_owned(),
            grant_id: out.id.clone(),
            device_id: out.device_id.clone(),
            user_sid: out.user_sid.clone(),
            ephemeral_account: None,
            e8_compliant: false,
            occurred_at: now_secs,
            detail: format!("revoked by {actor_id}: {reason_clean}"),
        });
        Ok(out)
    }

    /// Records a teardown cleanup failure reported by an agent, transitioning
    /// the grant to [`SessionAdminStatus::CleanupFailed`] and emitting a
    /// high-priority non-compliant alert event.
    ///
    /// # Errors
    ///
    /// Returns [`CompatError::NotFound`] if the grant does not exist.
    pub fn record_session_cleanup_failure(
        &mut self,
        tenant_id: &str,
        id: &str,
        reason: &str,
        now_secs: i64,
    ) -> Result<SessionAdminGrant, CompatError> {
        let Some(grant) = self
            .sessions
            .get_mut(id)
            .filter(|g| g.tenant_id == tenant_id)
        else {
            return Err(CompatError::NotFound);
        };
        grant.status = SessionAdminStatus::CleanupFailed;
        grant.cleanup_verified = false;
        grant.cleanup_failure_reason = Some(reason.to_owned());
        grant.ended_at = Some(now_secs);
        let out = grant.clone();

        self.push_event(CompatEvent {
            event_type: "session_admin.cleanup_failed".to_owned(),
            tenant_id: tenant_id.to_owned(),
            grant_id: out.id.clone(),
            device_id: out.device_id.clone(),
            user_sid: out.user_sid.clone(),
            ephemeral_account: None,
            e8_compliant: false,
            occurred_at: now_secs,
            detail: format!("ALERT: failed to remove temporary admin membership: {reason}"),
        });
        Ok(out)
    }

    /// Sweeps expired active session-admin grants at `now_secs`.
    pub fn sweep_expired_sessions(&mut self, now_secs: i64) -> Vec<String> {
        let mut expired = Vec::new();
        let mut pending_events = Vec::new();
        for grant in self.sessions.values_mut() {
            if grant.status == SessionAdminStatus::Active
                && grant.expires_at.is_some_and(|exp| now_secs >= exp)
            {
                grant.status = SessionAdminStatus::Expired;
                grant.ended_at = Some(now_secs);
                expired.push(grant.id.clone());
                pending_events.push(CompatEvent {
                    event_type: "session_admin.expired".to_owned(),
                    tenant_id: grant.tenant_id.clone(),
                    grant_id: grant.id.clone(),
                    device_id: grant.device_id.clone(),
                    user_sid: grant.user_sid.clone(),
                    ephemeral_account: None,
                    e8_compliant: false,
                    occurred_at: now_secs,
                    detail: "session-admin grant expired and queued for teardown".to_owned(),
                });
            }
        }
        for ev in pending_events {
            self.push_event(ev);
        }
        expired
    }

    /// Gets one session-admin grant scoped to `tenant_id`.
    #[must_use]
    pub fn get_session_admin(&self, tenant_id: &str, id: &str) -> Option<SessionAdminGrant> {
        self.sessions
            .get(id)
            .filter(|g| g.tenant_id == tenant_id)
            .cloned()
    }

    /// Lists session-admin grants for `tenant_id`.
    #[must_use]
    pub fn list_session_admins(&self, tenant_id: &str) -> Vec<SessionAdminGrant> {
        self.sessions
            .values()
            .filter(|g| g.tenant_id == tenant_id)
            .cloned()
            .collect()
    }

    /// Provisions a one-time ephemeral local admin account grant (Mode B).
    ///
    /// Strictly requires opt-in (`ephemeral_admin.enabled == true`) and a
    /// single per-file target matcher (rejects session-wide and bulk targets).
    ///
    /// # Errors
    ///
    /// Returns [`CompatError::ModeDisabled`],
    /// [`CompatError::PerFileTargetRequired`], or [`CompatError::InvalidRequest`].
    pub fn create_ephemeral_admin(
        &mut self,
        tenant_id: &str,
        id: String,
        approver_id: &str,
        mut input: CreateEphemeralAdminInput,
        now_secs: i64,
    ) -> Result<EphemeralAdminGrant, CompatError> {
        let policy = self.policies(tenant_id).ephemeral_admin;
        if !policy.enabled {
            return Err(CompatError::ModeDisabled("ephemeral_admin"));
        }
        let requesting_user_sid = input.requesting_user_sid.trim().to_owned();
        let device_id = input.device_id.trim().to_owned();
        if requesting_user_sid.is_empty() || device_id.is_empty() {
            return Err(CompatError::InvalidRequest(
                "requesting_user_sid and device_id are required".to_owned(),
            ));
        }
        if !input.target.is_single_file_or_app() {
            return Err(CompatError::PerFileTargetRequired);
        }
        input
            .target
            .validate_and_normalize()
            .map_err(|e| CompatError::InvalidRequest(e.to_string()))?;
        let justification = validate_required_text("justification", &input.justification)
            .map_err(|e| CompatError::InvalidRequest(e.to_string()))?;

        let duration_secs = input.duration_secs.unwrap_or(policy.max_duration_secs);
        if duration_secs < 60 || duration_secs > policy.max_duration_secs {
            return Err(CompatError::InvalidRequest(format!(
                "ephemeral duration_secs must be between 60s and {}s",
                policy.max_duration_secs
            )));
        }
        let dur_i64 = i64::try_from(duration_secs)
            .map_err(|_| CompatError::InvalidRequest("duration_secs overflow".to_owned()))?;

        let suffix: String = id
            .chars()
            .filter(char::is_ascii_hexdigit)
            .rev()
            .take(8)
            .collect();
        let account_name = format!("{EPHEMERAL_ACCOUNT_PREFIX}{suffix}");

        let grant = EphemeralAdminGrant {
            id: id.clone(),
            tenant_id: tenant_id.to_owned(),
            requesting_user_sid: requesting_user_sid.clone(),
            device_id: device_id.clone(),
            account_name: account_name.clone(),
            target: input.target,
            status: EphemeralAdminStatus::Active,
            single_use: true,
            created_at: now_secs,
            expires_at: now_secs.saturating_add(dur_i64),
            deleted_at: None,
            justification,
            approver_id: approver_id.to_owned(),
            min_password_len: policy.min_password_len,
            e8_compliant: false,
            cleanup_verified: false,
            cleanup_failure_reason: None,
        };

        self.push_event(CompatEvent {
            event_type: "ephemeral_admin.provisioned".to_owned(),
            tenant_id: tenant_id.to_owned(),
            grant_id: id.clone(),
            device_id,
            user_sid: requesting_user_sid,
            ephemeral_account: Some(account_name),
            e8_compliant: false,
            occurred_at: now_secs,
            detail: format!("provisioned by {approver_id} for {duration_secs}s"),
        });
        self.ephemerals.insert(id, grant.clone());
        Ok(grant)
    }

    /// Revokes an active ephemeral admin grant and marks it for immediate
    /// disable + delete on the endpoint.
    ///
    /// # Errors
    ///
    /// Returns [`CompatError::NotFound`] or [`CompatError::InvalidState`].
    pub fn revoke_ephemeral_admin(
        &mut self,
        tenant_id: &str,
        id: &str,
        actor_id: &str,
        now_secs: i64,
    ) -> Result<EphemeralAdminGrant, CompatError> {
        let Some(grant) = self
            .ephemerals
            .get_mut(id)
            .filter(|g| g.tenant_id == tenant_id)
        else {
            return Err(CompatError::NotFound);
        };
        if grant.status != EphemeralAdminStatus::Active {
            return Err(CompatError::InvalidState(format!(
                "cannot revoke ephemeral admin grant in state {:?}",
                grant.status
            )));
        }
        grant.status = EphemeralAdminStatus::Revoked;
        grant.deleted_at = Some(now_secs);
        let out = grant.clone();

        self.push_event(CompatEvent {
            event_type: "ephemeral_admin.revoked".to_owned(),
            tenant_id: tenant_id.to_owned(),
            grant_id: out.id.clone(),
            device_id: out.device_id.clone(),
            user_sid: out.requesting_user_sid.clone(),
            ephemeral_account: Some(out.account_name.clone()),
            e8_compliant: false,
            occurred_at: now_secs,
            detail: format!("revoked by {actor_id}"),
        });
        Ok(out)
    }

    /// Lists ephemeral admin grants for `tenant_id`.
    #[must_use]
    pub fn list_ephemeral_admins(&self, tenant_id: &str) -> Vec<EphemeralAdminGrant> {
        self.ephemerals
            .values()
            .filter(|g| g.tenant_id == tenant_id)
            .cloned()
            .collect()
    }

    /// Returns all compatibility-mode events for `tenant_id`.
    #[must_use]
    pub fn events(&self, tenant_id: &str) -> Vec<CompatEvent> {
        self.events
            .iter()
            .filter(|e| e.tenant_id == tenant_id)
            .cloned()
            .collect()
    }

    fn push_event(&mut self, mut ev: CompatEvent) {
        // Hard-stamp non-compliance regardless of caller input.
        ev.e8_compliant = false;
        let tenant_id = ev.tenant_id.clone();
        self.events.push(ev);
        let tenant_count = self
            .events
            .iter()
            .filter(|e| e.tenant_id == tenant_id)
            .count();
        if tenant_count > MAX_COMPAT_EVENTS_HISTORY {
            let mut to_drop = tenant_count - MAX_COMPAT_EVENTS_HISTORY;
            self.events.retain(|e| {
                if e.tenant_id == tenant_id && to_drop > 0 {
                    to_drop -= 1;
                    false
                } else {
                    true
                }
            });
        }
    }
}
