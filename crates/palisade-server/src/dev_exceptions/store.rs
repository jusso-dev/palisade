//! Per-tenant developer exception register, 30/7/1-day pre-expiry alerting,
//! automatic expiry sweeps, usage tracking, and 60-day unused-exception
//! retirement scanning (#172).

#![forbid(unsafe_code)]

use crate::mgmt::tracked::{Part, Tracked, TrackedGuard, part};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::sync::PoisonError;

use palisade_policy::devrisk::{
    CompensatingControl, DevExceptionCategory, DevExceptionError, DevExceptionStatus,
    DeveloperException, DeveloperMechanism, ExceptionScope, ExpiryAction, ExpiryEvent,
    LinkedObject, RiskScore, SECS_PER_DAY, auto_create_draft,
};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

/// Default pre-expiry alert thresholds in days before `review_by` (#172).
pub const DEFAULT_ALERT_DAYS: &[u32] = &[30, 7, 1];

/// Default inactivity window (in days) after which an active exception with
/// zero hits is flagged for retirement (#172).
pub const DEFAULT_UNUSED_DAYS: u32 = 60;

/// Maximum number of usage hit records retained per tenant.
pub const MAX_USAGE_HITS_PER_TENANT: usize = 10_000;
/// Maximum number of pre-expiry and expiry alerts retained per tenant.
pub const MAX_ALERTS_PER_TENANT: usize = 10_000;
/// Maximum number of expiry events retained per tenant.
pub const MAX_EXPIRY_EVENTS_PER_TENANT: usize = 10_000;
/// Maximum number of E17 telemetry records (sessions / unmanaged envs) retained per tenant.
pub const MAX_TELEMETRY_RECORDS_PER_TENANT: usize = 10_000;

/// Errors returned by [`DevExceptionStore`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DevExceptionStoreError {
    /// Exception or campaign identifier does not exist in this tenant.
    NotFound(String),
    /// Validation or lifecycle transition failed.
    Validation(String),
    /// Duplicate identifier or invalid state conflict.
    Conflict(String),
    /// Action forbidden by security policy (e.g. separation of duties).
    Forbidden(String),
}

impl fmt::Display for DevExceptionStoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotFound(msg) => write!(f, "not found: {msg}"),
            Self::Validation(msg) => write!(f, "validation error: {msg}"),
            Self::Conflict(msg) => write!(f, "conflict: {msg}"),
            Self::Forbidden(msg) => write!(f, "forbidden: {msg}"),
        }
    }
}

impl std::error::Error for DevExceptionStoreError {}

impl From<DevExceptionError> for DevExceptionStoreError {
    fn from(err: DevExceptionError) -> Self {
        match err {
            DevExceptionError::InvalidTransition { .. } => Self::Conflict(err.to_string()),
            other => Self::Validation(other.to_string()),
        }
    }
}

/// Partial update applied to a `Draft` or `PendingApproval` exception.
#[derive(Clone, Debug, Default, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ExceptionPatch {
    /// Updated title.
    pub title: Option<String>,
    /// Updated scope.
    pub scope: Option<ExceptionScope>,
    /// Updated linked object references.
    pub linked_objects: Option<Vec<LinkedObject>>,
    /// Updated business justification.
    pub justification: Option<String>,
    /// Updated compensating controls.
    pub compensating_controls: Option<Vec<CompensatingControl>>,
    /// Updated unmitigated risk rating.
    pub risk_before: Option<RiskScore>,
    /// Updated residual risk rating.
    pub risk_after: Option<RiskScore>,
    /// Updated caveats.
    pub caveats: Option<String>,
    /// Updated owner.
    pub owner: Option<String>,
    /// Updated review deadline (Unix seconds).
    pub review_by: Option<i64>,
    /// Updated expiry action (`audit` or `disable`).
    pub expiry_action: Option<ExpiryAction>,
}

/// Recorded allow event exercised under a developer exception.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ExceptionUsageHit {
    /// Developer exception ID that permitted execution.
    pub exception_id: String,
    /// Endpoint device ID.
    pub device_id: String,
    /// User principal ID or username.
    pub user_id: String,
    /// Executed file path or command summary.
    pub file_path: String,
    /// Event timestamp (Unix seconds).
    pub occurred_at: i64,
}

/// Aggregated usage statistics for one developer exception over a time window.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ExceptionUsageStats {
    /// Exception identifier.
    pub exception_id: String,
    /// Total allow hits in the window.
    pub hits: u64,
    /// Distinct users exercising the exception in the window.
    pub distinct_users: u64,
    /// Distinct devices exercising the exception in the window.
    pub distinct_devices: u64,
    /// Timestamp of most recent hit (across all recorded hits), if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_hit_at: Option<i64>,
}

/// Kind of alert emitted for a developer exception lifecycle event.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ExpiryAlertKind {
    /// Pre-expiry warning issued N days before `review_by` (default 30/7/1).
    PreExpiry {
        /// Configured threshold that triggered this alert.
        threshold_days: u32,
        /// Whole days remaining until `review_by`.
        days_remaining: i64,
    },
    /// Expiry alert issued when `review_by` passed and allowances were downgraded/disabled.
    Expired {
        /// Action applied on expiry (`audit` or `disable`).
        action_taken: ExpiryAction,
    },
}

/// Structured pre-expiry or expiry alert stored in the register.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ExpiryAlert {
    /// Stable alert identifier.
    pub id: String,
    /// Developer exception ID.
    pub exception_id: String,
    /// Category of the exception.
    pub category: DevExceptionCategory,
    /// Pre-expiry warning or expiry notice.
    pub kind: ExpiryAlertKind,
    /// Owner notified by the alert.
    pub owner: String,
    /// Alert creation timestamp (Unix seconds).
    pub created_at: i64,
    /// Human-readable alert message.
    pub message: String,
}

/// Output of one expiry sweep across a tenant's developer exceptions.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ExpirySweepResult {
    /// Timestamp at which the sweep ran (Unix seconds).
    pub checked_at: i64,
    /// Newly emitted pre-expiry warnings (30/7/1-day thresholds).
    pub pre_expiry_alerts: Vec<ExpiryAlert>,
    /// Exceptions transitioned from `Active` to `Expired` in this sweep.
    pub expired_exception_ids: Vec<String>,
    /// Structured expiry events emitted for downgraded/disabled allowances.
    pub expiry_events: Vec<ExpiryEvent>,
}

/// An active exception flagged for retirement because it had zero hits for
/// `inactive_days` (default 60).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct UnusedExceptionFinding {
    /// Exception identifier.
    pub exception_id: String,
    /// Exception title.
    pub title: String,
    /// Exception category.
    pub category: DevExceptionCategory,
    /// Responsible owner.
    pub owner: String,
    /// Approval timestamp (or creation timestamp).
    pub active_since: i64,
    /// Current review deadline.
    pub review_by: i64,
    /// Whole days since activation.
    pub age_days: u64,
    /// Hits observed during the scan window (always 0 for flagged records).
    pub hits_in_window: u64,
    /// Most recent historical hit, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_hit_at: Option<i64>,
    /// Suggested governance action (`retire`).
    pub recommended_action: String,
}

/// Result of scanning for unused developer exceptions (#172).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct UnusedScanResult {
    /// Timestamp at which the scan ran (Unix seconds).
    pub scanned_at: i64,
    /// Inactivity threshold in days (default 60).
    pub inactive_days: u32,
    /// Total active exceptions inspected.
    pub total_active: usize,
    /// Exceptions with zero hits in the inactivity window flagged for retirement.
    pub flagged_for_retirement: Vec<UnusedExceptionFinding>,
}

/// Recorded developer-mode session used in E17 developer workstation evidence.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DevModeSessionRecord {
    /// Unique session ID.
    pub session_id: String,
    /// Device ID on which developer mode ran.
    pub device_id: String,
    /// User who opened the session.
    pub user_id: String,
    /// Session start timestamp (Unix seconds).
    pub started_at: i64,
    /// Session end timestamp (Unix seconds).
    pub ended_at: i64,
    /// Session duration in seconds.
    pub duration_secs: u64,
}

/// Observed unmanaged execution environment (subsystem, container runtime, or
/// local VM) reported in E17 evidence.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct UnmanagedEnvironmentRecord {
    /// Host device ID.
    pub device_id: String,
    /// Environment kind (e.g. `linux_subsystem`, `local_vm`, `container_runtime`).
    pub kind: String,
    /// Instance or image name.
    pub name: String,
    /// Observation timestamp (Unix seconds).
    pub observed_at: i64,
    /// Optional compensating control notes.
    #[serde(default)]
    pub notes: String,
}

/// How an internal engineering product is trusted by application control policy.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum InternalProductTrustMethod {
    /// Trusted via Authenticode publisher rule from the internal signing pipeline.
    Publisher,
    /// Trusted via individual file hash rules.
    Hash,
    /// Trusted via path or developer-folder allowance.
    Path,
}

/// Inventory entry tracking signing-pipeline adoption for one internal product.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct InternalProductTrustRecord {
    /// Internal product identifier.
    pub product_id: String,
    /// Human-readable product name.
    pub name: String,
    /// Primary policy trust mechanism.
    pub trust_method: InternalProductTrustMethod,
}

/// Server-bound identity of the principal who created a developer exception.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExceptionCreator {
    /// Principal ID (user UUIDv7 or API token ID).
    pub principal_id: String,
    /// Principal username / actor label.
    pub username: String,
    /// Principal display name.
    pub display_name: String,
}

#[derive(Debug, serde::Serialize, serde::Deserialize)]
struct TenantRegister {
    exceptions: BTreeMap<String, DeveloperException>,
    #[serde(default)]
    creators: BTreeMap<String, ExceptionCreator>,
    alert_days: Vec<u32>,
    category_expiry_overrides: BTreeMap<DevExceptionCategory, ExpiryAction>,
    usage_hits: Vec<ExceptionUsageHit>,
    alerts: Vec<ExpiryAlert>,
    sent_pre_expiry: BTreeSet<(String, u32)>,
    expiry_events: Vec<ExpiryEvent>,
    dev_mode_sessions: Vec<DevModeSessionRecord>,
    unmanaged_environments: Vec<UnmanagedEnvironmentRecord>,
    internal_products: Vec<InternalProductTrustRecord>,
    next_alert_seq: u64,
}

impl Default for TenantRegister {
    fn default() -> Self {
        Self {
            exceptions: BTreeMap::new(),
            creators: BTreeMap::new(),
            alert_days: DEFAULT_ALERT_DAYS.to_vec(),
            category_expiry_overrides: BTreeMap::new(),
            usage_hits: Vec::new(),
            alerts: Vec::new(),
            sent_pre_expiry: BTreeSet::new(),
            expiry_events: Vec::new(),
            dev_mode_sessions: Vec::new(),
            unmanaged_environments: Vec::new(),
            internal_products: Vec::new(),
            next_alert_seq: 1,
        }
    }
}

fn trim_vec_front<T>(vec: &mut Vec<T>, max_len: usize) {
    if vec.len() > max_len {
        let excess = vec.len() - max_len;
        vec.drain(..excess);
    }
}

fn check_approver_sod_locked(
    reg: &TenantRegister,
    id: &str,
    approver_id: Option<&str>,
    approver_username: Option<&str>,
    approved_by: &str,
) -> Result<(), DevExceptionStoreError> {
    if let Some(creator) = reg.creators.get(id) {
        let same_id = approver_id
            .map(str::trim)
            .filter(|a| !a.is_empty())
            .is_some_and(|a| creator.principal_id.trim().eq_ignore_ascii_case(a));
        let same_user = approver_username
            .map(str::trim)
            .filter(|a| !a.is_empty())
            .is_some_and(|a| creator.username.trim().eq_ignore_ascii_case(a));
        let same_display = !approved_by.trim().is_empty()
            && !creator.username.trim().is_empty()
            && creator
                .username
                .trim()
                .eq_ignore_ascii_case(approved_by.trim());
        if same_id || same_user || same_display {
            return Err(DevExceptionStoreError::Forbidden(
                "creators cannot approve their own developer exception".to_owned(),
            ));
        }
    } else if let Some(exc) = reg.exceptions.get(id) {
        let owner = exc.owner.trim();
        if !owner.is_empty()
            && (owner.eq_ignore_ascii_case(approved_by.trim())
                || approver_username
                    .map(str::trim)
                    .is_some_and(|u| !u.is_empty() && owner.eq_ignore_ascii_case(u)))
        {
            return Err(DevExceptionStoreError::Forbidden(
                "exception owners cannot approve their own developer exception".to_owned(),
            ));
        }
    }
    Ok(())
}

/// Thread-safe per-tenant store for developer exceptions, alerts, and evidence
/// telemetry (#172).
#[derive(Debug, Default)]
pub struct DevExceptionStore {
    tenants: Tracked<BTreeMap<String, TenantRegister>>,
}

impl DevExceptionStore {
    /// The stored state (ADR 0023).
    pub(crate) fn parts(&self) -> Vec<Part<'_>> {
        vec![
            part!(self.tenants, "developer_exceptions", self, |k, _| Some(
                k.clone()
            ))
            .readable(),
        ]
    }

    fn lock(&self) -> TrackedGuard<'_, BTreeMap<String, TenantRegister>> {
        self.tenants.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Inserts a validated [`DeveloperException`] into the tenant's register.
    pub fn create_exception(
        &self,
        tenant_id: &str,
        exception: DeveloperException,
    ) -> Result<DeveloperException, DevExceptionStoreError> {
        self.create_exception_by(tenant_id, exception, None)
    }

    /// Inserts a validated [`DeveloperException`] into the tenant's register
    /// while recording the server-authenticated creator for separation of duties.
    pub fn create_exception_by(
        &self,
        tenant_id: &str,
        mut exception: DeveloperException,
        creator: Option<ExceptionCreator>,
    ) -> Result<DeveloperException, DevExceptionStoreError> {
        let mut guard = self.lock();
        let reg = guard.entry(tenant_id.to_owned()).or_default();
        if reg.exceptions.contains_key(&exception.id) {
            return Err(DevExceptionStoreError::Conflict(format!(
                "developer exception `{}` already exists",
                exception.id
            )));
        }
        if let Some(&override_action) = reg.category_expiry_overrides.get(&exception.category) {
            exception.expiry_action = override_action;
        }
        exception.validate()?;
        if let Some(c) = creator {
            reg.creators.insert(exception.id.clone(), c);
        }
        reg.exceptions
            .insert(exception.id.clone(), exception.clone());
        Ok(exception)
    }

    /// Auto-creates a draft exception pre-filled from the risk trade-off table
    /// when a developer mechanism is enabled (#172).
    #[allow(clippy::too_many_arguments)]
    pub fn auto_create_draft(
        &self,
        tenant_id: &str,
        mechanism: DeveloperMechanism,
        id: impl Into<String>,
        title: impl Into<String>,
        owner: impl Into<String>,
        scope: ExceptionScope,
        linked_objects: Vec<LinkedObject>,
        now_secs: i64,
    ) -> Result<DeveloperException, DevExceptionStoreError> {
        let draft = auto_create_draft(mechanism, id, title, owner, scope, linked_objects, now_secs);
        self.create_exception_by(tenant_id, draft, None)
    }

    /// Auto-creates a draft exception pre-filled from the risk trade-off table
    /// while recording the server-authenticated creator for separation of duties.
    #[allow(clippy::too_many_arguments)]
    pub fn auto_create_draft_by(
        &self,
        tenant_id: &str,
        mechanism: DeveloperMechanism,
        id: impl Into<String>,
        title: impl Into<String>,
        owner: impl Into<String>,
        scope: ExceptionScope,
        linked_objects: Vec<LinkedObject>,
        now_secs: i64,
        creator: Option<ExceptionCreator>,
    ) -> Result<DeveloperException, DevExceptionStoreError> {
        let draft = auto_create_draft(mechanism, id, title, owner, scope, linked_objects, now_secs);
        self.create_exception_by(tenant_id, draft, creator)
    }

    /// Returns the server-bound creator recorded for `id`, if present.
    #[must_use]
    pub fn creator_of(&self, tenant_id: &str, id: &str) -> Option<ExceptionCreator> {
        let guard = self.lock();
        guard
            .get(tenant_id)
            .and_then(|reg| reg.creators.get(id))
            .cloned()
    }

    /// Retrieves a single developer exception by ID.
    #[must_use]
    pub fn get_exception(&self, tenant_id: &str, id: &str) -> Option<DeveloperException> {
        let guard = self.lock();
        guard
            .get(tenant_id)
            .and_then(|reg| reg.exceptions.get(id))
            .cloned()
    }

    /// Lists developer exceptions for `tenant_id`, optionally filtered by
    /// `category` and/or `status`.
    #[must_use]
    pub fn list_exceptions(
        &self,
        tenant_id: &str,
        category: Option<DevExceptionCategory>,
        status: Option<DevExceptionStatus>,
    ) -> Vec<DeveloperException> {
        let guard = self.lock();
        let Some(reg) = guard.get(tenant_id) else {
            return Vec::new();
        };
        reg.exceptions
            .values()
            .filter(|e| {
                category.is_none_or(|c| e.category == c) && status.is_none_or(|s| e.status == s)
            })
            .cloned()
            .collect()
    }

    /// Updates mutable fields on a `Draft` or `PendingApproval` exception.
    pub fn update_exception(
        &self,
        tenant_id: &str,
        id: &str,
        patch: ExceptionPatch,
    ) -> Result<DeveloperException, DevExceptionStoreError> {
        let mut guard = self.lock();
        let reg = guard
            .get_mut(tenant_id)
            .ok_or_else(|| DevExceptionStoreError::NotFound(id.to_owned()))?;
        let current = reg
            .exceptions
            .get(id)
            .ok_or_else(|| DevExceptionStoreError::NotFound(id.to_owned()))?;
        if !matches!(
            current.status,
            DevExceptionStatus::Draft | DevExceptionStatus::PendingApproval
        ) {
            return Err(DevExceptionStoreError::Conflict(format!(
                "only draft or pending_approval exceptions may be edited (status is `{}`)",
                current.status
            )));
        }

        let mut updated = current.clone();
        if let Some(title) = patch.title {
            updated.title = title;
        }
        if let Some(scope) = patch.scope {
            updated.scope = scope;
        }
        if let Some(linked_objects) = patch.linked_objects {
            updated.linked_objects = linked_objects;
        }
        if let Some(justification) = patch.justification {
            updated.justification = justification;
        }
        if let Some(compensating_controls) = patch.compensating_controls {
            updated.compensating_controls = compensating_controls;
        }
        if let Some(risk_before) = patch.risk_before {
            updated.risk_before = risk_before;
        }
        if let Some(risk_after) = patch.risk_after {
            updated.risk_after = risk_after;
        }
        if let Some(caveats) = patch.caveats {
            updated.caveats = caveats;
        }
        if let Some(owner) = patch.owner {
            updated.owner = owner;
        }
        if let Some(review_by) = patch.review_by {
            updated.review_by = review_by;
        }
        if let Some(expiry_action) = patch.expiry_action {
            updated.expiry_action = expiry_action;
        }
        updated.validate()?;
        reg.exceptions.insert(id.to_owned(), updated.clone());
        Ok(updated)
    }

    /// Submits a `Draft` exception for authority approval.
    pub fn submit_exception(
        &self,
        tenant_id: &str,
        id: &str,
    ) -> Result<DeveloperException, DevExceptionStoreError> {
        let mut guard = self.lock();
        let reg = guard
            .get_mut(tenant_id)
            .ok_or_else(|| DevExceptionStoreError::NotFound(id.to_owned()))?;
        let exc = reg
            .exceptions
            .get_mut(id)
            .ok_or_else(|| DevExceptionStoreError::NotFound(id.to_owned()))?;
        exc.submit_for_approval()?;
        Ok(exc.clone())
    }

    /// Approves a `Draft` or `PendingApproval` exception, activating it until
    /// `review_by` (`<= 365 days`).
    #[allow(clippy::too_many_arguments)]
    pub fn approve_exception(
        &self,
        tenant_id: &str,
        id: &str,
        approved_by: impl Into<String>,
        approver_role: impl Into<String>,
        residual_risk_accepted_by: impl Into<String>,
        approved_at: i64,
        review_by: i64,
    ) -> Result<DeveloperException, DevExceptionStoreError> {
        self.approve_exception_by(
            tenant_id,
            id,
            None,
            None,
            approved_by,
            approver_role,
            residual_risk_accepted_by,
            approved_at,
            review_by,
        )
    }

    /// Verifies separation of duties for an approver/renewer against the
    /// server-bound creator (and owner fallback for legacy records).
    pub fn check_approver_sod(
        &self,
        tenant_id: &str,
        id: &str,
        approver_id: Option<&str>,
        approver_username: Option<&str>,
        approved_by: &str,
    ) -> Result<(), DevExceptionStoreError> {
        let guard = self.lock();
        let Some(reg) = guard.get(tenant_id) else {
            return Ok(());
        };
        check_approver_sod_locked(reg, id, approver_id, approver_username, approved_by)
    }

    /// Approves a `Draft` or `PendingApproval` exception, enforcing separation
    /// of duties against the server-bound creator (and owner fallback for
    /// legacy records).
    #[allow(clippy::too_many_arguments)]
    pub fn approve_exception_by(
        &self,
        tenant_id: &str,
        id: &str,
        approver_id: Option<&str>,
        approver_username: Option<&str>,
        approved_by: impl Into<String>,
        approver_role: impl Into<String>,
        residual_risk_accepted_by: impl Into<String>,
        approved_at: i64,
        review_by: i64,
    ) -> Result<DeveloperException, DevExceptionStoreError> {
        let approved_by = approved_by.into();
        let mut guard = self.lock();
        let reg = guard
            .get_mut(tenant_id)
            .ok_or_else(|| DevExceptionStoreError::NotFound(id.to_owned()))?;
        check_approver_sod_locked(reg, id, approver_id, approver_username, &approved_by)?;
        let exc = reg
            .exceptions
            .get_mut(id)
            .ok_or_else(|| DevExceptionStoreError::NotFound(id.to_owned()))?;
        exc.approve(
            approved_by,
            approver_role,
            residual_risk_accepted_by,
            approved_at,
            review_by,
        )?;
        reg.sent_pre_expiry.retain(|(eid, _)| eid != id);
        Ok(exc.clone())
    }

    /// Renews an `Active` or `Expired` exception for a fresh review cycle
    /// (`<= 365 days`) and clears prior pre-expiry deduplication markers.
    #[allow(clippy::too_many_arguments)]
    pub fn renew_exception(
        &self,
        tenant_id: &str,
        id: &str,
        renewed_by: impl Into<String>,
        approver_role: impl Into<String>,
        residual_risk_accepted_by: impl Into<String>,
        renewed_at: i64,
        next_review_by: i64,
    ) -> Result<DeveloperException, DevExceptionStoreError> {
        let mut guard = self.lock();
        let reg = guard
            .get_mut(tenant_id)
            .ok_or_else(|| DevExceptionStoreError::NotFound(id.to_owned()))?;
        let exc = reg
            .exceptions
            .get_mut(id)
            .ok_or_else(|| DevExceptionStoreError::NotFound(id.to_owned()))?;
        exc.renew(
            renewed_by,
            approver_role,
            residual_risk_accepted_by,
            renewed_at,
            next_review_by,
        )?;
        reg.sent_pre_expiry.retain(|(eid, _)| eid != id);
        Ok(exc.clone())
    }

    /// Permanently retires an exception.
    pub fn retire_exception(
        &self,
        tenant_id: &str,
        id: &str,
    ) -> Result<DeveloperException, DevExceptionStoreError> {
        let mut guard = self.lock();
        let reg = guard
            .get_mut(tenant_id)
            .ok_or_else(|| DevExceptionStoreError::NotFound(id.to_owned()))?;
        let exc = reg
            .exceptions
            .get_mut(id)
            .ok_or_else(|| DevExceptionStoreError::NotFound(id.to_owned()))?;
        exc.retire()?;
        Ok(exc.clone())
    }

    /// Overrides the tenant's pre-expiry alert thresholds (in days before
    /// `review_by`, default `[30, 7, 1]`).
    pub fn set_alert_days(
        &self,
        tenant_id: &str,
        mut days: Vec<u32>,
    ) -> Result<(), DevExceptionStoreError> {
        if days.is_empty() || days.iter().any(|&d| d == 0 || d > 365) {
            return Err(DevExceptionStoreError::Validation(
                "alert_days must contain 1..=365 day thresholds".to_owned(),
            ));
        }
        days.sort_unstable();
        days.dedup();
        days.reverse();
        let mut guard = self.lock();
        let reg = guard.entry(tenant_id.to_owned()).or_default();
        reg.alert_days = days;
        Ok(())
    }

    /// Configures a tenant-level expiry action override for one category.
    pub fn set_category_expiry_override(
        &self,
        tenant_id: &str,
        category: DevExceptionCategory,
        action: ExpiryAction,
    ) {
        let mut guard = self.lock();
        let reg = guard.entry(tenant_id.to_owned()).or_default();
        reg.category_expiry_overrides.insert(category, action);
    }

    /// Records an allow event exercised under a developer exception.
    pub fn record_usage_hit(&self, tenant_id: &str, hit: ExceptionUsageHit) {
        let mut guard = self.lock();
        let reg = guard.entry(tenant_id.to_owned()).or_default();
        reg.usage_hits.push(hit);
        trim_vec_front(&mut reg.usage_hits, MAX_USAGE_HITS_PER_TENANT);
    }

    /// Lists all recorded developer-exception allow hits for a tenant.
    #[must_use]
    pub fn list_usage_hits(&self, tenant_id: &str) -> Vec<ExceptionUsageHit> {
        let guard = self.lock();
        guard
            .get(tenant_id)
            .map(|reg| reg.usage_hits.clone())
            .unwrap_or_default()
    }

    /// Computes usage statistics for `exception_id` across `[since_secs, until_secs]`.
    #[must_use]
    pub fn usage_stats(
        &self,
        tenant_id: &str,
        exception_id: &str,
        since_secs: i64,
        until_secs: i64,
    ) -> ExceptionUsageStats {
        let guard = self.lock();
        let Some(reg) = guard.get(tenant_id) else {
            return ExceptionUsageStats {
                exception_id: exception_id.to_owned(),
                hits: 0,
                distinct_users: 0,
                distinct_devices: 0,
                last_hit_at: None,
            };
        };
        compute_usage_stats(&reg.usage_hits, exception_id, since_secs, until_secs)
    }

    /// Runs the pre-expiry alerting (default 30/7/1 days) and automatic expiry
    /// sweep at `now_secs` (#172).
    ///
    /// Active exceptions whose `review_by <= now_secs` transition to `Expired`,
    /// emit an [`ExpiryEvent`] naming the category's [`ExpiryAction`]
    /// (`Disable` for `BlocklistConflict` and `TestSigning`, `Audit` for others,
    /// respecting tenant overrides), and produce an [`ExpiryAlert`].
    #[must_use]
    pub fn run_expiry_sweep(&self, tenant_id: &str, now_secs: i64) -> ExpirySweepResult {
        let mut guard = self.lock();
        let reg = guard.entry(tenant_id.to_owned()).or_default();
        let thresholds = reg.alert_days.clone();
        let overrides = reg.category_expiry_overrides.clone();

        let mut pre_expiry_alerts = Vec::new();
        let mut expired_exception_ids = Vec::new();
        let mut expiry_events = Vec::new();
        let mut new_alerts = Vec::new();
        let mut next_seq = reg.next_alert_seq;

        let ids: Vec<String> = reg.exceptions.keys().cloned().collect();
        for id in ids {
            let Some(exc) = reg.exceptions.get_mut(&id) else {
                continue;
            };
            if exc.status != DevExceptionStatus::Active {
                continue;
            }

            if now_secs >= exc.review_by {
                let action = overrides
                    .get(&exc.category)
                    .copied()
                    .unwrap_or(exc.expiry_action);
                exc.expiry_action = action;
                let _ = exc.expire();

                let affected_rule_ids: Vec<String> =
                    exc.linked_objects.iter().map(|o| o.id.clone()).collect();
                let ev = ExpiryEvent {
                    exception_id: exc.id.clone(),
                    category: exc.category,
                    action_taken: action,
                    message: format!(
                        "developer exception `{}` ({}) expired; applied `{}` to {} linked object(s)",
                        exc.id,
                        exc.category.as_str(),
                        action.as_str(),
                        affected_rule_ids.len(),
                    ),
                    affected_rule_ids,
                    observed_at: now_secs,
                };
                expiry_events.push(ev.clone());
                expired_exception_ids.push(exc.id.clone());

                let alert = ExpiryAlert {
                    id: format!("dev-exc-alert-{next_seq}"),
                    exception_id: exc.id.clone(),
                    category: exc.category,
                    kind: ExpiryAlertKind::Expired {
                        action_taken: action,
                    },
                    owner: exc.owner.clone(),
                    created_at: now_secs,
                    message: format!(
                        "developer exception `{}` ({}) expired at {}; linked allowances set to `{}`",
                        exc.title,
                        exc.category.as_str(),
                        exc.review_by,
                        action.as_str(),
                    ),
                };
                next_seq = next_seq.saturating_add(1);
                new_alerts.push(alert);
            } else {
                let days_rem = exc.days_until_review(now_secs);
                for &threshold in &thresholds {
                    if days_rem <= i64::from(threshold)
                        && reg.sent_pre_expiry.insert((exc.id.clone(), threshold))
                    {
                        let alert = ExpiryAlert {
                            id: format!("dev-exc-alert-{next_seq}"),
                            exception_id: exc.id.clone(),
                            category: exc.category,
                            kind: ExpiryAlertKind::PreExpiry {
                                threshold_days: threshold,
                                days_remaining: days_rem,
                            },
                            owner: exc.owner.clone(),
                            created_at: now_secs,
                            message: format!(
                                "developer exception `{}` ({}) is due for review in {} day(s) ({}-day notice)",
                                exc.title,
                                exc.category.as_str(),
                                days_rem,
                                threshold,
                            ),
                        };
                        next_seq = next_seq.saturating_add(1);
                        pre_expiry_alerts.push(alert.clone());
                        new_alerts.push(alert);
                    }
                }
            }
        }

        reg.next_alert_seq = next_seq;
        reg.alerts.extend(new_alerts);
        trim_vec_front(&mut reg.alerts, MAX_ALERTS_PER_TENANT);
        reg.expiry_events.extend(expiry_events.clone());
        trim_vec_front(&mut reg.expiry_events, MAX_EXPIRY_EVENTS_PER_TENANT);

        ExpirySweepResult {
            checked_at: now_secs,
            pre_expiry_alerts,
            expired_exception_ids,
            expiry_events,
        }
    }

    /// Scans active exceptions for inactivity (zero hits in `inactive_days`,
    /// default 60) and flags them for retirement (#172).
    #[must_use]
    pub fn scan_unused(
        &self,
        tenant_id: &str,
        inactive_days: u32,
        now_secs: i64,
    ) -> UnusedScanResult {
        let guard = self.lock();
        let Some(reg) = guard.get(tenant_id) else {
            return UnusedScanResult {
                scanned_at: now_secs,
                inactive_days,
                total_active: 0,
                flagged_for_retirement: Vec::new(),
            };
        };

        let window_secs = i64::from(inactive_days).saturating_mul(SECS_PER_DAY);
        let since_secs = now_secs.saturating_sub(window_secs);
        let mut total_active = 0usize;
        let mut flagged = Vec::new();

        for exc in reg.exceptions.values() {
            if !exc.is_active_at(now_secs) {
                continue;
            }
            total_active += 1;
            let active_since = exc.approved_at.unwrap_or(exc.created_at);
            let age_secs = now_secs.saturating_sub(active_since).max(0);
            let age_days = u64::try_from(age_secs / SECS_PER_DAY).unwrap_or(0);
            if age_days < u64::from(inactive_days) {
                continue;
            }

            let stats = compute_usage_stats(&reg.usage_hits, &exc.id, since_secs, now_secs);
            if stats.hits == 0 {
                flagged.push(UnusedExceptionFinding {
                    exception_id: exc.id.clone(),
                    title: exc.title.clone(),
                    category: exc.category,
                    owner: exc.owner.clone(),
                    active_since,
                    review_by: exc.review_by,
                    age_days,
                    hits_in_window: 0,
                    last_hit_at: stats.last_hit_at,
                    recommended_action: "retire".to_owned(),
                });
            }
        }

        UnusedScanResult {
            scanned_at: now_secs,
            inactive_days,
            total_active,
            flagged_for_retirement: flagged,
        }
    }

    /// Lists all pre-expiry and expiry alerts emitted for `tenant_id`.
    #[must_use]
    pub fn list_alerts(&self, tenant_id: &str) -> Vec<ExpiryAlert> {
        let guard = self.lock();
        guard
            .get(tenant_id)
            .map(|reg| reg.alerts.clone())
            .unwrap_or_default()
    }

    /// Lists all expiry events emitted for `tenant_id`.
    #[must_use]
    pub fn list_expiry_events(&self, tenant_id: &str) -> Vec<ExpiryEvent> {
        let guard = self.lock();
        guard
            .get(tenant_id)
            .map(|reg| reg.expiry_events.clone())
            .unwrap_or_default()
    }

    /// Records a developer-mode session for E17 evidence reporting.
    pub fn record_dev_mode_session(&self, tenant_id: &str, session: DevModeSessionRecord) {
        let mut guard = self.lock();
        let reg = guard.entry(tenant_id.to_owned()).or_default();
        reg.dev_mode_sessions.push(session);
        trim_vec_front(&mut reg.dev_mode_sessions, MAX_TELEMETRY_RECORDS_PER_TENANT);
    }

    /// Lists recorded developer-mode sessions for `tenant_id`.
    #[must_use]
    pub fn list_dev_mode_sessions(&self, tenant_id: &str) -> Vec<DevModeSessionRecord> {
        let guard = self.lock();
        guard
            .get(tenant_id)
            .map(|reg| reg.dev_mode_sessions.clone())
            .unwrap_or_default()
    }

    /// Records an observed unmanaged execution environment for E17 evidence.
    pub fn record_unmanaged_environment(
        &self,
        tenant_id: &str,
        env_record: UnmanagedEnvironmentRecord,
    ) {
        let mut guard = self.lock();
        let reg = guard.entry(tenant_id.to_owned()).or_default();
        reg.unmanaged_environments.push(env_record);
        trim_vec_front(
            &mut reg.unmanaged_environments,
            MAX_TELEMETRY_RECORDS_PER_TENANT,
        );
    }

    /// Lists observed unmanaged execution environments for `tenant_id`.
    #[must_use]
    pub fn list_unmanaged_environments(&self, tenant_id: &str) -> Vec<UnmanagedEnvironmentRecord> {
        let guard = self.lock();
        guard
            .get(tenant_id)
            .map(|reg| reg.unmanaged_environments.clone())
            .unwrap_or_default()
    }

    /// Records an internal product trust method for E17 signing-pipeline coverage.
    pub fn record_internal_product(&self, tenant_id: &str, product: InternalProductTrustRecord) {
        let mut guard = self.lock();
        let reg = guard.entry(tenant_id.to_owned()).or_default();
        if let Some(existing) = reg
            .internal_products
            .iter_mut()
            .find(|p| p.product_id == product.product_id)
        {
            *existing = product;
        } else {
            reg.internal_products.push(product);
        }
    }

    /// Lists internal product trust records for `tenant_id`.
    #[must_use]
    pub fn list_internal_products(&self, tenant_id: &str) -> Vec<InternalProductTrustRecord> {
        let guard = self.lock();
        guard
            .get(tenant_id)
            .map(|reg| reg.internal_products.clone())
            .unwrap_or_default()
    }
}

fn compute_usage_stats(
    hits: &[ExceptionUsageHit],
    exception_id: &str,
    since_secs: i64,
    until_secs: i64,
) -> ExceptionUsageStats {
    let mut count = 0u64;
    let mut users = BTreeSet::new();
    let mut devices = BTreeSet::new();
    let mut last_hit_at: Option<i64> = None;

    for hit in hits {
        if hit.exception_id != exception_id {
            continue;
        }
        last_hit_at = Some(last_hit_at.map_or(hit.occurred_at, |prev| prev.max(hit.occurred_at)));
        if hit.occurred_at >= since_secs && hit.occurred_at <= until_secs {
            count = count.saturating_add(1);
            users.insert(hit.user_id.as_str());
            devices.insert(hit.device_id.as_str());
        }
    }

    ExceptionUsageStats {
        exception_id: exception_id.to_owned(),
        hits: count,
        distinct_users: u64::try_from(users.len()).unwrap_or(u64::MAX),
        distinct_devices: u64::try_from(devices.len()).unwrap_or(u64::MAX),
        last_hit_at,
    }
}
