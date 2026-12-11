//! Unified Exception Register (#124, E8 exceptions process, ISM-1582).
//!
//! Every relaxation mechanism across Epic #9 (exclusions, timed allows, policy
//! suspension, kill-switches, maintenance windows, OTP sessions, blocklist
//! exemptions, trusted principals/locations/installers/parents, challenge-response
//! grants, armed installs, elevation rules, and developer exemptions) is tracked
//! in [`ExceptionRegister`].
//!
//! Enforces the Essential Eight annual validation invariant: `next_review_at`
//! and `expires_at` must never exceed 365 days from approval/creation, and
//! expired records automatically stop applying at `now`.

use core::fmt;
use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::exceptions::blocklist::{Relaxation, RelaxationKind};
use crate::model::Timestamp;

/// Maximum review / expiry horizon: 365 days in seconds (#124, ISM-1582).
pub const MAX_REVIEW_HORIZON_SECS: i64 = 365 * 86_400;

/// Seconds in one day.
const DAY_SECS: i64 = 86_400;

/// Risk rating for exclusions and register entries (#124).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RiskLevel {
    /// Low residual risk (e.g. `skip_telemetry`).
    Low,
    /// Medium risk (e.g. `skip_origin_tagging`, `skip_change_control`).
    Medium,
    /// High risk (e.g. `skip_execute_evaluation`, `skip_script_control`, `skip_dll_control`).
    High,
    /// Critical / extreme risk (e.g. `detach_volume`, user-writable path exclusion, blocklist exemption).
    Critical,
}

impl RiskLevel {
    /// Canonical lowercase label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::Critical => "critical",
        }
    }

    /// Parses a risk level from text (`low`, `medium`, `high`, `critical`, or `extreme`).
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "low" => Some(Self::Low),
            "medium" => Some(Self::Medium),
            "high" => Some(Self::High),
            "critical" | "extreme" => Some(Self::Critical),
            _ => None,
        }
    }

    /// Whether this risk level requires at least one approver for non-lightweight entries.
    #[must_use]
    pub const fn requires_approval(self) -> bool {
        !matches!(self, Self::Low)
    }
}

impl fmt::Display for RiskLevel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Kind of relaxation tracked in [`ExceptionRegister`] (#124).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExceptionKind {
    /// Process exclusion (#124).
    ProcessExclusion,
    /// Path exclusion (#124).
    PathExclusion,
    /// Schedule-restricted allow rule (#124).
    TimedAllow,
    /// Designated-user policy suspension (#124).
    PolicySuspension,
    /// Per-module troubleshooting kill-switch (#124).
    ModuleKillSwitch,
    /// Entry-scoped mandatory blocklist exemption (#125).
    BlocklistExemption,
    /// Maintenance, monitor, learning, update, install, elevation, or tamper-off window (#122).
    MaintenanceWindow,
    /// Offline override OTP session (#120).
    OtpSession,
    /// Codeless self-service override session (#120).
    SelfServiceSession,
    /// Trusted principal (user/group) grant (#118).
    TrustedPrincipal,
    /// Trusted deployment location / share / URL (#116).
    TrustedLocation,
    /// Trusted installer designation (#114).
    TrustedInstaller,
    /// Trusted parent / grandparent process (#118).
    TrustedParent,
    /// Challenge/response grant (#121).
    ChallengeResponseGrant,
    /// Armed/triggered install session (#123).
    ArmedInstall,
    /// Elevation rule (E12).
    ElevationRule,
    /// Developer exemption (E13).
    DeveloperExemption,
    /// Per-process memory-protection bypass (#108).
    MemoryProtectionBypass,
}

impl ExceptionKind {
    /// Every exception kind supported by the register.
    pub const ALL: &'static [Self] = &[
        Self::ProcessExclusion,
        Self::PathExclusion,
        Self::TimedAllow,
        Self::PolicySuspension,
        Self::ModuleKillSwitch,
        Self::BlocklistExemption,
        Self::MaintenanceWindow,
        Self::OtpSession,
        Self::SelfServiceSession,
        Self::TrustedPrincipal,
        Self::TrustedLocation,
        Self::TrustedInstaller,
        Self::TrustedParent,
        Self::ChallengeResponseGrant,
        Self::ArmedInstall,
        Self::ElevationRule,
        Self::DeveloperExemption,
        Self::MemoryProtectionBypass,
    ];

    /// Canonical snake-case identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ProcessExclusion => "process_exclusion",
            Self::PathExclusion => "path_exclusion",
            Self::TimedAllow => "timed_allow",
            Self::PolicySuspension => "policy_suspension",
            Self::ModuleKillSwitch => "module_kill_switch",
            Self::BlocklistExemption => "blocklist_exemption",
            Self::MaintenanceWindow => "maintenance_window",
            Self::OtpSession => "otp_session",
            Self::SelfServiceSession => "self_service_session",
            Self::TrustedPrincipal => "trusted_principal",
            Self::TrustedLocation => "trusted_location",
            Self::TrustedInstaller => "trusted_installer",
            Self::TrustedParent => "trusted_parent",
            Self::ChallengeResponseGrant => "challenge_response_grant",
            Self::ArmedInstall => "armed_install",
            Self::ElevationRule => "elevation_rule",
            Self::DeveloperExemption => "developer_exemption",
            Self::MemoryProtectionBypass => "memory_protection_bypass",
        }
    }

    /// Parses a snake-case kind name.
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        let trimmed = s.trim();
        Self::ALL.iter().copied().find(|k| k.as_str() == trimmed)
    }

    /// Maps to the corresponding [`RelaxationKind`] for #125 trace attribution.
    #[must_use]
    pub const fn relaxation_kind(self) -> RelaxationKind {
        match self {
            Self::ProcessExclusion => RelaxationKind::ProcessExclusion,
            Self::PathExclusion => RelaxationKind::PathExclusion,
            Self::TimedAllow => RelaxationKind::TimedAllow,
            Self::PolicySuspension => RelaxationKind::PolicySuspension,
            Self::ModuleKillSwitch => RelaxationKind::ModuleKillSwitch,
            Self::BlocklistExemption => RelaxationKind::AllowRule,
            Self::MaintenanceWindow => RelaxationKind::MaintenanceWindow,
            Self::OtpSession => RelaxationKind::OtpSession,
            Self::SelfServiceSession => RelaxationKind::SelfServiceSession,
            Self::TrustedPrincipal | Self::TrustedLocation | Self::TrustedInstaller => {
                RelaxationKind::OriginTrust
            }
            Self::TrustedParent => RelaxationKind::ParentProcessTrust,
            Self::ChallengeResponseGrant => RelaxationKind::ChallengeResponseGrant,
            Self::ArmedInstall => RelaxationKind::ArmedInstallSession,
            Self::ElevationRule => RelaxationKind::ElevationRule,
            Self::DeveloperExemption => RelaxationKind::DeveloperExemption,
            Self::MemoryProtectionBypass => RelaxationKind::MemoryProtectionBypass,
        }
    }
}

impl fmt::Display for ExceptionKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Lifecycle state of an [`ExceptionRecord`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExceptionStatus {
    /// Active and within its expiry and review horizon.
    Active,
    /// Active, but expiring or due for review within 30 days.
    Expiring,
    /// Past `expires_at`; automatically disabled during evaluation.
    Expired,
    /// Explicitly revoked before expiry.
    Revoked,
    /// Awaiting required approval.
    PendingApproval,
}

impl ExceptionStatus {
    /// Canonical snake-case label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Expiring => "expiring",
            Self::Expired => "expired",
            Self::Revoked => "revoked",
            Self::PendingApproval => "pending_approval",
        }
    }

    /// Parses a snake-case status.
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        match s.trim() {
            "active" => Some(Self::Active),
            "expiring" => Some(Self::Expiring),
            "expired" => Some(Self::Expired),
            "revoked" => Some(Self::Revoked),
            "pending_approval" => Some(Self::PendingApproval),
            _ => None,
        }
    }
}

/// Automated review/expiry reminder buckets (T-30, T-7, T-1 days) (#124).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReminderThreshold {
    /// Within 30 days (`<= 30d`, `> 7d`).
    ThirtyDays,
    /// Within 7 days (`<= 7d`, `> 1d`).
    SevenDays,
    /// Within 1 day (`<= 1d`, `> 0`).
    OneDay,
}

/// Compile-time bridge guaranteeing every relaxation object maps into the
/// unified exception register (#124).
pub trait RegisteredRelaxation: Relaxation {
    /// Exception register kind corresponding to this relaxation object.
    fn exception_kind(&self) -> ExceptionKind;

    /// Effective risk rating of this relaxation object.
    fn risk_rating(&self) -> RiskLevel;
}

/// Validation or mutation errors for [`ExceptionRegister`] and [`ExceptionRecord`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RegisterError {
    /// Record ID is empty.
    EmptyId,
    /// Referenced relaxation object ID is empty.
    EmptyObjectRef,
    /// Required justification is empty.
    MissingJustification,
    /// Record owner is empty.
    EmptyOwner,
    /// `expires_at` is not strictly after `created_at`.
    ExpiryNotAfterCreation,
    /// `expires_at` exceeds the 365-day maximum from approval/creation.
    ExpiryExceeds365Days,
    /// `next_review_at` is not strictly after approval/creation.
    ReviewNotAfterBase,
    /// `next_review_at` exceeds the 365-day maximum (#124, ISM-1582).
    ReviewDateExceeds365Days,
    /// Non-lightweight medium+ risk exception requires at least one approver.
    ApprovalRequired,
    /// Blocklist exemption register entries require critical risk and two distinct approvers.
    TwoPersonApprovalRequired,
    /// Record ID was not found in the register.
    NotFound(String),
    /// JSON serialization or deserialization error.
    Json(String),
}

impl fmt::Display for RegisterError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyId => f.write_str("exception record ID must not be empty"),
            Self::EmptyObjectRef => f.write_str("exception record object_ref must not be empty"),
            Self::MissingJustification => f.write_str("exception record requires a justification"),
            Self::EmptyOwner => f.write_str("exception record requires an owner"),
            Self::ExpiryNotAfterCreation => {
                f.write_str("exception expires_at must be after created_at")
            }
            Self::ExpiryExceeds365Days => {
                f.write_str("exception expires_at must be within 365 days of approval/creation")
            }
            Self::ReviewNotAfterBase => {
                f.write_str("exception next_review_at must be after approval/creation")
            }
            Self::ReviewDateExceeds365Days => {
                f.write_str("exception next_review_at must be at most 365 days ahead (ISM-1582)")
            }
            Self::ApprovalRequired => {
                f.write_str("medium or higher risk exception requires approval")
            }
            Self::TwoPersonApprovalRequired => {
                f.write_str("blocklist exemption requires critical risk and two distinct approvers")
            }
            Self::NotFound(id) => write!(f, "exception record '{id}' not found"),
            Self::Json(msg) => write!(f, "JSON error: {msg}"),
        }
    }
}

impl std::error::Error for RegisterError {}

/// One entry in the unified [`ExceptionRegister`] (#124).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExceptionRecord {
    /// Unique register entry identifier.
    pub id: String,
    /// Category of relaxation object.
    pub kind: ExceptionKind,
    /// Stable identifier of the underlying relaxation object.
    pub object_ref: String,
    /// Human-readable resolved scope summary (e.g. `"group:dev (42 endpoints)"`).
    pub scope_summary: String,
    /// Whether the scope includes any server endpoints (for E17 reporting).
    #[serde(default)]
    pub affects_servers: bool,
    /// Mandatory justification (required even for lightweight short-lived sessions).
    pub justification: String,
    /// Compensating controls mitigating residual risk.
    #[serde(default)]
    pub compensating_controls: Vec<String>,
    /// Risk rating prior to compensating controls.
    pub risk_before: RiskLevel,
    /// Residual risk rating after compensating controls.
    pub risk_after: RiskLevel,
    /// Optional caveats or operating constraints.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub caveats: Option<String>,
    /// Accountable owner or issuer.
    pub owner: String,
    /// Approving authority/authorities (required for medium+ non-lightweight entries).
    #[serde(default)]
    pub approved_by: Vec<String>,
    /// Approval timestamp, if approved.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approved_at: Option<Timestamp>,
    /// Creation timestamp.
    pub created_at: Timestamp,
    /// Automatic hard expiry timestamp (`<= base + 365 days`).
    pub expires_at: Timestamp,
    /// Next required review date (`<= base + 365 days`).
    pub next_review_at: Timestamp,
    /// Optional change/incident ticket reference.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ticket_ref: Option<String>,
    /// Stored lifecycle status (combined with `now` by [`Self::effective_status`]).
    pub status: ExceptionStatus,
    /// Last time telemetry observed this exception deciding an event.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_used_at: Option<Timestamp>,
    /// Lightweight short-lived record (<24h OTP session, armed install, short window).
    #[serde(default)]
    pub lightweight: bool,
}

impl ExceptionRecord {
    /// Validates all Essential Eight / `#124` fields and the `<= 365 days` cap.
    ///
    /// # Errors
    ///
    /// Returns [`RegisterError`] on any invariant violation.
    pub fn validate(&self) -> Result<(), RegisterError> {
        if self.id.trim().is_empty() {
            return Err(RegisterError::EmptyId);
        }
        if self.object_ref.trim().is_empty() {
            return Err(RegisterError::EmptyObjectRef);
        }
        if self.justification.trim().is_empty() {
            return Err(RegisterError::MissingJustification);
        }
        if self.owner.trim().is_empty() {
            return Err(RegisterError::EmptyOwner);
        }

        let base = self.approved_at.unwrap_or(self.created_at);
        if self.expires_at.0 <= self.created_at.0 {
            return Err(RegisterError::ExpiryNotAfterCreation);
        }
        let expiry_span = self
            .expires_at
            .0
            .checked_sub(base.0)
            .ok_or(RegisterError::ExpiryExceeds365Days)?;
        if expiry_span > MAX_REVIEW_HORIZON_SECS {
            return Err(RegisterError::ExpiryExceeds365Days);
        }

        let review_span = self
            .next_review_at
            .0
            .checked_sub(base.0)
            .ok_or(RegisterError::ReviewDateExceeds365Days)?;
        if review_span <= 0 {
            return Err(RegisterError::ReviewNotAfterBase);
        }
        if review_span > MAX_REVIEW_HORIZON_SECS {
            return Err(RegisterError::ReviewDateExceeds365Days);
        }

        let distinct_approvers: Vec<&str> = self
            .approved_by
            .iter()
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .collect();

        if self.kind == ExceptionKind::BlocklistExemption {
            let two_distinct = distinct_approvers.len() >= 2
                && distinct_approvers.iter().enumerate().any(|(i, a)| {
                    distinct_approvers
                        .iter()
                        .skip(i + 1)
                        .any(|b| !a.eq_ignore_ascii_case(b))
                });
            if self.risk_before != RiskLevel::Critical || !two_distinct {
                return Err(RegisterError::TwoPersonApprovalRequired);
            }
        } else if !self.lightweight
            && self.status != ExceptionStatus::PendingApproval
            && self.risk_before.requires_approval()
            && distinct_approvers.is_empty()
        {
            return Err(RegisterError::ApprovalRequired);
        }

        Ok(())
    }

    /// Computes the effective lifecycle status at trusted time `now`.
    ///
    /// Expired records automatically evaluate as [`ExceptionStatus::Expired`]
    /// even on an offline endpoint that has not been updated by the server.
    #[must_use]
    pub fn effective_status(&self, now: Timestamp) -> ExceptionStatus {
        match self.status {
            ExceptionStatus::Revoked => ExceptionStatus::Revoked,
            ExceptionStatus::PendingApproval => ExceptionStatus::PendingApproval,
            ExceptionStatus::Expired => ExceptionStatus::Expired,
            ExceptionStatus::Active | ExceptionStatus::Expiring => {
                if now.0 >= self.expires_at.0 {
                    ExceptionStatus::Expired
                } else if self.reminder_bucket(now).is_some() {
                    ExceptionStatus::Expiring
                } else {
                    ExceptionStatus::Active
                }
            }
        }
    }

    /// Returns `true` if this exception is currently enforceable (not expired,
    /// revoked, or pending approval) at trusted time `now`.
    #[must_use]
    pub fn is_active_at(&self, now: Timestamp) -> bool {
        matches!(
            self.effective_status(now),
            ExceptionStatus::Active | ExceptionStatus::Expiring
        )
    }

    /// Returns the active T-30 / T-7 / T-1 reminder bucket for whichever of
    /// `expires_at` or `next_review_at` comes sooner.
    #[must_use]
    pub fn reminder_bucket(&self, now: Timestamp) -> Option<ReminderThreshold> {
        if matches!(
            self.status,
            ExceptionStatus::Revoked | ExceptionStatus::Expired | ExceptionStatus::PendingApproval
        ) {
            return None;
        }
        let earliest = self.expires_at.0.min(self.next_review_at.0);
        let remaining = earliest.saturating_sub(now.0);
        if remaining <= 0 {
            return None;
        }
        if remaining <= DAY_SECS {
            Some(ReminderThreshold::OneDay)
        } else if remaining <= 7 * DAY_SECS {
            Some(ReminderThreshold::SevenDays)
        } else if remaining <= 30 * DAY_SECS {
            Some(ReminderThreshold::ThirtyDays)
        } else {
            None
        }
    }
}

/// Per-row outcome when importing records from CSV or JSON (#124).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ImportRowResult {
    /// 1-based row or element index in the input.
    pub row: usize,
    /// Record ID if parsed.
    pub id: Option<String>,
    /// Validation/import outcome for this row.
    pub result: Result<(), String>,
}

/// Aggregate result of a validated CSV or JSON import.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ImportReport {
    /// Number of valid rows accepted into the register.
    pub accepted: usize,
    /// Number of invalid rows rejected.
    pub rejected: usize,
    /// Per-row outcomes in input order.
    pub rows: Vec<ImportRowResult>,
}

/// Unified, governed exception register across all Epic #9 relaxations (#124).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ExceptionRegister {
    records: BTreeMap<String, ExceptionRecord>,
}

impl ExceptionRegister {
    /// Creates an empty exception register.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Validates and inserts (or updates) an [`ExceptionRecord`].
    ///
    /// # Errors
    ///
    /// Returns [`RegisterError`] if validation fails.
    pub fn insert(&mut self, record: ExceptionRecord) -> Result<(), RegisterError> {
        record.validate()?;
        self.records.insert(record.id.clone(), record);
        Ok(())
    }

    /// Retrieves a record by ID.
    #[must_use]
    pub fn get(&self, id: &str) -> Option<&ExceptionRecord> {
        self.records.get(id)
    }

    /// Total number of records (active, expired, revoked, pending).
    #[must_use]
    pub fn len(&self) -> usize {
        self.records.len()
    }

    /// Returns `true` if the register contains no records.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.records.is_empty()
    }

    /// Iterates over all records in deterministic ID order.
    pub fn iter(&self) -> impl Iterator<Item = &ExceptionRecord> {
        self.records.values()
    }

    /// Returns only records that are active (auto-filtering expired/revoked/pending)
    /// at trusted time `now`.
    #[must_use]
    pub fn active_at(&self, now: Timestamp) -> Vec<&ExceptionRecord> {
        self.records
            .values()
            .filter(|r| r.is_active_at(now))
            .collect()
    }

    /// Returns active records whose `next_review_at` or `expires_at` falls on
    /// or before `now + within_days` (including overdue reviews).
    #[must_use]
    pub fn review_due(&self, now: Timestamp, within_days: u32) -> Vec<&ExceptionRecord> {
        let horizon = now
            .0
            .saturating_add(i64::from(within_days).saturating_mul(DAY_SECS));
        self.records
            .values()
            .filter(|r| {
                r.is_active_at(now) && (r.next_review_at.0 <= horizon || r.expires_at.0 <= horizon)
            })
            .collect()
    }

    /// Returns active records unused for at least `unused_days` (#124 reporting).
    #[must_use]
    pub fn stale_unused(&self, now: Timestamp, unused_days: u32) -> Vec<&ExceptionRecord> {
        let cutoff = now
            .0
            .saturating_sub(i64::from(unused_days).saturating_mul(DAY_SECS));
        self.records
            .values()
            .filter(|r| {
                r.is_active_at(now)
                    && r.last_used_at
                        .map_or(r.created_at.0 <= cutoff, |lu| lu.0 <= cutoff)
            })
            .collect()
    }

    /// Returns records that have no documented compensating controls (#124).
    #[must_use]
    pub fn without_compensating_controls(&self) -> Vec<&ExceptionRecord> {
        self.records
            .values()
            .filter(|r| r.compensating_controls.is_empty())
            .collect()
    }

    /// Returns records whose scope includes servers (#124, E17).
    #[must_use]
    pub fn affecting_servers(&self) -> Vec<&ExceptionRecord> {
        self.records
            .values()
            .filter(|r| r.affects_servers)
            .collect()
    }

    /// Counts records grouped by `(ExceptionKind, RiskLevel)`.
    #[must_use]
    pub fn counts_by_kind_and_risk(&self) -> BTreeMap<(ExceptionKind, RiskLevel), usize> {
        let mut counts = BTreeMap::new();
        for rec in self.records.values() {
            *counts.entry((rec.kind, rec.risk_after)).or_insert(0) += 1;
        }
        counts
    }

    /// Renews an exception with re-approval and a new `<= 365d` review & expiry date.
    ///
    /// # Errors
    ///
    /// Returns [`RegisterError`] if the record does not exist or the renewed
    /// dates violate the 365-day rule.
    pub fn renew(
        &mut self,
        id: &str,
        new_review_at: Timestamp,
        new_expires_at: Timestamp,
        approver: impl Into<String>,
        now: Timestamp,
    ) -> Result<(), RegisterError> {
        let mut updated = self
            .records
            .get(id)
            .cloned()
            .ok_or_else(|| RegisterError::NotFound(id.to_owned()))?;
        let approver = approver.into();
        if !approver.trim().is_empty()
            && !updated
                .approved_by
                .iter()
                .any(|a| a.eq_ignore_ascii_case(&approver))
        {
            updated.approved_by.push(approver);
        }
        updated.approved_at = Some(now);
        updated.next_review_at = new_review_at;
        updated.expires_at = new_expires_at;
        updated.status = ExceptionStatus::Active;
        updated.validate()?;
        self.records.insert(updated.id.clone(), updated);
        Ok(())
    }

    /// Revokes an exception while preserving its history in the register (#124).
    ///
    /// # Errors
    ///
    /// Returns [`RegisterError::NotFound`] if `id` is not present.
    pub fn revoke(&mut self, id: &str) -> Result<(), RegisterError> {
        let rec = self
            .records
            .get_mut(id)
            .ok_or_else(|| RegisterError::NotFound(id.to_owned()))?;
        rec.status = ExceptionStatus::Revoked;
        Ok(())
    }

    /// Exports all register records as formatted JSON.
    ///
    /// # Errors
    ///
    /// Returns [`RegisterError::Json`] if serialization fails.
    pub fn export_json(&self) -> Result<String, RegisterError> {
        let list: Vec<&ExceptionRecord> = self.records.values().collect();
        serde_json::to_string_pretty(&list).map_err(|e| RegisterError::Json(e.to_string()))
    }

    /// Imports and validates a JSON array of [`ExceptionRecord`]s, returning
    /// per-row acceptance/rejection results.
    ///
    /// # Errors
    ///
    /// Returns [`RegisterError::Json`] if the outer JSON array cannot be parsed.
    pub fn import_json(&mut self, json: &str) -> Result<ImportReport, RegisterError> {
        let values: Vec<serde_json::Value> =
            serde_json::from_str(json).map_err(|e| RegisterError::Json(e.to_string()))?;
        let mut report = ImportReport::default();
        for (idx, val) in values.into_iter().enumerate() {
            let row = idx + 1;
            match serde_json::from_value::<ExceptionRecord>(val) {
                Ok(rec) => {
                    let id = Some(rec.id.clone());
                    match self.insert(rec) {
                        Ok(()) => {
                            report.accepted += 1;
                            report.rows.push(ImportRowResult {
                                row,
                                id,
                                result: Ok(()),
                            });
                        }
                        Err(e) => {
                            report.rejected += 1;
                            report.rows.push(ImportRowResult {
                                row,
                                id,
                                result: Err(e.to_string()),
                            });
                        }
                    }
                }
                Err(e) => {
                    report.rejected += 1;
                    report.rows.push(ImportRowResult {
                        row,
                        id: None,
                        result: Err(e.to_string()),
                    });
                }
            }
        }
        Ok(report)
    }

    /// Exports all register records as RFC 4180 CSV with E8 exception fields.
    #[must_use]
    pub fn export_csv(&self) -> String {
        const HEADER: &str = "id,kind,object_ref,scope_summary,affects_servers,justification,compensating_controls,risk_before,risk_after,caveats,owner,approved_by,approved_at,created_at,expires_at,next_review_at,ticket_ref,status,last_used_at,lightweight";
        let mut out = String::from(HEADER);
        out.push('\n');
        for r in self.records.values() {
            let controls = r.compensating_controls.join(";");
            let approvers = r.approved_by.join(";");
            let approved_at = r.approved_at.map_or(String::new(), |t| t.0.to_string());
            let last_used_at = r.last_used_at.map_or(String::new(), |t| t.0.to_string());
            let fields = [
                r.id.as_str(),
                r.kind.as_str(),
                r.object_ref.as_str(),
                r.scope_summary.as_str(),
                if r.affects_servers { "true" } else { "false" },
                r.justification.as_str(),
                controls.as_str(),
                r.risk_before.as_str(),
                r.risk_after.as_str(),
                r.caveats.as_deref().unwrap_or(""),
                r.owner.as_str(),
                approvers.as_str(),
                approved_at.as_str(),
                &r.created_at.0.to_string(),
                &r.expires_at.0.to_string(),
                &r.next_review_at.0.to_string(),
                r.ticket_ref.as_deref().unwrap_or(""),
                r.status.as_str(),
                last_used_at.as_str(),
                if r.lightweight { "true" } else { "false" },
            ];
            for (i, field) in fields.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                push_csv_field(&mut out, field);
            }
            out.push('\n');
        }
        out
    }

    /// Imports and validates CSV produced by [`Self::export_csv`], producing
    /// a per-row [`ImportReport`].
    #[must_use]
    pub fn import_csv(&mut self, csv: &str) -> ImportReport {
        let mut report = ImportReport::default();
        let rows = parse_csv_rows(csv);
        let mut iter = rows.into_iter().enumerate();
        // Skip header row if present.
        if let Some((_, first)) = iter.next()
            && first.first().map(String::as_str) != Some("id")
        {
            self.import_csv_row(1, &first, &mut report);
        }
        for (idx, cols) in iter {
            if cols.iter().all(|c| c.trim().is_empty()) {
                continue;
            }
            self.import_csv_row(idx + 1, &cols, &mut report);
        }
        report
    }

    fn import_csv_row(&mut self, row: usize, cols: &[String], report: &mut ImportReport) {
        let id = cols.first().cloned().filter(|s| !s.is_empty());
        match parse_record_from_csv(cols) {
            Ok(rec) => match self.insert(rec) {
                Ok(()) => {
                    report.accepted += 1;
                    report.rows.push(ImportRowResult {
                        row,
                        id,
                        result: Ok(()),
                    });
                }
                Err(e) => {
                    report.rejected += 1;
                    report.rows.push(ImportRowResult {
                        row,
                        id,
                        result: Err(e.to_string()),
                    });
                }
            },
            Err(msg) => {
                report.rejected += 1;
                report.rows.push(ImportRowResult {
                    row,
                    id,
                    result: Err(msg),
                });
            }
        }
    }
}

fn push_csv_field(out: &mut String, field: &str) {
    if field.contains([',', '"', '\n', '\r']) {
        out.push('"');
        for ch in field.chars() {
            if ch == '"' {
                out.push('"');
            }
            out.push(ch);
        }
        out.push('"');
    } else {
        out.push_str(field);
    }
}

fn parse_csv_rows(input: &str) -> Vec<Vec<String>> {
    let mut rows = Vec::new();
    let mut current_row = Vec::new();
    let mut current_field = String::new();
    let mut in_quotes = false;
    let mut chars = input.chars().peekable();

    while let Some(ch) = chars.next() {
        if in_quotes {
            if ch == '"' {
                if chars.peek() == Some(&'"') {
                    chars.next();
                    current_field.push('"');
                } else {
                    in_quotes = false;
                }
            } else {
                current_field.push(ch);
            }
        } else {
            match ch {
                '"' if current_field.is_empty() => in_quotes = true,
                ',' => {
                    current_row.push(core::mem::take(&mut current_field));
                }
                '\r' => {
                    if chars.peek() == Some(&'\n') {
                        chars.next();
                    }
                    current_row.push(core::mem::take(&mut current_field));
                    rows.push(core::mem::take(&mut current_row));
                }
                '\n' => {
                    current_row.push(core::mem::take(&mut current_field));
                    rows.push(core::mem::take(&mut current_row));
                }
                other => current_field.push(other),
            }
        }
    }
    if !current_field.is_empty() || !current_row.is_empty() {
        current_row.push(current_field);
        rows.push(current_row);
    }
    rows
}

fn parse_record_from_csv(cols: &[String]) -> Result<ExceptionRecord, String> {
    if cols.len() != 20 {
        return Err(format!("expected 20 CSV columns, found {}", cols.len()));
    }
    let col = |i: usize| cols.get(i).map(String::as_str).unwrap_or("");
    let parse_ts = |i: usize, name: &str| -> Result<Timestamp, String> {
        let secs: i64 = col(i)
            .trim()
            .parse()
            .map_err(|_| format!("invalid {name} timestamp"))?;
        Timestamp::checked(secs).ok_or_else(|| format!("{name} timestamp out of range"))
    };
    let parse_opt_ts = |i: usize, name: &str| -> Result<Option<Timestamp>, String> {
        let s = col(i).trim();
        if s.is_empty() {
            Ok(None)
        } else {
            let secs: i64 = s.parse().map_err(|_| format!("invalid {name} timestamp"))?;
            Timestamp::checked(secs)
                .map(Some)
                .ok_or_else(|| format!("{name} timestamp out of range"))
        }
    };
    let parse_bool = |i: usize, name: &str| -> Result<bool, String> {
        match col(i).trim() {
            "true" => Ok(true),
            "false" => Ok(false),
            other => Err(format!("invalid boolean for {name}: '{other}'")),
        }
    };
    let split_list = |s: &str| -> Vec<String> {
        if s.trim().is_empty() {
            Vec::new()
        } else {
            s.split(';').map(|item| item.trim().to_owned()).collect()
        }
    };

    Ok(ExceptionRecord {
        id: col(0).to_owned(),
        kind: ExceptionKind::parse(col(1))
            .ok_or_else(|| format!("unknown exception kind '{}'", col(1)))?,
        object_ref: col(2).to_owned(),
        scope_summary: col(3).to_owned(),
        affects_servers: parse_bool(4, "affects_servers")?,
        justification: col(5).to_owned(),
        compensating_controls: split_list(col(6)),
        risk_before: RiskLevel::parse(col(7))
            .ok_or_else(|| format!("invalid risk_before '{}'", col(7)))?,
        risk_after: RiskLevel::parse(col(8))
            .ok_or_else(|| format!("invalid risk_after '{}'", col(8)))?,
        caveats: (!col(9).is_empty()).then(|| col(9).to_owned()),
        owner: col(10).to_owned(),
        approved_by: split_list(col(11)),
        approved_at: parse_opt_ts(12, "approved_at")?,
        created_at: parse_ts(13, "created_at")?,
        expires_at: parse_ts(14, "expires_at")?,
        next_review_at: parse_ts(15, "next_review_at")?,
        ticket_ref: (!col(16).is_empty()).then(|| col(16).to_owned()),
        status: ExceptionStatus::parse(col(17))
            .ok_or_else(|| format!("invalid status '{}'", col(17)))?,
        last_used_at: parse_opt_ts(18, "last_used_at")?,
        lightweight: parse_bool(19, "lightweight")?,
    })
}
