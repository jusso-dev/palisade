//! Developer exception record model, validation, lifecycle transitions, and
//! automatic draft creation from the risk trade-off table (#172).

#![forbid(unsafe_code)]

use core::fmt;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use super::table::{DevExceptionCategory, DeveloperMechanism, ExpiryAction, lookup_risk};

/// Seconds in one calendar day.
pub const SECS_PER_DAY: i64 = 86_400;

/// Maximum permitted review horizon from approval: 365 days (E8-APG / ISM-1582).
pub const MAX_REVIEW_WINDOW_DAYS: u32 = 365;

/// Maximum permitted review horizon in seconds (365 days).
pub const MAX_REVIEW_WINDOW_SECS: i64 = 365 * SECS_PER_DAY;

/// Default compensating-control lifetime when pre-filled from the risk table.
pub const DEFAULT_COMPENSATING_LIFETIME_DAYS: u32 = 365;

/// Qualitative risk band derived from a 1-5 x 1-5 [`RiskScore`].
#[derive(
    Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum RiskBand {
    /// Score 1-4.
    Low,
    /// Score 5-9.
    Medium,
    /// Score 10-15.
    High,
    /// Score 16-25.
    Critical,
}

impl RiskBand {
    /// Canonical `snake_case` label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::Critical => "critical",
        }
    }
}

impl fmt::Display for RiskBand {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Likelihood (1-5) x Impact (1-5) risk rating before or after compensating
/// controls (#172).
#[derive(
    Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(deny_unknown_fields)]
pub struct RiskScore {
    /// Exploitation likelihood on a 1..=5 scale.
    pub likelihood: u8,
    /// Security impact on a 1..=5 scale.
    pub impact: u8,
}

impl RiskScore {
    /// Constructs a validated risk score (`likelihood` and `impact` in `1..=5`).
    pub const fn new(likelihood: u8, impact: u8) -> Result<Self, DevExceptionError> {
        if likelihood < 1 || likelihood > 5 || impact < 1 || impact > 5 {
            return Err(DevExceptionError::InvalidRiskScore {
                field: "risk",
                likelihood,
                impact,
            });
        }
        Ok(Self { likelihood, impact })
    }

    /// Validates that `likelihood` and `impact` are each within `1..=5`.
    pub const fn validate_for(self, field: &'static str) -> Result<(), DevExceptionError> {
        if self.likelihood < 1 || self.likelihood > 5 || self.impact < 1 || self.impact > 5 {
            return Err(DevExceptionError::InvalidRiskScore {
                field,
                likelihood: self.likelihood,
                impact: self.impact,
            });
        }
        Ok(())
    }

    /// Product `likelihood * impact` in `1..=25`.
    #[must_use]
    pub const fn score(self) -> u8 {
        self.likelihood.saturating_mul(self.impact)
    }

    /// Qualitative [`RiskBand`] for this rating.
    #[must_use]
    pub const fn band(self) -> RiskBand {
        match self.score() {
            0..=4 => RiskBand::Low,
            5..=9 => RiskBand::Medium,
            10..=15 => RiskBand::High,
            _ => RiskBand::Critical,
        }
    }
}

/// Targets to which a developer exception applies.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ExceptionScope {
    /// Specific device identifiers.
    #[serde(default)]
    pub devices: Vec<String>,
    /// Device group identifiers.
    #[serde(default)]
    pub device_groups: Vec<String>,
    /// Specific user identifiers.
    #[serde(default)]
    pub users: Vec<String>,
    /// User group identifiers.
    #[serde(default)]
    pub user_groups: Vec<String>,
}

impl ExceptionScope {
    /// Returns `true` when no device, device group, user, or user group is set.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.devices.is_empty()
            && self.device_groups.is_empty()
            && self.users.is_empty()
            && self.user_groups.is_empty()
    }

    /// Returns `true` when this scope applies to `device_id` belonging to
    /// `device_groups`.
    ///
    /// If neither `devices` nor `device_groups` is specified (for example a
    /// user-scoped exception), the exception can apply on any device used by
    /// the scoped principals.
    #[must_use]
    pub fn matches_device(&self, device_id: &str, device_groups: &[String]) -> bool {
        if self.devices.is_empty() && self.device_groups.is_empty() {
            return true;
        }
        self.devices.iter().any(|d| d == device_id)
            || self
                .device_groups
                .iter()
                .any(|g| device_groups.iter().any(|dg| dg == g))
    }
}

/// Kind of policy or developer object linked to an exception record.
#[derive(
    Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum LinkedObjectKind {
    /// Policy rule ID.
    PolicyRule,
    /// Build toolchain ID.
    Toolchain,
    /// Developer folder configuration ID.
    DevFolder,
    /// Developer policy template ID.
    Template,
    /// Blocklist catalogue entry ID.
    BlocklistEntry,
    /// Guest subsystem configuration ID.
    Subsystem,
    /// Other linked object ID.
    Other,
}

/// Reference from a [`DeveloperException`] to a policy or developer object.
#[derive(
    Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(deny_unknown_fields)]
pub struct LinkedObject {
    /// Kind of linked object.
    pub kind: LinkedObjectKind,
    /// Stable object identifier.
    pub id: String,
}

/// Classification of a compensating control.
#[derive(
    Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum CompensatingControlType {
    /// Automated technical enforcement (containment, ACL validation, provenance).
    Technical,
    /// Detective monitoring or alerting control (allow logging, SIEM correlation).
    Detective,
    /// Preventive barrier (MFA, HSM key custody, network allowlist).
    Preventive,
    /// Procedural or administrative governance control (peer review, attestation).
    Procedural,
}

/// Documented compensating control attached to a [`DeveloperException`] (#172).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CompensatingControl {
    /// Human-readable description of the compensating control.
    pub description: String,
    /// Classification of the control.
    pub control_type: CompensatingControlType,
    /// Optional linked policy, containment profile, or rule identifier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub linked_object: Option<String>,
    /// Intended lifetime of this compensating control in days (`1..=365`).
    pub lifetime_days: u32,
    /// Next review timestamp (Unix seconds).
    pub review_date: i64,
}

/// Lifecycle state of a [`DeveloperException`] (#172).
#[derive(
    Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum DevExceptionStatus {
    /// Auto-created or edited draft; linked rules compile downgraded to audit.
    Draft,
    /// Submitted for authority approval; linked rules still compile in audit.
    PendingApproval,
    /// Approved with residual risk accepted; linked rules may enforce until `review_by`.
    Active,
    /// `review_by` passed without renewal; linked rules are downgraded or disabled.
    Expired,
    /// Permanently closed and no longer active.
    Retired,
}

impl DevExceptionStatus {
    /// Canonical `snake_case` label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Draft => "draft",
            Self::PendingApproval => "pending_approval",
            Self::Active => "active",
            Self::Expired => "expired",
            Self::Retired => "retired",
        }
    }
}

impl fmt::Display for DevExceptionStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Validation or lifecycle transition error for [`DeveloperException`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DevExceptionError {
    /// A required text field was empty or whitespace-only.
    EmptyField(&'static str),
    /// Exception scope had no devices, device groups, users, or user groups.
    EmptyScope,
    /// A risk rating was outside the 1..=5 likelihood x 1..=5 impact bounds.
    InvalidRiskScore {
        /// Field name (`risk_before`, `risk_after`, or `risk`).
        field: &'static str,
        /// Supplied likelihood value.
        likelihood: u8,
        /// Supplied impact value.
        impact: u8,
    },
    /// `review_by` exceeded the maximum 365-day review horizon.
    ReviewWindowExceeded {
        /// Maximum permitted days (365).
        max_days: u32,
    },
    /// `review_by` was not strictly after the approval or creation timestamp.
    ReviewDateNotAfterReference,
    /// One or more compensating controls failed validation.
    InvalidCompensatingControl(String),
    /// Active exception lacked required approval or residual-risk metadata.
    MissingApprovalMetadata(&'static str),
    /// Attempted an invalid status transition.
    InvalidTransition {
        /// Current status.
        from: DevExceptionStatus,
        /// Target status.
        to: DevExceptionStatus,
    },
}

impl fmt::Display for DevExceptionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyField(field) => write!(f, "field `{field}` must not be empty"),
            Self::EmptyScope => f.write_str("exception scope must name at least one target"),
            Self::InvalidRiskScore {
                field,
                likelihood,
                impact,
            } => write!(
                f,
                "{field} score ({likelihood}x{impact}) must have likelihood and impact in 1..=5"
            ),
            Self::ReviewWindowExceeded { max_days } => {
                write!(f, "review_by must be within {max_days} days of approval")
            }
            Self::ReviewDateNotAfterReference => {
                f.write_str("review_by must be strictly after approval/creation time")
            }
            Self::InvalidCompensatingControl(reason) => {
                write!(f, "invalid compensating control: {reason}")
            }
            Self::MissingApprovalMetadata(field) => {
                write!(f, "active exception requires `{field}`")
            }
            Self::InvalidTransition { from, to } => {
                write!(
                    f,
                    "cannot transition developer exception from {from} to {to}"
                )
            }
        }
    }
}

impl std::error::Error for DevExceptionError {}

/// Governed developer workstation exception record (#172).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DeveloperException {
    /// Stable exception identifier.
    pub id: String,
    /// Concise human-readable title.
    pub title: String,
    /// Developer exception category.
    pub category: DevExceptionCategory,
    /// Target devices, device groups, users, and user groups.
    pub scope: ExceptionScope,
    /// Linked policy rules, toolchains, dev folders, and templates.
    #[serde(default)]
    pub linked_objects: Vec<LinkedObject>,
    /// Business and engineering justification for the deviation.
    pub justification: String,
    /// Documented compensating controls with lifetime and review dates.
    #[serde(default)]
    pub compensating_controls: Vec<CompensatingControl>,
    /// Unmitigated risk rating (1..=5 x 1..=5).
    pub risk_before: RiskScore,
    /// Residual risk rating with compensating controls in place (1..=5 x 1..=5).
    pub risk_after: RiskScore,
    /// Explicit caveats and boundaries on the exception.
    pub caveats: String,
    /// Responsible exception owner (principal ID or display name).
    pub owner: String,
    /// Creation timestamp (Unix seconds).
    pub created_at: i64,
    /// Approving authority identifier once approved.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approved_by: Option<String>,
    /// Approval timestamp (Unix seconds) once approved.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approved_at: Option<i64>,
    /// Role held by the approving authority.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approver_role: Option<String>,
    /// Authority who accepted residual risk.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub residual_risk_accepted_by: Option<String>,
    /// Mandatory next-review timestamp (Unix seconds, `<= 365 days` from approval).
    pub review_by: i64,
    /// Lifecycle status.
    pub status: DevExceptionStatus,
    /// Action taken on linked allowances when `review_by` passes.
    pub expiry_action: ExpiryAction,
}

impl DeveloperException {
    /// Validates all required fields, risk bounds, compensating controls, and
    /// the Essential Eight `<= 365 days` review horizon.
    pub fn validate(&self) -> Result<(), DevExceptionError> {
        require_non_empty("id", &self.id)?;
        require_non_empty("title", &self.title)?;
        require_non_empty("justification", &self.justification)?;
        require_non_empty("owner", &self.owner)?;
        if self.scope.is_empty() {
            return Err(DevExceptionError::EmptyScope);
        }
        self.risk_before.validate_for("risk_before")?;
        self.risk_after.validate_for("risk_after")?;

        for ctrl in &self.compensating_controls {
            if ctrl.description.trim().is_empty() {
                return Err(DevExceptionError::InvalidCompensatingControl(
                    "description must not be empty".to_owned(),
                ));
            }
            if ctrl.lifetime_days == 0 || ctrl.lifetime_days > MAX_REVIEW_WINDOW_DAYS {
                return Err(DevExceptionError::InvalidCompensatingControl(format!(
                    "lifetime_days must be in 1..={MAX_REVIEW_WINDOW_DAYS}"
                )));
            }
            if ctrl.review_date <= 0 {
                return Err(DevExceptionError::InvalidCompensatingControl(
                    "review_date must be a positive Unix timestamp".to_owned(),
                ));
            }
        }

        let reference_ts = self.approved_at.unwrap_or(self.created_at);
        validate_review_window(reference_ts, self.review_by)?;

        if self.status == DevExceptionStatus::Active {
            require_approval_opt("approved_by", self.approved_by.as_deref())?;
            let approved_at = self
                .approved_at
                .ok_or(DevExceptionError::MissingApprovalMetadata("approved_at"))?;
            require_approval_opt("approver_role", self.approver_role.as_deref())?;
            require_approval_opt(
                "residual_risk_accepted_by",
                self.residual_risk_accepted_by.as_deref(),
            )?;
            validate_review_window(approved_at, self.review_by)?;
            if self.compensating_controls.is_empty() {
                return Err(DevExceptionError::InvalidCompensatingControl(
                    "active exception requires at least one compensating control".to_owned(),
                ));
            }
        }

        Ok(())
    }

    /// Submits a `Draft` exception for authority approval.
    pub fn submit_for_approval(&mut self) -> Result<(), DevExceptionError> {
        if self.status != DevExceptionStatus::Draft {
            return Err(DevExceptionError::InvalidTransition {
                from: self.status,
                to: DevExceptionStatus::PendingApproval,
            });
        }
        self.validate()?;
        self.status = DevExceptionStatus::PendingApproval;
        Ok(())
    }

    /// Approves a `Draft` or `PendingApproval` exception, enforcing the
    /// `<= 365 days` review horizon and required compensating controls.
    pub fn approve(
        &mut self,
        approved_by: impl Into<String>,
        approver_role: impl Into<String>,
        residual_risk_accepted_by: impl Into<String>,
        approved_at: i64,
        review_by: i64,
    ) -> Result<(), DevExceptionError> {
        if !matches!(
            self.status,
            DevExceptionStatus::Draft | DevExceptionStatus::PendingApproval
        ) {
            return Err(DevExceptionError::InvalidTransition {
                from: self.status,
                to: DevExceptionStatus::Active,
            });
        }
        let approved_by = approved_by.into();
        let approver_role = approver_role.into();
        let residual_risk_accepted_by = residual_risk_accepted_by.into();
        require_approval_opt("approved_by", Some(&approved_by))?;
        require_approval_opt("approver_role", Some(&approver_role))?;
        require_approval_opt(
            "residual_risk_accepted_by",
            Some(&residual_risk_accepted_by),
        )?;
        validate_review_window(approved_at, review_by)?;

        let prev_status = self.status;
        let prev_approved_by = self.approved_by.replace(approved_by);
        let prev_approved_at = self.approved_at.replace(approved_at);
        let prev_role = self.approver_role.replace(approver_role);
        let prev_accepted = self
            .residual_risk_accepted_by
            .replace(residual_risk_accepted_by);
        let prev_review = self.review_by;
        self.review_by = review_by;
        self.status = DevExceptionStatus::Active;

        if let Err(err) = self.validate() {
            self.status = prev_status;
            self.approved_by = prev_approved_by;
            self.approved_at = prev_approved_at;
            self.approver_role = prev_role;
            self.residual_risk_accepted_by = prev_accepted;
            self.review_by = prev_review;
            return Err(err);
        }
        Ok(())
    }

    /// Renews an `Active` or `Expired` exception for a fresh review cycle
    /// (`<= 365 days`).
    pub fn renew(
        &mut self,
        renewed_by: impl Into<String>,
        approver_role: impl Into<String>,
        residual_risk_accepted_by: impl Into<String>,
        renewed_at: i64,
        next_review_by: i64,
    ) -> Result<(), DevExceptionError> {
        if !matches!(
            self.status,
            DevExceptionStatus::Active | DevExceptionStatus::Expired
        ) {
            return Err(DevExceptionError::InvalidTransition {
                from: self.status,
                to: DevExceptionStatus::Active,
            });
        }
        let renewed_by = renewed_by.into();
        let approver_role = approver_role.into();
        let residual_risk_accepted_by = residual_risk_accepted_by.into();
        require_approval_opt("approved_by", Some(&renewed_by))?;
        require_approval_opt("approver_role", Some(&approver_role))?;
        require_approval_opt(
            "residual_risk_accepted_by",
            Some(&residual_risk_accepted_by),
        )?;
        validate_review_window(renewed_at, next_review_by)?;

        self.approved_by = Some(renewed_by);
        self.approved_at = Some(renewed_at);
        self.approver_role = Some(approver_role);
        self.residual_risk_accepted_by = Some(residual_risk_accepted_by);
        self.review_by = next_review_by;
        self.status = DevExceptionStatus::Active;
        for ctrl in &mut self.compensating_controls {
            ctrl.review_date = next_review_by;
        }
        Ok(())
    }

    /// Transitions an `Active` exception to `Expired`.
    pub fn expire(&mut self) -> Result<(), DevExceptionError> {
        if self.status != DevExceptionStatus::Active {
            return Err(DevExceptionError::InvalidTransition {
                from: self.status,
                to: DevExceptionStatus::Expired,
            });
        }
        self.status = DevExceptionStatus::Expired;
        Ok(())
    }

    /// Retires an exception permanently from any non-retired state.
    pub fn retire(&mut self) -> Result<(), DevExceptionError> {
        if self.status == DevExceptionStatus::Retired {
            return Err(DevExceptionError::InvalidTransition {
                from: DevExceptionStatus::Retired,
                to: DevExceptionStatus::Retired,
            });
        }
        self.status = DevExceptionStatus::Retired;
        Ok(())
    }

    /// Returns `true` when this exception is `Active` and `now_secs` is
    /// strictly before `review_by`.
    #[must_use]
    pub const fn is_active_at(&self, now_secs: i64) -> bool {
        matches!(self.status, DevExceptionStatus::Active) && now_secs < self.review_by
    }

    /// Returns `true` when this exception is `Expired` or `Active` with
    /// `now_secs >= review_by`.
    #[must_use]
    pub const fn is_expired_at(&self, now_secs: i64) -> bool {
        matches!(self.status, DevExceptionStatus::Expired)
            || (matches!(self.status, DevExceptionStatus::Active) && now_secs >= self.review_by)
    }

    /// Whole days remaining until `review_by` (rounded up while positive, `0`
    /// or negative once expired).
    #[must_use]
    pub const fn days_until_review(&self, now_secs: i64) -> i64 {
        let diff = self.review_by.saturating_sub(now_secs);
        if diff <= 0 {
            diff / SECS_PER_DAY
        } else {
            diff.saturating_add(SECS_PER_DAY - 1) / SECS_PER_DAY
        }
    }
}

/// Auto-creates a `Draft` [`DeveloperException`] pre-filled from [`super::table::RISK_TABLE`]
/// when a developer mechanism is enabled (#172).
///
/// The returned draft is ready for review and editing; policy compilation keeps
/// any linked allowance in audit mode until the exception is approved and
/// reaches [`DevExceptionStatus::Active`].
#[must_use]
pub fn auto_create_draft(
    mechanism: DeveloperMechanism,
    id: impl Into<String>,
    title: impl Into<String>,
    owner: impl Into<String>,
    scope: ExceptionScope,
    linked_objects: Vec<LinkedObject>,
    now_secs: i64,
) -> DeveloperException {
    let category = mechanism.category();
    let risk = lookup_risk(category);
    let review_by = now_secs.saturating_add(MAX_REVIEW_WINDOW_SECS);
    let primary_linked = linked_objects.first().map(|o| o.id.clone());

    let compensating_controls = risk
        .default_compensating_controls
        .iter()
        .map(|desc| CompensatingControl {
            description: (*desc).to_owned(),
            control_type: classify_control_type(desc),
            linked_object: primary_linked.clone(),
            lifetime_days: DEFAULT_COMPENSATING_LIFETIME_DAYS,
            review_date: review_by,
        })
        .collect();

    let (before_l, before_i) = risk.default_risk_before;
    let (after_l, after_i) = risk.default_risk_after;

    DeveloperException {
        id: id.into(),
        title: title.into(),
        category,
        scope,
        linked_objects,
        justification: format!(
            "Auto-created draft for {} ({}): {}",
            risk.mechanism_name,
            mechanism.as_str(),
            risk.what_it_allows
        ),
        compensating_controls,
        risk_before: RiskScore {
            likelihood: before_l,
            impact: before_i,
        },
        risk_after: RiskScore {
            likelihood: after_l,
            impact: after_i,
        },
        caveats: risk.default_caveats.to_owned(),
        owner: owner.into(),
        created_at: now_secs,
        approved_by: None,
        approved_at: None,
        approver_role: None,
        residual_risk_accepted_by: None,
        review_by,
        status: DevExceptionStatus::Draft,
        expiry_action: risk.default_expiry_action,
    }
}

fn classify_control_type(description: &str) -> CompensatingControlType {
    let lower = description.to_ascii_lowercase();
    if lower.contains("log") || lower.contains("telemetry") || lower.contains("statistics") {
        CompensatingControlType::Detective
    } else if lower.contains("review")
        || lower.contains("attestation")
        || lower.contains("sign-off")
    {
        CompensatingControlType::Procedural
    } else if lower.contains("mfa") || lower.contains("hsm") || lower.contains("allowlist") {
        CompensatingControlType::Preventive
    } else {
        CompensatingControlType::Technical
    }
}

fn require_non_empty(field: &'static str, value: &str) -> Result<(), DevExceptionError> {
    if value.trim().is_empty() {
        return Err(DevExceptionError::EmptyField(field));
    }
    Ok(())
}

fn require_approval_opt(field: &'static str, value: Option<&str>) -> Result<(), DevExceptionError> {
    match value {
        Some(v) if !v.trim().is_empty() => Ok(()),
        _ => Err(DevExceptionError::MissingApprovalMetadata(field)),
    }
}

const fn validate_review_window(
    reference_ts: i64,
    review_by: i64,
) -> Result<(), DevExceptionError> {
    if review_by <= reference_ts {
        return Err(DevExceptionError::ReviewDateNotAfterReference);
    }
    if review_by.saturating_sub(reference_ts) > MAX_REVIEW_WINDOW_SECS {
        return Err(DevExceptionError::ReviewWindowExceeded {
            max_days: MAX_REVIEW_WINDOW_DAYS,
        });
    }
    Ok(())
}
