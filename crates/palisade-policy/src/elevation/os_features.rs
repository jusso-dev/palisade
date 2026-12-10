//! Governed OS developer-feature toggles and their detection (#169).
//!
//! Developer mode, test-signing boot mode, kernel debugging and some
//! optional features need administrator rights and weaken the platform.
//! Here they are brokered tasks ([`ToggleRequest`]): each needs a
//! justification and approval or MFA, is time-boxed, auto-reverts where the
//! OS allows it, and is recorded in the exception register
//! ([`ExceptionRecord`]). While a boot-configuration weakening is on, the
//! device's risk level is raised to at least `medium`.
//!
//! [`DevFeaturePosture`] is what the agent detects per device (developer
//! mode, test signing, kernel debug, boot debug and code-integrity
//! weakening). [`assess_posture`] turns it into E17 evidence rows and flags
//! any weakening on a device that is not a developer device.
//!
//! Boot-configuration settings take effect at the next boot, so turning one
//! off at expiry leaves it [`ToggleState::RevertPending`] until a later
//! posture read shows the running boot without it.

use core::fmt;

use serde::{Deserialize, Serialize};

use super::builtin_profiles::DRIVER_DEV_GROUP;
use crate::exceptions::{ExceptionKind, ExceptionRecord, ExceptionStatus, RiskLevel};
use crate::model::Timestamp;

/// The longest any toggle may stay on: 30 days.
pub const MAX_TOGGLE_SECS: i64 = 30 * 86_400;
/// The longest a high-risk boot-configuration toggle may stay on: 7 days.
pub const MAX_HIGH_RISK_TOGGLE_SECS: i64 = 7 * 86_400;
/// The longest a toggle may stay on with MFA and no approver: 24 hours.
/// Such a toggle is recorded as a lightweight, short-lived exception
/// ([`ExceptionRecord::lightweight`]), which the register accepts without an
/// approver; anything longer needs an approver.
pub const MAX_MFA_ONLY_TOGGLE_SECS: i64 = 86_400;

/// A governed OS developer feature.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "feature", content = "name")]
pub enum DevFeature {
    /// The OS developer-mode setting (sideloading and symlinks without admin).
    DeveloperMode,
    /// Test-signing boot mode: drivers signed with test certificates load.
    TestSigning,
    /// Kernel debugging enabled in the boot configuration.
    KernelDebug,
    /// Boot debugging enabled in the boot configuration.
    BootDebug,
    /// An optional OS feature, such as the hypervisor or the Linux
    /// subsystem, by its feature name (#170).
    OptionalFeature(String),
}

impl DevFeature {
    /// The canonical label.
    #[must_use]
    pub fn label(&self) -> String {
        match self {
            Self::DeveloperMode => "developer_mode".to_owned(),
            Self::TestSigning => "test_signing".to_owned(),
            Self::KernelDebug => "kernel_debug".to_owned(),
            Self::BootDebug => "boot_debug".to_owned(),
            Self::OptionalFeature(n) => format!("optional_feature:{n}"),
        }
    }

    /// The risk of turning it on.
    #[must_use]
    pub const fn risk(&self) -> RiskLevel {
        match self {
            Self::DeveloperMode | Self::OptionalFeature(_) => RiskLevel::Medium,
            Self::TestSigning | Self::KernelDebug | Self::BootDebug => RiskLevel::High,
        }
    }

    /// Whether it is a boot-configuration setting, which only changes at
    /// the next boot.
    #[must_use]
    pub const fn is_boot_config(&self) -> bool {
        matches!(
            self,
            Self::TestSigning | Self::KernelDebug | Self::BootDebug
        )
    }

    /// What the toggle requires.
    #[must_use]
    pub fn requirements(&self) -> ToggleRequirements {
        if self.is_boot_config() {
            ToggleRequirements {
                justification: true,
                approval: true,
                mfa: true,
                approval_or_mfa: false,
                device_group: Some(DRIVER_DEV_GROUP.to_owned()),
                max_duration_secs: MAX_HIGH_RISK_TOGGLE_SECS,
                device_risk_while_on: Some(RiskLevel::Medium),
            }
        } else {
            ToggleRequirements {
                justification: true,
                approval: false,
                mfa: false,
                approval_or_mfa: true,
                device_group: None,
                max_duration_secs: MAX_TOGGLE_SECS,
                device_risk_while_on: None,
            }
        }
    }
}

impl fmt::Display for DevFeature {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.label())
    }
}

/// The gates on a toggle.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToggleRequirements {
    /// A justification is required.
    pub justification: bool,
    /// An approver is required.
    pub approval: bool,
    /// The requester must pass MFA.
    pub mfa: bool,
    /// Either an approver or MFA will do. MFA alone covers at most
    /// [`MAX_MFA_ONLY_TOGGLE_SECS`]; a longer toggle needs an approver.
    pub approval_or_mfa: bool,
    /// The device must be in this group.
    pub device_group: Option<String>,
    /// The longest the feature may stay on.
    pub max_duration_secs: i64,
    /// The device risk level is raised to at least this while it is on.
    pub device_risk_while_on: Option<RiskLevel>,
}

/// Which optional features may be toggled at all (#170 policy).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TogglePolicy {
    /// Optional feature names that may be requested.
    #[serde(default)]
    pub allowed_optional_features: Vec<String>,
}

/// A request to turn a feature on for a while.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToggleRequest {
    /// Request identifier.
    pub id: String,
    /// The device.
    pub device_id: String,
    /// The device's groups when requested.
    pub device_groups: Vec<String>,
    /// The device is a server, for the exception register's E17 server
    /// scope ([`ExceptionRecord::affects_servers`]).
    #[serde(default)]
    pub device_is_server: bool,
    /// The requesting user.
    pub requested_by: String,
    /// The feature.
    pub feature: DevFeature,
    /// The justification.
    pub justification: String,
    /// How long it should stay on.
    pub duration_secs: i64,
    /// When requested.
    pub requested_at: Timestamp,
    /// Optional change ticket.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ticket_ref: Option<String>,
}

/// Why a toggle request or transition is refused.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ToggleError {
    /// No justification.
    MissingJustification,
    /// The duration is zero, negative, or above the feature's maximum.
    BadDuration {
        /// The maximum for the feature.
        max_secs: i64,
    },
    /// The device is not in the required group.
    DeviceNotInGroup(String),
    /// The optional feature is not allowed by policy.
    OptionalFeatureNotAllowed(String),
    /// An approver is required and none was given.
    ApprovalRequired,
    /// The requester may not approve their own request.
    SelfApproval,
    /// MFA is required and was not passed.
    MfaRequired,
    /// The transition is not valid from the current state.
    InvalidTransition(&'static str),
}

impl fmt::Display for ToggleError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingJustification => f.write_str("a justification is required"),
            Self::BadDuration { max_secs } => {
                write!(f, "duration must be between 1 and {max_secs} seconds")
            }
            Self::DeviceNotInGroup(g) => write!(f, "the device is not in group `{g}`"),
            Self::OptionalFeatureNotAllowed(n) => {
                write!(f, "optional feature `{n}` is not allowed by policy")
            }
            Self::ApprovalRequired => f.write_str("approval is required"),
            Self::SelfApproval => f.write_str("the requester cannot approve their own request"),
            Self::MfaRequired => f.write_str("multi-factor authentication is required"),
            Self::InvalidTransition(m) => write!(f, "invalid toggle transition: {m}"),
        }
    }
}

impl std::error::Error for ToggleError {}

impl ToggleRequest {
    /// Checks the request against the feature's gates and `policy`.
    ///
    /// # Errors
    ///
    /// [`ToggleError`] for the first failing gate.
    pub fn validate(&self, policy: &TogglePolicy) -> Result<(), ToggleError> {
        let req = self.feature.requirements();
        if req.justification && self.justification.trim().is_empty() {
            return Err(ToggleError::MissingJustification);
        }
        if self.duration_secs <= 0 || self.duration_secs > req.max_duration_secs {
            return Err(ToggleError::BadDuration {
                max_secs: req.max_duration_secs,
            });
        }
        if let Some(group) = &req.device_group
            && !self
                .device_groups
                .iter()
                .any(|g| g.eq_ignore_ascii_case(group))
        {
            return Err(ToggleError::DeviceNotInGroup(group.clone()));
        }
        if let DevFeature::OptionalFeature(name) = &self.feature
            && !policy
                .allowed_optional_features
                .iter()
                .any(|a| a.eq_ignore_ascii_case(name))
        {
            return Err(ToggleError::OptionalFeatureNotAllowed(name.clone()));
        }
        Ok(())
    }
}

/// The confirmation a toggle got.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToggleApproval {
    /// The approver, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approver: Option<String>,
    /// When approved.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approved_at: Option<Timestamp>,
    /// The requester passed MFA.
    #[serde(default)]
    pub mfa_passed: bool,
}

/// Where a toggle is in its life.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ToggleState {
    /// Requested, awaiting approval and/or MFA.
    Pending,
    /// Approved; the broker has turned the feature on.
    On,
    /// Expired or revoked, and the broker has turned it off, but the
    /// running boot still has it (boot-configuration settings).
    RevertPending,
    /// Off again, confirmed by the posture.
    Reverted,
    /// Refused or cancelled before it was turned on.
    Denied,
}

/// A governed toggle and its lifecycle.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DevFeatureToggle {
    /// The request.
    pub request: ToggleRequest,
    /// The confirmation.
    pub approval: ToggleApproval,
    /// Its state.
    pub state: ToggleState,
    /// When it was turned on.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub on_at: Option<Timestamp>,
    /// When it auto-reverts.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<Timestamp>,
    /// When the revert was confirmed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reverted_at: Option<Timestamp>,
}

impl DevFeatureToggle {
    /// A new pending toggle. The request is validated first.
    ///
    /// # Errors
    ///
    /// [`ToggleError`] if the request fails [`ToggleRequest::validate`].
    pub fn request(request: ToggleRequest, policy: &TogglePolicy) -> Result<Self, ToggleError> {
        request.validate(policy)?;
        Ok(Self {
            request,
            approval: ToggleApproval::default(),
            state: ToggleState::Pending,
            on_at: None,
            expires_at: None,
            reverted_at: None,
        })
    }

    /// Records an approver.
    ///
    /// # Errors
    ///
    /// [`ToggleError::SelfApproval`], or [`ToggleError::InvalidTransition`]
    /// when not pending.
    pub fn approve(&mut self, approver: &str, at: Timestamp) -> Result<(), ToggleError> {
        if self.state != ToggleState::Pending {
            return Err(ToggleError::InvalidTransition("approve when not pending"));
        }
        if approver.trim().is_empty() {
            return Err(ToggleError::ApprovalRequired);
        }
        if approver
            .trim()
            .eq_ignore_ascii_case(self.request.requested_by.trim())
        {
            return Err(ToggleError::SelfApproval);
        }
        self.approval.approver = Some(approver.trim().to_owned());
        self.approval.approved_at = Some(at);
        Ok(())
    }

    /// Records that the requester passed MFA.
    pub fn record_mfa(&mut self) {
        self.approval.mfa_passed = true;
    }

    /// Denies a pending request.
    ///
    /// # Errors
    ///
    /// [`ToggleError::InvalidTransition`] when not pending.
    pub fn deny(&mut self) -> Result<(), ToggleError> {
        if self.state != ToggleState::Pending {
            return Err(ToggleError::InvalidTransition("deny when not pending"));
        }
        self.state = ToggleState::Denied;
        Ok(())
    }

    /// Turns the feature on, if every gate is met, and schedules the
    /// auto-revert.
    ///
    /// # Errors
    ///
    /// [`ToggleError`] for the first unmet gate.
    pub fn activate(&mut self, now: Timestamp) -> Result<(), ToggleError> {
        if self.state != ToggleState::Pending {
            return Err(ToggleError::InvalidTransition("activate when not pending"));
        }
        let req = self.request.feature.requirements();
        let approved = self.approval.approver.is_some();
        if req.approval && !approved {
            return Err(ToggleError::ApprovalRequired);
        }
        if req.mfa && !self.approval.mfa_passed {
            return Err(ToggleError::MfaRequired);
        }
        if req.approval_or_mfa
            && !approved
            && (!self.approval.mfa_passed || self.request.duration_secs > MAX_MFA_ONLY_TOGGLE_SECS)
        {
            return Err(ToggleError::ApprovalRequired);
        }
        self.state = ToggleState::On;
        self.on_at = Some(now);
        self.expires_at = Some(Timestamp(now.0.saturating_add(self.request.duration_secs)));
        Ok(())
    }

    /// Revokes an active toggle early.
    ///
    /// # Errors
    ///
    /// [`ToggleError::InvalidTransition`] when it is not on.
    pub fn revoke(&mut self, now: Timestamp) -> Result<(), ToggleError> {
        if self.state != ToggleState::On {
            return Err(ToggleError::InvalidTransition("revoke when not on"));
        }
        self.expires_at = Some(now);
        self.begin_revert(now);
        Ok(())
    }

    fn begin_revert(&mut self, now: Timestamp) {
        if self.request.feature.is_boot_config() {
            self.state = ToggleState::RevertPending;
        } else {
            self.state = ToggleState::Reverted;
            self.reverted_at = Some(now);
        }
    }

    /// Advances the lifecycle at `now`. Returns `true` when the broker must
    /// turn the feature off now (the auto-revert).
    pub fn tick(&mut self, now: Timestamp) -> bool {
        if self.state == ToggleState::On && self.expires_at.is_some_and(|e| now.0 >= e.0) {
            self.begin_revert(now);
            return true;
        }
        false
    }

    /// Confirms a pending revert from a fresh posture read: once the
    /// running boot no longer has the feature on, it is reverted.
    pub fn observe(&mut self, posture: &DevFeaturePosture, now: Timestamp) {
        if self.state == ToggleState::RevertPending
            && posture.is_on(&self.request.feature) == Some(false)
        {
            self.state = ToggleState::Reverted;
            self.reverted_at = Some(now);
        }
    }

    /// Whether the feature is (or may still be) on in the running system.
    #[must_use]
    pub fn weakening_in_effect(&self) -> bool {
        matches!(self.state, ToggleState::On | ToggleState::RevertPending)
    }

    /// The exception-register entry recording this toggle (#124, #172).
    /// `None` until it has been turned on. A toggle turned on with MFA and
    /// no approver (at most [`MAX_MFA_ONLY_TOGGLE_SECS`]) is recorded as
    /// lightweight, the register's short-lived class that needs no approver.
    #[must_use]
    pub fn exception_record(&self) -> Option<ExceptionRecord> {
        let on_at = self.on_at?;
        let expires_at = self.expires_at?;
        let risk = self.request.feature.risk();
        let mut controls = vec![
            "time-boxed with automatic revert".to_owned(),
            "reported in E17 evidence".to_owned(),
        ];
        if self.approval.mfa_passed {
            controls.push("requester passed MFA".to_owned());
        }
        if let Some(group) = self.request.feature.requirements().device_group {
            controls.push(format!("limited to device group `{group}`"));
        }
        let status = match self.state {
            ToggleState::On => ExceptionStatus::Active,
            ToggleState::RevertPending | ToggleState::Reverted => ExceptionStatus::Expired,
            ToggleState::Pending => ExceptionStatus::PendingApproval,
            ToggleState::Denied => ExceptionStatus::Revoked,
        };
        // The register requires an expiry strictly after creation.
        let expires_at = Timestamp(expires_at.0.max(on_at.0.saturating_add(1)));
        Some(ExceptionRecord {
            id: format!("devfeature-{}", self.request.id),
            kind: ExceptionKind::DeveloperExemption,
            object_ref: format!(
                "{}@{}",
                self.request.feature.label(),
                self.request.device_id
            ),
            scope_summary: format!("device:{}", self.request.device_id),
            affects_servers: self.request.device_is_server,
            justification: self.request.justification.clone(),
            compensating_controls: controls,
            risk_before: risk,
            risk_after: risk,
            caveats: self.request.feature.is_boot_config().then(|| {
                "boot-configuration change reverts at the next boot after expiry".to_owned()
            }),
            owner: self.request.requested_by.clone(),
            approved_by: self.approval.approver.iter().cloned().collect(),
            approved_at: self.approval.approved_at,
            created_at: on_at,
            expires_at,
            next_review_at: expires_at,
            ticket_ref: self.request.ticket_ref.clone(),
            status,
            last_used_at: None,
            lightweight: self.is_mfa_only(),
        })
    }

    /// Whether the toggle was turned on with MFA alone, within the
    /// short-lived limit, and no approver.
    fn is_mfa_only(&self) -> bool {
        self.approval.approver.is_none()
            && self.approval.mfa_passed
            && self.request.duration_secs <= MAX_MFA_ONLY_TOGGLE_SECS
    }
}

/// The device risk level once active toggles are taken into account: the
/// highest of `base` and every in-effect toggle's raise.
#[must_use]
pub fn effective_device_risk(base: RiskLevel, toggles: &[DevFeatureToggle]) -> RiskLevel {
    toggles
        .iter()
        .filter(|t| t.weakening_in_effect())
        .filter_map(|t| t.request.feature.requirements().device_risk_while_on)
        .fold(base, RiskLevel::max)
}

// ---------------------------------------------------------------------------
// Detection
// ---------------------------------------------------------------------------

/// The developer-feature posture the agent detected on a device. `None`
/// means the agent could not read it.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DevFeaturePosture {
    /// The OS developer-mode setting is on.
    pub developer_mode: Option<bool>,
    /// The running boot has test signing on.
    pub test_signing: Option<bool>,
    /// The running boot has kernel debugging on.
    pub kernel_debug: Option<bool>,
    /// The running boot has boot debugging on.
    pub boot_debug: Option<bool>,
    /// The running boot has code-integrity checks disabled.
    pub integrity_checks_disabled: Option<bool>,
    /// Hypervisor-enforced code integrity is configured off.
    pub hvci_disabled: Option<bool>,
    /// The vulnerable-driver blocklist is turned off.
    pub driver_blocklist_disabled: Option<bool>,
}

impl DevFeaturePosture {
    /// Whether `feature` is on, as detected. Optional features are not
    /// detected here.
    #[must_use]
    pub fn is_on(&self, feature: &DevFeature) -> Option<bool> {
        match feature {
            DevFeature::DeveloperMode => self.developer_mode,
            DevFeature::TestSigning => self.test_signing,
            DevFeature::KernelDebug => self.kernel_debug,
            DevFeature::BootDebug => self.boot_debug,
            DevFeature::OptionalFeature(_) => None,
        }
    }
}

/// One posture setting, as an E17 evidence row.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PostureSetting {
    /// OS developer mode.
    DeveloperMode,
    /// Test-signing boot mode.
    TestSigning,
    /// Kernel debugging.
    KernelDebug,
    /// Boot debugging.
    BootDebug,
    /// Code-integrity checks disabled at boot.
    IntegrityChecksDisabled,
    /// Hypervisor-enforced code integrity off.
    HvciDisabled,
    /// Vulnerable-driver blocklist off.
    DriverBlocklistDisabled,
}

impl PostureSetting {
    /// Every setting, in report order.
    pub const ALL: [Self; 7] = [
        Self::DeveloperMode,
        Self::TestSigning,
        Self::KernelDebug,
        Self::BootDebug,
        Self::IntegrityChecksDisabled,
        Self::HvciDisabled,
        Self::DriverBlocklistDisabled,
    ];

    /// The risk when on.
    #[must_use]
    pub const fn risk(self) -> RiskLevel {
        match self {
            Self::DeveloperMode => RiskLevel::Medium,
            Self::TestSigning | Self::KernelDebug | Self::BootDebug | Self::HvciDisabled => {
                RiskLevel::High
            }
            Self::IntegrityChecksDisabled | Self::DriverBlocklistDisabled => RiskLevel::Critical,
        }
    }

    /// The ISM controls the setting weakens.
    #[must_use]
    pub const fn ism_controls(self) -> &'static [&'static str] {
        match self {
            Self::DeveloperMode => &["ISM-0843"],
            Self::TestSigning | Self::IntegrityChecksDisabled | Self::DriverBlocklistDisabled => {
                &["ISM-1896", "ISM-1658"]
            }
            Self::KernelDebug | Self::BootDebug | Self::HvciDisabled => &["ISM-1658"],
        }
    }

    const fn read(self, p: &DevFeaturePosture) -> Option<bool> {
        match self {
            Self::DeveloperMode => p.developer_mode,
            Self::TestSigning => p.test_signing,
            Self::KernelDebug => p.kernel_debug,
            Self::BootDebug => p.boot_debug,
            Self::IntegrityChecksDisabled => p.integrity_checks_disabled,
            Self::HvciDisabled => p.hvci_disabled,
            Self::DriverBlocklistDisabled => p.driver_blocklist_disabled,
        }
    }

    const fn feature(self) -> Option<DevFeature> {
        match self {
            Self::DeveloperMode => Some(DevFeature::DeveloperMode),
            Self::TestSigning => Some(DevFeature::TestSigning),
            Self::KernelDebug => Some(DevFeature::KernelDebug),
            Self::BootDebug => Some(DevFeature::BootDebug),
            _ => None,
        }
    }
}

/// Whether a device counts as a developer device, from its groups.
#[must_use]
pub fn is_dev_device(device_groups: &[String], dev_groups: &[&str]) -> bool {
    device_groups
        .iter()
        .any(|g| dev_groups.iter().any(|d| d.eq_ignore_ascii_case(g)))
}

/// One E17 evidence row for a device's posture setting.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PostureFinding {
    /// The device.
    pub device_id: String,
    /// The setting.
    pub setting: PostureSetting,
    /// Whether it is on. `None` if it could not be read.
    pub on: Option<bool>,
    /// The risk when on.
    pub risk: RiskLevel,
    /// A governed toggle covers it.
    pub governed: bool,
    /// The ID of the covering toggle's exception record.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exception_id: Option<String>,
    /// Flagged: on (or unreadable) without cover, or on a non-developer device.
    pub flagged: bool,
    /// ISM controls weakened.
    pub ism_controls: Vec<String>,
}

/// The E17 posture report of one device.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PostureReport {
    /// The device.
    pub device_id: String,
    /// Whether it is a developer device.
    pub dev_device: bool,
    /// The device's risk level, raised by in-effect toggles.
    pub device_risk: RiskLevel,
    /// One row per setting.
    pub findings: Vec<PostureFinding>,
}

impl PostureReport {
    /// The flagged rows.
    pub fn flagged(&self) -> impl Iterator<Item = &PostureFinding> {
        self.findings.iter().filter(|f| f.flagged)
    }
}

/// Assesses a device's detected posture against its governed toggles.
///
/// A setting that is on is flagged unless an in-effect toggle for the
/// device covers it **and** the device is a developer device. Code-integrity
/// weakening has no governed toggle, so it is always flagged when on. An
/// unreadable boot-configuration setting is flagged on a non-developer
/// device (fail closed, ADR 0018).
#[must_use]
pub fn assess_posture(
    device_id: &str,
    dev_device: bool,
    base_risk: RiskLevel,
    posture: &DevFeaturePosture,
    toggles: &[DevFeatureToggle],
) -> PostureReport {
    let device_toggles: Vec<&DevFeatureToggle> = toggles
        .iter()
        .filter(|t| t.request.device_id == device_id)
        .collect();
    let mut findings = Vec::new();
    for setting in PostureSetting::ALL {
        let on = setting.read(posture);
        let cover = setting.feature().and_then(|feature| {
            device_toggles
                .iter()
                .find(|t| t.request.feature == feature && t.weakening_in_effect())
        });
        let governed = cover.is_some();
        let flagged = match on {
            Some(true) => !(governed && dev_device),
            Some(false) => false,
            None => !dev_device && setting != PostureSetting::DeveloperMode,
        };
        findings.push(PostureFinding {
            device_id: device_id.to_owned(),
            setting,
            on,
            risk: setting.risk(),
            governed,
            exception_id: cover.map(|t| format!("devfeature-{}", t.request.id)),
            flagged,
            ism_controls: setting
                .ism_controls()
                .iter()
                .map(|c| (*c).to_owned())
                .collect(),
        });
    }
    let owned: Vec<DevFeatureToggle> = device_toggles.into_iter().cloned().collect();
    let mut device_risk = effective_device_risk(base_risk, &owned);
    // A boot weakening detected without a toggle raises the risk too.
    if findings
        .iter()
        .any(|f| f.on == Some(true) && !f.governed && f.setting != PostureSetting::DeveloperMode)
    {
        device_risk = device_risk.max(RiskLevel::Medium);
    }
    PostureReport {
        device_id: device_id.to_owned(),
        dev_device,
        device_risk,
        findings,
    }
}
