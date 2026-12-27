//! Override precedence invariant: mandatory blocklists always win (#125, ADR 0004).
//!
//! Every trust source, exception, exclusion, maintenance window, override session,
//! elevation rule, and grant implements [`Relaxation`]. Its evaluation is gated by
//! the typestate [`ScreenedDecision<Unscreened>`] -> [`ScreenedDecision<BlocklistScreened>`]:
//! [`ScreenedDecision::apply_relaxation`] exists **only** on the `BlocklistScreened`
//! state, making it a compile-time error to apply any relaxation before stage-1
//! mandatory blocklist screening has completed.
//!
//! When a stage-1 mandatory blocklist rule matches and no validated, active,
//! entry-scoped, two-person-approved [`BlocklistExemption`] matches, every
//! relaxation that *would* have allowed the subject is suppressed and recorded in
//! [`SuppressedRelaxation`].

use core::fmt;
use core::marker::PhantomData;

use serde::{Deserialize, Serialize};

use crate::decision::{Decision, Outcome, ReasonCode, RuleRef};
use crate::evaluate::Subject;
use crate::model::{Field, RuleId, RuleSetId, Timestamp};

/// Maximum lifetime of a [`BlocklistExemption`]: 365 days in seconds (#125).
pub const MAX_EXEMPTION_SECS: i64 = 365 * 86_400;

/// Typestate marker: stage-1 mandatory blocklist screening has not yet run.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Unscreened;

/// Typestate marker: stage-1 mandatory blocklist screening has completed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BlocklistScreened;

/// Category of policy relaxation or trust mechanism covered by the #125 invariant.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RelaxationKind {
    /// Hash, signer, path, or metadata allow rule (E02).
    AllowRule,
    /// Stage-2 exclusion (`ignore`) rule (E02).
    IgnoreRule,
    /// NTFS owner-SID trust (#117).
    OwnerTrust,
    /// Origin-based trust: installer, distribution tool, location, URL, created-by (#114/#115/#116).
    OriginTrust,
    /// Parent or grandparent process lineage trust (#118).
    ParentProcessTrust,
    /// Curated updater catalogue entry (#119).
    UpdaterCatalogue,
    /// Offline override OTP session (#120).
    OtpSession,
    /// Codeless self-service override session (#120).
    SelfServiceSession,
    /// Challenge/response run or elevation grant (#121).
    ChallengeResponseGrant,
    /// Time-boxed maintenance, monitor, learning, update, install, or elevation window (#122).
    MaintenanceWindow,
    /// Armed/triggered installer session (#123).
    ArmedInstallSession,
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
    /// Script signer trust or PowerShell FullLanguage grant (#94/#104).
    ScriptSignerTrust,
    /// AI-agent allow rule (#102).
    AiAgentAllow,
    /// Approval or self-approval grant (E11).
    ApprovalGrant,
    /// Elevation rule (E12).
    ElevationRule,
    /// Developer exemption (E13).
    DeveloperExemption,
    /// Memory-protection bypass (#108).
    MemoryProtectionBypass,
}

impl RelaxationKind {
    /// Every relaxation category in the #125 coverage matrix.
    pub const ALL: &'static [Self] = &[
        Self::AllowRule,
        Self::IgnoreRule,
        Self::OwnerTrust,
        Self::OriginTrust,
        Self::ParentProcessTrust,
        Self::UpdaterCatalogue,
        Self::OtpSession,
        Self::SelfServiceSession,
        Self::ChallengeResponseGrant,
        Self::MaintenanceWindow,
        Self::ArmedInstallSession,
        Self::ProcessExclusion,
        Self::PathExclusion,
        Self::TimedAllow,
        Self::PolicySuspension,
        Self::ModuleKillSwitch,
        Self::ScriptSignerTrust,
        Self::AiAgentAllow,
        Self::ApprovalGrant,
        Self::ElevationRule,
        Self::DeveloperExemption,
        Self::MemoryProtectionBypass,
    ];

    /// Canonical snake-case identifier used in trace entries and events.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AllowRule => "allow_rule",
            Self::IgnoreRule => "ignore_rule",
            Self::OwnerTrust => "owner_trust",
            Self::OriginTrust => "origin_trust",
            Self::ParentProcessTrust => "parent_process_trust",
            Self::UpdaterCatalogue => "updater_catalogue",
            Self::OtpSession => "otp_session",
            Self::SelfServiceSession => "self_service_session",
            Self::ChallengeResponseGrant => "challenge_response_grant",
            Self::MaintenanceWindow => "maintenance_window",
            Self::ArmedInstallSession => "armed_install_session",
            Self::ProcessExclusion => "process_exclusion",
            Self::PathExclusion => "path_exclusion",
            Self::TimedAllow => "timed_allow",
            Self::PolicySuspension => "policy_suspension",
            Self::ModuleKillSwitch => "module_kill_switch",
            Self::ScriptSignerTrust => "script_signer_trust",
            Self::AiAgentAllow => "ai_agent_allow",
            Self::ApprovalGrant => "approval_grant",
            Self::ElevationRule => "elevation_rule",
            Self::DeveloperExemption => "developer_exemption",
            Self::MemoryProtectionBypass => "memory_protection_bypass",
        }
    }
}

impl fmt::Display for RelaxationKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A relaxation that *would* have allowed or relaxed an execution, but was
/// suppressed by a stage-1 mandatory blocklist deny (#125).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct SuppressedRelaxation {
    /// Mechanism class that was suppressed.
    pub kind: RelaxationKind,
    /// Stable identifier of the suppressed object (rule ID, session ID, window ID, etc.).
    pub id: String,
    /// Optional human-readable detail (e.g. window kind or session mode).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

impl SuppressedRelaxation {
    /// Constructs a new suppressed-relaxation trace entry.
    #[must_use]
    pub fn new(kind: RelaxationKind, id: impl Into<String>) -> Self {
        Self {
            kind,
            id: id.into(),
            detail: None,
        }
    }

    /// Attaches an optional human-readable detail string.
    #[must_use]
    pub fn with_detail(mut self, detail: impl Into<String>) -> Self {
        self.detail = Some(detail.into());
        self
    }

    /// Canonical compact reference `<kind>/<id>` (e.g. `otp_session/sess-1`).
    #[must_use]
    pub fn canonical_ref(&self) -> String {
        format!("{}/{}", self.kind.as_str(), self.id)
    }
}

impl fmt::Display for SuppressedRelaxation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.kind.as_str(), self.id)
    }
}

/// Trait implemented by every policy relaxation or trust mechanism (#125).
///
/// Implementing this trait allows a mechanism to be evaluated through
/// [`ScreenedDecision<BlocklistScreened>::apply_relaxation`], guaranteeing at
/// compile time that stage-1 mandatory blocklist screening ran first.
pub trait Relaxation {
    /// Mechanism category for trace attribution.
    fn relaxation_kind(&self) -> RelaxationKind;

    /// Stable object identifier for trace attribution and exception-register linkage.
    fn relaxation_id(&self) -> &str;

    /// Returns `true` if this relaxation would allow or soften a deny for
    /// `subject` at trusted time `now` in the absence of a mandatory blocklist hit.
    fn would_relax(&self, subject: &Subject<'_>, now: Timestamp) -> bool;

    /// Optional detail recorded if suppressed by a mandatory blocklist.
    fn relaxation_detail(&self) -> Option<String> {
        None
    }
}

/// Specific pack/rule entry targeted by a [`BlocklistExemption`].
///
/// Whole-pack exemptions are intentionally unrepresentable: both the rule set
/// and the specific rule entry ID must be named.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct BlocklistEntryRef {
    /// Mandatory rule set (blocklist pack) identifier.
    pub rule_set_id: RuleSetId,
    /// Specific rule entry inside `rule_set_id`.
    pub rule_id: RuleId,
}

/// Explicit non-tenant-wide scope for a [`BlocklistExemption`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExemptionScope {
    /// Explicitly scoped to named endpoints, groups, and/or user SIDs.
    Targeted {
        /// Allowed device hostnames or endpoint IDs (case-insensitive).
        #[serde(default)]
        endpoints: Vec<String>,
        /// Allowed device group IDs/SIDs.
        #[serde(default)]
        device_groups: Vec<String>,
        /// Allowed user SIDs.
        #[serde(default)]
        users: Vec<String>,
    },
    /// Tenant-wide scope — always rejected by [`BlocklistExemption::validate`].
    TenantWide,
}

impl ExemptionScope {
    /// Returns `true` if `subject` matches at least one explicit target in this scope.
    #[must_use]
    pub fn matches(&self, subject: &Subject<'_>) -> bool {
        let Self::Targeted {
            endpoints,
            device_groups,
            users,
        } = self
        else {
            return false;
        };
        if endpoints.is_empty() && device_groups.is_empty() && users.is_empty() {
            return false;
        }
        let endpoint_match = !endpoints.is_empty()
            && subject
                .context
                .device
                .hostname
                .as_deref()
                .is_some_and(|h| endpoints.iter().any(|e| e.eq_ignore_ascii_case(h)));
        let group_match = !device_groups.is_empty()
            && subject.context.device.groups.as_deref().is_some_and(|gs| {
                gs.iter().any(|g| {
                    device_groups
                        .iter()
                        .any(|want| want.eq_ignore_ascii_case(g))
                })
            });
        let user_match = !users.is_empty()
            && subject
                .context
                .user
                .sid
                .as_deref()
                .is_some_and(|sid| users.iter().any(|u| u.eq_ignore_ascii_case(sid)));
        endpoint_match || group_match || user_match
    }
}

/// Optional identity narrowing restricting a [`BlocklistExemption`] to a
/// specific hash, version, or normalized path prefix.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdentityNarrowing {
    /// Exact lowercase 64-hex SHA-256 digest required.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    /// Exact product/file version string required.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file_version: Option<String>,
    /// Case-folded path prefix required.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path_prefix: Option<String>,
}

impl IdentityNarrowing {
    /// Returns `true` if `subject` satisfies all configured narrowing predicates.
    #[must_use]
    pub fn matches(&self, subject: &Subject<'_>) -> bool {
        if let Some(expected_hash) = &self.sha256 {
            let Some(actual) = subject.facts.get(Field::HashSha256) else {
                return false;
            };
            if !actual.eq_ignore_ascii_case(expected_hash) {
                return false;
            }
        }
        if let Some(expected_ver) = &self.file_version {
            let Some(actual) = subject.facts.get(Field::MetaFileVersion) else {
                return false;
            };
            if actual != expected_ver {
                return false;
            }
        }
        if let Some(prefix) = &self.path_prefix {
            let trimmed_prefix = prefix.trim().trim_end_matches('\\');
            if trimmed_prefix.is_empty() {
                return false;
            }
            let Some(actual) = subject.facts.path.as_ref().map(|p| p.path.as_str()) else {
                return false;
            };
            let folded_actual = palisade_core::upcase::fold(actual);
            let folded_prefix = palisade_core::upcase::fold(trimmed_prefix);
            let Some(rest) = folded_actual.strip_prefix(&folded_prefix) else {
                return false;
            };
            if !rest.is_empty() && !rest.starts_with('\\') {
                return false;
            }
        }
        true
    }
}

/// Two-person approval record required for a [`BlocklistExemption`] (#125).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TwoPersonApproval {
    /// First approver identity (e.g. admin principal or user ID).
    pub first_approver: String,
    /// Second, distinct approver identity.
    pub second_approver: String,
    /// Timestamp when the second approval completed.
    pub approved_at: Timestamp,
}

/// Validation errors for [`BlocklistExemption`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BlocklistExemptionError {
    /// Exemption ID is empty.
    EmptyId,
    /// Exception-register linkage ID is missing.
    MissingRegisterId,
    /// Justification text is empty.
    MissingJustification,
    /// Tenant-wide blocklist exemptions are strictly prohibited (#125).
    TenantWideScopeForbidden,
    /// Targeted scope has no endpoints, device groups, or users.
    EmptyScope,
    /// Two distinct, non-empty approvers are required.
    InvalidTwoPersonApproval,
    /// `expires_at` is not strictly after `approved_at`.
    ExpiryNotAfterApproval,
    /// `expires_at` exceeds the 365-day maximum (#125).
    ExpiryExceeds365Days,
    /// `identity_narrowing.sha256` is not a valid 64-character hex digest.
    InvalidSha256Narrowing,
    /// `identity_narrowing.path_prefix` is empty or blank.
    InvalidPathPrefixNarrowing,
}

impl fmt::Display for BlocklistExemptionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::EmptyId => "blocklist exemption ID must not be empty",
            Self::MissingRegisterId => "blocklist exemption must link to an exception register ID",
            Self::MissingJustification => "blocklist exemption requires a justification",
            Self::TenantWideScopeForbidden => "blocklist exemptions cannot be tenant-wide (#125)",
            Self::EmptyScope => "blocklist exemption scope must name at least one target",
            Self::InvalidTwoPersonApproval => {
                "blocklist exemption requires two distinct non-empty approvers"
            }
            Self::ExpiryNotAfterApproval => {
                "blocklist exemption expiry must be after approval time"
            }
            Self::ExpiryExceeds365Days => {
                "blocklist exemption expiry must be at most 365 days from approval"
            }
            Self::InvalidSha256Narrowing => {
                "blocklist exemption sha256 narrowing must be 64 hexadecimal characters"
            }
            Self::InvalidPathPrefixNarrowing => {
                "blocklist exemption path_prefix narrowing must not be empty"
            }
        })
    }
}

impl std::error::Error for BlocklistExemptionError {}

/// The sole governed mechanism permitted to exempt a specific mandatory
/// blocklist entry (#125, ADR 0004).
///
/// Must be entry-scoped, non-tenant-wide, <= 365 days, linked to a critical
/// entry in [`crate::exceptions::register::ExceptionRegister`], and approved
/// by two distinct principals.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlocklistExemption {
    /// Unique exemption identifier.
    pub id: String,
    /// Specific mandatory blocklist rule entry exempted.
    pub entry_ref: BlocklistEntryRef,
    /// Explicit non-tenant-wide scope.
    pub scope: ExemptionScope,
    /// Optional identity narrowing (hash, version, path prefix).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub identity_narrowing: Option<IdentityNarrowing>,
    /// Linked critical record ID in the exception register (#124).
    pub register_id: String,
    /// Documented justification.
    pub justification: String,
    /// Mandatory two-person approval metadata.
    pub approval: TwoPersonApproval,
    /// Creation timestamp.
    pub created_at: Timestamp,
    /// Hard expiry timestamp (`<= approval.approved_at + 365 days`).
    pub expires_at: Timestamp,
}

impl BlocklistExemption {
    /// Validates all `#125` governance invariants for this blocklist exemption.
    ///
    /// # Errors
    ///
    /// Returns [`BlocklistExemptionError`] if any invariant is violated.
    pub fn validate(&self) -> Result<(), BlocklistExemptionError> {
        if self.id.trim().is_empty() {
            return Err(BlocklistExemptionError::EmptyId);
        }
        if self.register_id.trim().is_empty() {
            return Err(BlocklistExemptionError::MissingRegisterId);
        }
        if self.justification.trim().is_empty() {
            return Err(BlocklistExemptionError::MissingJustification);
        }
        match &self.scope {
            ExemptionScope::TenantWide => {
                return Err(BlocklistExemptionError::TenantWideScopeForbidden);
            }
            ExemptionScope::Targeted {
                endpoints,
                device_groups,
                users,
            } => {
                let any = endpoints.iter().any(|s| !s.trim().is_empty())
                    || device_groups.iter().any(|s| !s.trim().is_empty())
                    || users.iter().any(|s| !s.trim().is_empty());
                if !any {
                    return Err(BlocklistExemptionError::EmptyScope);
                }
            }
        }
        let a = self.approval.first_approver.trim();
        let b = self.approval.second_approver.trim();
        if a.is_empty() || b.is_empty() || a.eq_ignore_ascii_case(b) {
            return Err(BlocklistExemptionError::InvalidTwoPersonApproval);
        }
        let lifetime = self
            .expires_at
            .0
            .checked_sub(self.approval.approved_at.0)
            .ok_or(BlocklistExemptionError::ExpiryExceeds365Days)?;
        if lifetime <= 0 {
            return Err(BlocklistExemptionError::ExpiryNotAfterApproval);
        }
        if lifetime > MAX_EXEMPTION_SECS {
            return Err(BlocklistExemptionError::ExpiryExceeds365Days);
        }
        if let Some(narrow) = &self.identity_narrowing {
            if let Some(hash) = &narrow.sha256
                && (hash.len() != 64 || !hash.bytes().all(|c| c.is_ascii_hexdigit()))
            {
                return Err(BlocklistExemptionError::InvalidSha256Narrowing);
            }
            if let Some(prefix) = &narrow.path_prefix
                && prefix.trim().trim_end_matches('\\').is_empty()
            {
                return Err(BlocklistExemptionError::InvalidPathPrefixNarrowing);
            }
        }
        Ok(())
    }

    /// Returns `true` iff this exemption is valid, active at `now`, matches
    /// the exact mandatory rule `(rule_set_id, rule_id)`, matches `scope`, and
    /// satisfies any configured `identity_narrowing`.
    #[must_use]
    pub fn matches_mandatory(
        &self,
        rule_set_id: RuleSetId,
        rule_id: RuleId,
        subject: &Subject<'_>,
        now: Timestamp,
    ) -> bool {
        if self.validate().is_err() {
            return false;
        }
        if now.0 >= self.expires_at.0 || now.0 < self.approval.approved_at.0 {
            return false;
        }
        if self.entry_ref.rule_set_id != rule_set_id || self.entry_ref.rule_id != rule_id {
            return false;
        }
        if !self.scope.matches(subject) {
            return false;
        }
        self.identity_narrowing
            .as_ref()
            .is_none_or(|n| n.matches(subject))
    }
}

/// Result of attempting to apply a [`Relaxation`] after stage-1 screening.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RelaxationOutcome {
    /// The relaxation did not match the subject.
    NotApplicable,
    /// The relaxation matched and was accepted (no active mandatory blocklist hit).
    Applied,
    /// The relaxation matched, but was suppressed by a stage-1 mandatory blocklist deny.
    SuppressedByBlocklist,
}

/// Typestate wrapper enforcing that no [`Relaxation`] can be evaluated before
/// stage-1 mandatory blocklist screening (#125).
///
/// Start with [`ScreenedDecision::unscreened`], transition via
/// [`ScreenedDecision::screen_blocklist`], and only then call
/// [`ScreenedDecision::apply_relaxation`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScreenedDecision<State> {
    decision: Decision,
    mandatory_hit: Option<RuleRef>,
    applied_exemption: Option<String>,
    suppressed_relaxations: Vec<SuppressedRelaxation>,
    applied_relaxations: Vec<SuppressedRelaxation>,
    _state: PhantomData<State>,
}

impl ScreenedDecision<Unscreened> {
    /// Wraps a raw policy decision prior to stage-1 blocklist screening.
    ///
    /// Notice that `apply_relaxation` is intentionally unavailable on this state.
    #[must_use]
    pub const fn unscreened(decision: Decision) -> Self {
        Self {
            decision,
            mandatory_hit: None,
            applied_exemption: None,
            suppressed_relaxations: Vec::new(),
            applied_relaxations: Vec::new(),
            _state: PhantomData,
        }
    }

    /// Runs stage-1 mandatory blocklist screening, returning a
    /// [`ScreenedDecision<BlocklistScreened>`] that records whether a mandatory
    /// blocklist deny is active or was validly exempted.
    #[must_use]
    pub fn screen_blocklist(
        self,
        subject: &Subject<'_>,
        exemptions: &[BlocklistExemption],
        now: Option<Timestamp>,
    ) -> ScreenedDecision<BlocklistScreened> {
        let is_mandatory = self.decision.reason_code() == ReasonCode::MandatoryDeny
            && self.decision.outcome() == Outcome::Blocked;
        let (mandatory_hit, applied_exemption) = if is_mandatory {
            let mut first_exemption: Option<String> = None;
            let mut unexempted: Option<RuleRef> = None;
            for rule_ref in self
                .decision
                .matched_rule()
                .into_iter()
                .chain(self.decision.mandatory_overridden().iter())
                .copied()
            {
                let matched_exemption = now.and_then(|ts| {
                    exemptions
                        .iter()
                        .find(|e| {
                            e.matches_mandatory(rule_ref.rule_set_id, rule_ref.rule_id, subject, ts)
                        })
                        .map(|e| e.id.clone())
                });
                if let Some(ex_id) = matched_exemption {
                    if first_exemption.is_none() {
                        first_exemption = Some(ex_id);
                    }
                } else {
                    unexempted = Some(rule_ref);
                    break;
                }
            }
            if let Some(hit) = unexempted {
                (Some(hit), None)
            } else {
                (None, first_exemption)
            }
        } else {
            (None, None)
        };

        ScreenedDecision {
            decision: self.decision,
            mandatory_hit,
            applied_exemption,
            suppressed_relaxations: self.suppressed_relaxations,
            applied_relaxations: self.applied_relaxations,
            _state: PhantomData,
        }
    }
}

impl ScreenedDecision<BlocklistScreened> {
    /// Constructs an already-screened decision from [`crate::evaluate::Evaluator`].
    #[must_use]
    pub(crate) fn from_evaluator(
        decision: Decision,
        mandatory_hit: Option<RuleRef>,
        applied_exemption: Option<String>,
        suppressed_relaxations: Vec<SuppressedRelaxation>,
    ) -> Self {
        Self {
            decision,
            mandatory_hit,
            applied_exemption,
            suppressed_relaxations,
            applied_relaxations: Vec::new(),
            _state: PhantomData,
        }
    }

    /// Evaluates one [`Relaxation`] strictly *after* stage-1 blocklist screening.
    ///
    /// If a mandatory blocklist deny is active, the relaxation is **never**
    /// applied and is instead recorded in [`Self::suppressed_relaxations`].
    pub fn apply_relaxation<R: Relaxation + ?Sized>(
        &mut self,
        relaxation: &R,
        subject: &Subject<'_>,
        now: Timestamp,
    ) -> RelaxationOutcome {
        if !relaxation.would_relax(subject, now) {
            return RelaxationOutcome::NotApplicable;
        }
        let mut entry =
            SuppressedRelaxation::new(relaxation.relaxation_kind(), relaxation.relaxation_id());
        if let Some(detail) = relaxation.relaxation_detail() {
            entry = entry.with_detail(detail);
        }
        if self.mandatory_hit.is_some() {
            if !self.suppressed_relaxations.contains(&entry) {
                self.suppressed_relaxations.push(entry);
            }
            RelaxationOutcome::SuppressedByBlocklist
        } else {
            if !self.applied_relaxations.contains(&entry) {
                self.applied_relaxations.push(entry);
            }
            RelaxationOutcome::Applied
        }
    }

    /// Records a pre-evaluated relaxation (for example, an overridden allow/ignore
    /// rule or an active override session) as suppressed when a mandatory
    /// blocklist deny is active.
    pub fn record_suppressed(&mut self, entry: SuppressedRelaxation) {
        if self.mandatory_hit.is_some() && !self.suppressed_relaxations.contains(&entry) {
            self.suppressed_relaxations.push(entry);
        }
    }

    /// Returns `true` if a stage-1 mandatory blocklist deny won and was not exempted.
    #[must_use]
    pub const fn is_blocklist_denied(&self) -> bool {
        self.mandatory_hit.is_some()
    }

    /// The mandatory blocklist rule that blocked this subject, if any.
    #[must_use]
    pub const fn blocked_by(&self) -> Option<RuleRef> {
        self.mandatory_hit
    }

    /// The ID of the validated [`BlocklistExemption`] that exempted a mandatory
    /// blocklist hit, if one matched.
    #[must_use]
    pub fn applied_exemption(&self) -> Option<&str> {
        self.applied_exemption.as_deref()
    }

    /// Every relaxation that *would* have allowed/relaxed the subject but was
    /// suppressed by the mandatory blocklist deny.
    #[must_use]
    pub fn suppressed_relaxations(&self) -> &[SuppressedRelaxation] {
        &self.suppressed_relaxations
    }

    /// Relaxations that matched and were permitted after blocklist screening.
    #[must_use]
    pub fn applied_relaxations(&self) -> &[SuppressedRelaxation] {
        &self.applied_relaxations
    }

    /// Underlying policy decision.
    #[must_use]
    pub const fn decision(&self) -> &Decision {
        &self.decision
    }

    /// Consumes the wrapper and returns `(Decision, suppressed_relaxations)`.
    #[must_use]
    pub fn into_parts(self) -> (Decision, Vec<SuppressedRelaxation>) {
        (self.decision, self.suppressed_relaxations)
    }
}
