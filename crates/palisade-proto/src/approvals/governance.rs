//! Approval governance controls: separation of duties, two-person dual
//! control & escalation, delegated temporary approvers (`pending_review`),
//! DST-safe business-hours SLA & timers, ordered auto-triage rules, and
//! repeat-approval threshold detection (#141, #142).

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};

use jiff::civil::{Date, DateTime, Time, Weekday};
use jiff::tz::{TimeZone, TimeZoneDatabase};
use jiff::{Span, Timestamp};
use serde::{Deserialize, Serialize};

use super::model::{
    ActorType, ApprovalMethod, ApprovalScope, DecidedVia, ReputationAdvisory, RequestPriority,
    RequestStatus, RequestType, RequesterIdentity,
};

/// Minimum delegated temporary approval duration (1 hour).
pub const MIN_TEMP_APPROVAL_SECS: u64 = 3_600;
/// Default delegated temporary approval duration (24 hours).
pub const DEFAULT_TEMP_APPROVAL_SECS: u64 = 24 * 3_600;
/// Maximum delegated temporary approval duration (30 days).
pub const MAX_TEMP_APPROVAL_SECS: u64 = 30 * 24 * 3_600;
/// Default install window threshold triggering dual control (4 hours).
pub const DUAL_CONTROL_INSTALL_WINDOW_SECS: u64 = 4 * 3_600;

/// Governance rejection reason (#141, #142).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum GovernanceError {
    /// Approver identity omitted `actor_type`; governance checks fail closed.
    MissingActorType,
    /// Requester attempted to approve their own request (no override allowed).
    SelfApprovalConflict(&'static str),
    /// Actor is the primary user of the requesting computer and policy forbids approval.
    PrimaryComputerUserConflict,
    /// API token lacks required `approvals:decide` scope.
    TokenMissingDecideScope,
    /// Dual-control second approval cannot be performed by the same user as the first.
    DuplicateDualControlApprover,
    /// Dual-control second approval requires a human when `allow_token_second = false`.
    DualControlSecondMustBeHuman,
    /// Dual-control second approver does not hold the required role.
    DualControlMissingSecondRole(String),
    /// Dual-control state already completed or invalid.
    DualControlAlreadyFinalised,
    /// Delegate decision violated temporary-approval policy constraints.
    DelegateNotAllowed(&'static str),
    /// Pending-review action attempted on a request not in `pending_review`.
    NotPendingReview(RequestStatus),
    /// Unknown or invalid IANA timezone name in business calendar.
    InvalidTimeZone(String),
    /// Business calendar has zero open working intervals across all days of the week.
    EmptyBusinessCalendar,
    /// Triage rule action is forbidden for the given request type or scope.
    InvalidTriageAction(&'static str),
}

crate::impl_display_error!(GovernanceError, |s, f| match s {
    Self::MissingActorType => {
        f.write_str("approver identity must specify an explicit actor_type")
    }
    Self::SelfApprovalConflict(via) => write!(
        f,
        "separation of duties violated: approver matches requester ({via})"
    ),
    Self::PrimaryComputerUserConflict => {
        f.write_str("separation of duties violated: approver is the primary user of this computer")
    }
    Self::TokenMissingDecideScope => {
        f.write_str("API token must include 'approvals:decide' scope to decide requests")
    }
    Self::DuplicateDualControlApprover => {
        f.write_str("two-person dual control requires two distinct approvers")
    }
    Self::DualControlSecondMustBeHuman => {
        f.write_str("dual control requires a human user for the second approval")
    }
    Self::DualControlMissingSecondRole(role) => {
        write!(
            f,
            "dual control requires second approver to hold role '{role}'"
        )
    }
    Self::DualControlAlreadyFinalised => f.write_str("dual-control decision is already complete"),
    Self::DelegateNotAllowed(reason) => {
        write!(f, "delegated temporary approval rejected: {reason}")
    }
    Self::NotPendingReview(st) => write!(
        f,
        "pending-review action requires status 'pending_review' (got '{}')",
        st.as_str()
    ),
    Self::InvalidTimeZone(tz) => write!(f, "invalid IANA time zone '{tz}'"),
    Self::EmptyBusinessCalendar => {
        f.write_str("business calendar must define at least one open interval")
    }
    Self::InvalidTriageAction(reason) => write!(f, "disallowed triage rule action: {reason}"),
});

/// Identity attributes of an approver acting on a request.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ApproverIdentity {
    /// Stable console user or token identifier.
    pub actor_id: String,
    /// Actor category.
    pub actor_type: Option<ActorType>,
    /// Mapped Windows SID, if known.
    pub user_sid: Option<String>,
    /// Mapped UPN, if known.
    pub user_upn: Option<String>,
    /// Mapped email, if known.
    pub email: Option<String>,
    /// Role IDs held by this approver.
    pub roles: BTreeSet<String>,
    /// API token scopes (when `actor_type == Some(ActorType::ApiToken)`).
    pub token_scopes: BTreeSet<String>,
}

/// Separation-of-duties policy (#142).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SeparationOfDutiesPolicy {
    /// Also forbid approving requests from computers where the approver is the primary user.
    pub forbid_primary_computer_user: bool,
}

/// Verifies separation of duties between `requester` and `approver` (#142).
///
/// Requesters can NEVER approve their own requests (matched by SID, UPN, or
/// email); there is no override flag. `approver.actor_type` must be explicitly
/// present (failing closed when omitted), and API tokens must hold
/// `approvals:decide`.
pub fn check_separation_of_duties(
    policy: &SeparationOfDutiesPolicy,
    requester: &RequesterIdentity,
    primary_computer_user_sid: Option<&str>,
    approver: &ApproverIdentity,
) -> Result<(), GovernanceError> {
    let Some(actor_type) = approver.actor_type else {
        return Err(GovernanceError::MissingActorType);
    };
    if actor_type == ActorType::ApiToken && !approver.token_scopes.contains("approvals:decide") {
        return Err(GovernanceError::TokenMissingDecideScope);
    }

    if let Some(ref sid) = approver.user_sid
        && !sid.is_empty()
        && sid.eq_ignore_ascii_case(&requester.user_sid)
    {
        return Err(GovernanceError::SelfApprovalConflict("user_sid"));
    }

    if let Some(app_upn) = approver.user_upn.as_deref()
        && !app_upn.is_empty()
        && (requester
            .user_upn
            .as_deref()
            .is_some_and(|u| app_upn.eq_ignore_ascii_case(u))
            || requester
                .email
                .as_deref()
                .is_some_and(|e| app_upn.eq_ignore_ascii_case(e)))
    {
        return Err(GovernanceError::SelfApprovalConflict("user_upn"));
    }

    if let Some(app_mail) = approver.email.as_deref()
        && !app_mail.is_empty()
        && (requester
            .email
            .as_deref()
            .is_some_and(|e| app_mail.eq_ignore_ascii_case(e))
            || requester
                .user_upn
                .as_deref()
                .is_some_and(|u| app_mail.eq_ignore_ascii_case(u)))
    {
        return Err(GovernanceError::SelfApprovalConflict("email"));
    }

    if !approver.actor_id.is_empty()
        && (approver.actor_id.eq_ignore_ascii_case(&requester.user_sid)
            || requester
                .user_upn
                .as_deref()
                .is_some_and(|u| approver.actor_id.eq_ignore_ascii_case(u))
            || requester
                .email
                .as_deref()
                .is_some_and(|e| approver.actor_id.eq_ignore_ascii_case(e)))
    {
        return Err(GovernanceError::SelfApprovalConflict("actor_id"));
    }

    if policy.forbid_primary_computer_user
        && let (Some(primary_sid), Some(app_sid)) =
            (primary_computer_user_sid, approver.user_sid.as_deref())
        && !primary_sid.is_empty()
        && primary_sid.eq_ignore_ascii_case(app_sid)
    {
        return Err(GovernanceError::PrimaryComputerUserConflict);
    }

    Ok(())
}

/// Specific reason two-person dual control was triggered (#142).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DualControlTrigger {
    /// Scope reached or exceeded the configured dual-control threshold.
    ScopeThreshold,
    /// Path approval method selected.
    PathMethod,
    /// Install window duration >= 4 hours.
    LongInstallWindow,
    /// High-risk request type (`driver`, `jit_admin`, or permanent `elevate`).
    HighRiskRequestType,
    /// Advisory reputation is `malicious` or `suspicious`.
    RiskyReputation,
    /// Unsigned binary approved beyond single-computer scope.
    UnsignedBeyondComputer,
    /// Target computer group is tagged `sensitive`.
    SensitiveGroup,
}

/// Tenant two-person dual-control policy (#142).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DualControlPolicy {
    /// Minimum scope requiring two-person approval (default: `Tenant`).
    pub min_scope: Option<ApprovalScope>,
    /// Trigger on `ApprovalMethod::Path`.
    pub trigger_on_path: bool,
    /// Trigger on `ApprovalMethod::InstallWindow` >= threshold seconds (default 4h).
    pub install_window_threshold_secs: Option<u64>,
    /// Trigger on `Driver`, `JitAdmin`, or permanent `Elevate`.
    pub trigger_on_high_risk_types: bool,
    /// Trigger when advisory reputation is `Suspicious` or `Malicious`.
    pub trigger_on_risky_reputation: bool,
    /// Trigger when file is unsigned and scope > `Computer`.
    pub trigger_on_unsigned_beyond_computer: bool,
    /// Trigger when target group is tagged `sensitive`.
    pub trigger_on_sensitive_group: bool,
    /// Optional role ID required for the second approver.
    pub second_must_be_role: Option<String>,
    /// Whether an API token may supply the second approval (default `false`).
    pub allow_token_second: bool,
}

impl Default for DualControlPolicy {
    fn default() -> Self {
        Self {
            min_scope: Some(ApprovalScope::Tenant),
            trigger_on_path: true,
            install_window_threshold_secs: Some(DUAL_CONTROL_INSTALL_WINDOW_SECS),
            trigger_on_high_risk_types: true,
            trigger_on_risky_reputation: true,
            trigger_on_unsigned_beyond_computer: true,
            trigger_on_sensitive_group: true,
            second_must_be_role: None,
            allow_token_second: false,
        }
    }
}

/// Decision metadata evaluated against [`DualControlPolicy`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DualControlContext {
    /// Request type being approved.
    pub request_type: RequestType,
    /// Chosen approval method.
    pub method: ApprovalMethod,
    /// Chosen approval scope.
    pub scope: ApprovalScope,
    /// Duration in seconds (`None` means permanent).
    pub duration_secs: Option<u64>,
    /// Advisory reputation verdict.
    pub reputation: ReputationAdvisory,
    /// Whether the target file is validly signed.
    pub file_signed: bool,
    /// Whether the target computer group is tagged `sensitive`.
    pub target_group_sensitive: bool,
}

/// Evaluates all dual-control triggers that apply to `ctx`.
#[must_use]
pub fn evaluate_dual_control_triggers(
    policy: &DualControlPolicy,
    ctx: &DualControlContext,
) -> Vec<DualControlTrigger> {
    let mut triggers = Vec::new();
    if let Some(min_scope) = policy.min_scope
        && ctx.scope >= min_scope
    {
        triggers.push(DualControlTrigger::ScopeThreshold);
    }
    if policy.trigger_on_path && ctx.method == ApprovalMethod::Path {
        triggers.push(DualControlTrigger::PathMethod);
    }
    if let Some(limit) = policy.install_window_threshold_secs
        && ctx.method == ApprovalMethod::InstallWindow
        && ctx.duration_secs.is_some_and(|d| d >= limit)
    {
        triggers.push(DualControlTrigger::LongInstallWindow);
    }
    if policy.trigger_on_high_risk_types
        && (matches!(
            ctx.request_type,
            RequestType::Driver | RequestType::JitAdmin
        ) || (ctx.request_type == RequestType::Elevate && ctx.duration_secs.is_none()))
    {
        triggers.push(DualControlTrigger::HighRiskRequestType);
    }
    if policy.trigger_on_risky_reputation
        && matches!(
            ctx.reputation,
            ReputationAdvisory::Suspicious | ReputationAdvisory::Malicious
        )
    {
        triggers.push(DualControlTrigger::RiskyReputation);
    }
    if policy.trigger_on_unsigned_beyond_computer
        && !ctx.file_signed
        && ctx.scope > ApprovalScope::Computer
    {
        triggers.push(DualControlTrigger::UnsignedBeyondComputer);
    }
    if policy.trigger_on_sensitive_group && ctx.target_group_sensitive {
        triggers.push(DualControlTrigger::SensitiveGroup);
    }
    triggers
}

/// First or second recorded signature in a two-person approval (#142).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecordedApproval {
    /// Approver identifier.
    pub actor_id: String,
    /// Actor type.
    pub actor_type: ActorType,
    /// Mapped Windows SID of the approver, if known (persisted for two-person distinctness).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_sid: Option<String>,
    /// Mapped UPN of the approver, if known (persisted for two-person distinctness).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_upn: Option<String>,
    /// Mapped email of the approver, if known (persisted for two-person distinctness).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
    /// Channel used.
    pub channel: DecidedVia,
    /// Timestamp (Unix seconds UTC).
    pub at_unix_secs: i64,
    /// Optional comment.
    pub comment: Option<String>,
}

fn approvers_share_identity(first: &RecordedApproval, second: &ApproverIdentity) -> bool {
    let first_ids = [
        Some(first.actor_id.as_str()),
        first.user_sid.as_deref(),
        first.user_upn.as_deref(),
        first.email.as_deref(),
    ];
    let second_ids = [
        Some(second.actor_id.as_str()),
        second.user_sid.as_deref(),
        second.user_upn.as_deref(),
        second.email.as_deref(),
    ];
    for a in first_ids
        .into_iter()
        .flatten()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        for b in second_ids
            .into_iter()
            .flatten()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            if a.eq_ignore_ascii_case(b) {
                return true;
            }
        }
    }
    false
}

/// State machine tracking a two-person dual-control approval (#142).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DualControlState {
    /// Triggers that required dual control.
    pub triggers: Vec<DualControlTrigger>,
    /// First approver record (moves request to `Escalated`).
    pub approval_1: Option<RecordedApproval>,
    /// Second approver record (finalises and applies the decision).
    pub approval_2: Option<RecordedApproval>,
}

/// Result of submitting an approval into [`DualControlState`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DualControlDecision {
    /// First approval recorded; request must move to `Escalated` (not yet applied).
    AwaitingSecondApprover,
    /// Second distinct approval recorded; decision may now be applied.
    ApprovedApplyNow,
}

/// Applies an approver step to a two-person dual-control state machine.
#[allow(clippy::too_many_arguments)]
pub fn apply_dual_control_approval(
    state: &mut DualControlState,
    policy: &DualControlPolicy,
    sod: &SeparationOfDutiesPolicy,
    requester: &RequesterIdentity,
    primary_computer_user_sid: Option<&str>,
    approver: &ApproverIdentity,
    channel: DecidedVia,
    comment: Option<String>,
    now_unix_secs: i64,
) -> Result<DualControlDecision, GovernanceError> {
    check_separation_of_duties(sod, requester, primary_computer_user_sid, approver)?;
    let Some(actor_type) = approver.actor_type else {
        return Err(GovernanceError::MissingActorType);
    };

    if state.approval_1.is_none() {
        state.approval_1 = Some(RecordedApproval {
            actor_id: approver.actor_id.clone(),
            actor_type,
            user_sid: approver.user_sid.clone(),
            user_upn: approver.user_upn.clone(),
            email: approver.email.clone(),
            channel,
            at_unix_secs: now_unix_secs,
            comment,
        });
        return Ok(DualControlDecision::AwaitingSecondApprover);
    }

    if state.approval_2.is_some() {
        return Err(GovernanceError::DualControlAlreadyFinalised);
    }

    let first = state
        .approval_1
        .as_ref()
        .ok_or(GovernanceError::DualControlAlreadyFinalised)?;
    if approvers_share_identity(first, approver) {
        return Err(GovernanceError::DuplicateDualControlApprover);
    }

    if !policy.allow_token_second && actor_type == ActorType::ApiToken {
        return Err(GovernanceError::DualControlSecondMustBeHuman);
    }
    if first.actor_type == ActorType::ApiToken && actor_type == ActorType::ApiToken {
        return Err(GovernanceError::DualControlSecondMustBeHuman);
    }

    if let Some(ref required_role) = policy.second_must_be_role
        && !approver.roles.contains(required_role)
    {
        return Err(GovernanceError::DualControlMissingSecondRole(
            required_role.clone(),
        ));
    }

    state.approval_2 = Some(RecordedApproval {
        actor_id: approver.actor_id.clone(),
        actor_type,
        user_sid: approver.user_sid.clone(),
        user_upn: approver.user_upn.clone(),
        email: approver.email.clone(),
        channel,
        at_unix_secs: now_unix_secs,
        comment,
    });
    Ok(DualControlDecision::ApprovedApplyNow)
}

/// Elevation allowance for delegated temporary approvers (#142).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DelegateElevationPolicy {
    /// Delegates cannot approve elevation requests (default).
    #[default]
    None,
    /// Delegates may approve elevation only for known/curated applications.
    KnownApps,
    /// Delegates may approve any elevation request within duration bounds.
    Any,
}

/// Tenant/group policy governing delegated temporary approvers (#142).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TemporaryApprovalPolicy {
    /// Allowed request types (default `[Execute]`).
    pub allowed_types: Vec<RequestType>,
    /// Allowed scopes (default `[Computer]`; maximum `ComputerGroup`).
    pub allowed_scopes: Vec<ApprovalScope>,
    /// Allowed methods (default `[Hash, InstallWindow]`).
    pub allowed_methods: Vec<ApprovalMethod>,
    /// Maximum grant duration in seconds (1h..=30d, default 24h).
    pub max_duration_secs: u64,
    /// Only allow if the file matches a curated catalogue or existing app (default `false`).
    pub require_builtin_match: bool,
    /// Elevation allowance (default `None`).
    pub allow_elevation: DelegateElevationPolicy,
    /// Whether delegates may reject and notify users.
    pub allow_reject_and_notify: bool,
    /// Pending-review SLA in business hours (default 24h = 3 × 8h business days).
    pub review_sla_business_secs: u64,
}

impl Default for TemporaryApprovalPolicy {
    fn default() -> Self {
        Self {
            allowed_types: vec![RequestType::Execute],
            allowed_scopes: vec![ApprovalScope::Computer],
            allowed_methods: vec![ApprovalMethod::Hash, ApprovalMethod::InstallWindow],
            max_duration_secs: DEFAULT_TEMP_APPROVAL_SECS,
            require_builtin_match: false,
            allow_elevation: DelegateElevationPolicy::None,
            allow_reject_and_notify: true,
            review_sla_business_secs: 24 * 3_600,
        }
    }
}

/// Parameters supplied by a junior/delegated approver (#142).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DelegatedDecisionInput {
    /// Request type being approved.
    pub request_type: RequestType,
    /// Requested scope.
    pub scope: ApprovalScope,
    /// Requested trust method.
    pub method: ApprovalMethod,
    /// Requested grant duration in seconds.
    pub duration_secs: u64,
    /// Whether the target file matches a built-in/curated or existing application.
    pub matches_builtin_app: bool,
    /// Delegate actor ID.
    pub delegate_actor_id: String,
    /// Timestamp (Unix seconds UTC).
    pub now_unix_secs: i64,
}

/// Hidden temporary rule metadata produced by a delegated approval (#142).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TemporaryGrant {
    /// Always `true` for delegated temporary rules.
    pub temporary: bool,
    /// Delegate actor ID (`created_by_delegate`).
    pub created_by_delegate: String,
    /// Scope of the temporary rule.
    pub scope: ApprovalScope,
    /// Method of the temporary rule.
    pub method: ApprovalMethod,
    /// Auto-expiry timestamp (Unix seconds UTC); expires even if unreviewed.
    pub expires_at_unix_secs: i64,
}

/// Validates a delegated approver decision and builds its hidden
/// [`TemporaryGrant`], moving the request into `pending_review`.
pub fn validate_delegate_decision(
    policy: &TemporaryApprovalPolicy,
    input: &DelegatedDecisionInput,
) -> Result<TemporaryGrant, GovernanceError> {
    if !policy.allowed_types.contains(&input.request_type) {
        return Err(GovernanceError::DelegateNotAllowed(
            "request type not permitted for delegate",
        ));
    }
    if input.scope > ApprovalScope::ComputerGroup || !policy.allowed_scopes.contains(&input.scope) {
        return Err(GovernanceError::DelegateNotAllowed(
            "scope exceeds delegated limit (max computer_group)",
        ));
    }
    let method_supported = matches!(
        input.method,
        ApprovalMethod::Hash
            | ApprovalMethod::InstallWindow
            | ApprovalMethod::LearningWindow
            | ApprovalMethod::AuditWindow
            | ApprovalMethod::ElevationGrant
    );
    if !method_supported || !policy.allowed_methods.contains(&input.method) {
        return Err(GovernanceError::DelegateNotAllowed(
            "method not permitted for delegate",
        ));
    }
    let max_dur = policy
        .max_duration_secs
        .clamp(MIN_TEMP_APPROVAL_SECS, MAX_TEMP_APPROVAL_SECS);
    if input.duration_secs == 0 || input.duration_secs > max_dur {
        return Err(GovernanceError::DelegateNotAllowed(
            "duration exceeds delegate max_duration",
        ));
    }
    if policy.require_builtin_match && !input.matches_builtin_app {
        return Err(GovernanceError::DelegateNotAllowed(
            "file does not match a curated or existing application",
        ));
    }
    if input.request_type == RequestType::Elevate {
        match policy.allow_elevation {
            DelegateElevationPolicy::None => {
                return Err(GovernanceError::DelegateNotAllowed(
                    "elevation not permitted for delegates",
                ));
            }
            DelegateElevationPolicy::KnownApps if !input.matches_builtin_app => {
                return Err(GovernanceError::DelegateNotAllowed(
                    "delegate elevation restricted to known applications",
                ));
            }
            DelegateElevationPolicy::KnownApps | DelegateElevationPolicy::Any => {}
        }
    }

    let dur_i64 = i64::try_from(input.duration_secs).unwrap_or(i64::MAX);
    Ok(TemporaryGrant {
        temporary: true,
        created_by_delegate: input.delegate_actor_id.clone(),
        scope: input.scope,
        method: input.method,
        expires_at_unix_secs: input.now_unix_secs.saturating_add(dur_i64),
    })
}

/// Full-admin disposition of a delegated approval in `pending_review` (#142).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PendingReviewAction {
    /// Convert the temporary rule into a permanent rule with the chosen optional expiry.
    Keep {
        /// Optional replacement expiry (Unix seconds UTC).
        expires_at_unix_secs: Option<i64>,
    },
    /// Merge the file into an existing application definition.
    Merge {
        /// Target application identifier.
        application_id: String,
    },
    /// Convert the temporary grant to a different method or scope (for example hash -> publisher).
    Convert {
        /// Replacement trust method.
        new_method: ApprovalMethod,
        /// Replacement scope.
        new_scope: ApprovalScope,
        /// Optional replacement expiry (Unix seconds UTC).
        expires_at_unix_secs: Option<i64>,
    },
    /// Revoke the temporary grant immediately and reject the request.
    Discard {
        /// Reason communicated to the requester and audit log.
        reason: String,
    },
}

/// Resulting status and grant action from reviewing a `pending_review` item.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PendingReviewOutcome {
    /// Target request status.
    pub next_status: RequestStatus,
    /// Whether the temporary grant must be revoked immediately.
    pub revoke_temporary_grant: bool,
    /// Optional converted or permanent method.
    pub effective_method: Option<ApprovalMethod>,
    /// Optional converted scope.
    pub effective_scope: Option<ApprovalScope>,
    /// Optional target application ID when merged.
    pub merged_application_id: Option<String>,
}

/// Evaluates one of the four `pending_review` actions (`Keep | Merge | Convert | Discard`).
pub fn apply_pending_review_action(
    current_status: RequestStatus,
    action: &PendingReviewAction,
) -> Result<PendingReviewOutcome, GovernanceError> {
    if current_status != RequestStatus::PendingReview {
        return Err(GovernanceError::NotPendingReview(current_status));
    }
    Ok(match action {
        PendingReviewAction::Keep { .. } => PendingReviewOutcome {
            next_status: RequestStatus::Approved,
            revoke_temporary_grant: false,
            effective_method: None,
            effective_scope: None,
            merged_application_id: None,
        },
        PendingReviewAction::Merge { application_id } => PendingReviewOutcome {
            next_status: RequestStatus::AddedToApplication,
            revoke_temporary_grant: false,
            effective_method: None,
            effective_scope: None,
            merged_application_id: Some(application_id.clone()),
        },
        PendingReviewAction::Convert {
            new_method,
            new_scope,
            ..
        } => PendingReviewOutcome {
            next_status: RequestStatus::Approved,
            revoke_temporary_grant: false,
            effective_method: Some(*new_method),
            effective_scope: Some(*new_scope),
            merged_application_id: None,
        },
        PendingReviewAction::Discard { .. } => PendingReviewOutcome {
            next_status: RequestStatus::Rejected,
            revoke_temporary_grant: true,
            effective_method: None,
            effective_scope: None,
            merged_application_id: None,
        },
    })
}

/// Daily working hours window in local wall time (`[start, end)`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WeeklyHours {
    /// Opening hour (`0..=23`).
    pub start_hour: u8,
    /// Opening minute (`0..=59`).
    pub start_minute: u8,
    /// Closing hour (`0..=24`; `24` with minute `0` means midnight end-of-day).
    pub end_hour: u8,
    /// Closing minute (`0..=59`).
    pub end_minute: u8,
}

impl WeeklyHours {
    /// Standard 09:00–17:00 business day.
    pub const STANDARD_9_TO_5: Self = Self {
        start_hour: 9,
        start_minute: 0,
        end_hour: 17,
        end_minute: 0,
    };

    /// Full 24-hour working day (`00:00`–`24:00`).
    pub const FULL_DAY: Self = Self {
        start_hour: 0,
        start_minute: 0,
        end_hour: 24,
        end_minute: 0,
    };

    fn is_valid(self) -> bool {
        let start_mins = u16::from(self.start_hour) * 60 + u16::from(self.start_minute);
        let end_mins = u16::from(self.end_hour) * 60 + u16::from(self.end_minute);
        self.start_hour < 24
            && self.start_minute < 60
            && (self.end_hour < 24 || (self.end_hour == 24 && self.end_minute == 0))
            && self.end_minute < 60
            && end_mins > start_mins
    }
}

/// Named business-hours calendar using bundled IANA time zones via `jiff` (#142).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BusinessCalendar {
    /// Human-readable calendar name.
    pub name: String,
    /// IANA time zone name (for example `"Australia/Sydney"` or `"UTC"`).
    pub timezone: String,
    /// When `true`, every second counts as business time (24×7).
    pub always_on: bool,
    /// Working hours by ISO weekday (`1 = Mon ..= 7 = Sun`).
    pub weekly_hours: BTreeMap<u8, WeeklyHours>,
    /// Holiday dates `(year, month, day)` in calendar local time.
    pub holidays: BTreeSet<(i16, i8, i8)>,
}

impl BusinessCalendar {
    /// Constructs a 24×7 UTC calendar.
    #[must_use]
    pub fn always_on_utc() -> Self {
        Self {
            name: "24x7".to_owned(),
            timezone: "UTC".to_owned(),
            always_on: true,
            weekly_hours: BTreeMap::new(),
            holidays: BTreeSet::new(),
        }
    }

    /// Constructs a Monday–Friday 09:00–17:00 calendar in the given IANA zone.
    #[must_use]
    pub fn standard_weekdays(name: impl Into<String>, timezone: impl Into<String>) -> Self {
        let mut weekly_hours = BTreeMap::new();
        for day in 1..=5u8 {
            weekly_hours.insert(day, WeeklyHours::STANDARD_9_TO_5);
        }
        Self {
            name: name.into(),
            timezone: timezone.into(),
            always_on: false,
            weekly_hours,
            holidays: BTreeSet::new(),
        }
    }

    fn resolve_tz(&self) -> Result<TimeZone, GovernanceError> {
        TimeZoneDatabase::bundled()
            .get(&self.timezone)
            .map_err(|_| GovernanceError::InvalidTimeZone(self.timezone.clone()))
    }

    fn has_any_open_day(&self) -> bool {
        self.always_on || self.weekly_hours.values().any(|h| h.is_valid())
    }

    fn day_interval_unix(&self, tz: &TimeZone, date: Date) -> Option<(i64, i64)> {
        if self
            .holidays
            .contains(&(date.year(), date.month(), date.day()))
        {
            return None;
        }
        let wd = weekday_to_iso(date.weekday());
        let hours = self.weekly_hours.get(&wd).copied()?;
        if !hours.is_valid() {
            return None;
        }
        let start_time = Time::new(
            i8::try_from(hours.start_hour).ok()?,
            i8::try_from(hours.start_minute).ok()?,
            0,
            0,
        )
        .ok()?;
        let start_ts = resolve_local(tz, date.to_datetime(start_time))?;
        let end_ts = if hours.end_hour == 24 {
            let next_date = date.checked_add(Span::new().days(1)).ok()?;
            resolve_local(tz, next_date.to_datetime(Time::midnight()))?
        } else {
            let end_time = Time::new(
                i8::try_from(hours.end_hour).ok()?,
                i8::try_from(hours.end_minute).ok()?,
                0,
                0,
            )
            .ok()?;
            resolve_local(tz, date.to_datetime(end_time))?
        };
        if end_ts > start_ts {
            Some((start_ts, end_ts))
        } else {
            None
        }
    }

    /// Adds `duration_secs` of business time to `start_unix_secs` in a DST-safe
    /// manner using `jiff`'s bundled IANA tzdb (#142).
    pub fn add_business_seconds(
        &self,
        start_unix_secs: i64,
        duration_secs: u64,
    ) -> Result<i64, GovernanceError> {
        let dur_i64 = i64::try_from(duration_secs).unwrap_or(i64::MAX);
        if self.always_on || dur_i64 == 0 {
            return Ok(start_unix_secs.saturating_add(dur_i64));
        }
        if !self.has_any_open_day() {
            return Err(GovernanceError::EmptyBusinessCalendar);
        }
        let tz = self.resolve_tz()?;
        let mut remaining = dur_i64;
        let mut cursor = start_unix_secs;
        let start_ts = Timestamp::from_second(cursor)
            .map_err(|_| GovernanceError::InvalidTimeZone(self.timezone.clone()))?;
        let mut date = tz.to_datetime(start_ts).date();

        // Guard against pathological calendars full of holidays (cap at 10 years).
        for _ in 0..3_660 {
            if let Some((open, close)) = self.day_interval_unix(&tz, date)
                && close > cursor
            {
                let effective_start = cursor.max(open);
                let avail = close - effective_start;
                if remaining <= avail {
                    return Ok(effective_start + remaining);
                }
                remaining -= avail;
                cursor = close;
            }
            date = date
                .checked_add(Span::new().days(1))
                .map_err(|_| GovernanceError::EmptyBusinessCalendar)?;
        }
        Err(GovernanceError::EmptyBusinessCalendar)
    }

    /// Computes elapsed business seconds in `[start_unix_secs, end_unix_secs)`.
    pub fn business_seconds_between(
        &self,
        start_unix_secs: i64,
        end_unix_secs: i64,
    ) -> Result<u64, GovernanceError> {
        if end_unix_secs <= start_unix_secs {
            return Ok(0);
        }
        if self.always_on {
            return Ok(end_unix_secs.abs_diff(start_unix_secs));
        }
        if !self.has_any_open_day() {
            return Err(GovernanceError::EmptyBusinessCalendar);
        }
        let tz = self.resolve_tz()?;
        let start_ts = Timestamp::from_second(start_unix_secs)
            .map_err(|_| GovernanceError::InvalidTimeZone(self.timezone.clone()))?;
        let end_ts = Timestamp::from_second(end_unix_secs)
            .map_err(|_| GovernanceError::InvalidTimeZone(self.timezone.clone()))?;
        let mut date = tz.to_datetime(start_ts).date();
        let end_date = tz.to_datetime(end_ts).date();

        let mut total = 0u64;
        for _ in 0..3_660 {
            if let Some((open, close)) = self.day_interval_unix(&tz, date) {
                let seg_start = open.max(start_unix_secs);
                let seg_end = close.min(end_unix_secs);
                if seg_end > seg_start {
                    total = total.saturating_add(seg_end.abs_diff(seg_start));
                }
            }
            if date >= end_date {
                break;
            }
            date = date
                .checked_add(Span::new().days(1))
                .map_err(|_| GovernanceError::EmptyBusinessCalendar)?;
        }
        Ok(total)
    }
}

fn weekday_to_iso(wd: Weekday) -> u8 {
    match wd {
        Weekday::Monday => 1,
        Weekday::Tuesday => 2,
        Weekday::Wednesday => 3,
        Weekday::Thursday => 4,
        Weekday::Friday => 5,
        Weekday::Saturday => 6,
        Weekday::Sunday => 7,
    }
}

fn resolve_local(tz: &TimeZone, local: DateTime) -> Option<i64> {
    tz.to_ambiguous_timestamp(local)
        .compatible()
        .ok()
        .map(Timestamp::as_second)
}

/// SLA state computed for an open approval request (#139, #142).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SlaState {
    /// Within target (< 80% elapsed).
    Ok,
    /// Approaching breach (>= 80% elapsed).
    Warning,
    /// Exceeded target (>= 100% elapsed).
    Breached,
}

/// SLA duration targets per priority (#139).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SlaPolicy {
    /// Warning threshold percentage (default 80).
    pub warning_percent: u8,
    /// Target resolve duration in business seconds per priority.
    pub resolve_within_secs: BTreeMap<RequestPriority, u64>,
}

impl Default for SlaPolicy {
    fn default() -> Self {
        let mut map = BTreeMap::new();
        map.insert(RequestPriority::Critical, 2 * 3_600);
        map.insert(RequestPriority::High, 4 * 3_600);
        map.insert(RequestPriority::Normal, 8 * 3_600);
        map.insert(RequestPriority::Low, 24 * 3_600);
        Self {
            warning_percent: 80,
            resolve_within_secs: map,
        }
    }
}

/// Computes the [`SlaState`] for a request created at `created_at_unix_secs`
/// evaluated at `now_unix_secs` under `calendar`.
pub fn compute_sla_state(
    policy: &SlaPolicy,
    calendar: &BusinessCalendar,
    priority: RequestPriority,
    created_at_unix_secs: i64,
    now_unix_secs: i64,
) -> Result<SlaState, GovernanceError> {
    let target = policy
        .resolve_within_secs
        .get(&priority)
        .copied()
        .unwrap_or(8 * 3_600);
    if target == 0 {
        return Ok(SlaState::Breached);
    }
    let elapsed = calendar.business_seconds_between(created_at_unix_secs, now_unix_secs)?;
    if elapsed >= target {
        return Ok(SlaState::Breached);
    }
    let warn_pct = u64::from(policy.warning_percent.clamp(1, 99));
    if elapsed.saturating_mul(100) >= target.saturating_mul(warn_pct) {
        return Ok(SlaState::Warning);
    }
    Ok(SlaState::Ok)
}

/// Kind of scheduled durable approval timer (#142).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TimerKind {
    /// Auto-escalate an undecided request after business time elapses.
    AutoEscalate,
    /// Auto-expire an undecided request.
    AutoExpire,
    /// Send a reminder while in SLA warning.
    SlaReminder,
}

/// Per-tenant / per-group approval timer policy (#142).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovalTimerPolicy {
    /// Business seconds without decision before auto-escalating.
    pub auto_escalate_after_business_secs: Option<u64>,
    /// Optional target role for auto-escalation.
    pub auto_escalate_target_role: Option<String>,
    /// Calendar seconds before an open request expires (default 30 days).
    pub auto_expire_after_secs: u64,
    /// Reminder interval in business seconds while in warning state.
    pub reminder_every_business_secs: Option<u64>,
    /// Auto-withdraw open requests when the requester logs off (default `false`).
    pub requester_auto_withdraw_on_logoff: bool,
}

impl Default for ApprovalTimerPolicy {
    fn default() -> Self {
        Self {
            auto_escalate_after_business_secs: None,
            auto_escalate_target_role: None,
            auto_expire_after_secs: 30 * 24 * 3_600,
            reminder_every_business_secs: None,
            requester_auto_withdraw_on_logoff: false,
        }
    }
}

/// Computed durable timer record ready for scheduling (#142).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScheduledTimer {
    /// Timer category.
    pub kind: TimerKind,
    /// UTC Unix timestamp when this timer becomes due.
    pub due_at_unix_secs: i64,
    /// Optional escalation target role.
    pub target_role: Option<String>,
}

/// Computes initial due timers for a newly submitted request.
pub fn schedule_initial_timers(
    policy: &ApprovalTimerPolicy,
    calendar: &BusinessCalendar,
    created_at_unix_secs: i64,
) -> Result<Vec<ScheduledTimer>, GovernanceError> {
    let mut timers = Vec::new();
    if let Some(escalate_secs) = policy.auto_escalate_after_business_secs {
        let due = calendar.add_business_seconds(created_at_unix_secs, escalate_secs)?;
        timers.push(ScheduledTimer {
            kind: TimerKind::AutoEscalate,
            due_at_unix_secs: due,
            target_role: policy.auto_escalate_target_role.clone(),
        });
    }
    if policy.auto_expire_after_secs > 0 {
        let expire_i64 = i64::try_from(policy.auto_expire_after_secs).unwrap_or(i64::MAX);
        timers.push(ScheduledTimer {
            kind: TimerKind::AutoExpire,
            due_at_unix_secs: created_at_unix_secs.saturating_add(expire_i64),
            target_role: None,
        });
    }
    if let Some(remind_secs) = policy.reminder_every_business_secs {
        let due = calendar.add_business_seconds(created_at_unix_secs, remind_secs)?;
        timers.push(ScheduledTimer {
            kind: TimerKind::SlaReminder,
            due_at_unix_secs: due,
            target_role: None,
        });
    }
    Ok(timers)
}

/// Enforcement mode of an auto-triage rule (#142).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TriageMode {
    /// Apply the rule's action to the request.
    Enforce,
    /// Log what the rule would do without mutating request state.
    #[default]
    Simulate,
}

/// Condition tree evaluated over [`RequestFacts`] (#142).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TriageCondition {
    /// All child conditions must match.
    All(Vec<TriageCondition>),
    /// At least one child condition must match.
    Any(Vec<TriageCondition>),
    /// Negates a child condition.
    Not(Box<TriageCondition>),
    /// Matches any of the listed request types.
    RequestTypeIn(Vec<RequestType>),
    /// Matches signed (`true`) or unsigned (`false`) files.
    FileSigned(bool),
    /// Case-insensitive exact match on publisher/signer CN.
    PublisherEquals(String),
    /// Matches curated catalogue category.
    CatalogueCategoryEquals(String),
    /// Matches advisory reputation verdict.
    ReputationEquals(ReputationAdvisory),
    /// Matches when tenant prevalence >= threshold.
    PrevalenceAtLeast(u64),
    /// Matches when file first-seen age >= N days.
    FileAgeDaysAtLeast(u32),
    /// Matches when device belongs to the named group ID.
    ComputerGroupEquals(String),
    /// Matches when device carries the given tag.
    DeviceTagEquals(String),
    /// Matches publisher origin country in allowlist (case-insensitive ISO-3166-1 alpha-2).
    OriginCountryIn(Vec<String>),
    /// Matches priority level.
    PriorityAtLeast(RequestPriority),
}

/// Facts extracted from a request and enrichment snapshots for auto-triage (#142).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RequestFacts {
    /// Request type.
    pub request_type: Option<RequestType>,
    /// Whether the file is validly signed.
    pub file_signed: bool,
    /// Signer CN / publisher name.
    pub publisher: Option<String>,
    /// Curated catalogue category, if matched.
    pub catalogue_category: Option<String>,
    /// Advisory reputation verdict.
    pub reputation: ReputationAdvisory,
    /// Number of computers in the tenant that have seen this hash.
    pub prevalence: u64,
    /// Age in days since the hash was first observed in the tenant.
    pub file_age_days: u32,
    /// Requesting device's computer group ID.
    pub computer_group_id: String,
    /// Device tags.
    pub device_tags: BTreeSet<String>,
    /// Publisher origin country (ISO-3166-1 alpha-2).
    pub origin_country: Option<String>,
    /// Request priority.
    pub priority: RequestPriority,
}

impl TriageCondition {
    /// Evaluates this condition recursively against `facts`.
    #[must_use]
    pub fn matches(&self, facts: &RequestFacts) -> bool {
        match self {
            Self::All(items) => items.iter().all(|c| c.matches(facts)),
            Self::Any(items) => items.iter().any(|c| c.matches(facts)),
            Self::Not(inner) => !inner.matches(facts),
            Self::RequestTypeIn(types) => facts.request_type.is_some_and(|ty| types.contains(&ty)),
            Self::FileSigned(want) => facts.file_signed == *want,
            Self::PublisherEquals(want) => facts
                .publisher
                .as_deref()
                .is_some_and(|p| p.eq_ignore_ascii_case(want)),
            Self::CatalogueCategoryEquals(want) => facts
                .catalogue_category
                .as_deref()
                .is_some_and(|c| c.eq_ignore_ascii_case(want)),
            Self::ReputationEquals(want) => facts.reputation == *want,
            Self::PrevalenceAtLeast(min) => facts.prevalence >= *min,
            Self::FileAgeDaysAtLeast(days) => facts.file_age_days >= *days,
            Self::ComputerGroupEquals(group) => facts.computer_group_id == *group,
            Self::DeviceTagEquals(tag) => facts.device_tags.contains(tag),
            Self::OriginCountryIn(countries) => facts
                .origin_country
                .as_deref()
                .is_some_and(|c| countries.iter().any(|w| w.eq_ignore_ascii_case(c))),
            Self::PriorityAtLeast(min) => facts.priority >= *min,
        }
    }
}

/// Action taken by a matching auto-triage rule (#142).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TriageAction {
    /// Auto-approve (scope capped at `ComputerGroup`; forbidden for `Driver`/`JitAdmin`).
    Approve {
        /// Trust method.
        method: ApprovalMethod,
        /// Target scope (must be <= `ComputerGroup`).
        scope: ApprovalScope,
        /// Optional expiry duration in seconds.
        expiry_secs: Option<u64>,
    },
    /// Escalate to the named role.
    Escalate {
        /// Target role ID.
        target_role: String,
        /// Escalation reason.
        reason: String,
    },
    /// Auto-reject using the named response template.
    Reject {
        /// Response template identifier.
        template_id: String,
    },
    /// Assign to a specific approver or role.
    Assign {
        /// Target approver or role ID.
        assignee: String,
    },
    /// Override request priority.
    SetPriority(RequestPriority),
    /// Append a tag to the request.
    AddTag(String),
    /// Send a notification to a channel.
    Notify {
        /// Notification channel identifier.
        channel: String,
    },
    /// Ask the requester for more details (status remains `pending`).
    RequestMoreInfo {
        /// Prompt message sent to the requester.
        prompt: String,
    },
}

/// One ordered auto-triage rule (#142).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TriageRule {
    /// Stable rule ID (recorded as `decided_by`).
    pub id: String,
    /// Human-readable rule name.
    pub name: String,
    /// Whether this rule is active.
    pub enabled: bool,
    /// `Enforce` or `Simulate` (log-only).
    pub mode: TriageMode,
    /// Condition predicate.
    pub condition: TriageCondition,
    /// Action to apply or simulate.
    pub action: TriageAction,
    /// Stop evaluating later rules on match (default `true`).
    pub stop_processing: bool,
}

/// Ordered tenant triage rule set with a global kill switch (#142).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TriageRuleSet {
    /// Global kill switch disabling all triage automation when `true`.
    pub kill_switch: bool,
    /// Ordered list of rules (first match wins).
    pub rules: Vec<TriageRule>,
}

/// One matched rule recorded during triage evaluation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TriageMatch {
    /// Rule identifier.
    pub rule_id: String,
    /// Rule name.
    pub rule_name: String,
    /// Whether the rule was enforced or simulated.
    pub mode: TriageMode,
    /// Resulting action.
    pub action: TriageAction,
}

/// Full outcome of evaluating a [`TriageRuleSet`] against [`RequestFacts`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TriageEvaluation {
    /// Actions that should actually be executed (`TriageMode::Enforce`).
    pub enforced: Vec<TriageMatch>,
    /// Actions logged in dry-run/simulation mode (`TriageMode::Simulate`).
    pub simulated: Vec<TriageMatch>,
}

impl TriageRuleSet {
    /// Evaluates ordered triage rules against `facts`.
    ///
    /// - When `kill_switch` is true, returns an empty evaluation immediately.
    /// - Enforces #142 safety guardrails: `TriageAction::Approve` is rejected if
    ///   `scope > ComputerGroup` or `request_type` is `Driver` or `JitAdmin`.
    /// - `Simulate` rules record into `simulated` and never mutate state or halt
    ///   subsequent `Enforce` evaluation unless `stop_processing` is set on an
    ///   enforced rule.
    pub fn evaluate(&self, facts: &RequestFacts) -> Result<TriageEvaluation, GovernanceError> {
        let mut out = TriageEvaluation::default();
        if self.kill_switch {
            return Ok(out);
        }
        for rule in &self.rules {
            if !rule.enabled || !rule.condition.matches(facts) {
                continue;
            }
            if let TriageAction::Approve { scope, .. } = rule.action {
                if scope > ApprovalScope::ComputerGroup {
                    return Err(GovernanceError::InvalidTriageAction(
                        "auto-triage approve scope is capped at computer_group",
                    ));
                }
                match facts.request_type {
                    None => {
                        return Err(GovernanceError::InvalidTriageAction(
                            "auto-triage approve requires an explicit request_type",
                        ));
                    }
                    Some(RequestType::Driver | RequestType::JitAdmin) => {
                        return Err(GovernanceError::InvalidTriageAction(
                            "auto-triage approve is forbidden for driver and jit_admin requests",
                        ));
                    }
                    Some(_) => {}
                }
            }
            let matched = TriageMatch {
                rule_id: rule.id.clone(),
                rule_name: rule.name.clone(),
                mode: rule.mode,
                action: rule.action.clone(),
            };
            match rule.mode {
                TriageMode::Enforce => {
                    out.enforced.push(matched);
                    if rule.stop_processing {
                        break;
                    }
                }
                TriageMode::Simulate => {
                    out.simulated.push(matched);
                }
            }
        }
        Ok(out)
    }
}

/// Automation mode for repeat-approval detection (#142).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RepeatApprovalMode {
    /// Suggest group-scope promotion to the approver.
    #[default]
    Suggest,
    /// Automatically promote / auto-approve future identical requests.
    Auto,
}

/// Policy for repeat-approval threshold detection (#142).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RepeatApprovalPolicy {
    /// Off by default.
    pub enabled: bool,
    /// Number of distinct computer-scope approvals before triggering (default 3).
    pub threshold: usize,
    /// Suggest promotion or auto-approve.
    pub mode: RepeatApprovalMode,
    /// Whether elevation requests are eligible (default `false`).
    pub include_elevation: bool,
}

impl Default for RepeatApprovalPolicy {
    fn default() -> Self {
        Self {
            enabled: false,
            threshold: 3,
            mode: RepeatApprovalMode::Suggest,
            include_elevation: false,
        }
    }
}

/// Decision returned by [`RepeatApprovalTracker`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RepeatApprovalDecision {
    /// Below threshold or disabled/ineligible.
    None,
    /// Threshold reached in `Suggest` mode: prompt admin to promote to group scope.
    SuggestGroupPromotion {
        /// Number of distinct approvals observed.
        count: usize,
    },
    /// Threshold reached in `Auto` mode: auto-approve (`decided_via = RepeatRule`).
    AutoApprove {
        /// Number of distinct approvals observed.
        count: usize,
    },
}

/// Maximum distinct `(tenant_id, request_type, sha256, method)` buckets tracked by `RepeatApprovalTracker`.
const MAX_REPEAT_TRACKER_KEYS: usize = 4_096;
/// Maximum distinct `computer_id` entries retained per bucket in `RepeatApprovalTracker`.
const MAX_REPEAT_TRACKER_COMPUTERS_PER_KEY: usize = 4_096;

fn is_valid_sha256_hex(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Tracks distinct computer-scope approvals per `(tenant_id, request_type, sha256, method)` (#142).
#[derive(Clone, Debug, Default)]
pub struct RepeatApprovalTracker {
    /// Keyed by `(tenant_id, request_type, lowercase_sha256, method_name)` -> set of distinct `computer_id`s.
    approvals: BTreeMap<(String, RequestType, String, String), BTreeSet<String>>,
}

impl RepeatApprovalTracker {
    /// Records one computer-scope approval and evaluates whether the repeat
    /// threshold has been reached across distinct `computer_id`s.
    #[allow(clippy::too_many_arguments)]
    pub fn record_and_check(
        &mut self,
        policy: &RepeatApprovalPolicy,
        tenant_id: &str,
        request_type: RequestType,
        file_sha256: &str,
        method: ApprovalMethod,
        scope: ApprovalScope,
        computer_id: &str,
        _approver_id: &str,
    ) -> RepeatApprovalDecision {
        if !policy.enabled
            || scope != ApprovalScope::Computer
            || computer_id.trim().is_empty()
            || !is_valid_sha256_hex(file_sha256)
        {
            return RepeatApprovalDecision::None;
        }
        if matches!(request_type, RequestType::Driver | RequestType::JitAdmin) {
            return RepeatApprovalDecision::None;
        }
        if request_type == RequestType::Elevate && !policy.include_elevation {
            return RepeatApprovalDecision::None;
        }

        let key = (
            tenant_id.to_owned(),
            request_type,
            file_sha256.to_ascii_lowercase(),
            format!("{method:?}"),
        );
        if !self.approvals.contains_key(&key) && self.approvals.len() >= MAX_REPEAT_TRACKER_KEYS {
            self.approvals.pop_first();
        }
        let entry = self.approvals.entry(key).or_default();
        if entry.len() < MAX_REPEAT_TRACKER_COMPUTERS_PER_KEY {
            entry.insert(computer_id.to_owned());
        }
        let count = entry.len();
        let threshold = policy.threshold.max(1);
        if count >= threshold {
            match policy.mode {
                RepeatApprovalMode::Suggest => {
                    RepeatApprovalDecision::SuggestGroupPromotion { count }
                }
                RepeatApprovalMode::Auto => RepeatApprovalDecision::AutoApprove { count },
            }
        } else {
            RepeatApprovalDecision::None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn requester_alice() -> RequesterIdentity {
        RequesterIdentity {
            user_sid: "S-1-5-21-100-1001".to_owned(),
            user_upn: Some("alice@corp.example".to_owned()),
            email: Some("alice@corp.example".to_owned()),
            ..Default::default()
        }
    }

    #[test]
    fn separation_of_duties_blocks_self_approval_across_sid_upn_and_email() {
        let sod = SeparationOfDutiesPolicy {
            forbid_primary_computer_user: true,
        };
        let req = requester_alice();

        let by_sid = ApproverIdentity {
            actor_id: "adm-alice".to_owned(),
            actor_type: Some(ActorType::User),
            user_sid: Some("s-1-5-21-100-1001".to_owned()),
            ..Default::default()
        };
        assert_eq!(
            check_separation_of_duties(&sod, &req, None, &by_sid),
            Err(GovernanceError::SelfApprovalConflict("user_sid"))
        );

        let by_upn = ApproverIdentity {
            actor_id: "adm-alice".to_owned(),
            actor_type: Some(ActorType::User),
            user_upn: Some("ALICE@corp.example".to_owned()),
            ..Default::default()
        };
        assert_eq!(
            check_separation_of_duties(&sod, &req, None, &by_upn),
            Err(GovernanceError::SelfApprovalConflict("user_upn"))
        );

        let bob = ApproverIdentity {
            actor_id: "adm-bob".to_owned(),
            actor_type: Some(ActorType::User),
            user_sid: Some("S-1-5-21-100-2002".to_owned()),
            user_upn: Some("bob@corp.example".to_owned()),
            email: Some("bob@corp.example".to_owned()),
            ..Default::default()
        };
        assert!(check_separation_of_duties(&sod, &req, None, &bob).is_ok());

        // Omitted actor_type fails closed.
        let missing_type = ApproverIdentity {
            actor_id: "adm-bob".to_owned(),
            actor_type: None,
            ..Default::default()
        };
        assert_eq!(
            check_separation_of_duties(&sod, &req, None, &missing_type),
            Err(GovernanceError::MissingActorType)
        );

        // Primary computer user guard.
        assert_eq!(
            check_separation_of_duties(&sod, &req, Some("S-1-5-21-100-2002"), &bob),
            Err(GovernanceError::PrimaryComputerUserConflict)
        );
    }

    #[test]
    fn dual_control_requires_two_distinct_approvers_and_optional_role() {
        let policy = DualControlPolicy {
            second_must_be_role: Some("security-lead".to_owned()),
            ..Default::default()
        };
        let sod = SeparationOfDutiesPolicy::default();
        let req = requester_alice();

        let triggers = evaluate_dual_control_triggers(
            &policy,
            &DualControlContext {
                request_type: RequestType::Execute,
                method: ApprovalMethod::Hash,
                scope: ApprovalScope::Tenant,
                duration_secs: None,
                reputation: ReputationAdvisory::Clean,
                file_signed: true,
                target_group_sensitive: false,
            },
        );
        assert_eq!(triggers, vec![DualControlTrigger::ScopeThreshold]);

        let mut state = DualControlState {
            triggers,
            ..Default::default()
        };
        let bob = ApproverIdentity {
            actor_id: "bob".to_owned(),
            actor_type: Some(ActorType::User),
            ..Default::default()
        };
        assert_eq!(
            apply_dual_control_approval(
                &mut state,
                &policy,
                &sod,
                &req,
                None,
                &bob,
                DecidedVia::Console,
                None,
                1000
            )
            .unwrap(),
            DualControlDecision::AwaitingSecondApprover
        );

        // Same approver twice is forbidden.
        assert_eq!(
            apply_dual_control_approval(
                &mut state,
                &policy,
                &sod,
                &req,
                None,
                &bob,
                DecidedVia::Console,
                None,
                1005
            ),
            Err(GovernanceError::DuplicateDualControlApprover)
        );

        // Second approver without required role is rejected.
        let mut carol = ApproverIdentity {
            actor_id: "carol".to_owned(),
            actor_type: Some(ActorType::User),
            ..Default::default()
        };
        assert_eq!(
            apply_dual_control_approval(
                &mut state,
                &policy,
                &sod,
                &req,
                None,
                &carol,
                DecidedVia::Console,
                None,
                1010
            ),
            Err(GovernanceError::DualControlMissingSecondRole(
                "security-lead".to_owned()
            ))
        );

        carol.roles.insert("security-lead".to_owned());
        assert_eq!(
            apply_dual_control_approval(
                &mut state,
                &policy,
                &sod,
                &req,
                None,
                &carol,
                DecidedVia::Console,
                Some("Verified signature".to_owned()),
                1020
            )
            .unwrap(),
            DualControlDecision::ApprovedApplyNow
        );
    }

    #[test]
    fn delegated_temp_approval_and_pending_review_actions() {
        let policy = TemporaryApprovalPolicy::default();
        let grant = validate_delegate_decision(
            &policy,
            &DelegatedDecisionInput {
                request_type: RequestType::Execute,
                scope: ApprovalScope::Computer,
                method: ApprovalMethod::Hash,
                duration_secs: 4 * 3_600,
                matches_builtin_app: false,
                delegate_actor_id: "helpdesk-1".to_owned(),
                now_unix_secs: 1_700_000_000,
            },
        )
        .unwrap();
        assert!(grant.temporary);
        assert_eq!(grant.expires_at_unix_secs, 1_700_000_000 + 4 * 3_600);

        // Tenant scope exceeds delegated ceiling.
        assert!(matches!(
            validate_delegate_decision(
                &policy,
                &DelegatedDecisionInput {
                    request_type: RequestType::Execute,
                    scope: ApprovalScope::Tenant,
                    method: ApprovalMethod::Hash,
                    duration_secs: 3_600,
                    matches_builtin_app: false,
                    delegate_actor_id: "helpdesk-1".to_owned(),
                    now_unix_secs: 1_700_000_000,
                },
            ),
            Err(GovernanceError::DelegateNotAllowed(_))
        ));

        let discard = apply_pending_review_action(
            RequestStatus::PendingReview,
            &PendingReviewAction::Discard {
                reason: "Not approved software".to_owned(),
            },
        )
        .unwrap();
        assert_eq!(discard.next_status, RequestStatus::Rejected);
        assert!(discard.revoke_temporary_grant);

        let merge = apply_pending_review_action(
            RequestStatus::PendingReview,
            &PendingReviewAction::Merge {
                application_id: "app-42".to_owned(),
            },
        )
        .unwrap();
        assert_eq!(merge.next_status, RequestStatus::AddedToApplication);
        assert_eq!(merge.merged_application_id.as_deref(), Some("app-42"));
    }

    #[test]
    fn business_calendar_handles_weekends_holidays_and_dst_transitions() {
        // Australia/Sydney springs forward on Sunday 2026-10-04 (UTC+10 -> UTC+11).
        let mut cal = BusinessCalendar::standard_weekdays("AU-East", "Australia/Sydney");
        // Mark Monday 2026-10-05 as a public holiday (Labour Day NSW).
        cal.holidays.insert((2026, 10, 5));

        let tz = TimeZoneDatabase::bundled().get("Australia/Sydney").unwrap();
        // Friday 2026-10-02 15:00 AEST (UTC+10) -> 2 hours remain on Friday,
        // Saturday/Sunday closed, Monday holiday, resumes Tuesday 2026-10-06 09:00 AEDT (UTC+11).
        let fri_1500 = tz
            .to_ambiguous_timestamp(DateTime::new(2026, 10, 2, 15, 0, 0, 0).unwrap())
            .compatible()
            .unwrap()
            .as_second();

        // Adding 4 business hours should land on Tuesday 2026-10-06 11:00 AEDT!
        let due = cal.add_business_seconds(fri_1500, 4 * 3_600).unwrap();
        let due_local = tz.to_datetime(Timestamp::from_second(due).unwrap());
        assert_eq!(due_local.date(), Date::new(2026, 10, 6).unwrap());
        assert_eq!(due_local.time(), Time::new(11, 0, 0, 0).unwrap());

        // Round-trip business_seconds_between across the DST transition.
        let elapsed = cal.business_seconds_between(fri_1500, due).unwrap();
        assert_eq!(elapsed, 4 * 3_600);

        // SLA state: 8h target, 7h elapsed -> Warning (>=80%); 8h -> Breached.
        let sla = SlaPolicy::default();
        let tue_1500 = cal.add_business_seconds(fri_1500, 7 * 3_600).unwrap();
        assert_eq!(
            compute_sla_state(&sla, &cal, RequestPriority::Normal, fri_1500, tue_1500).unwrap(),
            SlaState::Warning
        );
        let tue_1600 = cal.add_business_seconds(fri_1500, 8 * 3_600).unwrap();
        assert_eq!(
            compute_sla_state(&sla, &cal, RequestPriority::Normal, fri_1500, tue_1600).unwrap(),
            SlaState::Breached
        );
    }

    #[test]
    fn triage_rules_support_simulate_enforce_kill_switch_and_guardrails() {
        let rules = TriageRuleSet {
            kill_switch: false,
            rules: vec![
                TriageRule {
                    id: "r-sim".to_owned(),
                    name: "Simulate signed vendor".to_owned(),
                    enabled: true,
                    mode: TriageMode::Simulate,
                    condition: TriageCondition::FileSigned(true),
                    action: TriageAction::AddTag("signed".to_owned()),
                    stop_processing: true,
                },
                TriageRule {
                    id: "r-approve".to_owned(),
                    name: "Approve high prevalence".to_owned(),
                    enabled: true,
                    mode: TriageMode::Enforce,
                    condition: TriageCondition::All(vec![
                        TriageCondition::FileSigned(true),
                        TriageCondition::PrevalenceAtLeast(10),
                    ]),
                    action: TriageAction::Approve {
                        method: ApprovalMethod::Hash,
                        scope: ApprovalScope::ComputerGroup,
                        expiry_secs: Some(30 * 86_400),
                    },
                    stop_processing: true,
                },
            ],
        };

        let facts = RequestFacts {
            request_type: Some(RequestType::Execute),
            file_signed: true,
            prevalence: 12,
            ..Default::default()
        };
        let eval = rules.evaluate(&facts).unwrap();
        assert_eq!(eval.simulated.len(), 1);
        assert_eq!(eval.enforced.len(), 1);
        assert_eq!(eval.enforced.first().unwrap().rule_id, "r-approve");

        // Driver request cannot be auto-approved.
        let driver_facts = RequestFacts {
            request_type: Some(RequestType::Driver),
            file_signed: true,
            prevalence: 12,
            ..Default::default()
        };
        assert!(matches!(
            rules.evaluate(&driver_facts),
            Err(GovernanceError::InvalidTriageAction(_))
        ));

        // Kill switch halts all rules.
        let mut killed = rules.clone();
        killed.kill_switch = true;
        let killed_eval = killed.evaluate(&driver_facts).unwrap();
        assert!(killed_eval.enforced.is_empty());
        assert!(killed_eval.simulated.is_empty());
    }

    #[test]
    fn repeat_approval_tracker_triggers_at_threshold_and_skips_elevation_by_default() {
        let policy = RepeatApprovalPolicy {
            enabled: true,
            threshold: 3,
            mode: RepeatApprovalMode::Auto,
            include_elevation: false,
        };
        let hash_a = "a".repeat(64);
        let hash_b = "f".repeat(64);
        let mut tracker = RepeatApprovalTracker::default();
        assert_eq!(
            tracker.record_and_check(
                &policy,
                "t1",
                RequestType::Execute,
                &hash_a,
                ApprovalMethod::Hash,
                ApprovalScope::Computer,
                "c1",
                "adm1",
            ),
            RepeatApprovalDecision::None
        );
        assert_eq!(
            tracker.record_and_check(
                &policy,
                "t1",
                RequestType::Execute,
                &hash_a.to_ascii_uppercase(),
                ApprovalMethod::Hash,
                ApprovalScope::Computer,
                "c2",
                "adm1",
            ),
            RepeatApprovalDecision::None
        );
        assert_eq!(
            tracker.record_and_check(
                &policy,
                "t1",
                RequestType::Execute,
                &hash_a,
                ApprovalMethod::Hash,
                ApprovalScope::Computer,
                "c3",
                "adm2",
            ),
            RepeatApprovalDecision::AutoApprove { count: 3 }
        );

        // Elevation is skipped when include_elevation == false.
        assert_eq!(
            tracker.record_and_check(
                &policy,
                "t1",
                RequestType::Elevate,
                &hash_b,
                ApprovalMethod::ElevationGrant,
                ApprovalScope::Computer,
                "c1",
                "adm1",
            ),
            RepeatApprovalDecision::None
        );
    }

    #[test]
    fn repeat_approval_tracker_isolates_request_types_rejects_jit_admin_and_validates_sha256() {
        let policy = RepeatApprovalPolicy {
            enabled: true,
            threshold: 3,
            mode: RepeatApprovalMode::Auto,
            include_elevation: true,
        };
        let hash = "0123456789abcdef".repeat(4);
        let mut tracker = RepeatApprovalTracker::default();

        // Populate threshold - 1 Execute approvals for the same binary and method.
        for computer in ["c1", "c2"] {
            assert_eq!(
                tracker.record_and_check(
                    &policy,
                    "t1",
                    RequestType::Execute,
                    &hash,
                    ApprovalMethod::Hash,
                    ApprovalScope::Computer,
                    computer,
                    "adm1",
                ),
                RepeatApprovalDecision::None
            );
        }

        // An Elevate request for the same binary MUST NOT reuse the Execute bucket.
        assert_eq!(
            tracker.record_and_check(
                &policy,
                "t1",
                RequestType::Elevate,
                &hash,
                ApprovalMethod::Hash,
                ApprovalScope::Computer,
                "c3",
                "adm1",
            ),
            RepeatApprovalDecision::None
        );

        // JitAdmin and Driver are never eligible even when include_elevation == true.
        let low_threshold = RepeatApprovalPolicy {
            enabled: true,
            threshold: 1,
            mode: RepeatApprovalMode::Auto,
            include_elevation: true,
        };
        for forbidden in [RequestType::JitAdmin, RequestType::Driver] {
            assert_eq!(
                tracker.record_and_check(
                    &low_threshold,
                    "t1",
                    forbidden,
                    &hash,
                    ApprovalMethod::Hash,
                    ApprovalScope::Computer,
                    "c1",
                    "adm1",
                ),
                RepeatApprovalDecision::None,
                "expected {forbidden:?} to be rejected"
            );
        }

        // Empty, short, oversized, padded, or non-hex hashes never trigger or collide.
        let short_63 = "a".repeat(63);
        let long_65 = "a".repeat(65);
        let non_hex = format!("{}g", "a".repeat(63));
        let padded = format!(" {}", "a".repeat(63));
        for bad_hash in [
            "",
            "abcd",
            short_63.as_str(),
            long_65.as_str(),
            non_hex.as_str(),
            padded.as_str(),
        ] {
            assert_eq!(
                tracker.record_and_check(
                    &low_threshold,
                    "t1",
                    RequestType::Execute,
                    bad_hash,
                    ApprovalMethod::Hash,
                    ApprovalScope::Computer,
                    "c1",
                    "adm1",
                ),
                RepeatApprovalDecision::None,
                "expected invalid hash {bad_hash:?} to return None"
            );
        }
    }

    #[test]
    fn dual_control_blocks_cross_attribute_same_person_and_missing_actor_type() {
        let policy = DualControlPolicy::default();
        let sod = SeparationOfDutiesPolicy::default();
        let req = requester_alice();

        // Step 1 via API token (with decide scope) belonging to Bob.
        let mut state = DualControlState::default();
        let bob_token = ApproverIdentity {
            actor_id: "tok-bob-1".to_owned(),
            actor_type: Some(ActorType::ApiToken),
            user_sid: Some("S-1-5-21-100-2002".to_owned()),
            user_upn: Some("bob@corp.example".to_owned()),
            email: Some("bob@corp.example".to_owned()),
            roles: BTreeSet::new(),
            token_scopes: BTreeSet::from(["approvals:decide".to_owned()]),
        };
        assert_eq!(
            apply_dual_control_approval(
                &mut state,
                &policy,
                &sod,
                &req,
                None,
                &bob_token,
                DecidedVia::Api,
                None,
                1000
            ),
            Ok(DualControlDecision::AwaitingSecondApprover)
        );
        let first = state.approval_1.as_ref().unwrap();
        assert_eq!(first.user_sid.as_deref(), Some("S-1-5-21-100-2002"));
        assert_eq!(first.user_upn.as_deref(), Some("bob@corp.example"));
        assert_eq!(first.email.as_deref(), Some("bob@corp.example"));

        // Step 2 by Bob's console login (different actor_id, overlapping SID/UPN/email) MUST be rejected.
        let bob_console_by_email = ApproverIdentity {
            actor_id: "usr-bob".to_owned(),
            actor_type: Some(ActorType::User),
            email: Some("BOB@corp.example".to_owned()),
            ..Default::default()
        };
        assert_eq!(
            apply_dual_control_approval(
                &mut state,
                &policy,
                &sod,
                &req,
                None,
                &bob_console_by_email,
                DecidedVia::Console,
                None,
                1005
            ),
            Err(GovernanceError::DuplicateDualControlApprover)
        );

        let bob_console_by_sid = ApproverIdentity {
            actor_id: "usr-bob-alt".to_owned(),
            actor_type: Some(ActorType::User),
            user_sid: Some("s-1-5-21-100-2002".to_owned()),
            ..Default::default()
        };
        assert_eq!(
            apply_dual_control_approval(
                &mut state,
                &policy,
                &sod,
                &req,
                None,
                &bob_console_by_sid,
                DecidedVia::Console,
                None,
                1006
            ),
            Err(GovernanceError::DuplicateDualControlApprover)
        );

        // Cross-attribute overlap: actor_id matching first approver's email.
        let bob_cross_attr = ApproverIdentity {
            actor_id: "bob@corp.example".to_owned(),
            actor_type: Some(ActorType::User),
            ..Default::default()
        };
        assert_eq!(
            apply_dual_control_approval(
                &mut state,
                &policy,
                &sod,
                &req,
                None,
                &bob_cross_attr,
                DecidedVia::Console,
                None,
                1007
            ),
            Err(GovernanceError::DuplicateDualControlApprover)
        );

        // Omitted actor_type fails closed on dual-control step 2.
        let carol_no_type = ApproverIdentity {
            actor_id: "usr-carol".to_owned(),
            actor_type: None,
            ..Default::default()
        };
        assert_eq!(
            apply_dual_control_approval(
                &mut state,
                &policy,
                &sod,
                &req,
                None,
                &carol_no_type,
                DecidedVia::Console,
                None,
                1008
            ),
            Err(GovernanceError::MissingActorType)
        );

        // Legacy JSON without user_sid/user_upn/email still deserializes cleanly.
        let legacy_json = r#"{"actor_id":"legacy-1","actor_type":"user","channel":"console","at_unix_secs":1000,"comment":null}"#;
        let legacy: RecordedApproval = serde_json::from_str(legacy_json).unwrap();
        assert_eq!(legacy.actor_id, "legacy-1");
        assert!(legacy.user_sid.is_none());
        assert!(legacy.user_upn.is_none());
        assert!(legacy.email.is_none());
    }

    #[test]
    fn sla_overflow_triage_none_request_type_and_repeat_distinct_computers() {
        // Extreme timestamp span under always_on does not panic or wrap to 0.
        let cal = BusinessCalendar::always_on_utc();
        let diff = cal.business_seconds_between(i64::MIN, 10).unwrap();
        assert_eq!(diff, 10i64.abs_diff(i64::MIN));
        let sla = SlaPolicy::default();
        assert_eq!(
            compute_sla_state(&sla, &cal, RequestPriority::Normal, i64::MIN, 10).unwrap(),
            SlaState::Breached
        );

        // Auto-triage Approve fails closed when request_type is None.
        let rules = TriageRuleSet {
            kill_switch: false,
            rules: vec![TriageRule {
                id: "r-approve".to_owned(),
                name: "Approve signed".to_owned(),
                enabled: true,
                mode: TriageMode::Enforce,
                condition: TriageCondition::FileSigned(true),
                action: TriageAction::Approve {
                    method: ApprovalMethod::Hash,
                    scope: ApprovalScope::Computer,
                    expiry_secs: None,
                },
                stop_processing: true,
            }],
        };
        let missing_type_facts = RequestFacts {
            request_type: None,
            file_signed: true,
            ..Default::default()
        };
        assert!(matches!(
            rules.evaluate(&missing_type_facts),
            Err(GovernanceError::InvalidTriageAction(_))
        ));

        // RepeatApprovalTracker counts distinct computers, not (computer, approver) pairs.
        let repeat_policy = RepeatApprovalPolicy {
            enabled: true,
            threshold: 3,
            mode: RepeatApprovalMode::Auto,
            include_elevation: false,
        };
        let hash = "deadbeef".repeat(8);
        let mut tracker = RepeatApprovalTracker::default();
        for approver in ["adm1", "adm2", "adm3", "adm4"] {
            assert_eq!(
                tracker.record_and_check(
                    &repeat_policy,
                    "t1",
                    RequestType::Execute,
                    &hash,
                    ApprovalMethod::Hash,
                    ApprovalScope::Computer,
                    "same-computer",
                    approver,
                ),
                RepeatApprovalDecision::None
            );
        }
        // Only after 3 distinct computers does it trigger.
        assert_eq!(
            tracker.record_and_check(
                &repeat_policy,
                "t1",
                RequestType::Execute,
                &hash,
                ApprovalMethod::Hash,
                ApprovalScope::Computer,
                "second-computer",
                "adm1",
            ),
            RepeatApprovalDecision::None
        );
        assert_eq!(
            tracker.record_and_check(
                &repeat_policy,
                "t1",
                RequestType::Execute,
                &hash,
                ApprovalMethod::Hash,
                ApprovalScope::Computer,
                "third-computer",
                "adm1",
            ),
            RepeatApprovalDecision::AutoApprove { count: 3 }
        );
    }
}
