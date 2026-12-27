//! The unified decision gateway (#144).
//!
//! Every channel calls [`decide_via_channel`]. Nothing a channel carries
//! (a link token, a chat callback, a webhook body) is trusted to say what
//! the approver may do: the gateway re-reads the request and the
//! approver's current RBAC bindings at decision time.

#![forbid(unsafe_code)]

use axum::http::StatusCode;
use palisade_proto::approvals::governance::{
    ApproverIdentity, DualControlContext, RecordedApproval, apply_dual_control_approval,
    check_separation_of_duties, evaluate_dual_control_triggers,
};
use palisade_proto::approvals::{
    ActorType, ApprovalMethod, ApprovalRequest, ApprovalScope, DecidedVia, DualControlState,
    DualControlTrigger, ReputationAdvisory, RequestStatus, RequestType, Resolution,
    SeparationOfDutiesPolicy, TransitionActor, TransitionError, TransitionPermission,
};
use palisade_proto::events::Uuid7;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use super::{ChannelConfig, ChannelKind};
use crate::mgmt::MgmtState;
use crate::mgmt::approvals::ApprovalOpError;
use crate::mgmt::audit::{
    ActorKind, AuditCategory, AuditChannel, AuditOutcome, AuditSeverity, AuthMethod, NewAuditRecord,
};
use crate::mgmt::auth::{AccountStatus, UserAccount};
use crate::mgmt::rbac::{AuthzDecision, ResourceRef};
use crate::mgmt::tracked::{Part, TouchMap, Tracked, lock_tracked};

/// What a channel may decide.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChannelOutcome {
    /// Quick approve with the tenant's default method and scope.
    Approve,
    /// Quick reject with the tenant's default template.
    Reject,
}

impl ChannelOutcome {
    /// Stable lowercase identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Approve => "approve",
            Self::Reject => "reject",
        }
    }
}

/// Channel metadata recorded with the decision.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChannelMeta {
    /// Integration that carried the decision.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub integration_id: Option<String>,
    /// Chat or email message id.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub message_id: Option<String>,
    /// External ticket id.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ticket_id: Option<String>,
    /// Chat platform user id.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub chat_user_id: Option<String>,
    /// Inbound idempotency key.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub idempotency_key: Option<String>,
    /// Push subscription or email link nonce digest.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub token_ref: Option<String>,
}

impl ChannelMeta {
    fn summary(&self) -> String {
        let mut parts = Vec::new();
        for (k, v) in [
            ("integration_id", &self.integration_id),
            ("message_id", &self.message_id),
            ("ticket_id", &self.ticket_id),
            ("chat_user_id", &self.chat_user_id),
            ("idempotency_key", &self.idempotency_key),
            ("token_ref", &self.token_ref),
        ] {
            if let Some(v) = v {
                parts.push(format!("{k}={v}"));
            }
        }
        parts.join(" ")
    }
}

/// Request facts for the audit record.
#[derive(Clone, Debug)]
pub struct ChannelRequestContext {
    /// Client IP.
    pub source_ip: String,
    /// User-Agent.
    pub user_agent: String,
    /// HTTP request id.
    pub request_id: String,
    /// How the approver authenticated on this channel.
    pub auth_method: AuthMethod,
    /// Console session id, when there is one.
    pub session_id: Option<String>,
}

/// One channel decision.
#[derive(Clone, Debug)]
pub struct ChannelDecisionInput<'a> {
    /// Tenant of the request.
    pub tenant_id: &'a str,
    /// Channel carrying the decision.
    pub channel: ChannelKind,
    /// Verified Palisade user making the decision.
    pub approver_id: &'a str,
    /// Approval request id.
    pub request_id: &'a str,
    /// Revision the approver saw; `None` accepts the current one.
    pub expected_revision: Option<u64>,
    /// The decision.
    pub outcome: ChannelOutcome,
    /// Optional approver comment.
    pub comment: Option<String>,
    /// Channel metadata.
    pub meta: ChannelMeta,
    /// Request facts for the audit record.
    pub ctx: ChannelRequestContext,
}

/// A recorded channel decision.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChannelDecisionRecord {
    /// Tenant id.
    pub tenant_id: String,
    /// Approval request id.
    pub request_id: String,
    /// Request number (`REQ-000123`).
    pub number: String,
    /// Channel kind.
    pub channel: ChannelKind,
    /// The `decided_via` value written to the request.
    pub decided_via: DecidedVia,
    /// The decision.
    pub outcome: ChannelOutcome,
    /// Approver user id.
    pub approver_id: String,
    /// Approver display name.
    pub approver_display: String,
    /// Request status after the decision.
    pub status: RequestStatus,
    /// Request revision after the decision.
    pub revision: u64,
    /// Rule method of a quick approve.
    pub method: Option<ApprovalMethod>,
    /// Rule scope of a quick approve.
    pub scope: Option<ApprovalScope>,
    /// Grant lifetime of a quick approve, in days.
    pub expiry_days: Option<u16>,
    /// Whether this was the second approval of a dual-control request.
    pub second_approval: bool,
    /// Channel metadata.
    pub meta: ChannelMeta,
    /// Decision time, epoch seconds.
    pub at: i64,
}

/// Why the gateway refused a decision.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum GatewayError {
    /// The tenant has not enabled this channel.
    ChannelDisabled(ChannelKind),
    /// No such request in this tenant.
    NotFound,
    /// The request is no longer decidable.
    NotDecidable(RequestStatus),
    /// The request changed since the approver saw it.
    StaleRevision {
        /// Revision the approver saw.
        expected: u64,
        /// Current revision.
        current: u64,
    },
    /// The approver is not an active user of this tenant.
    UnknownApprover,
    /// The approver lacks a permission for the request's scope.
    MissingPermission(&'static str),
    /// The approver is the requester.
    SeparationOfDuties(String),
    /// Dual control applies and this is not the second approval.
    DualControlRequired(Vec<DualControlTrigger>),
    /// The dual-control second approval was refused.
    DualControl(String),
    /// The decision needs the full console.
    ConsoleRequired(String),
    /// The state machine refused the transition.
    Transition(String),
    /// The audit record could not be written.
    Audit(String),
}

impl GatewayError {
    /// HTTP status for this refusal.
    #[must_use]
    pub const fn status(&self) -> StatusCode {
        match self {
            Self::ChannelDisabled(_)
            | Self::UnknownApprover
            | Self::MissingPermission(_)
            | Self::SeparationOfDuties(_) => StatusCode::FORBIDDEN,
            Self::NotFound => StatusCode::NOT_FOUND,
            Self::NotDecidable(_)
            | Self::StaleRevision { .. }
            | Self::DualControlRequired(_)
            | Self::DualControl(_)
            | Self::ConsoleRequired(_)
            | Self::Transition(_) => StatusCode::CONFLICT,
            Self::Audit(_) => StatusCode::INTERNAL_SERVER_ERROR,
        }
    }

    /// Stable problem slug.
    #[must_use]
    pub const fn slug(&self) -> &'static str {
        match self {
            Self::ChannelDisabled(_) => "channel-disabled",
            Self::NotFound => "not-found",
            Self::NotDecidable(_) => "not-decidable",
            Self::StaleRevision { .. } => "stale-revision",
            Self::UnknownApprover => "unknown-approver",
            Self::MissingPermission(_) => "forbidden",
            Self::SeparationOfDuties(_) => "separation-of-duties",
            Self::DualControlRequired(_) => "dual-control-required",
            Self::DualControl(_) => "dual-control",
            Self::ConsoleRequired(_) => "console-required",
            Self::Transition(_) => "conflict",
            Self::Audit(_) => "audit-persistence-failed",
        }
    }
}

impl std::fmt::Display for GatewayError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ChannelDisabled(c) => {
                write!(
                    f,
                    "the {} channel is not enabled for this tenant",
                    c.as_str()
                )
            }
            Self::NotFound => f.write_str("approval request not found"),
            Self::NotDecidable(s) => write!(f, "request is no longer decidable (status {s:?})"),
            Self::StaleRevision { expected, current } => write!(
                f,
                "request changed since it was sent (revision {expected}, now {current})"
            ),
            Self::UnknownApprover => f.write_str("approver is not an active user of this tenant"),
            Self::MissingPermission(p) => write!(f, "missing required permission '{p}'"),
            Self::SeparationOfDuties(m) => write!(f, "separation of duties: {m}"),
            Self::DualControlRequired(t) => write!(
                f,
                "two-person approval applies ({t:?}); open the request in the console"
            ),
            Self::DualControl(m) => write!(f, "dual control: {m}"),
            Self::ConsoleRequired(m) => write!(f, "{m}; open the request in the console"),
            Self::Transition(m) => f.write_str(m),
            Self::Audit(m) => write!(f, "failed to persist admin audit record: {m}"),
        }
    }
}

impl std::error::Error for GatewayError {}

/// What a channel may offer one approver for one request.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuickOffer {
    /// Quick approve is available.
    pub approve: bool,
    /// Quick reject is available.
    pub reject: bool,
    /// Method of a quick approve.
    pub method: ApprovalMethod,
    /// Scope of a quick approve.
    pub scope: ApprovalScope,
    /// Grant lifetime of a quick approve, in days.
    pub expiry_days: u16,
    /// Console URL for anything wider.
    pub open_url: String,
    /// Dual-control triggers for the quick approve.
    pub dual_control_triggers: Vec<DualControlTrigger>,
    /// A quick approve would be the dual-control second approval.
    pub second_approval: bool,
    /// Why approve or reject is not offered.
    pub reasons: Vec<String>,
}

/// Two-person approvals recorded per request. The console records the first
/// approval when it escalates a dual-control request; a channel may supply
/// only the distinct second one.
#[derive(Debug, Default)]
pub struct DualControlLedger(Tracked<TouchMap<String, DualControlState>>);

impl DualControlLedger {
    /// The stored state (ADR 0023).
    pub(crate) fn part(&self) -> Part<'_> {
        Part::touched("dual_control", &self.0, |s| s, |s| s, |_, _| None)
    }

    /// Records the first approval of a dual-control request.
    pub fn record_first(
        &self,
        request_id: &str,
        triggers: Vec<DualControlTrigger>,
        first: RecordedApproval,
    ) {
        lock_tracked(&self.0).insert(
            request_id.to_owned(),
            DualControlState {
                triggers,
                approval_1: Some(first),
                approval_2: None,
            },
        );
    }

    /// The request's dual-control state.
    #[must_use]
    pub fn get(&self, request_id: &str) -> Option<DualControlState> {
        lock_tracked(&self.0).get(request_id).cloned()
    }

    fn put(&self, request_id: &str, state: DualControlState) {
        lock_tracked(&self.0).insert(request_id.to_owned(), state);
    }
}

/// The resolved approver.
struct Approver {
    user: UserAccount,
    identity: ApproverIdentity,
}

/// What the gateway will do.
struct Plan {
    to: RequestStatus,
    permission: TransitionPermission,
    resolution: Resolution,
    note: Option<String>,
    second_approval: bool,
}

const fn is_decidable(s: RequestStatus) -> bool {
    matches!(
        s,
        RequestStatus::Pending | RequestStatus::InReview | RequestStatus::Escalated
    )
}

/// Request types a quick decision can approve: file-backed requests that a
/// hash or publisher rule covers.
const fn quick_approvable(t: RequestType) -> bool {
    matches!(
        t,
        RequestType::Execute
            | RequestType::Install
            | RequestType::Elevate
            | RequestType::Script
            | RequestType::Library
    )
}

fn resolve_approver(
    state: &MgmtState,
    tenant_id: &str,
    approver_id: &str,
    channel: ChannelKind,
) -> Result<Approver, GatewayError> {
    let now_secs = state.now_secs();
    let user = state
        .auth
        .get_user(approver_id)
        .filter(|u| {
            u.status == AccountStatus::Active
                && u.expires_at_secs.is_none_or(|exp| now_secs < exp)
                && (channel != ChannelKind::InboundWebhook
                    || (!u.is_break_glass && !u.is_instance_operator))
        })
        .ok_or(GatewayError::UnknownApprover)?;
    if user.tenant_id != tenant_id
        && !state
            .tenants
            .ancestors_of(tenant_id)
            .contains(&user.tenant_id)
    {
        return Err(GatewayError::UnknownApprover);
    }
    let identity = ApproverIdentity {
        actor_id: user.id.clone(),
        actor_type: Some(actor_type(channel)),
        user_sid: Some(user.username.clone()),
        user_upn: Some(user.email.clone()),
        email: Some(user.email.clone()),
        roles: Default::default(),
        token_scopes: Default::default(),
    };
    Ok(Approver { user, identity })
}

const fn actor_type(channel: ChannelKind) -> ActorType {
    match channel {
        ChannelKind::InboundWebhook => ActorType::Channel,
        ChannelKind::EmailLink | ChannelKind::MobilePwa | ChannelKind::TeamChat => ActorType::User,
    }
}

/// The extra permission approving this kind of request needs, on every
/// channel including the console.
pub(crate) const fn request_type_permission(kind: RequestType) -> Option<&'static str> {
    match kind {
        RequestType::Install => Some("approval.approve_new_install"),
        RequestType::Elevate => Some("approval.approve_with_elevation"),
        RequestType::ContainmentException => Some("approval.approve_with_containment"),
        _ => None,
    }
}

/// Permissions the approver needs on the request's group for `outcome`.
fn required_permissions(
    req: &ApprovalRequest,
    cfg: &ChannelConfig,
    outcome: ChannelOutcome,
) -> Vec<&'static str> {
    let mut perms = Vec::new();
    match outcome {
        ChannelOutcome::Approve => {
            perms.push(match cfg.quick_decision.scope {
                ApprovalScope::Computer | ApprovalScope::Computers => "approval.approve_computer",
                ApprovalScope::ComputerGroup => "approval.approve_group",
                ApprovalScope::Tenant | ApprovalScope::Global => "approval.approve_tenant",
            });
            perms.extend(request_type_permission(req.request_type));
        }
        ChannelOutcome::Reject => perms.push("approval.reject"),
    }
    if req.status == RequestStatus::Escalated {
        perms.push("approval.approve_escalation");
    }
    perms
}

fn check_permissions(
    state: &MgmtState,
    approver_id: &str,
    req: &ApprovalRequest,
    perms: &[&'static str],
    now_secs: i64,
) -> Result<(), GatewayError> {
    let resource = ResourceRef {
        tenant_id: req.tenant_id.clone(),
        group_id: Some(req.computer_group_id.clone()),
        ..ResourceRef::default()
    };
    let ancestors = state.tenants.ancestors_of(&req.tenant_id);
    for perm in perms {
        match state
            .rbac
            .authorize(approver_id, perm, &resource, &ancestors, now_secs)
        {
            AuthzDecision::Allowed { .. } => {}
            AuthzDecision::DeniedMissingPermission { .. } | AuthzDecision::DeniedOutOfScope => {
                return Err(GatewayError::MissingPermission(perm));
            }
        }
    }
    Ok(())
}

fn dual_control_triggers(cfg: &ChannelConfig, req: &ApprovalRequest) -> Vec<DualControlTrigger> {
    let ctx = DualControlContext {
        request_type: req.request_type,
        method: cfg.quick_decision.method,
        scope: cfg.quick_decision.scope,
        duration_secs: Some(u64::from(cfg.quick_decision.expiry_days) * 86_400),
        reputation: ReputationAdvisory::Unknown,
        file_signed: req.file_identity.as_ref().is_some_and(|f| f.is_signed),
        target_group_sensitive: cfg.sensitive_group_ids.contains(&req.computer_group_id),
    };
    evaluate_dual_control_triggers(&cfg.dual_control, &ctx)
}

/// The quick-decision guardrail for an approve: the default method must fit
/// the request.
fn approve_guardrail(cfg: &ChannelConfig, req: &ApprovalRequest) -> Result<(), GatewayError> {
    if !quick_approvable(req.request_type) {
        return Err(GatewayError::ConsoleRequired(
            "this request type cannot be approved with a quick decision".to_owned(),
        ));
    }
    let Some(file) = req.file_identity.as_ref() else {
        return Err(GatewayError::ConsoleRequired(
            "the request has no file identity".to_owned(),
        ));
    };
    match cfg.quick_decision.method {
        ApprovalMethod::Hash => {
            if file.sha256.len() != 64 || file.sha256.bytes().all(|b| b == b'0') {
                return Err(GatewayError::ConsoleRequired(
                    "the request has no file hash".to_owned(),
                ));
            }
        }
        ApprovalMethod::Publisher => {
            if !file.is_signed || file.signer_cn.as_deref().is_none_or(str::is_empty) {
                return Err(GatewayError::ConsoleRequired(
                    "a publisher rule needs a signed file".to_owned(),
                ));
            }
        }
        _ => {
            return Err(GatewayError::ConsoleRequired(
                "only hash or publisher quick decisions are allowed".to_owned(),
            ));
        }
    }
    Ok(())
}

/// Every check except the revision, in order; returns the plan.
fn evaluate(
    state: &MgmtState,
    cfg: &ChannelConfig,
    req: &ApprovalRequest,
    approver: &Approver,
    channel: ChannelKind,
    outcome: ChannelOutcome,
    now_secs: i64,
) -> Result<Plan, GatewayError> {
    if !cfg.enabled.contains(&channel) {
        return Err(GatewayError::ChannelDisabled(channel));
    }
    if !is_decidable(req.status) {
        return Err(GatewayError::NotDecidable(req.status));
    }
    // Separation of duties: never the requester, whatever the channel.
    check_separation_of_duties(
        &SeparationOfDutiesPolicy::default(),
        &req.requester,
        None,
        &approver.identity,
    )
    .map_err(|e| GatewayError::SeparationOfDuties(e.to_string()))?;
    check_permissions(
        state,
        &approver.user.id,
        req,
        &required_permissions(req, cfg, outcome),
        now_secs,
    )?;
    let escalated = req.status == RequestStatus::Escalated;
    match outcome {
        ChannelOutcome::Reject => Ok(Plan {
            to: RequestStatus::Rejected,
            permission: if escalated {
                TransitionPermission::ApproveEscalated
            } else {
                TransitionPermission::Reject
            },
            resolution: Resolution::PolicyWorkingAsIntended,
            note: Some(cfg.quick_decision.reject_template.clone()),
            second_approval: false,
        }),
        ChannelOutcome::Approve => {
            approve_guardrail(cfg, req)?;
            let triggers = dual_control_triggers(cfg, req);
            let mut second_approval = false;
            if !triggers.is_empty() {
                let first_recorded = state
                    .approval_channels
                    .dual_control
                    .get(&req.id)
                    .is_some_and(|d| d.approval_1.is_some() && d.approval_2.is_none());
                if channel == ChannelKind::InboundWebhook || !escalated || !first_recorded {
                    return Err(GatewayError::DualControlRequired(triggers));
                }
                second_approval = true;
            }
            Ok(Plan {
                to: RequestStatus::Approved,
                permission: if escalated {
                    TransitionPermission::ApproveEscalated
                } else {
                    TransitionPermission::Approve
                },
                resolution: match cfg.quick_decision.method {
                    ApprovalMethod::Publisher => Resolution::RulePublisher,
                    _ => Resolution::RuleHash,
                },
                note: Some(format!(
                    "quick decision: {:?} rule at {:?} scope, {} day expiry",
                    cfg.quick_decision.method,
                    cfg.quick_decision.scope,
                    cfg.quick_decision.expiry_days
                )),
                second_approval,
            })
        }
    }
}

/// What a channel may offer `approver_id` for `req` right now.
#[must_use]
pub fn quick_offer(
    state: &MgmtState,
    cfg: &ChannelConfig,
    req: &ApprovalRequest,
    approver_id: &str,
    channel: ChannelKind,
) -> QuickOffer {
    let now = state.now_secs();
    let mut reasons = Vec::new();
    let approver = resolve_approver(state, &req.tenant_id, approver_id, channel);
    let mut check = |outcome| match &approver {
        Ok(a) => match evaluate(state, cfg, req, a, channel, outcome, now) {
            Ok(plan) => Some(plan.second_approval),
            Err(e) => {
                reasons.push(format!("{}: {e}", outcome_label(outcome)));
                None
            }
        },
        Err(e) => {
            reasons.push(format!("{}: {e}", outcome_label(outcome)));
            None
        }
    };
    let approve = check(ChannelOutcome::Approve);
    let reject = check(ChannelOutcome::Reject);
    QuickOffer {
        approve: approve.is_some(),
        reject: reject.is_some(),
        method: cfg.quick_decision.method,
        scope: cfg.quick_decision.scope,
        expiry_days: cfg.quick_decision.expiry_days,
        open_url: cfg.console_url(&req.id),
        dual_control_triggers: dual_control_triggers(cfg, req),
        second_approval: approve.unwrap_or(false),
        reasons,
    }
}

const fn outcome_label(o: ChannelOutcome) -> &'static str {
    o.as_str()
}

/// Decides `input.request_id` through a channel after re-checking every
/// rule the console enforces, then records `decided_via`, the approver and
/// the channel metadata on the request event, the admin audit log and the
/// channel ledger.
///
/// # Errors
///
/// [`GatewayError`] naming the first check that failed.
pub async fn decide_via_channel(
    state: &MgmtState,
    input: ChannelDecisionInput<'_>,
) -> Result<ChannelDecisionRecord, GatewayError> {
    let now = state.now_secs();
    let cfg = state.approval_channels.config(input.tenant_id);
    if !cfg.enabled.contains(&input.channel) {
        return Err(GatewayError::ChannelDisabled(input.channel));
    }
    let (req, _) = state
        .approvals
        .get_request(input.tenant_id, input.request_id)
        .ok_or(GatewayError::NotFound)?;
    if let Some(expected) = input.expected_revision
        && expected != req.revision
    {
        return Err(GatewayError::StaleRevision {
            expected,
            current: req.revision,
        });
    }
    let approver = resolve_approver(state, input.tenant_id, input.approver_id, input.channel)?;
    let plan = evaluate(
        state,
        &cfg,
        &req,
        &approver,
        input.channel,
        input.outcome,
        now,
    )?;

    // The dual-control second approval: distinct approver, human, role.
    let mut dual = None;
    if plan.second_approval {
        let mut dc = state
            .approval_channels
            .dual_control
            .get(&req.id)
            .unwrap_or_default();
        apply_dual_control_approval(
            &mut dc,
            &cfg.dual_control,
            &SeparationOfDutiesPolicy::default(),
            &req.requester,
            None,
            &approver.identity,
            input.channel.decided_via(),
            input.comment.clone(),
            now,
        )
        .map_err(|e| GatewayError::DualControl(e.to_string()))?;
        dual = Some(dc);
    }

    let decided_via = input.channel.decided_via();
    let actor = TransitionActor {
        actor_type: actor_type(input.channel),
        actor_id: approver.user.id.clone(),
        channel: decided_via,
        permissions: [plan.permission].into_iter().collect(),
    };
    let meta_summary = input.meta.summary();
    let event_comment = {
        let mut c = format!("decided via {}", input.channel.as_str());
        if !meta_summary.is_empty() {
            c.push_str(" (");
            c.push_str(&meta_summary);
            c.push(')');
        }
        if let Some(text) = input.comment.as_deref().filter(|t| !t.trim().is_empty()) {
            c.push_str(": ");
            c.push_str(text);
        }
        c
    };
    let event_id = state
        .try_next_id()
        .map_err(|e| GatewayError::Transition(e.to_owned()))?
        .to_string();
    let (updated, _event) = state
        .approvals
        .apply_transition(
            input.tenant_id,
            &req.id,
            &approver.identity,
            &actor,
            plan.to,
            // Bind to the snapshot the checks ran on.
            Some(req.revision),
            Some(plan.resolution),
            plan.note,
            Some(event_comment),
            event_id,
            now,
            true,
        )
        .map_err(map_op_error)?;
    if let Some(dc) = dual {
        state.approval_channels.dual_control.put(&req.id, dc);
    }

    let approve = input.outcome == ChannelOutcome::Approve;
    let record = ChannelDecisionRecord {
        tenant_id: input.tenant_id.to_owned(),
        request_id: updated.id.clone(),
        number: updated.number.clone(),
        channel: input.channel,
        decided_via,
        outcome: input.outcome,
        approver_id: approver.user.id.clone(),
        approver_display: approver.user.display_name.clone(),
        status: updated.status,
        revision: updated.revision,
        method: approve.then_some(cfg.quick_decision.method),
        scope: approve.then_some(cfg.quick_decision.scope),
        expiry_days: approve.then_some(cfg.quick_decision.expiry_days),
        second_approval: plan.second_approval,
        meta: input.meta.clone(),
        at: now,
    };
    state.approval_channels.record_decision(record.clone());

    audit_channel_event(
        state,
        AuditActor {
            tenant_id: input.tenant_id,
            actor_id: &approver.user.id,
            actor_display: &approver.user.display_name,
            actor_kind: if input.channel == ChannelKind::InboundWebhook {
                ActorKind::ServiceAccount
            } else {
                ActorKind::User
            },
        },
        &input.ctx,
        input.channel,
        if approve {
            "approval.approved"
        } else {
            "approval.denied"
        },
        AuditOutcome::Success,
        AuditSeverity::Notice,
        &updated.id,
        &updated.number,
        json!({
            "status": updated.status,
            "revision": updated.revision,
            "decided_via": decided_via,
            "channel": input.channel,
            "approver_id": approver.user.id,
            "meta": input.meta,
            "method": record.method,
            "scope": record.scope,
            "expiry_days": record.expiry_days,
            "second_approval": plan.second_approval,
        }),
        input.comment,
        input.meta.ticket_id.clone(),
    )
    .await
    .map_err(GatewayError::Audit)?;

    state.publish_live_event(
        input.tenant_id,
        "approval.updated",
        json!({
            "id": updated.id,
            "number": updated.number,
            "status": updated.status,
            "decided_via": decided_via,
        }),
    );
    Ok(record)
}

fn map_op_error(e: ApprovalOpError) -> GatewayError {
    match e {
        ApprovalOpError::NotFound => GatewayError::NotFound,
        ApprovalOpError::SeparationOfDuties(m) => GatewayError::SeparationOfDuties(m),
        ApprovalOpError::Transition(TransitionError::StaleRevision { expected, current }) => {
            GatewayError::StaleRevision { expected, current }
        }
        ApprovalOpError::Transition(e) => GatewayError::Transition(e.to_string()),
    }
}

/// Who an audit record is about.
#[derive(Clone, Copy, Debug)]
pub struct AuditActor<'a> {
    /// Tenant whose chain receives the record.
    pub tenant_id: &'a str,
    /// Actor id (user, integration or `anonymous`).
    pub actor_id: &'a str,
    /// Actor display name.
    pub actor_display: &'a str,
    /// Actor kind.
    pub actor_kind: ActorKind,
}

/// Writes one approval-channel admin audit record.
///
/// # Errors
///
/// The persistence error message.
#[allow(clippy::too_many_arguments)]
pub async fn audit_channel_event(
    state: &MgmtState,
    actor: AuditActor<'_>,
    ctx: &ChannelRequestContext,
    channel: ChannelKind,
    action: &str,
    outcome: AuditOutcome,
    severity: AuditSeverity,
    target_id: &str,
    target_display: &str,
    detail: Value,
    reason: Option<String>,
    ticket_ref: Option<String>,
) -> Result<(), String> {
    let tenant: Uuid7 = actor.tenant_id.parse().unwrap_or(state.root_tenant_id);
    state
        .record_audit(NewAuditRecord {
            tenant_id: tenant,
            on_behalf_of_tenant: None,
            actor_id: actor.actor_id.to_owned(),
            actor_kind: actor.actor_kind,
            actor_display: actor.actor_display.to_owned(),
            auth_method: ctx.auth_method,
            session_id: ctx.session_id.clone(),
            source_ip: ctx.source_ip.clone(),
            user_agent: ctx.user_agent.clone(),
            channel: match channel {
                ChannelKind::EmailLink | ChannelKind::MobilePwa => AuditChannel::Console,
                ChannelKind::TeamChat | ChannelKind::InboundWebhook => AuditChannel::Api,
            },
            action: action.to_owned(),
            category: AuditCategory::Approval,
            outcome,
            severity,
            target_type: "approval_request".to_owned(),
            target_id: target_id.to_owned(),
            target_display: target_display.to_owned(),
            before: None,
            after: Some(detail),
            reason,
            ticket_ref,
            request_id: ctx.request_id.clone(),
            correlation_id: None,
        })
        .await
        .map(|_| ())
        .map_err(|e| e.to_string())
}

/// What a shared surface (a chat card in a team channel) may offer before
/// the approver is known. The approver is checked again when they press a
/// button.
#[must_use]
pub fn channel_offer(
    state: &MgmtState,
    cfg: &ChannelConfig,
    req: &ApprovalRequest,
    channel: ChannelKind,
) -> QuickOffer {
    let mut reasons = Vec::new();
    let enabled = cfg.enabled.contains(&channel);
    if !enabled {
        reasons.push(GatewayError::ChannelDisabled(channel).to_string());
    }
    let decidable = is_decidable(req.status);
    if !decidable {
        reasons.push(GatewayError::NotDecidable(req.status).to_string());
    }
    let triggers = dual_control_triggers(cfg, req);
    let second_approval = !triggers.is_empty()
        && req.status == RequestStatus::Escalated
        && state
            .approval_channels
            .dual_control
            .get(&req.id)
            .is_some_and(|d| d.approval_1.is_some() && d.approval_2.is_none());
    let mut approve = enabled && decidable;
    if approve && let Err(e) = approve_guardrail(cfg, req) {
        reasons.push(format!("approve: {e}"));
        approve = false;
    }
    if approve && !triggers.is_empty() && !second_approval {
        reasons.push(format!(
            "approve: {}",
            GatewayError::DualControlRequired(triggers.clone())
        ));
        approve = false;
    }
    QuickOffer {
        approve,
        reject: enabled && decidable,
        method: cfg.quick_decision.method,
        scope: cfg.quick_decision.scope,
        expiry_days: cfg.quick_decision.expiry_days,
        open_url: cfg.console_url(&req.id),
        dual_control_triggers: triggers,
        second_approval,
        reasons,
    }
}

/// Issues the email links for one approver of `req`, only for the actions
/// the quick-decision offer allows them.
///
/// # Errors
///
/// [`GatewayError::ChannelDisabled`] when email links are off, and
/// [`GatewayError::ConsoleRequired`] when no quick action is allowed.
pub fn issue_email_links(
    state: &MgmtState,
    req: &ApprovalRequest,
    approver_id: &str,
) -> Result<super::email_links::IssuedLinks, GatewayError> {
    use super::email_links::{IssuedLinks, LinkAction, confirm_url};
    let cfg = state.approval_channels.config(&req.tenant_id);
    if !cfg.enabled.contains(&ChannelKind::EmailLink) {
        return Err(GatewayError::ChannelDisabled(ChannelKind::EmailLink));
    }
    let offer = quick_offer(state, &cfg, req, approver_id, ChannelKind::EmailLink);
    if !offer.approve && !offer.reject {
        return Err(GatewayError::ConsoleRequired(format!(
            "no quick action is available to this approver ({})",
            offer.reasons.join("; ")
        )));
    }
    let now = state.now_secs();
    let issue = |ok: bool, action| -> Result<Option<String>, GatewayError> {
        if !ok {
            return Ok(None);
        }
        state
            .approval_channels
            .email
            .issue(
                &req.tenant_id,
                &req.id,
                req.revision,
                approver_id,
                action,
                cfg.email.ttl_secs,
                now,
            )
            .map(Some)
            .map_err(|e| GatewayError::Transition(e.to_string()))
    };
    let approve_token = issue(offer.approve, LinkAction::Approve)?;
    let reject_token = issue(offer.reject, LinkAction::Reject)?;
    Ok(IssuedLinks {
        approve_url: approve_token
            .as_deref()
            .map(|t| confirm_url(&cfg.console_base_url, t)),
        reject_url: reject_token
            .as_deref()
            .map(|t| confirm_url(&cfg.console_base_url, t)),
        approve_token,
        reject_token,
        open_url: offer.open_url,
        expires_at: now.saturating_add(cfg.email.ttl_secs),
    })
}
