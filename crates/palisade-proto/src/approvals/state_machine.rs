//! Pure approval-request lifecycle state machine with compile-time transition
//! table, terminal-state immutability, and optimistic concurrency checks (#139).

#![forbid(unsafe_code)]

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

use super::model::{
    ActorType, ApprovalRequest, ApprovalRequestEvent, DecidedVia, RequestStatus, Resolution,
};

/// Permission required to perform a given state transition (#139, #142).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TransitionPermission {
    /// Soft-claim or unclaim an open request.
    Claim,
    /// Full approver decision permission.
    Approve,
    /// Delegated temporary approver permission (`approval.temporary.approve`).
    ApproveTemporary,
    /// Escalate a request to a second/senior approver.
    Escalate,
    /// Act on an escalated request (`approval.escalation.approve`).
    ApproveEscalated,
    /// Reject a request.
    Reject,
    /// Ignore (close silently) a request.
    Ignore,
    /// Merge a request into an existing application definition.
    MergeApplication,
    /// Requester withdrawing their own open request.
    Withdraw,
    /// Automated triage or repeat-approval engine action.
    TriageAutomate,
    /// End-user self-approval (#143).
    SelfApprove,
    /// Agent/server confirmation of rule delivery or execution failure.
    ApplyFulfillment,
    /// Early revocation of an active grant.
    Revoke,
    /// System expiry timer transition.
    SystemExpire,
}

/// Declarative side effects emitted by a legal state transition (#139).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SideEffect {
    /// Append an entry to the immutable admin audit log (#132).
    RecordAudit,
    /// Notify the requester (tray toast / email).
    NotifyRequester,
    /// Compile and publish the resulting rule or window.
    PublishRule,
    /// Issue a one-time Run Now token for execute/install approvals (#141).
    IssueRunNowToken,
    /// Create a hidden temporary rule awaiting full-admin review (#142).
    CreatePendingReviewGrant,
    /// Revoke an active or temporary grant on affected endpoints.
    RevokeGrant,
    /// Release any soft-claim held on the request.
    ReleaseClaim,
    /// Notify escalation recipients.
    NotifyEscalation,
    /// Surface a delivery/compile failure alert and return to queue.
    RaiseFailureAlert,
}

/// One legal edge in the approval lifecycle graph (#139).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TransitionRule {
    /// Required starting status.
    pub from: RequestStatus,
    /// Target status.
    pub to: RequestStatus,
    /// Permission required by the acting principal.
    pub permission: TransitionPermission,
    /// Side effects triggered when this transition commits.
    pub side_effects: &'static [SideEffect],
}

const AUDIT_ONLY: &[SideEffect] = &[SideEffect::RecordAudit];
const APPROVE_EFFECTS: &[SideEffect] = &[
    SideEffect::RecordAudit,
    SideEffect::ReleaseClaim,
    SideEffect::PublishRule,
    SideEffect::IssueRunNowToken,
    SideEffect::NotifyRequester,
];
const MERGE_EFFECTS: &[SideEffect] = &[
    SideEffect::RecordAudit,
    SideEffect::ReleaseClaim,
    SideEffect::PublishRule,
    SideEffect::NotifyRequester,
];
const TEMP_APPROVE_EFFECTS: &[SideEffect] = &[
    SideEffect::RecordAudit,
    SideEffect::ReleaseClaim,
    SideEffect::CreatePendingReviewGrant,
    SideEffect::NotifyRequester,
];
const REJECT_EFFECTS: &[SideEffect] = &[
    SideEffect::RecordAudit,
    SideEffect::ReleaseClaim,
    SideEffect::NotifyRequester,
];
const DISCARD_TEMP_EFFECTS: &[SideEffect] = &[
    SideEffect::RecordAudit,
    SideEffect::RevokeGrant,
    SideEffect::NotifyRequester,
];
const IGNORE_EFFECTS: &[SideEffect] = &[SideEffect::RecordAudit, SideEffect::ReleaseClaim];
const ESCALATE_EFFECTS: &[SideEffect] = &[
    SideEffect::RecordAudit,
    SideEffect::ReleaseClaim,
    SideEffect::NotifyEscalation,
    SideEffect::NotifyRequester,
];
const SEND_BACK_EFFECTS: &[SideEffect] = &[SideEffect::RecordAudit, SideEffect::ReleaseClaim];
const EXPIRE_EFFECTS: &[SideEffect] = &[
    SideEffect::RecordAudit,
    SideEffect::ReleaseClaim,
    SideEffect::NotifyRequester,
];
const WITHDRAW_EFFECTS: &[SideEffect] = &[SideEffect::RecordAudit, SideEffect::ReleaseClaim];
const FAIL_EFFECTS: &[SideEffect] = &[SideEffect::RecordAudit, SideEffect::RaiseFailureAlert];
const REVOKE_EFFECTS: &[SideEffect] = &[
    SideEffect::RecordAudit,
    SideEffect::RevokeGrant,
    SideEffect::NotifyRequester,
];

/// Complete compile-time table of legal approval status transitions (#139).
///
/// Terminal statuses (`Rejected`, `Ignored`, `Expired`, `Withdrawn`,
/// `Fulfilled`, `GrantExpired`, `Revoked`) intentionally have ZERO outgoing
/// entries.
pub const TRANSITIONS: &[TransitionRule] = &[
    // Pending -> ...
    TransitionRule {
        from: RequestStatus::Pending,
        to: RequestStatus::InReview,
        permission: TransitionPermission::Claim,
        side_effects: AUDIT_ONLY,
    },
    TransitionRule {
        from: RequestStatus::Pending,
        to: RequestStatus::Approved,
        permission: TransitionPermission::Approve,
        side_effects: APPROVE_EFFECTS,
    },
    TransitionRule {
        from: RequestStatus::Pending,
        to: RequestStatus::PendingReview,
        permission: TransitionPermission::ApproveTemporary,
        side_effects: TEMP_APPROVE_EFFECTS,
    },
    TransitionRule {
        from: RequestStatus::Pending,
        to: RequestStatus::AutoApproved,
        permission: TransitionPermission::TriageAutomate,
        side_effects: APPROVE_EFFECTS,
    },
    TransitionRule {
        from: RequestStatus::Pending,
        to: RequestStatus::SelfApproved,
        permission: TransitionPermission::SelfApprove,
        side_effects: APPROVE_EFFECTS,
    },
    TransitionRule {
        from: RequestStatus::Pending,
        to: RequestStatus::AddedToApplication,
        permission: TransitionPermission::MergeApplication,
        side_effects: MERGE_EFFECTS,
    },
    TransitionRule {
        from: RequestStatus::Pending,
        to: RequestStatus::Escalated,
        permission: TransitionPermission::Escalate,
        side_effects: ESCALATE_EFFECTS,
    },
    TransitionRule {
        from: RequestStatus::Pending,
        to: RequestStatus::Rejected,
        permission: TransitionPermission::Reject,
        side_effects: REJECT_EFFECTS,
    },
    TransitionRule {
        from: RequestStatus::Pending,
        to: RequestStatus::Ignored,
        permission: TransitionPermission::Ignore,
        side_effects: IGNORE_EFFECTS,
    },
    TransitionRule {
        from: RequestStatus::Pending,
        to: RequestStatus::Expired,
        permission: TransitionPermission::SystemExpire,
        side_effects: EXPIRE_EFFECTS,
    },
    TransitionRule {
        from: RequestStatus::Pending,
        to: RequestStatus::Withdrawn,
        permission: TransitionPermission::Withdraw,
        side_effects: WITHDRAW_EFFECTS,
    },
    // NotLearned -> ...
    TransitionRule {
        from: RequestStatus::NotLearned,
        to: RequestStatus::InReview,
        permission: TransitionPermission::Claim,
        side_effects: AUDIT_ONLY,
    },
    TransitionRule {
        from: RequestStatus::NotLearned,
        to: RequestStatus::Approved,
        permission: TransitionPermission::Approve,
        side_effects: APPROVE_EFFECTS,
    },
    TransitionRule {
        from: RequestStatus::NotLearned,
        to: RequestStatus::AddedToApplication,
        permission: TransitionPermission::MergeApplication,
        side_effects: MERGE_EFFECTS,
    },
    TransitionRule {
        from: RequestStatus::NotLearned,
        to: RequestStatus::Rejected,
        permission: TransitionPermission::Reject,
        side_effects: REJECT_EFFECTS,
    },
    TransitionRule {
        from: RequestStatus::NotLearned,
        to: RequestStatus::Ignored,
        permission: TransitionPermission::Ignore,
        side_effects: IGNORE_EFFECTS,
    },
    TransitionRule {
        from: RequestStatus::NotLearned,
        to: RequestStatus::Expired,
        permission: TransitionPermission::SystemExpire,
        side_effects: EXPIRE_EFFECTS,
    },
    // InReview -> ...
    TransitionRule {
        from: RequestStatus::InReview,
        to: RequestStatus::Pending,
        permission: TransitionPermission::Claim,
        side_effects: SEND_BACK_EFFECTS,
    },
    TransitionRule {
        from: RequestStatus::InReview,
        to: RequestStatus::Approved,
        permission: TransitionPermission::Approve,
        side_effects: APPROVE_EFFECTS,
    },
    TransitionRule {
        from: RequestStatus::InReview,
        to: RequestStatus::PendingReview,
        permission: TransitionPermission::ApproveTemporary,
        side_effects: TEMP_APPROVE_EFFECTS,
    },
    TransitionRule {
        from: RequestStatus::InReview,
        to: RequestStatus::AddedToApplication,
        permission: TransitionPermission::MergeApplication,
        side_effects: MERGE_EFFECTS,
    },
    TransitionRule {
        from: RequestStatus::InReview,
        to: RequestStatus::Escalated,
        permission: TransitionPermission::Escalate,
        side_effects: ESCALATE_EFFECTS,
    },
    TransitionRule {
        from: RequestStatus::InReview,
        to: RequestStatus::Rejected,
        permission: TransitionPermission::Reject,
        side_effects: REJECT_EFFECTS,
    },
    TransitionRule {
        from: RequestStatus::InReview,
        to: RequestStatus::Ignored,
        permission: TransitionPermission::Ignore,
        side_effects: IGNORE_EFFECTS,
    },
    TransitionRule {
        from: RequestStatus::InReview,
        to: RequestStatus::Expired,
        permission: TransitionPermission::SystemExpire,
        side_effects: EXPIRE_EFFECTS,
    },
    TransitionRule {
        from: RequestStatus::InReview,
        to: RequestStatus::Withdrawn,
        permission: TransitionPermission::Withdraw,
        side_effects: WITHDRAW_EFFECTS,
    },
    // Escalated -> {Approved, Rejected, Pending (sent back), Expired, Withdrawn}
    TransitionRule {
        from: RequestStatus::Escalated,
        to: RequestStatus::Approved,
        permission: TransitionPermission::ApproveEscalated,
        side_effects: APPROVE_EFFECTS,
    },
    TransitionRule {
        from: RequestStatus::Escalated,
        to: RequestStatus::Rejected,
        permission: TransitionPermission::ApproveEscalated,
        side_effects: REJECT_EFFECTS,
    },
    TransitionRule {
        from: RequestStatus::Escalated,
        to: RequestStatus::Pending,
        permission: TransitionPermission::ApproveEscalated,
        side_effects: SEND_BACK_EFFECTS,
    },
    TransitionRule {
        from: RequestStatus::Escalated,
        to: RequestStatus::Expired,
        permission: TransitionPermission::SystemExpire,
        side_effects: EXPIRE_EFFECTS,
    },
    TransitionRule {
        from: RequestStatus::Escalated,
        to: RequestStatus::Withdrawn,
        permission: TransitionPermission::Withdraw,
        side_effects: WITHDRAW_EFFECTS,
    },
    // PendingReview -> {Approved (kept/converted), AddedToApplication (merged), Rejected (discarded), GrantExpired, Revoked}
    TransitionRule {
        from: RequestStatus::PendingReview,
        to: RequestStatus::Approved,
        permission: TransitionPermission::Approve,
        side_effects: APPROVE_EFFECTS,
    },
    TransitionRule {
        from: RequestStatus::PendingReview,
        to: RequestStatus::AddedToApplication,
        permission: TransitionPermission::MergeApplication,
        side_effects: MERGE_EFFECTS,
    },
    TransitionRule {
        from: RequestStatus::PendingReview,
        to: RequestStatus::Rejected,
        permission: TransitionPermission::Reject,
        side_effects: DISCARD_TEMP_EFFECTS,
    },
    TransitionRule {
        from: RequestStatus::PendingReview,
        to: RequestStatus::GrantExpired,
        permission: TransitionPermission::SystemExpire,
        side_effects: EXPIRE_EFFECTS,
    },
    TransitionRule {
        from: RequestStatus::PendingReview,
        to: RequestStatus::Revoked,
        permission: TransitionPermission::Revoke,
        side_effects: REVOKE_EFFECTS,
    },
    // Approved / AutoApproved / SelfApproved / AddedToApplication -> fulfillment / lifecycle end
    TransitionRule {
        from: RequestStatus::Approved,
        to: RequestStatus::Fulfilled,
        permission: TransitionPermission::ApplyFulfillment,
        side_effects: AUDIT_ONLY,
    },
    TransitionRule {
        from: RequestStatus::Approved,
        to: RequestStatus::Failed,
        permission: TransitionPermission::ApplyFulfillment,
        side_effects: FAIL_EFFECTS,
    },
    TransitionRule {
        from: RequestStatus::Approved,
        to: RequestStatus::GrantExpired,
        permission: TransitionPermission::SystemExpire,
        side_effects: EXPIRE_EFFECTS,
    },
    TransitionRule {
        from: RequestStatus::Approved,
        to: RequestStatus::Revoked,
        permission: TransitionPermission::Revoke,
        side_effects: REVOKE_EFFECTS,
    },
    TransitionRule {
        from: RequestStatus::AutoApproved,
        to: RequestStatus::Fulfilled,
        permission: TransitionPermission::ApplyFulfillment,
        side_effects: AUDIT_ONLY,
    },
    TransitionRule {
        from: RequestStatus::AutoApproved,
        to: RequestStatus::Failed,
        permission: TransitionPermission::ApplyFulfillment,
        side_effects: FAIL_EFFECTS,
    },
    TransitionRule {
        from: RequestStatus::AutoApproved,
        to: RequestStatus::GrantExpired,
        permission: TransitionPermission::SystemExpire,
        side_effects: EXPIRE_EFFECTS,
    },
    TransitionRule {
        from: RequestStatus::AutoApproved,
        to: RequestStatus::Revoked,
        permission: TransitionPermission::Revoke,
        side_effects: REVOKE_EFFECTS,
    },
    TransitionRule {
        from: RequestStatus::SelfApproved,
        to: RequestStatus::Fulfilled,
        permission: TransitionPermission::ApplyFulfillment,
        side_effects: AUDIT_ONLY,
    },
    TransitionRule {
        from: RequestStatus::SelfApproved,
        to: RequestStatus::Failed,
        permission: TransitionPermission::ApplyFulfillment,
        side_effects: FAIL_EFFECTS,
    },
    TransitionRule {
        from: RequestStatus::SelfApproved,
        to: RequestStatus::GrantExpired,
        permission: TransitionPermission::SystemExpire,
        side_effects: EXPIRE_EFFECTS,
    },
    TransitionRule {
        from: RequestStatus::SelfApproved,
        to: RequestStatus::Revoked,
        permission: TransitionPermission::Revoke,
        side_effects: REVOKE_EFFECTS,
    },
    TransitionRule {
        from: RequestStatus::AddedToApplication,
        to: RequestStatus::Fulfilled,
        permission: TransitionPermission::ApplyFulfillment,
        side_effects: AUDIT_ONLY,
    },
    TransitionRule {
        from: RequestStatus::AddedToApplication,
        to: RequestStatus::Failed,
        permission: TransitionPermission::ApplyFulfillment,
        side_effects: FAIL_EFFECTS,
    },
    TransitionRule {
        from: RequestStatus::AddedToApplication,
        to: RequestStatus::Revoked,
        permission: TransitionPermission::Revoke,
        side_effects: REVOKE_EFFECTS,
    },
    // Failed -> return to queue for retry or close
    TransitionRule {
        from: RequestStatus::Failed,
        to: RequestStatus::Pending,
        permission: TransitionPermission::Claim,
        side_effects: SEND_BACK_EFFECTS,
    },
    TransitionRule {
        from: RequestStatus::Failed,
        to: RequestStatus::InReview,
        permission: TransitionPermission::Claim,
        side_effects: AUDIT_ONLY,
    },
    TransitionRule {
        from: RequestStatus::Failed,
        to: RequestStatus::Rejected,
        permission: TransitionPermission::Reject,
        side_effects: REJECT_EFFECTS,
    },
    TransitionRule {
        from: RequestStatus::Failed,
        to: RequestStatus::Ignored,
        permission: TransitionPermission::Ignore,
        side_effects: IGNORE_EFFECTS,
    },
    TransitionRule {
        from: RequestStatus::Failed,
        to: RequestStatus::Expired,
        permission: TransitionPermission::SystemExpire,
        side_effects: EXPIRE_EFFECTS,
    },
];

/// Principal attempting a state transition.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TransitionActor {
    /// Category of actor.
    pub actor_type: ActorType,
    /// Stable actor identifier.
    pub actor_id: String,
    /// Channel through which the transition was requested.
    pub channel: DecidedVia,
    /// Permissions held by the actor for this scope.
    pub permissions: BTreeSet<TransitionPermission>,
}

/// Parameters for a single state-machine transition attempt.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TransitionRequest {
    /// Optimistic concurrency guard: must equal `request.revision`.
    pub expected_revision: u64,
    /// Desired target status.
    pub to: RequestStatus,
    /// Optional resolution taxonomy (stored when closing).
    pub resolution: Option<Resolution>,
    /// Optional resolution note (required for `Resolution::Other` and `Resolution::Malicious`).
    pub resolution_note: Option<String>,
    /// Optional transition comment (required when escalating).
    pub comment: Option<String>,
    /// Deterministic event ID for the resulting [`ApprovalRequestEvent`].
    pub event_id: String,
    /// Transition timestamp (Unix seconds UTC).
    pub at_unix_secs: i64,
}

/// Output of a committed transition.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TransitionOutcome {
    /// Immutable timeline event to append.
    pub event: ApprovalRequestEvent,
    /// Declarative side effects the caller must execute.
    pub side_effects: &'static [SideEffect],
}

/// Why a state transition was rejected (maps to HTTP 409 / 403 / 422).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TransitionError {
    /// The request is already in a terminal state and is immutable.
    TerminalState(RequestStatus),
    /// Optimistic concurrency conflict: the caller's revision is stale.
    StaleRevision {
        /// Revision supplied by the caller.
        expected: u64,
        /// Current authoritative revision.
        current: u64,
    },
    /// No legal transition exists from `from` to `to`.
    IllegalTransition {
        /// Current status.
        from: RequestStatus,
        /// Attempted target status.
        to: RequestStatus,
    },
    /// Actor lacks the permission required by the matching transition rule.
    MissingPermission(TransitionPermission),
    /// Resolution requires a non-empty `resolution_note`.
    MissingResolutionNote(Resolution),
    /// Transition requires a non-empty comment/reason (for example escalation).
    MissingReason(&'static str),
    /// Cannot reopen a request that is not yet in a terminal state.
    NotTerminal(RequestStatus),
}

crate::impl_display_error!(TransitionError, |s, f| match s {
    Self::TerminalState(st) => {
        write!(
            f,
            "request is in terminal status '{}' and cannot transition",
            st.as_str()
        )
    }
    Self::StaleRevision { expected, current } => write!(
        f,
        "optimistic concurrency conflict: expected revision {expected}, current is {current}"
    ),
    Self::IllegalTransition { from, to } => write!(
        f,
        "illegal approval transition from '{}' to '{}'",
        from.as_str(),
        to.as_str()
    ),
    Self::MissingPermission(perm) => {
        write!(f, "actor lacks required transition permission {perm:?}")
    }
    Self::MissingResolutionNote(res) => {
        write!(f, "resolution {res:?} requires a non-empty resolution_note")
    }
    Self::MissingReason(ctx) => write!(f, "{ctx} requires a non-empty reason/comment"),
    Self::NotTerminal(st) => write!(
        f,
        "only terminal requests may be reopened (current status '{}')",
        st.as_str()
    ),
});

/// Looks up the transition rule for `(from, to)` in [`TRANSITIONS`].
#[must_use]
pub fn find_rule(from: RequestStatus, to: RequestStatus) -> Option<&'static TransitionRule> {
    TRANSITIONS
        .iter()
        .find(|rule| rule.from == from && rule.to == to)
}

/// Applies a validated transition to `request`, mutating it only on success.
///
/// Guarantees:
/// - Terminal states are strictly immutable (`TerminalState`).
/// - Stale revisions fail without mutating `request` (`StaleRevision`).
/// - Every legal transition increments `request.revision` by exactly 1 and
///   returns an immutable [`ApprovalRequestEvent`] plus its declarative
///   [`SideEffect`] slice.
pub fn transition(
    request: &mut ApprovalRequest,
    req: TransitionRequest,
    actor: &TransitionActor,
) -> Result<TransitionOutcome, TransitionError> {
    let from = request.status;

    if from.is_terminal() {
        return Err(TransitionError::TerminalState(from));
    }

    if req.expected_revision != request.revision {
        return Err(TransitionError::StaleRevision {
            expected: req.expected_revision,
            current: request.revision,
        });
    }

    let rule =
        find_rule(from, req.to).ok_or(TransitionError::IllegalTransition { from, to: req.to })?;

    if !actor.permissions.contains(&rule.permission) {
        return Err(TransitionError::MissingPermission(rule.permission));
    }

    if req.to == RequestStatus::Escalated
        && req.comment.as_deref().is_none_or(|c| c.trim().is_empty())
    {
        return Err(TransitionError::MissingReason("escalation"));
    }

    if let Some(res) = req.resolution
        && res.requires_note()
        && req
            .resolution_note
            .as_deref()
            .is_none_or(|n| n.trim().is_empty())
    {
        return Err(TransitionError::MissingResolutionNote(res));
    }

    let next_revision = request.revision.saturating_add(1);
    request.status = req.to;
    request.revision = next_revision;
    request.updated_at_unix_secs = req.at_unix_secs;

    if request.first_response_at_unix_secs.is_none()
        && req.to != RequestStatus::Pending
        && req.to != RequestStatus::NotLearned
    {
        request.first_response_at_unix_secs = Some(req.at_unix_secs);
    }

    if rule.side_effects.contains(&SideEffect::ReleaseClaim) {
        request.claimed_by = None;
        request.claimed_until_unix_secs = None;
    } else if req.to == RequestStatus::InReview {
        request.claimed_by = Some(actor.actor_id.clone());
    }

    if matches!(
        req.to,
        RequestStatus::Approved
            | RequestStatus::AutoApproved
            | RequestStatus::SelfApproved
            | RequestStatus::AddedToApplication
            | RequestStatus::Rejected
            | RequestStatus::Ignored
            | RequestStatus::Expired
            | RequestStatus::Withdrawn
    ) {
        request.decided_via = Some(actor.channel);
        request.decided_by = Some(actor.actor_id.clone());
        if request.resolved_at_unix_secs.is_none() {
            request.resolved_at_unix_secs = Some(req.at_unix_secs);
        }
    }

    if let Some(res) = req.resolution {
        request.resolution = Some(res);
    }
    if req.resolution_note.is_some() {
        request.resolution_note = req.resolution_note;
    }

    let event = ApprovalRequestEvent {
        event_id: req.event_id,
        request_id: request.id.clone(),
        revision: next_revision,
        actor_type: actor.actor_type,
        actor_id: actor.actor_id.clone(),
        channel: actor.channel,
        from_status: from,
        to_status: req.to,
        resolution: req.resolution,
        comment: req.comment,
        at_unix_secs: req.at_unix_secs,
    };

    Ok(TransitionOutcome {
        event,
        side_effects: rule.side_effects,
    })
}

/// Reopens a terminal request as a brand-new `Pending` request linked via
/// `reopened_from`, leaving the terminal request untouched (#139).
pub fn reopen_request(
    closed: &ApprovalRequest,
    new_id: String,
    new_number: String,
    now_unix_secs: i64,
) -> Result<ApprovalRequest, TransitionError> {
    if !closed.status.is_terminal() {
        return Err(TransitionError::NotTerminal(closed.status));
    }
    let mut reopened = closed.clone();
    reopened.id = new_id;
    reopened.number = new_number;
    reopened.status = RequestStatus::Pending;
    reopened.revision = 1;
    reopened.claimed_by = None;
    reopened.claimed_until_unix_secs = None;
    reopened.decided_via = None;
    reopened.decided_by = None;
    reopened.resolution = None;
    reopened.resolution_note = None;
    reopened.exception = None;
    reopened.reopened_from = Some(closed.id.clone());
    reopened.created_at_unix_secs = now_unix_secs;
    reopened.updated_at_unix_secs = now_unix_secs;
    reopened.first_response_at_unix_secs = None;
    reopened.resolved_at_unix_secs = None;
    Ok(reopened)
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;
    use crate::approvals::model::{
        AggregationKey, DeviceContext, RequestPriority, RequestType, RequesterIdentity,
    };

    fn all_permissions() -> BTreeSet<TransitionPermission> {
        [
            TransitionPermission::Claim,
            TransitionPermission::Approve,
            TransitionPermission::ApproveTemporary,
            TransitionPermission::Escalate,
            TransitionPermission::ApproveEscalated,
            TransitionPermission::Reject,
            TransitionPermission::Ignore,
            TransitionPermission::MergeApplication,
            TransitionPermission::Withdraw,
            TransitionPermission::TriageAutomate,
            TransitionPermission::SelfApprove,
            TransitionPermission::ApplyFulfillment,
            TransitionPermission::Revoke,
            TransitionPermission::SystemExpire,
        ]
        .into_iter()
        .collect()
    }

    fn sample_request(status: RequestStatus) -> ApprovalRequest {
        ApprovalRequest {
            id: "req-uuid-1".to_owned(),
            number: "REQ-000001".to_owned(),
            tenant_id: "tenant-1".to_owned(),
            computer_id: "comp-1".to_owned(),
            computer_group_id: "grp-1".to_owned(),
            agent_version: "0.1.0".to_owned(),
            policy_id: "pol-1".to_owned(),
            policy_version: 1,
            rule_id: Some("rule-deny".to_owned()),
            decision_trace_ref: None,
            request_type: RequestType::Execute,
            status,
            revision: 1,
            priority: RequestPriority::Normal,
            aggregation_key: AggregationKey::compute_for_file(
                "tenant-1",
                RequestType::Execute,
                "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            ),
            requester: RequesterIdentity::default(),
            device: DeviceContext::default(),
            file_identity: None,
            process_context: None,
            reason: "Need tool for project".to_owned(),
            submit_count: 1,
            claimed_by: None,
            claimed_until_unix_secs: None,
            decided_via: None,
            decided_by: None,
            resolution: None,
            resolution_note: None,
            exception: None,
            reopened_from: None,
            resubmitted_from: None,
            legal_hold: false,
            created_at_unix_secs: 1_700_000_000,
            updated_at_unix_secs: 1_700_000_000,
            first_response_at_unix_secs: None,
            resolved_at_unix_secs: None,
        }
    }

    fn super_actor() -> TransitionActor {
        TransitionActor {
            actor_type: ActorType::User,
            actor_id: "admin-1".to_owned(),
            channel: DecidedVia::Console,
            permissions: all_permissions(),
        }
    }

    #[test]
    fn no_terminal_state_has_outgoing_rules_in_table() {
        for rule in TRANSITIONS {
            assert!(
                !rule.from.is_terminal(),
                "terminal status {:?} must not have outgoing transition to {:?}",
                rule.from,
                rule.to
            );
        }
    }

    #[test]
    fn optimistic_concurrency_rejects_stale_revision_without_mutating() {
        let mut req = sample_request(RequestStatus::Pending);
        let actor = super_actor();
        let err = transition(
            &mut req,
            TransitionRequest {
                expected_revision: 99,
                to: RequestStatus::InReview,
                resolution: None,
                resolution_note: None,
                comment: None,
                event_id: "evt-1".to_owned(),
                at_unix_secs: 1_700_000_010,
            },
            &actor,
        )
        .unwrap_err();
        assert_eq!(
            err,
            TransitionError::StaleRevision {
                expected: 99,
                current: 1
            }
        );
        assert_eq!(req.status, RequestStatus::Pending);
        assert_eq!(req.revision, 1);
    }

    #[test]
    fn reopen_creates_linked_pending_request_from_terminal_only() {
        let pending = sample_request(RequestStatus::Pending);
        assert_eq!(
            reopen_request(&pending, "req-2".into(), "REQ-000002".into(), 100),
            Err(TransitionError::NotTerminal(RequestStatus::Pending))
        );

        let rejected = sample_request(RequestStatus::Rejected);
        let reopened = reopen_request(&rejected, "req-2".into(), "REQ-000002".into(), 200).unwrap();
        assert_eq!(reopened.status, RequestStatus::Pending);
        assert_eq!(reopened.reopened_from.as_deref(), Some("req-uuid-1"));
        assert_eq!(reopened.revision, 1);
    }

    #[test]
    fn escalation_requires_comment_and_malicious_requires_note() {
        let mut req = sample_request(RequestStatus::Pending);
        let actor = super_actor();

        let err = transition(
            &mut req,
            TransitionRequest {
                expected_revision: 1,
                to: RequestStatus::Escalated,
                resolution: None,
                resolution_note: None,
                comment: Some("   ".to_owned()),
                event_id: "evt-1".to_owned(),
                at_unix_secs: 1_700_000_010,
            },
            &actor,
        )
        .unwrap_err();
        assert_eq!(err, TransitionError::MissingReason("escalation"));

        let err2 = transition(
            &mut req,
            TransitionRequest {
                expected_revision: 1,
                to: RequestStatus::Rejected,
                resolution: Some(Resolution::Malicious),
                resolution_note: None,
                comment: None,
                event_id: "evt-2".to_owned(),
                at_unix_secs: 1_700_000_020,
            },
            &actor,
        )
        .unwrap_err();
        assert_eq!(
            err2,
            TransitionError::MissingResolutionNote(Resolution::Malicious)
        );
    }

    fn status_strategy() -> impl Strategy<Value = RequestStatus> {
        prop::sample::select(RequestStatus::ALL.to_vec())
    }

    proptest! {
        #[test]
        fn proptest_random_transition_sequences_preserve_invariants(
            initial in status_strategy(),
            targets in prop::collection::vec(status_strategy(), 1..40),
        ) {
            let mut req = sample_request(initial);
            let actor = super_actor();

            for (ts, (step, target)) in (1_700_000_001i64..).zip(targets.into_iter().enumerate()) {
                let prev_status = req.status;
                let prev_rev = req.revision;
                let res = transition(
                    &mut req,
                    TransitionRequest {
                        expected_revision: prev_rev,
                        to: target,
                        resolution: None,
                        resolution_note: None,
                        comment: Some("automated transition reason".to_owned()),
                        event_id: format!("evt-{step}"),
                        at_unix_secs: ts,
                    },
                    &actor,
                );

                if prev_status.is_terminal() {
                    prop_assert_eq!(res, Err(TransitionError::TerminalState(prev_status)));
                    prop_assert_eq!(req.status, prev_status);
                    prop_assert_eq!(req.revision, prev_rev);
                } else if let Some(rule) = find_rule(prev_status, target) {
                    let outcome = res.expect("listed rule should succeed with full permissions");
                    prop_assert_eq!(req.status, target);
                    prop_assert_eq!(req.revision, prev_rev + 1);
                    prop_assert_eq!(outcome.event.from_status, prev_status);
                    prop_assert_eq!(outcome.event.to_status, target);
                    prop_assert_eq!(outcome.event.revision, req.revision);
                    prop_assert_eq!(outcome.side_effects, rule.side_effects);
                } else {
                    prop_assert_eq!(
                        res,
                        Err(TransitionError::IllegalTransition {
                            from: prev_status,
                            to: target,
                        })
                    );
                    prop_assert_eq!(req.status, prev_status);
                    prop_assert_eq!(req.revision, prev_rev);
                }
            }
        }
    }
}
