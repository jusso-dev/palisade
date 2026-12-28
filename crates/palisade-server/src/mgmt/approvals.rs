//! Approval workflow, offline Challenge/Response, and Armed Install routes and
//! stores (#121, #123, #139-#142).
//!
//! Re-uses the pure approval state machine, separation-of-duties checks,
//! SLA calculator, Challenge/Response engine, and Armed Install validator from
//! [`palisade_proto::approvals`], wiring them into tenant-isolated RBAC,
//! hash-chained `admin_audit` logging, and live SSE broadcasts.

#![forbid(unsafe_code)]

use crate::mgmt::tracked::{Part, StoredKey, Tracked, part, part_value};
use std::collections::{BTreeMap, BTreeSet};

use axum::Router;
use axum::body::Bytes;
use axum::extract::{Path, RawQuery, State};
use axum::http::{HeaderMap, Method, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use palisade_proto::approvals::armed_install::{MAX_ARM_WINDOW_SECS, MIN_ARM_WINDOW_SECS};
use palisade_proto::approvals::governance::{
    ApproverIdentity, check_separation_of_duties, compute_sla_state,
};
use palisade_proto::approvals::{
    ActorType, AggregationKey, ApprovalMethod, ApprovalRequest, ApprovalRequestEvent,
    ApprovalScope, ArmedInstall, BusinessCalendar, ChallengeAction, ChallengeCode, ChildrenPolicy,
    DecidedVia, DeviceContext, FileIdentitySnapshot, GrantPeriod, GrantSpec, RequestPriority,
    RequestStatus, RequestType, RequesterIdentity, Resolution, SeparationOfDutiesPolicy, SlaPolicy,
    SlaState, TenantCrKey, TransitionActor, TransitionError, TransitionPermission,
    TransitionRequest, transition,
};
use palisade_proto::events::Uuid7;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use super::MgmtState;
use super::audit::{AuditCategory, AuditOutcome, AuditSeverity};
use super::auth::Principal;
use super::fleet::retention::RetentionHoldSet;
use super::routes::{
    RouteAccess, audit_action_required, authorize_request, decode_json_body,
    forbidden_missing_perm, next_id_or_500, parse_query_map, problem_resp,
};

/// Seconds in one calendar day for retention cutoff arithmetic.
const SECS_PER_DAY: i64 = 86_400;

/// Summary of expired approval artefacts pruned in one retention sweep.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ApprovalPruneReport {
    /// Decided/terminal approval requests removed (along with their event histories).
    pub requests: usize,
    /// Terminal armed-install records removed.
    pub armed_installs: usize,
    /// Expired Challenge/Response log entries removed.
    pub challenge_responses: usize,
}

impl ApprovalPruneReport {
    /// Total approval artefacts removed across all collections.
    #[must_use]
    pub const fn total(self) -> usize {
        self.requests + self.armed_installs + self.challenge_responses
    }
}

/// Maximum length of a Challenge/Response or Armed Install reason (#121, #123).
const MAX_REASON_LEN: usize = 1024;

/// Maximum offline Challenge/Response grant horizon in days (#121).
const MAX_CR_HORIZON_DAYS: u16 = 30;

/// Audit record of one Challenge/Response helpdesk answer (#121).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ChallengeResponseRecord {
    /// Unique record ID.
    pub id: String,
    /// Owning tenant ID.
    pub tenant_id: String,
    /// Target endpoint ID.
    pub endpoint_id: String,
    /// 6-character endpoint short ID.
    pub endpoint_short_id: String,
    /// Challenge code (`NNNN-NNNN`).
    pub challenge_code: String,
    /// SHA-256 hex digest of the issued response code (plaintext is never stored).
    pub response_code_hash: String,
    /// Granted action (`run` or `elevate`).
    pub action: ChallengeAction,
    /// Child-process inheritance policy.
    pub children_policy: ChildrenPolicy,
    /// Grant duration specification.
    pub grant_period: GrantPeriod,
    /// Helpdesk operator ID.
    pub issuer_id: String,
    /// Mandatory justification reason.
    pub reason: String,
    /// Optional ticket reference.
    pub ticket_ref: Option<String>,
    /// Unix timestamp (seconds UTC) when issued.
    pub issued_at_unix_secs: i64,
}

/// Lifecycle state of an armed install session (#123).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ArmedInstallStatus {
    /// Armed and waiting for the exact installer SHA-256 to launch.
    Armed,
    /// Triggered and running an active chained installer session.
    Active,
    /// Completed normally.
    Ended,
    /// Arm window expired without firing.
    Expired,
    /// Revoked early by an administrator.
    Revoked,
}

/// Stored armed install session bound to one tenant and one endpoint (#123).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ArmedInstallRecord {
    /// Owning tenant ID.
    pub tenant_id: String,
    /// Validated `palisade-proto` armed install definition.
    pub armed: ArmedInstall,
    /// Lowercase hex SHA-256 of the approved installer.
    pub file_sha256_hex: String,
    /// Current status.
    pub status: ArmedInstallStatus,
    /// Revoking actor ID, if revoked early.
    pub revoked_by: Option<String>,
}

/// Workbench rule-draft preview returned to an approver before committing (#141).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RuleDraftPreview {
    /// Approval request ID.
    pub request_id: String,
    /// Chosen approval method (`hash`, `publisher`, `path`, `install_window`, etc.).
    pub method: ApprovalMethod,
    /// Chosen rule scope (`computer`, `computer_group`, `tenant`).
    pub scope: ApprovalScope,
    /// Strength classification (`strong`, `medium`, `weak`).
    pub strength: &'static str,
    /// Whether two-person dual control is recommended/required for this scope.
    pub dual_control_recommended: bool,
    /// Generated policy criterion summary.
    pub match_criteria: Value,
    /// Advisory lint warnings shown in the workbench.
    pub warnings: Vec<String>,
}

/// In-memory tenant-scoped store backing approvals, Challenge/Response, and
/// armed install sessions (#121, #123, #139-#142).
#[derive(Debug, Default)]
pub struct ApprovalStore {
    requests: Tracked<BTreeMap<String, ApprovalRequest>>,
    events: Tracked<BTreeMap<String, Vec<ApprovalRequestEvent>>>,
    seq_by_tenant: Tracked<BTreeMap<String, u64>>,
    cr_keys: Tracked<BTreeMap<String, StoredKey>>,
    cr_log: Tracked<Vec<ChallengeResponseRecord>>,
    armed_installs: Tracked<BTreeMap<String, ArmedInstallRecord>>,
}

impl ApprovalStore {
    /// The stored state (ADR 0023).
    pub(crate) fn parts(&self) -> Vec<Part<'_>> {
        vec![
            part!(self.requests, "approval", self, |_, v| Some(
                v.tenant_id.clone()
            ))
            .readable(),
            part!(self.events, "approval_events", self, |_, _| None).readable(),
            part!(self.seq_by_tenant, "approval_number", self, |k, _| Some(
                k.clone()
            ))
            .readable(),
            part!(self.cr_keys, "response_key", self, |k, _| Some(k.clone())),
            part_value!(self.cr_log, "response_log", self),
            part!(self.armed_installs, "armed_install", self, |_, v| Some(
                v.tenant_id.clone()
            )),
        ]
    }

    /// Returns (or deterministically initializes) the tenant's Challenge/Response
    /// master key `K_tenant_cr` (#121).
    pub fn tenant_cr_key(&self, tenant_id: &str) -> Result<TenantCrKey, &'static str> {
        let mut keys = self.cr_keys.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(existing) = keys.get(tenant_id) {
            return Ok(TenantCrKey::from_bytes(*existing.0));
        }
        let generated = TenantCrKey::generate().map_err(|_| "failed to generate tenant C/R key")?;
        keys.insert(
            tenant_id.to_owned(),
            StoredKey((*generated.as_bytes()).into()),
        );
        Ok(generated)
    }

    /// Installs a deterministic tenant C/R key (useful for tests & KMS bootstrap).
    pub fn set_tenant_cr_key(&self, tenant_id: &str, key: TenantCrKey) {
        let mut keys = self.cr_keys.lock().unwrap_or_else(|e| e.into_inner());
        keys.insert(tenant_id.to_owned(), StoredKey((*key.as_bytes()).into()));
    }

    /// Creates a new approval request in `Pending` status for `tenant_id`.
    pub fn create_request(
        &self,
        tenant_id: &str,
        id: Uuid7,
        input: CreateApprovalInput,
        now_secs: i64,
    ) -> ApprovalRequest {
        let mut seqs = self.seq_by_tenant.lock().unwrap_or_else(|e| e.into_inner());
        let next_num = seqs.entry(tenant_id.to_owned()).or_insert(0);
        *next_num = next_num.saturating_add(1);
        let number = format!("REQ-{:06}", *next_num);
        drop(seqs);

        let id_str = id.to_string();
        let sha = input
            .file_sha256
            .as_deref()
            .map(str::trim)
            .filter(|s| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()))
            .unwrap_or("0000000000000000000000000000000000000000000000000000000000000000");
        let agg = AggregationKey::compute_for_file(tenant_id, input.request_type, sha);

        let file_identity = Some(FileIdentitySnapshot {
            path: input.file_path.clone(),
            file_name: input.file_name.clone(),
            sha256: sha.to_ascii_lowercase(),
            signer_cn: input.publisher.clone(),
            company: input.publisher.clone(),
            is_signed: input.publisher.as_deref().is_some_and(|p| !p.is_empty()),
            ..FileIdentitySnapshot::default()
        });

        let req = ApprovalRequest {
            id: id_str.clone(),
            number,
            tenant_id: tenant_id.to_owned(),
            computer_id: input.computer_id,
            computer_group_id: input.computer_group_id,
            agent_version: input.agent_version.unwrap_or_else(|| "0.1.0".to_owned()),
            policy_id: input.policy_id.unwrap_or_else(|| "default".to_owned()),
            policy_version: input.policy_version.unwrap_or(1),
            rule_id: input.rule_id,
            decision_trace_ref: None,
            request_type: input.request_type,
            status: RequestStatus::Pending,
            revision: 1,
            priority: input.priority,
            aggregation_key: agg,
            requester: RequesterIdentity {
                user_sid: input.requester_sid,
                user_upn: input.requester_upn,
                user_display_name: input.requester_display_name,
                email: input.requester_email,
                ..RequesterIdentity::default()
            },
            device: DeviceContext {
                hostname: input.hostname,
                ..DeviceContext::default()
            },
            file_identity,
            process_context: None,
            reason: input.reason,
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
            created_at_unix_secs: now_secs,
            updated_at_unix_secs: now_secs,
            first_response_at_unix_secs: None,
            resolved_at_unix_secs: None,
        };

        let init_event = ApprovalRequestEvent {
            event_id: format!("{id_str}-created"),
            request_id: id_str.clone(),
            revision: 1,
            actor_type: ActorType::User,
            actor_id: req.requester.user_sid.clone(),
            channel: DecidedVia::Console,
            from_status: RequestStatus::Pending,
            to_status: RequestStatus::Pending,
            resolution: None,
            comment: Some(req.reason.clone()),
            at_unix_secs: now_secs,
        };

        self.requests
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(id_str.clone(), req.clone());
        self.events
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(id_str, vec![init_event]);
        req
    }

    /// Lists all approval requests for `tenant_id`, optionally filtered by status.
    #[must_use]
    pub fn list_requests(
        &self,
        tenant_id: &str,
        status_filter: Option<RequestStatus>,
    ) -> Vec<ApprovalRequest> {
        let guard = self.requests.lock().unwrap_or_else(|e| e.into_inner());
        let mut out: Vec<ApprovalRequest> = guard
            .values()
            .filter(|r| r.tenant_id == tenant_id && status_filter.is_none_or(|st| r.status == st))
            .cloned()
            .collect();
        out.sort_by_key(|a| std::cmp::Reverse(a.created_at_unix_secs));
        out
    }

    /// Counts open (`Pending` / `InReview` / `Escalated`) requests for `tenant_id`.
    #[must_use]
    pub fn count_open(&self, tenant_id: &str) -> usize {
        self.requests
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .values()
            .filter(|r| {
                r.tenant_id == tenant_id
                    && matches!(
                        r.status,
                        RequestStatus::Pending
                            | RequestStatus::InReview
                            | RequestStatus::Escalated
                            | RequestStatus::PendingReview
                    )
            })
            .count()
    }

    /// Fetches one approval request and its immutable event history for `tenant_id`.
    #[must_use]
    pub fn get_request(
        &self,
        tenant_id: &str,
        id: &str,
    ) -> Option<(ApprovalRequest, Vec<ApprovalRequestEvent>)> {
        let req = self
            .requests
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(id)
            .filter(|r| r.tenant_id == tenant_id)?
            .clone();
        let evs = self
            .events
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(id)
            .cloned()
            .unwrap_or_default();
        Some((req, evs))
    }

    /// Applies a state-machine transition with separation-of-duties checks.
    #[allow(clippy::too_many_arguments)]
    pub fn apply_transition(
        &self,
        tenant_id: &str,
        id: &str,
        approver: &ApproverIdentity,
        actor: &TransitionActor,
        to: RequestStatus,
        expected_revision: Option<u64>,
        resolution: Option<Resolution>,
        resolution_note: Option<String>,
        comment: Option<String>,
        event_id: String,
        now_secs: i64,
        enforce_sod: bool,
    ) -> Result<(ApprovalRequest, ApprovalRequestEvent), ApprovalOpError> {
        let mut guard = self.requests.lock().unwrap_or_else(|e| e.into_inner());
        let Some(req) = guard.get_mut(id).filter(|r| r.tenant_id == tenant_id) else {
            return Err(ApprovalOpError::NotFound);
        };

        if enforce_sod {
            check_separation_of_duties(
                &SeparationOfDutiesPolicy::default(),
                &req.requester,
                None,
                approver,
            )
            .map_err(|e| ApprovalOpError::SeparationOfDuties(e.to_string()))?;
        }

        let exp_rev = expected_revision.unwrap_or(req.revision);
        let t_req = TransitionRequest {
            expected_revision: exp_rev,
            to,
            resolution,
            resolution_note,
            comment,
            event_id,
            at_unix_secs: now_secs,
        };

        let outcome = transition(req, t_req, actor).map_err(ApprovalOpError::Transition)?;
        let updated = req.clone();
        drop(guard);

        self.events
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .entry(id.to_owned())
            .or_default()
            .push(outcome.event.clone());
        Ok((updated, outcome.event))
    }

    /// Records a Challenge/Response log entry.
    pub fn record_cr(&self, rec: ChallengeResponseRecord) {
        self.cr_log
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(rec);
    }

    /// Lists Challenge/Response records for `tenant_id`.
    #[must_use]
    pub fn list_cr_log(&self, tenant_id: &str) -> Vec<ChallengeResponseRecord> {
        self.cr_log
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .filter(|r| r.tenant_id == tenant_id)
            .cloned()
            .collect()
    }

    /// Inserts a validated armed install session.
    pub fn insert_armed_install(&self, rec: ArmedInstallRecord) {
        self.armed_installs
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(rec.armed.id.clone(), rec);
    }

    /// Lists armed install sessions for `tenant_id`.
    #[must_use]
    pub fn list_armed_installs(&self, tenant_id: &str) -> Vec<ArmedInstallRecord> {
        self.armed_installs
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .values()
            .filter(|r| r.tenant_id == tenant_id)
            .cloned()
            .collect()
    }

    /// Revokes an armed install session for `tenant_id`.
    pub fn revoke_armed_install(
        &self,
        tenant_id: &str,
        id: &str,
        revoked_by: &str,
    ) -> Option<ArmedInstallRecord> {
        let mut guard = self
            .armed_installs
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let rec = guard.get_mut(id).filter(|r| r.tenant_id == tenant_id)?;
        rec.status = ArmedInstallStatus::Revoked;
        rec.revoked_by = Some(revoked_by.to_owned());
        Some(rec.clone())
    }

    /// Sets or clears the per-request `legal_hold` flag on an approval request.
    /// Returns `true` if the request existed in `tenant_id`.
    pub fn set_request_legal_hold(&self, tenant_id: &str, id: &str, held: bool) -> bool {
        let mut guard = self.requests.lock().unwrap_or_else(|e| e.into_inner());
        let Some(req) = guard.get_mut(id).filter(|r| r.tenant_id == tenant_id) else {
            return false;
        };
        req.legal_hold = held;
        true
    }

    #[cfg(test)]
    pub(crate) fn set_request_exception(
        &self,
        tenant_id: &str,
        id: &str,
        exception: Option<palisade_proto::approvals::ExceptionMeta>,
    ) -> bool {
        let mut guard = self.requests.lock().unwrap_or_else(|e| e.into_inner());
        let Some(req) = guard.get_mut(id).filter(|r| r.tenant_id == tenant_id) else {
            return false;
        };
        req.exception = exception;
        true
    }

    /// Prunes decided/terminal approval requests (and their event histories),
    /// terminal armed-install sessions, and expired Challenge/Response log
    /// entries in `tenant_id` strictly older than `retention_days` at
    /// `now_secs`.
    ///
    /// - `retention_days == 0` is treated as disabled and prunes nothing.
    /// - Open/pending approval requests (`Pending`, `InReview`, `Escalated`,
    ///   `PendingReview`, `NotLearned`) and active armed installs (`Armed`,
    ///   `Active`) are NEVER pruned.
    /// - Approved requests with an exception retain the exception's
    ///   `review_by_unix_secs` in their retention horizon (never pruned before
    ///   `review_by_unix_secs + approvals_days`).
    /// - Records flagged `legal_hold == true`, armed installs linked to open or
    ///   held approval requests, or records covered by `holds` (tenant, direct
    ///   device, direct or ancestor group, or matching user hold) are NEVER
    ///   pruned.
    pub(crate) fn prune_expired(
        &self,
        tenant_id: &str,
        retention_days: u32,
        now_secs: i64,
        holds: &RetentionHoldSet,
    ) -> ApprovalPruneReport {
        if retention_days == 0 || holds.hold_all {
            return ApprovalPruneReport::default();
        }
        let cutoff_secs =
            now_secs.saturating_sub(i64::from(retention_days).saturating_mul(SECS_PER_DAY));
        let mut report = ApprovalPruneReport::default();

        // 1. Approval requests (and matching event histories). Also record any
        //    open or held parent request IDs so linked armed installs stay protected.
        let (removed_request_ids, protected_request_ids): (Vec<String>, BTreeSet<String>) = {
            let mut guard = self.requests.lock().unwrap_or_else(|e| e.into_inner());
            // Immutable scan first so `Tracked` does not bump change counters on a no-op sweep.
            let mut to_remove = Vec::new();
            let mut protected = BTreeSet::new();
            for (id, req) in guard.iter() {
                if req.tenant_id != tenant_id {
                    continue;
                }
                if req.status.is_open() || is_request_held(req, holds) {
                    protected.insert(id.clone());
                } else if is_prunable_approval_request(req, cutoff_secs, now_secs, holds) {
                    to_remove.push(id.clone());
                }
            }
            if !to_remove.is_empty() {
                for id in &to_remove {
                    guard.remove(id);
                }
            }
            (to_remove, protected)
        };
        report.requests = removed_request_ids.len();
        if !removed_request_ids.is_empty() {
            let mut ev_guard = self.events.lock().unwrap_or_else(|e| e.into_inner());
            if removed_request_ids
                .iter()
                .any(|id| ev_guard.contains_key(id))
            {
                for id in &removed_request_ids {
                    ev_guard.remove(id);
                }
            }
        }

        // 2. Terminal armed-install sessions.
        {
            let mut guard = self
                .armed_installs
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            let to_remove: Vec<String> = guard
                .iter()
                .filter(|(_, rec)| {
                    rec.tenant_id == tenant_id
                        && is_prunable_armed_install(
                            rec,
                            cutoff_secs,
                            holds,
                            &protected_request_ids,
                        )
                })
                .map(|(id, _)| id.clone())
                .collect();
            if !to_remove.is_empty() {
                for id in &to_remove {
                    guard.remove(id);
                }
                report.armed_installs = to_remove.len();
            }
        }

        // 3. Challenge/Response helpdesk log entries.
        {
            let mut guard = self.cr_log.lock().unwrap_or_else(|e| e.into_inner());
            let prunable_count = guard
                .iter()
                .filter(|rec| {
                    rec.tenant_id == tenant_id && is_prunable_cr_record(rec, cutoff_secs, holds)
                })
                .count();
            if prunable_count > 0 {
                let before = guard.len();
                guard.retain(|rec| {
                    rec.tenant_id != tenant_id || !is_prunable_cr_record(rec, cutoff_secs, holds)
                });
                report.challenge_responses = before.saturating_sub(guard.len());
            }
        }

        report
    }
}

fn is_request_held(req: &ApprovalRequest, holds: &RetentionHoldSet) -> bool {
    if req.legal_hold {
        return true;
    }
    if holds.holds_device_or_groups(
        &req.computer_id,
        Some(&req.device.hostname),
        Some(&req.computer_group_id),
        &[],
    ) {
        return true;
    }
    if req.exception.as_ref().is_some_and(|exc| {
        exc.scope_object_ids
            .iter()
            .any(|sid| holds.holds_device_or_groups(sid, None, Some(sid), &[]))
            || holds.holds_user_id(&exc.risk_accepted_by)
            || exc
                .requester_email
                .as_deref()
                .is_some_and(|u| holds.holds_user_id(u))
            || exc
                .approving_manager
                .as_deref()
                .is_some_and(|u| holds.holds_user_id(u))
    }) {
        return true;
    }
    holds.holds_user_id(&req.requester.user_sid)
        || req
            .requester
            .user_upn
            .as_deref()
            .is_some_and(|u| holds.holds_user_id(u))
        || req
            .requester
            .user_display_name
            .as_deref()
            .is_some_and(|u| holds.holds_user_id(u))
        || req
            .requester
            .email
            .as_deref()
            .is_some_and(|u| holds.holds_user_id(u))
        || req
            .decided_by
            .as_deref()
            .is_some_and(|u| holds.holds_user_id(u))
        || req
            .claimed_by
            .as_deref()
            .is_some_and(|u| holds.holds_user_id(u))
}

fn is_prunable_approval_request(
    req: &ApprovalRequest,
    cutoff_secs: i64,
    now_secs: i64,
    holds: &RetentionHoldSet,
) -> bool {
    if req.status.is_open() || is_request_held(req, holds) {
        return false;
    }
    let mut ref_ts = req
        .resolved_at_unix_secs
        .map_or(req.updated_at_unix_secs, |r| {
            r.max(req.updated_at_unix_secs)
        });
    if let Some(exc) = req.exception.as_ref() {
        if exc.review_by_unix_secs > now_secs {
            return false;
        }
        ref_ts = ref_ts.max(exc.review_by_unix_secs);
    }
    ref_ts < cutoff_secs
}

fn is_prunable_armed_install(
    rec: &ArmedInstallRecord,
    cutoff_secs: i64,
    holds: &RetentionHoldSet,
    protected_request_ids: &BTreeSet<String>,
) -> bool {
    if !matches!(
        rec.status,
        ArmedInstallStatus::Ended | ArmedInstallStatus::Expired | ArmedInstallStatus::Revoked
    ) {
        return false;
    }
    if protected_request_ids.contains(&rec.armed.request_id) {
        return false;
    }
    let fire_end = rec
        .armed
        .arm_expires_at_unix_secs
        .saturating_add(i64::from(rec.armed.fire_duration_minutes).saturating_mul(60));
    let ref_ts = fire_end.max(rec.armed.armed_at_unix_secs);
    if ref_ts >= cutoff_secs {
        return false;
    }
    if holds.holds_device_or_groups(&rec.armed.endpoint_id, None, None, &[]) {
        return false;
    }
    if holds.holds_user_id(&rec.armed.approved_by)
        || rec
            .armed
            .user_sid
            .as_deref()
            .is_some_and(|u| holds.holds_user_id(u))
        || rec
            .revoked_by
            .as_deref()
            .is_some_and(|u| holds.holds_user_id(u))
    {
        return false;
    }
    true
}

fn is_prunable_cr_record(
    rec: &ChallengeResponseRecord,
    cutoff_secs: i64,
    holds: &RetentionHoldSet,
) -> bool {
    let Some(end_secs) = cr_grant_end_secs(rec) else {
        return false;
    };
    if end_secs >= cutoff_secs {
        return false;
    }
    if holds.holds_device_or_groups(&rec.endpoint_id, None, None, &[]) {
        return false;
    }
    if holds.holds_user_id(&rec.issuer_id) {
        return false;
    }
    true
}

fn cr_grant_end_secs(rec: &ChallengeResponseRecord) -> Option<i64> {
    match rec.grant_period {
        GrantPeriod::Once | GrantPeriod::Session => Some(rec.issued_at_unix_secs),
        GrantPeriod::Hours(hours) => Some(
            rec.issued_at_unix_secs
                .saturating_add(i64::from(hours).saturating_mul(3600)),
        ),
        GrantPeriod::Until { year, month, day } => {
            let year = i16::try_from(year).ok()?;
            let month = i8::try_from(month).ok()?;
            let day = i8::try_from(day).ok()?;
            let dt = jiff::civil::Date::new(year, month, day)
                .ok()?
                .at(23, 59, 59, 0);
            let ts = jiff::tz::TimeZone::UTC.to_timestamp(dt).ok()?.as_second();
            Some(ts.max(rec.issued_at_unix_secs))
        }
    }
}

/// Errors returned by [`ApprovalStore::apply_transition`].
#[derive(Debug)]
pub enum ApprovalOpError {
    /// Request does not exist in this tenant.
    NotFound,
    /// Separation-of-duties violation (self-approval or missing token scope).
    SeparationOfDuties(String),
    /// State-machine transition violation.
    Transition(TransitionError),
}

/// Input payload for creating an approval request.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateApprovalInput {
    /// Request kind (`execute`, `install`, `script`, etc.).
    #[serde(default = "default_request_type")]
    pub request_type: RequestType,
    /// Priority (`low`, `normal`, `high`, `critical`).
    #[serde(default)]
    pub priority: RequestPriority,
    /// Target computer ID.
    pub computer_id: String,
    /// Target computer group ID.
    #[serde(default = "default_group_id")]
    pub computer_group_id: String,
    /// Device hostname.
    pub hostname: String,
    /// Requester Windows SID (or account ID).
    pub requester_sid: String,
    /// Optional requester UPN.
    pub requester_upn: Option<String>,
    /// Optional requester display name.
    pub requester_display_name: Option<String>,
    /// Optional requester email.
    pub requester_email: Option<String>,
    /// Blocked file name.
    pub file_name: String,
    /// Blocked file full path.
    pub file_path: String,
    /// Optional SHA-256 hex digest of the blocked file.
    pub file_sha256: Option<String>,
    /// Optional publisher / signer CN.
    pub publisher: Option<String>,
    /// End-user justification.
    pub reason: String,
    /// Optional blocking rule ID.
    pub rule_id: Option<String>,
    /// Optional active policy ID.
    pub policy_id: Option<String>,
    /// Optional active policy version.
    pub policy_version: Option<u64>,
    /// Optional agent version.
    pub agent_version: Option<String>,
}

fn default_request_type() -> RequestType {
    RequestType::Execute
}

fn default_group_id() -> String {
    "default".to_owned()
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct DecisionInput {
    expected_revision: Option<u64>,
    resolution: Option<Resolution>,
    resolution_note: Option<String>,
    comment: Option<String>,
    #[serde(default)]
    temporary: bool,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct PreviewRuleInput {
    method: ApprovalMethod,
    scope: ApprovalScope,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ChallengeRespondInput {
    endpoint_id: String,
    challenge_code: String,
    #[serde(default = "default_cr_action")]
    action: ChallengeAction,
    #[serde(default = "default_cr_children")]
    children_policy: ChildrenPolicy,
    #[serde(default = "default_cr_period")]
    grant_period: GrantPeriod,
    reason: String,
    ticket_ref: Option<String>,
}

fn default_cr_action() -> ChallengeAction {
    ChallengeAction::Run
}

fn default_cr_children() -> ChildrenPolicy {
    ChildrenPolicy::None
}

fn default_cr_period() -> GrantPeriod {
    GrantPeriod::Once
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateArmedInstallInput {
    endpoint_id: String,
    file_sha256: String,
    file_display_path: String,
    file_signer: Option<String>,
    user_sid: Option<String>,
    #[serde(default = "default_arm_window_secs")]
    arm_window_secs: i64,
    #[serde(default = "default_fire_duration_minutes")]
    fire_duration_minutes: u16,
    request_id: String,
    reason: String,
    ticket_ref: Option<String>,
    #[serde(default)]
    allow_shell_descendants: bool,
    shell_descendant_reason: Option<String>,
}

fn default_arm_window_secs() -> i64 {
    7 * 86_400
}

fn default_fire_duration_minutes() -> u16 {
    60
}

/// Mounts all approval, Challenge/Response, and Armed Install routes onto an
/// axum router sharing [`MgmtState`].
pub fn routes() -> Router<MgmtState> {
    Router::new()
        .route(
            "/api/v1/approvals",
            get(list_approvals).post(create_approval),
        )
        .route("/api/v1/approvals/{id}", get(get_approval))
        .route("/api/v1/approvals/{id}/approve", post(approve_request))
        .route("/api/v1/approvals/{id}/deny", post(deny_request))
        .route("/api/v1/approvals/{id}/escalate", post(escalate_request))
        .route("/api/v1/approvals/{id}/expire", post(expire_request))
        .route(
            "/api/v1/approvals/{id}/preview-rule",
            post(preview_rule_draft),
        )
        .route(
            "/api/v1/challenge-response/respond",
            post(challenge_respond),
        )
        .route("/api/v1/challenge-response/log", get(challenge_log))
        .route(
            "/api/v1/armed-installs",
            get(list_armed_installs).post(create_armed_install),
        )
        .route(
            "/api/v1/armed-installs/{id}/revoke",
            post(revoke_armed_install),
        )
}

fn perm_access(p: &'static str) -> RouteAccess {
    RouteAccess::Permission {
        perm: p,
        step_up: false,
    }
}

fn build_approver_identity(state: &MgmtState, principal: &Principal) -> ApproverIdentity {
    // A personal access token decides as its user, so the requester cannot
    // approve their own request through one.
    let person = state.api_auth.person_behind(&principal.id);
    let user = state.auth.get_user(&person);
    let user_email = user.as_ref().map(|u| u.email.clone());
    let user_name = user.map(|u| u.username);
    let mut token_scopes = BTreeSet::new();
    if principal.token_id.is_some()
        && (principal.permissions.contains("approval.approve_computer")
            || principal.permissions.contains("approval.reject"))
    {
        token_scopes.insert("approvals:decide".to_owned());
    }
    ApproverIdentity {
        actor_id: person,
        actor_type: Some(if principal.token_id.is_some() {
            ActorType::ApiToken
        } else {
            ActorType::User
        }),
        user_sid: user_name,
        user_upn: user_email.clone(),
        email: user_email,
        roles: BTreeSet::new(),
        token_scopes,
    }
}

fn build_transition_actor(principal: &Principal) -> TransitionActor {
    let mut permissions = BTreeSet::new();
    if principal.permissions.contains("approval.view") {
        permissions.insert(TransitionPermission::Claim);
    }
    if principal.permissions.contains("approval.approve_computer")
        || principal.permissions.contains("approval.approve_group")
        || principal.permissions.contains("approval.approve_tenant")
    {
        permissions.insert(TransitionPermission::Approve);
        permissions.insert(TransitionPermission::MergeApplication);
    }
    if principal.permissions.contains("approval.temporary_approve") {
        permissions.insert(TransitionPermission::ApproveTemporary);
    }
    if principal
        .permissions
        .contains("approval.escalation_optional")
        || principal
            .permissions
            .contains("approval.escalation_required")
    {
        permissions.insert(TransitionPermission::Escalate);
    }
    if principal
        .permissions
        .contains("approval.approve_escalation")
    {
        permissions.insert(TransitionPermission::ApproveEscalated);
    }
    if principal.permissions.contains("approval.reject") {
        permissions.insert(TransitionPermission::Reject);
        permissions.insert(TransitionPermission::Ignore);
        permissions.insert(TransitionPermission::SystemExpire);
        permissions.insert(TransitionPermission::Revoke);
    }
    TransitionActor {
        actor_type: if principal.token_id.is_some() {
            ActorType::ApiToken
        } else {
            ActorType::User
        },
        actor_id: principal.id.clone(),
        channel: if principal.is_cookie_auth {
            DecidedVia::Console
        } else {
            DecidedVia::Api
        },
        permissions,
    }
}

fn map_op_error(err: ApprovalOpError) -> Response {
    match err {
        ApprovalOpError::NotFound => problem_resp(
            StatusCode::NOT_FOUND,
            "not-found",
            "Not found",
            "approval request not found",
        ),
        ApprovalOpError::SeparationOfDuties(msg) => problem_resp(
            StatusCode::FORBIDDEN,
            "separation-of-duties",
            "Forbidden",
            msg,
        ),
        ApprovalOpError::Transition(e) => match e {
            TransitionError::MissingPermission(_) => problem_resp(
                StatusCode::FORBIDDEN,
                "forbidden",
                "Forbidden",
                e.to_string(),
            ),
            TransitionError::MissingReason(_) | TransitionError::MissingResolutionNote(_) => {
                problem_resp(
                    StatusCode::UNPROCESSABLE_ENTITY,
                    "validation",
                    "Validation failed",
                    e.to_string(),
                )
            }
            TransitionError::TerminalState(_)
            | TransitionError::StaleRevision { .. }
            | TransitionError::IllegalTransition { .. }
            | TransitionError::NotTerminal(_) => {
                problem_resp(StatusCode::CONFLICT, "conflict", "Conflict", e.to_string())
            }
        },
    }
}

pub(crate) fn sla_for_request(req: &ApprovalRequest, now_secs: i64) -> SlaState {
    let policy = SlaPolicy::default();
    let cal = BusinessCalendar::always_on_utc();
    compute_sla_state(
        &policy,
        &cal,
        req.priority,
        req.created_at_unix_secs,
        now_secs,
    )
    .unwrap_or(SlaState::Ok)
}

async fn list_approvals(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    RawQuery(raw_q): RawQuery,
) -> Response {
    let principal = match authorize_request(
        &state,
        &headers,
        &Method::GET,
        perm_access("approval.view"),
        None,
    )
    .await
    {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let q = parse_query_map(raw_q.as_deref());
    // By name (`pending`) or stable numeric code. An unknown value is refused:
    // ignoring it would answer with every request.
    let status_filter = match q.get("status").map(|s| s.trim()).filter(|s| !s.is_empty()) {
        None => None,
        Some(raw) => {
            let found = RequestStatus::ALL
                .iter()
                .find(|s| s.as_str() == raw || s.code().to_string() == raw);
            if found.is_none() {
                return problem_resp(
                    StatusCode::BAD_REQUEST,
                    "validation",
                    "Validation failed",
                    format!("unknown approval status '{raw}'"),
                );
            }
            found.copied()
        }
    };
    let now_secs = state.now_secs();
    let items: Vec<Value> = state
        .approvals
        .list_requests(&principal.acting_tenant, status_filter)
        .into_iter()
        .map(|req| {
            let sla = sla_for_request(&req, now_secs);
            json!({
                "request": req,
                "sla_state": sla,
            })
        })
        .collect();
    (
        StatusCode::OK,
        axum::Json(json!({ "items": items, "total": items.len() })),
    )
        .into_response()
}

async fn create_approval(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let principal = match authorize_request(
        &state,
        &headers,
        &Method::POST,
        perm_access("approval.view"),
        None,
    )
    .await
    {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let mut input: CreateApprovalInput = match decode_json_body(&body) {
        Ok(v) => v,
        Err(r) => return *r,
    };
    if input.reason.trim().is_empty() || input.reason.len() > MAX_REASON_LEN {
        return problem_resp(
            StatusCode::BAD_REQUEST,
            "validation",
            "Validation failed",
            "reason must be 1..=1024 characters",
        );
    }
    if input.file_name.trim().is_empty() || input.hostname.trim().is_empty() {
        return problem_resp(
            StatusCode::BAD_REQUEST,
            "validation",
            "Validation failed",
            "file_name and hostname are required",
        );
    }
    if let Some(raw_sha) = input.file_sha256.as_deref() {
        let trimmed = raw_sha.trim();
        if trimmed.len() != 64 || !trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
            return problem_resp(
                StatusCode::BAD_REQUEST,
                "validation",
                "Validation failed",
                "file_sha256 must be 64 hexadecimal characters",
            );
        }
        input.file_sha256 = Some(trimmed.to_ascii_lowercase());
    }
    let id = match next_id_or_500(&state) {
        Ok(id) => id,
        Err(r) => return *r,
    };
    let now_secs = state.now_secs();
    let req = state
        .approvals
        .create_request(&principal.acting_tenant, id, input, now_secs);
    if let Err(r) = audit_action_required(
        &state,
        &principal,
        &headers,
        "approval.created",
        AuditCategory::Approval,
        AuditOutcome::Success,
        AuditSeverity::Info,
        "approval_request",
        &req.id,
        &req.number,
        None,
        Some(
            json!({ "number": req.number, "status": req.status, "hostname": req.device.hostname }),
        ),
        Some(req.reason.clone()),
        None,
    )
    .await
    {
        return *r;
    }
    state.publish_live_event(
        &principal.acting_tenant,
        "approval.created",
        json!({ "id": req.id, "number": req.number, "status": req.status }),
    );
    (StatusCode::CREATED, axum::Json(req)).into_response()
}

async fn get_approval(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    let principal = match authorize_request(
        &state,
        &headers,
        &Method::GET,
        perm_access("approval.view"),
        None,
    )
    .await
    {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let Some((req, events)) = state.approvals.get_request(&principal.acting_tenant, &id) else {
        return problem_resp(
            StatusCode::NOT_FOUND,
            "not-found",
            "Not found",
            "approval request not found",
        );
    };
    let sla = sla_for_request(&req, state.now_secs());
    (
        StatusCode::OK,
        axum::Json(json!({ "request": req, "events": events, "sla_state": sla })),
    )
        .into_response()
}

async fn approve_request(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    body: Bytes,
) -> Response {
    let principal = match authorize_request(
        &state,
        &headers,
        &Method::POST,
        perm_access("approval.approve_computer"),
        None,
    )
    .await
    {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let input: DecisionInput = if body.is_empty() {
        DecisionInput {
            expected_revision: None,
            resolution: Some(Resolution::RuleHash),
            resolution_note: None,
            comment: None,
            temporary: false,
        }
    } else {
        match decode_json_body(&body) {
            Ok(v) => v,
            Err(r) => return *r,
        }
    };
    if let Some((req, _)) = state.approvals.get_request(&principal.acting_tenant, &id)
        && let Some(needed) =
            crate::approval_channels::gateway::request_type_permission(req.request_type)
        && !principal.permissions.contains(needed)
    {
        return forbidden_missing_perm(needed);
    }
    let ev_id = match next_id_or_500(&state) {
        Ok(v) => v.to_string(),
        Err(r) => return *r,
    };
    let approver = build_approver_identity(&state, &principal);
    let actor = build_transition_actor(&principal);
    let target_status = if input.temporary {
        RequestStatus::PendingReview
    } else {
        RequestStatus::Approved
    };
    let (updated, event) = match state.approvals.apply_transition(
        &principal.acting_tenant,
        &id,
        &approver,
        &actor,
        target_status,
        input.expected_revision,
        input.resolution.or(Some(Resolution::RuleHash)),
        input.resolution_note,
        input.comment.clone(),
        ev_id,
        state.now_secs(),
        true,
    ) {
        Ok(v) => v,
        Err(e) => return map_op_error(e),
    };
    if let Err(r) = audit_action_required(
        &state,
        &principal,
        &headers,
        "approval.approved",
        AuditCategory::Approval,
        AuditOutcome::Success,
        AuditSeverity::Notice,
        "approval_request",
        &updated.id,
        &updated.number,
        None,
        Some(json!({ "status": updated.status, "revision": updated.revision })),
        input.comment,
        None,
    )
    .await
    {
        return *r;
    }
    state.publish_live_event(
        &principal.acting_tenant,
        "approval.updated",
        json!({ "id": updated.id, "number": updated.number, "status": updated.status }),
    );
    (
        StatusCode::OK,
        axum::Json(json!({ "request": updated, "event": event })),
    )
        .into_response()
}

async fn deny_request(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    body: Bytes,
) -> Response {
    let principal = match authorize_request(
        &state,
        &headers,
        &Method::POST,
        perm_access("approval.reject"),
        None,
    )
    .await
    {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let input: DecisionInput = if body.is_empty() {
        DecisionInput {
            expected_revision: None,
            resolution: Some(Resolution::PolicyWorkingAsIntended),
            resolution_note: None,
            comment: None,
            temporary: false,
        }
    } else {
        match decode_json_body(&body) {
            Ok(v) => v,
            Err(r) => return *r,
        }
    };
    let ev_id = match next_id_or_500(&state) {
        Ok(v) => v.to_string(),
        Err(r) => return *r,
    };
    let approver = build_approver_identity(&state, &principal);
    let actor = build_transition_actor(&principal);
    let (updated, event) = match state.approvals.apply_transition(
        &principal.acting_tenant,
        &id,
        &approver,
        &actor,
        RequestStatus::Rejected,
        input.expected_revision,
        input
            .resolution
            .or(Some(Resolution::PolicyWorkingAsIntended)),
        input.resolution_note,
        input.comment.clone(),
        ev_id,
        state.now_secs(),
        false,
    ) {
        Ok(v) => v,
        Err(e) => return map_op_error(e),
    };
    if let Err(r) = audit_action_required(
        &state,
        &principal,
        &headers,
        "approval.denied",
        AuditCategory::Approval,
        AuditOutcome::Success,
        AuditSeverity::Notice,
        "approval_request",
        &updated.id,
        &updated.number,
        None,
        Some(json!({ "status": updated.status, "revision": updated.revision })),
        input.comment,
        None,
    )
    .await
    {
        return *r;
    }
    state.publish_live_event(
        &principal.acting_tenant,
        "approval.updated",
        json!({ "id": updated.id, "number": updated.number, "status": updated.status }),
    );
    (
        StatusCode::OK,
        axum::Json(json!({ "request": updated, "event": event })),
    )
        .into_response()
}

async fn escalate_request(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    body: Bytes,
) -> Response {
    let principal = match authorize_request(
        &state,
        &headers,
        &Method::POST,
        perm_access("approval.escalation_optional"),
        None,
    )
    .await
    {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let input: DecisionInput = match decode_json_body(&body) {
        Ok(v) => v,
        Err(r) => return *r,
    };
    let ev_id = match next_id_or_500(&state) {
        Ok(v) => v.to_string(),
        Err(r) => return *r,
    };
    let approver = build_approver_identity(&state, &principal);
    let actor = build_transition_actor(&principal);
    let (updated, event) = match state.approvals.apply_transition(
        &principal.acting_tenant,
        &id,
        &approver,
        &actor,
        RequestStatus::Escalated,
        input.expected_revision,
        None,
        None,
        input.comment.clone(),
        ev_id,
        state.now_secs(),
        false,
    ) {
        Ok(v) => v,
        Err(e) => return map_op_error(e),
    };
    if let Err(r) = audit_action_required(
        &state,
        &principal,
        &headers,
        "approval.escalated",
        AuditCategory::Approval,
        AuditOutcome::Success,
        AuditSeverity::Warning,
        "approval_request",
        &updated.id,
        &updated.number,
        None,
        Some(json!({ "status": updated.status, "revision": updated.revision })),
        input.comment,
        None,
    )
    .await
    {
        return *r;
    }
    state.publish_live_event(
        &principal.acting_tenant,
        "approval.escalated",
        json!({ "id": updated.id, "number": updated.number, "status": updated.status }),
    );
    (
        StatusCode::OK,
        axum::Json(json!({ "request": updated, "event": event })),
    )
        .into_response()
}

async fn expire_request(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    body: Bytes,
) -> Response {
    let principal = match authorize_request(
        &state,
        &headers,
        &Method::POST,
        perm_access("approval.reject"),
        None,
    )
    .await
    {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let expected_revision = if body.is_empty() {
        None
    } else {
        match decode_json_body::<DecisionInput>(&body) {
            Ok(v) => v.expected_revision,
            Err(r) => return *r,
        }
    };
    let ev_id = match next_id_or_500(&state) {
        Ok(v) => v.to_string(),
        Err(r) => return *r,
    };
    let approver = build_approver_identity(&state, &principal);
    let actor = build_transition_actor(&principal);
    let (updated, event) = match state.approvals.apply_transition(
        &principal.acting_tenant,
        &id,
        &approver,
        &actor,
        RequestStatus::Expired,
        expected_revision,
        None,
        None,
        Some("approval request expired".to_owned()),
        ev_id,
        state.now_secs(),
        false,
    ) {
        Ok(v) => v,
        Err(e) => return map_op_error(e),
    };
    if let Err(r) = audit_action_required(
        &state,
        &principal,
        &headers,
        "approval.expired",
        AuditCategory::Approval,
        AuditOutcome::Success,
        AuditSeverity::Info,
        "approval_request",
        &updated.id,
        &updated.number,
        None,
        Some(json!({ "status": updated.status, "revision": updated.revision })),
        Some("SLA/TTL expiry".to_owned()),
        None,
    )
    .await
    {
        return *r;
    }
    state.publish_live_event(
        &principal.acting_tenant,
        "approval.updated",
        json!({ "id": updated.id, "number": updated.number, "status": updated.status }),
    );
    (
        StatusCode::OK,
        axum::Json(json!({ "request": updated, "event": event })),
    )
        .into_response()
}

async fn preview_rule_draft(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    body: Bytes,
) -> Response {
    let principal = match authorize_request(
        &state,
        &headers,
        &Method::POST,
        perm_access("approval.view"),
        None,
    )
    .await
    {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let input: PreviewRuleInput = match decode_json_body(&body) {
        Ok(v) => v,
        Err(r) => return *r,
    };
    let Some((req, _)) = state.approvals.get_request(&principal.acting_tenant, &id) else {
        return problem_resp(
            StatusCode::NOT_FOUND,
            "not-found",
            "Not found",
            "approval request not found",
        );
    };
    let file = req.file_identity.as_ref();
    let (strength, criteria, mut warnings) = match input.method {
        ApprovalMethod::Hash => (
            "strong",
            json!({
                "field": "hash.sha256",
                "operator": "equals",
                "values": [file.map(|f| f.sha256.clone()).unwrap_or_default()]
            }),
            Vec::new(),
        ),
        ApprovalMethod::Publisher => {
            let mut w = Vec::new();
            let signer = file.and_then(|f| f.signer_cn.clone()).unwrap_or_default();
            if signer.is_empty() {
                w.push(
                    "file is unsigned; publisher rule cannot match unsigned binaries".to_owned(),
                );
            }
            (
                "strong",
                json!({
                    "field": "signer.publisher",
                    "operator": "equals",
                    "values": [signer]
                }),
                w,
            )
        }
        ApprovalMethod::Path => (
            "weak",
            json!({
                "field": "path.full",
                "operator": "equals",
                "values": [file.map(|f| f.path.clone()).unwrap_or_default()]
            }),
            vec!["path allow rules require non-user-writable fixed-disk ACLs".to_owned()],
        ),
        other => (
            "medium",
            json!({
                "method": other,
                "target": file.map(|f| f.file_name.clone()).unwrap_or_default(),
            }),
            Vec::new(),
        ),
    };
    let dual_control_recommended = matches!(input.scope, ApprovalScope::Tenant)
        || matches!(input.method, ApprovalMethod::Path);
    if dual_control_recommended {
        warnings.push(
            "dual control (two-person approval) is recommended for this scope/method".to_owned(),
        );
    }
    let preview = RuleDraftPreview {
        request_id: req.id,
        method: input.method,
        scope: input.scope,
        strength,
        dual_control_recommended,
        match_criteria: criteria,
        warnings,
    };
    (StatusCode::OK, axum::Json(preview)).into_response()
}

async fn challenge_respond(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let principal = match authorize_request(
        &state,
        &headers,
        &Method::POST,
        perm_access("override.generate"),
        None,
    )
    .await
    {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let input: ChallengeRespondInput = match decode_json_body(&body) {
        Ok(v) => v,
        Err(r) => return *r,
    };
    if input.reason.trim().is_empty() || input.reason.len() > MAX_REASON_LEN {
        return problem_resp(
            StatusCode::BAD_REQUEST,
            "validation",
            "Validation failed",
            "reason is mandatory (1..=1024 characters)",
        );
    }
    if input.endpoint_id.trim().is_empty() {
        return problem_resp(
            StatusCode::BAD_REQUEST,
            "validation",
            "Validation failed",
            "endpoint_id is required",
        );
    }
    if let GrantPeriod::Hours(hours) = input.grant_period
        && (hours == 0 || hours > MAX_CR_HORIZON_DAYS.saturating_mul(24))
    {
        return problem_resp(
            StatusCode::BAD_REQUEST,
            "validation",
            "Validation failed",
            format!(
                "grant_period hours must be 1..={}",
                MAX_CR_HORIZON_DAYS.saturating_mul(24)
            ),
        );
    }
    let challenge = match ChallengeCode::parse(&input.challenge_code) {
        Ok(c) => c,
        Err(e) => {
            return problem_resp(
                StatusCode::BAD_REQUEST,
                "validation",
                "Validation failed",
                format!("invalid challenge_code: {e}"),
            );
        }
    };
    let tenant_key = match state.approvals.tenant_cr_key(&principal.acting_tenant) {
        Ok(k) => k,
        Err(msg) => {
            return problem_resp(
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal-error",
                "Internal server error",
                msg,
            );
        }
    };
    let ep_key = match tenant_key.derive_endpoint_key(&input.endpoint_id) {
        Ok(k) => k,
        Err(e) => {
            return problem_resp(
                StatusCode::BAD_REQUEST,
                "validation",
                "Validation failed",
                e.to_string(),
            );
        }
    };
    let grant = GrantSpec {
        action: input.action,
        children: input.children_policy,
        period: input.grant_period,
    };
    let response_code = ep_key.compute_response(challenge, &grant);
    let response_formatted = response_code.formatted();
    let response_hash = hex_lower(&Sha256::digest(response_formatted.as_bytes()));
    let short_id = palisade_proto::approvals::EndpointShortId::derive(&input.endpoint_id);
    let rec_id = match next_id_or_500(&state) {
        Ok(v) => v.to_string(),
        Err(r) => return *r,
    };
    let record = ChallengeResponseRecord {
        id: rec_id.clone(),
        tenant_id: principal.acting_tenant.clone(),
        endpoint_id: input.endpoint_id.clone(),
        endpoint_short_id: short_id.as_str().to_owned(),
        challenge_code: challenge.formatted(),
        response_code_hash: response_hash,
        action: input.action,
        children_policy: input.children_policy,
        grant_period: input.grant_period,
        issuer_id: principal.id.clone(),
        reason: input.reason.clone(),
        ticket_ref: input.ticket_ref.clone(),
        issued_at_unix_secs: state.now_secs(),
    };
    state.approvals.record_cr(record.clone());

    if let Err(r) = audit_action_required(
        &state,
        &principal,
        &headers,
        "challenge_response.issued",
        AuditCategory::Approval,
        AuditOutcome::Success,
        AuditSeverity::Warning,
        "endpoint",
        &input.endpoint_id,
        short_id.as_str(),
        None,
        Some(json!({
            "record_id": rec_id,
            "action": input.action,
            "children_policy": input.children_policy,
            "grant_period": input.grant_period,
        })),
        Some(input.reason),
        input.ticket_ref,
    )
    .await
    {
        return *r;
    }

    (
        StatusCode::CREATED,
        axum::Json(json!({
            "record_id": record.id,
            "endpoint_short_id": record.endpoint_short_id,
            "challenge_code": record.challenge_code,
            "response_code": response_formatted,
            "grant": grant,
        })),
    )
        .into_response()
}

async fn challenge_log(State(state): State<MgmtState>, headers: HeaderMap) -> Response {
    let principal = match authorize_request(
        &state,
        &headers,
        &Method::GET,
        perm_access("override.view_usage"),
        None,
    )
    .await
    {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let items = state.approvals.list_cr_log(&principal.acting_tenant);
    (
        StatusCode::OK,
        axum::Json(json!({ "items": items, "total": items.len() })),
    )
        .into_response()
}

async fn list_armed_installs(State(state): State<MgmtState>, headers: HeaderMap) -> Response {
    let principal = match authorize_request(
        &state,
        &headers,
        &Method::GET,
        perm_access("approval.view"),
        None,
    )
    .await
    {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let items = state
        .approvals
        .list_armed_installs(&principal.acting_tenant);
    (
        StatusCode::OK,
        axum::Json(json!({ "items": items, "total": items.len() })),
    )
        .into_response()
}

async fn create_armed_install(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let principal = match authorize_request(
        &state,
        &headers,
        &Method::POST,
        perm_access("approval.approve_computer"),
        None,
    )
    .await
    {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let input: CreateArmedInstallInput = match decode_json_body(&body) {
        Ok(v) => v,
        Err(r) => return *r,
    };
    if input.reason.trim().is_empty() || input.reason.len() > MAX_REASON_LEN {
        return problem_resp(
            StatusCode::BAD_REQUEST,
            "validation",
            "Validation failed",
            "reason is mandatory (1..=1024 characters)",
        );
    }
    if !(MIN_ARM_WINDOW_SECS..=MAX_ARM_WINDOW_SECS).contains(&input.arm_window_secs) {
        return problem_resp(
            StatusCode::BAD_REQUEST,
            "validation",
            "Validation failed",
            format!(
                "arm_window_secs must be between {MIN_ARM_WINDOW_SECS} and {MAX_ARM_WINDOW_SECS}"
            ),
        );
    }
    let Some(sha_bytes) = decode_sha256_hex(&input.file_sha256) else {
        return problem_resp(
            StatusCode::BAD_REQUEST,
            "validation",
            "Validation failed",
            "file_sha256 must be 64 hexadecimal characters",
        );
    };
    let id = match next_id_or_500(&state) {
        Ok(v) => v.to_string(),
        Err(r) => return *r,
    };
    let now_secs = state.now_secs();
    let armed = ArmedInstall {
        id: id.clone(),
        endpoint_id: input.endpoint_id.clone(),
        file_sha256: sha_bytes,
        file_display_path: input.file_display_path,
        file_signer: input.file_signer,
        user_sid: input.user_sid,
        armed_at_unix_secs: now_secs,
        arm_expires_at_unix_secs: now_secs.saturating_add(input.arm_window_secs),
        fire_duration_minutes: input.fire_duration_minutes,
        request_id: input.request_id,
        approved_by: principal.id.clone(),
        reason: input.reason.clone(),
        ticket_ref: input.ticket_ref.clone(),
        self_approved: false,
        allow_shell_descendants: input.allow_shell_descendants,
        shell_descendant_reason: input.shell_descendant_reason,
    };
    if let Err(e) = armed.validate() {
        return problem_resp(
            StatusCode::BAD_REQUEST,
            "validation",
            "Validation failed",
            e.to_string(),
        );
    }
    let rec = ArmedInstallRecord {
        tenant_id: principal.acting_tenant.clone(),
        armed,
        file_sha256_hex: input.file_sha256.to_ascii_lowercase(),
        status: ArmedInstallStatus::Armed,
        revoked_by: None,
    };
    state.approvals.insert_armed_install(rec.clone());
    if let Err(r) = audit_action_required(
        &state,
        &principal,
        &headers,
        "armed_install.created",
        AuditCategory::Approval,
        AuditOutcome::Success,
        AuditSeverity::Notice,
        "armed_install",
        &id,
        &input.endpoint_id,
        None,
        Some(json!({
            "endpoint_id": input.endpoint_id,
            "file_sha256": rec.file_sha256_hex,
            "fire_duration_minutes": rec.armed.fire_duration_minutes,
        })),
        Some(input.reason),
        input.ticket_ref,
    )
    .await
    {
        return *r;
    }
    state.publish_live_event(
        &principal.acting_tenant,
        "armed_install.created",
        json!({ "id": id, "endpoint_id": input.endpoint_id }),
    );
    (StatusCode::CREATED, axum::Json(rec)).into_response()
}

async fn revoke_armed_install(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    let principal = match authorize_request(
        &state,
        &headers,
        &Method::POST,
        perm_access("approval.reject"),
        None,
    )
    .await
    {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let Some(updated) =
        state
            .approvals
            .revoke_armed_install(&principal.acting_tenant, &id, &principal.id)
    else {
        return problem_resp(
            StatusCode::NOT_FOUND,
            "not-found",
            "Not found",
            "armed install session not found",
        );
    };
    if let Err(r) = audit_action_required(
        &state,
        &principal,
        &headers,
        "armed_install.revoked",
        AuditCategory::Approval,
        AuditOutcome::Success,
        AuditSeverity::Notice,
        "armed_install",
        &id,
        &updated.armed.endpoint_id,
        None,
        Some(json!({ "status": updated.status })),
        Some("revoked by administrator".to_owned()),
        None,
    )
    .await
    {
        return *r;
    }
    (StatusCode::OK, axum::Json(updated)).into_response()
}

fn decode_sha256_hex(raw: &str) -> Option<[u8; 32]> {
    let s = raw.trim();
    if s.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, chunk) in s.as_bytes().as_chunks::<2>().0.iter().enumerate() {
        let pair = std::str::from_utf8(chunk).ok()?;
        out[i] = u8::from_str_radix(pair, 16).ok()?;
    }
    Some(out)
}

fn hex_lower(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(out, "{b:02x}");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::token::CreateTokenRequest;
    use axum::body::{Body, to_bytes};
    use axum::http::{Request, header};
    use palisade_proto::events::TenantId;
    use tower::ServiceExt as _;

    #[tokio::test]
    async fn create_approval_validates_file_sha256_hex() {
        let state = MgmtState::for_tests();
        let issued = state
            .api_tokens
            .issue(
                CreateTokenRequest {
                    tenant: TenantId(state.root_tenant_id),
                    env: "test".to_owned(),
                    scopes: vec!["approval.view".to_owned()],
                    description: "approval-sha-test".to_owned(),
                    created_by: "tester".to_owned(),
                    expires_at: None,
                },
                state.clock.now(),
            )
            .unwrap();
        let auth = format!("Bearer {}", issued.token.expose());
        let app = crate::mgmt::routes::router(state);

        // Path traversal in file_sha256 must be rejected with 400.
        let resp = app
            .clone()
            .oneshot(
                Request::post("/api/v1/approvals")
                    .header(header::AUTHORIZATION, &auth)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({
                            "computer_id": "comp-1",
                            "hostname": "WS-1",
                            "requester_sid": "S-1-5-21-1001",
                            "file_name": "tool.exe",
                            "file_path": "C:\\Tools\\tool.exe",
                            "file_sha256": "../tenant/reset",
                            "reason": "need tool"
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

        // Valid 64-char hex digest succeeds and is normalized to lowercase.
        let upper = "A".repeat(64);
        let resp = app
            .oneshot(
                Request::post("/api/v1/approvals")
                    .header(header::AUTHORIZATION, &auth)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({
                            "computer_id": "comp-1",
                            "hostname": "WS-1",
                            "requester_sid": "S-1-5-21-1001",
                            "file_name": "tool.exe",
                            "file_path": "C:\\Tools\\tool.exe",
                            "file_sha256": upper,
                            "reason": "need tool"
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::CREATED);
        let bytes = to_bytes(resp.into_body(), 1024 * 1024).await.unwrap();
        let body: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(body["file_identity"]["sha256"], "a".repeat(64));
    }
}
