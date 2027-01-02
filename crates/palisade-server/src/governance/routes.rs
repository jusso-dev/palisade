//! Governance HTTP API (#211) on the admin listener, and the periodic
//! sweep that expires exceptions, starts scheduled campaigns and sends
//! campaign notifications.

use std::collections::{BTreeMap, BTreeSet};

use axum::Router;
use axum::body::Bytes;
use axum::extract::{Path, RawQuery, State};
use axum::http::{HeaderMap, Method, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use serde::Deserialize;
use serde_json::{Value, json};

use super::campaign::{
    self, BuildContext, DecisionRequest, Inventory, InventoryBinding, InventoryException,
    InventoryInstaller, InventoryRule, NewCampaign, WorkflowError,
};
use super::export;
use super::{
    CampaignOrigin, Decision, ExceptionView, GOVERNED_CONTROLS, GovernanceSettings,
    GovernanceSignals, ReviewCampaign, ReviewItem, RuleInPolicy, ScheduledNotification,
    control_status, notification_schedule, overdue_banner, publish_gate_violations, split_rule_ref,
    stale_report,
};
use crate::mgmt::MgmtState;
use crate::mgmt::audit::{
    ActorKind, AuditCategory, AuditChannel, AuditOutcome, AuditSeverity, AuthMethod,
    NewAuditRecord, pg_list_audit,
};
use crate::mgmt::auth::{AccountStatus, Principal};
use crate::mgmt::policy_lifecycle::{PolicyDocument, PolicyRevision};
use crate::mgmt::rbac::{AuthzDecision, ResourceRef};
use crate::mgmt::routes::{
    RouteAccess, audit_action_required, authorize_request, decode_json_body,
    forbidden_missing_perm, next_id_or_500, parse_query_map, problem_resp, verify_audit_chain,
};
use crate::problem::Problem;
use palisade_policy::exceptions::register::ExceptionStatus;
use palisade_proto::events::Uuid7;

/// Mounts the governance routes.
pub fn routes() -> Router<crate::mgmt::MgmtState> {
    Router::new()
        .route(
            "/api/v1/governance/settings",
            get(get_settings).put(put_settings),
        )
        .route("/api/v1/governance/signals", post(post_signals))
        .route(
            "/api/v1/governance/campaigns",
            get(list_campaigns).post(create_campaign),
        )
        .route("/api/v1/governance/campaigns/{id}", get(get_campaign))
        .route(
            "/api/v1/governance/campaigns/{id}/decisions",
            post(post_decision),
        )
        .route(
            "/api/v1/governance/campaigns/{id}/complete",
            post(complete_campaign),
        )
        .route(
            "/api/v1/governance/campaigns/{id}/notifications",
            get(campaign_notifications),
        )
        .route("/api/v1/governance/prompts", get(get_prompts))
        .route("/api/v1/governance/controls", get(get_controls))
        .route("/api/v1/governance/stale", get(get_stale))
        .route("/api/v1/governance/queue", post(post_queue))
        .route("/api/v1/governance/rules", get(get_rule_metadata))
        .route("/api/v1/governance/register", get(get_register))
        .route("/api/v1/governance/attestations/{id}", get(get_attestation))
        .route(
            "/api/v1/governance/attestations/{id}/verify",
            get(verify_attestation_route),
        )
        .route("/api/v1/governance/publish-check/{id}", post(publish_check))
        .route("/api/v1/exceptions/{id}/accept-risk", post(accept_risk))
}

const fn perm(p: &'static str) -> RouteAccess {
    RouteAccess::Permission {
        perm: p,
        step_up: false,
    }
}

async fn auth(
    state: &MgmtState,
    headers: &HeaderMap,
    method: &Method,
    p: &'static str,
) -> Result<Principal, Box<Response>> {
    authorize_request(state, headers, method, perm(p), None).await
}

fn bad_request(msg: impl Into<String>) -> Response {
    problem_resp(
        StatusCode::BAD_REQUEST,
        "validation",
        "Validation failed",
        msg,
    )
}

fn not_found(msg: &'static str) -> Response {
    problem_resp(StatusCode::NOT_FOUND, "not-found", "Not found", msg)
}

fn workflow_err(e: &WorkflowError) -> Response {
    let status = match e {
        WorkflowError::Invalid(_) | WorkflowError::CommentRequired => StatusCode::BAD_REQUEST,
        WorkflowError::UnknownItem => StatusCode::NOT_FOUND,
        WorkflowError::NotOpen | WorkflowError::AlreadyDecided | WorkflowError::Incomplete(_) => {
            StatusCode::CONFLICT
        }
    };
    let slug = match e {
        WorkflowError::CommentRequired => "comment-required",
        WorkflowError::Incomplete(_) => "campaign-incomplete",
        WorkflowError::NotOpen | WorkflowError::AlreadyDecided => "conflict",
        WorkflowError::UnknownItem => "not-found",
        WorkflowError::Invalid(_) => "validation",
    };
    problem_resp(status, slug, "Request refused", e.to_string())
}

fn new_id(state: &MgmtState) -> Result<String, Box<Response>> {
    next_id_or_500(state).map(|id| id.to_string())
}

// ============================================================================
// Inventory
// ============================================================================

/// Snapshot of everything a campaign may review in `tenant`.
#[must_use]
pub fn inventory(state: &MgmtState, tenant: &str, now: i64) -> Inventory {
    let mut inv = Inventory::default();
    for p in state.policies.list_policies(tenant, false) {
        let Some(rev) = state.policies.active_revision(tenant, &p.id) else {
            continue;
        };
        inv.policy_versions.insert(p.id.clone(), rev.revision_no);
        for rule in rev.document.rules {
            inv.rules.push(InventoryRule {
                policy_id: p.id.clone(),
                rule,
            });
        }
    }
    for g in state.groups.list_groups(tenant) {
        inv.group_policies.insert(g.id, g.assigned_policy_ids);
    }
    for e in state.m2_controls.list_exceptions(tenant) {
        let live = matches!(
            e.effective_status(now),
            ExceptionStatus::Active | ExceptionStatus::Expiring
        );
        inv.exceptions.push(InventoryException {
            id: e.id,
            display: e.object_ref,
            owner: e.owner_id,
            risk_after: e.risk_after,
            approver: e.accepted_by.or(e.approved_by),
            created_at_secs: e.created_at_unix_secs,
            live,
        });
    }
    for u in state.m2_controls.list_updaters(tenant) {
        if u.enabled {
            inv.installers.push(InventoryInstaller {
                id: u.id,
                display: u.display_name,
                created_at_secs: None,
            });
        }
    }
    for b in state.rbac.list_bindings(tenant) {
        let privileged = state.rbac.get_role(&b.role_id).is_some_and(|r| {
            r.permissions.iter().any(|p| {
                p.ends_with(".manage")
                    || p.starts_with("role.")
                    || p == "risk.accept"
                    || p.starts_with("instance.")
            })
        });
        let active = b.valid_until_secs.is_none_or(|u| u > now);
        if privileged && active {
            inv.bindings.push(InventoryBinding {
                id: b.id,
                principal_id: b.principal_id,
                role: b.role_id,
                granted_by: b.granted_by,
                valid_from_secs: b.valid_from_secs,
            });
        }
    }
    inv
}

/// Whether `owner` resolves to an active user (or is a group) in `tenant`.
fn owner_exists(state: &MgmtState, tenant: &str, owner: &str) -> bool {
    if owner.starts_with("group:") {
        return true;
    }
    state.auth.list_users(tenant).iter().any(|u| {
        u.status == AccountStatus::Active
            && (u.id == owner
                || u.username.eq_ignore_ascii_case(owner)
                || u.email.eq_ignore_ascii_case(owner))
    })
}

/// Creates a campaign over the current inventory (used by the API and the
/// scheduler).
///
/// # Errors
///
/// A ready response when the request is invalid or IDs cannot be minted.
pub fn start_campaign(
    state: &MgmtState,
    tenant: &str,
    req: &NewCampaign,
    origin: CampaignOrigin,
    created_by: &str,
) -> Result<(ReviewCampaign, Vec<ReviewItem>), Box<Response>> {
    let now = state.now_secs();
    let settings = state.governance.settings(tenant);
    let inv = inventory(state, tenant, now);
    let campaign = campaign::new_campaign(
        new_id(state)?,
        tenant,
        req,
        origin,
        created_by,
        &settings,
        inv.policy_versions.clone(),
        now,
    )
    .map_err(|e| Box::new(workflow_err(&e)))?;
    let signals = state.governance.signals(tenant);
    let meta: BTreeMap<String, super::RuleGovernance> = state
        .governance
        .rule_metadata(tenant)
        .into_iter()
        .map(|m| (m.object_ref.clone(), m))
        .collect();
    let queued = state.governance.take_queued(tenant);
    let exists = |o: &str| owner_exists(state, tenant, o);
    let ctx = BuildContext {
        settings: &settings,
        signals: &signals,
        rule_meta: &meta,
        queued: &queued,
        owner_exists: &exists,
        fallback_group: campaign.fallback_group.as_deref(),
        now,
    };
    let mut id_err = None;
    let mut next = || {
        state
            .try_next_id()
            .map(|i| i.to_string())
            .unwrap_or_else(|e| {
                id_err = Some(e);
                String::new()
            })
    };
    let items = campaign::build_items(
        &campaign.id,
        &campaign.include,
        &campaign.scope,
        &inv,
        &ctx,
        &mut next,
    );
    if let Some(e) = id_err {
        return Err(Box::new(problem_resp(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal-error",
            "Internal server error",
            e,
        )));
    }
    state
        .governance
        .insert_campaign(campaign.clone(), items.clone());
    Ok((campaign, items))
}

// ============================================================================
// Settings & signals
// ============================================================================

async fn get_settings(State(state): State<MgmtState>, headers: HeaderMap) -> Response {
    let p = match auth(&state, &headers, &Method::GET, "governance.view").await {
        Ok(p) => p,
        Err(r) => return *r,
    };
    axum::Json(state.governance.settings(&p.acting_tenant)).into_response()
}

async fn put_settings(State(state): State<MgmtState>, headers: HeaderMap, body: Bytes) -> Response {
    let p = match auth(&state, &headers, &Method::PUT, "governance.manage").await {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let settings: GovernanceSettings = match decode_json_body(&body) {
        Ok(v) => v,
        Err(r) => return *r,
    };
    let before = state.governance.settings(&p.acting_tenant);
    if let Err(m) = state
        .governance
        .set_settings(&p.acting_tenant, settings.clone())
    {
        return bad_request(m);
    }
    if let Err(r) = audit_action_required(
        &state,
        &p,
        &headers,
        "governance.settings_updated",
        AuditCategory::Policy,
        AuditOutcome::Success,
        AuditSeverity::Notice,
        "governance_settings",
        &p.acting_tenant,
        "governance settings",
        serde_json::to_value(&before).ok(),
        serde_json::to_value(&settings).ok(),
        None,
        None,
    )
    .await
    {
        return *r;
    }
    axum::Json(settings).into_response()
}

async fn post_signals(State(state): State<MgmtState>, headers: HeaderMap, body: Bytes) -> Response {
    let p = match auth(&state, &headers, &Method::POST, "governance.manage").await {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let update: GovernanceSignals = match decode_json_body(&body) {
        Ok(v) => v,
        Err(r) => return *r,
    };
    state.governance.merge_signals(&p.acting_tenant, update);
    StatusCode::NO_CONTENT.into_response()
}

// ============================================================================
// Campaigns
// ============================================================================

async fn list_campaigns(State(state): State<MgmtState>, headers: HeaderMap) -> Response {
    let p = match auth(&state, &headers, &Method::GET, "governance.view").await {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let now = state.now_secs();
    let items: Vec<Value> = state
        .governance
        .campaigns(&p.acting_tenant)
        .into_iter()
        .map(|c| {
            let overdue = c.is_overdue(now);
            let mut v = serde_json::to_value(&c).unwrap_or(Value::Null);
            if let Some(o) = v.as_object_mut() {
                o.insert("overdue".to_owned(), json!(overdue));
            }
            v
        })
        .collect();
    axum::Json(json!({ "total": items.len(), "items": items })).into_response()
}

async fn create_campaign(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let p = match auth(&state, &headers, &Method::POST, "governance.manage").await {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let req: NewCampaign = if body.is_empty() {
        NewCampaign::default()
    } else {
        match decode_json_body(&body) {
            Ok(v) => v,
            Err(r) => return *r,
        }
    };
    if state.governance.open_campaign(&p.acting_tenant).is_some() {
        return problem_resp(
            StatusCode::CONFLICT,
            "conflict",
            "Campaign already open",
            "complete the open review campaign before starting another",
        );
    }
    let (c, items) = match start_campaign(
        &state,
        &p.acting_tenant,
        &req,
        CampaignOrigin::OnDemand,
        &p.id,
    ) {
        Ok(v) => v,
        Err(r) => return *r,
    };
    if let Err(r) = audit_action_required(
        &state,
        &p,
        &headers,
        "governance.campaign_created",
        AuditCategory::Policy,
        AuditOutcome::Success,
        AuditSeverity::Notice,
        "review_campaign",
        &c.id,
        &c.name,
        None,
        Some(json!({ "items": items.len(), "due_at_secs": c.due_at_secs })),
        None,
        None,
    )
    .await
    {
        return *r;
    }
    send_due_notifications(&state, &c.tenant_id);
    (
        StatusCode::CREATED,
        axum::Json(json!({ "campaign": c, "items": items })),
    )
        .into_response()
}

async fn get_campaign(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    let p = match auth(&state, &headers, &Method::GET, "governance.view").await {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let Some((c, items)) = state.governance.campaign(&p.acting_tenant, &id) else {
        return not_found("review campaign not found");
    };
    let overdue = c.is_overdue(state.now_secs());
    let pending = items.iter().filter(|i| i.decision.is_none()).count();
    axum::Json(json!({
        "campaign": c,
        "overdue": overdue,
        "pending": pending,
        "items": items,
    }))
    .into_response()
}

/// Checks whether `p` may edit a draft of `policy_id` in `tenant`, honouring
/// both tenant-wide permissions and object-scoped `policy_ids` bindings for
/// session principals (whose `p.permissions` was narrowed to tenant-wide by
/// the enclosing route's `authorize_request(..., None)` check).
fn can_edit_policy_draft(
    state: &MgmtState,
    p: &Principal,
    tenant: &str,
    policy_id: &str,
    now: i64,
) -> bool {
    if p.on_behalf_of_tenant.is_some() || p.token_id.is_some() {
        return p.permissions.contains("policy.edit_draft");
    }
    let resource = ResourceRef {
        tenant_id: tenant.to_owned(),
        policy_id: Some(policy_id.to_owned()),
        ..ResourceRef::default()
    };
    let ancestors = state.tenants.ancestors_of(tenant);
    matches!(
        state
            .rbac
            .authorize(&p.id, "policy.edit_draft", &resource, &ancestors, now),
        AuthzDecision::Allowed { .. }
    )
}

/// Opens the follow-up change for modify and retire: a draft of the policy
/// with the rule disabled (retire) or unchanged (modify), saved through the
/// normal draft workflow so it still needs review and publish.
fn open_change(
    state: &MgmtState,
    tenant: &str,
    reviewer: &str,
    item: &ReviewItem,
    decision: Decision,
    now: i64,
) -> Result<Option<String>, String> {
    let Some((policy_id, rule_id)) = split_rule_ref(&item.object_ref) else {
        // Non-rule objects: the change goes through their own workflow; the
        // decision itself is the proposal.
        return Ok(Some(format!(
            "proposal:{}:{}",
            decision.as_str(),
            item.object_ref
        )));
    };
    let base: PolicyDocument = match state.policies.active_draft(tenant, policy_id) {
        Some(d) => d.document,
        None => state
            .policies
            .active_revision(tenant, policy_id)
            .map(|r| r.document)
            .ok_or_else(|| "policy has no published revision".to_owned())?,
    };
    let mut doc = base;
    if decision == Decision::Retire {
        let Some(rule) = doc.rules.iter_mut().find(|r| r.id == rule_id) else {
            return Err("rule no longer exists in the policy".to_owned());
        };
        rule.enabled = false;
    }
    let draft_id = state.try_next_id().map_err(str::to_owned)?;
    let author_person = state.api_auth.person_behind(reviewer);
    let draft = state
        .policies
        .upsert_draft(draft_id, tenant, policy_id, &author_person, doc, false, now)
        .map_err(|e| format!("{e:?}"))?;
    Ok(Some(format!("draft:{}", draft.id)))
}

async fn post_decision(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    body: Bytes,
) -> Response {
    let p = match auth(&state, &headers, &Method::POST, "governance.review").await {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let req: DecisionRequest = match decode_json_body(&body) {
        Ok(v) => v,
        Err(r) => return *r,
    };
    let tenant = p.acting_tenant.clone();
    let now = state.now_secs();
    let settings = state.governance.settings(&tenant);
    let Some((c, mut items)) = state.governance.campaign(&tenant, &id) else {
        return not_found("review campaign not found");
    };
    let Some(idx) = items.iter().position(|i| i.id == req.item_id) else {
        return workflow_err(&WorkflowError::UnknownItem);
    };
    let Some(item) = items.get(idx).cloned() else {
        return workflow_err(&WorkflowError::UnknownItem);
    };
    let mut decision = match campaign::decide(&c, &item, &req, &p.id, &settings, now) {
        Ok(d) => d,
        Err(e) => return workflow_err(&e),
    };
    if matches!(decision.decision, Decision::Modify | Decision::Retire) {
        if let Some((policy_id, _)) = split_rule_ref(&item.object_ref)
            && !can_edit_policy_draft(&state, &p, &tenant, policy_id, now)
        {
            return forbidden_missing_perm("policy.edit_draft");
        }
        let author_person = state.api_auth.person_behind(&p.id);
        match open_change(
            &state,
            &tenant,
            &author_person,
            &item,
            decision.decision,
            now,
        ) {
            Ok(r) => decision.change_ref = r,
            Err(m) => {
                return problem_resp(
                    StatusCode::CONFLICT,
                    "change-not-opened",
                    "Could not open change",
                    m,
                );
            }
        }
    }
    if matches!(decision.decision, Decision::Attest | Decision::Renew) {
        state.governance.record_review(
            &tenant,
            &item.object_ref,
            &p.id,
            now,
            decision.new_review_by_secs,
        );
        if let (Some(rb), Some(ex_id)) = (
            decision.new_review_by_secs,
            item.object_ref.strip_prefix("exception:"),
        ) {
            let _ = state.m2_controls.set_next_review(&tenant, ex_id, rb);
        }
    }
    if let Some(slot) = items.get_mut(idx) {
        slot.decision = Some(decision.clone());
    }
    state.governance.update_campaign(c.clone(), items);
    if let Err(r) = audit_action_required(
        &state,
        &p,
        &headers,
        "governance.item_decided",
        AuditCategory::Policy,
        AuditOutcome::Success,
        AuditSeverity::Info,
        "review_item",
        &item.id,
        &item.object_ref,
        None,
        serde_json::to_value(&decision).ok(),
        decision.comment.clone(),
        None,
    )
    .await
    {
        return *r;
    }
    axum::Json(json!({ "item_id": item.id, "decision": decision })).into_response()
}

async fn complete_campaign(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    let p = match auth(&state, &headers, &Method::POST, "governance.manage").await {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let tenant = p.acting_tenant.clone();
    let now = state.now_secs();
    let Some((mut c, items)) = state.governance.campaign(&tenant, &id) else {
        return not_found("review campaign not found");
    };
    let att_id = match new_id(&state) {
        Ok(v) => v,
        Err(r) => return *r,
    };
    let after = inventory(&state, &tenant, now).policy_versions;
    let body = match campaign::complete(&mut c, &items, att_id, after, now) {
        Ok(b) => b,
        Err(e) => return workflow_err(&e),
    };
    let signer = match state.governance.signer() {
        Ok(s) => s,
        Err(m) => {
            return problem_resp(
                StatusCode::SERVICE_UNAVAILABLE,
                "signing-unavailable",
                "Signing unavailable",
                m.to_owned(),
            );
        }
    };
    let mut att = match signer.sign(body) {
        Ok(a) => a,
        Err(m) => {
            return problem_resp(
                StatusCode::INTERNAL_SERVER_ERROR,
                "signing-failed",
                "Signing failed",
                m,
            );
        }
    };
    // Hash-chain the attestation into the admin audit (#202).
    let tenant_uuid = tenant.parse().unwrap_or(state.root_tenant_id);
    let entry = state
        .record_audit(NewAuditRecord {
            tenant_id: tenant_uuid,
            on_behalf_of_tenant: None,
            actor_id: p.id.clone(),
            actor_kind: p.actor_kind,
            actor_display: p.display_name.clone(),
            auth_method: p.auth_method,
            session_id: p.session_id.clone().or_else(|| p.token_id.clone()),
            source_ip: p.source_ip.clone(),
            user_agent: p.user_agent.clone(),
            channel: p.channel,
            action: "governance.attestation_signed".to_owned(),
            category: AuditCategory::Policy,
            outcome: AuditOutcome::Success,
            severity: AuditSeverity::Notice,
            target_type: "attestation".to_owned(),
            target_id: att.body.id.clone(),
            target_display: c.name.clone(),
            before: None,
            after: Some(json!({
                "campaign_id": c.id,
                "digest": att.digest,
                "kid": att.kid,
                "items": att.body.items.len(),
            })),
            reason: None,
            ticket_ref: None,
            request_id: crate::mgmt::routes::request_id_from_headers(&headers),
            correlation_id: Some(c.id.clone()),
        })
        .await;
    match entry {
        Ok(e) => {
            att.audit_seq = Some(e.seq);
            att.audit_entry_hash = Some(e.entry_hash);
        }
        Err(e) => {
            return problem_resp(
                StatusCode::INTERNAL_SERVER_ERROR,
                "audit-persistence-failed",
                "Audit persistence failed",
                format!("failed to persist admin audit record: {e}"),
            );
        }
    }
    state.governance.update_campaign(c.clone(), items);
    state.governance.insert_attestation(att.clone());
    state.publish_live_event(
        &tenant,
        "governance.campaign_completed",
        json!({ "campaign_id": c.id, "attestation_id": att.body.id }),
    );
    (StatusCode::CREATED, axum::Json(att)).into_response()
}

async fn campaign_notifications(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    let p = match auth(&state, &headers, &Method::GET, "governance.view").await {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let Some((c, items)) = state.governance.campaign(&p.acting_tenant, &id) else {
        return not_found("review campaign not found");
    };
    let settings = state.governance.settings(&p.acting_tenant);
    let schedule = notification_schedule(&c, &items, &settings);
    let sent = state.governance.sent_notifications(&p.acting_tenant, &id);
    axum::Json(json!({ "schedule": schedule, "sent": sent })).into_response()
}

// ============================================================================
// Prompts, controls, stale report, queue
// ============================================================================

async fn get_prompts(State(state): State<MgmtState>, headers: HeaderMap) -> Response {
    let p = match auth(&state, &headers, &Method::GET, "governance.view").await {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let now = state.now_secs();
    let tenant = &p.acting_tenant;
    let campaigns: Vec<(ReviewCampaign, Vec<ReviewItem>)> = state
        .governance
        .campaigns(tenant)
        .into_iter()
        .filter_map(|c| state.governance.campaign(tenant, &c.id))
        .collect();
    let ids = [p.id.as_str(), p.username.as_str()];
    let prompts = campaign::prompts_for(&campaigns, &ids, false, now);
    let all: Vec<ReviewCampaign> = campaigns.into_iter().map(|(c, _)| c).collect();
    axum::Json(json!({
        "banner": overdue_banner(&all, now),
        "prompts": prompts,
    }))
    .into_response()
}

/// Governed control statuses for `tenant` at `now` (#208).
#[must_use]
pub fn controls(state: &MgmtState, tenant: &str, now: i64) -> Vec<super::ControlStatus> {
    let campaigns = state.governance.campaigns(tenant);
    let settings = state.governance.settings(tenant);
    GOVERNED_CONTROLS
        .iter()
        .map(|(control, kind)| control_status(control, *kind, &campaigns, &settings, now))
        .collect()
}

async fn get_controls(State(state): State<MgmtState>, headers: HeaderMap) -> Response {
    let p = match auth(&state, &headers, &Method::GET, "governance.view").await {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let items = controls(&state, &p.acting_tenant, state.now_secs());
    axum::Json(json!({ "items": items })).into_response()
}

async fn get_stale(State(state): State<MgmtState>, headers: HeaderMap) -> Response {
    let p = match auth(&state, &headers, &Method::GET, "governance.view").await {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let tenant = &p.acting_tenant;
    let now = state.now_secs();
    let inv = inventory(&state, tenant, now);
    let rules: Vec<RuleInPolicy<'_>> = inv
        .rules
        .iter()
        .map(|r| RuleInPolicy {
            policy_id: &r.policy_id,
            rule: &r.rule,
        })
        .collect();
    let records = state.m2_controls.list_exceptions(tenant);
    let exceptions: Vec<ExceptionView<'_>> = records
        .iter()
        .map(|e| ExceptionView {
            id: &e.id,
            display: &e.object_ref,
            expires_at_secs: e.expires_at_unix_secs,
            revoked: e.status == ExceptionStatus::Revoked,
        })
        .collect();
    let exists = |o: &str| owner_exists(&state, tenant, o);
    let findings = stale_report(
        &rules,
        &exceptions,
        &state.governance.signals(tenant),
        &state.governance.settings(tenant),
        &exists,
        now,
    );
    axum::Json(json!({
        "total": findings.len(),
        "items": findings,
        "queued": state.governance.queued(tenant),
    }))
    .into_response()
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct QueueRequest {
    object_refs: Vec<String>,
    /// `add_to_next_campaign` (default) or `propose_retirement`.
    #[serde(default)]
    action: Option<String>,
}

async fn post_queue(State(state): State<MgmtState>, headers: HeaderMap, body: Bytes) -> Response {
    let p = match auth(&state, &headers, &Method::POST, "governance.manage").await {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let req: QueueRequest = match decode_json_body(&body) {
        Ok(v) => v,
        Err(r) => return *r,
    };
    if req.object_refs.is_empty() || req.object_refs.len() > 1000 {
        return bad_request("object_refs must hold 1..=1000 references");
    }
    let tenant = p.acting_tenant.clone();
    let now = state.now_secs();
    match req.action.as_deref().unwrap_or("add_to_next_campaign") {
        "add_to_next_campaign" => {
            state
                .governance
                .queue_for_next_campaign(&tenant, req.object_refs.iter().cloned());
            axum::Json(json!({ "queued": req.object_refs })).into_response()
        }
        "propose_retirement" => {
            let mut drafts = BTreeMap::<String, Vec<String>>::new();
            for r in &req.object_refs {
                let Some((pid, rid)) = split_rule_ref(r) else {
                    return bad_request(format!("'{r}' is not a rule reference"));
                };
                drafts
                    .entry(pid.to_owned())
                    .or_default()
                    .push(rid.to_owned());
            }
            for pid in drafts.keys() {
                if !can_edit_policy_draft(&state, &p, &tenant, pid, now) {
                    return forbidden_missing_perm("policy.edit_draft");
                }
            }
            let mut opened = Vec::new();
            for (pid, rids) in drafts {
                let base = state
                    .policies
                    .active_draft(&tenant, &pid)
                    .map(|d| d.document)
                    .or_else(|| {
                        state
                            .policies
                            .active_revision(&tenant, &pid)
                            .map(|r: PolicyRevision| r.document)
                    });
                let Some(mut doc) = base else {
                    return not_found("policy has no published revision");
                };
                for rule in doc.rules.iter_mut().filter(|r| rids.contains(&r.id)) {
                    rule.enabled = false;
                }
                let draft_id = match next_id_or_500(&state) {
                    Ok(v) => v,
                    Err(r) => return *r,
                };
                let author_person = state.api_auth.person_behind(&p.id);
                match state.policies.upsert_draft(
                    draft_id,
                    &tenant,
                    &pid,
                    &author_person,
                    doc,
                    false,
                    now,
                ) {
                    Ok(d) => opened.push(json!({ "policy_id": pid, "draft_id": d.id })),
                    Err(e) => {
                        return problem_resp(
                            StatusCode::CONFLICT,
                            "change-not-opened",
                            "Could not open change",
                            format!("{e:?}"),
                        );
                    }
                }
            }
            axum::Json(json!({ "drafts": opened })).into_response()
        }
        _ => bad_request("action must be add_to_next_campaign or propose_retirement"),
    }
}

async fn get_rule_metadata(State(state): State<MgmtState>, headers: HeaderMap) -> Response {
    let p = match auth(&state, &headers, &Method::GET, "governance.view").await {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let items = state.governance.rule_metadata(&p.acting_tenant);
    axum::Json(json!({ "total": items.len(), "items": items })).into_response()
}

// ============================================================================
// Register & attestations export
// ============================================================================

fn download(content_type: &'static str, filename: String, body: Vec<u8>) -> Response {
    let disposition = format!("attachment; filename=\"{filename}\"");
    (
        [
            (header::CONTENT_TYPE, content_type.to_owned()),
            (header::CONTENT_DISPOSITION, disposition),
            (header::CACHE_CONTROL, "private, no-store".to_owned()),
        ],
        body,
    )
        .into_response()
}

async fn get_register(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    RawQuery(q): RawQuery,
) -> Response {
    let p = match auth(&state, &headers, &Method::GET, "exception.view").await {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let now = state.now_secs();
    let rows = export::register_rows(&state.m2_controls.list_exceptions(&p.acting_tenant), now);
    let format = parse_query_map(q.as_deref())
        .get("format")
        .cloned()
        .unwrap_or_default();
    match format.as_str() {
        "csv" => download(
            "text/csv; charset=utf-8",
            "exception-register.csv".to_owned(),
            export::register_csv(&rows).into_bytes(),
        ),
        "pdf" => match export::register_pdf(&rows) {
            Ok(b) => download("application/pdf", "exception-register.pdf".to_owned(), b),
            Err(m) => problem_resp(
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal-error",
                "PDF rendering failed",
                m,
            ),
        },
        "" | "json" => axum::Json(json!({ "total": rows.len(), "items": rows })).into_response(),
        _ => bad_request("format must be json, csv or pdf"),
    }
}

async fn get_attestation(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    RawQuery(q): RawQuery,
) -> Response {
    let p = match auth(&state, &headers, &Method::GET, "governance.view").await {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let Some(att) = state.governance.attestation(&p.acting_tenant, &id) else {
        return not_found("attestation not found");
    };
    let format = parse_query_map(q.as_deref())
        .get("format")
        .cloned()
        .unwrap_or_default();
    match format.as_str() {
        "csv" => download(
            "text/csv; charset=utf-8",
            format!("attestation-{id}.csv"),
            export::attestation_csv(&att).into_bytes(),
        ),
        "pdf" => match export::attestation_pdf(&att) {
            Ok(b) => download("application/pdf", format!("attestation-{id}.pdf"), b),
            Err(m) => problem_resp(
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal-error",
                "PDF rendering failed",
                m,
            ),
        },
        "" | "json" => axum::Json(att).into_response(),
        _ => bad_request("format must be json, csv or pdf"),
    }
}

async fn verify_attestation_route(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    let p = match auth(&state, &headers, &Method::GET, "governance.view").await {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let Some(att) = state.governance.attestation(&p.acting_tenant, &id) else {
        return not_found("attestation not found");
    };
    let key = state.governance.signer().ok().and_then(|s| s.public_key());
    let signature_valid = key
        .as_ref()
        .is_some_and(|k| super::verify_attestation(&att, k));
    let chain = match verify_audit_chain(&state, &p.acting_tenant).await {
        Ok(v) => v,
        Err(e) => {
            return problem_resp(
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal-error",
                "Audit verification failed",
                e.to_string(),
            );
        }
    };
    let chained = match att.audit_seq {
        Some(seq) if seq > 0 => match &state.database {
            Some(db) => {
                let tenant_uuid = p
                    .acting_tenant
                    .parse::<Uuid7>()
                    .unwrap_or(state.root_tenant_id);
                let entries =
                    match pg_list_audit(db, tenant_uuid, Some(seq.saturating_sub(1)), 1).await {
                        Ok(rows) => rows,
                        Err(e) => {
                            return problem_resp(
                                StatusCode::INTERNAL_SERVER_ERROR,
                                "internal-error",
                                "Audit verification failed",
                                e.to_string(),
                            );
                        }
                    };
                entries.iter().any(|e| {
                    e.seq == seq
                        && Some(&e.entry_hash) == att.audit_entry_hash.as_ref()
                        && e.target_id == att.body.id
                })
            }
            None => state
                .audit
                .all_for_tenant(&p.acting_tenant)
                .iter()
                .any(|e| {
                    e.seq == seq
                        && Some(&e.entry_hash) == att.audit_entry_hash.as_ref()
                        && e.target_id == att.body.id
                }),
        },
        _ => false,
    };
    axum::Json(json!({
        "signature_valid": signature_valid,
        "audit_chained": chained,
        "audit_chain": chain,
    }))
    .into_response()
}

// ============================================================================
// Publish gate
// ============================================================================

#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct PublishCheckRequest {
    /// Linked harness run or simulation (#213, E15).
    test_evidence: Option<super::TestEvidenceLink>,
}

/// Rule IDs whose presence differs between `before` and `after` (apps
/// added or removed).
fn changes_applications(before: Option<&PolicyDocument>, after: &PolicyDocument) -> bool {
    let ids = |d: &PolicyDocument| -> BTreeSet<String> {
        d.rules
            .iter()
            .filter(|r| r.enabled)
            .map(|r| r.id.clone())
            .collect()
    };
    let a = ids(after);
    before.map_or(!a.is_empty(), |b| ids(b) != a)
}

/// Runs the publish gate against `policy_id`'s open draft (#211). Returns
/// `Ok(())` when publishing may proceed, after recording test evidence.
///
/// # Errors
///
/// A 422 response naming the violations, or a 404 when there is no draft.
pub fn check_publish(
    state: &MgmtState,
    tenant: &str,
    policy_id: &str,
    test_evidence: Option<&super::TestEvidenceLink>,
) -> Result<(), Box<Response>> {
    let settings = state.governance.settings(tenant);
    let Some(draft) = state.policies.active_draft(tenant, policy_id) else {
        return Err(Box::new(not_found("no active draft to publish")));
    };
    let now = state.now_secs();
    if settings.publish_gate {
        let violations = publish_gate_violations(&draft.document.rules, &settings, now);
        if !violations.is_empty() {
            return Err(Box::new(gate_refusal(
                "publish-gate",
                "rules are missing governance metadata",
                json!(violations),
            )));
        }
    }
    if settings.require_change_testing {
        let before = state.policies.active_revision(tenant, policy_id);
        if changes_applications(before.as_ref().map(|r| &r.document), &draft.document) {
            match test_evidence {
                Some(link) if link.passed && !link.reference.trim().is_empty() => {}
                Some(_) => {
                    return Err(Box::new(gate_refusal(
                        "change-testing-failed",
                        "the linked harness run or simulation did not pass",
                        Value::Null,
                    )));
                }
                None => {
                    return Err(Box::new(gate_refusal(
                        "change-testing-required",
                        "this change adds or removes applications; link a passing harness run or simulation",
                        Value::Null,
                    )));
                }
            }
        }
    }
    Ok(())
}

fn gate_refusal(slug: &'static str, detail: &str, violations: Value) -> Response {
    let mut problem = Problem {
        status: StatusCode::UNPROCESSABLE_ENTITY,
        slug,
        title: "Publish refused by governance",
        detail: detail.to_owned(),
        extensions: serde_json::Map::new(),
    };
    if !violations.is_null() {
        problem = problem.with_extension("violations", violations);
    }
    problem.into_response()
}

async fn publish_check(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    body: Bytes,
) -> Response {
    let p = match auth(&state, &headers, &Method::POST, "policy.publish").await {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let req: PublishCheckRequest = if body.is_empty() {
        PublishCheckRequest::default()
    } else {
        match decode_json_body(&body) {
            Ok(v) => v,
            Err(r) => return *r,
        }
    };
    match check_publish(&state, &p.acting_tenant, &id, req.test_evidence.as_ref()) {
        Ok(()) => axum::Json(json!({ "allowed": true })).into_response(),
        Err(r) => *r,
    }
}

// ============================================================================
// Risk acceptance
// ============================================================================

async fn accept_risk(
    State(state): State<MgmtState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    let p = match auth(&state, &headers, &Method::POST, "risk.accept").await {
        Ok(p) => p,
        Err(r) => return *r,
    };
    let (prev, rec) = match state.m2_controls.accept_risk_resolved(
        &p.acting_tenant,
        &id,
        &p.id,
        state.now_secs(),
        |principal_id| state.api_auth.person_behind(principal_id),
    ) {
        Ok(pair) => pair,
        Err(m) if m.contains("not found") => return not_found("policy exception not found"),
        Err(m) if m.contains("distinct second approver") => {
            return problem_resp(
                StatusCode::FORBIDDEN,
                "forbidden",
                "Two-person approval required",
                m,
            );
        }
        Err(m) => return problem_resp(StatusCode::CONFLICT, "conflict", "Request refused", m),
    };
    if let Err(r) = audit_action_required(
        &state,
        &p,
        &headers,
        "exception.risk_accepted",
        AuditCategory::Approval,
        AuditOutcome::Success,
        AuditSeverity::Warning,
        "policy_exception",
        &rec.id,
        &rec.object_ref,
        Some(json!({
            "status": prev.status,
            "approved_by": prev.approved_by,
            "accepted_by": prev.accepted_by,
        })),
        Some(json!({
            "status": rec.status,
            "risk_after": rec.risk_after,
            "approved_by": rec.approved_by,
            "accepted_by": rec.accepted_by,
        })),
        None,
        rec.ticket_ref.clone(),
    )
    .await
    {
        state.m2_controls.insert_exception(prev);
        return *r;
    }
    axum::Json(rec).into_response()
}

// ============================================================================
// Sweep
// ============================================================================

fn system_record(tenant: &str, root: palisade_proto::events::Uuid7) -> NewAuditRecord {
    NewAuditRecord {
        tenant_id: tenant.parse().unwrap_or(root),
        on_behalf_of_tenant: None,
        actor_id: "system:governance".to_owned(),
        actor_kind: ActorKind::SystemJob,
        actor_display: "Governance sweep".to_owned(),
        auth_method: AuthMethod::System,
        session_id: None,
        source_ip: "127.0.0.1".to_owned(),
        user_agent: "palisade-governance".to_owned(),
        channel: AuditChannel::Job,
        action: String::new(),
        category: AuditCategory::Policy,
        outcome: AuditOutcome::Success,
        severity: AuditSeverity::Notice,
        target_type: String::new(),
        target_id: String::new(),
        target_display: String::new(),
        before: None,
        after: None,
        reason: None,
        ticket_ref: None,
        request_id: "governance-sweep".to_owned(),
        correlation_id: None,
    }
}

/// Sends the campaign notifications of `tenant` that are due and not yet
/// sent, as live events. Returns those sent.
pub fn send_due_notifications(state: &MgmtState, tenant: &str) -> Vec<ScheduledNotification> {
    let now = state.now_secs();
    let settings = state.governance.settings(tenant);
    let mut due = Vec::new();
    for c in state.governance.campaigns(tenant) {
        if let Some((c, items)) = state.governance.campaign(tenant, &c.id) {
            due.extend(
                notification_schedule(&c, &items, &settings)
                    .into_iter()
                    .filter(|n| n.at_secs <= now),
            );
        }
    }
    let sent = state.governance.mark_sent(tenant, due);
    for n in &sent {
        state.publish_live_event(
            tenant,
            "governance.notification",
            serde_json::to_value(n).unwrap_or(Value::Null),
        );
    }
    sent
}

/// What one sweep of a tenant did.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SweepOutcome {
    /// Exceptions that expired.
    pub expired_exceptions: Vec<String>,
    /// Scheduled campaign created.
    pub campaign_created: Option<String>,
    /// Notifications sent.
    pub notifications: usize,
}

/// One governance sweep of `tenant` (#211): disables expired exceptions
/// and logs each, starts the scheduled campaign when due, and sends due
/// notifications.
pub async fn sweep_tenant(state: &MgmtState, tenant: &str) -> SweepOutcome {
    let now = state.now_secs();
    let mut out = SweepOutcome::default();
    for rec in state.m2_controls.expire_due(tenant, now) {
        let mut r = system_record(tenant, state.root_tenant_id);
        r.action = "exception.expired".to_owned();
        r.category = AuditCategory::Approval;
        r.target_type = "policy_exception".to_owned();
        r.target_id.clone_from(&rec.id);
        r.target_display.clone_from(&rec.object_ref);
        r.after =
            Some(json!({ "status": "expired", "expires_at_unix_secs": rec.expires_at_unix_secs }));
        r.reason = Some("exception passed its expiry; grant disabled".to_owned());
        if let Err(e) = state.record_audit(r).await {
            tracing::error!(tenant, error = %e, "could not log exception expiry");
        }
        state.publish_live_event(tenant, "exception.expired", json!({ "id": rec.id }));
        out.expired_exceptions.push(rec.id);
    }
    let settings = state.governance.settings(tenant);
    let campaigns = state.governance.campaigns(tenant);
    let meta = state.governance.rule_metadata(tenant);
    if campaign::should_schedule(&campaigns, &meta, &settings, now) {
        match start_campaign(
            state,
            tenant,
            &NewCampaign::default(),
            CampaignOrigin::Scheduled,
            "system:governance",
        ) {
            Ok((c, items)) => {
                let mut r = system_record(tenant, state.root_tenant_id);
                r.action = "governance.campaign_created".to_owned();
                r.target_type = "review_campaign".to_owned();
                r.target_id.clone_from(&c.id);
                r.target_display.clone_from(&c.name);
                r.after = Some(json!({ "items": items.len(), "origin": "scheduled" }));
                if let Err(e) = state.record_audit(r).await {
                    tracing::error!(tenant, error = %e, "could not log scheduled campaign");
                }
                out.campaign_created = Some(c.id);
            }
            Err(_) => tracing::error!(tenant, "could not start scheduled review campaign"),
        }
    }
    out.notifications = send_due_notifications(state, tenant).len();
    out
}

/// Runs [`sweep_tenant`] for every tenant every `interval`.
pub async fn run_sweeper(state: MgmtState, interval: std::time::Duration) {
    let mut timer = tokio::time::interval(interval);
    timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        timer.tick().await;
        for t in state.tenants.list(None, true) {
            let _ = sweep_tenant(&state, &t.id).await;
        }
    }
}

/// Whether any campaign of `tenant` is overdue — used by the console banner.
#[must_use]
pub fn console_banner(state: &MgmtState, tenant: &str) -> Option<String> {
    overdue_banner(&state.governance.campaigns(tenant), state.now_secs())
}

#[cfg(test)]
mod sod_tests {
    use super::*;
    use crate::api_auth::NewPersonalToken;
    use crate::mgmt::policy_lifecycle::PolicyRule;
    use crate::mgmt::rbac::{BindingSource, RoleBinding, RoleScope, ScopeKind};
    use axum::body::Body;
    use axum::http::Request;
    use palisade_policy::exceptions::register::ExceptionStatus;
    use tower::ServiceExt as _;

    fn setup_user_with_pat(
        state: &MgmtState,
        username: &str,
        scopes: &[&str],
    ) -> (String, String, String) {
        let tenant = state.root_tenant_id.to_string();
        let now = state.now_secs();
        let user = state
            .auth
            .create_user(
                state.next_id(),
                tenant.clone(),
                username.to_owned(),
                format!("{username}@example.test"),
                username.to_owned(),
                "Correct-Horse-Battery-99!",
                false,
                false,
            )
            .unwrap();
        let super_admin = state.rbac.get_role("Super Admin").unwrap();
        state
            .rbac
            .grant_binding(
                RoleBinding {
                    id: state.next_id().to_string(),
                    principal_id: user.id.clone(),
                    role_id: super_admin.id,
                    scope: RoleScope {
                        tenant_id: tenant.clone(),
                        scope_kind: ScopeKind::TenantOnly,
                        group_ids: Vec::new(),
                        policy_ids: Vec::new(),
                        rule_group_ids: Vec::new(),
                    },
                    source: BindingSource::Manual,
                    valid_from_secs: 0,
                    valid_until_secs: None,
                    granted_by: Some("test".to_owned()),
                },
                None,
            )
            .unwrap();
        let (_, pat_raw) = state
            .api_auth
            .create_pat(
                &user.id,
                &tenant,
                NewPersonalToken {
                    name: format!("{username}-pat"),
                    scopes: scopes.iter().map(|s| (*s).to_owned()).collect(),
                    expires_in_days: Some(7),
                    ..NewPersonalToken::default()
                },
                now,
            )
            .unwrap();
        let (_, pat2_raw) = state
            .api_auth
            .create_pat(
                &user.id,
                &tenant,
                NewPersonalToken {
                    name: format!("{username}-pat-2"),
                    scopes: scopes.iter().map(|s| (*s).to_owned()).collect(),
                    expires_in_days: Some(7),
                    ..NewPersonalToken::default()
                },
                now,
            )
            .unwrap();
        (
            user.id,
            format!("Bearer {}", pat_raw.expose()),
            format!("Bearer {}", pat2_raw.expose()),
        )
    }

    async fn call_json(
        app: &Router,
        method: &str,
        uri: &str,
        auth_header: &str,
        body: Option<serde_json::Value>,
    ) -> (StatusCode, serde_json::Value) {
        let mut builder = Request::builder()
            .method(method)
            .uri(uri)
            .header(header::AUTHORIZATION, auth_header);
        let req_body = match body {
            Some(v) => {
                builder = builder.header(header::CONTENT_TYPE, "application/json");
                Body::from(v.to_string())
            }
            None => Body::empty(),
        };
        let resp = app
            .clone()
            .oneshot(builder.body(req_body).unwrap())
            .await
            .unwrap();
        let status = resp.status();
        let bytes = axum::body::to_bytes(resp.into_body(), 1 << 20)
            .await
            .unwrap();
        let parsed = serde_json::from_slice(&bytes)
            .unwrap_or_else(|_| json!({ "raw": String::from_utf8_lossy(&bytes).into_owned() }));
        (status, parsed)
    }

    fn test_rule(id: &str, value: &str) -> PolicyRule {
        PolicyRule {
            id: id.to_owned(),
            name: format!("Rule {id}"),
            rule_type: "path".to_owned(),
            action: "allow".to_owned(),
            match_value: value.to_owned(),
            enabled: true,
            owner: "group:app-owners".to_owned(),
            justification: "Business application".to_owned(),
            ticket_ref: Some("CHG-1".to_owned()),
            review_by: None,
            tags: Vec::new(),
        }
    }

    #[tokio::test]
    async fn pat_cannot_bypass_sod_on_accept_risk_or_governance_drafts() {
        let state = MgmtState::for_tests();
        let tenant = state.root_tenant_id.to_string();
        let now = state.now_secs();
        let mut api_settings = state.api_auth.tenant_settings(&tenant);
        api_settings.allow_restricted_permissions = true;
        state
            .api_auth
            .set_tenant_settings(&tenant, api_settings)
            .unwrap();
        let scopes = &[
            "api.use",
            "exception.manage",
            "exception.view",
            "risk.accept",
            "governance.manage",
            "governance.review",
            "governance.view",
            "policy.view",
            "policy.create",
            "policy.edit_draft",
            "policy.submit_for_review",
            "policy.publish",
        ];
        let (alice_id, alice_pat1, alice_pat2) = setup_user_with_pat(&state, "alice", scopes);
        let (_bob_id, bob_pat, _) = setup_user_with_pat(&state, "bob", scopes);
        let settings = crate::config::ListenerSettings {
            kind: crate::config::ListenerKind::Admin,
            bind: crate::config::BindTarget::Ip([127, 0, 0, 1].into()),
            port: 8443,
            public_url: None,
            body_limit: 16 * 1024 * 1024,
            request_timeout: std::time::Duration::from_secs(30),
            max_connections: 16,
            client_ca_file: None,
        };
        let app = crate::http::apply_stack(crate::mgmt::routes::router(state.clone()), &settings);

        // 1. Alice creates a blocklist exemption with PAT 1 and tries to accept risk with PAT 2.
        let (st, ex) = call_json(
            &app,
            "POST",
            "/api/v1/exceptions",
            &alice_pat1,
            Some(json!({
                "kind": "blocklist_exemption",
                "object_ref": "sha256:deadbeef",
                "scope": { "host_id": "ws-01" },
                "justification": "Forensic tool",
                "risk_before": "critical",
                "risk_after": "high",
                "next_review_at_unix_secs": now + 86_400,
                "expires_at_unix_secs": now + 30 * 86_400
            })),
        )
        .await;
        assert_eq!(st, StatusCode::CREATED, "{ex}");
        assert_eq!(ex["status"], "pending_approval");
        let ex_id = ex["id"].as_str().unwrap().to_owned();

        // Same person via second PAT must be rejected with 403 Forbidden (SoD check).
        let (st, refused) = call_json(
            &app,
            "POST",
            &format!("/api/v1/exceptions/{ex_id}/accept-risk"),
            &alice_pat2,
            None,
        )
        .await;
        assert_eq!(st, StatusCode::FORBIDDEN, "{refused}");
        assert_eq!(
            refused["title"], "Two-person approval required",
            "{refused}"
        );
        assert_eq!(
            state
                .m2_controls
                .list_exceptions(&tenant)
                .into_iter()
                .find(|e| e.id == ex_id)
                .unwrap()
                .status,
            ExceptionStatus::PendingApproval
        );

        // Distinct person (Bob) can accept risk.
        let (st, accepted) = call_json(
            &app,
            "POST",
            &format!("/api/v1/exceptions/{ex_id}/accept-risk"),
            &bob_pat,
            None,
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{accepted}");
        assert_eq!(accepted["status"], "active");

        // 2. Governance retirement draft via PAT attributes editor_id to resolved user (alice_id),
        // preventing Alice from self-approving via her own identity or second PAT.
        let (st, pol) = call_json(
            &app,
            "POST",
            "/api/v1/policies",
            &alice_pat1,
            Some(json!({ "name": "GovPol" })),
        )
        .await;
        assert_eq!(st, StatusCode::CREATED, "{pol}");
        let pol_id = pol["id"].as_str().unwrap().to_owned();
        let rules = vec![
            test_rule("rule-1", r"C:\Tools\a.exe"),
            test_rule("rule-2", r"C:\Tools\b.exe"),
        ];
        let (st, d) = call_json(
            &app,
            "PUT",
            &format!("/api/v1/policies/{pol_id}/draft"),
            &alice_pat1,
            Some(json!({ "document": { "rules": rules } })),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{d}");
        let (st, r) = call_json(
            &app,
            "POST",
            &format!("/api/v1/policies/{pol_id}/publish"),
            &alice_pat1,
            Some(json!({ "reason": "initial" })),
        )
        .await;
        assert_eq!(st, StatusCode::CREATED, "{r}");

        let (st, queued) = call_json(
            &app,
            "POST",
            "/api/v1/governance/queue",
            &alice_pat1,
            Some(json!({
                "action": "propose_retirement",
                "object_refs": [format!("rule:{pol_id}/rule-1")]
            })),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{queued}");
        let draft = state
            .policies
            .active_draft(&tenant, &pol_id)
            .expect("retirement draft should exist");
        assert_eq!(
            draft.editor_id, alice_id,
            "PAT retirement draft must store resolved person_behind editor_id"
        );

        // 3. Campaign decision opening a change via PAT also resolves editor_id to alice_id.
        let (st, campaign_body) = call_json(
            &app,
            "POST",
            "/api/v1/governance/campaigns",
            &alice_pat1,
            Some(json!({ "name": "Q4 Review" })),
        )
        .await;
        assert_eq!(st, StatusCode::CREATED, "{campaign_body}");
        let campaign_id = campaign_body["campaign"]["id"].as_str().unwrap().to_owned();
        let item_id = campaign_body["items"]
            .as_array()
            .unwrap()
            .iter()
            .find(|i| i["object_ref"] == format!("rule:{pol_id}/rule-2"))
            .unwrap()["id"]
            .as_str()
            .unwrap()
            .to_owned();

        let (st, decision_body) = call_json(
            &app,
            "POST",
            &format!("/api/v1/governance/campaigns/{campaign_id}/decisions"),
            &alice_pat1,
            Some(json!({
                "item_id": item_id,
                "decision": "retire",
                "comment": "unused"
            })),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{decision_body}");
        let draft = state
            .policies
            .active_draft(&tenant, &pol_id)
            .expect("decision draft should exist");
        assert_eq!(
            draft.editor_id, alice_id,
            "campaign open_change draft must store resolved person_behind editor_id"
        );
    }
}
