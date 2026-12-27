//! Approval-channel tests (#144): link tokens, HMAC verification, replay,
//! idempotency, push payloads, card rendering, and the REST API end to end
//! through the management router.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use axum::Router;
use axum::body::Body;
use axum::http::{HeaderMap, Request, StatusCode, header};
use palisade_proto::approvals::governance::RecordedApproval;
use palisade_proto::approvals::{
    ActorType, ApprovalMethod, ApprovalRequest, ApprovalScope, DecidedVia, RequestStatus,
    TransitionActor, TransitionPermission,
};
use serde_json::{Value, json};
use tower::ServiceExt;

use super::chat_cards::{self, CardFormat, CardSummary, build_card};
use super::email_links::{EmailLinkRegistry, LinkAction, LinkError};
use super::gateway::{ChannelOutcome, QuickOffer};
use super::inbound_webhook::{
    self, IdempotencyClaim, InboundMapping, InboundRegistry, MappedOutcome, SignatureError,
};
use super::pwa_push::{PushKind, PushPayload, PushRegistry, PushSubscriptionInput};
use super::*;
use crate::mgmt::MgmtState;
use crate::mgmt::approvals::CreateApprovalInput;
use crate::mgmt::auth::CSRF_HEADER_NAME;
use crate::mgmt::rbac::{BindingSource, RoleBinding, RoleScope, ScopeKind};

const PASSWORD: &str = "palisade-super-strong-passphrase";
const SHA: &str = "4f1f8e2c6a3b9d0e7c5a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60";
const T0: i64 = 1_767_225_600;

// ---------------------------------------------------------------- units

#[test]
fn email_link_is_single_use_and_bound_to_the_approver() {
    let reg = EmailLinkRegistry::default();
    let tok = reg
        .issue("t1", "r1", 3, "alice", LinkAction::Approve, 900, T0)
        .unwrap();
    // Forwarded to bob: refused, and alice's link is not burnt.
    assert_eq!(
        reg.redeem(&tok, "bob", "t1", 0, None, T0 + 1),
        Err(LinkError::WrongApprover)
    );
    assert_eq!(
        reg.redeem(&tok, "alice", "t2", 0, None, T0 + 1),
        Err(LinkError::WrongTenant)
    );
    // Inspect does not consume.
    assert!(reg.inspect(&tok, "alice", "t1", T0 + 1).is_ok());
    assert!(reg.inspect(&tok, "alice", "t1", T0 + 2).is_ok());
    let claims = reg.redeem(&tok, "alice", "t1", 0, None, T0 + 2).unwrap();
    assert_eq!(claims.revision, 3);
    assert_eq!(claims.action, LinkAction::Approve);
    assert_eq!(
        reg.redeem(&tok, "alice", "t1", 0, None, T0 + 3),
        Err(LinkError::AlreadyUsed)
    );
    assert_eq!(
        reg.inspect(&tok, "alice", "t1", T0 + 3),
        Err(LinkError::AlreadyUsed)
    );
}

#[test]
fn email_link_expiry_tampering_mfa_age_and_storage() {
    let reg = EmailLinkRegistry::default();
    let tok = reg
        .issue("t1", "r1", 1, "alice", LinkAction::Reject, 900, T0)
        .unwrap();
    assert_eq!(reg.verify(&tok, T0 + 900), Err(LinkError::Expired));
    assert_eq!(reg.verify(&tok, T0 - 3600), Err(LinkError::Expired));

    // Flip one byte of the payload: the signature no longer verifies.
    let (payload, sig) = tok.split_once('.').unwrap();
    let mut bytes = payload.as_bytes().to_vec();
    bytes[5] = if bytes[5] == b'A' { b'B' } else { b'A' };
    let forged = format!("{}.{sig}", String::from_utf8(bytes).unwrap());
    assert_eq!(reg.verify(&forged, T0 + 1), Err(LinkError::Invalid));
    assert_eq!(reg.verify("garbage", T0 + 1), Err(LinkError::Invalid));
    // Another server key cannot mint links for this one.
    let other = EmailLinkRegistry::default();
    let foreign = other
        .issue("t1", "r1", 1, "alice", LinkAction::Approve, 900, T0)
        .unwrap();
    assert_eq!(reg.verify(&foreign, T0 + 1), Err(LinkError::Invalid));

    // Step-up age.
    assert_eq!(
        reg.redeem(&tok, "alice", "t1", 601, Some(600), T0 + 1),
        Err(LinkError::MfaTooOld)
    );
    // Only nonce digests are stored.
    let claims = reg.verify(&tok, T0 + 1).unwrap();
    assert!(!reg.stores_raw(&claims.nonce));
    assert_eq!(reg.outstanding(), 1);
    // Revoking the request kills the link.
    assert_eq!(reg.revoke_request("r1"), 1);
    assert_eq!(
        reg.redeem(&tok, "alice", "t1", 0, None, T0 + 2),
        Err(LinkError::AlreadyUsed)
    );
    // Lifetimes outside 15 minutes to 7 days are refused.
    assert!(
        reg.issue("t1", "r1", 1, "a", LinkAction::Approve, 60, T0)
            .is_err()
    );
    assert!(
        reg.issue("t1", "r1", 1, "a", LinkAction::Approve, 8 * 86_400, T0)
            .is_err()
    );
}

#[test]
fn chat_callback_hmac_window_and_replay() {
    let secret = b"chat-secret";
    let body = br#"{"type":"decision"}"#;
    let sig = chat_cards::sign_callback(secret, T0, body);
    assert!(sig.starts_with("v1="));
    assert!(chat_cards::verify_callback(secret, T0, body, &sig, T0 + 10).is_ok());
    let bare = sig.trim_start_matches("v1=");
    assert!(chat_cards::verify_callback(secret, T0, body, &format!("sha256={bare}"), T0).is_ok());
    assert_eq!(
        chat_cards::verify_callback(secret, T0, body, &sig, T0 + 301),
        Err(chat_cards::CallbackError::Stale)
    );
    assert_eq!(
        chat_cards::verify_callback(b"other", T0, body, &sig, T0),
        Err(chat_cards::CallbackError::BadSignature)
    );
    assert_eq!(
        chat_cards::verify_callback(secret, T0, b"{}", &sig, T0),
        Err(chat_cards::CallbackError::BadSignature)
    );
    assert_eq!(
        chat_cards::verify_callback(secret, T0, body, "v1=zz", T0),
        Err(chat_cards::CallbackError::BadSignature)
    );
    let reg = chat_cards::ChatRegistry::default();
    assert!(reg.accept_once("i1", &sig, T0).is_ok());
    assert_eq!(
        reg.accept_once("i1", &sig, T0 + 1),
        Err(chat_cards::CallbackError::Replay)
    );
    assert!(reg.accept_once("i2", &sig, T0 + 1).is_ok());
}

#[test]
fn chat_account_link_codes_are_single_use_and_scoped() {
    let reg = chat_cards::ChatRegistry::default();
    let code = reg.start_link("i1", "U123", T0).unwrap();
    assert!(reg.confirm_link("i2", &code, "alice", T0 + 1).is_err());
    // A failed confirm consumes the code.
    assert!(reg.confirm_link("i1", &code, "alice", T0 + 1).is_err());
    let code = reg.start_link("i1", "U123", T0).unwrap();
    assert!(
        reg.confirm_link("i1", &code, "alice", T0 + LINK_TTL_PLUS)
            .is_err()
    );
    let code = reg.start_link("i1", "U123", T0).unwrap();
    let link = reg.confirm_link("i1", &code, "alice", T0 + 5).unwrap();
    assert_eq!(link.user_id, "alice");
    assert_eq!(reg.linked_user("i1", "U123").as_deref(), Some("alice"));
    assert_eq!(reg.linked_user("i2", "U123"), None);
    assert!(reg.confirm_link("i1", &code, "alice", T0 + 6).is_err());
    reg.remove_integration("i1");
    assert_eq!(reg.linked_user("i1", "U123"), None);
}

const LINK_TTL_PLUS: i64 = chat_cards::LINK_CODE_TTL_SECS + 1;

#[test]
fn inbound_signature_header_and_rotation() {
    let s = b"inbound-secret";
    let body = br#"{"id":"r1"}"#;
    let h = inbound_webhook::sign(s, T0, body);
    assert_eq!(inbound_webhook::verify(s, Some(&h), body, T0 + 5), Ok(T0));
    assert_eq!(
        inbound_webhook::verify(s, Some(&h), body, T0 + 400),
        Err(SignatureError::Stale)
    );
    assert_eq!(
        inbound_webhook::verify(b"x", Some(&h), body, T0),
        Err(SignatureError::Mismatch)
    );
    assert_eq!(
        inbound_webhook::verify(s, None, body, T0),
        Err(SignatureError::Malformed)
    );
    assert_eq!(
        inbound_webhook::verify(s, Some("v1=abc"), body, T0),
        Err(SignatureError::Malformed)
    );
    // Secret rotation: an old and a new tag side by side.
    let good = h.split_once(",v1=").unwrap().1;
    let rotated = format!("t={T0},v1={},v1={good}", "00".repeat(32));
    assert_eq!(inbound_webhook::verify(s, Some(&rotated), body, T0), Ok(T0));
}

fn mapping() -> InboundMapping {
    InboundMapping {
        request_id_pointer: "/approval/request".to_owned(),
        outcome_pointer: "/approval/state".to_owned(),
        revision_pointer: Some("/approval/rev".to_owned()),
        ticket_id_pointer: Some("/ticket/number".to_owned()),
        comment_pointer: None,
        outcome_values: BTreeMap::from([
            ("approved".to_owned(), MappedOutcome::Approve),
            ("rejected".to_owned(), MappedOutcome::Reject),
            ("requested".to_owned(), MappedOutcome::Pending),
        ]),
    }
}

#[test]
fn inbound_mapping_extracts_and_maps_states() {
    let m = mapping();
    assert!(m.validate().is_ok());
    let d = m
        .extract(&json!({ "approval": { "request": "r1", "state": "APPROVED", "rev": 2 }, "ticket": { "number": "CHG0042" } }))
        .unwrap();
    assert_eq!(d.request_id, "r1");
    assert_eq!(d.outcome, MappedOutcome::Approve);
    assert_eq!(d.revision, Some(2));
    assert_eq!(d.ticket_id.as_deref(), Some("CHG0042"));
    assert_eq!(d.channel_outcome(), Some(ChannelOutcome::Approve));
    let p = m
        .extract(&json!({ "approval": { "request": "r1", "state": "requested" } }))
        .unwrap();
    assert_eq!(p.channel_outcome(), None);
    assert!(
        m.extract(&json!({ "approval": { "request": "r1", "state": "weird" } }))
            .is_err()
    );
    assert!(
        m.extract(&json!({ "approval": { "state": "approved" } }))
            .is_err()
    );
    let mut bad = mapping();
    bad.request_id_pointer = "approval.request".to_owned();
    assert!(bad.validate().is_err());
    let mut pending_only = mapping();
    pending_only.outcome_values = BTreeMap::from([("x".to_owned(), MappedOutcome::Pending)]);
    assert!(pending_only.validate().is_err());
}

#[test]
fn inbound_idempotency_claims() {
    let reg = InboundRegistry::default();
    assert_eq!(reg.claim("i", "k1", "d1", T0), IdempotencyClaim::Fresh);
    assert_eq!(reg.claim("i", "k1", "d1", T0), IdempotencyClaim::InFlight);
    reg.complete("i", "k1", "d1", 200, json!({ "ok": true }), T0);
    match reg.claim("i", "k1", "d1", T0 + 1) {
        IdempotencyClaim::Replay(r) => assert_eq!(r.status, 200),
        other => panic!("expected replay, got {other:?}"),
    }
    assert_eq!(
        reg.claim("i", "k1", "d2", T0 + 1),
        IdempotencyClaim::Conflict
    );
    assert_eq!(reg.claim("j", "k1", "d2", T0 + 1), IdempotencyClaim::Fresh);
    reg.release("j", "k1");
    assert_eq!(reg.claim("j", "k1", "d2", T0 + 1), IdempotencyClaim::Fresh);
    assert!(inbound_webhook::valid_idempotency_key("abc-123"));
    assert!(!inbound_webhook::valid_idempotency_key(""));
    assert!(!inbound_webhook::valid_idempotency_key("has space"));
    assert!(!inbound_webhook::valid_idempotency_key(&"k".repeat(129)));
}

fn sub_input(endpoint: &str) -> PushSubscriptionInput {
    use base64::Engine as _;
    let mut p = vec![4_u8];
    p.extend_from_slice(&[7_u8; 64]);
    PushSubscriptionInput {
        endpoint: endpoint.to_owned(),
        p256dh: base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(p),
        auth: base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([9_u8; 16]),
        label: Some("phone".to_owned()),
    }
}

fn sample_request(id: &str, number: &str) -> ApprovalRequest {
    let state = MgmtState::for_tests();
    let mut r =
        state
            .approvals
            .create_request("t1", state.next_id(), approval_input("default", None), T0);
    r.id = id.to_owned();
    r.number = number.to_owned();
    r
}

#[test]
fn push_payload_is_pii_minimised_and_coalesced() {
    let req = sample_request("r1", "REQ-000001");
    let p = PushPayload::for_request(&req, PushKind::New, false);
    let text = serde_json::to_string(&p).unwrap();
    assert!(!text.contains("setup.exe") && !text.contains("PC-0042"));
    assert!(!text.contains("needed for work"));
    let detailed = PushPayload::for_request(&req, PushKind::New, true);
    assert!(
        serde_json::to_string(&detailed)
            .unwrap()
            .contains("setup.exe")
    );

    let reg = PushRegistry::default();
    assert!(
        !reg.enqueue("t1", "alice", p.clone(), T0),
        "no subscription"
    );
    assert!(
        reg.subscribe("t1", "alice", sub_input("http://push.example/x"), T0)
            .is_err()
    );
    let mut bad = sub_input("https://push.example/x");
    bad.auth = "AAAA".to_owned();
    assert!(reg.subscribe("t1", "alice", bad, T0).is_err());
    let sub = reg
        .subscribe(
            "t1",
            "alice",
            sub_input("https://push.example/sub/abc?k=1"),
            T0,
        )
        .unwrap();
    assert_eq!(sub.view().endpoint_origin, "https://push.example");

    assert!(reg.enqueue("t1", "alice", detailed, T0));
    let req2 = sample_request("r2", "REQ-000002");
    assert!(reg.enqueue(
        "t1",
        "alice",
        PushPayload::for_request(&req2, PushKind::Escalated, false),
        T0 + 60
    ));
    assert!(reg.drain_due(T0 + 299).is_empty(), "window still open");
    let due = reg.drain_due(T0 + 300);
    assert_eq!(due.len(), 1);
    let b = &due[0];
    assert_eq!(b.payload.count, 2);
    assert_eq!(b.payload.kind, PushKind::Escalated);
    assert_eq!(b.payload.numbers, vec!["REQ-000001", "REQ-000002"]);
    assert!(b.payload.details.is_none(), "batches never carry details");
    assert_eq!(b.subscription_ids, vec![sub.id.clone()]);
    assert!(reg.drain_due(T0 + 900).is_empty());
    assert!(reg.unsubscribe("t1", "alice", &sub.id));
    assert!(!reg.unsubscribe("t1", "alice", &sub.id));
}

#[test]
fn config_validation_keeps_quick_decisions_narrow() {
    let mut cfg = ChannelConfig::default();
    assert!(cfg.validate().is_ok());
    cfg.quick_decision.method = ApprovalMethod::Path;
    assert!(cfg.validate().is_err());
    cfg.quick_decision.method = ApprovalMethod::Publisher;
    cfg.quick_decision.scope = ApprovalScope::Tenant;
    assert!(cfg.validate().is_err());
    cfg.quick_decision.scope = ApprovalScope::ComputerGroup;
    cfg.quick_decision.expiry_days = 0;
    assert!(cfg.validate().is_err());
    cfg.quick_decision.expiry_days = 7;
    cfg.email.ttl_secs = 60;
    assert!(cfg.validate().is_err());
    cfg.email.ttl_secs = 3600;
    cfg.console_base_url = "http://console.example".to_owned();
    assert!(cfg.validate().is_err());
    cfg.console_base_url = "https://user@console.example".to_owned();
    assert!(cfg.validate().is_err());
    cfg.console_base_url = "https://console.example".to_owned();
    assert!(cfg.validate().is_ok());
    assert_eq!(
        cfg.console_url("r1"),
        "https://console.example/approvals/r1"
    );
}

fn offer(approve: bool, dual: bool) -> QuickOffer {
    QuickOffer {
        approve,
        reject: true,
        method: ApprovalMethod::Hash,
        scope: ApprovalScope::Computer,
        expiry_days: 7,
        open_url: "https://console.example/approvals/r1".to_owned(),
        dual_control_triggers: if dual {
            vec![palisade_proto::approvals::DualControlTrigger::SensitiveGroup]
        } else {
            vec![]
        },
        second_approval: false,
        reasons: vec![],
    }
}

#[test]
fn cards_render_neutral_formats_and_respect_the_offer() {
    let req = sample_request("r1", "REQ-000001");
    let summary = CardSummary::from_request(&req);
    for fmt in [
        CardFormat::CardV1,
        CardFormat::BlocksV1,
        CardFormat::GenericJson,
    ] {
        let card = build_card(fmt, &summary, &offer(true, false), false);
        let text = card.to_string();
        assert!(text.contains("REQ-000001"), "{fmt:?}");
        assert!(text.contains("\"Approve\""), "{fmt:?}: {text}");
        // Dual control: no approve button for the first approver.
        let dual = build_card(fmt, &summary, &offer(false, true), false).to_string();
        assert!(!dual.contains("\"Approve\""), "{fmt:?}: {dual}");
        assert!(dual.contains("Open in console"), "{fmt:?}");
    }
    let card = build_card(CardFormat::CardV1, &summary, &offer(true, false), false);
    assert_eq!(card["format"], "card-v1");
    assert_eq!(card["actions"][0]["type"], "submit");
    assert_eq!(card["actions"][0]["data"]["revision"], 1);
    // Notification-only: every button is a link.
    let n = build_card(CardFormat::CardV1, &summary, &offer(true, false), true);
    assert!(
        n["actions"]
            .as_array()
            .unwrap()
            .iter()
            .all(|a| a["type"] == "open_url")
    );
    let blocks = build_card(CardFormat::BlocksV1, &summary, &offer(true, false), false);
    assert_eq!(blocks["format"], "blocks-v1");
    assert_eq!(blocks["blocks"][2]["type"], "actions");
}

// ---------------------------------------------------------------- harness

fn approval_input(group: &str, requester_email: Option<&str>) -> CreateApprovalInput {
    serde_json::from_value(json!({
        "computer_id": "pc-42",
        "computer_group_id": group,
        "hostname": "PC-0042",
        "requester_sid": "S-1-5-21-1000",
        "requester_upn": "carol@corp.example",
        "requester_display_name": "Carol",
        "requester_email": requester_email,
        "file_name": "setup.exe",
        "file_path": "C:\\Users\\carol\\Downloads\\setup.exe",
        "file_sha256": SHA,
        "publisher": "Example Software Ltd",
        "reason": "needed for work",
    }))
    .unwrap()
}

struct Session {
    cookie: String,
    csrf: String,
}

struct Harness {
    state: MgmtState,
    app: Router,
    tenant: String,
}

impl Harness {
    fn new() -> Self {
        let state = MgmtState::for_tests();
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
        let health = Arc::new(crate::health::Health::new([
            crate::config::ListenerKind::Admin,
        ]));
        let base = crate::http::routes(crate::http::AppState {
            health,
            detailed_health: false,
        });
        let app = crate::http::apply_stack(
            base.merge(crate::mgmt::routes::router(state.clone())),
            &settings,
        );
        let tenant = state.root_tenant_id.to_string();
        let cfg = ChannelConfig {
            enabled: BTreeSet::from([
                ChannelKind::EmailLink,
                ChannelKind::MobilePwa,
                ChannelKind::TeamChat,
                ChannelKind::InboundWebhook,
            ]),
            sensitive_group_ids: BTreeSet::from(["grp-sensitive".to_owned()]),
            console_base_url: "https://console.example".to_owned(),
            ..ChannelConfig::default()
        };
        state.approval_channels.set_config(&tenant, cfg).unwrap();
        Self { state, app, tenant }
    }

    fn user(&self, username: &str, email: &str, role: &str) -> String {
        let u = self
            .state
            .auth
            .create_user(
                self.state.next_id(),
                self.tenant.clone(),
                username.to_owned(),
                email.to_owned(),
                username.to_owned(),
                PASSWORD,
                false,
                false,
            )
            .unwrap();
        self.state
            .rbac
            .grant_binding(
                RoleBinding {
                    id: self.state.next_id().to_string(),
                    principal_id: u.id.clone(),
                    role_id: role.to_owned(),
                    scope: RoleScope {
                        tenant_id: self.tenant.clone(),
                        scope_kind: ScopeKind::TenantAndDescendants,
                        group_ids: vec![],
                        policy_ids: vec![],
                        rule_group_ids: vec![],
                    },
                    valid_from_secs: 0,
                    valid_until_secs: None,
                    source: BindingSource::Manual,
                    granted_by: None,
                },
                None,
            )
            .unwrap();
        u.id
    }

    fn request(&self, group: &str, requester_email: Option<&str>) -> ApprovalRequest {
        self.state.approvals.create_request(
            &self.tenant,
            self.state.next_id(),
            approval_input(group, requester_email),
            self.state.now_secs(),
        )
    }

    fn status(&self, id: &str) -> ApprovalRequest {
        self.state
            .approvals
            .get_request(&self.tenant, id)
            .unwrap()
            .0
    }

    async fn login(&self, username: &str) -> Session {
        let (st, hdrs, body) = self
            .send(
                Request::post("/api/v1/auth/login")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({ "username": username, "password": PASSWORD }).to_string(),
                    ))
                    .unwrap(),
            )
            .await;
        assert_eq!(st, StatusCode::OK, "{body}");
        let pairs: Vec<String> = hdrs
            .get_all(header::SET_COOKIE)
            .iter()
            .map(|v| v.to_str().unwrap().split(';').next().unwrap().to_owned())
            .collect();
        Session {
            cookie: pairs.join("; "),
            csrf: body["csrf_token"].as_str().unwrap().to_owned(),
        }
    }

    async fn send(&self, req: Request<Body>) -> (StatusCode, HeaderMap, Value) {
        let res = self.app.clone().oneshot(req).await.unwrap();
        let status = res.status();
        let headers = res.headers().clone();
        let bytes = axum::body::to_bytes(res.into_body(), 4 * 1024 * 1024)
            .await
            .unwrap();
        let v = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
        (status, headers, v)
    }

    async fn as_user(
        &self,
        s: &Session,
        method: &str,
        uri: &str,
        body: Option<Value>,
    ) -> (StatusCode, Value) {
        let mut b = Request::builder()
            .method(method)
            .uri(uri)
            .header(header::COOKIE, &s.cookie)
            .header(CSRF_HEADER_NAME, &s.csrf);
        let body = match body {
            Some(v) => {
                b = b.header(header::CONTENT_TYPE, "application/json");
                Body::from(v.to_string())
            }
            None => Body::empty(),
        };
        let (st, _, v) = self.send(b.body(body).unwrap()).await;
        (st, v)
    }

    async fn signed(
        &self,
        uri: &str,
        headers: &[(&str, String)],
        body: &[u8],
    ) -> (StatusCode, HeaderMap, Value) {
        let mut b = Request::post(uri).header(header::CONTENT_TYPE, "application/json");
        for (k, v) in headers {
            b = b.header(*k, v);
        }
        self.send(b.body(Body::from(body.to_vec())).unwrap()).await
    }

    fn audit_actions(&self) -> Vec<(String, String, Value)> {
        self.state
            .audit
            .all_for_tenant(&self.tenant)
            .into_iter()
            .map(|e| (e.action, e.outcome, e.after.unwrap_or(Value::Null)))
            .collect()
    }
}

// ---------------------------------------------------------------- end to end

#[tokio::test]
async fn forwarded_email_link_cannot_approve_and_owner_can_once() {
    let h = Harness::new();
    let alice = h.user("alice", "alice@corp.example", "Request Manager");
    h.user("bob", "bob@corp.example", "Request Manager");
    let req = h.request("default", None);
    let links = super::gateway::issue_email_links(&h.state, &req, &alice).unwrap();
    let tok = links.approve_token.clone().unwrap();
    assert!(links.reject_token.is_some());
    assert!(
        links.approve_url.unwrap().contains("#t="),
        "token kept out of the request URL"
    );

    // Bob received a forwarded email: 403, nothing changes.
    let bob = h.login("bob").await;
    let (st, body) = h
        .as_user(
            &bob,
            "POST",
            "/api/v1/approvals/channels/email/redeem",
            Some(json!({ "token": tok })),
        )
        .await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(h.status(&req.id).status, RequestStatus::Pending);

    // A scanner or alice opening the confirmation page changes nothing.
    let alice_s = h.login("alice").await;
    for _ in 0..2 {
        let (st, body) = h
            .as_user(
                &alice_s,
                "POST",
                "/api/v1/approvals/channels/email/inspect",
                Some(json!({ "token": tok })),
            )
            .await;
        assert_eq!(st, StatusCode::OK, "{body}");
        assert_eq!(body["action"], "approve");
        assert_eq!(body["offer"]["approve"], true);
    }
    assert_eq!(h.status(&req.id).status, RequestStatus::Pending);

    // Missing CSRF token on the confirm POST is refused.
    let (st, _, _) = h
        .send(
            Request::post("/api/v1/approvals/channels/email/redeem")
                .header(header::COOKIE, &alice_s.cookie)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(json!({ "token": tok }).to_string()))
                .unwrap(),
        )
        .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    let (st, body) = h
        .as_user(
            &alice_s,
            "POST",
            "/api/v1/approvals/channels/email/redeem",
            Some(json!({ "token": tok })),
        )
        .await;
    assert_eq!(st, StatusCode::OK, "{body}");
    assert_eq!(body["decided_via"], "email_link");
    let after = h.status(&req.id);
    assert_eq!(after.status, RequestStatus::Approved);
    assert_eq!(after.decided_via, Some(DecidedVia::EmailLink));
    assert_eq!(after.decided_by.as_deref(), Some(alice.as_str()));

    // Single use.
    let (st, _) = h
        .as_user(
            &alice_s,
            "POST",
            "/api/v1/approvals/channels/email/redeem",
            Some(json!({ "token": tok })),
        )
        .await;
    assert_eq!(st, StatusCode::GONE);

    let audit = h.audit_actions();
    assert!(audit.iter().any(|(a, o, after)| a == "approval.approved"
        && o == "success"
        && after["decided_via"] == "email_link"
        && after["approver_id"] == alice.as_str()));
    assert!(
        audit
            .iter()
            .any(|(a, o, _)| a == "approval.channel.email_link_refused" && o == "denied"),
        "failed tokens are audited for alerting"
    );
    assert!(
        !audit
            .iter()
            .any(|(_, _, after)| after.to_string().contains(&tok)),
        "tokens never reach the audit log"
    );
}

#[tokio::test]
async fn email_link_dies_on_any_state_change() {
    let h = Harness::new();
    let alice = h.user("alice", "alice@corp.example", "Request Manager");
    let req = h.request("default", None);
    let links = super::gateway::issue_email_links(&h.state, &req, &alice).unwrap();
    // The request is escalated in the console after the email went out.
    h.state
        .approvals
        .apply_transition(
            &h.tenant,
            &req.id,
            &Default::default(),
            &TransitionActor {
                actor_type: ActorType::User,
                actor_id: "console-user".to_owned(),
                channel: DecidedVia::Console,
                permissions: [TransitionPermission::Escalate].into_iter().collect(),
            },
            RequestStatus::Escalated,
            None,
            None,
            None,
            Some("needs a second look".to_owned()),
            "ev-1".to_owned(),
            h.state.now_secs(),
            false,
        )
        .unwrap();
    let s = h.login("alice").await;
    let (st, body) = h
        .as_user(
            &s,
            "POST",
            "/api/v1/approvals/channels/email/redeem",
            Some(json!({ "token": links.reject_token.unwrap() })),
        )
        .await;
    assert_eq!(st, StatusCode::CONFLICT, "{body}");
    assert_eq!(
        body["type"].as_str().unwrap_or_default().rsplit('/').next(),
        Some("stale-revision")
    );
    assert_eq!(h.status(&req.id).status, RequestStatus::Escalated);
}

#[tokio::test]
async fn requester_can_never_approve_their_own_request() {
    let h = Harness::new();
    let carol = h.user("carol", "carol@corp.example", "Super Admin");
    let req = h.request("default", Some("carol@corp.example"));
    let offer = super::gateway::quick_offer(
        &h.state,
        &h.state.approval_channels.config(&h.tenant),
        &req,
        &carol,
        ChannelKind::MobilePwa,
    );
    assert!(!offer.approve && !offer.reject, "{offer:?}");
    assert!(super::gateway::issue_email_links(&h.state, &req, &carol).is_err());
    let s = h.login("carol").await;
    let (st, body) = h
        .as_user(
            &s,
            "POST",
            &format!("/api/v1/approvals/channels/mobile/{}/decide", req.id),
            Some(json!({ "revision": 1, "outcome": "approve" })),
        )
        .await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{body}");
    assert!(
        body["detail"]
            .as_str()
            .unwrap()
            .contains("separation of duties")
    );
    assert_eq!(h.status(&req.id).status, RequestStatus::Pending);
}

#[tokio::test]
async fn dual_control_blocks_quick_approve_until_the_second_approval() {
    let h = Harness::new();
    let alice = h.user("alice", "alice@corp.example", "Super Admin");
    let dave = h.user("dave", "dave@corp.example", "Super Admin");
    let req = h.request("grp-sensitive", None);

    // First approver: no quick approve anywhere; reject is still allowed.
    let cfg = h.state.approval_channels.config(&h.tenant);
    let offer = super::gateway::quick_offer(&h.state, &cfg, &req, &alice, ChannelKind::MobilePwa);
    assert!(!offer.approve && offer.reject, "{offer:?}");
    assert!(!offer.dual_control_triggers.is_empty());
    let card_offer = super::gateway::channel_offer(&h.state, &cfg, &req, ChannelKind::TeamChat);
    assert!(!card_offer.approve);
    let links = super::gateway::issue_email_links(&h.state, &req, &alice).unwrap();
    assert!(links.approve_token.is_none() && links.reject_token.is_some());
    let s = h.login("alice").await;
    let (st, body) = h
        .as_user(
            &s,
            "POST",
            &format!("/api/v1/approvals/channels/mobile/{}/decide", req.id),
            Some(json!({ "revision": 1, "outcome": "approve" })),
        )
        .await;
    assert_eq!(st, StatusCode::CONFLICT, "{body}");
    assert!(
        body["type"]
            .as_str()
            .unwrap()
            .ends_with("dual-control-required")
    );

    // Alice records the first approval in the console, escalating it.
    h.state.approval_channels.dual_control.record_first(
        &req.id,
        offer.dual_control_triggers.clone(),
        RecordedApproval {
            actor_id: alice.clone(),
            actor_type: ActorType::User,
            user_sid: None,
            user_upn: None,
            email: None,
            channel: DecidedVia::Console,
            at_unix_secs: h.state.now_secs(),
            comment: None,
        },
    );
    h.state
        .approvals
        .apply_transition(
            &h.tenant,
            &req.id,
            &Default::default(),
            &TransitionActor {
                actor_type: ActorType::User,
                actor_id: alice.clone(),
                channel: DecidedVia::Console,
                permissions: [TransitionPermission::Escalate].into_iter().collect(),
            },
            RequestStatus::Escalated,
            None,
            None,
            None,
            Some("first approval recorded".to_owned()),
            "ev-1".to_owned(),
            h.state.now_secs(),
            false,
        )
        .unwrap();

    // Alice cannot also be the second approver.
    let (st, body) = h
        .as_user(
            &s,
            "POST",
            &format!("/api/v1/approvals/channels/mobile/{}/decide", req.id),
            Some(json!({ "revision": 2, "outcome": "approve" })),
        )
        .await;
    assert_eq!(st, StatusCode::CONFLICT, "{body}");
    assert!(body["type"].as_str().unwrap().ends_with("dual-control"));

    // Dave, a distinct approver, completes it from his phone.
    let escalated = h.status(&req.id);
    let offer =
        super::gateway::quick_offer(&h.state, &cfg, &escalated, &dave, ChannelKind::MobilePwa);
    assert!(offer.approve && offer.second_approval, "{offer:?}");
    let d = h.login("dave").await;
    let (st, body) = h
        .as_user(
            &d,
            "POST",
            &format!("/api/v1/approvals/channels/mobile/{}/decide", req.id),
            Some(json!({ "revision": 2, "outcome": "approve" })),
        )
        .await;
    assert_eq!(st, StatusCode::OK, "{body}");
    assert_eq!(body["second_approval"], true);
    let after = h.status(&req.id);
    assert_eq!(after.status, RequestStatus::Approved);
    assert_eq!(after.decided_via, Some(DecidedVia::MobilePwa));
}

#[tokio::test]
async fn mobile_queue_requires_recent_verification_and_disabled_channels_refuse() {
    let h = Harness::new();
    h.user("alice", "alice@corp.example", "Request Manager");
    let req = h.request("default", None);
    let s = h.login("alice").await;
    let (st, body) = h
        .as_user(
            &s,
            "GET",
            "/api/v1/approvals/channels/mobile/queue?view=pending",
            None,
        )
        .await;
    assert_eq!(st, StatusCode::OK, "{body}");
    assert_eq!(body["total"], 1);
    assert_eq!(body["items"][0]["quick"]["approve"], true);
    assert!(body["items"][0].get("requester").is_none());

    // Stale revision from the phone.
    let (st, _) = h
        .as_user(
            &s,
            "POST",
            &format!("/api/v1/approvals/channels/mobile/{}/decide", req.id),
            Some(json!({ "revision": 9, "outcome": "reject" })),
        )
        .await;
    assert_eq!(st, StatusCode::CONFLICT);

    // Tenant turns the mobile channel off.
    let mut cfg = h.state.approval_channels.config(&h.tenant);
    cfg.enabled.remove(&ChannelKind::MobilePwa);
    h.state
        .approval_channels
        .set_config(&h.tenant, cfg)
        .unwrap();
    let (st, body) = h
        .as_user(
            &s,
            "POST",
            &format!("/api/v1/approvals/channels/mobile/{}/decide", req.id),
            Some(json!({ "revision": 1, "outcome": "reject" })),
        )
        .await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{body}");
    assert!(body["type"].as_str().unwrap().ends_with("channel-disabled"));

    // Push subscriptions belong to the signed-in user.
    let (st, body) = h
        .as_user(
            &s,
            "POST",
            "/api/v1/approvals/channels/push/subscriptions",
            Some(serde_json::to_value(sub_input("https://push.example/a")).unwrap()),
        )
        .await;
    assert_eq!(st, StatusCode::CREATED, "{body}");
    assert!(body.get("p256dh").is_none() && body.get("auth").is_none());
    let (st, list) = h
        .as_user(
            &s,
            "GET",
            "/api/v1/approvals/channels/push/subscriptions",
            None,
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(list["total"], 1);
}

#[tokio::test]
async fn mobile_decision_needs_recent_user_verification() {
    let h = Harness::new();
    h.user("alice", "alice@corp.example", "Request Manager");
    let req = h.request("default", None);
    let mut cfg = h.state.approval_channels.config(&h.tenant);
    cfg.mobile.uv_max_age_secs = 30;
    h.state
        .approval_channels
        .set_config(&h.tenant, cfg)
        .unwrap();
    let s = h.login("alice").await;
    // Fresh login counts as recent verification.
    let (st, body) = h
        .as_user(
            &s,
            "POST",
            &format!("/api/v1/approvals/channels/mobile/{}/decide", req.id),
            Some(json!({ "revision": 1, "outcome": "reject", "comment": "not needed" })),
        )
        .await;
    assert_eq!(st, StatusCode::OK, "{body}");
    assert_eq!(body["outcome"], "reject");
    let after = h.status(&req.id);
    assert_eq!(after.status, RequestStatus::Rejected);
    assert_eq!(after.decided_via, Some(DecidedVia::MobilePwa));
    assert!(after.resolution_note.unwrap().contains("quick decision"));
}

async fn chat_integration(h: &Harness, notification_only: bool) -> (String, String) {
    h.user("admin", "admin@corp.example", "Super Admin");
    let s = h.login("admin").await;
    let (st, body) = h
        .as_user(
            &s,
            "POST",
            "/api/v1/approvals/channels/integrations",
            Some(json!({
                "name": "secops room",
                "spec": { "kind": "team_chat", "card_format": "card-v1", "notification_only": notification_only },
            })),
        )
        .await;
    assert_eq!(st, StatusCode::CREATED, "{body}");
    let (st, list) = h
        .as_user(&s, "GET", "/api/v1/approvals/channels/integrations", None)
        .await;
    assert_eq!(st, StatusCode::OK);
    let secret = body["secret"].as_str().unwrap().to_owned();
    assert!(!list.to_string().contains(&secret), "secret shown once");
    (body["id"].as_str().unwrap().to_owned(), secret)
}

fn chat_headers(secret: &str, ts: i64, body: &[u8]) -> Vec<(&'static str, String)> {
    vec![
        ("x-palisade-timestamp", ts.to_string()),
        (
            "x-palisade-signature",
            chat_cards::sign_callback(secret.as_bytes(), ts, body),
        ),
    ]
}

#[tokio::test]
async fn chat_button_from_linked_approver_approves_and_forgeries_are_refused() {
    let h = Harness::new();
    let alice = h.user("alice", "alice@corp.example", "Request Manager");
    let (iid, secret) = chat_integration(&h, false).await;
    let req = h.request("default", None);
    let uri = format!("/api/v1/approvals/channels/chat/{iid}/callback");
    let now = h.state.now_secs();

    let press = json!({
        "type": "decision", "chat_user_id": "U-ALICE", "message_id": "m-1",
        "request_id": req.id, "revision": 1, "outcome": "approve",
    })
    .to_string();

    // Forged signature: 401 and an audited refusal.
    let mut bad = chat_headers("not-the-secret", now, press.as_bytes());
    let (st, _, _) = h.signed(&uri, &bad, press.as_bytes()).await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
    // Stale timestamp.
    bad = chat_headers(&secret, now - 600, press.as_bytes());
    let (st, _, _) = h.signed(&uri, &bad, press.as_bytes()).await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
    assert!(
        h.audit_actions()
            .iter()
            .any(|(a, o, _)| a == "approval.channel.callback_rejected" && o == "denied")
    );

    // Unlinked chat user: asked to link, no action.
    let (st, _, body) = h
        .signed(
            &uri,
            &chat_headers(&secret, now, press.as_bytes()),
            press.as_bytes(),
        )
        .await;
    assert_eq!(st, StatusCode::OK, "{body}");
    assert!(body.to_string().contains("Please link your account"));
    assert_eq!(h.status(&req.id).status, RequestStatus::Pending);

    // Link the account: chat command, then console confirmation as alice.
    let start = json!({ "type": "link_start", "chat_user_id": "U-ALICE" }).to_string();
    let (st, _, body) = h
        .signed(
            &uri,
            &chat_headers(&secret, now + 1, start.as_bytes()),
            start.as_bytes(),
        )
        .await;
    assert_eq!(st, StatusCode::OK, "{body}");
    let code = body["link_code"].as_str().unwrap().to_owned();
    let alice_s = h.login("alice").await;
    let (st, body) = h
        .as_user(
            &alice_s,
            "POST",
            &format!("/api/v1/approvals/channels/chat/{iid}/link/confirm"),
            Some(json!({ "code": code })),
        )
        .await;
    assert_eq!(st, StatusCode::OK, "{body}");
    assert_eq!(body["user_id"], alice.as_str());

    // Valid press from the linked approver approves and updates the card.
    let hdrs = chat_headers(&secret, now + 2, press.as_bytes());
    let (st, _, body) = h.signed(&uri, &hdrs, press.as_bytes()).await;
    assert_eq!(st, StatusCode::OK, "{body}");
    assert_eq!(body["decision"]["decided_via"], "team_chat");
    assert_eq!(body["decision"]["meta"]["chat_user_id"], "U-ALICE");
    assert!(body["card"].to_string().contains("Approved by alice"));
    let after = h.status(&req.id);
    assert_eq!(after.status, RequestStatus::Approved);
    assert_eq!(after.decided_via, Some(DecidedVia::TeamChat));

    // The same signed callback cannot be replayed.
    let (st, _, _) = h.signed(&uri, &hdrs, press.as_bytes()).await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);

    let audit = h.audit_actions();
    assert!(audit.iter().any(|(a, _, after)| a == "approval.approved"
        && after["meta"]["message_id"] == "m-1"
        && after["meta"]["integration_id"] == iid.as_str()));
}

#[tokio::test]
async fn notification_only_chat_never_decides_and_cards_render() {
    let h = Harness::new();
    let (iid, secret) = chat_integration(&h, true).await;
    let req = h.request("default", None);
    let s = h.login("admin").await;
    let (st, card) = h
        .as_user(
            &s,
            "POST",
            &format!("/api/v1/approvals/channels/integrations/{iid}/card"),
            Some(json!({ "request_id": req.id })),
        )
        .await;
    assert_eq!(st, StatusCode::OK, "{card}");
    assert_eq!(card["format"], "card-v1");
    assert!(
        card["actions"]
            .as_array()
            .unwrap()
            .iter()
            .all(|a| a["type"] == "open_url")
    );
    let press = json!({
        "type": "decision", "chat_user_id": "U-X",
        "request_id": req.id, "revision": 1, "outcome": "approve",
    })
    .to_string();
    let now = h.state.now_secs();
    let (st, _, _) = h
        .signed(
            &format!("/api/v1/approvals/channels/chat/{iid}/callback"),
            &chat_headers(&secret, now, press.as_bytes()),
            press.as_bytes(),
        )
        .await;
    assert_eq!(st, StatusCode::CONFLICT);
    assert_eq!(h.status(&req.id).status, RequestStatus::Pending);
}

async fn inbound_integration(h: &Harness, service_approver: &str) -> (String, String) {
    let s = h.login("admin").await;
    let (st, body) = h
        .as_user(
            &s,
            "POST",
            "/api/v1/approvals/channels/integrations",
            Some(json!({
                "name": "change tickets",
                "spec": {
                    "kind": "inbound_webhook",
                    "service_approver_id": service_approver,
                    "mapping": serde_json::to_value(mapping()).unwrap(),
                },
            })),
        )
        .await;
    assert_eq!(st, StatusCode::CREATED, "{body}");
    (
        body["id"].as_str().unwrap().to_owned(),
        body["secret"].as_str().unwrap().to_owned(),
    )
}

#[tokio::test]
async fn inbound_webhook_is_signed_idempotent_and_capped_by_the_service_approver() {
    let h = Harness::new();
    h.user("admin", "admin@corp.example", "Super Admin");
    let svc = h.user("svc-itsm", "svc@corp.example", "Request Manager");
    let (iid, secret) = inbound_integration(&h, &svc).await;
    let uri = format!("/api/v1/approvals/channels/inbound/{iid}");
    let req = h.request("default", None);
    let now = h.state.now_secs();
    let body = json!({
        "approval": { "request": req.id, "state": "approved", "rev": 1 },
        "ticket": { "number": "CHG0042" },
    })
    .to_string();
    let sig = |b: &str| inbound_webhook::sign(secret.as_bytes(), now, b.as_bytes());

    // Bad signature.
    let (st, _, _) = h
        .signed(
            &uri,
            &[
                (
                    "x-palisade-signature",
                    inbound_webhook::sign(b"nope", now, body.as_bytes()),
                ),
                ("idempotency-key", "k1".to_owned()),
            ],
            body.as_bytes(),
        )
        .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
    // Missing idempotency key.
    let (st, _, _) = h
        .signed(
            &uri,
            &[("x-palisade-signature", sig(&body))],
            body.as_bytes(),
        )
        .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);

    let hdrs = [
        ("x-palisade-signature", sig(&body)),
        ("idempotency-key", "k1".to_owned()),
    ];
    let (st, _, first) = h.signed(&uri, &hdrs, body.as_bytes()).await;
    assert_eq!(st, StatusCode::OK, "{first}");
    assert_eq!(first["decided_via"], "inbound_webhook");
    assert_eq!(first["meta"]["ticket_id"], "CHG0042");
    let after = h.status(&req.id);
    assert_eq!(after.status, RequestStatus::Approved);
    assert_eq!(after.decided_via, Some(DecidedVia::InboundWebhook));
    assert_eq!(after.decided_by.as_deref(), Some(svc.as_str()));

    // A retry replays the first response.
    let (st, rh, again) = h.signed(&uri, &hdrs, body.as_bytes()).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(rh["idempotent-replayed"], "true");
    assert_eq!(again, first);
    // The same key with a different body conflicts.
    let other = json!({ "approval": { "request": req.id, "state": "rejected" } }).to_string();
    let (st, _, _) = h
        .signed(
            &uri,
            &[
                ("x-palisade-signature", sig(&other)),
                ("idempotency-key", "k1".to_owned()),
            ],
            other.as_bytes(),
        )
        .await;
    assert_eq!(st, StatusCode::CONFLICT);

    // Pending states are acknowledged without action.
    let req2 = h.request("default", None);
    let pending = json!({ "approval": { "request": req2.id, "state": "requested" } }).to_string();
    let (st, _, body2) = h
        .signed(
            &uri,
            &[
                ("x-palisade-signature", sig(&pending)),
                ("idempotency-key", "k2".to_owned()),
            ],
            pending.as_bytes(),
        )
        .await;
    assert_eq!(st, StatusCode::ACCEPTED, "{body2}");
    assert_eq!(h.status(&req2.id).status, RequestStatus::Pending);

    // Dual control: an integration is never a second approver.
    let req3 = h.request("grp-sensitive", None);
    let dc = json!({ "approval": { "request": req3.id, "state": "approved" } }).to_string();
    let (st, _, body3) = h
        .signed(
            &uri,
            &[
                ("x-palisade-signature", sig(&dc)),
                ("idempotency-key", "k3".to_owned()),
            ],
            dc.as_bytes(),
        )
        .await;
    assert_eq!(st, StatusCode::CONFLICT, "{body3}");
    assert_eq!(h.status(&req3.id).status, RequestStatus::Pending);
}

#[tokio::test]
async fn inbound_service_approver_without_permission_is_refused() {
    let h = Harness::new();
    h.user("admin", "admin@corp.example", "Super Admin");
    let ro = h.user("svc-ro", "svc-ro@corp.example", "Read Only");
    let (iid, secret) = inbound_integration(&h, &ro).await;
    let req = h.request("default", None);
    let now = h.state.now_secs();
    let body = json!({ "approval": { "request": req.id, "state": "approved" } }).to_string();
    let (st, _, out) = h
        .signed(
            &format!("/api/v1/approvals/channels/inbound/{iid}"),
            &[
                (
                    "x-palisade-signature",
                    inbound_webhook::sign(secret.as_bytes(), now, body.as_bytes()),
                ),
                ("idempotency-key", "k1".to_owned()),
            ],
            body.as_bytes(),
        )
        .await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{out}");
    assert_eq!(h.status(&req.id).status, RequestStatus::Pending);
}

#[tokio::test]
async fn inbound_webhook_enforces_grant_ceiling_and_rejects_break_glass_and_expired_approver() {
    let h = Harness::new();
    let admin_id = h.user("admin", "admin@corp.example", "Super Admin");
    let svc_id = h.user("svc-itsm", "svc@corp.example", "Request Manager");

    // 1. A token with only integration.manage cannot bind a Request Manager or Super Admin
    //    as service_approver_id (grant ceiling violation).
    let low_priv = h
        .state
        .api_tokens
        .issue(
            crate::token::CreateTokenRequest {
                tenant: palisade_proto::events::TenantId(h.state.root_tenant_id),
                env: "test".to_owned(),
                scopes: vec![
                    "integration.manage".to_owned(),
                    "integration.view".to_owned(),
                ],
                description: "low priv integration admin".to_owned(),
                created_by: "tester".to_owned(),
                expires_at: None,
            },
            h.state.clock.now(),
        )
        .unwrap();
    let payload = json!({
        "name": "escalating-hook",
        "spec": {
            "kind": "inbound_webhook",
            "service_approver_id": admin_id,
            "mapping": serde_json::to_value(mapping()).unwrap(),
        },
    })
    .to_string();
    let res = h
        .app
        .clone()
        .oneshot(
            Request::post("/api/v1/approvals/channels/integrations")
                .header(
                    header::AUTHORIZATION,
                    format!("Bearer {}", low_priv.token.expose()),
                )
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(payload))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::FORBIDDEN);

    // 2. Break-glass and expired users cannot be bound as service_approver_id even by Super Admin.
    let bg = h
        .state
        .auth
        .create_user(
            h.state.next_id(),
            h.tenant.clone(),
            "bg-svc".to_owned(),
            "bg@corp.example".to_owned(),
            "Break Glass".to_owned(),
            PASSWORD,
            true,
            false,
        )
        .unwrap();
    let s = h.login("admin").await;
    let (st, body) = h
        .as_user(
            &s,
            "POST",
            "/api/v1/approvals/channels/integrations",
            Some(json!({
                "name": "bg-hook",
                "spec": {
                    "kind": "inbound_webhook",
                    "service_approver_id": bg.id,
                    "mapping": serde_json::to_value(mapping()).unwrap(),
                },
            })),
        )
        .await;
    assert_eq!(st, StatusCode::UNPROCESSABLE_ENTITY, "{body}");

    // 3. Binding a valid service user succeeds, and expiring that user blocks subsequent callbacks.
    let (iid, secret) = inbound_integration(&h, &svc_id).await;
    let mut svc_user = h.state.auth.get_user(&svc_id).unwrap();
    svc_user.expires_at_secs = Some(h.state.now_secs() - 1);
    h.state.auth.upsert_hydrated_user(svc_user);

    let req = h.request("default", None);
    let now = h.state.now_secs();
    let cb = json!({ "approval": { "request": req.id, "state": "approved" } }).to_string();
    let (st, _, out) = h
        .signed(
            &format!("/api/v1/approvals/channels/inbound/{iid}"),
            &[
                (
                    "x-palisade-signature",
                    inbound_webhook::sign(secret.as_bytes(), now, cb.as_bytes()),
                ),
                ("idempotency-key", "expired-1".to_owned()),
            ],
            cb.as_bytes(),
        )
        .await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{out}");
    assert_eq!(h.status(&req.id).status, RequestStatus::Pending);
}

#[tokio::test]
async fn config_api_round_trips_and_validates() {
    let h = Harness::new();
    h.user("admin", "admin@corp.example", "Super Admin");
    h.user("viewer", "viewer@corp.example", "Read Only");
    let s = h.login("admin").await;
    let (st, cfg) = h
        .as_user(&s, "GET", "/api/v1/approvals/channels/config", None)
        .await;
    assert_eq!(st, StatusCode::OK, "{cfg}");
    let mut wider = cfg.clone();
    wider["quick_decision"]["scope"] = json!("tenant");
    let (st, _) = h
        .as_user(&s, "PUT", "/api/v1/approvals/channels/config", Some(wider))
        .await;
    assert_eq!(st, StatusCode::UNPROCESSABLE_ENTITY);
    let mut ok = cfg;
    ok["email"]["ttl_secs"] = json!(86_400);
    let (st, body) = h
        .as_user(&s, "PUT", "/api/v1/approvals/channels/config", Some(ok))
        .await;
    assert_eq!(st, StatusCode::OK, "{body}");
    assert_eq!(
        h.state.approval_channels.config(&h.tenant).email.ttl_secs,
        86_400
    );

    let v = h.login("viewer").await;
    let (st, _) = h
        .as_user(&v, "PUT", "/api/v1/approvals/channels/config", Some(body))
        .await;
    assert_eq!(st, StatusCode::FORBIDDEN);
}

#[test]
fn channel_kinds_map_to_decided_via() {
    assert_eq!(ChannelKind::EmailLink.decided_via(), DecidedVia::EmailLink);
    assert_eq!(ChannelKind::MobilePwa.decided_via(), DecidedVia::MobilePwa);
    assert_eq!(ChannelKind::TeamChat.decided_via(), DecidedVia::TeamChat);
    assert_eq!(
        ChannelKind::InboundWebhook.decided_via(),
        DecidedVia::InboundWebhook
    );
    assert_eq!(LinkAction::Approve.outcome(), ChannelOutcome::Approve);
    assert_eq!(LinkAction::Reject.outcome(), ChannelOutcome::Reject);
}

#[test]
fn inbound_verify_rejects_duplicate_timestamps() {
    let secret = b"inbound-test-secret";
    let body = br#"{"approval":{"request":"r1","state":"approved"}}"#;
    let sig = inbound_webhook::sign(secret, T0, body);
    assert_eq!(
        inbound_webhook::verify(secret, Some(&sig), body, T0),
        Ok(T0)
    );

    let dup_same = format!("t={T0},{sig}");
    assert_eq!(
        inbound_webhook::verify(secret, Some(&dup_same), body, T0),
        Err(SignatureError::Malformed)
    );
    let dup_stale_first = format!("t=1,{sig}");
    assert_eq!(
        inbound_webhook::verify(secret, Some(&dup_stale_first), body, T0),
        Err(SignatureError::Malformed)
    );
}

#[test]
fn inbound_registry_enforces_hard_cap_for_completed_and_inflight_keys() {
    let reg = InboundRegistry::default();
    let per_cap = inbound_webhook::MAX_IDEMPOTENCY_KEYS_PER_INTEGRATION;
    let per_cap_secs = i64::try_from(per_cap).unwrap();

    // Seed Integration A with an active idempotency key that must survive B's flood.
    assert_eq!(
        reg.claim("int-a", "a-keep", "da", T0),
        IdempotencyClaim::Fresh
    );
    reg.complete("int-a", "a-keep", "da", 200, json!({ "owner": "a" }), T0);

    // Integration B fills its per-integration cap with unexpired completed entries
    // (b-0 expires soonest).
    for i in 0..per_cap {
        let offset = i64::try_from(i).unwrap();
        let k = format!("b-{i}");
        assert_eq!(
            reg.claim("int-b", &k, "d", T0 + offset),
            IdempotencyClaim::Fresh
        );
        reg.complete("int-b", &k, "d", 200, json!({ "n": i }), T0 + offset);
    }
    // Existing key still replays even at full per-integration capacity.
    assert!(matches!(
        reg.claim("int-b", "b-0", "d", T0 + per_cap_secs),
        IdempotencyClaim::Replay(_)
    ));

    // Integration B exceeding its cap evicts its own soonest-to-expire entries,
    // leaving Integration A's key untouched.
    for extra in 0..3 {
        let k = format!("extra-{extra}");
        assert_eq!(
            reg.claim("int-b", &k, "d", T0 + per_cap_secs + extra),
            IdempotencyClaim::Fresh
        );
        reg.complete(
            "int-b",
            &k,
            "d",
            200,
            json!({ "extra": extra }),
            T0 + per_cap_secs + extra,
        );
    }
    for evicted in 0..3 {
        assert_eq!(
            reg.claim(
                "int-b",
                &format!("b-{evicted}"),
                "d",
                T0 + per_cap_secs + 10
            ),
            IdempotencyClaim::Fresh
        );
        reg.release("int-b", &format!("b-{evicted}"));
    }
    assert!(matches!(
        reg.claim("int-b", "extra-2", "d", T0 + per_cap_secs + 10),
        IdempotencyClaim::Replay(_)
    ));
    assert!(
        matches!(
            reg.claim("int-a", "a-keep", "da", T0 + per_cap_secs + 10),
            IdempotencyClaim::Replay(_)
        ),
        "Integration B flooding past its cap must not evict Integration A"
    );

    // If an integration fills its own cap with active in-flight claims, new keys
    // for that integration are refused, another integration still succeeds, and
    // abandoned in-flight claims expire after INFLIGHT_TTL_SECS and self-heal.
    let inflight = InboundRegistry::default();
    for i in 0..per_cap {
        assert_eq!(
            inflight.claim("int-b", &format!("in-{i}"), "d", T0),
            IdempotencyClaim::Fresh
        );
    }
    assert_eq!(
        inflight.claim("int-b", "overflow", "d", T0),
        IdempotencyClaim::InFlight
    );
    assert_eq!(
        inflight.claim("int-a", "a-1", "d", T0),
        IdempotencyClaim::Fresh
    );
    inflight.release("int-b", "in-0");
    assert_eq!(
        inflight.claim("int-b", "overflow", "d", T0),
        IdempotencyClaim::Fresh
    );
    let after_ttl = T0 + inbound_webhook::INFLIGHT_TTL_SECS;
    assert_eq!(
        inflight.claim("int-b", "in-1", "d", after_ttl),
        IdempotencyClaim::Fresh
    );
    assert_eq!(
        inflight.claim("int-b", "brand-new", "d", after_ttl),
        IdempotencyClaim::Fresh
    );

    // Legacy `null` persisted in-flight rows deserialize cleanly and self-heal as expired,
    // while existing completed rows deserialize and replay identically.
    let legacy = InboundRegistry::default();
    let legacy_key =
        crate::mgmt::tracked::Key::to_text(&("int-a".to_owned(), "legacy-null".to_owned()));
    let done_key =
        crate::mgmt::tracked::Key::to_text(&("int-a".to_owned(), "legacy-done".to_owned()));
    let done_body = serde_json::to_vec(&inbound_webhook::StoredResponse {
        status: 200,
        body: json!({ "ok": true }),
        body_digest: "d-done".to_owned(),
        exp: T0 + 3600,
    })
    .unwrap();
    legacy
        .parts()
        .into_iter()
        .find(|p| p.kind == "approval_callback")
        .unwrap()
        .objects
        .replace(vec![
            (legacy_key, Some(b"null".to_vec())),
            (done_key, Some(done_body)),
        ])
        .unwrap();
    assert_eq!(
        legacy.claim("int-a", "legacy-null", "d", T0),
        IdempotencyClaim::Fresh
    );
    assert!(matches!(
        legacy.claim("int-a", "legacy-done", "d-done", T0),
        IdempotencyClaim::Replay(r) if r.status == 200
    ));
}

#[tokio::test]
async fn chat_callback_canonicalizes_hmac_and_caps_body_and_pending() {
    let secret = b"chat-secret";
    let body = br#"{"type":"link_start","chat_user_id":"U1"}"#;
    let sig = chat_cards::sign_callback(secret, T0, body);
    let bare = sig.trim_start_matches("v1=");
    let upper = bare.to_ascii_uppercase();

    // All accepted formats canonicalize to the same lowercase hex digest.
    let c1 = chat_cards::verify_callback(secret, T0, body, &sig, T0).unwrap();
    let c2 = chat_cards::verify_callback(secret, T0, body, &format!("sha256={upper}"), T0).unwrap();
    let c3 = chat_cards::verify_callback(secret, T0, body, &upper, T0).unwrap();
    assert_eq!(c1, bare);
    assert_eq!(c1, c2);
    assert_eq!(c1, c3);

    // Replay cache rejects prefix and case variations of the same verified HMAC.
    let reg = chat_cards::ChatRegistry::default();
    assert!(reg.accept_once("i1", &sig, T0).is_ok());
    assert_eq!(
        reg.accept_once("i1", &format!("sha256={bare}"), T0 + 1),
        Err(chat_cards::CallbackError::Replay)
    );
    assert_eq!(
        reg.accept_once("i1", &format!("v1={upper}"), T0 + 1),
        Err(chat_cards::CallbackError::Replay)
    );
    assert_eq!(
        reg.accept_once("i1", &upper, T0 + 1),
        Err(chat_cards::CallbackError::Replay)
    );

    // Pending link map is capped per integration and deduplicates repeat users.
    for i in 0..chat_cards::MAX_PENDING_LINKS_PER_INTEGRATION {
        reg.start_link("i1", &format!("user-{i}"), T0).unwrap();
    }
    assert!(
        reg.start_link("i1", "user-overflow", T0).is_err(),
        "pending links must be capped per integration"
    );
    // Re-requesting a code for an existing user replaces their slot and succeeds.
    assert!(reg.start_link("i1", "user-0", T0).is_ok());

    // HTTP chat callback rejects oversized body (413) and altered-prefix/case replay (401).
    let state = MgmtState::for_tests();
    let app = crate::mgmt::routes::router(state.clone());
    let tenant = state.root_tenant_id.to_string();
    let now = state.now_secs();
    let (integration, sec) = state
        .approval_channels
        .create_integration(
            &tenant,
            "chat-int-1".to_owned(),
            IntegrationInput {
                name: "Team Chat".to_owned(),
                spec: IntegrationSpec::TeamChat {
                    card_format: CardFormat::CardV1,
                    notification_only: false,
                },
            },
            now,
        )
        .unwrap();
    let big = vec![b'x'; chat_cards::MAX_CALLBACK_BODY_LEN + 1];
    let resp = app
        .clone()
        .oneshot(
            Request::post(format!(
                "/api/v1/approvals/channels/chat/{}/callback",
                integration.id
            ))
            .body(Body::from(big))
            .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::PAYLOAD_TOO_LARGE);

    let cb_body = br#"{"type":"link_start","chat_user_id":"U-replay"}"#;
    let v1_sig = chat_cards::sign_callback(sec.as_bytes(), now, cb_body);
    let sha_upper_sig = format!(
        "sha256={}",
        v1_sig.trim_start_matches("v1=").to_ascii_uppercase()
    );
    let resp1 = app
        .clone()
        .oneshot(
            Request::post(format!(
                "/api/v1/approvals/channels/chat/{}/callback",
                integration.id
            ))
            .header(routes::TIMESTAMP_HEADER, now.to_string())
            .header(inbound_webhook::SIGNATURE_HEADER, &v1_sig)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(cb_body.as_slice()))
            .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp1.status(), StatusCode::OK);

    let resp2 = app
        .clone()
        .oneshot(
            Request::post(format!(
                "/api/v1/approvals/channels/chat/{}/callback",
                integration.id
            ))
            .header(routes::TIMESTAMP_HEADER, now.to_string())
            .header(inbound_webhook::SIGNATURE_HEADER, &sha_upper_sig)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(cb_body.as_slice()))
            .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp2.status(), StatusCode::UNAUTHORIZED);
}

#[test]
fn push_subscription_blocks_ssrf_and_isolates_tenants() {
    for bad in [
        "https://127.0.0.1/push",
        "https://[::1]/push",
        "https://localhost/push",
        "https://localhost./push",
        "https://sub.localhost/push",
        "https://169.254.169.254/latest/meta-data",
        "https://[fe80::1]/push",
        "https://[fd00:ec2::254]/latest/meta-data",
        "https://metadata.google.internal/computeMetadata",
        "https://metadata.goog/computeMetadata",
        "https://10.0.0.1/push",
        "https://192.168.1.5/push",
        "https://172.16.0.5/push",
        "https://[::ffff:127.0.0.1]/push",
        "https://2130706433/push",
        "https://push.example/x\r\nHost: evil",
        "https://push.example\\@127.0.0.1/x",
        "https://push.example/x#frag",
    ] {
        assert!(
            sub_input(bad).validate().is_err(),
            "expected SSRF/control-char rejection for {bad:?}"
        );
    }

    // Same user_id + endpoint across two tenants must get distinct IDs and never overwrite.
    let reg = PushRegistry::default();
    let ep = "https://push.example/sub/shared-device";
    let sub_a = reg
        .subscribe("tenant-a", "alice", sub_input(ep), T0)
        .unwrap();
    let sub_b = reg
        .subscribe("tenant-b", "alice", sub_input(ep), T0 + 1)
        .unwrap();
    assert_ne!(sub_a.id, sub_b.id);
    assert_eq!(reg.list("tenant-a", "alice").len(), 1);
    assert_eq!(reg.list("tenant-b", "alice").len(), 1);
    assert_eq!(reg.list("tenant-a", "alice")[0].id, sub_a.id);
    assert_eq!(reg.list("tenant-b", "alice")[0].id, sub_b.id);
}

#[tokio::test]
async fn inbound_webhook_replay_with_fresh_idempotency_key_rejected_without_eviction() {
    // Unit-level InboundRegistry signed replay protection.
    let reg = InboundRegistry::default();
    assert_eq!(
        reg.claim_signed("int-1", T0, "k1", "digest-a", T0),
        IdempotencyClaim::Fresh
    );
    reg.complete("int-1", "k1", "digest-a", 200, json!({"ok": true}), T0);
    // Retrying with the SAME key replays cleanly.
    assert!(matches!(
        reg.claim_signed("int-1", T0, "k1", "digest-a", T0 + 1),
        IdempotencyClaim::Replay(r) if r.status == 200
    ));
    // Replaying the same signed (ts, digest) with fresh keys is rejected and never evicts k1.
    for i in 0..(inbound_webhook::MAX_IDEMPOTENCY_KEYS_PER_INTEGRATION + 10) {
        assert_eq!(
            reg.claim_signed("int-1", T0, &format!("attacker-{i}"), "digest-a", T0 + 2),
            IdempotencyClaim::SignatureReplay
        );
    }
    assert!(matches!(
        reg.claim_signed("int-1", T0, "k1", "digest-a", T0 + 3),
        IdempotencyClaim::Replay(r) if r.status == 200
    ));

    // Transient 5xx release clears the replay entry so the caller can retry.
    assert_eq!(
        reg.claim_signed("int-1", T0 + 10, "k-retry", "digest-b", T0 + 10),
        IdempotencyClaim::Fresh
    );
    reg.release_signed("int-1", T0 + 10, "k-retry", "digest-b");
    assert_eq!(
        reg.claim_signed("int-1", T0 + 10, "k-retry", "digest-b", T0 + 11),
        IdempotencyClaim::Fresh
    );

    // HTTP-level check: replaying a captured signed request with a fresh Idempotency-Key returns 401.
    let state = MgmtState::for_tests();
    let app = crate::mgmt::routes::router(state.clone());
    let tenant = state.root_tenant_id.to_string();
    let now = state.now_secs();
    let (integration, sec) = state
        .approval_channels
        .create_integration(
            &tenant,
            "inb-replay-1".to_owned(),
            IntegrationInput {
                name: "Inbound Replay Test".to_owned(),
                spec: IntegrationSpec::InboundWebhook {
                    service_approver_id: "svc-approver".to_owned(),
                    mapping: mapping(),
                },
            },
            now,
        )
        .unwrap();
    let payload = br#"{"approval":{"request":"req-1","state":"requested"}}"#;
    let sig = inbound_webhook::sign(sec.as_bytes(), now, payload);

    let r1 = app
        .clone()
        .oneshot(
            Request::post(format!(
                "/api/v1/approvals/channels/inbound/{}",
                integration.id
            ))
            .header(inbound_webhook::SIGNATURE_HEADER, &sig)
            .header(inbound_webhook::IDEMPOTENCY_HEADER, "idem-first")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(payload.as_slice()))
            .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r1.status(), StatusCode::ACCEPTED);

    // Same Idempotency-Key replays cached 202.
    let r_same = app
        .clone()
        .oneshot(
            Request::post(format!(
                "/api/v1/approvals/channels/inbound/{}",
                integration.id
            ))
            .header(inbound_webhook::SIGNATURE_HEADER, &sig)
            .header(inbound_webhook::IDEMPOTENCY_HEADER, "idem-first")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(payload.as_slice()))
            .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r_same.status(), StatusCode::ACCEPTED);
    assert_eq!(r_same.headers().get("idempotent-replayed").unwrap(), "true");

    // Replaying exact signed request with fresh Idempotency-Key returns 401 Unauthorized.
    let r_replay = app
        .clone()
        .oneshot(
            Request::post(format!(
                "/api/v1/approvals/channels/inbound/{}",
                integration.id
            ))
            .header(inbound_webhook::SIGNATURE_HEADER, &sig)
            .header(inbound_webhook::IDEMPOTENCY_HEADER, "idem-attacker-fresh")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(payload.as_slice()))
            .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r_replay.status(), StatusCode::UNAUTHORIZED);
}
