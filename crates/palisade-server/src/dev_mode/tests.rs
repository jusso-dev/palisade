//! Tests for server-side developer device profiles, tenant-isolated dev-mode
//! session tracking, history, top binaries, and REST routes (#163).

#![forbid(unsafe_code)]

use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use palisade_policy::dev_mode::{
    ActivationMode, DevModePolicySettings, DevProfileRule, DevRuleAction, DevRuleMatcher,
    DeveloperAuditWindowConfig, DeveloperProfile, DeviceContext, DeviceRiskLevel, DeviceTarget,
    EntryMethod, ProfileAppliesTo, SupplementalRuleSetKind, SupplementalRuleSetRef, UserContext,
    UserTarget,
};
use palisade_policy::model::Date;
use palisade_proto::events::TenantId;
use serde_json::{Value, json};
use tower::ServiceExt as _;

use super::*;
use crate::mgmt::MgmtState;
use crate::mgmt::routes::router;
use crate::token::CreateTokenRequest;

fn sample_profile(id: &str) -> DeveloperProfile {
    DeveloperProfile {
        id: id.to_owned(),
        name: "Engineering Developers".to_owned(),
        applies_to: ProfileAppliesTo {
            devices: DeviceTarget {
                device_groups: vec!["dev-workstations".to_owned()],
                hostname_patterns: vec!["dev-*".to_owned()],
            },
            users: UserTarget {
                directory_groups: vec!["Engineering".to_owned()],
                local_groups: vec![],
            },
        },
        requires_both: true,
        supplemental_rule_sets: vec![
            SupplementalRuleSetRef {
                kind: SupplementalRuleSetKind::Toolchains,
                rule_set_id: "rs-toolchains".to_owned(),
                activation: ActivationMode::AlwaysOn,
            },
            SupplementalRuleSetRef {
                kind: SupplementalRuleSetKind::EphemeralBuildTrust,
                rule_set_id: "rs-ephemeral".to_owned(),
                activation: ActivationMode::DevModeOnly,
            },
        ],
        dev_mode: DevModePolicySettings::default(),
        audit_window: DeveloperAuditWindowConfig::default(),
        review_by: Date::parse("2027-06-01"),
        rules: vec![],
    }
}

fn dev_device() -> DeviceContext {
    DeviceContext {
        device_id: "dev-ws-01".to_owned(),
        hostname: "dev-laptop-01".to_owned(),
        device_groups: vec!["dev-workstations".to_owned()],
        device_tags: vec!["developer".to_owned()],
    }
}

fn dev_user() -> UserContext {
    UserContext {
        user_sid: "S-1-5-21-100-200-300-1001".to_owned(),
        username: "alice".to_owned(),
        directory_groups: vec!["Engineering".to_owned()],
        local_groups: vec![],
    }
}

fn issue_auth_header_as(state: &MgmtState, created_by: &str, scopes: Vec<&str>) -> String {
    let issued = state
        .api_tokens
        .issue(
            CreateTokenRequest {
                tenant: TenantId(state.root_tenant_id),
                env: "test".to_owned(),
                scopes: scopes.into_iter().map(str::to_owned).collect(),
                description: "dev-mode test".to_owned(),
                created_by: created_by.to_owned(),
                expires_at: None,
            },
            state.clock.now(),
        )
        .unwrap();
    format!("Bearer {}", issued.token.expose())
}

async fn send_json(
    app: &axum::Router,
    method: &str,
    uri: &str,
    auth: &str,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let mut builder = Request::builder()
        .method(method)
        .uri(uri)
        .header(header::AUTHORIZATION, auth);
    let payload = match body {
        Some(v) => {
            builder = builder.header(header::CONTENT_TYPE, "application/json");
            Body::from(serde_json::to_vec(&v).unwrap())
        }
        None => Body::empty(),
    };
    let resp = app
        .clone()
        .oneshot(builder.body(payload).unwrap())
        .await
        .unwrap();
    let status = resp.status();
    let bytes = axum::body::to_bytes(resp.into_body(), 1024 * 1024)
        .await
        .unwrap();
    let parsed = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, parsed)
}

#[test]
fn store_enforces_tenant_isolation_history_and_top_binaries() {
    let store = DevModeStore::default();
    let now = 1_800_000_000_i64;

    store
        .upsert_profile("tenant-a", sample_profile("dev-a"), now)
        .unwrap();
    store
        .upsert_profile("tenant-b", sample_profile("dev-b"), now)
        .unwrap();

    let (rec_a, evs_a) = store
        .request_session(
            "tenant-a",
            "sess-a1".into(),
            DevModeRequestInput {
                profile_id: "dev-a".into(),
                device: dev_device(),
                user: dev_user(),
                logon_session_id: "0x101".into(),
                device_risk: DeviceRiskLevel::Low,
                justification: "Build service".into(),
                mfa_verified: true,
                ticket_ref: Some("DEV-1".into()),
                duration_secs: Some(3600),
            },
            now,
        )
        .unwrap();
    assert_eq!(evs_a.len(), 2);
    assert_eq!(rec_a.session_id, "sess-a1");

    // Duplicate open session for same (device, user, logon_session) rejected.
    let dup = store.request_session(
        "tenant-a",
        "sess-a2".into(),
        DevModeRequestInput {
            profile_id: "dev-a".into(),
            device: dev_device(),
            user: dev_user(),
            logon_session_id: "0x101".into(),
            device_risk: DeviceRiskLevel::Low,
            justification: "Duplicate".into(),
            mfa_verified: true,
            ticket_ref: None,
            duration_secs: Some(3600),
        },
        now,
    );
    assert!(matches!(
        dup,
        Err(DevModeStoreError::ActiveSessionExists { .. })
    ));

    // Tenant B sees zero sessions from Tenant A.
    assert!(
        store
            .list_status("tenant-b", &DevModeStatusFilter::default(), now)
            .is_empty()
    );
    assert_eq!(
        store
            .list_status("tenant-a", &DevModeStatusFilter::default(), now)
            .len(),
        1
    );

    // Record allow telemetry for two binaries; first binary has higher count.
    let sha1 = "1".repeat(64);
    let sha2 = "2".repeat(64);
    for idx in 0..3 {
        store
            .record_allow_event(
                "tenant-a",
                DevAllowTelemetryInput {
                    session_id: Some("sess-a1".into()),
                    profile_id: "dev-a".into(),
                    device_id: format!("dev-ws-0{}", idx + 1),
                    user_sid: format!("S-1-5-21-1-2-3-100{idx}"),
                    binary_path: r"C:\Dev\target\debug\service.exe".into(),
                    sha256: sha1.clone(),
                    publisher: None,
                    product: None,
                    occurred_at_utc: Some(now + idx),
                },
                now,
            )
            .unwrap();
    }
    store
        .record_allow_event(
            "tenant-a",
            DevAllowTelemetryInput {
                session_id: Some("sess-a1".into()),
                profile_id: "dev-a".into(),
                device_id: "dev-ws-01".into(),
                user_sid: "S-1-5-21-1-2-3-1001".into(),
                binary_path: r"C:\Dev\target\debug\helper.exe".into(),
                sha256: sha2.clone(),
                publisher: Some("CN=Internal".into()),
                product: Some("Helper".into()),
                occurred_at_utc: Some(now + 10),
            },
            now,
        )
        .unwrap();

    let top_a = store.top_binaries("tenant-a", None, 10);
    assert_eq!(top_a.len(), 2);
    assert_eq!(top_a[0].sha256, sha1);
    assert_eq!(top_a[0].allow_count, 3);
    assert_eq!(top_a[0].distinct_users, 3);
    assert_eq!(top_a[0].distinct_devices, 3);
    assert!(store.top_binaries("tenant-b", None, 10).is_empty());

    // Auto-expiry removes session from active status but retains it in history with match_count = 4.
    let after_exp = now + 3600;
    assert!(
        store
            .list_status("tenant-a", &DevModeStatusFilter::default(), after_exp)
            .is_empty()
    );
    let hist = store.list_history(
        "tenant-a",
        &DevModeHistoryFilter {
            user_sid: Some(dev_user().user_sid),
            device_id: Some("dev-ws-01".into()),
            limit: Some(10),
        },
        after_exp,
    );
    assert_eq!(hist.len(), 1);
    assert_eq!(hist[0].match_count, 4);
    assert_eq!(hist[0].ended_at_utc, Some(after_exp));
}

#[tokio::test]
async fn rest_endpoints_cover_full_dev_mode_lifecycle_and_guards() {
    let state = MgmtState::for_tests();
    let app = router(state.clone());
    let scopes = vec![
        "policy.view",
        "elevation.view",
        "elevation.approve",
        "elevation.manage_policy",
    ];
    let auth = issue_auth_header_as(&state, "requester-1", scopes.clone());
    let approver_auth = issue_auth_header_as(&state, "approver-2", scopes);

    // 1. Lint error blocks profile upsert (422).
    let mut bad_profile = sample_profile("dev-bad");
    bad_profile.rules.push(DevProfileRule {
        id: "r-any".into(),
        action: DevRuleAction::Allow,
        matcher: DevRuleMatcher::AnyApplication,
        overrides_baseline_deny: false,
        exception_record_id: None,
    });
    let (st, body) = send_json(
        &app,
        "PUT",
        "/api/v1/dev-mode/profiles/dev-bad",
        &auth,
        Some(serde_json::to_value(&bad_profile).unwrap()),
    )
    .await;
    assert_eq!(st, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(body["status"], 422);

    // 2. Valid self-service profile upsert succeeds and lists cleanly.
    let mut profile = sample_profile("dev-core");
    profile.dev_mode.entry = EntryMethod::Approval {
        approver_group: Some("sec-ops".into()),
        require_ticket: false,
    };
    let (st, _) = send_json(
        &app,
        "PUT",
        "/api/v1/dev-mode/profiles/dev-core",
        &auth,
        Some(serde_json::to_value(&profile).unwrap()),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    let (st, profiles_json) =
        send_json(&app, "GET", "/api/v1/dev-mode/profiles", &auth, None).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(profiles_json["total"], 1);

    // 3. Hard device guard rejects server device with 403.
    let mut server_dev = dev_device();
    server_dev.device_tags.push("server".into());
    let (st, _) = send_json(
        &app,
        "POST",
        "/api/v1/dev-mode/request",
        &auth,
        Some(json!({
            "profile_id": "dev-core",
            "device": server_dev,
            "user": dev_user(),
            "logon_session_id": "0x201",
            "justification": "Attempt on server"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    // 4. Request (Approval entry -> Requested) -> Approve -> Active -> Renew -> Suspend -> End.
    let (st, created) = send_json(
        &app,
        "POST",
        "/api/v1/dev-mode/request",
        &auth,
        Some(json!({
            "profile_id": "dev-core",
            "device": dev_device(),
            "user": dev_user(),
            "logon_session_id": "0x202",
            "justification": "Build kernel test harness",
            "duration_secs": 7200
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let session_id = created["session"]["session_id"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(created["session"]["session"]["state"], "requested");

    // Self-approval by requester is rejected (403); distinct approver succeeds.
    let (st_self, _) = send_json(
        &app,
        "POST",
        &format!("/api/v1/dev-mode/sessions/{session_id}/approve"),
        &auth,
        Some(json!({ "duration_secs": 3600 })),
    )
    .await;
    assert_eq!(st_self, StatusCode::FORBIDDEN);

    let (st, approved) = send_json(
        &app,
        "POST",
        &format!("/api/v1/dev-mode/sessions/{session_id}/approve"),
        &approver_auth,
        Some(json!({ "duration_secs": 3600 })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(approved["session"]["session"]["state"], "active");

    let (st, status_json) = send_json(&app, "GET", "/api/v1/dev-mode/status", &auth, None).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(status_json["active_count"], 1);

    // Record allow event and verify top-binaries endpoint.
    let (st, _) = send_json(
        &app,
        "POST",
        "/api/v1/dev-mode/allow-events",
        &auth,
        Some(json!({
            "session_id": session_id,
            "profile_id": "dev-core",
            "device_id": "dev-ws-01",
            "user_sid": "S-1-5-21-100-200-300-1001",
            "binary_path": "C:\\Dev\\target\\debug\\demo.exe",
            "sha256": "a".repeat(64)
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);

    let (st, top_json) = send_json(&app, "GET", "/api/v1/dev-mode/top-binaries", &auth, None).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(top_json["total"], 1);
    assert_eq!(top_json["items"][0]["allow_count"], 1);

    // Self-renewal by requester on an Approval-gated session is rejected (403);
    // distinct approver with fresh justification succeeds.
    let (st_self_renew, _) = send_json(
        &app,
        "POST",
        &format!("/api/v1/dev-mode/sessions/{session_id}/renew"),
        &auth,
        Some(json!({
            "justification": "Self-renewal attempt",
            "duration_secs": 3600
        })),
    )
    .await;
    assert_eq!(st_self_renew, StatusCode::FORBIDDEN);

    let (st, renewed) = send_json(
        &app,
        "POST",
        &format!("/api/v1/dev-mode/sessions/{session_id}/renew"),
        &approver_auth,
        Some(json!({
            "justification": "Run full integration test suite",
            "duration_secs": 3600
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(renewed["event"]["kind"], "renewed");

    // Suspend on high device risk.
    let (st, suspended) = send_json(
        &app,
        "POST",
        &format!("/api/v1/dev-mode/sessions/{session_id}/suspend"),
        &auth,
        Some(json!({ "risk": "high" })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(suspended["session"]["session"]["state"], "suspended");

    // End session and verify history includes match_count = 1.
    let (st, ended) = send_json(
        &app,
        "POST",
        &format!("/api/v1/dev-mode/sessions/{session_id}/end"),
        &auth,
        Some(json!({ "reason": "admin_ended" })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(ended["event"]["match_count"], 1);

    let (st, hist_json) = send_json(
        &app,
        "GET",
        "/api/v1/dev-mode/history?device_id=dev-ws-01",
        &auth,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(hist_json["total"], 1);
    assert_eq!(hist_json["items"][0]["match_count"], 1);
}

#[tokio::test]
async fn rest_security_guards_server_mfa_inventory_tags_sod_and_step_up() {
    use crate::mgmt::groups::{DeviceStatus, EnforcementMode, ManagedComputer};
    use crate::mgmt::rbac::{BindingSource, RoleBinding, RoleScope, ScopeKind};

    let state = MgmtState::for_tests();
    let tenant = state.root_tenant_id.to_string();
    let app = router(state.clone());
    let scopes = vec![
        "policy.view",
        "elevation.view",
        "elevation.approve",
        "elevation.manage_policy",
    ];
    let requester_tok = issue_auth_header_as(&state, "requester-1", scopes.clone());
    let target_alice_tok = issue_auth_header_as(&state, "alice", scopes.clone());
    let approver_tok = issue_auth_header_as(&state, "approver-2", scopes);

    // 1. Profile requiring MFA: bearer token spoofing `mfa_verified: true` is rejected (422).
    let mut mfa_profile = sample_profile("dev-mfa");
    mfa_profile.dev_mode.entry = EntryMethod::SelfService {
        require_mfa: true,
        require_ticket: false,
    };
    let (st, _) = send_json(
        &app,
        "PUT",
        "/api/v1/dev-mode/profiles/dev-mfa",
        &approver_tok,
        Some(serde_json::to_value(&mfa_profile).unwrap()),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    let (st_spoof, body_spoof) = send_json(
        &app,
        "POST",
        "/api/v1/dev-mode/request",
        &requester_tok,
        Some(json!({
            "profile_id": "dev-mfa",
            "device": dev_device(),
            "user": dev_user(),
            "logon_session_id": "0x501",
            "justification": "Trying to spoof MFA flag",
            "mfa_verified": true
        })),
    )
    .await;
    assert_eq!(st_spoof, StatusCode::UNPROCESSABLE_ENTITY, "{body_spoof}");

    // Real console session authenticated with PasswordTotp + fresh step-up succeeds
    // even when JSON sends `mfa_verified: false`.
    let mfa_user = state
        .auth
        .create_user(
            state.next_id(),
            tenant.clone(),
            "mfa-dev".to_owned(),
            "mfa-dev@palisade.test".to_owned(),
            "MFA Dev".to_owned(),
            "strong-passphrase-12345",
            false,
            false,
        )
        .unwrap();
    state
        .rbac
        .grant_binding(
            RoleBinding {
                id: state.next_id().to_string(),
                principal_id: mfa_user.id.clone(),
                role_id: "builtin:super_admin".to_owned(),
                scope: RoleScope {
                    tenant_id: tenant.clone(),
                    scope_kind: ScopeKind::TenantOnly,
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
    let now = state.now_secs();
    let enrol = state
        .auth
        .enrol_totp(
            state.next_id(),
            &mfa_user.id,
            "Palisade",
            "DevKey".to_owned(),
            crate::mgmt::auth::TotpAlgorithm::Sha1,
        )
        .unwrap();
    let totp_secret = crate::mgmt::auth::base32_decode(&enrol.secret_base32).unwrap();
    let enrol_ts = u64::try_from(now - 60).unwrap();
    let enrol_code = format!(
        "{:06}",
        crate::mgmt::auth::totp_code(
            &totp_secret,
            enrol_ts,
            30,
            6,
            crate::mgmt::auth::TotpAlgorithm::Sha1,
        )
    );
    state
        .auth
        .verify_totp_enrolment(&mfa_user.id, &enrol.factor_id, &enrol_code, enrol_ts)
        .unwrap();
    let login_code = format!(
        "{:06}",
        crate::mgmt::auth::totp_code(
            &totp_secret,
            u64::try_from(now).unwrap(),
            30,
            6,
            crate::mgmt::auth::TotpAlgorithm::Sha1,
        )
    );
    let (_, mfa_sess) = state
        .auth
        .login(
            &tenant,
            "mfa-dev",
            "strong-passphrase-12345",
            Some(&login_code),
            "127.0.0.1",
            "",
            false,
            1800,
            43200,
            state.next_id(),
            now,
        )
        .unwrap();
    let mfa_cookie = format!(
        "{}={}; {}={}",
        crate::mgmt::auth::SESSION_COOKIE_NAME,
        mfa_sess.raw_session_token,
        crate::mgmt::auth::CSRF_COOKIE_NAME,
        mfa_sess.raw_csrf_token
    );
    let resp = app
        .clone()
        .oneshot(
            Request::post("/api/v1/dev-mode/request")
                .header(header::COOKIE, &mfa_cookie)
                .header(
                    crate::mgmt::auth::CSRF_HEADER_NAME,
                    &mfa_sess.raw_csrf_token,
                )
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "profile_id": "dev-mfa",
                        "device": dev_device(),
                        "user": dev_user(),
                        "logon_session_id": "0x502",
                        "justification": "Verified MFA session",
                        "mfa_verified": false
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::CREATED);
    let mfa_bytes = axum::body::to_bytes(resp.into_body(), 1024 * 1024)
        .await
        .unwrap();
    let mfa_created: Value = serde_json::from_slice(&mfa_bytes).unwrap();
    let mfa_sid = mfa_created["session"]["session_id"].as_str().unwrap();

    // Renewal with bearer token spoofing `mfa_verified: true` is rejected (422).
    let (st_ren_spoof, _) = send_json(
        &app,
        "POST",
        &format!("/api/v1/dev-mode/sessions/{mfa_sid}/renew"),
        &requester_tok,
        Some(json!({
            "justification": "Renewing with spoofed MFA",
            "mfa_verified": true
        })),
    )
    .await;
    assert_eq!(st_ren_spoof, StatusCode::UNPROCESSABLE_ENTITY);

    // 2. Inventory cross-check: DC (`machine_type: "dc"`) and quarantined device cannot
    //    bypass guards by omitting tags or risk in JSON.
    let make_computer =
        |id: &str, hostname: &str, machine_type: &str, quarantined: bool| ManagedComputer {
            id: id.to_owned(),
            tenant_id: tenant.clone(),
            primary_group_id: "default".to_owned(),
            additional_group_ids: vec![],
            hostname: hostname.to_owned(),
            domain: "corp.local".to_owned(),
            ou: "OU=Infra".to_owned(),
            machine_type: machine_type.to_owned(),
            os_build: 20348,
            os_edition: "Windows 11 Enterprise".to_owned(),
            agent_version: "0.1.0".to_owned(),
            ip_address: "10.0.0.5".to_owned(),
            tags: vec![],
            assignment_locked: false,
            assignment_reason: "manual".to_owned(),
            desired_revisions: std::collections::BTreeMap::new(),
            applied_revisions: std::collections::BTreeMap::new(),
            mode: EnforcementMode::Enforce,
            disabled: false,
            hardware_uuid: None,
            hardware_serial: None,
            device: Some(DeviceStatus {
                connectivity: "online".to_owned(),
                last_checkin: None,
                enrolled_at: "2026-01-01T00:00:00Z".to_owned(),
                health: Some("healthy".to_owned()),
                health_reasons: vec![],
                mode_reported: true,
                policy_version: None,
                desired_policy_version: None,
                policy_current: true,
                quarantined,
                duplicate_suspected: false,
            }),
        };
    state
        .groups
        .upsert_computer(make_computer("dc-01", "dev-dc-01", "dc", false));
    state
        .groups
        .upsert_computer(make_computer("quar-01", "dev-quar-01", "workstation", true));

    let mut approval_profile = sample_profile("dev-approval");
    approval_profile.dev_mode.entry = EntryMethod::Approval {
        approver_group: None,
        require_ticket: false,
    };
    let (st, _) = send_json(
        &app,
        "PUT",
        "/api/v1/dev-mode/profiles/dev-approval",
        &approver_tok,
        Some(serde_json::to_value(&approval_profile).unwrap()),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    // DC device omits `server`/`dc` tags in JSON -> still rejected 403 via inventory!
    let (st_dc, body_dc) = send_json(
        &app,
        "POST",
        "/api/v1/dev-mode/request",
        &requester_tok,
        Some(json!({
            "profile_id": "dev-approval",
            "device": {
                "device_id": "dc-01",
                "hostname": "dev-dc-01",
                "device_groups": ["dev-workstations"],
                "device_tags": ["developer"]
            },
            "user": dev_user(),
            "logon_session_id": "0x601",
            "justification": "Attempt on domain controller"
        })),
    )
    .await;
    assert_eq!(st_dc, StatusCode::FORBIDDEN, "{body_dc}");

    // Quarantined workstation omits `device_risk` in JSON -> rejected 403 via inventory!
    let (st_q, body_q) = send_json(
        &app,
        "POST",
        "/api/v1/dev-mode/request",
        &requester_tok,
        Some(json!({
            "profile_id": "dev-approval",
            "device": {
                "device_id": "quar-01",
                "hostname": "dev-quar-01",
                "device_groups": ["dev-workstations"],
                "device_tags": ["developer"]
            },
            "user": dev_user(),
            "logon_session_id": "0x602",
            "justification": "Attempt on quarantined laptop"
        })),
    )
    .await;
    assert_eq!(st_q, StatusCode::FORBIDDEN, "{body_q}");

    // 3. Target-user SoD + stale cookie step-up rejection on `approve_dev_mode`.
    let (st_req, req_body) = send_json(
        &app,
        "POST",
        "/api/v1/dev-mode/request",
        &requester_tok,
        Some(json!({
            "profile_id": "dev-approval",
            "device": dev_device(),
            "user": dev_user(),
            "logon_session_id": "0x701",
            "justification": "Need approval for alice"
        })),
    )
    .await;
    assert_eq!(st_req, StatusCode::CREATED, "{req_body}");
    let pending_id = req_body["session"]["session_id"].as_str().unwrap();

    // Target developer `alice` cannot approve her own dev-mode session even if another
    // principal submitted the request.
    let (st_target_sod, _) = send_json(
        &app,
        "POST",
        &format!("/api/v1/dev-mode/sessions/{pending_id}/approve"),
        &target_alice_tok,
        Some(json!({ "duration_secs": 3600 })),
    )
    .await;
    assert_eq!(st_target_sod, StatusCode::FORBIDDEN);

    // Console session with stale auth_time_secs fails step-up check (403 step-up-required).
    let stale_ts = now - crate::mgmt::auth::DEFAULT_STEP_UP_WINDOW_SECS - 60;
    let (_, stale_sess) = state
        .auth
        .login(
            &tenant,
            "mfa-dev",
            "strong-passphrase-12345",
            Some(&enrol.recovery_codes[0]),
            "127.0.0.1",
            "",
            false,
            1800,
            43200,
            state.next_id(),
            stale_ts,
        )
        .unwrap();
    let stale_cookie = format!(
        "{}={}; {}={}",
        crate::mgmt::auth::SESSION_COOKIE_NAME,
        stale_sess.raw_session_token,
        crate::mgmt::auth::CSRF_COOKIE_NAME,
        stale_sess.raw_csrf_token
    );
    let stale_resp = app
        .clone()
        .oneshot(
            Request::post(format!("/api/v1/dev-mode/sessions/{pending_id}/approve"))
                .header(header::COOKIE, &stale_cookie)
                .header(
                    crate::mgmt::auth::CSRF_HEADER_NAME,
                    &stale_sess.raw_csrf_token,
                )
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(json!({ "duration_secs": 3600 }).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(stale_resp.status(), StatusCode::FORBIDDEN);
    let stale_problem = stale_resp
        .extensions()
        .get::<crate::problem::Problem>()
        .unwrap();
    assert_eq!(stale_problem.slug, "step-up-required");

    // The fresh MFA session (distinct from requester & target user) succeeds (200 OK).
    let fresh_resp = app
        .clone()
        .oneshot(
            Request::post(format!("/api/v1/dev-mode/sessions/{pending_id}/approve"))
                .header(header::COOKIE, &mfa_cookie)
                .header(
                    crate::mgmt::auth::CSRF_HEADER_NAME,
                    &mfa_sess.raw_csrf_token,
                )
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(json!({ "duration_secs": 3600 }).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(fresh_resp.status(), StatusCode::OK);
}

#[test]
fn store_caps_sessions_binaries_persists_binaries_and_supports_rollback() {
    use super::store::{
        MAX_BINARY_DISTINCT_SETS, MAX_DEV_MODE_BINARIES_PER_TENANT,
        MAX_DEV_MODE_SESSIONS_PER_TENANT,
    };

    let store = DevModeStore::default();
    let now = 1_800_000_000_i64;
    let prof = sample_profile("dev-cap");
    store.upsert_profile("tenant-a", prof.clone(), now).unwrap();

    // Rollback helpers restore/remove profiles and sessions cleanly.
    store.restore_profile("tenant-a", "dev-cap", None);
    assert!(store.get_profile("tenant-a", "dev-cap").is_none());
    store.restore_profile("tenant-a", "dev-cap", Some(prof));
    assert!(store.get_profile("tenant-a", "dev-cap").is_some());

    // Cap sessions per tenant (evicting oldest closed sessions first).
    let total_sessions = MAX_DEV_MODE_SESSIONS_PER_TENANT + 15;
    for i in 0..total_sessions {
        let sid = format!("sess-{i}");
        let ts = now + i64::try_from(i).unwrap();
        store
            .request_session(
                "tenant-a",
                sid.clone(),
                DevModeRequestInput {
                    profile_id: "dev-cap".into(),
                    device: dev_device(),
                    user: dev_user(),
                    logon_session_id: format!("0x{i:x}"),
                    device_risk: DeviceRiskLevel::Low,
                    justification: format!("Session {i}"),
                    mfa_verified: true,
                    ticket_ref: None,
                    duration_secs: Some(3600),
                },
                ts,
            )
            .unwrap();
        // Close all but the last 5 sessions so closed ones are evicted before open ones.
        if i + 5 < total_sessions {
            store
                .end_session(
                    "tenant-a",
                    &sid,
                    palisade_policy::dev_mode::DevModeEndReason::UserEnded,
                    Some("alice".into()),
                    ts + 1,
                )
                .unwrap();
        }
    }
    let open = store.list_status(
        "tenant-a",
        &DevModeStatusFilter::default(),
        now + i64::try_from(total_sessions).unwrap(),
    );
    assert_eq!(
        open.len(),
        5,
        "active sessions must not be evicted before closed ones"
    );

    // Cap binaries per tenant AND verify persistence round-trip via `parts()`.
    for i in 0..(MAX_DEV_MODE_BINARIES_PER_TENANT + 10) {
        let sha = format!("{i:064x}");
        store
            .record_allow_event(
                "tenant-a",
                DevAllowTelemetryInput {
                    session_id: None,
                    profile_id: "dev-cap".into(),
                    device_id: "dev-ws-01".into(),
                    user_sid: "S-1-5-21-1-1001".into(),
                    binary_path: format!("C:\\Dev\\bin-{i}.exe"),
                    sha256: sha,
                    publisher: None,
                    product: None,
                    occurred_at_utc: Some(now + i64::try_from(i).unwrap()),
                },
                now,
            )
            .unwrap();
    }
    let top_all = store.top_binaries("tenant-a", None, 500);
    assert_eq!(top_all.len(), 500);

    // Distinct users/devices sets inside one binary aggregate are bounded.
    let hot_sha = "f".repeat(64);
    let mut last_summary = None;
    for i in 0..(MAX_BINARY_DISTINCT_SETS + 20) {
        last_summary = Some(
            store
                .record_allow_event(
                    "tenant-b",
                    DevAllowTelemetryInput {
                        session_id: None,
                        profile_id: "dev-cap".into(),
                        device_id: format!("dev-{i}"),
                        user_sid: format!("S-1-5-21-9-{i}"),
                        binary_path: "C:\\Dev\\hot.exe".into(),
                        sha256: hot_sha.clone(),
                        publisher: None,
                        product: None,
                        occurred_at_utc: Some(now),
                    },
                    now,
                )
                .unwrap(),
        );
    }
    let hot = last_summary.unwrap();
    assert_eq!(hot.distinct_users, MAX_BINARY_DISTINCT_SETS);
    assert_eq!(hot.distinct_devices, MAX_BINARY_DISTINCT_SETS);

    // Persisted `parts()` round-trips cleanly even with non-empty `binaries` map!
    let store2 = DevModeStore::default();
    for part in store.parts() {
        let rows = part.objects.export().unwrap().1;
        let rows = rows.into_iter().map(|r| (r.key, Some(r.body))).collect();
        store2
            .parts()
            .into_iter()
            .find(|p| p.kind == part.kind)
            .unwrap()
            .objects
            .replace(rows)
            .unwrap();
    }
    assert_eq!(store2.top_binaries("tenant-b", None, 10).len(), 1);
}

#[tokio::test]
async fn approval_renewal_requires_step_up_sod_and_respects_caps() {
    use palisade_policy::dev_mode::state::MAX_SESSION_RENEWALS;

    let state = MgmtState::for_tests();
    let app = router(state.clone());
    let tenant = state.root_tenant_id.to_string();
    let requester_auth = issue_auth_header_as(
        &state,
        "alice",
        vec![
            "policy.view",
            "elevation.view",
            "elevation.approve",
            "elevation.manage_policy",
        ],
    );
    let approver_auth = issue_auth_header_as(
        &state,
        "bob-approver",
        vec!["elevation.approve", "elevation.view"],
    );

    let mut profile = sample_profile("dev-approval-caps");
    profile.dev_mode.entry = EntryMethod::Approval {
        approver_group: Some("sec-ops".into()),
        require_ticket: false,
    };
    let (st, _) = send_json(
        &app,
        "PUT",
        "/api/v1/dev-mode/profiles/dev-approval-caps",
        &requester_auth,
        Some(serde_json::to_value(&profile).unwrap()),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    let (st, created) = send_json(
        &app,
        "POST",
        "/api/v1/dev-mode/request",
        &requester_auth,
        Some(json!({
            "profile_id": "dev-approval-caps",
            "device": dev_device(),
            "user": dev_user(),
            "logon_session_id": "0x901",
            "justification": "Initial approved task",
            "duration_secs": 3600
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let sid = created["session"]["session_id"]
        .as_str()
        .unwrap()
        .to_owned();

    let (st, _) = send_json(
        &app,
        "POST",
        &format!("/api/v1/dev-mode/sessions/{sid}/approve"),
        &approver_auth,
        Some(json!({ "duration_secs": 3600 })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    // Console session for a distinct approver WITHOUT recent step-up is rejected on renew (403).
    let now = state.now_secs();
    let bob_uid = state.next_id().to_string();
    let bob_hash = crate::mgmt::auth::hash_password(
        "correct-horse-battery-staple-99",
        crate::mgmt::auth::Argon2Params::for_tests(),
    )
    .unwrap();
    state
        .auth
        .upsert_hydrated_user(crate::mgmt::auth::UserAccount {
            id: bob_uid.clone(),
            tenant_id: tenant.clone(),
            username: "carol-approver".to_owned(),
            username_norm: "carol-approver".to_owned(),
            email: "carol@example.com".to_owned(),
            display_name: "Carol Approver".to_owned(),
            password_hash: bob_hash,
            status: crate::mgmt::auth::AccountStatus::Active,
            is_break_glass: false,
            is_instance_operator: false,
            force_password_change: false,
            password_history: vec![],
            last_login_secs: Some(now),
            expires_at_secs: None,
            revision: 1,
        });
    let super_role = state
        .rbac
        .list_roles(&tenant)
        .into_iter()
        .find(|r| r.name == "Super Admin")
        .unwrap();
    state
        .rbac
        .upsert_hydrated_binding(crate::mgmt::rbac::RoleBinding {
            id: state.next_id().to_string(),
            principal_id: bob_uid.clone(),
            role_id: super_role.id,
            scope: crate::mgmt::rbac::RoleScope {
                tenant_id: tenant.clone(),
                scope_kind: crate::mgmt::rbac::ScopeKind::TenantOnly,
                group_ids: vec![],
                policy_ids: vec![],
                rule_group_ids: vec![],
            },
            valid_from_secs: 0,
            valid_until_secs: None,
            source: crate::mgmt::rbac::BindingSource::Manual,
            granted_by: None,
        });
    let sess_id = state.next_id();
    let (_, issued_sess) = state
        .auth
        .login_with_policy(
            &tenant,
            "carol-approver",
            "correct-horse-battery-staple-99",
            None,
            "127.0.0.1",
            "test-agent",
            false,
            false,
            1800,
            3600,
            sess_id,
            now - 1000, // stale auth time so step-up window is expired
        )
        .unwrap();
    let cookie = format!(
        "{}={}; {}={}",
        crate::mgmt::auth::SESSION_COOKIE_NAME,
        issued_sess.raw_session_token,
        crate::mgmt::auth::CSRF_COOKIE_NAME,
        issued_sess.raw_csrf_token,
    );
    let resp = app
        .clone()
        .oneshot(
            Request::post(format!("/api/v1/dev-mode/sessions/{sid}/renew"))
                .header(header::COOKIE, &cookie)
                .header(
                    crate::mgmt::auth::CSRF_HEADER_NAME,
                    &issued_sess.raw_csrf_token,
                )
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "justification": "Renew without step-up",
                        "duration_secs": 3600
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        resp.extensions()
            .get::<crate::problem::Problem>()
            .map(|p| p.slug),
        Some("step-up-required")
    );

    // Approver can renew up to MAX_SESSION_RENEWALS times; the next renewal is rejected (409).
    for i in 0..MAX_SESSION_RENEWALS {
        let (st_r, body_r) = send_json(
            &app,
            "POST",
            &format!("/api/v1/dev-mode/sessions/{sid}/renew"),
            &approver_auth,
            Some(json!({
                "justification": format!("Approved extension #{i}"),
                "duration_secs": 3600
            })),
        )
        .await;
        assert_eq!(st_r, StatusCode::OK, "{body_r}");
    }
    let (st_over, _) = send_json(
        &app,
        "POST",
        &format!("/api/v1/dev-mode/sessions/{sid}/renew"),
        &approver_auth,
        Some(json!({
            "justification": "Exceed max renewals",
            "duration_secs": 3600
        })),
    )
    .await;
    assert_eq!(st_over, StatusCode::CONFLICT);
}

#[tokio::test]
async fn pat_sod_enforced_on_dev_mode_approve_and_renew_and_concurrent_flip_fails_closed() {
    use crate::api_auth::NewPersonalToken;
    use palisade_policy::dev_mode::{DevModeError, RenewalRequest};

    let state = MgmtState::for_tests();
    let app = router(state.clone());
    let tenant = state.root_tenant_id.to_string();
    let now = state.now_secs();

    // Create two users: `owner-user` (owns a PAT) and `peer-approver`.
    // Target dev_user() has username = "alice", distinct from both users.
    let hash = crate::mgmt::auth::hash_password(
        "correct-horse-battery-staple-99",
        crate::mgmt::auth::Argon2Params::for_tests(),
    )
    .unwrap();
    let super_role = state
        .rbac
        .list_roles(&tenant)
        .into_iter()
        .find(|r| r.name == "Super Admin")
        .unwrap();

    let mk_user = |username: &str| {
        let uid = state.next_id().to_string();
        state
            .auth
            .upsert_hydrated_user(crate::mgmt::auth::UserAccount {
                id: uid.clone(),
                tenant_id: tenant.clone(),
                username: username.to_owned(),
                username_norm: username.to_owned(),
                email: format!("{username}@example.com"),
                display_name: username.to_owned(),
                password_hash: hash.clone(),
                status: crate::mgmt::auth::AccountStatus::Active,
                is_break_glass: false,
                is_instance_operator: false,
                force_password_change: false,
                password_history: vec![],
                last_login_secs: Some(now),
                expires_at_secs: None,
                revision: 1,
            });
        state
            .rbac
            .upsert_hydrated_binding(crate::mgmt::rbac::RoleBinding {
                id: state.next_id().to_string(),
                principal_id: uid.clone(),
                role_id: super_role.id.clone(),
                scope: crate::mgmt::rbac::RoleScope {
                    tenant_id: tenant.clone(),
                    scope_kind: crate::mgmt::rbac::ScopeKind::TenantOnly,
                    group_ids: vec![],
                    policy_ids: vec![],
                    rule_group_ids: vec![],
                },
                valid_from_secs: 0,
                valid_until_secs: None,
                source: crate::mgmt::rbac::BindingSource::Manual,
                granted_by: None,
            });
        uid
    };
    let owner_uid = mk_user("owner-user");
    let _peer_uid = mk_user("peer-approver");

    // Mint a PAT for `owner-user` with a distinct PAT display name and PAT id.
    let (_, raw_pat) = state
        .api_auth
        .create_pat(
            &owner_uid,
            &tenant,
            NewPersonalToken {
                name: "ci-automation-pat".to_owned(),
                scopes: vec![
                    "elevation.approve".to_owned(),
                    "elevation.manage_policy".to_owned(),
                    "elevation.view".to_owned(),
                ],
                ..NewPersonalToken::default()
            },
            now,
        )
        .unwrap();
    let pat_auth = format!("Bearer {}", raw_pat.expose());

    // Interactive step-up sessions for `owner-user` and `peer-approver`.
    let login_cookie = |username: &str| {
        let sess_id = state.next_id();
        let (_, issued) = state
            .auth
            .login_with_policy(
                &tenant,
                username,
                "correct-horse-battery-staple-99",
                None,
                "127.0.0.1",
                "test-agent",
                false,
                false,
                1800,
                3600,
                sess_id,
                now,
            )
            .unwrap();
        (
            format!(
                "{}={}; {}={}",
                crate::mgmt::auth::SESSION_COOKIE_NAME,
                issued.raw_session_token,
                crate::mgmt::auth::CSRF_COOKIE_NAME,
                issued.raw_csrf_token,
            ),
            issued.raw_csrf_token,
        )
    };
    let (owner_cookie, owner_csrf) = login_cookie("owner-user");
    let (peer_cookie, peer_csrf) = login_cookie("peer-approver");

    // Upsert Approval-gated profile.
    let mut profile = sample_profile("dev-pat-sod");
    profile.dev_mode.entry = EntryMethod::Approval {
        approver_group: Some("sec-ops".into()),
        require_ticket: false,
    };
    let (st, _) = send_json(
        &app,
        "PUT",
        "/api/v1/dev-mode/profiles/dev-pat-sod",
        &pat_auth,
        Some(serde_json::to_value(&profile).unwrap()),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    // 1. `owner-user` requests a session via their PAT (`dev_user().username == "alice"`).
    let (st, created) = send_json(
        &app,
        "POST",
        "/api/v1/dev-mode/request",
        &pat_auth,
        Some(json!({
            "profile_id": "dev-pat-sod",
            "device": dev_device(),
            "user": dev_user(),
            "logon_session_id": "0x950",
            "justification": "PAT requested session",
            "duration_secs": 3600
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{created}");
    let sid = created["session"]["session_id"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(
        created["session"]["requested_by_id"].as_str(),
        Some(owner_uid.as_str()),
        "PAT request must record underlying owner user ID for SoD"
    );

    // 2. `owner-user` CANNOT approve their own PAT-requested session from their interactive step-up session.
    let resp_self_app = app
        .clone()
        .oneshot(
            Request::post(format!("/api/v1/dev-mode/sessions/{sid}/approve"))
                .header(header::COOKIE, &owner_cookie)
                .header(crate::mgmt::auth::CSRF_HEADER_NAME, &owner_csrf)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(json!({ "duration_secs": 3600 }).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_self_app.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        resp_self_app
            .extensions()
            .get::<crate::problem::Problem>()
            .map(|p| p.slug),
        Some("self-approval-not-allowed")
    );

    // 3. Distinct `peer-approver` with fresh step-up succeeds on approve.
    let resp_peer_app = app
        .clone()
        .oneshot(
            Request::post(format!("/api/v1/dev-mode/sessions/{sid}/approve"))
                .header(header::COOKIE, &peer_cookie)
                .header(crate::mgmt::auth::CSRF_HEADER_NAME, &peer_csrf)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(json!({ "duration_secs": 3600 }).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_peer_app.status(), StatusCode::OK);

    // 4. `owner-user` CANNOT renew their own PAT-requested session from their interactive step-up session.
    let resp_self_ren = app
        .clone()
        .oneshot(
            Request::post(format!("/api/v1/dev-mode/sessions/{sid}/renew"))
                .header(header::COOKIE, &owner_cookie)
                .header(crate::mgmt::auth::CSRF_HEADER_NAME, &owner_csrf)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "justification": "Owner attempting self-renewal",
                        "duration_secs": 3600
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_self_ren.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        resp_self_ren
            .extensions()
            .get::<crate::problem::Problem>()
            .map(|p| p.slug),
        Some("self-approval-not-allowed")
    );

    // 5. Distinct `peer-approver` with fresh step-up succeeds on renew.
    let resp_peer_ren = app
        .clone()
        .oneshot(
            Request::post(format!("/api/v1/dev-mode/sessions/{sid}/renew"))
                .header(header::COOKIE, &peer_cookie)
                .header(crate::mgmt::auth::CSRF_HEADER_NAME, &peer_csrf)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "justification": "Peer approved renewal",
                        "duration_secs": 3600
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_peer_ren.status(), StatusCode::OK);

    // 6. Concurrent profile flip SelfService -> Approval without step-up fails closed:
    //    when route observed SelfService and did not run step-up, it passes (None, None),
    //    which renew_session_with_actor rejects with ReapprovalRequired.
    let err = state
        .dev_mode
        .renew_session_with_actor(
            &tenant,
            &sid,
            None,
            None,
            DeviceRiskLevel::Low,
            RenewalRequest {
                justification: "Skipped step-up after flip".into(),
                mfa_verified: false,
                ticket_ref: None,
                requested_duration_secs: Some(3600),
            },
            now,
        )
        .unwrap_err();
    assert_eq!(
        err,
        DevModeStoreError::Policy(DevModeError::ReapprovalRequired)
    );
}
