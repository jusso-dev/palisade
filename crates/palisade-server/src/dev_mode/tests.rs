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

fn issue_auth_header(state: &MgmtState, scopes: Vec<&str>) -> String {
    let issued = state
        .api_tokens
        .issue(
            CreateTokenRequest {
                tenant: TenantId(state.root_tenant_id),
                env: "test".to_owned(),
                scopes: scopes.into_iter().map(str::to_owned).collect(),
                description: "dev-mode test".to_owned(),
                created_by: "tester".to_owned(),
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
    let auth = issue_auth_header(
        &state,
        vec![
            "policy.view",
            "elevation.view",
            "elevation.approve",
            "elevation.manage_policy",
        ],
    );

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

    let (st, approved) = send_json(
        &app,
        "POST",
        &format!("/api/v1/dev-mode/sessions/{session_id}/approve"),
        &auth,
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

    // Renew with fresh justification.
    let (st, renewed) = send_json(
        &app,
        "POST",
        &format!("/api/v1/dev-mode/sessions/{session_id}/renew"),
        &auth,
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
