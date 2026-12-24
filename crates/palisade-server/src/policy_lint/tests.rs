//! Unit and HTTP integration tests for `palisade_server::policy_lint` (#191).

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::http::{Request, StatusCode, header};
use palisade_proto::events::TenantId;
use serde_json::{Value, json};
use tower::ServiceExt;

use crate::mgmt::MgmtState;
use crate::mgmt::groups::{EnforcementMode, Platform};
use crate::mgmt::policy_lifecycle::{
    OverridePermission, PolicyDocument, PolicyRule, PolicyScopeLevel,
};
use crate::token::CreateTokenRequest;

use super::*;

fn issue_token(state: &MgmtState, scopes: Vec<&str>) -> String {
    let issued = state
        .api_tokens
        .issue(
            CreateTokenRequest {
                tenant: TenantId(state.root_tenant_id),
                env: "test".to_owned(),
                scopes: scopes.into_iter().map(str::to_owned).collect(),
                description: "policy-lint-test".to_owned(),
                created_by: "tester".to_owned(),
                expires_at: None,
            },
            state.clock.now(),
        )
        .unwrap();
    format!("Bearer {}", issued.token.expose())
}

async fn send(app: &Router, req: Request<Body>) -> (StatusCode, Value) {
    let resp = app.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let bytes = to_bytes(resp.into_body(), 2 * 1024 * 1024).await.unwrap();
    let body = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, body)
}

#[tokio::test]
async fn post_lint_yaml_sarif_human_junit_and_exit_code_10() {
    let state = MgmtState::for_tests();
    let token = issue_token(&state, vec!["policy.view"]);
    let app = crate::mgmt::routes::router(state);

    let yaml = "\
schema_version: 1.0.0
policy:
  id: 01936b2e-8c4a-7000-8000-000000000001
  name: E8 Test Policy
  revision: 1
  mode: enforce
  rule_sets:
    - 01936b2e-8c4a-7000-8000-000000000002
rule_sets:
  - id: 01936b2e-8c4a-7000-8000-000000000002
    name: Apps
    kind: allowlist
    rules:
      - id: 01936b2e-8c4a-7000-8000-000000000003
        name: Filename Rule
        match:
          criterion:
            field: path.file_name
            operator: equals
            values: [bad.exe]
        action:
          type: allow
";

    // 1. JSON format with e8-ml2 profile -> exit_code 10 + PAL4001 & PAL2003.
    let (st, body) = send(
        &app,
        Request::post("/api/v1/lint")
            .header(header::AUTHORIZATION, &token)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                json!({
                    "yaml": yaml,
                    "profile": "e8-ml2",
                    "source_file": "policies/e8.yaml",
                    "show_suppressed": true
                })
                .to_string(),
            ))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(body["exit_code"], 10);
    let ids: Vec<&str> = body["diagnostics"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|d| d["id"].as_str())
        .collect();
    assert!(ids.contains(&"PAL4001"));
    assert!(ids.contains(&"PAL2003"));

    // 2. SARIF 2.1.0 format.
    let (st_s, body_s) = send(
        &app,
        Request::post("/api/v1/lint")
            .header(header::AUTHORIZATION, &token)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                json!({
                    "yaml": yaml,
                    "profile": "e8-ml2",
                    "format": "sarif"
                })
                .to_string(),
            ))
            .unwrap(),
    )
    .await;
    assert_eq!(st_s, StatusCode::OK);
    assert_eq!(body_s["sarif"]["version"], "2.1.0");

    // 3. Human and JUnit formats.
    for (fmt, key) in [("human", "formatted"), ("junit", "junit_xml")] {
        let (st_f, body_f) = send(
            &app,
            Request::post("/api/v1/lint")
                .header(header::AUTHORIZATION, &token)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "yaml": yaml,
                        "format": fmt
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await;
        assert_eq!(st_f, StatusCode::OK);
        assert!(body_f[key].as_str().unwrap().contains("PAL2003"));
    }

    // 4. Validation error when no input provided.
    let (st_err, _) = send(
        &app,
        Request::post("/api/v1/lint")
            .header(header::AUTHORIZATION, &token)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(json!({}).to_string()))
            .unwrap(),
    )
    .await;
    assert_eq!(st_err, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn stored_policy_lint_summary_override_and_e17_evidence() {
    let state = MgmtState::for_tests();
    let tenant_id = state.root_tenant_id.to_string();
    let pol_id = crate::mgmt::api::new_uuid7(1_760_000_000_000);
    let draft_id = crate::mgmt::api::new_uuid7(1_760_000_000_001);
    let rev_id = crate::mgmt::api::new_uuid7(1_760_000_000_002);

    let pol = state
        .policies
        .create_policy(
            pol_id,
            tenant_id.clone(),
            "Workstations".to_owned(),
            "Standard policy".to_owned(),
            Platform::Windows,
            PolicyScopeLevel::Group,
            None,
            OverridePermission::None,
            false,
            1,
        )
        .unwrap();

    let doc = PolicyDocument {
        mode: EnforcementMode::Enforce,
        self_approval_enabled: false,
        rules: vec![PolicyRule {
            id: "r-1".to_owned(),
            name: "Bad Writable Path".to_owned(),
            rule_type: "path".to_owned(),
            action: "allow".to_owned(),
            match_value: r"%Temp%\app.exe".to_owned(),
            enabled: true,
            owner: "sec-ops".to_owned(),
            justification: "Temp migration".to_owned(),
            ticket_ref: Some("CHG-100".to_owned()),
            review_by: Some("2026-12-31".to_owned()),
            tags: Vec::new(),
        }],
        rule_group_ids: Vec::new(),
        settings: BTreeMap::new(),
    };
    state
        .policies
        .upsert_draft(
            draft_id,
            &tenant_id,
            &pol.id,
            "alice",
            doc,
            false,
            1_760_000_000,
        )
        .unwrap();
    let rev = state
        .policies
        .publish_draft(
            rev_id,
            &tenant_id,
            &pol.id,
            "alice",
            "Initial publish".to_owned(),
            None,
            "api".to_owned(),
            1_760_000_010,
        )
        .unwrap();

    // Record published summary (as `policies_publish` does) and check E17 evidence.
    let stored = state
        .policy_lint
        .record_published_revision(&pol, &rev, 1_760_000_010);
    assert!(stored.publish_blocked);
    assert!(stored.error_ids.contains(&"PAL2001".to_owned()));
    assert_eq!(state.policy_lint.e17_lint_evidence(&tenant_id).len(), 1);

    let view_token = issue_token(&state, vec!["policy.view"]);
    let approve_token = issue_token(&state, vec!["policy.approve_change"]);
    let app = crate::mgmt::routes::router(state.clone());

    // GET /api/v1/policies/{id}/lint-summary returns stored summary.
    let (st_sum, sum_body) = send(
        &app,
        Request::get(format!("/api/v1/policies/{}/lint-summary", pol.id))
            .header(header::AUTHORIZATION, &view_token)
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(st_sum, StatusCode::OK);
    assert_eq!(sum_body["latest"]["publish_blocked"], true);
    assert_eq!(sum_body["revisions"].as_array().unwrap().len(), 1);

    // POST /api/v1/policies/{id}/lint-override requires policy.approve_change (403 with view only).
    let (st_403, _) = send(
        &app,
        Request::post(format!("/api/v1/policies/{}/lint-override", pol.id))
            .header(header::AUTHORIZATION, &view_token)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                json!({ "reason": "Approved temporary exception" }).to_string(),
            ))
            .unwrap(),
    )
    .await;
    assert_eq!(st_403, StatusCode::FORBIDDEN);

    // Blank reason rejected with 400.
    let (st_400, _) = send(
        &app,
        Request::post(format!("/api/v1/policies/{}/lint-override", pol.id))
            .header(header::AUTHORIZATION, &approve_token)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(json!({ "reason": "  " }).to_string()))
            .unwrap(),
    )
    .await;
    assert_eq!(st_400, StatusCode::BAD_REQUEST);

    // Valid override with audited reason succeeds (201) and clears publish_blocked!
    let (st_ov, ov_body) = send(
        &app,
        Request::post(format!("/api/v1/policies/{}/lint-override", pol.id))
            .header(header::AUTHORIZATION, &approve_token)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                json!({
                    "reason": "CISO signed risk acceptance CAB-2026-42",
                    "revision_no": rev.revision_no,
                    "lint_ids": ["PAL2001"]
                })
                .to_string(),
            ))
            .unwrap(),
    )
    .await;
    assert_eq!(st_ov, StatusCode::CREATED);
    assert_eq!(ov_body["policy_id"], pol.id);

    // Subsequent lint-summary shows publish_blocked=false and includes the audited override.
    let (st_sum2, sum_body2) = send(
        &app,
        Request::get(format!("/api/v1/policies/{}/lint-summary", pol.id))
            .header(header::AUTHORIZATION, &view_token)
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(st_sum2, StatusCode::OK);
    assert_eq!(sum_body2["latest"]["publish_blocked"], false);
    assert_eq!(
        sum_body2["latest"]["override_record"]["reason"],
        "CISO signed risk acceptance CAB-2026-42"
    );

    // Verify audit log captured `policy.lint_override`.
    let audit_entries = state.audit.list(&tenant_id, None, 100);
    assert!(
        audit_entries
            .iter()
            .any(|e| e.action == "policy.lint_override")
    );

    // POST /api/v1/lint against stored policy_id + revision_no.
    let (st_p, body_p) = send(
        &app,
        Request::post("/api/v1/lint")
            .header(header::AUTHORIZATION, &view_token)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                json!({
                    "policy_id": pol.id,
                    "revision_no": rev.revision_no,
                    "profile": "default",
                    "fail_on": "error"
                })
                .to_string(),
            ))
            .unwrap(),
    )
    .await;
    assert_eq!(st_p, StatusCode::OK);
    assert_eq!(body_p["exit_code"], 10);
}

#[test]
fn the_checked_rules_are_the_rules_that_computers_get() {
    let hash = "a".repeat(64);
    let kinds = [
        ("path", r"C:\Tools\*", "allow"),
        ("path", r"C:\Tools\tool.exe", "audit"),
        ("process", "tool.exe", "block"),
        ("dll", hash.as_str(), "deny"),
        ("script", r"C:\Scripts\*", "allow"),
        ("publisher", "Example Software Ltd", "allow"),
    ];
    let policy = "01936b2e-8c4a-7b3d-9f21-0a1b2c3d4e5f";
    for (rule_type, match_value, action) in kinds {
        let doc: PolicyDocument = serde_json::from_value(json!({ "rules": [{
            "id": "r1", "name": "Rule", "rule_type": rule_type,
            "action": action, "match_value": match_value,
        }] }))
        .unwrap();
        let (checked, _) = convert_managed_policy(policy, "Tools", 1, &doc);
        let meta = serde_json::from_value(json!({
            "id": policy, "tenant_id": "t", "name": "Tools", "description": "",
            "platform": "windows", "scope_level": "group", "overridable": "none",
            "require_review": false, "required_reviewers": 1, "revision": 1,
        }))
        .unwrap();
        let sent = crate::policy_sim::compile_managed_policy(&meta, 1, &doc, &[]).unwrap();
        let [checked] = checked.rule_sets[0].rules.as_slice() else {
            panic!("one rule");
        };
        let sent = &sent.document().rule_sets[0].rules[0];
        assert_eq!(checked.match_, sent.match_, "{rule_type}");
        assert_eq!(checked.object_types, sent.object_types, "{rule_type}");
        assert_eq!(checked.action, sent.action, "{rule_type}");
    }
}
