//! Unit and HTTP integration tests for `palisade_server::policy_sim` (#192).

use std::sync::Arc;
use std::sync::atomic::{AtomicI64, Ordering};

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::http::{Request, StatusCode, header};
use palisade_proto::events::{TenantId, Timestamp};
use palisade_proto::pki::Clock;
use serde_json::{Value, json};
use tower::ServiceExt;

use crate::mgmt::MgmtState;
use crate::mgmt::auth::Argon2Params;
use crate::mgmt::groups::{EnforcementMode, Platform};
use crate::mgmt::policy_lifecycle::{
    OverridePermission, PolicyDocument as ManagedPolicyDocument, PolicyRule, PolicyScopeLevel,
};
use crate::token::{CreateTokenRequest, MemoryTokenStore};

use super::*;

struct AtomicClock(AtomicI64);

impl AtomicClock {
    fn new(secs: i64) -> Self {
        Self(AtomicI64::new(secs))
    }
    fn advance(&self, delta_secs: i64) {
        self.0.fetch_add(delta_secs, Ordering::SeqCst);
    }
}

impl Clock for AtomicClock {
    fn now(&self) -> Timestamp {
        Timestamp::from_unix_micros(self.0.load(Ordering::SeqCst) * 1_000_000).unwrap()
    }
}

fn sha256_of(ch: char) -> String {
    std::iter::repeat_n(ch, 64).collect()
}

fn test_state_with_clock(clock: Arc<AtomicClock>) -> MgmtState {
    MgmtState::new(
        Argon2Params::for_tests(),
        Arc::new(MemoryTokenStore::default()),
        None,
        None,
        clock,
    )
}

fn issue_token(state: &MgmtState, scopes: Vec<&str>) -> String {
    let issued = state
        .api_tokens
        .issue(
            CreateTokenRequest {
                tenant: TenantId(state.root_tenant_id),
                env: "test".to_owned(),
                scopes: scopes.into_iter().map(str::to_owned).collect(),
                description: "policy-sim-test".to_owned(),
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
    let bytes = to_bytes(resp.into_body(), 4 * 1024 * 1024).await.unwrap();
    let body = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, body)
}

fn seed_managed_policy_with_rev_and_draft(state: &MgmtState) -> String {
    let tenant = state.root_tenant_id.to_string();
    let now = state.now_secs();
    let policy_id = state.next_id();
    state
        .policies
        .create_policy(
            policy_id,
            tenant.clone(),
            "Workstation Policy".to_owned(),
            "Baseline and candidate test policy".to_owned(),
            Platform::Windows,
            PolicyScopeLevel::Tenant,
            None,
            OverridePermission::None,
            false,
            1,
        )
        .unwrap();
    let pid = policy_id.to_string();

    // Revision 1 (baseline): allows hash('a') and publisher "Acme Software Ltd", denies hash('d').
    let doc_v1 = ManagedPolicyDocument {
        mode: EnforcementMode::Enforce,
        self_approval_enabled: false,
        rules: vec![
            PolicyRule {
                id: "rule-allow-a".to_owned(),
                name: "Allow pinned A".to_owned(),
                rule_type: "hash".to_owned(),
                action: "allow".to_owned(),
                match_value: sha256_of('a'),
                enabled: true,
                owner: "secops".to_owned(),
                justification: "Approved tool A".to_owned(),
                ticket_ref: None,
                review_by: None,
                tags: Vec::new(),
            },
            PolicyRule {
                id: "rule-allow-acme".to_owned(),
                name: "Allow Acme".to_owned(),
                rule_type: "publisher".to_owned(),
                action: "allow".to_owned(),
                match_value: "Acme Software Ltd".to_owned(),
                enabled: true,
                owner: "secops".to_owned(),
                justification: "Vendor signer".to_owned(),
                ticket_ref: None,
                review_by: None,
                tags: Vec::new(),
            },
            PolicyRule {
                id: "rule-deny-d".to_owned(),
                name: "Deny bad D".to_owned(),
                rule_type: "hash".to_owned(),
                action: "deny".to_owned(),
                match_value: sha256_of('d'),
                enabled: true,
                owner: "secops".to_owned(),
                justification: "Blocklist entry".to_owned(),
                ticket_ref: None,
                review_by: None,
                tags: Vec::new(),
            },
        ],
        rule_group_ids: Vec::new(),
        settings: BTreeMap::new(),
    };
    state
        .policies
        .upsert_draft(state.next_id(), &tenant, &pid, "alice", doc_v1, false, now)
        .unwrap();
    state
        .policies
        .publish_draft(
            state.next_id(),
            &tenant,
            &pid,
            "alice",
            "Initial publish".to_owned(),
            None,
            "api".to_owned(),
            now,
        )
        .unwrap();

    // Active draft (candidate): removes hash('a'), adds hash('b') (allows unsigned B), keeps Acme.
    let doc_draft = ManagedPolicyDocument {
        mode: EnforcementMode::Enforce,
        self_approval_enabled: false,
        rules: vec![
            PolicyRule {
                id: "rule-allow-acme".to_owned(),
                name: "Allow Acme".to_owned(),
                rule_type: "publisher".to_owned(),
                action: "allow".to_owned(),
                match_value: "Acme Software Ltd".to_owned(),
                enabled: true,
                owner: "secops".to_owned(),
                justification: "Vendor signer".to_owned(),
                ticket_ref: None,
                review_by: None,
                tags: Vec::new(),
            },
            PolicyRule {
                id: "rule-allow-b".to_owned(),
                name: "Allow unsigned B".to_owned(),
                rule_type: "hash".to_owned(),
                action: "allow".to_owned(),
                match_value: sha256_of('b'),
                enabled: true,
                owner: "secops".to_owned(),
                justification: "New helper".to_owned(),
                ticket_ref: None,
                review_by: None,
                tags: Vec::new(),
            },
        ],
        rule_group_ids: Vec::new(),
        settings: BTreeMap::new(),
    };
    state
        .policies
        .upsert_draft(
            state.next_id(),
            &tenant,
            &pid,
            "alice",
            doc_draft,
            false,
            now + 1,
        )
        .unwrap();

    pid
}

#[tokio::test]
async fn simulation_lifecycle_diff_rollout_gate_and_7_day_retention() {
    let clock = Arc::new(AtomicClock::new(1_760_000_000));
    let state = test_state_with_clock(Arc::clone(&clock));
    let pid = seed_managed_policy_with_rev_and_draft(&state);
    let tenant = state.root_tenant_id.to_string();

    // Seed tenant execution events for default TenantEvents corpus simulation.
    for ev in [
        json!({
            "event_id": "e1",
            "host": "WS-01",
            "group": "Engineering",
            "file_path": "C:\\Tools\\tool_a.exe",
            "sha256": sha256_of('a'),
            "unsigned": true
        }),
        json!({
            "event_id": "e2",
            "host": "WS-02",
            "group": "Engineering",
            "file_path": "C:\\Tools\\tool_a.exe",
            "sha256": sha256_of('a'),
            "unsigned": true
        }),
        json!({
            "event_id": "e3",
            "host": "WS-03",
            "group": "Finance",
            "file_path": "C:\\Tools\\tool_b.exe",
            "sha256": sha256_of('b'),
            "unsigned": true
        }),
    ] {
        state.ingest_event(&tenant, ev.as_object().unwrap().clone());
    }

    let app = crate::mgmt::routes::router(state.clone());
    let tok_edit = issue_token(&state, vec!["policy.edit_draft", "policy.view"]);
    let tok_view_only = issue_token(&state, vec!["policy.view"]);

    // 1. RBAC: policy.view alone cannot POST /api/v1/simulations (needs policy.edit_draft).
    let (st_forbid, body_forbid) = send(
        &app,
        Request::post("/api/v1/simulations")
            .header(header::AUTHORIZATION, &tok_view_only)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                json!({ "candidate": { "policy_id": pid } }).to_string(),
            ))
            .unwrap(),
    )
    .await;
    assert_eq!(st_forbid, StatusCode::FORBIDDEN, "{body_forbid}");

    // 2. Run baseline (rev 1) vs candidate (draft) diff against tenant events with failing rollout-gate thresholds.
    let (st_create, body_create) = send(
        &app,
        Request::post("/api/v1/simulations")
            .header(header::AUTHORIZATION, &tok_edit)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                json!({
                    "baseline": { "policy_id": pid, "revision_no": 1 },
                    "candidate": { "policy_id": pid, "use_draft": true },
                    "thresholds": {
                        "max_newly_blocked": 1,
                        "max_newly_blocked_hosts": 1,
                        "fail_on_newly_allowed_unsigned": true
                    }
                })
                .to_string(),
            ))
            .unwrap(),
    )
    .await;
    assert_eq!(st_create, StatusCode::CREATED, "{body_create}");
    let sim_id = body_create["id"].as_str().unwrap().to_owned();
    assert_eq!(body_create["status"], "completed");
    assert_eq!(body_create["progress"]["total_events"], 3);
    assert_eq!(body_create["progress"]["percent"], 100);
    assert_eq!(body_create["result"]["kind"], "diff");
    assert_eq!(body_create["result"]["newly_blocked_executions"], 2);
    assert_eq!(body_create["result"]["newly_blocked_hosts"], 2);
    assert_eq!(
        body_create["result"]["newly_allowed_unsigned_executions"],
        1
    );
    assert_eq!(body_create["rollout_gate"]["checked"], true);
    assert_eq!(body_create["rollout_gate"]["passed"], false);
    assert_eq!(body_create["rollout_gate"]["exit_code"], 14);
    assert_eq!(
        body_create["expires_at_secs"].as_i64().unwrap()
            - body_create["created_at_secs"].as_i64().unwrap(),
        SIMULATION_RETENTION_SECS
    );

    // 3. GET /api/v1/simulations/{id} succeeds within 7-day retention window.
    let (st_get, body_get) = send(
        &app,
        Request::get(format!("/api/v1/simulations/{sim_id}"))
            .header(header::AUTHORIZATION, &tok_view_only)
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(st_get, StatusCode::OK, "{body_get}");
    assert_eq!(body_get["id"], sim_id);
    assert_eq!(body_get["result"]["newly_blocked_executions"], 2);

    // 4. Advance clock past 7 days -> GET returns 404 Not Found (retention enforced).
    clock.advance(SIMULATION_RETENTION_SECS + 1);
    let (st_expired, _) = send(
        &app,
        Request::get(format!("/api/v1/simulations/{sim_id}"))
            .header(header::AUTHORIZATION, &tok_view_only)
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(st_expired, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn simulation_supports_ndjson_xml_csv_synthetic_dedup_and_canonical_policy() {
    let clock = Arc::new(AtomicClock::new(1_760_000_000));
    let state = test_state_with_clock(Arc::clone(&clock));
    let pid = seed_managed_policy_with_rev_and_draft(&state);
    let app = crate::mgmt::routes::router(state.clone());
    let tok = issue_token(&state, vec!["policy.edit_draft", "policy.view"]);

    // NDJSON with deduplicate=true
    let ndjson = format!(
        "{{\"host\":\"WS-1\",\"file_path\":\"C:\\\\a.exe\",\"sha256\":\"{}\",\"unsigned\":true}}\n\
         {{\"host\":\"WS-1\",\"file_path\":\"C:\\\\a.exe\",\"sha256\":\"{}\",\"unsigned\":true}}\n",
        sha256_of('a'),
        sha256_of('a')
    );
    let (st, body) = send(
        &app,
        Request::post("/api/v1/simulations")
            .header(header::AUTHORIZATION, &tok)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                json!({
                    "candidate": { "policy_id": pid },
                    "corpus": { "format": "ndjson", "data": ndjson },
                    "deduplicate": true
                })
                .to_string(),
            ))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{body}");
    assert_eq!(body["result"]["kind"], "single");
    assert_eq!(body["deduplication"]["original_events"], 2);
    assert_eq!(body["deduplication"]["unique_tuples"], 1);
    assert_eq!(body["result"]["summary"]["allowed"], 2);

    // CSV with missing fields -> indeterminate (never treated as allowed!)
    let (st_csv, body_csv) = send(
        &app,
        Request::post("/api/v1/simulations")
            .header(header::AUTHORIZATION, &tok)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                json!({
                    "candidate": { "policy_id": pid },
                    "corpus": {
                        "format": "csv",
                        "data": "Comp,Img\nWS-CSV,C:\\Temp\\unknown.exe\n",
                        "map": { "host": "Comp", "file_path": "Img" }
                    }
                })
                .to_string(),
            ))
            .unwrap(),
    )
    .await;
    assert_eq!(st_csv, StatusCode::CREATED, "{body_csv}");
    assert_eq!(body_csv["result"]["summary"]["indeterminate"], 1);
    assert_eq!(body_csv["result"]["summary"]["allowed"], 0);

    // Synthetic inventory corpus
    let (st_syn, body_syn) = send(
        &app,
        Request::post("/api/v1/simulations")
            .header(header::AUTHORIZATION, &tok)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                json!({
                    "candidate": { "policy_id": pid },
                    "corpus": {
                        "format": "synthetic_inventory",
                        "hosts": [{ "hostname": "WS-1" }, { "hostname": "WS-2" }],
                        "files": [{ "path": "C:\\Tools\\a.exe", "sha256": sha256_of('a'), "unsigned": true }]
                    }
                })
                .to_string(),
            ))
            .unwrap(),
    )
    .await;
    assert_eq!(st_syn, StatusCode::CREATED, "{body_syn}");
    assert_eq!(body_syn["result"]["summary"]["allowed"], 2);

    // Inline canonical policy YAML
    let canonical_yaml = "schema_version: 1.0.0\npolicy:\n  id: 01936b2e-8c4a-7b3d-9f21-0a1b2c3d4e5f\n  name: Inline\n  revision: 1\n  mode: enforce\n";
    let (st_can, body_can) = send(
        &app,
        Request::post("/api/v1/simulations")
            .header(header::AUTHORIZATION, &tok)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                json!({
                    "candidate": { "canonical_policy": canonical_yaml },
                    "corpus": {
                        "format": "code_integrity_xml",
                        "data": "<Event><System><EventID>3077</EventID><Computer>WS-1</Computer></System><EventData><Data Name=\"File Name\">C:\\Temp\\x.exe</Data></EventData></Event>"
                    }
                })
                .to_string(),
            ))
            .unwrap(),
    )
    .await;
    assert_eq!(st_can, StatusCode::CREATED, "{body_can}");
    assert_eq!(body_can["result"]["summary"]["blocked"], 1);
}

#[tokio::test]
async fn synchronous_policy_test_action_returns_decision_and_full_trace() {
    let clock = Arc::new(AtomicClock::new(1_760_000_000));
    let state = test_state_with_clock(Arc::clone(&clock));
    let pid = seed_managed_policy_with_rev_and_draft(&state);
    let app = crate::mgmt::routes::router(state.clone());
    let tok_view = issue_token(&state, vec!["policy.view"]);

    // 1. Active revision allows hash('a') with full trace & deciding_rule.
    let (st_allow, body_allow) = send(
        &app,
        Request::post(format!("/api/v1/policies/{pid}/actions/test"))
            .header(header::AUTHORIZATION, &tok_view)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                json!({
                    "given": {
                        "event_type": "executable",
                        "file": {
                            "from": "tool_a.json"
                        }
                    },
                    "fixtures": {
                        "tool_a.json": {
                            "path": "C:\\Tools\\tool_a.exe",
                            "sha256": sha256_of('a'),
                            "signature": { "signed": false }
                        }
                    }
                })
                .to_string(),
            ))
            .unwrap(),
    )
    .await;
    assert_eq!(st_allow, StatusCode::OK, "{body_allow}");
    assert_eq!(body_allow["verdict"], "allowed");
    assert_eq!(body_allow["reason_code"], "explicit_allow");
    assert!(body_allow["deciding_rule"]["rule_id"].is_string());
    assert!(body_allow["trace"]["stages"].is_array());
    assert!(
        body_allow["explanation"]
            .as_str()
            .is_some_and(|s| !s.is_empty())
    );

    // 2. Active draft blocks hash('a') (removed in draft) -> implicit_deny_unknown.
    let (st_draft, body_draft) = send(
        &app,
        Request::post(format!("/api/v1/policies/{pid}/actions/test"))
            .header(header::AUTHORIZATION, &tok_view)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                json!({
                    "use_draft": true,
                    "given": {
                        "file": {
                            "path": "C:\\Tools\\tool_a.exe",
                            "sha256": sha256_of('a'),
                            "unsigned": true
                        }
                    }
                })
                .to_string(),
            ))
            .unwrap(),
    )
    .await;
    assert_eq!(st_draft, StatusCode::OK, "{body_draft}");
    assert_eq!(body_draft["source"], "draft");
    assert_eq!(body_draft["verdict"], "blocked");
    assert_eq!(body_draft["reason_code"], "implicit_deny_unknown");

    // 3. Mode override to audit relaxes block to allowed_audit.
    let (st_audit, body_audit) = send(
        &app,
        Request::post(format!("/api/v1/policies/{pid}/actions/test"))
            .header(header::AUTHORIZATION, &tok_view)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                json!({
                    "use_draft": true,
                    "given": {
                        "mode_override": "audit",
                        "file": {
                            "path": "C:\\Tools\\tool_a.exe",
                            "sha256": sha256_of('a'),
                            "unsigned": true
                        }
                    }
                })
                .to_string(),
            ))
            .unwrap(),
    )
    .await;
    assert_eq!(st_audit, StatusCode::OK, "{body_audit}");
    assert_eq!(body_audit["verdict"], "allowed_audit");

    // 4. Unknown policy -> 404 Not Found.
    let (st_404, _) = send(
        &app,
        Request::post("/api/v1/policies/00000000-0000-7000-8000-000000000099/actions/test")
            .header(header::AUTHORIZATION, &tok_view)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(json!({ "given": {} }).to_string()))
            .unwrap(),
    )
    .await;
    assert_eq!(st_404, StatusCode::NOT_FOUND);
}
