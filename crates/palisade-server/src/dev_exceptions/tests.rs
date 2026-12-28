//! Unit and HTTP integration tests for `palisade_server::dev_exceptions` (#172).

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::http::{Request, StatusCode, header};
use palisade_policy::devrisk::{
    DevExceptionCategory, DevExceptionStatus, DeveloperMechanism, DeviceE8Outcome, ExceptionScope,
    ExpiryAction, LinkedObject, LinkedObjectKind, MAX_REVIEW_WINDOW_SECS, RiskScore, SECS_PER_DAY,
    auto_create_draft,
};
use palisade_proto::events::TenantId;
use serde_json::{Value, json};
use tower::ServiceExt;

use crate::mgmt::MgmtState;
use crate::token::CreateTokenRequest;

use super::*;

const TENANT: &str = "tenant-dev";
const BASE_TS: i64 = 1_760_000_000;

fn scope_for(device: &str, group: &str, user: &str) -> ExceptionScope {
    ExceptionScope {
        devices: vec![device.to_owned()],
        device_groups: vec![group.to_owned()],
        users: vec![user.to_owned()],
        user_groups: vec!["developers".to_owned()],
    }
}

fn issue_token_as(state: &MgmtState, created_by: &str, scopes: Vec<&str>) -> String {
    let issued = state
        .api_tokens
        .issue(
            CreateTokenRequest {
                tenant: TenantId(state.root_tenant_id),
                env: "test".to_owned(),
                scopes: scopes.into_iter().map(str::to_owned).collect(),
                description: "dev-exc-test".to_owned(),
                created_by: created_by.to_owned(),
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

#[test]
fn store_approval_pre_expiry_alerts_and_expiry_sweep() {
    let store = DevExceptionStore::default();

    // Auto-create a dev folder exception and a blocklist conflict exception.
    let df = store
        .auto_create_draft(
            TENANT,
            DeveloperMechanism::DevFolder,
            "exc-df-1",
            "Cargo build folder",
            "alice",
            scope_for("dev-01", "eng", "alice"),
            vec![LinkedObject {
                kind: LinkedObjectKind::DevFolder,
                id: "rule-df-1".to_owned(),
            }],
            BASE_TS,
        )
        .unwrap();
    assert_eq!(df.status, DevExceptionStatus::Draft);
    assert_eq!(df.expiry_action, ExpiryAction::Audit);

    let bl = store
        .auto_create_draft(
            TENANT,
            DeveloperMechanism::BlocklistConflict,
            "exc-bl-1",
            "Build engine conflict",
            "bob",
            scope_for("dev-02", "eng", "bob"),
            vec![LinkedObject {
                kind: LinkedObjectKind::BlocklistEntry,
                id: "rule-bl-1".to_owned(),
            }],
            BASE_TS,
        )
        .unwrap();
    assert_eq!(bl.expiry_action, ExpiryAction::Disable);

    // Approve both for 40 days.
    let review_by = BASE_TS + 40 * SECS_PER_DAY;
    store.submit_exception(TENANT, "exc-df-1").unwrap();
    store
        .approve_exception(
            TENANT,
            "exc-df-1",
            "sec-lead",
            "Security Architect",
            "CISO",
            BASE_TS,
            review_by,
        )
        .unwrap();
    store
        .approve_exception(
            TENANT,
            "exc-bl-1",
            "sec-lead",
            "Security Architect",
            "CISO",
            BASE_TS,
            review_by,
        )
        .unwrap();

    // At T+5 days (35 days remaining): no pre-expiry alerts yet.
    let s0 = store.run_expiry_sweep(TENANT, BASE_TS + 5 * SECS_PER_DAY);
    assert!(s0.pre_expiry_alerts.is_empty());
    assert!(s0.expired_exception_ids.is_empty());

    // At T+10 days (30 days remaining): 30-day alert emitted once per exception.
    let s30 = store.run_expiry_sweep(TENANT, BASE_TS + 10 * SECS_PER_DAY);
    assert_eq!(s30.pre_expiry_alerts.len(), 2);
    assert!(s30.pre_expiry_alerts.iter().all(|a| matches!(
        a.kind,
        ExpiryAlertKind::PreExpiry {
            threshold_days: 30,
            days_remaining: 30
        }
    )));

    // Re-running at T+11 days (29 days remaining) does not duplicate 30-day alerts.
    let s29 = store.run_expiry_sweep(TENANT, BASE_TS + 11 * SECS_PER_DAY);
    assert!(s29.pre_expiry_alerts.is_empty());

    // At T+33 days (7 days remaining): 7-day alerts fire.
    let s7 = store.run_expiry_sweep(TENANT, BASE_TS + 33 * SECS_PER_DAY);
    assert_eq!(s7.pre_expiry_alerts.len(), 2);

    // At T+39 days (1 day remaining): 1-day alerts fire.
    let s1 = store.run_expiry_sweep(TENANT, BASE_TS + 39 * SECS_PER_DAY);
    assert_eq!(s1.pre_expiry_alerts.len(), 2);

    // At T+40 days (expired): both transition to Expired with category-specific actions!
    let s_exp = store.run_expiry_sweep(TENANT, review_by);
    assert_eq!(s_exp.expired_exception_ids.len(), 2);
    assert_eq!(s_exp.expiry_events.len(), 2);

    let df_ev = s_exp
        .expiry_events
        .iter()
        .find(|e| e.exception_id == "exc-df-1")
        .unwrap();
    assert_eq!(df_ev.action_taken, ExpiryAction::Audit);

    let bl_ev = s_exp
        .expiry_events
        .iter()
        .find(|e| e.exception_id == "exc-bl-1")
        .unwrap();
    assert_eq!(bl_ev.action_taken, ExpiryAction::Disable);

    assert_eq!(
        store.get_exception(TENANT, "exc-df-1").unwrap().status,
        DevExceptionStatus::Expired
    );
    assert_eq!(
        store.get_exception(TENANT, "exc-bl-1").unwrap().status,
        DevExceptionStatus::Expired
    );
    // 6 pre-expiry alerts + 2 expiry alerts = 8 total.
    assert_eq!(store.list_alerts(TENANT).len(), 8);
}

#[test]
fn unused_exception_scan_flags_zero_hit_exceptions_after_60_days() {
    let store = DevExceptionStore::default();
    let review_by = BASE_TS + 300 * SECS_PER_DAY;

    for id in ["exc-used", "exc-unused"] {
        store
            .auto_create_draft(
                TENANT,
                DeveloperMechanism::ToolchainChainedTrust,
                id,
                format!("Toolchain {id}"),
                "dev-lead",
                scope_for("dev-01", "eng", "alice"),
                vec![],
                BASE_TS,
            )
            .unwrap();
        store
            .approve_exception(TENANT, id, "sec", "Lead", "CISO", BASE_TS, review_by)
            .unwrap();
    }

    // Record a hit on exc-used at day 50; leave exc-unused with zero hits.
    store.record_usage_hit(
        TENANT,
        ExceptionUsageHit {
            exception_id: "exc-used".to_owned(),
            device_id: "dev-01".to_owned(),
            user_id: "alice".to_owned(),
            file_path: "C:\\dev\\proj\\target\\app.exe".to_owned(),
            occurred_at: BASE_TS + 50 * SECS_PER_DAY,
        },
    );

    // At day 30, neither is old enough to be flagged under 60-day scan.
    let early = store.scan_unused(TENANT, DEFAULT_UNUSED_DAYS, BASE_TS + 30 * SECS_PER_DAY);
    assert!(early.flagged_for_retirement.is_empty());

    // At day 65, exc-unused is flagged for retirement; exc-used is not.
    let scan = store.scan_unused(TENANT, DEFAULT_UNUSED_DAYS, BASE_TS + 65 * SECS_PER_DAY);
    assert_eq!(scan.total_active, 2);
    assert_eq!(scan.flagged_for_retirement.len(), 1);
    assert_eq!(scan.flagged_for_retirement[0].exception_id, "exc-unused");
    assert_eq!(scan.flagged_for_retirement[0].recommended_action, "retire");
}

#[test]
fn ism_1582_review_campaign_workflow_attest_renew_retire() {
    let service = DevExceptionService::default();
    let review_by = BASE_TS + 200 * SECS_PER_DAY;

    for (id, mech) in [
        ("exc-attest", DeveloperMechanism::DevFolder),
        ("exc-renew", DeveloperMechanism::AiTooling),
        ("exc-retire", DeveloperMechanism::IgnoreContainerIo),
    ] {
        service
            .store
            .auto_create_draft(
                TENANT,
                mech,
                id,
                format!("Title {id}"),
                "alice",
                scope_for("dev-01", "eng", "alice"),
                vec![],
                BASE_TS,
            )
            .unwrap();
        service
            .store
            .approve_exception(TENANT, id, "sec", "Lead", "CISO", BASE_TS, review_by)
            .unwrap();
    }

    let campaign_time = BASE_TS + 100 * SECS_PER_DAY;
    // Record 90-day usage on exc-attest across 2 users and 2 devices.
    service.store.record_usage_hit(
        TENANT,
        ExceptionUsageHit {
            exception_id: "exc-attest".to_owned(),
            device_id: "dev-01".to_owned(),
            user_id: "alice".to_owned(),
            file_path: "C:\\dev\\a.exe".to_owned(),
            occurred_at: campaign_time - 5 * SECS_PER_DAY,
        },
    );
    service.store.record_usage_hit(
        TENANT,
        ExceptionUsageHit {
            exception_id: "exc-attest".to_owned(),
            device_id: "dev-02".to_owned(),
            user_id: "bob".to_owned(),
            file_path: "C:\\dev\\b.exe".to_owned(),
            occurred_at: campaign_time - 2 * SECS_PER_DAY,
        },
    );

    let campaign = service
        .campaigns
        .create_campaign(
            TENANT,
            "camp-2026".to_owned(),
            "Annual ISM-1582 Dev Exception Review".to_owned(),
            "auditor".to_owned(),
            campaign_time,
            campaign_time + 30 * SECS_PER_DAY,
            DEFAULT_USAGE_WINDOW_DAYS,
            &service.store,
        )
        .unwrap();

    assert_eq!(campaign.ism_control, "ISM-1582");
    assert_eq!(campaign.status, CampaignStatus::Open);
    assert_eq!(campaign.items.len(), 3);

    let attested_item = campaign
        .items
        .iter()
        .find(|i| i.exception_id == "exc-attest")
        .unwrap();
    assert_eq!(attested_item.hits_in_window, 2);
    assert_eq!(attested_item.distinct_users, 2);
    assert_eq!(attested_item.distinct_devices, 2);
    assert!(!attested_item.flagged_unused);

    let unused_item = campaign
        .items
        .iter()
        .find(|i| i.exception_id == "exc-retire")
        .unwrap();
    assert_eq!(unused_item.hits_in_window, 0);
    assert!(unused_item.flagged_unused);

    // 1. Attest exc-attest.
    let c1 = service
        .campaigns
        .record_decision(
            TENANT,
            "camp-2026",
            "ciso",
            campaign_time + 10,
            CampaignDecisionInput {
                exception_id: "exc-attest".to_owned(),
                action: ReviewDecisionAction::Attest,
                notes: "Still required for active Rust services".to_owned(),
                next_review_by: None,
                approver_role: None,
                residual_risk_accepted_by: None,
            },
            &service.store,
        )
        .unwrap();
    assert_eq!(c1.status, CampaignStatus::Open);

    // 2. Renew exc-renew for another 180 days.
    let renewed_deadline = campaign_time + 180 * SECS_PER_DAY;
    let c2 = service
        .campaigns
        .record_decision(
            TENANT,
            "camp-2026",
            "ciso",
            campaign_time + 20,
            CampaignDecisionInput {
                exception_id: "exc-renew".to_owned(),
                action: ReviewDecisionAction::Renew,
                notes: "Renewed with command policy".to_owned(),
                next_review_by: Some(renewed_deadline),
                approver_role: Some("CISO".to_owned()),
                residual_risk_accepted_by: Some("CISO".to_owned()),
            },
            &service.store,
        )
        .unwrap();
    assert_eq!(c2.status, CampaignStatus::Open);
    assert_eq!(
        service
            .store
            .get_exception(TENANT, "exc-renew")
            .unwrap()
            .review_by,
        renewed_deadline
    );

    // 3. Retire exc-retire -> completes the campaign!
    let c3 = service
        .campaigns
        .record_decision(
            TENANT,
            "camp-2026",
            "ciso",
            campaign_time + 30,
            CampaignDecisionInput {
                exception_id: "exc-retire".to_owned(),
                action: ReviewDecisionAction::Retire,
                notes: "Unused for >60 days; retiring".to_owned(),
                next_review_by: None,
                approver_role: None,
                residual_risk_accepted_by: None,
            },
            &service.store,
        )
        .unwrap();
    assert_eq!(c3.status, CampaignStatus::Completed);
    assert!(c3.completed_at.is_some());
    assert_eq!(
        service
            .store
            .get_exception(TENANT, "exc-retire")
            .unwrap()
            .status,
        DevExceptionStatus::Retired
    );
}

#[test]
fn e17_developer_workstations_evidence_fixture_counts_and_outcomes() {
    let as_of = BASE_TS + 100 * SECS_PER_DAY;

    let mut exc_df = auto_create_draft(
        DeveloperMechanism::DevFolder,
        "exc-df",
        "Dev folder",
        "alice",
        scope_for("dev-01", "eng-core", "alice"),
        vec![],
        BASE_TS,
    );
    exc_df
        .approve("sec", "Lead", "CISO", BASE_TS, as_of + 100 * SECS_PER_DAY)
        .unwrap();

    let mut exc_bl = auto_create_draft(
        DeveloperMechanism::BlocklistConflict,
        "exc-bl",
        "Build engine ISM-1544 deviation",
        "bob",
        scope_for("dev-02", "eng-build", "bob"),
        vec![],
        BASE_TS,
    );
    exc_bl
        .approve("sec", "Lead", "CISO", BASE_TS, as_of + 100 * SECS_PER_DAY)
        .unwrap();

    let mut exc_exp = auto_create_draft(
        DeveloperMechanism::TestSigning,
        "exc-exp",
        "Expired driver test signing",
        "carol",
        scope_for("dev-03", "driver-dev", "carol"),
        vec![],
        BASE_TS,
    );
    exc_exp
        .approve("sec", "Lead", "CISO", BASE_TS, BASE_TS + 30 * SECS_PER_DAY)
        .unwrap();

    let input = DevEvidenceInput {
        tenant_id: TENANT.to_owned(),
        period_from: BASE_TS,
        period_to: as_of,
        as_of,
        dev_devices: vec![
            DevDeviceSnapshot {
                device_id: "dev-01".to_owned(),
                hostname: "wks-dev-01".to_owned(),
                device_groups: vec!["eng-core".to_owned()],
                base_enforcing: true,
                assigned_users: vec!["alice".to_owned()],
            },
            DevDeviceSnapshot {
                device_id: "dev-02".to_owned(),
                hostname: "wks-dev-02".to_owned(),
                device_groups: vec!["eng-build".to_owned()],
                base_enforcing: true,
                assigned_users: vec!["bob".to_owned()],
            },
            DevDeviceSnapshot {
                device_id: "dev-03".to_owned(),
                hostname: "wks-dev-03".to_owned(),
                device_groups: vec!["driver-dev".to_owned()],
                base_enforcing: true,
                assigned_users: vec!["carol".to_owned()],
            },
            DevDeviceSnapshot {
                device_id: "dev-04".to_owned(),
                hostname: "wks-dev-04".to_owned(),
                device_groups: vec!["eng-clean".to_owned()],
                base_enforcing: true,
                assigned_users: vec!["dave".to_owned()],
            },
        ],
        exceptions: vec![exc_df, exc_bl, exc_exp],
        dev_mode_sessions: vec![
            DevModeSessionRecord {
                session_id: "sess-1".to_owned(),
                device_id: "dev-01".to_owned(),
                user_id: "alice".to_owned(),
                started_at: BASE_TS + 10 * SECS_PER_DAY,
                ended_at: BASE_TS + 10 * SECS_PER_DAY + 3600,
                duration_secs: 3600,
            },
            DevModeSessionRecord {
                session_id: "sess-2".to_owned(),
                device_id: "dev-02".to_owned(),
                user_id: "bob".to_owned(),
                started_at: BASE_TS + 20 * SECS_PER_DAY,
                ended_at: BASE_TS + 20 * SECS_PER_DAY + 7200,
                duration_secs: 7200,
            },
        ],
        allow_events: vec![
            ExceptionUsageHit {
                exception_id: "exc-df".to_owned(),
                device_id: "dev-01".to_owned(),
                user_id: "alice".to_owned(),
                file_path: "C:\\dev\\target\\svc.exe".to_owned(),
                occurred_at: BASE_TS + 50 * SECS_PER_DAY,
            },
            ExceptionUsageHit {
                exception_id: "exc-bl".to_owned(),
                device_id: "dev-02".to_owned(),
                user_id: "bob".to_owned(),
                file_path: "C:\\tools\\build-engine.exe".to_owned(),
                occurred_at: BASE_TS + 60 * SECS_PER_DAY,
            },
        ],
        unmanaged_environments: vec![UnmanagedEnvironmentRecord {
            device_id: "dev-01".to_owned(),
            kind: "linux_subsystem".to_owned(),
            name: "dev-ubuntu".to_owned(),
            observed_at: BASE_TS + 40 * SECS_PER_DAY,
            notes: "Host interop disabled".to_owned(),
        }],
        internal_products: vec![
            InternalProductTrustRecord {
                product_id: "prod-1".to_owned(),
                name: "API Service".to_owned(),
                trust_method: InternalProductTrustMethod::Publisher,
            },
            InternalProductTrustRecord {
                product_id: "prod-2".to_owned(),
                name: "CLI Helper".to_owned(),
                trust_method: InternalProductTrustMethod::Publisher,
            },
            InternalProductTrustRecord {
                product_id: "prod-3".to_owned(),
                name: "Legacy Tool".to_owned(),
                trust_method: InternalProductTrustMethod::Hash,
            },
            InternalProductTrustRecord {
                product_id: "prod-4".to_owned(),
                name: "Local Runner".to_owned(),
                trust_method: InternalProductTrustMethod::Path,
            },
        ],
        max_allow_samples: 10,
    };

    let ev = generate_developer_workstations_evidence(&input);
    assert_eq!(ev.schema, DEV_EVIDENCE_SCHEMA);
    assert_eq!(ev.dev_profile_device_count, 4);
    assert_eq!(ev.dev_profile_user_count, 4);

    assert_eq!(ev.active_exceptions_by_category.len(), 2);
    assert_eq!(ev.active_exceptions_by_category["dev_folder"].count, 1);
    assert_eq!(
        ev.active_exceptions_by_category["blocklist_conflict"].count,
        1
    );
    assert_eq!(ev.expired_or_overdue_reviews.len(), 1);
    assert_eq!(ev.expired_or_overdue_reviews[0].id, "exc-exp");
    assert_eq!(ev.expired_or_overdue_reviews[0].days_overdue, 70);

    assert_eq!(ev.dev_mode_sessions.count, 2);
    assert_eq!(ev.dev_mode_sessions.average_duration_secs, 5400);
    assert_eq!(ev.dev_allow_events.total_count, 2);
    assert_eq!(ev.dev_allow_events.samples.len(), 2);

    assert_eq!(ev.blocklist_conflicts.len(), 1);
    assert_eq!(
        ev.blocklist_conflicts[0].ism_1544_outcome,
        DeviceE8Outcome::AlternateControl
    );

    assert_eq!(ev.unmanaged_environments.len(), 1);
    assert_eq!(ev.signing_pipeline_coverage.total_internal_products, 4);
    assert_eq!(ev.signing_pipeline_coverage.trusted_by_publisher, 2);
    assert_eq!(ev.signing_pipeline_coverage.trusted_by_hash, 1);
    assert_eq!(ev.signing_pipeline_coverage.trusted_by_path, 1);
    assert!((ev.signing_pipeline_coverage.publisher_coverage_pct - 50.0).abs() < f64::EPSILON);

    // Per-device outcomes:
    let by_dev: std::collections::BTreeMap<_, _> = ev
        .device_outcomes
        .iter()
        .map(|d| (d.device_id.as_str(), d.overall_outcome))
        .collect();
    assert_eq!(
        by_dev["dev-01"],
        DeviceE8Outcome::EffectiveWithDocumentedExceptions
    );
    assert_eq!(by_dev["dev-02"], DeviceE8Outcome::AlternateControl);
    assert_eq!(by_dev["dev-03"], DeviceE8Outcome::Ineffective);
    assert_eq!(by_dev["dev-04"], DeviceE8Outcome::Effective);
    assert_eq!(ev.outcome_counts.effective, 1);
    assert_eq!(ev.outcome_counts.effective_with_documented_exceptions, 1);
    assert_eq!(ev.outcome_counts.alternate_control, 1);
    assert_eq!(ev.outcome_counts.ineffective, 1);
    assert_eq!(ev.section_outcome, DeviceE8Outcome::Ineffective);
}

#[tokio::test]
async fn http_routes_end_to_end_lifecycle_campaigns_and_e17_evidence() {
    let state = MgmtState::for_tests();
    let scopes = vec![
        "policy.view",
        "policy.edit_draft",
        "policy.approve_change",
        "risk.accept",
        "compliance.view",
        "audit.view",
    ];
    let token = issue_token_as(&state, "author-1", scopes.clone());
    let approver_token = issue_token_as(&state, "sec-approver-2", scopes);
    let app = crate::mgmt::routes::router(state.clone());

    // 1. Fetch machine-readable risk table.
    let (st, body) = send(
        &app,
        Request::get("/api/v1/dev-exceptions/risk-table")
            .header(header::AUTHORIZATION, &token)
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(
        body["entries"].as_array().unwrap().len(),
        DevExceptionCategory::ALL.len()
    );

    // 2. Auto-create draft via POST.
    let create_payload = json!({
        "title": "Local Rust dev folder",
        "mechanism": "dev_folder",
        "scope": {
            "devices": ["dev-wks-100"],
            "device_groups": ["eng"],
            "users": ["alice"],
            "user_groups": []
        },
        "linked_objects": [
            { "kind": "dev_folder", "id": "df-rule-100" }
        ]
    });
    let (st, created) = send(
        &app,
        Request::post("/api/v1/dev-exceptions")
            .header(header::AUTHORIZATION, &token)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(create_payload.to_string()))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "body: {created}");
    let exc_id = created["id"].as_str().unwrap().to_owned();
    assert_eq!(created["status"], "draft");
    assert_eq!(created["category"], "dev_folder");

    // 3. Patch justification and submit.
    let (st, patched) = send(
        &app,
        Request::patch(format!("/api/v1/dev-exceptions/{exc_id}"))
            .header(header::AUTHORIZATION, &token)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                json!({
                    "justification": "Needed for local compilation with provenance guard",
                    "risk_after": { "likelihood": 2, "impact": 2 }
                })
                .to_string(),
            ))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "body: {patched}");
    assert_eq!(
        patched["risk_after"],
        serde_json::to_value(RiskScore::new(2, 2).unwrap()).unwrap()
    );

    let (st, submitted) = send(
        &app,
        Request::post(format!("/api/v1/dev-exceptions/{exc_id}/submit"))
            .header(header::AUTHORIZATION, &token)
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(submitted["status"], "pending_approval");

    // 4. Approve exception with review_by <= 365 days.
    let now = state.now_secs();
    let review_by = now + 180 * SECS_PER_DAY;
    // Creator cannot self-approve (403).
    let (st_self, _) = send(
        &app,
        Request::post(format!("/api/v1/dev-exceptions/{exc_id}/approve"))
            .header(header::AUTHORIZATION, &token)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                json!({
                    "review_by": review_by
                })
                .to_string(),
            ))
            .unwrap(),
    )
    .await;
    assert_eq!(st_self, StatusCode::FORBIDDEN);

    let (st, approved) = send(
        &app,
        Request::post(format!("/api/v1/dev-exceptions/{exc_id}/approve"))
            .header(header::AUTHORIZATION, &approver_token)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                json!({
                    "approver_role": "Security Architect",
                    "residual_risk_accepted_by": "CISO",
                    "review_by": review_by
                })
                .to_string(),
            ))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "body: {approved}");
    assert_eq!(approved["status"], "active");

    // 5. Reject >365 day review_by on another draft.
    let (st, bad_draft) = send(
        &app,
        Request::post("/api/v1/dev-exceptions")
            .header(header::AUTHORIZATION, &token)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                json!({
                    "title": "Blocklist tool",
                    "mechanism": "blocklist_conflict",
                    "scope": { "devices": ["dev-wks-100"] }
                })
                .to_string(),
            ))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let bad_id = bad_draft["id"].as_str().unwrap();
    let (st, err_body) = send(
        &app,
        Request::post(format!("/api/v1/dev-exceptions/{bad_id}/approve"))
            .header(header::AUTHORIZATION, &approver_token)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                json!({
                    "approver_role": "Security Architect",
                    "residual_risk_accepted_by": "CISO",
                    "review_by": now + MAX_REVIEW_WINDOW_SECS + 100
                })
                .to_string(),
            ))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "body: {err_body}");

    // 6. Create ISM-1582 review campaign and attest item.
    let (st, camp) = send(
        &app,
        Request::post("/api/v1/dev-exceptions/campaigns")
            .header(header::AUTHORIZATION, &token)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                json!({ "title": "2026 Annual Review" }).to_string(),
            ))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "body: {camp}");
    let camp_id = camp["id"].as_str().unwrap();
    assert_eq!(camp["items"].as_array().unwrap().len(), 1);

    let (st, decided) = send(
        &app,
        Request::post(format!("/api/v1/dev-exceptions/campaigns/{camp_id}/decide"))
            .header(header::AUTHORIZATION, &token)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                json!({
                    "exception_id": exc_id,
                    "action": "attest",
                    "notes": "Verified compensating controls"
                })
                .to_string(),
            ))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "body: {decided}");
    assert_eq!(decided["status"], "completed");

    // 7. Expiry sweep (always evaluated at server clock — add a near-expiry
    //    draft approved for 15 days so the 30-day pre-expiry alert fires at
    //    server time without expiring `exc_id`), alerts, unused scan, and E17 evidence.
    let (st, near_draft) = send(
        &app,
        Request::post("/api/v1/dev-exceptions")
            .header(header::AUTHORIZATION, &token)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                json!({
                    "title": "Short-lived test signing exception",
                    "mechanism": "test_signing",
                    "scope": { "devices": ["dev-wks-101"] }
                })
                .to_string(),
            ))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let near_id = near_draft["id"].as_str().unwrap();
    let (st, _) = send(
        &app,
        Request::post(format!("/api/v1/dev-exceptions/{near_id}/approve"))
            .header(header::AUTHORIZATION, &approver_token)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                json!({ "review_by": now + 15 * SECS_PER_DAY }).to_string(),
            ))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    let (st, sweep) = send(
        &app,
        Request::post("/api/v1/dev-exceptions/expiry-sweep")
            .header(header::AUTHORIZATION, &approver_token)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(json!({}).to_string()))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "body: {sweep}");
    assert!(!sweep["pre_expiry_alerts"].as_array().unwrap().is_empty());

    let (st, alerts) = send(
        &app,
        Request::get("/api/v1/dev-exceptions/alerts")
            .header(header::AUTHORIZATION, &token)
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(!alerts["alerts"].as_array().unwrap().is_empty());

    let (st, unused) = send(
        &app,
        Request::post("/api/v1/dev-exceptions/unused-scan")
            .header(header::AUTHORIZATION, &token)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                json!({ "as_of": now + 65 * SECS_PER_DAY }).to_string(),
            ))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "body: {unused}");
    assert_eq!(
        unused["flagged_for_retirement"].as_array().unwrap().len(),
        1
    );

    let (st, e17) = send(
        &app,
        Request::get("/api/v1/dev-exceptions/evidence/e17")
            .header(header::AUTHORIZATION, &token)
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "body: {e17}");
    assert_eq!(e17["schema"], DEV_EVIDENCE_SCHEMA);
    assert_eq!(
        e17["active_exceptions_by_category"]["dev_folder"]["count"],
        1
    );

    // 8. Retire exception.
    let (st, retired) = send(
        &app,
        Request::post(format!("/api/v1/dev-exceptions/{exc_id}/retire"))
            .header(header::AUTHORIZATION, &token)
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(retired["status"], "retired");
}

#[tokio::test]
async fn http_security_guards_future_sweep_risk_accept_rbac_role_and_sod() {
    use crate::mgmt::rbac::{BindingSource, RoleBinding, RoleScope, ScopeKind};

    let state = MgmtState::for_tests();
    let tenant = state.root_tenant_id.to_string();
    let app = crate::mgmt::routes::router(state.clone());

    let author_tok = issue_token_as(
        &state,
        "author-alice",
        vec![
            "policy.view",
            "policy.edit_draft",
            "policy.approve_change",
            "risk.accept",
        ],
    );
    let no_risk_tok = issue_token_as(
        &state,
        "approver-no-risk",
        vec!["policy.view", "policy.approve_change"],
    );

    // Create draft while attempting to spoof `owner` to evade SoD.
    let (st_c, created) = send(
        &app,
        Request::post("/api/v1/dev-exceptions")
            .header(header::AUTHORIZATION, &author_tok)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                json!({
                    "title": "Spoofed owner draft",
                    "mechanism": "dev_folder",
                    "owner": "totally-different-person",
                    "scope": { "devices": ["dev-1"] }
                })
                .to_string(),
            ))
            .unwrap(),
    )
    .await;
    assert_eq!(st_c, StatusCode::CREATED, "{created}");
    let exc_id = created["id"].as_str().unwrap().to_owned();
    let now = state.now_secs();
    let review_by = now + 90 * SECS_PER_DAY;

    // 1. Self-approval rejected (403) against server-bound `created_by` despite spoofed `owner`.
    let (st_self, body_self) = send(
        &app,
        Request::post(format!("/api/v1/dev-exceptions/{exc_id}/approve"))
            .header(header::AUTHORIZATION, &author_tok)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(json!({ "review_by": review_by }).to_string()))
            .unwrap(),
    )
    .await;
    assert_eq!(st_self, StatusCode::FORBIDDEN, "{body_self}");

    // 2. Approver lacking `risk.accept` is rejected (403 naming `risk.accept`).
    let norisk_resp = app
        .clone()
        .oneshot(
            Request::post(format!("/api/v1/dev-exceptions/{exc_id}/approve"))
                .header(header::AUTHORIZATION, &no_risk_tok)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(json!({ "review_by": review_by }).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(norisk_resp.status(), StatusCode::FORBIDDEN);
    let norisk_problem = norisk_resp
        .extensions()
        .get::<crate::problem::Problem>()
        .unwrap();
    assert_eq!(
        norisk_problem.extensions.get("missing_permission"),
        Some(&json!("risk.accept"))
    );

    // 3. Real RBAC approver user: `approver_role` and `residual_risk_accepted_by` are
    //    derived server-side from RBAC role + authenticated principal (ignoring spoofed JSON).
    let custom_role = state
        .rbac
        .create_role(
            state.next_id(),
            tenant.clone(),
            "Risk Authority".to_owned(),
            String::new(),
            vec![
                "policy.view".to_owned(),
                "policy.approve_change".to_owned(),
                "risk.accept".to_owned(),
            ],
            false,
            false,
            None,
        )
        .unwrap();
    let reviewer = state
        .auth
        .create_user(
            state.next_id(),
            tenant.clone(),
            "sec-reviewer".to_owned(),
            "sec-reviewer@palisade.test".to_owned(),
            "Jane Security".to_owned(),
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
                principal_id: reviewer.id.clone(),
                role_id: custom_role.id.clone(),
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
    let (_, sess) = state
        .auth
        .login(
            &tenant,
            "sec-reviewer",
            "strong-passphrase-12345",
            None,
            "127.0.0.1",
            "",
            false,
            1800,
            43200,
            state.next_id(),
            now,
        )
        .unwrap();
    let cookie = format!(
        "{}={}; {}={}",
        crate::mgmt::auth::SESSION_COOKIE_NAME,
        sess.raw_session_token,
        crate::mgmt::auth::CSRF_COOKIE_NAME,
        sess.raw_csrf_token
    );

    let (st_app, approved) = send(
        &app,
        Request::post(format!("/api/v1/dev-exceptions/{exc_id}/approve"))
            .header(header::COOKIE, &cookie)
            .header(crate::mgmt::auth::CSRF_HEADER_NAME, &sess.raw_csrf_token)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                json!({
                    "approver_role": "Spoofed Executive Role",
                    "residual_risk_accepted_by": "Spoofed CISO",
                    "review_by": review_by
                })
                .to_string(),
            ))
            .unwrap(),
    )
    .await;
    assert_eq!(st_app, StatusCode::OK, "{approved}");
    assert_eq!(approved["approver_role"], "Risk Authority");
    assert_eq!(approved["residual_risk_accepted_by"], "Jane Security");
    assert_eq!(approved["approved_by"], "Jane Security");

    // 4. Client-supplied future `as_of` on expiry-sweep is rejected (400) and cannot
    //    mass-expire active exceptions or pollute alerts.
    let (st_future, body_future) = send(
        &app,
        Request::post("/api/v1/dev-exceptions/expiry-sweep")
            .header(header::COOKIE, &cookie)
            .header(crate::mgmt::auth::CSRF_HEADER_NAME, &sess.raw_csrf_token)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                json!({ "as_of": now + 365 * SECS_PER_DAY }).to_string(),
            ))
            .unwrap(),
    )
    .await;
    assert_eq!(st_future, StatusCode::BAD_REQUEST, "{body_future}");
    assert_eq!(
        state
            .dev_exceptions
            .store
            .get_exception(&tenant, &exc_id)
            .unwrap()
            .status,
        DevExceptionStatus::Active
    );
    assert!(state.dev_exceptions.store.list_alerts(&tenant).is_empty());

    // 5. Campaign renewal also enforces `risk.accept` and creator SoD.
    let (st_camp, camp) = send(
        &app,
        Request::post("/api/v1/dev-exceptions/campaigns")
            .header(header::AUTHORIZATION, &author_tok)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(json!({ "title": "SoD Campaign" }).to_string()))
            .unwrap(),
    )
    .await;
    assert_eq!(st_camp, StatusCode::CREATED, "{camp}");
    let camp_id = camp["id"].as_str().unwrap();

    let (st_self_renew, _) = send(
        &app,
        Request::post(format!("/api/v1/dev-exceptions/campaigns/{camp_id}/decide"))
            .header(header::AUTHORIZATION, &author_tok)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                json!({
                    "exception_id": exc_id,
                    "action": "renew",
                    "notes": "Self-renew attempt",
                    "next_review_by": now + 120 * SECS_PER_DAY
                })
                .to_string(),
            ))
            .unwrap(),
    )
    .await;
    assert_eq!(st_self_renew, StatusCode::FORBIDDEN);

    let (st_norisk_renew, _) = send(
        &app,
        Request::post(format!("/api/v1/dev-exceptions/campaigns/{camp_id}/decide"))
            .header(header::AUTHORIZATION, &no_risk_tok)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                json!({
                    "exception_id": exc_id,
                    "action": "renew",
                    "notes": "No risk.accept attempt",
                    "next_review_by": now + 120 * SECS_PER_DAY
                })
                .to_string(),
            ))
            .unwrap(),
    )
    .await;
    assert_eq!(st_norisk_renew, StatusCode::FORBIDDEN);
}

#[test]
fn store_caps_usage_hits_alerts_and_expiry_events_per_tenant() {
    use super::store::{
        MAX_ALERTS_PER_TENANT, MAX_EXPIRY_EVENTS_PER_TENANT, MAX_USAGE_HITS_PER_TENANT,
    };

    let store = DevExceptionStore::default();

    // 1. Cap usage_hits per tenant (oldest evicted, other tenant untouched).
    store.record_usage_hit(
        "tenant-other",
        ExceptionUsageHit {
            exception_id: "exc-other".to_owned(),
            device_id: "dev-other".to_owned(),
            user_id: "bob".to_owned(),
            file_path: "C:\\other.exe".to_owned(),
            occurred_at: BASE_TS,
        },
    );
    for i in 0..(MAX_USAGE_HITS_PER_TENANT + 25) {
        store.record_usage_hit(
            TENANT,
            ExceptionUsageHit {
                exception_id: format!("exc-{i}"),
                device_id: "dev-01".to_owned(),
                user_id: "alice".to_owned(),
                file_path: "C:\\dev\\app.exe".to_owned(),
                occurred_at: BASE_TS + i64::try_from(i).unwrap(),
            },
        );
    }
    let hits = store.list_usage_hits(TENANT);
    assert_eq!(hits.len(), MAX_USAGE_HITS_PER_TENANT);
    assert_eq!(hits.first().unwrap().exception_id, "exc-25");
    assert_eq!(store.list_usage_hits("tenant-other").len(), 1);

    // 2. Cap alerts and expiry_events per tenant across expiry sweeps.
    let review_by = BASE_TS + 10 * SECS_PER_DAY;
    for i in 0..(MAX_EXPIRY_EVENTS_PER_TENANT + 15) {
        let id = format!("exp-{i:05}");
        store
            .auto_create_draft(
                TENANT,
                DeveloperMechanism::DevFolder,
                &id,
                format!("Exc {i}"),
                "alice",
                scope_for("dev-01", "eng", "alice"),
                vec![],
                BASE_TS,
            )
            .unwrap();
        store
            .approve_exception(TENANT, &id, "sec-lead", "Lead", "CISO", BASE_TS, review_by)
            .unwrap();
    }
    let _ = store.run_expiry_sweep(TENANT, review_by + 1);
    assert_eq!(store.list_alerts(TENANT).len(), MAX_ALERTS_PER_TENANT);
    assert_eq!(
        store.list_expiry_events(TENANT).len(),
        MAX_EXPIRY_EVENTS_PER_TENANT
    );
    assert_eq!(
        store
            .list_expiry_events(TENANT)
            .last()
            .unwrap()
            .exception_id,
        format!("exp-{:05}", MAX_EXPIRY_EVENTS_PER_TENANT + 14)
    );
}
