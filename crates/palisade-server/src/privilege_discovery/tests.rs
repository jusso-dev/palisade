//! Unit, recommendation-snapshot, inventory-report, and HTTP route tests for
//! `palisade_server::privilege_discovery` (#160).

#![forbid(unsafe_code)]

use std::collections::BTreeMap;

use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use palisade_proto::events::TenantId;
use serde_json::{Value, json};
use tower::ServiceExt;

use super::*;
use crate::mgmt::MgmtState;
use crate::mgmt::groups::Platform;
use crate::mgmt::policy_lifecycle::{OverridePermission, PolicyScopeLevel};
use crate::mgmt::routes::router;
use crate::token::CreateTokenRequest;

const NOW: i64 = 1_750_000_000;
const DAY: i64 = 86_400;

fn sample_image(
    path: &str,
    hash: &str,
    publisher: Option<&str>,
    product: Option<&str>,
) -> ImageIdentity {
    ImageIdentity {
        path: path.to_owned(),
        sha256: Some(hash.to_owned()),
        publisher: publisher.map(str::to_owned),
        product: product.map(str::to_owned),
        version: Some("3.2.0.0".to_owned()),
        original_filename: path.rsplit('\\').next().map(str::to_owned),
        file_type: Some("exe".to_owned()),
    }
}

fn issue_bearer(state: &MgmtState, perms: Vec<&str>) -> String {
    let issued = state
        .api_tokens
        .issue(
            CreateTokenRequest {
                tenant: TenantId(state.root_tenant_id),
                env: "test".to_owned(),
                scopes: perms.into_iter().map(str::to_owned).collect(),
                description: "priv-disc-test".to_owned(),
                created_by: "test".to_owned(),
                expires_at: None,
            },
            state.clock.now(),
        )
        .unwrap();
    format!("Bearer {}", issued.token.expose())
}

async fn send_json(app: &axum::Router, req: Request<Body>) -> (StatusCode, Value) {
    let resp = app.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let bytes = axum::body::to_bytes(resp.into_body(), 2 * 1024 * 1024)
        .await
        .unwrap();
    let val = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, val)
}

fn sample_batch(
    host_id: &str,
    hostname: &str,
    user_sid: &str,
    user_name: &str,
) -> DiscoveryUploadBatch {
    DiscoveryUploadBatch {
        host_id: host_id.to_owned(),
        hostname: hostname.to_owned(),
        window_start_secs: NOW - 3600,
        window_end_secs: NOW,
        admin_processes: vec![
            AggregatedProcessRecord {
                event_type: "privilege.process_admin_token".to_owned(),
                image: sample_image(
                    r"C:\Program Files\Acme\AcmeSetup.exe",
                    "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                    Some("Acme Corp"),
                    Some("Acme Suite"),
                ),
                cmdline_normalised: r"c:\program files\acme\acmesetup.exe /quiet".to_owned(),
                sample_cmdline: r"C:\Program Files\Acme\AcmeSetup.exe /quiet".to_owned(),
                parent_chain: vec![ParentProcessRef {
                    pid: 400,
                    path: r"C:\Windows\explorer.exe".to_owned(),
                    sha256: None,
                    publisher: None,
                }],
                user_sid: user_sid.to_owned(),
                user_name: user_name.to_owned(),
                session_type: SessionType::Interactive,
                elevation_source: ElevationSource::UacConsent,
                token_elevation_type: TokenElevationType::Full,
                requested_execution_level: RequestedExecutionLevel::RequireAdministrator,
                is_os_component: false,
                high_risk_privileges: Vec::new(),
                count: 5,
                first_seen_secs: NOW - 1800,
                last_seen_secs: NOW - 60,
            },
            AggregatedProcessRecord {
                event_type: "privilege.process_admin_token".to_owned(),
                image: sample_image(
                    r"C:\Windows\System32\powershell.exe",
                    "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
                    Some("OS Vendor"),
                    Some("PowerShell"),
                ),
                cmdline_normalised: "powershell.exe -nop".to_owned(),
                sample_cmdline: "powershell.exe -nop".to_owned(),
                parent_chain: Vec::new(),
                user_sid: user_sid.to_owned(),
                user_name: user_name.to_owned(),
                session_type: SessionType::Interactive,
                elevation_source: ElevationSource::Runas,
                token_elevation_type: TokenElevationType::Full,
                requested_execution_level: RequestedExecutionLevel::AsInvoker,
                is_os_component: false,
                high_risk_privileges: Vec::new(),
                count: 2,
                first_seen_secs: NOW - 1200,
                last_seen_secs: NOW - 100,
            },
        ],
        standard_processes: vec![StandardProcessSummary {
            image: sample_image(
                r"C:\Program Files\Reader\reader.exe",
                "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
                Some("Reader Co"),
                Some("Document Reader"),
            ),
            user_sid: user_sid.to_owned(),
            user_name: user_name.to_owned(),
            requested_execution_level: RequestedExecutionLevel::AsInvoker,
            count: 10,
            first_seen_secs: NOW - 900,
            last_seen_secs: NOW - 30,
        }],
        uac_prompts: vec![UacPromptRecord {
            event_type: "privilege.uac_prompt".to_owned(),
            timestamp_secs: NOW - 500,
            target_image: sample_image(
                r"C:\Program Files\Acme\AcmeSetup.exe",
                "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                Some("Acme Corp"),
                Some("Acme Suite"),
            ),
            cmdline_redacted: "AcmeSetup.exe --install".to_owned(),
            user_sid: user_sid.to_owned(),
            user_name: user_name.to_owned(),
            prompt_kind: UacPromptKind::Credentials,
            outcome: UacPromptOutcome::Approved,
            credential_account: Some("WS01\\localadmin".to_owned()),
            is_local_admin_credential: true,
            elevation_source: ElevationSource::UacCredentials,
        }],
        dropped_overflow: 0,
        dropped_rate_limited: 0,
    }
}

#[test]
fn store_views_hide_restore_and_new_apps_split() {
    let store = PrivilegeDiscoveryStore::default();
    let tid = "tenant-1";

    store.ingest_discovery_batch(
        tid,
        sample_batch("host-1", "WS-01", "S-1-5-21-1-2-3-1001", "CORP\\alice"),
        NOW,
    );
    store.ingest_discovery_batch(
        tid,
        sample_batch("host-2", "WS-02", "S-1-5-21-1-2-3-1002", "CORP\\bob"),
        NOW + 10,
    );

    // Applications view lists admin-rights apps (Acme Suite + PowerShell), excluding standard-only Reader.
    let apps = store.list_applications(tid, &ApplicationFilter::default());
    assert_eq!(apps.len(), 2);
    let acme = apps
        .iter()
        .find(|a| a.display_name == "Acme Suite")
        .unwrap();
    assert_eq!(acme.host_count, 2);
    assert_eq!(acme.user_count, 2);
    assert_eq!(acme.total_launches, 10);
    assert_eq!(acme.uac_prompt_count, 2);

    // Drill-down contains both endpoints and both users.
    let drill = store.get_application(tid, &acme.app_id).unwrap();
    assert_eq!(drill.endpoints.len(), 2);
    assert_eq!(drill.users.len(), 2);
    assert_eq!(drill.uac_prompts.len(), 2);

    // Hide application removes it from default Applications view and recommendations.
    store
        .hide_application(
            tid,
            &acme.app_id,
            Some("approved separately".to_owned()),
            "admin",
            NOW,
        )
        .unwrap();
    let visible = store.list_applications(tid, &ApplicationFilter::default());
    assert_eq!(visible.len(), 1);
    let with_hidden = store.list_applications(
        tid,
        &ApplicationFilter {
            include_hidden: true,
            ..ApplicationFilter::default()
        },
    );
    assert_eq!(with_hidden.len(), 2);

    // Restore brings it back.
    store.unhide_application(tid, &acme.app_id).unwrap();
    assert_eq!(
        store
            .list_applications(tid, &ApplicationFilter::default())
            .len(),
        2
    );

    // New-apps-first-seen splits admin_rights_detected (2) vs standard (1).
    let dash = store.new_apps_dashboard(tid, NOW - 3600, NOW + 60);
    assert_eq!(dash.admin_rights_detected_count, 2);
    assert_eq!(dash.standard_count, 1);
    assert_eq!(dash.standard[0].display_name, "Document Reader");
    assert!(!dash.standard[0].admin_rights_detected);

    // Endpoints & Users views.
    let endpoints = store.list_endpoints(tid);
    assert_eq!(endpoints.len(), 2);
    let ep1 = store.get_endpoint(tid, "host-1").unwrap();
    assert_eq!(ep1.applications.len(), 2);

    let users = store.list_users(tid);
    assert_eq!(users.len(), 2);
    let alice = store.get_user(tid, "S-1-5-21-1-2-3-1001").unwrap();
    assert_eq!(alice.summary.uac_local_admin_credential_uses, 1);
    assert_eq!(alice.applications.len(), 2);
}

#[test]
fn recommendations_prefer_publisher_suggest_narrow_rights_flag_lolbins_and_never_path_only() {
    let store = PrivilegeDiscoveryStore::default();
    let tid = "tenant-rec";

    // 1. Signed installer across 2 hosts / 2 users with HKLM + Program Files monitoring -> ReducedAdmin + PublisherProductVersion.
    store.ingest_discovery_batch(
        tid,
        sample_batch("host-1", "WS-01", "S-1-5-21-1-2-3-1001", "CORP\\alice"),
        NOW,
    );
    store.ingest_discovery_batch(
        tid,
        sample_batch("host-2", "WS-02", "S-1-5-21-1-2-3-1002", "CORP\\bob"),
        NOW,
    );
    store.ingest_monitoring_reports(
        tid,
        "host-1",
        "WS-01",
        vec![ProcessMonitorReport {
            pid: 55,
            image: sample_image(
                r"C:\Program Files\Acme\AcmeSetup.exe",
                "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                Some("Acme Corp"),
                Some("Acme Suite"),
            ),
            user_sid: "S-1-5-21-1-2-3-1001".to_owned(),
            started_at_secs: NOW - 100,
            mode: PrivilegeMonitoringMode::Unique,
            category_counts: BTreeMap::from([
                (OperationCategory::File, 4),
                (OperationCategory::Registry, 3),
            ]),
            unique_operations: Vec::new(),
            events: Vec::new(),
            truncated_count: 0,
            minimum_rights: MinimumRightsAnalysis {
                remediation: MinimumRightsRemediation::ReducedAdmin,
                risky_path_rule: false,
                reasoning: "HKLM and Program Files writes".to_owned(),
                file_roots: vec![r"C:\Program Files\Acme".to_owned()],
                registry_roots: vec![r"HKLM\Software\Acme".to_owned()],
                services: Vec::new(),
                privileges: Vec::new(),
                driver_load_observed: false,
            },
        }],
        NOW,
    );

    // 2. Service-only helper -> BrokeredServiceRule; unsigned -> Sha256Hash (never path-only).
    let svc_img = ImageIdentity {
        path: r"C:\Tools\PrintRestart.exe".to_owned(),
        sha256: Some("eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee".to_owned()),
        publisher: None,
        product: None,
        version: None,
        original_filename: Some("PrintRestart.exe".to_owned()),
        file_type: Some("exe".to_owned()),
    };
    for (hid, hname, sid, uname) in [
        ("host-1", "WS-01", "S-1-5-21-1-2-3-1001", "CORP\\alice"),
        ("host-2", "WS-02", "S-1-5-21-1-2-3-1002", "CORP\\bob"),
    ] {
        store.ingest_discovery_batch(
            tid,
            DiscoveryUploadBatch {
                host_id: hid.to_owned(),
                hostname: hname.to_owned(),
                window_start_secs: NOW - 3600,
                window_end_secs: NOW,
                admin_processes: vec![AggregatedProcessRecord {
                    event_type: "privilege.process_admin_token".to_owned(),
                    image: svc_img.clone(),
                    cmdline_normalised: "printrestart.exe".to_owned(),
                    sample_cmdline: "PrintRestart.exe".to_owned(),
                    parent_chain: Vec::new(),
                    user_sid: sid.to_owned(),
                    user_name: uname.to_owned(),
                    session_type: SessionType::Interactive,
                    elevation_source: ElevationSource::SessionAdmin,
                    token_elevation_type: TokenElevationType::Full,
                    requested_execution_level: RequestedExecutionLevel::AsInvoker,
                    is_os_component: false,
                    high_risk_privileges: Vec::new(),
                    count: 3,
                    first_seen_secs: NOW - 300,
                    last_seen_secs: NOW - 10,
                }],
                standard_processes: Vec::new(),
                uac_prompts: Vec::new(),
                dropped_overflow: 0,
                dropped_rate_limited: 0,
            },
            NOW,
        );
    }
    store.ingest_monitoring_reports(
        tid,
        "host-1",
        "WS-01",
        vec![ProcessMonitorReport {
            pid: 77,
            image: svc_img,
            user_sid: "S-1-5-21-1-2-3-1001".to_owned(),
            started_at_secs: NOW - 50,
            mode: PrivilegeMonitoringMode::Unique,
            category_counts: BTreeMap::from([(OperationCategory::Service, 2)]),
            unique_operations: vec![UniqueOperationEntry {
                category: OperationCategory::Service,
                kind: PrivilegedOperationKind::ServiceStart,
                target: "Spooler".to_owned(),
                privilege: None,
                count: 2,
                first_seen_secs: NOW - 50,
                last_seen_secs: NOW - 40,
            }],
            events: Vec::new(),
            truncated_count: 0,
            minimum_rights: MinimumRightsAnalysis {
                remediation: MinimumRightsRemediation::ServiceControlRule,
                risky_path_rule: false,
                reasoning: "only Spooler restart".to_owned(),
                file_roots: Vec::new(),
                registry_roots: Vec::new(),
                services: vec!["Spooler".to_owned()],
                privileges: Vec::new(),
                driver_load_observed: false,
            },
        }],
        NOW,
    );

    // 3. Unsigned binary WITHOUT hash -> must never emit a path-only rule!
    let path_only_img = ImageIdentity {
        path: r"C:\Temp\mystery.exe".to_owned(),
        sha256: None,
        publisher: None,
        product: None,
        version: None,
        original_filename: Some("mystery.exe".to_owned()),
        file_type: Some("exe".to_owned()),
    };
    store.ingest_discovery_batch(
        tid,
        DiscoveryUploadBatch {
            host_id: "host-1".to_owned(),
            hostname: "WS-01".to_owned(),
            window_start_secs: NOW - 3600,
            window_end_secs: NOW,
            admin_processes: vec![AggregatedProcessRecord {
                event_type: "privilege.process_admin_token".to_owned(),
                image: path_only_img,
                cmdline_normalised: "mystery.exe".to_owned(),
                sample_cmdline: "mystery.exe".to_owned(),
                parent_chain: Vec::new(),
                user_sid: "S-1-5-21-1-2-3-1001".to_owned(),
                user_name: "CORP\\alice".to_owned(),
                session_type: SessionType::Interactive,
                elevation_source: ElevationSource::SessionAdmin,
                token_elevation_type: TokenElevationType::Full,
                requested_execution_level: RequestedExecutionLevel::AsInvoker,
                is_os_component: false,
                high_risk_privileges: Vec::new(),
                count: 10,
                first_seen_secs: NOW - 300,
                last_seen_secs: NOW - 10,
            }],
            standard_processes: Vec::new(),
            uac_prompts: Vec::new(),
            dropped_overflow: 0,
            dropped_rate_limited: 0,
        },
        NOW,
    );

    let apps = store.snapshot_applications(tid);
    let proposals = generate_recommendations(
        &apps,
        &RecommendationThresholds {
            min_users: 1,
            min_hosts: 1,
        },
    );

    // Path-only mystery.exe must not appear with any rule!
    assert!(!proposals.iter().any(|p| p.display_name == "mystery.exe"));

    // PowerShell LOLBin is flagged for review with NO elevation.
    let ps = proposals
        .iter()
        .find(|p| p.display_name == "PowerShell")
        .unwrap();
    assert_eq!(ps.action, ProposalAction::NoElevationFlagForReview);
    assert!(ps.flag_for_review);
    assert!(ps.draft_rule.is_none());
    assert!(build_policy_rule(ps, "r1".to_owned(), "admin".to_owned()).is_err());

    // Acme Suite proposes ElevateIfRequired + ReducedAdmin + PublisherProductVersion + rich reasoning.
    let acme = proposals
        .iter()
        .find(|p| p.display_name == "Acme Suite")
        .unwrap();
    assert_eq!(acme.action, ProposalAction::ElevateIfRequired);
    assert_eq!(acme.profile, ElevationProfile::ReducedAdmin);
    assert!(acme.reasoning.contains("seen on 2 host(s) by 2 user(s)"));
    assert!(acme.reasoning.contains("signed by Acme Corp"));
    assert!(acme.reasoning.contains("requires admin per manifest"));
    assert!(acme.reasoning.contains(r"HKLM\Software\Acme"));
    let acme_draft = acme.draft_rule.as_ref().unwrap();
    assert!(!acme_draft.matcher.is_path_only());
    assert!(matches!(
        acme_draft.matcher,
        DraftRuleMatch::PublisherProductVersion {
            ref publisher,
            ref product,
            ref min_version,
            ..
        } if publisher == "Acme Corp" && product == "Acme Suite" && min_version.as_deref() == Some("3.2.0.0")
    ));

    // PrintRestart proposes BrokeredServiceRule + Sha256Hash.
    let svc = proposals
        .iter()
        .find(|p| p.display_name == "PrintRestart.exe")
        .unwrap();
    assert_eq!(svc.profile, ElevationProfile::BrokeredServiceRule);
    let svc_draft = svc.draft_rule.as_ref().unwrap();
    assert_eq!(svc_draft.brokered_services, vec!["Spooler"]);
    assert!(matches!(
        svc_draft.matcher,
        DraftRuleMatch::Sha256Hash { .. }
    ));
}

#[tokio::test]
async fn http_routes_end_to_end_ingest_views_inventory_and_draft_rule_into_policy() {
    let state = MgmtState::for_tests();
    let policy = state
        .policies
        .create_policy(
            state.next_id(),
            state.root_tenant_id.to_string(),
            "Workstations Elevation".to_owned(),
            "Discovered elevation policy".to_owned(),
            Platform::Windows,
            PolicyScopeLevel::Tenant,
            None,
            OverridePermission::None,
            false,
            1,
        )
        .unwrap();

    let token = issue_bearer(
        &state,
        vec![
            "elevation.view",
            "elevation.manage_policy",
            "recommendation.view",
            "recommendation.apply",
            "policy.edit_draft",
        ],
    );
    let app = router(state.clone());

    // 1. Update discovery config (window <= 90 days succeeds; > 90 days fails).
    let (st_bad, _) = send_json(
        &app,
        Request::put("/api/v1/privilege-discovery/config")
            .header(header::AUTHORIZATION, &token)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                json!({
                    "enabled": true,
                    "end_time_secs": state.now_secs() + 120 * DAY,
                    "upload_interval_minutes": 60
                })
                .to_string(),
            ))
            .unwrap(),
    )
    .await;
    assert_eq!(st_bad, StatusCode::BAD_REQUEST);

    let (st_ok, cfg_body) = send_json(
        &app,
        Request::put("/api/v1/privilege-discovery/config")
            .header(header::AUTHORIZATION, &token)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                json!({
                    "enabled": true,
                    "end_time_secs": state.now_secs() + 14 * DAY,
                    "upload_interval_minutes": 30,
                    "privilege_monitoring": "unique",
                    "max_records_per_process": 500,
                    "retention_days": 30
                })
                .to_string(),
            ))
            .unwrap(),
    )
    .await;
    assert_eq!(st_ok, StatusCode::OK);
    assert_eq!(cfg_body["upload_interval_minutes"], 30);

    // 2. Ingest discovery batches from 2 endpoints.
    for (hid, hname, sid, uname) in [
        ("host-a", "WS-A", "S-1-5-21-1-2-3-1001", "CORP\\alice"),
        ("host-b", "WS-B", "S-1-5-21-1-2-3-1002", "CORP\\bob"),
    ] {
        let mut batch = sample_batch(hid, hname, sid, uname);
        let now = state.now_secs();
        batch.window_start_secs = now - 3600;
        batch.window_end_secs = now;
        for p in &mut batch.admin_processes {
            p.first_seen_secs = now - 600;
            p.last_seen_secs = now - 60;
        }
        for p in &mut batch.standard_processes {
            p.first_seen_secs = now - 600;
            p.last_seen_secs = now - 60;
        }
        for u in &mut batch.uac_prompts {
            u.timestamp_secs = now - 300;
        }
        let (st, _) = send_json(
            &app,
            Request::post("/api/v1/privilege-discovery/ingest")
                .header(header::AUTHORIZATION, &token)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(serde_json::to_vec(&batch).unwrap()))
                .unwrap(),
        )
        .await;
        assert_eq!(st, StatusCode::ACCEPTED);
    }

    // 3. Ingest local-admin inventory snapshot.
    let inv_payload = InventoryIngestPayload {
        snapshot: HostAdminInventorySnapshot {
            host_id: "host-a".to_owned(),
            hostname: "WS-A".to_owned(),
            machine_domain_sid: Some("S-1-5-21-111-222-333".to_owned()),
            joined_domain_sid: Some("S-1-5-21-1-2-3".to_owned()),
            captured_at_secs: state.now_secs(),
            groups: vec![PrivilegedGroupSnapshot {
                group_sid: "S-1-5-32-544".to_owned(),
                group_name: "Administrators".to_owned(),
                members: vec![
                    GroupMemberEntry {
                        sid: "S-1-5-21-111-222-333-500".to_owned(),
                        name: Some("WS-A\\Administrator".to_owned()),
                        classification: MemberClassification::Builtin,
                        enabled: Some(true),
                        last_logon_secs: None,
                        password_last_set_secs: Some(state.now_secs() - 5 * DAY),
                        source: MembershipSource::Direct,
                    },
                    GroupMemberEntry {
                        sid: "S-1-5-21-1-2-3-1001".to_owned(),
                        name: Some("CORP\\alice".to_owned()),
                        classification: MemberClassification::DomainUser,
                        enabled: Some(true),
                        last_logon_secs: None,
                        password_last_set_secs: None,
                        source: MembershipSource::Direct,
                    },
                ],
            }],
            direct_admin_count: 2,
            local_admin_count: 2,
            orphaned_sid_count: 0,
            builtin_admin: Some(BuiltinAdminPosture {
                sid: "S-1-5-21-111-222-333-500".to_owned(),
                name: "Administrator".to_owned(),
                enabled: true,
                password_last_set_secs: Some(state.now_secs() - 5 * DAY),
                password_age_days: Some(5),
                password_solution_present: true,
                password_age_within_policy: Some(true),
            }),
        },
        group_changes: Vec::new(),
    };
    let (st_inv, _) = send_json(
        &app,
        Request::post("/api/v1/privilege-discovery/inventory/ingest")
            .header(header::AUTHORIZATION, &token)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(serde_json::to_vec(&inv_payload).unwrap()))
            .unwrap(),
    )
    .await;
    assert_eq!(st_inv, StatusCode::ACCEPTED);

    // 4. Query Applications, New-Apps Dashboard, Inventory Admins, Backup, and Recommendations.
    let (st_apps, apps_body) = send_json(
        &app,
        Request::get("/api/v1/privilege-discovery/applications")
            .header(header::AUTHORIZATION, &token)
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(st_apps, StatusCode::OK);
    assert_eq!(apps_body["total"], 2);
    let acme_id = apps_body["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|i| i["display_name"] == "Acme Suite")
        .unwrap()["app_id"]
        .as_str()
        .unwrap()
        .to_owned();

    let (st_dash, dash_body) = send_json(
        &app,
        Request::get("/api/v1/privilege-discovery/dashboard/new-apps")
            .header(header::AUTHORIZATION, &token)
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(st_dash, StatusCode::OK);
    assert_eq!(dash_body["admin_rights_detected_count"], 2);
    assert_eq!(dash_body["standard_count"], 1);

    let (st_adm, adm_body) = send_json(
        &app,
        Request::get("/api/v1/privilege-discovery/inventory/admins?min_admins=1")
            .header(header::AUTHORIZATION, &token)
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(st_adm, StatusCode::OK);
    assert_eq!(adm_body["hosts"].as_array().unwrap().len(), 1);
    assert_eq!(
        adm_body["users_who_are_admin_somewhere"]
            .as_array()
            .unwrap()
            .len(),
        2
    );

    let (st_bak, bak_body) = send_json(
        &app,
        Request::get("/api/v1/privilege-discovery/inventory/backup?host_id=host-a")
            .header(header::AUTHORIZATION, &token)
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(st_bak, StatusCode::OK);
    assert_eq!(bak_body["backups"].as_array().unwrap().len(), 1);

    // 5. Create draft elevation rule directly into the unlocked policy.
    let (st_rule, rule_body) = send_json(
        &app,
        Request::post(format!(
            "/api/v1/privilege-discovery/recommendations/{acme_id}/draft-rule"
        ))
        .header(header::AUTHORIZATION, &token)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(json!({ "policy_id": policy.id }).to_string()))
        .unwrap(),
    )
    .await;
    assert_eq!(st_rule, StatusCode::CREATED);
    assert!(rule_body["draft_id"].is_string());
    assert_eq!(rule_body["policy_rule"]["rule_type"], "publisher");
    assert_eq!(rule_body["policy_rule"]["action"], "elevate_if_required");

    let active_draft = state
        .policies
        .active_draft(&state.root_tenant_id.to_string(), &policy.id)
        .unwrap();
    assert_eq!(active_draft.document.rules.len(), 1);
}

#[tokio::test]
async fn create_draft_rule_enforces_policy_edit_draft_scope_and_person_behind_lock() {
    use crate::mgmt::audit::AuthMethod;
    use crate::mgmt::auth::{
        CSRF_COOKIE_NAME, CSRF_HEADER_NAME, DEFAULT_ABSOLUTE_TIMEOUT_SECS,
        DEFAULT_IDLE_TIMEOUT_SECS, SESSION_COOKIE_NAME,
    };
    use crate::mgmt::policy_lifecycle::DEFAULT_LOCK_TTL_SECS;
    use crate::mgmt::rbac::{BindingSource, RoleBinding, RoleScope, ScopeKind};

    let state = MgmtState::for_tests();
    let root_id = state.root_tenant_id.to_string();
    let now = state.now_secs();

    let pol_a = state
        .policies
        .create_policy(
            state.next_id(),
            root_id.clone(),
            "Policy A".to_owned(),
            String::new(),
            Platform::Windows,
            PolicyScopeLevel::Tenant,
            None,
            OverridePermission::None,
            false,
            1,
        )
        .unwrap();
    let pol_b = state
        .policies
        .create_policy(
            state.next_id(),
            root_id.clone(),
            "Policy B".to_owned(),
            String::new(),
            Platform::Windows,
            PolicyScopeLevel::Tenant,
            None,
            OverridePermission::None,
            false,
            1,
        )
        .unwrap();

    // Seed an eligible signed application.
    state.privilege_discovery.ingest_discovery_batch(
        &root_id,
        sample_batch("host-1", "WS-1", "S-1-5-21-1-2-3-1001", "CORP\\alice"),
        now,
    );
    let acme_id = state
        .privilege_discovery
        .list_applications(&root_id, &ApplicationFilter::default())
        .into_iter()
        .find(|a| a.display_name == "Acme Suite")
        .unwrap()
        .app_id;

    let app = router(state.clone());

    // 1. Caller with recommendation.apply but WITHOUT policy.edit_draft gets 403 when policy_id is set.
    let no_edit_tok = issue_bearer(&state, vec!["recommendation.apply"]);
    let (st_no_perm, _) = send_json(
        &app,
        Request::post(format!(
            "/api/v1/privilege-discovery/recommendations/{acme_id}/draft-rule"
        ))
        .header(header::AUTHORIZATION, &no_edit_tok)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(json!({ "policy_id": pol_a.id }).to_string()))
        .unwrap(),
    )
    .await;
    assert_eq!(st_no_perm, StatusCode::FORBIDDEN);

    // 2. Session user with tenant-wide recommendation.apply and policy-scoped policy.edit_draft (pol_a only).
    let scoped = state
        .auth
        .create_user(
            state.next_id(),
            root_id.clone(),
            "pol-a-editor".to_owned(),
            "pol-a-editor@example.test".to_owned(),
            "Policy A Editor".to_owned(),
            "Pass-PolA-Editor-1234!",
            false,
            false,
        )
        .unwrap();
    let rec_role = state
        .rbac
        .create_role(
            state.next_id(),
            root_id.clone(),
            "Rec Applier".to_owned(),
            String::new(),
            vec!["recommendation.apply".to_owned()],
            false,
            false,
            None,
        )
        .unwrap();
    let edit_role = state
        .rbac
        .create_role(
            state.next_id(),
            root_id.clone(),
            "PolA Editor".to_owned(),
            String::new(),
            vec!["policy.edit_draft".to_owned()],
            false,
            false,
            None,
        )
        .unwrap();
    state
        .rbac
        .grant_binding(
            RoleBinding {
                id: state.next_id().to_string(),
                principal_id: scoped.id.clone(),
                role_id: rec_role.id,
                scope: RoleScope {
                    tenant_id: root_id.clone(),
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
    state
        .rbac
        .grant_binding(
            RoleBinding {
                id: state.next_id().to_string(),
                principal_id: scoped.id.clone(),
                role_id: edit_role.id,
                scope: RoleScope {
                    tenant_id: root_id.clone(),
                    scope_kind: ScopeKind::TenantOnly,
                    group_ids: Vec::new(),
                    policy_ids: vec![pol_a.id.clone()],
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
    let issued = state
        .auth
        .issue_sso_session(
            &scoped.id,
            AuthMethod::Oidc,
            now,
            "127.0.0.1",
            "test-agent",
            DEFAULT_IDLE_TIMEOUT_SECS,
            DEFAULT_ABSOLUTE_TIMEOUT_SECS,
            state.next_id(),
            now,
        )
        .unwrap();
    let cookie = format!(
        "{SESSION_COOKIE_NAME}={}; {CSRF_COOKIE_NAME}={}",
        issued.raw_session_token, issued.raw_csrf_token
    );

    // Out-of-scope pol_b is rejected with 403.
    let (st_out_of_scope, _) = send_json(
        &app,
        Request::post(format!(
            "/api/v1/privilege-discovery/recommendations/{acme_id}/draft-rule"
        ))
        .header(header::COOKIE, &cookie)
        .header(CSRF_HEADER_NAME, &issued.raw_csrf_token)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(json!({ "policy_id": pol_b.id }).to_string()))
        .unwrap(),
    )
    .await;
    assert_eq!(st_out_of_scope, StatusCode::FORBIDDEN);

    // In-scope pol_a succeeds.
    let (st_in_scope, _) = send_json(
        &app,
        Request::post(format!(
            "/api/v1/privilege-discovery/recommendations/{acme_id}/draft-rule"
        ))
        .header(header::COOKIE, &cookie)
        .header(CSRF_HEADER_NAME, &issued.raw_csrf_token)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(json!({ "policy_id": pol_a.id }).to_string()))
        .unwrap(),
    )
    .await;
    assert_eq!(st_in_scope, StatusCode::CREATED);

    // 3. PAT checkout lock honouring person_behind(&principal.id).
    let alice = state
        .auth
        .create_user(
            state.next_id(),
            root_id.clone(),
            "alice-pat".to_owned(),
            "alice-pat@example.test".to_owned(),
            "Alice PAT".to_owned(),
            "Pass-Alice-Pat-1234!",
            false,
            false,
        )
        .unwrap();
    let bob = state
        .auth
        .create_user(
            state.next_id(),
            root_id.clone(),
            "bob-pat".to_owned(),
            "bob-pat@example.test".to_owned(),
            "Bob PAT".to_owned(),
            "Pass-Bob-Pat-1234!",
            false,
            false,
        )
        .unwrap();
    let both_role = state
        .rbac
        .create_role(
            state.next_id(),
            root_id.clone(),
            "PAT Draft Editor".to_owned(),
            String::new(),
            vec![
                "api.use".to_owned(),
                "recommendation.apply".to_owned(),
                "policy.edit_draft".to_owned(),
            ],
            false,
            false,
            None,
        )
        .unwrap();
    for uid in [&alice.id, &bob.id] {
        state
            .rbac
            .grant_binding(
                RoleBinding {
                    id: state.next_id().to_string(),
                    principal_id: uid.clone(),
                    role_id: both_role.id.clone(),
                    scope: RoleScope {
                        tenant_id: root_id.clone(),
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
    }
    let (_, alice_pat_raw) = state
        .api_auth
        .create_pat(
            &alice.id,
            &root_id,
            crate::api_auth::NewPersonalToken {
                name: "alice-pd-pat".to_owned(),
                scopes: vec![
                    "api.use".to_owned(),
                    "recommendation.apply".to_owned(),
                    "policy.edit_draft".to_owned(),
                ],
                expires_in_days: Some(7),
                ..crate::api_auth::NewPersonalToken::default()
            },
            now,
        )
        .unwrap();
    let (_, bob_pat_raw) = state
        .api_auth
        .create_pat(
            &bob.id,
            &root_id,
            crate::api_auth::NewPersonalToken {
                name: "bob-pd-pat".to_owned(),
                scopes: vec![
                    "api.use".to_owned(),
                    "recommendation.apply".to_owned(),
                    "policy.edit_draft".to_owned(),
                ],
                expires_in_days: Some(7),
                ..crate::api_auth::NewPersonalToken::default()
            },
            now,
        )
        .unwrap();
    let alice_pat = format!("Bearer {}", alice_pat_raw.expose());
    let bob_pat = format!("Bearer {}", bob_pat_raw.expose());

    // Alice holds the checkout lock on pol_b under her user ID.
    state
        .policies
        .acquire_lock(
            &root_id,
            &pol_b.id,
            &alice.id,
            &alice.display_name,
            now,
            DEFAULT_LOCK_TTL_SECS,
        )
        .unwrap();

    // Bob's PAT is blocked by Alice's lock (409 Conflict).
    let (st_bob_locked, _) = send_json(
        &app,
        Request::post(format!(
            "/api/v1/privilege-discovery/recommendations/{acme_id}/draft-rule"
        ))
        .header(header::AUTHORIZATION, &bob_pat)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(json!({ "policy_id": pol_b.id }).to_string()))
        .unwrap(),
    )
    .await;
    assert_eq!(st_bob_locked, StatusCode::CONFLICT);

    // Alice's PAT resolves via person_behind(&principal.id) to alice.id and succeeds!
    let (st_alice_ok, _) = send_json(
        &app,
        Request::post(format!(
            "/api/v1/privilege-discovery/recommendations/{acme_id}/draft-rule"
        ))
        .header(header::AUTHORIZATION, &alice_pat)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(json!({ "policy_id": pol_b.id }).to_string()))
        .unwrap(),
    )
    .await;
    assert_eq!(st_alice_ok, StatusCode::CREATED);
    assert_eq!(
        state
            .policies
            .active_draft(&root_id, &pol_b.id)
            .unwrap()
            .editor_id,
        alice.id
    );
}
