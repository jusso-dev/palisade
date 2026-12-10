use super::*;
use crate::apps::fixture::{Rec, sha};
use crate::enrol::dev::{DEV_TENANT, DevServer};
use palisade_proto::comms::repo::{IdentityUpload, LibVersion, Trigger};
use serde_json::Value;

pub(super) async fn post(app: &Router, path: &str, body: Value) -> Value {
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/dev/v1/recommendations/{path}"))
                .header("content-type", "application/json")
                .body(Body::from(body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
        .await
        .unwrap();
    assert_eq!(
        status,
        StatusCode::OK,
        "{}",
        String::from_utf8_lossy(&bytes)
    );
    serde_json::from_slice(&bytes).unwrap()
}

#[tokio::test]
async fn default_server_replays_and_explains_each_application_part() {
    let dir = std::env::temp_dir().join(format!("palisade-recommend-{}", new_uuid7(ts()).unwrap()));
    let server = DevServer::create_with_clock(
        &dir,
        &["localhost".parse().unwrap()],
        Default::default(),
        Arc::new(FixedClock(ts())),
    )
    .unwrap();
    let tenant = TenantId(DEV_TENANT.parse().unwrap());
    let host = HostId(uuid(2));
    // A signed executable and an unsigned helper share an installation and need distinct proposals.
    let signed = sha(1);
    let unsigned = sha(2);
    server.repo.put_identity(
        tenant,
        host,
        &IdentityUpload {
            sha256: signed,
            trigger: Trigger::Inventory,
            content: Rec::pe(signed, "exe")
                .signed("Vendor", "Suite")
                .product("Vendor", "Suite", "1.0.0.0")
                .content(),
            observation: None,
            refresh: false,
        },
        LibVersion::new("0.1.0").unwrap(),
        ts(),
    );
    for (i, hash, path) in [
        (0, signed, r"C:\\Program Files\\Suite\\main.exe"),
        (1, unsigned, r"C:\\Program Files\\Suite\\helper.exe"),
        (2, unsigned, r"C:\\Program Files\\Suite\\helper.exe"),
    ] {
        server
            .events
            .store(
                tenant,
                host,
                &make_exec(
                    tenant,
                    host,
                    u64::from(i),
                    uuid(10 + i),
                    &hash.to_string(),
                    path,
                ),
            )
            .unwrap();
    }
    let app = server.recommendation_routes();
    let run = post(&app, "run", json!({"min_executions":1})).await;
    assert_eq!(run["generated"], 2, "{run}");
    let items = run["stored_items"].as_array().unwrap();
    assert_eq!(items.len(), 2);
    let cluster = items[0]["cluster"].as_str().unwrap();
    assert_eq!(items[1]["cluster"], cluster);
    let id = cluster.strip_prefix("app:").unwrap();
    let investigation = post(
        &app,
        "investigate",
        json!({"target":{"kind":"application","id":id}}),
    )
    .await;
    let parts = investigation["result"]["recommendations"]
        .as_array()
        .unwrap();
    assert_eq!(parts.len(), 2);
    for rec in parts {
        let item = items.iter().find(|item| item["key"] == rec["key"]).unwrap();
        let files = &rec["evidence"]["files"];
        assert_eq!(item["files"], *files);
        let own_runs = if *files == json!([signed]) {
            1
        } else {
            assert_eq!(*files, json!([unsigned]));
            2
        };
        assert_eq!(rec["simulation"]["events"], 3);
        assert_eq!(rec["simulation"]["newly_allowed"], own_runs);
        assert_eq!(rec["simulation"]["outside"], json!([]));
        assert_eq!(rec["simulation"], item["simulation"]);
        assert_eq!(rec["guardrails"], item["guardrails"]);
        assert_eq!(item["status"], "held");
        assert_eq!(item["approvals"], json!([]));
        assert!(item["change"].is_null());
        assert!(
            rec["explanation"]
                .as_str()
                .unwrap()
                .contains(&format!("Covers {own_runs} execution"))
        );
        assert_eq!(item["explanation"], rec["explanation"]);
        assert!(rec.get("generated_explanation").is_none());
        assert!(item.get("generated_explanation").is_none());
    }
    assert_eq!(investigation["simulation"], parts[0]["simulation"]);
    assert_eq!(investigation["guardrails"], parts[0]["guardrails"]);
    drop(app);
    drop(server);
    std::fs::remove_dir_all(dir).unwrap();
}

// An attempted connection terminates the child even if a provider ignores the error.
#[cfg(target_os = "macos")]
#[test]
fn default_explanation_routes_make_no_outbound_connections() {
    use std::os::unix::process::ExitStatusExt as _;
    use std::process::Command;
    let sandbox = || {
        let mut cmd = Command::new("/usr/bin/sandbox-exec");
        cmd.args([
            "-p",
            "(version 1)(allow default)(deny network-outbound (with send-signal SIGKILL))",
        ]);
        cmd
    };
    let control = sandbox()
        .args(["/usr/bin/nc", "-w", "1", "127.0.0.1", "9"])
        .status()
        .unwrap();
    assert_eq!(control.signal(), Some(9));
    let child = sandbox().arg(std::env::current_exe().unwrap())
        .args(["--exact", "recommend::routes::tests::every_recommendation::default_server_replays_and_explains_each_application_part"])
        .output().unwrap();
    let output = String::from_utf8_lossy(&child.stdout);
    assert!(
        child.status.success() && output.contains("1 passed"),
        "{:?}: {output} {}",
        child.status,
        String::from_utf8_lossy(&child.stderr)
    );
}

#[tokio::test]
async fn configured_explanation_survives_review_intake_as_advisory_text() {
    use crate::recommend::{ExplanationMetadata, GeneratedExplanation};

    #[derive(Debug)]
    struct Provider;
    impl ExplanationProvider for Provider {
        fn provider_name(&self) -> &str {
            "test"
        }

        fn explain(&self, meta: &ExplanationMetadata) -> Result<GeneratedExplanation, String> {
            Ok(GeneratedExplanation {
                label: String::new(),
                text: meta.key.clone(),
            })
        }
    }
    let tenant = TenantId(uuid(1));
    let host = HostId(uuid(2));
    let hash = sha(3);
    let state = dev_state(tenant, Arc::default());
    state
        .events
        .store(
            tenant,
            host,
            &make_exec(
                tenant,
                host,
                0,
                uuid(1),
                &hash.to_string(),
                r"C:\\Program Files\\Suite\\main.exe",
            ),
        )
        .unwrap();
    let mut enabled = state.clone();
    enabled.explain_provider = Some(Arc::new(Provider));
    let app = enabled.routes();
    let run = post(&app, "run", json!({"min_executions":1})).await;
    let item = &run["stored_items"][0];
    let inv = post(
        &app,
        "investigate",
        json!({"target":{"kind":"file","sha256":hash}}),
    )
    .await;
    for rec in [item, &inv["result"]["recommendations"][0]] {
        assert_eq!(rec["generated_explanation"]["label"], "Generated by test");
        assert_eq!(rec["generated_explanation"]["text"], rec["key"]);
        assert_ne!(rec["explanation"], rec["key"]);
    }
    assert_eq!(item["status"], "held");
    assert_eq!(item["approvals"], json!([]));
    let disabled = post(&state.routes(), "run", json!({"min_executions":1})).await;
    let refreshed = &disabled["stored_items"][0];
    assert_eq!(refreshed["id"], item["id"]);
    assert_eq!(refreshed["explanation"], item["explanation"]);
    assert!(refreshed.get("generated_explanation").is_none());
}

#[test]
fn failed_replay_carries_the_cause_into_manual_review() {
    use crate::apps::fixture::{Ev, at, ids};
    let ev = Ev::default()
        .file(
            &Rec::pe(sha(1), "exe"),
            r"C:\Program Files\Suite\main.exe",
            &[1, 2],
        )
        .runs(sha(1), 1, 3)
        .runs(sha(1), 2, 3)
        .build();
    let rec = recommend(&ev, &[], None, &Config::default(), at(0), &mut ids())
        .recommendations
        .pop()
        .unwrap();
    let destination = Destination::default();
    let mut policy = empty_baseline_policy().unwrap().into_document();
    policy.policy.revision = u64::MAX;
    let baseline = policy.validate().unwrap();
    let simulation = replay_proposal(
        &rec,
        None,
        &baseline,
        &destination,
        guard::Replay {
            events: &[],
            evidence: Some(&ev),
        },
        &mut ids(),
    );
    assert_eq!(
        simulation.error.as_deref(),
        Some("the policy is at its last revision")
    );
    let guardrails = guard::check(
        &rec,
        &guard::Context {
            evidence: &ev,
            current: None,
            destination: &destination,
            simulation: Some(&simulation),
            catalogue: None,
            malicious_files: None,
            provenance: None,
            reference_baseline: None,
            reputation: None,
        },
        &Settings::default(),
    );
    assert!(guardrails.iter().any(
        |finding| finding.id == guard::GuardId::SimulationUnavailable
            && finding.severity == Severity::Hold
            && finding.message.contains("last revision")
    ));
    let intake = review::intake(
        &[],
        &[Checked {
            recommendation: &rec,
            simulation: Some(simulation),
            guardrails,
            destination,
        }],
        uuid(1),
        at(0),
        &mut ids(),
    );
    assert_eq!(intake.items[0].status, Status::Held);
    assert!(intake.items[0].simulation.as_ref().unwrap().error.is_some());
}
