//! Unit and HTTP integration tests for server-side GitOps sync, console
//! locking, break-glass drift, signed commits, console approvals, and inbound
//! HMAC push webhooks (#193).

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::sync::Arc;

use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use http_body_util::BodyExt as _;
use palisade_policy::gitops::layout::{ScaffoldOptions, scaffold_repo};
use palisade_policy::gitops::plan::ResourceKind;
use serde_json::{Value, json};
use tower::ServiceExt as _;

use crate::mgmt::MgmtState;
use crate::mgmt::routes::router;
use crate::token::CreateTokenRequest;
use palisade_proto::events::TenantId;

use super::store::{
    AllowedSigner, CommitSignature, ConsoleApprovalMode, ConsoleApprovalOutcome, CreateSourceInput,
    DEFAULT_SYNC_INTERVAL_SECS, DriftResolutionMode, FetchedCommit, GitOpsError, GitOpsService,
    InMemoryGitFetcher, MAX_SIGNATURE_HEADER_LEN, MAX_SUGGESTED_PATCHES_PER_SOURCE,
    PolicySourceKind, SignerKeyKind, SyncStatus, compute_github_hmac_hex,
    compute_palisade_hmac_hex,
};

fn issue_admin_bearer(state: &MgmtState, perms: Vec<&str>) -> String {
    let scopes = if perms.is_empty() {
        vec!["*".to_owned()]
    } else {
        perms.into_iter().map(str::to_owned).collect()
    };
    let issued = state
        .api_tokens
        .issue(
            CreateTokenRequest {
                tenant: TenantId(state.root_tenant_id),
                env: "test".to_owned(),
                scopes,
                description: "gitops test admin".to_owned(),
                created_by: "gitops-test".to_owned(),
                expires_at: None,
            },
            state.clock.now(),
        )
        .unwrap();
    format!("Bearer {}", issued.token.expose())
}

async fn send_req(
    app: &axum::Router,
    method: Method,
    uri: &str,
    auth: Option<&str>,
    extra_headers: &[(&str, &str)],
    body: Option<Value>,
) -> (StatusCode, Value) {
    let mut builder = Request::builder().method(method).uri(uri);
    if let Some(a) = auth {
        builder = builder.header(header::AUTHORIZATION, a);
    }
    for (k, v) in extra_headers {
        builder = builder.header(*k, *v);
    }
    let req_body = match body {
        Some(v) => {
            builder = builder.header(header::CONTENT_TYPE, "application/json");
            Body::from(serde_json::to_vec(&v).unwrap())
        }
        None => Body::empty(),
    };
    let resp = app
        .clone()
        .oneshot(builder.body(req_body).unwrap())
        .await
        .unwrap();
    let status = resp.status();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let json_val = serde_json::from_slice(&bytes)
        .unwrap_or_else(|_| Value::String(String::from_utf8_lossy(&bytes).into_owned()));
    (status, json_val)
}

fn sample_commit(sha: &str, files: BTreeMap<String, String>) -> FetchedCommit {
    FetchedCommit {
        sha: sha.to_owned(),
        author: "Alice Example <alice@example.internal>".to_owned(),
        message: "Update workstation baseline".to_owned(),
        pr_url: Some("https://forge.example.internal/org/policy/pull/193".to_owned()),
        signature: None,
        files,
    }
}

fn make_ed25519_signer() -> (ring::signature::Ed25519KeyPair, String) {
    use ring::signature::{Ed25519KeyPair, KeyPair};
    let rng = ring::rand::SystemRandom::new();
    let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
    let kp = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
    let pub_hex: String = kp
        .public_key()
        .as_ref()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    (kp, format!("ed25519-hex:{pub_hex}"))
}

fn sign_commit_ed25519(
    commit: &mut FetchedCommit,
    key_id: &str,
    kp: &ring::signature::Ed25519KeyPair,
) {
    let payload = format!("tree {} parent 0000", commit.sha);
    let sig = kp.sign(payload.as_bytes());
    let sig_hex: String = sig.as_ref().iter().map(|b| format!("{b:02x}")).collect();
    commit.signature = Some(CommitSignature {
        kind: SignerKeyKind::Ssh,
        key_id: key_id.to_owned(),
        payload,
        signature_blob: sig_hex,
    });
}

#[tokio::test]
async fn crud_secret_redaction_and_validation() {
    let state = MgmtState::for_tests();
    let app = router(state.clone());
    let bearer = issue_admin_bearer(&state, vec![]);

    // Reject interval < 60s.
    let (st, _) = send_req(
        &app,
        Method::POST,
        "/api/v1/gitops-sources",
        Some(&bearer),
        &[],
        Some(json!({
            "name": "too-fast",
            "repo_url": "https://git.example.internal/org/policy.git",
            "ref": "main",
            "env": "staging",
            "interval_secs": 30
        })),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);

    // Reject plaintext embedded credentials in repo_url.
    let (st, _) = send_req(
        &app,
        Method::POST,
        "/api/v1/gitops-sources",
        Some(&bearer),
        &[],
        Some(json!({
            "name": "embedded-creds",
            "repo_url": "https://user:pass@git.example.internal/org/policy.git",
            "ref": "main",
            "env": "staging"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);

    // Create valid source with credential_secret and webhook_secret -> neither returned!
    let (st, created) = send_req(
        &app,
        Method::POST,
        "/api/v1/gitops-sources",
        Some(&bearer),
        &[],
        Some(json!({
            "name": "prod-policy",
            "repo_url": "https://git.example.internal/org/policy.git",
            "ref": "refs/heads/main",
            "path": "",
            "env": "prod",
            "credential_ref": "vault://gitops/deploy-key",
            "credential_secret": "TEST-ONLY-deploy-secret-value",
            "webhook_secret": "TEST-ONLY-webhook-secret-value",
            "prune": true,
            "auto_deploy": false
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let raw_str = serde_json::to_string(&created).unwrap();
    assert!(!raw_str.contains("deploy-secret-value"));
    assert!(!raw_str.contains("webhook-secret-value"));
    assert_eq!(created["has_credentials"], true);
    assert_eq!(created["webhook_secret_configured"], true);
    assert_eq!(created["interval_secs"], 300);
    let id = created["id"].as_str().unwrap().to_owned();

    // GET & LIST never expose secrets.
    let (st, fetched) = send_req(
        &app,
        Method::GET,
        &format!("/api/v1/gitops-sources/{id}"),
        Some(&bearer),
        &[],
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(fetched["id"], id);

    let (st, list) = send_req(
        &app,
        Method::GET,
        "/api/v1/gitops-sources",
        Some(&bearer),
        &[],
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(list["items"].as_array().unwrap().len(), 1);

    // PATCH pause -> sync fails with 409 Conflict -> resume.
    let (st, patched) = send_req(
        &app,
        Method::PATCH,
        &format!("/api/v1/gitops-sources/{id}"),
        Some(&bearer),
        &[],
        Some(json!({ "paused": true, "interval_secs": 120 })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(patched["status"], "paused");
    assert_eq!(patched["interval_secs"], 120);

    let (st, _) = send_req(
        &app,
        Method::POST,
        &format!("/api/v1/gitops-sources/{id}/sync"),
        Some(&bearer),
        &[],
        None,
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT);

    // DELETE removes source.
    let (st, deleted) = send_req(
        &app,
        Method::DELETE,
        &format!("/api/v1/gitops-sources/{id}"),
        Some(&bearer),
        &[],
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(deleted["deleted"], true);
}

#[tokio::test]
async fn pull_sync_signed_commits_break_glass_drift_and_auto_revert() {
    let state = MgmtState::for_tests();
    let fetcher = Arc::new(InMemoryGitFetcher::default());
    state.gitops.set_fetcher(Arc::clone(&fetcher) as Arc<_>);
    let app = router(state.clone());
    let bearer = issue_admin_bearer(&state, vec![]);
    let mut live_rx = state.subscribe_live_events();

    let (signer_kp, signer_pub) = make_ed25519_signer();
    let (st, src) = send_req(
        &app,
        Method::POST,
        "/api/v1/gitops-sources",
        Some(&bearer),
        &[],
        Some(json!({
            "name": "signed-prod",
            "repo_url": "ssh://git.example.internal/org/policy.git",
            "ref": "main",
            "env": "prod",
            "prune": true,
            "auto_deploy": true,
            "require_signed_commits": true,
            "allowed_signers": [{
                "id": "SHA256:alice-key",
                "kind": "ssh",
                "public_key": signer_pub,
                "label": "Alice"
            }]
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let source_id = src["id"].as_str().unwrap().to_owned();

    // 1. Unsigned commit MUST be rejected and emit gitops.sync_failed.
    let files = scaffold_repo(&ScaffoldOptions::default());
    fetcher.set_commit(
        "ssh://git.example.internal/org/policy.git",
        "main",
        sample_commit("1111111111111111111111111111111111111111", files.clone()),
    );
    let (st, failed) = send_req(
        &app,
        Method::POST,
        &format!("/api/v1/gitops-sources/{source_id}/sync"),
        Some(&bearer),
        &[],
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(failed["status"], "failed");
    assert!(
        failed["error"]
            .as_str()
            .unwrap()
            .contains("commit is not signed")
    );
    let ev = live_rx.try_recv().unwrap();
    assert_eq!(ev.event_type, "gitops.sync_failed");

    // 2. Signed commit succeeds, locks objects, records PolicyVersionSource, emits gitops.sync_succeeded.
    let mut signed = sample_commit("2222222222222222222222222222222222222222", files.clone());
    sign_commit_ed25519(&mut signed, "SHA256:alice-key", &signer_kp);
    fetcher.set_commit("ssh://git.example.internal/org/policy.git", "main", signed);

    let (st, ok_sync) = send_req(
        &app,
        Method::POST,
        &format!("/api/v1/gitops-sources/{source_id}/sync"),
        Some(&bearer),
        &[],
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(ok_sync["status"], "synced");
    assert_eq!(ok_sync["deployed"], true);
    assert_eq!(ok_sync["verified_signer"]["key_id"], "SHA256:alice-key");
    let ev = live_rx.try_recv().unwrap();
    assert_eq!(ev.event_type, "gitops.sync_succeeded");

    // Verify console lock banner and PolicyVersionSource provenance.
    let policy_id = "01936b2e-8c4a-7b3d-9f21-0a1b2c3d4e5f";
    let lock = state
        .gitops
        .object_lock(
            &state.root_tenant_id.to_string(),
            ResourceKind::Policy,
            policy_id,
        )
        .unwrap();
    assert_eq!(
        lock.banner,
        "Managed by Git: ssh://git.example.internal/org/policy.git@2222222222222222222222222222222222222222"
    );
    assert!(!lock.drifted);

    let history = state
        .gitops
        .version_history(&state.root_tenant_id.to_string());
    assert_eq!(history.len(), 1);
    assert_eq!(history[0].source.kind, PolicySourceKind::Gitops);
    assert_eq!(
        history[0].source.commit_sha.as_deref(),
        Some("2222222222222222222222222222222222222222")
    );
    assert!(history[0].source.pr_url.is_some());

    // 3. Break-glass edit without reason fails validation.
    let (st, _) = send_req(
        &app,
        Method::POST,
        &format!("/api/v1/gitops-sources/{source_id}/break-glass"),
        Some(&bearer),
        &[],
        Some(json!({
            "kind": "policy",
            "id": policy_id,
            "reason": "   ",
            "new_spec": {"id": policy_id, "name": "Workstation Baseline", "mode": "audit"}
        })),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);

    // 4. Audited break-glass edit marks drifted and emits gitops.drift_detected.
    let (st, bg) = send_req(
        &app,
        Method::POST,
        &format!("/api/v1/gitops-sources/{source_id}/break-glass"),
        Some(&bearer),
        &[],
        Some(json!({
            "kind": "policy",
            "id": policy_id,
            "reason": "INC-9001 emergency audit fallback",
            "new_spec": {
                "id": policy_id,
                "name": "Workstation Baseline",
                "mode": "audit",
                "rules": []
            }
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(bg["lock"]["drifted"], true);
    assert_eq!(
        bg["lock"]["break_glass_reason"],
        "INC-9001 emergency audit fallback"
    );
    let ev = live_rx.try_recv().unwrap();
    assert_eq!(ev.event_type, "gitops.drift_detected");

    // 5. GET /drift reports field diffs and canonical YAML patch export.
    let (st, drift_resp) = send_req(
        &app,
        Method::GET,
        &format!("/api/v1/gitops-sources/{source_id}/drift"),
        Some(&bearer),
        &[],
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(drift_resp["drift"]["drifted"].as_array().unwrap().len(), 1);
    assert!(
        drift_resp["drift_patch_yaml"]
            .as_str()
            .unwrap()
            .contains("set_mode: audit")
    );

    // 6. Next sync reverts drifted object back to Git HEAD (`mode: enforce` in prod overlay)!
    let (st, revert_sync) = send_req(
        &app,
        Method::POST,
        &format!("/api/v1/gitops-sources/{source_id}/sync"),
        Some(&bearer),
        &[],
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(revert_sync["status"], "synced");
    let lock_after = state
        .gitops
        .object_lock(
            &state.root_tenant_id.to_string(),
            ResourceKind::Policy,
            policy_id,
        )
        .unwrap();
    assert!(!lock_after.drifted);
    let live_pol = state
        .gitops
        .list_live_objects(&state.root_tenant_id.to_string())
        .into_iter()
        .find(|o| o.id == policy_id)
        .unwrap();
    assert_eq!(live_pol.spec["mode"], "enforce");
}

#[tokio::test]
async fn inbound_hmac_webhook_lint_blocking_and_console_approval_modes() {
    let state = MgmtState::for_tests();
    let fetcher = Arc::new(InMemoryGitFetcher::default());
    state.gitops.set_fetcher(Arc::clone(&fetcher) as Arc<_>);
    let app = router(state.clone());
    let bearer = issue_admin_bearer(&state, vec![]);

    let webhook_secret = "TEST-ONLY-hmac-webhook-secret";
    let (st, src) = send_req(
        &app,
        Method::POST,
        "/api/v1/gitops-sources",
        Some(&bearer),
        &[],
        Some(json!({
            "name": "webhook-staging",
            "repo_url": "https://git.example.internal/org/policy.git",
            "ref": "refs/heads/main",
            "env": "staging",
            "webhook_secret": webhook_secret,
            "console_approval_mode": { "mode": "suggested_patch_queue" }
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let source_id = src["id"].as_str().unwrap().to_owned();

    let files = scaffold_repo(&ScaffoldOptions::default());
    fetcher.set_commit(
        "https://git.example.internal/org/policy.git",
        "refs/heads/main",
        sample_commit("3333333333333333333333333333333333333333", files.clone()),
    );

    let payload = json!({
        "ref": "refs/heads/main",
        "after": "3333333333333333333333333333333333333333",
        "pusher": "ci-bot"
    });
    let payload_bytes = serde_json::to_vec(&payload).unwrap();

    // 1. Missing HMAC header -> 401 Unauthorized (no Bearer auth needed on public hook!).
    let (st, _) = send_req(
        &app,
        Method::POST,
        &format!("/api/v1/gitops-sources/{source_id}/hooks"),
        None,
        &[],
        Some(payload.clone()),
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);

    // 2. Valid X-Palisade-Signature triggers pull sync -> 200 OK synced.
    let now = state.now_secs();
    let pal_sig = format!(
        "t={now},v1={}",
        compute_palisade_hmac_hex(webhook_secret.as_bytes(), now, &payload_bytes)
    );
    let (st, hook_ok) = send_req(
        &app,
        Method::POST,
        &format!("/api/v1/gitops-sources/{source_id}/hooks"),
        None,
        &[("x-palisade-signature", &pal_sig)],
        Some(payload.clone()),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(hook_ok["status"], "synced");
    assert_eq!(hook_ok["pending_manual_deploy"], true);

    // 3. Valid X-Hub-Signature-256 on another branch is cleanly ignored.
    let other_payload = json!({
        "ref": "refs/heads/feature-x",
        "after": "4444444444444444444444444444444444444444"
    });
    let other_bytes = serde_json::to_vec(&other_payload).unwrap();
    let hub_sig = format!(
        "sha256={}",
        compute_github_hmac_hex(webhook_secret.as_bytes(), &other_bytes)
    );
    let (st, ignored) = send_req(
        &app,
        Method::POST,
        &format!("/api/v1/gitops-sources/{source_id}/hooks"),
        None,
        &[("x-hub-signature-256", &hub_sig)],
        Some(other_payload),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(ignored["ignored"], true);

    // 4. Commit with PAL2001 user-writable allow rule fails lint and blocks sync!
    let mut bad_files = files.clone();
    bad_files.insert(
        "policies/baseline.yaml".to_owned(),
        "\
id: 01936b2e-8c4a-7b3d-9f21-0a1b2c3d4e5f
name: Workstation Baseline
mode: audit
rules:
  - id: r-bad
    action: allow
    rule_type: path
    match_value: \"%UserProfile%\\\\Downloads\\\\*\"
    owner: dev
    justification: risky
"
        .to_owned(),
    );
    fetcher.set_commit(
        "https://git.example.internal/org/policy.git",
        "refs/heads/main",
        sample_commit("5555555555555555555555555555555555555555", bad_files),
    );
    let (st, lint_fail) = send_req(
        &app,
        Method::POST,
        &format!("/api/v1/gitops-sources/{source_id}/sync"),
        Some(&bearer),
        &[],
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(lint_fail["status"], "failed");
    assert!(lint_fail["error"].as_str().unwrap().contains("PAL2001"));

    // 5. Console-approved rule queued as suggested patch and exported as JSON + YAML.
    let tid = state.root_tenant_id.to_string();
    let queued = state
        .gitops
        .record_console_approval_rule(
            &tid,
            &source_id,
            "sug-1".to_owned(),
            "01936b2e-8c4a-7b3d-9f21-0a1b2c3d4e5f",
            "r-console-1",
            json!({"id": "r-console-1", "action": "allow", "rule_type": "hash", "match_value": "abcd"}),
            "helpdesk-1",
            "Ticket INC-42",
            now,
        )
        .unwrap();
    assert!(matches!(
        queued,
        ConsoleApprovalOutcome::QueuedSuggestedPatch(_)
    ));

    let (st, sug_json) = send_req(
        &app,
        Method::GET,
        &format!("/api/v1/gitops-sources/{source_id}/suggested-patches"),
        Some(&bearer),
        &[],
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(sug_json["items"].as_array().unwrap().len(), 1);
    assert!(
        sug_json["patch_yaml"]
            .as_str()
            .unwrap()
            .contains("add_rules:")
    );

    let (st, sug_yaml) = send_req(
        &app,
        Method::GET,
        &format!("/api/v1/gitops-sources/{source_id}/suggested-patches?format=yaml"),
        Some(&bearer),
        &[],
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(
        sug_yaml
            .as_str()
            .unwrap()
            .contains("target_id: 01936b2e-8c4a-7b3d-9f21-0a1b2c3d4e5f")
    );

    // 6. Switch to UnmanagedRuleGroup mode -> console approval creates unmanaged rule group
    //    which survives GitOps sync with prune=true!
    let (st, _) = send_req(
        &app,
        Method::PATCH,
        &format!("/api/v1/gitops-sources/{source_id}"),
        Some(&bearer),
        &[],
        Some(json!({
            "prune": true,
            "console_approval_mode": {
                "mode": "unmanaged_rule_group",
                "rule_group_name": "Console Additions"
            }
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    let added = state
        .gitops
        .record_console_approval_rule(
            &tid,
            &source_id,
            "sug-2".to_owned(),
            "01936b2e-8c4a-7b3d-9f21-0a1b2c3d4e5f",
            "r-console-2",
            json!({"id": "r-console-2", "action": "allow", "rule_type": "hash", "match_value": "ef01"}),
            "helpdesk-2",
            "Ticket INC-43",
            now,
        )
        .unwrap();
    assert!(matches!(
        added,
        ConsoleApprovalOutcome::AddedToUnmanagedRuleGroup { .. }
    ));

    // Restore valid commit and sync with prune=true -> unmanaged console additions remain intact!
    fetcher.set_commit(
        "https://git.example.internal/org/policy.git",
        "refs/heads/main",
        sample_commit("6666666666666666666666666666666666666666", files),
    );
    let sync_out = state.gitops.sync_source(&tid, &source_id, now).unwrap();
    assert_eq!(sync_out.status, SyncStatus::Synced);
    let live_ids: Vec<String> = state
        .gitops
        .list_live_objects(&tid)
        .into_iter()
        .map(|o| o.id)
        .collect();
    assert!(
        live_ids.contains(&"console-additions-01936b2e-8c4a-7b3d-9f21-0a1b2c3d4e5f".to_owned())
    );

    // Verify ReportOnly drift mode leaves status OutOfSync instead of overwriting.
    let _ = state.gitops.patch_source(
        &tid,
        &source_id,
        super::store::PatchSourceInput {
            drift_resolution: Some(DriftResolutionMode::ReportOnly),
            console_approval_mode: Some(ConsoleApprovalMode::SuggestedPatchQueue),
            ..Default::default()
        },
        now,
    );
    let _ = state
        .gitops
        .apply_break_glass_edit(
            &tid,
            &source_id,
            super::store::BreakGlassEditRequest {
                kind: ResourceKind::Policy,
                id: "01936b2e-8c4a-7b3d-9f21-0a1b2c3d4e5f".to_owned(),
                reason: "Inspect drift".to_owned(),
                new_spec: json!({"id": "01936b2e-8c4a-7b3d-9f21-0a1b2c3d4e5f", "mode": "enforce"}),
            },
            "admin",
            now,
        )
        .unwrap();
    let report_only = state.gitops.sync_source(&tid, &source_id, now).unwrap();
    assert_eq!(report_only.status, SyncStatus::OutOfSync);
    assert!(report_only.drift_detected.unwrap().is_drifted());
}

#[test]
fn ed25519_commit_signature_and_test_failure_gating() {
    use ring::rand::SystemRandom;
    use ring::signature::{Ed25519KeyPair, KeyPair as _};

    use super::store::{CommitSignatureVerifier as _, DefaultSignatureVerifier, GitOpsService};

    let rng = SystemRandom::new();
    let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
    let kp = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
    let pub_hex: String = kp
        .public_key()
        .as_ref()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();

    let payload = "tree abcdef parent 123456";
    let sig = kp.sign(payload.as_bytes());
    let sig_hex: String = sig.as_ref().iter().map(|b| format!("{b:02x}")).collect();

    let commit = FetchedCommit {
        sha: "7777777777777777777777777777777777777777".to_owned(),
        author: "Bob".to_owned(),
        message: "Signed with Ed25519".to_owned(),
        pr_url: None,
        signature: Some(CommitSignature {
            kind: SignerKeyKind::Ssh,
            key_id: "bob-ed25519".to_owned(),
            payload: payload.to_owned(),
            signature_blob: sig_hex,
        }),
        files: BTreeMap::new(),
    };

    let allowed = vec![AllowedSigner {
        id: "bob-ed25519".to_owned(),
        kind: SignerKeyKind::Ssh,
        public_key: format!("ed25519-hex:{pub_hex}"),
        label: Some("Bob".to_owned()),
    }];
    let verifier = DefaultSignatureVerifier;
    let verified = verifier.verify(&commit, &allowed).unwrap();
    assert_eq!(verified.key_id, "bob-ed25519");

    // Failing policy test under tests/ blocks pull sync.
    let svc = GitOpsService::default();
    let fetcher = Arc::new(InMemoryGitFetcher::default());
    svc.set_fetcher(Arc::clone(&fetcher) as Arc<_>);
    let mut files = scaffold_repo(&ScaffoldOptions::default());
    files.insert(
        "tests/gate.yaml".to_owned(),
        "cases:\n  - name: must_block\n    expect_pass: false\n".to_owned(),
    );
    fetcher.set_commit(
        "https://git.example.internal/org/policy.git",
        "main",
        sample_commit("8888888888888888888888888888888888888888", files),
    );
    let src = svc
        .create_source(
            "t1",
            "src-test".to_owned(),
            super::store::CreateSourceInput {
                id: Some("src-test".to_owned()),
                name: "test-gate".to_owned(),
                repo_url: "https://git.example.internal/org/policy.git".to_owned(),
                git_ref: "main".to_owned(),
                path: String::new(),
                env: "staging".to_owned(),
                credential_ref: None,
                credential_secret: None,
                interval_secs: None,
                webhook_secret: None,
                prune: false,
                auto_deploy: false,
                require_signed_commits: false,
                allowed_signers: Vec::new(),
                console_approval_mode: ConsoleApprovalMode::SuggestedPatchQueue,
                drift_resolution: DriftResolutionMode::RevertOnNextSync,
            },
            1_700_000_000,
        )
        .unwrap();
    let outcome = svc.sync_source("t1", &src.id, 1_700_000_005).unwrap();
    assert_eq!(outcome.status, SyncStatus::Failed);
    assert!(outcome.error.unwrap().contains("policy tests failed"));

    // Public-key HMAC forgery (`sig-hmac:`) must NEVER be accepted by DefaultSignatureVerifier.
    let pub_key_text = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAINotASecretPublicKey alice@example";
    let forged_payload = "tree deadbeef parent 0000";
    let forged_sha = "9999999999999999999999999999999999999999";
    let forged_msg = format!("{forged_sha}:{forged_payload}");
    let forged_tag = compute_github_hmac_hex(pub_key_text.as_bytes(), forged_msg.as_bytes());
    let forged_commit = FetchedCommit {
        sha: forged_sha.to_owned(),
        author: "Attacker".to_owned(),
        message: "Forged with public key HMAC".to_owned(),
        pr_url: None,
        signature: Some(CommitSignature {
            kind: SignerKeyKind::Ssh,
            key_id: "alice-ssh".to_owned(),
            payload: forged_payload.to_owned(),
            signature_blob: format!("sig-hmac:{forged_tag}"),
        }),
        files: BTreeMap::new(),
    };
    let ssh_allowed = vec![AllowedSigner {
        id: "alice-ssh".to_owned(),
        kind: SignerKeyKind::Ssh,
        public_key: pub_key_text.to_owned(),
        label: Some("Alice".to_owned()),
    }];
    assert!(
        verifier.verify(&forged_commit, &ssh_allowed).is_err(),
        "public-key HMAC forgery must be rejected"
    );

    // Cross-tenant source_id collisions must be rejected so another tenant cannot
    // hijack webhook routing or read/delete suggested patches.
    let iso_svc = GitOpsService::default();
    let iso_fetcher = Arc::new(InMemoryGitFetcher::default());
    iso_svc.set_fetcher(Arc::clone(&iso_fetcher) as Arc<_>);
    iso_fetcher.set_commit(
        "https://git.example.internal/org/tenant-a.git",
        "main",
        sample_commit(
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            scaffold_repo(&ScaffoldOptions::default()),
        ),
    );
    let make_input = |id: &str, name: &str, url: &str| super::store::CreateSourceInput {
        id: Some(id.to_owned()),
        name: name.to_owned(),
        repo_url: url.to_owned(),
        git_ref: "main".to_owned(),
        path: String::new(),
        env: "prod".to_owned(),
        credential_ref: None,
        credential_secret: None,
        interval_secs: None,
        webhook_secret: None,
        prune: false,
        auto_deploy: false,
        require_signed_commits: false,
        allowed_signers: Vec::new(),
        console_approval_mode: ConsoleApprovalMode::SuggestedPatchQueue,
        drift_resolution: DriftResolutionMode::RevertOnNextSync,
    };
    iso_svc
        .create_source(
            "tenant-a",
            "shared-id".to_owned(),
            make_input(
                "shared-id",
                "tenant-a-src",
                "https://git.example.internal/org/tenant-a.git",
            ),
            1_700_000_000,
        )
        .unwrap();
    iso_svc
        .sync_source("tenant-a", "shared-id", 1_700_000_001)
        .unwrap();
    iso_svc
        .record_console_approval_rule(
            "tenant-a",
            "shared-id",
            "sugg-1".to_owned(),
            "01936b2e-8c4a-7b3d-9f21-0a1b2c3d4e5f",
            "rule-1",
            json!({"id": "rule-1", "action": "allow"}),
            "alice",
            "approved",
            1_700_000_002,
        )
        .unwrap();

    // Tenant B cannot create a colliding source_id.
    let collision = iso_svc.create_source(
        "tenant-b",
        "shared-id".to_owned(),
        make_input(
            "shared-id",
            "tenant-b-src",
            "https://git.example.internal/org/tenant-b.git",
        ),
        1_700_000_003,
    );
    assert!(matches!(
        collision,
        Err(super::store::GitOpsError::Conflict(_))
    ));
    assert_eq!(
        iso_svc.tenant_for_source("shared-id").as_deref(),
        Some("tenant-a")
    );
    assert!(matches!(
        iso_svc.list_suggested_patches("tenant-b", "shared-id"),
        Err(super::store::GitOpsError::NotFound(_))
    ));
    assert_eq!(
        iso_svc
            .list_suggested_patches("tenant-a", "shared-id")
            .unwrap()
            .items
            .len(),
        1
    );
}

/// Suggested patches were once stored by source ID alone, under no tenant.
#[test]
fn patches_queued_by_an_earlier_release_stay_with_their_tenant() {
    use super::store::{CreateSourceInput, GitOpsError, GitOpsService};
    use palisade_policy::gitops::plan::SuggestedRulePatch;

    let svc = GitOpsService::default();
    let create = |tenant: &str, id: &str| {
        let input: CreateSourceInput = serde_json::from_value(json!({
            "name": id,
            "repo_url": "https://git.example.internal/org/policy.git",
            "ref": "main",
            "env": "prod",
        }))
        .unwrap();
        svc.create_source(tenant, id.to_owned(), input, 1_700_000_000)
    };
    create("tenant-a", "main-repo").unwrap();
    create("tenant-b", "other-repo").unwrap();
    let patch = |id: &str| {
        json!({
            "id": id, "policy_id": "p-1", "rule_id": "r-1", "rule": {"id": "r-1"},
            "reason": "approved", "approved_by": "alice", "created_at": "2026-01-01T00:00:00Z",
        })
    };
    let stored = |service: &GitOpsService| {
        let parts = service.parts();
        let part = parts.iter().find(|p| p.kind == "gitops_patch").unwrap();
        part.objects.export().unwrap().1
    };
    let load = |rows| {
        let parts = svc.parts();
        let part = parts.iter().find(|p| p.kind == "gitops_patch").unwrap();
        part.objects.replace(rows).unwrap();
    };
    let row = |source: &str, ids: &[&str]| {
        let patches: Vec<Value> = ids.iter().map(|id| patch(id)).collect();
        let body = serde_json::to_vec(&patches).unwrap();
        (source.to_owned(), Some(body))
    };
    // The source of the last row was deleted.
    load(vec![
        row("main-repo", &["old-1", "old-2"]),
        row("gone", &["lost"]),
    ]);
    let queued = |tenant: &str, source: &str| -> Vec<String> {
        let listed = svc.list_suggested_patches(tenant, source).unwrap();
        listed.items.into_iter().map(|p| p.id).collect()
    };
    assert_eq!(queued("tenant-a", "main-repo"), ["old-1", "old-2"]);
    assert!(queued("tenant-b", "other-repo").is_empty());
    assert!(matches!(
        svc.list_suggested_patches("tenant-b", "main-repo"),
        Err(GitOpsError::NotFound(_))
    ));
    assert_eq!(stored(&svc).len(), 2, "loading loses nothing");

    // The next patch stores the queue under its tenant, in the same order.
    svc.record_console_approval_rule(
        "tenant-a",
        "main-repo",
        "new".to_owned(),
        "p-1",
        "r-2",
        json!({"id": "r-2"}),
        "alice",
        "approved",
        1_700_000_001,
    )
    .unwrap();
    assert_eq!(queued("tenant-a", "main-repo"), ["old-1", "old-2", "new"]);
    let rows = stored(&svc);
    assert_eq!(rows.len(), 2);
    let owned: Vec<_> = rows.iter().filter(|r| r.tenant.is_some()).collect();
    assert_eq!(owned.len(), 1);
    assert_eq!(owned[0].tenant.as_deref(), Some("tenant-a"));
    // An earlier release reads every row as a list, so it still starts.
    for row in &rows {
        serde_json::from_slice::<Vec<SuggestedRulePatch>>(&row.body).unwrap();
    }
    load(rows.into_iter().map(|r| (r.key, Some(r.body))).collect());
    assert_eq!(queued("tenant-a", "main-repo"), ["old-1", "old-2", "new"]);

    // A new source does not inherit what an old one of that name left.
    create("tenant-b", "gone").unwrap();
    assert!(queued("tenant-b", "gone").is_empty());
}

#[tokio::test]
async fn unsigned_webhooks_cannot_flood_the_audit_log() {
    let state = MgmtState::for_tests();
    let app = router(state.clone());
    let bearer = issue_admin_bearer(&state, vec![]);
    let (st, body) = send_req(
        &app,
        Method::POST,
        "/api/v1/gitops-sources",
        Some(&bearer),
        &[],
        Some(json!({
            "name": "Main",
            "repo_url": "https://forge.example.internal/org/policy.git",
            "ref": "main",
            "env": "prod",
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{body}");
    let source_id = body["id"].as_str().unwrap().to_owned();
    let mut last = StatusCode::OK;
    for _ in 0..200 {
        let uri = format!("/api/v1/gitops-sources/{source_id}/hooks");
        last = send_req(&app, Method::POST, &uri, None, &[], Some(json!({})))
            .await
            .0;
    }
    assert_eq!(last, StatusCode::TOO_MANY_REQUESTS);
    let refused = state
        .audit
        .all_for_tenant(&state.root_tenant_id.to_string())
        .iter()
        .filter(|e| e.action == "gitops.webhook.rejected")
        .count();
    // A run that crosses a minute boundary may see two windows.
    assert!((60..=120).contains(&refused), "{refused}");
}

#[tokio::test]
async fn webhook_signature_hardening_rejects_extreme_timestamps_duplicates_and_oversized_headers() {
    let state = MgmtState::for_tests();
    let app = router(state.clone());
    let bearer = issue_admin_bearer(&state, vec![]);
    let now = state.now_secs();
    let secret = "gitops-hardened-webhook-secret";
    let (st, body) = send_req(
        &app,
        Method::POST,
        "/api/v1/gitops-sources",
        Some(&bearer),
        &[],
        Some(json!({
            "name": "Sig Hardening",
            "repo_url": "https://git.example.com/org/policy.git",
            "ref": "main",
            "env": "prod",
            "webhook_secret": secret,
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{body}");
    let source_id = body["id"].as_str().unwrap().to_owned();

    let payload = json!({ "ref": "refs/heads/other", "after": "abc123" });
    let payload_bytes = serde_json::to_vec(&payload).unwrap();
    let good_tag = compute_palisade_hmac_hex(secret.as_bytes(), now, &payload_bytes);
    let uri = format!("/api/v1/gitops-sources/{source_id}/hooks");

    // Extreme timestamps (i64::MIN / i64::MAX), duplicate t=, malformed segments,
    // > MAX_SIGNATURE_CANDIDATES v1= tags, and oversized headers must all return 401 without panicking.
    let too_many_v1 =
        format!("t={now},v1=deadbeef,v1=deadbeef,v1=deadbeef,v1=deadbeef,v1={good_tag}");
    let oversized = format!(
        "t={now},v1={good_tag},x={}",
        "a".repeat(MAX_SIGNATURE_HEADER_LEN)
    );
    for bad_hdr in [
        format!("t={},v1={good_tag}", i64::MIN),
        format!("t={},v1={good_tag}", i64::MAX),
        format!("t={now},t={now},v1={good_tag}"),
        format!("t={now},malformed,v1={good_tag}"),
        format!("t={now},,v1={good_tag}"),
        too_many_v1,
        oversized,
    ] {
        let (st, resp) = send_req(
            &app,
            Method::POST,
            &uri,
            None,
            &[("x-palisade-signature", &bad_hdr)],
            Some(payload.clone()),
        )
        .await;
        assert_eq!(st, StatusCode::UNAUTHORIZED, "header={bad_hdr}: {resp}");
    }

    // Valid header with up to MAX_SIGNATURE_CANDIDATES (rotated key fallback) still succeeds.
    let valid_rotated = format!("t={now},v1=0000,v1={good_tag}");
    let (st, resp) = send_req(
        &app,
        Method::POST,
        &uri,
        None,
        &[("x-palisade-signature", &valid_rotated)],
        Some(payload),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{resp}");
    assert_eq!(resp["ignored"], true);
}

#[tokio::test]
async fn patch_source_is_atomic_checks_duplicate_names_and_protects_credentials_on_origin_change() {
    let state = MgmtState::for_tests();
    let app = router(state.clone());
    let bearer = issue_admin_bearer(&state, vec![]);
    let tid = state.root_tenant_id.to_string();

    let (st, body) = send_req(
        &app,
        Method::POST,
        "/api/v1/gitops-sources",
        Some(&bearer),
        &[],
        Some(json!({
            "name": "Source Alpha",
            "repo_url": "https://git.example.com/org/alpha.git",
            "ref": "main",
            "env": "prod",
            "credential_secret": "pat-secret-alpha",
            "credential_ref": "vault://gitops/alpha",
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{body}");
    let src_a = body["id"].as_str().unwrap().to_owned();

    let (st, body) = send_req(
        &app,
        Method::POST,
        "/api/v1/gitops-sources",
        Some(&bearer),
        &[],
        Some(json!({
            "name": "Source Beta",
            "repo_url": "https://git.example.com/org/beta.git",
            "ref": "main",
            "env": "prod",
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{body}");
    let src_b = body["id"].as_str().unwrap().to_owned();

    // 1. Atomic PATCH failure: setting require_signed_commits without allowed_signers leaves src-a completely intact.
    let (st, _) = send_req(
        &app,
        Method::PATCH,
        &format!("/api/v1/gitops-sources/{src_a}"),
        Some(&bearer),
        &[],
        Some(json!({
            "name": "Mutated Name",
            "interval_secs": 900,
            "require_signed_commits": true
        })),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    let unchanged = state.gitops.get_source(&tid, &src_a).unwrap();
    assert_eq!(unchanged.name, "Source Alpha");
    assert_eq!(unchanged.interval_secs, DEFAULT_SYNC_INTERVAL_SECS);
    assert!(!unchanged.require_signed_commits);
    assert_eq!(unchanged.revision, 1);

    // 2. Duplicate source name on PATCH returns 409 Conflict and leaves src-b unchanged.
    let (st, _) = send_req(
        &app,
        Method::PATCH,
        &format!("/api/v1/gitops-sources/{src_b}"),
        Some(&bearer),
        &[],
        Some(json!({ "name": "source alpha", "interval_secs": 600 })),
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT);
    let unchanged_b = state.gitops.get_source(&tid, &src_b).unwrap();
    assert_eq!(unchanged_b.name, "Source Beta");
    assert_eq!(unchanged_b.interval_secs, DEFAULT_SYNC_INTERVAL_SECS);

    // 3. Same-origin path update keeps stored credential_secret & credential_ref.
    let (st, updated) = send_req(
        &app,
        Method::PATCH,
        &format!("/api/v1/gitops-sources/{src_a}"),
        Some(&bearer),
        &[],
        Some(json!({ "repo_url": "https://git.example.com/org/alpha-v2.git" })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{updated}");
    assert_eq!(updated["has_credentials"], true);
    assert_eq!(updated["credential_ref"], "vault://gitops/alpha");

    // 4. Changing host, port, or scheme without re-entering/clearing credential_secret is rejected.
    for (url, extra) in [
        ("https://attacker.example.org/org/alpha.git", json!({})),
        (
            "https://attacker.example.org/org/alpha.git",
            json!({ "credential_secret": "[REDACTED]" }),
        ),
        ("https://git.example.com:8443/org/alpha-v2.git", json!({})),
        ("ssh://git.example.com/org/alpha-v2.git", json!({})),
        // Re-entering secret without re-entering/clearing credential_ref also fails.
        (
            "https://other.example.org/org/alpha.git",
            json!({ "credential_secret": "new-pat" }),
        ),
    ] {
        let mut body = extra;
        body["repo_url"] = json!(url);
        let (st, resp) = send_req(
            &app,
            Method::PATCH,
            &format!("/api/v1/gitops-sources/{src_a}"),
            Some(&bearer),
            &[],
            Some(body),
        )
        .await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "url={url}: {resp}");
    }
    assert_eq!(
        state.gitops.get_source(&tid, &src_a).unwrap().repo_url,
        "https://git.example.com/org/alpha-v2.git"
    );

    // 5. Explicit clear allows changing origin and clears write-only secrets.
    let (st, cleared) = send_req(
        &app,
        Method::PATCH,
        &format!("/api/v1/gitops-sources/{src_a}"),
        Some(&bearer),
        &[],
        Some(json!({
            "repo_url": "https://new-forge.example.org/org/alpha.git",
            "credential_secret": "",
            "credential_ref": "",
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{cleared}");
    assert_eq!(cleared["has_credentials"], false);
    assert!(cleared.get("credential_ref").is_none());
}

#[test]
fn validate_repo_url_blocks_ssrf_control_chars_and_whitespace_and_caps_queues() {
    let svc = GitOpsService::default();
    for bad_url in [
        "https://169.254.169.254/latest/meta-data",
        "https://127.0.0.1/org/policy.git",
        "https://[::1]/org/policy.git",
        "https://[::ffff:169.254.169.254]/org/policy.git",
        "https://10.0.0.5/org/policy.git",
        "https://192.168.1.10/org/policy.git",
        "https://2130706433/org/policy.git",
        "https://localhost/org/policy.git",
        "https://sub.localhost./org/policy.git",
        "https://metadata.google.internal/org/policy.git",
        "ssh://127.0.0.1/org/policy.git",
        "ssh://git:secret@git.example.com/org/policy.git",
        "git@127.0.0.1:org/policy.git",
        "git@169.254.169.254:org/policy.git",
        "git@localhost:org/policy.git",
        "git@2130706433:org/policy.git",
        "https://git.example.com/org/policy.git\r\n",
        "https://git.example.com/org/my policy.git",
    ] {
        let res = svc.create_source(
            "t1",
            "s-bad".to_owned(),
            CreateSourceInput {
                id: None,
                name: "Bad".to_owned(),
                repo_url: bad_url.to_owned(),
                git_ref: "main".to_owned(),
                path: String::new(),
                env: "prod".to_owned(),
                credential_ref: None,
                credential_secret: None,
                interval_secs: None,
                webhook_secret: None,
                prune: false,
                auto_deploy: false,
                require_signed_commits: false,
                allowed_signers: Vec::new(),
                console_approval_mode: ConsoleApprovalMode::SuggestedPatchQueue,
                drift_resolution: DriftResolutionMode::RevertOnNextSync,
            },
            1_700_000_000,
        );
        assert!(
            matches!(res, Err(GitOpsError::Validation(_))),
            "expected Validation error for {bad_url:?}, got {res:?}"
        );
    }

    // Valid external HTTPS, SSH, and git@ URLs are accepted.
    for (idx, ok_url) in [
        "https://git.example.com/org/policy.git",
        "ssh://git@git.example.com/org/policy.git",
        "git@git.example.com:org/policy.git",
    ]
    .into_iter()
    .enumerate()
    {
        svc.create_source(
            "t1",
            format!("s-ok-{idx}"),
            CreateSourceInput {
                id: None,
                name: format!("Ok {idx}"),
                repo_url: ok_url.to_owned(),
                git_ref: "main".to_owned(),
                path: String::new(),
                env: "prod".to_owned(),
                credential_ref: None,
                credential_secret: None,
                interval_secs: None,
                webhook_secret: None,
                prune: false,
                auto_deploy: false,
                require_signed_commits: false,
                allowed_signers: Vec::new(),
                console_approval_mode: ConsoleApprovalMode::SuggestedPatchQueue,
                drift_resolution: DriftResolutionMode::RevertOnNextSync,
            },
            1_700_000_000,
        )
        .unwrap();
    }

    // Suggested patches queue is capped at MAX_SUGGESTED_PATCHES_PER_SOURCE (oldest evicted).
    for i in 0..(MAX_SUGGESTED_PATCHES_PER_SOURCE + 15) {
        let offset = i64::try_from(i).unwrap();
        svc.record_console_approval_rule(
            "t1",
            "s-ok-0",
            format!("sug-{i:04}"),
            "pol-1",
            &format!("rule-{i:04}"),
            json!({ "id": format!("rule-{i:04}") }),
            "approver",
            "approved",
            1_700_000_000 + offset,
        )
        .unwrap();
    }
    let patches = svc.list_suggested_patches("t1", "s-ok-0").unwrap();
    assert_eq!(patches.items.len(), MAX_SUGGESTED_PATCHES_PER_SOURCE);
    assert_eq!(patches.items.first().unwrap().id, "sug-0015");
    assert_eq!(
        patches.items.last().unwrap().id,
        format!("sug-{:04}", MAX_SUGGESTED_PATCHES_PER_SOURCE + 14)
    );
}

#[tokio::test]
async fn gitops_hardening_rejects_caller_chosen_id_and_caps_sources_per_tenant() {
    use super::store::MAX_SOURCES_PER_TENANT;

    // 1. HTTP create_source rejects caller-supplied `id` unconditionally (no cross-tenant oracle or squatting).
    let state = MgmtState::for_tests();
    let app = router(state.clone());
    let bearer = issue_admin_bearer(&state, vec![]);
    let (st_bad, body_bad) = send_req(
        &app,
        Method::POST,
        "/api/v1/gitops-sources",
        Some(&bearer),
        &[],
        Some(json!({
            "id": "caller-squatted-id",
            "name": "Squat Attempt",
            "repo_url": "https://git.example.com/org/policy.git",
            "ref": "main",
            "env": "prod",
        })),
    )
    .await;
    assert_eq!(st_bad, StatusCode::BAD_REQUEST, "{body_bad}");

    // 2. Store validates source IDs and enforces MAX_SOURCES_PER_TENANT independently per tenant.
    let svc = GitOpsService::default();
    let make = |name: String| CreateSourceInput {
        id: None,
        name,
        repo_url: "https://git.example.com/org/policy.git".to_owned(),
        git_ref: "main".to_owned(),
        path: String::new(),
        env: "prod".to_owned(),
        credential_ref: None,
        credential_secret: None,
        interval_secs: None,
        webhook_secret: None,
        prune: false,
        auto_deploy: false,
        require_signed_commits: false,
        allowed_signers: Vec::new(),
        console_approval_mode: ConsoleApprovalMode::SuggestedPatchQueue,
        drift_resolution: DriftResolutionMode::RevertOnNextSync,
    };
    for bad_id in ["", "has space", "../escape", "a/b", &"x".repeat(129)] {
        assert!(matches!(
            svc.create_source(
                "t1",
                bad_id.to_owned(),
                make("Bad".to_owned()),
                1_700_000_000
            ),
            Err(GitOpsError::Validation(_))
        ));
    }
    for i in 0..MAX_SOURCES_PER_TENANT {
        svc.create_source(
            "t1",
            format!("src-{i:03}"),
            make(format!("Source {i}")),
            1_700_000_000,
        )
        .unwrap();
    }
    assert!(matches!(
        svc.create_source(
            "t1",
            "src-overflow".to_owned(),
            make("Overflow".to_owned()),
            1_700_000_000,
        ),
        Err(GitOpsError::Conflict(_))
    ));
    // Another tenant is unaffected by t1's cap.
    svc.create_source(
        "t2",
        "src-other-tenant".to_owned(),
        make("Other".to_owned()),
        1_700_000_000,
    )
    .unwrap();
}
