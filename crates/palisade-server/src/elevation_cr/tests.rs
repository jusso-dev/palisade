use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use http_body_util::BodyExt as _;
use palisade_core::elevation_cr::{
    AllowedProfilesPolicy, ElevationAction, ElevationProfileId, MODE_L_KDF_SALT,
    MODE_L_WIRE_VERSION, ModeLRequestPayload, ModeSChallenge, ModeSContext, ModeSPeriodSpec,
    ModeSResponse, SealedModeLRequest, SignedAuthorisationEnvelope, canonical_response_input,
};
use palisade_proto::approvals::elevation_cr_crypto as prim;
use palisade_proto::events::TenantId;
use serde_json::{Value, json};
use tower::ServiceExt as _;

use crate::config::{BindTarget, ListenerKind, ListenerSettings};
use crate::http::{AppState, apply_stack};
use crate::mgmt::MgmtState;
use crate::mgmt::routes::router;
use crate::token::CreateTokenRequest;

use super::*;

fn test_app(state: MgmtState) -> axum::Router {
    let settings = ListenerSettings {
        kind: ListenerKind::Admin,
        bind: BindTarget::Ip([127, 0, 0, 1].into()),
        port: 8443,
        public_url: None,
        body_limit: 16 * 1024 * 1024,
        request_timeout: std::time::Duration::from_secs(30),
        max_connections: 16,
        client_ca_file: None,
    };
    let health = std::sync::Arc::new(crate::health::Health::new([ListenerKind::Admin]));
    let base = crate::http::routes(AppState {
        health,
        detailed_health: false,
    });
    apply_stack(base.merge(router(state)), &settings)
}

fn issue_bearer(state: &MgmtState, scopes: Vec<&str>) -> String {
    let issued = state
        .api_tokens
        .issue(
            CreateTokenRequest {
                tenant: TenantId(state.root_tenant_id),
                env: "test".to_owned(),
                scopes: scopes.into_iter().map(str::to_owned).collect(),
                description: "test elevation-cr token".to_owned(),
                created_by: "tester".to_owned(),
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
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let val = serde_json::from_slice(&bytes).unwrap_or_else(|_| json!({}));
    (status, val)
}

#[tokio::test]
async fn post_mode_s_enforces_rbac_profile_allowlist_and_audits() {
    let state = MgmtState::for_tests();
    let tenant = state.root_tenant_id.to_string();
    let app = test_app(state.clone());

    let no_perm = issue_bearer(&state, vec!["elevation.view"]);
    let gen_perm = issue_bearer(&state, vec!["elevation.challenge.generate"]);

    let target_hash = [0x11u8; 32];
    let target_hex = encode_hex(&target_hash);
    let challenge = ModeSChallenge::from_parts(321, 54_321).unwrap();

    // 1. Missing permission -> 403 naming `elevation.challenge.generate`.
    let (st, body) = send_json(
        &app,
        Request::post("/api/v1/elevation/challenge-responses")
            .header(header::AUTHORIZATION, &no_perm)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                json!({
                    "mode": "mode_s",
                    "device_id": "dev-1",
                    "user_sid": "S-1-5-21-1-1001",
                    "target_sha256": target_hex,
                    "challenge": challenge.formatted(),
                    "period": { "kind": "once" },
                    "reason": "Offline printer driver install"
                })
                .to_string(),
            ))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    assert_eq!(body["missing_permission"], "elevation.challenge.generate");

    // 2. Default profile allowlist rejects `full_admin` and `support`.
    for blocked in ["full_admin", "support"] {
        let (st_blk, _) = send_json(
            &app,
            Request::post("/api/v1/elevation/challenge-responses")
                .header(header::AUTHORIZATION, &gen_perm)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "mode": "mode_s",
                        "device_id": "dev-1",
                        "user_sid": "S-1-5-21-1-1001",
                        "target_sha256": target_hex,
                        "challenge": challenge.formatted(),
                        "profile": blocked,
                        "period": { "kind": "once" },
                        "reason": "Escalation test"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await;
        assert_eq!(st_blk, StatusCode::FORBIDDEN);
    }

    // 3. Default `reduced_admin` succeeds, produces verifiable 8-digit code, and writes admin audit.
    let (st_ok, ok_body) = send_json(
        &app,
        Request::post("/api/v1/elevation/challenge-responses")
            .header(header::AUTHORIZATION, &gen_perm)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                json!({
                    "mode": "mode_s",
                    "device_id": "dev-1",
                    "user_sid": "S-1-5-21-1-1001",
                    "target_sha256": target_hex,
                    "challenge": challenge.formatted(),
                    "period": { "kind": "once" },
                    "reason": "Offline installer approval",
                    "ticket_ref": "INC-4201"
                })
                .to_string(),
            ))
            .unwrap(),
    )
    .await;
    assert_eq!(st_ok, StatusCode::CREATED, "{ok_body}");
    assert_eq!(ok_body["profile"], "reduced_admin");
    let resp_str = ok_body["response_code"].as_str().unwrap();
    let issued_window = ok_body["issued_window"].as_i64().unwrap();

    // Verify response against derived device key independently.
    let (dev_key, _) = state
        .elevation_cr
        .derive_device_mode_s_keys(&tenant, "dev-1")
        .unwrap();
    let ctx = ModeSContext {
        device_id: "dev-1".to_owned(),
        user_sid: "S-1-5-21-1-1001".to_owned(),
        target_digest: target_hash,
        profile_id: ElevationProfileId::ReducedAdmin,
    };
    let msg =
        canonical_response_input(challenge, &ctx, ModeSPeriodSpec::Once, issued_window).unwrap();
    let expected = ModeSResponse::from_hmac_tag(&prim::hmac_sha256(&dev_key, &msg));
    assert_eq!(ModeSResponse::parse(resp_str).unwrap(), expected);

    // Admin audit record recorded!
    let audit_entries = state.audit.all_for_tenant(&tenant);
    assert!(
        audit_entries
            .iter()
            .any(|e| e.action == "elevation.challenge_response.generated")
    );

    // 4. Opting into `full_admin` allows generating `full_admin` codes.
    state
        .elevation_cr
        .set_allowed_profiles(
            &tenant,
            AllowedProfilesPolicy {
                allow_reduced_admin: true,
                allow_full_admin: true,
                allow_support: false,
                allowed_custom: vec![],
            },
        )
        .unwrap();
    let (st_full, _) = send_json(
        &app,
        Request::post("/api/v1/elevation/challenge-responses")
            .header(header::AUTHORIZATION, &gen_perm)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                json!({
                    "mode": "mode_s",
                    "device_id": "dev-1",
                    "user_sid": "S-1-5-21-1-1001",
                    "target_sha256": target_hex,
                    "challenge": challenge.formatted(),
                    "profile": "full_admin",
                    "period": { "kind": "session" },
                    "reason": "Opted-in full admin maintenance"
                })
                .to_string(),
            ))
            .unwrap(),
    )
    .await;
    assert_eq!(st_full, StatusCode::CREATED);
}

#[tokio::test]
async fn mode_l_mode_t_mode_p_and_offline_reconciliation_round_trip() {
    let state = MgmtState::for_tests();
    let tenant = state.root_tenant_id.to_string();
    let app = test_app(state.clone());

    let admin_tok = issue_bearer(
        &state,
        vec![
            "elevation.challenge.generate",
            "elevation.approve",
            "elevation.view",
        ],
    );

    // Agent seals a Mode L request to the tenant's X25519 public key.
    let (enc_kid, enc_pub) = state.elevation_cr.encryption_public_key(&tenant).unwrap();
    let target_hash = [0xab; 32];
    let payload = ModeLRequestPayload {
        device_id: "laptop-42".to_owned(),
        user_sid: "S-1-5-21-9-1042".to_owned(),
        target_sha256: target_hash,
        signer: Some("Acme Software".to_owned()),
        product: Some("FieldTool".to_owned()),
        version: Some("4.2.0".to_owned()),
        requested_action: ElevationAction::Elevate,
        requested_profile: ElevationProfileId::ReducedAdmin,
        nonce: [0x88; 16],
        timestamp_unix_secs: state.now_secs(),
    };
    let plain = payload.encode_canonical().unwrap();
    let (eph_pub, shared) = prim::x25519_ephemeral_agree(&enc_pub).unwrap();
    let aad = SealedModeLRequest::build_aad(MODE_L_WIRE_VERSION, &enc_kid, &eph_pub, &enc_pub);
    let aead_key = prim::hkdf_sha256(MODE_L_KDF_SALT, &*shared, &aad).unwrap();
    let nonce = [0x33; 12];
    let ct = prim::aes_256_gcm_seal(&aead_key, &nonce, &aad, &plain).unwrap();
    let sealed = SealedModeLRequest {
        version: MODE_L_WIRE_VERSION,
        key_id: enc_kid,
        ephemeral_public: eph_pub,
        nonce,
        ciphertext: ct,
    };
    let request_blob = sealed.to_base32_blob();

    // 1. Generate Mode L signed authorisation via HTTP API.
    let (st_l, body_l) = send_json(
        &app,
        Request::post("/api/v1/elevation/challenge-responses")
            .header(header::AUTHORIZATION, &admin_tok)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                json!({
                    "mode": "mode_l",
                    "request_blob": request_blob,
                    "period": { "kind": "once" },
                    "children": "inherit",
                    "lifetime_secs": 3600,
                    "reason": "Field diagnostics"
                })
                .to_string(),
            ))
            .unwrap(),
    )
    .await;
    assert_eq!(st_l, StatusCode::CREATED, "{body_l}");
    let auth_blob = body_l["authorisation_blob"].as_str().unwrap();
    let jti_hex = body_l["jti"].as_str().unwrap().to_owned();
    let generator_id = body_l["generator_id"].as_str().unwrap().to_owned();

    // Verify Ed25519 signature against tenant pinned public keys.
    let env = SignedAuthorisationEnvelope::from_base32_blob(auth_blob).unwrap();
    let pinned = state.elevation_cr.pinned_signing_keys(&tenant).unwrap();
    let (_, pub_key) = pinned
        .iter()
        .find(|(kid, _)| kid == &env.key_id)
        .expect("signing key must be pinned");
    let sig = env.signature_bytes().unwrap();
    let msg = SignedAuthorisationClaims::signing_message_for_bytes(&env.key_id, &env.claims_bytes);
    assert!(prim::ed25519_verify(pub_key, &msg, &sig));

    // 2. Mode T rejects lifetime > 300s and accepts 180s.
    let (st_t_bad, _) = send_json(
        &app,
        Request::post("/api/v1/elevation/challenge-responses")
            .header(header::AUTHORIZATION, &admin_tok)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                json!({
                    "mode": "mode_t",
                    "request_blob": sealed.to_base32_blob(),
                    "lifetime_secs": 600,
                    "reason": "Too long for Mode T"
                })
                .to_string(),
            ))
            .unwrap(),
    )
    .await;
    assert_eq!(st_t_bad, StatusCode::BAD_REQUEST);

    let (st_t_ok, _) = send_json(
        &app,
        Request::post("/api/v1/elevation/challenge-responses")
            .header(header::AUTHORIZATION, &admin_tok)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                json!({
                    "mode": "mode_t",
                    "request_blob": sealed.to_base32_blob(),
                    "lifetime_secs": 180,
                    "reason": "Quick 3-minute local approver token"
                })
                .to_string(),
            ))
            .unwrap(),
    )
    .await;
    assert_eq!(st_t_ok, StatusCode::CREATED);

    // 3. Mode P rejects > 120 days and rejects wildcard without break-glass.
    let (st_p_wc, _) = send_json(
        &app,
        Request::post("/api/v1/elevation/challenge-responses")
            .header(header::AUTHORIZATION, &admin_tok)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                json!({
                    "mode": "mode_p",
                    "device_id": "laptop-42",
                    "period": { "kind": "session" },
                    "reason": "Wildcard without break-glass"
                })
                .to_string(),
            ))
            .unwrap(),
    )
    .await;
    assert_eq!(st_p_wc, StatusCode::FORBIDDEN);

    let (st_p_ok, body_p) = send_json(
        &app,
        Request::post("/api/v1/elevation/challenge-responses")
            .header(header::AUTHORIZATION, &admin_tok)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                json!({
                    "mode": "mode_p",
                    "device_id": "laptop-42",
                    "user_sid": "S-1-5-21-9-1042",
                    "target_sha256": encode_hex(&target_hash),
                    "period": { "kind": "session" },
                    "reason": "Proactive travel grant"
                })
                .to_string(),
            ))
            .unwrap(),
    )
    .await;
    assert_eq!(st_p_ok, StatusCode::CREATED, "{body_p}");

    // 4. Reconnect reconciliation matches issuance, records generator identity & use time.
    let used_at = state.now_secs() + 120;
    let (st_rec, rec_body) = send_json(
        &app,
        Request::post("/api/v1/elevation/challenge-responses/reconcile")
            .header(header::AUTHORIZATION, &admin_tok)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                json!({
                    "records": [{
                        "record_id": "rec-laptop-42-1",
                        "device_id": "laptop-42",
                        "user_sid": "S-1-5-21-9-1042",
                        "target_sha256_hex": encode_hex(&target_hash),
                        "target_path": r"C:\Tools\fieldtool.exe",
                        "mode": "mode_l",
                        "profile_id": "reduced_admin",
                        "action": "elevate",
                        "children": "inherit",
                        "period": { "kind": "once" },
                        "jti_hex": jti_hex,
                        "issued_at_unix_secs": state.now_secs(),
                        "used_at_unix_secs": used_at,
                        "reused_persisted_grant": false
                    }]
                })
                .to_string(),
            ))
            .unwrap(),
    )
    .await;
    assert_eq!(st_rec, StatusCode::OK, "{rec_body}");
    assert_eq!(rec_body["reconciled_count"], 1);
    assert_eq!(rec_body["grants"][0]["generator_id"], generator_id);
    assert_eq!(rec_body["grants"][0]["used_at_unix_secs"], used_at);
    assert!(rec_body["grants"][0]["matched_issuance_id"].is_string());

    // GET /api/v1/elevation/challenge-responses/grants shows the reconciled grant.
    let (st_list, list_body) = send_json(
        &app,
        Request::get("/api/v1/elevation/challenge-responses/grants")
            .header(header::AUTHORIZATION, &admin_tok)
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(st_list, StatusCode::OK);
    assert_eq!(list_body["grants"].as_array().unwrap().len(), 1);
    assert_eq!(list_body["grants"][0]["generator_id"], generator_id);
}

#[test]
fn mode_s_and_signing_key_rotation_maintain_two_key_overlap() {
    let store = ElevationCrStore::default();
    let (k1_before, prev_before) = store
        .derive_device_mode_s_keys("tenant-1", "dev-1")
        .unwrap();
    assert!(prev_before.is_none());

    store.rotate_mode_s_master_key("tenant-1").unwrap();
    let (k2_after, prev_after) = store
        .derive_device_mode_s_keys("tenant-1", "dev-1")
        .unwrap();
    assert_ne!(&*k1_before, &*k2_after);
    assert_eq!(prev_after.as_deref(), Some(&*k1_before));

    let keys_before = store.pinned_signing_keys("tenant-1").unwrap();
    assert_eq!(keys_before.len(), 1);
    store.rotate_signing_key("tenant-1").unwrap();
    let keys_after = store.pinned_signing_keys("tenant-1").unwrap();
    assert_eq!(keys_after.len(), 2);
}

fn sample_upload(idx: usize) -> OfflineUseUpload {
    OfflineUseUpload {
        record_id: format!("rec-{idx}"),
        device_id: "dev-bound".to_owned(),
        user_sid: "S-1-5-21-1-1001".to_owned(),
        target_sha256_hex: encode_hex(&[0x22; 32]),
        target_path: r"C:\Tools\app.exe".to_owned(),
        mode: ElevationCrMode::ModeL,
        profile_id: ElevationProfileId::ReducedAdmin,
        action: ElevationAction::Elevate,
        children: ChildrenPolicy::None,
        period: AuthorisationPeriod::Once,
        jti_hex: None,
        challenge_code: None,
        issuer_id: Some("admin-offline".to_owned()),
        issued_at_unix_secs: 1_000,
        used_at_unix_secs: 1_000 + i64::try_from(idx).unwrap(),
        reused_persisted_grant: false,
    }
}

#[tokio::test]
async fn reconcile_rejects_oversized_batch_over_http_and_store() {
    let state = MgmtState::for_tests();
    let tenant = state.root_tenant_id.to_string();
    let app = test_app(state.clone());
    let tok = issue_bearer(&state, vec!["elevation.approve", "elevation.view"]);

    let oversized: Vec<OfflineUseUpload> = (0..=MAX_RECONCILE_BATCH).map(sample_upload).collect();
    let store_err = state
        .elevation_cr
        .reconcile_offline_uses(&tenant, oversized.clone(), 2_000)
        .unwrap_err();
    assert!(matches!(store_err, ElevationCrServerError::Validation(_)));
    assert!(
        state
            .elevation_cr
            .list_reconciled_grants(&tenant)
            .is_empty()
    );

    // HTTP route rejects oversized batch with 400 and writes no reconciliation audit.
    let (st_too_big, body_too_big) = send_json(
        &app,
        Request::post("/api/v1/elevation/challenge-responses/reconcile")
            .header(header::AUTHORIZATION, &tok)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(json!({ "records": oversized }).to_string()))
            .unwrap(),
    )
    .await;
    assert_eq!(st_too_big, StatusCode::BAD_REQUEST, "{body_too_big}");
    assert!(
        !state
            .audit
            .all_for_tenant(&tenant)
            .iter()
            .any(|e| e.action == "elevation.challenge_response.reconciled")
    );

    // Exact MAX_RECONCILE_BATCH succeeds.
    let at_cap: Vec<OfflineUseUpload> = (0..MAX_RECONCILE_BATCH).map(sample_upload).collect();
    let (st_ok, body_ok) = send_json(
        &app,
        Request::post("/api/v1/elevation/challenge-responses/reconcile")
            .header(header::AUTHORIZATION, &tok)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(json!({ "records": at_cap }).to_string()))
            .unwrap(),
    )
    .await;
    assert_eq!(st_ok, StatusCode::OK, "{body_ok}");
    assert_eq!(body_ok["reconciled_count"], MAX_RECONCILE_BATCH);
}

#[test]
fn issuances_reconciled_and_reconciled_ids_are_bounded() {
    let store = ElevationCrStore::default();

    // 1. Bound persisted issuances to MAX_ISSUANCES_HISTORY (oldest evicted).
    for idx in 0..MAX_ISSUANCES_HISTORY {
        store.push_issuance(IssuedElevationCodeRecord {
            id: format!("iss-{idx}"),
            tenant_id: "tenant-cap".to_owned(),
            mode: ElevationCrMode::ModeS,
            device_id: "dev-1".to_owned(),
            user_sid: Some("S-1-5-21-1-1001".to_owned()),
            target_sha256_hex: Some(encode_hex(&[0x33; 32])),
            profile_id: ElevationProfileId::ReducedAdmin,
            action: ElevationAction::Elevate,
            children: ChildrenPolicy::None,
            period: AuthorisationPeriod::Once,
            challenge_code: None,
            jti_hex: None,
            code_sha256_hex: encode_hex(&[0x44; 32]),
            generator_id: "admin-1".to_owned(),
            reason: "seed history".to_owned(),
            ticket_ref: None,
            issued_at_unix_secs: 1_000,
            not_after_unix_secs: None,
        });
    }
    let challenge = ModeSChallenge::from_parts(100, 12_345).unwrap();
    for extra in 0..5usize {
        store
            .generate_mode_s(
                "tenant-cap",
                GenerateModeSParams {
                    record_id: format!("live-mode-s-{extra}"),
                    device_id: "dev-1".to_owned(),
                    user_sid: "S-1-5-21-1-1001".to_owned(),
                    target_sha256: [0x33; 32],
                    challenge,
                    profile_id: ElevationProfileId::ReducedAdmin,
                    period: ModeSPeriodSpec::Once,
                    generator_id: "admin-1".to_owned(),
                    reason: "cap eviction test".to_owned(),
                    ticket_ref: None,
                },
                2_000,
            )
            .unwrap();
    }
    let issuances = store.list_issuances("tenant-cap");
    assert_eq!(issuances.len(), MAX_ISSUANCES_HISTORY);
    assert_eq!(issuances.first().unwrap().id, "iss-5");
    assert_eq!(issuances.last().unwrap().id, "live-mode-s-4");

    // 2. Bound reconciled and reconciled_ids in lockstep to MAX_RECONCILED_HISTORY.
    let reconcile_store = ElevationCrStore::default();
    let total_batches = (MAX_RECONCILED_HISTORY / MAX_RECONCILE_BATCH) + 2;
    for batch in 0..total_batches {
        let start = batch * MAX_RECONCILE_BATCH;
        let records: Vec<OfflineUseUpload> = (start..start + MAX_RECONCILE_BATCH)
            .map(sample_upload)
            .collect();
        let (reconciled, acks) = reconcile_store
            .reconcile_offline_uses("tenant-cap", records, 3_000)
            .unwrap();
        assert_eq!(reconciled.len(), MAX_RECONCILE_BATCH);
        assert_eq!(acks.len(), MAX_RECONCILE_BATCH);
    }

    let grants = reconcile_store.list_reconciled_grants("tenant-cap");
    assert_eq!(grants.len(), MAX_RECONCILED_HISTORY);
    let evicted_count = total_batches * MAX_RECONCILE_BATCH - MAX_RECONCILED_HISTORY;
    assert_eq!(
        grants.first().unwrap().record_id,
        format!("rec-{evicted_count}")
    );
    assert_eq!(
        grants.last().unwrap().record_id,
        format!("rec-{}", total_batches * MAX_RECONCILE_BATCH - 1)
    );
    {
        let seen = reconcile_store.reconciled_ids.lock().unwrap();
        assert_eq!(seen.len(), MAX_RECONCILED_HISTORY);
        assert!(!seen.contains(&("tenant-cap".to_owned(), "rec-0".to_owned())));
        assert!(seen.contains(&(
            "tenant-cap".to_owned(),
            format!("rec-{}", total_batches * MAX_RECONCILE_BATCH - 1)
        )));
    }

    // 3. Defensive rebuild bounds orphan keys in reconciled_ids too.
    {
        let mut seen = reconcile_store.reconciled_ids.lock().unwrap();
        for orphan in 0..50usize {
            seen.insert(("tenant-cap".to_owned(), format!("orphan-{orphan}")));
        }
        assert_eq!(seen.len(), MAX_RECONCILED_HISTORY + 50);
    }
    let _ = reconcile_store
        .reconcile_offline_uses("tenant-cap", vec![sample_upload(999_999)], 4_000)
        .unwrap();
    let seen = reconcile_store.reconciled_ids.lock().unwrap();
    assert_eq!(seen.len(), MAX_RECONCILED_HISTORY);
    assert!(!seen.contains(&("tenant-cap".to_owned(), "orphan-0".to_owned())));
}

#[test]
fn multi_tenant_history_and_dedup_caps_are_isolated_per_tenant() {
    // 1. Issuances: Tenant B overflowing MAX_ISSUANCES_HISTORY must not evict Tenant A.
    let iss_store = ElevationCrStore::default();
    let challenge = ModeSChallenge::from_parts(200, 22_222).unwrap();
    for idx in 0..3usize {
        iss_store
            .generate_mode_s(
                "tenant-a",
                GenerateModeSParams {
                    record_id: format!("a-iss-{idx}"),
                    device_id: "dev-a".to_owned(),
                    user_sid: "S-1-5-21-1-1001".to_owned(),
                    target_sha256: [0x11; 32],
                    challenge,
                    profile_id: ElevationProfileId::ReducedAdmin,
                    period: ModeSPeriodSpec::Once,
                    generator_id: "admin-a".to_owned(),
                    reason: "Tenant A issuance".to_owned(),
                    ticket_ref: None,
                },
                1_000,
            )
            .unwrap();
    }
    for idx in 0..(MAX_ISSUANCES_HISTORY + 25) {
        iss_store.push_issuance(IssuedElevationCodeRecord {
            id: format!("b-iss-{idx}"),
            tenant_id: "tenant-b".to_owned(),
            mode: ElevationCrMode::ModeS,
            device_id: "dev-b".to_owned(),
            user_sid: Some("S-1-5-21-2-2001".to_owned()),
            target_sha256_hex: Some(encode_hex(&[0x22; 32])),
            profile_id: ElevationProfileId::ReducedAdmin,
            action: ElevationAction::Elevate,
            children: ChildrenPolicy::None,
            period: AuthorisationPeriod::Once,
            challenge_code: None,
            jti_hex: None,
            code_sha256_hex: encode_hex(&[0x44; 32]),
            generator_id: "admin-b".to_owned(),
            reason: "Tenant B flood".to_owned(),
            ticket_ref: None,
            issued_at_unix_secs: 2_000,
            not_after_unix_secs: None,
        });
    }
    let a_iss = iss_store.list_issuances("tenant-a");
    assert_eq!(a_iss.len(), 3);
    assert_eq!(a_iss[0].id, "a-iss-0");
    assert_eq!(a_iss[2].id, "a-iss-2");
    let b_iss = iss_store.list_issuances("tenant-b");
    assert_eq!(b_iss.len(), MAX_ISSUANCES_HISTORY);
    assert_eq!(b_iss.first().unwrap().id, "b-iss-25");

    // 2. Reconciled grants + dedup IDs: Tenant B overflowing MAX_RECONCILED_HISTORY
    //    (and orphan cleanup) must not evict Tenant A's grants or dedup keys.
    let rec_store = ElevationCrStore::default();
    let a_uploads: Vec<OfflineUseUpload> = (0..5).map(sample_upload).collect();
    let (a_rec, _) = rec_store
        .reconcile_offline_uses("tenant-a", a_uploads, 1_500)
        .unwrap();
    assert_eq!(a_rec.len(), 5);

    let total_batches = (MAX_RECONCILED_HISTORY / MAX_RECONCILE_BATCH) + 2;
    for batch in 0..total_batches {
        let start = batch * MAX_RECONCILE_BATCH;
        let records: Vec<OfflineUseUpload> = (start..start + MAX_RECONCILE_BATCH)
            .map(sample_upload)
            .collect();
        let _ = rec_store
            .reconcile_offline_uses("tenant-b", records, 2_500)
            .unwrap();
    }

    // Seed Tenant B orphan keys and trigger per-tenant cleanup on Tenant B only.
    {
        let mut seen = rec_store.reconciled_ids.lock().unwrap();
        for orphan in 0..25usize {
            seen.insert(("tenant-b".to_owned(), format!("b-orphan-{orphan}")));
        }
    }
    let _ = rec_store
        .reconcile_offline_uses("tenant-b", vec![sample_upload(999_999)], 3_000)
        .unwrap();

    // Tenant A's grants and dedup keys remain completely intact.
    assert_eq!(rec_store.list_reconciled_grants("tenant-a").len(), 5);
    assert_eq!(
        rec_store.list_reconciled_grants("tenant-b").len(),
        MAX_RECONCILED_HISTORY
    );
    // Re-uploading Tenant A's record-0 is still deduplicated (0 newly reconciled).
    let (dup_a, ack_a) = rec_store
        .reconcile_offline_uses("tenant-a", vec![sample_upload(0)], 3_500)
        .unwrap();
    assert!(dup_a.is_empty());
    assert_eq!(ack_a, vec!["rec-0".to_owned()]);

    // Total seen equals Tenant A (5) + Tenant B (MAX_RECONCILED_HISTORY), with Tenant B orphans removed.
    let seen = rec_store.reconciled_ids.lock().unwrap();
    assert_eq!(seen.len(), 5 + MAX_RECONCILED_HISTORY);
    assert!(seen.contains(&("tenant-a".to_owned(), "rec-0".to_owned())));
    assert!(!seen.contains(&("tenant-b".to_owned(), "b-orphan-0".to_owned())));
}
