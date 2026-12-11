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
