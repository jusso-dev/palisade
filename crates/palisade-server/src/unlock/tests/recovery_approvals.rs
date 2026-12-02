use super::*;
use crate::update::{MemoryUpdateStore, root_pointer};
use palisade_proto::update::{Channel, PackageDigests, SignedManifest, UpdateManifest, UpdateRoot};

fn publish_releases(store: &MemoryUpdateStore) -> RecoveryScope {
    let mut signer = SoftwareSigner::new();
    let key = signer
        .generate(
            KeyPurpose::UpdateSigning,
            SignatureAlgorithm::EcdsaP384Sha384,
        )
        .unwrap();
    let root = UpdateRoot::new(1, 1, vec![signer.public_key(&key).unwrap()])
        .unwrap()
        .encode()
        .unwrap();
    let pointer = root_pointer(1, &root);
    store.set_root(root, &pointer).unwrap();
    let publish = |version: &str, bytes: &[u8]| {
        let digests = PackageDigests::of(bytes);
        let manifest = UpdateManifest {
            manifest_version: 1,
            version: version.parse().unwrap(),
            channel: Channel::Stable,
            arch: Arch::X86_64,
            min_from_version: "0.1.0".parse().unwrap(),
            requires_reboot: false,
            size: digests.size,
            sha256: digests.sha256,
            sha512: digests.sha512,
            issued_at: now(),
            expires_at: Timestamp::MAX,
            release_notes_url: None,
        };
        let signed = SignedManifest::sign(&manifest, &signer, &[key])
            .unwrap()
            .encode()
            .unwrap();
        assert!(
            store
                .publish_release(signed.clone(), b"other package".to_vec(), now())
                .is_err()
        );
        store
            .publish_release(signed, bytes.to_vec(), now())
            .unwrap();
        RecoveryRelease::from(&manifest)
    };
    RecoveryScope {
        transaction: uuid(40),
        arch: Arch::X86_64,
        source: publish("1.1.0", b"failed candidate"),
        destination: publish("1.0.0", b"previous installer"),
    }
}

async fn post(router: &Router, path: &str, bearer: &str, body: &serde_json::Value) -> Response {
    router
        .clone()
        .oneshot(
            Request::post(path)
                .header(header::AUTHORIZATION, bearer)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap()
}

#[tokio::test]
async fn issue_recovery_approval_from_verified_releases_and_revoke() {
    let updates = Arc::new(MemoryUpdateStore::default());
    let scope = publish_releases(&updates);
    for dual in [false, true] {
        let h = harness_with_updates(
            UnlockPolicy {
                require_ticket: true,
                dual_approval_ops: dual.then_some(Operations::DOWNGRADE),
                ..UnlockPolicy::default()
            },
            Some(updates.clone()),
        );
        let issuer = bearer_as(
            &h.tokens,
            h.tenant,
            "alice",
            &[PERM_UNLOCK_ISSUE, PERM_UNLOCK_APPROVE],
        );
        let approver = bearer_as(&h.tokens, h.tenant, "bob", &[PERM_UNLOCK_APPROVE]);
        let path = format!("/api/v1/devices/{}/recovery-approvals", h.device.0);
        let mut request = json!({
            "transaction": scope.transaction,
            "arch": scope.arch,
            "source_version": scope.source.version,
            "destination_version": scope.destination.version,
            "reason": "recover failed update",
        });
        assert_eq!(
            post(&h.router, &path, &approver, &request).await.status(),
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            post(&h.router, &path, &issuer, &request).await.status(),
            StatusCode::BAD_REQUEST
        );
        request["ticket"] = json!("CHG-66");
        request["arch"] = json!("aarch64");
        assert_eq!(
            post(&h.router, &path, &issuer, &request).await.status(),
            StatusCode::NOT_FOUND
        );
        request["arch"] = json!(scope.arch);
        let mut mixed = request.clone();
        mixed["ops"] = json!(["downgrade"]);
        let legacy = format!("/api/v1/devices/{}/unlock-tokens", h.device.0);
        for endpoint in [&legacy, &path] {
            assert_eq!(
                post(&h.router, endpoint, &issuer, &mixed).await.status(),
                StatusCode::UNPROCESSABLE_ENTITY
            );
        }

        let response = post(&h.router, &path, &issuer, &request).await;
        let issued = if dual {
            assert_eq!(response.status(), StatusCode::ACCEPTED);
            assert!(matches!(
                h.service.recovery_grant(h.tenant, h.device, &scope).await,
                Err(UnlockError::InvalidState(_))
            ));
            let pending = json_body(response).await;
            assert!(pending.get("token").is_none());
            assert_eq!(pending["record"]["recovery"], json!(scope));
            let path = format!(
                "/api/v1/unlock-tokens/{}/approve",
                pending["record"]["id"].as_str().unwrap()
            );
            assert_eq!(
                post(&h.router, &path, &issuer, &json!({})).await.status(),
                StatusCode::FORBIDDEN
            );
            let approved = post(&h.router, &path, &approver, &json!({})).await;
            assert_eq!(approved.status(), StatusCode::OK);
            assert_eq!(
                post(&h.router, &path, &approver, &json!({})).await.status(),
                StatusCode::CONFLICT
            );
            approved
        } else {
            assert_eq!(response.status(), StatusCode::CREATED);
            response
        };
        assert_eq!(issued.headers()[header::CACHE_CONTROL], "no-store");
        let body = json_body(issued).await;
        let token = body["token"].as_str().unwrap();
        let id = body["record"]["id"].as_str().unwrap().parse().unwrap();
        assert_eq!(body["record"]["recovery"], json!(scope));
        let verify = |revoked: &[[u8; 16]]| {
            recovery::verify(token, &h.trust, h.tenant, h.device, &scope, now(), |n| {
                revoked.contains(n)
            })
        };
        let delivered = h
            .service
            .recovery_grant(h.tenant, h.device, &scope)
            .await
            .unwrap()
            .unwrap();
        assert!(delivered.expose().as_slice() == token.as_bytes());
        assert!(!format!("{:?}", h.service.store.get_token(h.tenant, id)).contains(token));
        let nonce = verify(&[]).unwrap();
        // Rechecking a pending transaction is side-effect free.
        assert_eq!(verify(&[]).unwrap(), nonce);
        assert!(UnlockToken::from_text(token).is_err());
        h.service
            .revoke_token(h.tenant, id, uuid(5), None)
            .await
            .unwrap();
        let revoked = h
            .service
            .pending_revocations(h.tenant, h.device)
            .await
            .unwrap();
        assert_eq!(revoked, [nonce]);
        assert_eq!(
            verify(&revoked),
            Err(recovery::RecoveryError::UnavailableNonce)
        );
        assert_eq!(
            h.service
                .confirm_revocations(h.tenant, h.device, &revoked)
                .await
                .unwrap(),
            [id]
        );
        let report = h.service.usage_report(h.tenant).await.unwrap();
        assert!(
            report
                .audit_log
                .iter()
                .all(|entry| entry.recovery == Some(scope))
        );
        assert!(report.audit_log.iter().any(|entry| entry.action
            == if dual {
                UnlockAuditAction::TokenApproved
            } else {
                UnlockAuditAction::TokenIssued
            }));
        assert!(!serde_json::to_string(&report).unwrap().contains(token));
    }
}
