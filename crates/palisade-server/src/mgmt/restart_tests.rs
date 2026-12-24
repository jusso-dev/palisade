//! What each store holds after its objects were written and read back, as at
//! a restart. `tests/postgres/mgmt_stores.rs` does the same with a database.

use serde_json::{Value, json};

use super::MgmtState;
use crate::alerting::incidents::AlertStatus;
use crate::alerting::{ActionSpec, RuleMode};
use crate::approval_channels::email_links::{LinkAction, LinkError};
use crate::signing_ca::ca::{
    CertSigningPolicy, CertificateProfile, CreateManagedCaRequest, IssueCertificateRequest,
};
use crate::signing_ca::kms::{
    DigestAlgorithm, KeySpec, KeyStore as _, SigningKeyAlgorithm, SoftwareKeyStore,
};
use crate::signing_ca::service::{
    BuildMetadata, SignedMetadataAttributes, SigningFormat, SigningInput, SigningJobStatus,
    SigningRequester, SubmitSigningJobRequest,
};

const T: &str = "01890a5d-ac96-774b-bcce-b302099a8057";
const T0: i64 = 1_800_000_000;

fn restart(state: &MgmtState) -> MgmtState {
    let copy = MgmtState::for_tests();
    for part in state.parts() {
        let rows = part.objects.export().unwrap().1;
        let rows = rows.into_iter().map(|r| (r.key, Some(r.body))).collect();
        let into = copy.parts().into_iter().find(|p| p.kind == part.kind);
        into.unwrap().objects.replace(rows).unwrap();
    }
    copy.create_missing_keys().unwrap();
    assert_eq!(
        copy.stored_objects().unwrap(),
        state.stored_objects().unwrap()
    );
    copy
}

fn started() -> MgmtState {
    let state = MgmtState::for_tests();
    state.create_missing_keys().unwrap();
    state
}

fn blocked(id: &str, ts: i64, host: &str) -> Value {
    json!({
        "event_id": id, "ts": ts, "event_type": "exec.decision", "outcome": "blocked",
        "host": { "id": host, "name": host, "groups": ["servers"] },
    })
}

#[test]
fn alerting_continues_after_a_restart() {
    let a = started();
    let rules = a.alerting.rules(T).len();
    let mut storm = a.alerting.rule(T, "builtin.block_storm").unwrap();
    storm.mode = RuleMode::Active;
    storm.actions = vec![ActionSpec::IsolateHost];
    a.alerting.upsert_rule(T, storm.clone()).unwrap();
    let removed = a
        .alerting
        .rules(T)
        .into_iter()
        .find(|r| r.id != storm.id)
        .unwrap();
    a.alerting.delete_rule(T, &removed.id).unwrap();
    // Not enough events for an alert yet.
    for i in 0..15 {
        let s = a
            .alerting
            .ingest(T, &blocked(&format!("a{i}"), T0 + i, "h1"), T0 + i);
        assert!(s.alerts_created.is_empty(), "{i}");
    }

    let b = restart(&a);
    assert_eq!(b.alerting.rules(T).len(), rules - 1);
    assert!(b.alerting.rule(T, &removed.id).is_none(), "stays deleted");
    assert_eq!(b.alerting.rule(T, &storm.id), Some(storm.clone()));
    let mut created = Vec::new();
    for i in 15..25 {
        let s = b
            .alerting
            .ingest(T, &blocked(&format!("a{i}"), T0 + i, "h1"), T0 + i);
        created.extend(s.alerts_created);
    }
    assert_eq!(created.len(), 1, "the window goes on across the restart");
    let incident = b.alerting.with_book(T, |book| {
        book.create_incident("Storm", &created, "analyst", T0 + 30)
            .unwrap()
    });

    let c = restart(&b);
    let s = c
        .alerting
        .ingest(T, &blocked("late", T0 + 40, "h1"), T0 + 40);
    assert_eq!(s.alerts_updated, created, "deduplicated after the restart");
    c.alerting.with_book(T, |book| {
        assert_eq!(book.alerts().count(), 1);
        let alert = book.alert(&created[0]).unwrap();
        assert_eq!(alert.status, AlertStatus::Open);
        assert_eq!(alert.incident_id.as_deref(), Some(incident.as_str()));
        assert_eq!(book.incident(&incident).unwrap().alert_ids, created);
    });
    // The hourly limit on isolations still counts the one that ran.
    let limits: Vec<String> = c
        .stored_objects()
        .unwrap()
        .into_keys()
        .filter(|(kind, _)| kind == "alert_action_limit")
        .map(|(_, key)| key)
        .collect();
    assert!(
        limits.iter().any(|k| k.contains("isolations")),
        "{limits:?}"
    );
    // And the action still waits for an integration to take it.
    let queued = |s: &MgmtState| {
        let objects = s.stored_objects().unwrap();
        objects.keys().filter(|(k, _)| k == "alert_action").count()
    };
    assert_eq!(queued(&c), 1);
}

#[test]
fn an_approval_link_works_once_across_restarts() {
    let a = started();
    let links = &a.approval_channels.email;
    let issue = |action| {
        links
            .issue(T, "req-1", 1, "alice", action, 3600, T0)
            .unwrap()
    };
    let (approve, reject) = (issue(LinkAction::Approve), issue(LinkAction::Reject));
    let b = restart(&a);
    let redeem = |s: &MgmtState, token: &str| {
        let email = &s.approval_channels.email;
        email.redeem(token, "alice", T, 0, None, T0 + 1).map(|_| ())
    };
    assert_eq!(redeem(&b, &approve), Ok(()));
    let c = restart(&b);
    assert_eq!(redeem(&c, &approve), Err(LinkError::AlreadyUsed));
    assert_eq!(redeem(&c, &reject), Ok(()));

    // A chat code and a callback are single use, too.
    let chat = &c.approval_channels.chat;
    let code = chat.start_link("int-1", "U1", T0).unwrap();
    chat.accept_once("int-1", "sig", T0).unwrap();
    let d = restart(&c);
    let chat = &d.approval_channels.chat;
    assert!(chat.accept_once("int-1", "sig", T0 + 1).is_err());
    chat.confirm_link("int-1", &code, "bob", T0 + 1).unwrap();
    let e = restart(&d);
    let chat = &e.approval_channels.chat;
    assert_eq!(chat.linked_user("int-1", "U1").as_deref(), Some("bob"));
    assert!(chat.confirm_link("int-1", &code, "eve", T0 + 2).is_err());
}

fn job(cert: &str, pipeline: &str) -> SubmitSigningJobRequest {
    use base64::Engine as _;
    let script = base64::engine::general_purpose::STANDARD.encode("Write-Output 'hello'");
    SubmitSigningJobRequest {
        signing_cert_id: cert.to_owned(),
        format: SigningFormat::PowerShell,
        input: SigningInput::FullArtefact {
            payload_b64: script,
            declared_size_bytes: None,
        },
        digest_algorithm: None,
        metadata: BuildMetadata {
            product_name: Some("Tools".to_owned()),
            version: Some("1.0.0.0".to_owned()),
            file_name: Some("hello.ps1".to_owned()),
            pipeline_name: Some(pipeline.to_owned()),
            ..BuildMetadata::default()
        },
        signed_metadata: SignedMetadataAttributes::default(),
        timestamp: true,
        external_tsa_url: None,
    }
}

#[test]
fn the_signing_ca_and_its_audit_chain_continue_after_a_restart() {
    let a = started();
    let ca = CreateManagedCaRequest {
        organisation: "Example Org".to_owned(),
        algorithm: SigningKeyAlgorithm::EcdsaP256,
        digest_algorithm: Some(DigestAlgorithm::Sha256),
        root_validity_days: Some(3650),
        issuing_validity_days: Some(1825),
        offline_root_passphrase: "offline-root-ceremony-passphrase-2026".to_owned(),
        owner: "security@example.org".to_owned(),
        review_date: None,
        issue_tsa_cert: true,
    };
    a.signing_ca.create_managed_ca(T, ca.clone(), T0).unwrap();
    let cert = a
        .signing_ca
        .issue_certificate(
            T,
            IssueCertificateRequest {
                profile: CertificateProfile::CodeSigning,
                product_or_team: "Tools".to_owned(),
                algorithm: SigningKeyAlgorithm::EcdsaP256,
                digest_algorithm: Some(DigestAlgorithm::Sha256),
                validity_days: Some(365),
                palisade_eku_oid: None,
                signing_policy: CertSigningPolicy {
                    require_two_person_approval: true,
                    ..CertSigningPolicy::default()
                },
                owner: "security@example.org".to_owned(),
                review_date: None,
            },
            T0,
        )
        .unwrap();
    let requester = SigningRequester::Human {
        principal_id: "alice".to_owned(),
        display_name: "Alice".to_owned(),
        mfa_verified_at_secs: Some(T0),
    };
    let pending = a
        .signing_ca
        .submit_signing_job(T, requester, job(&cert.id, "release"), T0 + 1)
        .unwrap();
    assert_eq!(pending.status, SigningJobStatus::PendingApproval);

    // The key, the certificates and the waiting script are all still there.
    let b = restart(&a);
    assert!(b.signing_ca.create_managed_ca(T, ca, T0 + 2).is_err());
    let signed = b
        .signing_ca
        .approve_signing_job(T, &pending.id, "bob", T0 + 2)
        .unwrap();
    assert_eq!(signed.status, SigningJobStatus::Signed);
    let output = signed.output.unwrap();
    assert!(output.signed_artefact_b64.is_some());

    let c = restart(&b);
    let found = |hash| c.signing_ca.lookup_artefacts_by_hash(T, hash).len();
    assert_eq!(found(&output.post_sign_sha256), 1);
    assert_eq!(found(&output.pre_sign_sha256), 1);
    let requester = SigningRequester::Human {
        principal_id: "carol".to_owned(),
        display_name: "Carol".to_owned(),
        mfa_verified_at_secs: Some(T0),
    };
    let next = c
        .signing_ca
        .submit_signing_job(T, requester, job(&cert.id, "release"), T0 + 3)
        .unwrap();
    assert_ne!(next.id, pending.id, "job numbers go on");
    let chain = c.signing_ca.verify_signing_audit_chain(T);
    assert!(chain.valid, "{chain:?}");
    assert_eq!(chain.entries_checked, 3);
}

#[test]
fn a_software_key_signs_the_same_after_it_was_stored() {
    use crate::mgmt::tracked::RowChange;
    let store = SoftwareKeyStore::for_tests();
    let ids: Vec<(String, DigestAlgorithm)> = [
        (SigningKeyAlgorithm::Rsa2048, DigestAlgorithm::Sha256),
        (SigningKeyAlgorithm::EcdsaP256, DigestAlgorithm::Sha256),
        (SigningKeyAlgorithm::EcdsaP384, DigestAlgorithm::Sha384),
    ]
    .map(|(algorithm, digest)| {
        let spec = KeySpec {
            algorithm,
            label: "test".to_owned(),
            exportable: false,
        };
        (store.generate_key(T, spec).unwrap().key_id, digest)
    })
    .into();
    let copy = SoftwareKeyStore::for_tests();
    let rows: Vec<RowChange> = store.parts()[0]
        .objects
        .export()
        .unwrap()
        .1
        .into_iter()
        .map(|r| (r.key, Some(r.body)))
        .collect();
    copy.parts()[0].objects.replace(rows).unwrap();
    for (id, digest) in ids {
        let signature = copy.sign(&id, digest, b"data").unwrap();
        assert!(store.verify(&id, digest, b"data", &signature).unwrap());
        assert_eq!(copy.get_key(&id).unwrap(), store.get_key(&id).unwrap());
    }
}

/// Everything that holds a secret is encrypted: no such kind may be marked
/// readable.
#[test]
fn kinds_with_secrets_are_encrypted() {
    let state = MgmtState::for_tests();
    let readable: Vec<&str> = state
        .parts()
        .iter()
        .filter(|p| p.readable)
        .map(|p| p.kind)
        .collect();
    for kind in [
        "installation_key",
        "oauth_signing_key",
        "signing_key",
        "signing_ca",
        "signing_pending",
        "itsm_connector",
        "otlp_export",
        "push_subscription",
        "chat_link_code",
        "approval_link",
        "alert_action",
    ] {
        assert!(state.parts().iter().any(|p| p.kind == kind), "{kind}");
        assert!(!readable.contains(&kind), "{kind} is stored readable");
    }
}

#[test]
fn one_server_polls_a_connector_at_a_time() {
    let a = started();
    let def = crate::itsm::examples::EXAMPLES[0].parse().unwrap();
    let id = def.id.clone();
    a.itsm.create_connector(T, def).unwrap();
    assert!(!a.itsm.claim_poll(T, "unknown", "a", T0));
    assert!(a.itsm.claim_poll(T, &id, "a", T0));
    let b = restart(&a);
    assert!(b.itsm.connector(T, &id).is_some());
    assert!(!b.itsm.claim_poll(T, &id, "b", T0 + 60), "a is polling");
    b.itsm.release_poll(T, &id, "b");
    assert!(!b.itsm.claim_poll(T, &id, "b", T0 + 60), "not b's to end");
    // A server that stopped does not hold the connector for ever.
    assert!(b.itsm.claim_poll(T, &id, "b", T0 + 3600));
    b.itsm.release_poll(T, &id, "b");
    assert!(b.itsm.claim_poll(T, &id, "a", T0 + 3601));
}
