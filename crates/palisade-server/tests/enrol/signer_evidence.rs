//! G010 from signed file bytes through the authenticated identity upload and proposal.

use super::*;
use palisade_fileid::authenticode::{Crl, RevocationSet, TrustConfig};
use palisade_fileid::identity::{IdentityContext, Tiers, identify_bytes};
use palisade_proto::comms::repo::{IdentityContent, PATH_REPO_IDENTITIES};
use serde_json::json;

#[path = "../../../palisade-fileid/tests/common/mod.rs"]
mod pe;

fn fixture(name: &str) -> Vec<u8> {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../palisade-fileid/tests/fixtures/timestamp");
    std::fs::read(dir.join(name)).unwrap()
}

fn signed_pe(name: &str) -> Vec<u8> {
    let signature = fixture(name);
    let length = signature.len() + 8;
    let mut entry = u32::try_from(length).unwrap().to_le_bytes().to_vec();
    entry.extend_from_slice(&[0, 2, 2, 0]); // WIN_CERTIFICATE, revision 2, PKCS#7.
    entry.extend_from_slice(&signature);
    entry.resize(length.next_multiple_of(8), 0);
    pe::PeBuilder {
        certificate: Some(entry),
        ..Default::default()
    }
    .build()
}

#[tokio::test]
async fn g010_checks_enrolled_file_identities_at_proposal_time() {
    let env = start().await;
    let (agent, _) = enrolled(&env, 43).await;
    let mut code = TrustConfig::new();
    code.add_anchor("fixture code CA", &fixture("root.der"))
        .unwrap();
    let mut tsa = TrustConfig::new();
    tsa.add_anchor("fixture TSA", &fixture("tsa-root.der"))
        .unwrap();
    // Every fixture claims the same signing time. Only verified timestamps inside
    // the leaf lifetime excuse expiry. Effective revocation wins even then.
    for (sig, crl, expected) in [
        ("leaf-untimestamped.p7", None, Some("expired")),
        ("leaf-rfc3161.p7", None, None),
        ("leaf-rfc3161-2023.p7", None, Some("expired")),
        (
            "leaf-legacy.p7",
            Some("crl-leaf-before.der"),
            Some("revocation"),
        ),
        (
            "leaf-rfc3161-aa.p7",
            Some("crl-leaf-superseded-after.der"),
            None,
        ),
    ] {
        let mut revocation = RevocationSet::new();
        if let Some(crl) = crl {
            revocation
                .add_crl(Crl::from_der(&fixture(crl)).unwrap())
                .unwrap();
        }
        let mut ctx = IdentityContext::untrusted(1_767_225_600); // 2026-01-01, CRLs current.
        ctx.code_trust = &code;
        ctx.tsa_trust = &tsa;
        ctx.revocation = &revocation;
        let file = identify_bytes(&signed_pe(sig), Some("fixture.exe"), Tiers::ALL, &ctx);
        let summary = &file.signatures.computed().unwrap()[0];
        assert!(summary.trusted && summary.expired_now == Some(true));
        assert_eq!(summary.claimed_signing_time, Some(1_609_459_200));
        assert_eq!(
            summary.trusted_signing_time.is_some(),
            sig != "leaf-untimestamped.p7"
        );
        let content = IdentityContent::from_record(json!(file)).unwrap();
        let hash = content.sha256().unwrap();
        let upload = json!({"identities":[{"sha256":hash,"trigger":"inventory","content":content,
            "observation":{"path":format!(r"C:\Program Files\Fixtures\{sig}.exe")}}]});
        let reply = send(
            agent.clone(),
            env.agent,
            &post(PATH_REPO_IDENTITIES, &serde_json::to_vec(&upload).unwrap()),
        )
        .await
        .unwrap();
        assert_eq!(reply.json()["stored"], 1, "{}", reply.body);
        let target = json!({"target":{"kind":"file","sha256":hash}});
        let response = send(
            client(&env, None),
            env.admin,
            &post(
                "/dev/v1/recommendations/investigate",
                &serde_json::to_vec(&target).unwrap(),
            ),
        )
        .await
        .unwrap();
        assert_eq!(response.status, 200, "{}", response.body);
        let result = response.json();
        let rec = &result["result"]["recommendations"][0];
        assert_eq!(rec["evidence"]["files"], json!([hash]), "{result}");
        let findings: Vec<_> = rec["guardrails"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|g| g["id"] == "revoked_or_expired_signer")
            .collect();
        assert_eq!(
            findings.len(),
            usize::from(expected.is_some()),
            "{sig}: {findings:?}"
        );
        if let Some(reason) = expected {
            assert_eq!(findings[0]["severity"], "hold");
            let message = findings[0]["message"].as_str().unwrap();
            assert!(
                message.contains(reason) && message.contains(&hash.to_string()),
                "{message}"
            );
        }
    }
    env.running.shutdown().await;
}
