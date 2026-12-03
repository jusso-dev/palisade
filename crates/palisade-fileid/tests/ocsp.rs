//! OCSP responses as revocation data (#50).

#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

mod common;

use common::*;
use palisade_fileid::authenticode::{
    CertRevocation, CertSummary, CertificateMatch, Coverage, Crl, DigestAlgorithm, MAX_CRL_CHECKS,
    MAX_OCSP_CERTIFICATES, MAX_OCSP_RESPONSES, MAX_OCSP_RESPONSES_PER_RESPONSE, MAX_OCSP_SIZE,
    OcspCertStatus, OcspError, OcspResponse, ResponderId, RevocationFailure, RevocationMode,
    RevocationReason, RevocationSet, RevocationSource, RevokedCertificate, SignatureReport,
    SignatureValidity, TrustConfig, TrustReport, ValidityContext, ValidityPolicy,
    VerificationError, VerifyOptions, evaluate_trust, evaluate_validity, verify_pe,
};
use proptest::prelude::*;

const FIXTURES: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/ocsp");
const TS_FIXTURES: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/timestamp");

fn bytes(name: &str) -> Vec<u8> {
    std::fs::read(format!("{FIXTURES}/{name}")).unwrap()
}
fn ts_bytes(name: &str) -> Vec<u8> {
    std::fs::read(format!("{TS_FIXTURES}/{name}")).unwrap()
}
fn cert(name: &str) -> CertSummary {
    CertSummary::from_der(&bytes(&format!("{name}.der"))).unwrap()
}
fn response(name: &str) -> OcspResponse {
    OcspResponse::from_der(&bytes(&format!("{name}.der"))).unwrap()
}
fn now_of(r: &OcspResponse) -> i64 {
    r.responses[0].this_update + 86_400
}

fn state_with(
    mode: Option<RevocationMode>,
    r: OcspResponse,
    cert_name: &str,
    now: i64,
) -> CertRevocation {
    let mut set = RevocationSet::new();
    if let Some(m) = mode {
        set.mode = m;
    }
    set.add_ocsp(r);
    let (c, root) = (cert(cert_name), cert("root"));
    set.state_of(&[&c, &root], 0, now)
}

fn state(r: OcspResponse, cert_name: &str) -> CertRevocation {
    let now = now_of(&r);
    state_with(None, r, cert_name, now)
}

fn entry(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len() + 16);
    out.extend_from_slice(&(u32::try_from(data.len()).unwrap() + 8).to_le_bytes());
    out.extend_from_slice(&0x0200_u16.to_le_bytes());
    out.extend_from_slice(&2_u16.to_le_bytes());
    out.extend_from_slice(data);
    while out.len() % 8 != 0 {
        out.push(0);
    }
    out
}

fn signed_and_trusted() -> (SignatureReport, TrustReport) {
    let image = PeBuilder {
        certificate: Some(entry(&bytes("leaf.p7"))),
        ..PeBuilder::default()
    }
    .build();
    let report = verify_pe(&image, &VerifyOptions::default()).unwrap();
    let mut cfg = TrustConfig::new();
    cfg.add_anchor("ocsp root", &bytes("root.der")).unwrap();
    let trust = evaluate_trust(&report, &cfg, None);
    (report, trust)
}

fn eval_sig(
    report: &SignatureReport,
    trust: &TrustReport,
    set: &RevocationSet,
    now: i64,
) -> SignatureValidity {
    let (policy, tsa) = (ValidityPolicy::default(), TrustConfig::new());
    let ctx = ValidityContext {
        now,
        clock_floor: None,
        policy: &policy,
        revocation: set,
        tsa_trust: &tsa,
        file_digests: &[],
        version: None,
    };
    evaluate_validity(report, trust, &ctx).signatures[0].clone()
}

#[test]
fn parsing_states_freshness_and_coverage() {
    let r = response("good-by-root");
    assert_eq!(r.responses.len(), 1);
    let s = &r.responses[0];
    assert_eq!(
        (s.status, s.serial.as_str(), s.hash_alg),
        (OcspCertStatus::Good, "1001", DigestAlgorithm::Sha1)
    );
    assert!(
        s.next_update.is_some()
            && matches!(r.responder, ResponderId::ByName(_))
            && r.certificates.len() <= 1
    );
    assert_eq!(
        response("good-by-root-sha256").responses[0].hash_alg,
        DigestAlgorithm::Sha256
    );
    assert!(matches!(
        response("good-by-key").responder,
        ResponderId::ByKey(_)
    ));
    assert_eq!(
        response("revoked-delegated").responses[0].status,
        OcspCertStatus::Revoked {
            at: 1_622_505_600,
            reason: RevocationReason::KeyCompromise
        }
    );
    assert_eq!(
        response("unknown-by-root").responses[0].status,
        OcspCertStatus::Unknown
    );
    assert_eq!(
        serde_json::to_value(&r).unwrap()["responses"][0]["status"],
        "good"
    );

    for name in [
        "good-by-root",
        "good-by-root-sha256",
        "good-by-key",
        "good-delegated",
    ] {
        assert_eq!(
            state(response(name), "leaf"),
            CertRevocation::Good,
            "{name}"
        );
    }

    // Revoked response carries date, reason, source, and counts as coverage even under OnlineRequired.
    for mode in [None, Some(RevocationMode::OnlineRequired)] {
        let rev = response("revoked-delegated");
        let now = now_of(&rev);
        match state_with(mode, rev, "other", now) {
            CertRevocation::Revoked { entries, coverage } => {
                assert_eq!(entries.len(), 1);
                assert_eq!(
                    (entries[0].revoked_at, entries[0].reason, entries[0].source),
                    (
                        Some(1_622_505_600),
                        RevocationReason::KeyCompromise,
                        RevocationSource::Ocsp(0)
                    )
                );
                assert_eq!(coverage, Coverage::Good);
            }
            other => panic!("{other:?}"),
        }
    }

    // Response for another cert (1001 vs 1002) and `unknown` answer say nothing under OnlineRequired.
    assert_eq!(
        state(response("good-by-root"), "other"),
        CertRevocation::Good
    );
    assert_eq!(
        state_with(
            Some(RevocationMode::OnlineRequired),
            response("good-by-root"),
            "other",
            now_of(&r)
        ),
        CertRevocation::Unknown
    );
    assert_eq!(
        state_with(
            Some(RevocationMode::OnlineRequired),
            response("unknown-by-root"),
            "leaf",
            now_of(&r)
        ),
        CertRevocation::Unknown
    );

    // Stale response and missing nextUpdate never vouch.
    let exp = response("good-expired");
    let after = exp.responses[0].next_update.unwrap() + 1;
    assert!(
        exp.responses[0].is_current(exp.responses[0].this_update)
            && !exp.responses[0].is_current(after)
    );
    assert_eq!(
        state_with(Some(RevocationMode::OnlineRequired), exp, "leaf", after),
        CertRevocation::Unknown
    );

    let mut no_next = r.responses[0].clone();
    assert!(no_next.is_current(no_next.this_update));
    no_next.next_update = None;
    assert!(!no_next.is_current(no_next.this_update));
}

#[test]
fn responder_authorization_issuer_binding_and_lifecycle() {
    let (leaf, root, responder) = (cert("leaf"), cert("root"), cert("responder"));

    // Rogue responder (no OCSP Signing EKU) vs authorised delegate vs foreign roots.
    let rogue = response("good-rogue");
    assert!(!rogue.verified_by(&root));
    assert!(rogue.answers_for(&leaf, &root, now_of(&rogue)).is_empty());
    assert_eq!(
        state_with(
            Some(RevocationMode::OnlineRequired),
            rogue.clone(),
            "leaf",
            now_of(&rogue)
        ),
        CertRevocation::Unknown
    );

    let delegated = response("good-delegated");
    let now = now_of(&delegated);
    assert!(delegated.verified_by(&root) && delegated.verified_by(&responder));
    assert_eq!(delegated.answers_for(&leaf, &root, now).len(), 1);
    assert!(delegated.answers_for(&leaf, &responder, now).is_empty());

    let tsa_root = CertSummary::from_der(&ts_bytes("tsa-root.der")).unwrap();
    assert!(!response("good-by-root").verified_by(&tsa_root) && !delegated.verified_by(&tsa_root));

    // CertID binds issuer name, AKI, and issuer cert.
    let foreign = CertSummary::from_der(&ts_bytes("root.der")).unwrap();
    let by_root = response("good-by-root");
    assert!(by_root.responses[0].names(&leaf, &root));
    let mut stranger = leaf.clone();
    stranger.issuer = foreign.subject.clone();
    assert!(
        !by_root.responses[0].names(&stranger, &root)
            && by_root
                .answers_for(&stranger, &root, now_of(&by_root))
                .is_empty()
    );
    let mut rekeyed = leaf.clone();
    rekeyed.authority_key_id = Some("00".repeat(20));
    assert!(!by_root.responses[0].names(&rekeyed, &root));
    assert!(!by_root.responses[0].names(&leaf, &foreign));

    // Expired responder (at produced_at), offline-revoked responder, and expired delegated answer.
    let old = response("good-old-responder");
    assert!(old.produced_at > cert("old-responder").not_after);
    assert!(!old.verified_by(&root) && old.answers_for(&leaf, &root, now_of(&old)).is_empty());
    assert_eq!(
        state_with(
            Some(RevocationMode::OnlineRequired),
            old.clone(),
            "leaf",
            now_of(&old)
        ),
        CertRevocation::Unknown
    );

    let mut set = RevocationSet::new();
    set.mode = RevocationMode::OnlineRequired;
    set.add_ocsp(delegated.clone());
    assert_eq!(set.state_of(&[&leaf, &root], 0, now), CertRevocation::Good);
    set.add_certificate(RevokedCertificate {
        cert: CertificateMatch::Sha256Thumbprint(responder.sha256_thumbprint.to_ascii_uppercase()),
        revoked_at: None,
        reason: RevocationReason::KeyCompromise,
        source: RevocationSource::Policy,
    });
    assert_eq!(
        set.state_of(&[&leaf, &root], 0, now),
        CertRevocation::Unknown
    );

    let after_resp = responder.not_after + 1;
    assert!(delegated.answers_for(&leaf, &root, after_resp).is_empty());
    assert_eq!(delegated.answers_for(&leaf, &root, now).len(), 1);
    assert_eq!(by_root.answers_for(&leaf, &root, after_resp).len(), 1);

    // Responder vouches only inside its own validity window; revoked answer still revokes after expiry but loses coverage.
    let mut wide = delegated.clone();
    wide.responses[0].this_update = responder.not_before - 1_000_000;
    wide.responses[0].next_update = Some(responder.not_after + 1_000_000);
    assert_eq!(
        state_with(
            Some(RevocationMode::OnlineRequired),
            wide.clone(),
            "leaf",
            now
        ),
        CertRevocation::Good
    );
    assert_eq!(
        state_with(
            Some(RevocationMode::OnlineRequired),
            wide.clone(),
            "leaf",
            responder.not_before - 1
        ),
        CertRevocation::Unknown
    );
    assert_eq!(
        state_with(
            Some(RevocationMode::OnlineRequired),
            wide,
            "leaf",
            after_resp
        ),
        CertRevocation::Unknown
    );

    let mut rev_wide = response("revoked-delegated");
    rev_wide.responses[0].next_update = Some(responder.not_after + 1_000_000);
    match state_with(
        Some(RevocationMode::OnlineRequired),
        rev_wide,
        "other",
        after_resp,
    ) {
        CertRevocation::Revoked { coverage, .. } => assert_eq!(coverage, Coverage::Unknown),
        s => panic!("{s:?}"),
    }

    // Responder revoked by issuer's CRL (even when stale) or issuer's OCSP; foreign CRL ignored.
    let crl = Crl::from_der(&bytes("crl-responder-revoked.der")).unwrap();
    let stale = crl.next_update.unwrap() + 1;
    assert!(stale > now && stale < responder.not_after);
    let mut current = delegated;
    current.responses[0].next_update = Some(stale + 1);
    let check_rev = |c: Option<Crl>, extra: Option<OcspResponse>, at: i64| {
        let mut s = RevocationSet::new();
        s.mode = RevocationMode::OnlineRequired;
        s.add_ocsp(current.clone());
        if let Some(c) = c {
            s.add_crl(c);
        }
        if let Some(r) = extra {
            s.add_ocsp(r);
        }
        s.state_of(&[&leaf, &root], 0, at)
    };
    assert_eq!(check_rev(None, None, stale), CertRevocation::Good);
    assert_eq!(check_rev(Some(crl), None, stale), CertRevocation::Unknown);
    assert_eq!(
        check_rev(
            Some(Crl::from_der(&ts_bytes("crl-forged.der")).unwrap()),
            None,
            stale
        ),
        CertRevocation::Good
    );
    assert_eq!(
        check_rev(None, Some(response("revoked-responder-by-root")), now),
        CertRevocation::Unknown
    );
}

#[test]
fn validity_integration_and_unreachable_responder() {
    let (report, trust) = signed_and_trusted();
    assert!(report.signatures[0].status.is_valid(), "{report:#?}");
    assert!(trust.signers[0].trusted);
    assert_eq!(cert("leaf").ocsp_urls, ["http://ocsp.test/"]);
    let good = response("good-delegated");
    let now = now_of(&good);

    let mut set = RevocationSet::new();
    set.mode = RevocationMode::OnlineRequired;
    set.failure = RevocationFailure::FailClosed;
    assert_eq!(
        eval_sig(&report, &trust, &set, now).error,
        VerificationError::RevocationUnavailable
    );
    set.add_ocsp(good.clone());
    assert!(eval_sig(&report, &trust, &set, now).is_ok());
    set.add_ocsp(response("revoked-delegated")); // another serial
    assert!(eval_sig(&report, &trust, &set, now).is_ok());

    for mode in [RevocationMode::Online, RevocationMode::OnlineRequired] {
        let mut s = RevocationSet::new();
        s.mode = mode;
        s.unavailable_urls = vec!["http://ocsp.test/".into()];
        let v = eval_sig(&report, &trust, &s, now);
        assert!(v.is_ok() && !v.warnings.is_empty(), "{v:#?}");
        s.failure = RevocationFailure::FailClosed;
        assert_eq!(
            eval_sig(&report, &trust, &s, now).error,
            VerificationError::RevocationUnavailable
        );
        s.unavailable_urls.clear();
        s.add_ocsp(good.clone());
        assert!(eval_sig(&report, &trust, &s, now).is_ok());
    }
}

// --- Synthetic DER builder for parser rules. ---------------------------------

fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    let len = content.len();
    if len < 0x80 {
        out.push(u8::try_from(len).unwrap());
    } else {
        let bytes: Vec<u8> = len
            .to_be_bytes()
            .into_iter()
            .skip_while(|b| *b == 0)
            .collect();
        out.push(0x80 | u8::try_from(bytes.len()).unwrap());
        out.extend(bytes);
    }
    out.extend_from_slice(content);
    out
}

const SHA1_OID: &[u8] = &[0x2b, 0x0e, 0x03, 0x02, 0x1a];
const SHA256_RSA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b];
const NONCE: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x30, 0x01, 0x02];

fn gtime() -> Vec<u8> {
    tlv(0x18, b"20240101000000Z")
}

fn ext(id: &[u8], critical: bool) -> Vec<u8> {
    let mut body = tlv(0x06, id);
    if critical {
        body.extend(tlv(0x01, &[0xff]));
    }
    body.extend(tlv(0x04, &tlv(0x04, &[1, 2, 3])));
    tlv(0x30, &body)
}

struct Single {
    hash_oid: Vec<u8>,
    hash_len: usize,
    status: Vec<u8>,
    extensions: Option<Vec<Vec<u8>>>,
}

impl Default for Single {
    fn default() -> Self {
        Self {
            hash_oid: SHA1_OID.to_vec(),
            hash_len: 20,
            status: tlv(0x80, &[]),
            extensions: None,
        }
    }
}

impl Single {
    fn der(&self) -> Vec<u8> {
        let alg = tlv(
            0x30,
            &[tlv(0x06, &self.hash_oid), vec![0x05, 0x00]].concat(),
        );
        let cert_id = tlv(
            0x30,
            &[
                alg,
                tlv(0x04, &vec![0xaa; self.hash_len]),
                tlv(0x04, &vec![0xbb; self.hash_len]),
                tlv(0x02, &[0x10, 0x01]),
            ]
            .concat(),
        );
        let mut body = [cert_id, self.status.clone(), gtime(), tlv(0xa0, &gtime())].concat();
        if let Some(exts) = &self.extensions {
            body.extend(tlv(0xa1, &tlv(0x30, &exts.concat())));
        }
        tlv(0x30, &body)
    }
}

fn synthetic(
    version: Option<u8>,
    singles: &[Vec<u8>],
    exts: Option<&[Vec<u8>]>,
    certs: usize,
) -> Vec<u8> {
    let name = tlv(
        0x30,
        &tlv(
            0x31,
            &tlv(
                0x30,
                &[tlv(0x06, &[0x55, 0x04, 0x03]), tlv(0x0c, b"x")].concat(),
            ),
        ),
    );
    let mut tbs = Vec::new();
    if let Some(v) = version {
        tbs.extend(tlv(0xa0, &tlv(0x02, &[v])));
    }
    tbs.extend([tlv(0xa1, &name), gtime(), tlv(0x30, &singles.concat())].concat());
    if let Some(exts) = exts {
        tbs.extend(tlv(0xa1, &tlv(0x30, &exts.concat())));
    }
    let alg = tlv(0x30, &[tlv(0x06, SHA256_RSA), vec![0x05, 0x00]].concat());
    let mut basic = [tlv(0x30, &tbs), alg, tlv(0x03, &[0x00, 0x01])].concat();
    if certs > 0 {
        let all: Vec<u8> = std::iter::repeat_n(bytes("root.der"), certs)
            .flatten()
            .collect();
        basic.extend(tlv(0xa0, &tlv(0x30, &all)));
    }
    let rb = tlv(
        0x30,
        &[
            tlv(
                0x06,
                &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x30, 0x01, 0x01],
            ),
            tlv(0x04, &tlv(0x30, &basic)),
        ]
        .concat(),
    );
    tlv(0x30, &[tlv(0x0a, &[0x00]), tlv(0xa0, &rb)].concat())
}

#[test]
fn malformed_responses_and_every_parser_rule() {
    let good = bytes("good-by-root.der");
    assert!(OcspResponse::from_der(&good[..good.len() - 1]).is_err());
    assert_eq!(
        OcspResponse::from_der(&vec![0_u8; MAX_OCSP_SIZE + 1]).unwrap_err(),
        OcspError::TooLarge(MAX_OCSP_SIZE + 1)
    );
    assert_eq!(
        OcspResponse::from_der(&[0x30, 0x03, 0x0a, 0x01, 0x01]).unwrap_err(),
        OcspError::Unsuccessful(1)
    );
    assert!(matches!(
        OcspResponse::from_der(&[0x30, 0x03, 0x0a, 0x01, 0x00]),
        Err(OcspError::Asn1(_))
    ));
    let mut tampered = good.clone();
    let idx = tampered.len() - 300;
    tampered[idx] ^= 0x01;
    if let Ok(r) = OcspResponse::from_der(&tampered) {
        assert!(!r.verified_by(&cert("root")));
    }
    for garbage in [&[][..], &[0x30], &[0x30, 0x80], &[0x04, 0x00]] {
        assert!(OcspResponse::from_der(garbage).is_err());
    }

    let one = [Single::default().der()];
    let r = OcspResponse::from_der(&synthetic(None, &one, None, 0)).unwrap();
    assert_eq!(
        (r.responses.len(), r.responses[0].serial.as_str()),
        (1, "1001")
    );
    assert!(OcspResponse::from_der(&synthetic(None, &one, Some(&[ext(NONCE, false)]), 0)).is_ok());
    assert!(matches!(
        OcspResponse::from_der(&synthetic(None, &one, Some(&[ext(NONCE, true)]), 0)),
        Err(OcspError::UnhandledCriticalExtension(_))
    ));
    assert!(matches!(
        OcspResponse::from_der(&synthetic(None, &one, Some(&[ext(&[0x2a, 0x03], true)]), 0)),
        Err(OcspError::UnhandledCriticalExtension(_))
    ));
    assert!(matches!(
        OcspResponse::from_der(&synthetic(
            None,
            &one,
            Some(&[ext(NONCE, false), ext(NONCE, false)]),
            0
        )),
        Err(OcspError::DuplicateExtension(_))
    ));
    assert!(matches!(
        OcspResponse::from_der(&synthetic(None, &one, Some(&[]), 0)),
        Err(OcspError::Asn1(_))
    ));

    let crit_single = Single {
        extensions: Some(vec![ext(&[0x2a, 0x03], true)]),
        ..Single::default()
    };
    assert!(matches!(
        OcspResponse::from_der(&synthetic(None, &[crit_single.der()], None, 0)),
        Err(OcspError::UnhandledCriticalExtension(_))
    ));
    assert!(matches!(
        OcspResponse::from_der(&synthetic(Some(0), &one, None, 0)),
        Err(OcspError::Asn1(_))
    ));
    assert_eq!(
        OcspResponse::from_der(&synthetic(Some(1), &one, None, 0)).unwrap_err(),
        OcspError::UnsupportedVersion(2)
    );

    let with_reason = |r: u8| {
        Single {
            status: tlv(0xa1, &[gtime(), tlv(0xa0, &tlv(0x0a, &[r]))].concat()),
            ..Single::default()
        }
        .der()
    };
    assert_eq!(
        OcspResponse::from_der(&synthetic(None, &[with_reason(1)], None, 0))
            .unwrap()
            .responses[0]
            .status,
        OcspCertStatus::Revoked {
            at: 1_704_067_200,
            reason: RevocationReason::KeyCompromise
        }
    );
    assert_eq!(
        OcspResponse::from_der(&synthetic(None, &[with_reason(7)], None, 0)).unwrap_err(),
        OcspError::BadReason(7)
    );

    let md5 = Single {
        hash_oid: vec![0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x02, 0x05],
        hash_len: 16,
        ..Single::default()
    };
    assert!(matches!(
        OcspResponse::from_der(&synthetic(None, &[md5.der()], None, 0)),
        Err(OcspError::UnsupportedCertIdHash(_))
    ));
    let short = Single {
        hash_len: 19,
        ..Single::default()
    };
    assert_eq!(
        OcspResponse::from_der(&synthetic(None, &[short.der()], None, 0)).unwrap_err(),
        OcspError::CertIdHashLength
    );
    let bad_st = Single {
        status: tlv(0x83, &[]),
        ..Single::default()
    };
    assert!(OcspResponse::from_der(&synthetic(None, &[bad_st.der()], None, 0)).is_err());

    let many: Vec<Vec<u8>> = (0..=MAX_OCSP_RESPONSES_PER_RESPONSE)
        .map(|_| Single::default().der())
        .collect();
    assert_eq!(
        OcspResponse::from_der(&synthetic(None, &many, None, 0)).unwrap_err(),
        OcspError::TooMany
    );
    assert!(OcspResponse::from_der(&synthetic(None, &many[1..], None, 0)).is_ok());
    assert_eq!(
        OcspResponse::from_der(&synthetic(None, &one, None, MAX_OCSP_CERTIFICATES + 1))
            .unwrap_err(),
        OcspError::TooMany
    );
    assert!(OcspResponse::from_der(&synthetic(None, &one, None, MAX_OCSP_CERTIFICATES)).is_ok());
    assert!(!OcspError::TooMany.to_string().is_empty());
}

#[test]
fn response_limits_and_check_budgets() {
    let (leaf, root) = (cert("leaf"), cert("root"));

    // Bounded set capacity.
    let by_root = response("good-by-root");
    let mut set = RevocationSet::new();
    for i in 0..MAX_OCSP_RESPONSES {
        assert_eq!(set.add_ocsp(by_root.clone()), Some(i));
    }
    assert_eq!(set.add_ocsp(by_root), None);
    assert_eq!(set.ocsp_responses().len(), MAX_OCSP_RESPONSES);

    // OCSP checks share the CRL budget and fail closed.
    let good = response("good-delegated");
    let now = now_of(&good);
    let mut over = RevocationSet::new();
    for _ in 0..=MAX_CRL_CHECKS {
        over.add_ocsp(good.clone());
    }
    assert_eq!(
        over.state_of(&[&leaf, &root], 0, now),
        CertRevocation::NotChecked
    );
    let mut within = RevocationSet::new();
    for _ in 0..MAX_CRL_CHECKS / 2 {
        within.add_ocsp(good.clone());
    }
    assert_eq!(
        within.state_of(&[&leaf, &root], 0, now),
        CertRevocation::Good
    );

    // Responder CRL checks are budgeted and fail closed.
    let revoking = Crl::from_der(&bytes("crl-responder-revoked.der")).unwrap();
    let mut forged_der = bytes("crl-responder-revoked.der");
    *forged_der.last_mut().unwrap() ^= 1;
    let forged = Crl::from_der(&forged_der).unwrap();

    let mut s1 = RevocationSet::new();
    s1.mode = RevocationMode::OnlineRequired;
    s1.add_ocsp(good.clone());
    for _ in 0..MAX_CRL_CHECKS {
        s1.add_crl(forged.clone());
    }
    s1.add_crl(revoking.clone());
    assert_eq!(
        s1.state_of(&[&leaf, &root], 0, now),
        CertRevocation::NotChecked
    );

    let stale = revoking.next_update.unwrap() + 1;
    let mut cur = good.clone();
    cur.responses[0].next_update = Some(stale + 1);
    let mut s2 = RevocationSet::new();
    s2.mode = RevocationMode::OnlineRequired;
    s2.add_ocsp(cur);
    for _ in 0..4 {
        s2.add_crl(forged.clone());
    }
    s2.add_crl(revoking);
    assert_eq!(
        s2.state_of(&[&leaf, &root], 0, stale),
        CertRevocation::Unknown
    );

    let mut s3 = RevocationSet::new();
    s3.mode = RevocationMode::OnlineRequired;
    s3.add_ocsp(good.clone());
    for _ in 0..4 {
        s3.add_crl(forged.clone());
    }
    assert_eq!(s3.state_of(&[&leaf, &root], 0, now), CertRevocation::Good);

    // Issuer OCSP answer about responder is budgeted.
    let mut broken_der = bytes("revoked-responder-by-root.der");
    let root_der = bytes("root.der");
    let certs_at = broken_der
        .windows(root_der.len())
        .position(|w| w == root_der.as_slice())
        .unwrap()
        - 8;
    broken_der[certs_at - 1] ^= 1;
    let broken = OcspResponse::from_der(&broken_der).unwrap();
    assert!(!broken.verified_by(&root));
    let run_broken = |copies: usize| {
        let mut s = RevocationSet::new();
        s.mode = RevocationMode::OnlineRequired;
        s.add_ocsp(good.clone());
        for _ in 0..copies {
            s.add_ocsp(broken.clone());
        }
        s.state_of(&[&leaf, &root], 0, now)
    };
    assert_eq!(run_broken(4), CertRevocation::Good);
    assert_eq!(run_broken(MAX_CRL_CHECKS), CertRevocation::NotChecked);

    // Responses not claiming the issuer cost nothing to rule out.
    let mut relabelled = response("revoked-responder-by-root");
    relabelled.responder = ResponderId::ByName(leaf.subject.der.clone());
    let mut s4 = RevocationSet::new();
    s4.mode = RevocationMode::OnlineRequired;
    s4.add_ocsp(good);
    for _ in 0..(2 * MAX_CRL_CHECKS) {
        s4.add_ocsp(relabelled.clone());
    }
    assert_eq!(s4.state_of(&[&leaf, &root], 0, now), CertRevocation::Good);
    s4.add_ocsp(response("revoked-responder-by-root"));
    assert_eq!(
        s4.state_of(&[&leaf, &root], 0, now),
        CertRevocation::Unknown
    );
}

/// Writes seed inputs for the `timestamp_crl` fuzz target (selector 3: OCSP).
#[test]
#[ignore = "writes files; run on demand to seed the fuzz corpus"]
fn write_ocsp_fuzz_seeds() {
    let dir = std::path::PathBuf::from(
        std::env::var_os("PALISADE_FUZZ_SEED_DIR").expect("set PALISADE_FUZZ_SEED_DIR"),
    );
    std::fs::create_dir_all(&dir).unwrap();
    for name in [
        "good-by-root",
        "good-delegated",
        "revoked-delegated",
        "unknown-by-root",
    ] {
        let mut seed = vec![3_u8];
        seed.extend(bytes(&format!("{name}.der")));
        std::fs::write(dir.join(format!("ocsp-{name}")), seed).unwrap();
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    #[test]
    fn mutated_responses_never_panic_or_vouch_falsely(
        which in 0_usize..4,
        flips in proptest::collection::vec((any::<prop::sample::Index>(), any::<u8>()), 1..6),
    ) {
        let name = ["good-by-root", "good-delegated", "revoked-delegated", "good-by-key"][which];
        let original = bytes(&format!("{name}.der"));
        let mut data = original.clone();
        for (i, b) in flips {
            let at = i.index(data.len());
            data[at] = b;
        }
        if let Ok(r) = OcspResponse::from_der(&data)
            && data != original
            && r.verified_by(&cert("root"))
        {
            let before = OcspResponse::from_der(&original).unwrap();
            prop_assert_eq!(&r.responses, &before.responses);
        }
    }
}
