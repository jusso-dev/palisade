//! Timestamps, expiry, revocation, relaxations, and verification-error taxonomy (#50, #49).

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::cast_possible_truncation
)]

mod common;

use common::*;
use palisade_fileid::authenticode::{
    BadSignature, CertRevocation, CertSummary, CertificateMatch, CertificateOptions,
    CertificatePin, Coverage, Crl, CrlEntry, CrlError, DigestAlgorithm, ErrorIgnoreFlags,
    ExpiryPolicy, IgnoreFlag, MAX_CRL_CHECKS, MAX_CRLS, MAX_FILE_TIMESTAMPS, RelaxedCheck,
    RevocationFailure, RevocationMode, RevocationReason, RevocationSet, RevocationSource,
    RevokedCertificate, SignatureReport, SignatureStatus, SignatureValidity, SignerIssue,
    TimeValidity, TimestampKind, TimestampStatus, TrustConfig, TrustReport, UntrustedReason,
    ValidityContext, ValidityPolicy, ValidityReport, ValidityWarning, VerificationError,
    VerifyOptions, build_chain, evaluate_trust, evaluate_validity, parse_timestamp_time,
    status_error, verify_pe, verify_timestamps,
};
use palisade_fileid::hash::{Digest, HashAlgorithm};
use proptest::prelude::*;

const FIXTURES: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/timestamp");
const CHAIN_FIXTURES: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/chain");

const Y2020_06: i64 = 1_590_969_600;
const Y2021: i64 = 1_609_459_200;
const Y2021_06: i64 = 1_622_505_600;
const Y2023: i64 = 1_672_531_200;
const Y2026: i64 = 1_767_225_600;
const Y2030: i64 = 1_893_456_000;
const Y2041: i64 = 2_240_524_800;

fn bytes(name: &str) -> Vec<u8> {
    std::fs::read(format!("{FIXTURES}/{name}")).unwrap()
}
fn chain_der(name: &str) -> Vec<u8> {
    std::fs::read(format!("{CHAIN_FIXTURES}/{name}.der")).unwrap()
}
fn cert(name: &str) -> CertSummary {
    CertSummary::from_der(&bytes(name)).unwrap()
}
fn chain_cert(name: &str) -> CertSummary {
    CertSummary::from_der(&chain_der(name)).unwrap()
}
fn crl(name: &str) -> Crl {
    Crl::from_der(&bytes(name)).unwrap()
}
fn find(hay: &[u8], needle: &[u8]) -> usize {
    hay.windows(needle.len()).position(|w| w == needle).unwrap()
}

fn entry(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len() + 16);
    out.extend_from_slice(&(data.len() as u32 + 8).to_le_bytes());
    out.extend_from_slice(&0x0200_u16.to_le_bytes());
    out.extend_from_slice(&2_u16.to_le_bytes());
    out.extend_from_slice(data);
    while out.len() % 8 != 0 {
        out.push(0);
    }
    out
}

fn report_of(blob: &[u8]) -> SignatureReport {
    let img = PeBuilder {
        certificate: Some(entry(blob)),
        ..PeBuilder::default()
    }
    .build();
    verify_pe(&img, &VerifyOptions::default()).unwrap()
}

fn trust_with(label: &str, der: &[u8]) -> TrustConfig {
    let mut t = TrustConfig::new();
    t.add_anchor(label, der).unwrap();
    t
}

fn code_trust() -> TrustConfig {
    trust_with("code root", &bytes("root.der"))
}
fn tsa_trust() -> TrustConfig {
    trust_with("tsa root", &bytes("tsa-root.der"))
}
fn chain_root_trust() -> TrustConfig {
    trust_with("chain root", &chain_der("root"))
}

fn by_thumbprint(name: &str, at: Option<i64>, reason: RevocationReason) -> RevokedCertificate {
    RevokedCertificate {
        cert: CertificateMatch::Sha256Thumbprint(cert(name).sha256_thumbprint),
        revoked_at: at,
        reason,
        source: RevocationSource::Policy,
    }
}

struct Case {
    policy: ValidityPolicy,
    revocation: RevocationSet,
    tsa: TrustConfig,
    now: i64,
    floor: Option<i64>,
    digests: Vec<Digest>,
}

impl Case {
    fn new(now: i64) -> Self {
        Self {
            policy: ValidityPolicy::default(),
            revocation: RevocationSet::new(),
            tsa: tsa_trust(),
            now,
            floor: None,
            digests: Vec::new(),
        }
    }

    fn eval(&self, report: &SignatureReport, trust: &TrustReport) -> ValidityReport {
        let ctx = ValidityContext {
            now: self.now,
            clock_floor: self.floor,
            policy: &self.policy,
            revocation: &self.revocation,
            tsa_trust: &self.tsa,
            file_digests: &self.digests,
            version: None,
        };
        evaluate_validity(report, trust, &ctx)
    }

    fn run(&self, fixture: &str) -> ValidityReport {
        let report = report_of(&bytes(fixture));
        assert!(report.signatures[0].status.is_valid(), "{report:#?}");
        let trust = evaluate_trust(&report, &code_trust(), None);
        assert!(trust.signers[0].trusted, "{trust:#?}");
        self.eval(&report, &trust)
    }

    fn error(&self, fixture: &str) -> VerificationError {
        self.run(fixture).signatures[0].error
    }
}

fn judge_chain(
    names: &[&str],
    trust: &TrustConfig,
    policy: &ValidityPolicy,
    now: i64,
) -> SignatureValidity {
    let certs: Vec<Vec<u8>> = names.iter().map(|n| chain_der(n)).collect();
    let chain = build_chain(&certs, 0, trust).unwrap();
    let report = report_of(&bytes("leaf-untimestamped.p7"));
    let mut t = evaluate_trust(&report, &code_trust(), None);
    let signer = &mut t.signers[0];
    signer.untrusted.clear();
    if !chain.full_chain.anchored {
        signer.untrusted.push(UntrustedReason::NoTrustAnchor);
    }
    if !chain.permits_code_signing() {
        signer
            .untrusted
            .push(UntrustedReason::CodeSigningNotPermitted);
    }
    signer.trusted = signer.untrusted.is_empty();
    signer.chain = Some(chain);
    let mut case = Case::new(now);
    case.policy = policy.clone();
    case.eval(&report, &t).signatures[0].clone()
}

// --- Timestamps --------------------------------------------------------------

#[test]
fn timestamp_verification_and_tampering() {
    // RFC 3161 token + standalone time parser.
    let rep = report_of(&bytes("leaf-rfc3161.p7"));
    let sig = &rep.signatures[0];
    assert_eq!(sig.timestamp_tokens.len(), 1);
    let ts = &verify_timestamps(sig, &tsa_trust())[0];
    assert_eq!(
        (ts.kind, &ts.status, ts.valid, ts.time),
        (
            TimestampKind::Rfc3161,
            &TimestampStatus::Valid,
            true,
            Some(Y2021)
        )
    );
    assert_eq!(ts.digest_alg, Some(DigestAlgorithm::Sha256));
    assert!(ts.policy.is_some() && ts.serial_number.is_some());
    assert_eq!(
        ts.tsa_cert.as_ref().unwrap().subject.common_name(),
        Some("Palisade Test TSA")
    );
    assert!(ts.tsa_chain.as_ref().unwrap().full_chain.anchored);
    assert!(ts.earliest().unwrap() <= Y2021 && ts.latest().unwrap() >= Y2021);
    assert_eq!(parse_timestamp_time(TimestampKind::Rfc3161, &[]), None);
    assert_eq!(
        parse_timestamp_time(TimestampKind::CounterSignature, &[0x30, 0x00]),
        None
    );
    assert_eq!(
        parse_timestamp_time(TimestampKind::Rfc3161, &sig.timestamp_tokens[0].der),
        Some(Y2021)
    );

    // Standard RFC 3161 attribute OID + legacy countersignature.
    let aa_rep = report_of(&bytes("leaf-rfc3161-aa.p7"));
    assert!(aa_rep.signatures[0].status.is_valid());
    assert_eq!(
        aa_rep.signatures[0].timestamp_tokens[0].kind,
        TimestampKind::Rfc3161
    );
    assert!(verify_timestamps(&aa_rep.signatures[0], &tsa_trust())[0].valid);
    assert!(Case::new(Y2026).run("leaf-rfc3161-aa.p7").signatures[0].is_ok());

    let leg_rep = report_of(&bytes("leaf-legacy.p7"));
    let lsig = &leg_rep.signatures[0];
    assert!(
        lsig.status.is_valid() && lsig.timestamp_tokens[0].kind == TimestampKind::CounterSignature
    );
    let lts = &verify_timestamps(lsig, &tsa_trust())[0];
    assert_eq!(
        (&lts.status, lts.time, lts.accuracy_secs),
        (&TimestampStatus::Valid, Some(Y2021), 0)
    );
    assert_eq!(
        lts.tsa_cert.as_ref().unwrap().subject.common_name(),
        Some("Palisade Test TSA")
    );

    // Imprint mismatch (spliced RFC 3161 and tampered legacy sig value).
    let mut spliced = rep.clone();
    spliced.signatures[0].timestamp_tokens = report_of(&bytes("current-rfc3161.p7")).signatures[0]
        .timestamp_tokens
        .clone();
    assert_eq!(
        verify_timestamps(&spliced.signatures[0], &tsa_trust())[0].status,
        TimestampStatus::ImprintMismatch
    );
    let mut bad_leg = lsig.clone();
    bad_leg.signature_value[0] ^= 1;
    assert_eq!(
        verify_timestamps(&bad_leg, &tsa_trust())[0].status,
        TimestampStatus::ImprintMismatch
    );

    // Tampered TSTInfo, signature, truncated token, and ESS signingCertificate binding.
    let mut c1 = sig.clone();
    let at = find(&c1.timestamp_tokens[0].der, b"20210101000000");
    c1.timestamp_tokens[0].der[at + 3] = b'2';
    assert_eq!(
        verify_timestamps(&c1, &tsa_trust())[0].status,
        TimestampStatus::ContentDigestMismatch
    );

    let mut c2 = sig.clone();
    *c2.timestamp_tokens[0].der.last_mut().unwrap() ^= 1;
    assert_eq!(
        verify_timestamps(&c2, &tsa_trust())[0].status,
        TimestampStatus::SignatureInvalid
    );

    let mut c3 = sig.clone();
    c3.timestamp_tokens[0].der.truncate(40);
    assert!(matches!(
        verify_timestamps(&c3, &tsa_trust())[0].status,
        TimestampStatus::Malformed(_)
    ));

    let mut c4 = sig.clone();
    let (orig, reissued) = (bytes("tsa.der"), bytes("tsa-reissued.der"));
    assert_eq!(orig.len(), reissued.len());
    let at = find(&c4.timestamp_tokens[0].der, &orig);
    c4.timestamp_tokens[0].der[at..at + orig.len()].copy_from_slice(&reissued);
    assert_eq!(
        verify_timestamps(&c4, &tsa_trust())[0].status,
        TimestampStatus::SigningCertificateMismatch
    );

    // Earliest valid timestamp wins.
    let mut multi = rep;
    let later = report_of(&bytes("leaf-rfc3161-2023.p7"));
    let mut tokens = later.signatures[0].timestamp_tokens.clone();
    tokens.extend(multi.signatures[0].timestamp_tokens.clone());
    multi.signatures[0].timestamp_tokens = tokens;
    let trust = evaluate_trust(&multi, &code_trust(), None);
    let vs = &Case::new(Y2026).eval(&multi, &trust).signatures[0];
    assert!(vs.timestamps.iter().all(|t| t.valid), "{vs:#?}");
    assert_eq!(
        (vs.trusted_timestamp, vs.signing_time, vs.error),
        (Some(1), Some(Y2021), VerificationError::Ok)
    );
}

#[test]
fn a_timestamp_needs_a_trusted_tsa() {
    let rep = report_of(&bytes("leaf-rfc3161.p7"));
    let sig = &rep.signatures[0];
    for cfg in [code_trust(), TrustConfig::new()] {
        let t = &verify_timestamps(sig, &cfg)[0];
        assert_eq!(
            (&t.status, t.valid),
            (&TimestampStatus::UntrustedTsa, false)
        );
    }
    assert_eq!(
        verify_timestamps(
            &report_of(&bytes("current-rfc3161-cs-ca.p7")).signatures[0],
            &tsa_trust()
        )[0]
        .status,
        TimestampStatus::MissingTimeStampingEku
    );
    assert_eq!(
        verify_timestamps(
            &report_of(&bytes("leaf-rfc3161-2018.p7")).signatures[0],
            &tsa_trust()
        )[0]
        .status,
        TimestampStatus::TsaNotValidAtTime
    );
    assert_eq!(
        Case::new(Y2041).run("leaf-rfc3161.p7").signatures[0].trusted_timestamp,
        Some(0)
    );

    let mut no_tsa = Case::new(Y2026);
    no_tsa.tsa = TrustConfig::new();
    let s = &no_tsa.run("leaf-rfc3161.p7").signatures[0];
    assert_eq!(
        (
            s.trusted_timestamp,
            s.validity,
            s.signer_issue,
            s.error,
            s.error.code()
        ),
        (
            None,
            Some(TimeValidity::Expired),
            Some(SignerIssue::ExpiredLeaf),
            VerificationError::SigningTimeUntrusted,
            9
        )
    );
    assert!(no_tsa.run("current-rfc3161.p7").signatures[0].is_ok());
}

#[test]
fn rolling_the_clock_back_does_not_revive_an_expired_signer() {
    let mut rb = Case::new(Y2021);
    rb.floor = Some(Y2026);
    let v = rb.run("leaf-untimestamped.p7");
    assert!(
        v.clock_suspect
            && v.effective_now == Y2026
            && v.signatures[0].error == VerificationError::Expired
    );

    let mut early = Case::new(1_546_300_800);
    assert!(early.run("current-rfc3161.p7").signatures[0].is_ok());
    let v = early.run("leaf-untimestamped.p7");
    assert_eq!(
        (v.signatures[0].validity, v.signatures[0].error),
        (Some(TimeValidity::NotYetValid), VerificationError::Expired)
    );
    early.floor = Some(1_561_939_200);
    let v = early.run("leaf-untimestamped.p7");
    assert!(
        v.clock_suspect
            && v.signatures[0].is_ok()
            && v.signatures[0]
                .warnings
                .contains(&ValidityWarning::NotYetValidClockSuspect)
    );
}

// --- Expiry, clock rollback, and policy constraints. -------------------------

#[test]
fn expiry_clock_and_policy_constraints() {
    // Expired signer: valid with timestamp, expired without, SignedOutsideValidity if timestamped late.
    let v = Case::new(Y2026).run("leaf-rfc3161.p7");
    assert_eq!(
        (
            v.signatures[0].validity,
            v.signatures[0].error,
            v.primary,
            v.error
        ),
        (
            Some(TimeValidity::ValidTimestamped),
            VerificationError::Ok,
            Some(0),
            VerificationError::Ok
        )
    );

    let v = Case::new(Y2026).run("leaf-untimestamped.p7");
    assert_eq!(
        (
            v.signatures[0].validity,
            v.signatures[0].error,
            v.signatures[0].error.code(),
            v.primary
        ),
        (
            Some(TimeValidity::Expired),
            VerificationError::Expired,
            5,
            None
        )
    );
    let v = Case::new(Y2021).run("leaf-untimestamped.p7");
    assert_eq!(
        (v.signatures[0].validity, v.signatures[0].is_ok()),
        (Some(TimeValidity::Valid), true)
    );

    let v = Case::new(Y2026).run("leaf-rfc3161-2023.p7");
    assert_eq!(
        (
            v.signatures[0].signing_time,
            v.signatures[0].validity,
            v.signatures[0].error
        ),
        (
            Some(Y2023),
            Some(TimeValidity::SignedOutsideValidity),
            VerificationError::Expired
        )
    );

    // Lifetime signing EKU ignores timestamp after expiry.
    let v = Case::new(Y2026).run("lifetime-rfc3161.p7");
    let sig = &v.signatures[0];
    assert!(sig.lifetime_signing);
    assert_eq!(
        (sig.trusted_timestamp, sig.validity, sig.error),
        (
            Some(0),
            Some(TimeValidity::Expired),
            VerificationError::Expired
        )
    );
    assert!(Case::new(Y2021).run("lifetime-rfc3161.p7").signatures[0].is_ok());

    // Strict & Ignore expiry policies.
    let mut ep = Case::new(Y2026);
    ep.policy.expiry_policy = ExpiryPolicy::Strict;
    assert_eq!(ep.error("leaf-rfc3161.p7"), VerificationError::Expired);
    assert!(ep.run("current-rfc3161.p7").signatures[0].is_ok());
    ep.policy.expiry_policy = ExpiryPolicy::Ignore;
    let v = ep.run("leaf-untimestamped.p7");
    assert!(
        v.signatures[0].is_ok()
            && v.signatures[0].validity == Some(TimeValidity::Expired)
            && v.signatures[0]
                .warnings
                .contains(&ValidityWarning::ExpiryIgnored)
    );
    assert_eq!(ep.error("lifetime-rfc3161.p7"), VerificationError::Ok);

    // SHA-1 timestamp cutoff, sign_time_after, requires_countersignature, min_rsa_bits.
    let mut sha1 = Case::new(Y2026);
    assert!(sha1.run("leaf-rfc3161-sha1.p7").signatures[0].is_ok());
    sha1.policy.sha1_timestamp_cutoff = Some(Y2020_06);
    let s = &sha1.run("leaf-rfc3161-sha1.p7").signatures[0];
    assert_eq!(
        (
            &s.timestamps[0].status,
            s.trusted_timestamp,
            s.error,
            s.error.code()
        ),
        (
            &TimestampStatus::Sha1PastCutoff,
            None,
            VerificationError::Sha1TimestampPastCutoff,
            20
        )
    );
    assert!(sha1.run("leaf-rfc3161.p7").signatures[0].is_ok());
    sha1.policy.sha1_timestamp_cutoff = Some(Y2021_06);
    assert!(sha1.run("leaf-rfc3161-sha1.p7").signatures[0].is_ok());

    let mut sta = Case::new(Y2021);
    sta.policy.sign_time_after = Some(Y2020_06);
    assert!(sta.run("leaf-rfc3161.p7").signatures[0].is_ok());
    assert_eq!(
        sta.error("leaf-untimestamped.p7"),
        VerificationError::SigningTimeUntrusted
    );
    sta.policy.sign_time_after = Some(Y2021_06);
    assert_eq!(
        sta.error("leaf-rfc3161.p7"),
        VerificationError::SigningTimeUntrusted
    );

    let mut req = Case::new(Y2021);
    req.policy.requires_countersignature = true;
    assert!(
        req.run("leaf-rfc3161.p7").signatures[0].is_ok()
            && req.run("leaf-legacy.p7").signatures[0].is_ok()
    );
    let s = &req.run("leaf-untimestamped.p7").signatures[0];
    assert_eq!(
        (s.error, s.error.code()),
        (VerificationError::CountersignatureRequired, 1005)
    );
    req.tsa = TrustConfig::new();
    assert_eq!(
        req.error("leaf-rfc3161.p7"),
        VerificationError::CountersignatureRequired
    );

    let mut bits = Case::new(Y2021);
    bits.policy.min_rsa_bits = Some(2048);
    assert!(bits.run("current-rfc3161.p7").signatures[0].is_ok());
    bits.policy.min_rsa_bits = Some(3072);
    assert_eq!(
        bits.error("current-rfc3161.p7"),
        VerificationError::KeyTooSmall
    );

    // Expired intermediate and pinned self-signed leaf anchor.
    let exp_chain = build_chain(
        &[chain_der("leaf-expired-ca"), chain_der("inter-expired")],
        0,
        &chain_root_trust(),
    )
    .unwrap();
    assert!(exp_chain.full_chain.anchored);
    let rep = report_of(&bytes("leaf-untimestamped.p7"));
    let mut trust = evaluate_trust(&rep, &code_trust(), None);
    trust.signers[0].chain = Some(exp_chain);
    let v = Case::new(Y2026).eval(&rep, &trust);
    assert_eq!(
        (
            v.signatures[0].validity,
            v.signatures[0].signer_issue,
            v.signatures[0].error
        ),
        (
            Some(TimeValidity::Expired),
            None,
            VerificationError::Expired
        )
    );

    let pinned_der = chain_der("leaf-self-signed");
    let pinned_cert = CertSummary::from_der(&pinned_der).unwrap();
    let pinned_cfg = trust_with("pinned", &pinned_der);
    let pin_chain = build_chain(&[pinned_der], 0, &pinned_cfg).unwrap();
    assert!(pin_chain.full_chain.anchored && pin_chain.full_chain.certs.len() == 1);
    trust.signers[0].chain = Some(pin_chain);
    assert_eq!(
        Case::new(pinned_cert.not_before + 1)
            .eval(&rep, &trust)
            .signatures[0]
            .validity,
        Some(TimeValidity::Valid)
    );
    for pol in [ExpiryPolicy::TimestampAware, ExpiryPolicy::Strict] {
        let mut c = Case::new(pinned_cert.not_after + 1);
        c.policy.expiry_policy = pol;
        let s = &c.eval(&rep, &trust).signatures[0];
        assert_eq!(
            (s.validity, s.error),
            (Some(TimeValidity::Expired), VerificationError::Expired),
            "{pol:?}"
        );
    }
}

// --- Revocation, CRLs, and budgets. ------------------------------------------

#[test]
fn revocation_before_the_signing_time_always_revokes() {
    let mut before = Case::new(Y2026);
    before.revocation.add_certificate(by_thumbprint(
        "leaf.der",
        Some(Y2020_06),
        RevocationReason::Superseded,
    ));
    assert_eq!(before.error("leaf-rfc3161.p7"), VerificationError::Revoked);
    before.policy.strict_key_compromise = false;
    assert_eq!(before.error("leaf-rfc3161.p7"), VerificationError::Revoked);
}

#[test]
fn a_forged_crl_cannot_revoke_and_cannot_vouch() {
    let mut forged = Case::new(Y2026);
    forged.revocation.add_crl(crl("crl-forged.der")).unwrap();
    let sig = &forged.run("leaf-rfc3161.p7").signatures[0];
    assert_eq!(sig.error, VerificationError::Ok);
    assert!(!sig.revocation.iter().any(|r| {
        r.state
            .parts()
            .0
            .iter()
            .any(|e| e.source == RevocationSource::Crl(0))
    }));

    forged.revocation.mode = RevocationMode::OnlineRequired;
    forged.revocation.failure = RevocationFailure::FailClosed;
    assert!(forged.run("leaf-rfc3161.p7").signatures[0].is_ok());

    let (mut named, root_c) = (cert("leaf.der"), cert("root.der"));
    named.crl_distribution_points = vec!["http://crl.example.test/root.crl".into()];
    assert_eq!(
        forged.revocation.state_of(&[&named, &root_c], 0, Y2026),
        CertRevocation::Unknown
    );
}

#[test]
fn offline_revocation_reasons_file_hashes_and_crls() {
    // Offline revocation by thumbprint, TBS hashes, issuer+serial, root, and case-insensitive hex.
    let cur = cert("current.der");
    let mut c = Case::new(Y2021);
    c.revocation.add_certificate(by_thumbprint(
        "current.der",
        None,
        RevocationReason::Unspecified,
    ));
    let s = &c.run("current-rfc3161.p7").signatures[0];
    assert_eq!(
        (s.error, s.error.code(), s.revocation[0].effective),
        (VerificationError::Revoked, 4, true)
    );

    for cm in [
        CertificateMatch::TbsHash(cur.tbs_hash.clone().unwrap()),
        CertificateMatch::TbsHash(cur.tbs_hash_sha256.clone()),
        CertificateMatch::TbsHash(cur.tbs_hash_sha256.to_uppercase()),
        CertificateMatch::Sha256Thumbprint(cur.sha256_thumbprint.to_uppercase()),
        CertificateMatch::IssuerSerial {
            issuer: cur.issuer.der.clone(),
            serial: cur.serial.clone(),
        },
    ] {
        let mut case = Case::new(Y2021);
        case.revocation.add_certificate(RevokedCertificate {
            cert: cm,
            revoked_at: None,
            reason: RevocationReason::Unspecified,
            source: RevocationSource::OsDisallowedList,
        });
        assert_eq!(case.error("current-rfc3161.p7"), VerificationError::Revoked);
    }
    assert!(CertificatePin::TbsHash(cur.tbs_hash_sha256.to_uppercase()).matches(&cur));

    let mut root_rev = Case::new(Y2021);
    root_rev.revocation.add_certificate(by_thumbprint(
        "root.der",
        None,
        RevocationReason::CaCompromise,
    ));
    assert_eq!(
        root_rev.error("current-rfc3161.p7"),
        VerificationError::Revoked
    );

    // Revocation after signing time, all 10 reason codes, and policy toggles.
    let mut after = Case::new(Y2026);
    after.revocation.add_certificate(by_thumbprint(
        "leaf.der",
        Some(Y2021_06),
        RevocationReason::Superseded,
    ));
    let s = &after.run("leaf-rfc3161.p7").signatures[0];
    assert!(
        s.is_ok()
            && s.warnings
                .contains(&ValidityWarning::RevokedAfterSigning { position: 0 })
    );
    let mut unts = Case::new(Y2021);
    unts.revocation = after.revocation.clone();
    assert_eq!(
        unts.error("leaf-untimestamped.p7"),
        VerificationError::Revoked
    );
    after.policy.revocation_honours_timestamp = false;
    assert_eq!(after.error("leaf-rfc3161.p7"), VerificationError::Revoked);

    for code in [0, 1, 2, 3, 4, 5, 6, 8, 9, 10] {
        let reason = RevocationReason::from_code(code).unwrap();
        for strict in [true, false] {
            let mut case = Case::new(Y2026);
            case.policy.strict_key_compromise = strict;
            case.revocation
                .add_certificate(by_thumbprint("leaf.der", Some(Y2021_06), reason));
            let expect = if strict && reason.is_compromise() {
                VerificationError::Revoked
            } else {
                VerificationError::Ok
            };
            assert_eq!(
                case.error("leaf-rfc3161.p7"),
                expect,
                "{reason:?} strict={strict}"
            );
        }
    }

    // Revoked file hash -> code 19.
    let mut fh = Case::new(Y2021);
    let dig = Digest::new(HashAlgorithm::Sha256, &[7; 32]).unwrap();
    fh.revocation.add_file_hash(dig.clone());
    assert!(fh.run("current-rfc3161.p7").signatures[0].is_ok());
    fh.digests = vec![dig];
    let v = fh.run("current-rfc3161.p7");
    assert!(v.file_revoked && v.signatures[0].signer_issue.is_none());
    assert_eq!(
        (v.signatures[0].error, v.signatures[0].error.code(), v.error),
        (
            VerificationError::RevokedByHash,
            19,
            VerificationError::RevokedByHash
        )
    );

    // CRL parsing, negative cases, freshness, multiple entries per serial, invalidity date, and forged/TSA CRLs.
    let c = crl("crl-leaf-compromise-after.der");
    assert_eq!(
        (
            c.version,
            c.issuer.common_name(),
            c.this_update,
            c.next_update
        ),
        (
            2,
            Some("Palisade Timestamp Test Root"),
            1_704_067_200,
            Some(2_019_686_400)
        )
    );
    assert_eq!(
        (
            c.entries().len(),
            c.entries()[0].serial.as_str(),
            c.entries()[0].revocation_date,
            c.entries()[0].reason
        ),
        (1, "1001", Y2021_06, RevocationReason::KeyCompromise)
    );
    assert!(c.authority_key_id.is_some() && c.crl_number.as_deref() == Some("01"));
    let empty = crl("crl-empty.der");
    assert!(empty.entries().is_empty());

    let good_der = bytes("crl-empty.der");
    for len in [0, 1, 10, good_der.len() - 1] {
        assert!(Crl::from_der(&good_der[..len]).is_err());
    }
    let mut long = good_der.clone();
    long.push(0);
    assert!(Crl::from_der(&long).is_err());
    let alg = [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b];
    let last = good_der.windows(alg.len()).rposition(|w| w == alg).unwrap();
    let mut mismatch = good_der;
    mismatch[last + alg.len() - 1] = 0x0c;
    assert_eq!(
        Crl::from_der(&mismatch).unwrap_err(),
        CrlError::SignatureAlgorithmMismatch
    );

    for (name, names_leaf, expect) in [
        ("crl-leaf-superseded-after.der", true, VerificationError::Ok),
        (
            "crl-leaf-compromise-after.der",
            true,
            VerificationError::Revoked,
        ),
        ("crl-leaf-before.der", true, VerificationError::Revoked),
        ("crl-empty.der", false, VerificationError::Ok),
    ] {
        let mut case = Case::new(Y2026);
        case.revocation.add_crl(crl(name)).unwrap();
        let sig = &case.run("leaf-rfc3161.p7").signatures[0];
        assert_eq!(sig.error, expect, "{name}: {sig:#?}");
        let from_crl = sig.revocation.iter().any(|r| {
            r.state
                .parts()
                .0
                .iter()
                .any(|e| e.source == RevocationSource::Crl(0))
        });
        assert_eq!(from_crl, names_leaf, "{name}");
    }
    let mut unts_crl = Case::new(Y2021);
    unts_crl
        .revocation
        .add_crl(crl("crl-leaf-superseded-after.der"))
        .unwrap();
    assert_eq!(
        unts_crl.error("leaf-untimestamped.p7"),
        VerificationError::Revoked
    );

    // Unavailable unmatched URL and TSA CRL.
    let mut unavail = Case::new(Y2021);
    unavail.revocation.mode = RevocationMode::Online;
    unavail.revocation.failure = RevocationFailure::FailClosed;
    unavail.revocation.unavailable_urls = vec!["http://crl.example.test/ca.crl".into()];
    assert!(unavail.run("current-rfc3161.p7").signatures[0].is_ok());

    let mut tsa_rev = Case::new(Y2026);
    tsa_rev
        .revocation
        .add_crl(crl("crl-tsa-before.der"))
        .unwrap();
    let s = &tsa_rev.run("leaf-rfc3161.p7").signatures[0];
    assert_eq!(
        (&s.timestamps[0].status, s.trusted_timestamp, s.error),
        (
            &TimestampStatus::TsaRevoked,
            None,
            VerificationError::SigningTimeUntrusted
        )
    );

    // Only a current CRL proves Good; stale CRL still revokes.
    assert!(
        empty.is_current(Y2026) && !empty.is_current(Y2023) && !empty.is_current(2_051_222_400)
    );
    let (leaf_c, root_c) = (cert("leaf.der"), cert("root.der"));
    let mut stale_rev = RevocationSet::new();
    stale_rev.add_crl(crl("crl-leaf-before.der")).unwrap();
    for now in [Y2023, Y2026, 2_051_222_400] {
        assert!(matches!(
            stale_rev.state_of(&[&leaf_c, &root_c], 0, now),
            CertRevocation::Revoked { .. }
        ));
    }
    let mut named = leaf_c;
    named.crl_distribution_points = vec!["http://crl.example.test/root.crl".into()];
    let mut stale_good = RevocationSet::new();
    stale_good.unavailable_urls = named.crl_distribution_points.clone();
    stale_good.add_crl(empty).unwrap();
    assert_eq!(
        stale_good.state_of(&[&named, &root_c], 0, Y2026),
        CertRevocation::Good
    );
    assert_eq!(
        stale_good.state_of(&[&named, &root_c], 0, Y2023),
        CertRevocation::Unknown
    );

    // Distribution point on chain fixture.
    let cl = chain_cert("leaf");
    assert!(!cl.crl_distribution_points.is_empty());
    let ch = build_chain(
        &[chain_der("leaf"), chain_der("inter")],
        0,
        &chain_root_trust(),
    )
    .unwrap();
    let cs: Vec<_> = ch.full_chain_certs().collect();
    let mut set = RevocationSet::new();
    assert_eq!(set.state_of(&cs, 0, Y2026), CertRevocation::Good);
    set.unavailable_urls = cl.crl_distribution_points;
    assert_eq!(set.state_of(&cs, 0, Y2026), CertRevocation::Unknown);
    let mut online = RevocationSet::new();
    online.mode = RevocationMode::OnlineRequired;
    assert_eq!(
        (
            online.state_of(&cs, 0, Y2026),
            online.state_of(&cs, 1, Y2026)
        ),
        (CertRevocation::Unknown, CertRevocation::Good)
    );

    // Multiple entries for same serial (hold + compromise) + offline duplicate entries + invalidity_date.
    let twice = crl("crl-leaf-twice.der");
    let ents: Vec<_> = twice.entries_for("1001").collect();
    assert_eq!(
        (ents.len(), ents[0].reason, ents[1].reason),
        (
            2,
            RevocationReason::CertificateHold,
            RevocationReason::KeyCompromise
        )
    );
    assert_eq!(
        (
            twice.entries_for("1001".to_uppercase().as_str()).count(),
            twice.entries_for("1002").count()
        ),
        (2, 0)
    );
    let mut tc = Case::new(Y2026);
    tc.revocation.add_crl(twice).unwrap();
    assert_eq!(tc.error("leaf-rfc3161.p7"), VerificationError::Revoked);
    tc.policy.strict_key_compromise = false;
    assert!(tc.run("leaf-rfc3161.p7").signatures[0].is_ok());

    let mut off_twice = Case::new(Y2026);
    off_twice.revocation.add_certificate(by_thumbprint(
        "leaf.der",
        Some(Y2021_06),
        RevocationReason::Superseded,
    ));
    off_twice.revocation.add_certificate(by_thumbprint(
        "leaf.der",
        Some(Y2021_06),
        RevocationReason::KeyCompromise,
    ));
    assert_eq!(
        off_twice.error("leaf-rfc3161.p7"),
        VerificationError::Revoked
    );

    let e = CrlEntry {
        serial: "1001".into(),
        revocation_date: Y2021_06,
        reason: RevocationReason::KeyCompromise,
        invalidity_date: Some(Y2020_06),
    };
    assert_eq!(e.effective_date(), Y2020_06);
    assert_eq!(
        CrlEntry {
            invalidity_date: Some(Y2023),
            ..e
        }
        .effective_date(),
        Y2021_06
    );
}

#[test]
fn budgets_and_coverage_invariants() {
    // CRL cap & per-file timestamp budget.
    let mut set = RevocationSet::new();
    let empty = crl("crl-empty.der");
    for _ in 0..MAX_CRLS {
        assert!(set.add_crl(empty.clone()).is_some());
    }
    assert!(set.add_crl(empty.clone()).is_none());

    let mut rep = report_of(&bytes("leaf-rfc3161.p7"));
    let tok = rep.signatures[0].timestamp_tokens[0].clone();
    rep.signatures[0].timestamp_tokens = vec![tok; MAX_FILE_TIMESTAMPS + 3];
    let trust = evaluate_trust(&rep, &code_trust(), None);
    let ts = &Case::new(Y2021).eval(&rep, &trust).signatures[0].timestamps;
    assert_eq!(ts.len(), MAX_FILE_TIMESTAMPS + 3);
    assert!(ts[..MAX_FILE_TIMESTAMPS].iter().all(|t| t.valid));
    assert!(
        ts[MAX_FILE_TIMESTAMPS..]
            .iter()
            .all(|t| t.status == TimestampStatus::NotChecked && !t.valid)
    );

    // CRL signature check budget & untrusted chains skipping CRL checks.
    let mut bud = Case::new(Y2026);
    for _ in 0..MAX_CRL_CHECKS {
        bud.revocation.add_crl(empty.clone()).unwrap();
    }
    assert!(bud.run("leaf-rfc3161.p7").signatures[0].is_ok());
    bud.revocation.add_crl(empty.clone()).unwrap();
    let s = &bud.run("leaf-rfc3161.p7").signatures[0];
    assert_eq!(s.error, VerificationError::RevocationUnavailable);
    assert!(
        s.revocation
            .iter()
            .any(|r| r.state.parts().1 == Coverage::NotChecked)
    );

    let rep0 = report_of(&bytes("leaf-rfc3161.p7"));
    let untrust = evaluate_trust(&rep0, &TrustConfig::new(), None);
    let mut uc = Case::new(Y2026);
    uc.revocation.add_crl(crl("crl-leaf-before.der")).unwrap();
    let uv = uc.eval(&rep0, &untrust);
    assert_eq!(uv.signatures[0].error, VerificationError::UntrustedRoot);
    assert!(uv.signatures[0].revocation.is_empty());

    // Excused offline entry never hides missing CRL budget or unavailable URL coverage (leaf and TSA).
    let mut ex = Case::new(Y2026);
    ex.revocation.add_certificate(by_thumbprint(
        "leaf.der",
        Some(Y2021_06),
        RevocationReason::Superseded,
    ));
    assert!(ex.run("leaf-rfc3161.p7").signatures[0].is_ok());
    for _ in 0..=MAX_CRL_CHECKS {
        ex.revocation.add_crl(empty.clone()).unwrap();
    }
    assert_eq!(
        ex.error("leaf-rfc3161.p7"),
        VerificationError::RevocationUnavailable
    );

    let mut trust = evaluate_trust(&rep0, &code_trust(), None);
    let ch = trust.signers[0].chain.as_mut().unwrap();
    let url = "http://crl.example.test/root.crl".to_owned();
    let li = ch.leaf;
    ch.certificates[li].cert.crl_distribution_points = vec![url.clone()];
    for failure in [RevocationFailure::FailOpen, RevocationFailure::FailClosed] {
        let mut c = Case::new(Y2026);
        c.revocation.failure = failure;
        c.revocation.unavailable_urls = vec![url.clone()];
        c.revocation.add_certificate(by_thumbprint(
            "leaf.der",
            Some(Y2021_06),
            RevocationReason::Superseded,
        ));
        let sig = &c.eval(&rep0, &trust).signatures[0];
        match failure {
            RevocationFailure::FailClosed => {
                assert_eq!(sig.error, VerificationError::RevocationUnavailable)
            }
            RevocationFailure::FailOpen => assert!(
                sig.is_ok()
                    && sig
                        .warnings
                        .contains(&ValidityWarning::RevocationUnknown { position: 0 })
            ),
        }
    }

    let mut tsa_ex = Case::new(Y2026);
    tsa_ex.revocation.add_certificate(by_thumbprint(
        "tsa.der",
        Some(Y2023),
        RevocationReason::Superseded,
    ));
    assert!(tsa_ex.run("current-rfc3161.p7").signatures[0].timestamps[0].valid);
    for _ in 0..=MAX_CRL_CHECKS {
        tsa_ex.revocation.add_crl(crl("crl-tsa-empty.der")).unwrap();
    }
    let ts_sig = &tsa_ex.run("current-rfc3161.p7").signatures[0];
    assert_eq!(
        (&ts_sig.timestamps[0].status, ts_sig.trusted_timestamp),
        (&TimestampStatus::TsaRevocationUnknown, None)
    );
}

// --- Per-certificate relaxations & chain-building flags. ---------------------

#[test]
fn relaxations_and_chain_flags() {
    // IGNORE_EXPIRY pin scoping.
    let leaf = cert("leaf.der");
    let mut c = Case::new(Y2026);
    c.policy.certificate_options.push(CertificateOptions {
        label: "legacy vendor".into(),
        pin: CertificatePin::Sha256Thumbprint(leaf.sha256_thumbprint.clone()),
        flags: ErrorIgnoreFlags(ErrorIgnoreFlags::IGNORE_EXPIRY),
    });
    let s = &c.run("leaf-untimestamped.p7").signatures[0];
    assert!(s.is_ok() && s.relaxed.len() == 1);
    assert_eq!(
        (s.relaxed[0].flag, s.relaxed[0].suppressed),
        (IgnoreFlag::IgnoreExpiry, VerificationError::Expired)
    );
    c.policy.certificate_options[0].pin =
        CertificatePin::TbsHash(cert("lifetime.der").tbs_hash_sha256);
    assert_eq!(c.error("leaf-untimestamped.p7"), VerificationError::Expired);
    c.policy.certificate_options[0] = CertificateOptions {
        label: "x".into(),
        pin: CertificatePin::Sha256Thumbprint(leaf.sha256_thumbprint),
        flags: ErrorIgnoreFlags(ErrorIgnoreFlags::IGNORE_REVOCATION_UNKNOWN),
    };
    assert_eq!(c.error("leaf-untimestamped.p7"), VerificationError::Expired);

    // ALLOW_UNTRUSTED_ROOT works on complete chain, never excuses incomplete chain.
    let rep = report_of(&bytes("current-rfc3161.p7"));
    let untrust = evaluate_trust(&rep, &TrustConfig::new(), None);
    assert!(!untrust.signers[0].trusted);
    let mut c = Case::new(Y2021);
    assert_eq!(
        (
            c.eval(&rep, &untrust).signatures[0].error,
            VerificationError::UntrustedRoot.code()
        ),
        (VerificationError::UntrustedRoot, 7)
    );
    c.policy.certificate_options.push(CertificateOptions {
        label: "lab root".into(),
        pin: CertificatePin::Sha256Thumbprint(cert("root.der").sha256_thumbprint),
        flags: ErrorIgnoreFlags(ErrorIgnoreFlags::ALLOW_UNTRUSTED_ROOT),
    });
    let v = c.eval(&rep, &untrust);
    assert!(
        v.signatures[0].is_ok()
            && v.signatures[0].relaxed[0].flag == IgnoreFlag::AllowUntrustedRoot
            && v.primary == Some(0)
    );

    let mut inc_rep = rep.clone();
    let root_der = bytes("root.der");
    let cur_der = bytes("current.der");
    inc_rep.signatures[0]
        .certs_in_blob
        .retain(|b| *b != root_der);
    inc_rep.signatures[0].signer.as_mut().unwrap().signer_cert = inc_rep.signatures[0]
        .certs_in_blob
        .iter()
        .position(|b| *b == cur_der)
        .unwrap();
    let inc_trust = evaluate_trust(&inc_rep, &TrustConfig::new(), None);
    let mut c_all = Case::new(Y2021);
    c_all.policy.certificate_options.push(CertificateOptions {
        label: "pinned leaf".into(),
        pin: CertificatePin::Sha256Thumbprint(cert("current.der").sha256_thumbprint),
        flags: ErrorIgnoreFlags(ErrorIgnoreFlags::ALL),
    });
    let v = c_all.eval(&inc_rep, &inc_trust);
    assert_eq!(
        (
            v.signatures[0].error,
            v.signatures[0].relaxed.is_empty(),
            v.primary
        ),
        (VerificationError::ChainIncomplete, true, None)
    );

    // IGNORE_INVALID_USAGE relaxes EKU failure for pinned cert.
    let mut eku_trust = evaluate_trust(&rep, &code_trust(), None);
    eku_trust.signers[0].untrusted = vec![UntrustedReason::CodeSigningNotPermitted];
    eku_trust.signers[0].trusted = false;
    let mut c_eku = Case::new(Y2021);
    assert_eq!(
        c_eku.eval(&rep, &eku_trust).signatures[0].error,
        VerificationError::MissingRequiredEku
    );
    c_eku.policy.certificate_options.push(CertificateOptions {
        label: "x".into(),
        pin: CertificatePin::Sha256Thumbprint(cert("current.der").sha256_thumbprint),
        flags: ErrorIgnoreFlags(ErrorIgnoreFlags::IGNORE_INVALID_USAGE),
    });
    let s = &c_eku.eval(&rep, &eku_trust).signatures[0];
    assert!(
        s.is_ok()
            && s.relaxed[0].flag == IgnoreFlag::IgnoreInvalidUsage
            && s.relaxed[0].suppressed == VerificationError::MissingRequiredEku
    );

    // IGNORE_BASIC_CONSTRAINTS requires option naming the issuer.
    let bc_names = ["leaf-under-not-ca", "inter-not-ca", "root"];
    let opt = CertificateOptions {
        label: "legacy CA".into(),
        pin: CertificatePin::Sha256Thumbprint(chain_cert("inter-not-ca").sha256_thumbprint),
        flags: ErrorIgnoreFlags(ErrorIgnoreFlags::IGNORE_BASIC_CONSTRAINTS),
    };
    assert_eq!(
        judge_chain(
            &bc_names,
            &chain_root_trust(),
            &ValidityPolicy::default(),
            Y2030
        )
        .error,
        VerificationError::ChainIncomplete
    );
    let mut pol = ValidityPolicy::default();
    pol.certificate_options.push(opt.clone());
    let mut relaxed_trust = chain_root_trust();
    pol.relax_trust(&mut relaxed_trust);
    let v = judge_chain(&bc_names, &relaxed_trust, &pol, Y2030);
    assert!(v.is_ok(), "{v:#?}");
    assert_eq!(
        v.relaxed,
        [RelaxedCheck {
            flag: IgnoreFlag::IgnoreBasicConstraints,
            option: 0,
            suppressed: VerificationError::BasicConstraintsViolated
        }]
    );
    assert_eq!(
        (
            judge_chain(&bc_names, &relaxed_trust, &ValidityPolicy::default(), Y2030).error,
            VerificationError::BasicConstraintsViolated.code()
        ),
        (VerificationError::BasicConstraintsViolated, 1008)
    );
    let mut wrong_pin = ValidityPolicy::default();
    wrong_pin.certificate_options.push(CertificateOptions {
        pin: CertificatePin::Sha256Thumbprint(chain_cert("root").sha256_thumbprint),
        ..opt
    });
    assert_eq!(
        judge_chain(&bc_names, &relaxed_trust, &wrong_pin, Y2030).error,
        VerificationError::BasicConstraintsViolated
    );

    // Time nesting policy and IGNORE_TIME_NESTING flag.
    let tn_names = ["leaf-expired-ca", "inter-expired", "root"];
    let mut tn_pol = ValidityPolicy {
        expiry_policy: ExpiryPolicy::Ignore,
        ..ValidityPolicy::default()
    };
    assert!(judge_chain(&tn_names, &chain_root_trust(), &tn_pol, Y2030).is_ok());
    tn_pol.require_time_nesting = true;
    assert_eq!(
        (
            judge_chain(&tn_names, &chain_root_trust(), &tn_pol, Y2030).error,
            VerificationError::TimeNotNested.code()
        ),
        (VerificationError::TimeNotNested, 1007)
    );
    assert!(
        judge_chain(
            &["leaf", "inter", "root"],
            &chain_root_trust(),
            &tn_pol,
            Y2030
        )
        .is_ok()
    );
    tn_pol.certificate_options.push(CertificateOptions {
        label: "old CA".into(),
        pin: CertificatePin::TbsHash(chain_cert("inter-expired").tbs_hash_sha256),
        flags: ErrorIgnoreFlags(ErrorIgnoreFlags::IGNORE_TIME_NESTING),
    });
    let v = judge_chain(&tn_names, &chain_root_trust(), &tn_pol, Y2030);
    assert!(
        v.is_ok()
            && v.relaxed[0].flag == IgnoreFlag::IgnoreTimeNesting
            && v.relaxed[0].suppressed == VerificationError::TimeNotNested
    );

    // Every IgnoreFlag maps to a distinct single bit summing to ALL and serialises in snake_case.
    let mut all = 0_u8;
    for (flag, bit) in [
        (IgnoreFlag::IgnoreExpiry, ErrorIgnoreFlags::IGNORE_EXPIRY),
        (
            IgnoreFlag::IgnoreRevocationUnknown,
            ErrorIgnoreFlags::IGNORE_REVOCATION_UNKNOWN,
        ),
        (
            IgnoreFlag::IgnoreInvalidUsage,
            ErrorIgnoreFlags::IGNORE_INVALID_USAGE,
        ),
        (
            IgnoreFlag::AllowUntrustedRoot,
            ErrorIgnoreFlags::ALLOW_UNTRUSTED_ROOT,
        ),
        (
            IgnoreFlag::IgnoreTimeNesting,
            ErrorIgnoreFlags::IGNORE_TIME_NESTING,
        ),
        (
            IgnoreFlag::IgnoreBasicConstraints,
            ErrorIgnoreFlags::IGNORE_BASIC_CONSTRAINTS,
        ),
    ] {
        assert_eq!((bit.count_ones(), all & bit), (1, 0), "{flag:?}");
        all |= bit;
        assert!(ErrorIgnoreFlags(ErrorIgnoreFlags::ALL).contains(bit));
        assert!(
            serde_json::to_value(flag)
                .unwrap()
                .as_str()
                .unwrap()
                .contains('_')
        );
    }
    assert_eq!(all, ErrorIgnoreFlags::ALL);
}

// --- Taxonomy, edge cases, and serialization. --------------------------------

#[test]
fn taxonomy_edge_cases_and_serialization() {
    for (status, want) in [
        (SignatureStatus::Valid, None),
        (
            SignatureStatus::DigestMismatch,
            Some(VerificationError::InvalidHash),
        ),
        (
            SignatureStatus::BadSignature(BadSignature::SignatureInvalid),
            Some(VerificationError::Generic),
        ),
        (
            SignatureStatus::BadSignature(BadSignature::MessageDigestMismatch),
            Some(VerificationError::DigestMismatch),
        ),
        (
            SignatureStatus::WeakAlgorithm(DigestAlgorithm::Md5),
            Some(VerificationError::WeakHashAlgorithm),
        ),
    ] {
        assert_eq!(status_error(&status), want);
    }
    assert_eq!(
        (
            VerificationError::UnsupportedKeyAlgorithm.code(),
            VerificationError::from_code(23)
        ),
        (23, Some(VerificationError::UnsupportedKeyAlgorithm))
    );

    // Unsigned, mismatched file, malformed signature, untrusted signer, missing trust verdict, broken table with hash revocation, constraints on failed sig.
    let c = Case::new(Y2021);
    let uns = verify_pe(&PeBuilder::default().build(), &VerifyOptions::default()).unwrap();
    let v = c.eval(&uns, &evaluate_trust(&uns, &code_trust(), None));
    assert_eq!((v.error, v.error.code()), (VerificationError::NotSigned, 3));

    let blob = bytes("current-rfc3161.p7");
    let other_img = PeBuilder {
        certificate: Some(entry(&blob)),
        sections: vec![SectionSpec {
            name: *b".other\0\0",
            data: vec![1; 16],
            virtual_size: None,
            characteristics: IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ,
        }],
        ..PeBuilder::default()
    }
    .build();
    let rep_other = verify_pe(&other_img, &VerifyOptions::default()).unwrap();
    let tr_other = evaluate_trust(&rep_other, &code_trust(), None);
    let v = c.eval(&rep_other, &tr_other);
    assert_eq!(
        (v.signatures[0].error, v.error),
        (
            VerificationError::InvalidHash,
            VerificationError::InvalidHash
        )
    );
    let mut c_con = Case::new(Y2021);
    c_con.policy.requires_countersignature = true;
    c_con.policy.sign_time_after = Some(Y2020_06);
    assert_eq!(
        c_con.eval(&rep_other, &tr_other).signatures[0].failures,
        vec![VerificationError::InvalidHash]
    );

    let rep_garb = report_of(&blob[..30]);
    assert_eq!(
        c.eval(&rep_garb, &evaluate_trust(&rep_garb, &code_trust(), None))
            .error,
        VerificationError::MalformedSignature
    );

    let rep_cur = report_of(&blob);
    let v = c.eval(
        &rep_cur,
        &evaluate_trust(&rep_cur, &TrustConfig::new(), None),
    );
    assert_eq!((v.primary, v.identity.is_none()), (None, true));

    let mut empty_tr = evaluate_trust(&rep_cur, &code_trust(), None);
    empty_tr.signers.clear();
    let v = c.eval(&rep_cur, &empty_tr);
    assert!(!v.signatures[0].is_ok() && v.primary.is_none());

    let broken_img = PeBuilder {
        certificate: Some(vec![1, 0, 0, 0]),
        ..PeBuilder::default()
    }
    .build();
    let broken_rep = verify_pe(&broken_img, &VerifyOptions::default()).unwrap();
    assert!(broken_rep.signatures.is_empty());
    let mut c_hash = Case::new(Y2021);
    let dig = Digest::new(HashAlgorithm::Sha256, &[9; 32]).unwrap();
    c_hash.revocation.add_file_hash(dig.clone());
    c_hash.digests = vec![dig];
    assert_eq!(
        c_hash
            .eval(
                &broken_rep,
                &evaluate_trust(&broken_rep, &code_trust(), None)
            )
            .error,
        VerificationError::RevokedByHash
    );

    // JSON serialization.
    let json = serde_json::to_value(Case::new(Y2026).run("leaf-rfc3161.p7")).unwrap();
    assert_eq!(
        (
            &json["error"],
            &json["signatures"][0]["validity"],
            &json["signatures"][0]["timestamps"][0]["status"]
        ),
        (
            &serde_json::json!("ok"),
            &serde_json::json!("valid_timestamped"),
            &serde_json::json!("valid")
        )
    );
    assert_eq!(
        serde_json::to_value(Case::new(Y2026).run("leaf-untimestamped.p7")).unwrap()["error"],
        "expired"
    );
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    #[test]
    fn mutated_tokens_never_panic_or_validate_wrongly(index in 0_usize..6000, value in any::<u8>()) {
        let mut sig = report_of(&bytes("leaf-rfc3161.p7")).signatures[0].clone();
        let der = &mut sig.timestamp_tokens[0].der;
        let at = index % der.len();
        let unchanged = der[at] == value;
        der[at] = value;
        let ts = &verify_timestamps(&sig, &tsa_trust())[0];
        if ts.valid && !unchanged { prop_assert_eq!(ts.time, Some(Y2021)); }
        prop_assert_eq!(ts.valid, ts.status == TimestampStatus::Valid);
    }

    #[test]
    fn mutated_crls_never_panic(index in 0_usize..600, value in any::<u8>()) {
        let mut der = bytes("crl-leaf-compromise-after.der");
        let at = index % der.len();
        der[at] = value;
        let _ = Crl::from_der(&der);
    }

    #[test]
    fn mutated_legacy_countersignatures_never_panic(index in 0_usize..6000, value in any::<u8>()) {
        let mut sig = report_of(&bytes("leaf-legacy.p7")).signatures[0].clone();
        let der = &mut sig.timestamp_tokens[0].der;
        let at = index % der.len();
        der[at] = value;
        let ts = &verify_timestamps(&sig, &tsa_trust())[0];
        prop_assert_eq!(ts.valid, ts.status == TimestampStatus::Valid);
    }
}

/// Writes fuzz seeds for `timestamp_crl`.
#[test]
#[ignore = "writes files; run on demand to seed the fuzz corpus"]
fn write_timestamp_fuzz_seeds() {
    let dir = std::path::PathBuf::from(
        std::env::var_os("PALISADE_FUZZ_SEED_DIR").expect("set PALISADE_FUZZ_SEED_DIR"),
    );
    std::fs::create_dir_all(&dir).unwrap();
    for (sel, name) in [
        (0_u8, "leaf-rfc3161.p7"),
        (0, "leaf-rfc3161-sha1.p7"),
        (1, "leaf-legacy.p7"),
    ] {
        let mut seed = vec![sel];
        seed.extend_from_slice(&report_of(&bytes(name)).signatures[0].timestamp_tokens[0].der);
        std::fs::write(dir.join(format!("ts-{name}")), seed).unwrap();
    }
    for name in [
        "crl-leaf-superseded-after.der",
        "crl-leaf-compromise-after.der",
        "crl-empty.der",
        "crl-forged.der",
    ] {
        let mut seed = vec![2_u8];
        seed.extend_from_slice(&bytes(name));
        std::fs::write(dir.join(name), seed).unwrap();
    }
}
