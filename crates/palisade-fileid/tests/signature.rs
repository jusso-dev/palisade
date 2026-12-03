//! Authenticode signature parsing and verification tests (#48).

#![allow(
    clippy::cast_possible_truncation,
    clippy::unwrap_used,
    clippy::indexing_slicing
)]

mod common;

use common::*;
use palisade_fileid::authenticode::{
    Asn1ErrorKind, AuthenticodeStatus, BadSignature, CertificateTableError, Curve, DigestAlgorithm,
    InvalidReason, KeyAlgorithm, MAX_CERTIFICATE_ENTRIES, MAX_NESTING_DEPTH, MAX_SIGNATURES,
    MAX_WARNINGS, NonConformance, OsCiIssue, ReportWarning, SignatureAlgorithm, SignatureCheck,
    SignatureError, SignatureInfo, SignatureKind, SignatureReport, SignatureStatus,
    SignatureWarning, SignerIdentifier, SigningState, StatementType, TimestampKind, Unsupported,
    VerifyOptions, authenticode_hashes, hash_pe, verify_certificate_table, verify_pe,
    verify_signatures,
};
use palisade_fileid::hash::{AlgorithmSet, HashAlgorithm};
use palisade_fileid::pe;
use proptest::prelude::*;
use sha2::{Digest as _, Sha256};

const FIXTURES: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/authenticode");
const SIGNED_DATA: [usize; 2] = [1, 0];
const SD_CONTENT_INFO: usize = 2;
const SD_CERTIFICATES: usize = 3;
const SD_SIGNER_INFOS: usize = 4;
const SI_ATTRS: usize = 3;
const SI_SIG_ALG: usize = 4;
const SI_SIGNATURE: usize = 5;

fn fixture(name: &str) -> Vec<u8> {
    std::fs::read(format!("{FIXTURES}/{name}")).unwrap()
}

fn entry(revision: u16, kind: u16, data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len() + 16);
    out.extend_from_slice(&(data.len() as u32 + 8).to_le_bytes());
    out.extend_from_slice(&revision.to_le_bytes());
    out.extend_from_slice(&kind.to_le_bytes());
    out.extend_from_slice(data);
    while out.len() % 8 != 0 {
        out.push(0);
    }
    out
}

fn pkcs7_entry(data: &[u8]) -> Vec<u8> {
    entry(0x0200, 2, data)
}

fn image_with_table(table: Vec<u8>) -> Vec<u8> {
    PeBuilder {
        certificate: Some(table),
        ..PeBuilder::default()
    }
    .build()
}

fn verify(image: &[u8]) -> SignatureReport {
    verify_pe(image, &VerifyOptions::default()).unwrap()
}
fn verify_blob(blob: &[u8]) -> SignatureReport {
    verify(&image_with_table(pkcs7_entry(blob)))
}

fn only(report: &SignatureReport) -> &SignatureInfo {
    assert_eq!(report.signatures.len(), 1, "{report:#?}");
    &report.signatures[0]
}

fn malformed(report: &SignatureReport) -> &SignatureError {
    match &only(report).status {
        SignatureStatus::Malformed(e) => e,
        other => panic!("expected Malformed, got {other:?}"),
    }
}

fn expect_asn1(report: &SignatureReport, kind: Asn1ErrorKind) {
    assert!(
        matches!(malformed(report), SignatureError::Asn1(a) if a.kind == kind),
        "{:?}",
        only(report).status
    );
}

// --- Minimal DER editor for negative cases. ---------------------------------

fn header(der: &[u8], at: usize) -> (usize, usize) {
    let first = der[at + 1];
    if first < 0x80 {
        (2, first as usize)
    } else {
        let n = (first & 0x7f) as usize;
        (
            2 + n,
            der[at + 2..at + 2 + n]
                .iter()
                .fold(0_usize, |a, b| (a << 8) | *b as usize),
        )
    }
}

fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    let len = content.len();
    if len < 0x80 {
        out.push(len as u8);
    } else {
        let bytes: Vec<u8> = len
            .to_be_bytes()
            .into_iter()
            .skip_while(|b| *b == 0)
            .collect();
        out.push(0x80 | bytes.len() as u8);
        out.extend(bytes);
    }
    out.extend_from_slice(content);
    out
}

fn locate(der: &[u8], path: &[usize]) -> usize {
    let mut at = 0;
    for &index in path {
        let (h, _) = header(der, at);
        let mut child = at + h;
        for _ in 0..index {
            let (ch, cl) = header(der, child);
            child += ch + cl;
        }
        at = child;
    }
    at
}

fn element<'a>(der: &'a [u8], path: &[usize]) -> &'a [u8] {
    let at = locate(der, path);
    let (h, l) = header(der, at);
    &der[at..at + h + l]
}

fn replace(der: &[u8], path: &[usize], new: &[u8]) -> Vec<u8> {
    if path.is_empty() {
        return new.to_vec();
    }
    let parent_path = &path[..path.len() - 1];
    let parent = element(der, parent_path);
    let (ph, _) = header(parent, 0);
    let start = locate(parent, &path[path.len() - 1..]);
    let (h, l) = header(parent, start);
    let content = [&parent[ph..start], new, &parent[start + h + l..]].concat();
    replace(der, parent_path, &tlv(parent[0], &content))
}

fn sd(rest: &[usize]) -> Vec<usize> {
    [&SIGNED_DATA[..], rest].concat()
}
fn signer(rest: &[usize]) -> Vec<usize> {
    sd(&[&[SD_SIGNER_INFOS, 0][..], rest].concat())
}
fn indirect(rest: &[usize]) -> Vec<usize> {
    sd(&[&[SD_CONTENT_INFO, 1, 0][..], rest].concat())
}

fn append_unauth_attr(blob: &[u8], attr: &[u8]) -> Vec<u8> {
    let si = element(blob, &signer(&[]));
    let (h, _) = header(si, 0);
    replace(
        blob,
        &signer(&[]),
        &tlv(0x30, &[&si[h..], &tlv(0xa1, attr)].concat()),
    )
}

fn nest(outer: &[u8], inner: &[u8]) -> Vec<u8> {
    let nested_oid = tlv(
        0x06,
        &[0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x04, 0x01],
    );
    append_unauth_attr(outer, &tlv(0x30, &[nested_oid, tlv(0x31, inner)].concat()))
}

fn with_crls(blob: &[u8], crls: &[u8]) -> Vec<u8> {
    let signed = element(blob, &SIGNED_DATA);
    let (h, _) = header(signed, 0);
    let certs = element(blob, &sd(&[SD_CERTIFICATES]));
    let certs_end = locate(signed, &[SD_CERTIFICATES]) + certs.len();
    let content = [
        &signed[h..certs_end],
        &tlv(0xa1, crls),
        &signed[certs_end..],
    ]
    .concat();
    replace(blob, &SIGNED_DATA, &tlv(0x30, &content))
}

fn leaf_cert_index(blob: &[u8]) -> usize {
    let certs = element(blob, &sd(&[SD_CERTIFICATES]));
    (0..2)
        .find(|i| element(certs, &[*i]).windows(6).any(|w| w == b"Signer"))
        .unwrap()
}

// --- Valid signatures and algorithm matrix. ----------------------------------

#[test]
fn valid_signatures_and_algorithms() {
    // RSA-2048 SHA-256: full metadata check + Authenticode & indirect-data digest cross-checks.
    let blob = fixture("rsa2048-sha256.p7");
    let report = verify_blob(&blob);
    let sig = only(&report);
    assert_eq!(sig.status, SignatureStatus::Valid, "{sig:#?}");
    assert_eq!(
        (sig.signature_valid.clone(), sig.digest_match),
        (SignatureCheck::Valid, Some(true))
    );
    assert_eq!(
        (sig.index, sig.total, sig.kind),
        (0, 1, SignatureKind::Embedded)
    );
    assert_eq!(
        (sig.digest_alg, sig.signer_digest_alg),
        (Some(DigestAlgorithm::Sha256), Some(DigestAlgorithm::Sha256))
    );
    assert_eq!(
        sig.sig_alg,
        Some(SignatureAlgorithm::RsaPkcs1(DigestAlgorithm::Sha256))
    );
    assert_eq!(
        (sig.key_alg.clone(), sig.key_bits),
        (Some(KeyAlgorithm::Rsa), Some(2048))
    );
    assert!(sig.os_ci_compatible() && sig.certs_in_blob.len() == 2);
    assert!(matches!(
        sig.signer_id,
        Some(SignerIdentifier::IssuerAndSerial { .. })
    ));
    let s = sig.signer.as_ref().unwrap();
    assert_eq!(
        (s.program_name.as_deref(), s.more_info_url.as_deref()),
        (Some("Palisade Test App"), Some("https://example.test/app"))
    );
    assert_eq!(
        (s.statement_type, s.signing_time),
        (Some(StatementType::Individual), Some(1_700_000_000))
    );
    assert!(
        !sig.untrusted_signer_attrs
            && sig.page_hashes.is_none()
            && sig.timestamp_tokens.is_empty()
            && sig.warnings.is_empty()
    );
    assert_eq!(
        (report.primary, report.signing_state.clone()),
        (Some(0), SigningState::Valid)
    );
    assert_eq!(
        (report.entries.len(), report.entries[0].signature),
        (1, Some(0))
    );
    assert!(report.warnings.is_empty(), "{:?}", report.warnings);
    assert!(
        sig.certs_in_blob[s.signer_cert]
            .windows(6)
            .any(|w| w == b"Signer")
    );

    let img = image_with_table(pkcs7_entry(&blob));
    let info = pe::parse(&img).unwrap();
    let hashes = authenticode_hashes(&img, &info, AlgorithmSet::EMPTY).unwrap();
    let rep2 = verify_signatures(&img, &info, &VerifyOptions::default()).unwrap();
    assert_eq!(
        only(&rep2).signed_image_digest.as_deref(),
        Some(hashes.sha256().unwrap().as_bytes())
    );
    assert_eq!(
        hash_pe(&PeBuilder::default().build(), AlgorithmSet::EMPTY)
            .unwrap()
            .sha256(),
        hashes.sha256()
    );

    let content = element(&blob, &indirect(&[]));
    let (h, _) = header(content, 0);
    assert!(
        element(&blob, &signer(&[SI_ATTRS]))
            .windows(32)
            .any(|w| w == Sha256::digest(&content[h..]).as_slice())
    );

    // RSA digests and key sizes.
    for (name, alg, stmt) in [
        (
            "rsa2048-sha384-commercial.p7",
            DigestAlgorithm::Sha384,
            StatementType::Commercial,
        ),
        (
            "rsa2048-sha512.p7",
            DigestAlgorithm::Sha512,
            StatementType::Individual,
        ),
        (
            "rsa4096-sha256.p7",
            DigestAlgorithm::Sha256,
            StatementType::Individual,
        ),
    ] {
        let rep = verify_blob(&fixture(name));
        let sig = only(&rep);
        assert_eq!(
            (
                &sig.status,
                sig.digest_alg,
                sig.signer.as_ref().unwrap().statement_type
            ),
            (&SignatureStatus::Valid, Some(alg), Some(stmt)),
            "{name}"
        );
        assert!(sig.os_ci_compatible(), "{name}");
    }

    let r8192 = verify_blob(&fixture("rsa8192-sha256.p7"));
    let s8192 = only(&r8192);
    assert_eq!(
        (&s8192.status, s8192.key_bits),
        (&SignatureStatus::Valid, Some(8192))
    );
    assert_eq!(s8192.os_ci_issues, [OsCiIssue::RsaKeyTooLarge(8192)]);

    let r1024 = verify_blob(&fixture("rsa1024-sha256.p7"));
    let s1024 = only(&r1024);
    assert_eq!(
        (&s1024.status, s1024.key_bits),
        (&SignatureStatus::Valid, Some(1024))
    );
    assert_eq!(s1024.warnings, [SignatureWarning::SmallRsaKey(1024)]);
    assert!(s1024.os_ci_compatible());

    // ECDSA P-256 / P-384 (valid, not OS CI) and P-521 (unsupported).
    for (name, curve, bits) in [
        ("p256-sha256.p7", Curve::P256, 256),
        ("p384-sha384.p7", Curve::P384, 384),
    ] {
        let rep = verify_blob(&fixture(name));
        let sig = only(&rep);
        assert_eq!(sig.status, SignatureStatus::Valid, "{name}: {sig:#?}");
        assert!(matches!(sig.sig_alg, Some(SignatureAlgorithm::Ecdsa(_))));
        assert_eq!(
            (sig.key_alg.clone(), sig.key_bits),
            (Some(KeyAlgorithm::Ec(curve)), Some(bits))
        );
        assert!(
            !sig.os_ci_compatible()
                && sig.os_ci_issues == [OsCiIssue::NotRsa(KeyAlgorithm::Ec(curve))]
        );
        assert_eq!(rep.signing_state, SigningState::Valid);
    }

    let r521 = verify_blob(&fixture("p521-sha512.p7"));
    let s521 = only(&r521);
    assert_eq!(
        s521.status,
        SignatureStatus::Unsupported(Unsupported::Curve(Curve::P521))
    );
    assert_eq!(
        s521.signature_valid,
        SignatureCheck::Unsupported(Unsupported::Curve(Curve::P521))
    );
    assert_eq!(
        (
            s521.key_alg.clone(),
            s521.os_ci_compatible(),
            s521.signer.is_none(),
            r521.primary
        ),
        (Some(KeyAlgorithm::Ec(Curve::P521)), false, true, None)
    );
    assert!(matches!(
        r521.signing_state,
        SigningState::Invalid(InvalidReason::Signature(SignatureStatus::Unsupported(_)))
    ));

    // RSA-PSS verification, unsupported salt length, PKCS#1 v1.5 mismatch, and PSS-restricted SPKI key.
    let pss_sig = fixture("rsa2048-sha256.pss-signature");
    let sha256_id = tlv(
        0x30,
        &[
            tlv(
                0x06,
                &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01],
            ),
            vec![0x05, 0x00],
        ]
        .concat(),
    );
    let mgf1 = tlv(
        0x30,
        &[
            tlv(
                0x06,
                &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x08],
            ),
            sha256_id.clone(),
        ]
        .concat(),
    );
    let pss_oid = tlv(
        0x06,
        &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0a],
    );
    let with_pss = |salt: u8| {
        let params = tlv(
            0x30,
            &[
                tlv(0xa0, &sha256_id),
                tlv(0xa1, &mgf1),
                tlv(0xa2, &tlv(0x02, &[salt])),
            ]
            .concat(),
        );
        let b = replace(
            &blob,
            &signer(&[SI_SIG_ALG]),
            &tlv(0x30, &[pss_oid.clone(), params].concat()),
        );
        replace(&b, &signer(&[SI_SIGNATURE]), &tlv(0x04, &pss_sig))
    };
    let spss = only(&verify_blob(&with_pss(32))).clone();
    assert_eq!(spss.status, SignatureStatus::Valid, "{spss:#?}");
    assert_eq!(
        spss.sig_alg,
        Some(SignatureAlgorithm::RsaPss {
            digest: DigestAlgorithm::Sha256,
            mgf1_digest: DigestAlgorithm::Sha256,
            salt_len: 32
        })
    );
    assert_eq!(
        only(&verify_blob(&with_pss(20))).status,
        SignatureStatus::Unsupported(Unsupported::PssParameters)
    );
    assert_eq!(
        only(&verify_blob(&replace(
            &blob,
            &signer(&[SI_SIGNATURE]),
            &tlv(0x04, &pss_sig)
        )))
        .status,
        SignatureStatus::BadSignature(BadSignature::SignatureInvalid)
    );

    let li = leaf_cert_index(&blob);
    let leaf_c = element(&blob, &sd(&[SD_CERTIFICATES, li])).to_vec();
    let pss_key_blob = replace(
        &blob,
        &sd(&[SD_CERTIFICATES, li]),
        &replace(&leaf_c, &[0, 6, 0], &tlv(0x30, &pss_oid)),
    );
    let rpk = verify_blob(&pss_key_blob);
    let spk = only(&rpk);
    assert_eq!(spk.key_alg, Some(KeyAlgorithm::RsaPss));
    assert_eq!(
        spk.status,
        SignatureStatus::Unsupported(Unsupported::KeyAlgorithm(KeyAlgorithm::RsaPss))
    );
    assert!(spk.signer.is_none() && rpk.primary.is_none());

    // Ed25519 signer is unsupported.
    let ed_cert = fixture("ed25519-leaf.der");
    let certs = element(&blob, &sd(&[SD_CERTIFICATES]));
    let (ch, _) = header(certs, 0);
    let mut b = replace(
        &blob,
        &sd(&[SD_CERTIFICATES]),
        &tlv(0xa0, &[ed_cert.as_slice(), &certs[ch..]].concat()),
    );
    b = replace(
        &b,
        &signer(&[1]),
        &tlv(
            0x30,
            &[element(&ed_cert, &[0, 3]), element(&ed_cert, &[0, 1])].concat(),
        ),
    );
    b = replace(
        &b,
        &signer(&[SI_SIG_ALG]),
        &tlv(0x30, &tlv(0x06, &[0x2b, 0x65, 0x70])),
    );
    b = replace(&b, &signer(&[SI_SIGNATURE]), &tlv(0x04, &[0; 64]));
    let red = verify_blob(&b);
    let sed = only(&red);
    assert_eq!(
        (sed.key_alg.clone(), sed.sig_alg.clone()),
        (
            Some(KeyAlgorithm::Ed25519),
            Some(SignatureAlgorithm::Ed25519)
        )
    );
    assert_eq!(
        sed.status,
        SignatureStatus::Unsupported(Unsupported::SignatureAlgorithm(SignatureAlgorithm::Ed25519))
    );
    assert_eq!(
        (sed.os_ci_issues.as_slice(), red.primary),
        ([OsCiIssue::NotRsa(KeyAlgorithm::Ed25519)].as_slice(), None)
    );
}

// --- Nested, multiple signatures, attributes, and limits. --------------------

#[test]
fn nested_multiple_attributes_and_bounds() {
    // Dual-signed SHA-1 + nested SHA-256 prefers SHA-256.
    let dual = verify_blob(&fixture("rsa2048-sha1-nested-sha256.p7"));
    assert_eq!(dual.signatures.len(), 2, "{dual:#?}");
    let (outer, inner) = (&dual.signatures[0], &dual.signatures[1]);
    assert_eq!(
        (
            outer.index,
            outer.total,
            outer.kind,
            outer.depth,
            outer.digest_alg
        ),
        (
            0,
            2,
            SignatureKind::Embedded,
            0,
            Some(DigestAlgorithm::Sha1)
        )
    );
    assert_eq!(
        (
            inner.index,
            inner.total,
            inner.kind,
            inner.depth,
            inner.parent,
            inner.digest_alg
        ),
        (
            1,
            2,
            SignatureKind::Nested,
            1,
            Some(0),
            Some(DigestAlgorithm::Sha256)
        )
    );
    assert!(
        outer.status.is_valid()
            && inner.status.is_valid()
            && outer.warnings.contains(&SignatureWarning::Sha1Digest)
    );
    assert_eq!(
        (dual.primary, dual.signing_state),
        (Some(1), SigningState::Valid)
    );

    // Multiple WIN_CERTIFICATE entries + primary skipping invalid signatures.
    let leaf = fixture("rsa2048-sha256.p7");
    let multi = verify(&image_with_table(
        [pkcs7_entry(&leaf), pkcs7_entry(&fixture("p256-sha256.p7"))].concat(),
    ));
    assert_eq!(
        (multi.entries.len(), multi.signatures.len(), multi.primary),
        (2, 2, Some(0))
    );
    assert!(
        multi
            .signatures
            .iter()
            .all(|s| s.status.is_valid() && s.total == 2)
    );
    assert_eq!(
        (multi.signatures[1].entry, multi.entries[1].signature),
        (1, Some(1))
    );

    let skip = verify(&image_with_table(
        [
            pkcs7_entry(&fixture("p521-sha512.p7")),
            pkcs7_entry(&fixture("rsa2048-sha512.p7")),
        ]
        .concat(),
    ));
    assert_eq!(
        (skip.primary, skip.signing_state),
        (Some(1), SigningState::Valid)
    );

    // Depth, total-signature, entry, and warning caps.
    let deep = (0..MAX_NESTING_DEPTH as usize + 3).fold(leaf.clone(), |b, _| nest(&leaf, &b));
    let rdeep = verify_blob(&deep);
    assert_eq!(rdeep.signatures.len(), MAX_NESTING_DEPTH as usize + 1);
    let deepest = rdeep.signatures.last().unwrap();
    assert_eq!(deepest.depth, MAX_NESTING_DEPTH);
    assert!(deepest.warnings.contains(&SignatureWarning::NestingTooDeep));
    assert!(rdeep.signatures.iter().all(|s| s.status.is_valid()));

    let nested_oid = tlv(
        0x06,
        &[0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x04, 0x01],
    );
    let vals: Vec<u8> = std::iter::repeat_n(leaf.clone(), 40).flatten().collect();
    let wide = append_unauth_attr(&leaf, &tlv(0x30, &[nested_oid, tlv(0x31, &vals)].concat()));
    let rwide = verify_blob(&wide);
    assert_eq!(rwide.signatures.len(), MAX_SIGNATURES);
    assert!(rwide.warnings.contains(&ReportWarning::TooManySignatures));
    assert!(rwide.signatures.iter().all(|s| s.total == MAX_SIGNATURES));

    let many_entries: Vec<u8> =
        std::iter::repeat_n(pkcs7_entry(&leaf), MAX_CERTIFICATE_ENTRIES + 2)
            .flatten()
            .collect();
    let rme = verify(&image_with_table(many_entries));
    assert_eq!(rme.entries.len(), MAX_CERTIFICATE_ENTRIES);
    assert!(rme.warnings.contains(&ReportWarning::TooManyEntries));

    let attrs = element(&leaf, &signer(&[SI_ATTRS]));
    let (ah, _) = header(attrs, 0);
    let mut content = attrs[ah..].to_vec();
    for i in 0..40_u8 {
        let oid = tlv(0x06, &[0x2b, 0x06, 0x01, 0x04, 0x01, 0x83, 0x00, i]);
        content.extend(tlv(0x30, &[oid, tlv(0x31, &[0x05, 0x00])].concat()));
    }
    let noisy = replace(&leaf, &signer(&[SI_ATTRS]), &tlv(0xa0, &content));
    let mut noisy_deep =
        (0..MAX_NESTING_DEPTH as usize + 2).fold(noisy.clone(), |b, _| nest(&noisy, &b));
    noisy_deep.extend_from_slice(b"hidden");
    for sig in &verify_blob(&noisy_deep).signatures {
        assert!(
            sig.warnings.len() <= MAX_WARNINGS + 1,
            "{}",
            sig.warnings.len()
        );
        assert_eq!(
            sig.warnings
                .iter()
                .filter(|w| **w == SignatureWarning::WarningsTruncated)
                .count(),
            1
        );
        assert_eq!(
            sig.warnings.last(),
            Some(&SignatureWarning::WarningsTruncated)
        );
    }

    // Page hashes and timestamp tokens extracted.
    let ph_sig = only(&verify_blob(&fixture("rsa2048-page-hashes.p7"))).clone();
    assert_eq!(ph_sig.status, SignatureStatus::Valid);
    let page = ph_sig.page_hashes.as_ref().unwrap();
    assert_eq!(page.algorithm, HashAlgorithm::Sha256);
    let ents: Vec<(u32, &[u8])> = page.entries().collect();
    assert!(ents.len() >= 2 && ents[0].0 == 0 && ents.windows(2).all(|w| w[0].0 < w[1].0));
    let (last_off, last_dig) = *ents.last().unwrap();
    assert!(last_off > 0 && last_dig.iter().all(|b| *b == 0));

    let ts_sig = only(&verify_blob(&fixture("rsa2048-timestamp.p7"))).clone();
    assert_eq!(
        (&ts_sig.status, ts_sig.timestamp_tokens.len()),
        (&SignatureStatus::Valid, 1)
    );
    assert_eq!(
        (
            ts_sig.timestamp_tokens[0].kind,
            ts_sig.timestamp_tokens[0].der[0]
        ),
        (TimestampKind::Rfc3161, 0x30)
    );
}

// --- Table-level, unsigned, non-conformant, and fuzz-image checks. -----------

#[test]
fn unsigned_table_level_and_non_conformant_cases() {
    let blob = fixture("rsa2048-sha256.p7");

    // Unsigned image.
    let uns = verify(&PeBuilder::default().build());
    assert_eq!(
        (uns.signing_state, uns.primary),
        (SigningState::Unsigned, None)
    );
    assert!(uns.signatures.is_empty() && uns.entries.is_empty());

    // Unknown entries skipped; revision 1 entries accepted.
    let unk = verify(&image_with_table(
        [entry(0x0200, 1, b"X509...."), entry(0x0300, 2, &blob)].concat(),
    ));
    assert_eq!(
        (
            unk.entries.len(),
            unk.signatures.is_empty(),
            unk.signing_state
        ),
        (2, true, SigningState::Unsigned)
    );
    assert_eq!(
        unk.warnings,
        [
            ReportWarning::UnknownEntry { entry: 0 },
            ReportWarning::UnknownEntry { entry: 1 }
        ]
    );
    assert_eq!(
        only(&verify(&image_with_table(entry(0x0100, 2, &blob)))).status,
        SignatureStatus::Valid
    );

    // Bad entry lengths & short/corrupt tables are Malformed, never Unsigned.
    let is_malformed_table = |rep: &SignatureReport| {
        matches!(
            rep.signing_state,
            SigningState::Invalid(InvalidReason::CertificateTable(
                CertificateTableError::Malformed { .. }
            ))
        )
    };
    for length in [0_u32, 7, 0x10_0000] {
        let mut tbl = pkcs7_entry(&blob);
        tbl[..4].copy_from_slice(&length.to_le_bytes());
        let rep = verify(&image_with_table(tbl));
        assert!(rep.signatures.is_empty() && is_malformed_table(&rep));
    }
    for tbl in [
        vec![0_u8; 1],
        vec![0_u8; 7],
        vec![0xcc_u8; 5],
        vec![0_u8; 8],
    ] {
        assert!(is_malformed_table(&verify(&image_with_table(tbl))));
    }
    let mut mixed_tbl = entry(0x0200, 1, b"X509....");
    mixed_tbl.extend_from_slice(&3_u32.to_le_bytes());
    mixed_tbl.extend_from_slice(&[0; 4]);
    assert!(is_malformed_table(&verify(&image_with_table(mixed_tbl))));

    // Hidden trailing data in table and inside PKCS#7 entry.
    let mut tail_tbl = pkcs7_entry(&blob);
    let tail = tail_tbl.len() as u64;
    tail_tbl.extend_from_slice(&[0xcc; 4]);
    let img_tail = image_with_table(tail_tbl);
    let tbl_off = pe::parse(&img_tail)
        .unwrap()
        .certificate_table
        .unwrap()
        .offset;
    let rtail = verify(&img_tail);
    assert_eq!(
        rtail.warnings,
        [ReportWarning::UnexpectedTableData {
            offset: tbl_off + tail
        }]
    );
    assert_eq!(rtail.signing_state, SigningState::Valid);

    let mut extra_blob = blob.clone();
    extra_blob.extend_from_slice(b"hidden payload");
    let sextra = only(&verify_blob(&extra_blob)).clone();
    assert_eq!(sextra.status, SignatureStatus::Valid);
    assert!(sextra.warnings.contains(&SignatureWarning::TrailingData {
        len: 14,
        all_zero: false
    }));

    // Rejected certificate table (pointing into headers).
    let mut rej = image_with_table(pkcs7_entry(&blob));
    let dir = PeBuilder::default().data_directory_offset(4);
    rej[dir..dir + 4].copy_from_slice(&0x100_u32.to_le_bytes());
    assert!(matches!(
        verify(&rej).signing_state,
        SigningState::Invalid(InvalidReason::CertificateTable(
            CertificateTableError::Rejected(_)
        ))
    ));

    // Missing precomputed image digest -> ImageDigestUnavailable.
    let img = image_with_table(pkcs7_entry(&blob));
    let info = pe::parse(&img).unwrap();
    let mut hashes = authenticode_hashes(&img, &info, AlgorithmSet::EMPTY).unwrap();
    let saved_hashes = hashes.clone();
    hashes.digests.clear();
    let rnodig = verify_certificate_table(&img, &info, &hashes, &VerifyOptions::default());
    assert_eq!(
        only(&rnodig).status,
        SignatureStatus::Unsupported(Unsupported::ImageDigestUnavailable(DigestAlgorithm::Sha256))
    );
    assert_eq!(rnodig.primary, None);

    // Non-conformant images are never valid (both via status override and appended bytes).
    let mut nc_hashes = saved_hashes;
    nc_hashes.status =
        AuthenticodeStatus::NonConformant(vec![NonConformance::CertificateTableMisaligned {
            offset: info.certificate_table.unwrap().offset,
        }]);
    let rnc = verify_certificate_table(
        &img,
        &info,
        &nc_hashes,
        &VerifyOptions {
            tolerate_digest_mismatch: true,
        },
    );
    assert!(rnc.warnings.contains(&ReportWarning::NonConformantImage));
    let snc = only(&rnc);
    assert_eq!(
        (&snc.signature_valid, snc.digest_match, &snc.status),
        (
            &SignatureCheck::Valid,
            Some(true),
            &SignatureStatus::NonConformantImage
        )
    );
    assert!(snc.signer.is_none() && !snc.untrusted_signer_attrs && rnc.primary.is_none());
    assert_eq!(
        rnc.signing_state,
        SigningState::Invalid(InvalidReason::Signature(
            SignatureStatus::NonConformantImage
        ))
    );

    let mut appended = img;
    appended.extend_from_slice(&[0; 8]);
    let rapp = verify(&appended);
    assert!(!rapp.image_status.is_conformant() && !only(&rapp).status.is_valid());
    assert_eq!(
        rapp.signing_state,
        SigningState::Invalid(InvalidReason::Signature(only(&rapp).status.clone()))
    );

    // Fuzz target layout matches fixture image.
    let tbl = pkcs7_entry(&blob);
    let mut fuzz_img = PeBuilder::default().build();
    let at = fuzz_img.len() as u32;
    fuzz_img.extend_from_slice(&tbl);
    fuzz_img[dir..dir + 4].copy_from_slice(&at.to_le_bytes());
    fuzz_img[dir + 4..dir + 8].copy_from_slice(&(tbl.len() as u32).to_le_bytes());
    let rfuzz = verify(&fuzz_img);
    assert_eq!(
        (rfuzz.signing_state, rfuzz.primary),
        (SigningState::Valid, Some(0))
    );
}

#[test]
fn md5_is_weak_and_never_trusted() {
    let rmd5 = verify_blob(&fixture("rsa2048-md5.p7"));
    let smd5 = only(&rmd5);
    assert_eq!(
        smd5.status,
        SignatureStatus::WeakAlgorithm(DigestAlgorithm::Md5)
    );
    assert_eq!(
        (
            smd5.digest_alg,
            smd5.digest_match,
            smd5.signer.is_none(),
            rmd5.primary
        ),
        (Some(DigestAlgorithm::Md5), Some(true), true, None)
    );
    assert!(
        smd5.os_ci_issues
            .contains(&OsCiIssue::WeakDigest(DigestAlgorithm::Md5))
    );
}

#[test]
fn tampered_signature_is_invalid() {
    let blob = fixture("rsa2048-sha256.p7");
    let sig_at = signer(&[SI_SIGNATURE]);
    let mut bad_sig = element(&blob, &sig_at).to_vec();
    *bad_sig.last_mut().unwrap() ^= 1;
    let bad_blob = replace(&blob, &sig_at, &bad_sig);
    let rbad = verify_blob(&bad_blob);
    assert_eq!(
        only(&rbad).status,
        SignatureStatus::BadSignature(BadSignature::SignatureInvalid)
    );
    assert!(only(&rbad).signer.is_none());
    let rbad_tol = verify_pe(
        &image_with_table(pkcs7_entry(&bad_blob)),
        &VerifyOptions {
            tolerate_digest_mismatch: true,
        },
    )
    .unwrap();
    assert!(only(&rbad_tol).signer.is_none() && !only(&rbad_tol).untrusted_signer_attrs);
}

// --- Tampering and signer matching. ------------------------------------------

#[test]
fn tampering_and_signer_matching() {
    let blob = fixture("rsa2048-sha256.p7");

    // Patched image -> DigestMismatch; tolerate_digest_mismatch exposes untrusted attrs (not for bad sig).
    let mut patched = image_with_table(pkcs7_entry(&blob));
    patched[0x400] ^= 0xff;
    let rep = verify(&patched);
    let sig = only(&rep);
    assert_eq!(
        (&sig.status, &sig.signature_valid, sig.digest_match),
        (
            &SignatureStatus::DigestMismatch,
            &SignatureCheck::Valid,
            Some(false)
        )
    );
    assert!(sig.signer.is_none() && !sig.untrusted_signer_attrs);
    assert_eq!(
        rep.signing_state,
        SigningState::Invalid(InvalidReason::Signature(SignatureStatus::DigestMismatch))
    );

    let tol_opts = VerifyOptions {
        tolerate_digest_mismatch: true,
    };
    let rtol = verify_pe(&patched, &tol_opts).unwrap();
    let stol = only(&rtol);
    assert_eq!(
        (
            &stol.status,
            stol.untrusted_signer_attrs,
            stol.signer.as_ref().unwrap().program_name.as_deref()
        ),
        (
            &SignatureStatus::DigestMismatch,
            true,
            Some("Palisade Test App")
        )
    );
    assert!(
        rtol.primary.is_none()
            && matches!(rtol.signing_state, SigningState::Invalid(_))
            && rtol.tolerate_digest_mismatch
    );
    assert_eq!(
        rtol.warnings,
        [ReportWarning::DigestMismatchTolerated { signature: 0 }]
    );

    // Signature over different file.
    let other_img = PeBuilder {
        certificate: Some(pkcs7_entry(&blob)),
        ..PeBuilder::default().section(".data", vec![1, 2, 3], IMAGE_SCN_CNT_INITIALIZED_DATA)
    }
    .build();
    assert_eq!(
        only(&verify(&other_img)).status,
        SignatureStatus::DigestMismatch
    );

    // Changed indirect data -> MessageDigestMismatch; reordered authenticated attrs -> SignatureInvalid.
    let dig_at = indirect(&[1, 1]);
    let mut dig = element(&blob, &dig_at).to_vec();
    dig[5] ^= 0xff;
    assert_eq!(
        only(&verify_blob(&replace(&blob, &dig_at, &dig))).status,
        SignatureStatus::BadSignature(BadSignature::MessageDigestMismatch)
    );

    let attrs = element(&blob, &signer(&[SI_ATTRS]));
    let (ah, _) = header(attrs, 0);
    let (mut kids, mut at) = (Vec::new(), ah);
    while at < attrs.len() {
        let (ch, cl) = header(attrs, at);
        kids.push(attrs[at..at + ch + cl].to_vec());
        at += ch + cl;
    }
    kids.swap(0, 1);
    assert_eq!(
        only(&verify_blob(&replace(
            &blob,
            &signer(&[SI_ATTRS]),
            &tlv(0xa0, &kids.concat())
        )))
        .status,
        SignatureStatus::BadSignature(BadSignature::SignatureInvalid)
    );

    // Swapped signer certificate (mismatching sid vs wrong key).
    let other = fixture("rsa4096-sha256.p7");
    let other_certs = element(&other, &sd(&[SD_CERTIFICATES])).to_vec();
    let swapped = replace(&blob, &sd(&[SD_CERTIFICATES]), &other_certs);
    assert_eq!(
        only(&verify_blob(&swapped)).status,
        SignatureStatus::BadSignature(BadSignature::SignerCertificateNotFound)
    );
    let other_sid = element(&other, &signer(&[1])).to_vec();
    let s4096 = only(&verify_blob(&replace(&swapped, &signer(&[1]), &other_sid))).clone();
    assert_eq!(
        (s4096.status, s4096.key_bits),
        (
            SignatureStatus::BadSignature(BadSignature::SignatureInvalid),
            Some(4096)
        )
    );

    // SubjectKeyIdentifier matching, version 1 mismatch warning, and missing SKI.
    let li = leaf_cert_index(&blob);
    let leaf = element(&blob, &sd(&[SD_CERTIFICATES, li]));
    let at = leaf
        .windows(5)
        .position(|w| w == [0x06, 0x03, 0x55, 0x1d, 0x0e])
        .unwrap()
        + 5;
    let inner = at + header(leaf, at).0;
    let (sh, sl) = header(leaf, inner);
    let ski = leaf[inner + sh..inner + sh + sl].to_vec();
    assert_eq!(ski.len(), 20);
    let with_ski = |id: &[u8], ver: u8| {
        let b = replace(&blob, &signer(&[1]), &tlv(0x80, id));
        replace(&b, &signer(&[0]), &[0x02, 0x01, ver])
    };
    let s3 = only(&verify_blob(&with_ski(&ski, 3))).clone();
    assert_eq!(
        (s3.status, s3.signer_id, s3.warnings),
        (
            SignatureStatus::Valid,
            Some(SignerIdentifier::SubjectKeyId(ski.clone())),
            vec![]
        )
    );
    let s1 = only(&verify_blob(&with_ski(&ski, 1))).clone();
    assert_eq!(
        (s1.status, s1.warnings),
        (
            SignatureStatus::Valid,
            vec![SignatureWarning::SignerVersionMismatch(1)]
        )
    );
    assert_eq!(
        only(&verify_blob(&with_ski(&[0xab; 20], 3))).status,
        SignatureStatus::BadSignature(BadSignature::SignerCertificateNotFound)
    );
}

// --- Malformed DER and structural validation. --------------------------------

#[test]
fn malformed_der_and_structural_errors() {
    let blob = fixture("rsa2048-sha256.p7");

    // Truncation, BER indefinite length, oversized length.
    for len in [0, 1, 2, 10, 100, blob.len() / 2, blob.len() - 1] {
        let rep = verify_blob(&blob[..len]);
        if len == 0 {
            assert!(matches!(only(&rep).status, SignatureStatus::Malformed(_)));
        } else {
            expect_asn1(&rep, Asn1ErrorKind::Truncated);
            assert!(matches!(rep.signing_state, SigningState::Invalid(_)));
        }
    }
    let (h, _) = header(&blob, 0);
    expect_asn1(
        &verify_blob(&[&[0x30, 0x80][..], &blob[h..], &[0, 0]].concat()),
        Asn1ErrorKind::IndefiniteLength,
    );
    let mut big = blob.clone();
    assert_eq!(h, 4);
    big.splice(1..4, [0x84, 0x7f, 0xff, 0xff, 0x00]);
    expect_asn1(&verify_blob(&big), Asn1ErrorKind::Truncated);

    // Typed structural errors.
    let data_oid = tlv(
        0x06,
        &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x01],
    );
    assert!(matches!(
        malformed(&verify_blob(&replace(&blob, &[0], &data_oid))),
        SignatureError::NotSignedData(_)
    ));
    assert!(matches!(
        malformed(&verify_blob(&replace(
            &blob,
            &sd(&[SD_CONTENT_INFO, 0]),
            &data_oid
        ))),
        SignatureError::NotIndirectData(_)
    ));
    let si = element(&blob, &signer(&[])).to_vec();
    assert_eq!(
        malformed(&verify_blob(&replace(
            &blob,
            &sd(&[SD_SIGNER_INFOS]),
            &tlv(0x31, &[si.clone(), si].concat())
        ))),
        &SignatureError::SignerCount(2)
    );
    assert_eq!(
        malformed(&verify_blob(&replace(
            &blob,
            &sd(&[SD_SIGNER_INFOS]),
            &[0x31, 0x00]
        ))),
        &SignatureError::SignerCount(0)
    );
    assert_eq!(
        malformed(&verify_blob(&replace(&blob, &signer(&[SI_ATTRS]), &[]))),
        &SignatureError::MissingAuthenticatedAttributes
    );
    let attrs = element(&blob, &signer(&[SI_ATTRS]));
    let (ah, _) = header(attrs, 0);
    let dup = tlv(0xa0, &[element(attrs, &[0]), &attrs[ah..]].concat());
    assert!(matches!(
        malformed(&verify_blob(&replace(&blob, &signer(&[SI_ATTRS]), &dup))),
        SignatureError::DuplicateAttribute(_)
    ));
    assert_eq!(
        malformed(&verify_blob(&replace(
            &blob,
            &indirect(&[1, 1]),
            &tlv(0x04, &[0; 31])
        ))),
        &SignatureError::DigestLength
    );
    let sha1_rsa = tlv(
        0x30,
        &[
            tlv(
                0x06,
                &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x05],
            ),
            vec![0x05, 0x00],
        ]
        .concat(),
    );
    assert_eq!(
        malformed(&verify_blob(&replace(
            &blob,
            &signer(&[SI_SIG_ALG]),
            &sha1_rsa
        ))),
        &SignatureError::InconsistentDigestAlgorithms
    );

    // digestAlgorithms listing exactness + DER check.
    let sha256_alg = element(&blob, &sd(&[1, 0])).to_vec();
    let unk_alg = |i: u8| {
        tlv(
            0x30,
            &tlv(0x06, &[0x2b, 0x06, 0x01, 0x04, 0x01, 0x83, 0x01, i]),
        )
    };
    let mut set: Vec<u8> = (0..40).flat_map(unk_alg).collect();
    set.extend_from_slice(&sha256_alg);
    let slist = only(&verify_blob(&replace(&blob, &sd(&[1]), &tlv(0x31, &set)))).clone();
    assert_eq!(slist.status, SignatureStatus::Valid);
    assert!(
        !slist
            .warnings
            .contains(&SignatureWarning::SignerDigestNotListed)
    );
    assert!(
        only(&verify_blob(&replace(
            &blob,
            &sd(&[1]),
            &tlv(0x31, &unk_alg(1))
        )))
        .warnings
        .contains(&SignatureWarning::SignerDigestNotListed)
    );
    expect_asn1(
        &verify_blob(&replace(&blob, &sd(&[1]), &tlv(0x31, &[0x30, 0x80, 0, 0]))),
        Asn1ErrorKind::IndefiniteLength,
    );

    // CRLs must be valid DER.
    assert_eq!(
        only(&verify_blob(&with_crls(
            &blob,
            &tlv(0x30, &tlv(0x30, &[0x02, 0x01, 0x01]))
        )))
        .status,
        SignatureStatus::Valid
    );
    expect_asn1(
        &verify_blob(&with_crls(
            &blob,
            &tlv(0x30, &[0x30, 0x03, 0x02, 0x05, 0x01]),
        )),
        Asn1ErrorKind::Truncated,
    );

    // SpcPeImageData link & page-hash moniker strict DER.
    let (flags_at, file_at) = (indirect(&[0, 1, 0]), indirect(&[0, 1, 1]));
    assert_eq!(element(&blob, &file_at)[0], 0xa0);
    let link = element(&blob, &[&file_at[..], &[0]].concat()).to_vec();
    for (path, val, kind) in [
        (
            file_at.clone(),
            tlv(0xa0, &[0xa2, 0x05, 0x80, 0x01]),
            Asn1ErrorKind::Truncated,
        ),
        (
            file_at.clone(),
            tlv(0xa0, &[link.clone(), link].concat()),
            Asn1ErrorKind::TrailingData,
        ),
        (
            flags_at,
            vec![0x03, 0x02, 0x07, 0xff],
            Asn1ErrorKind::InvalidValue,
        ),
        (
            file_at.clone(),
            tlv(0xa0, &tlv(0xa2, &[0x80, 0x05])),
            Asn1ErrorKind::Truncated,
        ),
        (
            file_at.clone(),
            tlv(0xa0, &tlv(0xa2, &[0x30, 0x80, 0, 0])),
            Asn1ErrorKind::IndefiniteLength,
        ),
        (
            file_at.clone(),
            tlv(0xa0, &tlv(0xa2, &[0x80, 0x01, 0x41])),
            Asn1ErrorKind::InvalidValue,
        ),
        (
            file_at.clone(),
            tlv(0xa0, &[0x05, 0x00]),
            Asn1ErrorKind::UnexpectedTag {
                expected: 0xa1,
                found: 0x05,
            },
        ),
    ] {
        expect_asn1(&verify_blob(&replace(&blob, &path, &val)), kind);
    }
    assert_eq!(
        only(&verify_blob(&replace(
            &blob,
            &file_at,
            &tlv(0xa0, &tlv(0x80, b"https://x.test"))
        )))
        .status,
        SignatureStatus::BadSignature(BadSignature::MessageDigestMismatch)
    );

    let ph_blob = fixture("rsa2048-page-hashes.p7");
    let mon_at = indirect(&[0, 1, 1, 0]);
    let mon = element(&ph_blob, &mon_at);
    assert_eq!(mon[0], 0xa1);
    let (mh, _) = header(mon, 0);
    expect_asn1(
        &verify_blob(&replace(
            &ph_blob,
            &mon_at,
            &tlv(0xa1, &[&mon[mh..], &[0x05, 0x00]].concat()),
        )),
        Asn1ErrorKind::TrailingData,
    );

    // Skipped attributes, unknown signature algorithms, PSS parameter edges, SPKI parameters.
    let bad_attr = tlv(
        0x30,
        &[
            tlv(0x06, &[0x2b, 0x06, 0x01, 0x04, 0x01, 0x83, 0x02, 0x01]),
            tlv(0x31, &[0x30, 0x02, 0x04, 0x09]),
        ]
        .concat(),
    );
    expect_asn1(
        &verify_blob(&append_unauth_attr(&blob, &bad_attr)),
        Asn1ErrorKind::Truncated,
    );
    let bad_alg = tlv(
        0x30,
        &[
            tlv(0x06, &[0x2b, 0x06, 0x01, 0x04, 0x01, 0x83, 0x02, 0x02]),
            vec![0x30, 0x80, 0, 0],
        ]
        .concat(),
    );
    expect_asn1(
        &verify_blob(&replace(&blob, &signer(&[SI_SIG_ALG]), &bad_alg)),
        Asn1ErrorKind::IndefiniteLength,
    );

    let pss_oid = tlv(
        0x06,
        &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0a],
    );
    let unk_mgf = tlv(
        0x30,
        &[
            tlv(0x06, &[0x2b, 0x06, 0x01, 0x04, 0x01, 0x83, 0x03, 0x01]),
            vec![0x02, 0x01, 0x05],
        ]
        .concat(),
    );
    assert!(matches!(
        only(&verify_blob(&replace(
            &blob,
            &signer(&[SI_SIG_ALG]),
            &tlv(
                0x30,
                &[pss_oid.clone(), tlv(0x30, &tlv(0xa1, &unk_mgf))].concat()
            )
        )))
        .status,
        SignatureStatus::Unsupported(Unsupported::SignatureAlgorithm(SignatureAlgorithm::Other(
            _
        )))
    ));
    assert!(matches!(
        malformed(&verify_blob(&replace(
            &blob,
            &signer(&[SI_SIG_ALG]),
            &tlv(
                0x30,
                &[pss_oid.clone(), tlv(0x30, &[0xa2, 0x03, 0x02, 0x05])].concat()
            )
        ))),
        SignatureError::Asn1(_)
    ));
    assert_eq!(
        malformed(&verify_blob(&replace(
            &blob,
            &signer(&[SI_SIG_ALG]),
            &tlv(0x30, &pss_oid)
        ))),
        &SignatureError::AlgorithmParameters
    );

    let li = leaf_cert_index(&blob);
    let leaf_c = element(&blob, &sd(&[SD_CERTIFICATES, li])).to_vec();
    let rsa_oid = tlv(
        0x06,
        &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01],
    );
    let with_spki = |alg: Vec<u8>| {
        verify_blob(&replace(
            &blob,
            &sd(&[SD_CERTIFICATES, li]),
            &replace(&leaf_c, &[0, 6, 0], &alg),
        ))
    };
    assert_eq!(
        only(&with_spki(tlv(0x30, &rsa_oid))).status,
        SignatureStatus::Valid
    );
    let rbad_spki = with_spki(tlv(0x30, &[rsa_oid, vec![0x02, 0x01, 0x01]].concat()));
    assert_eq!(
        only(&rbad_spki).status,
        SignatureStatus::BadSignature(BadSignature::SignerCertificateNotFound)
    );
    assert!(
        only(&rbad_spki)
            .warnings
            .contains(&SignatureWarning::UnparseableCertificate(li))
    );

    // Every certificate, signer issuer, timestamp token, and key-style sigalg checked strictly.
    let certs = element(&blob, &sd(&[SD_CERTIFICATES]));
    let (ch, _) = header(certs, 0);
    let ca_i = 1 - li;
    let ca = replace(
        element(certs, &[ca_i]),
        &[0, 5],
        &tlv(0x30, &[0x31, 0x80, 0, 0]),
    );
    expect_asn1(
        &verify_blob(&replace(&blob, &sd(&[SD_CERTIFICATES, ca_i]), &ca)),
        Asn1ErrorKind::IndefiniteLength,
    );
    expect_asn1(
        &verify_blob(&replace(
            &blob,
            &sd(&[SD_CERTIFICATES]),
            &tlv(
                0xa0,
                &[&certs[ch..], &tlv(0xa1, &[0x30, 0x05, 0x02, 0x01])].concat(),
            ),
        )),
        Asn1ErrorKind::Truncated,
    );
    let deep = (0..100).fold(vec![0x05, 0x00], |d, _| tlv(0x30, &d));
    expect_asn1(
        &verify_blob(&replace(
            &blob,
            &sd(&[SD_CERTIFICATES]),
            &tlv(0xa0, &[&certs[ch..], &deep].concat()),
        )),
        Asn1ErrorKind::TooDeep,
    );
    let sig_val = element(&leaf_c, &[2]);
    let mut padded = sig_val[header(sig_val, 0).0..].to_vec();
    padded[0] = 1;
    expect_asn1(
        &verify_blob(&replace(
            &blob,
            &sd(&[SD_CERTIFICATES, li]),
            &replace(&leaf_c, &[2], &tlv(0x03, &padded)),
        )),
        Asn1ErrorKind::InvalidValue,
    );

    let serial = element(element(&blob, &signer(&[1])), &[1]).to_vec();
    let bad_iss = tlv(0x30, &[0x31, 0x04, 0x30, 0x80, 0, 0]);
    expect_asn1(
        &verify_blob(&replace(
            &blob,
            &signer(&[1]),
            &tlv(0x30, &[bad_iss, serial].concat()),
        )),
        Asn1ErrorKind::IndefiniteLength,
    );

    for oid in [
        &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x06][..],
        &[0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x03, 0x03, 0x01][..],
    ] {
        let attr = tlv(
            0x30,
            &[tlv(0x06, oid), tlv(0x31, &tlv(0x30, &[0x30, 0x80, 0, 0]))].concat(),
        );
        expect_asn1(
            &verify_blob(&append_unauth_attr(&blob, &attr)),
            Asn1ErrorKind::IndefiniteLength,
        );
    }

    let unk_dig = tlv(
        0x30,
        &tlv(0x06, &[0x2b, 0x06, 0x01, 0x04, 0x01, 0x83, 0x04, 0x01]),
    );
    let b_unk = replace(&blob, &signer(&[2]), &unk_dig);
    for oid in [
        &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01][..],
        &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01][..],
    ] {
        let alg = tlv(0x30, &[tlv(0x06, oid), vec![0x02, 0x01, 0x07]].concat());
        assert_eq!(
            malformed(&verify_blob(&replace(&b_unk, &signer(&[SI_SIG_ALG]), &alg))),
            &SignatureError::AlgorithmParameters
        );
    }
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 256, ..ProptestConfig::default() })]

    #[test]
    fn mutated_signatures_respect_invariants(
        edits in proptest::collection::vec((any::<prop::sample::Index>(), any::<u8>()), 1..8),
        cut in any::<prop::sample::Index>(),
        truncate in any::<bool>(),
    ) {
        let mut blob = fixture("rsa2048-sha1-nested-sha256.p7");
        for (at, value) in &edits {
            let i = at.index(blob.len());
            blob[i] = *value;
        }
        if truncate { blob.truncate(cut.index(blob.len())); }
        for tolerate in [false, true] {
            let options = VerifyOptions { tolerate_digest_mismatch: tolerate };
            let report = verify_pe(&image_with_table(pkcs7_entry(&blob)), &options).unwrap();
            prop_assert!(report.signatures.len() <= MAX_SIGNATURES);
            for (i, sig) in report.signatures.iter().enumerate() {
                prop_assert_eq!((sig.index, sig.total), (i, report.signatures.len()));
                prop_assert!(sig.depth <= MAX_NESTING_DEPTH && sig.warnings.len() <= MAX_WARNINGS + 1);
                if sig.status.is_valid() {
                    prop_assert_eq!((&sig.signature_valid, sig.digest_match), (&SignatureCheck::Valid, Some(true)));
                }
                if sig.signer.is_some() && !sig.status.is_valid() {
                    prop_assert!(tolerate && sig.status == SignatureStatus::DigestMismatch && sig.untrusted_signer_attrs);
                }
            }
            match report.primary {
                Some(p) => {
                    prop_assert!(report.signatures[p].status.is_valid());
                    prop_assert_eq!(&report.signing_state, &SigningState::Valid);
                }
                None => prop_assert!(report.signing_state != SigningState::Valid),
            }
        }
    }
}

/// Writes the unsigned image the fixtures sign, for `generate.sh`.
#[test]
#[ignore = "writes a file; run by tests/fixtures/authenticode/generate.sh"]
fn write_fixture_base_image() {
    let path =
        std::env::var_os("PALISADE_AUTHENTICODE_BASE").expect("set PALISADE_AUTHENTICODE_BASE");
    std::fs::write(path, PeBuilder::default().build()).unwrap();
}

/// Writes fuzz seeds for `authenticode_pkcs7`.
#[test]
#[ignore = "writes files; run on demand to seed the fuzz corpus"]
fn write_pkcs7_fuzz_seeds() {
    let dir = std::env::var_os("PALISADE_FUZZ_SEED_DIR").expect("set PALISADE_FUZZ_SEED_DIR");
    let dir = std::path::Path::new(&dir);
    std::fs::create_dir_all(dir).unwrap();
    for ent in std::fs::read_dir(FIXTURES).unwrap() {
        let path = ent.unwrap().path();
        if path.extension().is_some_and(|e| e == "p7") {
            let name = path.file_stem().unwrap().to_string_lossy().into_owned();
            std::fs::write(
                dir.join(format!("seed-{name}")),
                pkcs7_entry(&std::fs::read(&path).unwrap()),
            )
            .unwrap();
        }
    }
    let both = [
        pkcs7_entry(&fixture("rsa2048-sha256.p7")),
        pkcs7_entry(&fixture("p256-sha256.p7")),
    ]
    .concat();
    std::fs::write(dir.join("seed-two-entries"), both).unwrap();
}
