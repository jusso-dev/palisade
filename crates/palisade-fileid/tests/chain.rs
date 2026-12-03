//! Certificate parsing, chain building, signer trust, and identity tests (#49).

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::cast_possible_truncation
)]

mod common;

use std::collections::HashMap;

use common::*;
use palisade_fileid::authenticode::{
    AnchorSource, Asn1Error, Asn1ErrorKind, AttributeKind, CertOrigin, CertSummary,
    CertificateError, CertificatePin, ChainIssue, ChainPath, ChainReport, Curve, DigestAlgorithm,
    Eku, IdentityIssue, KeyAlgorithm, MAX_CHAIN_ISSUES, MAX_CHAIN_LENGTH,
    MAX_EMBEDDED_CERTIFICATES, NameSource, ObjectId, OsRuleRoot, PackagePublisherError,
    RevocationSet, SignatureAlgorithm, SignatureInfo, SignatureReport, TrustConfig,
    UntrustedReason, ValidityContext, ValidityPolicy, VerifyOptions, build_chain, eku,
    evaluate_trust, evaluate_validity, verify_pe,
};
use palisade_fileid::pe;
use palisade_fileid::pe::version::{FileVersionQuad, VersionField, VersionInfo};
use proptest::prelude::*;

const FIXTURES: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/chain");

fn der(name: &str) -> Vec<u8> {
    std::fs::read(format!("{FIXTURES}/{name}.der")).unwrap()
}
fn p7(name: &str) -> Vec<u8> {
    std::fs::read(format!("{FIXTURES}/{name}.p7")).unwrap()
}
fn cert(name: &str) -> CertSummary {
    CertSummary::from_der(&der(name)).unwrap()
}
fn chain_of(names: &[&str]) -> Vec<Vec<u8>> {
    names.iter().map(|n| der(n)).collect()
}
fn find(der: &[u8], needle: &[u8]) -> usize {
    der.windows(needle.len()).position(|w| w == needle).unwrap()
}

fn expected() -> HashMap<String, Vec<String>> {
    std::fs::read_to_string(format!("{FIXTURES}/expected.txt"))
        .unwrap()
        .lines()
        .map(|line| {
            let mut parts = line.split(' ').map(str::to_owned);
            (parts.next().unwrap(), parts.collect())
        })
        .collect()
}

fn config(anchors: &[&str]) -> TrustConfig {
    let mut cfg = TrustConfig::new();
    for a in anchors {
        cfg.add_anchor(*a, &der(a)).unwrap();
    }
    cfg
}

fn build(names: &[&str], anchors: &[&str]) -> ChainReport {
    build_chain(&chain_of(names), 0, &config(anchors)).unwrap()
}

fn subjects(report: &ChainReport, path: &ChainPath) -> Vec<String> {
    path.certs
        .iter()
        .map(|i| {
            report.certificates[*i]
                .cert
                .subject
                .common_name()
                .unwrap_or("")
                .to_owned()
        })
        .collect()
}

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

fn encode_len(len: usize) -> Vec<u8> {
    if len < 0x80 {
        vec![len as u8]
    } else {
        let bytes: Vec<u8> = len
            .to_be_bytes()
            .into_iter()
            .skip_while(|b| *b == 0)
            .collect();
        [vec![0x80 | bytes.len() as u8], bytes].concat()
    }
}

fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    [vec![tag], encode_len(content.len()), content.to_vec()].concat()
}

fn tbs_parts(cert_der: &[u8]) -> (Vec<Vec<u8>>, usize) {
    let (h, _) = header(cert_der, 0);
    let (th, tl) = header(cert_der, h);
    let (mut kids, mut at) = (Vec::new(), h + th);
    while at < h + th + tl {
        let (kh, kl) = header(cert_der, at);
        kids.push(cert_der[at..at + kh + kl].to_vec());
        at += kh + kl;
    }
    (kids, h + th + tl)
}

fn with_extra_extension(template: &[u8], extension: &[u8]) -> Vec<u8> {
    let (mut kids, rest_at) = tbs_parts(template);
    let last = kids.last_mut().unwrap();
    assert_eq!(last[0], 0xa3);
    let (eh, _) = header(last, 0);
    let (sh, sl) = header(last, eh);
    *last = tlv(
        0xa3,
        &tlv(0x30, &[&last[eh + sh..eh + sh + sl], extension].concat()),
    );
    tlv(
        0x30,
        &[tlv(0x30, &kids.concat()).as_slice(), &template[rest_at..]].concat(),
    )
}

fn clone_with_issuer(template: &[u8], issuer_from: &[u8], serial: u8) -> Vec<u8> {
    let (mut kids, rest_at) = tbs_parts(template);
    kids[1] = vec![0x02, 0x01, serial];
    kids[3] = tbs_parts(issuer_from).0[5].clone();
    tlv(
        0x30,
        &[tlv(0x30, &kids.concat()).as_slice(), &template[rest_at..]].concat(),
    )
}

fn flip_sig_copies(base: &[u8], count: usize) -> Vec<Vec<u8>> {
    (0..count)
        .map(|i| {
            let mut c = base.to_vec();
            let at = c.len() - 1 - (i / 8);
            c[at] ^= 1 << (i % 8);
            c
        })
        .collect()
}

fn flip_modulus_copies(base: &[u8], count: usize) -> Vec<Vec<u8>> {
    let modulus = find(base, &[0x02, 0x82, 0x01, 0x01, 0x00]) + 5;
    (0..count)
        .map(|i| {
            let mut c = base.to_vec();
            c[modulus + 8 + i / 8] ^= 1 << (i % 8);
            c
        })
        .collect()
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

fn signed(blob: &[u8]) -> SignatureReport {
    let img = PeBuilder {
        certificate: Some(entry(blob)),
        ..PeBuilder::default()
    }
    .build();
    verify_pe(&img, &VerifyOptions::default()).unwrap()
}

fn version_info() -> VersionInfo {
    let img = with_version(&VersionSpec {
        fixed: Some(fixed_info((1, 2, 3, 4), (1, 2, 0, 0))),
        tables: vec![("040904B0", all_standard_strings())],
        translations: vec![(0x0409, 0x04b0)],
    })
    .build();
    pe::parse(&img).unwrap().version_info.unwrap()
}

fn with_certs(
    report: &SignatureReport,
    certs: Vec<Vec<u8>>,
    digest: DigestAlgorithm,
    signer_digest: DigestAlgorithm,
) -> SignatureInfo {
    let mut sig = report.signatures[0].clone();
    sig.certs_in_blob = certs;
    sig.signer.as_mut().unwrap().signer_cert = 0;
    sig.digest_alg = Some(digest);
    sig.signer_digest_alg = Some(signer_digest);
    sig
}

fn report_of(sigs: Vec<SignatureInfo>) -> SignatureReport {
    let mut report = signed(&p7("leaf-inter-root"));
    report.signatures = sigs
        .into_iter()
        .enumerate()
        .map(|(i, mut s)| {
            s.index = i;
            s
        })
        .collect();
    report
}

fn decode_base64(text: &str) -> Vec<u8> {
    let val = |c: u8| match c {
        b'A'..=b'Z' => c - b'A',
        b'a'..=b'z' => c - b'a' + 26,
        b'0'..=b'9' => c - b'0' + 52,
        b'+' => 62,
        b'/' => 63,
        _ => 0,
    };
    let bytes: Vec<u8> = text.bytes().filter(|b| *b != b'=').collect();
    let mut out = Vec::new();
    for chunk in bytes.chunks(4) {
        let v = chunk.iter().enumerate().fold(0_u32, |acc, (i, c)| {
            acc | (u32::from(val(*c)) << (18 - 6 * i))
        });
        for i in 0..chunk.len().saturating_sub(1) {
            out.push((v >> (16 - 8 * i)) as u8);
        }
    }
    out
}

// --- Certificate parsing, attributes, and exports. ---------------------------

#[test]
fn certificate_parsing_attributes_and_exports() {
    // Independent thumbprints, TBS hashes, and serials.
    let exp = expected();
    assert!(exp.len() >= 40, "{}", exp.len());
    for (name, v) in &exp {
        let c = cert(name);
        assert_eq!(
            (
                &c.sha1_thumbprint,
                &c.sha256_thumbprint,
                c.tbs_hash.as_deref(),
                &c.tbs_hash_sha256,
                &c.serial
            ),
            (&v[0], &v[1], Some(v[2].as_str()), &v[3], &v[4]),
            "{name}"
        );
    }
    for (name, alg, len) in [
        ("leaf-sha1", DigestAlgorithm::Sha1, 40),
        ("leaf", DigestAlgorithm::Sha256, 64),
        ("leaf-sha384", DigestAlgorithm::Sha384, 96),
        ("leaf-sha512", DigestAlgorithm::Sha512, 128),
        ("ecc-leaf", DigestAlgorithm::Sha384, 96),
    ] {
        let c = cert(name);
        assert_eq!(
            (
                c.tbs_hash_alg,
                c.tbs_hash.unwrap().len(),
                c.tbs_hash_sha256.len()
            ),
            (Some(alg), len, 64),
            "{name}"
        );
    }

    // Rich leaf attributes, canonical DN, extensions, PEM, and JSON export.
    let c = cert("leaf");
    assert_eq!(
        (
            c.version,
            &c.sig_alg,
            &c.public_key_alg,
            c.key_bits,
            c.is_self_signed
        ),
        (
            3,
            &SignatureAlgorithm::RsaPkcs1(DigestAlgorithm::Sha256),
            &KeyAlgorithm::Rsa,
            Some(2048),
            false
        )
    );
    assert!(c.not_before < c.not_after);
    let s = &c.subject;
    assert_eq!(
        s.attributes().map(|a| a.kind).collect::<Vec<_>>(),
        [
            AttributeKind::Country,
            AttributeKind::State,
            AttributeKind::Locality,
            AttributeKind::Organization,
            AttributeKind::OrganizationalUnit,
            AttributeKind::CommonName,
            AttributeKind::Email,
            AttributeKind::SerialNumber,
            AttributeKind::BusinessCategory,
            AttributeKind::JurisdictionCountry,
        ]
        .map(Some)
    );
    assert_eq!(
        (s.common_name(), s.organization()),
        (Some("Palisade Test Publisher"), Some("Palisade Tests, Pty"))
    );
    for (k, want) in [
        (AttributeKind::Locality, "Melbourne"),
        (AttributeKind::State, "Victoria"),
        (AttributeKind::Country, "AU"),
        (AttributeKind::Email, "signing@example.test"),
        (AttributeKind::SerialNumber, "12345"),
        (AttributeKind::BusinessCategory, "Private Organization"),
        (AttributeKind::JurisdictionCountry, "AU"),
    ] {
        assert_eq!(s.first(k).unwrap().value.as_str(), want);
    }
    assert_eq!(
        s.canonical,
        "OID.1.3.6.1.4.1.311.60.2.1.3=AU, OID.2.5.4.15=Private Organization, \
         SERIALNUMBER=12345, E=signing@example.test, CN=Palisade Test Publisher, OU=Signing, \
         O=\"Palisade Tests, Pty\", L=Melbourne, S=Victoria, C=AU"
    );
    assert_eq!(s.to_string(), s.canonical);
    let inter = cert("inter");
    assert_eq!(
        (&c.issuer.der, c.issuer.canonical.as_str()),
        (&inter.subject.der, "CN=Palisade Chain CA, O=Palisade Tests")
    );
    assert!(!c.basic_constraints.unwrap().ca);
    assert_eq!(
        c.key_usage.unwrap().names().collect::<Vec<_>>(),
        ["digital_signature", "non_repudiation"]
    );
    let ekus: Vec<(String, Option<&str>)> = c
        .extended_key_usage
        .as_ref()
        .unwrap()
        .iter()
        .map(|e| (e.oid.to_string(), e.name))
        .collect();
    assert_eq!(
        ekus,
        [
            ("1.3.6.1.5.5.7.3.3".to_owned(), Some("Code Signing")),
            (
                "1.3.6.1.4.1.311.10.3.13".to_owned(),
                Some("Lifetime Signing")
            ),
            (
                "1.3.6.1.4.1.311.61.1.1".to_owned(),
                Some("Kernel Mode Code Signing")
            ),
            ("1.2.3.4.5.6".to_owned(), None),
        ]
    );
    assert!(c.has_eku(&eku::LIFETIME_SIGNING.id()) && !c.has_eku(&eku::TIME_STAMPING.id()));
    assert_eq!(
        c.certificate_policies
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>(),
        ["1.2.3.4", "2.23.140.1.3"]
    );
    assert_eq!(
        (
            &c.crl_distribution_points[..],
            &c.ocsp_urls[..],
            &c.ca_issuers_urls[..]
        ),
        (
            &["http://crl.example.test/ca.crl".to_owned()][..],
            &["http://ocsp.example.test".to_owned()][..],
            &["http://ca.example.test/ca.crt".to_owned()][..]
        )
    );
    assert_eq!(
        (
            &c.authority_key_id,
            c.subject_key_id.as_ref().unwrap().len(),
            c.unhandled_critical_extensions.is_empty()
        ),
        (&inter.subject_key_id, 40, true)
    );
    assert_eq!(
        c.pem(),
        std::fs::read_to_string(format!("{FIXTURES}/leaf.pem.txt")).unwrap()
    );

    // JSON export stability.
    let json: serde_json::Value = serde_json::to_value(&c).unwrap();
    let mut got: Vec<&str> = json
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    let mut want = vec![
        "version",
        "serial",
        "subject",
        "issuer",
        "not_before",
        "not_after",
        "sig_alg",
        "public_key_alg",
        "key_bits",
        "sha1_thumbprint",
        "sha256_thumbprint",
        "spki_sha256",
        "tbs_hash",
        "tbs_hash_alg",
        "tbs_hash_sha256",
        "subject_key_id",
        "authority_key_id",
        "basic_constraints",
        "key_usage",
        "extended_key_usage",
        "certificate_policies",
        "crl_distribution_points",
        "ocsp_urls",
        "ca_issuers_urls",
        "is_self_signed",
        "unhandled_critical_extensions",
        "der",
    ];
    got.sort_unstable();
    want.sort_unstable();
    assert_eq!(got, want);
    assert_eq!(json["sig_alg"], serde_json::json!({"rsa_pkcs1": "sha256"}));
    assert_eq!(
        (
            &json["public_key_alg"],
            &json["tbs_hash_alg"],
            &json["subject"]["canonical"]
        ),
        (
            &serde_json::json!("rsa"),
            &serde_json::json!("sha256"),
            &serde_json::json!(c.subject.canonical)
        )
    );
    assert_eq!(
        json["key_usage"],
        serde_json::json!(["digital_signature", "non_repudiation"])
    );
    assert_eq!(
        json["extended_key_usage"][0],
        serde_json::json!({"oid": "1.3.6.1.5.5.7.3.3", "name": "Code Signing", "os_policy_value": "01082B06010505070303"})
    );
    assert_eq!(
        (
            &json["certificate_policies"][1],
            &json["subject"]["rdns"][0][0]["kind"]
        ),
        (
            &serde_json::json!("2.23.140.1.3"),
            &serde_json::json!("country")
        )
    );
    assert_eq!(
        json["der"],
        c.pem()
            .lines()
            .filter(|l| !l.starts_with("-----"))
            .collect::<String>()
    );

    // CA, self-signed, ECC, Ed25519, UTF-8 O-only, unhandled critical ext, EKU OS policy value.
    let bc = inter.basic_constraints.unwrap();
    assert_eq!(
        (bc.ca, bc.path_len, inter.extended_key_usage.is_none()),
        (true, Some(0), true)
    );
    assert_eq!(
        inter.key_usage.unwrap().names().collect::<Vec<_>>(),
        ["key_cert_sign", "crl_sign"]
    );
    assert!(
        cert("root").is_self_signed
            && cert("leaf-self-signed").is_self_signed
            && cert("ecc-root").is_self_signed
    );
    assert!(
        !cert("cross-root").is_self_signed
            && cert("cross-root").subject.der == cert("root").subject.der
    );

    let ecc = cert("ecc-leaf");
    assert_eq!(
        (ecc.public_key_alg, ecc.key_bits, ecc.sig_alg),
        (
            KeyAlgorithm::Ec(Curve::P256),
            Some(256),
            SignatureAlgorithm::Ecdsa(DigestAlgorithm::Sha384)
        )
    );
    assert_eq!(
        cert("ecc-root").public_key_alg,
        KeyAlgorithm::Ec(Curve::P384)
    );
    let ed_der = std::fs::read(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/authenticode/ed25519-leaf.der"
    ))
    .unwrap();
    assert_eq!(
        CertSummary::from_der(&ed_der).unwrap().public_key_alg,
        KeyAlgorithm::Ed25519
    );

    let o_only = cert("leaf-o-only");
    assert_eq!(
        (
            o_only.subject.common_name(),
            o_only.subject.organization(),
            o_only.subject.canonical.as_str()
        ),
        (None, Some("Palisade Tésts"), "O=Palisade Tésts, C=AU")
    );
    assert_eq!(
        cert("inter-name-constraints")
            .unhandled_critical_extensions
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>(),
        ["2.5.29.30"]
    );

    let e = Eku::new(ObjectId::from_dotted("1.3.6.1.4.1.311.10.3.5").unwrap());
    assert_eq!(
        (e.name, e.os_policy_value().unwrap().as_str()),
        (
            Some("Hardware Driver Certification"),
            "010A2B0601040182370A0305"
        )
    );
}

#[test]
fn malformed_and_v1_v2_certificates() {
    let good = der("leaf");
    let invalid_at = |offset| {
        CertificateError::Asn1(Asn1Error {
            kind: Asn1ErrorKind::InvalidValue,
            offset,
        })
    };

    let mut trailing = good.clone();
    trailing.push(0);
    assert!(matches!(
        CertSummary::from_der(&trailing),
        Err(CertificateError::Asn1(_))
    ));
    assert_eq!(
        CertSummary::from_der(&good[..good.len() - 1]).unwrap_err(),
        CertificateError::Asn1(Asn1Error {
            kind: Asn1ErrorKind::Truncated,
            offset: 0
        })
    );

    let ku_crit = find(&good, &[0x06, 0x03, 0x55, 0x1d, 0x0f, 0x01, 0x01, 0xff]) + 5;
    let ver = find(&good, &[0xa0, 0x03, 0x02, 0x01, 0x02]);
    let policies = find(&good, &[0x06, 0x03, 0x55, 0x1d, 0x20]);
    let sha256_rsa = [
        0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b,
    ];
    let outer_alg = good
        .windows(sha256_rsa.len())
        .rposition(|w| w == sha256_rsa)
        .unwrap()
        + sha256_rsa.len()
        - 1;
    for (at, val, want) in [
        (ku_crit + 2, 0x01, invalid_at(ku_crit)),
        (ku_crit + 2, 0x00, invalid_at(ku_crit)),
        (ver + 4, 0x03, CertificateError::UnsupportedVersion(4)),
        (
            outer_alg,
            0x0c,
            CertificateError::SignatureAlgorithmMismatch,
        ),
        (
            policies + 4,
            0x25,
            CertificateError::DuplicateExtension(ObjectId::from_dotted("2.5.29.37").unwrap()),
        ),
        (ver + 4, 0x01, CertificateError::FieldNotAllowed),
        (ver + 4, 0x00, invalid_at(ver)),
    ] {
        let mut b = good.clone();
        b[at] = val;
        assert_eq!(CertSummary::from_der(&b).unwrap_err(), want);
    }

    let inter = der("inter");
    let bc = find(&inter, &[0x06, 0x03, 0x55, 0x1d, 0x13]);
    let ca =
        bc + find(
            &inter[bc..],
            &[0x30, 0x06, 0x01, 0x01, 0xff, 0x02, 0x01, 0x00],
        ) + 2;
    let mut ca_false = inter;
    ca_false[ca + 2] = 0x00;
    assert_eq!(
        CertSummary::from_der(&ca_false).unwrap_err(),
        invalid_at(ca)
    );

    // Version 1 & 2 certificates and unique-ID BIT STRING strictness.
    let v1 = cert("root-v1");
    assert_eq!(
        (
            v1.version,
            v1.is_self_signed,
            v1.basic_constraints,
            v1.extended_key_usage
        ),
        (1, true, None, None)
    );
    let v2 = cert("leaf-v2");
    assert_eq!(
        (v2.version, v2.subject.common_name()),
        (2, Some("Palisade V2 Signer"))
    );
    assert!(build(&["leaf-v1"], &["root-v1"]).full_chain.anchored);
    assert!(
        build(&["leaf-v2", "root-v1"], &["root-v1"])
            .full_chain
            .anchored
    );
    let prov = build(&["leaf-v1", "root-v1"], &[]);
    assert_eq!(prov.as_provided.certs, [0]);
    assert!(prov.issues.contains(&ChainIssue::IssuerNotCa { issuer: 1 }));

    let v2_der = der("leaf-v2");
    let uid = find(&v2_der, &[0x82, 0x02, 0x04, 0xf0]);
    for (off, val) in [(3, 0xf1), (2, 0x08)] {
        let mut bad = v2_der.clone();
        bad[uid + off] = val;
        assert!(CertSummary::from_der(&bad).is_err());
    }
}

// --- Chain building basics. --------------------------------------------------

#[test]
fn chain_building_paths_anchors_and_metadata() {
    // Leaf only & leaf + intermediate.
    let r = build(&["leaf"], &[]);
    assert_eq!(
        (
            &r.as_provided.certs[..],
            r.pca,
            r.root_as_provided,
            r.intermediates.is_empty(),
            r.chain_complete,
            r.anchor_source,
            r.anchored_to
        ),
        (&[0][..], None, None, true, false, AnchorSource::None, None)
    );

    let r = build(&["leaf", "inter"], &[]);
    assert_eq!(
        subjects(&r, &r.as_provided),
        ["Palisade Test Publisher", "Palisade Chain CA"]
    );
    assert_eq!(
        (
            &r.intermediates[..],
            r.pca,
            r.root_as_provided,
            r.chain_complete
        ),
        (&[1][..], Some(1), None, false)
    );
    assert_eq!(r.pca_cert().unwrap().tbs_hash, cert("inter").tbs_hash);

    // Full chain in arbitrary order, anchored by policy, and JSON serialization.
    let r = build_chain(&chain_of(&["root", "leaf", "inter"]), 1, &config(&["root"])).unwrap();
    assert_eq!(
        (r.leaf, r.certificates[0].origin),
        (0, CertOrigin::Embedded(1))
    );
    assert_eq!(
        subjects(&r, &r.as_provided),
        [
            "Palisade Test Publisher",
            "Palisade Chain CA",
            "Palisade Chain Root"
        ]
    );
    assert!(
        r.as_provided.complete
            && !r.as_provided.anchored
            && r.full_chain.anchored
            && r.chain_complete
    );
    assert_eq!(
        (
            r.pca_cert().unwrap().subject.common_name(),
            r.root_cert().unwrap().subject.common_name()
        ),
        (Some("Palisade Chain CA"), Some("Palisade Chain Root"))
    );
    assert_eq!(
        (
            &r.full_chain.certs,
            r.anchor_source,
            r.certificates[r.full_chain.certs[2]].anchor
        ),
        (&r.as_provided.certs, AnchorSource::Policy, Some(0))
    );
    let anchor = r.anchored_to.as_ref().unwrap();
    assert_eq!(
        (
            anchor.index,
            anchor.label.as_str(),
            &anchor.sha256_thumbprint
        ),
        (0, "root", &cert("root").sha256_thumbprint)
    );
    assert!(r.issues.is_empty(), "{:?}", r.issues);

    let json = serde_json::to_value(build(&["leaf", "inter", "root"], &["root"])).unwrap();
    assert_eq!(
        (
            &json["anchor_source"],
            &json["chain_complete"],
            &json["pca"],
            &json["certificates"][0]["origin"]
        ),
        (
            &serde_json::json!("policy"),
            &serde_json::json!(true),
            &serde_json::json!(1),
            &serde_json::json!({"embedded": 0})
        )
    );

    // Policy intermediates complete short chain; intermediate as anchor; cross-signed paths.
    let mut cfg = config(&["root"]);
    cfg.add_intermediate(&der("inter")).unwrap();
    let r = build_chain(&chain_of(&["leaf"]), 0, &cfg).unwrap();
    assert_eq!(
        (
            &r.as_provided.certs[..],
            r.pca,
            r.full_chain.certs.len(),
            r.chain_complete,
            r.anchor_source
        ),
        (&[0][..], None, 3, true, AnchorSource::Policy)
    );
    assert_eq!(
        r.full_chain
            .certs
            .iter()
            .map(|i| r.certificates[*i].origin)
            .collect::<Vec<_>>(),
        [
            CertOrigin::Embedded(0),
            CertOrigin::PolicyIntermediate(0),
            CertOrigin::PolicyAnchor(0)
        ]
    );

    let r = build(&["leaf", "inter"], &["inter"]);
    assert_eq!(
        (&r.full_chain.certs[..], r.full_chain.anchored, r.pca),
        (&[0, 1][..], true, Some(1))
    );

    let cross = ["leaf", "inter", "cross-root", "root", "root2"];
    let r = build(&cross, &["root2"]);
    assert_eq!(
        subjects(&r, &r.as_provided),
        [
            "Palisade Test Publisher",
            "Palisade Chain CA",
            "Palisade Chain Root"
        ]
    );
    assert_eq!(r.as_provided_alternatives.len(), 1);
    assert_eq!(
        subjects(&r, &r.as_provided_alternatives[0]),
        [
            "Palisade Test Publisher",
            "Palisade Chain CA",
            "Palisade Chain Root",
            "Palisade Second Root"
        ]
    );
    assert_eq!(
        (
            r.full_chain.certs.len(),
            r.full_chain.anchored,
            r.as_provided.complete,
            r.as_provided.anchored
        ),
        (4, true, true, false)
    );
    assert!(r.alternatives.iter().all(|p| p.anchored));
    let both = build(&cross, &["root", "root2"]);
    assert_eq!(
        (
            both.full_chain.certs.len(),
            both.anchored_to.unwrap().label.as_str()
        ),
        (3, "root")
    );

    // Expired intermediates, time-nesting violations, self-signed leaf, ECC chains, EKU & sigalg predicates.
    let exp = build(&["leaf-expired-ca", "inter-expired", "root"], &["root"]);
    assert!(exp.full_chain.anchored && exp.pca_cert().unwrap().not_after < 1_100_000_000);
    assert_eq!(
        (&exp.full_chain.certs[..], &exp.time_nesting_violations[..]),
        (&[0, 1, 2][..], &[0, 1][..])
    );
    assert!(
        build(&["leaf", "inter", "root"], &["root"])
            .time_nesting_violations
            .is_empty()
    );

    let ss = build(&["leaf-self-signed"], &[]);
    assert_eq!(
        (
            &ss.as_provided.certs[..],
            ss.root_as_provided,
            ss.pca,
            ss.chain_complete,
            ss.anchor_source
        ),
        (&[0][..], Some(0), None, true, AnchorSource::None)
    );
    assert!(
        build(&["leaf-self-signed"], &["leaf-self-signed"])
            .full_chain
            .anchored
    );

    let ecc = build(&["ecc-leaf", "ecc-inter", "ecc-root"], &["ecc-root"]);
    assert_eq!(
        (&ecc.full_chain.certs[..], ecc.full_chain.anchored),
        (&[0, 1, 2][..], true)
    );
    assert!(!ecc.meets_min_key_bits(2048, 384) && ecc.meets_min_key_bits(2048, 256));

    let good = build(&["leaf", "inter", "root"], &["root"]);
    let lifetime = eku::LIFETIME_SIGNING.id();
    assert!(
        good.leaf_has_eku(&lifetime)
            && good.chain_has_eku(&lifetime)
            && !good.leaf_has_eku(&eku::TIME_STAMPING.id())
            && good.permits_code_signing()
    );
    let tls = build(&["leaf-under-tls-ca", "inter-tls", "root"], &["root"]);
    assert!(
        tls.full_chain.anchored
            && tls.leaf_has_eku(&eku::CODE_SIGNING.id())
            && !tls.chain_has_eku(&eku::CODE_SIGNING.id())
            && !tls.permits_code_signing()
    );
    assert!(!build(&["leaf-tls", "inter", "root"], &["root"]).permits_code_signing());
    let sha256 = SignatureAlgorithm::RsaPkcs1(DigestAlgorithm::Sha256);
    assert!(good.cert_sig_algs_allowed(std::slice::from_ref(&sha256)));
    assert!(!build(&["leaf-sha1", "inter", "root"], &["root"]).cert_sig_algs_allowed(&[sha256]));

    // Well-known roots (from full chain only) + validation errors.
    let root = cert("root");
    let mut wk = config(&["root"]);
    wk.add_well_known_root(6, &root.tbs_hash.clone().unwrap().to_ascii_uppercase())
        .unwrap();
    assert_eq!(
        (
            wk.well_known_root_id(&root),
            wk.well_known_root_id(&cert("inter"))
        ),
        (Some(6), None)
    );
    assert_eq!(
        build_chain(&chain_of(&["leaf", "inter", "root"]), 0, &wk)
            .unwrap()
            .well_known_root_id,
        Some(6)
    );
    assert_eq!(
        build_chain(&chain_of(&["leaf", "inter"]), 0, &wk)
            .unwrap()
            .well_known_root_id,
        Some(6)
    );
    assert!(
        wk.add_well_known_root(1, "abcd").is_err()
            && wk.add_well_known_root(1, &"zz".repeat(32)).is_err()
    );

    let mut wk2 = config(&["root2"]);
    wk2.add_well_known_root(9, &root.tbs_hash.unwrap()).unwrap();
    let r = build_chain(&chain_of(&["leaf", "inter", "cross-root", "root"]), 0, &wk2).unwrap();
    assert!(r.full_chain.anchored && r.well_known_root_id.is_none());

    // Duplicate & unparseable embedded certs.
    let dup = build_chain(
        &chain_of(&["inter", "leaf", "inter", "leaf", "root"]),
        1,
        &config(&["root"]),
    )
    .unwrap();
    assert_eq!(
        (
            dup.certificates.len(),
            &dup.full_chain.certs[..],
            dup.alternatives.is_empty()
        ),
        (3, &[0, 1, 2][..], true)
    );

    let mut certs = chain_of(&["leaf", "inter"]);
    certs.insert(1, vec![0x30, 0x03, 0x02, 0x01, 0x01]);
    let r = build_chain(&certs, 0, &TrustConfig::new()).unwrap();
    assert_eq!(
        (r.pca, r.certificates[1].origin),
        (Some(1), CertOrigin::Embedded(2))
    );
    assert!(matches!(
        r.issues[0],
        ChainIssue::UnparseableCertificate { embedded: 1, .. }
    ));
    assert!(
        build_chain(&certs, 1, &TrustConfig::new()).is_err()
            && build_chain(&certs, 9, &TrustConfig::new()).is_err()
    );

    let mut junk = vec![der("leaf")];
    junk.extend(std::iter::repeat_n(
        vec![0x30, 0x00],
        3 * MAX_EMBEDDED_CERTIFICATES,
    ));
    let r = build_chain(&junk, 0, &TrustConfig::new()).unwrap();
    assert!(r.issues.contains(&ChainIssue::TooManyCertificates));
    let unp: Vec<usize> = r
        .issues
        .iter()
        .filter_map(|i| match i {
            ChainIssue::UnparseableCertificate { embedded, .. } => Some(*embedded),
            _ => None,
        })
        .collect();
    assert!(!unp.is_empty() && unp.iter().all(|i| *i < MAX_EMBEDDED_CERTIFICATES));

    // OS-store anchors and intermediates.
    let mut os = TrustConfig::new();
    os.add_os_store_anchor("machine root", &der("root"))
        .unwrap();
    let r = build_chain(&chain_of(&["leaf", "inter"]), 0, &os).unwrap();
    assert_eq!(
        (
            r.full_chain.anchored,
            r.anchor_source,
            os.anchors()[0].source
        ),
        (true, AnchorSource::OsStore, AnchorSource::OsStore)
    );
    os.add_os_store_intermediate(&der("inter")).unwrap();
    assert_eq!(
        (os.intermediate_source(0), os.intermediate_source(1)),
        (Some(AnchorSource::OsStore), None)
    );
    let r = build_chain(&chain_of(&["leaf"]), 0, &os).unwrap();
    assert_eq!(
        (r.full_chain.anchored, r.anchor_source),
        (true, AnchorSource::OsStore)
    );
    let mut both = config(&["root"]);
    both.add_os_store_anchor("machine root", &der("root"))
        .unwrap();
    assert_eq!(
        build_chain(&chain_of(&["leaf", "inter"]), 0, &both)
            .unwrap()
            .anchor_source,
        AnchorSource::Policy
    );
    let json =
        serde_json::to_value(build_chain(&chain_of(&["leaf", "inter"]), 0, &os).unwrap()).unwrap();
    assert_eq!(
        (&json["anchor_source"], &json["basic_constraints_ignored"]),
        (&serde_json::json!("os_store"), &serde_json::json!([]))
    );
}

// --- Chain security, CA constraints, and anchor rules. -----------------------

#[test]
fn chain_security_constraints_and_anchor_rules() {
    // Forged issuer name & AKI/SKI mismatch.
    let r = build(&["leaf-forged", "inter", "root"], &["root"]);
    assert_eq!(
        (
            &r.as_provided.certs[..],
            &r.full_chain.certs[..],
            r.chain_complete,
            r.anchor_source
        ),
        (&[0][..], &[0][..], false, AnchorSource::None)
    );
    assert!(r.issues.contains(&ChainIssue::SignatureInvalid {
        child: 0,
        issuer: 1
    }));

    let r = build(&["leaf", "inter-rekeyed", "inter"], &[]);
    assert_eq!(
        (
            &r.as_provided.certs[..],
            r.as_provided_alternatives.is_empty()
        ),
        (&[0, 2][..], true)
    );
    assert!(r.issues.contains(&ChainIssue::KeyIdMismatch {
        child: 0,
        issuer: 1
    }));
    assert!(
        !r.issues
            .iter()
            .any(|i| matches!(i, ChainIssue::SignatureInvalid { .. }))
    );

    // CA basic constraints, pathlen, critical extensions (exempt only as anchor), loops, depth cap.
    let r = build(&["leaf-under-not-ca", "inter-not-ca", "root"], &["root"]);
    assert_eq!(r.full_chain.certs, [0]);
    assert!(r.issues.contains(&ChainIssue::IssuerNotCa { issuer: 1 }));

    let r = build(&["leaf-too-deep", "inter-sub", "inter", "root"], &["root"]);
    assert_eq!(
        (&r.full_chain.certs[..], r.chain_complete),
        (&[0, 1][..], false)
    );
    assert!(
        r.issues
            .contains(&ChainIssue::PathLengthExceeded { issuer: 2 })
    );

    let r = build(
        &[
            "leaf-under-name-constraints",
            "inter-name-constraints",
            "root",
        ],
        &["root"],
    );
    assert_eq!(r.full_chain.certs, [0]);
    assert!(
        r.issues
            .iter()
            .any(|i| matches!(i, ChainIssue::UnhandledCriticalExtension { cert: 1, .. }))
    );

    let r = build(
        &["leaf-under-name-constraints", "inter-name-constraints"],
        &["inter-name-constraints"],
    );
    assert_eq!(
        (
            &r.as_provided.certs[..],
            r.full_chain.anchored,
            &r.full_chain.certs[..]
        ),
        (&[0][..], true, &[0, 1][..])
    );

    let r = build(&["leaf-loop", "loop-a", "loop-b"], &[]);
    assert_eq!(
        (&r.as_provided.certs[..], r.chain_complete),
        (&[0, 1, 2][..], false)
    );
    assert!(r.issues.contains(&ChainIssue::Loop { cert: 1 }));

    let names: Vec<String> = (0..=12).rev().map(|i| format!("depth-{i:02}")).collect();
    let refs: Vec<&str> = names.iter().map(String::as_str).collect();
    let r = build(&refs, &["depth-00"]);
    assert_eq!(
        (r.as_provided.certs.len(), r.chain_complete),
        (MAX_CHAIN_LENGTH, false)
    );
    assert!(r.issues.contains(&ChainIssue::TooLong));
    let r = build(&refs, &["depth-03"]);
    assert_eq!(
        (r.full_chain.certs.len(), r.full_chain.anchored),
        (10, true)
    );

    // Anchors held to CA rules when issuing: end-entity, no keyCertSign, pathlen 0.
    assert!(
        build(&["leaf-pinned"], &["leaf-pinned"])
            .full_chain
            .anchored
    );
    let evil = build(&["leaf-issued-by-pinned", "leaf-pinned"], &["leaf-pinned"]);
    assert_eq!(
        (&evil.full_chain.certs[..], evil.full_chain.anchored),
        (&[0][..], false)
    );
    assert!(evil.issues.contains(&ChainIssue::IssuerNotCa { issuer: 1 }));
    assert!(
        !build(&["leaf-issued-by-pinned"], &["leaf-pinned"])
            .full_chain
            .anchored
    );

    let r = build(&["leaf-under-no-cert-sign"], &["root-no-cert-sign"]);
    assert!(!r.full_chain.anchored);
    let anchor_i = r
        .certificates
        .iter()
        .position(|c| c.anchor == Some(0))
        .unwrap();
    assert!(
        r.issues
            .contains(&ChainIssue::IssuerKeyUsage { issuer: anchor_i })
    );

    let r = build(&["leaf-too-deep", "inter-sub", "inter"], &["inter"]);
    assert!(
        !r.full_chain.anchored
            && r.issues
                .contains(&ChainIssue::PathLengthExceeded { issuer: 2 })
    );

    // Same-name anchors, unrelated policy entries, unchecked self-issued root, and code-signing preference.
    let r = build(&["leaf", "inter"], &["root", "cross-root"]);
    assert!(r.full_chain.anchored && r.issues.is_empty());

    let mut noisy_cfg = config(&["root", "ecc-root", "leaf-pinned"]);
    noisy_cfg.add_intermediate(&der("ecc-inter")).unwrap();
    noisy_cfg
        .add_intermediate(&der("inter-name-constraints"))
        .unwrap();
    let r = build_chain(&chain_of(&["leaf", "inter"]), 0, &noisy_cfg).unwrap();
    assert!(r.full_chain.anchored && r.issues.is_empty() && r.certificates.len() == 3);

    let mut bad_root = der("root");
    *bad_root.last_mut().unwrap() ^= 1;
    assert!(!CertSummary::from_der(&bad_root).unwrap().is_self_signed);
    let mut br_cfg = TrustConfig::new();
    br_cfg.add_anchor("root", &bad_root).unwrap();
    let r = build_chain(&[der("leaf"), der("inter"), bad_root], 0, &br_cfg).unwrap();
    assert_eq!(
        (
            r.full_chain.anchored,
            r.root_as_provided,
            r.pca,
            &r.intermediates[..]
        ),
        (true, Some(2), Some(1), &[1][..])
    );
    assert!(
        !r.issues
            .iter()
            .any(|i| matches!(i, ChainIssue::Loop { .. }))
    );
    assert!(r.cert_sig_algs_allowed(&[SignatureAlgorithm::RsaPkcs1(DigestAlgorithm::Sha256)]));
    let short = build_chain(&chain_of(&["leaf", "inter"]), 0, &br_cfg).unwrap();
    assert_eq!(
        short.pca_cert().unwrap().tbs_hash,
        r.pca_cert().unwrap().tbs_hash
    );

    // Prefer path permitting code signing when two same-length anchors compete.
    let eku_srv = [
        0x30, 0x13, 0x06, 0x03, 0x55, 0x1d, 0x25, 0x04, 0x0c, 0x30, 0x0a, 0x06, 0x08, 0x2b, 0x06,
        0x01, 0x05, 0x05, 0x07, 0x03, 0x01,
    ];
    let restricted = with_extra_extension(&der("inter"), &eku_srv);
    let parsed = CertSummary::from_der(&restricted).unwrap();
    assert!(
        !parsed.permits_eku(&eku::CODE_SIGNING.id())
            && parsed.spki_sha256 == cert("inter").spki_sha256
    );
    let mut pref_cfg = TrustConfig::new();
    pref_cfg.add_anchor("restricted", &restricted).unwrap();
    pref_cfg.add_anchor("inter", &der("inter")).unwrap();
    let r = build_chain(&chain_of(&["leaf"]), 0, &pref_cfg).unwrap();
    assert_eq!(
        (
            r.full_chain.anchored,
            r.anchored_to.as_ref().unwrap().label.as_str(),
            r.permits_code_signing(),
            r.alternatives.len()
        ),
        (true, "inter", true, 1)
    );
    let base = signed(&p7("leaf-inter-root"));
    let sig = with_certs(
        &base,
        chain_of(&["leaf"]),
        DigestAlgorithm::Sha256,
        DigestAlgorithm::Sha256,
    );
    let tr = evaluate_trust(&report_of(vec![sig]), &pref_cfg, None);
    assert_eq!((tr.primary, tr.identity.is_some()), (Some(0), true));
}

// --- Work budgets, decoys, clones, and starvation resistance. ----------------

#[test]
fn hostile_certificate_sets_hit_the_work_limit_and_fail_closed() {
    let (inter, forged, base) = (
        der("inter"),
        der("leaf-forged"),
        signed(&p7("leaf-inter-root")),
    );
    let mut hostile = vec![forged];
    hostile.extend(flip_modulus_copies(&inter, MAX_EMBEDDED_CERTIFICATES - 1));
    let one = build_chain(&hostile, 0, &TrustConfig::new()).unwrap();
    assert_eq!(one.full_chain.certs, [0]);
    assert!(
        !one.issues.contains(&ChainIssue::WorkLimitReached)
            && one.issues.len() <= MAX_CHAIN_ISSUES + 5
            && one.issues.contains(&ChainIssue::IssuesTruncated)
    );

    let sigs10: Vec<_> = (0..10)
        .map(|_| {
            with_certs(
                &base,
                hostile.clone(),
                DigestAlgorithm::Sha256,
                DigestAlgorithm::Sha256,
            )
        })
        .collect();
    let tr = evaluate_trust(&report_of(sigs10), &TrustConfig::new(), None);
    assert_eq!(tr.primary, None);
    let last = tr.signers.last().unwrap().chain.as_ref().unwrap();
    assert_eq!(last.full_chain.certs, [0]);
    assert!(last.issues.contains(&ChainIssue::WorkLimitReached));
}

#[test]
fn work_budgets_decoys_and_clones() {
    let inter = der("inter");
    let leaf = der("leaf");
    let forged = der("leaf-forged");
    let base = signed(&p7("leaf-inter-root"));

    // Hostile certificate sets cannot starve a later trusted signature.
    let mut hostile150 = vec![forged.clone()];
    hostile150.extend(flip_modulus_copies(&inter, 150));
    let mut sigs11: Vec<_> = (0..10)
        .map(|_| {
            with_certs(
                &base,
                hostile150.clone(),
                DigestAlgorithm::Sha256,
                DigestAlgorithm::Sha256,
            )
        })
        .collect();
    sigs11.push(with_certs(
        &base,
        chain_of(&["leaf", "inter"]),
        DigestAlgorithm::Sha256,
        DigestAlgorithm::Sha256,
    ));
    let tr = evaluate_trust(&report_of(sigs11), &config(&["root"]), None);
    assert!(
        tr.signers[9]
            .chain
            .as_ref()
            .unwrap()
            .issues
            .contains(&ChainIssue::WorkLimitReached)
    );
    assert_eq!(tr.primary, Some(10));
    let ch10 = tr.signers[10].chain.as_ref().unwrap();
    assert!(
        ch10.full_chain.anchored
            && ch10.pca_cert().unwrap().sha256_thumbprint == cert("inter").sha256_thumbprint
    );

    // 150 copies sharing one key cost only 1 signature check.
    let mut one_key = vec![forged.clone()];
    one_key.extend(flip_sig_copies(&inter, 150));
    let r = build_chain(&one_key, 0, &TrustConfig::new()).unwrap();
    assert!(!r.issues.contains(&ChainIssue::WorkLimitReached));
    assert_eq!(
        r.issues
            .iter()
            .filter(|i| matches!(i, ChainIssue::SignatureInvalid { .. }))
            .count(),
        1
    );

    // Untrusted decoys (same key or distinct keys) cannot spend the trust budget.
    let decoys = MAX_EMBEDDED_CERTIFICATES - 2;
    let mut certs = vec![leaf.clone()];
    certs.extend(flip_sig_copies(&inter, decoys));
    certs.push(inter.clone());
    let r = build_chain(&certs, 0, &config(&["root"])).unwrap();
    assert!(r.full_chain.anchored && !r.issues.contains(&ChainIssue::WorkLimitReached));
    assert_eq!(
        r.pca_cert().unwrap().sha256_thumbprint,
        cert("inter").sha256_thumbprint
    );

    let mut cfg_pi = config(&["root"]);
    cfg_pi.add_intermediate(&inter).unwrap();
    assert!(
        build_chain(&certs[..=decoys], 0, &cfg_pi)
            .unwrap()
            .full_chain
            .anchored
    );
    // Embedded copy of policy intermediate keeps policy priority and embedded origin.
    let r_emb = build_chain(&certs, 0, &cfg_pi).unwrap();
    assert!(
        r_emb.full_chain.anchored
            && matches!(
                r_emb.certificates[r_emb.pca.unwrap()].origin,
                CertOrigin::Embedded(_)
            )
    );

    let mut keyed = vec![leaf.clone()];
    keyed.extend(flip_modulus_copies(&inter, decoys));
    keyed.push(inter.clone());
    assert!(
        build_chain(&keyed, 0, &config(&["root"]))
            .unwrap()
            .full_chain
            .anchored
    );

    // Embedded certs beyond limit are ignored while keeping signer.
    let mut over = flip_sig_copies(&inter, MAX_EMBEDDED_CERTIFICATES + 5);
    over.push(leaf.clone());
    let signer_i = over.len() - 1;
    let r = build_chain(&over, signer_i, &config(&["root"])).unwrap();
    assert_eq!(r.certificates[0].origin, CertOrigin::Embedded(signer_i));
    assert!(r.issues.contains(&ChainIssue::TooManyCertificates));
    assert!(
        r.certificates
            .iter()
            .filter(|c| matches!(c.origin, CertOrigin::Embedded(_)))
            .count()
            <= MAX_EMBEDDED_CERTIFICATES
    );

    // Decoys with rekeyed CAs + many same-name anchors.
    let mut rekey_cfg = config(&["root"]);
    rekey_cfg.add_intermediate(&der("inter-rekeyed")).unwrap();
    rekey_cfg.add_intermediate(&inter).unwrap();
    let mut decoy_leaves = vec![leaf.clone()];
    decoy_leaves.extend(flip_sig_copies(&forged, MAX_EMBEDDED_CERTIFICATES - 1));
    let r = build_chain(&decoy_leaves, 0, &rekey_cfg).unwrap();
    assert!(r.full_chain.anchored && !r.issues.contains(&ChainIssue::WorkLimitReached));

    let copies = 66;
    let mut many_anchors = TrustConfig::new();
    for (i, c) in flip_modulus_copies(&inter, copies).into_iter().enumerate() {
        many_anchors.add_anchor(format!("copy {i}"), &c).unwrap();
    }
    many_anchors.add_anchor("inter", &inter).unwrap();
    let mut self_iss = vec![leaf.clone()];
    for i in 0..MAX_EMBEDDED_CERTIFICATES - 1 {
        self_iss.push(clone_with_issuer(&inter, &inter, i as u8));
    }
    assert!((copies + 1) * (MAX_EMBEDDED_CERTIFICATES - 1) > 4096);
    let r = build_chain(&self_iss, 0, &many_anchors).unwrap();
    assert!(
        r.full_chain.anchored
            && r.anchored_to.as_ref().unwrap().index == copies
            && r.issues.contains(&ChainIssue::WorkLimitReached)
    );

    // Injected clones and dead-end clones never become PCA or crowd out trusted chain.
    let fake = clone_with_issuer(&inter, &der("leaf-self-signed"), 0x77);
    let fs = CertSummary::from_der(&fake).unwrap();
    assert_eq!(
        (&fs.subject.der, &fs.spki_sha256),
        (&cert("inter").subject.der, &cert("inter").spki_sha256)
    );
    let r = build_chain(
        &[leaf.clone(), fake, der("leaf-self-signed"), inter.clone()],
        0,
        &config(&["root"]),
    )
    .unwrap();
    assert!(
        r.full_chain.anchored
            && r.root_as_provided.is_none()
            && r.full_chain.certs.contains(&r.pca.unwrap())
    );
    assert_eq!(
        r.pca_cert().unwrap().sha256_thumbprint,
        cert("inter").sha256_thumbprint
    );

    let mut dead = vec![leaf];
    for i in 0..20_u8 {
        let mut c = clone_with_issuer(&inter, &der("leaf-self-signed"), i);
        let at = find(&c, b"Palisade Self Signer");
        c[at] = b'A' + i;
        dead.push(c);
    }
    dead.push(inter);
    let r = build_chain(&dead, 0, &config(&["root"])).unwrap();
    assert!(
        r.full_chain.anchored
            && r.pca_cert().unwrap().sha256_thumbprint == cert("inter").sha256_thumbprint
            && r.issues.contains(&ChainIssue::TooManyPaths)
    );
    dead.pop();
    let r = build_chain(&dead, 0, &cfg_pi).unwrap();
    assert!(r.full_chain.anchored && r.pca.is_none());
}

// --- Basic constraints relaxations. ------------------------------------------

#[test]
fn basic_constraints_relaxations() {
    let not_ca_chain = chain_of(&["leaf-under-not-ca", "inter-not-ca", "root"]);
    let strict = build_chain(&not_ca_chain, 0, &config(&["root"])).unwrap();
    assert!(!strict.full_chain.anchored && strict.basic_constraints_ignored.is_empty());

    // Thumbprint (uppercase) & TBS hash relax non-CA; unrelated pin does not.
    let mut cfg = config(&["root"]);
    cfg.ignore_basic_constraints(CertificatePin::Sha256Thumbprint(
        cert("inter-not-ca").sha256_thumbprint.to_ascii_uppercase(),
    ));
    let r = build_chain(&not_ca_chain, 0, &cfg).unwrap();
    assert_eq!(
        (
            r.full_chain.anchored,
            &r.full_chain.certs[..],
            &r.basic_constraints_ignored[..],
            &r.as_provided.certs[..]
        ),
        (true, &[0, 1, 2][..], &[1][..], &[0][..])
    );
    assert!(r.issues.contains(&ChainIssue::IssuerNotCa { issuer: 1 }));

    let mut cfg_tbs = config(&["root"]);
    cfg_tbs.ignore_basic_constraints(CertificatePin::TbsHash(
        cert("inter-not-ca").tbs_hash_sha256,
    ));
    let r = build_chain(&not_ca_chain, 0, &cfg_tbs).unwrap();
    assert_eq!(
        (r.full_chain.anchored, &r.basic_constraints_ignored[..]),
        (true, &[1][..])
    );

    let mut cfg_other = config(&["root"]);
    cfg_other.ignore_basic_constraints(CertificatePin::Sha256Thumbprint(
        cert("inter").sha256_thumbprint,
    ));
    let r = build_chain(&not_ca_chain, 0, &cfg_other).unwrap();
    assert!(!r.full_chain.anchored && r.basic_constraints_ignored.is_empty());

    // Relaxes pathlen, reported only when actually needed (not on direct leaf or v1 anchor).
    let r = build_chain(
        &chain_of(&["leaf-too-deep", "inter-sub", "inter", "root"]),
        0,
        &cfg_other,
    )
    .unwrap();
    assert_eq!(
        (
            r.full_chain.anchored,
            &r.full_chain.certs[..],
            &r.basic_constraints_ignored[..]
        ),
        (true, &[0, 1, 2, 3][..], &[2][..])
    );
    let r = build_chain(&chain_of(&["leaf", "inter", "root"]), 0, &cfg_other).unwrap();
    assert!(r.full_chain.anchored && r.basic_constraints_ignored.is_empty());

    let mut cfg_v1 = config(&["root-v1"]);
    cfg_v1.ignore_basic_constraints(CertificatePin::Sha256Thumbprint(
        cert("root-v1").sha256_thumbprint,
    ));
    let r = build_chain(&chain_of(&["leaf-v1", "root-v1"]), 0, &cfg_v1).unwrap();
    assert!(r.full_chain.anchored && r.basic_constraints_ignored.is_empty());

    // Keeps key usage, signature check, and anchor requirement intact.
    let mut cfg_pin = config(&["leaf-pinned"]);
    cfg_pin.ignore_basic_constraints(CertificatePin::Sha256Thumbprint(
        cert("leaf-pinned").sha256_thumbprint,
    ));
    let r = build_chain(
        &chain_of(&["leaf-issued-by-pinned", "leaf-pinned"]),
        0,
        &cfg_pin,
    )
    .unwrap();
    assert!(!r.full_chain.anchored && r.issues.contains(&ChainIssue::IssuerKeyUsage { issuer: 1 }));

    let forged = clone_with_issuer(&der("leaf-under-not-ca"), &der("inter-not-ca"), 9);
    let r = build_chain(&[forged, der("inter-not-ca"), der("root")], 0, &cfg).unwrap();
    assert!(!r.full_chain.anchored && r.basic_constraints_ignored.is_empty());

    let mut cfg_unanc = TrustConfig::new();
    cfg_unanc.ignore_basic_constraints(CertificatePin::Sha256Thumbprint(
        cert("inter-not-ca").sha256_thumbprint,
    ));
    let r = build_chain(&not_ca_chain, 0, &cfg_unanc).unwrap();
    assert_eq!(
        (
            r.full_chain.anchored,
            r.chain_complete,
            &r.basic_constraints_ignored[..],
            r.anchor_source
        ),
        (false, true, &[1][..], AnchorSource::None)
    );
}

// --- Trust evaluation and signer identity. -----------------------------------

#[test]
fn trust_evaluation_and_identity() {
    // Dual-signed: untrusted nested never becomes primary; stronger trusted digest wins.
    let dual = signed(&p7("dual-a-sha1-b-sha256"));
    assert_eq!((dual.signatures.len(), dual.primary), (2, Some(1)));
    assert!(dual.signatures.iter().all(|s| s.status.is_valid()));

    let tr_a = evaluate_trust(&dual, &config(&["root-a"]), None);
    assert_eq!(
        (
            tr_a.primary,
            tr_a.signers[0].trusted,
            tr_a.signers[1].trusted
        ),
        (Some(0), true, false)
    );
    assert_eq!(tr_a.signers[1].untrusted, [UntrustedReason::NoTrustAnchor]);
    let id_a = tr_a.identity.unwrap();
    assert_eq!(
        (id_a.signature, id_a.publisher_name.unwrap().value.as_str()),
        (0, "Palisade Signer A")
    );
    assert_eq!(
        evaluate_trust(&dual, &config(&["root-b"]), None).primary,
        Some(1)
    );
    assert_eq!(
        evaluate_trust(&dual, &config(&["root-a", "root-b"]), None).primary,
        Some(1)
    );
    let tr_none = evaluate_trust(&dual, &TrustConfig::new(), None);
    assert_eq!((tr_none.primary, tr_none.identity), (None, None));

    // Leaf + root only has no PCA (no OS rules) but keeps publisher+product.
    let tr_b = evaluate_trust(&dual, &config(&["root-b"]), Some(&version_info()));
    let ch_b = tr_b.primary_signer().unwrap().chain.as_ref().unwrap();
    assert!(ch_b.pca.is_none() && ch_b.root_as_provided.is_some());
    let id_b = tr_b.identity.unwrap();
    assert_eq!(
        (id_b.publisher_os_rule, id_b.file_publisher_os_rule),
        (None, None)
    );
    assert!(id_b.issues.contains(&IdentityIssue::NoPca));
    assert_eq!(
        id_b.publisher_product,
        Some(("Palisade Signer B".to_owned(), "Example Suite".to_owned()))
    );

    // Full identity strings, OS rules, well-known root override, and package display name attachment + validity handoff.
    let rep = signed(&p7("leaf-inter-root"));
    assert!(rep.signatures[0].status.is_valid());
    let ver = version_info();
    let tr = evaluate_trust(&rep, &config(&["root"]), Some(&ver));
    let signer = tr.primary_signer().unwrap();
    assert!(
        signer.trusted
            && signer.os_ci_compatible
            && signer.meets_min_key_bits(2048, 256)
            && !signer.meets_min_key_bits(3072, 256)
    );
    assert_eq!(
        subjects(
            signer.chain.as_ref().unwrap(),
            &signer.chain.as_ref().unwrap().as_provided
        ),
        [
            "Palisade Test Publisher",
            "Palisade Chain CA",
            "Palisade Chain Root"
        ]
    );
    let id = tr.identity.unwrap();
    let name = id.publisher_name.unwrap();
    assert_eq!(
        (name.value.as_str(), name.source),
        ("Palisade Test Publisher", NameSource::CommonName)
    );
    assert_eq!(
        (id.publisher_dn, id.product_name.as_deref()),
        (Some(cert("leaf").subject.canonical), Some("Example Suite"))
    );
    assert_eq!(
        id.publisher_product,
        Some((
            "Palisade Test Publisher".to_owned(),
            "Example Suite".to_owned()
        ))
    );
    let rule = id.publisher_os_rule.unwrap();
    assert_eq!(
        (&rule.root, rule.leaf_cn.as_str()),
        (
            &OsRuleRoot::PcaTbsHash(cert("inter").tbs_hash.unwrap()),
            "Palisade Test Publisher"
        )
    );
    let file = id.file_publisher_os_rule.unwrap();
    assert_eq!(
        (
            &file.publisher,
            file.file_name.as_str(),
            file.file_name_field,
            file.min_version
        ),
        (
            &rule,
            "extool.exe",
            VersionField::OriginalFileName,
            FileVersionQuad(1, 2, 3, 4)
        )
    );
    assert!(id.issues.is_empty() && tr.vendor_hint.is_none());
    let fjson = serde_json::to_value(&file).unwrap();
    assert_eq!(
        (&fjson["file_name_field"], &fjson["min_version"]),
        (
            &serde_json::json!("OriginalFileName"),
            &serde_json::json!("1.2.3.4")
        )
    );

    let mut wk = config(&["root"]);
    wk.add_well_known_root(10, &cert("root").tbs_hash.unwrap())
        .unwrap();
    let wk_id = evaluate_trust(&rep, &wk, None).identity.unwrap();
    assert_eq!(
        (
            wk_id.publisher_os_rule.unwrap().root,
            wk_id.publisher_product
        ),
        (OsRuleRoot::WellKnown(10), None)
    );
    assert!(
        wk_id.issues.contains(&IdentityIssue::NoProductName)
            && wk_id.issues.contains(&IdentityIssue::NoFileNameOrVersion)
    );

    // Package publisher display name rules + evaluate_validity carryover.
    let mut tr_pkg = evaluate_trust(&rep, &config(&["root"]), None);
    let mut id_pkg = tr_pkg.identity.clone().unwrap();
    assert_eq!(id_pkg.package_display_name, None);
    let dn = id_pkg.publisher_dn.clone().unwrap();
    assert_eq!(
        id_pkg.attach_package_publisher("CN=Someone Else, O=Elsewhere", "Someone"),
        Err(PackagePublisherError::PublisherMismatch)
    );
    assert_eq!(id_pkg.package_display_name, None);
    assert_eq!(
        id_pkg.attach_package_publisher(&dn, " \u{7}bell "),
        Err(PackagePublisherError::UnusableDisplayName)
    );
    assert_eq!(
        id_pkg.attach_package_publisher(&dn, "   "),
        Err(PackagePublisherError::UnusableDisplayName)
    );
    id_pkg
        .attach_package_publisher(&format!(" {dn} "), " Palisade Tests ")
        .unwrap();
    assert_eq!(
        id_pkg.package_display_name.as_deref(),
        Some("Palisade Tests")
    );
    let mut no_dn = id_pkg.clone();
    no_dn.publisher_dn = None;
    assert_eq!(
        no_dn.attach_package_publisher(&dn, "x"),
        Err(PackagePublisherError::NoSignerDn)
    );

    tr_pkg
        .identity
        .as_mut()
        .unwrap()
        .attach_package_publisher(&dn, "Palisade Tests")
        .unwrap();
    let (pol, rev, tsa) = (
        ValidityPolicy::default(),
        RevocationSet::new(),
        TrustConfig::new(),
    );
    let ctx = ValidityContext {
        now: cert("leaf").not_before + 86_400,
        clock_floor: None,
        policy: &pol,
        revocation: &rev,
        tsa_trust: &tsa,
        file_digests: &[],
        version: None,
    };
    let v = evaluate_validity(&rep, &tr_pkg, &ctx);
    assert_eq!(
        (
            v.primary,
            v.identity.unwrap().package_display_name.as_deref()
        ),
        (tr_pkg.primary, Some("Palisade Tests"))
    );
    let mut other_pkg = tr_pkg;
    other_pkg.identity.as_mut().unwrap().signature = 7;
    let v2 = evaluate_validity(&rep, &other_pkg, &ctx);
    assert_eq!(
        (v2.primary, v2.identity.unwrap().package_display_name),
        (Some(0), None)
    );

    // Unsigned & untrusted files get unverified vendor hint.
    let uns_img = with_version(&VersionSpec {
        fixed: None,
        tables: vec![("040904B0", all_standard_strings())],
        translations: vec![],
    })
    .build();
    let uns_info = pe::parse(&uns_img).unwrap();
    let uns_rep = verify_pe(&uns_img, &VerifyOptions::default()).unwrap();
    let tr_uns = evaluate_trust(&uns_rep, &config(&["root"]), uns_info.version_info.as_ref());
    assert!(tr_uns.signers.is_empty() && tr_uns.primary.is_none() && tr_uns.identity.is_none());
    let hint = tr_uns.vendor_hint.unwrap();
    assert_eq!(
        (hint.company_name.as_str(), hint.unverified),
        ("Example Org", true)
    );
    let tr_untr = evaluate_trust(&rep, &TrustConfig::new(), uns_info.version_info.as_ref());
    assert!(tr_untr.vendor_hint.is_some() && tr_untr.identity.is_none());

    // Organization-only signer, ECC (no OS rules), unusable names, empty subject, unparseable signer, weaker-digest ranking.
    let sig_o = with_certs(
        &rep,
        chain_of(&["leaf-o-only", "inter"]),
        DigestAlgorithm::Sha256,
        DigestAlgorithm::Sha256,
    );
    let id_o = evaluate_trust(&report_of(vec![sig_o]), &config(&["root"]), Some(&ver))
        .identity
        .unwrap();
    let nm_o = id_o.publisher_name.unwrap();
    assert_eq!(
        (
            nm_o.value.as_str(),
            nm_o.source,
            id_o.publisher_os_rule,
            id_o.file_publisher_os_rule
        ),
        ("Palisade Tésts", NameSource::Organization, None, None)
    );
    assert!(id_o.issues.contains(&IdentityIssue::NoCommonName));
    assert_eq!(
        id_o.publisher_product,
        Some(("Palisade Tésts".to_owned(), "Example Suite".to_owned()))
    );

    let sig_ecc = with_certs(
        &rep,
        chain_of(&["ecc-leaf", "ecc-inter"]),
        DigestAlgorithm::Sha256,
        DigestAlgorithm::Sha256,
    );
    let tr_ecc = evaluate_trust(
        &report_of(vec![sig_ecc]),
        &config(&["ecc-root"]),
        Some(&ver),
    );
    let s_ecc = tr_ecc.primary_signer().unwrap();
    assert!(
        s_ecc.trusted && !s_ecc.os_ci_compatible && s_ecc.chain.as_ref().unwrap().pca.is_some()
    );
    let id_ecc = tr_ecc.identity.unwrap();
    assert!(
        id_ecc.publisher_name.is_some()
            && id_ecc.publisher_product.is_some()
            && id_ecc.publisher_os_rule.is_none()
            && id_ecc.file_publisher_os_rule.is_none()
    );
    assert_eq!(id_ecc.issues, [IdentityIssue::NotOsCiCompatible]);

    // Unclean names (lossy PrintableString, embedded NUL, blank) and empty subject DN.
    let cn_bytes = b"Palisade Test Publisher";
    let cn_at = find(&der("leaf"), cn_bytes);
    let trust_self = |leaf_der: Vec<u8>| {
        let mut cfg = TrustConfig::new();
        cfg.add_anchor("leaf", &leaf_der).unwrap();
        let sig = with_certs(
            &rep,
            vec![leaf_der, der("inter")],
            DigestAlgorithm::Sha256,
            DigestAlgorithm::Sha256,
        );
        evaluate_trust(&report_of(vec![sig]), &cfg, None)
            .identity
            .unwrap()
    };
    let mut lossy = der("leaf");
    lossy[cn_at - 2] = 0x13;
    lossy[cn_at] = 0xc0;
    let a = CertSummary::from_der(&lossy)
        .unwrap()
        .subject
        .first(AttributeKind::CommonName)
        .unwrap()
        .clone();
    assert!(a.lossy && !a.is_clean());
    let id_l = trust_self(lossy);
    assert_eq!(
        (
            id_l.publisher_name,
            id_l.publisher_os_rule,
            id_l.publisher_dn
        ),
        (None, None, None)
    );
    assert!(
        id_l.issues.contains(&IdentityIssue::UnusableName)
            && id_l.issues.contains(&IdentityIssue::UnusableDn)
    );

    let mut nul = der("leaf");
    nul[cn_at + 8] = 0;
    let a = CertSummary::from_der(&nul)
        .unwrap()
        .subject
        .first(AttributeKind::CommonName)
        .unwrap()
        .clone();
    assert_eq!(
        (a.value.as_str(), a.is_clean()),
        ("Palisade\0Test Publisher", false)
    );
    let id_n = trust_self(nul);
    assert!(id_n.publisher_name.is_none() && id_n.issues.contains(&IdentityIssue::UnusableName));

    let mut blank = der("leaf");
    blank[cn_at..cn_at + cn_bytes.len()].fill(b' ');
    assert!(
        !CertSummary::from_der(&blank)
            .unwrap()
            .subject
            .first(AttributeKind::CommonName)
            .unwrap()
            .is_clean()
    );
    let id_bl = trust_self(blank);
    assert!(id_bl.publisher_name.is_none() && id_bl.issues.contains(&IdentityIssue::UnusableName));

    let (mut kids, rest_at) = tbs_parts(&der("leaf"));
    kids[5] = vec![0x30, 0x00];
    let empty_sub = tlv(
        0x30,
        &[
            tlv(0x30, &kids.concat()).as_slice(),
            &der("leaf")[rest_at..],
        ]
        .concat(),
    );
    assert!(
        CertSummary::from_der(&empty_sub)
            .unwrap()
            .subject
            .rdns
            .is_empty()
    );
    let id_e = trust_self(empty_sub);
    assert_eq!((id_e.publisher_dn, id_e.publisher_name), (None, None));
    assert!(id_e.issues.contains(&IdentityIssue::NoName));

    let mut bad_signer = der("leaf");
    bad_signer.push(0);
    assert!(CertSummary::from_der(&bad_signer).is_err());
    let tr_bad = evaluate_trust(
        &report_of(vec![with_certs(
            &rep,
            vec![bad_signer],
            DigestAlgorithm::Sha256,
            DigestAlgorithm::Sha256,
        )]),
        &config(&["root"]),
        None,
    );
    assert!(
        matches!(
            tr_bad.signers[0].untrusted.as_slice(),
            [UntrustedReason::SignerCertificate(_)]
        ) && tr_bad.primary.is_none()
    );

    let mixed = with_certs(
        &rep,
        chain_of(&["leaf", "inter"]),
        DigestAlgorithm::Sha256,
        DigestAlgorithm::Sha1,
    );
    let full = with_certs(
        &rep,
        chain_of(&["leaf", "inter"]),
        DigestAlgorithm::Sha256,
        DigestAlgorithm::Sha256,
    );
    assert_eq!(
        evaluate_trust(
            &report_of(vec![mixed.clone(), full.clone()]),
            &config(&["root"]),
            None
        )
        .primary,
        Some(1)
    );
    assert_eq!(
        evaluate_trust(
            &report_of(vec![full.clone(), full]),
            &config(&["root"]),
            None
        )
        .primary,
        Some(0)
    );
    assert_eq!(
        evaluate_trust(&report_of(vec![mixed]), &config(&["root"]), None).primary,
        Some(0)
    );
}

#[test]
fn invalid_signatures_are_never_trusted() {
    let mut tampered = PeBuilder {
        certificate: Some(entry(&p7("leaf-inter-root"))),
        ..PeBuilder::default()
    }
    .build();
    tampered[0x400] ^= 0xff;
    let rep_t = verify_pe(
        &tampered,
        &VerifyOptions {
            tolerate_digest_mismatch: true,
        },
    )
    .unwrap();
    assert!(!rep_t.signatures[0].status.is_valid() && rep_t.signatures[0].signer.is_some());
    let tr_t = evaluate_trust(&rep_t, &config(&["root"]), None);
    assert_eq!(
        (
            tr_t.primary,
            &tr_t.signers[0].untrusted[..],
            tr_t.signers[0].chain.is_none()
        ),
        (None, &[UntrustedReason::NotValid][..], true)
    );
}

#[test]
fn signers_restricted_from_code_signing_are_untrusted() {
    let rep = signed(&p7("leaf-inter-root"));
    let tr_res = evaluate_trust(
        &report_of(vec![
            with_certs(
                &rep,
                chain_of(&["leaf-under-tls-ca", "inter-tls"]),
                DigestAlgorithm::Sha256,
                DigestAlgorithm::Sha256,
            ),
            with_certs(
                &rep,
                chain_of(&["leaf-tls", "inter"]),
                DigestAlgorithm::Sha256,
                DigestAlgorithm::Sha256,
            ),
            with_certs(
                &rep,
                chain_of(&["inter-sub", "inter"]),
                DigestAlgorithm::Sha256,
                DigestAlgorithm::Sha256,
            ),
        ]),
        &config(&["root"]),
        None,
    );
    assert_eq!(tr_res.primary, None);
    assert_eq!(
        tr_res.signers[0].untrusted,
        [UntrustedReason::CodeSigningNotPermitted]
    );
    assert_eq!(
        tr_res.signers[1].untrusted,
        [UntrustedReason::CodeSigningNotPermitted]
    );
    assert_eq!(
        tr_res.signers[2].untrusted,
        [UntrustedReason::SignerKeyUsage]
    );
    assert!(
        tr_res
            .signers
            .iter()
            .all(|s| s.chain.as_ref().unwrap().full_chain.anchored)
    );
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]

    #[test]
    fn tbs_hash_is_stable(index in 0_usize..64, flip in 0_usize..256) {
        let exp = expected();
        let mut names: Vec<&String> = exp.keys().collect();
        names.sort();
        let original = der(names[index % names.len()]);
        let a = CertSummary::from_der(&original).unwrap();
        let (h, len) = header(&original, 0);
        let (mut parts, mut at) = (Vec::new(), h);
        while at < h + len {
            let (ph, pl) = header(&original, at);
            parts.push(original[at..at + ph + pl].to_vec());
            at += ph + pl;
        }
        prop_assert_eq!(parts.len(), 3);
        let reencoded = tlv(0x30, &parts.concat());
        prop_assert_eq!(&reencoded, &original);
        let r = CertSummary::from_der(&reencoded).unwrap();
        prop_assert_eq!((&a.tbs_hash, &a), (&r.tbs_hash, &r));
        let body: String = a.pem().lines().filter(|l| !l.starts_with("-----")).collect();
        let decoded = decode_base64(&body);
        prop_assert_eq!(&decoded, &original);
        let b = CertSummary::from_der(&decoded).unwrap();
        prop_assert_eq!((&a.tbs_hash, &a.tbs_hash_sha256), (&b.tbs_hash, &b.tbs_hash_sha256));
        let mut changed = original.clone();
        let last = changed.len() - 1 - (flip % 32);
        changed[last] ^= 0x01;
        let c = CertSummary::from_der(&changed).unwrap();
        prop_assert_eq!(&a.tbs_hash, &c.tbs_hash);
        prop_assert_ne!(&a.sha256_thumbprint, &c.sha256_thumbprint);
    }

    #[test]
    fn hostile_certificates_never_panic(
        index in 0_usize..64,
        edits in proptest::collection::vec((any::<usize>(), any::<u8>()), 1..8),
    ) {
        let exp = expected();
        let mut names: Vec<&String> = exp.keys().collect();
        names.sort();
        let mut bytes = der(names[index % names.len()]);
        for (at, value) in edits {
            let i = at % bytes.len();
            bytes[i] = value;
        }
        let _ = CertSummary::from_der(&bytes);
        let _ = build_chain(&[bytes, der("inter"), der("root")], 0, &config(&["root"]));
    }
}

/// Writes seed inputs for the `x509_chain` fuzz target.
#[test]
#[ignore = "writes files; run on demand to seed the fuzz corpus"]
fn write_x509_chain_fuzz_seeds() {
    const MARKER: &[u8] = b"\xff\xfeCERT";
    let dir = std::env::var_os("PALISADE_FUZZ_SEED_DIR").expect("set PALISADE_FUZZ_SEED_DIR");
    let dir = std::path::Path::new(&dir);
    std::fs::create_dir_all(dir).unwrap();
    for ent in std::fs::read_dir(FIXTURES).unwrap() {
        let path = ent.unwrap().path();
        if path.extension().is_some_and(|e| e == "der") {
            let name = path.file_stem().unwrap().to_string_lossy().into_owned();
            std::fs::copy(&path, dir.join(format!("seed-{name}"))).unwrap();
        }
    }
    let mut chain = Vec::new();
    for (i, name) in ["leaf", "inter", "root"].iter().enumerate() {
        if i > 0 {
            chain.extend_from_slice(MARKER);
        }
        chain.extend(std::fs::read(format!("{FIXTURES}/{name}.der")).unwrap());
    }
    std::fs::write(dir.join("seed-leaf-inter-root"), chain).unwrap();
}
