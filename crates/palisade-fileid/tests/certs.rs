//! Certificate extraction tests (#49): `extract_certificates` and `CertificateBundle`.

#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

mod common;

use common::*;
use palisade_fileid::authenticode::{
    CabinetError, CertSelection, CertSummary, CertificateBundle, ExtractError, ExtractWarning,
    MAX_CERTIFICATES, MAX_EXTRACT_NESTING, MAX_EXTRACTED_SIGNATURES, SignedFileKind,
    extract_certificates,
};
use proptest::prelude::*;

const FIXTURES: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures");

fn read(path: &str) -> Vec<u8> {
    std::fs::read(format!("{FIXTURES}/{path}")).unwrap()
}
fn cn(cert: &CertSummary) -> &str {
    cert.subject.common_name().unwrap_or("")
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

fn signed_pe(blob: &[u8]) -> Vec<u8> {
    PeBuilder {
        certificate: Some(entry(blob)),
        ..PeBuilder::default()
    }
    .build()
}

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

fn der_header(d: &[u8], at: usize) -> (usize, usize) {
    let first = d[at + 1];
    if first < 0x80 {
        (2, first as usize)
    } else {
        let n = (first & 0x7f) as usize;
        (
            2 + n,
            d[at + 2..at + 2 + n]
                .iter()
                .fold(0_usize, |a, b| (a << 8) | *b as usize),
        )
    }
}

fn content(el: &[u8]) -> &[u8] {
    let (h, l) = der_header(el, 0);
    &el[h..h + l]
}

fn children(d: &[u8]) -> Vec<Vec<u8>> {
    let (mut out, mut at) = (Vec::new(), 0);
    while at < d.len() {
        let (h, l) = der_header(d, at);
        out.push(d[at..at + h + l].to_vec());
        at += h + l;
    }
    out
}

/// Minimal SignedData ContentInfo with optional raw `szOID_NESTED_SIGNATURE` value bytes.
fn signed_data_with(nested_values: Option<&[u8]>) -> Vec<u8> {
    let oid = |b: &[u8]| tlv(0x06, b);
    let sha256 = tlv(
        0x30,
        &[
            oid(&[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01]),
            vec![0x05, 0x00],
        ]
        .concat(),
    );
    let sid = tlv(0x30, &[tlv(0x30, &[]), tlv(0x02, &[0x01])].concat());
    let mut info = [
        tlv(0x02, &[0x01]),
        sid,
        sha256.clone(),
        tlv(0xa0, &[]),
        sha256.clone(),
        tlv(0x04, &[0x00]),
    ]
    .concat();
    if let Some(vals) = nested_values {
        let nested_oid = oid(&[0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x04, 0x01]);
        info.extend(tlv(
            0xa1,
            &tlv(0x30, &[nested_oid, tlv(0x31, vals)].concat()),
        ));
    }
    let sd = tlv(
        0x30,
        &[
            tlv(0x02, &[0x01]),
            tlv(0x31, &sha256),
            tlv(
                0x30,
                &oid(&[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x01]),
            ),
            tlv(0x31, &tlv(0x30, &info)),
        ]
        .concat(),
    );
    tlv(
        0x30,
        &[
            oid(&[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x02]),
            tlv(0xa0, &sd),
        ]
        .concat(),
    )
}

fn replace_certificates(blob: &[u8], certs: &[Vec<u8>]) -> Vec<u8> {
    let ci = children(content(blob));
    let mut items = children(content(content(&ci[1])));
    assert_eq!(items[3][0], 0xa0);
    items[3] = tlv(0xa0, &certs.concat());
    tlv(
        0x30,
        &[ci[0].clone(), tlv(0xa0, &tlv(0x30, &items.concat()))].concat(),
    )
}

fn chain_certs() -> Vec<Vec<u8>> {
    ["leaf", "inter", "root"]
        .iter()
        .map(|n| read(&format!("chain/{n}.der")))
        .collect()
}

fn leaf_broken() -> Vec<u8> {
    let mut leaf = read("chain/leaf.der");
    let at = leaf.windows(2).position(|w| w == [0x17, 0x0d]).unwrap();
    leaf[at] = 0x04;
    assert!(CertSummary::from_der(&leaf).is_err());
    leaf
}

#[test]
fn extraction_across_formats_bundles_and_serialization() {
    // Signed cabinet.
    let cab = read("certs/signed.cab");
    let cab_all = extract_certificates(&cab, CertSelection::All).unwrap();
    assert_eq!(
        (cab_all.kind, cab_all.signatures),
        (SignedFileKind::Cabinet, 1)
    );
    let mut names: Vec<&str> = cab_all.certificates.iter().map(|c| cn(&c.cert)).collect();
    names.sort_unstable();
    assert_eq!(
        names,
        ["Palisade Cabinet Test Root", "Palisade Cabinet Test Signer"]
    );
    assert!(cab_all.warnings.is_empty(), "{:?}", cab_all.warnings);

    let cab_leaf = extract_certificates(&cab, CertSelection::Leaf).unwrap();
    assert_eq!(cab_leaf.certificates.len(), 1);
    assert!(cab_leaf.certificates[0].is_signer);
    assert_eq!(cab_leaf.certificates[0].cert.der, read("certs/leaf.der"));
    let json = serde_json::to_value(&cab_leaf).unwrap();
    assert_eq!(
        (&json["kind"], &json["certificates"][0]["is_signer"]),
        (&serde_json::json!("cabinet"), &serde_json::json!(true))
    );

    let cab_root = extract_certificates(&cab, CertSelection::Root).unwrap();
    assert_eq!(cab_root.certificates.len(), 1);
    assert!(cab_root.certificates[0].is_root);
    assert_eq!(cab_root.certificates[0].cert.der, read("certs/root.der"));

    // Dual-signed PE with nested signature.
    let image = signed_pe(&read("chain/dual-a-sha1-b-sha256.p7"));
    let pe_all = extract_certificates(&image, CertSelection::All).unwrap();
    assert_eq!(
        (pe_all.kind, pe_all.signatures),
        (SignedFileKind::PeImage, 2)
    );
    let pe_leaves = extract_certificates(&image, CertSelection::Leaf).unwrap();
    assert_eq!(
        pe_leaves
            .certificates
            .iter()
            .map(|c| c.signature)
            .collect::<Vec<_>>(),
        [0, 1]
    );
    assert_ne!(
        pe_leaves.certificates[0].cert.sha256_thumbprint,
        pe_leaves.certificates[1].cert.sha256_thumbprint
    );

    // Bare PKCS#7 and catalog.
    let p7 = read("chain/leaf-inter-root.p7");
    let p7_all = extract_certificates(&p7, CertSelection::All).unwrap();
    assert_eq!(
        (p7_all.kind, p7_all.certificates.len()),
        (SignedFileKind::Pkcs7, 3)
    );
    assert_eq!(
        extract_certificates(&p7, CertSelection::Root)
            .unwrap()
            .certificates
            .iter()
            .map(|c| cn(&c.cert))
            .collect::<Vec<_>>(),
        ["Palisade Chain Root"]
    );
    assert_eq!(
        cn(&extract_certificates(&p7, CertSelection::Leaf)
            .unwrap()
            .certificates[0]
            .cert),
        "Palisade Test Publisher"
    );

    let cat = read("catalog/v2-sha256.cat");
    assert_eq!(
        extract_certificates(&cat, CertSelection::All).unwrap().kind,
        SignedFileKind::Pkcs7
    );
    assert_eq!(
        extract_certificates(&cat, CertSelection::Root)
            .unwrap()
            .certificates[0]
            .cert
            .der,
        read("catalog/ca.der")
    );

    // CertificateBundle deduplication, PEM, and DER filenames.
    let mut bundle = CertificateBundle::new();
    assert_eq!(bundle.add(&cab_all), 2);
    assert_eq!(bundle.add(&cab_all), 0);
    assert_eq!(bundle.add(&p7_all), 3);
    assert_eq!(bundle.certificates().len(), 5);
    assert_eq!(
        bundle
            .to_pem()
            .matches("-----BEGIN CERTIFICATE-----")
            .count(),
        5
    );
    let files: Vec<(String, &[u8])> = bundle.der_files().collect();
    assert_eq!(files.len(), 5);
    for (name, der) in &files {
        assert_eq!(name.len(), 68);
        assert!(name.ends_with(".cer") && name[..64].bytes().all(|b| b.is_ascii_hexdigit()));
        assert_eq!(
            CertSummary::from_der(der).unwrap().sha256_thumbprint,
            name[..64]
        );
    }
}

#[test]
fn unsigned_unknown_corrupt_and_hostile_inputs() {
    // Unsigned and unknown formats.
    let mut no_res_cab = read("certs/signed.cab");
    let flags = u16::from_le_bytes([no_res_cab[30], no_res_cab[31]]) & !0x0004;
    no_res_cab[30..32].copy_from_slice(&flags.to_le_bytes());
    for (data, want) in [
        (PeBuilder::default().build(), ExtractError::Unsigned),
        (b"plain text".to_vec(), ExtractError::UnknownFormat),
        (Vec::new(), ExtractError::UnknownFormat),
        (no_res_cab, ExtractError::Unsigned),
    ] {
        assert_eq!(
            extract_certificates(&data, CertSelection::All).unwrap_err(),
            want
        );
    }

    // Hostile and degenerate cabinets.
    let cab = read("certs/signed.cab");
    let patch = |at: usize, bytes: &[u8]| {
        let mut b = cab.clone();
        b[at..at + bytes.len()].copy_from_slice(bytes);
        extract_certificates(&b, CertSelection::All).unwrap_err()
    };
    assert!(matches!(
        patch(8, &u32::MAX.to_le_bytes()),
        ExtractError::Cabinet(CabinetError::LengthMismatch { .. })
    ));
    assert!(matches!(
        patch(8, &u32::try_from(cab.len()).unwrap().to_le_bytes()),
        ExtractError::Cabinet(CabinetError::SignatureOutOfRange { .. })
    ));
    assert!(matches!(
        patch(44, &u32::MAX.to_le_bytes()),
        ExtractError::Cabinet(CabinetError::SignatureOutOfRange { .. })
    ));
    assert!(matches!(
        patch(44, &0_u32.to_le_bytes()),
        ExtractError::Cabinet(CabinetError::SignatureOutOfRange { .. })
    ));
    assert_eq!(
        patch(36, &4_u16.to_le_bytes()),
        ExtractError::Cabinet(CabinetError::ReserveTooShort(4))
    );
    assert_eq!(
        patch(8, &10_u32.to_le_bytes()),
        ExtractError::Cabinet(CabinetError::TooShort(10))
    );
    assert_eq!(
        patch(48, &0_u32.to_le_bytes()),
        ExtractError::Cabinet(CabinetError::EmptySignature)
    );
    assert_eq!(
        extract_certificates(&cab[..20], CertSelection::All).unwrap_err(),
        ExtractError::Cabinet(CabinetError::Truncated)
    );
    for e in [
        CabinetError::Truncated,
        CabinetError::TooShort(1),
        CabinetError::EmptySignature,
        CabinetError::ReserveTooShort(1),
    ] {
        assert!(!e.to_string().is_empty());
        let _: &dyn std::error::Error = &e;
    }

    // Corrupt PKCS#7 and unparseable certificate warning.
    let p7 = read("chain/leaf-inter-root.p7");
    assert!(matches!(
        extract_certificates(&p7[..p7.len() - 1], CertSelection::All),
        Err(ExtractError::Asn1(_))
    ));
    let at = p7
        .windows(4)
        .position(|w| w == [0xa0, 0x03, 0x02, 0x01])
        .unwrap();
    let mut bad_p7 = p7.clone();
    bad_p7[at] = 0x04;
    let out = extract_certificates(&bad_p7, CertSelection::All).unwrap();
    assert!(
        out.warnings
            .iter()
            .any(|w| matches!(w, ExtractWarning::UnparseableCertificate { .. })),
        "{:?}",
        out.warnings
    );
    assert_eq!(out.certificates.len(), 2);

    // Malformed PE certificate tables vs entry-limit walk.
    let mut oob = PeBuilder::default().build();
    let dir = PeBuilder::default().data_directory_offset(4);
    oob[dir..dir + 4].copy_from_slice(&0x7fff_0000_u32.to_le_bytes());
    oob[dir + 4..dir + 8].copy_from_slice(&64_u32.to_le_bytes());
    assert!(matches!(
        extract_certificates(&oob, CertSelection::All),
        Err(ExtractError::Pe(_))
    ));

    let mut bad_ent = entry(&p7);
    bad_ent[0..4].copy_from_slice(&u32::MAX.to_le_bytes());
    assert!(matches!(
        extract_certificates(
            &PeBuilder {
                certificate: Some(bad_ent),
                ..PeBuilder::default()
            }
            .build(),
            CertSelection::All
        ),
        Err(ExtractError::Pe(_))
    ));

    let mut table = Vec::new();
    for _ in 0..10_000 {
        table.extend_from_slice(&8_u32.to_le_bytes());
        table.extend_from_slice(&0x0200_u16.to_le_bytes());
        table.extend_from_slice(&1_u16.to_le_bytes());
    }
    table.extend(entry(&p7));
    let many_ent = PeBuilder {
        certificate: Some(table),
        ..PeBuilder::default()
    }
    .build();
    assert_eq!(
        extract_certificates(&many_ent, CertSelection::All).unwrap_err(),
        ExtractError::Unsigned
    );
}

#[test]
fn duplicates_broken_signer_copies_and_bounds() {
    let p7 = read("chain/leaf-inter-root.p7");

    // Duplicate certificates listed once per signature.
    let dup = replace_certificates(&p7, &[chain_certs(), chain_certs()].concat());
    assert_eq!(
        extract_certificates(&dup, CertSelection::All)
            .unwrap()
            .certificates
            .len(),
        3
    );
    assert_eq!(
        extract_certificates(&dup, CertSelection::Root)
            .unwrap()
            .certificates
            .len(),
        1
    );
    let leaves = extract_certificates(&dup, CertSelection::Leaf).unwrap();
    assert_eq!(leaves.certificates.len(), 1);
    assert!(leaves.certificates[0].is_signer);

    // Unparseable signer copy does not hide real signer; alone reports SignerNotFound.
    let mut certs = vec![leaf_broken()];
    certs.extend(chain_certs());
    let leaves =
        extract_certificates(&replace_certificates(&p7, &certs), CertSelection::Leaf).unwrap();
    assert_eq!(leaves.certificates.len(), 1, "{leaves:?}");
    assert_eq!(leaves.certificates[0].cert.der, read("chain/leaf.der"));
    assert!(
        !leaves
            .warnings
            .contains(&ExtractWarning::SignerNotFound { signature: 0 })
    );
    assert!(
        leaves
            .warnings
            .contains(&ExtractWarning::UnparseableCertificate {
                signature: 0,
                position: 0
            })
    );

    let only_broken = extract_certificates(
        &replace_certificates(&p7, &[leaf_broken()]),
        CertSelection::Leaf,
    )
    .unwrap();
    assert!(only_broken.certificates.is_empty());
    assert!(
        only_broken
            .warnings
            .contains(&ExtractWarning::SignerNotFound { signature: 0 })
    );

    // Nesting depth bounds (12 levels, 41 levels, 2 levels).
    let nest_n = |n: usize| (0..n).fold(signed_data_with(None), |b, _| signed_data_with(Some(&b)));
    let out12 = extract_certificates(&nest_n(11), CertSelection::All).unwrap();
    assert_eq!(out12.signatures, MAX_EXTRACT_NESTING + 1);
    assert!(out12.signatures <= MAX_EXTRACTED_SIGNATURES);
    assert!(out12.warnings.contains(&ExtractWarning::LimitReached));
    assert_eq!(
        extract_certificates(&nest_n(40), CertSelection::All)
            .unwrap()
            .signatures,
        MAX_EXTRACT_NESTING + 1
    );
    let out2 = extract_certificates(&nest_n(1), CertSelection::All).unwrap();
    assert_eq!(out2.signatures, 2);
    assert!(!out2.warnings.contains(&ExtractWarning::LimitReached));

    // One million unreadable nested values are capped quickly.
    let junk: Vec<u8> = std::iter::repeat_n([0x05_u8, 0x00], 1_000_000)
        .flatten()
        .collect();
    let start = std::time::Instant::now();
    let out = extract_certificates(&signed_data_with(Some(&junk)), CertSelection::All).unwrap();
    assert!(start.elapsed() < std::time::Duration::from_secs(10));
    assert_eq!(out.signatures, 1);
    assert!(out.warnings.contains(&ExtractWarning::LimitReached));

    // Certificate count cap.
    let mut certs = chain_certs();
    while certs.len() < MAX_CERTIFICATES {
        certs.push(read("chain/root.der"));
    }
    assert!(
        !extract_certificates(&replace_certificates(&p7, &certs), CertSelection::All)
            .unwrap()
            .warnings
            .contains(&ExtractWarning::LimitReached)
    );
    let cross = read("chain/cross-root.der");
    certs.push(cross.clone());
    let over =
        extract_certificates(&replace_certificates(&p7, &certs), CertSelection::All).unwrap();
    assert!(over.warnings.contains(&ExtractWarning::LimitReached));
    assert!(over.certificates.iter().all(|c| c.cert.der != cross));
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    #[test]
    fn mutated_inputs_never_panic(
        which in 0_usize..3,
        flips in proptest::collection::vec((any::<prop::sample::Index>(), any::<u8>()), 1..8),
    ) {
        let mut data = match which {
            0 => read("certs/signed.cab"),
            1 => read("chain/leaf-inter-root.p7"),
            _ => signed_pe(&read("chain/dual-a-sha1-b-sha256.p7")),
        };
        for (i, b) in flips {
            let at = i.index(data.len());
            data[at] = b;
        }
        for sel in [CertSelection::All, CertSelection::Leaf, CertSelection::Root] {
            if let Ok(out) = extract_certificates(&data, sel) {
                prop_assert!(out.signatures <= MAX_EXTRACTED_SIGNATURES);
            }
        }
    }
}
