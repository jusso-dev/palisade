//! App package signatures made at test time (#333): packages signed *after*
//! mutation so the digest matches and only package-level checks reject them.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::cast_possible_truncation
)]

#[path = "common/appx.rs"]
mod appx;

use appx::*;
use palisade_fileid::authenticode::{DigestAlgorithm, SignatureStatus, Unsupported};
use palisade_fileid::package::blockmap::BlockMapError;
use palisade_fileid::package::zip::Archive;
use palisade_fileid::package::{
    DigestInputError, MAX_METADATA_SIZE, PackageSignatureIssue, PackageSignatureStatus,
    SIP_GUID_BUNDLE, SIP_GUID_PACKAGE, parse_package, signed_digest, signed_digest_checked,
};
use ring::rand::SystemRandom;
use ring::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair};
use sha2::{Digest as _, Sha256};

const SHA256: &str = "2.16.840.1.101.3.4.2.1";
const ECDSA_SHA256: &str = "1.2.840.10045.4.3.2";
const SIGNER_CN: &str = "Palisade Test Package Signer";

fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let (mut out, len) = (vec![tag], content.len());
    if len < 0x80 {
        out.push(len as u8);
    } else {
        let b = len.to_be_bytes();
        let skip = b.iter().take_while(|&&x| x == 0).count();
        out.push(0x80 | (b.len() - skip) as u8);
        out.extend_from_slice(&b[skip..]);
    }
    out.extend_from_slice(content);
    out
}

fn seq(parts: &[&[u8]]) -> Vec<u8> {
    tlv(0x30, &parts.concat())
}
fn set(parts: &[&[u8]]) -> Vec<u8> {
    tlv(0x31, &parts.concat())
}
fn alg(o: &str) -> Vec<u8> {
    seq(&[&oid(o)])
}
fn digest_alg() -> Vec<u8> {
    seq(&[&oid(SHA256), &tlv(0x05, &[])])
}
fn header_len(der: &[u8]) -> usize {
    if der[1] < 0x80 {
        2
    } else {
        2 + usize::from(der[1] & 0x7f)
    }
}

fn int(n: u32) -> Vec<u8> {
    let b = n.to_be_bytes();
    let mut c = b[b.iter().take_while(|&&x| x == 0).count().min(3)..].to_vec();
    if c[0] & 0x80 != 0 {
        c.insert(0, 0);
    }
    tlv(0x02, &c)
}

fn oid(dotted: &str) -> Vec<u8> {
    let arcs: Vec<u64> = dotted.split('.').map(|a| a.parse().unwrap()).collect();
    let mut c = vec![(arcs[0] * 40 + arcs[1]) as u8];
    for &(mut v) in &arcs[2..] {
        let mut stack = vec![(v & 0x7f) as u8];
        v >>= 7;
        while v > 0 {
            stack.push(0x80 | (v & 0x7f) as u8);
            v >>= 7;
        }
        c.extend(stack.iter().rev());
    }
    tlv(0x06, &c)
}

/// Encoded O first so it renders as `CN=<cn>, O=Palisade Tests`.
fn name(cn: &str) -> Vec<u8> {
    let rdn = |o: &str, v: &str| set(&[&seq(&[&oid(o), &tlv(0x0c, v.as_bytes())])]);
    seq(&[&rdn("2.5.4.10", "Palisade Tests"), &rdn("2.5.4.3", cn)])
}

/// Per-run P-256 key with a self-signed code-signing cert for `cn`.
struct PackageSigner {
    rng: SystemRandom,
    key: EcdsaKeyPair,
    cert: Vec<u8>,
    subject: Vec<u8>,
}

impl PackageSigner {
    fn new(cn: &str) -> Self {
        let rng = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
        let key = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref(), &rng)
            .unwrap();
        let (subject, pub_bytes) = (name(cn), key.public_key().as_ref());
        let spki = seq(&[
            &seq(&[&oid("1.2.840.10045.2.1"), &oid("1.2.840.10045.3.1.7")]),
            &tlv(0x03, &[&[0][..], pub_bytes].concat()),
        ]);
        let ski = Sha256::digest(pub_bytes)[..20].to_vec();
        let ext = |id: &str, crit: bool, val: &[u8]| {
            let c: &[u8] = if crit { &[0x01, 0x01, 0xff] } else { &[] };
            seq(&[&oid(id), c, &tlv(0x04, val)])
        };
        let tbs = seq(&[
            &tlv(0xa0, &int(2)),
            &int(7),
            &alg(ECDSA_SHA256),
            &subject,
            &seq(&[&tlv(0x17, b"200101000000Z"), &tlv(0x18, b"20991231000000Z")]),
            &subject,
            &spki,
            &tlv(
                0xa3,
                &seq(&[
                    &ext("2.5.29.15", true, &tlv(0x03, &[0x07, 0x80])),
                    &ext("2.5.29.37", false, &seq(&[&oid("1.3.6.1.5.5.7.3.3")])),
                    &ext("2.5.29.14", false, &tlv(0x04, &ski)),
                ]),
            ),
        ]);
        let sig = key.sign(&rng, &tbs).unwrap();
        let cert = seq(&[
            &tbs,
            &alg(ECDSA_SHA256),
            &tlv(0x03, &[&[0][..], sig.as_ref()].concat()),
        ]);
        Self {
            rng,
            key,
            cert,
            subject,
        }
    }

    fn p7x(&self, digest: &[u8], guid: [u8; 16]) -> Vec<u8> {
        let (z, da) = (int(0), digest_alg());
        let sip = seq(&[&int(0x0101_0000), &tlv(0x04, &guid), &z, &z, &z, &z, &z]);
        let indirect = seq(&[
            &seq(&[&oid("1.3.6.1.4.1.311.2.1.30"), &sip]),
            &seq(&[&da, &tlv(0x04, digest)]),
        ]);
        let md = Sha256::digest(&indirect[header_len(&indirect)..]);
        let mut attrs = [
            seq(&[
                &oid("1.2.840.113549.1.9.3"),
                &set(&[&oid("1.3.6.1.4.1.311.2.1.4")]),
            ]),
            seq(&[&oid("1.2.840.113549.1.9.4"), &set(&[&tlv(0x04, &md)])]),
        ];
        attrs.sort();
        let mut signed_attrs = set(&attrs.iter().map(Vec::as_slice).collect::<Vec<_>>());
        let sig = self.key.sign(&self.rng, &signed_attrs).unwrap();
        signed_attrs[0] = 0xa0;
        let si = seq(&[
            &int(1),
            &seq(&[&self.subject, &int(7)]),
            &da,
            &signed_attrs,
            &alg(ECDSA_SHA256),
            &tlv(0x04, sig.as_ref()),
        ]);
        let sd = seq(&[
            &int(1),
            &set(&[&da]),
            &seq(&[&oid("1.3.6.1.4.1.311.2.1.4"), &tlv(0xa0, &indirect)]),
            &tlv(0xa0, &self.cert),
            &set(&[&si]),
        ]);
        [
            &b"PKCX"[..],
            &seq(&[&oid("1.2.840.113549.1.7.2"), &tlv(0xa0, &sd)]),
        ]
        .concat()
    }

    fn sign(&self, files: &[File], style: &ZipStyle, bundle: bool) -> Vec<u8> {
        let guid = if bundle {
            SIP_GUID_BUNDLE
        } else {
            SIP_GUID_PACKAGE
        };
        let mut all = files.to_vec();
        all.push(File {
            name: "AppxSignature.p7x".into(),
            data: b"PKCX".to_vec(),
            deflate: false,
        });
        let draft = write_zip_with(&all, style);
        let digest = signed_digest(&Archive::parse(&draft).unwrap(), DigestAlgorithm::Sha256)
            .expect("the unsigned archive has a digest");
        all.last_mut().unwrap().data = self.p7x(&digest, guid);
        write_zip_with(&all, style)
    }
}

fn members_of(data: &[u8]) -> Vec<File> {
    let a = Archive::parse(data).unwrap();
    a.members
        .iter()
        .map(|m| File {
            name: m.name.clone(),
            data: a.read(m).unwrap(),
            deflate: m.method == 8,
        })
        .collect()
}

fn unsigned(builder: &AppxBuilder) -> Vec<File> {
    members_of(&builder.build())
}

#[test]
fn the_test_signer_makes_valid_package_signatures() {
    let (style, files) = (
        ZipStyle::packaging_tool(),
        unsigned(&AppxBuilder::package()),
    );
    let id = parse_package(&PackageSigner::new(SIGNER_CN).sign(&files, &style, false)).unwrap();
    let sig = id.signature.as_ref().unwrap();
    assert_eq!(sig.issue, None, "{:?}", sig.report.signatures);
    assert_eq!(
        (&sig.report.signatures[0].status, sig.status()),
        (&SignatureStatus::Valid, PackageSignatureStatus::Valid)
    );
    assert!(id.signature_valid());

    let id =
        parse_package(&PackageSigner::new("Someone Else").sign(&files, &style, false)).unwrap();
    let sig = id.signature.as_ref().unwrap();
    assert!(matches!(
        sig.status(),
        PackageSignatureStatus::Rejected(PackageSignatureIssue::PublisherMismatch { .. })
    ));
    assert_eq!(sig.report.signatures[0].digest_match, Some(true));
}

#[test]
fn signed_block_map_and_bundle_offset_checks() {
    let (signer, style) = (PackageSigner::new(SIGNER_CN), ZipStyle::packaging_tool());

    // Signed after leaving a file out of the block map -> digest matches, block map rejects.
    let mut skip = AppxBuilder::package();
    skip.blockmap_skip = Some("logo.png".into());
    let id = parse_package(&signer.sign(&unsigned(&skip), &style, false)).unwrap();
    let sig = id.signature.as_ref().unwrap();
    assert_eq!(
        (
            sig.report.signatures[0].digest_match,
            &sig.report.signatures[0].status,
            &sig.issue
        ),
        (
            Some(true),
            &SignatureStatus::DigestMismatch,
            &Some(PackageSignatureIssue::BlockMap(BlockMapError::Unlisted(
                "logo.png".into()
            )))
        )
    );
    assert!(
        !id.signature_valid()
            && matches!(
                sig.status(),
                PackageSignatureStatus::Rejected(PackageSignatureIssue::BlockMap(_))
            )
    );

    // Intact signed bundle verifies; moving first payload Offset by 1 byte before signing is rejected.
    let id = parse_package(&signer.sign(&unsigned(&AppxBuilder::bundle_for(&style)), &style, true))
        .unwrap();
    assert!(
        id.signature_valid(),
        "{:?}",
        id.signature.as_ref().unwrap().issue
    );
    let mut moved = AppxBuilder::bundle_for(&style);
    let manifest = String::from_utf8(moved.bundle_manifest().to_vec()).unwrap();
    let at = manifest.find("Offset=\"").unwrap() + "Offset=\"".len();
    let end = at + manifest[at..].find('"').unwrap();
    let offset: u64 = manifest[at..end].parse().unwrap();
    moved
        .files
        .iter_mut()
        .find(|f| f.name == BUNDLE_MANIFEST)
        .unwrap()
        .data = format!("{}{}{}", &manifest[..at], offset + 1, &manifest[end..]).into_bytes();
    let id = parse_package(&signer.sign(&unsigned(&moved), &style, true)).unwrap();
    let sig = id.signature.as_ref().unwrap();
    assert_eq!(
        (sig.report.signatures[0].digest_match, &sig.issue),
        (
            Some(true),
            &Some(PackageSignatureIssue::BlockMap(BlockMapError::Size(
                "app_x64.msix".into()
            )))
        )
    );
    assert!(!id.signature_valid());
}

#[test]
fn an_unreadable_digest_input_is_named() {
    let (style, files) = (
        ZipStyle::packaging_tool(),
        unsigned(&AppxBuilder::package()),
    );
    let signed = PackageSigner::new(SIGNER_CN).sign(&files, &style, false);
    let full = Archive::parse(&signed).unwrap();

    // `[Content_Types].xml` over MAX_METADATA_SIZE.
    let mut big = files.clone();
    big.iter_mut()
        .find(|f| f.name == "[Content_Types].xml")
        .unwrap()
        .data = vec![b' '; usize::try_from(MAX_METADATA_SIZE).unwrap() + 1];
    big.push(File {
        name: "AppxSignature.p7x".into(),
        data: full
            .read(full.member("AppxSignature.p7x").unwrap())
            .unwrap(),
        deflate: false,
    });
    let data = write_zip_with(&big, &style);
    let too_large = DigestInputError::TooLarge("[Content_Types].xml".into(), MAX_METADATA_SIZE + 1);
    assert_eq!(
        signed_digest_checked(&Archive::parse(&data).unwrap(), DigestAlgorithm::Sha256),
        Err(too_large.clone())
    );
    let id = parse_package(&data).unwrap();
    let sig = id.signature.as_ref().unwrap();
    assert_eq!(
        sig.issue,
        Some(PackageSignatureIssue::DigestInput(too_large))
    );
    assert!(matches!(
        sig.report.signatures[0].status,
        SignatureStatus::Unsupported(Unsupported::ImageDigestUnavailable(_))
            | SignatureStatus::DigestMismatch
    ));
    assert!(!id.signature_valid());

    // Broken deflated CodeIntegrity.cat, missing part -> Ok(None), unsupported hash, Display strings.
    let mut cat = files.clone();
    cat.push(File {
        name: "AppxMetadata/CodeIntegrity.cat".into(),
        data: b"catalog bytes".to_vec(),
        deflate: true,
    });
    let broken = ZipStyle {
        raw_deflate: Some((
            "AppxMetadata/CodeIntegrity.cat".into(),
            vec![0x01, 0xff, 0x00, 0x00, 0xff],
        )),
        ..ZipStyle::packaging_tool()
    };
    assert_eq!(
        signed_digest_checked(
            &Archive::parse(&write_zip_with(&cat, &broken)).unwrap(),
            DigestAlgorithm::Sha256
        ),
        Err(DigestInputError::Unreadable(
            "AppxMetadata/CodeIntegrity.cat".into()
        ))
    );
    let no_ct: Vec<File> = files
        .iter()
        .filter(|f| f.name != "[Content_Types].xml")
        .cloned()
        .collect();
    assert_eq!(
        signed_digest_checked(
            &Archive::parse(&write_zip_with(&no_ct, &style)).unwrap(),
            DigestAlgorithm::Sha256
        ),
        Ok(None)
    );
    assert_eq!(
        signed_digest_checked(&full, DigestAlgorithm::Md2),
        Err(DigestInputError::HashMethod)
    );
    for (err, sub) in [
        (DigestInputError::TooLarge("x".into(), 1), "over the"),
        (DigestInputError::HashMethod, "hash"),
        (DigestInputError::EndRecords, "end"),
        (DigestInputError::Unreadable("p".into()), "cannot"),
    ] {
        assert!(err.to_string().contains(sub), "{err}");
    }
}

#[test]
fn a_tampered_package_is_invalid_not_rejected() {
    let style = ZipStyle::packaging_tool();
    let signed =
        PackageSigner::new(SIGNER_CN).sign(&unsigned(&AppxBuilder::package()), &style, false);
    let mut all = members_of(&signed);
    all.iter_mut()
        .find(|f| f.name == "logo.png")
        .unwrap()
        .data
        .push(1);
    let payload: Vec<File> = all
        .iter()
        .filter(|f| {
            ![
                "AppxBlockMap.xml",
                "[Content_Types].xml",
                "AppxSignature.p7x",
            ]
            .contains(&f.name.as_str())
        })
        .cloned()
        .collect();
    let map = AppxBuilder {
        files: payload,
        blockmap_extra: String::new(),
        blockmap_skip: None,
    }
    .block_map();
    all.iter_mut()
        .find(|f| f.name == "AppxBlockMap.xml")
        .unwrap()
        .data = map.into_bytes();
    let id = parse_package(&write_zip_with(&all, &style)).unwrap();
    let sig = id.signature.as_ref().unwrap();
    assert_eq!(
        (&sig.issue, sig.status(), &sig.report.signatures[0].status),
        (
            &None,
            PackageSignatureStatus::Invalid,
            &SignatureStatus::DigestMismatch
        )
    );
}

#[test]
fn self_signed_zip_bomb_is_rejected_by_expansion_budget() {
    // 160 * 64 KiB = 10 MiB uncompressed from ~68 KiB compressed (~155:1):
    // under the general 16 MiB headroom, but rejected by the self-signed 4 MiB + 16x cap.
    let blocks = 160;
    let (raw_bomb, bomb_sizes) = deflate_zero_blocks(blocks);
    let style = ZipStyle {
        raw_deflate: Some(("assets/bomb.bin".into(), raw_bomb)),
        ..ZipStyle::packaging_tool()
    };
    let mut pkg = AppxBuilder::package();
    pkg.files.push(File {
        name: "assets/bomb.bin".into(),
        data: vec![0_u8; blocks * 65536],
        deflate: true,
    });
    let mut files = unsigned(&pkg);
    // Patch block sizes in AppxBlockMap.xml for assets\bomb.bin to match the real LZ77 stream.
    let bm = files
        .iter_mut()
        .find(|f| f.name == "AppxBlockMap.xml")
        .unwrap();
    let xml = String::from_utf8(bm.data.clone()).unwrap();
    let start = xml.find("Name=\"assets\\bomb.bin\"").unwrap();
    let end = start + xml[start..].find("</File>").unwrap();
    let mut patched = String::new();
    let mut idx = 0;
    for (i, part) in xml[start..end].split("<Block ").enumerate() {
        if i == 0 {
            patched.push_str(part);
            continue;
        }
        let h_at = part.find("Hash=").unwrap();
        let h_end = h_at + part[h_at + 6..].find('"').unwrap() + 7;
        let close = part.find("/>").unwrap();
        patched.push_str(&format!(
            "<Block {} Size=\"{}\"{}",
            &part[h_at..h_end],
            bomb_sizes[idx],
            &part[close..]
        ));
        idx += 1;
    }
    assert_eq!(idx, blocks);
    bm.data = format!("{}{patched}{}", &xml[..start], &xml[end..]).into_bytes();

    let signed = PackageSigner::new(SIGNER_CN).sign(&files, &style, false);
    let id = parse_package(&signed).unwrap();
    let sig = id.signature.as_ref().unwrap();
    assert!(!id.signature_valid());
    assert_eq!(
        sig.issue,
        Some(PackageSignatureIssue::BlockMap(
            BlockMapError::ExpansionLimit
        ))
    );
}
