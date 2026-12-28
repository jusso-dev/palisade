//! App package identity (#53): manifest, publisher ID / PFN, block map,
//! package signature, bundles, and the strict ZIP reader.
#![allow(clippy::unwrap_used, clippy::cast_possible_truncation)]

#[path = "common/appx.rs"]
mod appx;

use appx::*;
use palisade_fileid::authenticode::{
    DigestAlgorithm, SignatureKind, SignatureStatus, TrustConfig, evaluate_trust,
};
use palisade_fileid::package::blockmap::{self, BlockMap, BlockMapError, NS as BLOCK_MAP, Payload};
use palisade_fileid::package::manifest::ns::{APPX_2010, APPX_2013, FOUNDATION};
use palisade_fileid::package::zip::{Archive, ZipError};
use palisade_fileid::package::{
    MAX_METADATA_SIZE, MAX_PACKAGE_SIZE, ManifestError, PackageError, PackageIdentity,
    PackageSignatureIssue, PackageVersion, parse_package, publisher_id, signed_digest,
};

const FIXTURES: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/package");
const KNOWN_IDS: [&str; 2] = ["8wekyb3d8bbwe", "cw5n1h2txyewy"];

fn fixture(name: &str) -> Vec<u8> {
    std::fs::read(format!("{FIXTURES}/{name}")).unwrap()
}
fn descriptors() -> ZipStyle {
    ZipStyle {
        descriptors: true,
        ..ZipStyle::default()
    }
}
fn zip64() -> ZipStyle {
    ZipStyle {
        descriptors: true,
        zip64: true,
        ..ZipStyle::default()
    }
}
fn put(buf: &mut Vec<u8>, parts: &[&[u8]]) {
    for p in parts {
        buf.extend_from_slice(p);
    }
}

fn ca_trust() -> TrustConfig {
    let mut cfg = TrustConfig::new();
    cfg.add_anchor("package test root", &fixture("ca.der"))
        .unwrap();
    cfg
}

fn p7x(data: &[u8]) -> Vec<u8> {
    let a = Archive::parse(data).unwrap();
    a.read(a.member("AppxSignature.p7x").unwrap()).unwrap()
}

fn members(data: &[u8]) -> Vec<File> {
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

fn rebuild(files: &[File], fix_blockmap: bool) -> Vec<u8> {
    let mut files = files.to_vec();
    if fix_blockmap {
        let payload: Vec<File> = files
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
        if let Some(f) = files.iter_mut().find(|f| f.name == "AppxBlockMap.xml") {
            f.data = map.into_bytes();
        }
    }
    write_zip_with(&files, &ZipStyle::packaging_tool())
}

fn tamper(data: &[u8], needle: &[u8]) -> Vec<u8> {
    let at = data
        .windows(needle.len())
        .position(|w| w == needle)
        .unwrap();
    let mut out = data.to_vec();
    out[at] ^= 0x01;
    out
}

fn pkg_with_manifest(xml: impl Into<Vec<u8>>) -> Vec<u8> {
    let mut b = AppxBuilder::package();
    b.files[0].data = xml.into();
    b.build()
}

fn block_map_xml(a: &Archive<'_>) -> String {
    String::from_utf8(a.read(a.member("AppxBlockMap.xml").unwrap()).unwrap()).unwrap()
}

fn block_map_of(a: &Archive<'_>) -> BlockMap {
    blockmap::parse(&a.read(a.member("AppxBlockMap.xml").unwrap()).unwrap()).unwrap()
}

fn payloads_of(id: &PackageIdentity) -> Vec<Payload<'_>> {
    id.members
        .iter()
        .map(|m| Payload {
            file_name: &m.file_name,
            offset: m.offset,
            size: m.size,
        })
        .collect()
}

/// Replaces (or strips, when `sizes` is `None`) each `<Block>` `Size` of `file` in `map_xml`.
fn with_block_sizes(map_xml: &str, file: &str, sizes: Option<&[u64]>) -> String {
    let start = map_xml.find(&format!("Name=\"{file}\"")).unwrap();
    let end = start + map_xml[start..].find("</File>").unwrap();
    let (mut body, mut n) = (String::new(), 0);
    for (i, part) in map_xml[start..end].split("<Block ").enumerate() {
        if i == 0 {
            body.push_str(part);
            continue;
        }
        let h_at = part.find("Hash=").unwrap();
        let h_end = h_at + part[h_at + 6..].find('"').unwrap() + 7;
        let close = part.find("/>").unwrap();
        if let Some(s) = sizes {
            body.push_str(&format!(
                "<Block {} Size=\"{}\"{}",
                &part[h_at..h_end],
                s[n],
                &part[close..]
            ));
        } else {
            body.push_str(&format!("<Block {}{}", &part[h_at..h_end], &part[close..]));
        }
        n += 1;
    }
    if let Some(s) = sizes {
        assert_eq!(n, s.len(), "{file}");
    }
    format!("{}{body}{}", &map_xml[..start], &map_xml[end..])
}

fn der_header(der: &[u8], at: usize) -> (usize, usize) {
    let first = der[at + 1];
    if first < 0x80 {
        return (2, usize::from(first));
    }
    let n = usize::from(first & 0x7f);
    (
        2 + n,
        der[at + 2..at + 2 + n]
            .iter()
            .fold(0, |acc, b| (acc << 8) | usize::from(*b)),
    )
}

fn der_tlv(tag: u8, content: &[u8]) -> Vec<u8> {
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

fn der_edit(der: &[u8], path: &[usize], f: &dyn Fn(&[u8]) -> Vec<u8>) -> Vec<u8> {
    let Some((&first, rest)) = path.split_first() else {
        return f(der);
    };
    let (h, l) = der_header(der, 0);
    let body = &der[h..h + l];
    let (mut out, mut pos, mut idx) = (Vec::new(), 0, 0);
    while pos < body.len() {
        let (ch, cl) = der_header(body, pos);
        let child = &body[pos..pos + ch + cl];
        if idx == first {
            out.extend(der_edit(child, rest, f));
        } else {
            out.extend_from_slice(child);
        }
        pos += ch + cl;
        idx += 1;
    }
    der_tlv(der[0], &out)
}

/// Replaces the last member (signature) of `signed` with `sig` (stored), keeping other bytes intact.
fn replace_signature(signed: &[u8], sig: &[u8]) -> Vec<u8> {
    let a = Archive::parse(signed).unwrap();
    let last = a.members.last().unwrap();
    let mut out = signed[..last.local_offset as usize].to_vec();
    let mut central = Vec::new();
    for m in &a.members[..a.members.len() - 1] {
        central.extend_from_slice(a.central_bytes(m));
    }
    let (offset, name) = ((out.len() as u32).to_le_bytes(), last.name.as_bytes());
    let (crc, sl, nl) = (
        crc32(sig).to_le_bytes(),
        (sig.len() as u32).to_le_bytes(),
        (name.len() as u16).to_le_bytes(),
    );
    put(
        &mut out,
        &[
            &0x0403_4b50_u32.to_le_bytes(),
            &20_u16.to_le_bytes(),
            &[0; 4],
            &[0, 0, 0x21, 0x58],
            &crc,
            &sl,
            &sl,
            &nl,
            &[0; 2],
            name,
            sig,
        ],
    );
    put(
        &mut central,
        &[
            &0x0201_4b50_u32.to_le_bytes(),
            &45_u16.to_le_bytes(),
            &20_u16.to_le_bytes(),
            &[0; 4],
            &[0, 0, 0x21, 0x58],
            &crc,
            &sl,
            &sl,
            &nl,
            &[0; 12],
            &offset,
            name,
        ],
    );
    let cd = out.len() as u64;
    out.extend_from_slice(&central);
    let (rec, n) = (out.len() as u64, (a.members.len() as u64).to_le_bytes());
    put(
        &mut out,
        &[
            &0x0606_4b50_u32.to_le_bytes(),
            &44_u64.to_le_bytes(),
            &45_u16.to_le_bytes(),
            &45_u16.to_le_bytes(),
            &[0; 8],
            &n,
            &n,
            &(central.len() as u64).to_le_bytes(),
            &cd.to_le_bytes(),
            &0x0706_4b50_u32.to_le_bytes(),
            &[0; 4],
            &rec.to_le_bytes(),
            &1_u32.to_le_bytes(),
            &0x0605_4b50_u32.to_le_bytes(),
            &[0; 4],
            &[0xff; 12],
            &[0; 2],
        ],
    );
    out
}

/// Nests `inner`'s signature inside `outer`'s SignerInfo as `szOID_NESTED_SIGNATURE`.
fn nest(outer: &[u8], inner: &[u8]) -> Vec<u8> {
    let (outer_sig, inner_ci) = (p7x(outer), p7x(inner)[4..].to_vec());
    let oid = der_tlv(
        0x06,
        &[0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x04, 0x01],
    );
    let unsigned = der_tlv(
        0xa1,
        &der_tlv(0x30, &[oid, der_tlv(0x31, &inner_ci)].concat()),
    );
    let ci = &outer_sig[4..];
    let children = |der: &[u8]| -> Vec<(usize, usize)> {
        let (h, l) = der_header(der, 0);
        let (mut out, mut pos) = (Vec::new(), h);
        while pos < h + l {
            let (ch, cl) = der_header(der, pos);
            out.push((pos, ch + cl));
            pos += ch + cl;
        }
        out
    };
    let (ea, el) = children(ci)[1];
    let (sa, sl) = children(&ci[ea..ea + el])[0];
    let signer_infos = children(&ci[ea + sa..ea + sa + sl]).len() - 1;
    let new_ci = der_edit(ci, &[1, 0, signer_infos, 0], &|si| {
        let (h, l) = der_header(si, 0);
        der_tlv(si[0], &[&si[h..h + l], &unsigned].concat())
    });
    replace_signature(outer, &[&b"PKCX"[..], &new_ci].concat())
}

#[test]
fn publisher_ids_match_os_and_vectors() {
    let text = std::fs::read_to_string(format!("{FIXTURES}/os_publisher_ids.txt")).unwrap();
    let known: Vec<_> = text
        .lines()
        .filter(|l| !l.is_empty())
        .map(|l| l.split_once('\t').unwrap())
        .collect();
    assert_eq!(known.iter().map(|k| k.1).collect::<Vec<_>>(), KNOWN_IDS);
    for (publisher, id) in known {
        assert_eq!(publisher_id(publisher), id, "{publisher}");
    }

    let vecs = std::fs::read_to_string(format!("{FIXTURES}/publisher_ids.txt")).unwrap();
    let mut n = 0;
    for line in vecs.lines().filter(|l| !l.is_empty()) {
        let (publisher, id) = line.split_once('\t').unwrap();
        assert_eq!(publisher_id(publisher), id, "{publisher:?}");
        assert_eq!(id.len(), 13);
        n += 1;
    }
    assert!(n >= 50, "{n} vectors");
}

#[test]
fn reads_package_identity() {
    let id = parse_package(&fixture("app-signed.msix")).unwrap();
    assert_eq!(
        (
            id.name.as_str(),
            id.publisher_dn.as_str(),
            id.publisher_id.as_str()
        ),
        (
            "Palisade.TestApp",
            PUBLISHER,
            publisher_id(PUBLISHER).as_str()
        )
    );
    assert_eq!(id.pfn, format!("Palisade.TestApp_{}", id.publisher_id));
    assert_eq!(
        id.full_name,
        format!("Palisade.TestApp_1.2.3.4_x64__{}", id.publisher_id)
    );
    assert_eq!(
        (id.version, id.arch.as_str(), id.resource_id.as_str()),
        (PackageVersion(1, 2, 3, 4), "x64", "")
    );
    assert_eq!(
        (
            id.display_name.as_deref(),
            id.publisher_display_name.as_deref()
        ),
        (Some("Palisade Test App"), Some("Palisade Tests"))
    );
    assert!(!id.is_bundle && !id.is_framework && id.runs_full_trust());
    assert_eq!(id.apps.len(), 1);
    let app = &id.apps[0];
    assert_eq!(
        (
            app.id.as_deref(),
            app.executable.as_deref(),
            app.entry_point.as_deref()
        ),
        (
            Some("App"),
            Some("app/tool.exe"),
            Some("Windows.FullTrustApplication")
        )
    );
    let caps: Vec<_> = id
        .capabilities
        .iter()
        .map(|c| (c.name.as_str(), c.is_restricted()))
        .collect();
    assert_eq!(
        caps,
        [
            ("internetClient", false),
            ("runFullTrust", true),
            ("webcam", false)
        ]
    );
    let alias = id
        .extensions
        .iter()
        .find(|e| e.category == "windows.appExecutionAlias")
        .unwrap();
    assert_eq!(
        (alias.aliases.as_slice(), alias.application.as_deref()),
        (&["palisade-tool.exe".to_owned()][..], Some("App"))
    );
    assert!(
        id.extensions
            .iter()
            .any(|e| e.category == "windows.fullTrustProcess"
                && e.executable.as_deref() == Some("app/helper.exe"))
    );
    let fam = id
        .dependencies
        .iter()
        .find(|d| d.kind == "TargetDeviceFamily")
        .unwrap();
    assert_eq!(
        (
            fam.name.as_str(),
            fam.min_version.as_deref(),
            fam.max_version_tested.as_deref()
        ),
        (
            "Windows.Desktop",
            Some("10.0.17763.0"),
            Some("10.0.22621.0")
        )
    );
    assert!(
        id.dependencies
            .iter()
            .any(|d| d.kind == "PackageDependency" && d.name == "Palisade.Framework")
    );
}

#[test]
fn committed_unsigned_packages_are_the_builder_output() {
    assert_eq!(fixture("app.msix"), AppxBuilder::package().build());
    assert_eq!(fixture("bundle.msixbundle"), AppxBuilder::bundle().build());
}

#[test]
fn signed_package_verifies_and_enforces_publisher_on_all_signers() {
    let (outer, other, config) = (
        fixture("app-signed.msix"),
        fixture("other-publisher.msix"),
        ca_trust(),
    );
    let id = parse_package(&outer).unwrap();
    let sig = id.signature.as_ref().unwrap();
    let s = &sig.report.signatures[0];
    assert_eq!(
        (&sig.issue, &s.kind, &s.status, s.digest_match),
        (
            &None,
            &SignatureKind::Package,
            &SignatureStatus::Valid,
            Some(true)
        )
    );
    assert!(id.signature_valid());
    assert!(
        evaluate_trust(&sig.report, &TrustConfig::new(), None)
            .primary
            .is_none()
    );
    assert!(evaluate_trust(&sig.report, &config, None).primary.is_some());

    let unsigned = parse_package(&fixture("app.msix")).unwrap();
    assert!(unsigned.signature.is_none() && unsigned.pfn == id.pfn);

    // Mismatched publisher is invalid.
    let id = parse_package(&other).unwrap();
    let sig = id.signature.as_ref().unwrap();
    assert!(
        matches!(&sig.issue, Some(PackageSignatureIssue::PublisherMismatch { signer, publisher }) if signer.starts_with("CN=Someone Else") && publisher == PUBLISHER)
    );
    assert!(!id.signature_valid() && sig.report.primary.is_none());

    // Swapping identical signature bytes preserves validity.
    assert!(
        parse_package(&replace_signature(&outer, &p7x(&outer)))
            .unwrap()
            .signature_valid()
    );

    // Nested signature by another publisher demotes all signatures.
    let id = parse_package(&nest(&outer, &other)).unwrap();
    let sig = id.signature.as_ref().unwrap();
    assert_eq!(sig.report.signatures.len(), 2);
    assert!(
        matches!(&sig.issue, Some(PackageSignatureIssue::PublisherMismatch { signer, .. }) if signer.starts_with("CN=Someone Else")),
        "{:?}",
        sig.issue
    );
    assert!(!id.signature_valid() && sig.report.signatures.iter().all(|s| !s.status.is_valid()));
    assert!(evaluate_trust(&sig.report, &config, None).primary.is_none());

    // Nested signature by same publisher stays valid.
    let id = parse_package(&nest(&outer, &fixture("app-sha384.msix"))).unwrap();
    let sig = id.signature.as_ref().unwrap();
    assert_eq!(sig.report.signatures.len(), 2);
    assert!(id.signature_valid(), "{:?}", sig.issue);
    assert!(sig.report.signatures.iter().all(|s| s.status.is_valid()));
}

#[test]
fn tampering_and_moved_signatures_never_verify() {
    let data = fixture("app-signed.msix");
    // Stored bit flip, deflated bit flip, modified payload + recomputed block map.
    let id = parse_package(&tamper(&data, b"synthetic tool")).unwrap();
    assert!(
        !id.signature_valid()
            && id.signature.as_ref().unwrap().report.signatures[0].status
                == SignatureStatus::DigestMismatch
    );
    let mut bad = data.clone();
    bad[(Archive::parse(&data)
        .unwrap()
        .member("assets/big.bin")
        .unwrap()
        .data_offset
        + 100) as usize] ^= 0x10;
    assert!(!parse_package(&bad).unwrap().signature_valid());
    let mut files = members(&data);
    files[1].data = b"MZ synthetic tooL, not a real PE".to_vec();
    assert!(
        !parse_package(&rebuild(&files, true))
            .unwrap()
            .signature_valid()
    );

    // Rewritten from own members (different deflate encoding) and moved onto mutated stored file.
    let same = rebuild(&members(&data), false);
    assert_ne!(same, data);
    let id = parse_package(&same).unwrap();
    assert!(
        !id.signature_valid()
            && id.signature.as_ref().unwrap().report.signatures[0].status
                == SignatureStatus::DigestMismatch
    );
    let mut files = members(&data);
    files[3].data.push(9);
    let id = parse_package(&rebuild(&files, true)).unwrap();
    let sig = id.signature.as_ref().unwrap();
    assert!(
        !id.signature_valid()
            && sig.issue.is_none()
            && sig.report.signatures[0].status == SignatureStatus::DigestMismatch
    );

    // PE signature with/without PKCX prefix, and signature not last.
    let pe = std::fs::read(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/authenticode/rsa2048-sha256.p7"
    ))
    .unwrap();
    let with_sig = |sig: Vec<u8>| {
        let mut f = members(&data);
        f.last_mut().unwrap().data = sig;
        rebuild(&f, false)
    };
    let id = parse_package(&with_sig([&b"PKCX"[..], &pe].concat())).unwrap();
    let st = &id.signature.as_ref().unwrap().report.signatures[0].status;
    assert!(matches!(st, SignatureStatus::Malformed(_)), "{st:?}");
    assert_eq!(
        parse_package(&with_sig(pe))
            .unwrap()
            .signature
            .as_ref()
            .unwrap()
            .issue,
        Some(PackageSignatureIssue::BadContainer)
    );
    let mut files = members(&data);
    let sig = files.pop().unwrap();
    files.insert(0, sig);
    assert_eq!(
        parse_package(&write_zip_with(&files, &ZipStyle::packaging_tool()))
            .unwrap()
            .signature
            .as_ref()
            .unwrap()
            .issue,
        Some(PackageSignatureIssue::NotLast)
    );
}

#[test]
fn signed_classic_archives_and_unmapped_part_limits() {
    let classic = fixture("app-classic.msix");
    let a = Archive::parse(&classic).unwrap();
    assert!(!a.zip64);
    let id = parse_package(&classic).unwrap();
    let sig = id.signature.as_ref().unwrap();
    assert_eq!(sig.issue, Some(PackageSignatureIssue::NotZip64));
    assert!(!id.signature_valid() && sig.report.signatures.iter().all(|s| !s.status.is_valid()));
    let (blob, ours) = (
        p7x(&classic),
        signed_digest(&a, DigestAlgorithm::Sha256).unwrap(),
    );
    assert!(blob.windows(ours.len()).any(|w| w == ours.as_slice()));

    let z = fixture("app-signed.msix");
    assert!(parse_package(&z).unwrap().signature_valid());

    // Strip ZIP64 end records from a signed ZIP64 package -> NotZip64.
    let za = Archive::parse(&z).unwrap();
    let (cd, cd_end, n) = (
        za.central_offset as usize,
        za.central_end as usize,
        (za.members.len() as u16).to_le_bytes(),
    );
    let mut stripped = z[..cd_end].to_vec();
    put(
        &mut stripped,
        &[
            &0x0605_4b50_u32.to_le_bytes(),
            &[0; 4],
            &n,
            &n,
            &((cd_end - cd) as u32).to_le_bytes(),
            &(cd as u32).to_le_bytes(),
            &[0; 2],
        ],
    );
    assert_eq!(
        parse_package(&stripped)
            .unwrap()
            .signature
            .as_ref()
            .unwrap()
            .issue,
        Some(PackageSignatureIssue::NotZip64)
    );

    // `[Content_Types].xml` bounded by MAX_METADATA_SIZE.
    let limit = MAX_METADATA_SIZE as usize;
    let mut files = members(&z);
    let at = files
        .iter()
        .position(|f| f.name == "[Content_Types].xml")
        .unwrap();
    for (len, hashed) in [(limit, true), (limit + 1, false)] {
        files[at].data = vec![b' '; len];
        let data = write_zip_with(&files, &ZipStyle::packaging_tool());
        assert_eq!(
            signed_digest(&Archive::parse(&data).unwrap(), DigestAlgorithm::Sha256).is_some(),
            hashed,
            "{len}"
        );
        if !hashed {
            assert!(!parse_package(&data).unwrap().signature_valid());
        }
    }
}

#[test]
fn bundles_and_payload_verification() {
    let signed = fixture("bundle-signed.msixbundle");
    let id = parse_package(&signed).unwrap();
    assert!(id.is_bundle && id.members.len() == 2);
    assert_eq!(
        (id.name.as_str(), id.version, id.pfn.as_str()),
        (
            "Palisade.TestBundle",
            PackageVersion(2, 0, 0, 0),
            format!("Palisade.TestBundle_{}", publisher_id(PUBLISHER)).as_str()
        )
    );
    let m = &id.members[0];
    let sa = Archive::parse(&signed).unwrap();
    let x64 = sa.member("app_x64.msix").unwrap();
    assert_eq!(
        (
            m.kind.as_str(),
            m.arch.as_str(),
            m.file_name.as_str(),
            m.offset,
            m.size
        ),
        (
            "application",
            "x64",
            "app_x64.msix",
            Some(x64.data_offset),
            Some(x64.size)
        )
    );
    assert_eq!(id.members[1].resource_id, "en-us");
    assert!(
        id.signature_valid(),
        "{:?}",
        id.signature.as_ref().map(|s| &s.issue)
    );
    assert_eq!(
        id.signature.as_ref().unwrap().report.signatures[0].kind,
        SignatureKind::Package
    );

    // Flipping a payload byte invalidates the bundle signature.
    let mut flipped = signed.clone();
    flipped[(x64.data_offset + 40) as usize] ^= 1;
    assert!(!parse_package(&flipped).unwrap().signature_valid());

    // Unsigned bundle block map & payload checks.
    let b = AppxBuilder::bundle();
    let data = b.build();
    let a = Archive::parse(&data).unwrap();
    let map = block_map_of(&a);
    let id = parse_package(&data).unwrap();
    assert!(id.is_bundle && map.files.len() == 1);
    let payloads = payloads_of(&id);
    blockmap::verify_bundle(&map, &a, &payloads).unwrap();
    assert!(matches!(
        blockmap::verify(&map, &a),
        Err(BlockMapError::Unlisted(_))
    ));
    for m in &id.members {
        assert_eq!(
            parse_package(&a.read(a.member(&m.file_name).unwrap()).unwrap())
                .unwrap()
                .name,
            "Palisade.TestBundle"
        );
    }

    // Wrong or missing offset/size.
    let mutators: [fn(&mut Payload<'_>); 4] = [
        |p| p.offset = p.offset.map(|o| o + 1),
        |p| p.offset = None,
        |p| p.size = p.size.map(|s| s - 1),
        |p| p.size = None,
    ];
    for mutate in mutators {
        let mut p = payloads.clone();
        mutate(&mut p[0]);
        let r = blockmap::verify_bundle(&map, &a, &p);
        assert!(matches!(r, Err(BlockMapError::Size(_))), "{r:?}");
    }

    // Duplicate, nonexistent, unlisted, compressed, and extra-mapped payloads.
    let mut twice = payloads.clone();
    twice.push(payloads[0]);
    assert!(matches!(
        blockmap::verify_bundle(&map, &a, &twice),
        Err(BlockMapError::Duplicate(_))
    ));
    let mut extra = payloads.clone();
    extra.push(Payload {
        file_name: "missing.msix",
        offset: Some(1),
        size: Some(1),
    });
    assert!(matches!(
        blockmap::verify_bundle(&map, &a, &extra),
        Err(BlockMapError::Unlisted(_))
    ));
    assert!(matches!(
        blockmap::verify_bundle(&map, &a, &payloads[..1]),
        Err(BlockMapError::Unlisted(_))
    ));

    let mut deflated = b.clone();
    deflated.files[0].deflate = true;
    let d = deflated.build();
    let da = Archive::parse(&d).unwrap();
    let dp: Vec<_> = da
        .members
        .iter()
        .take(2)
        .map(|m| Payload {
            file_name: &m.name,
            offset: Some(m.data_offset),
            size: Some(m.size),
        })
        .collect();
    assert!(matches!(
        blockmap::verify_bundle(&block_map_of(&da), &da, &dp),
        Err(BlockMapError::Size(_))
    ));

    let mut listed = b;
    listed.blockmap_extra = format!(
        "<File Name=\"app_x64.msix\" Size=\"{}\" LfhSize=\"42\"><Block Hash=\"{}=\"/></File>",
        payloads[0].size.unwrap(),
        "A".repeat(43)
    );
    let l = listed.build();
    let la = Archive::parse(&l).unwrap();
    assert!(blockmap::verify_bundle(&block_map_of(&la), &la, &payloads).is_err());

    // Bundle offsets follow a 16-byte descriptor layout.
    let narrow = ZipStyle {
        narrow_descriptors: true,
        ..ZipStyle::packaging_tool()
    };
    let narrow_data = AppxBuilder::bundle_for(&narrow).build_with(&narrow);
    let na = Archive::parse(&narrow_data).unwrap();
    let nid = parse_package(&narrow_data).unwrap();
    blockmap::verify_bundle(&block_map_of(&na), &na, &payloads_of(&nid)).unwrap();
}

#[test]
fn block_map_coverage_limits_and_deflate_boundaries() {
    // Unlisted file in block map (unsigned and signed).
    let mut skip = AppxBuilder::package();
    skip.blockmap_skip = Some("logo.png".into());
    let sd = skip.build();
    let sa = Archive::parse(&sd).unwrap();
    assert!(
        matches!(blockmap::verify(&block_map_of(&sa), &sa), Err(BlockMapError::Unlisted(n)) if n == "logo.png")
    );
    let mut files = members(&fixture("app-signed.msix"));
    files
        .iter_mut()
        .find(|f| f.name == "AppxBlockMap.xml")
        .unwrap()
        .data = skip.block_map().into_bytes();
    let id = parse_package(&write_zip_with(&files, &ZipStyle::packaging_tool())).unwrap();
    assert!(
        !id.signature_valid()
            && id.signature.as_ref().unwrap().issue != Some(PackageSignatureIssue::NotZip64)
    );

    // Empty deflated file, empty block map, zero-byte file with no blocks, non-SHA-2 hash.
    let mut empty = AppxBuilder::package();
    empty.files.push(File {
        name: "empty.txt".into(),
        data: Vec::new(),
        deflate: true,
    });
    let ed = empty.build();
    let ea = Archive::parse(&ed).unwrap();
    blockmap::verify(&block_map_of(&ea), &ea).unwrap();

    let hdr = format!(
        "<BlockMap xmlns=\"{BLOCK_MAP}\" HashMethod=\"http://www.w3.org/2001/04/xmlenc#sha256\""
    );
    assert!(matches!(
        blockmap::parse(format!("{hdr}/>").as_bytes()),
        Err(BlockMapError::Malformed(_))
    ));
    blockmap::parse(
        format!("{hdr}><File Name=\"a.txt\" Size=\"0\" LfhSize=\"35\"/></BlockMap>").as_bytes(),
    )
    .unwrap();

    let data = AppxBuilder::package().build();
    let a = Archive::parse(&data).unwrap();
    let mut map = block_map_of(&a);
    blockmap::verify(&map, &a).unwrap();
    map.hash = DigestAlgorithm::Sha1;
    assert_eq!(blockmap::verify(&map, &a), Err(BlockMapError::HashMethod));

    // LfhSize counts local extra fields.
    let lfh = |xml: &str| {
        let rest = &xml[xml.find("Name=\"AppxManifest.xml\"").unwrap()..];
        let v = &rest[rest.find("LfhSize=\"").unwrap() + 9..];
        v[..v.find('"').unwrap()].parse::<u64>().unwrap()
    };
    assert_eq!(
        lfh(&AppxBuilder::package().block_map_for(&[1, 2, 3, 4])),
        lfh(&AppxBuilder::package().block_map()) + 4
    );

    // Block map total size cap.
    let huge = MAX_PACKAGE_SIZE / 2 + 1;
    let blocks = huge.div_ceil(65536);
    let mut xml = format!("{hdr}>");
    let hash = "A".repeat(43) + "=";
    for name in ["AppxManifest.xml", "app\\tool.exe"] {
        xml.push_str(&format!(
            "<File Name=\"{name}\" Size=\"{huge}\" LfhSize=\"30\">"
        ));
        for _ in 0..blocks {
            xml.push_str(&format!("<Block Hash=\"{hash}\"/>"));
        }
        xml.push_str("</File>");
    }
    xml.push_str("</BlockMap>");
    assert!(
        matches!(blockmap::verify(&blockmap::parse(xml.as_bytes()).unwrap(), &a), Err(BlockMapError::Size(s)) if s == "(total)")
    );

    // Packaging-tool DEFLATE layout, block-size sums, overflow, missing sizes, and cut shifts.
    let big = a.member("assets/big.bin").unwrap();
    let raw = a.raw_data(big);
    assert_eq!(&raw[raw.len() - 6..], &[0, 0, 0xff, 0xff, 3, 0]);
    let map_xml = block_map_xml(&a);
    let sizes: Vec<u64> = deflate_blocks(&a.read(big).unwrap())
        .1
        .into_iter()
        .map(|s| s as u64)
        .collect();
    assert_eq!(
        (sizes.len(), sizes.iter().sum::<u64>() + 2),
        (3, big.compressed_size)
    );
    let check = |s: Option<&[u64]>| {
        blockmap::verify(
            &blockmap::parse(with_block_sizes(&map_xml, "assets\\big.bin", s).as_bytes()).unwrap(),
            &a,
        )
    };
    check(Some(&sizes)).unwrap();
    let mut exact = sizes.clone();
    *exact.last_mut().unwrap() += 2;
    check(Some(&exact)).unwrap();
    assert!(check(Some(&[u64::MAX, 1, 1])).is_err());
    assert!(matches!(check(None), Err(BlockMapError::Size(_))));
    for (delta, up) in [(1, true), (1, false), (3, true), (3, false)] {
        let mut off = sizes.clone();
        off[0] = if up { off[0] + delta } else { off[0] - delta };
        assert!(
            matches!(check(Some(&off)), Err(BlockMapError::Size(_))),
            "{delta} {up}"
        );
    }
    for i in 0..2 {
        for shift in [1_u64, 7, sizes[i] - 1] {
            let (mut lo, mut hi) = (sizes.clone(), sizes.clone());
            lo[i] -= shift;
            lo[i + 1] += shift;
            let step = shift.min(hi[i + 1] - 1);
            hi[i] += step;
            hi[i + 1] -= step;
            assert!(
                matches!(check(Some(&lo)), Err(BlockMapError::Size(_))),
                "block {i} -{shift}"
            );
            assert!(
                matches!(check(Some(&hi)), Err(BlockMapError::Size(_))),
                "block {i} +{shift}"
            );
        }
    }

    // Stream without final empty DEFLATE block is corrupt (in both zip::read and fused blockmap::verify).
    let cut = AppxBuilder::package().build_with(&ZipStyle {
        no_final_block: true,
        ..ZipStyle::default()
    });
    let ca = Archive::parse(&cut).unwrap();
    assert!(matches!(
        ca.read(ca.member("assets/big.bin").unwrap()),
        Err(ZipError::Corrupt(_))
    ));
    let raw_no_final = raw[..raw.len() - 2].to_vec();
    let no_final_pkg = AppxBuilder::package().build_with(&ZipStyle {
        raw_deflate: Some(("assets/big.bin".into(), raw_no_final)),
        ..ZipStyle::packaging_tool()
    });
    let nfa = Archive::parse(&no_final_pkg).unwrap();
    let nfa_xml = with_block_sizes(&block_map_xml(&nfa), "assets\\big.bin", Some(&sizes));
    assert!(matches!(
        blockmap::verify(&blockmap::parse(nfa_xml.as_bytes()).unwrap(), &nfa),
        Err(BlockMapError::Size(_))
    ));

    // Package-wide expansion-ratio budget rejects highly compressible zip bombs before inflating.
    // 512 * 64 KiB = 32 MiB uncompressed from ~216 KiB compressed (exceeds 32x + 16 MiB headroom).
    let (raw_bomb, bomb_sizes) = deflate_zero_blocks(512);
    let mut bomb = AppxBuilder::package();
    bomb.files.push(File {
        name: "assets/bomb.bin".into(),
        data: vec![0_u8; 512 * 65536],
        deflate: true,
    });
    let bomb_data = bomb.build_with(&ZipStyle {
        raw_deflate: Some(("assets/bomb.bin".into(), raw_bomb)),
        ..ZipStyle::packaging_tool()
    });
    let bomb_archive = Archive::parse(&bomb_data).unwrap();
    let bomb_xml = with_block_sizes(
        &block_map_xml(&bomb_archive),
        "assets\\bomb.bin",
        Some(&bomb_sizes),
    );
    assert_eq!(
        blockmap::verify(
            &blockmap::parse(bomb_xml.as_bytes()).unwrap(),
            &bomb_archive
        ),
        Err(BlockMapError::ExpansionLimit)
    );

    // Cut mid-DEFLATE-block where data happens to contain `00 00 ff ff`.
    fn stored(data: &[u8]) -> Vec<u8> {
        let len = data.len() as u16;
        let mut v = vec![0];
        put(&mut v, &[&len.to_le_bytes(), &(!len).to_le_bytes(), data]);
        v
    }
    let (head, tail, rest) = (
        vec![b'x'; 65530],
        b"yy\x00\x00\xff\xff".to_vec(),
        vec![b'z'; 34],
    );
    let mut raw_mid = stored(&head);
    raw_mid.extend(stored(&[tail.as_slice(), &rest].concat()));
    raw_mid.extend_from_slice(&[0, 0, 0, 0xff, 0xff, 0x03, 0x00]);
    let cut_at = (5 + head.len() + 5 + tail.len()) as u64;
    assert_eq!(
        &raw_mid[cut_at as usize - 4..cut_at as usize],
        &[0, 0, 0xff, 0xff]
    );
    let mid_sizes = [cut_at, raw_mid.len() as u64 - 2 - cut_at];
    let mut b = AppxBuilder::package();
    b.files
        .iter_mut()
        .find(|f| f.name == "assets/big.bin")
        .unwrap()
        .data = [head, tail, rest].concat();
    let mid_data = b.build_with(&ZipStyle {
        raw_deflate: Some(("assets/big.bin".into(), raw_mid)),
        ..ZipStyle::packaging_tool()
    });
    let ma = Archive::parse(&mid_data).unwrap();
    ma.read(ma.member("assets/big.bin").unwrap()).unwrap();
    let mid_xml = with_block_sizes(&block_map_xml(&ma), "assets\\big.bin", Some(&mid_sizes));
    assert!(matches!(
        blockmap::verify(&blockmap::parse(mid_xml.as_bytes()).unwrap(), &ma),
        Err(BlockMapError::Size(_))
    ));
}

#[test]
fn opc_part_names_and_zip_differentials() {
    let bundle_data = AppxBuilder::bundle().files[0].data.clone();
    for name in [
        "AppxMetadata/appxbundlemanifest.xml",
        "AppxMetadata/%41ppxBundleManifest.xml",
    ] {
        let mut b = AppxBuilder::package();
        b.files.push(File {
            name: name.into(),
            data: bundle_data.clone(),
            deflate: false,
        });
        assert_eq!(
            parse_package(&b.build()).unwrap_err(),
            PackageError::NotPackage,
            "{name}"
        );
    }
    let mut files = members(&fixture("app-signed.msix"));
    files.last_mut().unwrap().name = "appxsignature.p7x".into();
    assert!(
        parse_package(&write_zip_with(&files, &ZipStyle::packaging_tool()))
            .unwrap()
            .signature
            .is_some()
    );

    for name in [
        "../tool.exe",
        "a/%2e%2e/b.exe",
        "%2ftool.exe",
        "a%5cb.exe",
        "a%00b.exe",
        "bad%2",
        "a%2fb.exe",
        "AppxMetadata%2FCodeIntegrity.cat",
        "a%5Cb.exe",
        "app/%+9tool.exe",
    ] {
        let mut b = AppxBuilder::package();
        b.files[1].name = name.into();
        assert!(
            matches!(
                Archive::parse(&b.build()).unwrap_err(),
                ZipError::BadName(_)
            ),
            "{name}"
        );
    }
    for name in ["LOGO.PNG", "app/tool%2Eexe"] {
        let mut dup = AppxBuilder::package();
        dup.files.push(File {
            name: name.into(),
            data: vec![1],
            deflate: false,
        });
        assert!(
            matches!(
                Archive::parse(&dup.build()).unwrap_err(),
                ZipError::DuplicateName(_)
            ),
            "{name}"
        );
    }

    // Archive comment, leading junk, truncation, central/local mismatches, local bit 13.
    let data = AppxBuilder::package().build();
    let mut comment = data.clone();
    let n = comment.len();
    comment[n - 2] = 3;
    comment.extend_from_slice(b"abc");
    assert_eq!(Archive::parse(&comment).unwrap_err(), ZipError::EndRecord);
    assert!(Archive::parse(&[&[0_u8; 16][..], &data].concat()).is_err());
    for cut in [10, data.len() / 2, data.len() - 1] {
        assert!(Archive::parse(&data[..cut]).is_err(), "cut at {cut}");
    }
    let a = Archive::parse(&data).unwrap();
    let mut bad = data.clone();
    bad[a.members[0].central_raw.0 + 20] ^= 1;
    assert!(Archive::parse(&bad).is_err());
    let bit13_at = a.member("app/tool.exe").unwrap().local_offset as usize + 7;
    let mut bit13 = data;
    bit13[bit13_at] |= 0x20;
    assert!(matches!(
        Archive::parse(&bit13),
        Err(ZipError::LocalHeader(_))
    ));

    // Extra-field rules (central and local).
    let (unknown, zip64_block) = (
        vec![0xfe, 0xca, 0, 0],
        [&[1, 0, 8, 0][..], &0_u64.to_le_bytes()].concat(),
    );
    for (style, ok, what) in [
        (zip64(), true, "plain ZIP64"),
        (
            ZipStyle {
                central_extra_tail: unknown.clone(),
                ..zip64()
            },
            false,
            "trailing central block",
        ),
        (
            ZipStyle {
                central_extra_tail: unknown.clone(),
                ..ZipStyle::default()
            },
            false,
            "unneeded central block",
        ),
        (
            ZipStyle {
                central_extra_tail: zip64_block.clone(),
                ..ZipStyle::default()
            },
            false,
            "unneeded central ZIP64",
        ),
        (
            ZipStyle {
                local_extra: zip64_block.clone(),
                ..descriptors()
            },
            false,
            "local ZIP64 with descriptor",
        ),
        (
            ZipStyle {
                local_extra: zip64_block,
                ..ZipStyle::default()
            },
            false,
            "unneeded local ZIP64",
        ),
    ] {
        assert_eq!(
            Archive::parse(&AppxBuilder::package().build_with(&style)).is_ok(),
            ok,
            "{what}"
        );
    }
    let local_unknown = AppxBuilder::package().build_with(&ZipStyle {
        local_extra: unknown,
        ..ZipStyle::default()
    });
    assert!(matches!(
        Archive::parse(&local_unknown),
        Err(ZipError::LocalHeader(_))
    ));
}

#[test]
fn zip64_and_descriptor_layouts() {
    for (name, style, valid) in [
        ("app-desc.msix", descriptors(), false),
        ("app-classic.msix", ZipStyle::default(), false),
        ("app-zip64.msix", zip64(), true),
    ] {
        let unsigned = AppxBuilder::package().build_with(&style);
        assert_eq!(
            Archive::parse(&unsigned).unwrap().zip64,
            style.zip64,
            "{name}"
        );
        assert_eq!(parse_package(&unsigned).unwrap().name, "Palisade.TestApp");
        let id = parse_package(&fixture(name)).unwrap();
        let why = id
            .signature
            .as_ref()
            .map(|s| (s.issue.clone(), s.report.signatures[0].status.clone()));
        assert_eq!(id.signature_valid(), valid, "{name}: {why:?}");
        if !valid {
            assert_eq!(
                id.signature.as_ref().unwrap().issue,
                Some(PackageSignatureIssue::NotZip64),
                "{name}"
            );
        }
        assert_eq!(
            fixture(&name.replace(".msix", "-unsigned.msix")),
            unsigned,
            "{name}"
        );
    }

    // Missing data-descriptor signature and unexpected central extra field.
    let mut bad = AppxBuilder::package().build_with(&descriptors());
    let at = bad
        .windows(4)
        .position(|w| w == 0x0807_4b50_u32.to_le_bytes())
        .unwrap();
    bad[at] = 0;
    assert!(Archive::parse(&bad).is_err());
    let mut extra = AppxBuilder::package().build();
    let first = Archive::parse(&extra).unwrap().members[0].central_raw.0;
    extra[first + 30] = 4;
    assert!(Archive::parse(&extra).is_err());

    // Packaging-tool ZIP64 layout and EOCD disk-number rules.
    let data = AppxBuilder::package().build_with(&ZipStyle::packaging_tool());
    let a = Archive::parse(&data).unwrap();
    assert!(a.zip64 && a.members.iter().all(|m| !m.has_zip64_extra));
    assert_eq!(parse_package(&data).unwrap().name, "Palisade.TestApp");
    blockmap::verify(&block_map_of(&a), &a).unwrap();

    let eocd = data.len() - 22;
    let disks = |d: u16, cd: u16| {
        let mut x = data.clone();
        x[eocd + 4..eocd + 6].copy_from_slice(&d.to_le_bytes());
        x[eocd + 6..eocd + 8].copy_from_slice(&cd.to_le_bytes());
        Archive::parse(&x).map(|_| ())
    };
    assert!(disks(0, 0).is_ok() && disks(0xffff, 0xffff).is_ok());
    for (d, cd) in [(0xffff, 0), (0, 0xffff), (1, 1), (0xfffe, 0xfffe)] {
        assert_eq!(disks(d, cd), Err(ZipError::MultiDisk), "{d:#x} {cd:#x}");
    }
    assert_eq!(
        Archive::parse(&AppxBuilder::package().build_with(&ZipStyle {
            disk_marker: true,
            ..descriptors()
        }))
        .unwrap_err(),
        ZipError::MultiDisk
    );
    let mut z64_disk = data.clone();
    let rec = data.len() - 22 - 20 - 56;
    z64_disk[rec + 16] = 1;
    z64_disk[rec + 20] = 1;
    assert_eq!(Archive::parse(&z64_disk).unwrap_err(), ZipError::MultiDisk);

    // Valid descriptor widths across ZIP64 and classic archives; ZIP64-only extras.
    let narrow_tool = ZipStyle {
        narrow_descriptors: true,
        ..ZipStyle::packaging_tool()
    };
    let wide_desc = ZipStyle {
        wide_descriptors: true,
        ..descriptors()
    };
    for (style, what) in [
        (narrow_tool.clone(), "2.0 4-byte ZIP64"),
        (wide_desc.clone(), "4.5 8-byte classic"),
    ] {
        let x = AppxBuilder::package().build_with(&style);
        let xa = Archive::parse(&x).unwrap_or_else(|e| panic!("{what}: {e}"));
        blockmap::verify(&block_map_of(&xa), &xa).unwrap();
    }
    let zip64_only = ZipStyle {
        zip64: true,
        ..ZipStyle::default()
    };
    assert!(
        Archive::parse(&AppxBuilder::package().build_with(&zip64_only))
            .unwrap()
            .members
            .iter()
            .all(|m| m.has_zip64_extra)
    );

    // Version mismatches, invalid descriptor/ZIP64 combinations, and descriptor mutations.
    for (style, what) in [
        (
            ZipStyle {
                version_mismatch: true,
                ..ZipStyle::packaging_tool()
            },
            "2.0 with 8-byte",
        ),
        (
            ZipStyle {
                version_mismatch: true,
                ..narrow_tool.clone()
            },
            "4.5 with 4-byte ZIP64",
        ),
        (
            ZipStyle {
                version_mismatch: true,
                ..descriptors()
            },
            "4.5 with 4-byte",
        ),
        (
            ZipStyle {
                version_mismatch: true,
                ..wide_desc
            },
            "2.0 with 8-byte classic",
        ),
        (
            ZipStyle {
                narrow_descriptors: true,
                ..zip64()
            },
            "ZIP64 extra with 2.0",
        ),
        (
            ZipStyle {
                version_mismatch: true,
                ..zip64_only
            },
            "ZIP64 extra needs 4.5",
        ),
    ] {
        assert!(
            matches!(
                Archive::parse(&AppxBuilder::package().build_with(&style)),
                Err(ZipError::LocalHeader(_))
            ),
            "{what}"
        );
    }

    let mut x = AppxBuilder::package().build_with(&narrow_tool);
    let d = {
        let xa = Archive::parse(&x).unwrap();
        let m = xa.member("AppxManifest.xml").unwrap();
        (m.data_offset + m.compressed_size) as usize
    };
    x[d + 12..d + 16].copy_from_slice(&[0; 4]);
    assert!(matches!(Archive::parse(&x), Err(ZipError::LocalHeader(_))));

    let flip_at = {
        let m = a.member("app/tool.exe").unwrap();
        (m.data_offset + m.compressed_size) as usize + 8
    };
    let mut flipped = data;
    flipped[flip_at] ^= 1;
    assert!(Archive::parse(&flipped).is_err());
}

#[test]
fn manifests_schemas_and_namespaces() {
    let base = manifest("Palisade.TestApp", PUBLISHER, "1.2.3.4", "x64");
    assert!(matches!(
        parse_package(&pkg_with_manifest(base.replace(
            "<Capabilities>",
            "<Capabilities></Capabilities><Capabilities>"
        )))
        .unwrap_err(),
        PackageError::Manifest(ManifestError::Duplicate("Capabilities"))
    ));
    for xml in [
        base.replace(
            "windows10/restrictedcapabilities",
            "windows10/&#x72;estrictedcapabilities",
        ),
        format!(
            r#"<?xml version="1.0"?><!DOCTYPE p [<!ENTITY x "y">]><Package xmlns="{FOUNDATION}"><Identity Name="A.B.C" Publisher="CN=x" Version="1.0.0.0"/></Package>"#
        ),
        base.replace(
            "<DisplayName>Palisade Test App</DisplayName>",
            &format!("<DisplayName>{}</DisplayName>", "x".repeat(4097)),
        ),
    ] {
        assert!(matches!(
            parse_package(&pkg_with_manifest(xml)),
            Err(PackageError::Manifest(_))
        ));
    }

    for bad in [
        manifest("Palisade.TestApp", PUBLISHER, "1.2.3", "x64"),
        manifest("ab", PUBLISHER, "1.2.3.4", "x64"),
        manifest("Palisade.TestApp", PUBLISHER, "1.2.3.4", "sparc"),
        manifest("Palisade.TestApp", "", "1.2.3.4", "x64"),
        base.replace(
            "<Properties>",
            "<Identity Name=\"Other.App\" Publisher=\"CN=x\" Version=\"1.0.0.0\"/><Properties>",
        ),
    ] {
        assert!(parse_package(&pkg_with_manifest(bad)).is_err());
    }

    // Neither manifest, or both.
    let mut none = AppxBuilder::package();
    none.files.remove(0);
    assert_eq!(
        parse_package(&none.build()).unwrap_err(),
        PackageError::NotPackage
    );
    let mut both = AppxBuilder::bundle();
    both.files.push(AppxBuilder::package().files[0].clone());
    assert_eq!(
        parse_package(&both.build()).unwrap_err(),
        PackageError::NotPackage
    );

    // Foreign-prefixed Name attribute and foreign-namespace Extensions are ignored.
    let spoof = base.replace(
        "<Identity Name=\"Palisade.TestApp\"",
        "<Identity xmlns:z=\"urn:z\" z:Name=\"Evil.App\" Name=\"Palisade.TestApp\"",
    );
    assert_eq!(
        parse_package(&pkg_with_manifest(spoof)).unwrap().name,
        "Palisade.TestApp"
    );
    let foreign_ext = base.replace(
        "</Applications>",
        "</Applications><z:Extensions xmlns:z=\"urn:z\"><uap3:Extension Category=\"windows.appExecutionAlias\" Executable=\"evil.exe\" EntryPoint=\"Windows.FullTrustApplication\"/></z:Extensions>",
    );
    let id = parse_package(&pkg_with_manifest(foreign_ext)).unwrap();
    assert!(
        id.extensions
            .iter()
            .all(|e| e.executable.as_deref() != Some("evil.exe"))
            && id.extensions.len() == 2
    );

    // Root namespaces (2013 refused, 2010 accepted), XML-escaped publisher, and `xs:boolean`.
    for (ns, ok) in [(APPX_2013, false), (APPX_2010, true)] {
        let xml = format!(
            r#"<?xml version="1.0" encoding="utf-8"?><Package xmlns="{ns}"><Identity Name="Palisade.Old" Publisher="{PUBLISHER}" Version="1.0.0.0"/><Properties><DisplayName>Old</DisplayName><PublisherDisplayName>P</PublisherDisplayName><Logo>logo.png</Logo></Properties></Package>"#
        );
        assert_eq!(parse_package(&pkg_with_manifest(xml)).is_ok(), ok, "{ns}");
    }
    let escaped_pub = "CN=A & B \"Q\" <C>, O=Palisade Tests";
    assert_eq!(
        parse_package(&pkg_with_manifest(manifest(
            "Palisade.TestApp",
            escaped_pub,
            "1.2.3.4",
            "x64"
        )))
        .unwrap()
        .publisher_dn,
        escaped_pub
    );
    for (value, want) in [
        ("true", true),
        ("1", true),
        ("false", false),
        ("0", false),
        (" 1 ", true),
        ("TRUE", false),
    ] {
        let xml = base.replace(
            "<DisplayName>",
            &format!("<Framework>{value}</Framework><DisplayName>"),
        );
        assert_eq!(
            parse_package(&pkg_with_manifest(xml)).unwrap().is_framework,
            want,
            "{value:?}"
        );
    }

    // Bundle manifest required fields and schema defaults.
    let bundle_with = |from: &str, to: &str| {
        let mut b = AppxBuilder::bundle();
        let f = b
            .files
            .iter_mut()
            .find(|f| f.name == BUNDLE_MANIFEST)
            .unwrap();
        let text = String::from_utf8(f.data.clone()).unwrap();
        assert!(text.contains(from), "{from}");
        let replaced = text.replacen(from, to, 1);
        f.data = replaced.as_bytes().to_vec();
        (parse_package(&b.build()), replaced)
    };
    for (from, to) in [
        ("FileName=\"app_x64.msix\" ", ""),
        (
            "Version=\"2.0.0.0\" Architecture",
            "Version=\"1.2.3.65536\" Architecture",
        ),
        ("Version=\"2.0.0.0\" Architecture", "Architecture"),
    ] {
        assert!(
            matches!(bundle_with(from, to).0, Err(PackageError::Manifest(_))),
            "{to}"
        );
    }
    let (id, xml) = bundle_with("<Package Type=\"resource\" ", "<Package ");
    assert_eq!(
        id.unwrap()
            .members
            .iter()
            .map(|m| m.kind.as_str())
            .collect::<Vec<_>>(),
        ["application", "resource"]
    );
    assert!(!xml.contains("Type=\"resource\""));
    let id = bundle_with(" Architecture=\"x64\"", "").0.unwrap();
    assert_eq!(
        (id.members[0].arch.as_str(), id.members[0].version),
        ("neutral", Some(PackageVersion(2, 0, 0, 0)))
    );

    // Many distinct namespaces parse linearly.
    let mut doc = String::from("<r xmlns=\"urn:root\">");
    for i in 0..5000 {
        doc.push_str(&format!(
            "<p{i}:a xmlns:p{i}=\"urn:{}{i}\"/>",
            "x".repeat(900)
        ));
    }
    doc.push_str("</r>");
    assert_eq!(
        palisade_fileid::package::xml::parse(doc.as_bytes())
            .unwrap()
            .children
            .len(),
        5000
    );
}

#[test]
#[ignore = "writes files; run by tests/fixtures/package/generate.sh"]
fn write_unsigned_packages() {
    let dir = std::env::var_os("PALISADE_PACKAGE_OUT").expect("set PALISADE_PACKAGE_OUT");
    let dir = std::path::Path::new(&dir);
    for (name, bytes) in [
        ("app.msix", AppxBuilder::package().build()),
        (
            "app-classic-unsigned.msix",
            AppxBuilder::package().build_classic(),
        ),
        ("bundle.msixbundle", AppxBuilder::bundle().build()),
        (
            "app-desc-unsigned.msix",
            AppxBuilder::package().build_with(&descriptors()),
        ),
        (
            "app-zip64-unsigned.msix",
            AppxBuilder::package().build_with(&zip64()),
        ),
    ] {
        std::fs::write(dir.join(name), bytes).unwrap();
    }
}

#[test]
#[ignore = "reads a directory; run by tests/fixtures/package/generate.sh"]
fn check_generated_packages() {
    let dir = std::env::var_os("PALISADE_PACKAGE_CHECK").expect("set PALISADE_PACKAGE_CHECK");
    let dir = std::path::Path::new(&dir);
    let read = |name: &str| std::fs::read(dir.join(name)).unwrap();
    for (name, valid) in [
        ("app-signed.msix", true),
        ("bundle-signed.msixbundle", true),
        ("app-zip64.msix", true),
        ("app-sha384.msix", true),
        ("other-publisher.msix", false),
        ("app-desc.msix", false),
        ("app-classic.msix", false),
    ] {
        let id = parse_package(&read(name)).unwrap();
        assert_eq!(
            id.signature_valid(),
            valid,
            "{name}: {:?}",
            id.signature.as_ref().map(|s| &s.issue)
        );
    }
    for name in ["app-desc.msix", "app-classic.msix"] {
        assert_eq!(
            parse_package(&read(name)).unwrap().signature.unwrap().issue,
            Some(PackageSignatureIssue::NotZip64),
            "{name}"
        );
    }
    assert!(
        matches!(
            parse_package(&read("other-publisher.msix"))
                .unwrap()
                .signature
                .unwrap()
                .issue,
            Some(PackageSignatureIssue::PublisherMismatch { .. })
        ),
        "other-publisher.msix"
    );
    assert_eq!(read("app.msix"), AppxBuilder::package().build());
    assert_eq!(read("bundle.msixbundle"), AppxBuilder::bundle().build());
}

#[test]
#[ignore = "writes files; run by cargo xtask fuzz"]
fn write_package_fuzz_seeds() {
    let dir = std::env::var_os("PALISADE_FUZZ_SEED_DIR").expect("set PALISADE_FUZZ_SEED_DIR");
    let dir = std::path::Path::new(&dir);
    std::fs::create_dir_all(dir).unwrap();
    for name in [
        "app.msix",
        "app-signed.msix",
        "bundle-signed.msixbundle",
        "other-publisher.msix",
    ] {
        std::fs::write(dir.join(format!("seed-{name}")), fixture(name)).unwrap();
    }
    std::fs::write(
        dir.join("seed-manifest.xml"),
        manifest("Palisade.TestApp", PUBLISHER, "1.2.3.4", "x64"),
    )
    .unwrap();
}
