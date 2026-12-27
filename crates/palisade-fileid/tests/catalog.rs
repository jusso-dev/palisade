//! Catalog files (#51): CTL parsing, catalog signatures, the catalog store, and member lookups.
#![allow(
    missing_docs,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::cast_possible_truncation
)]

mod common;

use common::PeBuilder;
use palisade_fileid::authenticode::{
    BadSignature, DigestAlgorithm, SignatureError, SignatureKind, SignatureStatus,
    SignatureWarning, SigningState, TrustConfig, UntrustedReason, hash_pe, verify_pe,
};
use palisade_fileid::catalog::{
    CatalogError, CatalogSource, CatalogStatus, CatalogStore, CatalogStoreBuilder, CatalogWarning,
    CtlError, CtlWarning, DigestKind, FileDigests, LoadError, MAX_ATTRIBUTES, MAX_CATALOG_SIZE,
    MAX_DECODED_BYTES, MAX_MATCHES, MAX_MEMBERS, MAX_NAME_VALUES, MemberTag, NameValue,
    NameValueData, StoreLimits, SubjectAlgorithm, parse_catalog, parse_ctl,
};
use palisade_fileid::hash::{AlgorithmSet, HashAlgorithm, hash_bytes};
use proptest::prelude::*;
use std::{
    fs,
    path::{Path, PathBuf},
};

const FIXTURES: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/catalog");
const FLAT_MEMBER: &[u8] = b"Palisade catalog test: a flat (non-PE) member file.\n";
const CTL: &str = "1.3.6.1.4.1.311.10.1";
const CATALOG_LIST: &str = "1.3.6.1.4.1.311.12.1.1";
const MEMBER_V1: &str = "1.3.6.1.4.1.311.12.1.2";
const MEMBER_V2: &str = "1.3.6.1.4.1.311.12.1.3";
const SPC_INDIRECT_DATA: &str = "1.3.6.1.4.1.311.2.1.4";
const SPC_PE_IMAGE_DATA: &str = "1.3.6.1.4.1.311.2.1.15";
const SPC_CAB_DATA: &str = "1.3.6.1.4.1.311.2.1.25";
const CAT_NAMEVALUE: &str = "1.3.6.1.4.1.311.12.2.1";
const CAT_MEMBERINFO: &str = "1.3.6.1.4.1.311.12.2.2";
const SHA1: &str = "1.3.14.3.2.26";
const SHA256: &str = "2.16.840.1.101.3.4.2.1";
const PE_SIP: &str = "{C689AAB8-8E78-11D0-8C47-00C04FC295EE}";
const FLAT_SIP: &str = "{DE351A42-8E59-11D0-8C47-00C04FC295EE}";
const TEXT_FLAGS: u32 = 0x1001_0001;
const FIXTURE_NAMES: [&str; 4] = ["v1-sha1", "v2-sha256", "org-sha256", "v2-sha1-signed"];
const UNSIGNED_NAMES: [&str; 3] = ["v1-sha1", "v2-sha256", "org-sha256"];
const CTL_PATH: [usize; 5] = [1, 0, 2, 1, 0];
const SIGNER_INFOS: [usize; 3] = [1, 0, 4];

fn fixture(name: &str) -> Vec<u8> {
    fs::read(format!("{FIXTURES}/{name}")).unwrap_or_else(|e| panic!("{name}: {e}"))
}
fn pe_member_image() -> Vec<u8> {
    PeBuilder::default().build()
}
fn digest(data: &[u8], alg: HashAlgorithm) -> Vec<u8> {
    hash_bytes(data, AlgorithmSet::from(alg))
        .get(alg)
        .unwrap()
        .as_bytes()
        .to_vec()
}
fn authenticode(data: &[u8], alg: HashAlgorithm) -> Vec<u8> {
    hash_pe(data, AlgorithmSet::EMPTY)
        .unwrap()
        .get(alg)
        .unwrap()
        .as_bytes()
        .to_vec()
}
fn anchors(name: &str) -> TrustConfig {
    let mut cfg = TrustConfig::new();
    cfg.add_anchor(name, &fixture(name)).unwrap();
    cfg
}

// --- DER building & inspection ---------------------------------------------

fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    let len = content.len();
    if len < 0x80 {
        out.push(len as u8);
    } else {
        let bytes = len.to_be_bytes();
        let skip = bytes.iter().take_while(|b| **b == 0).count();
        out.push(0x80 | (bytes.len() - skip) as u8);
        out.extend_from_slice(&bytes[skip..]);
    }
    out.extend_from_slice(content);
    out
}

fn seq(parts: &[&[u8]]) -> Vec<u8> {
    tlv(0x30, &parts.concat())
}
fn set_unsorted(parts: &[&[u8]]) -> Vec<u8> {
    tlv(0x31, &parts.concat())
}
fn set(parts: &[&[u8]]) -> Vec<u8> {
    let mut s = parts.to_vec();
    s.sort_unstable();
    set_unsorted(&s)
}
fn octets(bytes: &[u8]) -> Vec<u8> {
    tlv(0x04, bytes)
}
fn null() -> Vec<u8> {
    vec![0x05, 0x00]
}
fn bmp(text: &str) -> Vec<u8> {
    tlv(
        0x1e,
        &text
            .encode_utf16()
            .flat_map(u16::to_be_bytes)
            .collect::<Vec<_>>(),
    )
}
fn utf16z(text: &str) -> Vec<u8> {
    text.encode_utf16()
        .flat_map(u16::to_le_bytes)
        .chain([0, 0])
        .collect()
}
fn hex_upper(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02X}")).collect()
}
fn name_value(name: &str, flags: u32, value: &[u8]) -> Vec<u8> {
    seq(&[&bmp(name), &integer(flags), &octets(value)])
}
fn attribute(type_oid: &str, values: &[&[u8]]) -> Vec<u8> {
    seq(&[&oid(type_oid), &set(values)])
}

fn integer(value: u32) -> Vec<u8> {
    let bytes = value.to_be_bytes();
    let skip = bytes.iter().take_while(|b| **b == 0).count().min(3);
    let mut content = bytes[skip..].to_vec();
    if content[0] & 0x80 != 0 {
        content.insert(0, 0);
    }
    tlv(0x02, &content)
}

fn oid(dotted: &str) -> Vec<u8> {
    let arcs: Vec<u64> = dotted.split('.').map(|a| a.parse().unwrap()).collect();
    let mut out = vec![(arcs[0] * 40 + arcs[1]) as u8];
    for &arc in &arcs[2..] {
        let (mut stack, mut v) = (vec![(arc & 0x7f) as u8], arc >> 7);
        while v > 0 {
            stack.push(0x80 | (v & 0x7f) as u8);
            v >>= 7;
        }
        out.extend(stack.iter().rev());
    }
    tlv(0x06, &out)
}

#[derive(Clone)]
struct Member {
    tag: Vec<u8>,
    attributes: Vec<Vec<u8>>,
}

impl Member {
    fn new(pe: bool, alg: &str, digest: &[u8], file: &str) -> Self {
        let data = if pe {
            seq(&[
                &oid(SPC_PE_IMAGE_DATA),
                &seq(&[&[0x03, 0x01, 0x00], &tlv(0xa0, &tlv(0xa2, &tlv(0x80, &[])))]),
            ])
        } else {
            seq(&[&oid(SPC_CAB_DATA), &tlv(0xa2, &tlv(0x80, &[]))])
        };
        let indirect = seq(&[&data, &seq(&[&seq(&[&oid(alg), &null()]), &octets(digest)])]);
        let info = seq(&[&bmp(if pe { PE_SIP } else { FLAT_SIP }), &integer(512)]);
        Self {
            tag: utf16z(&hex_upper(digest)),
            attributes: vec![
                attribute(
                    CAT_NAMEVALUE,
                    &[&name_value("File", TEXT_FLAGS, &utf16z(file))],
                ),
                attribute(
                    CAT_NAMEVALUE,
                    &[&name_value("OSAttr", TEXT_FLAGS, &utf16z("2:10.0"))],
                ),
                attribute(SPC_INDIRECT_DATA, &[&indirect]),
                attribute(CAT_MEMBERINFO, &[&info]),
            ],
        }
    }
    fn v2(mut self, digest: &[u8]) -> Self {
        self.tag = digest.to_vec();
        self
    }
    fn der(&self) -> Vec<u8> {
        seq(&[
            &octets(&self.tag),
            &set(&self
                .attributes
                .iter()
                .map(Vec::as_slice)
                .collect::<Vec<_>>()),
        ])
    }
}

#[derive(Clone)]
struct Ctl {
    prefix: Vec<u8>,
    after_time: Vec<u8>,
    before_time: Vec<u8>,
    usage: Vec<String>,
    subject_alg: String,
    members: Vec<Vec<u8>>,
    extensions: Option<Vec<u8>>,
}

impl Ctl {
    fn new(subject_alg: &str) -> Self {
        Self {
            prefix: Vec::new(),
            after_time: Vec::new(),
            before_time: Vec::new(),
            usage: vec![CATALOG_LIST.to_owned()],
            subject_alg: subject_alg.to_owned(),
            members: Vec::new(),
            extensions: None,
        }
    }
    fn member(mut self, member: &Member) -> Self {
        self.members.push(member.der());
        self
    }
    fn attributes(mut self, pairs: &[(&str, &str)]) -> Self {
        let exts: Vec<Vec<u8>> = pairs
            .iter()
            .map(|(n, v)| {
                seq(&[
                    &oid(CAT_NAMEVALUE),
                    &octets(&name_value(n, TEXT_FLAGS, &utf16z(v))),
                ])
            })
            .collect();
        self.extensions = Some(seq(&exts.iter().map(Vec::as_slice).collect::<Vec<_>>()));
        self
    }
    fn der(&self) -> Vec<u8> {
        let usage: Vec<Vec<u8>> = self.usage.iter().map(|u| oid(u)).collect();
        let (usage_refs, members): (Vec<&[u8]>, Vec<&[u8]>) = (
            usage.iter().map(Vec::as_slice).collect(),
            self.members.iter().map(Vec::as_slice).collect(),
        );
        let mut parts = vec![
            self.prefix.clone(),
            seq(&usage_refs),
            octets(&[0x50; 16]),
            self.before_time.clone(),
            tlv(0x17, b"231114221320Z"),
            self.after_time.clone(),
            seq(&[&oid(&self.subject_alg), &null()]),
        ];
        if !self.members.is_empty() {
            parts.push(seq(&members));
        }
        if let Some(ext) = &self.extensions {
            parts.push(tlv(0xa0, ext));
        }
        seq(&parts.iter().map(Vec::as_slice).collect::<Vec<_>>())
    }
}

fn unsigned_catalog(ctl: &[u8]) -> Vec<u8> {
    let signed = seq(&[
        &integer(1),
        &set(&[]),
        &seq(&[&oid(CTL), &tlv(0xa0, ctl)]),
        &set(&[]),
    ]);
    seq(&[&oid("1.2.840.113549.1.7.2"), &tlv(0xa0, &signed)])
}

fn fixture_ctl(name: &str) -> Vec<u8> {
    let image = pe_member_image();
    let (alg, subject, hash) = match name {
        "v1-sha1" => (SHA1, MEMBER_V1, HashAlgorithm::Sha1),
        "v2-sha256" | "org-sha256" | "v2-sha1-signed" => (SHA256, MEMBER_V2, HashAlgorithm::Sha256),
        other => panic!("no fixture {other}"),
    };
    let (pe_d, flat_d) = (authenticode(&image, hash), digest(FLAT_MEMBER, hash));
    let (mut pe, mut flat) = (
        Member::new(true, alg, &pe_d, "palisade-test.exe"),
        Member::new(false, alg, &flat_d, "palisade-test.txt"),
    );
    if subject == MEMBER_V2 {
        (pe, flat) = (pe.v2(&pe_d), flat.v2(&flat_d));
    }
    let os = if name == "org-sha256" {
        "Organisation"
    } else {
        "_v100_X64"
    };
    Ctl::new(subject)
        .member(&pe)
        .member(&flat)
        .attributes(&[("OS", os), ("HWID1", "palisade\\test")])
        .der()
}

fn header(der: &[u8], at: usize) -> (usize, usize) {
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

fn locate(der: &[u8], path: &[usize]) -> usize {
    let mut at = 0;
    for &child in path {
        let mut pos = at + header(der, at).0;
        for _ in 0..child {
            let (ch, cl) = header(der, pos);
            pos += ch + cl;
        }
        at = pos;
    }
    at
}

fn element<'a>(der: &'a [u8], path: &[usize]) -> &'a [u8] {
    let at = locate(der, path);
    let (h, l) = header(der, at);
    &der[at..at + h + l]
}

fn with_content(der: &[u8], path: &[usize], content: &[u8]) -> Vec<u8> {
    let Some((&first, rest)) = path.split_first() else {
        return tlv(der[0], content);
    };
    let (h, l) = header(der, 0);
    let body = &der[h..h + l];
    let (mut out, mut pos, mut idx) = (Vec::new(), 0, 0);
    while pos < body.len() {
        let (ch, cl) = header(body, pos);
        let child = &body[pos..pos + ch + cl];
        if idx == first {
            out.extend(with_content(child, rest, content));
        } else {
            out.extend_from_slice(child);
        }
        pos += ch + cl;
        idx += 1;
    }
    tlv(der[0], &out)
}

fn nested_catalog(nested: Option<&[u8]>) -> Vec<u8> {
    let (outer, inner_default) = (fixture("v2-sha256.cat"), fixture("v2-sha1-signed.cat"));
    let unsigned = tlv(
        0xa1,
        &seq(&[
            &oid("1.3.6.1.4.1.311.2.4.1"),
            &set(&[nested.unwrap_or(&inner_default)]),
        ]),
    );
    let si_path = [1, 0, 4, 0];
    let si = element(&outer, &si_path);
    let (h, l) = header(si, 0);
    with_content(
        &outer,
        &si_path,
        &[&si[h..h + l], unsigned.as_slice()].concat(),
    )
}

fn with_unsigned_tag(outer: &[u8], tag_value: u32) -> Vec<u8> {
    let unsigned = tlv(
        0xa1,
        &seq(&[&oid("1.3.6.1.4.1.311.99.1"), &set(&[&integer(tag_value)])]),
    );
    let si_path = [1, 0, 4, 0];
    let si = element(outer, &si_path);
    let (h, l) = header(si, 0);
    with_content(
        outer,
        &si_path,
        &[&si[h..h + l], unsigned.as_slice()].concat(),
    )
}

fn simple_member(alg: &str, d: &[u8]) -> Member {
    Member::new(true, alg, d, "a.exe").v2(d)
}
fn ctl_error(ctl: &Ctl) -> CtlError {
    parse_ctl(&ctl.der()).unwrap_err()
}
fn builder(limits: StoreLimits) -> CatalogStoreBuilder {
    CatalogStoreBuilder::new(limits)
}
fn sys_builder() -> CatalogStoreBuilder {
    builder(StoreLimits::default()).trust(CatalogSource::System, anchors("ca.der"))
}

fn system_store() -> CatalogStore {
    let mut b = sys_builder().trust(CatalogSource::Policy, anchors("org-ca.der"));
    for (name, src) in [
        ("v1-sha1.cat", CatalogSource::System),
        ("v2-sha256.cat", CatalogSource::System),
        ("org-sha256.cat", CatalogSource::Policy),
    ] {
        let r = b.add_bytes(src, Some(name.into()), &fixture(name));
        assert_eq!((r.recorded, r.valid), (1, 1), "{name}: {r:?}");
    }
    b.build()
}

fn temp_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "palisade-fileid-catalog-{name}-{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
#[ignore = "writes files; run by tests/fixtures/catalog/generate.sh"]
fn write_unsigned_catalogs() {
    let dir = std::env::var_os("PALISADE_CATALOG_OUT").expect("set PALISADE_CATALOG_OUT");
    for name in UNSIGNED_NAMES {
        fs::write(
            Path::new(&dir).join(format!("{name}.unsigned.cat")),
            unsigned_catalog(&fixture_ctl(name)),
        )
        .unwrap();
    }
}

#[test]
#[ignore = "writes files; run on demand to seed the fuzz corpus"]
fn write_ctl_fuzz_seeds() {
    let dir = std::env::var_os("PALISADE_FUZZ_SEED_DIR").expect("set PALISADE_FUZZ_SEED_DIR");
    let dir = Path::new(&dir);
    fs::create_dir_all(dir).unwrap();
    for name in FIXTURE_NAMES {
        fs::write(
            dir.join(format!("seed-{name}")),
            fixture(&format!("{name}.cat")),
        )
        .unwrap();
        fs::write(
            dir.join(format!("seed-{name}-unsigned")),
            unsigned_catalog(&fixture_ctl(name)),
        )
        .unwrap();
    }
}

// --- Parsing, signatures, and trust ----------------------------------------

#[test]
fn fixtures_v1_v2_signature_values_and_trust() {
    let image = pe_member_image();

    for name in FIXTURE_NAMES {
        let der = fixture(&format!("{name}.cat"));
        assert_eq!(
            element(&der, &CTL_PATH),
            fixture_ctl(name).as_slice(),
            "{name}"
        );
        let si = element(&der, &[1, 0, 4, 0]);
        let (h, l) = header(si, 0);
        let (mut pos, mut last) = (h, h);
        while pos < h + l {
            last = pos;
            let (ch, cl) = header(si, pos);
            pos += ch + cl;
        }
        assert_eq!(si[last], 0x04, "{name}");
        let (ch, cl) = header(si, last);
        let cat = parse_catalog(&der).unwrap();
        let sig = cat.signature().unwrap();
        assert!(
            !sig.signature_value.is_empty() && sig.signature_value == si[last + ch..last + ch + cl],
            "{name}"
        );
        assert_eq!(
            (sig.kind, sig.digest_match, &sig.signed_image_digest),
            (SignatureKind::Catalog, None, &None)
        );
    }

    let v1_bytes = fixture("v1-sha1.cat");
    let v1 = parse_catalog(&v1_bytes).unwrap();
    assert_eq!(
        (
            &v1.ctl.subject_algorithm,
            v1.ctl.this_update,
            v1.ctl.list_identifier.as_deref(),
            v1.ctl.members.len()
        ),
        (
            &SubjectAlgorithm::CatalogListMember,
            1_700_000_000,
            Some(&[0x50; 16][..]),
            2
        )
    );
    assert!(v1.ctl.warnings.is_empty(), "{:?}", v1.ctl.warnings);
    assert_eq!(
        (v1.ctl.os_attr(), v1.ctl.attribute("hwid1")),
        (Some("_v100_X64"), Some("palisade\\test"))
    );
    let (pe, flat) = (&v1.ctl.members[0], &v1.ctl.members[1]);
    let (d, fd) = (pe.digest.as_ref().unwrap(), flat.digest.as_ref().unwrap());
    assert_eq!(
        (d.alg, d.is_pe_image(), d.digest.as_slice()),
        (
            DigestAlgorithm::Sha1,
            true,
            authenticode(&image, HashAlgorithm::Sha1).as_slice()
        )
    );
    assert_eq!(pe.tag, MemberTag::Text(hex_upper(&d.digest)));
    assert!(pe.tag.is_digest(&d.digest));
    assert_eq!(
        (
            pe.file_name(),
            pe.os_attr(),
            pe.subject_guid.as_deref(),
            pe.cert_version
        ),
        (
            Some("palisade-test.exe"),
            Some("2:10.0"),
            Some(PE_SIP),
            Some(512)
        )
    );
    assert_eq!(
        (
            fd.is_pe_image(),
            fd.digest.as_slice(),
            flat.subject_guid.as_deref()
        ),
        (
            false,
            digest(FLAT_MEMBER, HashAlgorithm::Sha1).as_slice(),
            Some(FLAT_SIP)
        )
    );
    let sig = v1.signature().unwrap();
    assert_eq!(
        (
            sig.kind,
            &sig.status,
            sig.signer_digest_alg,
            sig.signer.as_ref().unwrap().signing_time
        ),
        (
            SignatureKind::Catalog,
            &SignatureStatus::Valid,
            Some(DigestAlgorithm::Sha1),
            Some(1_700_000_000)
        )
    );
    assert!(
        sig.warnings.contains(&SignatureWarning::Sha1Digest)
            && sig.os_ci_compatible()
            && v1.signature_valid()
            && v1.warnings.is_empty()
    );
    assert_eq!(
        (
            &v1.signatures.signing_state,
            v1.id.as_bytes(),
            v1.members_with_digest(DigestAlgorithm::Sha1, &fd.digest)
                .count()
        ),
        (
            &SigningState::Valid,
            digest(&v1_bytes, HashAlgorithm::Sha256).as_slice(),
            1
        )
    );

    let v2 = parse_catalog(&fixture("v2-sha256.cat")).unwrap();
    assert_eq!(
        (&v2.ctl.subject_algorithm, v2.ctl.warnings.is_empty()),
        (&SubjectAlgorithm::CatalogListMemberV2, true)
    );
    let m2 = &v2.ctl.members[0];
    let d2 = m2.digest.as_ref().unwrap();
    assert_eq!(
        (d2.alg, d2.digest.as_slice(), &m2.tag),
        (
            DigestAlgorithm::Sha256,
            authenticode(&image, HashAlgorithm::Sha256).as_slice(),
            &MemberTag::Bytes(d2.digest.clone())
        )
    );
    let s2 = v2.signature().unwrap();
    assert_eq!(
        (
            &s2.status,
            s2.signer_digest_alg,
            s2.warnings.contains(&SignatureWarning::Sha1Digest)
        ),
        (
            &SignatureStatus::Valid,
            Some(DigestAlgorithm::Sha256),
            false
        )
    );

    let untrusted = v2.trust(&TrustConfig::new());
    assert_eq!(
        (
            untrusted.primary,
            untrusted.signers[0].untrusted.as_slice(),
            untrusted.identity.is_none()
        ),
        (None, &[UntrustedReason::NoTrustAnchor][..], true)
    );
    let trusted = v2.trust(&anchors("ca.der"));
    assert_eq!(
        (
            trusted.primary,
            trusted
                .identity
                .unwrap()
                .publisher_name
                .unwrap()
                .value
                .as_str()
        ),
        (Some(0), "Palisade Test Catalog Signer")
    );
    let org = parse_catalog(&fixture("org-sha256.cat")).unwrap();
    assert_eq!(
        (
            org.trust(&anchors("ca.der")).primary,
            org.trust(&anchors("org-ca.der")).primary
        ),
        (None, Some(0))
    );
}

#[test]
fn tampered_ctl_fails_the_message_digest() {
    let mut cat = fixture("v2-sha256.cat");
    let ctl_at = locate(&cat, &CTL_PATH);
    let d = authenticode(&pe_member_image(), HashAlgorithm::Sha256);
    let pos = ctl_at
        + cat[ctl_at..]
            .windows(d.len())
            .position(|w| w == d.as_slice())
            .unwrap();
    cat[pos] ^= 1;
    let parsed = parse_catalog(&cat).unwrap();
    assert_eq!(
        parsed.signature().unwrap().status,
        SignatureStatus::BadSignature(BadSignature::MessageDigestMismatch)
    );
    assert!(!parsed.signature_valid() && parsed.signature().unwrap().signer.is_none());
    assert!(matches!(
        parsed.signatures.signing_state,
        SigningState::Invalid(_)
    ));
}

#[test]
fn catalog_envelope_tamper_mixing_and_limits() {
    let mut cat = fixture("v2-sha256.cat");
    let infos = locate(&cat, &SIGNER_INFOS);
    let (h, l) = header(&cat, infos);
    cat[infos + h + l - 1] ^= 0x55;
    assert_eq!(
        parse_catalog(&cat).unwrap().signature().unwrap().status,
        SignatureStatus::BadSignature(BadSignature::SignatureInvalid)
    );

    let mut cat = fixture("v2-sha256.cat");
    let ctl_oid = oid(CTL);
    let first = cat
        .windows(ctl_oid.len())
        .position(|w| w == ctl_oid)
        .unwrap();
    let second = first
        + 1
        + cat[first + 1..]
            .windows(ctl_oid.len())
            .position(|w| w == ctl_oid)
            .unwrap();
    *cat.get_mut(second + ctl_oid.len() - 1).unwrap() = 0x02;
    assert!(matches!(
        parse_catalog(&cat),
        Err(CatalogError::Envelope(SignatureError::ContentTypeMismatch(
            _
        )))
    ));

    let pe_sig = fs::read(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/authenticode/rsa2048-sha256.p7"
    ))
    .unwrap();
    assert!(matches!(
        parse_catalog(&pe_sig),
        Err(CatalogError::Envelope(SignatureError::NotCatalog(_)))
    ));
    let cat_bytes = fixture("v2-sha256.cat");
    let mut entry = [
        ((8 + cat_bytes.len()) as u32).to_le_bytes().as_slice(),
        &0x0200_u16.to_le_bytes(),
        &0x0002_u16.to_le_bytes(),
        cat_bytes.as_slice(),
    ]
    .concat();
    entry.resize(entry.len().next_multiple_of(8), 0);
    let image = PeBuilder {
        certificate: Some(entry),
        ..PeBuilder::default()
    }
    .build();
    assert!(matches!(
        verify_pe(&image, &Default::default()).unwrap().signatures[0].status,
        SignatureStatus::Malformed(SignatureError::NotIndirectData(_))
    ));

    assert!(matches!(
        parse_catalog(&unsigned_catalog(&fixture_ctl("v2-sha256"))),
        Err(CatalogError::Envelope(SignatureError::SignerCount(0)))
    ));
    let orig = fixture("v1-sha1.cat");
    let orig_parsed = parse_catalog(&orig).unwrap();
    let mut with_trail = orig.clone();
    with_trail.extend([0, 0, 0]);
    let parsed = parse_catalog(&with_trail).unwrap();
    assert!(
        parsed.signature_valid()
            && parsed.warnings == [CatalogWarning::TrailingData { len: 3 }]
            && parsed.id == orig_parsed.id
    );
    // Non-zero trailing bytes and excessive zero padding are rejected fail-closed.
    let mut non_zero_tail = orig.clone();
    non_zero_tail.push(1);
    assert!(matches!(
        parse_catalog(&non_zero_tail),
        Err(CatalogError::Envelope(SignatureError::Asn1(_)))
    ));
    let mut over_padded = orig;
    over_padded.extend([0_u8; palisade_fileid::catalog::MAX_TRAILING_ZERO_PADDING + 1]);
    assert!(matches!(
        parse_catalog(&over_padded),
        Err(CatalogError::Envelope(SignatureError::Asn1(_)))
    ));
    let big = vec![0_u8; usize::try_from(MAX_CATALOG_SIZE).unwrap() + 1];
    assert_eq!(
        parse_catalog(&big),
        Err(CatalogError::TooLarge(MAX_CATALOG_SIZE + 1))
    );
}

// --- CTL decoding rules ----------------------------------------------------

#[test]
fn ctl_header_versions_usages_integers_and_framing() {
    let mut ctl = Ctl::new(MEMBER_V2);
    for v in [1, u32::MAX, 0x8000_0000] {
        ctl.prefix = integer(v);
        assert_eq!(ctl_error(&ctl), CtlError::Version(v));
    }
    for bad in [
        integer(0),
        tlv(0x02, &[0x01, 0x00, 0x00, 0x00, 0x00]),
        tlv(0x02, &[0x00, 0x01]),
        vec![0x02, 0x00],
        vec![0x02, 0x01, 0xff],
        vec![0x02, 0x81, 0x01, 0x01],
    ] {
        ctl.prefix = bad;
        assert!(matches!(ctl_error(&ctl), CtlError::Asn1(_)));
    }
    ctl.prefix.clear();

    ctl.usage = vec!["1.3.6.1.4.1.311.10.3.9".to_owned()];
    assert_eq!(ctl_error(&ctl), CtlError::NotCatalogList);
    ctl.usage = vec!["1.2.3".to_owned(); MAX_ATTRIBUTES];
    ctl.usage.push(CATALOG_LIST.to_owned());
    assert_eq!(ctl_error(&ctl), CtlError::TooManyAttributes);

    let empty = parse_ctl(&Ctl::new(MEMBER_V2).der()).unwrap();
    assert!(empty.members.is_empty() && empty.attributes.is_empty());
    let (mut trailing, mut indef) = (Ctl::new(MEMBER_V2).der(), Ctl::new(MEMBER_V2).der());
    trailing.push(0);
    indef[1] = 0x80;
    for bad in [trailing, indef] {
        assert!(matches!(parse_ctl(&bad), Err(CtlError::Asn1(_))));
    }

    let mut m = simple_member(SHA256, &[0x44; 32]);
    m.attributes
        .push(attribute("1.3.6.1.4.1.311.12.2.3", &[&tlv(0x80, &[])]));
    let mut opt = Ctl::new(MEMBER_V2).member(&m);
    opt.before_time = integer(0x0102);
    for (next, want) in [
        (tlv(0x17, b"231115000000Z"), 1_700_006_400),
        (tlv(0x18, b"20231115000000Z"), 1_700_006_400),
    ] {
        opt.after_time = next;
        let parsed = parse_ctl(&opt.der()).unwrap();
        assert_eq!(
            (
                parsed.sequence_number.as_deref(),
                parsed.next_update,
                parsed.members[0].member_info2
            ),
            (Some(&[0x01, 0x02][..]), Some(want), true)
        );
    }

    let mut int_ctl = Ctl::new(MEMBER_V2);
    for minimal in [&[0x00_u8, 0x80][..], &[0x01], &[0xff, 0x7f], &[0x80]] {
        int_ctl.before_time = tlv(0x02, minimal);
        assert_eq!(
            parse_ctl(&int_ctl.der())
                .unwrap()
                .sequence_number
                .as_deref(),
            Some(minimal)
        );
    }
    for redundant in [&[0x00_u8, 0x01][..], &[0x00, 0x00], &[0xff, 0x80]] {
        int_ctl.before_time = tlv(0x02, redundant);
        assert!(
            matches!(ctl_error(&int_ctl), CtlError::Asn1(_)),
            "{redundant:02x?}"
        );
    }
    let d = [0x45; 32];
    let (mut bad_nv, mut bad_ver) = (simple_member(SHA256, &d), simple_member(SHA256, &d));
    bad_nv.attributes.push(attribute(
        CAT_NAMEVALUE,
        &[&seq(&[&bmp("n"), &tlv(0x02, &[0x00, 0x01]), &octets(&[])])],
    ));
    bad_ver.attributes[3] = attribute(
        CAT_MEMBERINFO,
        &[&seq(&[&bmp(PE_SIP), &tlv(0x02, &[0x00, 0x02, 0x00])])],
    );
    for m in [bad_nv, bad_ver] {
        assert!(matches!(
            ctl_error(&Ctl::new(MEMBER_V2).member(&m)),
            CtlError::Asn1(_)
        ));
    }
}

#[test]
fn decoded_size_is_bounded_before_the_signature_is_checked() {
    let empty_pair = seq(&[&bmp(""), &integer(0), &octets(&[])]);
    let dense = seq(&[
        &octets(&[]),
        &set(&[&seq(&[
            &oid(CAT_NAMEVALUE),
            &set(&[empty_pair.as_slice(); MAX_NAME_VALUES]),
        ])]),
    ]);
    let mut big_ctl = Ctl::new(MEMBER_V2);
    big_ctl.members = vec![dense; 2 * MAX_DECODED_BYTES / (MAX_NAME_VALUES * 64)];
    let der = big_ctl.der();
    assert!((der.len() as u64) < MAX_CATALOG_SIZE, "{}", der.len());
    match parse_ctl(&der) {
        Err(CtlError::DecodedTooLarge { offset }) => {
            assert!(offset < der.len() * 3 / 4, "{offset} of {}", der.len())
        }
        other => panic!("{:?}", other.map(|c| c.members.len())),
    }
    let (h, l) = header(&der, 0);
    assert!(matches!(
        parse_catalog(&with_content(
            &fixture("v2-sha256.cat"),
            &CTL_PATH,
            &der[h..h + l]
        )),
        Err(CatalogError::Ctl(CtlError::DecodedTooLarge { .. }))
    ));
    assert!(parse_catalog(&fixture("v2-sha256.cat")).is_ok());
}

#[test]
fn ctl_member_sets_rules_warnings_bounds_and_extensions() {
    let d = [0x46; 32];
    let member = simple_member(SHA256, &d);
    let mut attrs: Vec<&[u8]> = member.attributes.iter().map(Vec::as_slice).collect();
    attrs.sort_unstable();
    let tag = octets(&d);
    let with_attrs = |set_der: &[u8]| {
        let mut c = Ctl::new(MEMBER_V2);
        c.members = vec![seq(&[&tag, set_der])];
        parse_ctl(&c.der())
    };
    assert_eq!(
        with_attrs(&set_unsorted(&attrs)).unwrap().members[0].file_name(),
        Some("a.exe")
    );
    attrs.reverse();
    assert!(matches!(
        with_attrs(&set_unsorted(&attrs)),
        Err(CtlError::Asn1(_))
    ));

    let (a, b) = (
        name_value("A", TEXT_FLAGS, &utf16z("1")),
        name_value("B", TEXT_FLAGS, &utf16z("2")),
    );
    let (low, high) = if a < b { (&a, &b) } else { (&b, &a) };
    let pairs = |vals: &[u8]| {
        let mut m = simple_member(SHA256, &d);
        m.attributes.push(seq(&[&oid(CAT_NAMEVALUE), vals]));
        parse_ctl(&Ctl::new(MEMBER_V2).member(&m).der())
    };
    let parsed = pairs(&set_unsorted(&[low, high])).unwrap();
    assert!(
        parsed.members[0].attribute("A").is_some() && parsed.members[0].attribute("B").is_some()
    );
    assert!(
        matches!(pairs(&set_unsorted(&[high, low])), Err(CtlError::Asn1(_)))
            && pairs(&set_unsorted(&[low, low])).is_ok()
    );

    let base = simple_member(SHA256, &[0x11; 32]);
    let (mut twice, mut two_vals, mut many) = (base.clone(), base.clone(), base);
    twice.attributes.push(twice.attributes[2].clone());
    assert!(matches!(
        ctl_error(&Ctl::new(MEMBER_V2).member(&twice)),
        CtlError::DuplicateAttribute { member: 0, .. }
    ));
    let mut short = simple_member(SHA256, &[0x11; 31]);
    short.tag = utf16z("x");
    assert_eq!(
        ctl_error(&Ctl::new(MEMBER_V2).member(&short)),
        CtlError::DigestLength { member: 0 }
    );
    let ind = element(&two_vals.attributes[2], &[1, 0]).to_vec();
    two_vals.attributes[2] = attribute(SPC_INDIRECT_DATA, &[&ind, &ind]);
    assert!(matches!(
        ctl_error(&Ctl::new(MEMBER_V2).member(&two_vals)),
        CtlError::AttributeValueCount { member: 0, .. }
    ));
    for i in 0..MAX_ATTRIBUTES {
        many.attributes.push(attribute(
            CAT_NAMEVALUE,
            &[&name_value(&format!("n{i}"), 0, &[])],
        ));
    }
    assert_eq!(
        ctl_error(&Ctl::new(MEMBER_V2).member(&many)),
        CtlError::TooManyAttributes
    );

    let d = [0x22; 32];
    let (mut odd_tag, mut raw_tag, mut no_digest, unknown, mut extra) = (
        simple_member(SHA256, &d),
        simple_member(SHA256, &d),
        simple_member(SHA256, &d),
        simple_member("1.2.3.4", &d),
        simple_member(SHA256, &d),
    );
    odd_tag.tag = b"not-a-digest".to_vec();
    raw_tag.tag = vec![0x00, 0xd8, 0x00, 0x00, 0x41];
    no_digest.attributes.remove(2);
    extra
        .attributes
        .push(attribute("1.2.3.5", &[&octets(b"x")]));
    let ctl = parse_ctl(
        &Ctl::new(MEMBER_V2)
            .member(&odd_tag)
            .member(&no_digest)
            .member(&unknown)
            .member(&extra)
            .member(&raw_tag)
            .der(),
    )
    .unwrap();
    assert_eq!(
        (&ctl.members[4].tag, &ctl.members[0].tag),
        (
            &MemberTag::Bytes(vec![0x00, 0xd8, 0x00, 0x00, 0x41]),
            &MemberTag::Bytes(b"not-a-digest".to_vec())
        )
    );
    assert!(
        !ctl.warnings.contains(&CtlWarning::LossyText)
            && ctl.members[0].digest.is_some()
            && ctl.members[1].digest.is_none()
            && ctl.members[2].digest.is_none()
    );
    assert!(
        ctl.warnings
            .contains(&CtlWarning::TagNotDigest { member: 0 })
            && ctl.warnings.contains(&CtlWarning::NoDigest { member: 1 })
    );
    assert!(
        ctl.warnings
            .iter()
            .any(|w| matches!(w, CtlWarning::UnknownDigest { member: 2, .. }))
            && ctl
                .warnings
                .iter()
                .any(|w| matches!(w, CtlWarning::UnknownAttribute(_)))
    );

    let d = [0x33; 32];
    let (mut typed, mut many_nv) = (simple_member(SHA256, &d), simple_member(SHA256, &d));
    typed.attributes.push(attribute(
        CAT_NAMEVALUE,
        &[&name_value("Blob", NameValue::DATA_BASE64, &[1, 2, 3])],
    ));
    for i in 0..MAX_NAME_VALUES {
        many_nv.attributes.push(attribute(
            CAT_NAMEVALUE,
            &[&name_value(&format!("n{i}"), TEXT_FLAGS, &utf16z("v"))],
        ));
    }
    let ctl = parse_ctl(&Ctl::new(MEMBER_V2).member(&typed).member(&many_nv).der()).unwrap();
    let blob = ctl.members[0]
        .name_values
        .iter()
        .find(|v| v.name == "Blob")
        .unwrap();
    assert_eq!(
        (&blob.value, blob.text(), ctl.members[1].name_values.len()),
        (&NameValueData::Bytes(vec![1, 2, 3]), None, MAX_NAME_VALUES)
    );
    assert!(ctl.warnings.contains(&CtlWarning::TooManyNameValues));

    let mut ext_ctl = Ctl::new(MEMBER_V2);
    ext_ctl.extensions = Some(seq(&[&seq(&[
        &oid("1.2.3.6"),
        &[0x01, 0x01, 0xff],
        &octets(&null()),
    ])]));
    assert!(matches!(
        ctl_error(&ext_ctl),
        CtlError::UnhandledCriticalExtension(_)
    ));
    ext_ctl.extensions = Some(seq(&[&seq(&[
        &oid("1.2.3.6"),
        &[0x01, 0x01, 0x00],
        &octets(&null()),
    ])]));
    assert!(matches!(ctl_error(&ext_ctl), CtlError::Asn1(_)));
    let unk_ext = seq(&[&oid("1.2.3.6"), &octets(&null())]);
    ext_ctl.extensions = Some(seq(&[&unk_ext]));
    assert!(
        parse_ctl(&ext_ctl.der())
            .unwrap()
            .warnings
            .iter()
            .any(|w| matches!(w, CtlWarning::UnknownExtension(_)))
    );
    let many_ext = vec![unk_ext; MAX_ATTRIBUTES + 1];
    ext_ctl.extensions = Some(seq(&many_ext.iter().map(Vec::as_slice).collect::<Vec<_>>()));
    assert_eq!(ctl_error(&ext_ctl), CtlError::TooManyAttributes);

    let mut lim_ctl = Ctl::new(MEMBER_V2);
    lim_ctl.members = vec![seq(&[&octets(&utf16z("A"))]); MAX_MEMBERS + 2];
    let parsed = parse_ctl(&lim_ctl.der()).unwrap();
    assert_eq!(
        (parsed.members.len(), parsed.members_truncated),
        (MAX_MEMBERS, true)
    );
    let mut bad_past = simple_member(SHA256, &[0x47; 31]);
    bad_past.tag = utf16z("x");
    lim_ctl.members.push(bad_past.der());
    assert_eq!(
        ctl_error(&lim_ctl),
        CtlError::DigestLength {
            member: MAX_MEMBERS + 2
        }
    );
}

#[test]
fn nested_signatures_der_and_primitive_validation() {
    let cat = parse_catalog(&nested_catalog(None)).unwrap();
    assert!(cat.signature_valid() && cat.warnings == [CatalogWarning::NestedSignaturesIgnored(1)]);
    let inner = fixture("v2-sha1-signed.cat");
    for bad in [
        seq(&[
            &oid("1.2.840.113549.1.7.2"),
            &tlv(0xa0, &[0x30, 0x80, 0x02, 0x01, 0x01, 0x00, 0x00]),
        ]),
        with_content(&inner, &[1, 0, 0], &[]),
        with_content(&inner, &[1, 0, 1, 0, 1], &[0x00]),
        with_content(&inner, &[1, 0, 1, 0, 0], &[0x2b, 0x80]),
        seq(&[
            &oid("1.2.840.113549.1.7.2"),
            &tlv(0xa0, &seq(&[&[0x01, 0x01, 0x01]])),
        ]),
    ] {
        assert!(matches!(
            parse_catalog(&nested_catalog(Some(&bad))),
            Err(CatalogError::Envelope(SignatureError::Asn1(_)))
        ));
    }
    assert!(
        parse_catalog(&nested_catalog(None))
            .unwrap()
            .signature_valid()
    );
}

// --- Store, lookups, limits, and directory loading -------------------------

#[test]
fn digests_are_used_only_in_their_own_slot() {
    let (store, image) = (system_store(), pe_member_image());
    let ah = hash_pe(&image, AlgorithmSet::EMPTY).unwrap();
    let (sha1, sha256) = (
        ah.get(HashAlgorithm::Sha1).cloned(),
        ah.get(HashAlgorithm::Sha256).cloned(),
    );
    assert!(
        store
            .lookup(&FileDigests {
                authenticode_sha256: sha1.clone(),
                authenticode_sha1: sha256.clone(),
                ..Default::default()
            })
            .matches
            .is_empty()
    );
    let sha1_only = store.lookup(&FileDigests {
        authenticode_sha1: sha1,
        ..Default::default()
    });
    assert_eq!(
        (sha1_only.matches.len(), sha1_only.matches[0].matched_by),
        (1, DigestKind::AuthenticodeSha1)
    );
    assert!(
        store
            .lookup(&FileDigests {
                flat_sha256: sha256,
                authenticode_sha256: hash_bytes(FLAT_MEMBER, AlgorithmSet::SHA256)
                    .get(HashAlgorithm::Sha256)
                    .cloned(),
                ..Default::default()
            })
            .matches
            .is_empty()
    );
}

#[test]
fn changed_file_does_not_match() {
    let store = system_store();
    let (mut mod_pe, mut mod_flat) = (pe_member_image(), FLAT_MEMBER.to_vec());
    mod_pe[0x400] ^= 0xff;
    mod_flat.push(b'!');
    assert!(
        store
            .lookup(&FileDigests::of_bytes(&mod_pe))
            .matches
            .is_empty()
            && store
                .lookup(&FileDigests::of_bytes(&mod_flat))
                .matches
                .is_empty()
    );
}

#[test]
fn signers_follow_the_trust_configuration_in_force() {
    let digests = FileDigests::of_bytes(&pe_member_image());
    let mut b = sys_builder();
    b.add_bytes(CatalogSource::System, None, &fixture("org-sha256.cat"));
    let org_store = b.build();
    let org_as_sys = org_store.lookup(&digests);
    assert!(
        org_as_sys.matches.len() == 1
            && !org_as_sys.matches[0].trusted()
            && org_as_sys.matches[0].signer.unwrap().identity.is_none()
    );
    assert_eq!(
        org_as_sys.matches[0].signer.unwrap().trust.untrusted,
        [UntrustedReason::NoTrustAnchor]
    );

    let cat = fixture("v2-sha256.cat");
    let other = with_unsigned_tag(&cat, 1);
    let mut b = builder(StoreLimits::default());
    b.add_bytes(CatalogSource::System, None, &cat);
    let mut b = b.trust(CatalogSource::System, anchors("ca.der"));
    b.add_bytes(CatalogSource::System, None, &other);
    let s = b.build();
    assert_eq!(
        (
            s.records()[0].trusted,
            s.records()[1].trusted,
            s.signers().len()
        ),
        (false, true, 2)
    );
}

#[test]
fn store_lookups_ranking_namespaces_and_digests() {
    let (store, image) = (system_store(), pe_member_image());
    assert_eq!(
        (
            store.records().len(),
            store.indexed_members(),
            store.signers().len()
        ),
        (3, 6, 3)
    );

    let digests = FileDigests::of_bytes(&image);
    let result = store.lookup(&digests);
    assert!(!result.truncated);
    assert_eq!(
        result
            .matches
            .iter()
            .map(|m| (m.catalog, m.matched_by, m.trusted()))
            .collect::<Vec<_>>(),
        [
            (1, DigestKind::AuthenticodeSha256, true),
            (2, DigestKind::AuthenticodeSha256, true),
            (0, DigestKind::AuthenticodeSha1, true)
        ]
    );
    let m0 = &result.matches[0];
    assert_eq!(
        (m0.member, &m0.record.status, m0.record.os_attr.as_deref()),
        (0, &CatalogStatus::Valid, Some("_v100_X64"))
    );
    assert_eq!(
        m0.signer
            .unwrap()
            .identity
            .as_ref()
            .unwrap()
            .publisher_name
            .as_ref()
            .unwrap()
            .value,
        "Palisade Test Catalog Signer"
    );
    assert!(
        result.matches[2].matched_by.is_sha1()
            && result.matches[2].relies_on_sha1()
            && !m0.relies_on_sha1()
    );
    for m in &result.matches {
        assert_eq!(
            m.signer.unwrap().trust.signer_digest_alg,
            m.record.signature_digest_alg
        );
    }

    for order in [
        ["v1-sha1.cat", "v2-sha256.cat"],
        ["v2-sha256.cat", "v1-sha1.cat"],
    ] {
        let mut b = sys_builder();
        for name in order {
            b.add_bytes(CatalogSource::System, Some(name.into()), &fixture(name));
        }
        let s = b.build();
        for rec in s.records() {
            let want = if rec.path.as_deref() == Some(Path::new("v1-sha1.cat")) {
                DigestAlgorithm::Sha1
            } else {
                DigestAlgorithm::Sha256
            };
            assert_eq!(
                (
                    rec.signature_digest_alg,
                    s.signers()[rec.signer.unwrap()].trust.signer_digest_alg
                ),
                (Some(want), Some(want)),
                "{order:?}"
            );
        }
    }

    let mut b = sys_builder();
    for name in ["v2-sha1-signed.cat", "v2-sha256.cat"] {
        b.add_bytes(CatalogSource::System, None, &fixture(name));
    }
    let s2 = b.build();
    let r = s2.lookup(&digests);
    assert_eq!(r.matches.len(), 2);
    let (f, s) = (&r.matches[0], &r.matches[1]);
    assert_eq!(
        (
            f.matched_by,
            s.matched_by,
            f.catalog,
            s.record.signature_digest_alg
        ),
        (
            DigestKind::AuthenticodeSha256,
            DigestKind::AuthenticodeSha256,
            1,
            Some(DigestAlgorithm::Sha1)
        )
    );
    assert!(!f.relies_on_sha1() && s.relies_on_sha1());

    let flat_res = store.lookup(&FileDigests::of_bytes(FLAT_MEMBER));
    assert_eq!(
        flat_res
            .matches
            .iter()
            .map(|m| (m.catalog, m.matched_by))
            .collect::<Vec<_>>(),
        [
            (1, DigestKind::FlatSha256),
            (2, DigestKind::FlatSha256),
            (0, DigestKind::FlatSha1)
        ]
    );
    assert!(flat_res.matches.iter().all(|m| m.member == 1));

    let sys = store.lookup_in(&digests, &[CatalogSource::System]);
    assert!(
        sys.matches.len() == 2
            && sys
                .matches
                .iter()
                .all(|m| m.record.source == CatalogSource::System)
    );
    let pol = store.lookup_in(&digests, &[CatalogSource::Policy]);
    assert!(pol.matches.len() == 1 && pol.matches[0].trusted());

    let cert = [
        16_u32.to_le_bytes().as_slice(),
        &0x0200_u16.to_le_bytes(),
        &0x0002_u16.to_le_bytes(),
        &[0; 8],
    ]
    .concat();
    let ah_nc = hash_pe(
        &PeBuilder {
            certificate: Some(cert),
            overlay: vec![1, 2, 3, 4, 5, 6, 7, 8],
            ..Default::default()
        }
        .build(),
        AlgorithmSet::EMPTY,
    )
    .unwrap();
    assert!(!ah_nc.status.is_conformant());
    assert_eq!(
        FileDigests::from_hashes(Some(&ah_nc), None),
        FileDigests::default()
    );
    assert_eq!(
        FileDigests::from_hashes(
            None,
            Some(&hash_bytes(&[], AlgorithmSet::SHA256 | AlgorithmSet::SHA1))
        ),
        FileDigests::default()
    );
}

#[test]
fn store_limits_fail_closed() {
    let (v1, v2) = (fixture("v1-sha1.cat"), fixture("v2-sha256.cat"));
    for (limits, want_err, want_recs) in [
        (
            StoreLimits {
                max_catalogs: 1,
                ..Default::default()
            },
            LoadError::CatalogLimit,
            Some(1),
        ),
        (
            StoreLimits {
                max_total_bytes: (v1.len() + v2.len() - 1) as u64,
                ..Default::default()
            },
            LoadError::ByteLimit,
            None,
        ),
    ] {
        let mut b = builder(limits);
        b.add_bytes(CatalogSource::System, None, &v1);
        assert_eq!(
            b.add_bytes(CatalogSource::System, None, &v2).errors,
            [want_err]
        );
        if let Some(n) = want_recs {
            assert_eq!(b.build().records().len(), n);
        }
    }
    let mut b = builder(StoreLimits {
        max_catalog_size: (v1.len() - 1) as u64,
        ..Default::default()
    });
    assert!(matches!(
        b.add_bytes(CatalogSource::System, None, &v1).errors[..],
        [LoadError::TooLarge { .. }]
    ));
    let s = b.build();
    assert!(
        matches!(
            s.records()[0].status,
            CatalogStatus::Unreadable(CatalogError::TooLarge(_))
        ) && s.records()[0].id.is_none()
    );

    let mut b = builder(StoreLimits {
        max_members: 3,
        ..Default::default()
    });
    b.add_bytes(CatalogSource::System, None, &v1);
    assert_eq!(
        b.add_bytes(CatalogSource::System, None, &v2).errors,
        [LoadError::MemberLimit]
    );
    let s = b.build();
    assert_eq!(
        (
            s.indexed_members(),
            s.records()[1].index_truncated,
            s.records()[1].indexed_members
        ),
        (3, true, 1)
    );
    assert!(
        s.lookup(&FileDigests::of_bytes(FLAT_MEMBER))
            .matches
            .iter()
            .all(|m| m.catalog == 0)
    );
}

#[test]
fn store_invalid_duplicates_limits_and_max_matches() {
    let v2 = fixture("v2-sha256.cat");

    let mut tampered = v2.clone();
    let infos = locate(&tampered, &SIGNER_INFOS);
    let (h, l) = header(&tampered, infos);
    tampered[infos + h + l - 1] ^= 1;
    let mut b = builder(StoreLimits::default());
    let (r1, r2) = (
        b.add_bytes(CatalogSource::System, None, &tampered),
        b.add_bytes(CatalogSource::System, None, b"not a catalog"),
    );
    assert_eq!((r1.recorded, r1.valid, r2.recorded, r2.valid), (1, 0, 1, 0));
    let store = b.build();
    assert_eq!(
        (store.indexed_members(), store.records()[0].member_count),
        (0, 2)
    );
    assert!(matches!(
        store.records()[0].status,
        CatalogStatus::InvalidSignature(SignatureStatus::BadSignature(
            BadSignature::SignatureInvalid
        ))
    ));
    assert!(matches!(
        store.records()[1].status,
        CatalogStatus::Unreadable(CatalogError::Envelope(_))
    ));
    assert!(
        store
            .lookup(&FileDigests::of_bytes(&pe_member_image()))
            .matches
            .is_empty()
    );

    let mut b = builder(StoreLimits::default());
    assert_eq!(
        (
            b.add_bytes(CatalogSource::System, None, &v2).recorded,
            b.add_bytes(CatalogSource::System, None, &v2).duplicates
        ),
        (1, 1)
    );
    assert_eq!(b.add_bytes(CatalogSource::Policy, None, &v2).recorded, 1);
    assert_eq!(
        (
            b.add_bytes(CatalogSource::Policy, None, b"junk").recorded,
            b.add_bytes(CatalogSource::Policy, None, b"junk").duplicates
        ),
        (1, 1)
    );
    assert_eq!(b.build().records().len(), 3);

    let mut b = builder(StoreLimits::default());
    assert_eq!(b.add_bytes(CatalogSource::System, None, &v2).valid, 1);
    let mut padded = v2.clone();
    padded.extend([0, 0, 0]);
    let dup = b.add_bytes(CatalogSource::System, None, &padded);
    assert_eq!((dup.recorded, dup.duplicates), (0, 1));

    let mut b = builder(StoreLimits::default());
    for i in 0..=MAX_MATCHES {
        let c = with_unsigned_tag(&v2, u32::try_from(i + 1).unwrap());
        assert_eq!(b.add_bytes(CatalogSource::System, None, &c).valid, 1);
    }
    let max_store = b.build();
    let res = max_store.lookup(&FileDigests::of_bytes(&pe_member_image()));
    assert_eq!((res.matches.len(), res.truncated), (MAX_MATCHES, true));
}

#[test]
fn directory_and_file_loading_limits() {
    let (v1, v2) = (fixture("v1-sha1.cat"), fixture("v2-sha256.cat"));

    let lim_root = temp_dir("limits");
    for (n, data) in [("a.cat", &v1), ("b.cat", &v2), ("c.cat", &v1)] {
        fs::write(lim_root.join(n), data).unwrap();
    }
    let mut b = builder(StoreLimits {
        max_catalog_size: (v1.len() - 1) as u64,
        ..Default::default()
    });
    assert_eq!(
        b.add_file(CatalogSource::System, &lim_root.join("a.cat"))
            .errors,
        [LoadError::TooLarge {
            path: Some(lim_root.join("a.cat")),
            size: v1.len() as u64
        }]
    );
    let s = b.build();
    assert_eq!(
        (
            s.records()[0].size,
            &s.records()[0].id,
            &s.records()[0].status
        ),
        (
            v1.len() as u64,
            &None,
            &CatalogStatus::Unreadable(CatalogError::TooLarge(v1.len() as u64))
        )
    );
    let mut b = builder(StoreLimits {
        max_total_bytes: v1.len() as u64,
        ..Default::default()
    });
    let r = b.add_dir(CatalogSource::System, &lim_root);
    assert_eq!((r.recorded, r.errors), (1, vec![LoadError::ByteLimit]));
    assert_eq!(
        b.add_file(CatalogSource::System, &lim_root.join("b.cat"))
            .errors,
        [LoadError::ByteLimit]
    );
    assert_eq!(b.build().records().len(), 1);
    fs::remove_dir_all(&lim_root).unwrap();

    let spent_root = temp_dir("spent");
    fs::write(spent_root.join("a.cat"), &v1).unwrap();
    for i in 0..8 {
        fs::create_dir_all(spent_root.join("d").join(format!("e{i}"))).unwrap();
    }
    for (limits, spent) in [
        (
            StoreLimits {
                max_total_bytes: v1.len() as u64,
                max_dir_entries: 4,
                ..Default::default()
            },
            LoadError::ByteLimit,
        ),
        (
            StoreLimits {
                max_catalogs: 1,
                max_dir_entries: 4,
                ..Default::default()
            },
            LoadError::CatalogLimit,
        ),
    ] {
        let r = builder(limits).add_dir(CatalogSource::System, &spent_root);
        assert_eq!((r.recorded, r.errors), (1, vec![spent]));
    }
    assert_eq!(
        builder(StoreLimits {
            max_total_bytes: 0,
            ..Default::default()
        })
        .add_dir(CatalogSource::System, &spent_root.join("missing"))
        .errors,
        [LoadError::ByteLimit]
    );
    fs::remove_dir_all(&spent_root).unwrap();

    let root = temp_dir("dir");
    let guid = root.join("{F750E6C3-38EE-11D1-85E5-00C04FC295EE}");
    fs::create_dir_all(guid.join("deeper")).unwrap();
    for (p, data) in [
        ("b.cat", v1.as_slice()),
        ("A.CAT", v2.as_slice()),
        ("copy.cat", v2.as_slice()),
        ("notes.txt", &b"not a catalog"[..]),
        ("deeper/bad.cat", &b"garbage"[..]),
    ] {
        fs::write(guid.join(p), data).unwrap();
    }
    let mut b = sys_builder();
    let r = b.add_dir(CatalogSource::System, &root);
    assert_eq!(
        (
            r.recorded,
            r.valid,
            r.duplicates,
            r.skipped,
            r.errors.is_empty()
        ),
        (3, 2, 1, 1, true)
    );
    let store = b.build();
    let names: Vec<_> = store
        .records()
        .iter()
        .map(|r| {
            r.path
                .as_ref()
                .unwrap()
                .file_name()
                .unwrap()
                .to_string_lossy()
                .into_owned()
        })
        .collect();
    assert_eq!(
        (
            names.as_slice(),
            store
                .lookup(&FileDigests::of_bytes(&pe_member_image()))
                .matches
                .len()
        ),
        (
            &["A.CAT".to_owned(), "b.cat".to_owned(), "bad.cat".to_owned()][..],
            2
        )
    );

    let r = builder(StoreLimits {
        max_depth: 1,
        ..Default::default()
    })
    .add_dir(CatalogSource::System, &root);
    assert!(r.recorded == 2 && matches!(r.errors[..], [LoadError::DepthLimit(_)]));
    assert!(
        builder(StoreLimits {
            max_dir_entries: 2,
            ..Default::default()
        })
        .add_dir(CatalogSource::System, &root)
        .errors
        .contains(&LoadError::EntryLimit)
    );
    let mut b = builder(StoreLimits::default());
    assert!(matches!(
        b.add_dir(CatalogSource::System, &root.join("missing"))
            .errors[..],
        [LoadError::Io { .. }]
    ));
    assert!(matches!(
        b.add_file(CatalogSource::System, &guid).errors[..],
        [LoadError::NotAFile(_)]
    ));
    fs::remove_dir_all(&root).unwrap();
}

#[cfg(unix)]
#[test]
fn symbolic_links_are_not_followed() {
    let (root, outside) = (temp_dir("links"), temp_dir("links-outside"));
    fs::write(outside.join("x.cat"), fixture("v2-sha256.cat")).unwrap();
    std::os::unix::fs::symlink(&outside, root.join("linked-dir")).unwrap();
    std::os::unix::fs::symlink(outside.join("x.cat"), root.join("linked.cat")).unwrap();
    assert_eq!(
        builder(StoreLimits::default())
            .add_dir(CatalogSource::System, &root)
            .recorded,
        0
    );
    fs::remove_dir_all(&root).unwrap();
    fs::remove_dir_all(&outside).unwrap();
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    #[test]
    fn random_bytes_never_panic(data in proptest::collection::vec(any::<u8>(), 0..2048)) {
        let _ = parse_ctl(&data);
        let _ = parse_catalog(&data);
    }

    #[test]
    fn mutated_catalogs_never_panic_and_never_verify(
        which in 0..FIXTURE_NAMES.len(),
        flips in proptest::collection::vec((any::<prop::sample::Index>(), 1_u8..=255), 1..4),
        cut in any::<prop::sample::Index>(),
        truncate in any::<bool>(),
    ) {
        let original = fixture(&format!("{}.cat", FIXTURE_NAMES[which]));
        let mut data = original.clone();
        for (at, mask) in &flips { let i = at.index(data.len()); data[i] ^= mask; }
        if truncate { data.truncate(cut.index(data.len())); }
        let mut b = builder(StoreLimits::default());
        prop_assert_eq!(b.add_bytes(CatalogSource::System, None, &data).recorded, 1);
        let store = b.build();
        if let Ok(cat) = parse_catalog(&data) && cat.signature_valid() {
            prop_assert_eq!(&cat.ctl, &parse_catalog(&original).unwrap().ctl);
        }
        let _ = store.lookup(&FileDigests::of_bytes(&pe_member_image()));
    }
}
