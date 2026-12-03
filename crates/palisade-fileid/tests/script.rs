//! Script signature blocks and signed metadata (#52).

#![allow(
    missing_docs,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::cast_possible_truncation
)]

mod common;

use std::path::Path;

use palisade_fileid::authenticode::{
    BadSignature, DigestAlgorithm, SignatureError, SignatureKind, SignatureStatus,
    SignatureWarning, SignedMetadata, SigningState, TrustConfig, UntrustedReason,
};
use palisade_fileid::script::{
    BlockError, DEFAULT_MAX_SCRIPT_SIZE, ScriptAnchorPolicy, ScriptAnchorSource,
    ScriptInvalidReason, ScriptKind, ScriptOptions, ScriptReport, ScriptSigningState,
    ScriptTrustAnchors, ScriptWarning, TextEncoding, TextIssue, evaluate_script_trust,
    verify_script, verify_script_file,
};
use proptest::prelude::*;
use ring::rand::SystemRandom;
use ring::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair};
use sha2::{Digest as _, Sha256};

const FIXTURES: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/script");
const PS_BEGIN: &str = "# SIG # Begin signature block";
const PS_END: &str = "# SIG # End signature block";
const BODY: &str = "Write-Output 'palisade'\r\n";
const SHA256: &str = "2.16.840.1.101.3.4.2.1";
const ECDSA_SHA256: &str = "1.2.840.10045.4.3.2";
const POWERSHELL_SIP: [u8; 16] = [
    0x1f, 0xcc, 0x3b, 0x60, 0x59, 0x4b, 0x08, 0x4e, 0xb7, 0x24, 0xd2, 0xc6, 0x29, 0x7e, 0xf3, 0x51,
];
const VBSCRIPT_SIP: [u8; 16] = [
    0x4e, 0xf0, 0x29, 0x16, 0x99, 0x27, 0xb5, 0x4d, 0x8f, 0xe5, 0xac, 0xe1, 0x0f, 0x17, 0xeb, 0xab,
];

const STYLES: &[(&str, &str, &str)] = &[
    ("ps1 psm1 psd1", PS_BEGIN, PS_END),
    (
        "ps1xml psc1 cdxml",
        "<!-- SIG # Begin signature block -->",
        "<!-- SIG # End signature block -->",
    ),
    (
        "mof",
        "/* SIG # Begin signature block */",
        "/* SIG # End signature block */",
    ),
    (
        "vbs",
        "'' SIG '' Begin signature block",
        "'' SIG '' End signature block",
    ),
    (
        "js",
        "// SIG // Begin signature block",
        "// SIG // End signature block",
    ),
    ("wsf", "<signature>", "</signature>"),
];

fn fixture(name: &str) -> Vec<u8> {
    std::fs::read(format!("{FIXTURES}/{name}")).unwrap_or_else(|e| panic!("{name}: {e}"))
}
fn kind_of(name: &str) -> ScriptKind {
    ScriptKind::from_path(Path::new(name)).unwrap()
}
fn verify(data: &[u8], kind: ScriptKind) -> ScriptReport {
    verify_script(data, kind, &ScriptOptions::default())
}
fn script_files() -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(FIXTURES)
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .filter(|n| ScriptKind::from_path(Path::new(n)).is_some() && n != "generate-os.ps1")
        .collect();
    names.sort();
    names
}
fn fixture_names() -> Vec<String> {
    script_files()
        .into_iter()
        .filter(|n| !n.contains("nonascii") && !n.starts_with("os-"))
        .collect()
}
fn os_fixture_names() -> Vec<String> {
    script_files()
        .into_iter()
        .filter(|n| n.starts_with("os-"))
        .collect()
}
fn is_non_ascii_utf8_script_host(name: &str) -> bool {
    ["js-", "vbs-", "wsf-", "os-js-", "os-vbs-", "os-wsf-"]
        .iter()
        .any(|p| name.starts_with(p))
        && if name.starts_with("os-") {
            name.contains("-unicode-")
        } else {
            name.contains("-utf8bom-")
        }
}

fn assert_report_invariants(report: &ScriptReport) {
    assert!(report.signatures.signatures.len() <= 1);
    let valid = report.signing_state == ScriptSigningState::Valid;
    assert_eq!(valid, report.signatures.primary.is_some());
    if valid {
        assert!(report.text_issue.is_none() && report.block.is_some());
    }
    if let Some(issue) = report.text_issue {
        assert!(!valid && report.sip_digests.is_none());
        if issue != TextIssue::NonAsciiUtf8 {
            assert!(report.normalised_hash.is_none());
        }
    }
    if let Some(block) = report.block {
        assert!(block.offset.saturating_add(block.len) <= report.size);
    }
}

fn markers(ext: &str) -> (&'static str, &'static str) {
    let (_, b, e) = STYLES
        .iter()
        .find(|(exts, _, _)| exts.split(' ').any(|x| x == ext))
        .unwrap();
    (b, e)
}

fn utf16_of(data: &[u8]) -> (Vec<u16>, bool) {
    match data {
        [0xff, 0xfe, rest @ ..] => (
            rest.chunks(2)
                .map(|c| u16::from_le_bytes([c[0], c[1]]))
                .collect(),
            true,
        ),
        [0xfe, 0xff, rest @ ..] => (
            rest.chunks(2)
                .map(|c| u16::from_be_bytes([c[0], c[1]]))
                .collect(),
            true,
        ),
        [0xef, 0xbb, 0xbf, rest @ ..] => (
            std::str::from_utf8(rest).unwrap().encode_utf16().collect(),
            true,
        ),
        _ => (
            std::str::from_utf8(data).unwrap().encode_utf16().collect(),
            false,
        ),
    }
}

/// Independent SIP SHA-256 computation for differential checks.
fn sip_digest(data: &[u8], ext: &str) -> [u8; 32] {
    let (units, bom) = utf16_of(data);
    let text = String::from_utf16(&units).unwrap();
    let (begin, end) = markers(ext);
    let start = text.find(&format!("\r\n{begin}\r\n")).unwrap();
    let stop = text.find(&format!("{end}\r\n")).unwrap() + end.len() + 2;
    let before: Vec<u16> = text[..start].encode_utf16().collect();
    let after: Vec<u16> = text[stop..].encode_utf16().collect();
    let ps = matches!(
        ext,
        "ps1" | "psm1" | "psd1" | "ps1xml" | "psc1" | "cdxml" | "mof"
    );
    let mut h = Sha256::new();
    if ps && bom {
        h.update([0xff, 0xfe]);
    }
    for u in before.iter().chain(&after) {
        h.update(u.to_le_bytes());
    }
    if !ps {
        h.update((before.len() as u32).to_le_bytes());
    }
    h.finalize().into()
}

fn signed_digest(report: &ScriptReport) -> Vec<u8> {
    report
        .signature()
        .and_then(|s| s.signed_image_digest.clone())
        .unwrap()
}
fn find(data: &[u8], needle: &[u8]) -> usize {
    data.windows(needle.len())
        .position(|w| w == needle)
        .unwrap()
}
fn tamper(data: &[u8]) -> Vec<u8> {
    let mut out = data.to_vec();
    out[find(data, b"x")] = b'y';
    out
}
fn tamper_text(data: &[u8]) -> Vec<u8> {
    let mut out = data.to_vec();
    out[find(data, b"palisade")] = b'P';
    out
}

fn block_start(data: &[u8]) -> usize {
    for needle in [
        &b"\r\n# SIG # Begin"[..],
        b"\r\n'' SIG '' Begin",
        b"\r\n// SIG // Begin",
        b"\r\n<!-- SIG # Begin",
        b"\r\n<signature>",
    ] {
        if let Some(at) = data.windows(needle.len()).position(|w| w == needle) {
            return at;
        }
        let wide: Vec<u8> = needle.iter().flat_map(|b| [*b, 0]).collect();
        if let Some(at) = data.windows(wide.len()).position(|w| w == wide) {
            return at;
        }
    }
    panic!("no block");
}

fn encoding_and_eol(data: &[u8]) -> (&'static str, &'static str) {
    let (units, _) = utf16_of(data);
    let encoding = match data {
        [0xff, 0xfe, ..] => "utf16le",
        [0xfe, 0xff, ..] => "utf16be",
        [0xef, 0xbb, 0xbf, ..] => "utf8bom",
        _ => "utf8",
    };
    let text = String::from_utf16(&units).unwrap();
    let begin = [
        "\r\n# SIG #",
        "\r\n<!-- SIG #",
        "\r\n'' SIG ''",
        "\r\n// SIG //",
        "\r\n<signature>",
    ]
    .iter()
    .find_map(|m| text.find(m))
    .unwrap();
    let body = &text[..begin];
    let crlf = body.matches("\r\n").count();
    let cr = body.matches('\r').count() - crlf;
    let lf = body.matches('\n').count() - crlf;
    let eol = match (crlf > 0, lf > 0, cr > 0) {
        (true, false, false) => "crlf",
        (false, true, false) => "lf",
        (false, false, true) => "cr",
        other => panic!("mixed line endings {other:?}"),
    };
    (encoding, eol)
}

// ---------------------------------------------------------------------------
// Committed fixture matrix.

#[test]
fn every_fixture_verifies_and_detects_tampering() {
    let names = fixture_names();
    assert_eq!(names.len(), 45 + 9 + 2, "{names:?}");
    let os_names = os_fixture_names();
    assert_eq!(os_names.len(), 18, "{os_names:?}");

    for name in names.iter().chain(&os_names) {
        let data = fixture(name);
        let report = verify(&data, kind_of(name));
        assert_report_invariants(&report);
        if is_non_ascii_utf8_script_host(name) {
            continue;
        }
        assert_eq!(
            report.signing_state,
            ScriptSigningState::Valid,
            "{name}: {report:#?}"
        );
        let sig = report.signature().unwrap();
        assert_eq!(
            (sig.kind, &sig.status, sig.digest_match),
            (SignatureKind::Script, &SignatureStatus::Valid, Some(true))
        );
        assert_eq!(
            (report.signatures.primary, &report.signatures.signing_state),
            (Some(0), &SigningState::Valid)
        );
        assert!(
            report.text_issue.is_none() && report.warnings.is_empty(),
            "{name}: {:?}",
            report.warnings
        );

        let expected = sip_digest(&data, name.rsplit('.').next().unwrap());
        assert_eq!(signed_digest(&report), expected, "{name}");
        let sha256 = report
            .sip_digests
            .as_ref()
            .and_then(|d| d.get(palisade_fileid::hash::HashAlgorithm::Sha256))
            .unwrap();
        assert_eq!(sha256.as_bytes(), expected, "{name}");

        // One-character tamper is a digest mismatch.
        let bad = verify(&tamper(&data), kind_of(name));
        assert_eq!(
            bad.signing_state,
            ScriptSigningState::DigestMismatch,
            "{name}: {bad:#?}"
        );
        let bsig = bad.signature().unwrap();
        assert_eq!(
            (
                &bsig.status,
                bsig.digest_match,
                bsig.signer.is_none(),
                bad.signatures.primary
            ),
            (&SignatureStatus::DigestMismatch, Some(false), true, None)
        );
    }

    // Fixtures match their names (encoding, EOL, ASCII vs non-ASCII).
    for (list, enc_i, eol_i, is_os) in [(&names, 1, 2, false), (&os_names, 2, 4, true)] {
        for name in list {
            let data = fixture(name);
            let parts: Vec<&str> = name.rsplit_once('.').unwrap().0.split('-').collect();
            let (encoding, eol) = encoding_and_eol(&data);
            assert_eq!((encoding, eol), (parts[enc_i], parts[eol_i]), "{name}");
            let ascii = utf16_of(&data).0.iter().all(|u| *u < 0x80);
            assert_eq!(
                ascii,
                if is_os {
                    parts[3] == "ascii"
                } else {
                    encoding == "utf8"
                },
                "{name}"
            );
        }
    }

    for (name, encoding) in [
        ("ps1-utf8-crlf.ps1", TextEncoding::NoBom),
        ("ps1-utf8bom-lf.ps1", TextEncoding::Utf8Bom),
        ("ps1-utf16le-cr.ps1", TextEncoding::Utf16Le),
        ("vbs-utf16be-crlf.vbs", TextEncoding::Utf16Be),
        ("wsf-utf16be-lf.wsf", TextEncoding::Utf16Be),
    ] {
        assert_eq!(
            verify(&fixture(name), kind_of(name)).encoding,
            Some(encoding),
            "{name}"
        );
    }

    let js = verify(&fixture("js-utf8-crlf.js"), ScriptKind::JScript);
    let sig = js.signature().unwrap();
    assert_eq!(
        (
            sig.digest_alg,
            sig.signer_digest_alg,
            sig.os_ci_compatible()
        ),
        (
            Some(DigestAlgorithm::Sha256),
            Some(DigestAlgorithm::Sha256),
            false
        )
    );
}

#[test]
fn digests_normalised_hashes_and_block_layout() {
    // Converting LF -> CRLF breaks SIP digest, keeps normalised hash.
    let data = fixture("ps1-utf8-lf.ps1");
    let begin = find(&data, b"\r\n# SIG # Begin");
    let mut converted = Vec::new();
    for &b in &data[..begin] {
        if b == b'\n' {
            converted.push(b'\r');
        }
        converted.push(b);
    }
    converted.extend_from_slice(&data[begin..]);
    let report = verify(&converted, ScriptKind::PowerShell);
    assert_eq!(report.signing_state, ScriptSigningState::DigestMismatch);
    assert_eq!(
        report.normalised_hash,
        verify(&data, ScriptKind::PowerShell).normalised_hash
    );

    // Distinct EOLs give distinct SIP digests.
    for stem in ["ps1-utf8bom", "vbs-utf16le", "wsf-utf8"] {
        let ext = stem.split('-').next().unwrap();
        let d: Vec<_> = ["crlf", "lf", "cr"]
            .iter()
            .map(|eol| {
                let n = format!("{stem}-{eol}.{ext}");
                verify(&fixture(&n), kind_of(&n)).sip_digests
            })
            .collect();
        assert!(d[0] != d[1] && d[1] != d[2] && d[0] != d[2], "{stem}");
    }

    // Normalised hash ignores encoding, EOL, and signature block.
    for ext in ["ps1", "vbs", "js", "wsf", "ps1xml"] {
        let hashes: Vec<_> = ["utf8bom", "utf16le"]
            .iter()
            .flat_map(|enc| {
                ["crlf", "lf", "cr"]
                    .iter()
                    .map(move |eol| format!("{ext}-{enc}-{eol}.{ext}"))
            })
            .map(|n| verify(&fixture(&n), kind_of(&n)).normalised_hash)
            .collect();
        assert!(
            hashes[0].is_some() && hashes.iter().all(|h| *h == hashes[0]),
            "{ext}: {hashes:?}"
        );
    }
    let expected: [u8; 32] = Sha256::digest("# palisade fixture caf\u{e9} \u{20ac} \u{1f600}\nWrite-Output \"palisade fixture caf\u{e9} \u{20ac} \u{1f600}\"\n").into();
    assert_eq!(
        verify(&fixture("ps1-utf16le-crlf.ps1"), ScriptKind::PowerShell)
            .normalised_hash
            .unwrap()
            .as_bytes(),
        expected
    );

    // Stripping block preserves PowerShell SIP digest, normalised hash, and flat_sha256.
    for name in ["ps1-utf8bom-crlf.ps1", "ps1-utf16le-lf.ps1"] {
        let data = fixture(name);
        let signed = verify(&data, ScriptKind::PowerShell);
        let unsigned = verify(&data[..block_start(&data)], ScriptKind::PowerShell);
        assert_eq!(unsigned.signing_state, ScriptSigningState::Unsigned);
        assert_eq!(
            (
                &unsigned.sip_digests,
                &unsigned.normalised_hash,
                unsigned.catalog_digests().flat_sha256
            ),
            (
                &signed.sip_digests,
                &signed.normalised_hash,
                signed.catalog_digests().flat_sha256
            ),
            "{name}"
        );
    }

    // Block location reporting.
    let vbs = fixture("vbs-utf16le-crlf.vbs");
    let blk = verify(&vbs, ScriptKind::VbScript).block.unwrap();
    assert_eq!(
        (blk.offset as usize, (blk.offset + blk.len) as usize),
        (block_start(&vbs), vbs.len())
    );

    // WSF block placement & cross-format mismatch.
    let wsf = fixture("wsf-utf8-crlf.wsf");
    let text = std::str::from_utf8(&wsf).unwrap();
    let start = text.find("\r\n<signature>").unwrap();
    let stop = text.find("</signature>\r\n").unwrap() + "</signature>\r\n".len();
    assert_eq!(&text[stop..], "</job>\r\n");
    let rest = format!("{}{}", &text[..start], &text[stop..]);
    let fl = rest.find("\r\n").unwrap();
    let moved_early = format!("{}{}{}", &rest[..fl], &text[start..stop], &rest[fl..]);
    assert_eq!(
        verify(moved_early.as_bytes(), ScriptKind::WindowsScriptFile).signing_state,
        ScriptSigningState::DigestMismatch
    );

    let after_job = format!("{}</job>{}", &text[..start], &text[start..stop]);
    let r = verify(after_job.as_bytes(), ScriptKind::WindowsScriptFile);
    assert_eq!(
        r.signing_state,
        ScriptSigningState::Invalid(ScriptInvalidReason::Block(BlockError::OutsideJob)),
        "{r:#?}"
    );
    assert!(r.signatures.signatures.is_empty());
    assert_eq!(
        verify(&wsf[..stop], ScriptKind::WindowsScriptFile).signing_state,
        ScriptSigningState::Invalid(ScriptInvalidReason::Block(BlockError::OutsideJob))
    );
    assert_eq!(
        verify(&wsf, ScriptKind::WindowsScriptFile).signing_state,
        ScriptSigningState::Valid
    );

    let vbs8 = fixture("vbs-utf8-crlf.vbs");
    assert_eq!(
        verify(&vbs8, ScriptKind::JScript).signing_state,
        ScriptSigningState::Unsigned
    );
    let swapped = std::str::from_utf8(&vbs8)
        .unwrap()
        .replace("'' SIG '' ", "// SIG // ");
    assert_eq!(
        verify(swapped.as_bytes(), ScriptKind::JScript).signing_state,
        ScriptSigningState::Invalid(ScriptInvalidReason::Signature(SignatureStatus::Malformed(
            SignatureError::SipMismatch
        )))
    );
}

#[test]
fn non_ascii_encoding_rules() {
    for name in ["ps1-nobom-nonascii.ps1", "vbs-nobom-nonascii.vbs"] {
        let r = verify(&fixture(name), kind_of(name));
        assert_eq!(
            r.signing_state,
            ScriptSigningState::Invalid(ScriptInvalidReason::Text(TextIssue::NonAsciiWithoutBom)),
            "{name}"
        );
        assert_eq!(r.text_issue, Some(TextIssue::NonAsciiWithoutBom));
        assert!(
            r.signatures.signatures.is_empty()
                && r.sip_digests.is_none()
                && r.normalised_hash.is_none()
        );
    }

    let names: Vec<String> = fixture_names()
        .into_iter()
        .chain(os_fixture_names())
        .filter(|n| is_non_ascii_utf8_script_host(n))
        .collect();
    assert_eq!(names.len(), 18, "{names:?}");
    for name in &names {
        for data in [fixture(name), tamper(&fixture(name))] {
            let r = verify(&data, kind_of(name));
            assert_report_invariants(&r);
            assert_eq!(
                r.signing_state,
                ScriptSigningState::Invalid(ScriptInvalidReason::Text(TextIssue::NonAsciiUtf8)),
                "{name}"
            );
            assert_eq!(r.text_issue, Some(TextIssue::NonAsciiUtf8));
            assert_eq!(
                r.signatures.signing_state,
                SigningState::Invalid(
                    palisade_fileid::authenticode::InvalidReason::ScriptSignatureBlock
                )
            );
            assert!(
                r.signatures.signatures.is_empty()
                    && r.sip_digests.is_none()
                    && r.normalised_hash.is_some()
                    && r.block.is_some()
            );
        }
    }

    let vbs = fixture("vbs-utf8bom-crlf.vbs");
    let r = verify(&vbs[..block_start(&vbs)], ScriptKind::VbScript);
    assert_eq!(
        (&r.signing_state, r.text_issue),
        (&ScriptSigningState::Unsigned, Some(TextIssue::NonAsciiUtf8))
    );
    assert!(
        r.sip_digests.is_none()
            && r.catalog_digests().flat_sha256.is_none()
            && r.normalised_hash.is_some()
    );

    let ps = verify(&fixture("ps1-utf8bom-cr.ps1"), ScriptKind::PowerShell);
    assert_eq!(
        (ps.signing_state, ps.text_issue),
        (ScriptSigningState::Valid, None)
    );
}

// ---------------------------------------------------------------------------
// Synthetic DER/CMS Signer.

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
fn set(parts: &[&[u8]]) -> Vec<u8> {
    tlv(0x31, &parts.concat())
}
fn int(n: u32) -> Vec<u8> {
    let bytes = n.to_be_bytes();
    let skip = bytes.iter().take_while(|b| **b == 0).count().min(3);
    let mut content = bytes[skip..].to_vec();
    if content[0] & 0x80 != 0 {
        content.insert(0, 0);
    }
    tlv(0x02, &content)
}
fn oid(dotted: &str) -> Vec<u8> {
    let arcs: Vec<u64> = dotted.split('.').map(|a| a.parse().unwrap()).collect();
    let mut content = vec![(arcs[0] * 40 + arcs[1]) as u8];
    for &arc in &arcs[2..] {
        let mut stack = vec![(arc & 0x7f) as u8];
        let mut v = arc >> 7;
        while v > 0 {
            stack.push(0x80 | (v & 0x7f) as u8);
            v >>= 7;
        }
        content.extend(stack.iter().rev());
    }
    tlv(0x06, &content)
}
fn utf8(s: &str) -> Vec<u8> {
    tlv(0x0c, s.as_bytes())
}
fn name(cn: &str) -> Vec<u8> {
    seq(&[&set(&[&seq(&[&oid("2.5.4.3"), &utf8(cn)])])])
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
fn metadata_attr(arc: u8, value: &[u8]) -> Vec<u8> {
    seq(&[&oid(&format!("1.3.6.1.4.1.311.2.7.{arc}")), &set(&[value])])
}

fn spki(key: &EcdsaKeyPair) -> Vec<u8> {
    seq(&[
        &seq(&[&oid("1.2.840.10045.2.1"), &oid("1.2.840.10045.3.1.7")]),
        &tlv(0x03, &[&[0][..], key.public_key().as_ref()].concat()),
    ])
}
fn ski(key: &EcdsaKeyPair) -> Vec<u8> {
    Sha256::digest(key.public_key().as_ref())[..20].to_vec()
}

struct Signer {
    rng: SystemRandom,
    root_key: EcdsaKeyPair,
    leaf_key: EcdsaKeyPair,
    root: Vec<u8>,
    leaf: Vec<u8>,
}

impl Signer {
    fn new() -> Self {
        let rng = SystemRandom::new();
        let make_key = |rng: &SystemRandom| {
            let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, rng).unwrap();
            EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref(), rng).unwrap()
        };
        let mut s = Self {
            root_key: make_key(&rng),
            leaf_key: make_key(&rng),
            rng,
            root: Vec::new(),
            leaf: Vec::new(),
        };
        let validity = seq(&[&tlv(0x17, b"200101000000Z"), &tlv(0x18, b"20991231000000Z")]);
        let ext = |id: &str, crit: bool, val: &[u8]| {
            let c = if crit { tlv(0x01, &[0xff]) } else { Vec::new() };
            seq(&[&oid(id), &c, &tlv(0x04, val)])
        };
        let root_name = name("Palisade Script Test Root");
        let root_tbs = seq(&[
            &tlv(0xa0, &int(2)),
            &int(1),
            &alg(ECDSA_SHA256),
            &root_name,
            &validity,
            &root_name,
            &spki(&s.root_key),
            &tlv(
                0xa3,
                &seq(&[
                    &ext("2.5.29.19", true, &seq(&[&tlv(0x01, &[0xff])])),
                    &ext("2.5.29.15", true, &tlv(0x03, &[0x01, 0x06])),
                    &ext("2.5.29.14", false, &tlv(0x04, &ski(&s.root_key))),
                ]),
            ),
        ]);
        s.root = s.certificate(&root_tbs, true);
        let leaf_tbs = seq(&[
            &tlv(0xa0, &int(2)),
            &int(2),
            &alg(ECDSA_SHA256),
            &root_name,
            &validity,
            &name("Palisade Script Test Signer"),
            &spki(&s.leaf_key),
            &tlv(
                0xa3,
                &seq(&[
                    &ext("2.5.29.15", true, &tlv(0x03, &[0x07, 0x80])),
                    &ext("2.5.29.37", false, &seq(&[&oid("1.3.6.1.5.5.7.3.3")])),
                    &ext("2.5.29.14", false, &tlv(0x04, &ski(&s.leaf_key))),
                    &ext("2.5.29.35", false, &seq(&[&tlv(0x80, &ski(&s.root_key))])),
                ]),
            ),
        ]);
        s.leaf = s.certificate(&leaf_tbs, true);
        s
    }
    fn certificate(&self, tbs: &[u8], by_root: bool) -> Vec<u8> {
        let key = if by_root {
            &self.root_key
        } else {
            &self.leaf_key
        };
        let sig = key.sign(&self.rng, tbs).unwrap();
        seq(&[
            tbs,
            &alg(ECDSA_SHA256),
            &tlv(0x03, &[&[0][..], sig.as_ref()].concat()),
        ])
    }
    fn trust(&self) -> TrustConfig {
        let mut config = TrustConfig::new();
        config.add_anchor("script test root", &self.root).unwrap();
        config
    }
    fn signed_data(
        &self,
        digest: &[u8],
        guid: [u8; 16],
        version: u32,
        extra: &[Vec<u8>],
        nested: Option<&[u8]>,
    ) -> Vec<u8> {
        let sip_info = seq(&[
            &int(version),
            &tlv(0x04, &guid),
            &int(0),
            &int(0),
            &int(0),
            &int(0),
            &int(0),
        ]);
        self.signed_indirect(
            &seq(&[&oid("1.3.6.1.4.1.311.2.1.30"), &sip_info]),
            digest,
            extra,
            nested,
        )
    }
    fn signed_indirect(
        &self,
        data: &[u8],
        digest: &[u8],
        extra: &[Vec<u8>],
        nested: Option<&[u8]>,
    ) -> Vec<u8> {
        let indirect = seq(&[data, &seq(&[&digest_alg(), &tlv(0x04, digest)])]);
        let md = Sha256::digest(&indirect[header_len(&indirect)..]);
        let mut attrs = vec![
            seq(&[
                &oid("1.2.840.113549.1.9.3"),
                &set(&[&oid("1.3.6.1.4.1.311.2.1.4")]),
            ]),
            seq(&[&oid("1.2.840.113549.1.9.4"), &set(&[&tlv(0x04, &md)])]),
        ];
        attrs.extend(extra.iter().cloned());
        attrs.sort();
        let attrs_set = set(&attrs.iter().map(Vec::as_slice).collect::<Vec<_>>());
        let sig = self.leaf_key.sign(&self.rng, &attrs_set).unwrap();
        let mut signed_attrs = attrs_set;
        signed_attrs[0] = 0xa0;
        let unsigned = nested
            .map(|n| tlv(0xa1, &seq(&[&oid("1.3.6.1.4.1.311.2.4.1"), &set(&[n])])))
            .unwrap_or_default();
        let signer_info = seq(&[
            &int(1),
            &seq(&[&name("Palisade Script Test Root"), &int(2)]),
            &digest_alg(),
            &signed_attrs,
            &alg(ECDSA_SHA256),
            &tlv(0x04, sig.as_ref()),
            &unsigned,
        ]);
        let sd = seq(&[
            &int(1),
            &set(&[&digest_alg()]),
            &seq(&[&oid("1.3.6.1.4.1.311.2.1.4"), &tlv(0xa0, &indirect)]),
            &tlv(0xa0, &[self.leaf.as_slice(), &self.root].concat()),
            &set(&[&signer_info]),
        ]);
        seq(&[&oid("1.2.840.113549.1.7.2"), &tlv(0xa0, &sd)])
    }
}

fn base64(data: &[u8]) -> String {
    const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in data.chunks(3) {
        let n = chunk
            .iter()
            .enumerate()
            .fold(0_u32, |acc, (i, b)| acc | u32::from(*b) << (16 - 8 * i));
        for i in 0..4 {
            out.push(if i <= chunk.len() {
                A[(n >> (18 - 6 * i) & 63) as usize] as char
            } else {
                '='
            });
        }
    }
    out
}

fn block(der: &[u8], begin: &str, end: &str, prefix: &str, suffix: &str) -> String {
    let mut out = format!("\r\n{begin}\r\n");
    for chunk in base64(der).as_bytes().chunks(64) {
        out.push_str(prefix);
        out.push_str(std::str::from_utf8(chunk).unwrap());
        out.push_str(suffix);
        out.push_str("\r\n");
    }
    out.push_str(end);
    out.push_str("\r\n");
    out
}
fn ps_block(der: &[u8]) -> String {
    block(der, PS_BEGIN, PS_END, "# ", "")
}

fn ps1_digest(prefix: &[u8]) -> [u8; 32] {
    sip_digest(&[prefix, ps_block(&[0]).as_bytes()].concat(), "ps1")
}

fn sign_ps1(signer: &Signer, body: &str, extra: &[Vec<u8>]) -> Vec<u8> {
    let data = [b"\xef\xbb\xbf".as_slice(), body.as_bytes()].concat();
    let der = signer.signed_data(&ps1_digest(&data), POWERSHELL_SIP, 0x0001_0000, extra, None);
    [data, ps_block(&der).into_bytes()].concat()
}

fn signed_text() -> (Signer, String) {
    let signer = Signer::new();
    let data = sign_ps1(&signer, BODY, &[]);
    (signer, String::from_utf8(data[3..].to_vec()).unwrap())
}
fn verify_text(text: &str) -> ScriptReport {
    verify(
        &[b"\xef\xbb\xbf".as_slice(), text.as_bytes()].concat(),
        ScriptKind::PowerShell,
    )
}
fn block_error(text: &str) -> Option<BlockError> {
    match verify_text(text).signing_state {
        ScriptSigningState::Invalid(ScriptInvalidReason::Block(e)) => Some(e),
        _ => None,
    }
}

// ---------------------------------------------------------------------------
// Synthetic signatures, signed metadata, styles, nested/forged/broken.

#[test]
fn signed_metadata_in_scripts_and_pe() {
    let signer = Signer::new();
    // Baseline without metadata.
    let r = verify(&sign_ps1(&signer, BODY, &[]), ScriptKind::PowerShell);
    assert_eq!(r.signing_state, ScriptSigningState::Valid, "{r:#?}");
    assert!(
        r.signature()
            .unwrap()
            .signer
            .as_ref()
            .unwrap()
            .signed_metadata
            .is_empty()
    );

    // All 10 signed metadata attributes read back & carried into trust identity.
    let values = [
        "Palisade.Deploy",
        "2.1.0",
        "Palisade deployment script",
        "Palisade Tools",
        "2.1",
        "Deploy.ps1",
        "en-AU",
        "Palisade Tests",
        "2026-10-28T12:00:00Z",
        "https://example.invalid/Deploy.ps1",
    ];
    let extra: Vec<_> = values
        .iter()
        .enumerate()
        .map(|(i, v)| metadata_attr(i as u8 + 1, &utf8(v)))
        .collect();
    let r = verify(&sign_ps1(&signer, BODY, &extra), ScriptKind::PowerShell);
    assert_eq!(r.signing_state, ScriptSigningState::Valid, "{r:#?}");
    let sig = r.signature().unwrap();
    let expected = SignedMetadata {
        internal_name: Some(values[0].into()),
        file_version: Some(values[1].into()),
        file_description: Some(values[2].into()),
        product: Some(values[3].into()),
        product_version: Some(values[4].into()),
        original_filename: Some(values[5].into()),
        language: Some(values[6].into()),
        author: Some(values[7].into()),
        publish_time: Some(values[8].into()),
        source_url: Some(values[9].into()),
    };
    assert_eq!(sig.signer.as_ref().unwrap().signed_metadata, expected);
    assert!(
        !sig.warnings
            .iter()
            .any(|w| matches!(w, SignatureWarning::UnknownAuthenticatedAttribute(_))),
        "{:?}",
        sig.warnings
    );

    let policy = signer.trust();
    let trust = evaluate_script_trust(
        &r,
        &ScriptTrustAnchors {
            policy: &policy,
            os_root_store: None,
        },
        ScriptAnchorPolicy::Either,
    );
    assert_eq!(trust.anchor, Some(ScriptAnchorSource::PolicyAnchors));
    assert_eq!(trust.signed_metadata, Some(expected));
    assert_eq!(
        trust.publisher_product,
        Some((
            "Palisade Script Test Signer".into(),
            "Palisade Tools".into()
        ))
    );

    // Signed metadata in PE signatures.
    let unsigned = common::PeBuilder::default().build();
    let digest = palisade_fileid::authenticode::hash_pe(
        &unsigned,
        palisade_fileid::hash::AlgorithmSet::SHA256,
    )
    .unwrap()
    .get(palisade_fileid::hash::HashAlgorithm::Sha256)
    .unwrap()
    .as_bytes()
    .to_vec();
    let der = signer.signed_indirect(
        &seq(&[&oid("1.3.6.1.4.1.311.2.1.15")]),
        &digest,
        &[
            metadata_attr(6, &utf8("Palisade.exe")),
            metadata_attr(2, &utf8("1.2.3.4")),
        ],
        None,
    );
    let mut entry = [
        ((der.len() + 8) as u32).to_le_bytes().as_slice(),
        &0x0200_u16.to_le_bytes(),
        &2_u16.to_le_bytes(),
        &der,
    ]
    .concat();
    while !entry.len().is_multiple_of(8) {
        entry.push(0);
    }
    let image = common::PeBuilder {
        certificate: Some(entry),
        ..common::PeBuilder::default()
    }
    .build();
    let pe_rep = palisade_fileid::authenticode::verify_pe(&image, &Default::default()).unwrap();
    let pe_sig = &pe_rep.signatures[0];
    assert_eq!(pe_sig.status, SignatureStatus::Valid, "{pe_sig:#?}");
    assert_eq!(
        pe_sig.signer.as_ref().unwrap().signed_metadata,
        SignedMetadata {
            original_filename: Some("Palisade.exe".into()),
            file_version: Some("1.2.3.4".into()),
            ..SignedMetadata::default()
        }
    );

    // Unreadable metadata is skipped with warnings; arc .11 is unknown attribute.
    let extra = vec![
        metadata_attr(1, &tlv(0x1e, &[0, b'x'])),
        metadata_attr(2, &tlv(0x0c, &[0xff, 0xfe])),
        metadata_attr(4, &utf8("Palisade\0Other")),
        metadata_attr(6, &utf8(&"a".repeat(4097))),
        metadata_attr(5, &utf8("1.0")),
        metadata_attr(11, &utf8("x")),
    ];
    let r = verify(&sign_ps1(&signer, BODY, &extra), ScriptKind::PowerShell);
    assert_eq!(r.signing_state, ScriptSigningState::Valid, "{r:#?}");
    let sig = r.signature().unwrap();
    assert_eq!(
        sig.signer.as_ref().unwrap().signed_metadata,
        SignedMetadata {
            product_version: Some("1.0".into()),
            ..SignedMetadata::default()
        }
    );
    assert_eq!(
        sig.warnings
            .iter()
            .filter(|w| matches!(w, SignatureWarning::SignedMetadataUnreadable(_)))
            .count(),
        4,
        "{:?}",
        sig.warnings
    );
    assert!(
        sig.warnings
            .iter()
            .any(|w| matches!(w, SignatureWarning::UnknownAuthenticatedAttribute(_)))
    );

    // Duplicate attribute and multi-value attribute are malformed.
    let dup = sign_ps1(
        &signer,
        BODY,
        &[
            metadata_attr(4, &utf8("Palisade Tools")),
            metadata_attr(4, &utf8("Other Tools")),
        ],
    );
    let r = verify(&dup, ScriptKind::PowerShell);
    assert!(
        matches!(
            r.signing_state,
            ScriptSigningState::Invalid(ScriptInvalidReason::Signature(
                SignatureStatus::Malformed(SignatureError::DuplicateAttribute(_))
            ))
        ),
        "{r:#?}"
    );
    assert_eq!(r.signatures.primary, None);

    let two = seq(&[
        &oid("1.3.6.1.4.1.311.2.7.4"),
        &set(&[&utf8("A"), &utf8("B")]),
    ]);
    assert!(matches!(
        verify(&sign_ps1(&signer, BODY, &[two]), ScriptKind::PowerShell).signing_state,
        ScriptSigningState::Invalid(ScriptInvalidReason::Signature(SignatureStatus::Malformed(
            SignatureError::AttributeValueCount(_)
        )))
    ));
}

#[test]
fn styles_sip_mismatch_nested_forged_and_broken_der() {
    let signer = Signer::new();
    // PowerShell XML and MOF styles.
    for (kind, ext, begin, end, prefix, suffix) in [
        (
            ScriptKind::PowerShellXml,
            "ps1xml",
            "<!-- SIG # Begin signature block -->",
            "<!-- SIG # End signature block -->",
            "<!-- ",
            " -->",
        ),
        (
            ScriptKind::Mof,
            "mof",
            "/* SIG # Begin signature block */",
            "/* SIG # End signature block */",
            "/* ",
            " */",
        ),
    ] {
        let body = "<Types></Types>\r\n";
        let probe = [
            body.as_bytes(),
            block(&[0], begin, end, prefix, suffix).as_bytes(),
        ]
        .concat();
        let der = signer.signed_data(
            &sip_digest(&probe, ext),
            POWERSHELL_SIP,
            0x0001_0000,
            &[],
            None,
        );
        let data = [
            body.as_bytes(),
            block(&der, begin, end, prefix, suffix).as_bytes(),
        ]
        .concat();
        assert_eq!(
            verify(&data, kind).signing_state,
            ScriptSigningState::Valid,
            "{ext}"
        );
    }

    // Wrong SIP GUID or version -> SipMismatch.
    let digest = ps1_digest(BODY.as_bytes());
    for (guid, ver) in [(VBSCRIPT_SIP, 0x0001_0000), (POWERSHELL_SIP, 1)] {
        let der = signer.signed_data(&digest, guid, ver, &[], None);
        let data = [BODY.as_bytes(), ps_block(&der).as_bytes()].concat();
        assert_eq!(
            verify(&data, ScriptKind::PowerShell).signing_state,
            ScriptSigningState::Invalid(ScriptInvalidReason::Signature(
                SignatureStatus::Malformed(SignatureError::SipMismatch)
            ))
        );
    }

    // Nested signature ignored with warning; non-DER nested signature makes it malformed.
    let nested = signer.signed_data(&[0x55; 32], POWERSHELL_SIP, 0x0001_0000, &[], None);
    let der = signer.signed_data(&digest, POWERSHELL_SIP, 0x0001_0000, &[], Some(&nested));
    let r = verify(
        &[BODY.as_bytes(), ps_block(&der).as_bytes()].concat(),
        ScriptKind::PowerShell,
    );
    assert_eq!(
        (r.signing_state, r.warnings, r.signatures.signatures.len()),
        (
            ScriptSigningState::Valid,
            vec![ScriptWarning::NestedSignaturesIgnored(1)],
            1
        )
    );

    let mut bad_nested = nested;
    bad_nested[1] = 0x80;
    let der = signer.signed_data(&digest, POWERSHELL_SIP, 0x0001_0000, &[], Some(&bad_nested));
    assert!(matches!(
        verify(
            &[BODY.as_bytes(), ps_block(&der).as_bytes()].concat(),
            ScriptKind::PowerShell
        )
        .signing_state,
        ScriptSigningState::Invalid(ScriptInvalidReason::Signature(SignatureStatus::Malformed(
            _
        )))
    ));

    // Forged ECDSA signature value.
    let body = [b"\xef\xbb\xbf".as_slice(), BODY.as_bytes()].concat();
    let digest = ps1_digest(&body);
    let der = signer.signed_data(&digest, POWERSHELL_SIP, 0x0001_0000, &[], None);
    let script = |d: &[u8]| [body.as_slice(), ps_block(d).as_bytes()].concat();
    assert_eq!(
        verify(&script(&der), ScriptKind::PowerShell).signing_state,
        ScriptSigningState::Valid
    );
    let marker = [alg(ECDSA_SHA256), vec![0x04]].concat();
    let at = der
        .windows(marker.len())
        .rposition(|w| w == marker)
        .unwrap()
        + marker.len()
        - 1;
    let mut forged = der.clone();
    forged[at + 1 + usize::from(der[at + 1])] ^= 0x01;
    let r = verify(&script(&forged), ScriptKind::PowerShell);
    let bad = SignatureStatus::BadSignature(BadSignature::SignatureInvalid);
    assert_eq!(
        r.signing_state,
        ScriptSigningState::Invalid(ScriptInvalidReason::Signature(bad.clone())),
        "{r:#?}"
    );
    assert_eq!(
        (
            &r.signature().unwrap().status,
            r.signature().unwrap().signed_image_digest.as_deref(),
            r.signatures.primary
        ),
        (&bad, Some(&digest[..]), None)
    );

    // Broken DER keeps text identity.
    let data = sign_ps1(&signer, BODY, &[]);
    let good = verify(&data, ScriptKind::PowerShell);
    let mut broken = data.clone();
    broken[find(&data, b"\r\n# M") + 4] = b'N';
    let r = verify(&broken, ScriptKind::PowerShell);
    assert!(
        matches!(
            r.signing_state,
            ScriptSigningState::Invalid(ScriptInvalidReason::Signature(
                SignatureStatus::Malformed(_)
            ))
        ),
        "{r:#?}"
    );
    assert!(good.normalised_hash.is_some());
    assert_eq!(
        (
            r.block,
            &r.normalised_hash,
            &r.sip_digests,
            r.catalog_digests()
        ),
        (
            good.block,
            &good.normalised_hash,
            &good.sip_digests,
            good.catalog_digests()
        )
    );
}

#[test]
fn malformed_blocks_markers_and_undecodable_text() {
    let (signer, good) = signed_text();
    assert_eq!(verify_text(&good).signing_state, ScriptSigningState::Valid);
    let first_data = good.find("\r\n# M").unwrap() + 2;
    let end = good.find(PS_END).unwrap();
    let nl = good[first_data..].find("\r\n").unwrap() + first_data;
    let begin = good.find(PS_BEGIN).unwrap();

    let cases = [
        (good[..first_data + 30].to_owned(), BlockError::MissingEnd),
        (good[..end].to_owned(), BlockError::MissingEnd),
        (
            format!("{good}{}", &good[good.find("\r\n# SIG").unwrap()..]),
            BlockError::MultipleBlocks,
        ),
        (
            format!("{good}Write-Output 'after'\r\n"),
            BlockError::NotAtEnd,
        ),
        (
            good.strip_suffix("\r\n").unwrap().to_owned(),
            BlockError::Unterminated,
        ),
        (
            good.replace(PS_BEGIN, "# SIG # Begin signature"),
            BlockError::MissingBegin,
        ),
        (
            format!("{}*{}", &good[..first_data + 4], &good[first_data + 5..]),
            BlockError::BadLine { line: 1 },
        ),
        (
            format!("{}{}", &good[..first_data], &good[first_data + 2..]),
            BlockError::BadLine { line: 1 },
        ),
        (
            format!("{}{}", &good[..nl], &good[nl + 1..]),
            BlockError::BadLineEnding { line: 1 },
        ),
        (
            format!("{}\r\n{}", &good[..first_data], &good[first_data..]),
            BlockError::BadLine { line: 1 },
        ),
        (
            format!("{}\n{}", &good[..begin - 2], &good[begin..]),
            BlockError::NoLineBreakBefore,
        ),
        (good[begin..].to_owned(), BlockError::NoLineBreakBefore),
        (
            format!("{}\r\n{PS_BEGIN}\r\n{PS_END}\r\n", &good[..begin - 2]),
            BlockError::Empty,
        ),
        (
            format!("{}{}", &good[..first_data + 2], &good[first_data + 3..]),
            BlockError::Base64,
        ),
        // Exact markers misplaced/indented/inline/quoted.
        (
            good.replace(PS_BEGIN, &format!(" {PS_BEGIN}"))
                .replace(PS_END, &format!(" {PS_END}")),
            BlockError::NoLineBreakBefore,
        ),
        (
            good.replace(PS_BEGIN, &format!("{PS_BEGIN} extra")),
            BlockError::BadLineEnding { line: 0 },
        ),
        (
            format!("Write-Output '{PS_BEGIN}'\r\n{good}"),
            BlockError::MultipleBlocks,
        ),
        (
            format!("Write-Output '{PS_END}'\r\n{good}"),
            BlockError::MultipleBlocks,
        ),
    ];
    for (text, want) in cases {
        assert_eq!(block_error(&text), Some(want), "{want:?}");
    }

    // Trailing bytes after DER SignedData.
    let mut der = signer.signed_data(
        &ps1_digest(BODY.as_bytes()),
        POWERSHELL_SIP,
        0x0001_0000,
        &[],
        None,
    );
    der.extend_from_slice(&[0, 0, 0]);
    let trailing = format!("{BODY}{}", ps_block(&der));
    assert_eq!(
        verify(trailing.as_bytes(), ScriptKind::PowerShell).signing_state,
        ScriptSigningState::Invalid(ScriptInvalidReason::Block(BlockError::TrailingData))
    );

    // Case/spacing marker variants are unsigned.
    for variant in [
        good.replace(PS_BEGIN, "# sig # Begin signature block")
            .replace(PS_END, "# sig # End signature block"),
        good.replace(PS_BEGIN, "#  SIG # Begin signature block")
            .replace(PS_END, "#  SIG # End signature block"),
    ] {
        let r = verify_text(&variant);
        assert_eq!(r.signing_state, ScriptSigningState::Unsigned, "{variant:?}");
        assert!(r.signatures.signatures.is_empty());
    }

    // Undecodable text with a block is never valid.
    let u16le: Vec<u8> = good.encode_utf16().flat_map(u16::to_le_bytes).collect();
    let u16be: Vec<u8> = good.encode_utf16().flat_map(u16::to_be_bytes).collect();
    for (data, issue) in [
        (
            [b"\xef\xbb\xbf\xff".as_slice(), good.as_bytes()].concat(),
            TextIssue::InvalidUtf8,
        ),
        (
            [b"\0".as_slice(), good.as_bytes()].concat(),
            TextIssue::NulWithoutBom,
        ),
        (
            [b"\xc3\xa9".as_slice(), good.as_bytes()].concat(),
            TextIssue::NonAsciiWithoutBom,
        ),
        (
            [b"\xff\xfe".as_slice(), &u16le, b"\0"].concat(),
            TextIssue::OddUtf16Length,
        ),
        (
            [b"\xff\xfe\x00\xd8".as_slice(), &u16le].concat(),
            TextIssue::UnpairedSurrogate,
        ),
        (
            [b"\xfe\xff".as_slice(), &u16be].concat(),
            TextIssue::Utf16BeNotSigned,
        ),
    ] {
        let r = verify(&data, ScriptKind::PowerShell);
        assert_eq!(
            r.signing_state,
            ScriptSigningState::Invalid(ScriptInvalidReason::Text(issue)),
            "{issue:?}"
        );
        assert!(r.sip_digests.is_none() && r.normalised_hash.is_none());
    }

    let utf32: Vec<u8> = [0xff, 0xfe, 0, 0]
        .into_iter()
        .chain(good.chars().flat_map(|c| u32::from(c).to_le_bytes()))
        .collect();
    let r = verify(&utf32, ScriptKind::PowerShell);
    assert_eq!(
        (r.signing_state, r.text_issue, r.sip_digests.is_none()),
        (
            ScriptSigningState::Unsigned,
            Some(TextIssue::Utf32Bom),
            true
        )
    );
    let r = verify(b"\xc3\xa9\r\n", ScriptKind::PowerShell);
    assert_eq!(
        (r.signing_state, r.text_issue, r.sip_digests.is_none()),
        (
            ScriptSigningState::Unsigned,
            Some(TextIssue::NonAsciiWithoutBom),
            true
        )
    );

    // Unreadable blocks are invalid in both ScriptReport and Authenticode validity evaluation.
    use palisade_fileid::authenticode::{
        InvalidReason, RevocationSet, ValidityContext, ValidityPolicy, VerificationError,
        evaluate_trust, evaluate_validity,
    };
    let (policy, rev, tsa) = (
        ValidityPolicy::default(),
        RevocationSet::default(),
        TrustConfig::new(),
    );
    let ctx = ValidityContext {
        now: 1_800_000_000,
        clock_floor: None,
        policy: &policy,
        revocation: &rev,
        tsa_trust: &tsa,
        file_digests: &[],
        version: None,
    };
    let mut reports: Vec<ScriptReport> = [
        format!("{good}{good}"),
        good.replace(PS_BEGIN, "# SIG # Begin"),
        good.strip_suffix("\r\n").unwrap().to_owned(),
        format!("{good}x\r\n"),
    ]
    .iter()
    .map(|c| verify_text(c))
    .collect();
    reports.push(verify(
        &[b"\xef\xbb\xbf\xff".as_slice(), good.as_bytes()].concat(),
        ScriptKind::PowerShell,
    ));
    for r in reports {
        assert!(
            matches!(r.signing_state, ScriptSigningState::Invalid(_)),
            "{:?}",
            r.signing_state
        );
        assert_eq!(
            r.signatures.signing_state,
            SigningState::Invalid(InvalidReason::ScriptSignatureBlock)
        );
        let trust = evaluate_trust(&r.signatures, &TrustConfig::new(), None);
        assert_eq!(
            evaluate_validity(&r.signatures, &trust, &ctx).error,
            VerificationError::MalformedSignature
        );
    }
}

#[test]
fn unsigned_empty_extensions_limits_and_unsupported_formats() {
    // Unsigned scripts & empty text identity.
    for kind in [
        ScriptKind::PowerShell,
        ScriptKind::VbScript,
        ScriptKind::JScript,
        ScriptKind::WindowsScriptFile,
    ] {
        let r = verify(b"echo palisade\r\n", kind);
        assert_eq!(r.signing_state, ScriptSigningState::Unsigned);
        assert!(r.signatures.signatures.is_empty() && r.normalised_hash.is_some());
        assert_eq!(
            r.sip_digests.is_some(),
            kind != ScriptKind::WindowsScriptFile,
            "{kind:?}"
        );
    }
    assert_eq!(
        verify(b"", ScriptKind::PowerShell).signing_state,
        ScriptSigningState::Unsigned
    );

    for kind in [
        ScriptKind::PowerShell,
        ScriptKind::VbScript,
        ScriptKind::JScript,
    ] {
        for data in [&b""[..], b"\xef\xbb\xbf", b"\xff\xfe"] {
            let r = verify(data, kind);
            assert_eq!(r.signing_state, ScriptSigningState::Unsigned);
            assert!(
                r.empty_text && r.normalised_hash.is_none(),
                "{kind:?} {data:?}"
            );
            assert_eq!(
                r.catalog_digests(),
                palisade_fileid::catalog::FileDigests::default()
            );
        }
        let r = verify(b"x", kind);
        assert!(!r.empty_text && r.normalised_hash.is_some());
    }
    let signer = Signer::new();
    let only_block = ps_block(&signer.signed_data(
        &sip_digest(ps_block(&[0]).as_bytes(), "ps1"),
        POWERSHELL_SIP,
        0x0001_0000,
        &[],
        None,
    ));
    let r = verify(only_block.as_bytes(), ScriptKind::PowerShell);
    assert_eq!(r.signing_state, ScriptSigningState::Valid, "{r:#?}");
    assert!(
        r.empty_text
            && r.normalised_hash.is_none()
            && r.catalog_digests() == palisade_fileid::catalog::FileDigests::default()
    );

    // Extensions table.
    for (ext, kind) in [
        ("ps1", ScriptKind::PowerShell),
        ("PSM1", ScriptKind::PowerShell),
        ("psd1", ScriptKind::PowerShell),
        ("ps1xml", ScriptKind::PowerShellXml),
        ("psc1", ScriptKind::PowerShellXml),
        ("cdxml", ScriptKind::PowerShellXml),
        ("mof", ScriptKind::Mof),
        ("vbs", ScriptKind::VbScript),
        ("js", ScriptKind::JScript),
        ("wsf", ScriptKind::WindowsScriptFile),
        ("VBE", ScriptKind::EncodedVbScript),
        ("jse", ScriptKind::EncodedJScript),
        ("wsc", ScriptKind::ScriptComponent),
        ("SCT", ScriptKind::ScriptComponent),
    ] {
        assert_eq!(ScriptKind::from_extension(ext), Some(kind), "{ext}");
    }
    assert_eq!(
        (
            ScriptKind::from_extension("exe"),
            ScriptKind::from_path(Path::new("noext"))
        ),
        (None, None)
    );

    // Size limit (bytes + file).
    let ps_data = fixture("ps1-utf8-crlf.ps1");
    let small = ScriptOptions {
        max_size: ps_data.len() as u64 - 1,
        ..ScriptOptions::default()
    };
    let r = verify_script(&ps_data, ScriptKind::PowerShell, &small);
    assert_eq!(
        r.signing_state,
        ScriptSigningState::TooLargeForSignatureCheck {
            size: ps_data.len() as u64,
            limit: ps_data.len() as u64 - 1
        }
    );
    assert!(r.signatures.signatures.is_empty());
    assert_eq!(
        (ScriptOptions::default().max_size, DEFAULT_MAX_SCRIPT_SIZE),
        (DEFAULT_MAX_SCRIPT_SIZE, 32 * 1024 * 1024)
    );
    let ps_path = Path::new(FIXTURES).join("ps1-utf8-crlf.ps1");
    assert!(matches!(
        verify_script_file(&ps_path, ScriptKind::PowerShell, &small)
            .unwrap()
            .signing_state,
        ScriptSigningState::TooLargeForSignatureCheck { .. }
    ));
    assert_eq!(
        verify_script_file(&ps_path, ScriptKind::PowerShell, &ScriptOptions::default())
            .unwrap()
            .signing_state,
        ScriptSigningState::Valid
    );

    // Encoded scripts (bytes + file, even over size limit).
    let vbs_data = fixture("vbs-utf8-crlf.vbs");
    for kind in [ScriptKind::EncodedVbScript, ScriptKind::EncodedJScript] {
        let r = verify(&vbs_data, kind);
        assert_eq!(
            (r.signing_state, r.warnings),
            (
                ScriptSigningState::Unsigned,
                vec![ScriptWarning::UnsupportedEncoding]
            )
        );
        assert!(r.encoding.is_none() && r.sip_digests.is_none() && kind.is_encoded());
    }
    let tiny = ScriptOptions {
        max_size: 1,
        ..ScriptOptions::default()
    };
    let r = verify_script(b"ab", ScriptKind::EncodedVbScript, &tiny);
    assert_eq!(
        (r.signing_state, r.warnings, r.size),
        (
            ScriptSigningState::Unsigned,
            vec![ScriptWarning::UnsupportedEncoding],
            2
        )
    );
    let vbs_path = Path::new(FIXTURES).join("vbs-utf8-crlf.vbs");
    let r = verify_script_file(&vbs_path, ScriptKind::EncodedVbScript, &tiny).unwrap();
    assert_eq!(
        (r.signing_state, r.warnings, r.size),
        (
            ScriptSigningState::Unsigned,
            vec![ScriptWarning::UnsupportedEncoding],
            std::fs::metadata(&vbs_path).unwrap().len()
        )
    );

    // Script components (.wsc/.sct): unsigned with UnsupportedFormat, never read or trusted.
    let wsf_signed = fixture("wsf-utf8-crlf.wsf");
    assert_eq!(
        verify(&wsf_signed, ScriptKind::WindowsScriptFile).signing_state,
        ScriptSigningState::Valid
    );
    let kind = ScriptKind::ScriptComponent;
    assert!(!kind.signature_supported() && !kind.is_encoded());
    let wrapped = String::from_utf8(wsf_signed.clone())
        .unwrap()
        .replacen("<job id=\"t\">", "<component>\r\n<job id=\"t\">", 1)
        .replacen("</job>", "</job>\r\n</component>", 1);
    let mut broken = wsf_signed.clone();
    let mid = broken.len() / 2;
    broken[mid] ^= 0x55;
    for data in [
        wsf_signed.clone(),
        wrapped.into_bytes(),
        b"<component><script>x</script></component>\r\n".to_vec(),
        Vec::new(),
        broken,
    ] {
        let r = verify(&data, kind);
        assert_eq!(
            (&r.signing_state, &r.warnings, r.size),
            (
                &ScriptSigningState::Unsigned,
                &vec![ScriptWarning::UnsupportedFormat],
                data.len() as u64
            )
        );
        assert!(
            r.signatures.signatures.is_empty()
                && r.signatures.primary.is_none()
                && r.signature().is_none()
                && r.block.is_none()
                && r.encoding.is_none()
                && r.sip_digests.is_none()
        );
    }
    let r = verify_script(&wsf_signed, kind, &tiny);
    assert_eq!(
        (r.signing_state, r.warnings),
        (
            ScriptSigningState::Unsigned,
            vec![ScriptWarning::UnsupportedFormat]
        )
    );

    let signed = sign_ps1(&signer, BODY, &[]);
    let anchored = signer.trust();
    let anchors = ScriptTrustAnchors {
        policy: &anchored,
        os_root_store: Some(&anchored),
    };
    assert!(
        evaluate_script_trust(
            &verify(&signed, ScriptKind::PowerShell),
            &anchors,
            ScriptAnchorPolicy::Either
        )
        .anchor
        .is_some()
    );
    for policy in [
        ScriptAnchorPolicy::OsRootStore,
        ScriptAnchorPolicy::PolicyAnchors,
        ScriptAnchorPolicy::Either,
    ] {
        for data in [&signed, &wsf_signed] {
            let t = evaluate_script_trust(&verify(data, kind), &anchors, policy);
            assert!(
                t.anchor.is_none()
                    && t.trust.primary.is_none()
                    && t.signed_metadata.is_none()
                    && t.publisher_product.is_none(),
                "{policy:?}"
            );
        }
    }

    let dir = std::env::temp_dir().join(format!("palisade-wsc-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir(&dir).unwrap();
    let path = dir.join("component.wsc");
    std::fs::write(&path, &wsf_signed).unwrap();
    assert_eq!(
        ScriptKind::from_path(&path),
        Some(ScriptKind::ScriptComponent)
    );
    for max_size in [1, DEFAULT_MAX_SCRIPT_SIZE] {
        let r = verify_script_file(
            &path,
            kind,
            &ScriptOptions {
                max_size,
                ..ScriptOptions::default()
            },
        )
        .unwrap();
        assert_eq!(
            (r.signing_state, r.warnings, r.signatures.primary, r.size),
            (
                ScriptSigningState::Unsigned,
                vec![ScriptWarning::UnsupportedFormat],
                None,
                wsf_signed.len() as u64
            )
        );
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[cfg(unix)]
#[test]
fn verify_script_file_refuses_non_files_without_blocking() {
    let dir = std::env::temp_dir().join(format!("palisade-script-fifo-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let fifo = dir.join("pipe.ps1");
    assert!(
        std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .unwrap()
            .success()
    );
    let (tx, rx) = std::sync::mpsc::channel();
    let path = fifo.clone();
    std::thread::spawn(move || {
        let _ = tx.send(verify_script_file(
            &path,
            ScriptKind::PowerShell,
            &ScriptOptions::default(),
        ));
    });
    let result = rx
        .recv_timeout(std::time::Duration::from_secs(10))
        .expect("verify_script_file blocked on a FIFO");
    assert_eq!(result.unwrap_err().kind(), std::io::ErrorKind::InvalidInput);
    let _ = std::fs::remove_dir_all(&dir);
    for path in [Path::new(FIXTURES), Path::new("/dev/zero")] {
        assert_eq!(
            verify_script_file(path, ScriptKind::PowerShell, &ScriptOptions::default())
                .unwrap_err()
                .kind(),
            std::io::ErrorKind::InvalidInput,
            "{path:?}"
        );
    }
}

#[test]
fn trust_policies_blank_products_and_tampering() {
    use ScriptAnchorPolicy::{Either, OsRootStore, PolicyAnchors};
    use ScriptAnchorSource as S;
    let signer = Signer::new();
    let data = sign_ps1(&signer, BODY, &[metadata_attr(4, &utf8("Palisade Tools"))]);
    let report = verify(&data, ScriptKind::PowerShell);
    let (anchored, empty) = (signer.trust(), TrustConfig::new());

    for (policy_set, os, policy, expected) in [
        (&anchored, None, PolicyAnchors, Some(S::PolicyAnchors)),
        (&anchored, None, OsRootStore, None),
        (&anchored, None, Either, Some(S::PolicyAnchors)),
        (&empty, Some(&anchored), PolicyAnchors, None),
        (&empty, Some(&anchored), OsRootStore, Some(S::OsRootStore)),
        (&empty, Some(&anchored), Either, Some(S::OsRootStore)),
        (&anchored, Some(&anchored), Either, Some(S::PolicyAnchors)),
        (&empty, Some(&empty), Either, None),
    ] {
        let trust = evaluate_script_trust(
            &report,
            &ScriptTrustAnchors {
                policy: policy_set,
                os_root_store: os,
            },
            policy,
        );
        assert_eq!(
            (trust.anchor, trust.policy),
            (expected, policy),
            "{policy:?}"
        );
        assert_eq!(
            (
                trust.signed_metadata.is_some(),
                trust.publisher_product.is_some()
            ),
            (expected.is_some(), expected.is_some())
        );
        if expected.is_none() {
            assert_eq!(trust.trust.primary, None);
            assert!(
                trust.trust.signers[0]
                    .untrusted
                    .contains(&UntrustedReason::NoTrustAnchor),
                "{:?}",
                trust.trust.signers[0].untrusted
            );
        }
    }
    assert_eq!(ScriptAnchorPolicy::default(), Either);

    // Blank / control-char products never become publisher_product.
    for product in ["", "   ", "Tools\u{7}", "Tools\nOther"] {
        let r = verify(
            &sign_ps1(&signer, BODY, &[metadata_attr(4, &utf8(product))]),
            ScriptKind::PowerShell,
        );
        assert_eq!(r.signing_state, ScriptSigningState::Valid);
        let t = evaluate_script_trust(
            &r,
            &ScriptTrustAnchors {
                policy: &anchored,
                os_root_store: None,
            },
            PolicyAnchors,
        );
        assert!(
            t.anchor.is_some() && t.publisher_product.is_none(),
            "{product:?}"
        );
        assert_eq!(t.signed_metadata.unwrap().product.as_deref(), Some(product));
    }

    // Tampered script is never trusted, even with tolerate_digest_mismatch.
    let anchors = ScriptTrustAnchors {
        policy: &anchored,
        os_root_store: Some(&anchored),
    };
    let changed = verify(&tamper_text(&data), ScriptKind::PowerShell);
    assert_eq!(changed.signing_state, ScriptSigningState::DigestMismatch);
    let t = evaluate_script_trust(&changed, &anchors, Either);
    assert_eq!((t.anchor, t.signed_metadata), (None, None));

    let tolerant = ScriptOptions {
        verify: palisade_fileid::authenticode::VerifyOptions {
            tolerate_digest_mismatch: true,
        },
        ..ScriptOptions::default()
    };
    let changed = verify_script(&tamper_text(&data), ScriptKind::PowerShell, &tolerant);
    assert!(
        changed.signature().unwrap().untrusted_signer_attrs
            && changed.signing_state == ScriptSigningState::DigestMismatch
    );
    assert_eq!(
        changed.signatures.warnings,
        vec![
            palisade_fileid::authenticode::ReportWarning::DigestMismatchTolerated { signature: 0 }
        ]
    );
    assert_eq!(
        evaluate_script_trust(&changed, &anchors, Either).anchor,
        None
    );
}

#[cfg(windows)]
#[test]
fn os_trust_verification_agrees() {
    let dir = std::env::temp_dir().join(format!("palisade-script-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let mut cases = Vec::new();
    for name in fixture_names().into_iter().chain(os_fixture_names()) {
        let data = fixture(&name);
        let (orig, tamp) = (dir.join(&name), dir.join(format!("tampered-{name}")));
        std::fs::write(&orig, &data).unwrap();
        std::fs::write(&tamp, tamper(&data)).unwrap();
        cases.push((orig, verify(&data, kind_of(&name)).signing_state));
        cases.push((tamp, verify(&tamper(&data), kind_of(&name)).signing_state));
    }
    let list = dir.join("paths.txt");
    std::fs::write(
        &list,
        cases
            .iter()
            .map(|(p, _)| p.display().to_string())
            .collect::<Vec<_>>()
            .join("\r\n"),
    )
    .unwrap();
    let script = "$ErrorActionPreference = 'Stop'; Get-Content -Encoding UTF8 -LiteralPath $env:PALISADE_SCRIPT_LIST | ForEach-Object { $s = Get-AuthenticodeSignature -LiteralPath $_; $s.Status.ToString() + '|' + ($s.StatusMessage -replace '\\s+', ' ') }";
    let out = std::process::Command::new("powershell.exe")
        .env("PALISADE_SCRIPT_LIST", &list)
        .env_remove("PSModulePath")
        .args(["-NoProfile", "-NonInteractive", "-Command", script])
        .output()
        .unwrap();
    let _ = std::fs::remove_dir_all(&dir);
    let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
    assert!(out.status.success(), "{stderr}");
    let statuses: Vec<(String, String)> = String::from_utf8_lossy(&out.stdout)
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(|l| {
            let (s, m) = l.split_once('|').unwrap_or((l, ""));
            (s.to_owned(), m.trim().to_owned())
        })
        .collect();
    assert_eq!(
        statuses.len(),
        cases.len(),
        "statuses {statuses:?}; stderr {stderr}"
    );
    let untrusted = |m: &str| {
        [
            "terminated in a root certificate which is not trusted",
            "could not be built to a trusted root authority",
        ]
        .iter()
        .any(|p| m.contains(p))
    };
    let mut disagreements = Vec::new();
    for ((path, ours), (os, msg)) in cases.iter().zip(&statuses) {
        let name = path.file_name().unwrap().to_string_lossy();
        let agrees = match ours {
            ScriptSigningState::Valid => os == "Valid" || (os == "UnknownError" && untrusted(msg)),
            ScriptSigningState::DigestMismatch
            | ScriptSigningState::Invalid(ScriptInvalidReason::Text(TextIssue::NonAsciiUtf8)) => {
                os == "HashMismatch"
            }
            _ => false,
        };
        eprintln!("{name}: ours {ours:?}, OS {os} ({msg})");
        if !agrees {
            disagreements.push(format!("{name}: ours {ours:?}, OS {os} ({msg})"));
        }
    }
    assert!(
        disagreements.is_empty(),
        "{} of {} disagree:\n{}",
        disagreements.len(),
        cases.len(),
        disagreements.join("\n")
    );
}

// ---------------------------------------------------------------------------
// Properties & fuzz seeds.

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    #[test]
    fn arbitrary_input_is_never_valid(data in proptest::collection::vec(any::<u8>(), 0..512)) {
        for kind in [ScriptKind::PowerShell, ScriptKind::VbScript, ScriptKind::WindowsScriptFile] {
            let report = verify(&data, kind);
            assert_report_invariants(&report);
            prop_assert_ne!(&report.signing_state, &ScriptSigningState::Valid);
            prop_assert!(report.signatures.signatures.len() <= 1);
        }
    }

    #[test]
    fn one_byte_changes_are_never_valid(index in 0_usize..4096, byte in any::<u8>()) {
        let (data, _, outside) = &*PS_FIXTURE_BYTES;
        let at = outside[index % outside.len()];
        prop_assume!(data[at] != byte);
        let mut changed = data.clone();
        changed[at] = byte;
        prop_assert_ne!(verify(&changed, ScriptKind::PowerShell).signing_state, ScriptSigningState::Valid);
    }

    #[test]
    fn one_byte_changes_to_the_signature_are_never_trusted_differently(index in 0_usize..4096, byte in any::<u8>()) {
        let (data, inside, _) = &*PS_FIXTURE_BYTES;
        let at = inside[index % inside.len()];
        prop_assume!(data[at] != byte);
        let mut changed = data.clone();
        changed[at] = byte;
        let report = verify(&changed, ScriptKind::PowerShell);
        let mut config = TrustConfig::new();
        config.add_anchor("fixture root", &fixture("ca.der")).unwrap();
        let trust = evaluate_script_trust(&report, &ScriptTrustAnchors { policy: &config, os_root_store: None }, ScriptAnchorPolicy::PolicyAnchors);
        if trust.anchor.is_some() {
            let original = verify(data, ScriptKind::PowerShell);
            let (before, after) = (original.signature().unwrap(), report.signature().unwrap());
            prop_assert_eq!(&before.signed_image_digest, &after.signed_image_digest);
            prop_assert_eq!(&before.signature_value, &after.signature_value);
            let signer = |s: &palisade_fileid::authenticode::SignatureInfo| s.signer.as_ref().map(|a| s.certs_in_blob[a.signer_cert].clone());
            prop_assert_eq!(signer(before), signer(after));
        }
    }

    #[test]
    fn truncation_is_never_valid(cut in 0_usize..4096) {
        let data = fixture("wsf-utf16le-crlf.wsf");
        prop_assert_ne!(verify(&data[..cut % data.len()], ScriptKind::WindowsScriptFile).signing_state, ScriptSigningState::Valid);
    }
}

static PS_FIXTURE_BYTES: std::sync::LazyLock<(Vec<u8>, Vec<usize>, Vec<usize>)> =
    std::sync::LazyLock::new(|| {
        let data = fixture("ps1-utf8bom-crlf.ps1");
        let start = block_start(&data);
        let (mut inside, mut outside) = (Vec::new(), (0..start).collect::<Vec<_>>());
        let mut line_start = start;
        for (i, &b) in data.iter().enumerate().skip(start) {
            if b == b'\n' {
                line_start = i + 1;
                outside.push(i);
                continue;
            }
            let line = &data[line_start..];
            let line = &line[..line.iter().position(|x| *x == b'\r').unwrap_or(line.len())];
            if line.starts_with(b"# ")
                && !line.starts_with(b"# SIG #")
                && i >= line_start + 2
                && i < line_start + line.len()
            {
                inside.push(i);
            } else {
                outside.push(i);
            }
        }
        (data, inside, outside)
    });

#[test]
#[ignore = "writes files; run on demand to seed the fuzz corpus"]
fn write_script_fuzz_seeds() {
    let dir = std::env::var_os("PALISADE_FUZZ_SEED_DIR").expect("set PALISADE_FUZZ_SEED_DIR");
    let dir = Path::new(&dir);
    std::fs::create_dir_all(dir).unwrap();
    let format_byte = |kind: ScriptKind| match kind {
        ScriptKind::PowerShell => 0_u8,
        ScriptKind::PowerShellXml => 1,
        ScriptKind::Mof => 2,
        ScriptKind::VbScript => 3,
        ScriptKind::JScript => 4,
        ScriptKind::WindowsScriptFile => 5,
        _ => 6,
    };
    for name in fixture_names().into_iter().chain(os_fixture_names()) {
        std::fs::write(
            dir.join(format!("seed-{name}")),
            [&[format_byte(kind_of(&name))][..], &fixture(&name)].concat(),
        )
        .unwrap();
    }
    let signer = Signer::new();
    std::fs::write(
        dir.join("seed-metadata.ps1"),
        [
            &[0_u8][..],
            &sign_ps1(&signer, BODY, &[metadata_attr(4, &utf8("Palisade Tools"))]),
        ]
        .concat(),
    )
    .unwrap();
    let body = "class A {};\r\n";
    let style = |der: &[u8]| {
        block(
            der,
            "/* SIG # Begin signature block */",
            "/* SIG # End signature block */",
            "/* ",
            " */",
        )
    };
    let der = signer.signed_data(
        &sip_digest(format!("{body}{}", style(&[0])).as_bytes(), "mof"),
        POWERSHELL_SIP,
        0x0001_0000,
        &[],
        None,
    );
    std::fs::write(
        dir.join("seed-signed.mof"),
        [&[2_u8][..], format!("{body}{}", style(&der)).as_bytes()].concat(),
    )
    .unwrap();
}
