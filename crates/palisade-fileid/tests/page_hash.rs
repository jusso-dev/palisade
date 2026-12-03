//! Page hash tests (#47) against osslsigncode fixtures in `tests/fixtures/page_hash`.

#![allow(clippy::cast_possible_truncation, clippy::unwrap_used)]

mod common;

use common::*;
use palisade_fileid::authenticode::{
    DigestAlgorithm, HashRanges, PAGE_SIZE, PageHashCheck, PageHashError, PageHasher, PageHashes,
    PageLayout, PageMismatchKind, SignatureStatus, VerifyOptions, authenticode_hashes,
    page_hash_table, page_hash_tables, verify_page_hashes, verify_pe, verify_signature_page_hashes,
};
use palisade_fileid::hash::{AlgorithmSet, HashAlgorithm};
use palisade_fileid::pe::{self, PeInfo};
use proptest::prelude::*;
use sha1::Sha1;
use sha2::{Digest as _, Sha256};

const FIXTURES: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures");

fn pattern(len: usize, seed: u8) -> Vec<u8> {
    (0..len)
        .map(|i| (i as u8).wrapping_mul(31).wrapping_add(seed))
        .collect()
}

fn fixture_images() -> Vec<(&'static str, PeBuilder)> {
    vec![
        ("default", PeBuilder::default()),
        (
            "multi",
            PeBuilder::default()
                .section(".data", pattern(9000, 7), IMAGE_SCN_CNT_INITIALIZED_DATA)
                .section(".bss", Vec::new(), IMAGE_SCN_CNT_INITIALIZED_DATA)
                .section(".tls", pattern(100, 3), IMAGE_SCN_CNT_INITIALIZED_DATA),
        ),
        (
            "pe32",
            PeBuilder::pe32().section(
                ".data",
                pattern(2 * PAGE_SIZE as usize, 1),
                IMAGE_SCN_CNT_INITIALIZED_DATA,
            ),
        ),
    ]
}

fn builder(name: &str) -> PeBuilder {
    fixture_images()
        .into_iter()
        .find(|(n, _)| *n == name)
        .unwrap()
        .1
}

fn fixture(name: &str) -> Vec<u8> {
    std::fs::read(format!("{FIXTURES}/{name}")).unwrap()
}

fn pkcs7_entry(data: &[u8]) -> Vec<u8> {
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

fn signed(name: &str, blob: &str) -> Vec<u8> {
    PeBuilder {
        certificate: Some(pkcs7_entry(&fixture(blob))),
        ..builder(name)
    }
    .build()
}

fn signed_table(image: &[u8]) -> PageHashes {
    let report = verify_pe(image, &VerifyOptions::default()).unwrap();
    assert_eq!(report.signatures.len(), 1, "{report:#?}");
    assert_eq!(
        report.signatures[0].status,
        SignatureStatus::Valid,
        "{:#?}",
        report.signatures[0]
    );
    report.signatures[0].page_hashes.clone().unwrap()
}

/// Independent page hash table: header page minus excluded fields, each section's 4 KiB zero-padded pages, trailing zero entry.
fn reference_table<D: sha2::Digest>(data: &[u8], info: &PeInfo) -> Vec<(u32, Vec<u8>)> {
    let page = PAGE_SIZE as usize;
    let hash = |bytes: &[u8], span: usize| {
        let mut h = D::new();
        h.update(bytes);
        h.update(vec![0_u8; page - span]);
        h.finalize().to_vec()
    };
    let checksum = info.optional.checksum_offset as usize;
    let entry = info.data_directories[4].entry_offset as usize;
    let headers = info.optional.size_of_headers as usize;
    let first = [
        &data[..checksum],
        &data[checksum + 4..entry],
        &data[entry + 8..headers],
    ]
    .concat();
    let mut out = vec![(0, hash(&first, headers))];
    let mut end = headers;
    for s in info.sections.iter().filter(|s| s.size_of_raw_data != 0) {
        let start = s.pointer_to_raw_data as usize;
        end = start + s.size_of_raw_data as usize;
        for at in (start..end).step_by(page) {
            let bytes = &data[at..end.min(at + page)];
            out.push((at as u32, hash(bytes, bytes.len())));
        }
    }
    out.push((end as u32, vec![0; <D as sha2::Digest>::output_size()]));
    out
}

fn entries(table: &PageHashes) -> Vec<(u32, Vec<u8>)> {
    table.entries().map(|(o, d)| (o, d.to_vec())).collect()
}

#[test]
fn tables_match_signer_shape_and_header_invariance() {
    for (name, blob, alg) in [
        (
            "default",
            "authenticode/rsa2048-page-hashes.p7",
            HashAlgorithm::Sha256,
        ),
        ("default", "page_hash/default-sha1.p7", HashAlgorithm::Sha1),
        ("multi", "page_hash/multi-sha256.p7", HashAlgorithm::Sha256),
        ("multi", "page_hash/multi-sha1.p7", HashAlgorithm::Sha1),
        ("pe32", "page_hash/pe32-sha256.p7", HashAlgorithm::Sha256),
    ] {
        let image = signed(name, blob);
        let info = pe::parse(&image).unwrap();
        let theirs = signed_table(&image);
        assert_eq!(theirs.algorithm, alg, "{blob}");
        let ours = page_hash_table(&image, &info, alg).unwrap();
        assert_eq!(entries(&ours), entries(&theirs), "{blob}");
        let reference = match alg {
            HashAlgorithm::Sha1 => reference_table::<Sha1>(&image, &info),
            _ => reference_table::<Sha256>(&image, &info),
        };
        assert_eq!(entries(&ours), reference, "{blob}");
        assert_eq!(
            verify_page_hashes(&image, &info, &theirs),
            PageHashCheck::Match,
            "{blob}"
        );
    }

    // Table shape and header invariance across signing.
    let unsigned = builder("multi").build();
    let before = page_hash_tables(&unsigned, &pe::parse(&unsigned).unwrap()).unwrap();
    let image = signed("multi", "page_hash/multi-sha256.p7");
    let info = pe::parse(&image).unwrap();
    let after = page_hash_tables(&image, &info).unwrap();
    assert_eq!(before, after);
    assert!(before.sha1.is_some() && before.sha256.is_some());

    let table = after.sha256.unwrap();
    let offsets: Vec<u32> = table.entries().map(|(o, _)| o).collect();
    assert_eq!(offsets, [0x0, 0x400, 0x600, 0x1600, 0x2600, 0x2a00, 0x2c00]);
    assert_eq!(table.len(), offsets.len());
    assert!(table.entries().last().unwrap().1.iter().all(|b| *b == 0));
    assert_eq!(
        PageLayout::from_pe(&info).unwrap().entry_count(),
        offsets.len()
    );
}

#[test]
fn verification_mismatches_exclusions_and_signature_gating() {
    // Patched section page.
    let mut image = signed("multi", "page_hash/multi-sha256.p7");
    let info = pe::parse(&image).unwrap();
    let table = signed_table(&image);
    image[0x1600 + 10] ^= 0xff;
    let PageHashCheck::Mismatch(m) = verify_page_hashes(&image, &info, &table) else {
        panic!("expected mismatch")
    };
    assert_eq!((m.index, m.offset), (3, 0x1600));
    assert!(matches!(m.kind, PageMismatchKind::Digest { .. }));
    let sig = &verify_pe(&image, &VerifyOptions::default())
        .unwrap()
        .signatures[0];
    assert_eq!(sig.status, SignatureStatus::DigestMismatch);
    assert!(
        matches!(verify_signature_page_hashes(&image, &info, sig), Some(PageHashCheck::Mismatch(m)) if m.offset == 0x1600)
    );

    // Patched header at offset 0.
    let mut def = signed("default", "authenticode/rsa2048-page-hashes.p7");
    let def_table = signed_table(&def);
    def[0x80] ^= 1;
    assert!(matches!(
        verify_page_hashes(&def, &pe::parse(&def).unwrap(), &def_table),
        PageHashCheck::Mismatch(m) if m.index == 0 && m.offset == 0
    ));

    // Excluded fields (checksum) do not affect pages.
    let mut clean = signed("multi", "page_hash/multi-sha256.p7");
    let csum = builder("multi").checksum_offset();
    clean[csum..csum + 4].copy_from_slice(&[0xde, 0xad, 0xbe, 0xef]);
    assert_eq!(
        verify_page_hashes(&clean, &pe::parse(&clean).unwrap(), &table),
        PageHashCheck::Match
    );

    // Table shape mismatches + malformed trailing byte.
    let record = 4 + 32;
    let short = PageHashes {
        table: table.table[..table.table.len() - record].to_vec(),
        ..table.clone()
    };
    assert!(matches!(
        verify_page_hashes(&clean, &info, &short),
        PageHashCheck::Mismatch(m) if m.kind == PageMismatchKind::MissingEntry && m.index == table.len() - 1
    ));
    let mut long = table.clone();
    long.table.extend_from_slice(&table.table[..record]);
    assert!(matches!(
        verify_page_hashes(&clean, &info, &long),
        PageHashCheck::Mismatch(m) if m.kind == PageMismatchKind::ExtraEntry && m.index == table.len()
    ));
    let mut moved = table.clone();
    moved.table[record..record + 4].copy_from_slice(&0x500_u32.to_le_bytes());
    assert!(matches!(
        verify_page_hashes(&clean, &info, &moved),
        PageHashCheck::Mismatch(m) if m.index == 1 && m.offset == 0x500 && m.kind == PageMismatchKind::Offset { actual: 0x400 }
    ));
    let mut malformed = table.clone();
    malformed.table.push(0);
    assert_eq!(
        malformed.len(),
        PageLayout::from_pe(&info).unwrap().entry_count()
    );
    assert_eq!(
        verify_page_hashes(&clean, &info, &malformed),
        PageHashCheck::Unavailable(PageHashError::MalformedTable {
            len: malformed.table.len()
        })
    );

    // Bad, weak, non-conformant, or tableless signatures.
    let mut bad_blob = fixture("page_hash/multi-sha256.p7");
    *bad_blob.last_mut().unwrap() ^= 1;
    let bad_img = PeBuilder {
        certificate: Some(pkcs7_entry(&bad_blob)),
        ..builder("multi")
    }
    .build();
    let bad_sig = &verify_pe(&bad_img, &VerifyOptions::default())
        .unwrap()
        .signatures[0];
    assert!(
        matches!(bad_sig.status, SignatureStatus::BadSignature(_)),
        "{bad_sig:#?}"
    );
    assert!(bad_sig.page_hashes.is_some());
    assert_eq!(
        verify_signature_page_hashes(&bad_img, &pe::parse(&bad_img).unwrap(), bad_sig),
        Some(PageHashCheck::SignatureNotValid)
    );

    let no_tbl = PeBuilder {
        certificate: Some(pkcs7_entry(&fixture("authenticode/rsa2048-sha256.p7"))),
        ..PeBuilder::default()
    }
    .build();
    let no_tbl_rep = verify_pe(&no_tbl, &VerifyOptions::default()).unwrap();
    assert_eq!(
        verify_signature_page_hashes(
            &no_tbl,
            &pe::parse(&no_tbl).unwrap(),
            &no_tbl_rep.signatures[0]
        ),
        None
    );

    let mut sig = verify_pe(&clean, &VerifyOptions::default())
        .unwrap()
        .signatures[0]
        .clone();
    for status in [
        SignatureStatus::WeakAlgorithm(DigestAlgorithm::Md5),
        SignatureStatus::NonConformantImage,
    ] {
        sig.status = status;
        assert_eq!(
            verify_signature_page_hashes(&clean, &info, &sig),
            Some(PageHashCheck::SignatureNotValid)
        );
    }
}

#[test]
fn unavailable_tables_and_error_cases() {
    // Non-conformant image (overlay after certificate table).
    let non_conf = PeBuilder {
        certificate: Some(pkcs7_entry(&fixture("authenticode/rsa2048-page-hashes.p7"))),
        overlay: vec![1, 2, 3, 4, 5, 6, 7, 8],
        ..PeBuilder::default()
    }
    .build();
    let nc_info = pe::parse(&non_conf).unwrap();
    assert!(
        matches!(page_hash_tables(&non_conf, &nc_info), Err(PageHashError::NonConformantImage(ref r)) if !r.is_empty())
    );
    let nc_table = verify_pe(&non_conf, &VerifyOptions::default())
        .unwrap()
        .signatures[0]
        .page_hashes
        .clone()
        .unwrap();
    assert!(matches!(
        verify_page_hashes(&non_conf, &nc_info, &nc_table),
        PageHashCheck::Unavailable(PageHashError::NonConformantImage(_))
    ));
    assert!(matches!(
        authenticode_hashes(&non_conf, &nc_info, AlgorithmSet::EMPTY)
            .unwrap()
            .page_hashes,
        Some(Err(PageHashError::NonConformantImage(_)))
    ));

    // Headers larger than one page + multi-page DOS stub before PE header.
    let base = PeBuilder::default().build();
    let base_info = pe::parse(&base).unwrap();
    let soh = base_info.optional.offset as usize + 60;
    let ptr = base_info.sections[0].header_offset as usize + 20;
    let mut big = base[..0x400].to_vec();
    big.resize(0x1200, 0);
    big.extend_from_slice(&base[0x400..]);
    big[soh..soh + 4].copy_from_slice(&0x1200_u32.to_le_bytes());
    big[ptr..ptr + 4].copy_from_slice(&0x1200_u32.to_le_bytes());
    let big_info = pe::parse(&big).unwrap();
    assert!(HashRanges::from_pe(&big_info).status().is_conformant());
    assert_eq!(
        page_hash_tables(&big, &big_info).unwrap_err(),
        PageHashError::HeadersLargerThanPage {
            size_of_headers: 0x1200
        }
    );
    let (csum, sec) = (
        big_info.optional.checksum_offset as usize,
        big_info.data_directories[4].entry_offset as usize,
    );
    let first_page = [&big[..csum], &big[csum + 4..sec], &big[sec + 8..4096]].concat();
    let hashes = authenticode_hashes(&big, &big_info, AlgorithmSet::EMPTY).unwrap();
    assert_eq!(
        hashes.page_sha256().unwrap().as_bytes(),
        &Sha256::digest(&first_page)[..]
    );
    assert_eq!(
        hashes.page_sha1().unwrap().as_bytes(),
        &Sha1::digest(&first_page)[..]
    );

    let pe_off = big_info.e_lfanew as usize;
    let mut stub = big[..pe_off].to_vec();
    stub.resize(pe_off + 4096, 0x5a);
    stub.extend_from_slice(&big[pe_off..]);
    stub[60..64].copy_from_slice(&((pe_off + 4096) as u32).to_le_bytes());
    stub[soh + 4096..soh + 4100].copy_from_slice(&0x2200_u32.to_le_bytes());
    stub[ptr + 4096..ptr + 4100].copy_from_slice(&0x2200_u32.to_le_bytes());
    let stub_hashes =
        authenticode_hashes(&stub, &pe::parse(&stub).unwrap(), AlgorithmSet::EMPTY).unwrap();
    assert_eq!(
        stub_hashes.page_sha256().unwrap().as_bytes(),
        &Sha256::digest(&stub[..4096])[..]
    );
    assert_eq!(
        stub_hashes.page_sha1().unwrap().as_bytes(),
        &Sha1::digest(&stub[..4096])[..]
    );

    // Sections out of file order.
    let mut swapped = builder("multi").build();
    let sw_info = pe::parse(&swapped).unwrap();
    let (a, b) = (
        sw_info.sections[0].header_offset as usize,
        sw_info.sections[1].header_offset as usize,
    );
    let (s0, s1) = (swapped[a..a + 40].to_vec(), swapped[b..b + 40].to_vec());
    swapped[a..a + 40].copy_from_slice(&s1);
    swapped[b..b + 40].copy_from_slice(&s0);
    let sw_info = pe::parse(&swapped).unwrap();
    assert!(HashRanges::from_pe(&sw_info).status().is_conformant());
    assert_eq!(
        page_hash_tables(&swapped, &sw_info).unwrap_err(),
        PageHashError::SectionsNotInFileOrder
    );

    // Unsupported algorithms, wrong input length, and section past 4 GiB.
    for alg in [
        HashAlgorithm::Md5,
        HashAlgorithm::Sha384,
        HashAlgorithm::Sha512,
    ] {
        assert_eq!(
            page_hash_table(&base, &base_info, alg).unwrap_err(),
            PageHashError::UnsupportedAlgorithm(alg)
        );
    }
    let layout = PageLayout::from_pe(&base_info).unwrap();
    assert!(PageHasher::new(layout.clone(), AlgorithmSet::SHA384).is_err());
    let mut short = PageHasher::new(layout, AlgorithmSet::SHA256).unwrap();
    short.update(&base[..base.len() - 1]);
    assert_eq!(
        short.finalize().unwrap_err(),
        PageHashError::LengthMismatch {
            expected: base.len() as u64,
            actual: base.len() as u64 - 1
        }
    );

    let mut huge = base_info;
    let size = u32::MAX - 0x3ff;
    huge.sections[0].size_of_raw_data = size;
    huge.file_size = 0x400 + u64::from(size);
    assert!(HashRanges::from_pe(&huge).status().is_conformant());
    assert_eq!(
        PageLayout::from_pe(&huge).unwrap_err(),
        PageHashError::OffsetTooLarge {
            offset: 0x1_0000_0000
        }
    );
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]

    #[test]
    fn chunking_does_not_matter(chunk in 1_usize..9000) {
        let image = signed("multi", "page_hash/multi-sha256.p7");
        let info = pe::parse(&image).unwrap();
        let whole = page_hash_tables(&image, &info).unwrap();
        let mut hasher = PageHasher::new(PageLayout::from_pe(&info).unwrap(), AlgorithmSet::SHA1 | AlgorithmSet::SHA256).unwrap();
        for part in image.chunks(chunk) { hasher.update(part); }
        prop_assert_eq!(hasher.finalize().unwrap(), whole);
    }

    #[test]
    fn mutated_images_match_the_reference(
        edits in proptest::collection::vec((0_usize..0x400, any::<u32>()), 1..4),
    ) {
        let mut image = builder("multi").build();
        for (at, value) in edits {
            let at = at.min(image.len() - 4);
            image[at..at + 4].copy_from_slice(&value.to_le_bytes());
        }
        let Ok(info) = pe::parse(&image) else { return Ok(()); };
        if let Ok(tables) = page_hash_tables(&image, &info) {
            prop_assert_eq!(entries(tables.sha256.as_ref().unwrap()), reference_table::<Sha256>(&image, &info));
        }
    }
}

/// Writes unsigned fixture images for `tests/fixtures/page_hash/generate.sh`.
#[test]
#[ignore = "writes files; run by tests/fixtures/page_hash/generate.sh"]
fn write_page_hash_images() {
    let dir = std::env::var_os("PALISADE_PAGE_HASH_IMAGES").expect("set PALISADE_PAGE_HASH_IMAGES");
    let dir = std::path::Path::new(&dir);
    std::fs::create_dir_all(dir).unwrap();
    for (name, b) in fixture_images() {
        std::fs::write(dir.join(format!("{name}.exe")), b.build()).unwrap();
    }
}
