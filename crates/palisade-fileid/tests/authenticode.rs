//! Authenticode image hash tests (#47) cross-checked against independent `spec_stream` / `excluded_stream`.

#![allow(clippy::cast_possible_truncation, clippy::unwrap_used)]

mod common;

use common::*;
use palisade_fileid::authenticode::{
    AuthenticodeError, AuthenticodeStatus, HashRanges, HashScenario, NonConformance, PageHasher,
    PageLayout, RangeHasher, authenticode_hashes, hash_pe,
};
use palisade_fileid::hash::{AlgorithmSet, HashAlgorithm, MultiHasher, hash_bytes};
use palisade_fileid::pe::{self, DataDirectoryKind, FileRange, PeInfo, WarningKind};
use proptest::prelude::*;
use sha1::Sha1;
use sha2::{Digest as _, Sha256, Sha512};

fn put16(buf: &mut [u8], at: usize, v: u16) {
    buf[at..at + 2].copy_from_slice(&v.to_le_bytes());
}
fn put32(buf: &mut [u8], at: usize, v: u32) {
    buf[at..at + 4].copy_from_slice(&v.to_le_bytes());
}
fn get32(buf: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(buf[at..at + 4].try_into().unwrap())
}
fn sha256(bytes: &[u8]) -> Vec<u8> {
    Sha256::digest(bytes).to_vec()
}
fn sha1(bytes: &[u8]) -> Vec<u8> {
    Sha1::digest(bytes).to_vec()
}

/// Authenticode spec byte stream: headers minus CheckSum & Security dir entry, sorted non-empty sections, trailing data, 8-byte zero padding if unsigned.
fn spec_stream(data: &[u8], info: &PeInfo) -> Vec<u8> {
    let checksum = info.optional.checksum_offset as usize;
    let entry = info
        .data_directories
        .get(DataDirectoryKind::Security.index())
        .unwrap();
    let (entry_at, size_of_headers) = (
        entry.entry_offset as usize,
        info.optional.size_of_headers as usize,
    );
    let mut out = [
        &data[..checksum],
        &data[checksum + 4..entry_at],
        &data[entry_at + 8..size_of_headers],
    ]
    .concat();
    let mut sum = size_of_headers;

    let mut sections: Vec<_> = info
        .sections
        .iter()
        .filter(|s| s.size_of_raw_data != 0)
        .collect();
    sections.sort_by_key(|s| s.pointer_to_raw_data);
    for s in sections {
        let (start, len) = (s.pointer_to_raw_data as usize, s.size_of_raw_data as usize);
        out.extend_from_slice(&data[start..start + len]);
        sum += len;
    }

    let signed = entry.size != 0;
    let cert_size = if signed { entry.size as usize } else { 0 };
    if data.len() > sum {
        out.extend_from_slice(&data[sum..sum + (data.len() - sum - cert_size)]);
    }
    if !signed {
        out.extend(std::iter::repeat_n(0, (8 - data.len() % 8) % 8));
    }
    out
}

/// Whole file minus CheckSum, Security directory entry, and certificate table, plus unsigned padding.
fn excluded_stream(data: &[u8], info: &PeInfo) -> Vec<u8> {
    let checksum = info.optional.checksum_offset as usize;
    let entry = info
        .data_directories
        .get(DataDirectoryKind::Security.index())
        .map(|d| d.entry_offset as usize);
    let cert = info
        .certificate_table
        .map(|c| (c.offset as usize, (c.offset + c.size) as usize));
    let mut out: Vec<u8> = data
        .iter()
        .enumerate()
        .filter(|(i, _)| !(checksum..checksum + 4).contains(i))
        .filter(|(i, _)| !entry.is_some_and(|e| (e..e + 8).contains(i)))
        .filter(|(i, _)| !cert.is_some_and(|(s, e)| (s..e).contains(i)))
        .map(|(_, b)| *b)
        .collect();
    if cert.is_none() {
        out.extend(std::iter::repeat_n(0, (8 - data.len() % 8) % 8));
    }
    out
}

fn library(data: &[u8]) -> (Vec<u8>, Vec<u8>, AuthenticodeStatus) {
    let info = pe::parse(data).unwrap();
    let h = authenticode_hashes(data, &info, AlgorithmSet::EMPTY).unwrap();
    (
        h.sha256().unwrap().as_bytes().to_vec(),
        h.sha1().unwrap().as_bytes().to_vec(),
        h.status,
    )
}

fn sha256_of(data: &[u8]) -> Vec<u8> {
    library(data).0
}

fn assert_matches_spec(data: &[u8]) {
    let info = pe::parse(data).unwrap();
    let stream = spec_stream(data, &info);
    let (s256, s1, status) = library(data);
    assert_eq!(status, AuthenticodeStatus::Conformant);
    assert_eq!(s256, sha256(&stream), "SHA-256");
    assert_eq!(s1, sha1(&stream), "SHA-1");
    assert_eq!(stream, excluded_stream(data, &info));
}

fn sign(unsigned: &[u8], cert: &[u8], checksum: u32) -> Vec<u8> {
    let info = pe::parse(unsigned).unwrap();
    let entry = info
        .data_directories
        .get(DataDirectoryKind::Security.index())
        .unwrap()
        .entry_offset as usize;
    let mut out = unsigned.to_vec();
    while !out.len().is_multiple_of(8) {
        out.push(0);
    }
    let at = out.len() as u32;
    out.extend_from_slice(cert);
    put32(&mut out, entry, at);
    put32(&mut out, entry + 4, cert.len() as u32);
    put32(&mut out, info.optional.checksum_offset as usize, checksum);
    out
}

fn win_certificate(body_len: usize, fill: u8) -> Vec<u8> {
    let len = 8 + body_len;
    let mut out = vec![fill; len];
    put32(&mut out, 0, len as u32);
    put16(&mut out, 4, 0x0200);
    put16(&mut out, 6, 0x0002);
    out
}

fn three_sections() -> PeBuilder {
    PeBuilder::default()
        .section(
            ".data",
            (0..700_u32).map(|i| (i * 7) as u8).collect(),
            IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_WRITE,
        )
        .section(
            ".rdata",
            vec![0x5a; 0x200],
            IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ,
        )
}

fn fixtures() -> Vec<(&'static str, Vec<u8>)> {
    let mut rich = with_version(&VersionSpec {
        fixed: Some(fixed_info((1, 2, 3, 4), (1, 2, 0, 0))),
        tables: vec![("040904B0", all_standard_strings())],
        translations: vec![(0x0409, 0x04b0)],
    });
    rich.debug = Some(DebugSpec {
        pdb_guid: [7; 16],
        pdb_age: 2,
        pdb_path: "out\\tool.pdb".into(),
        repro: true,
        pogo: true,
    });
    rich.valid_checksum = true;
    let signed = PeBuilder {
        certificate: Some(win_certificate(64, 0x30)),
        ..three_sections()
    };
    let odd_overlay = PeBuilder {
        overlay: vec![0xee; 33],
        ..three_sections()
    }
    .build();
    vec![
        ("pe32+ unsigned", PeBuilder::default().build()),
        ("pe32 unsigned", PeBuilder::pe32().build()),
        ("rich", rich.build()),
        (
            "rich pe32",
            PeBuilder {
                pe32_plus: false,
                ..rich
            }
            .build(),
        ),
        ("three sections", three_sections().build()),
        ("signed", signed.build()),
        (
            "signed pe32",
            PeBuilder {
                pe32_plus: false,
                ..signed
            }
            .build(),
        ),
        ("unsigned, odd overlay", odd_overlay.clone()),
        (
            "signed after an overlay",
            sign(&odd_overlay, &win_certificate(100, 0x41), 0x1234_5678),
        ),
        (
            "empty section",
            PeBuilder::default()
                .section(".bss", Vec::new(), IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_WRITE)
                .section(".data", vec![1; 10], IMAGE_SCN_MEM_READ)
                .build(),
        ),
    ]
}

fn reasons(image: &[u8]) -> Vec<NonConformance> {
    let info = pe::parse(image).unwrap();
    let hashes = authenticode_hashes(image, &info, AlgorithmSet::EMPTY).unwrap();
    assert_eq!(
        hashes.sha256().unwrap().as_bytes(),
        sha256(&excluded_stream(image, &info))
    );
    hashes.status.reasons().to_vec()
}

#[test]
fn conformant_images_match_the_specification_steps() {
    for (name, image) in fixtures() {
        let info = pe::parse(&image).unwrap();
        assert!(
            authenticode_hashes(&image, &info, AlgorithmSet::EMPTY)
                .unwrap()
                .status
                .is_conformant(),
            "{name}"
        );
        assert_matches_spec(&image);
    }
}

#[test]
fn conformant_hashing_exclusions_padding_and_signing_invariance() {
    // Excluded regions are exactly CheckSum, Security entry, and certificate table.
    let img = PeBuilder {
        certificate: Some(win_certificate(40, 0x30)),
        ..PeBuilder::default()
    }
    .build();
    let info = pe::parse(&img).unwrap();
    let ranges = HashRanges::from_pe(&info);
    let (csum, entry, cert) = (
        info.optional.checksum_offset,
        info.data_directories[4].entry_offset,
        info.certificate_table.unwrap(),
    );
    assert_eq!(
        ranges.included(),
        [
            FileRange {
                offset: 0,
                size: csum
            },
            FileRange {
                offset: csum + 4,
                size: entry - csum - 4
            },
            FileRange {
                offset: entry + 8,
                size: cert.offset - entry - 8
            },
        ]
    );
    assert_eq!(
        (ranges.padding(), ranges.file_size()),
        (0, img.len() as u64)
    );

    // Signing and re-signing preserve Authenticode hash while changing flat hash.
    let unsigned = PeBuilder {
        overlay: vec![0xee; 33],
        ..three_sections()
    }
    .build();
    assert_eq!(unsigned.len() % 8, 1);
    let signed_img = sign(&unsigned, &win_certificate(200, 0x11), 0xdead_beef);
    assert_eq!(
        (library(&unsigned).0, library(&unsigned).1),
        (library(&signed_img).0, library(&signed_img).1)
    );
    assert_eq!(
        sha256_of(&signed_img),
        sha256_of(&sign(&unsigned, &win_certificate(1000, 0x22), 7))
    );
    assert_ne!(
        hash_bytes(&unsigned, AlgorithmSet::SHA256).digests,
        hash_bytes(&signed_img, AlgorithmSet::SHA256).digests
    );

    // Stripping certificate table preserves hash and conformance.
    let signed_cs = PeBuilder {
        certificate: Some(win_certificate(64, 0x30)),
        valid_checksum: true,
        ..three_sections()
    }
    .build();
    let sinfo = pe::parse(&signed_cs).unwrap();
    let mut stripped = signed_cs[..sinfo.certificate_table.unwrap().offset as usize].to_vec();
    let se = sinfo.data_directories[4].entry_offset as usize;
    put32(&mut stripped, se, 0);
    put32(&mut stripped, se + 4, 0);
    assert_eq!(sha256_of(&signed_cs), sha256_of(&stripped));
    assert_eq!(library(&stripped).2, AuthenticodeStatus::Conformant);

    // Unsigned 8-byte padding for all lengths mod 8.
    for extra in 0..16_usize {
        let img = PeBuilder {
            overlay: vec![0x99; extra],
            ..PeBuilder::default()
        }
        .build();
        let info = pe::parse(&img).unwrap();
        assert_eq!(
            HashRanges::from_pe(&info).padding() as usize,
            (8 - img.len() % 8) % 8
        );
        assert_eq!(
            authenticode_hashes(&img, &info, AlgorithmSet::EMPTY)
                .unwrap()
                .hashed_bytes
                % 8,
            4,
            "{extra}"
        );
        assert_matches_spec(&img);
    }

    // Overlay before certificate table is hashed.
    let cert = win_certificate(16, 0);
    let with_ov = PeBuilder {
        overlay: vec![0xee; 40],
        ..three_sections()
    }
    .build();
    assert_ne!(
        sha256_of(&sign(&three_sections().build(), &cert, 0)),
        sha256_of(&sign(&with_ov, &cert, 0))
    );

    // Sections out of table order are sorted by PointerToRawData and stay conformant.
    let b = PeBuilder::default()
        .section(".a", vec![0x11; 0x200], IMAGE_SCN_MEM_READ)
        .section(".b", vec![0x22; 0x200], IMAGE_SCN_MEM_READ);
    let mut swapped = b.build();
    let tbl = b.section_table_offset();
    let (p1, p2) = (get32(&swapped, tbl + 60), get32(&swapped, tbl + 100));
    put32(&mut swapped, tbl + 60, p2);
    put32(&mut swapped, tbl + 100, p1);
    assert_matches_spec(&swapped);
}

#[test]
fn algorithms_streaming_errors_and_non_pe() {
    let img = PeBuilder {
        certificate: Some(win_certificate(24, 1)),
        ..PeBuilder::default()
    }
    .build();
    let info = pe::parse(&img).unwrap();
    let stream = spec_stream(&img, &info);
    let all = authenticode_hashes(&img, &info, AlgorithmSet::ALL).unwrap();
    assert_eq!(all.digests.len(), 5);
    assert_eq!(
        all.get(HashAlgorithm::Sha512).unwrap().as_bytes(),
        Sha512::digest(&stream).as_slice()
    );
    assert_eq!(
        all.get(HashAlgorithm::Md5).unwrap().as_bytes(),
        hash_bytes(&stream, AlgorithmSet::MD5).digests[0].as_bytes()
    );
    let base = authenticode_hashes(&img, &info, AlgorithmSet::SHA384).unwrap();
    assert_eq!(
        base.digests
            .iter()
            .map(|d| d.algorithm())
            .collect::<Vec<_>>(),
        [
            HashAlgorithm::Sha256,
            HashAlgorithm::Sha1,
            HashAlgorithm::Sha384
        ]
    );
    assert_eq!(base.hashed_bytes, stream.len() as u64);

    // One-pass streaming with RangeHasher + PageHasher + MultiHasher.
    let signed_ov = fixtures().remove(8).1;
    let sinfo = pe::parse(&signed_ov).unwrap();
    let mut rh = RangeHasher::new(HashRanges::from_pe(&sinfo), AlgorithmSet::DEFAULT);
    let mut ph = PageHasher::new(
        PageLayout::from_pe(&sinfo).unwrap(),
        AlgorithmSet::SHA1 | AlgorithmSet::SHA256,
    )
    .unwrap();
    let mut flat = MultiHasher::new(AlgorithmSet::DEFAULT);
    for chunk in signed_ov.chunks(97) {
        rh.update(chunk);
        ph.update(chunk);
        flat.update(chunk);
    }
    assert_eq!(
        flat.finalize(),
        hash_bytes(&signed_ov, AlgorithmSet::DEFAULT)
    );
    let mut streamed = rh.finalize().unwrap();
    assert_eq!(streamed.page_hashes, None);
    streamed.page_hashes = Some(Ok(ph.finalize().unwrap()));
    assert_eq!(
        streamed,
        authenticode_hashes(&signed_ov, &sinfo, AlgorithmSet::MD5).unwrap()
    );

    // Wrong length input (short & long).
    let def = PeBuilder::default().build();
    let dinfo = pe::parse(&def).unwrap();
    assert_eq!(
        authenticode_hashes(&def[..def.len() - 1], &dinfo, AlgorithmSet::EMPTY),
        Err(AuthenticodeError::LengthMismatch {
            expected: def.len() as u64,
            actual: def.len() as u64 - 1
        })
    );
    let mut rh = RangeHasher::new(HashRanges::from_pe(&dinfo), AlgorithmSet::SHA256);
    rh.update(&def);
    rh.update(&[0]);
    assert!(matches!(
        rh.finalize(),
        Err(AuthenticodeError::LengthMismatch { .. })
    ));

    // Non-PE inputs vs valid PE via hash_pe, plus HashScenario::ALL.
    for bad in [&b""[..], b"#!/bin/sh\necho hi\n", &[0x4d, 0x5a, 0, 0]] {
        assert!(hash_pe(bad, AlgorithmSet::EMPTY).is_none());
    }
    assert_eq!(
        hash_pe(&def, AlgorithmSet::EMPTY)
            .unwrap()
            .sha256()
            .unwrap()
            .as_bytes(),
        sha256_of(&def)
    );
    assert_eq!(
        HashScenario::ALL,
        [HashScenario::UserMode, HashScenario::KernelMode]
    );
}

#[test]
fn non_conformant_certificate_tables_and_display() {
    // Data after certificate table.
    let trailing = PeBuilder {
        certificate: Some(win_certificate(32, 0x30)),
        overlay: vec![0xab; 13],
        ..PeBuilder::default()
    }
    .build();
    let cert = pe::parse(&trailing).unwrap().certificate_table.unwrap();
    assert_eq!(
        reasons(&trailing),
        [NonConformance::DataAfterCertificateTable {
            offset: cert.offset + cert.size,
            size: 13
        }]
    );
    let orig = PeBuilder {
        certificate: Some(win_certificate(32, 0x30)),
        ..PeBuilder::default()
    }
    .build();
    assert_ne!(sha256_of(&trailing), sha256_of(&orig));
    assert_eq!(
        NonConformance::DataAfterCertificateTable {
            offset: 0x800,
            size: 3
        }
        .to_string(),
        "3 bytes follow the certificate table at 0x800"
    );

    // Misaligned certificate table.
    let mut mis = PeBuilder {
        overlay: vec![0; 3],
        ..PeBuilder::default()
    }
    .build();
    let at = mis.len();
    assert_ne!(at % 8, 0);
    mis.extend_from_slice(&win_certificate(16, 0x30));
    let entry = PeBuilder::default().data_directory_offset(4);
    put32(&mut mis, entry, at as u32);
    put32(&mut mis, entry + 4, 24);
    assert_eq!(
        reasons(&mis),
        [NonConformance::CertificateTableMisaligned { offset: at as u64 }]
    );

    // Rejected certificate tables are hashed like unsigned.
    let base = PeBuilder::default().build();
    let text = pe::parse(&base).unwrap().sections[0].pointer_to_raw_data;
    for (offset, size, kind) in [
        (
            base.len() as u32,
            64,
            WarningKind::CertificateTableOutOfFile,
        ),
        (text, 16, WarningKind::CertificateTableOverlapsSection),
        (0x100, 16, WarningKind::CertificateTableInvalid),
        (0, 16, WarningKind::CertificateTableInvalid),
    ] {
        let mut img = base.clone();
        put32(&mut img, entry, offset);
        put32(&mut img, entry + 4, size);
        let info = pe::parse(&img).unwrap();
        assert!(info.certificate_table.is_none());
        assert_eq!(info.certificate_table_issue, Some(kind.clone()));
        assert_eq!(
            reasons(&img),
            [NonConformance::CertificateTableRejected {
                offset,
                size,
                reason: Some(kind)
            }],
            "({offset:#x}, {size})"
        );
        assert_eq!(sha256_of(&img), sha256_of(&base));
    }

    // Offset with zero size is treated as unsigned & conformant.
    let mut zero_sz = base.clone();
    put32(&mut zero_sz, entry, 0x600);
    assert!(reasons(&zero_sz).is_empty());
    assert_eq!(sha256_of(&zero_sz), sha256_of(&base));

    // Certificate table inside unaligned section data.
    let mut unal = base.clone();
    assert_eq!(unal.len(), 0x600);
    put32(
        &mut unal,
        PeBuilder::default().section_table_offset() + 20,
        0x401,
    );
    put32(&mut unal, OPT_OFFSET + 60, 0x401);
    unal.extend_from_slice(&win_certificate(8, 0x30));
    put32(&mut unal, entry, 0x600);
    put32(&mut unal, entry + 4, 16);
    assert!(pe::parse(&unal).unwrap().certificate_table.is_some());
    assert_eq!(
        reasons(&unal),
        [NonConformance::CertificateTableInsideSectionData {
            offset: 0x600,
            sections_end: 0x601
        }]
    );

    // No security directory entry (NumberOfRvaAndSizes = 4).
    let mut no_dir = base;
    put32(&mut no_dir, OPT_OFFSET + 108, 4);
    let info = pe::parse(&no_dir).unwrap();
    assert!(info.data_directories.len() < 5);
    assert_eq!(reasons(&no_dir), [NonConformance::NoSecurityDirectoryEntry]);
    assert_eq!(HashRanges::from_pe(&info).included().len(), 2);
}

#[test]
fn non_conformant_sections_and_headers() {
    // Section with zero pointer and non-zero raw size.
    let b = PeBuilder::default().section(".z", vec![0x33; 0x200], IMAGE_SCN_MEM_READ);
    let mut img = b.build();
    put32(&mut img, b.section_table_offset() + 60, 0);
    assert!(matches!(
        reasons(&img).as_slice(),
        [NonConformance::SectionNotContiguous {
            index: 1,
            pointer_to_raw_data: 0,
            ..
        }]
    ));

    // Gap between headers and sections, overlapping sections, and gap between sections.
    let tb = three_sections();
    let tbl = tb.section_table_offset();
    let mut gap_hdr = tb.build();
    put32(&mut gap_hdr, OPT_OFFSET + 60, 0x200);
    assert_eq!(
        reasons(&gap_hdr),
        [NonConformance::SectionNotContiguous {
            index: 0,
            expected: 0x200,
            pointer_to_raw_data: 0x400
        }]
    );

    let mut overlap = tb.build();
    let second = get32(&overlap, tbl + 60);
    put32(&mut overlap, tbl + 100, second);
    assert!(matches!(
        reasons(&overlap).as_slice(),
        [NonConformance::SectionNotContiguous { index: 2, .. }]
    ));

    let mut gap_sec = tb.build();
    put32(&mut gap_sec, tbl + 56, 0x200);
    assert!(matches!(
        reasons(&gap_sec).as_slice(),
        [NonConformance::SectionNotContiguous {
            index: 2,
            expected: 0x800,
            ..
        }]
    ));

    // Section past EOF, understated/overstated SizeOfHeaders, incomplete section table.
    let db = PeBuilder::default();
    let mut past = db.build();
    put32(&mut past, db.section_table_offset() + 16, 0x10_0000);
    assert_eq!(
        reasons(&past),
        [NonConformance::SectionOutOfFile { index: 0 }]
    );

    let mut small_hdr = db.build();
    put32(&mut small_hdr, OPT_OFFSET + 60, 0x100);
    assert!(matches!(
        reasons(&small_hdr).first(),
        Some(NonConformance::SizeOfHeadersTooSmall {
            size_of_headers: 0x100,
            ..
        })
    ));

    let mut big_hdr = db.build();
    put32(&mut big_hdr, OPT_OFFSET + 60, 0x10_0000);
    assert_eq!(
        reasons(&big_hdr).first(),
        Some(&NonConformance::HeadersOutOfFile {
            size_of_headers: 0x10_0000
        })
    );

    let mut incomp = db.build();
    put16(&mut incomp, COFF_OFFSET + 2, 2000);
    incomp.resize(0x400 + 2000 * 40, 0);
    assert!(
        reasons(&incomp).contains(&NonConformance::SectionTableIncomplete {
            declared: 2000,
            parsed: pe::MAX_SECTIONS as u16
        })
    );
}

fn hashed_offsets(image: &[u8]) -> Vec<usize> {
    HashRanges::from_pe(&pe::parse(image).unwrap())
        .included()
        .iter()
        .flat_map(|r| r.offset as usize..(r.offset + r.size) as usize)
        .collect()
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 256, ..ProptestConfig::default() })]

    #[test]
    fn invariant_under_the_excluded_regions(
        index in 0_usize..10,
        checksum in any::<u32>(),
        cert in proptest::collection::vec(any::<u8>(), 1..600),
        cert2 in proptest::collection::vec(any::<u8>(), 1..600),
    ) {
        let (_, image) = fixtures().swap_remove(index);
        let info = pe::parse(&image).unwrap();
        let unsigned = match info.certificate_table {
            Some(c) => {
                let mut out = image[..c.offset as usize].to_vec();
                let entry = info.data_directories[4].entry_offset as usize;
                put32(&mut out, entry, 0);
                put32(&mut out, entry + 4, 0);
                out
            }
            None => image.clone(),
        };
        let base = sha256_of(&unsigned);
        let mut rechecksummed = unsigned.clone();
        put32(&mut rechecksummed, info.optional.checksum_offset as usize, checksum);
        prop_assert_eq!(sha256_of(&rechecksummed), base.clone());
        prop_assert_eq!(sha256_of(&sign(&unsigned, &cert, checksum)), base.clone());
        prop_assert_eq!(sha256_of(&sign(&unsigned, &cert2, checksum ^ 1)), base);
    }

    #[test]
    fn any_other_byte_change_changes_the_hash(
        index in 0_usize..10,
        pick in any::<prop::sample::Index>(),
        mask in 1_u8..=255,
    ) {
        let (_, image) = fixtures().swap_remove(index);
        let offsets = hashed_offsets(&image);
        let mut changed = image.clone();
        changed[offsets[pick.index(offsets.len())]] ^= mask;

        let info = pe::parse(&image).unwrap();
        let mut hasher = RangeHasher::new(HashRanges::from_pe(&info), AlgorithmSet::SHA256);
        hasher.update(&changed);
        let digest = hasher.finalize().unwrap();
        let original = sha256_of(&image);
        prop_assert_ne!(digest.sha256().unwrap().as_bytes(), original.as_slice());
        if let Ok(info) = pe::parse(&changed) {
            let fresh = authenticode_hashes(&changed, &info, AlgorithmSet::EMPTY).unwrap();
            prop_assert_ne!(fresh.sha256().unwrap().as_bytes(), original.as_slice());
        }
    }

    #[test]
    fn independent_of_chunking(
        index in 0_usize..10,
        sizes in proptest::collection::vec(1_usize..300, 1..40),
    ) {
        let (_, image) = fixtures().swap_remove(index);
        let mut hasher = RangeHasher::new(HashRanges::from_pe(&pe::parse(&image).unwrap()), AlgorithmSet::SHA256);
        let mut rest = image.as_slice();
        for size in sizes.iter().cycle() {
            if rest.is_empty() { break; }
            let (chunk, tail) = rest.split_at((*size).min(rest.len()));
            hasher.update(chunk);
            rest = tail;
        }
        hasher.update(&[]);
        let streamed = hasher.finalize().unwrap();
        let expected = sha256_of(&image);
        prop_assert_eq!(streamed.sha256().unwrap().as_bytes(), expected.as_slice());
    }

    #[test]
    fn ranges_are_well_formed_on_mutated_images(
        index in 0_usize..10,
        writes in proptest::collection::vec((0_usize..0x600, any::<u32>()), 1..6),
        truncate in proptest::option::of(0_usize..0x2000),
    ) {
        let (_, mut image) = fixtures().swap_remove(index);
        for (at, value) in writes {
            if at + 4 <= image.len() { put32(&mut image, at, value); }
        }
        if let Some(len) = truncate { image.truncate(len); }
        let Ok(info) = pe::parse(&image) else { return Ok(()); };
        let ranges = HashRanges::from_pe(&info);
        let mut cursor = 0;
        for r in ranges.included() {
            prop_assert!(r.size > 0 && r.offset >= cursor);
            cursor = r.offset + r.size;
        }
        prop_assert!(cursor <= image.len() as u64 && ranges.padding() < 8);
        let hashes = authenticode_hashes(&image, &info, AlgorithmSet::EMPTY).unwrap();
        let ex = sha256(&excluded_stream(&image, &info));
        prop_assert_eq!(hashes.sha256().unwrap().as_bytes(), ex.as_slice());
        if hashes.status.is_conformant() {
            let sp = sha256(&spec_stream(&image, &info));
            prop_assert_eq!(hashes.sha256().unwrap().as_bytes(), sp.as_slice());
        }
    }
}
