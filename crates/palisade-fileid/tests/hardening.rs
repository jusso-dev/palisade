//! Regression tests for PE parser differentials: RVA mapping, section bounds,
//! resource tree lookups, certificate/overlay bounds, and version blocks.

#![allow(clippy::cast_possible_truncation, clippy::unwrap_used)]

mod common;

use common::*;
use palisade_fileid::pe::version::{
    FileVersionQuad, LanguageSelection, MAX_STRING_TABLES, MAX_TRANSLATIONS, VersionField,
    VersionIssueKind, parse_version_info,
};
use palisade_fileid::pe::{
    self, DataDirectoryKind, MAX_KEPT_RESOURCES, MAX_RESOURCE_ENTRIES, MAX_WARNINGS, ParseOptions,
    ResourceId, WarningKind, resource_type,
};

const DIR: u32 = 0x8000_0000;
const RSRC_RVA: u32 = 0x2000;

fn put16(buf: &mut [u8], at: usize, v: u16) {
    buf[at..at + 2].copy_from_slice(&v.to_le_bytes());
}
fn put32(buf: &mut [u8], at: usize, v: u32) {
    buf[at..at + 4].copy_from_slice(&v.to_le_bytes());
}
fn put_pair(buf: &mut [u8], at: usize, a: u32, b: u32) {
    put32(buf, at, a);
    put32(buf, at + 4, b);
}
fn put_dir(buf: &mut Vec<u8>, at: usize, named: u16, entries: &[(u32, u32)]) {
    let end = at + 16 + 8 * entries.len();
    if buf.len() < end {
        buf.resize(end, 0);
    }
    put16(buf, at + 12, named);
    put16(
        buf,
        at + 14,
        u16::try_from(entries.len() - usize::from(named)).unwrap(),
    );
    for (i, &(name, target)) in entries.iter().enumerate() {
        put_pair(buf, at + 16 + 8 * i, name, target);
    }
}
fn put_data_entry(buf: &mut Vec<u8>, at: usize, rva: u32, size: u32) {
    if buf.len() < at + 16 {
        buf.resize(at + 16, 0);
    }
    put_pair(buf, at, rva, size);
}
fn put_name(buf: &mut Vec<u8>, at: usize, name: &str) {
    let units: Vec<u16> = name.encode_utf16().collect();
    let end = at + 2 + 2 * units.len();
    if buf.len() < end {
        buf.resize(end, 0);
    }
    put16(buf, at, units.len() as u16);
    for (i, &u) in units.iter().enumerate() {
        put16(buf, at + 2 + 2 * i, u);
    }
}
fn put_blob(buf: &mut Vec<u8>, entry_at: usize, at: usize, blob: &[u8]) {
    if buf.len() < at + blob.len() {
        buf.resize(at + blob.len(), 0);
    }
    buf[at..at + blob.len()].copy_from_slice(blob);
    put_data_entry(buf, entry_at, RSRC_RVA + at as u32, blob.len() as u32);
}
fn parse_tree(tree: Vec<u8>) -> pe::PeInfo {
    let b = PeBuilder::default().section(
        ".rsrc",
        tree,
        IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ,
    );
    let mut img = b.build();
    put_pair(&mut img, b.data_directory_offset(2), RSRC_RVA, 0x100);
    pe::parse(&img).unwrap()
}
fn parse_leaves(resources: Vec<Leaf>) -> pe::PeInfo {
    pe::parse(
        &PeBuilder {
            resources,
            ..PeBuilder::default()
        }
        .build(),
    )
    .unwrap()
}
fn version_spec(name: &str, file: (u16, u16, u16, u16)) -> VersionSpec<'_> {
    VersionSpec {
        fixed: Some(fixed_info(file, file)),
        tables: vec![("040904B0", vec![string("OriginalFilename", name)])],
        translations: vec![(0x0409, 0x04b0)],
    }
}
fn version_blob(name: &str, file: (u16, u16, u16, u16)) -> Vec<u8> {
    version_spec(name, file).build()
}
fn ver_leaf(name_id: u16, lang: u16, name: &str, file: (u16, u16, u16, u16)) -> Leaf {
    Leaf {
        type_id: resource_type::VERSION,
        name_id,
        lang,
        data: version_blob(name, file),
    }
}
fn has_warn(info: &pe::PeInfo, kind: WarningKind) -> bool {
    info.parse_warnings.iter().any(|w| w.kind == kind)
}
fn original_name(info: &pe::PeInfo) -> Option<&str> {
    info.version_info
        .as_ref()?
        .get(VersionField::OriginalFileName)
}
fn ver_tree_shell() -> Vec<u8> {
    let mut tree = Vec::new();
    put_dir(
        &mut tree,
        0,
        0,
        &[(u32::from(resource_type::VERSION), DIR | 0x100)],
    );
    put_dir(&mut tree, 0x100, 0, &[(1, DIR | 0x200)]);
    tree
}
fn version_tree(root_entries: &[(u32, u32)]) -> Vec<u8> {
    let blob = version_blob("tree.exe", (4, 3, 2, 1));
    let mut tree = Vec::new();
    put_dir(&mut tree, 0, 0, root_entries);
    put_dir(&mut tree, 0x100, 0, &[(1, DIR | 0x200)]);
    put_dir(&mut tree, 0x200, 0, &[(0x0409, 0x300)]);
    put_data_entry(&mut tree, 0x300, RSRC_RVA + 0x400, blob.len() as u32);
    tree.resize(0x400, 0);
    tree.extend_from_slice(&blob);
    tree
}
fn lang_table(key: &str, name: &str) -> Vec<u8> {
    block(key, &[], 0, 1, &[string("OriginalFilename", name)])
}
fn sfi(tables: &[Vec<u8>]) -> Vec<u8> {
    block("StringFileInfo", &[], 0, 1, tables)
}
fn ver_root(children: &[Vec<u8>]) -> Vec<u8> {
    block("VS_VERSION_INFO", &[], 0, 0, children)
}
fn translation_block(pairs: &[(u16, u16)]) -> Vec<u8> {
    let val: Vec<u8> = pairs
        .iter()
        .flat_map(|(l, c)| l.to_le_bytes().into_iter().chain(c.to_le_bytes()))
        .collect();
    block(
        "VarFileInfo",
        &[],
        0,
        1,
        &[block("Translation", &val, val.len() as u16, 0, &[])],
    )
}
fn tables_with_winner_at(winner: usize, total: usize) -> Vec<u8> {
    let tables: Vec<_> = (0..total)
        .map(|i| {
            if i == winner {
                lang_table("040C04B0", "french.exe")
            } else {
                lang_table("040904B0", "english.exe")
            }
        })
        .collect();
    ver_root(&[sfi(&tables), translation_block(&[(0x040c, 0x04b0)])])
}

#[test]
fn rva_mapping_and_section_bounds() {
    // Virtual-only `.bss` section must not map to file offset 0.
    let mut b = PeBuilder::default();
    b.sections.push(SectionSpec {
        name: *b".bss\0\0\0\0",
        data: Vec::new(),
        virtual_size: Some(0x1000),
        characteristics: IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_WRITE,
    });
    let mut img = b.build();
    put_pair(&mut img, b.data_directory_offset(2), 0x2000, 0x10);
    let info = pe::parse(&img).unwrap();
    assert!(
        info.resources.is_none()
            && has_warn(
                &info,
                WarningKind::DirectoryNotMapped(DataDirectoryKind::Resource)
            )
    );
    assert_eq!(
        (
            info.rva_to_offset(0x2000, 0),
            info.rva_to_offset(0x2000, 16)
        ),
        (None, None)
    );

    // Zero-length and boundary ranges on default PE (`.text` RVA 0x1000, raw 0x200, headers 0x400).
    let base = PeBuilder::default().build();
    let info = pe::parse(&base).unwrap();
    for (rva, len, want) in [
        (0x11ff, 0, Some(0x5ff)),
        (0x11ff, 1, Some(0x5ff)),
        (0x1200, 0, None),
        (0x11ff, 2, None),
        (0x3ff, 0, Some(0x3ff)),
        (0x400, 0, None),
        (0x1800, 0, None),
    ] {
        assert_eq!(info.rva_to_offset(rva, len), want, "({rva:#x}, {len})");
    }
    assert!(info.section_for_rva(0x1800).is_some());

    // RVA mapping stops at end of truncated input (both section and header branches).
    for (cut, cases) in [
        (
            0x410_usize,
            &[
                (0x100f_u32, 1_u32, Some(0x40f_u64)),
                (0x1000, 0x10, Some(0x400)),
                (0x1010, 1, None),
                (0x1000, 0x11, None),
                (0x1010, 0, None),
            ][..],
        ),
        (
            0x300,
            &[
                (0x2ff, 1, Some(0x2ff)),
                (0x300, 0, None),
                (0x2f0, 0x20, None),
            ][..],
        ),
    ] {
        let info = pe::parse(&base[..cut]).unwrap();
        for &(rva, len, want) in cases {
            assert_eq!(info.rva_to_offset(rva, len), want);
        }
    }

    // Metadata-only parsing still checks section bounds and skips entropy.
    let info = pe::parse_with(&base[..0x500], &ParseOptions::metadata_only()).unwrap();
    assert!(
        has_warn(&info, WarningKind::SectionDataOutOfFile { index: 0 })
            && info.sections[0].entropy.is_none()
    );

    // Sections overflowing 32-bit RVA space are ignored; ending at 2^32 exactly is mapped.
    let b = PeBuilder::default();
    let header = b.section_table_offset();
    let mut img = b.build();
    put_pair(&mut img, header + 8, 0x2000, 0xffff_f000);
    let info = pe::parse(&img).unwrap();
    assert!(
        info.section_for_rva(0xffff_f000).is_none() && info.rva_to_offset(0xffff_f000, 1).is_none()
    );
    put32(&mut img, header + 8, 0x1000);
    let info = pe::parse(&img).unwrap();
    assert_eq!(info.section_for_rva(0xffff_ffff).unwrap().name, ".text");
    assert_eq!(info.rva_to_offset(0xffff_f000, 0x200), Some(0x400));

    // VirtualSize 0 spans SizeOfRawData rounded up to SectionAlignment.
    let mut img = b.build();
    put32(&mut img, header + 8, 0);
    let info = pe::parse(&img).unwrap();
    assert_eq!(info.section_for_rva(0x1fff).unwrap().name, ".text");
    assert_eq!(
        (info.rva_to_offset(0x11ff, 1), info.rva_to_offset(0x1200, 1)),
        (Some(0x5ff), None)
    );
}

#[test]
fn section_raw_data_alignment_and_shadowing() {
    // Oversized SizeOfRawData on `.text` must not shadow `.rsrc`.
    let b = with_version(&version_spec("real.exe", (2, 0, 0, 0)));
    let mut img = b.build();
    let honest = pe::parse(&img).unwrap();
    let rsrc_off = honest.sections[1].pointer_to_raw_data;
    assert_eq!(honest.sections[1].virtual_address, 0x2000);
    put32(&mut img, b.section_table_offset() + 16, 0x2000);
    let info = pe::parse(&img).unwrap();
    assert_eq!(info.section_for_rva(0x2000).unwrap().name, ".rsrc");
    assert_eq!(info.rva_to_offset(0x2000, 16), Some(u64::from(rsrc_off)));
    let v = info.version_info.as_ref().unwrap();
    assert_eq!(
        (v.get(VersionField::OriginalFileName), v.file_version()),
        (Some("real.exe"), Some(FileVersionQuad(2, 0, 0, 0)))
    );

    // With FileAlignment 0x200, PointerToRawData rounds down to a 512-byte sector.
    let mut img = with_version(&version_spec("real.exe", (1, 0, 0, 0))).build();
    let info = pe::parse(&img).unwrap();
    let rsrc_idx = info
        .sections
        .iter()
        .position(|s| s.name == ".rsrc")
        .unwrap();
    let rsrc = info.sections[rsrc_idx].clone();
    assert_eq!(rsrc.pointer_to_raw_data % 0x200, 0);
    put32(
        &mut img,
        rsrc.header_offset as usize + 20,
        rsrc.pointer_to_raw_data + 0x80,
    );
    let info = pe::parse(&img).unwrap();
    assert_eq!(
        (
            info.rva_to_offset(rsrc.virtual_address, 16),
            original_name(&info)
        ),
        (Some(u64::from(rsrc.pointer_to_raw_data)), Some("real.exe"))
    );
    assert_eq!(
        info.sections[rsrc_idx].file_data(FILE_ALIGNMENT),
        Some((rsrc.pointer_to_raw_data, rsrc.size_of_raw_data))
    );
    assert_eq!(
        info.sections[rsrc_idx].file_data(0x80),
        Some((rsrc.pointer_to_raw_data + 0x80, rsrc.size_of_raw_data))
    );

    // PointerToRawData == 0 has no file data, no entropy, and overlay starts at SizeOfHeaders.
    let b = PeBuilder {
        overlay: vec![0xdd; 40],
        ..PeBuilder::default()
    };
    let mut img = b.build();
    assert!(pe::parse(&img).unwrap().overlay.is_some());
    put_pair(&mut img, b.section_table_offset() + 16, 0x2000, 0);
    let info = pe::parse(&img).unwrap();
    assert_eq!(
        (
            info.sections[0].file_data(FILE_ALIGNMENT),
            info.sections[0].entropy
        ),
        (None, None)
    );
    assert!(info.rva_to_offset(0x1000, 1).is_none() && info.section_for_rva(0x1000).is_some());
    assert_eq!(info.overlay.unwrap().offset, u64::from(SIZE_OF_HEADERS));

    // A section past EOF does not hide an overlay after earlier sections.
    let b = PeBuilder {
        overlay: vec![0xee; 48],
        ..PeBuilder::default()
    }
    .section(".far", vec![1; 0x200], IMAGE_SCN_MEM_READ);
    let mut img = b.build();
    let len = img.len() as u64;
    put32(&mut img, b.section_table_offset() + 60, 0x10_0000);
    let info = pe::parse(&img).unwrap();
    assert!(has_warn(
        &info,
        WarningKind::SectionDataOutOfFile { index: 1 }
    ));
    let ov = info.overlay.unwrap();
    assert_eq!((ov.offset, ov.offset + ov.size), (0x600, len));
}

#[test]
fn certificate_table_headers_and_debug_hardening() {
    // Half-zero or in-header certificate entries are rejected; overlay stays intact.
    let b = PeBuilder {
        overlay: vec![0xcc; 64],
        ..PeBuilder::default()
    };
    let clean = b.build();
    let cert_dir = b.data_directory_offset(4);
    for (offset, size) in [(clean.len() as u32, 0), (0, 64), (0x10, 64)] {
        let mut img = clean.clone();
        put_pair(&mut img, cert_dir, offset, size);
        let info = pe::parse(&img).unwrap();
        assert!(
            info.certificate_table.is_none()
                && has_warn(&info, WarningKind::CertificateTableInvalid),
            "({offset:#x}, {size})"
        );
        assert_eq!(info.overlay.unwrap().size, 64);
    }

    // Certificate table overlapping section data is rejected.
    let b = PeBuilder {
        certificate: Some(vec![0x30; 16]),
        ..PeBuilder::default()
    };
    let mut img = b.build();
    assert!(pe::parse(&img).unwrap().certificate_table.is_some());
    put_pair(&mut img, b.data_directory_offset(4), 0x408, 0x10);
    let info = pe::parse(&img).unwrap();
    assert!(
        info.certificate_table.is_none()
            && has_warn(&info, WarningKind::CertificateTableOverlapsSection)
    );

    // Untrusted SizeOfHeaders = 0 never exposes parsed headers to certificate or overlay.
    let b = PeBuilder::default();
    let mut img = b.build();
    put32(&mut img, OPT_OFFSET + 60, 0);
    put_pair(&mut img, b.data_directory_offset(4), 0x40, 0x80);
    let info = pe::parse(&img).unwrap();
    assert!(
        info.certificate_table.is_none() && has_warn(&info, WarningKind::CertificateTableInvalid)
    );

    let mut bare = b.build();
    put16(&mut bare, COFF_OFFSET + 2, 0);
    put32(&mut bare, OPT_OFFSET + 60, 0);
    assert_eq!(
        pe::parse(&bare).unwrap().overlay.unwrap().offset,
        b.section_table_offset() as u64
    );

    // Null-RVA directories (Resource & Debug) are not mapped from the DOS header.
    let mut img = b.build();
    put16(&mut img, 0x0e, 1);
    put_pair(
        &mut img,
        0x10,
        u32::from(resource_type::VERSION),
        DIR | 0x80,
    );
    put32(&mut img, 0x0c, 16);
    for (index, size) in [(2, 0x100), (6, 28)] {
        put_pair(&mut img, b.data_directory_offset(index), 0, size);
    }
    let info = pe::parse(&img).unwrap();
    assert!(
        info.resources.is_none()
            && info.version_info.is_none()
            && info.debug.entries.is_empty()
            && !info.debug.has_repro
    );
    for kind in [DataDirectoryKind::Resource, DataDirectoryKind::Debug] {
        assert!(has_warn(&info, WarningKind::DirectoryNotMapped(kind)));
    }

    // CodeView record located only by RVA (PointerToRawData == 0) is still read.
    let mut img = PeBuilder {
        debug: Some(DebugSpec {
            pdb_guid: [1; 16],
            pdb_age: 5,
            pdb_path: "rva.pdb".into(),
            repro: false,
            pogo: false,
        }),
        ..PeBuilder::default()
    }
    .build();
    let entry = pe::parse(&img).unwrap().debug.entries[0].entry_offset as usize;
    put32(&mut img, entry + 24, 0);
    assert_eq!(
        pe::parse(&img).unwrap().debug.codeview.unwrap().path,
        "rva.pdb"
    );
}

#[test]
fn version_resource_selection_and_manifests() {
    // ID 1 preferred over ID 0 decoy.
    let info = parse_leaves(vec![
        ver_leaf(0, 0x0409, "decoy.exe", (9, 9, 9, 9)),
        ver_leaf(1, 0x0409, "real.exe", (1, 0, 0, 0)),
    ]);
    let res = info.resources.as_ref().unwrap();
    assert_eq!(
        (
            res.version_entries.len(),
            &res.version_entries[0].name,
            &res.version_resource.as_ref().unwrap().name
        ),
        (2, &ResourceId::Id(0), &ResourceId::Id(1))
    );
    assert_eq!(original_name(&info), Some("real.exe"));

    // Language preference: neutral (0) > en-US (0x0409) > en (0x0009) > first numeric.
    for (leaves, want, check_langs) in [
        (
            [(0_u16, "neutral.exe"), (0x0407, "german.exe")],
            "neutral.exe",
            false,
        ),
        (
            [(0x0404, "zh-tw.dll"), (0x0409, "en-us.dll")],
            "en-us.dll",
            true,
        ),
        ([(0x0007, "de.dll"), (0x0009, "en.dll")], "en.dll", false),
        (
            [(0x0009, "en.dll"), (0x0409, "en-us.dll")],
            "en-us.dll",
            false,
        ),
        ([(0x0407, "de.dll"), (0x040c, "fr.dll")], "de.dll", false),
    ] {
        let info = parse_leaves(
            leaves
                .into_iter()
                .map(|(l, n)| ver_leaf(1, l, n, (1, 0, 0, 0)))
                .collect(),
        );
        if check_langs {
            assert_eq!(info.resources.as_ref().unwrap().version_languages.len(), 2);
        }
        assert_eq!(original_name(&info), Some(want));
    }

    // Missing ID 1 is reported.
    let info = parse_leaves(vec![ver_leaf(7, 0x0409, "other.exe", (1, 0, 0, 0))]);
    assert!(info.version_info.is_none() && has_warn(&info, WarningKind::NoStandardVersionResource));

    // Standard manifests (IDs 1..=3) are looked up regardless of other IDs.
    let mf = |name_id, body: &str| Leaf {
        type_id: resource_type::MANIFEST,
        name_id,
        lang: 0x0409,
        data: body.as_bytes().to_vec(),
    };
    let image = PeBuilder {
        resources: vec![
            mf(0, "<decoy/>"),
            mf(2, "<dll/>"),
            mf(1, "<exe/>"),
            mf(7, "<other/>"),
        ],
        ..PeBuilder::default()
    }
    .build();
    let res = pe::parse(&image).unwrap().resources.unwrap();
    let ids: Vec<_> = res
        .standard_manifests
        .iter()
        .map(|m| m.name.clone())
        .collect();
    assert_eq!(ids, [ResourceId::Id(1), ResourceId::Id(2)]);
    assert_eq!(
        (
            res.standard_manifests[0].bytes(&image),
            res.manifest_entries.len()
        ),
        (Some(&b"<exe/>"[..]), 4)
    );
}

#[test]
fn resource_tree_structure_and_limits() {
    // Shared subdirectory is not a loop and does not hide RT_VERSION.
    let info = parse_tree(version_tree(&[
        (u32::from(resource_type::ICON), DIR | 0x100),
        (u32::from(resource_type::VERSION), DIR | 0x100),
    ]));
    assert!(
        original_name(&info) == Some("tree.exe") && !has_warn(&info, WarningKind::ResourceLoop)
    );

    // Entry flood under an earlier type cannot hide RT_VERSION.
    let mut tree = version_tree(&[
        (u32::from(resource_type::ICON), DIR | 0x1000),
        (u32::from(resource_type::VERSION), DIR | 0x100),
    ]);
    let flood: Vec<(u32, u32)> = (0..MAX_RESOURCE_ENTRIES as u32)
        .map(|i| (i & 0xffff, 0x300))
        .collect();
    put_dir(&mut tree, 0x1000, 0, &flood);
    let info = parse_tree(tree);
    let res = info.resources.as_ref().unwrap();
    assert!(
        has_warn(&info, WarningKind::ResourceEntryLimit) && res.entry_count == MAX_RESOURCE_ENTRIES
    );
    assert!(
        !res.types.contains(&ResourceId::Id(resource_type::VERSION))
            && original_name(&info) == Some("tree.exe")
    );

    // IDs with bits 16..=30 set are rejected; never truncated into RT_VERSION.
    let info = parse_tree(version_tree(&[(0x0001_0010, DIR | 0x100)]));
    assert!(
        info.version_info.is_none() && has_warn(&info, WarningKind::ResourceIdInvalid(0x0001_0010))
    );

    // Deeply nested directory stops at depth limit.
    let mut deep = Vec::new();
    for lvl in 0..6_usize {
        put_dir(
            &mut deep,
            lvl * 0x20,
            0,
            &[(1, DIR | ((lvl as u32 + 1) * 0x20))],
        );
    }
    let info = parse_tree(deep);
    assert!(
        has_warn(&info, WarningKind::ResourceTooDeep) && info.resources.unwrap().entry_count == 4
    );

    // Named entries are decoded alongside ID entries.
    let mut tree = version_tree(&[
        (DIR | 0x500, DIR | 0x100),
        (u32::from(resource_type::VERSION), DIR | 0x100),
    ]);
    let name_at = tree.len().next_multiple_of(4);
    put_name(&mut tree, name_at, "PNG");
    put32(&mut tree, 16, DIR | name_at as u32);
    put16(&mut tree, 12, 1);
    put16(&mut tree, 14, 1);
    let info = parse_tree(tree);
    assert!(
        info.resources
            .unwrap()
            .types
            .contains(&ResourceId::Name("PNG".into()))
            && info.version_info.is_some()
    );

    // Warning list caps at MAX_WARNINGS and sets truncated flag.
    let bad: Vec<(u32, u32)> = (0..400_u32).map(|i| (0x0001_0000 | i, 0x300)).collect();
    let mut warn_tree = Vec::new();
    put_dir(&mut warn_tree, 0, 0, &bad);
    let info = parse_tree(warn_tree);
    assert!(info.parse_warnings.len() == MAX_WARNINGS && info.parse_warnings_truncated);

    // Leaf pointing past end of tree records nothing and warns.
    let mut oob = Vec::new();
    put_dir(
        &mut oob,
        0,
        0,
        &[(u32::from(resource_type::GROUP_ICON), DIR | 0x100)],
    );
    put_dir(&mut oob, 0x100, 0, &[(1, DIR | 0x200)]);
    put_dir(&mut oob, 0x200, 0, &[(0x0407, 0x7fff_0000)]);
    let info = parse_tree(oob);
    let res = info.resources.as_ref().unwrap();
    assert!(
        !res.has_icons
            && res.languages.is_empty()
            && has_warn(&info, WarningKind::ResourceOutOfBounds)
    );
}

#[test]
fn loader_style_resource_lookups() {
    // Decoy names/languages before ID 1 cannot hide the real version resource.
    let decoys = MAX_KEPT_RESOURCES + 6;
    let mut tree = Vec::new();
    put_dir(
        &mut tree,
        0,
        0,
        &[(u32::from(resource_type::VERSION), DIR | 0x100)],
    );
    let mut names: Vec<_> = (0..decoys).map(|_| (DIR | 0x8000, DIR | 0x9000)).collect();
    names.extend([(0, DIR | 0x9000), (1, DIR | 0xa000)]);
    put_dir(&mut tree, 0x100, decoys as u16, &names);
    put_name(&mut tree, 0x8000, "AAA");
    let langs: Vec<_> = (0..decoys as u32).map(|l| (l, 0x9800)).collect();
    put_dir(&mut tree, 0x9000, 0, &langs);
    put_blob(
        &mut tree,
        0x9800,
        0xc000,
        &version_blob("decoy.exe", (9, 9, 9, 9)),
    );
    put_dir(&mut tree, 0xa000, 0, &[(0x0409, 0xa800)]);
    put_blob(
        &mut tree,
        0xa800,
        0xe000,
        &version_blob("real.exe", (1, 2, 3, 4)),
    );
    let info = parse_tree(tree);
    let res = info.resources.as_ref().unwrap();
    assert_eq!(res.version_entries.len(), MAX_KEPT_RESOURCES);
    assert!(
        res.version_entries
            .iter()
            .all(|e| e.name != ResourceId::Id(1))
    );
    assert_eq!(
        (
            &res.version_resource.as_ref().unwrap().name,
            original_name(&info)
        ),
        (&ResourceId::Id(1), Some("real.exe"))
    );

    // 65,535 named entries at root cannot starve numeric type lookup.
    let flood = u16::MAX as usize;
    let sub = (16 + 8 * (flood + 1)).next_multiple_of(0x100);
    let mut tree = Vec::new();
    let mut root: Vec<_> = (0..flood)
        .map(|_| (DIR | (sub + 0x300) as u32, DIR | (sub + 0x400) as u32))
        .collect();
    root.push((u32::from(resource_type::VERSION), DIR | sub as u32));
    put_dir(&mut tree, 0, flood as u16, &root);
    put_dir(&mut tree, sub, 0, &[(1, DIR | (sub + 0x100) as u32)]);
    put_dir(&mut tree, sub + 0x100, 0, &[(0x0409, (sub + 0x200) as u32)]);
    put_name(&mut tree, sub + 0x300, "X");
    put_dir(&mut tree, sub + 0x400, 0, &[]);
    put_blob(
        &mut tree,
        sub + 0x200,
        sub + 0x800,
        &version_blob("real.exe", (1, 0, 0, 0)),
    );
    let info = parse_tree(tree);
    assert!(
        has_warn(&info, WarningKind::ResourceEntryLimit)
            && original_name(&info) == Some("real.exe")
    );

    // Numeric ID stored in a named-entry slot is not matched by numeric lookup.
    let mut t = version_tree(&[(u32::from(resource_type::VERSION), DIR | 0x100)]);
    put16(&mut t, 12, 1);
    put16(&mut t, 14, 0);
    let info = parse_tree(t);
    assert!(info.version_info.is_none() && info.resources.unwrap().version_resource.is_none());

    // Named language entry is never chosen over a numeric language.
    let mut tree = ver_tree_shell();
    put_dir(
        &mut tree,
        0x200,
        1,
        &[(DIR | 0x300, 0x400), (0x0409, 0x500)],
    );
    put_name(&mut tree, 0x300, "A");
    put_blob(
        &mut tree,
        0x400,
        0x1000,
        &version_blob("decoy.exe", (9, 9, 9, 9)),
    );
    put_blob(
        &mut tree,
        0x500,
        0x2000,
        &version_blob("real.exe", (1, 0, 0, 0)),
    );
    let info = parse_tree(tree);
    assert_eq!(
        (
            info.resources.as_ref().unwrap().version_languages.len(),
            original_name(&info)
        ),
        (1, Some("real.exe"))
    );

    // Unsorted IDs are flagged; sorted IDs are not.
    let info = parse_tree(version_tree(&[
        (u32::from(resource_type::VERSION), DIR | 0x100),
        (u32::from(resource_type::ICON), DIR | 0x100),
    ]));
    assert!(
        has_warn(&info, WarningKind::ResourceDirectoryNotSorted)
            && original_name(&info) == Some("tree.exe")
    );
    assert!(!has_warn(
        &parse_tree(version_tree(&[(
            u32::from(resource_type::VERSION),
            DIR | 0x100
        )])),
        WarningKind::ResourceDirectoryNotSorted
    ));

    // Neutral language (0) wins even past the kept-languages cap in an unsorted directory.
    let mut tree = ver_tree_shell();
    let mut entries: Vec<_> = (1..=(MAX_KEPT_RESOURCES + 10) as u32)
        .map(|l| (0x0400 + l, 0x1010))
        .collect();
    entries.push((0, 0x1000));
    put_dir(&mut tree, 0x200, 0, &entries);
    put_blob(
        &mut tree,
        0x1000,
        0x2000,
        &version_blob("neutral.exe", (1, 0, 0, 0)),
    );
    put_blob(
        &mut tree,
        0x1010,
        0x3000,
        &version_blob("other.exe", (2, 0, 0, 0)),
    );
    let info = parse_tree(tree);
    let res = info.resources.as_ref().unwrap();
    assert!(
        has_warn(&info, WarningKind::ResourceDirectoryNotSorted)
            && res.version_languages.len() == MAX_KEPT_RESOURCES
    );
    assert_eq!(
        (
            &res.version_resource.as_ref().unwrap().language,
            original_name(&info)
        ),
        (&ResourceId::Id(0), Some("neutral.exe"))
    );
}

#[test]
fn version_block_parsing_and_decoys() {
    // Version block keys compare case-insensitively.
    let v = parse_version_info(&block(
        "vs_version_info",
        &fixed_info((3, 1, 0, 0), (3, 1, 0, 0)),
        52,
        0,
        &[block(
            "STRINGFILEINFO",
            &[],
            0,
            1,
            &[lang_table("040904B0", "mixed.exe")],
        )],
    ))
    .unwrap();
    assert_eq!(
        (v.get(VersionField::OriginalFileName), v.file_version()),
        (Some("mixed.exe"), Some(FileVersionQuad(3, 1, 0, 0)))
    );

    // Decoys hidden inside block values are skipped (binary StringFileInfo, text StringTable, text root).
    let (decoy_table, real_table) = (
        lang_table("040904B0", "decoy.exe"),
        lang_table("040904B0", "real.exe"),
    );
    let v = parse_version_info(&block(
        "VS_VERSION_INFO",
        &fixed_info((1, 0, 0, 0), (1, 0, 0, 0)),
        52,
        0,
        &[block(
            "StringFileInfo",
            &decoy_table,
            decoy_table.len() as u16,
            0,
            std::slice::from_ref(&real_table),
        )],
    ))
    .unwrap();
    assert_eq!(
        (v.all_langs.len(), v.get(VersionField::OriginalFileName)),
        (1, Some("real.exe"))
    );

    let hidden = string("OriginalFilename", "decoy.exe");
    assert_eq!(hidden.len() % 2, 0);
    let tbl = block(
        "040904B0",
        &hidden,
        (hidden.len() / 2) as u16,
        1,
        &[string("OriginalFilename", "real.exe")],
    );
    assert_eq!(
        parse_version_info(&ver_root(&[sfi(&[tbl])]))
            .unwrap()
            .get(VersionField::OriginalFileName),
        Some("real.exe")
    );

    let mut value = fixed_info((2, 0, 0, 0), (2, 0, 0, 0));
    let decoy = sfi(&[decoy_table]);
    value.extend_from_slice(&decoy[..52.min(decoy.len())]);
    value.resize(104, 0);
    let v = parse_version_info(&block(
        "VS_VERSION_INFO",
        &value,
        52,
        1,
        &[sfi(&[real_table])],
    ))
    .unwrap();
    assert_eq!(
        (v.get(VersionField::OriginalFileName), v.file_version()),
        (Some("real.exe"), Some(FileVersionQuad(2, 0, 0, 0)))
    );

    // Duplicate StringFileInfo, VarFileInfo, and Translation blocks are reported, not merged.
    let tr = |lang: u16| {
        block(
            "Translation",
            &[lang.to_le_bytes(), 0x04b0_u16.to_le_bytes()].concat(),
            4,
            0,
            &[],
        )
    };
    let v = parse_version_info(&ver_root(&[
        sfi(&[lang_table("040704B0", "real.exe")]),
        sfi(&[lang_table("040904B0", "decoy.exe")]),
        block("VarFileInfo", &[], 0, 1, &[tr(0x0407), tr(0x0409)]),
        block("VarFileInfo", &[], 0, 1, &[tr(0x0409)]),
    ]))
    .unwrap();
    assert_eq!(
        (
            v.all_langs.len(),
            v.translations.len(),
            v.translations[0].language,
            v.get(VersionField::OriginalFileName)
        ),
        (1, 1, 0x0407, Some("real.exe"))
    );
    assert_eq!(
        v.issues
            .iter()
            .filter(|i| matches!(i.kind, VersionIssueKind::DuplicateBlock(_)))
            .count(),
        3
    );

    // String values stay within declared wValueLength (2 UTF-16 units out of 4).
    let encoded: Vec<u8> = "ABC\0".encode_utf16().flat_map(u16::to_le_bytes).collect();
    let s = block("OriginalFilename", &encoded, 2, 1, &[]);
    assert_eq!(
        parse_version_info(&ver_root(&[sfi(&[block("040904B0", &[], 0, 1, &[s])])]))
            .unwrap()
            .get(VersionField::OriginalFileName),
        Some("AB")
    );
}

#[test]
fn version_table_caps_and_indexed_lookup() {
    // Translation match past MAX_STRING_TABLES is still selected.
    let mut tables: Vec<_> = (0..MAX_STRING_TABLES + 1)
        .map(|_| lang_table("040904B0", "english.exe"))
        .collect();
    tables.push(lang_table("040C04B0", "french.exe"));
    let v = parse_version_info(&ver_root(&[
        sfi(&tables),
        translation_block(&[(0x040c, 0x04b0)]),
    ]))
    .unwrap();
    assert_eq!(
        (
            v.selection,
            v.get(VersionField::OriginalFileName),
            v.all_langs.len(),
            v.selected
        ),
        (
            Some(LanguageSelection::Translation),
            Some("french.exe"),
            MAX_STRING_TABLES,
            Some(MAX_STRING_TABLES - 1)
        )
    );
    assert!(
        v.issues
            .iter()
            .any(|i| i.kind == VersionIssueKind::TooManyStringTables)
    );

    // Translation pair past MAX_TRANSLATIONS still selects its table.
    let mut pairs: Vec<_> = (0..MAX_TRANSLATIONS as u16)
        .map(|i| (0x0500 + i, 0x04b0))
        .collect();
    pairs.push((0x040c, 0x04b0));
    let v = parse_version_info(&ver_root(&[
        sfi(&[
            lang_table("040904B0", "english.exe"),
            lang_table("040C04B0", "french.exe"),
        ]),
        translation_block(&pairs),
    ]))
    .unwrap();
    assert_eq!(
        (
            v.translations.len(),
            v.selection,
            v.get(VersionField::OriginalFileName)
        ),
        (
            MAX_TRANSLATIONS,
            Some(LanguageSelection::Translation),
            Some("french.exe")
        )
    );

    // Kept list holds at cap, warning offset names an actually dropped table; exact cap has no warning.
    let cap = MAX_STRING_TABLES;
    for (winner, total) in [
        (cap, cap + 1),
        (cap, cap + 3),
        (cap + 2, cap + 3),
        (3, cap + 3),
    ] {
        let v = parse_version_info(&tables_with_winner_at(winner, total)).unwrap();
        let dropped: Vec<_> = v
            .issues
            .iter()
            .filter(|i| i.kind == VersionIssueKind::TooManyStringTables)
            .collect();
        assert_eq!(
            (
                v.all_langs.len(),
                v.get(VersionField::OriginalFileName),
                dropped.len()
            ),
            (cap, Some("french.exe"), 1),
            "{winner}/{total}"
        );
        assert!(
            v.all_langs.iter().all(|t| t.offset != dropped[0].offset),
            "warning points at kept table ({winner}/{total})"
        );
    }
    let exact = parse_version_info(&tables_with_winner_at(cap - 1, cap)).unwrap();
    assert!(
        exact.all_langs.len() == cap
            && !exact
                .issues
                .iter()
                .any(|i| i.kind == VersionIssueKind::TooManyStringTables)
    );

    // Indexed lookup preserves first-match semantics at scale (1,900 tables x 4,000 pairs).
    let mut tables: Vec<_> = (0..1_900_u32)
        .map(|i| block(&format!("{:04X}04B0", 0x1000 + i), &[], 0, 1, &[]))
        .collect();
    tables[1_200] = lang_table("14B004B0", "first.exe");
    tables.push(lang_table("14B004B0", "second.exe"));
    tables[1_300] = lang_table("151404B0", "later-pair.exe");
    let mut pairs: Vec<_> = (0..4_000_u16).map(|i| (0x9000 + i, 0x04b0)).collect();
    pairs[3_500] = (0x14b0, 0x04b0);
    pairs[3_900] = (0x1514, 0x04b0);
    let (sfi_blk, vfi_blk) = (sfi(&tables), translation_block(&pairs));
    assert!(sfi_blk.len() + vfi_blk.len() < 0x1_0000);
    let v = parse_version_info(&ver_root(&[sfi_blk, vfi_blk])).unwrap();
    assert_eq!(
        (v.selection, v.get(VersionField::OriginalFileName)),
        (Some(LanguageSelection::Translation), Some("first.exe"))
    );
}
