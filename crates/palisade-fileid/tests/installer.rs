//! Windows Installer package identity (#53): container parsing, tables,
//! summary info, patches, transforms, merge modules, embedded content, hashes and signatures.

#![allow(clippy::unwrap_used, clippy::cast_possible_truncation)]

#[path = "common/msi.rs"]
mod msi;

use msi::*;
use palisade_fileid::authenticode::{
    SignatureKind, SignatureStatus, SigningState, TrustConfig, evaluate_trust,
};
use palisade_fileid::installer::cfb::{CfbError, CompoundFile};
use palisade_fileid::installer::database::TableError;
use palisade_fileid::installer::{
    CLSID_DATABASE, CustomActionKind, InstallerError, InstallerIdentity, InstallerKind,
    InstallerWarning, MAX_INVENTORY_ROWS, MAX_SIGNATURE_SIZE, MAX_SUMMARY_SIZE,
    NormalisedHashStrength, parse_installer, transform_validation,
};
use palisade_fileid::pe::version::FileVersionQuad;

const FIXTURES: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/installer");
const PINNED_NORMALISED: &str = include_str!("fixtures/installer/product.normalised.txt");
const PRODUCT_CODE: &str = "{6E2F4F1A-0C9B-4C1E-9D3F-8A7B6C5D4E3F}";
const UPGRADE_CODE: &str = "{A1B2C3D4-E5F6-4A7B-8C9D-0E1F2A3B4C5D}";
const SIGNED: &[&str] = &["product-sha256.msi", "product-sha1.msi", "product-dse.msi"];
const SIG_STREAM: &str = "\u{5}DigitalSignature";
const EX_STREAM: &str = "\u{5}MsiDigitalSignatureEx";
const SUM_STREAM: &str = "\u{5}SummaryInformation";
const DOC_SUM_STREAM: &str = "\u{5}DocumentSummaryInformation";

fn fixture(name: &str) -> Vec<u8> {
    std::fs::read(format!("{FIXTURES}/{name}")).unwrap()
}
fn header_u32(data: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(data[at..at + 4].try_into().unwrap())
}
fn patch_u32(base: &[u8], at: usize, v: u32) -> Vec<u8> {
    let mut out = base.to_vec();
    out[at..at + 4].copy_from_slice(&v.to_le_bytes());
    out
}
fn parse(b: &MsiBuilder) -> InstallerIdentity {
    parse_installer(&b.build()).unwrap()
}
fn parse_mut(f: impl FnOnce(&mut MsiBuilder)) -> InstallerIdentity {
    let mut b = product();
    f(&mut b);
    parse(&b)
}
fn parse_err_mut(f: impl FnOnce(&mut MsiBuilder)) -> InstallerError {
    let mut b = product();
    f(&mut b);
    parse_installer(&b.build()).unwrap_err()
}
fn storage(name: &str, clsid: [u8; 16], children: Vec<Node>) -> Node {
    Node::Storage {
        name: name.encode_utf16().collect(),
        clsid,
        times: [0; 16],
        children,
    }
}
fn cfb_stream(data: &[u8], name: &str) -> Vec<u8> {
    let cf = CompoundFile::parse(data).unwrap();
    cf.stream(cf.root.children.iter().find(|c| c.is_named(name)).unwrap())
}
fn root_entry(data: &[u8], name: &str) -> (usize, u32, u64) {
    let cf = CompoundFile::parse(data).unwrap();
    let e = cf
        .root
        .children
        .iter()
        .find(|c| c.name.iter().copied().eq(name.encode_utf16()))
        .unwrap();
    let at = 512 * (header_u32(data, 0x30) as usize + 1) + 128 * e.id as usize;
    (at, header_u32(data, at + 0x74), e.size)
}
fn entry_pos(data: &[u8], name: &str) -> (usize, usize) {
    let cf = CompoundFile::parse(data).unwrap();
    let e = cf.root.children.iter().find(|c| c.is_named(name)).unwrap();
    (
        512 * (header_u32(data, 0x30) as usize + 1) + 128 * e.id as usize,
        e.name.len(),
    )
}
fn mutate_table(b: &MsiBuilder, table: &str, f: impl FnOnce(&mut Vec<u8>)) -> InstallerIdentity {
    let mut cfb = b.cfb();
    let target = encode_name(table, true);
    for n in &mut cfb.children {
        if let Node::Stream { name, data, .. } = n
            && *name == target
        {
            f(data);
            break;
        }
    }
    parse_installer(&cfb.build()).unwrap()
}
fn patch_metadata(rows: Vec<Vec<Cell>>) -> MsiBuilder {
    let mut p = MsiBuilder {
        clsid: CLSID_PATCH,
        ..MsiBuilder::default()
    };
    p.table(
        "MsiPatchMetadata",
        &[
            ("Company", 0x3d48),
            ("Property", key_col(72)),
            ("Value", str_col(0, false)),
        ],
        rows,
    );
    p
}
fn tamper(data: &[u8], needle: &[u8]) -> Vec<u8> {
    let at = data
        .windows(needle.len())
        .position(|w| w == needle)
        .unwrap();
    let mut out = data.to_vec();
    out[at] ^= 0x20;
    out
}
fn has_table_warn(id: &InstallerIdentity) -> bool {
    id.warnings
        .iter()
        .any(|w| matches!(w, InstallerWarning::Table(_)))
}
fn has_summary_warn(id: &InstallerIdentity) -> bool {
    id.warnings
        .iter()
        .any(|w| matches!(w, InstallerWarning::Summary(_)))
}

/// Base product (`generate.sh` signs this exact package via `write_unsigned_installers`).
fn product() -> MsiBuilder {
    let mut b = MsiBuilder::product(&[
        ("ProductCode", PRODUCT_CODE),
        ("UpgradeCode", UPGRADE_CODE),
        ("ProductName", "Palisade Test Product"),
        ("ProductVersion", "1.2.3"),
        ("Manufacturer", "Palisade Tests"),
        ("ProductLanguage", "1033"),
        ("ALLUSERS", "1"),
        ("MSIINSTALLPERUSER", "0"),
        ("ARPSYSTEMCOMPONENT", "1"),
    ]);
    b.table(
        "Binary",
        &[("Name", key_col(72)), ("Data", BINARY)],
        vec![
            vec![s("SetupHelper"), Cell::Stream],
            vec![s("Icon"), Cell::Stream],
        ],
    );
    b.stream(
        "Binary.SetupHelper",
        b"MZ synthetic helper, not a real PE".to_vec(),
    );
    b.stream("Binary.Icon", vec![7; 5000]);
    b.table(
        "CustomAction",
        &[
            ("Action", key_col(72)),
            ("Type", I2),
            ("Source", str_col(72, true)),
            ("Target", str_col(255, true)),
        ],
        vec![
            vec![
                s("RunHelperDll"),
                Cell::Int(1 | 0x400 | 0x800),
                s("SetupHelper"),
                s("Entry"),
            ],
            vec![
                s("RunHelperExe"),
                Cell::Int(2),
                s("SetupHelper"),
                s("/quiet"),
            ],
            vec![s("RunScript"), Cell::Int(6), s("SetupHelper"), Cell::Null],
            vec![
                s("RunInstalledExe"),
                Cell::Int(18),
                s("helper.exe"),
                Cell::Null,
            ],
            vec![
                s("RunDirExe"),
                Cell::Int(34),
                s("INSTALLDIR"),
                s("tool.exe"),
            ],
            vec![s("RunPropExe"), Cell::Int(50), s("TOOL"), s("/x")],
            vec![s("SetProp"), Cell::Int(51), s("A"), s("B")],
        ],
    );
    b.table(
        "Media",
        &[
            ("DiskId", KEY_I2),
            ("LastSequence", I4),
            ("DiskPrompt", str_col(64, true)),
            ("Cabinet", str_col(255, true)),
            ("VolumeLabel", str_col(32, true)),
            ("Source", str_col(72, true)),
        ],
        vec![
            vec![
                Cell::Int(1),
                Cell::Int(3),
                Cell::Null,
                s("#data1.cab"),
                Cell::Null,
                Cell::Null,
            ],
            vec![
                Cell::Int(2),
                Cell::Int(4),
                Cell::Null,
                s("external.cab"),
                Cell::Null,
                Cell::Null,
            ],
        ],
    );
    b.stream("data1.cab", b"MSCF synthetic cabinet".to_vec());
    b
}

#[test]
fn reads_product_identity_and_pinned_fixture() {
    let bytes = product().build();
    assert_eq!(fixture("product.msi"), bytes);
    let id = parse_installer(&bytes).unwrap();
    assert_eq!(
        (id.kind, id.clsid, id.codepage),
        (InstallerKind::Msi, CLSID_DATABASE, Some(1252))
    );
    let p = &id.properties;
    let pc = p.product_code.as_ref().unwrap();
    assert!(pc.text == PRODUCT_CODE && pc.well_formed);
    assert_eq!(
        p.upgrade_code.as_ref().unwrap().canonical().unwrap(),
        UPGRADE_CODE
    );
    assert_eq!(
        (
            p.product_name.as_deref(),
            p.product_version_text.as_deref(),
            id.product_version(),
            p.manufacturer.as_deref(),
            p.product_language.as_deref(),
            p.all_users.as_deref(),
            p.install_per_user.as_deref(),
            p.arp_system_component.as_deref()
        ),
        (
            Some("Palisade Test Product"),
            Some("1.2.3"),
            Some(FileVersionQuad(1, 2, 3, 0)),
            Some("Palisade Tests"),
            Some("1033"),
            Some("1"),
            Some("0"),
            Some("1")
        )
    );
    assert_eq!(
        id.package_code.as_ref().unwrap().text,
        "{0B7A6E71-5D0A-4C55-9A0E-1E6C2A3B4C5D}"
    );
    let sm = &id.summary;
    assert_eq!(
        (
            sm.platform(),
            sm.languages(),
            sm.page_count,
            sm.word_count,
            sm.security,
            sm.title.as_deref(),
            sm.app_name.as_deref()
        ),
        (
            Some("x64"),
            vec![1033],
            Some(500),
            Some(2),
            Some(2),
            Some("Installation Database"),
            Some("Palisade test builder")
        )
    );
    assert!(
        sm.created.is_some()
            && sm.last_saved.is_some()
            && id.signature.is_none()
            && !id.signature_valid()
    );
    assert_eq!(id.normalised_strength, NormalisedHashStrength::Medium);
    assert_eq!(id.normalised_sha256.to_string(), PINNED_NORMALISED);
    assert!(id.warnings.is_empty(), "{:?}", id.warnings);
}

#[test]
fn string_pool_encoding_and_decoy_tables() {
    // 3-byte string refs + UTF-8 codepage.
    let id = parse_mut(|b| {
        b.long_refs = true;
        b.codepage = 65001;
        b.tables[0].rows.push(vec![s("Comments"), s("caf\u{e9}")]);
    });
    assert_eq!(
        (
            id.properties.product_code.as_ref().unwrap().text.as_str(),
            id.codepage
        ),
        (PRODUCT_CODE, Some(65001))
    );
    assert!(id.warnings.is_empty(), "{:?}", id.warnings);

    // Unencoded decoy table with 0x4840 prefix must not shadow the real Property table.
    let id = parse_mut(|b| {
        b.extra.push(Node::raw_stream(
            "\u{4840}Property".encode_utf16().collect(),
            vec![1, 0, 1, 0],
        ))
    });
    assert_eq!(
        (
            id.properties.product_code.as_ref().unwrap().text.as_str(),
            id.properties.product_name.as_deref()
        ),
        (PRODUCT_CODE, Some("Palisade Test Product"))
    );

    // Duplicate pool strings must not hide table schemas.
    let id = parse_mut(|b| b.prefix_strings = vec!["CustomAction".into()]);
    assert_eq!(id.embedded.custom_actions.len(), 7, "{:?}", id.warnings);

    // Long strings (>64 KiB) round-trip and preserve subsequent properties.
    let id = parse_mut(|b| {
        b.long_refcount = 9;
        b.tables[0].rows.extend([
            vec![s("Comments"), s(&"x".repeat(70_000))],
            vec![s("Manufacturer2"), s("after the long one")],
        ]);
    });
    assert!(
        id.properties.product_code.unwrap().text == PRODUCT_CODE && id.warnings.is_empty(),
        "{:?}",
        id.warnings
    );
}

#[test]
fn inventories_embedded_content() {
    let id = parse(&product());
    let e = &id.embedded;
    assert_eq!(e.binaries.len(), 2);
    for (name, sz) in [("SetupHelper", 34), ("Icon", 5000)] {
        assert_eq!(
            e.binaries.iter().find(|b| b.name == name).unwrap().size,
            Some(sz)
        );
    }
    let kinds: Vec<_> = e
        .custom_actions
        .iter()
        .map(|c| (c.action.as_str(), c.kind))
        .collect();
    assert_eq!(
        kinds,
        vec![
            ("RunHelperDll", CustomActionKind::Dll),
            ("RunHelperExe", CustomActionKind::Exe),
            ("RunScript", CustomActionKind::VbScript),
            ("RunInstalledExe", CustomActionKind::Exe),
            ("RunDirExe", CustomActionKind::Exe),
            ("RunPropExe", CustomActionKind::Exe),
            ("SetProp", CustomActionKind::Other),
        ]
    );
    assert!(
        e.custom_actions[0].no_impersonate
            && !e.custom_actions[6].is_executable_content()
            && e.has_executable_actions()
    );
    assert_eq!(
        (
            e.custom_actions[3].source_bits,
            e.custom_actions[4].source_bits,
            e.custom_actions[5].source_bits
        ),
        (0x10, 0x20, 0x30)
    );
    assert_eq!(
        (
            e.cabinets.len(),
            e.cabinets[0].name.as_str(),
            e.cabinets[0].size
        ),
        (1, "data1.cab", Some(22))
    );
}

#[test]
fn merge_module_patch_and_transform_kinds() {
    let id = parse_mut(|m| {
        m.table(
            "ModuleSignature",
            &[
                ("ModuleID", key_col(72)),
                ("Language", KEY_I2),
                ("Version", str_col(32, false)),
            ],
            vec![vec![s("Palisade.Module.1"), Cell::Int(1033), s("1.0.0")]],
        );
    });
    assert_eq!(id.kind, InstallerKind::Msm);

    let (patch_code, obsoleted) = (
        "{11111111-2222-3333-4444-555555555555}",
        "{66666666-7777-8888-9999-AAAAAAAAAAAA}",
    );
    let mut p = patch_metadata(vec![
        vec![Cell::Null, s("Classification"), s("Update")],
        vec![Cell::Null, s("DisplayName"), s("Test patch")],
        vec![Cell::Null, s("ManufacturerName"), s("Palisade Tests")],
        vec![
            Cell::Null,
            s("TargetProductName"),
            s("Palisade Test Product"),
        ],
    ]);
    p.summary_prop(
        7,
        Prop::Str(format!(
            "{PRODUCT_CODE};{{BBBBBBBB-CCCC-DDDD-EEEE-FFFFFFFFFFFF}}"
        )),
    );
    p.summary_prop(8, Prop::Str(":t1;:#t1".into()));
    p.summary_prop(9, Prop::Str(format!("{patch_code}{obsoleted}")));
    let id = parse(&p);
    assert!(id.kind == InstallerKind::Msp && id.package_code.is_none());
    let info = id.patch.as_ref().unwrap();
    assert_eq!(
        (
            info.patch_code.as_ref().unwrap().text.as_str(),
            info.obsoletes.len(),
            info.obsoletes[0].text.as_str()
        ),
        (patch_code, 1, obsoleted)
    );
    assert_eq!(
        (
            id.patch_targets().len(),
            id.patch_targets()[0].text.as_str()
        ),
        (2, PRODUCT_CODE)
    );
    assert_eq!(info.transforms, vec![":t1", ":#t1"]);
    assert_eq!(
        (
            info.classification.as_deref(),
            info.display_name.as_deref(),
            info.manufacturer_name.as_deref(),
            info.target_product_name.as_deref()
        ),
        (
            Some("Update"),
            Some("Test patch"),
            Some("Palisade Tests"),
            Some("Palisade Test Product")
        )
    );

    let mut t = MsiBuilder {
        clsid: CLSID_TRANSFORM,
        ..MsiBuilder::default()
    };
    t.summary_prop(7, Prop::Str("x64;1033".into()));
    t.summary_prop(
        9,
        Prop::Str(format!(
            "{PRODUCT_CODE}1.2.3;{PRODUCT_CODE}1.2.4;{UPGRADE_CODE}"
        )),
    );
    let flags = transform_validation::PRODUCT
        | transform_validation::LANGUAGE
        | transform_validation::UPGRADE_CODE;
    t.summary_prop(16, Prop::I4(((flags << 16) | 0x20).cast_signed()));
    let id = parse(&t);
    assert_eq!(id.kind, InstallerKind::Mst);
    let info = id.transform.as_ref().unwrap();
    assert_eq!(
        (
            info.target_product_code.as_ref().unwrap().text.as_str(),
            info.target_version.as_deref(),
            info.upgraded_version.as_deref(),
            info.upgrade_code.as_ref().unwrap().text.as_str(),
            info.validation,
            info.error_conditions
        ),
        (
            PRODUCT_CODE,
            Some("1.2.3"),
            Some("1.2.4"),
            UPGRADE_CODE,
            flags,
            0x20
        )
    );
}

#[test]
fn normalised_hash_invariants() {
    // Timestamps and DocumentSummaryInformation change flat hash only.
    let base = product();
    let a = base.build();
    let mut later = base.clone();
    for (pid, v) in [
        (12, 0x01dc_1234_5678_9abc),
        (13, 0x01dc_1234_5678_9abd),
        (11, 0x01dc_0000_0000_0002),
        (10, 42),
    ] {
        later.summary_prop(pid, Prop::Time(v));
    }
    later.extra.push(Node::Stream {
        name: DOC_SUM_STREAM.encode_utf16().collect(),
        data: b"doc summary, ignored".to_vec(),
        times: [9; 16],
    });
    let b = later.build();
    assert_ne!(a, b);
    let (ia, ib) = (parse_installer(&a).unwrap(), parse_installer(&b).unwrap());
    assert!(ia.flat_sha256 != ib.flat_sha256 && ia.normalised_sha256 == ib.normalised_sha256);

    // Changing a property, package code, or stream bytes changes normalised hash.
    assert_ne!(
        parse_mut(|m| m.tables[0].rows[3] = vec![s("ProductVersion"), s("1.2.4")])
            .normalised_sha256,
        ia.normalised_sha256
    );
    assert_ne!(
        parse_mut(|m| {
            m.summary_prop(
                9,
                Prop::Str("{0B7A6E71-5D0A-4C55-9A0E-1E6C2A3B4C5E}".into()),
            );
        })
        .normalised_sha256,
        ia.normalised_sha256
    );
    assert_ne!(
        parse_mut(|m| m.streams.last_mut().unwrap().1[0] ^= 1).normalised_sha256,
        ia.normalised_sha256
    );

    // Malformed summary bytes still enter the normalised hash.
    let bad_sum = |bytes: Option<&[u8]>| {
        parse_mut(|m| {
            m.summary = None;
            if let Some(d) = bytes {
                m.extra.push(Node::stream(SUM_STREAM, d.to_vec()));
            }
        })
    };
    let (s1, s2, snone) = (
        bad_sum(Some(b"junk one")),
        bad_sum(Some(b"junk two")),
        bad_sum(None),
    );
    assert!(
        s1.normalised_sha256 != s2.normalised_sha256
            && s1.normalised_sha256 != snone.normalised_sha256
    );

    // Storages named like skipped streams are hashed in both normalised and content hashes.
    for name in [DOC_SUM_STREAM, SUM_STREAM, SIG_STREAM, EX_STREAM] {
        let with = |byte: u8| {
            parse_mut(|m| {
                if name == SUM_STREAM {
                    m.summary = None;
                }
                m.extra.push(storage(
                    name,
                    [0; 16],
                    vec![Node::stream("hidden", vec![byte; 10])],
                ));
            })
        };
        let (x, y) = (with(1), with(2));
        assert!(
            x.normalised_sha256 != y.normalised_sha256 && x.content_sha256 != y.content_sha256,
            "{name:?}"
        );
    }
}

#[test]
fn container_hardening_and_structural_errors() {
    assert_eq!(
        parse_err_mut(|b| b.clsid = [0x11; 16]),
        InstallerError::NotInstaller
    );
    assert!(matches!(
        parse_installer(b"not a compound file at all, just text").unwrap_err(),
        InstallerError::Container(CfbError::NotCompoundFile)
    ));

    // FAT loops, shared sectors, out-of-range sectors, and truncation.
    let base = product().build();
    let dir = header_u32(&base, 0x30);
    let fat_at = 512 * (header_u32(&base, 0x4c) as usize + 1) + 4 * dir as usize;
    for off in [fat_at, 0x3c] {
        assert!(matches!(
            parse_installer(&patch_u32(&base, off, dir)).unwrap_err(),
            InstallerError::Container(CfbError::SharedSector(_))
        ));
    }
    assert!(matches!(
        parse_installer(&patch_u32(&base, 0x4c, 10_000)).unwrap_err(),
        InstallerError::Container(CfbError::SectorOutOfRange(_))
    ));
    for cut in [513, 1024, base.len() / 2, base.len() - 1] {
        assert!(parse_installer(&base[..cut]).is_err(), "cut at {cut}");
    }

    // Directory cycles, duplicate case-insensitive names, illegal `/` and empty names.
    let dir_at = 512 * (dir as usize + 1);
    for (off, id) in [(dir_at + 128 + 0x48, 1_u32), (dir_at + 0x4c, 0)] {
        assert!(
            matches!(parse_installer(&patch_u32(&base, off, id)).unwrap_err(), InstallerError::Container(CfbError::DirectoryCycle(x)) if x == id)
        );
    }
    assert_eq!(
        parse_err_mut(|b| b.extra.extend([
            Node::stream("Extra", vec![1]),
            Node::stream("EXTRA", vec![2])
        ])),
        InstallerError::Container(CfbError::DuplicateName)
    );
    for node in [
        Node::stream("a/b", vec![1]),
        storage("", [1; 16], vec![Node::stream("x", vec![1])]),
    ] {
        assert!(matches!(
            parse_err_mut(|b| b.extra.push(node)),
            InstallerError::Container(CfbError::BadDirectoryEntry(_))
        ));
    }

    // Trailing data is warned without changing normalised hash.
    let signed = fixture("product-sha256.msi");
    let mut appended = signed.clone();
    appended.extend_from_slice(&[0x41; 600]);
    let (a, b) = (
        parse_installer(&appended).unwrap(),
        parse_installer(&signed).unwrap(),
    );
    assert!(
        a.warnings.contains(&InstallerWarning::TrailingData(600))
            && a.normalised_sha256 == b.normalised_sha256
    );
    assert!(
        !b.warnings
            .iter()
            .any(|w| matches!(w, InstallerWarning::TrailingData(_)))
    );
}

#[test]
fn chain_tails_v4_and_extended_difat() {
    let base = product().build();
    let fat_sector = header_u32(&base, 0x4c) as usize;
    let fat_at = |s: u32| 512 * (fat_sector + 1) + 4 * s as usize;

    // Big stream (`Binary.Icon`, >= 4096 B) FAT tail must be ENDOFCHAIN.
    let icon = String::from_utf16(&encode_name("Binary.Icon", false)).unwrap();
    let (_, start, size) = root_entry(&base, &icon);
    assert!(size >= 4096);
    let last = start + (size.div_ceil(512) as u32) - 1;
    assert_eq!(header_u32(&base, fat_at(last)), 0xffff_fffe);
    assert!(matches!(
        parse_installer(&patch_u32(&base, fat_at(last), start)).unwrap_err(),
        InstallerError::Container(CfbError::ChainTooLong)
    ));
    assert!(parse_installer(&patch_u32(&base, fat_at(last), 0xffff_ffff)).is_err());

    // Mini stream (`SummaryInformation`, < 4096 B) mini-FAT tail must be ENDOFCHAIN.
    let mf_sector = header_u32(&base, 0x3c) as usize;
    let (_, mstart, msize) = root_entry(&base, SUM_STREAM);
    assert!(msize < 4096);
    let mf_at = 512 * (mf_sector + 1) + 4 * (mstart + (msize.div_ceil(64) as u32) - 1) as usize;
    assert_eq!(header_u32(&base, mf_at), 0xffff_fffe);
    assert!(matches!(
        parse_installer(&patch_u32(&base, mf_at, 0)).unwrap_err(),
        InstallerError::Container(CfbError::ChainTooLong)
    ));
    assert!(parse_installer(&patch_u32(&base, 0x48, 1)).is_err());

    // Version 4 (4096-byte sectors) matches identity & hash, and validates dir sector count.
    let mut v4 = product();
    v4.cfb_version = 4;
    let data = v4.build();
    assert_eq!(u16::from_le_bytes([data[0x1a], data[0x1b]]), 4);
    let id = parse_installer(&data).unwrap();
    assert_eq!(id.properties.product_code.unwrap().text, PRODUCT_CODE);
    assert_eq!(id.normalised_sha256.to_string(), PINNED_NORMALISED);
    assert!(id.warnings.is_empty(), "{:?}", id.warnings);
    for n in [0_u32, 2, 1000] {
        assert!(parse_installer(&patch_u32(&data, 0x28, n)).is_err(), "{n}");
    }

    // >109 FAT sectors (~7.4 MiB) exercises DIFAT sectors; looped DIFAT fails.
    let mut big = product();
    big.stream("Big.cab", vec![0x5a; 7_400_000]);
    let data = big.build();
    assert!(
        header_u32(&data, 0x48) >= 1
            && parse_installer(&data)
                .unwrap()
                .properties
                .product_code
                .unwrap()
                .text
                == PRODUCT_CODE
    );
    let difat_sec = header_u32(&data, 0x44) as usize;
    assert!(
        parse_installer(&patch_u32(
            &data,
            512 * (difat_sec + 1) + 508,
            difat_sec as u32
        ))
        .is_err()
    );
}

#[test]
fn bad_tables_and_inventory_limits() {
    let base = product();
    let id = mutate_table(&base, "Property", |d| d.push(0));
    assert!(id.properties.product_code.is_none() && has_table_warn(&id));
    let id = mutate_table(&base, "_StringData", |d| d.push(b'x'));
    assert!(id.properties.product_code.is_none() && id.embedded.custom_actions.is_empty());
    let id = mutate_table(&base, "_Tables", |d| d.resize(2 * 5000, 1));
    assert!(id.properties.product_code.is_none() && has_table_warn(&id));

    let id = parse_mut(|b| {
        b.summary = None;
        b.extra.push(Node::stream(SUM_STREAM, b"junk".to_vec()));
    });
    assert!(has_summary_warn(&id) && id.package_code.is_none());

    let id = parse_mut(|b| {
        b.tables[1].rows = (0..MAX_INVENTORY_ROWS + 1)
            .map(|i| vec![s(&format!("B{i}")), Cell::Null])
            .collect()
    });
    assert!(
        id.embedded.binaries.len() == MAX_INVENTORY_ROWS
            && id
                .warnings
                .contains(&InstallerWarning::InventoryTruncated("Binary"))
    );

    // Inventory schema mismatches (Binary.Name and Media.Cabinet as integer columns).
    let id = parse_mut(|b| {
        b.tables[1].columns[0].1 = KEY_I2;
        b.tables[1].rows = vec![vec![Cell::Int(1), Cell::Null]];
        let media = b.tables.iter_mut().find(|t| t.name == "Media").unwrap();
        media.columns[3].1 = I2_NULL;
        for row in &mut media.rows {
            row[3] = Cell::Int(5);
        }
    });
    for table in ["Binary", "Media"] {
        assert!(id.warnings.iter().any(|w| matches!(w, InstallerWarning::Table(TableError::Schema { table: t, .. }) if t == table)), "{table}: {:?}", id.warnings);
    }
}

#[test]
fn patch_and_transform_edge_cases() {
    for clsid in [CLSID_PATCH, CLSID_TRANSFORM] {
        // Non-ASCII revision numbers across the 38-byte GUID boundary must not panic.
        let mut b = MsiBuilder {
            clsid,
            codepage: 65001,
            ..MsiBuilder::default()
        };
        b.summary_prop(1, Prop::I2(-535));
        b.summary_prop(
            9,
            Prop::Str(format!("{}\u{e9}{}", "x".repeat(37), "y".repeat(40))),
        );
        let id = parse(&b);
        let wf = if clsid == CLSID_PATCH {
            id.patch.unwrap().patch_code.unwrap().well_formed
        } else {
            id.transform
                .unwrap()
                .target_product_code
                .unwrap()
                .well_formed
        };
        assert!(!wf);

        // Tableless patches/transforms emit no table warnings.
        let mut b = MsiBuilder {
            clsid,
            ..MsiBuilder::default()
        };
        b.summary_prop(
            9,
            Prop::Str("{11111111-2222-3333-4444-555555555555}".into()),
        );
        let mut cfb = b.cfb();
        cfb.children.retain(|n| n.name().first() != Some(&0x4840));
        let id = parse_installer(&cfb.build()).unwrap();
        assert!(
            !has_table_warn(&id) && id.embedded.custom_actions.is_empty(),
            "{:?}",
            id.warnings
        );
    }
    let id = parse_mut(|t| t.clsid = CLSID_TRANSFORM);
    assert!(id.properties.product_code.is_none() && id.embedded.binaries.is_empty());

    // Patch metadata ignores company-specific rows and caps rows.
    let p = patch_metadata(vec![
        vec![s("Contoso"), s("DisplayName"), s("Company specific")],
        vec![Cell::Null, s("DisplayName"), s("Standard")],
    ]);
    assert_eq!(
        parse(&p).patch.unwrap().display_name.as_deref(),
        Some("Standard")
    );
    let many: Vec<_> = (0..MAX_INVENTORY_ROWS + 1)
        .map(|i| vec![Cell::Null, s(&format!("P{i}")), s("v")])
        .collect();
    assert!(
        parse(&patch_metadata(many))
            .warnings
            .contains(&InstallerWarning::InventoryTruncated("MsiPatchMetadata"))
    );

    // Patch with broken _StringData or missing _StringPool emits Table warning.
    let p = patch_metadata(vec![vec![Cell::Null, s("DisplayName"), s("x")]]);
    let id = mutate_table(&p, "_StringData", |d| d.push(b'!'));
    assert!(
        id.patch.as_ref().unwrap().display_name.is_none() && has_table_warn(&id),
        "{:?}",
        id.warnings
    );
    let mut cfb = p.cfb();
    let pool_name = encode_name("_StringPool", true);
    cfb.children.retain(|n| n.name() != pool_name.as_slice());
    assert!(has_table_warn(&parse_installer(&cfb.build()).unwrap()));
}

#[test]
fn signed_fixtures_trust_and_tampering() {
    for name in SIGNED {
        let data = fixture(name);
        let id = parse_installer(&data).unwrap();
        let report = id.signature.as_ref().unwrap();
        assert_eq!(report.signatures.len(), 1, "{name}");
        let sig = &report.signatures[0];
        assert_eq!(
            (&sig.kind, &sig.status, sig.digest_match),
            (&SignatureKind::Msi, &SignatureStatus::Valid, Some(true)),
            "{name}"
        );
        assert!(
            id.signature_valid() && report.signing_state == SigningState::Valid,
            "{name}"
        );
        assert_eq!(
            id.normalised_sha256.to_string(),
            PINNED_NORMALISED,
            "{name}"
        );
        assert_eq!(
            id.properties.product_code.as_ref().unwrap().text,
            PRODUCT_CODE
        );

        for needle in [
            &b"Palisade Test Product"[..],
            b"synthetic helper",
            b"synthetic cabinet",
        ] {
            let bad = parse_installer(&tamper(&data, needle)).unwrap();
            assert_eq!(
                bad.signature.as_ref().unwrap().signatures[0].status,
                SignatureStatus::DigestMismatch,
                "{name}"
            );
            assert!(!bad.signature_valid());
        }
    }

    let report = parse_installer(&fixture("product-sha256.msi"))
        .unwrap()
        .signature
        .unwrap();
    assert!(
        evaluate_trust(&report, &TrustConfig::new(), None)
            .primary
            .is_none()
    );
    let mut cfg = TrustConfig::new();
    cfg.add_anchor("installer test root", &fixture("ca.der"))
        .unwrap();
    assert!(evaluate_trust(&report, &cfg, None).primary.is_some());

    // Metadata tampering fails DSE but not plain SHA-256.
    for (name, valid) in [("product-dse.msi", false), ("product-sha256.msi", true)] {
        let mut data = fixture(name);
        let dir = header_u32(&data, 0x30) as usize;
        data[512 * (dir + 1) + 128 + 0x64] ^= 1;
        let id = parse_installer(&data).unwrap();
        assert_eq!(id.signature_valid(), valid, "{name}");
        if !valid {
            assert_eq!(
                id.signature.as_ref().unwrap().signatures[0].status,
                SignatureStatus::DigestMismatch
            );
        }
    }

    // Signature transplanted onto another product fails digest check.
    let der = cfb_stream(&fixture("product-sha256.msi"), SIG_STREAM);
    let id = parse_mut(|b| {
        b.tables[0].rows[2] = vec![s("ProductName"), s("Another Product")];
        b.extra.push(Node::stream(SIG_STREAM, der));
    });
    assert_eq!(
        id.signature.as_ref().unwrap().signatures[0].status,
        SignatureStatus::DigestMismatch
    );
}

#[test]
fn signature_malformed_case_oversized_and_nested() {
    // PE Authenticode signature or junk in DigitalSignature is malformed/invalid.
    let pe_sig = std::fs::read(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/authenticode/rsa2048-sha256.p7"
    ))
    .unwrap();
    let id = parse_mut(|b| b.extra.push(Node::stream(SIG_STREAM, pe_sig)));
    assert!(
        matches!(
            id.signature.as_ref().unwrap().signatures[0].status,
            SignatureStatus::Malformed(_)
        ) && !id.signature_valid()
    );
    assert!(
        !parse_mut(|b| b
            .extra
            .push(Node::stream(SIG_STREAM, vec![0x30, 0x03, 1, 2, 3])))
        .signature_valid()
    );

    // Storage named DigitalSignature or orphan MsiDigitalSignatureEx warns and is unsigned.
    for (node, warn) in [
        (
            storage(SIG_STREAM, [0; 16], vec![]),
            InstallerWarning::SignatureNotStream,
        ),
        (
            Node::stream(EX_STREAM, vec![0; 32]),
            InstallerWarning::OrphanSignatureEx,
        ),
    ] {
        let id = parse_mut(|b| b.extra.push(node));
        assert!(id.signature.is_none() && id.warnings.contains(&warn));
    }

    // Special stream names match case-insensitively (both Ex and DigitalSignature).
    let mut dse = fixture("product-dse.msi");
    let (ex_at, ex_len) = entry_pos(&dse, EX_STREAM);
    let last = ex_at + 2 * (ex_len - 1);
    assert_eq!(dse[last], b'x');
    dse[last] = b'X';
    assert!(parse_installer(&dse).unwrap().signature_valid());
    let dir = header_u32(&dse, 0x30) as usize;
    dse[512 * (dir + 1) + 128 + 0x64] ^= 1;
    assert!(!parse_installer(&dse).unwrap().signature_valid());

    let mut upper = fixture("product-sha256.msi");
    let (sig_at, _) = entry_pos(&upper, SIG_STREAM);
    assert_eq!(upper[sig_at + 2], b'D');
    upper[sig_at + 4] = b'I';
    let id = parse_installer(&upper).unwrap();
    assert!(id.signature.is_some() && id.signature_valid());

    // Oversized Ex stream, oversized DigitalSignature, and oversized SummaryInformation.
    let dse_bytes = fixture("product-dse.msi");
    let (sig_der, ex_bytes) = (
        cfb_stream(&dse_bytes, SIG_STREAM),
        cfb_stream(&dse_bytes, EX_STREAM),
    );
    assert_eq!(ex_bytes.len(), 32);

    let mut long_ex = ex_bytes.clone();
    long_ex.extend_from_slice(&[0; 40]);
    let id = parse_mut(|b| {
        b.extra.extend([
            Node::stream(SIG_STREAM, sig_der.clone()),
            Node::stream(EX_STREAM, long_ex),
        ])
    });
    assert!(
        id.warnings.contains(&InstallerWarning::SignatureTooLarge)
            && !id.signature_valid()
            && id.signature.is_some()
    );

    let mut huge = sig_der.clone();
    huge.resize(MAX_SIGNATURE_SIZE as usize + 1, 0);
    let id = parse_mut(|b| b.extra.push(Node::stream(SIG_STREAM, huge)));
    assert!(id.warnings.contains(&InstallerWarning::SignatureTooLarge) && !id.signature_valid());

    let big_sum = |byte: u8| {
        parse_mut(|m| {
            m.summary = None;
            m.extra.push(Node::stream(
                SUM_STREAM,
                vec![byte; MAX_SUMMARY_SIZE as usize + 1],
            ));
        })
    };
    let (sa, sb) = (big_sum(1), big_sum(2));
    assert!(has_summary_warn(&sa) && sa.normalised_sha256 != sb.normalised_sha256);

    // Invalid nested signature does not invalidate a valid outer signature.
    let sha1_sig = cfb_stream(&fixture("product-sha1.msi"), SIG_STREAM);
    let id = parse_mut(|b| {
        b.extra.extend([
            Node::stream(SIG_STREAM, nest_signature(&sig_der, &sha1_sig)),
            Node::stream(EX_STREAM, ex_bytes),
        ])
    });
    let sigs = &id.signature.as_ref().unwrap().signatures;
    assert_eq!(
        (sigs.len(), &sigs[0].status, &sigs[1].status),
        (2, &SignatureStatus::Valid, &SignatureStatus::DigestMismatch)
    );
    assert!(id.signature_valid());
}

// DER helpers to nest one signature inside another's unauthenticated attributes.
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
            .fold(0, |a, b| (a << 8) | usize::from(*b)),
    )
}
fn der_tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    if content.len() < 0x80 {
        out.push(content.len() as u8);
    } else {
        let bytes = content.len().to_be_bytes();
        let skip = bytes.iter().take_while(|b| **b == 0).count();
        out.push(0x80 | (bytes.len() - skip) as u8);
        out.extend_from_slice(&bytes[skip..]);
    }
    out.extend_from_slice(content);
    out
}
fn der_children(der: &[u8]) -> Vec<(usize, usize)> {
    let (h, l) = der_header(der, 0);
    let (mut out, mut pos) = (Vec::new(), h);
    while pos < h + l {
        let (ch, cl) = der_header(der, pos);
        out.push((pos, ch + cl));
        pos += ch + cl;
    }
    out
}
fn der_edit(der: &[u8], path: &[usize], f: &dyn Fn(&[u8]) -> Vec<u8>) -> Vec<u8> {
    let Some((&first, rest)) = path.split_first() else {
        return f(der);
    };
    let mut out = Vec::new();
    for (i, (at, len)) in der_children(der).into_iter().enumerate() {
        let child = &der[at..at + len];
        if i == first {
            out.extend(der_edit(child, rest, f));
        } else {
            out.extend_from_slice(child);
        }
    }
    der_tlv(der[0], &out)
}
fn nest_signature(outer: &[u8], inner: &[u8]) -> Vec<u8> {
    let oid = der_tlv(
        0x06,
        &[0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x04, 0x01],
    );
    let unsigned = der_tlv(0xa1, &der_tlv(0x30, &[oid, der_tlv(0x31, inner)].concat()));
    let (eat, elen) = der_children(outer)[1];
    let (sat, slen) = der_children(&outer[eat..eat + elen])[0];
    let signer_infos = der_children(&outer[eat + sat..eat + sat + slen]).len() - 1;
    der_edit(outer, &[1, 0, signer_infos, 0], &|si| {
        let (h, l) = der_header(si, 0);
        der_tlv(si[0], &[&si[h..h + l], unsigned.as_slice()].concat())
    })
}

#[test]
#[ignore = "writes files; run by tests/fixtures/installer/generate.sh"]
fn write_unsigned_installers() {
    let dir = std::env::var_os("PALISADE_INSTALLER_OUT").expect("set PALISADE_INSTALLER_OUT");
    std::fs::write(
        std::path::Path::new(&dir).join("product.msi"),
        product().build(),
    )
    .unwrap();
}

#[test]
#[ignore = "writes files; run by cargo xtask fuzz"]
fn write_installer_fuzz_seeds() {
    let dir = std::env::var_os("PALISADE_FUZZ_SEED_DIR").expect("set PALISADE_FUZZ_SEED_DIR");
    let dir = std::path::Path::new(&dir);
    std::fs::create_dir_all(dir).unwrap();
    let write = |name: &str, data: &[u8]| std::fs::write(dir.join(name), data).unwrap();
    write("seed-product", &product().build());
    let mut long = product();
    long.long_refs = true;
    write("seed-long-refs", &long.build());
    let mut patch = MsiBuilder {
        clsid: CLSID_PATCH,
        ..MsiBuilder::default()
    };
    patch.summary_prop(
        9,
        Prop::Str("{11111111-2222-3333-4444-555555555555}".into()),
    );
    write("seed-patch", &patch.build());
    for name in SIGNED {
        write(&format!("seed-{name}"), &fixture(name));
    }
}
