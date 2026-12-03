//! Property tests for the parsers and hashers.

#![allow(clippy::cast_possible_truncation, clippy::unwrap_used)]

mod common;

use common::*;
use palisade_fileid::hash::{AlgorithmSet, MultiHasher, hash_bytes};
use palisade_fileid::pe::{
    self, MAX_SECTIONS, MAX_WARNINGS, PeInfo,
    version::{self, FileVersionQuad, MAX_STRING_TABLES},
};
use proptest::{collection::vec as pvec, prelude::*};

fn check_bounds(data: &[u8], info: &PeInfo) {
    assert!(
        info.parse_warnings.len() <= MAX_WARNINGS
            && info.data_directories.len() <= 16
            && info.e_lfanew <= pe::MAX_E_LFANEW
    );
    assert!(info.sections.len() <= MAX_SECTIONS && info.sections.len() <= data.len() / 40);
    for s in &info.sections {
        assert!(
            s.entropy.is_none_or(|e| (0.0..=8.0 + 1e-9).contains(&e)),
            "entropy {:?}",
            s.entropy
        );
        if let Some(off) = info.rva_to_offset(s.virtual_address, 1) {
            let Some(owner) = info.section_for_rva(s.virtual_address) else {
                panic!("no section for {:#x}", s.virtual_address);
            };
            let Some((start, _)) = owner.file_data(info.optional.file_alignment) else {
                panic!("no file data for {:#x}", s.virtual_address);
            };
            assert_eq!(
                off,
                u64::from(start) + u64::from(s.virtual_address - owner.virtual_address)
            );
        }
    }
    assert!(info.certificate_table.is_none_or(|c| c.size > 0
        && c.offset >= u64::from(info.optional.size_of_headers)
        && c.offset + c.size <= data.len() as u64));
    assert!(
        info.overlay
            .is_none_or(|o| o.offset + o.size == data.len() as u64)
    );
    if let Some(r) = &info.resources {
        assert!(
            r.version_resource
                .as_ref()
                .is_none_or(|v| v.name == pe::ResourceId::Id(1))
                && r.entry_count <= 65_535
        );
        assert!(
            r.version_entries
                .iter()
                .chain(&r.manifest_entries)
                .all(|l| l.bytes(data).is_none_or(|b| b.len() == l.size as usize))
        );
    }
    assert!(
        info.version_info
            .as_ref()
            .is_none_or(|v| v.all_langs.len() <= MAX_STRING_TABLES
                && v.selected.is_none_or(|i| i < v.all_langs.len()))
    );
    if let Some(i) = &info.imports {
        assert!(
            i.modules.len() <= pe::MAX_IMPORT_MODULES
                && i.function_count <= pe::MAX_IMPORTED_FUNCTIONS
        );
        assert!(
            i.all_module_names.iter().map(String::len).sum::<usize>() <= pe::MAX_MODULE_NAME_BYTES
        );
        assert!(!i.modules.iter().any(|m| m.name_cut || m.name_lossy) || i.truncated);
        assert_eq!(
            i.modules.iter().map(|m| m.functions.len()).sum::<usize>(),
            i.function_count
        );
    }
    assert!(
        info.exports
            .as_ref()
            .is_none_or(|e| e.exports.len() <= pe::MAX_EXPORTS)
    );
    assert!(
        info.manifest
            .as_ref()
            .is_none_or(|m| m.supported_os.len() <= pe::manifest::MAX_SUPPORTED_OS
                && info.manifest_id.is_some())
    );
    assert!(info.optional.subsystem == pe::Subsystem::Native || !info.is_kernel_driver());
}

fn parse_checked(data: &[u8]) {
    if let Ok(info) = pe::parse(data) {
        check_bounds(data, &info);
    }
}

const SEED_MANIFEST: &str = concat!(
    r#"<?xml version="1.0" encoding="UTF-8"?><assembly><assemblyIdentity name="Seed" version="1.0.0.0"/>"#,
    r#"<trustInfo><security><requestedPrivileges><requestedExecutionLevel level="requireAdministrator" uiAccess="false"/></requestedPrivileges></security></trustInfo>"#,
    r#"<compatibility><application><supportedOS Id="{00000000-0000-0000-0000-000000000000}"/></application></compatibility>"#,
    r#"<application><windowsSettings><autoElevate>true</autoElevate><dpiAware>true</dpiAware></windowsSettings></application></assembly>"#,
);

fn base_version(prod: (u16, u16, u16, u16)) -> VersionSpec<'static> {
    VersionSpec {
        fixed: Some(fixed_info((1, 2, 3, 4), prod)),
        tables: vec![("040904B0", all_standard_strings())],
        translations: vec![(0x0409, 0x04b0)],
    }
}

fn seed_images() -> Vec<Vec<u8>> {
    let mut version = base_version((1, 2, 0, 0));
    version
        .tables
        .push(("040704B0", vec![string("ProductName", "Beispiel")]));
    version.translations = vec![(0x0407, 0x04b0)];
    let mut rich = with_version(&version);
    rich.resources.push(Leaf {
        type_id: 24,
        name_id: 1,
        lang: 0x0409,
        data: SEED_MANIFEST.as_bytes().to_vec(),
    });
    rich.debug = Some(DebugSpec {
        pdb_guid: [7; 16],
        pdb_age: 2,
        pdb_path: "out\\tool.pdb".into(),
        repro: true,
        pogo: true,
    });
    rich.certificate = Some(vec![0x30; 40]);
    rich.overlay = vec![0xee; 33];
    vec![
        PeBuilder::default().build(),
        PeBuilder::pe32().build(),
        rich.build(),
        PeBuilder {
            pe32_plus: false,
            ..rich
        }
        .build(),
    ]
}

#[derive(Debug, Clone)]
enum Mutation {
    Flip { at: usize, mask: u8 },
    Write32 { at: usize, value: u32 },
    Truncate { len: usize },
}

fn mutation() -> impl Strategy<Value = Mutation> {
    let at = prop_oneof![3 => 0_usize..0x400, 1 => any::<usize>()];
    let interesting = prop_oneof![
        Just(0_u32),
        Just(1),
        Just(0x7fff_ffff),
        Just(0x8000_0000),
        Just(0xffff_ffff),
        Just(0xffff),
        any::<u32>()
    ];
    prop_oneof![
        (at.clone(), any::<u8>()).prop_map(|(at, mask)| Mutation::Flip { at, mask }),
        (at.clone(), interesting).prop_map(|(at, value)| Mutation::Write32 { at, value }),
        at.prop_map(|len| Mutation::Truncate { len }),
    ]
}

fn apply(mut data: Vec<u8>, mutations: &[Mutation]) -> Vec<u8> {
    for m in mutations {
        if data.is_empty() {
            break;
        }
        match *m {
            Mutation::Flip { at, mask } => {
                let i = at % data.len();
                data[i] ^= mask;
            }
            Mutation::Write32 { at, value } => {
                let i = at % data.len();
                for (k, b) in value.to_le_bytes().iter().enumerate() {
                    if let Some(s) = data.get_mut(i + k) {
                        *s = *b;
                    }
                }
            }
            Mutation::Truncate { len } => data.truncate(len % (data.len() + 1)),
        }
    }
    data
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 512, ..ProptestConfig::default() })]
    #[test]
    fn parse_never_panics_on_random_bytes(data in pvec(any::<u8>(), 0..4096)) { parse_checked(&data); }
    #[test]
    fn parse_never_panics_on_random_bytes_after_a_valid_dos_header(tail in pvec(any::<u8>(), 0..4096), lfanew in 0_u32..0x200) {
        let mut data = vec![0_u8; 64];
        data[..2].copy_from_slice(b"MZ");
        data[0x3c..0x40].copy_from_slice(&lfanew.to_le_bytes());
        data.extend(tail);
        if let Some(sig) = data.get_mut(lfanew as usize..lfanew as usize + 4) { sig.copy_from_slice(b"PE\0\0"); }
        parse_checked(&data);
    }
    #[test]
    fn parse_never_panics_on_mutated_images(seed in 0_usize..4, mutations in pvec(mutation(), 1..12)) {
        parse_checked(&apply(seed_images().swap_remove(seed), &mutations));
    }
    #[test]
    fn version_info_never_panics(mutations in pvec(mutation(), 0..12), random in pvec(any::<u8>(), 0..1024)) {
        for data in [apply(base_version((5, 6, 7, 8)).build(), &mutations), random] {
            if let Ok(v) = version::parse_version_info(&data) {
                prop_assert!(v.all_langs.len() <= MAX_STRING_TABLES);
                let _ = (v.file_version(), v.effective_file_name(version::VersionField::OriginalFileName));
            }
        }
    }
    #[test]
    fn hashing_is_independent_of_chunking(data in pvec(any::<u8>(), 0..2048), cuts in pvec(any::<usize>(), 0..8)) {
        let whole = hash_bytes(&data, AlgorithmSet::ALL);
        let mut pts: Vec<usize> = cuts.iter().map(|c| c % (data.len() + 1)).collect();
        pts.extend([0, data.len()]);
        pts.sort_unstable();
        let mut hasher = MultiHasher::new(AlgorithmSet::ALL);
        for pair in pts.windows(2) { hasher.update(&data[pair[0]..pair[1]]); }
        prop_assert_eq!(hasher.finalize(), whole);
    }
    #[test]
    fn quad_order_matches_tuple_order(a in any::<[u16; 4]>(), b in any::<[u16; 4]>()) {
        let (qa, qb) = (FileVersionQuad(a[0], a[1], a[2], a[3]), FileVersionQuad(b[0], b[1], b[2], b[3]));
        prop_assert_eq!(qa.cmp(&qb), a.cmp(&b));
        prop_assert_eq!(FileVersionQuad::parse_prefix(&qa.to_string()), Some(qa));
    }
    #[test]
    fn quad_parse_never_panics(text in "\\PC{0,40}") { let _ = FileVersionQuad::parse_prefix(&text); }
}

#[test]
fn seed_images_and_truncations() {
    let seeds = seed_images();
    for image in &seeds {
        let info = pe::parse(image).unwrap();
        assert!(info.parse_warnings.is_empty(), "{:?}", info.parse_warnings);
        check_bounds(image, &info);
    }
    let rich = &seeds[2];
    let info = pe::parse(rich).unwrap();
    assert_eq!(
        (info.manifest_id, info.manifest.unwrap().auto_elevate),
        (Some(1), Some(true))
    );
    for len in 0..rich.len() {
        parse_checked(&rich[..len]);
    }
}

#[test]
fn section_limits_and_entropy_budget() {
    let builder = PeBuilder::default();
    let table = builder.section_table_offset();
    let mut image = builder.build();
    image.resize(0x8000, 0x41);
    let count = (0x400 - table) / 40;
    image[COFF_OFFSET + 2..COFF_OFFSET + 4].copy_from_slice(&(count as u16).to_le_bytes());
    for i in 0..count {
        let at = table + i * 40;
        image[at + 16..at + 20].copy_from_slice(&0x7e00_u32.to_le_bytes());
        image[at + 20..at + 24].copy_from_slice(&0x200_u32.to_le_bytes());
    }
    let info = pe::parse(&image).unwrap();
    assert!(
        info.sections.len() == count
            && info.sections[0].entropy.is_some()
            && info.sections[1].entropy.is_none()
    );
    assert!(
        info.parse_warnings
            .iter()
            .any(|w| matches!(w.kind, pe::WarningKind::EntropyBudgetExhausted { index: 1 }))
    );

    let mut image = builder.build();
    image.resize(table + 40 * (MAX_SECTIONS + 10), 0);
    image[COFF_OFFSET + 2..COFF_OFFSET + 4]
        .copy_from_slice(&((MAX_SECTIONS + 10) as u16).to_le_bytes());
    let info = pe::parse(&image).unwrap();
    assert_eq!(info.sections.len(), MAX_SECTIONS);
    assert!(info.parse_warnings.iter().any(|w| matches!(w.kind, pe::WarningKind::TooManySections(n) if usize::from(n) == MAX_SECTIONS + 10)));
}

#[test]
#[ignore = "writes files; run on demand to seed the fuzz corpora"]
fn write_fuzz_seeds() {
    let dir = std::env::var_os("PALISADE_FUZZ_SEED_DIR").expect("set PALISADE_FUZZ_SEED_DIR");
    let dir = std::path::Path::new(&dir);
    std::fs::create_dir_all(dir).unwrap();
    for (i, image) in seed_images().iter().enumerate() {
        std::fs::write(dir.join(format!("seed-pe-{i}")), image).unwrap();
    }
    std::fs::write(dir.join("seed-version"), base_version((1, 2, 0, 0)).build()).unwrap();
}
