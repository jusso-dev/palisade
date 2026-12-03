//! Resource tree and version resource parsing on synthetic images.

#![allow(clippy::cast_possible_truncation, clippy::unwrap_used)]

mod common;

use common::*;
use palisade_fileid::pe::version::{
    self, FileVersionQuad, LanguageSelection, VersionField, VersionIssueKind,
};
use palisade_fileid::pe::{self, ResourceId, WarningKind, resource_type};

fn standard() -> VersionSpec<'static> {
    VersionSpec {
        fixed: Some(fixed_info((1, 2, 3, 4), (1, 2, 0, 0))),
        tables: vec![("040904B0", all_standard_strings())],
        translations: vec![(0x0409, 0x04b0)],
    }
}

fn vparse(spec: &VersionSpec<'_>) -> version::VersionInfo {
    version::parse_version_info(&spec.build()).unwrap()
}

fn spec_of<'a>(
    tables: Vec<(&'a str, Vec<Vec<u8>>)>,
    translations: Vec<(u16, u16)>,
) -> VersionSpec<'a> {
    VersionSpec {
        fixed: None,
        tables,
        translations,
    }
}

#[test]
fn extracts_every_standard_field_and_resource_summary() {
    let image = with_version(&standard()).build();
    let info = pe::parse(&image).unwrap();
    assert!(info.parse_warnings.is_empty(), "{:?}", info.parse_warnings);
    let v = info.version_info.unwrap();
    assert!(v.issues.is_empty(), "{:?}", v.issues);

    let expect = [
        (VersionField::OriginalFileName, "extool.exe"),
        (VersionField::InternalName, "extool"),
        (VersionField::FileDescription, "Example tool"),
        (VersionField::ProductName, "Example Suite"),
        (VersionField::CompanyName, "Example Org"),
        (VersionField::FileVersion, "1.2.3.4"),
        (VersionField::ProductVersion, "1.2.0.0"),
        (VersionField::LegalCopyright, "(c) Example Org"),
        (VersionField::LegalTrademarks, "None"),
        (VersionField::Comments, "Synthetic test fixture"),
        (VersionField::PrivateBuild, "pb-7"),
        (VersionField::SpecialBuild, "sb-9"),
    ];
    assert_eq!(expect.len(), VersionField::ALL.len());
    for (field, value) in expect {
        assert_eq!(v.get(field), Some(value), "{field:?}");
    }
    let fixed = v.fixed.unwrap();
    assert_eq!(
        (
            fixed.file_version,
            fixed.product_version,
            fixed.file_os,
            fixed.file_type,
            fixed.file_flags_mask
        ),
        (
            FileVersionQuad(1, 2, 3, 4),
            FileVersionQuad(1, 2, 0, 0),
            0x0004_0004,
            1,
            0x3f
        )
    );
    assert_eq!(v.file_version(), Some(FileVersionQuad(1, 2, 3, 4)));
    assert_eq!(v.product_version(), Some(FileVersionQuad(1, 2, 0, 0)));
    assert!(!v.file_version_mismatch() && !v.product_version_mismatch());
    assert_eq!(
        (v.selection, v.translations.len()),
        (Some(LanguageSelection::Translation), 1)
    );
    let table = v.selected_table().unwrap();
    assert_eq!(
        (table.key.as_str(), table.translation.unwrap().language),
        ("040904B0", 0x0409)
    );

    // Resource summary with manifest + icon + version.
    let mut b = with_version(&standard());
    b.resources.extend([
        Leaf {
            type_id: resource_type::MANIFEST,
            name_id: 1,
            lang: 0x0409,
            data: b"<assembly/>".to_vec(),
        },
        Leaf {
            type_id: resource_type::GROUP_ICON,
            name_id: 1,
            lang: 0x0407,
            data: vec![0; 20],
        },
    ]);
    let img = b.build();
    let res = pe::parse(&img).unwrap().resources.unwrap();
    assert!(res.has_icons && res.types.contains(&ResourceId::Id(resource_type::VERSION)));
    assert_eq!(
        (
            res.manifest_entries.len(),
            res.version_entries.len(),
            res.entry_count
        ),
        (1, 1, 9)
    );
    assert_eq!(
        res.manifest_entries[0].bytes(&img),
        Some(&b"<assembly/>"[..])
    );
    assert_eq!(
        res.languages.iter().copied().collect::<Vec<_>>(),
        [0x0407, 0x0409]
    );

    let none = pe::parse(&PeBuilder::default().build()).unwrap();
    assert!(none.resources.is_none() && none.version_info.is_none());
}

#[test]
fn version_mismatch_and_string_fallback() {
    // Fixed info wins over disagreeing string FileVersion; string is preserved.
    let spec = VersionSpec {
        fixed: Some(fixed_info((10, 0, 19041, 1), (10, 0, 19041, 1))),
        tables: vec![(
            "040904B0",
            vec![
                string("FileVersion", "10.0.19041.2 (release.200101-1200)"),
                string("ProductVersion", "10.0.19041.1"),
            ],
        )],
        translations: vec![],
    };
    let v = pe::parse(&with_version(&spec).build())
        .unwrap()
        .version_info
        .unwrap();
    assert_eq!(v.file_version(), Some(FileVersionQuad(10, 0, 19041, 1)));
    assert!(v.file_version_mismatch() && !v.product_version_mismatch());
    assert_eq!(
        v.get(VersionField::FileVersion),
        Some("10.0.19041.2 (release.200101-1200)")
    );

    // Without fixed info, version falls back to string table.
    let v = vparse(&spec_of(
        vec![(
            "040904B0",
            vec![string("FileVersion", "5, 812, 10240, 16384")],
        )],
        vec![],
    ));
    assert!(v.fixed.is_none() && !v.file_version_mismatch());
    assert_eq!(
        v.file_version(),
        Some(FileVersionQuad(5, 812, 10240, 16384))
    );
    assert_eq!(v.product_version(), None);
}

#[test]
fn language_selection_and_effective_file_name() {
    let de = ("040704B0", vec![string("ProductName", "Beispiel")]);
    let en = ("040904B0", vec![string("ProductName", "Example")]);
    let fr = ("040C04E4", vec![string("ProductName", "Exemple")]);
    let cases = [
        (
            None,
            vec![de.clone(), en.clone(), fr.clone()],
            vec![(0x040c, 0x04e4)],
            Some(LanguageSelection::Translation),
            Some("Exemple"),
            3,
        ),
        (
            None,
            vec![de.clone(), en.clone()],
            vec![],
            Some(LanguageSelection::EnglishUnicode),
            Some("Example"),
            2,
        ),
        (
            None,
            vec![de.clone(), en],
            vec![(0x0411, 0x04b0)],
            Some(LanguageSelection::EnglishUnicode),
            Some("Example"),
            2,
        ),
        (
            None,
            vec![fr, de],
            vec![],
            Some(LanguageSelection::First),
            Some("Exemple"),
            2,
        ),
        (
            Some(fixed_info((1, 0, 0, 0), (1, 0, 0, 0))),
            vec![],
            vec![(0x0409, 0x04b0)],
            None,
            None,
            0,
        ),
    ];
    for (fixed, tables, translations, sel, prod, langs) in cases {
        let v = vparse(&VersionSpec {
            fixed,
            tables,
            translations,
        });
        assert_eq!(
            (
                v.selection,
                v.get(VersionField::ProductName),
                v.all_langs.len()
            ),
            (sel, prod, langs)
        );
        if sel.is_none() {
            assert_eq!(
                (
                    v.selected,
                    v.effective_file_name(VersionField::OriginalFileName)
                ),
                (None, None)
            );
        }
    }

    // Effective file name fallback chain.
    let build = |strings| vparse(&spec_of(vec![("040904B0", strings)], vec![]));
    let full = build(all_standard_strings());
    let n = full
        .effective_file_name(VersionField::OriginalFileName)
        .unwrap();
    assert_eq!(
        (n.field, n.value),
        (VersionField::OriginalFileName, "extool.exe")
    );
    assert_eq!(
        full.effective_file_name(VersionField::FileDescription)
            .unwrap()
            .field,
        VersionField::FileDescription
    );
    assert_eq!(full.effective_file_name(VersionField::CompanyName), None);

    let partial = build(vec![
        string("OriginalFilename", ""),
        string("InternalName", "   "),
        string("ProductName", "Example Suite"),
    ]);
    let n = partial
        .effective_file_name(VersionField::OriginalFileName)
        .unwrap();
    assert_eq!(
        (n.field, n.value),
        (VersionField::ProductName, "Example Suite")
    );
    assert_eq!(
        build(vec![string("CompanyName", "Example Org")])
            .effective_file_name(VersionField::OriginalFileName),
        None
    );
}

#[test]
fn string_encoding_padding_and_non_ascii() {
    let mut padded: Vec<u16> = "extool.exe".encode_utf16().collect();
    padded.extend([0, 0, 0, 0]);
    let mut no_nul: Vec<u16> = "Example".encode_utf16().collect();
    no_nul.truncate(7);
    let v = vparse(&spec_of(
        vec![(
            "040904B0",
            vec![
                string_raw("OriginalFilename", &padded),
                string_raw("ProductName", &no_nul),
                string_raw("Comments", &[]),
            ],
        )],
        vec![],
    ));
    assert_eq!(v.get(VersionField::OriginalFileName), Some("extool.exe"));
    assert_eq!(v.get(VersionField::ProductName), Some("Example"));
    assert_eq!(v.get(VersionField::Comments), Some(""));
    assert_eq!(
        v.selected_table().unwrap().get("originalfilename"),
        Some("extool.exe")
    );

    let v = vparse(&spec_of(
        vec![("041104B0", vec![string("ProductName", "製品 Ünïcode ✓")])],
        vec![(0x0411, 0x04b0)],
    ));
    assert_eq!(v.get(VersionField::ProductName), Some("製品 Ünïcode ✓"));
}

#[test]
fn malformed_version_resources_and_caps() {
    let err = version::parse_version_info(&block("VS_VERSION_INFX", &[], 0, 0, &[])).unwrap_err();
    assert_eq!(
        err.kind,
        VersionIssueKind::BadRootKey("VS_VERSION_INFX".into())
    );

    // Bad fixed info signature is ignored, not fatal.
    let mut fixed = fixed_info((1, 0, 0, 0), (1, 0, 0, 0));
    fixed[0] = 0;
    let v = vparse(&VersionSpec {
        fixed: Some(fixed),
        tables: vec![("040904B0", vec![string("ProductName", "X")])],
        translations: vec![],
    });
    assert!(
        v.fixed.is_none()
            && v.issues
                .iter()
                .any(|i| i.kind == VersionIssueKind::BadFixedInfo)
    );
    assert_eq!(v.get(VersionField::ProductName), Some("X"));

    // Bad string table key reported, strings kept.
    let v = vparse(&spec_of(
        vec![("english", vec![string("ProductName", "X")])],
        vec![],
    ));
    assert!(
        v.issues
            .iter()
            .any(|i| i.kind == VersionIssueKind::BadStringTableKey("english".into()))
    );
    assert_eq!(v.get(VersionField::ProductName), Some("X"));

    // Child overrun is clamped to parent and reported at child offset.
    let mut data = standard().build();
    assert_eq!(u16::from_le_bytes([data[0], data[1]]) as usize, data.len());
    let key = "VS_VERSION_INFO".encode_utf16().count() * 2 + 2;
    let child = ((6 + key).next_multiple_of(4) + 52).next_multiple_of(4);
    let child_key: Vec<u8> = "StringFileInfo"
        .encode_utf16()
        .flat_map(u16::to_le_bytes)
        .collect();
    assert_eq!(
        &data[child + 6..child + 6 + child_key.len()],
        &child_key[..]
    );
    let child_len = u16::from_le_bytes([data[child], data[child + 1]]) as usize;
    data[child..child + 2].copy_from_slice(&((child_len + 0x200) as u16).to_le_bytes());
    let v = version::parse_version_info(&data).unwrap();
    let overruns: Vec<_> = v
        .issues
        .iter()
        .filter(|i| i.kind == VersionIssueKind::BlockOverrun)
        .collect();
    assert_eq!((overruns.len(), overruns[0].offset), (1, child as u64));
    assert_eq!(v.get(VersionField::OriginalFileName), Some("extool.exe"));

    // Every truncation point parses or fails without panicking.
    let data = standard().build();
    for cut in 0..data.len() {
        let _ = version::parse_version_info(&data[..cut]);
    }

    // String table count cap.
    let tables = (0..version::MAX_STRING_TABLES + 5)
        .map(|_| ("040904B0", vec![string("ProductName", "X")]))
        .collect();
    let v = vparse(&spec_of(tables, vec![]));
    assert_eq!(v.all_langs.len(), version::MAX_STRING_TABLES);
    assert!(
        v.issues
            .iter()
            .any(|i| i.kind == VersionIssueKind::TooManyStringTables)
    );
}

#[test]
fn malformed_resource_trees_warn_in_image() {
    // Bad version resource in image.
    let img = PeBuilder {
        resources: vec![Leaf {
            type_id: resource_type::VERSION,
            name_id: 1,
            lang: 0x0409,
            data: block("NOT_VERSION", &[], 0, 0, &[]),
        }],
        ..PeBuilder::default()
    }
    .build();
    let info = pe::parse(&img).unwrap();
    assert!(info.version_info.is_none());
    assert!(info.parse_warnings.iter().any(|w| matches!(&w.kind, WarningKind::VersionInfo(i) if matches!(i.kind, VersionIssueKind::BadRootKey(_)))));

    // Self-referential resource directory loop.
    let mut img = with_version(&standard()).build();
    let root = pe::parse(&img)
        .unwrap()
        .sections
        .iter()
        .find(|s| s.name == ".rsrc")
        .unwrap()
        .pointer_to_raw_data as usize;
    img[root + 20..root + 24].copy_from_slice(&0x8000_0000_u32.to_le_bytes());
    let info = pe::parse(&img).unwrap();
    assert!(
        info.parse_warnings
            .iter()
            .any(|w| w.kind == WarningKind::ResourceLoop)
    );
    assert!(info.version_info.is_none());

    // Out-of-bounds ID entry count in root directory.
    let mut img = with_version(&standard()).build();
    img[root + 14..root + 16].copy_from_slice(&0xffff_u16.to_le_bytes());
    let info = pe::parse(&img).unwrap();
    assert!(!info.parse_warnings.is_empty() && info.resources.is_some());
}
