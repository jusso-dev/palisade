//! Imports, exports, driver classification, manifests, elevation heuristic and name normalisation (#45).

#![allow(clippy::cast_possible_truncation, clippy::unwrap_used)]

mod common;

use common::*;
use palisade_fileid::pe::manifest::{MAX_DEPTH, MAX_MANIFEST_SIZE, parse_manifest};
use palisade_fileid::pe::{
    self, DriverSignal, ElevationReason, ExecutionLevel, ExportTarget, ImportedFunction,
    ManifestError, NormalizedName, PeInfo, WarningKind,
};
use proptest::prelude::*;

const DIR_EXPORT: usize = 0;
const DIR_IMPORT: usize = 1;
const PAGE: usize = SECTION_ALIGNMENT as usize;

fn put16(buf: &mut [u8], at: usize, v: u16) {
    buf[at..at + 2].copy_from_slice(&v.to_le_bytes());
}
fn put32(buf: &mut [u8], at: usize, v: u32) {
    buf[at..at + 4].copy_from_slice(&v.to_le_bytes());
}
fn put64(buf: &mut [u8], at: usize, v: u64) {
    buf[at..at + 8].copy_from_slice(&v.to_le_bytes());
}

type Import<'a> = (&'a str, Vec<Result<&'a str, u16>>);

fn parse(image: &[u8]) -> PeInfo {
    pe::parse(image).unwrap()
}
fn native(b: PeBuilder) -> PeBuilder {
    PeBuilder { subsystem: 1, ..b }
}
fn has_warn(info: &PeInfo, kind: WarningKind) -> bool {
    info.parse_warnings.iter().any(|w| w.kind == kind)
}
fn leaf_manifest(name_id: u16, data: Vec<u8>) -> Leaf {
    Leaf {
        type_id: 24,
        name_id,
        lang: 0x0409,
        data,
    }
}
fn with_manifest(xml: &[u8]) -> PeBuilder {
    PeBuilder {
        resources: vec![leaf_manifest(1, xml.to_vec())],
        ..PeBuilder::default()
    }
}
fn level_manifest(level: &str) -> String {
    format!(
        r#"<assembly><trustInfo><security><requestedPrivileges><requestedExecutionLevel level="{level}"/></requestedPrivileges></security></trustInfo></assembly>"#
    )
}
fn settings(inner: &str) -> String {
    format!(
        "<assembly><application><windowsSettings>{inner}</windowsSettings></application></assembly>"
    )
}

fn import_section(rva: u32, imports: &[Import<'_>], pe32_plus: bool) -> Vec<u8> {
    let thunk = if pe32_plus { 8 } else { 4 };
    let mut out = vec![0_u8; (imports.len() + 1) * 20];
    for (i, (module, functions)) in imports.iter().enumerate() {
        while !out.len().is_multiple_of(8) {
            out.push(0);
        }
        let thunks_at = out.len();
        out.resize(thunks_at + (functions.len() + 1) * thunk, 0);
        for (j, f) in functions.iter().enumerate() {
            let slot = thunks_at + j * thunk;
            let value: u64 = match f {
                Ok(name) => {
                    while !out.len().is_multiple_of(2) {
                        out.push(0);
                    }
                    let at = out.len();
                    out.extend_from_slice(&(j as u16).to_le_bytes());
                    out.extend_from_slice(name.as_bytes());
                    out.push(0);
                    u64::from(rva + at as u32)
                }
                Err(ord) => {
                    if pe32_plus {
                        (1 << 63) | u64::from(*ord)
                    } else {
                        (1 << 31) | u64::from(*ord)
                    }
                }
            };
            if pe32_plus {
                put64(&mut out, slot, value);
            } else {
                put32(&mut out, slot, value as u32);
            }
        }
        let name_at = out.len();
        out.extend_from_slice(module.as_bytes());
        out.push(0);
        put32(&mut out, i * 20, rva + thunks_at as u32);
        put32(&mut out, i * 20 + 12, rva + name_at as u32);
        put32(&mut out, i * 20 + 16, rva + thunks_at as u32);
    }
    out
}

fn export_section(rva: u32, dll: &str, names: &[&str], forward: &[(usize, &str)]) -> Vec<u8> {
    let n = names.len();
    let mut out = vec![0_u8; 40];
    let (functions_at, names_at, ordinals_at) = (40, 40 + n * 4, 40 + n * 8);
    out.resize(ordinals_at + n * 2, 0);
    let dll_at = out.len();
    out.extend_from_slice(dll.as_bytes());
    out.push(0);
    for (i, name) in names.iter().enumerate() {
        let at = out.len();
        out.extend_from_slice(name.as_bytes());
        out.push(0);
        put32(&mut out, names_at + i * 4, rva + at as u32);
        put16(&mut out, ordinals_at + i * 2, i as u16);
        put32(&mut out, functions_at + i * 4, 0x1000 + (i as u32 % 0x100));
    }
    for &(i, target) in forward {
        let at = out.len();
        out.extend_from_slice(target.as_bytes());
        out.push(0);
        put32(&mut out, functions_at + i * 4, rva + at as u32);
    }
    put32(&mut out, 12, rva + dll_at as u32);
    put32(&mut out, 16, 1);
    put32(&mut out, 20, n as u32);
    put32(&mut out, 24, n as u32);
    put32(&mut out, 28, rva + functions_at as u32);
    put32(&mut out, 32, rva + names_at as u32);
    put32(&mut out, 36, rva + ordinals_at as u32);
    out
}

fn raw_export_section(rva: u32, entries: &[(Vec<u8>, u16)], functions: &[u32]) -> Vec<u8> {
    let mut out = vec![0_u8; 40];
    let functions_at = out.len();
    for f in functions {
        out.extend_from_slice(&f.to_le_bytes());
    }
    let names_at = out.len();
    out.resize(names_at + entries.len() * 4, 0);
    let ordinals_at = out.len();
    out.resize(ordinals_at + entries.len() * 2, 0);
    for (i, (name, ordinal)) in entries.iter().enumerate() {
        let at = out.len();
        out.extend_from_slice(name);
        out.push(0);
        put32(&mut out, names_at + i * 4, rva + at as u32);
        put16(&mut out, ordinals_at + i * 2, *ordinal);
    }
    put32(&mut out, 16, 1);
    put32(&mut out, 20, functions.len() as u32);
    put32(&mut out, 24, entries.len() as u32);
    put32(&mut out, 28, rva + functions_at as u32);
    put32(&mut out, 32, rva + names_at as u32);
    put32(&mut out, 36, rva + ordinals_at as u32);
    out
}

fn with_directory(mut b: PeBuilder, index: usize, body: impl FnOnce(u32) -> Vec<u8>) -> Vec<u8> {
    let rva = SECTION_ALIGNMENT * (b.sections.len() as u32 + 1);
    let data = body(rva);
    let size = data.len() as u32;
    b = b.section(
        ".idata",
        data,
        IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ,
    );
    let mut image = b.build();
    let at = b.data_directory_offset(index);
    put32(&mut image, at, rva);
    put32(&mut image, at + 4, size);
    image
}

fn exports_of(entries: &[(Vec<u8>, u16)], functions: &[u32]) -> PeInfo {
    parse(&with_directory(PeBuilder::dll(), DIR_EXPORT, |rva| {
        raw_export_section(rva, entries, functions)
    }))
}

fn export_image(entries: &[(Vec<u8>, u16)], functions: &[u32]) -> (Vec<u8>, usize) {
    let image = with_directory(PeBuilder::dll(), DIR_EXPORT, |rva| {
        raw_export_section(rva, entries, functions)
    });
    let start = parse(&image).sections.last().unwrap().pointer_to_raw_data as usize;
    (image, start)
}

fn zero_fill_image(
    builder: PeBuilder,
    index: usize,
    body: impl FnOnce(u32) -> Vec<u8>,
    dir: (u32, u32),
    raw_len: u32,
) -> Vec<u8> {
    let section = builder.sections.len();
    let rva = SECTION_ALIGNMENT * (section as u32 + 1);
    let mut data = body(rva);
    data.truncate(raw_len as usize);
    data.resize(0x400, 0xff);
    let mut b = builder.section(
        ".idata",
        data,
        IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ,
    );
    b.sections.last_mut().unwrap().virtual_size = Some(0x2000);
    let mut image = b.build();
    let at = b.data_directory_offset(index);
    put32(&mut image, at, rva + dir.0);
    put32(&mut image, at + 4, dir.1);
    put32(
        &mut image,
        b.section_table_offset() + section * 40 + 16,
        raw_len,
    );
    image
}

fn adjacent_image(
    builder: PeBuilder,
    index: usize,
    dir: u32,
    build: impl FnOnce(u32, u32) -> (Vec<u8>, Vec<u8>),
) -> Vec<u8> {
    let a = SECTION_ALIGNMENT * (builder.sections.len() as u32 + 1);
    let (mut head, tail) = build(a, a + SECTION_ALIGNMENT);
    assert!(head.len() <= PAGE);
    head.resize(PAGE, 0xee);
    let flags = IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ;
    let b = builder
        .section(".a", head, flags)
        .section(".b", tail, flags);
    let mut image = b.build();
    let at = b.data_directory_offset(index);
    put32(&mut image, at, a + dir);
    put32(&mut image, at + 4, 40);
    image
}

fn tail_import_table(rva: u32) -> Vec<u8> {
    let mut out = vec![0_u8; 64];
    put64(&mut out, 0, (1 << 63) | 7);
    out[16..22].copy_from_slice(b"a.dll\0");
    put32(&mut out, 24, rva);
    put32(&mut out, 36, rva + 16);
    put32(&mut out, 40, rva);
    out
}

fn tail_thunk_table(rva: u32) -> Vec<u8> {
    let mut out = vec![0_u8; 64];
    put32(&mut out, 12, rva + 40);
    put32(&mut out, 16, rva + 48);
    out[40..46].copy_from_slice(b"a.dll\0");
    put64(&mut out, 48, (1 << 63) | 7);
    out
}

fn name_over_sections(pieces: &[&[u8]]) -> Vec<u8> {
    let builder = PeBuilder::default();
    let mut image = builder.build();
    put32(&mut image, OPT_OFFSET + 32, 1);
    put32(&mut image, OPT_OFFSET + 36, 1);
    let text = SIZE_OF_HEADERS as usize;
    image[text..text + 0x50].fill(0);
    put32(&mut image, text, 0x1040);
    put32(&mut image, text + 12, 0x2000);
    put32(&mut image, text + 16, 0x1040);
    put64(&mut image, text + 0x40, (1 << 63) | 7);
    let dir = builder.data_directory_offset(DIR_IMPORT);
    put32(&mut image, dir, 0x1000);
    put32(&mut image, dir + 4, 40);
    let table = builder.section_table_offset();
    let mut rva = 0x2000_u32;
    for (i, piece) in pieces.iter().enumerate() {
        let raw = image.len() as u32;
        image.extend_from_slice(piece);
        let at = table + (i + 1) * 40;
        image[at..at + 8].copy_from_slice(b".n\0\0\0\0\0\0");
        put32(&mut image, at + 8, piece.len() as u32);
        put32(&mut image, at + 12, rva);
        put32(&mut image, at + 16, piece.len() as u32);
        put32(&mut image, at + 20, raw);
        put32(
            &mut image,
            at + 36,
            IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ,
        );
        rva += piece.len() as u32;
    }
    put16(&mut image, COFF_OFFSET + 2, (pieces.len() + 1) as u16);
    put32(&mut image, OPT_OFFSET + 56, rva);
    image
}

// --- Imports & Drivers. ------------------------------------------------------

#[test]
fn imports_basic_caps_and_errors() {
    // PE32+ and PE32 imports.
    for pe32_plus in [true, false] {
        let base = if pe32_plus {
            PeBuilder::default()
        } else {
            PeBuilder::pe32()
        };
        let image = with_directory(base, DIR_IMPORT, |rva| {
            import_section(
                rva,
                &[
                    (
                        "KERNEL32.dll",
                        vec![Ok("CreateFileW"), Ok("ReadFile"), Err(17)],
                    ),
                    ("USER32.dll", vec![Ok("MessageBoxW")]),
                ],
                pe32_plus,
            )
        });
        let info = parse(&image);
        assert!(info.parse_warnings.is_empty(), "{:?}", info.parse_warnings);
        let imp = info.imports.unwrap();
        assert!(!imp.truncated && imp.function_count == 4);
        assert_eq!(
            imp.modules
                .iter()
                .map(|m| m.name.as_str())
                .collect::<Vec<_>>(),
            ["KERNEL32.dll", "USER32.dll"]
        );
        assert_eq!(
            imp.modules[0].functions,
            [
                ImportedFunction::Name {
                    name: "CreateFileW".into(),
                    hint: 0
                },
                ImportedFunction::Name {
                    name: "ReadFile".into(),
                    hint: 1
                },
                ImportedFunction::Ordinal(17),
            ]
        );
        assert!(imp.imports_module("kernel32.DLL") && !imp.imports_module("ntdll.dll"));
    }

    // Cap at 10,000 vs exact 10,000.
    let over: Vec<Result<&str, u16>> = (0..10_050_u16).map(Err).collect();
    let imp = parse(&with_directory(PeBuilder::default(), DIR_IMPORT, |rva| {
        import_section(
            rva,
            &[("a.dll", over.clone()), ("ntoskrnl.exe", vec![Err(1)])],
            true,
        )
    }))
    .imports
    .unwrap();
    assert!(imp.function_count == 10_000 && imp.truncated && imp.imports_module("ntoskrnl.exe"));
    let exact: Vec<Result<&str, u16>> = (0..10_000_u16).map(Err).collect();
    let imp = parse(&with_directory(PeBuilder::default(), DIR_IMPORT, |rva| {
        import_section(rva, &[("a.dll", exact.clone())], true)
    }))
    .imports
    .unwrap();
    assert!(imp.function_count == 10_000 && !imp.truncated);

    // Unmapped & unterminated import table.
    let mut img = with_directory(PeBuilder::default(), DIR_IMPORT, |rva| {
        import_section(rva, &[("a.dll", vec![Err(1)])], true)
    });
    put32(
        &mut img,
        PeBuilder::default().data_directory_offset(DIR_IMPORT),
        0x00f0_0000,
    );
    let info = parse(&img);
    assert!(
        info.imports.is_none()
            && has_warn(
                &info,
                WarningKind::DirectoryNotMapped(pe::DataDirectoryKind::Import)
            )
    );

    let info = parse(&with_directory(PeBuilder::default(), DIR_IMPORT, |_| {
        vec![0xff; PAGE]
    }));
    let imp = info.imports.as_ref().unwrap();
    assert!(
        imp.truncated
            && imp.modules.is_empty()
            && has_warn(&info, WarningKind::ImportTableTruncated)
    );

    // Bad descriptors and thunks warn once.
    let info = parse(&with_directory(PeBuilder::default(), DIR_IMPORT, |rva| {
        let mut out = vec![0_u8; 5 * 20];
        let name_at = out.len();
        out.extend_from_slice(b"ok.dll\0");
        while !out.len().is_multiple_of(8) {
            out.push(0);
        }
        let thunks_at = out.len();
        out.resize(thunks_at + 16, 0);
        put64(&mut out, thunks_at, (1 << 63) | 7);
        for d in 0..3 {
            put32(&mut out, d * 20 + 12, 0x00f0_0000);
            put32(&mut out, d * 20 + 16, rva + thunks_at as u32);
        }
        put32(&mut out, 3 * 20 + 12, rva + name_at as u32);
        put32(&mut out, 3 * 20 + 16, 0x00f0_0000);
        out
    }));
    let imp = info.imports.as_ref().unwrap();
    assert!(
        imp.truncated
            && imp.imports_module("OK.DLL")
            && imp.modules.len() == 1
            && imp.modules[0].function_count == 0
    );
    assert_eq!(
        info.parse_warnings
            .iter()
            .filter(|w| w.kind == WarningKind::ImportTableMalformed)
            .count(),
        1,
        "{:?}",
        info.parse_warnings
    );

    // Loader stop (no IAT) and FirstThunk fallback (no OriginalFirstThunk).
    let info = parse(&with_directory(PeBuilder::default(), DIR_IMPORT, |rva| {
        let mut body = import_section(
            rva,
            &[("a.dll", vec![Err(1)]), ("b.dll", vec![Err(2)])],
            true,
        );
        put32(&mut body, 20, 0);
        put32(&mut body, 36, 0);
        put32(&mut body, 24, 0xdead_beef);
        body
    }));
    let imp = info.imports.as_ref().unwrap();
    assert!(imp.modules.len() == 1 && !imp.truncated && info.parse_warnings.is_empty());

    let imp = parse(&with_directory(PeBuilder::default(), DIR_IMPORT, |rva| {
        let mut body = import_section(rva, &[("a.dll", vec![Ok("Fn")])], true);
        put32(&mut body, 0, 0);
        body
    }))
    .imports
    .unwrap();
    assert_eq!(
        imp.modules[0].functions,
        [ImportedFunction::Name {
            name: "Fn".into(),
            hint: 0
        }]
    );

    // Fixture directory with debug info appended.
    let dbg_builder = PeBuilder {
        debug: Some(DebugSpec {
            pdb_guid: [3; 16],
            pdb_age: 1,
            pdb_path: "x.pdb".into(),
            repro: false,
            pogo: false,
        }),
        ..PeBuilder::default()
    };
    let info = parse(&with_directory(dbg_builder, DIR_IMPORT, |rva| {
        import_section(rva, &[("a.dll", vec![Err(1)])], true)
    }));
    assert!(
        info.parse_warnings.is_empty()
            && info.imports.unwrap().imports_module("a.dll")
            && info.debug.codeview.is_some()
    );
}

#[test]
fn imports_memory_caps_zero_fill_lossy_and_adjacent() {
    // Module name memory cap & kernel import past padding.
    let names: Vec<String> = (0..3000)
        .map(|i| format!("{i:04}{}", "m".repeat(500)))
        .collect();
    let imps: Vec<Import<'_>> = names.iter().map(|n| (n.as_str(), vec![Err(1)])).collect();
    let i = parse(&with_directory(PeBuilder::default(), DIR_IMPORT, |rva| {
        import_section(rva, &imps, true)
    }))
    .imports
    .unwrap();
    assert!(
        i.all_module_names.iter().map(String::len).sum::<usize>() <= pe::MAX_MODULE_NAME_BYTES
            && i.truncated
    );

    let names: Vec<String> = (0..2_100)
        .map(|i| format!("{i:04}{}", "m".repeat(508)))
        .collect();
    let mut imps: Vec<Import<'_>> = names.iter().map(|n| (n.as_str(), vec![Err(1)])).collect();
    imps.push(("ntoskrnl.exe", vec![Err(1)]));
    let info = parse(&with_directory(
        native(PeBuilder::default()),
        DIR_IMPORT,
        |rva| import_section(rva, &imps, true),
    ));
    let i = info.imports.as_ref().unwrap();
    assert!(
        i.truncated
            && i.imports_module("NTOSKRNL.EXE")
            && i.kernel_modules == ["ntoskrnl.exe"]
            && info.is_kernel_driver()
    );
    assert!(i.imports_module(&i.modules[2_050].name));

    // Cut & lossy module names never match exactly.
    let long = format!("{}.dll", "a".repeat(pe::MAX_NAME_LEN));
    let exact = format!("{}.sys", "b".repeat(pe::MAX_NAME_LEN - 4));
    let i = parse(&with_directory(PeBuilder::default(), DIR_IMPORT, |rva| {
        import_section(
            rva,
            &[
                (long.as_str(), vec![Err(1)]),
                (exact.as_str(), vec![Err(1)]),
            ],
            true,
        )
    }))
    .imports
    .unwrap();
    assert!(
        i.modules[0].name_cut
            && i.modules[0].name.len() == pe::MAX_NAME_LEN
            && !i.imports_module(&"a".repeat(pe::MAX_NAME_LEN))
    );
    assert!(!i.all_module_names.iter().any(|n| n.starts_with('a')) && i.truncated);
    assert!(
        exact.len() == pe::MAX_NAME_LEN
            && !i.modules[1].name_cut
            && i.imports_module(&exact.to_uppercase())
    );

    let i = parse(&with_directory(PeBuilder::default(), DIR_IMPORT, |rva| {
        let mut body = import_section(rva, &[("aX.dll", vec![Err(1)])], true);
        let at = body.windows(6).position(|w| w == b"aX.dll").unwrap();
        body[at + 1] = 0xff;
        body
    }))
    .imports
    .unwrap();
    assert!(
        i.modules[0].name == "a\u{fffd}.dll"
            && i.modules[0].name_lossy
            && !i.imports_module("a\u{fffd}.dll")
            && i.all_module_names.is_empty()
            && i.truncated
    );
    let i = parse(&with_directory(PeBuilder::default(), DIR_IMPORT, |rva| {
        import_section(rva, &[("aX.dll", vec![Err(1)])], true)
    }))
    .imports
    .unwrap();
    assert!(!i.modules[0].name_lossy && !i.truncated && i.imports_module("AX.DLL"));

    // Import terminator & null thunk in zero-fill vs truncated file.
    let info = parse(&zero_fill_image(
        PeBuilder::default(),
        DIR_IMPORT,
        tail_import_table,
        (24, 40),
        44,
    ));
    let i = info.imports.as_ref().unwrap();
    assert!(
        i.modules.len() == 1
            && i.modules[0].functions == [ImportedFunction::Ordinal(7)]
            && !i.truncated
            && info.parse_warnings.is_empty()
    );

    let img = with_directory(PeBuilder::default(), DIR_IMPORT, |rva| {
        let mut o = tail_import_table(rva);
        o.resize(0x200, 0xff);
        o
    });
    let start = parse(&img).sections.last().unwrap().pointer_to_raw_data as usize;
    let mut cut = img[..start + 44].to_vec();
    let dir = PeBuilder::default().data_directory_offset(DIR_IMPORT);
    put32(&mut cut, dir, SECTION_ALIGNMENT * 2 + 24);
    put32(&mut cut, dir + 4, 40);
    let info = parse(&cut);
    assert!(
        info.imports.as_ref().unwrap().truncated
            && has_warn(&info, WarningKind::ImportTableTruncated)
    );

    let info = parse(&zero_fill_image(
        PeBuilder::default(),
        DIR_IMPORT,
        tail_thunk_table,
        (0, 40),
        56,
    ));
    let i = info.imports.as_ref().unwrap();
    assert!(
        i.modules[0].functions == [ImportedFunction::Ordinal(7)]
            && !i.truncated
            && info.parse_warnings.is_empty()
    );
    let info = parse(&zero_fill_image(
        PeBuilder::default(),
        DIR_IMPORT,
        |rva| {
            let mut o = tail_thunk_table(rva);
            put64(&mut o, 56, 0);
            o
        },
        (0, 40),
        60,
    ));
    assert!(!info.imports.as_ref().unwrap().truncated);
    let img = with_directory(PeBuilder::default(), DIR_IMPORT, |rva| {
        let mut o = tail_thunk_table(rva);
        o.resize(0x200, 0xff);
        o
    });
    let start = parse(&img).sections.last().unwrap().pointer_to_raw_data as usize;
    assert!(
        parse(&img[..start + 56])
            .imports
            .as_ref()
            .unwrap()
            .truncated
    );

    // Adjacent sections: descriptors, PE32 thunks, and module name (with and without `.b`).
    let start = PAGE - 20;
    let info = parse(&adjacent_image(
        PeBuilder::default(),
        DIR_IMPORT,
        start as u32,
        |_, b| {
            let (mut table, mut tail) = (vec![0_u8; 80], vec![0_u8; 0x200]);
            for i in 0..3 {
                let (name, thunk) = (0x100 + i * 0x10, 0x80 + i * 0x10);
                tail[name..name + 5]
                    .copy_from_slice(format!("{}.dll", (b'a' + i as u8) as char).as_bytes());
                put64(&mut tail, thunk, (1 << 63) | (i as u64 + 1));
                put32(&mut table, i * 20, b + thunk as u32);
                put32(&mut table, i * 20 + 12, b + name as u32);
                put32(&mut table, i * 20 + 16, b + thunk as u32);
            }
            let mut head = vec![0xee_u8; PAGE];
            head[start..].copy_from_slice(&table[..20]);
            tail[..60].copy_from_slice(&table[20..]);
            (head, tail)
        },
    ));
    let i = info.imports.unwrap();
    assert!(
        info.parse_warnings.is_empty()
            && i.modules.len() == 3
            && !i.truncated
            && i.imports_module("c.dll")
    );

    let info = parse(&adjacent_image(PeBuilder::pe32(), DIR_IMPORT, 0, |a, _| {
        let mut head = vec![0_u8; 0x100];
        let thunk = a + PAGE as u32 - 4;
        put32(&mut head, 0, thunk);
        put32(&mut head, 12, a + 0x80);
        put32(&mut head, 16, thunk);
        head[0x80..0x86].copy_from_slice(b"a.dll\0");
        head.resize(PAGE, 0xee);
        put32(&mut head, PAGE - 4, 0x8000_0001);
        let mut tail = vec![0_u8; 0x200];
        for i in 0..3 {
            put32(&mut tail, i * 4, 0x8000_0002 + i as u32);
        }
        (head, tail)
    }));
    let i = info.imports.unwrap();
    assert!(info.parse_warnings.is_empty() && i.modules[0].function_count == 4 && !i.truncated);

    let name = b"ntoskrnl.exe";
    let mk_head = |a: u32| {
        let mut h = vec![0_u8; 0x100];
        put32(&mut h, 0, a + 0x80);
        put32(&mut h, 12, a + (PAGE - name.len()) as u32);
        put32(&mut h, 16, a + 0x80);
        put64(&mut h, 0x80, (1 << 63) | 1);
        h.resize(PAGE, 0xee);
        h[PAGE - name.len()..].copy_from_slice(name);
        h
    };
    let info = parse(&adjacent_image(
        native(PeBuilder::default()),
        DIR_IMPORT,
        0,
        |a, _| (mk_head(a), vec![0_u8; 0x200]),
    ));
    let i = info.imports.as_ref().unwrap();
    assert!(
        info.parse_warnings.is_empty()
            && i.modules[0].name == "ntoskrnl.exe"
            && i.imports_module("ntoskrnl.exe")
            && !i.truncated
            && info.is_kernel_driver()
    );
    let info = parse(&with_directory(
        native(PeBuilder::default()),
        DIR_IMPORT,
        mk_head,
    ));
    let i = info.imports.as_ref().unwrap();
    assert!(
        i.modules.is_empty() && i.truncated && has_warn(&info, WarningKind::ImportTableMalformed)
    );

    // Read spread across sections vs exceeding MAX_READ_EXTENTS.
    let info = parse(&name_over_sections(&[b"ab", b"cd", b"\0"]));
    let i = info.imports.as_ref().unwrap();
    assert_eq!(i.modules[0].name, "abcd");
    assert!(!i.truncated, "{:?}", info.parse_warnings);
    let mut pieces: Vec<&[u8]> = vec![b"a"; pe::MAX_READ_EXTENTS + 1];
    pieces.push(b"\0");
    let info = parse(&name_over_sections(&pieces));
    let i = info.imports.as_ref().unwrap();
    assert!(
        i.modules.is_empty() && i.truncated && has_warn(&info, WarningKind::ImportTableMalformed)
    );
}

#[test]
fn driver_classification() {
    let driver = with_directory(native(PeBuilder::default()), DIR_IMPORT, |rva| {
        import_section(
            rva,
            &[
                ("ntoskrnl.exe", vec![Ok("IoCreateDevice")]),
                ("HAL.dll", vec![Err(1)]),
            ],
            true,
        )
    });
    let info = parse(&driver);
    assert!(info.is_kernel_driver());
    assert_eq!(
        info.driver.signals,
        [
            DriverSignal::NativeSubsystem,
            DriverSignal::ImportsKernelModule("ntoskrnl.exe".into()),
            DriverSignal::ImportsKernelModule("hal.dll".into()),
        ]
    );
    assert!(
        parse(
            &native(PeBuilder::default())
                .section("INIT", vec![1], IMAGE_SCN_CNT_CODE)
                .build()
        )
        .is_kernel_driver()
    );
    assert!(
        parse(
            &PeBuilder {
                characteristics: 0x1022,
                ..native(PeBuilder::default())
            }
            .build()
        )
        .is_kernel_driver()
    );

    let native_app = parse(&with_directory(
        native(PeBuilder::default()),
        DIR_IMPORT,
        |rva| import_section(rva, &[("ntdll.dll", vec![Ok("NtClose")])], true),
    ));
    assert!(
        !native_app.is_kernel_driver()
            && native_app.driver.signals == [DriverSignal::NativeSubsystem]
    );
    assert!(
        !parse(&with_directory(PeBuilder::dll(), DIR_IMPORT, |rva| {
            import_section(rva, &[("ntoskrnl.exe", vec![Err(1)])], true)
        }))
        .is_kernel_driver()
    );
    assert!(
        !parse(
            &native(PeBuilder::default())
                .section("INITDATA", vec![1], IMAGE_SCN_CNT_CODE)
                .build()
        )
        .is_kernel_driver()
    );
    assert!(!parse(&PeBuilder::default().build()).is_kernel_driver());
}

// --- Exports. ----------------------------------------------------------------

#[test]
fn exports_basic_notable_caps_and_bounded_reads() {
    let names = [
        "CPlApplet",
        "DllGetClassObject",
        "DllRegisterServer",
        "Forwarded",
        "ServiceMain",
    ];
    let info = parse(&with_directory(PeBuilder::dll(), DIR_EXPORT, |rva| {
        export_section(rva, "thing.dll", &names, &[(3, "OTHER.Target")])
    }));
    assert!(info.parse_warnings.is_empty(), "{:?}", info.parse_warnings);
    let e = info.exports.unwrap();
    assert_eq!(
        (
            e.dll_name.as_deref(),
            e.exports.len(),
            e.exports[3].name.as_deref(),
            e.exports[0].ordinal,
            e.forwarder_count()
        ),
        (Some("thing.dll"), 5, Some("Forwarded"), 1, 1)
    );
    assert_eq!(
        e.exports[3].target,
        ExportTarget::Forwarder("OTHER.Target".into())
    );
    assert!(
        e.notable.cpl_applet
            && e.notable.dll_register_server
            && e.notable.dll_get_class_object
            && e.notable.service_main
    );

    // Past cap binary search vs exact cap.
    let mut names: Vec<String> = (0..10_100).map(|i| format!("A{i:05}")).collect();
    names.push("DllRegisterServer".into());
    names.sort();
    let refs: Vec<&str> = names.iter().map(String::as_str).collect();
    let info = parse(&with_directory(PeBuilder::dll(), DIR_EXPORT, |rva| {
        export_section(rva, "x.dll", &refs, &[])
    }));
    let e = info.exports.unwrap();
    assert!(
        info.parse_warnings.is_empty()
            && e.truncated
            && e.exports.len() == pe::MAX_EXPORTS
            && e.notable.dll_register_server
            && !e.notable.cpl_applet
    );

    let names: Vec<String> = (0..10_000).map(|i| format!("F{i:05}")).collect();
    let refs: Vec<&str> = names.iter().map(String::as_str).collect();
    let e = parse(&with_directory(PeBuilder::dll(), DIR_EXPORT, |rva| {
        export_section(rva, "x.dll", &refs, &[])
    }))
    .exports
    .unwrap();
    assert!(e.exports.len() == 10_000 && !e.truncated);

    // Long & empty names, loader midpoint, unnamed & unused slots.
    let long = [b"?".as_slice(), &[b'x'; 600]].concat();
    let entries: Vec<_> = [
        Vec::new(),
        long,
        b"CPlApplet".to_vec(),
        b"DllGetClassObject".to_vec(),
        b"DllRegisterServer".to_vec(),
        b"ServiceMain".to_vec(),
    ]
    .into_iter()
    .zip(0..)
    .collect();
    let e = exports_of(&entries, &[0x1000; 6]).exports.unwrap();
    assert!(
        e.notable.cpl_applet
            && e.notable.dll_get_class_object
            && e.notable.dll_register_server
            && e.notable.service_main
    );
    assert!(
        e.exports.len() == 6
            && e.exports[1].name.as_ref().unwrap().len() == pe::MAX_NAME_LEN
            && e.truncated
            && e.exports[0].name.as_deref() == Some("")
    );

    assert!(
        exports_of(
            &[(b"DllRegisterServer".to_vec(), 0), (b"AAA".to_vec(), 1)],
            &[0x1000, 0x1010]
        )
        .exports
        .unwrap()
        .notable
        .dll_register_server
    );

    // Unsorted export name table where binary search misses `ServiceMain` and `CPlApplet`.
    let unsorted = exports_of(
        &[
            (b"ZZZ".to_vec(), 0),
            (b"ServiceMain".to_vec(), 1),
            (b"CPlApplet".to_vec(), 2),
        ],
        &[0x1000, 0x1010, 0x1020],
    )
    .exports
    .unwrap();
    assert!(unsorted.notable.service_main && unsorted.notable.cpl_applet);

    let e = exports_of(&[(b"Named".to_vec(), 2)], &[0x1000, 0, 0x1020])
        .exports
        .unwrap();
    assert_eq!(
        e.exports
            .iter()
            .map(|x| (x.name.clone(), x.ordinal))
            .collect::<Vec<_>>(),
        [(Some("Named".into()), 3), (None, 1)]
    );

    let e = exports_of(
        &[(b"DllRegisterServer".to_vec(), 0), (b"Real".to_vec(), 1)],
        &[0, 0x1010],
    )
    .exports
    .unwrap();
    assert!(
        !e.notable.dll_register_server
            && e.exports
                .iter()
                .filter_map(|x| x.name.as_deref())
                .collect::<Vec<_>>()
                == ["Real"]
    );

    // Bounded name reads on 10,000 entries sharing a 400KB run.
    let img = with_directory(PeBuilder::dll(), DIR_EXPORT, |rva| {
        let n = 10_000;
        let mut out = vec![0_u8; 40 + n * 10];
        let (f_at, n_at, o_at, run_at) = (40, 40 + n * 4, 40 + n * 8, out.len());
        out.extend(std::iter::repeat_n(b'A', 400_000));
        out.push(0);
        for i in 0..n {
            put32(&mut out, f_at + i * 4, 0x1000);
            put32(&mut out, n_at + i * 4, rva + run_at as u32);
            put16(&mut out, o_at + i * 2, i as u16);
        }
        put32(&mut out, 20, n as u32);
        put32(&mut out, 24, n as u32);
        put32(&mut out, 28, rva + f_at as u32);
        put32(&mut out, 32, rva + n_at as u32);
        put32(&mut out, 36, rva + o_at as u32);
        out
    });
    let started = std::time::Instant::now();
    let e = parse(&img).exports.unwrap();
    assert!(
        e.exports.len() == 10_000
            && e.truncated
            && e.exports
                .iter()
                .all(|x| x.name.as_ref().unwrap().len() == pe::MAX_NAME_LEN)
    );
    assert!(started.elapsed() < std::time::Duration::from_secs(5));
}

#[test]
fn exports_malformed_zero_fill_forwarders_and_adjacent() {
    // Ordinals past function table.
    let info = exports_of(
        &[(b"Good".to_vec(), 0), (b"Bogus".to_vec(), 5)],
        &[0x1000, 0x1010],
    );
    let e = info.exports.as_ref().unwrap();
    assert!(e.truncated && e.exports.iter().all(|x| x.name.as_deref() != Some("Bogus")));
    assert_eq!(
        info.parse_warnings
            .iter()
            .filter(|w| w.kind == WarningKind::ExportTableMalformed)
            .count(),
        1
    );
    assert!(
        !exports_of(&[(b"DllRegisterServer".to_vec(), 9)], &[0x1000])
            .exports
            .unwrap()
            .notable
            .dll_register_server
    );

    // Unmapped export directory.
    let mut img = with_directory(PeBuilder::dll(), DIR_EXPORT, |rva| {
        raw_export_section(rva, &[], &[])
    });
    put32(
        &mut img,
        PeBuilder::dll().data_directory_offset(DIR_EXPORT),
        0x00f0_0000,
    );
    let info = parse(&img);
    assert!(
        info.exports.is_none()
            && has_warn(
                &info,
                WarningKind::DirectoryNotMapped(pe::DataDirectoryKind::Export)
            )
    );

    // Name ending at raw data (zero-fill NUL) vs truncated file vs name starting in zero-fill.
    let mut b = PeBuilder::dll();
    let sec = b.sections.len();
    let rva = SECTION_ALIGNMENT * (sec as u32 + 1);
    let entries: Vec<_> = [b"AAAA".to_vec(), b"CPlApplet".to_vec(), b"ZZ".to_vec()]
        .into_iter()
        .zip(0..)
        .collect();
    let mut body = raw_export_section(rva, &entries, &[0x1000; 3]);
    body.pop();
    let size = body.len() as u32;
    b = b.section(
        ".edata",
        body,
        IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ,
    );
    b.sections.last_mut().unwrap().virtual_size = Some(size.div_ceil(0x200) * 0x200 + 0x1000);
    let mut img = b.build();
    let at = b.data_directory_offset(DIR_EXPORT);
    put32(&mut img, at, rva);
    put32(&mut img, at + 4, size);
    put32(
        &mut img,
        PeBuilder::dll().section_table_offset() + sec * 40 + 16,
        size,
    );
    let e = parse(&img).exports.unwrap();
    assert_eq!(
        e.exports
            .iter()
            .filter_map(|x| x.name.as_deref())
            .collect::<Vec<_>>(),
        ["AAAA", "CPlApplet", "ZZ"]
    );
    assert!(e.notable.cpl_applet);

    let (img, _) = export_image(&[(b"DllRegisterServerExtra".to_vec(), 0)], &[0x1000]);
    let pos = img
        .windows(22)
        .position(|w| w == b"DllRegisterServerExtra")
        .unwrap();
    let e = parse(&img[..pos + 17]).exports.unwrap();
    assert!(
        !e.notable.dll_register_server
            && e.truncated
            && e.exports
                .iter()
                .all(|x| x.name.as_deref() != Some("DllRegisterServer"))
    );

    let mut b = PeBuilder::dll();
    let rva = SECTION_ALIGNMENT * (b.sections.len() as u32 + 1);
    let mut body = raw_export_section(
        rva,
        &[(b"X".to_vec(), 0), (b"DllRegisterServer".to_vec(), 1)],
        &[0x1000, 0x1010],
    );
    let size = body.len() as u32;
    put32(&mut body, 48, rva + 0x800);
    b = b.section(
        ".edata",
        body,
        IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ,
    );
    b.sections.last_mut().unwrap().virtual_size = Some(0x1000);
    let mut img = b.build();
    let at = b.data_directory_offset(DIR_EXPORT);
    put32(&mut img, at, rva);
    put32(&mut img, at + 4, size);
    let e = parse(&img).exports.unwrap();
    assert!(e.exports[0].name.as_deref() == Some("") && e.notable.dll_register_server);

    // Short / oversized EAT & Name tables, bad module name, cut forwarder, unnamed slots.
    let (mut img, start) = export_image(&[], &[0x1000]);
    put32(&mut img, start + 20, 50_000);
    let info = parse(&img);
    assert!(
        info.exports.as_ref().unwrap().truncated
            && has_warn(&info, WarningKind::ExportTableMalformed)
    );

    let (mut img, start) = export_image(&[], &vec![0x1000_u32; 70_000]);
    put32(&mut img, start + 20, 100_000);
    assert!(has_warn(&parse(&img), WarningKind::ExportTableMalformed));

    let names: Vec<_> = (0..10_050)
        .map(|i| (format!("N{i:05}").into_bytes(), 0))
        .collect();
    let (mut img, start) = export_image(&names, &[0x1000]);
    put32(&mut img, start + 24, 1_000_000);
    let info = parse(&img);
    assert!(
        info.exports.as_ref().unwrap().truncated
            && has_warn(&info, WarningKind::ExportTableMalformed)
    );

    let (mut img, start) = export_image(&[(b"F".to_vec(), 0)], &[0x1000]);
    put32(&mut img, start + 12, 0x00f0_0000);
    let info = parse(&img);
    assert!(
        info.exports.as_ref().unwrap().dll_name.is_none()
            && has_warn(&info, WarningKind::ExportTableMalformed)
    );
    let long = "d".repeat(800);
    let e = parse(&with_directory(PeBuilder::dll(), DIR_EXPORT, |rva| {
        export_section(rva, &long, &["F"], &[])
    }))
    .exports
    .unwrap();
    assert!(e.dll_name.unwrap().len() == pe::MAX_NAME_LEN && e.truncated);

    // Cut forwarder & unnamed slots.
    let long_fwd = format!("M.{}", "f".repeat(700));
    let e = parse(&with_directory(PeBuilder::dll(), DIR_EXPORT, |rva| {
        export_section(rva, "x.dll", &["Fwd"], &[(0, long_fwd.as_str())])
    }))
    .exports
    .unwrap();
    assert!(
        e.truncated
            && matches!(&e.exports[0].target, ExportTarget::Forwarder(f) if f.len() == pe::MAX_NAME_LEN)
    );
    assert_eq!(
        exports_of(&[], &[0x1000, 0x1010, 0x1020])
            .exports
            .unwrap()
            .exports
            .len(),
        3
    );

    // AddressOfFunctions = 0 never reads DOS header.
    let info = parse(&with_directory(PeBuilder::dll(), DIR_EXPORT, |rva| {
        let mut body =
            raw_export_section(rva, &[(b"DllRegisterServer".to_vec(), 15)], &[0x1000; 16]);
        put32(&mut body, 28, 0);
        body
    }));
    let e = info.exports.as_ref().unwrap();
    assert!(
        e.exports.is_empty()
            && !e.notable.dll_register_server
            && e.truncated
            && has_warn(&info, WarningKind::ExportTableMalformed)
    );

    // Forwarder must end inside export directory.
    let target = "OTHER.Target";
    let body = |rva| export_section(rva, "x.dll", &["Fwd"], &[(0, target)]);
    let full = body(SECTION_ALIGNMENT * 2);
    let fstart = (full.len() - target.len() - 1) as u32;
    for (size, malformed) in [
        (fstart + 1, true),
        (fstart + target.len() as u32 + 1, false),
    ] {
        let info = parse(&zero_fill_image(
            PeBuilder::dll(),
            DIR_EXPORT,
            body,
            (0, size),
            full.len() as u32,
        ));
        let e = info.exports.as_ref().unwrap();
        assert!(matches!(&e.exports[0].target, ExportTarget::Forwarder(f) if f == target));
        assert_eq!(
            (
                e.truncated,
                has_warn(&info, WarningKind::ExportTableMalformed)
            ),
            (malformed, malformed),
            "{size}"
        );
    }

    // Named slots past cap & incomplete ordinal table are not reported as unnamed.
    let n = pe::MAX_EXPORTS + 1;
    let entries: Vec<_> = (0..n)
        .map(|i| (format!("N{i:05}").into_bytes(), i as u16))
        .collect();
    let e = parse(&with_directory(PeBuilder::dll(), DIR_EXPORT, |rva| {
        let mut b = raw_export_section(rva, &entries, &vec![0x1000; n]);
        put32(&mut b, 40 + n * 4 + 20, 0x00f0_0000);
        b
    }))
    .exports
    .unwrap();
    assert!(
        e.truncated
            && e.exports.len() == pe::MAX_EXPORTS - 1
            && e.exports.iter().all(|x| x.name.is_some())
    );

    let e = parse(&with_directory(PeBuilder::dll(), DIR_EXPORT, |rva| {
        let mut b = raw_export_section(rva, &[(b"A".to_vec(), 0)], &[0x1000, 0x1010]);
        put32(&mut b, 24, 0x10_0000);
        b
    }))
    .exports
    .unwrap();
    assert!(e.exports.iter().all(|x| x.name.is_some()));

    // Bad unnamed slot between good ones hides nothing.
    let mut img = with_directory(PeBuilder::dll(), DIR_EXPORT, |rva| {
        raw_export_section(rva, &[], &[0x1000, rva + 0x8_0000, 0x1020])
    });
    put32(
        &mut img,
        PeBuilder::dll().data_directory_offset(DIR_EXPORT) + 4,
        0x10_0000,
    );
    let info = parse(&img);
    let e = info.exports.as_ref().unwrap();
    assert_eq!(
        e.exports.iter().map(|x| x.ordinal).collect::<Vec<_>>(),
        [1, 3]
    );
    assert!(has_warn(&info, WarningKind::ExportTableMalformed));

    // Notable export name crossing into adjacent section.
    let info = parse(&adjacent_image(PeBuilder::dll(), DIR_EXPORT, 0, |a, _| {
        let mut head = raw_export_section(a, &[(b"X".to_vec(), 0)], &[0x1000]);
        head.resize(PAGE, 0xee);
        let at = PAGE - 9;
        head[at..].copy_from_slice(b"CPlApplet");
        put32(&mut head, 44, a + at as u32);
        (head, vec![0_u8; 0x200])
    }));
    let e = info.exports.unwrap();
    assert!(
        info.parse_warnings.is_empty()
            && e.notable.cpl_applet
            && e.exports[0].name.as_deref() == Some("CPlApplet")
    );

    // Unrepresentable export ordinal (Base = u32::MAX) rejected, not wrapped.
    let info = parse(&with_directory(PeBuilder::dll(), DIR_EXPORT, |rva| {
        let mut b = raw_export_section(
            rva,
            &[(b"A".to_vec(), 0), (b"B".to_vec(), 1)],
            &[0x1000, 0x1010, 0x1020],
        );
        put32(&mut b, 16, u32::MAX);
        b
    }));
    let e = info.exports.as_ref().unwrap();
    assert_eq!(
        e.exports
            .iter()
            .map(|x| (x.name.as_deref(), x.ordinal))
            .collect::<Vec<_>>(),
        [(Some("A"), u32::MAX)]
    );
    assert!(e.truncated && has_warn(&info, WarningKind::ExportTableMalformed));

    let e = parse(&with_directory(PeBuilder::dll(), DIR_EXPORT, |rva| {
        let mut b = raw_export_section(rva, &[], &[0x1000, 0x1010]);
        put32(&mut b, 16, u32::MAX);
        b
    }))
    .exports
    .unwrap();
    assert!(e.exports.iter().map(|x| x.ordinal).collect::<Vec<_>>() == [u32::MAX] && e.truncated);
    let e = exports_of(&[], &[0x1000, 0x1010]).exports.unwrap();
    assert!(e.exports.iter().map(|x| x.ordinal).collect::<Vec<_>>() == [1, 2] && !e.truncated);

    // Bad forwarder found only by notable binary search.
    let mut names: Vec<String> = (0..pe::MAX_EXPORTS).map(|i| format!("A{i:05}")).collect();
    names.push("DllRegisterServer".into());
    let refs: Vec<&str> = names.iter().map(String::as_str).collect();
    let mut fstart = 0;
    let mut img = with_directory(PeBuilder::dll(), DIR_EXPORT, |rva| {
        let body = export_section(rva, "x.dll", &refs, &[(refs.len() - 1, target)]);
        fstart = (body.len() - target.len() - 1) as u32;
        body
    });
    put32(
        &mut img,
        PeBuilder::dll().data_directory_offset(DIR_EXPORT) + 4,
        fstart + 1,
    );
    let info = parse(&img);
    let e = info.exports.as_ref().unwrap();
    assert!(
        e.notable.dll_register_server
            && e.exports
                .iter()
                .all(|x| x.name.as_deref() != Some("DllRegisterServer"))
    );
    assert!(e.truncated && has_warn(&info, WarningKind::ExportTableMalformed));

    // Unreadable name on notable binary search path.
    let n = 2 * pe::MAX_EXPORTS + 1;
    let entries: Vec<_> = (0..n)
        .map(|i| (format!("A{i:05}").into_bytes(), i as u16))
        .collect();
    let info = parse(&with_directory(PeBuilder::dll(), DIR_EXPORT, |rva| {
        let mut b = raw_export_section(rva, &entries, &vec![0x1000; n]);
        put32(&mut b, 40 + n * 4 + pe::MAX_EXPORTS * 4, 0x00f0_0000);
        b
    }));
    let e = info.exports.as_ref().unwrap();
    assert!(
        !e.notable.dll_register_server
            && e.truncated
            && has_warn(&info, WarningKind::ExportTableMalformed)
    );

    // Ordinal pre-scan cap.
    let n = pe::MAX_ORDINAL_SCAN + 1;
    let e = parse(&with_directory(PeBuilder::dll(), DIR_EXPORT, |rva| {
        let mut b = raw_export_section(rva, &[], &[0x1000, 0x1010]);
        let names_at = b.len();
        b.resize(names_at + n as usize * 6, 0);
        put32(&mut b, 24, n);
        put32(&mut b, 32, rva + names_at as u32);
        put32(&mut b, 36, rva + names_at as u32 + n * 4);
        b
    }))
    .exports
    .unwrap();
    assert!(e.exports.iter().all(|x| x.name.is_some()) && e.truncated);
}

// --- Manifests, Elevation, Normalisation & Prefix. ---------------------------

const ELEVATED: &str = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<assembly xmlns="urn:example:asm.v1" manifestVersion="1.0">
  <assemblyIdentity type="win32" name="Palisade.Test.Tool" version="1.2.3.4" processorArchitecture="amd64" publicKeyToken="0123456789abcdef"/>
  <trustInfo xmlns="urn:example:asm.v3"><security><requestedPrivileges>
    <requestedExecutionLevel level="requireAdministrator" uiAccess="false"/>
  </requestedPrivileges></security></trustInfo>
  <compatibility xmlns="urn:example:compatibility.v1"><application>
    <supportedOS Id="{8e0f7a12-bfb3-4fe8-b9a5-48fd50a15a9a}"/>
    <supportedOS Id="{1f676c76-80e1-4239-95bb-83d0f6d0da78}"/>
  </application></compatibility>
  <application xmlns="urn:example:asm.v3"><windowsSettings>
    <autoElevate xmlns="urn:example:settings.2005">true</autoElevate>
    <dpiAware xmlns="urn:example:settings.2005">true/pm</dpiAware>
    <ws2016:dpiAwareness xmlns:ws2016="urn:example:settings.2016">PerMonitorV2</ws2016:dpiAwareness>
  </windowsSettings></application>
</assembly>"#;

#[test]
fn manifest_parsing_schema_padding_and_limits() {
    // Full manifest + elevation.
    let info = parse(&with_manifest(ELEVATED.as_bytes()).build());
    let m = info.manifest.as_ref().unwrap();
    assert_eq!(
        (
            &m.execution_level,
            m.ui_access,
            m.auto_elevate,
            m.dpi_aware.as_deref(),
            m.dpi_awareness.as_deref()
        ),
        (
            &Some(ExecutionLevel::RequireAdministrator),
            Some(false),
            Some(true),
            Some("true/pm"),
            Some("PerMonitorV2")
        )
    );
    let id = m.identity.as_ref().unwrap();
    assert_eq!(
        (
            id.name.as_deref(),
            id.version.as_deref(),
            id.processor_architecture.as_deref(),
            id.public_key_token.as_deref()
        ),
        (
            Some("Palisade.Test.Tool"),
            Some("1.2.3.4"),
            Some("amd64"),
            Some("0123456789abcdef")
        )
    );
    assert!(m.supported_os.len() == 2 && !m.truncated);
    let e = info.requires_elevation(Some("tool.exe"));
    assert!(e.requires_elevation && e.reason == ElevationReason::RequireAdministrator);

    // BOM, entities, CDATA, mixed-case level, line-end normalisation, empty settings.
    let xml = [b"\xef\xbb\xbf".as_slice(), br#"<assembly><assemblyIdentity name="a&amp;b"/><trustInfo><security><requestedPrivileges><requestedExecutionLevel level=" RequireADMINISTRATOR "/></requestedPrivileges></security></trustInfo><application><windowsSettings><autoElevate>&#x74;rue</autoElevate><dpiAware>per &#x6d;onitor</dpiAware><dpiAwareness><![CDATA[PerMonitorV2]]></dpiAwareness></windowsSettings></application></assembly>"#].concat();
    let m = parse_manifest(&xml).unwrap();
    assert_eq!(
        (
            m.execution_level,
            m.auto_elevate,
            m.dpi_aware.as_deref(),
            m.dpi_awareness.as_deref(),
            m.identity.unwrap().name.as_deref()
        ),
        (
            Some(ExecutionLevel::RequireAdministrator),
            Some(true),
            Some("per monitor"),
            Some("PerMonitorV2"),
            Some("a&b")
        )
    );
    assert_eq!(
        parse_manifest(settings("<autoElevate><![CDATA[ true ]]></autoElevate>").as_bytes())
            .unwrap()
            .auto_elevate,
        Some(true)
    );
    assert_eq!(
        parse_manifest(settings("<dpiAware>a\r\nb\rc</dpiAware>").as_bytes())
            .unwrap()
            .dpi_aware
            .as_deref(),
        Some("a\nb\nc")
    );
    for xml in [
        settings("<dpiAware/><dpiAwareness/>"),
        settings("<dpiAware></dpiAware><dpiAwareness></dpiAwareness>"),
    ] {
        let m = parse_manifest(xml.as_bytes()).unwrap();
        assert_eq!(
            (m.dpi_aware.as_deref(), m.dpi_awareness.as_deref()),
            (Some(""), Some("")),
            "{xml}"
        );
    }

    // Schema placement, decoys, first-wins, case sensitivity & prefixes.
    let dep = r#"<dependency><dependentAssembly><assemblyIdentity name="Dep.Library" publicKeyToken="1111"/></dependentAssembly></dependency>"#;
    assert_eq!(
        parse_manifest(format!("<assembly>{dep}</assembly>").as_bytes())
            .unwrap()
            .identity,
        None
    );
    assert_eq!(
        parse_manifest(
            format!(r#"<assembly>{dep}<assemblyIdentity name="Own.App"/></assembly>"#).as_bytes()
        )
        .unwrap()
        .identity
        .unwrap()
        .name
        .as_deref(),
        Some("Own.App")
    );

    let decoy = r#"<requestedExecutionLevel level="asInvoker"/><autoElevate>false</autoElevate>"#;
    let real = r#"<trustInfo><security><requestedPrivileges><requestedExecutionLevel level="requireAdministrator" uiAccess="true"/></requestedPrivileges></security></trustInfo><application><windowsSettings><autoElevate>true</autoElevate></windowsSettings></application>"#;
    for xml in [
        format!("<assembly>{decoy}{real}</assembly>"),
        format!("<assembly>{real}{decoy}</assembly>"),
        format!("<assembly><other>{decoy}</other>{real}</assembly>"),
    ] {
        let m = parse_manifest(xml.as_bytes()).unwrap();
        assert_eq!(
            (m.execution_level, m.ui_access, m.auto_elevate),
            (
                Some(ExecutionLevel::RequireAdministrator),
                Some(true),
                Some(true)
            ),
            "{xml}"
        );
    }
    assert_eq!(
        parse_manifest(settings("<autoElevate><x>true</x></autoElevate>").as_bytes())
            .unwrap()
            .auto_elevate,
        None
    );
    let m = parse_manifest(br#"<assembly><trustInfo><security><requestedPrivileges><requestedExecutionLevel uiAccess="true"/><requestedExecutionLevel level="asInvoker" uiAccess="false"/></requestedPrivileges></security></trustInfo></assembly>"#).unwrap();
    assert_eq!((m.execution_level, m.ui_access), (None, Some(true)));
    assert_eq!(
        parse_manifest(
            settings("<autoElevate>bogus</autoElevate><autoElevate>true</autoElevate>").as_bytes()
        )
        .unwrap()
        .auto_elevate,
        None
    );
    assert_eq!(
        parse_manifest(settings("<dpiAware/><dpiAware>true</dpiAware>").as_bytes())
            .unwrap()
            .dpi_aware
            .as_deref(),
        Some("")
    );
    assert_eq!(
        parse_manifest(settings("<dpiAware></dpiAware><dpiAware>true</dpiAware>").as_bytes())
            .unwrap()
            .dpi_aware
            .as_deref(),
        Some("")
    );

    for attrs in [
        r#"xmlns:x="urn:d" x:level="asInvoker" level="requireAdministrator" x:uiAccess="false" uiAccess="true""#,
        r#"LEVEL="asInvoker" level="requireAdministrator" UIACCESS="false" uiAccess="true""#,
        r#"level="requireAdministrator" LEVEL="asInvoker" uiAccess="true" x:uiAccess="false" xmlns:x="urn:d""#,
    ] {
        let xml = format!(
            r#"<assembly><trustInfo><security><requestedPrivileges><requestedExecutionLevel {attrs}/></requestedPrivileges></security></trustInfo></assembly>"#
        );
        let m = parse_manifest(xml.as_bytes()).unwrap();
        assert_eq!(
            (m.execution_level, m.ui_access),
            (Some(ExecutionLevel::RequireAdministrator), Some(true)),
            "{attrs}"
        );
    }
    let case_el = r#"<assembly><TRUSTINFO><security><requestedPrivileges><requestedExecutionLevel level="asInvoker"/></requestedPrivileges></security></TRUSTINFO><trustInfo><security><requestedPrivileges><requestedExecutionLevel level="requireAdministrator"/></requestedPrivileges></security></trustInfo></assembly>"#;
    assert_eq!(
        parse_manifest(case_el.as_bytes()).unwrap().execution_level,
        Some(ExecutionLevel::RequireAdministrator)
    );

    // Padding, cuts across UTF-8 widths, XML whitespace, and bounds.
    let pad5k = " ".repeat(5_000);
    assert_eq!(
        parse_manifest(level_manifest(&format!("{pad5k}requireAdministrator")).as_bytes())
            .unwrap()
            .execution_level,
        Some(ExecutionLevel::RequireAdministrator)
    );
    let refs5k = "&#x20;".repeat(5_000);
    assert_eq!(
        parse_manifest(settings(&format!("<autoElevate>{refs5k}true</autoElevate>")).as_bytes())
            .unwrap()
            .auto_elevate,
        Some(true)
    );
    for tail in ["<!-- x -->true", "<![CDATA[true]]>", "&#x74;rue"] {
        assert_eq!(
            parse_manifest(
                settings(&format!("<autoElevate>{pad5k}{tail}</autoElevate>")).as_bytes()
            )
            .unwrap()
            .auto_elevate,
            Some(true),
            "{tail}"
        );
    }
    assert_eq!(
        parse_manifest(
            settings(&format!("<dpiAware>{}</dpiAware>", "x".repeat(200_000))).as_bytes()
        )
        .unwrap()
        .dpi_aware
        .unwrap()
        .len(),
        pe::manifest::MAX_VALUE_LEN
    );

    let pad2k = " ".repeat(2_000);
    let cut_xml = format!(
        r#"<assembly><trustInfo><security><requestedPrivileges><requestedExecutionLevel level="requireAdministrator{pad2k}x" uiAccess="true{pad2k}invalid"/></requestedPrivileges></security></trustInfo><application><windowsSettings><autoElevate>true{pad2k}invalid</autoElevate><dpiAware>per monitor{pad2k}x</dpiAware></windowsSettings></application></assembly>"#
    );
    let m = parse_manifest(cut_xml.as_bytes()).unwrap();
    assert!(
        m.ui_access.is_none()
            && m.auto_elevate.is_none()
            && matches!(m.execution_level, Some(ExecutionLevel::Other(_)))
            && m.dpi_aware.as_deref() == Some("per monitor")
    );

    for (spaces, ch) in [(1_020, "é"), (1_019, "€"), (1_018, "𝄞"), (1_020, "&#xe9;")] {
        let xml = settings(&format!(
            "<autoElevate>true{}{ch}invalid</autoElevate>",
            " ".repeat(spaces)
        ));
        assert_eq!(
            parse_manifest(xml.as_bytes()).unwrap().auto_elevate,
            None,
            "{ch}"
        );
    }
    for spaces in [1_021, 5_000] {
        let xml = settings(&format!(
            "<autoElevate>true{}</autoElevate>",
            " ".repeat(spaces)
        ));
        assert_eq!(
            parse_manifest(xml.as_bytes()).unwrap().auto_elevate,
            Some(true),
            "{spaces}"
        );
    }
    let exact = "x".repeat(pe::manifest::MAX_VALUE_LEN);
    assert_eq!(
        parse_manifest(settings(&format!("<dpiAware>{exact}</dpiAware>")).as_bytes())
            .unwrap()
            .dpi_aware
            .unwrap()
            .len(),
        pe::manifest::MAX_VALUE_LEN
    );

    // Only XML whitespace counts; NBSP does not.
    assert!(matches!(
        parse_manifest(level_manifest("\u{a0}asInvoker").as_bytes())
            .unwrap()
            .execution_level,
        Some(ExecutionLevel::Other(_))
    ));
    assert_eq!(
        parse_manifest(settings("<autoElevate>\u{a0}true</autoElevate>").as_bytes())
            .unwrap()
            .auto_elevate,
        None
    );
    assert_eq!(
        parse_manifest(settings("<autoElevate>\t\r\ntrue\r\n</autoElevate>").as_bytes())
            .unwrap()
            .auto_elevate,
        Some(true)
    );

    // SupportedOS cap and attribute value length cap.
    let many: String = (0..100)
        .map(|i| format!(r#"<supportedOS Id="{i}"/>"#))
        .collect();
    let m = parse_manifest(
        format!(
            "<assembly><compatibility><application>{many}</application></compatibility></assembly>"
        )
        .as_bytes(),
    )
    .unwrap();
    assert!(m.supported_os.len() == pe::manifest::MAX_SUPPORTED_OS && m.truncated);
    assert_eq!(
        parse_manifest(
            format!(
                r#"<assembly><assemblyIdentity name="{}"/></assembly>"#,
                "x".repeat(5000)
            )
            .as_bytes()
        )
        .unwrap()
        .identity
        .unwrap()
        .name
        .unwrap()
        .len(),
        pe::manifest::MAX_VALUE_LEN
    );

    // Namespace declarations: undeclared, ancestor, out-of-scope, thousands of prefixes.
    let ns_level = |open: &str| {
        format!(
            r#"<assembly{open}><x:trustInfo><security><requestedPrivileges><requestedExecutionLevel level="requireAdministrator"/></requestedPrivileges></security></x:trustInfo></assembly>"#
        )
    };
    assert!(parse_manifest(ns_level("").as_bytes()).is_err());
    assert_eq!(
        parse_manifest(ns_level(r#" xmlns:x="urn:example:asm.v3""#).as_bytes())
            .unwrap()
            .execution_level,
        Some(ExecutionLevel::RequireAdministrator)
    );

    let n = 4_000;
    let mut big_ns = String::from("<assembly");
    for i in 0..n {
        big_ns.push_str(&format!(" xmlns:p{i}=\"u\""));
    }
    big_ns.push('>');
    for i in (0..n).step_by(4) {
        big_ns.push_str(&format!("<p{i}:e p{}:a=\"1\"/>", n - 1 - i));
    }
    big_ns.push_str("</assembly>");
    assert!(big_ns.len() <= MAX_MANIFEST_SIZE);
    let start = std::time::Instant::now();
    assert!(
        parse_manifest(big_ns.as_bytes()).is_ok()
            && start.elapsed() < std::time::Duration::from_secs(5)
    );
}

#[test]
fn hostile_and_malformed_manifests_are_rejected() {
    let doctype = br#"<?xml version="1.0"?><!DOCTYPE a [<!ENTITY x "xxxxxxxx"><!ENTITY y "&x;&x;&x;">]><assembly>&y;</assembly>"#;
    assert_eq!(parse_manifest(doctype), Err(ManifestError::DocType));
    assert_eq!(
        parse_manifest(
            format!(
                "{}{}",
                "<a>".repeat(MAX_DEPTH + 1),
                "</a>".repeat(MAX_DEPTH + 1)
            )
            .as_bytes()
        ),
        Err(ManifestError::TooDeep)
    );
    assert_eq!(
        parse_manifest(
            format!(
                "{}<b/>{}",
                "<a>".repeat(MAX_DEPTH),
                "</a>".repeat(MAX_DEPTH)
            )
            .as_bytes()
        ),
        Err(ManifestError::TooDeep)
    );
    assert_eq!(
        parse_manifest(&vec![b' '; MAX_MANIFEST_SIZE + 1]),
        Err(ManifestError::TooLarge(MAX_MANIFEST_SIZE + 1))
    );
    assert_eq!(
        parse_manifest(b"\xff\xfe<\0a\0/\0>\0"),
        Err(ManifestError::NotUtf8)
    );
    assert_eq!(
        parse_manifest(br#"<?xml version="1.0" encoding="UTF-16"?><assembly/>"#),
        Err(ManifestError::NotUtf8)
    );
    assert_eq!(
        parse_manifest(
            format!(
                "<assembly>{}</assembly>",
                "<x/>".repeat(pe::manifest::MAX_ELEMENTS)
            )
            .as_bytes()
        ),
        Err(ManifestError::TooManyElements)
    );

    let info = parse(&with_manifest(doctype).build());
    assert!(
        info.manifest.is_none() && has_warn(&info, WarningKind::Manifest(ManifestError::DocType))
    );

    // Malformed XML, invalid names, declarations, comments, control chars, XML 1.1, double BOM, undeclared namespaces.
    let xml11_nel = format!(
        "<?xml version=\"1.1\"?>{}",
        settings("<autoElevate>\u{85}true</autoElevate>")
    );
    let bad_xml: &[&[u8]] = &[
        b"", b"not xml", b"<assembly><x>", b"<assembly><autoElevate>true", b"<a></b>", b"<a/><b/>",
        b"<assembly><autoElevate>&boom;</autoElevate></assembly>",
        br#"<assembly x="&boom;"></assembly>"#,
        br#"<assembly><requestedExecutionLevel level="asInvoker" x="&boom;"/></assembly>"#,
        br#"<assembly><q a="1" a="2"/></assembly>"#,
        br#"<assembly><q NOT_XML/></assembly>"#,
        b"<assembly/>trailing",
        b"<></>", b"< />", br#"<assembly == "1"/>"#, br#"<assembly><a="&boom;"/></assembly>"#,
        br#"<assembly><1a/></assembly>"#, br#"<assembly><q 1x="1"/></assembly>"#,
        br#"<assembly><:trustInfo><security><requestedPrivileges><requestedExecutionLevel level="asInvoker"/></requestedPrivileges></security></:trustInfo></assembly>"#,
        b"<assembly:/>", b"<x:1bad/>", b"<a:b:c/>", br#"<assembly :="1"/>"#, br#"<assembly a:="1"/>"#,
        "<\u{00a0}/>".as_bytes(), "<a\u{00a0}b/>".as_bytes(),
        "\u{a0}<assembly/>".as_bytes(), "<assembly/>\u{a0}".as_bytes(),
        b"<?xml NOT_VALID?><assembly/>", br#"<?xml version="2.0"?><assembly/>"#,
        br#"<assembly/><?xml version="1.0"?>"#, br#"<assembly><?xml version="1.0"?></assembly>"#,
        b"<? ?><assembly/>", b"<assembly><!-- a--b --></assembly>", b"<assembly><!-- \x01 --></assembly>",
        b"<assembly>\x01</assembly>", b"<assembly><![CDATA[\x02]]></assembly>",
        b"<assembly><application><windowsSettings><dpiAware>&#x1;</dpiAware></windowsSettings></application></assembly>",
        br#"<assembly a="&#x1;"/>"#,
        br#"<assembly b="1"c="2"/>"#, br#"<assembly b="1<2"/>"#, br#"<assembly b=1/>"#, br#"<assembly b/>"#,
        b"<assembly>x]]>y</assembly>",
        br#"<?xml version="1.0" encoding="UTF-8" NOT ?><assembly/>"#,
        br#"<?xml version="1.0" version="1.0"?><assembly/>"#,
        br#"<?xml encoding="UTF-8" version="1.0"?><assembly/>"#,
        br#"<?xml version="1.0" standalone="maybe"?><assembly/>"#,
        b"<?xml version=\"1.0\"\x01?><assembly/>", br#"<?xml?><assembly/>"#,
        xml11_nel.as_bytes(), br#"<?xml version="1.1"?><assembly/>"#,
        b"\xef\xbb\xbf\xef\xbb\xbf<assembly/>",
        br#"<assembly><a xmlns:x="urn:e"/><x:b/></assembly>"#,
        br#"<assembly x:level="1"/>"#, br#"<xmlns:a/>"#, br#"<assembly xmlns:x=""/>"#,
    ];
    for bad in bad_xml {
        assert!(
            matches!(parse_manifest(bad), Err(ManifestError::Xml(_))),
            "{:?}: {:?}",
            String::from_utf8_lossy(bad),
            parse_manifest(bad)
        );
    }

    for good in [
        &br#"<x:assembly xmlns:x="urn:e"/>"#[..],
        "<assemblé/>".as_bytes(),
        b"<a.b-c_d/>",
        br#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><assembly/>"#,
        b"<?xml version='1.0'?><!-- c --><?app data?><assembly><!-- c --></assembly>",
        b"<assembly>\t\r\n</assembly>",
        br#"<assembly  b = "1"	c='2' />"#,
        br#"<?xml version="1.0" standalone="no"?><assembly/>"#,
        br#"<?xml version='1.0' encoding='utf-8' standalone='yes' ?><assembly/>"#,
        b"\xef\xbb\xbf<assembly/>",
        br#"<assembly xml:lang="en"/>"#,
    ] {
        assert!(
            parse_manifest(good).is_ok(),
            "{:?}",
            String::from_utf8_lossy(good)
        );
    }
}

#[test]
fn elevation_manifest_precedence_and_name_normalisation() {
    let plain = parse(&PeBuilder::default().build());
    assert_eq!(
        (
            plain
                .requires_elevation(Some("MySetup.exe"))
                .requires_elevation,
            plain.requires_elevation(Some("MySetup.exe")).reason
        ),
        (true, ElevationReason::InstallerFileName("setup"))
    );
    let e = plain.requires_elevation(Some("notepad.exe"));
    assert_eq!(
        (e.requires_elevation, e.reason),
        (false, ElevationReason::None)
    );

    // Version info heuristic.
    let ver = VersionSpec {
        fixed: Some(fixed_info((1, 0, 0, 0), (1, 0, 0, 0))),
        tables: vec![(
            "040904B0",
            vec![string("FileDescription", "Product Installer")],
        )],
        translations: vec![(0x0409, 0x04b0)],
    };
    assert_eq!(
        parse(&with_version(&ver).build())
            .requires_elevation(Some("tool.exe"))
            .reason,
        ElevationReason::InstallerVersionInfo("FileDescription")
    );

    // Manifest levels: asInvoker, highestAvailable, unknown level, manifest without level, requireAdministrator.
    let e = parse(&with_manifest(level_manifest("asInvoker").as_bytes()).build())
        .requires_elevation(Some("setup.exe"));
    assert_eq!(
        (e.requires_elevation, e.reason),
        (false, ElevationReason::ManifestAsInvoker)
    );
    assert_eq!(
        parse(&with_manifest(level_manifest("highestAvailable").as_bytes()).build())
            .requires_elevation(None)
            .reason,
        ElevationReason::HighestAvailable
    );
    let odd = parse(&with_manifest(level_manifest("elevateMaybe").as_bytes()).build());
    let e = odd.requires_elevation(Some("setup.exe"));
    assert_eq!(
        (e.requires_elevation, e.reason),
        (true, ElevationReason::InstallerFileName("setup"))
    );
    assert_eq!(
        odd.requires_elevation(Some("tool.exe")).reason,
        ElevationReason::UnknownLevel("elevateMaybe".into())
    );

    let no_level = parse(
        &with_manifest(
            br#"<assembly><assemblyIdentity name="Setup.Tool" version="1.0.0.0"/></assembly>"#,
        )
        .build(),
    );
    assert_eq!(no_level.manifest_id, Some(1));
    let e = no_level.requires_elevation(Some("setup.exe"));
    assert_eq!(
        (e.requires_elevation, e.reason),
        (false, ElevationReason::ManifestWithoutLevel)
    );
    assert_eq!(
        plain.requires_elevation(Some("setup.exe")).reason,
        ElevationReason::InstallerFileName("setup")
    );
    assert_eq!(
        parse(&with_manifest(level_manifest("requireAdministrator").as_bytes()).build())
            .requires_elevation(Some("setup.exe"))
            .reason,
        ElevationReason::RequireAdministrator
    );

    // ID 2 manifest on EXE does not decide process elevation; on DLL it is reported.
    let exe_id2 = parse(
        &PeBuilder {
            resources: vec![leaf_manifest(2, level_manifest("asInvoker").into_bytes())],
            ..PeBuilder::default()
        }
        .build(),
    );
    assert_eq!(exe_id2.manifest_id, Some(2));
    let e = exe_id2.requires_elevation(Some("setup.exe"));
    assert_eq!(
        (e.requires_elevation, e.reason),
        (true, ElevationReason::InstallerFileName("setup"))
    );
    let dll_id2 = parse(
        &PeBuilder {
            resources: vec![leaf_manifest(2, level_manifest("asInvoker").into_bytes())],
            ..PeBuilder::dll()
        }
        .build(),
    );
    assert_eq!(
        (
            dll_id2.manifest_id,
            dll_id2.manifest.unwrap().execution_level
        ),
        (Some(2), Some(ExecutionLevel::AsInvoker))
    );

    // Bad/unreadable ID 1 manifest is never replaced by ID 2 decoy.
    let mut utf16 = vec![0xff, 0xfe];
    utf16.extend(
        level_manifest("requireAdministrator")
            .encode_utf16()
            .flat_map(u16::to_le_bytes),
    );
    let img = PeBuilder {
        resources: vec![
            leaf_manifest(1, utf16),
            leaf_manifest(2, level_manifest("asInvoker").into_bytes()),
        ],
        ..PeBuilder::default()
    }
    .build();
    let info = parse(&img);
    assert_eq!((info.manifest.as_ref(), info.manifest_id), (None, Some(1)));
    assert!(has_warn(
        &info,
        WarningKind::Manifest(ManifestError::NotUtf8)
    ));

    let mut img = PeBuilder {
        resources: vec![
            leaf_manifest(1, level_manifest("requireAdministrator").into_bytes()),
            leaf_manifest(2, level_manifest("asInvoker").into_bytes()),
        ],
        ..PeBuilder::default()
    }
    .build();
    let rsrc = parse(&img).sections.last().unwrap().pointer_to_raw_data as usize;
    let lang_dir_1 = rsrc + (16 + 8) + (16 + 2 * 8);
    put32(&mut img, lang_dir_1 + 20, 0x7fff_0000);
    let info = parse(&img);
    assert_eq!((info.manifest.as_ref(), info.manifest_id), (None, Some(1)));
    let e = info.requires_elevation(Some("tool.exe"));
    assert_eq!(
        (e.requires_elevation, e.reason),
        (true, ElevationReason::ManifestUnreadable)
    );

    let type_dir = rsrc + 24;
    let target = u32::from_le_bytes(img[type_dir + 20..type_dir + 24].try_into().unwrap());
    put32(&mut img, type_dir + 20, target & 0x7fff_ffff);
    let info = parse(&img);
    assert_eq!(
        (
            info.manifest.as_ref(),
            info.manifest_id,
            info.requires_elevation(None).reason
        ),
        (None, Some(1), ElevationReason::ManifestUnreadable)
    );
    assert_eq!(
        parse(&with_manifest(b"<assembly>").build())
            .requires_elevation(Some("tool.exe"))
            .reason,
        ElevationReason::ManifestUnreadable
    );

    // Name normalisation.
    let n = NormalizedName::new("  Cmd   Line\tTool \0\0");
    assert_eq!(
        (n.original(), n.normalized(), n.folded()),
        ("  Cmd   Line\tTool \0\0", "Cmd Line Tool", "CMD LINE TOOL")
    );
    assert!(
        n.matches("cmd line tool")
            && NormalizedName::new("Caf\u{0065}\u{0301}").matches("CAFÉ")
            && !NormalizedName::new("straße").matches("STRASSE")
    );
    assert_eq!(
        (
            NormalizedName::new("\0\0").normalized(),
            NormalizedName::new("a\0b").normalized()
        ),
        ("", "a")
    );
}

#[test]
fn prefix_parse_skips_directories_and_driver_verdict() {
    let img = with_directory(native(PeBuilder::default()), DIR_IMPORT, |rva| {
        import_section(rva, &[("ntoskrnl.exe", vec![Ok("IoCreateDevice")])], true)
    });
    let full = parse(&img);
    assert!(full.is_kernel_driver());
    let headers_end = full.sections.last().unwrap().header_offset as usize + 40;
    for cut in headers_end..img.len() {
        let info = pe::parse_prefix(&img[..cut], img.len() as u64).unwrap();
        assert!(
            info.imports.is_none()
                && info.exports.is_none()
                && info.manifest.is_none()
                && info.manifest_id.is_none(),
            "cut {cut:#x}"
        );
        assert_eq!(info.driver, pe::DriverClass::default(), "cut {cut:#x}");
        assert!(
            info.parse_warnings.is_empty(),
            "cut {cut:#x}: {:?}",
            info.parse_warnings
        );
    }
    let whole = pe::parse_prefix(&img, img.len() as u64).unwrap();
    assert_eq!(
        (&whole.imports, &whole.driver),
        (&full.imports, &full.driver)
    );

    let exp = with_directory(PeBuilder::dll(), DIR_EXPORT, |rva| {
        export_section(rva, "x.dll", &["DllRegisterServer"], &[])
    });
    assert!(
        pe::parse_prefix(&exp, exp.len() as u64)
            .unwrap()
            .exports
            .unwrap()
            .notable
            .dll_register_server
    );
    let short = pe::parse_prefix(&exp[..exp.len() - 1], exp.len() as u64).unwrap();
    assert!(short.exports.is_none() && short.parse_warnings.is_empty());

    let man = with_manifest(ELEVATED.as_bytes()).build();
    let full_m = pe::parse_prefix(&man, man.len() as u64).unwrap();
    assert!(full_m.manifest.is_some() && full_m.manifest_id == Some(1));
    let short_m = pe::parse_prefix(&man[..man.len() - 1], man.len() as u64).unwrap();
    assert!(
        short_m.manifest.is_none()
            && short_m.manifest_id.is_none()
            && short_m.parse_warnings.is_empty()
    );
}

proptest! {
    #[test]
    fn manifest_parser_never_panics(bytes in proptest::collection::vec(any::<u8>(), 0..2000)) {
        let _ = parse_manifest(&bytes);
    }
}
