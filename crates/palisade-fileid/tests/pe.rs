//! PE header, section, directory and debug parsing on synthetic images.

#![allow(clippy::cast_possible_truncation, clippy::unwrap_used)]

mod common;

use common::*;
use palisade_fileid::pe::{
    self, DataDirectoryKind, DllCharacteristics, Machine, ParseOptions, PeErrorKind, PeFormat,
    Subsystem, WarningKind,
};

fn put16(buf: &mut [u8], at: usize, v: u16) {
    buf[at..at + 2].copy_from_slice(&v.to_le_bytes());
}

fn put32(buf: &mut [u8], at: usize, v: u32) {
    buf[at..at + 4].copy_from_slice(&v.to_le_bytes());
}

#[test]
fn parses_headers_machines_and_subsystems() {
    let image = PeBuilder::default().build();
    let info = pe::parse(&image).unwrap();
    assert!(info.parse_warnings.is_empty(), "{:?}", info.parse_warnings);
    assert_eq!(
        (
            info.e_lfanew,
            info.coff.offset,
            info.coff.machine,
            info.coff.time_date_stamp
        ),
        (0x40, COFF_OFFSET as u64, Machine::Amd64, 0x6000_0000)
    );
    assert!(
        info.coff.characteristics.is_executable()
            && info.coff.characteristics.is_large_address_aware()
            && !info.coff.characteristics.is_dll()
    );
    let opt = &info.optional;
    assert_eq!(
        (
            opt.format,
            opt.image_base,
            opt.entry_point,
            opt.section_alignment,
            opt.file_alignment,
            opt.size_of_headers,
            opt.size_of_image
        ),
        (
            PeFormat::Pe32Plus,
            0x1_4000_0000,
            0x1000,
            SECTION_ALIGNMENT,
            FILE_ALIGNMENT,
            SIZE_OF_HEADERS,
            0x2000
        )
    );
    assert_eq!(
        (
            opt.subsystem,
            opt.number_of_rva_and_sizes,
            opt.size_of_stack_reserve,
            opt.size_of_heap_commit,
            opt.checksum_offset
        ),
        (
            Subsystem::WindowsGui,
            16,
            0x10_0000,
            0x1000,
            (OPT_OFFSET + 64) as u64
        )
    );
    for flag in [
        DllCharacteristics::HIGH_ENTROPY_VA,
        DllCharacteristics::DYNAMIC_BASE,
        DllCharacteristics::NX_COMPAT,
        DllCharacteristics::TERMINAL_SERVER_AWARE,
    ] {
        assert!(opt.dll_characteristics.contains(flag));
    }
    assert!(
        !opt.dll_characteristics
            .contains(DllCharacteristics::GUARD_CF)
    );
    assert_eq!(
        (info.data_directories.len(), info.file_size),
        (16, image.len() as u64)
    );

    // PE32 headers.
    let info = pe::parse(&PeBuilder::pe32().build()).unwrap();
    assert!(info.parse_warnings.is_empty(), "{:?}", info.parse_warnings);
    assert_eq!(
        (
            info.coff.machine,
            info.optional.format,
            info.optional.image_base,
            info.optional.size_of_stack_reserve,
            info.optional.size_of_heap_commit,
            info.optional.number_of_rva_and_sizes
        ),
        (
            Machine::I386,
            PeFormat::Pe32,
            0x40_0000,
            0x10_0000,
            0x1000,
            16
        )
    );

    // DLL, other machines, EFI, and Native system image.
    let dll = pe::parse(&PeBuilder::dll().build()).unwrap();
    assert!(dll.coff.characteristics.is_dll() && dll.optional.entry_point == 0);
    for (raw, machine) in [
        (0xaa64, Machine::Arm64),
        (0xa641, Machine::Arm64Ec),
        (0x01c4, Machine::ArmNt),
        (0x3a64, Machine::ChpeX86),
    ] {
        assert_eq!(
            pe::parse(
                &PeBuilder {
                    machine: raw,
                    ..PeBuilder::default()
                }
                .build()
            )
            .unwrap()
            .coff
            .machine,
            machine
        );
    }
    let efi = pe::parse(
        &PeBuilder {
            subsystem: 10,
            ..PeBuilder::default()
        }
        .build(),
    )
    .unwrap();
    assert_eq!(efi.optional.subsystem, Subsystem::EfiApplication);
    assert!(efi.optional.subsystem.is_efi());
    let native = pe::parse(
        &PeBuilder {
            subsystem: 1,
            characteristics: 0x1022,
            ..PeBuilder::default()
        }
        .build(),
    )
    .unwrap();
    assert_eq!(native.optional.subsystem, Subsystem::Native);
    assert!(native.coff.characteristics.is_system());
}

#[test]
fn sections_entropy_and_virtual_only() {
    let image = PeBuilder::default()
        .section(
            ".data",
            vec![0; 0x300],
            IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_WRITE,
        )
        .section(
            ".wx",
            (0..=255).collect(),
            IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_WRITE | IMAGE_SCN_MEM_READ,
        )
        .build();
    let info = pe::parse(&image).unwrap();
    assert_eq!(info.sections.len(), 3);
    let text = &info.sections[0];
    assert_eq!(
        (
            text.name.as_str(),
            &text.raw_name,
            text.virtual_address,
            text.pointer_to_raw_data,
            text.size_of_raw_data,
            text.header_offset
        ),
        (
            ".text",
            b".text\0\0\0",
            0x1000,
            0x400,
            0x200,
            (OPT_OFFSET + 240) as u64
        )
    );
    assert!(!text.is_writable_and_executable());
    assert_eq!(info.sections[1].entropy, Some(0.0));
    let wx = &info.sections[2];
    assert!(wx.is_writable_and_executable());
    let e = wx.entropy.unwrap();
    assert!(e > 4.0 && e < 8.0, "{e}");

    assert_eq!(info.section_for_rva(0x2010).unwrap().name, ".data");
    assert!(info.section_for_rva(0x9000).is_none());
    for (rva, len, want) in [
        (0x2010, 4, Some(0x610)),
        (0x10, 4, Some(0x10)),
        (0x23fc, 4, Some(0x9fc)),
        (0x23fe, 4, None),
        (u32::MAX, 4, None),
    ] {
        assert_eq!(info.rva_to_offset(rva, len), want, "rva {rva:#x}");
    }

    // Virtual-only section.
    let mut b = PeBuilder::default();
    b.sections.push(SectionSpec {
        name: *b".bss\0\0\0\0",
        data: Vec::new(),
        virtual_size: Some(0x10_0000),
        characteristics: IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_WRITE,
    });
    let info = pe::parse(&b.build()).unwrap();
    assert!(info.sections[1].is_virtual_only() && info.sections[1].entropy.is_none());
    assert!(!info.sections[0].is_virtual_only());
}

#[test]
fn checksums_certificates_overlays_and_debug() {
    // Checksum unset vs valid vs invalidated, plus reference calculation.
    let unset = pe::parse(&PeBuilder::default().build()).unwrap();
    assert!(
        unset.checksum.stored == 0
            && unset.checksum.computed.is_some()
            && !unset.checksum.is_valid()
    );
    let mut image = PeBuilder {
        valid_checksum: true,
        ..PeBuilder::default()
    }
    .build();
    let info = pe::parse(&image).unwrap();
    assert!(info.checksum.stored != 0 && info.checksum.is_valid());
    *image.last_mut().unwrap() ^= 0xff;
    assert!(!pe::parse(&image).unwrap().checksum.is_valid());

    let mut data = vec![0_u8; 0x80];
    data[0] = b'M';
    data[1] = b'Z';
    data[0x7f] = 0x01;
    assert_eq!(pe::compute_checksum(&data, 0x40), Some(0x5b4d + 0x80));

    // Certificate table + overlay, and absent on plain image.
    let builder = PeBuilder {
        certificate: Some(vec![0xab; 24]),
        overlay: b"appended installer payload".to_vec(),
        ..PeBuilder::default()
    };
    let info = pe::parse(&builder.build()).unwrap();
    let cert = info.certificate_table.unwrap();
    assert_eq!((cert.offset, cert.size), (0x600, 24));
    let sec = info.data_directory(DataDirectoryKind::Security).unwrap();
    assert_eq!(
        (u64::from(sec.virtual_address), sec.entry_offset),
        (cert.offset, builder.data_directory_offset(4) as u64)
    );
    let overlay = info.overlay.unwrap();
    assert_eq!(
        (overlay.offset, overlay.size),
        (cert.offset + cert.size, 26)
    );
    let plain = pe::parse(&PeBuilder::default().build()).unwrap();
    assert!(plain.certificate_table.is_none() && plain.overlay.is_none());

    // Certificate table outside file & unmapped debug directory warn.
    let b = PeBuilder::default();
    let mut img = b.build();
    let at = b.data_directory_offset(4);
    put32(&mut img, at, 0x7000_0000);
    put32(&mut img, at + 4, 0x100);
    let info = pe::parse(&img).unwrap();
    assert!(info.certificate_table.is_none());
    assert!(
        info.parse_warnings
            .iter()
            .any(|w| w.kind == WarningKind::CertificateTableOutOfFile)
    );

    let mut img = b.build();
    let at = b.data_directory_offset(6);
    put32(&mut img, at, 0x0080_0000);
    put32(&mut img, at + 4, 28);
    let info = pe::parse(&img).unwrap();
    assert!(info.debug.entries.is_empty());
    assert!(
        info.parse_warnings
            .iter()
            .any(|w| w.kind == WarningKind::DirectoryNotMapped(DataDirectoryKind::Debug))
    );

    // Debug directory: CodeView + Repro + Pogo vs CodeView only.
    let guid = [
        0x67, 0x45, 0x23, 0x01, 0xab, 0x89, 0xef, 0xcd, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd,
        0xef,
    ];
    let info = pe::parse(
        &PeBuilder {
            debug: Some(DebugSpec {
                pdb_guid: guid,
                pdb_age: 3,
                pdb_path: "D:\\work\\out\\tool.pdb".into(),
                repro: true,
                pogo: true,
            }),
            ..PeBuilder::default()
        }
        .build(),
    )
    .unwrap();
    assert!(info.parse_warnings.is_empty(), "{:?}", info.parse_warnings);
    assert!(
        info.debug.entries.len() == 3
            && info.debug.has_repro
            && info.timestamp_is_reproducible()
            && info.debug.has_pogo
    );
    let pdb = info.debug.codeview.unwrap();
    assert_eq!(
        (pdb.age, pdb.path.as_str(), pdb.guid_string().as_str()),
        (
            3,
            "D:\\work\\out\\tool.pdb",
            "{01234567-89AB-CDEF-0123-456789ABCDEF}"
        )
    );

    let info = pe::parse(
        &PeBuilder {
            debug: Some(DebugSpec {
                pdb_guid: guid,
                pdb_age: 1,
                pdb_path: "x.pdb".into(),
                repro: false,
                pogo: false,
            }),
            ..PeBuilder::default()
        }
        .build(),
    )
    .unwrap();
    assert!(!info.timestamp_is_reproducible() && info.debug.entries.len() == 1);
}

#[test]
fn fatal_errors_limits_and_truncation() {
    let err = |data: &[u8]| pe::parse(data).unwrap_err();
    assert_eq!(err(&[]).kind, PeErrorKind::TooSmall);
    assert_eq!(err(&[0; 64]).kind, PeErrorKind::NoDosSignature);

    let good = PeBuilder::default().build();
    let patch = |f: fn(&mut Vec<u8>)| {
        let mut b = good.clone();
        f(&mut b);
        err(&b)
    };
    let e = patch(|b| put32(b, 0x3c, pe::MAX_E_LFANEW + 4));
    assert_eq!(
        (e.kind, e.offset),
        (PeErrorKind::LfanewOutOfRange(pe::MAX_E_LFANEW + 4), 0x3c)
    );
    let mut bad = good.clone();
    put32(&mut bad, 0x3c, good.len() as u32 - 2);
    assert!(matches!(err(&bad).kind, PeErrorKind::LfanewOutOfRange(_)));
    let e = err(&good[..COFF_OFFSET + 10]);
    assert_eq!(
        (e.kind, e.offset),
        (PeErrorKind::TruncatedCoffHeader, COFF_OFFSET as u64)
    );
    let e = patch(|b| b[E_LFANEW] = b'X');
    assert_eq!((e.kind, e.offset), (PeErrorKind::NoPeSignature, 0x40));
    let e = patch(|b| put16(b, OPT_OFFSET, 0x0107));
    assert_eq!(
        (e.kind, e.offset),
        (
            PeErrorKind::UnknownOptionalHeaderMagic(0x107),
            OPT_OFFSET as u64
        )
    );
    assert_eq!(
        patch(|b| put16(b, COFF_OFFSET + 16, 50)).kind,
        PeErrorKind::OptionalHeaderTooSmall(50)
    );
    let e = err(&good[..OPT_OFFSET + 50]);
    assert_eq!(e.kind, PeErrorKind::TruncatedOptionalHeader);
    assert!(!e.to_string().is_empty());

    // e_lfanew exactly at MAX_E_LFANEW is accepted.
    assert!(pe::MAX_E_LFANEW as usize > E_LFANEW);
    let mut at_limit = good[..E_LFANEW].to_vec();
    at_limit.resize(pe::MAX_E_LFANEW as usize, 0);
    at_limit.extend_from_slice(&good[E_LFANEW..]);
    put32(&mut at_limit, 0x3c, pe::MAX_E_LFANEW);
    let info = pe::parse(&at_limit).unwrap();
    assert_eq!(
        (info.e_lfanew, info.coff.machine, info.sections.len()),
        (pe::MAX_E_LFANEW, Machine::Amd64, 1)
    );

    // Truncated section table & huge section count.
    let b = PeBuilder::default();
    let mut img = b.build();
    put16(&mut img, COFF_OFFSET + 2, 200);
    let cut = b.section_table_offset() + 40 * 3 + 7;
    let info = pe::parse(&img[..cut]).unwrap();
    assert_eq!(info.sections.len(), 3);
    assert!(info.parse_warnings.iter().any(|w| matches!(
        w.kind,
        WarningKind::SectionTableTruncated {
            declared: 200,
            parsed: 3
        }
    )));
    assert!(
        info.parse_warnings
            .iter()
            .any(|w| matches!(w.kind, WarningKind::SectionDataOutOfFile { index: 0 }))
    );

    let mut huge = b.build();
    put16(&mut huge, COFF_OFFSET + 2, u16::MAX);
    let info = pe::parse(&huge).unwrap();
    assert!(
        info.sections.len() <= huge.len() / 40 && info.parse_warnings.len() <= pe::MAX_WARNINGS
    );

    // Data directory count capped, smaller than 16, and truncated by SizeOfOptionalHeader.
    let mut img = b.build();
    let count_at = OPT_OFFSET + 108;
    put32(&mut img, count_at, u32::MAX);
    let info = pe::parse(&img).unwrap();
    assert_eq!(info.data_directories.len(), 16);
    assert!(
        info.parse_warnings
            .iter()
            .any(|w| w.kind == WarningKind::TooManyDataDirectories(u32::MAX))
    );

    put32(&mut img, count_at, 3);
    let info = pe::parse(&img).unwrap();
    assert_eq!(info.data_directories.len(), 3);
    assert!(info.data_directory(DataDirectoryKind::Debug).is_none());

    put32(&mut img, count_at, 16);
    put16(&mut img, COFF_OFFSET + 16, 112 + 8 * 4);
    let info = pe::parse(&img).unwrap();
    assert_eq!(info.data_directories.len(), 4);
    assert!(info.parse_warnings.iter().any(|w| matches!(
        w.kind,
        WarningKind::DataDirectoriesTruncated {
            declared: 16,
            parsed: 4
        }
    )));
}

#[test]
fn metadata_only_and_prefix_parsing() {
    // metadata_only skips checksum and entropy.
    let image = PeBuilder {
        valid_checksum: true,
        ..PeBuilder::default()
    }
    .build();
    let full = pe::parse(&image).unwrap();
    assert!(full.checksum.is_valid() && full.sections[0].entropy.is_some());
    let quick = pe::parse_with(&image, &ParseOptions::metadata_only()).unwrap();
    assert_eq!(
        (quick.checksum.stored, quick.checksum.computed),
        (full.checksum.stored, None)
    );
    assert!(quick.sections[0].entropy.is_none() && quick.parse_warnings.is_empty());
    assert_eq!((&quick.coff, &quick.optional), (&full.coff, &full.optional));

    // Rich signed image for parse_prefix checks.
    let version = VersionSpec {
        fixed: Some(fixed_info((1, 2, 3, 4), (1, 2, 0, 0))),
        tables: vec![("040904B0", all_standard_strings())],
        translations: vec![(0x0409, 0x04b0)],
    };
    let mut b = with_version(&version);
    b.debug = Some(DebugSpec {
        pdb_guid: [7; 16],
        pdb_age: 2,
        pdb_path: "out\\tool.pdb".into(),
        repro: true,
        pogo: false,
    });
    b.certificate = Some(vec![0x11; 40]);
    let image = b.build();

    let full = pe::parse_with(&image, &ParseOptions::metadata_only()).unwrap();
    assert!(full.version_info.is_some() && full.debug.codeview.is_some());
    assert_eq!(pe::parse_prefix(&image, image.len() as u64).unwrap(), full);
    let mut longer = image.clone();
    longer.extend_from_slice(&[0; 100]);
    assert_eq!(pe::parse_prefix(&longer, image.len() as u64).unwrap(), full);

    let table_end = full.sections.last().unwrap().header_offset + 40;
    for cut in table_end as usize..image.len() {
        let info = pe::parse_prefix(&image[..cut], image.len() as u64).unwrap();
        assert_eq!(info.file_size, full.file_size, "cut {cut:#x}");
        assert_eq!(info.sections, full.sections, "cut {cut:#x}");
        assert_eq!(info.data_directories, full.data_directories);
        assert_eq!(
            (info.certificate_table, info.certificate_table_issue),
            (full.certificate_table, None),
            "cut {cut:#x}"
        );
        assert_eq!(info.overlay, full.overlay, "cut {cut:#x}");
        assert!(
            info.version_info.is_none()
                && info.resources.is_none()
                && info.debug == pe::DebugInfo::default()
        );
        assert!(
            info.parse_warnings.is_empty(),
            "cut {cut:#x}: {:?}",
            info.parse_warnings
        );
    }

    // Checks against reported file length.
    let cut = 0x400;
    let info = pe::parse_prefix(&image[..cut], image.len() as u64 - 1).unwrap();
    assert_eq!(
        (info.certificate_table, info.certificate_table_issue),
        (None, Some(WarningKind::CertificateTableOutOfFile))
    );
    let info = pe::parse_prefix(&image[..cut], image.len() as u64 + 16).unwrap();
    assert_eq!(
        info.overlay.map(|o| (o.offset, o.size)),
        Some((image.len() as u64, 16))
    );
    let info = pe::parse_prefix(&image[..cut], 0x500).unwrap();
    assert!(
        info.parse_warnings
            .iter()
            .any(|w| matches!(w.kind, WarningKind::SectionDataOutOfFile { .. }))
    );

    for cut in [0x100, table_end as usize - 1] {
        let err = pe::parse_prefix(&image[..cut], image.len() as u64).unwrap_err();
        assert!(
            matches!(err.kind, PeErrorKind::PrefixTooShort { needed } if needed == table_end)
                || matches!(err.kind, PeErrorKind::TruncatedOptionalHeader),
            "cut {cut:#x}: {err}"
        );
    }
    assert!(pe::parse_prefix(&image[..table_end as usize], image.len() as u64).is_ok());
}
