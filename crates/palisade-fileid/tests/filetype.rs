//! Content-based file type detection (#44).

#![allow(clippy::cast_possible_truncation, clippy::unwrap_used)]

mod common;

use std::ffi::OsStr;
use std::io::{self, Cursor, Read, Seek, SeekFrom};

use common::*;
use palisade_fileid::filetype::{
    self, CLASSIFIER_VERSION, Classification, Confidence, DotNetKind, ExtensionKind, FileKind,
    HEAD_LEN, HybridKind, MAX_COM_SIZE, MAX_TARGETED_READ, MismatchSeverity, ParseError, PeSubKind,
    ScriptKind, TextEncoding,
};
use proptest::prelude::*;

const READ_BOUND: u64 = (HEAD_LEN + MAX_TARGETED_READ) as u64;
const EOF: Option<ParseError> = Some(ParseError::Io(io::ErrorKind::UnexpectedEof));
const DENIED: Option<ParseError> = Some(ParseError::Io(io::ErrorKind::PermissionDenied));
const POWERSHELL: &str = "[CmdletBinding()]\nparam([string]$Path)\n$items = Get-ChildItem -Path $Path -ErrorAction Stop\n$items | ForEach-Object { Write-Output $_.Name }\n";
const BATCH: &str =
    "@echo off\r\nsetlocal\r\nset /a count=1\r\nif errorlevel 1 goto :fail\r\nexit /b 0\r\n";
const VBSCRIPT: &str = "Option Explicit\r\nDim shell\r\nSet shell = CreateObject(\"WScript.Shell\")\r\nWScript.Echo \"hi\"\r\nIf x Then\r\nEnd If\r\n";
const JSCRIPT: &str = "var shell = new ActiveXObject(\"WScript.Shell\");\nvar f = function (a) { return a === 1; };\n";
const HTA: &str = "<html><head><HTA:Application id=\"app\" /></head><body></body></html>";

fn classify(data: &[u8], name: Option<&str>) -> Classification {
    filetype::classify_bytes(data, name.map(OsStr::new))
}
fn kind(data: &[u8], name: Option<&str>) -> FileKind {
    classify(data, name).content_kind
}
fn put16(buf: &mut [u8], at: usize, v: u16) {
    buf[at..at + 2].copy_from_slice(&v.to_le_bytes());
}
fn put32(buf: &mut [u8], at: usize, v: u32) {
    buf[at..at + 4].copy_from_slice(&v.to_le_bytes());
}
fn get32(buf: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(buf[at..at + 4].try_into().unwrap())
}
fn prng(n: u32) -> Vec<u8> {
    (0..n)
        .map(|i| (i.wrapping_mul(2_654_435_761) >> 13) as u8)
        .collect()
}

#[track_caller]
fn assert_fails_closed(c: &Classification, want: ParseError) {
    assert_eq!(c.parse_error.as_ref(), Some(&want), "{c:?}");
    assert!(c.is_executable_content(), "{c:?}");
}

#[track_caller]
fn assert_shebang_script(data: &[u8], hint: &str, sk: ScriptKind) {
    let c = classify(data, Some(hint));
    assert_eq!(
        (c.content_kind, c.confidence),
        (FileKind::Script(sk), Confidence::High),
        "{hint} {c:?}"
    );
    assert!(
        !c.heuristic && !c.extension_assisted && !c.flags.python_zipapp && c.parse_error.is_none(),
        "{hint} {c:?}"
    );
}

// --- PE, CFB, ZIP, ISO, LNK, UTF-16 & reader helpers. ------------------------

fn pe_with(mut b: PeBuilder, body: impl Fn(u32) -> Vec<u8>, dirs: &[(usize, u32, u32)]) -> Vec<u8> {
    let rva = SECTION_ALIGNMENT * (b.sections.len() as u32 + 1);
    b = b.section(
        ".data",
        body(rva),
        IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ,
    );
    let mut image = b.build();
    for &(index, offset, size) in dirs {
        let at = b.data_directory_offset(index);
        put32(&mut image, at, rva + offset);
        put32(&mut image, at + 4, size);
    }
    image
}

fn imports<'a>(modules: &'a [&'a str]) -> impl Fn(u32) -> Vec<u8> + 'a {
    move |rva| {
        let mut out = vec![0_u8; 0x400];
        for (i, m) in modules.iter().enumerate() {
            let at = 0x200 + i * 0x20;
            out[at..at + m.len()].copy_from_slice(m.as_bytes());
            put32(&mut out, i * 20 + 12, rva + at as u32);
            put32(&mut out, i * 20 + 16, rva + 0x380);
        }
        out
    }
}

fn exports<'a>(names: &'a [&'a str]) -> impl Fn(u32) -> Vec<u8> + 'a {
    move |rva| {
        let mut out = vec![0_u8; 0x400];
        put32(&mut out, 24, names.len() as u32);
        put32(&mut out, 32, rva + 0x100);
        for (i, n) in names.iter().enumerate() {
            let at = 0x200 + i * 0x20;
            out[at..at + n.len()].copy_from_slice(n.as_bytes());
            put32(&mut out, 0x100 + i * 4, rva + at as u32);
        }
        out
    }
}

fn exports_and_named_resource(
    names: &'static [&'static str],
    ty: &'static str,
) -> impl Fn(u32) -> Vec<u8> {
    move |rva| {
        let mut out = exports(names)(rva);
        out.resize(0x800, 0);
        put16(&mut out, 0x40c, 1);
        put32(&mut out, 0x410, 0x8000_0100);
        put32(&mut out, 0x414, 0x8000_0200);
        put16(&mut out, 0x500, ty.len() as u16);
        for (i, u) in ty.encode_utf16().enumerate() {
            put16(&mut out, 0x502 + 2 * i, u);
        }
        out
    }
}

fn pe_details(data: &[u8], name: Option<&str>) -> palisade_fileid::filetype::PeDetails {
    let c = classify(data, name);
    assert_eq!(c.content_kind, FileKind::Pe, "{c:?}");
    c.pe.unwrap()
}

fn cfb(clsid: [u8; 16]) -> Vec<u8> {
    let mut out = vec![0_u8; 1024];
    out[..8].copy_from_slice(&[0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1]);
    put16(&mut out, 0x18, 0x3e);
    put16(&mut out, 0x1a, 3);
    put16(&mut out, 0x1c, 0xfffe);
    put16(&mut out, 0x1e, 9);
    put16(&mut out, 0x20, 6);
    for (i, u) in "Root Entry".encode_utf16().enumerate() {
        put16(&mut out, 512 + 2 * i, u);
    }
    put16(&mut out, 512 + 0x40, 22);
    out[512 + 0x42] = 5;
    out[512 + 0x50..512 + 0x60].copy_from_slice(&clsid);
    out
}

fn installer_clsid(d1: u32) -> [u8; 16] {
    let mut g = [0_u8; 16];
    g[..4].copy_from_slice(&d1.to_le_bytes());
    g[8] = 0xc0;
    g[15] = 0x46;
    g
}

fn lfh() -> Vec<u8> {
    let mut l = b"PK\x03\x04".to_vec();
    l.resize(30, 0);
    l
}

fn dir_entry(name: &[u8], extra: u16, comment: u16) -> Vec<u8> {
    let mut e = b"PK\x01\x02\x14\0\x14\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0".to_vec();
    e.extend_from_slice(&(name.len() as u16).to_le_bytes());
    e.extend_from_slice(&extra.to_le_bytes());
    e.extend_from_slice(&comment.to_le_bytes());
    e.extend_from_slice(&[0; 12]);
    e.extend_from_slice(name);
    e.extend(std::iter::repeat_n(
        0_u8,
        usize::from(extra) + usize::from(comment),
    ));
    e
}

fn end_record(count: u16, size: u32, offset: u32, comment: &[u8]) -> Vec<u8> {
    let mut e = b"PK\x05\x06\0\0\0\0".to_vec();
    e.extend_from_slice(&count.to_le_bytes());
    e.extend_from_slice(&count.to_le_bytes());
    e.extend_from_slice(&size.to_le_bytes());
    e.extend_from_slice(&offset.to_le_bytes());
    e.extend_from_slice(&(comment.len() as u16).to_le_bytes());
    e.extend_from_slice(comment);
    e
}

fn zip64_eocd(count: u64, size: u64, offset: u64, extra: usize) -> Vec<u8> {
    let mut z = b"PK\x06\x06".to_vec();
    z.extend_from_slice(&(44 + extra as u64).to_le_bytes());
    z.extend_from_slice(&[45, 0, 45, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
    z.extend_from_slice(&count.to_le_bytes());
    z.extend_from_slice(&count.to_le_bytes());
    z.extend_from_slice(&size.to_le_bytes());
    z.extend_from_slice(&offset.to_le_bytes());
    z.extend(std::iter::repeat_n(0xab_u8, extra));
    z
}

fn zip64_locator(record_at: u64) -> Vec<u8> {
    [
        b"PK\x06\x07\0\0\0\0".as_slice(),
        &record_at.to_le_bytes(),
        &1_u32.to_le_bytes(),
    ]
    .concat()
}

fn zip(prefix: &[u8], names: &[&str]) -> Vec<u8> {
    let mut out = prefix.to_vec();
    let mut central = Vec::new();
    for name in names {
        let local = out.len() as u32;
        out.extend_from_slice(b"PK\x03\x04\x14\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0");
        out.extend_from_slice(&(name.len() as u16).to_le_bytes());
        out.extend_from_slice(&[0, 0]);
        out.extend_from_slice(name.as_bytes());
        let mut ce = dir_entry(name.as_bytes(), 0, 0);
        put32(&mut ce, 42, local);
        central.extend_from_slice(&ce);
    }
    let dir_at = out.len() as u32;
    out.extend_from_slice(&central);
    out.extend(end_record(
        names.len() as u16,
        central.len() as u32,
        dir_at,
        b"",
    ));
    out
}

fn clean_zip(names: &[&[u8]], comment: &[u8]) -> Vec<u8> {
    let mut data = lfh();
    let dir_at = data.len() as u32;
    for name in names {
        data.extend(dir_entry(name, 0, 0));
    }
    let size = data.len() as u32 - dir_at;
    data.extend(end_record(names.len() as u16, size, dir_at, comment));
    data
}

fn zip_with_extra(name: &[u8], extra: &[u8]) -> Vec<u8> {
    let mut entry = dir_entry(name, 0, 0);
    put16(&mut entry, 30, extra.len() as u16);
    entry.extend_from_slice(extra);
    let mut data = lfh();
    data.extend_from_slice(&entry);
    data.extend(end_record(1, entry.len() as u32, 30, b""));
    data
}

fn zip64_of(count: u64) -> Vec<u8> {
    let mut data = b"PK\x03\x04".to_vec();
    data.resize(64, 0);
    let dir_at = data.len() as u64;
    let entry = dir_entry(b"a", 0, 0);
    for _ in 0..count {
        data.extend_from_slice(&entry);
    }
    let (size, record_at) = (data.len() as u64 - dir_at, data.len() as u64);
    data.extend(zip64_eocd(count, size, dir_at, 0));
    data.extend(zip64_locator(record_at));
    data.extend(end_record(0xffff, 0xffff_ffff, 0xffff_ffff, b""));
    data
}

fn zip64(names: &[&str], extra: usize, prefix: usize) -> Vec<u8> {
    let base = zip(&vec![b' '; prefix], names);
    let end = base.len() - 22;
    let (size, offset) = (
        u64::from(get32(&base, end + 12)),
        u64::from(get32(&base, end + 16)),
    );
    let mut z = base[..end].to_vec();
    let record_at = (z.len() - prefix) as u64;
    z.extend(zip64_eocd(
        names.len() as u64,
        size,
        offset - prefix as u64,
        extra,
    ));
    z.extend(zip64_locator(record_at));
    z.extend(end_record(0xffff, 0xffff_ffff, 0xffff_ffff, b""));
    z
}

fn zip64_hidden(
    names: &[&str],
    count32: u16,
    size32: u32,
    offset32: u32,
    locator: bool,
) -> Vec<u8> {
    let base = zip(b"", names);
    let end = base.len() - 22;
    let (size, offset) = (
        u64::from(get32(&base, end + 12)),
        u64::from(get32(&base, end + 16)),
    );
    let mut z = base[..end].to_vec();
    let record_at = z.len() as u64;
    z.extend(zip64_eocd(names.len() as u64, size, offset, 0));
    if locator {
        z.extend(zip64_locator(record_at));
    } else {
        z.extend_from_slice(&[0; 20]);
    }
    z.extend(end_record(count32, size32, offset32, b""));
    z
}

fn zip_with_last_comment(names: &[&str], comment: &[u8]) -> Vec<u8> {
    let base = zip(b"", names);
    let end = base.len() - 22;
    let (size, mut at) = (get32(&base, end + 12), get32(&base, end + 16) as usize);
    let mut last = at;
    while at < end {
        last = at;
        at += 46 + u16::from_le_bytes(base[at + 28..at + 30].try_into().unwrap()) as usize;
    }
    let mut out = base[..end].to_vec();
    put16(&mut out, last + 32, comment.len() as u16);
    out.extend_from_slice(comment);
    out.extend_from_slice(&base[end..]);
    let e = out.len() - 22;
    put32(&mut out, e + 12, size + comment.len() as u32);
    out
}

fn lnk() -> Vec<u8> {
    let mut out = vec![0_u8; 0x4c];
    put32(&mut out, 0, 0x4c);
    out[4..20].copy_from_slice(&[
        0x01, 0x14, 0x02, 0, 0, 0, 0, 0, 0xc0, 0, 0, 0, 0, 0, 0, 0x46,
    ]);
    out
}

fn iso(id: &[u8; 5]) -> Vec<u8> {
    let mut out = vec![0_u8; 0x9800];
    out[0x8000] = u8::from(id == b"CD001");
    out[0x8001..0x8006].copy_from_slice(id);
    out[0x8006] = 1;
    out
}

fn utf16le(s: &str, bom: bool) -> Vec<u8> {
    let mut out = if bom { vec![0xff, 0xfe] } else { Vec::new() };
    out.extend(s.encode_utf16().flat_map(u16::to_le_bytes));
    out
}

struct Virtual<F> {
    len: u64,
    pos: u64,
    byte: F,
    read: u64,
}
impl<F: Fn(u64) -> u8> Read for Virtual<F> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = (self.len.saturating_sub(self.pos)).min(buf.len() as u64) as usize;
        for (i, b) in buf[..n].iter_mut().enumerate() {
            *b = (self.byte)(self.pos + i as u64);
        }
        self.pos += n as u64;
        self.read += n as u64;
        Ok(n)
    }
}
impl<F> Seek for Virtual<F> {
    fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
        self.pos = match pos {
            SeekFrom::Start(p) => p,
            SeekFrom::End(d) => self.len.checked_add_signed(d).unwrap(),
            SeekFrom::Current(d) => self.pos.checked_add_signed(d).unwrap(),
        };
        Ok(self.pos)
    }
}

fn classify_counted(data: &[u8], name: Option<&str>) -> Classification {
    let mut r = Virtual {
        len: data.len() as u64,
        pos: 0,
        byte: |o: u64| data[o as usize],
        read: 0,
    };
    let c = filetype::classify(&mut r, name.map(OsStr::new));
    assert!(r.read <= READ_BOUND, "read {}", r.read);
    c
}

struct FailFrom(Cursor<Vec<u8>>, u64);
impl Read for FailFrom {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.0.position() >= self.1 {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        self.0.read(buf)
    }
}
impl Seek for FailFrom {
    fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
        self.0.seek(pos)
    }
}

struct EndsEarly {
    data: Cursor<Vec<u8>>,
    limit: u64,
    extra: u64,
}
impl Read for EndsEarly {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = buf
            .len()
            .min(self.limit.saturating_sub(self.data.position()) as usize);
        self.data.read(&mut buf[..n])
    }
}
impl Seek for EndsEarly {
    fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
        match pos {
            SeekFrom::End(0) => Ok(self.data.get_ref().len() as u64 + self.extra),
            other => self.data.seek(other),
        }
    }
}
fn classify_ending_early(data: &[u8], limit: usize, extra: u64) -> Classification {
    filetype::classify(
        &mut EndsEarly {
            data: Cursor::new(data.to_vec()),
            limit: limit as u64,
            extra,
        },
        None,
    )
}

// ---------------------------------------------------------------------------
// PE & legacy MZ tests

#[test]
fn pe_subkinds_drivers_dotnet_and_hybrids() {
    let exe = PeBuilder::default().build();
    let d = pe_details(&exe, None);
    assert!(d.sub_kind == PeSubKind::Exe && !d.is_dll && !d.incomplete);
    assert_eq!(
        pe_details(&PeBuilder::pe32().build(), None).sub_kind,
        PeSubKind::Exe
    );
    let dll = PeBuilder {
        entry_point: 0x1000,
        ..PeBuilder::dll()
    };
    assert_eq!(pe_details(&dll.build(), None).sub_kind, PeSubKind::Dll);

    // Screen saver & resource-only DLL.
    let c = classify(&exe, Some("bubbles.SCR"));
    assert!(c.pe.unwrap().sub_kind == PeSubKind::Scr && c.extension_assisted && !c.mismatch);
    assert_eq!(pe_details(&exe, Some("bubbles")).sub_kind, PeSubKind::Exe);

    let mut ro = PeBuilder::dll();
    ro.sections[0].characteristics = IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ;
    assert_eq!(
        pe_details(&ro.build(), None).sub_kind,
        PeSubKind::ResourceOnly
    );
    ro.entry_point = 0x1000;
    assert_eq!(pe_details(&ro.build(), None).sub_kind, PeSubKind::Dll);

    // Drivers & parity with full parser.
    let native = PeBuilder {
        subsystem: 1,
        ..PeBuilder::default()
    };
    let sys = pe_with(
        native.clone(),
        imports(&["ntoskrnl.exe", "HAL.dll"]),
        &[(1, 0, 40)],
    );
    let d = pe_details(&sys, Some("x.sys"));
    assert!(
        d.sub_kind == PeSubKind::Driver
            && d.imports_kernel
            && !d.incomplete
            && !classify(&sys, Some("x.sys")).mismatch
    );
    assert_eq!(
        pe_details(
            &pe_with(
                PeBuilder::default(),
                imports(&["WDFLDR.SYS"]),
                &[(1, 0, 20)]
            ),
            None
        )
        .sub_kind,
        PeSubKind::Driver
    );
    assert_eq!(
        pe_details(
            &pe_with(native.clone(), imports(&["ntdll.dll"]), &[(1, 0, 20)]),
            None
        )
        .sub_kind,
        PeSubKind::Exe
    );
    assert_eq!(
        pe_details(&native.build(), None).sub_kind,
        PeSubKind::Driver
    );
    assert_eq!(
        pe_details(
            &PeBuilder {
                dll_characteristics: 0x2000,
                ..PeBuilder::default()
            }
            .build(),
            None
        )
        .sub_kind,
        PeSubKind::Driver
    );

    let code_flags = IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_READ;
    for (b, is_drv) in [
        (
            native.clone().section("INIT", vec![0xc3; 0x40], code_flags),
            true,
        ),
        (
            PeBuilder {
                characteristics: native.characteristics | 0x1000,
                ..native.clone()
            },
            true,
        ),
        (native.clone(), false),
        (
            PeBuilder::default().section("INIT", vec![0xc3; 0x40], code_flags),
            false,
        ),
    ] {
        let img = pe_with(b, imports(&["ntdll.dll"]), &[(1, 0, 20)]);
        assert_eq!(
            palisade_fileid::pe::parse(&img).unwrap().is_kernel_driver(),
            is_drv
        );
        let d = pe_details(&img, None);
        assert!(
            !d.incomplete && (d.sub_kind == PeSubKind::Driver) == is_drv,
            "{d:?}"
        );
    }

    // Import table terminator parity.
    type Desc = (Option<&'static str>, bool);
    let table = |entries: &'static [Desc]| {
        move |rva: u32| {
            let mut out = vec![0_u8; 0x400];
            for (i, (m, thunks)) in entries.iter().enumerate() {
                if let Some(m) = m {
                    let at = 0x200 + i * 0x20;
                    out[at..at + m.len()].copy_from_slice(m.as_bytes());
                    put32(&mut out, i * 20 + 12, rva + at as u32);
                }
                if *thunks {
                    put32(&mut out, i * 20 + 16, rva + 0x380);
                }
                put32(&mut out, i * 20 + 4, 0xdead_beef);
            }
            out
        }
    };
    let cases: [(PeBuilder, &[Desc], PeSubKind); 4] = [
        (
            PeBuilder::default(),
            &[(Some("kernel32.dll"), true), (Some("ntoskrnl.exe"), false)],
            PeSubKind::Exe,
        ),
        (
            PeBuilder::default(),
            &[(None, true), (Some("ntoskrnl.exe"), true)],
            PeSubKind::Exe,
        ),
        (
            native.clone(),
            &[(Some("ntdll.dll"), true), (Some("hal.dll"), false)],
            PeSubKind::Exe,
        ),
        (
            native.clone(),
            &[(Some("ntdll.dll"), false)],
            PeSubKind::Driver,
        ),
    ];
    for (b, entries, sub_kind) in cases {
        let img = pe_with(b, table(entries), &[(1, 0, 20)]);
        let info = palisade_fileid::pe::parse(&img).unwrap();
        let d = pe_details(&img, None);
        assert!(
            d.sub_kind == sub_kind
                && !d.incomplete
                && !d.imports_kernel
                && !info.is_kernel_driver()
        );
        assert!(
            !info
                .driver
                .signals
                .iter()
                .any(|s| matches!(s, palisade_fileid::pe::DriverSignal::ImportsKernelModule(_)))
        );
    }

    // EFI, CPL, OCX.
    for subsystem in 10..=13 {
        assert_eq!(
            pe_details(
                &PeBuilder {
                    subsystem,
                    ..PeBuilder::default()
                }
                .build(),
                None
            )
            .sub_kind,
            PeSubKind::Efi
        );
    }
    let cpl = pe_with(dll.clone(), exports(&["CPlApplet"]), &[(0, 0, 40)]);
    let d = pe_details(&cpl, Some("desk.cpl"));
    assert!(d.sub_kind == PeSubKind::Cpl && d.exports_cpl_applet);
    assert_eq!(
        pe_details(
            &pe_with(PeBuilder::default(), exports(&["CPlApplet"]), &[(0, 0, 40)]),
            None
        )
        .sub_kind,
        PeSubKind::Exe
    );

    let ocx = pe_with(
        dll.clone(),
        exports_and_named_resource(&["DllCanUnloadNow", "DllRegisterServer"], "TYPELIB"),
        &[(0, 0, 40), (2, 0x400, 0x400)],
    );
    let d = pe_details(&ocx, None);
    assert!(
        d.sub_kind == PeSubKind::Ocx
            && d.exports_dll_register_server
            && d.has_type_library
            && !classify(&ocx, Some("grid.ocx")).mismatch
    );
    let plain_reg = pe_with(
        dll,
        exports_and_named_resource(&["DllRegisterServer"], "REGISTRY"),
        &[(0, 0, 40), (2, 0x400, 0x400)],
    );
    let c = classify(&plain_reg, Some("grid.ocx"));
    assert!(
        c.pe.unwrap().sub_kind == PeSubKind::Dll && c.mismatch_severity == MismatchSeverity::Benign
    );

    // .NET & Hybrid (PE32+ & PE32).
    let clr = |flags: u32| {
        move |_: u32| {
            let mut o = vec![0_u8; 0x48];
            put32(&mut o, 0, 0x48);
            put32(&mut o, 0x10, flags);
            o
        }
    };
    assert_eq!(
        pe_details(
            &pe_with(PeBuilder::default(), clr(1), &[(14, 0, 0x48)]),
            None
        )
        .dot_net,
        Some(DotNetKind::IlOnly)
    );
    assert_eq!(
        pe_details(
            &pe_with(PeBuilder::default(), clr(0x10), &[(14, 0, 0x48)]),
            None
        )
        .dot_net,
        Some(DotNetKind::Mixed)
    );
    let mut bad_clr = exe.clone();
    let at = PeBuilder::default().data_directory_offset(14);
    put32(&mut bad_clr, at, 0x00f0_0000);
    put32(&mut bad_clr, at + 4, 0x48);
    let d = pe_details(&bad_clr, None);
    assert!(d.dot_net == Some(DotNetKind::Unknown) && d.incomplete);
    assert_eq!(pe_details(&exe, None).dot_net, None);

    let cfg = |size: u32, val: u64| {
        move |_: u32| {
            let mut o = vec![0_u8; 0x140];
            put32(&mut o, 0, size);
            o[0xc8..0xd0].copy_from_slice(&val.to_le_bytes());
            o
        }
    };
    let arm64 = PeBuilder {
        machine: 0xaa64,
        ..PeBuilder::default()
    };
    assert_eq!(
        pe_details(
            &pe_with(arm64.clone(), cfg(0x140, 0x1_4000_2000), &[(10, 0, 0x140)]),
            None
        )
        .hybrid,
        Some(HybridKind::Arm64X)
    );
    assert_eq!(pe_details(&arm64.build(), None).hybrid, None);
    assert_eq!(
        pe_details(
            &pe_with(
                PeBuilder::default(),
                cfg(0x140, 0x1_4000_2000),
                &[(10, 0, 0x140)]
            ),
            None
        )
        .hybrid,
        Some(HybridKind::Arm64Ec)
    );
    assert_eq!(
        pe_details(
            &pe_with(PeBuilder::default(), cfg(0x70, 1), &[(10, 0, 0x140)]),
            None
        )
        .hybrid,
        None
    );
    for (machine, want) in [
        (0xa64e, HybridKind::Arm64X),
        (0xa641, HybridKind::Arm64Ec),
        (0x3a64, HybridKind::Chpe),
    ] {
        assert_eq!(
            pe_details(
                &PeBuilder {
                    machine,
                    ..PeBuilder::default()
                }
                .build(),
                None
            )
            .hybrid,
            Some(want)
        );
    }
    let chpe32 = pe_with(
        PeBuilder::pe32(),
        |_| {
            let mut o = vec![0_u8; 0x100];
            put32(&mut o, 0, 0xc0);
            put32(&mut o, 0x7c, 0x0040_2000);
            o
        },
        &[(10, 0, 0xc0)],
    );
    assert_eq!(pe_details(&chpe32, None).hybrid, Some(HybridKind::Chpe));
}

#[test]
fn pe_edge_cases_truncation_and_legacy_mz() {
    let exe = PeBuilder::default().build();
    // Headers to end of file.
    let native = PeBuilder {
        subsystem: 1,
        ..PeBuilder::default()
    };
    let full = pe_with(native.clone(), imports(&["ntoskrnl.exe"]), &[(1, 0, 20)]);
    let table_end = native.section_table_offset() + 80;
    let d = pe_details(&full[..table_end], None);
    assert!(d.incomplete && !d.imports_kernel && pe_details(&full[..=table_end], None) == d);

    // Header past 64 KiB head.
    let shift = 0x2_0000;
    let mut moved = vec![0_u8; exe.len() + shift];
    moved[..0x40].copy_from_slice(&exe[..0x40]);
    put32(&mut moved, 0x3c, (E_LFANEW + shift) as u32);
    moved[E_LFANEW + shift..0x400 + shift].copy_from_slice(&exe[E_LFANEW..0x400]);
    assert_eq!(classify(&moved, None).content_kind, FileKind::Pe);

    // Broken PE headers, far/huge e_lfanew, every truncation stays executable.
    let mut broken = exe.clone();
    put16(&mut broken, OPT_OFFSET, 0x999);
    let c = classify(&broken, None);
    assert!(
        c.content_kind == FileKind::Mz16
            && matches!(c.parse_error, Some(ParseError::Pe(_)))
            && c.is_executable_content()
    );
    let mut far = exe.clone();
    put32(&mut far, 0x3c, 0x0200_0000);
    assert_eq!(kind(&far, None), FileKind::Mz16);
    let mut huge = vec![0_u8; 0x0010_0100];
    huge[..2].copy_from_slice(b"MZ");
    put32(&mut huge, 0x3c, 0x0010_0004);
    huge[0x0010_0004..0x0010_0008].copy_from_slice(b"PE\0\0");
    let c = classify(&huge, None);
    assert!(c.content_kind == FileKind::Mz16 && matches!(c.parse_error, Some(ParseError::Pe(_))));
    for len in 28..broken.len().min(0x500) {
        assert!(
            classify(&broken[..len], None).is_executable_content(),
            "len {len}"
        );
    }

    // Older MZ / NE / LE / LX formats & legacy extension matching.
    let mut dos = vec![0_u8; 0x80];
    dos[..2].copy_from_slice(b"MZ");
    assert_eq!(kind(&dos, None), FileKind::Mz16);
    assert!(!classify(&dos, Some("old.exe")).mismatch && !classify(&dos, Some("old.com")).mismatch);
    assert_eq!(
        classify(&dos, Some("old.pdf")).mismatch_severity,
        MismatchSeverity::Suspicious
    );
    for (sig, want) in [
        (b"NE", FileKind::Ne16),
        (b"LE", FileKind::Le),
        (b"LX", FileKind::Lx),
    ] {
        let mut img = dos.clone();
        put32(&mut img, 0x3c, 0x40);
        img[0x40..0x42].copy_from_slice(sig);
        assert!(kind(&img, None) == want && want.is_executable_content());
        if sig == b"NE" {
            assert!(
                !classify(&img, Some("old.exe")).mismatch
                    && !classify(&img, Some("old.drv")).mismatch
            );
            assert_eq!(
                classify(&img, Some("old.sys")).mismatch_severity,
                MismatchSeverity::Benign
            );
        }
    }
    assert_eq!(kind(b"MZ", None), FileKind::Text);
    let mz_text = b"MZ is a pair of initials, and this is a plain note about them.\n";
    assert!(kind(mz_text, None) == FileKind::Text && !classify(mz_text, Some("a.txt")).mismatch);

    // Null directory RVAs, truncated directories, long module name, cut export name & load config.
    let mut null_dir = exe.clone();
    let b = PeBuilder::default();
    put32(&mut null_dir, b.data_directory_offset(14) + 4, 0x48);
    put32(&mut null_dir, b.data_directory_offset(10) + 4, 0x140);
    let d = pe_details(&null_dir, None);
    assert!(d.dot_net.is_none() && d.hybrid.is_none());

    let d = pe_details(
        &pe_with(
            PeBuilder::default(),
            |_| {
                let mut o = vec![0_u8; 0x400];
                put32(&mut o, 16, 0x1234);
                o
            },
            &[(1, 0, 40)],
        ),
        None,
    );
    assert!(!d.incomplete && !d.imports_kernel);
    assert!(
        pe_details(
            &pe_with(
                PeBuilder::default(),
                |_| {
                    let mut o = vec![0_u8; 0x400];
                    put32(&mut o, 24, 3);
                    o
                },
                &[(0, 0, 40)]
            ),
            None
        )
        .incomplete
    );
    assert!(
        pe_details(
            &pe_with(
                PeBuilder::default(),
                |_| vec![0_u8; 0x200],
                &[(0, 0x1ec, 40)]
            ),
            None
        )
        .incomplete
    );
    let long_mod = format!("{}.sys.dll", "x".repeat(70));
    let mods = [long_mod.as_str()];
    let d = pe_details(
        &pe_with(PeBuilder::default(), imports(&mods), &[(1, 0, 40)]),
        None,
    );
    assert!(d.sub_kind == PeSubKind::Exe && !d.imports_kernel);
    let d = pe_details(
        &pe_with(
            PeBuilder::default(),
            |_| vec![0_u8; 0x200],
            &[(2, 0x1f0, 16)],
        ),
        None,
    );
    assert!(!d.incomplete && !d.has_type_library);

    let cut_exp = |rva: u32| {
        let mut o = exports(&[])(rva);
        o.resize(0x200, 0);
        put32(&mut o, 24, 1);
        put32(&mut o, 32, rva + 0x100);
        put32(&mut o, 0x100, rva + 0x1fb);
        o[0x1fb..0x200].copy_from_slice(b"CPlAp");
        o
    };
    assert!(
        pe_details(
            &pe_with(
                PeBuilder {
                    entry_point: 0x1000,
                    ..PeBuilder::dll()
                },
                cut_exp,
                &[(0, 0, 40)]
            ),
            None
        )
        .incomplete
    );
    let d = pe_details(
        &pe_with(
            PeBuilder::default(),
            |_| vec![0_u8; 0x200],
            &[(10, 0x1fe, 0x140)],
        ),
        None,
    );
    assert!(d.incomplete && d.hybrid.is_none());

    // Cut inside section table stays executable (never resource-only).
    let no_ep = PeBuilder {
        entry_point: 0,
        ..PeBuilder::default()
    };
    let img = no_ep.build();
    let table = no_ep.section_table_offset();
    for cut in [table + 20, table + 39, table - 8] {
        let c = classify(&img[..cut], None);
        assert_eq!(
            (c.content_kind, c.parse_error.clone()),
            (FileKind::Mz16, Some(ParseError::PeHeadersTruncated)),
            "cut {cut}"
        );
        assert!(c.pe.is_none() && c.is_executable_content());
    }
    assert_eq!(
        pe_details(&img[..table + 40], None).sub_kind,
        PeSubKind::Exe
    );
    let mut ro = PeBuilder::dll();
    ro.sections[0].characteristics = IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ;
    let ro = ro.build();
    assert!(
        pe_details(&ro, None).sub_kind == PeSubKind::ResourceOnly
            && classify(&ro, None).parse_error.is_none()
    );
}

// ---------------------------------------------------------------------------
// Compound files & fixed magic numbers

#[test]
fn compound_files_and_fixed_magics() {
    for (d1, want) in [
        (0x000c_1084, FileKind::Msi),
        (0x000c_1086, FileKind::Msp),
        (0x000c_1082, FileKind::Mst),
    ] {
        assert_eq!(kind(&cfb(installer_clsid(d1)), None), want);
    }
    let msi = cfb(installer_clsid(0x000c_1084));
    let msm = classify(&msi, Some("module.msm"));
    assert!(msm.content_kind == FileKind::Msm && msm.extension_assisted && !msm.mismatch);
    assert!(!classify(&msi, Some("a.msi")).mismatch);
    let other = classify(&cfb([7; 16]), None);
    assert!(
        other.content_kind == FileKind::OtherCfb
            && !other.flags.macro_capable_container
            && !other.is_executable_content()
    );
    let doc = classify(&cfb(installer_clsid(0x0002_0906)), Some("letter.doc"));
    assert!(
        doc.content_kind == FileKind::OtherCfb
            && doc.flags.macro_capable_container
            && !doc.mismatch
    );

    // Version 4 compound file.
    let mut v4 = vec![0_u8; 8192];
    v4[..512].copy_from_slice(&msi[..512]);
    put16(&mut v4, 0x1a, 4);
    put16(&mut v4, 0x1e, 12);
    v4[4096..4096 + 128].copy_from_slice(&msi[512..640]);
    assert_eq!(kind(&v4, None), FileKind::Msi);

    // Broken / truncated compound files.
    let mut bad_order = msi.clone();
    put16(&mut bad_order, 0x1c, 0xfeff);
    let c = classify(&bad_order, None);
    assert_eq!(
        (c.content_kind, c.parse_error),
        (FileKind::OtherCfb, Some(ParseError::CfbHeader))
    );
    for patch in [
        |b: &mut Vec<u8>| put32(b, 0x30, 0xffff_fffe),
        |b: &mut Vec<u8>| b[512 + 0x42] = 1,
        |b: &mut Vec<u8>| b.truncate(600),
        |b: &mut Vec<u8>| put32(b, 0x30, 0x00ff_ffff),
    ] {
        let mut b = msi.clone();
        patch(&mut b);
        let c = classify(&b, None);
        assert_eq!(
            (c.content_kind, c.parse_error),
            (FileKind::OtherCfb, Some(ParseError::CfbDirectory))
        );
    }
    // Root entry cut after CLSID still decides kind and reports CfbDirectory.
    let c = classify(&msi[..512 + 108], None);
    assert_eq!(
        (c.content_kind, c.parse_error),
        (FileKind::Msi, Some(ParseError::CfbDirectory))
    );
    let c = classify(&cfb([0; 16])[..512 + 108], None);
    assert_eq!(
        (c.content_kind, c.parse_error),
        (FileKind::OtherCfb, Some(ParseError::CfbDirectory))
    );
    let c = classify(&msi[..512 + 128], None);
    assert_eq!((c.content_kind, c.parse_error), (FileKind::Msi, None));

    // Fixed magic numbers.
    let cases: Vec<(Vec<u8>, FileKind)> = vec![
        (b"MSCF\0\0\0\0\x10\0\0\0".to_vec(), FileKind::Cab),
        (b"ITSF\x03\0\0\0".to_vec(), FileKind::Chm),
        (lnk(), FileKind::Lnk),
        (iso(b"CD001"), FileKind::Iso),
        (iso(b"BEA01"), FileKind::Iso),
        (
            vec![0x37, 0x7a, 0xbc, 0xaf, 0x27, 0x1c, 0, 4],
            FileKind::SevenZip,
        ),
        (b"Rar!\x1a\x07\x00\xcf".to_vec(), FileKind::Rar),
        (b"Rar!\x1a\x07\x01\x00\x33".to_vec(), FileKind::Rar),
        (vec![0x1f, 0x8b, 8, 0, 0, 0, 0, 0], FileKind::Gzip),
        (b"\x7fELF\x02\x01\x01".to_vec(), FileKind::Elf),
        (vec![0xfe, 0xed, 0xfa, 0xce, 0, 0], FileKind::MachO),
        (vec![0xfe, 0xed, 0xfa, 0xcf, 0, 0], FileKind::MachO),
        (vec![0xce, 0xfa, 0xed, 0xfe, 0, 0], FileKind::MachO),
        (vec![0xcf, 0xfa, 0xed, 0xfe, 0, 0], FileKind::MachO),
        (vec![0xca, 0xfe, 0xba, 0xbe, 0, 0, 0, 2], FileKind::MachO),
        (vec![0xca, 0xfe, 0xba, 0xbf, 0, 0, 0, 2], FileKind::MachO),
    ];
    for (data, want) in cases {
        let c = classify(&data, None);
        assert_eq!(
            (c.content_kind, c.confidence, c.parse_error),
            (want, Confidence::High, None),
            "{data:02x?}"
        );
        if want != FileKind::Iso && want != FileKind::Lnk {
            assert_ne!(kind(&data[..2], None), want);
        }
    }
    let mut bad_lnk = lnk();
    assert_ne!(kind(&bad_lnk[..19], None), FileKind::Lnk);
    bad_lnk[10] ^= 1;
    assert_ne!(kind(&bad_lnk, None), FileKind::Lnk);
    assert_ne!(kind(&iso(b"CD001")[..0x8006], None), FileKind::Iso);
    let mut bad_iso = iso(b"BEA01");
    bad_iso[0x8000] = 1;
    assert_ne!(kind(&bad_iso, None), FileKind::Iso);
    assert_ne!(
        kind(b"ITSF is four letters, then text.\n", None),
        FileKind::Chm
    );

    // Python bytecode.
    let mut pyc = vec![0_u8; 32];
    put16(&mut pyc, 0, 3495);
    pyc[2..4].copy_from_slice(b"\r\n");
    assert_eq!(kind(&pyc, None), FileKind::Script(ScriptKind::Python));
    assert!(!classify(&pyc, Some("m.pyc")).extension_assisted);
    put32(&mut pyc, 4, 9);
    assert_ne!(kind(&pyc, None), FileKind::Script(ScriptKind::Python));
    let mut old = vec![0_u8; 32];
    put16(&mut old, 0, 62211);
    old[2..4].copy_from_slice(b"\r\n");
    put32(&mut old, 4, 0x5f00_0000);
    assert_ne!(kind(&old, None), FileKind::Script(ScriptKind::Python));
    let c = classify(&old, Some("m.pyc"));
    assert!(c.content_kind == FileKind::Script(ScriptKind::Python) && c.extension_assisted);
}

// ---------------------------------------------------------------------------
// ZIP containers, ZIP64, ambiguity, and flood bounds

#[test]
fn zip_containers_zipapps_and_clean_layouts() {
    let pkg = zip(b"", &["AppxManifest.xml", "AppxSignature.p7x", "app.exe"]);
    let c = classify(&pkg, None);
    assert!(
        c.content_kind == FileKind::Msix
            && c.flags.package_signature_present
            && c.is_executable_content()
    );
    let c = classify(&pkg, Some("app.appx"));
    assert!(c.content_kind == FileKind::Appx && c.extension_assisted && !c.mismatch);
    assert!(!classify(&pkg, Some("app.msix")).mismatch);
    let unsig = classify(&zip(b"", &["appxmanifest.xml"]), None);
    assert!(unsig.content_kind == FileKind::Msix && !unsig.flags.package_signature_present);
    assert_eq!(kind(&zip(b"", &["APPXMANIFEST.XML"]), None), FileKind::Msix);

    let bundle = zip(
        b"",
        &[
            "AppxMetadata/AppxBundleManifest.xml",
            "AppxSignature.p7x",
            "AppxManifest.xml",
        ],
    );
    assert_eq!(kind(&bundle, None), FileKind::MsixBundle);
    assert_eq!(kind(&bundle, Some("x.appxbundle")), FileKind::AppxBundle);
    assert_eq!(
        kind(&zip(b"", &["AppxMetadata\\AppxBundleManifest.xml"]), None),
        FileKind::MsixBundle
    );
    assert_eq!(
        kind(&zip(b"", &["META-INF/MANIFEST.MF", "a.class"]), None),
        FileKind::Jar
    );
    // Leading `./` or `/` prefixes must not hide JAR/MSIX/macro markers.
    assert_eq!(
        kind(&zip(b"", &["./META-INF/MANIFEST.MF", "a.class"]), None),
        FileKind::Jar
    );
    assert_eq!(
        kind(&zip(b"", &["/AppxManifest.xml"]), None),
        FileKind::Msix
    );
    assert!(
        classify(&zip(b"", &["vbaProject.bin"]), Some("a.docm"))
            .flags
            .macro_capable_container
    );
    assert_eq!(kind(&zip(b"", &["readme.txt"]), None), FileKind::Zip);
    assert_eq!(kind(&zip(b"", &[]), None), FileKind::Zip);
    assert_eq!(
        kind(&zip(b"", &["sub/AppxManifest.xml"]), None),
        FileKind::Zip
    );
    let docm = classify(
        &zip(b"", &["[Content_Types].xml", "word/vbaProject.bin"]),
        Some("a.docm"),
    );
    assert!(
        docm.content_kind == FileKind::Zip
            && docm.flags.macro_capable_container
            && !docm.is_executable_content()
    );

    // Clean archives with/without comments.
    for (names, want) in [
        (&[&b"AppxManifest.xml"[..]][..], FileKind::Msix),
        (&[b"META-INF/MANIFEST.MF", b"a.class"], FileKind::Jar),
        (&[b"readme.txt"], FileKind::Zip),
        (&[], FileKind::Zip),
    ] {
        for comment in [&b""[..], b"a comment"] {
            let c = classify(&clean_zip(names, comment), None);
            assert_eq!(
                (
                    c.content_kind,
                    c.parse_error.clone(),
                    c.is_executable_content()
                ),
                (want, None, want != FileKind::Zip)
            );
        }
    }

    // Archive comment, stub prefix with adjusted offsets, and ZIP64.
    let mut commented = zip(b"", &["AppxManifest.xml"]);
    let n = commented.len();
    put16(&mut commented, n - 2, 13);
    commented.extend_from_slice(b"built by hand");
    assert_eq!(
        (
            classify(&commented, None).content_kind,
            classify(&commented, None).parse_error
        ),
        (FileKind::Msix, None)
    );
    assert_eq!(
        kind(&zip64(&["META-INF/MANIFEST.MF"], 0, 0), None),
        FileKind::Jar
    );
    let c = classify(&zip64(&["AppxManifest.xml"], 0, 0), None);
    assert_eq!((c.content_kind, c.parse_error), (FileKind::Msix, None));
    let mut stub = vec![0_u8; 512];
    stub[..4].copy_from_slice(b"PK\x03\x04");
    let c = classify(&zip(&stub, &["AppxManifest.xml"]), None);
    assert_eq!((c.content_kind, c.parse_error), (FileKind::Msix, None));

    // Python zipapps & exact __main__ case sensitivity.
    let app = zip(b"#!/usr/bin/env python3\n", &["__main__.py", "lib.py"]);
    let c = classify(&app, None);
    assert!(c.content_kind == FileKind::Script(ScriptKind::Python) && c.flags.python_zipapp);
    let plain = zip(b"", &["__main__.py"]);
    assert_eq!(kind(&plain, None), FileKind::Zip);
    let c = classify(&plain, Some("tool.pyz"));
    assert!(
        c.content_kind == FileKind::Script(ScriptKind::Python)
            && c.flags.python_zipapp
            && c.extension_assisted
    );
    assert!(
        !classify(&zip(b"#!/bin/sh\n", &["x"]), None)
            .flags
            .python_zipapp
    );

    let base = zip(b"#!/bin/sh\n", &["__main__.py"]);
    let end = base.len() - 22;
    let dir = get32(&base, end + 16) as usize;
    let mut uncounted = base.clone();
    put16(&mut uncounted, end + 8, 0);
    put16(&mut uncounted, end + 10, 0);
    let mut overflowing = base;
    put16(&mut overflowing, dir + 32, 500);
    for data in [uncounted, overflowing] {
        let c = classify(&data, Some("install.sh"));
        assert!(
            c.content_kind == FileKind::Script(ScriptKind::Shell)
                && !c.flags.python_zipapp
                && !c.mismatch
        );
    }
    for names in [&["__main__.py"][..], &["x"]] {
        let mut junk = zip(b"#!/usr/bin/env python3\n", names);
        junk.push(b'X');
        let c = classify(&junk, Some("tool.pdf"));
        assert!(matches!(c.content_kind, FileKind::Script(_)) && c.is_executable_content());
    }
    for name in ["__MAIN__.PY", "__Main__.py", "__main__.PYC"] {
        let c = classify(&zip(b"#!/bin/sh\n", &[name]), None);
        assert!(
            c.content_kind == FileKind::Script(ScriptKind::Shell) && !c.flags.python_zipapp,
            "{name}"
        );
        assert!(
            !classify(&zip(b"", &[name]), Some("tool.pyz"))
                .flags
                .python_zipapp,
            "{name}"
        );
    }
    for name in ["__main__.py", "__main__.pyc"] {
        let c = classify(&zip(b"#!/bin/sh\n", &[name]), None);
        assert!(
            c.content_kind == FileKind::Script(ScriptKind::Python) && c.flags.python_zipapp,
            "{name}"
        );
    }

    // Hidden names: NUL byte, percent-encoding, Unicode path extra field, cut extra subfields.
    let c = classify(&clean_zip(&[b"AppxManifest.xml\0.txt"], b""), None);
    assert_eq!((c.content_kind, c.parse_error), (FileKind::Msix, None));
    for name in [
        &b"AppxManifest%2Exml"[..],
        b"AppxMetadata%2fAppxBundleManifest.xml",
    ] {
        assert!(classify(&clean_zip(&[name], b""), None).is_executable_content());
    }
    assert_eq!(
        kind(&clean_zip(&[b"100%25.txt", b"%zz"], b""), None),
        FileKind::Zip
    );

    let unicode = b"__main__.py";
    let mut extra = [
        0x7075_u16.to_le_bytes().as_slice(),
        &(5 + unicode.len() as u16).to_le_bytes(),
        &[1, 0, 0, 0, 0],
    ]
    .concat();
    extra.extend_from_slice(unicode);
    let c = classify(&zip_with_extra(b"readme.txt", &extra), Some("a.pyz"));
    assert_eq!(
        (c.content_kind, c.parse_error),
        (FileKind::Script(ScriptKind::Python), None)
    );

    for bad_extra in [
        &[0x01, 0x00, 0x04][..],
        &[0xfe, 0xca, 0x0a, 0x00, b'x', b'y'],
        &[0xfe, 0xca, 0x01, 0x00, b'x', 0x01],
    ] {
        let c = classify(&zip_with_extra(b"readme.txt", bad_extra), None);
        assert_eq!(c.content_kind, FileKind::Zip);
        assert_fails_closed(&c, ParseError::ZipDirectoryMalformed);
        let c = classify(&zip_with_extra(b"AppxManifest.xml", bad_extra), None);
        assert_eq!(c.content_kind, FileKind::Msix);
        assert_fails_closed(&c, ParseError::ZipDirectoryMalformed);
    }
    let whole_extra = [0xfe, 0xca, 0x02, 0x00, b'x', b'y', 0x01, 0x00, 0x00, 0x00];
    let c = classify(&zip_with_extra(b"readme.txt", &whole_extra), None);
    assert_eq!((c.content_kind, c.parse_error), (FileKind::Zip, None));
}

#[test]
fn broken_ambiguous_and_zip64_archives_fail_closed() {
    let good = zip(b"", &["AppxManifest.xml"]);
    let end = good.len() - 22;
    let dir = get32(&good, end + 16) as usize;
    let c = classify(&good[..end], None);
    assert_eq!(
        (c.content_kind, c.parse_error),
        (FileKind::Zip, Some(ParseError::ZipDirectoryMissing))
    );

    // Decoy EOCD in archive comment.
    let mut decoy_cmt = good.clone();
    let comment = b"PK\x05\x06decoy-decoy-decoy-decoy";
    put16(&mut decoy_cmt, good.len() - 2, comment.len() as u16);
    decoy_cmt.extend_from_slice(comment);
    assert_fails_closed(
        &classify(&decoy_cmt, None),
        ParseError::ZipDirectoryAmbiguous,
    );

    // Malformed / ambiguous 32-bit archive mutations.
    for (patch, want) in [
        (
            Box::new(|b: &mut Vec<u8>| put32(b, end + 12, 0x7fff_ffff))
                as Box<dyn Fn(&mut Vec<u8>)>,
            ParseError::ZipDirectoryAmbiguous,
        ),
        (
            Box::new(|b: &mut Vec<u8>| {
                put32(b, end + 12, 0x7fff_ffff);
                put32(b, end + 16, 3);
            }),
            ParseError::ZipDirectoryAmbiguous,
        ),
        (
            Box::new(|b: &mut Vec<u8>| b[dir + 1] = b'X'),
            ParseError::ZipDirectoryAmbiguous,
        ),
        (
            Box::new(|b: &mut Vec<u8>| put16(b, dir + 28, 0x7000)),
            ParseError::ZipDirectoryMalformed,
        ),
        (
            Box::new(|b: &mut Vec<u8>| put16(b, end + 4, 1)),
            ParseError::ZipDirectoryAmbiguous,
        ),
        (
            Box::new(|b: &mut Vec<u8>| put16(b, end + 8, 2)),
            ParseError::ZipDirectoryAmbiguous,
        ),
        (
            Box::new(|b: &mut Vec<u8>| put32(b, end + 12, 0xffff_ffff)),
            ParseError::ZipDirectoryMalformed,
        ),
        (
            Box::new(|b: &mut Vec<u8>| {
                put32(b, end + 12, 0xffff_ffff);
                put32(b, end + 16, 0xffff_ffff);
            }),
            ParseError::ZipDirectoryMalformed,
        ),
    ] {
        let mut b = good.clone();
        patch(&mut b);
        assert_fails_closed(&classify(&b, None), want);
    }

    // ZIP64 extensible data & shifted prefix.
    for (extra, prefix) in [(37, 0), (300, 0), (0, 512), (64, 512)] {
        let mut data = zip64(&["AppxManifest.xml"], extra, prefix);
        data[..4].copy_from_slice(b"PK\x03\x04");
        assert_fails_closed(&classify(&data, None), ParseError::ZipDirectoryAmbiguous);
    }

    // Understated entry counts & digital signature record inside directory.
    for names in [
        &["META-INF/MANIFEST.MF"][..],
        &["readme.txt", "META-INF/MANIFEST.MF"],
    ] {
        for declared in [0_u16, 1, 3] {
            if usize::from(declared) == names.len() {
                continue;
            }
            let mut data = zip(b"", names);
            let e = data.len() - 22;
            put16(&mut data, e + 8, declared);
            put16(&mut data, e + 10, declared);
            let c = classify(&data, None);
            assert_eq!(c.content_kind, FileKind::Jar, "{names:?} {declared}");
            assert_fails_closed(&c, ParseError::ZipDirectoryAmbiguous);
        }
    }
    let data = zip(b"", &["META-INF/MANIFEST.MF"]);
    let e = data.len() - 22;
    let sz = get32(&data, e + 12);
    let mut signed = [&data[..e], b"PK\x05\x05\x02\0ab", &data[e..]].concat();
    let se = signed.len() - 22;
    put32(&mut signed, se + 12, sz + 8);
    let c = classify(&signed, None);
    assert_eq!(c.content_kind, FileKind::Jar);
    assert_fails_closed(&c, ParseError::ZipDirectoryAmbiguous);

    // Entries after digital signature record.
    let base = zip(b"", &["readme.txt"]);
    let be = base.len() - 22;
    let extra_zip = zip(b"", &["META-INF/MANIFEST.MF"]);
    let e2 = extra_zip.len() - 22;
    let dir2 = get32(&extra_zip, e2 + 16) as usize;
    let mut hidden = [
        &base[..be],
        b"PK\x05\x05\0\0",
        &extra_zip[dir2..e2],
        &base[be..],
    ]
    .concat();
    let he = hidden.len() - 22;
    put32(
        &mut hidden,
        he + 12,
        get32(&base, be + 12) + (6 + e2 - dir2) as u32,
    );
    assert_fails_closed(&classify(&hidden, None), ParseError::ZipDirectoryAmbiguous);

    // ZIP64 without sentinels, zeroed 32-bit record, missing locator, zeroed record size.
    let py = ["__main__.py"];
    let base = zip(b"", &py);
    let be = base.len() - 22;
    let (sz, off) = (get32(&base, be + 12), get32(&base, be + 16));
    let c = classify(&zip64_hidden(&py, 1, sz, off, true), Some("app.pyz"));
    assert_eq!(
        (c.content_kind, c.parse_error),
        (FileKind::Script(ScriptKind::Python), None)
    );
    let c = classify(&zip64_hidden(&py, 0, 0, 0, true), Some("invoice.pdf.pyz"));
    assert_fails_closed(&c, ParseError::ZipDirectoryAmbiguous);
    assert_eq!(c.mismatch_severity, MismatchSeverity::Critical);
    assert_fails_closed(
        &classify(
            &zip64_hidden(&["META-INF/MANIFEST.MF"], 0, 0, 0, false),
            None,
        ),
        ParseError::ZipDirectoryAmbiguous,
    );

    let mut zero_sz = zip64_hidden(&py, 0, 0, 0, true);
    let at = zero_sz.len() - 94;
    put32(&mut zero_sz, at, 0);
    let c = classify(&zero_sz, Some("invoice.pdf.pyz"));
    assert_fails_closed(&c, ParseError::ZipDirectoryAmbiguous);
    assert_eq!(c.mismatch_severity, MismatchSeverity::Critical);

    // Decoy ZIP64 record in last entry's comment.
    let rec = [b"PK\x06\x06".as_slice(), &44_u64.to_le_bytes(), &[0; 44]].concat();
    let names = ["AppxManifest.xml"];
    let c = classify(
        &zip_with_last_comment(&names, &[rec.as_slice(), &[0; 20]].concat()),
        Some("invoice.pdf"),
    );
    assert_fails_closed(&c, ParseError::ZipDirectoryAmbiguous);
    assert_eq!(c.mismatch_severity, MismatchSeverity::Suspicious);
    let base_c = zip_with_last_comment(&names, &[0; 76]);
    let with_loc = [rec.as_slice(), &zip64_locator((base_c.len() - 98) as u64)].concat();
    for list in [
        &["AppxManifest.xml"][..],
        &["META-INF/MANIFEST.MF"],
        &["word/vbaProject.bin"],
    ] {
        assert_fails_closed(
            &classify(&zip_with_last_comment(list, &with_loc), None),
            ParseError::ZipDirectoryAmbiguous,
        );
    }
    let mut odd = zip64_hidden(&py, 0, 0, 0, false);
    let at = odd.len() - 94;
    put32(&mut odd, at, 99);
    assert_fails_closed(
        &classify(&odd, Some("a.pyz")),
        ParseError::ZipDirectoryAmbiguous,
    );
    let mut bad_cmt = zip(b"", &["a"]);
    let e = bad_cmt.len() - 22;
    let d = get32(&bad_cmt, e + 16) as usize;
    put16(&mut bad_cmt, d + 32, 500);
    assert_fails_closed(&classify(&bad_cmt, None), ParseError::ZipDirectoryMalformed);

    // ZIP64 consistency table.
    let appx = ["AppxManifest.xml"];
    let base = zip(b"", &appx);
    let be = base.len() - 22;
    let (sz, off) = (get32(&base, be + 12), get32(&base, be + 16));
    for (cnt, s, o) in [(0xffff, 0xffff_ffff, 0xffff_ffff), (1, sz, off)] {
        let c = classify(&zip64_hidden(&appx, cnt, s, o, true), None);
        assert_eq!((c.content_kind, c.parse_error), (FileKind::Msix, None));
    }
    let good64 = zip64_hidden(&appx, 0xffff, 0xffff_ffff, 0xffff_ffff, true);
    let (rec_at, loc_at) = (good64.len() - 98, good64.len() - 42);
    for (at, val) in [
        (loc_at + 8, 1_u64.to_le_bytes().as_slice()),
        (loc_at + 16, &2_u32.to_le_bytes()),
        (loc_at + 16, &0_u32.to_le_bytes()),
        (rec_at + 24, &2_u64.to_le_bytes()),
        (rec_at + 4, &45_u64.to_le_bytes()),
        (rec_at + 48, &1_u64.to_le_bytes()),
        (rec_at, b"XXXX"),
        (rec_at + 30, b"PK\x06\x06"),
    ] {
        let mut d = good64.clone();
        d[at..at + val.len()].copy_from_slice(val);
        assert_fails_closed(&classify(&d, None), ParseError::ZipDirectoryAmbiguous);
    }

    // Understated directory sizes (32-bit & ZIP64).
    let two = ["readme.txt", "AppxManifest.xml"];
    let base = zip(b"", &two);
    let be = base.len() - 22;
    let first = (46 + "readme.txt".len()) as u32;
    for s in [0, first] {
        let mut d = base.clone();
        put32(&mut d, be + 12, s);
        let c = classify(&d, Some("invoice.pdf"));
        assert_fails_closed(&c, ParseError::ZipDirectoryAmbiguous);
        assert_eq!(c.mismatch_severity, MismatchSeverity::Suspicious);
    }
    let mut z = zip64_hidden(&two, 0xffff, 0xffff_ffff, 0xffff_ffff, true);
    let rec_at = z.windows(4).rposition(|w| w == b"PK\x06\x06").unwrap();
    z[rec_at + 40..rec_at + 48].copy_from_slice(&u64::from(first).to_le_bytes());
    assert_fails_closed(&classify(&z, None), ParseError::ZipDirectoryAmbiguous);

    // Recorded offset vs end-relative decoy (32-bit & ZIP64) and ZIP64 record away from locator.
    let real = zip(b"", &appx);
    let re = real.len() - 22;
    let dir_at = get32(&real, re + 16) as usize;
    let real_len = re - dir_at;
    let decoy_name = "r".repeat(appx[0].len());
    let decoy = zip(b"", &[decoy_name.as_str()]);
    let de = decoy.len() - 22;
    let decoy_at = get32(&decoy, de + 16) as usize;
    assert_eq!(de - decoy_at, real_len);
    let data = [&real[..re], &[0], &decoy[decoy_at..de], &real[re..]].concat();
    let c = classify(&data, Some("invoice.pdf"));
    assert_fails_closed(&c, ParseError::ZipDirectoryAmbiguous);
    assert_eq!(c.mismatch_severity, MismatchSeverity::Suspicious);

    let mut z = [&real[..re], &[0], &decoy[decoy_at..de]].concat();
    let r_at = z.len() as u64;
    z.extend(zip64_eocd(1, real_len as u64, dir_at as u64, 0));
    z.extend(zip64_locator(r_at));
    z.extend(end_record(0xffff, 0xffff_ffff, 0xffff_ffff, b""));
    assert_fails_closed(&classify(&z, None), ParseError::ZipDirectoryAmbiguous);

    let mut z = real[..re].to_vec();
    let r_at = z.len() as u64;
    z.extend(zip64_eocd(1, real_len as u64, dir_at as u64, 0));
    let rd = zip(b"", &["readme.txt"]);
    let rde = rd.len() - 22;
    let rda = get32(&rd, rde + 16) as usize;
    let decoy_off = z.len() as u32;
    z.extend_from_slice(&rd[rda..rde]);
    z.extend(zip64_locator(r_at));
    z.extend(end_record(0xffff, (rde - rda) as u32, decoy_off, b""));
    assert_fails_closed(&classify(&z, None), ParseError::ZipDirectoryAmbiguous);

    // Directories inside EOCD comments, ambiguous EOCDs, ambiguous directories, overflowing entries.
    let (real_e, decoy_e) = (
        dir_entry(b"AppxManifest.xml", 0, 0),
        dir_entry(b"readme.txt", 0, 0),
    );
    let mut data = [lfh(), decoy_e.clone()].concat();
    let ep = data.len() as u32;
    data.extend(end_record(1, decoy_e.len() as u32, ep + 22, &real_e));
    let c = classify(&data, Some("invoice.pdf"));
    assert_fails_closed(&c, ParseError::ZipDirectoryAmbiguous);
    assert_eq!(c.mismatch_severity, MismatchSeverity::Suspicious);

    let at0 = end_record(
        1,
        0,
        (22 + lfh().len()) as u32,
        &[lfh(), real_e.clone()].concat(),
    );
    assert_fails_closed(&classify(&at0, None), ParseError::ZipDirectoryAmbiguous);

    let mut z = lfh();
    let real_at = z.len() as u64;
    z.extend_from_slice(&real_e);
    let decoy2_at = z.len() as u32;
    z.extend_from_slice(&decoy_e);
    let end2 = z.len() as u64 + 20;
    let z64_cmt = zip64_eocd(1, real_e.len() as u64, real_at, 0);
    z.extend(zip64_locator(end2 + 22));
    z.extend(end_record(
        0xffff,
        decoy_e.len() as u32,
        decoy2_at,
        &z64_cmt,
    ));
    assert_fails_closed(&classify(&z, None), ParseError::ZipDirectoryAmbiguous);

    let mut over = lfh();
    let d_at = over.len() as u32;
    over.extend_from_slice(&decoy_e);
    let r_at = over.len() as u32;
    over.extend_from_slice(&real_e[..62]);
    let n = over.len();
    put16(&mut over, n - 30, 200);
    over.extend(end_record(1, r_at - d_at, d_at, b""));
    assert_fails_closed(&classify(&over, None), ParseError::ZipDirectoryAmbiguous);

    let py_e = dir_entry(b"__main__.py", 0, 0);
    for tail in [&b"X"[..], b""] {
        let mut d = [lfh(), decoy_e.clone()].concat();
        let e1 = d.len() as u32;
        let mut e2 = end_record(1, py_e.len() as u32, e1 + 22, b"");
        if tail.is_empty() {
            put16(&mut e2, 20, 100);
        }
        let inner = [py_e.as_slice(), &e2, tail].concat();
        d.extend(end_record(1, decoy_e.len() as u32, 30, &inner));
        for name in [Some("nested.pyz"), Some("invoice.pdf"), None] {
            let c = classify(&d, name);
            assert_fails_closed(&c, ParseError::ZipDirectoryAmbiguous);
            if name == Some("invoice.pdf") {
                assert_eq!(c.mismatch_severity, MismatchSeverity::Suspicious);
            }
        }
    }
    let mut d = [lfh(), decoy_e.clone()].concat();
    let real_at = d.len() as u64 + 22;
    let inner = [
        py_e.as_slice(),
        &zip64_eocd(1, py_e.len() as u64, real_at, 0),
        &zip64_locator(real_at + py_e.len() as u64),
        &end_record(0xffff, 0xffff_ffff, 0xffff_ffff, b""),
        b"X",
    ]
    .concat();
    d.extend(end_record(1, decoy_e.len() as u32, 30, &inner));
    assert_fails_closed(
        &classify(&d, Some("AppxManifest.zip")),
        ParseError::ZipDirectoryAmbiguous,
    );

    let mut trailing = clean_zip(&[b"AppxManifest.xml"], b"");
    trailing.push(0);
    assert_fails_closed(
        &classify(&trailing, None),
        ParseError::ZipDirectoryAmbiguous,
    );
    let mut short = clean_zip(&[b"AppxManifest.xml"], b"abc");
    short.pop();
    assert_fails_closed(&classify(&short, None), ParseError::ZipDirectoryAmbiguous);
    let nested_base = clean_zip(&[b"AppxManifest.xml"], b"");
    let ne = nested_base.len() - 22;
    let mut fake = end_record(0, 0, 0, b"");
    put16(&mut fake, 20, 22);
    let mut nested = [&nested_base[..ne], &fake, &nested_base[ne..]].concat();
    let e = nested.len() - 22;
    put16(&mut nested, 62, 22);
    put32(&mut nested, e + 12, (e - 30) as u32);
    assert_fails_closed(&classify(&nested, None), ParseError::ZipDirectoryAmbiguous);

    let names2: [&[u8]; 2] = [b"readme.txt", b"AppxManifest.xml"];
    let g2 = clean_zip(&names2, b"");
    let e2 = g2.len() - 22;
    let f2 = 46 + names2[0].len();
    let mut mid = g2.clone();
    put32(&mut mid, e2 + 16, 30 + f2 as u32);
    let c = classify(&mid, Some("invoice.pdf"));
    assert_fails_closed(&c, ParseError::ZipDirectoryAmbiguous);
    assert_eq!(c.mismatch_severity, MismatchSeverity::Suspicious);
    let mut part = g2.clone();
    put32(&mut part, e2 + 12, f2 as u32);
    put32(&mut part, e2 + 16, (e2 - f2) as u32);
    assert_fails_closed(&classify(&part, None), ParseError::ZipDirectoryAmbiguous);
    assert_fails_closed(
        &classify(&[&g2[..e2], &[0; 8], &g2[e2..]].concat(), None),
        ParseError::ZipDirectoryAmbiguous,
    );
    for cnt in [1_u16, 3] {
        let mut c = g2.clone();
        put16(&mut c, e2 + 8, cnt);
        put16(&mut c, e2 + 10, cnt);
        let r = classify(&c, None);
        assert_fails_closed(&r, ParseError::ZipDirectoryAmbiguous);
        assert_eq!(r.content_kind, FileKind::Msix);
    }

    let names3: [&[u8]; 2] = [b"readme.txt", b"AppxBundleManifest"];
    let g3 = clean_zip(&names3, b"");
    let e3 = g3.len() - 22;
    let sec3 = 30 + 46 + names3[0].len();
    for (field, val) in [(28, 0x7000_u16), (30, 200), (32, 200), (32, 0xffff)] {
        let mut d = g3.clone();
        put16(&mut d, sec3 + field, val);
        assert_fails_closed(&classify(&d, None), ParseError::ZipDirectoryMalformed);
    }
    let cut = [
        &g3[..sec3 + 20],
        &end_record(2, (sec3 - 10) as u32, 30, b""),
    ]
    .concat();
    assert_fails_closed(&classify(&cut, None), ParseError::ZipDirectoryMalformed);
    let stub = [
        &g3[..e3],
        b"PK\x01",
        &end_record(2, (e3 - 27) as u32, 30, b""),
    ]
    .concat();
    assert_fails_closed(&classify(&stub, None), ParseError::ZipDirectoryMalformed);
}

#[test]
fn zip_caps_decoys_and_linear_floods() {
    // Byte cap & entry cap.
    let mut big = b"PK\x03\x04".to_vec();
    big.resize(64, 0);
    let dir_at = big.len();
    for _ in 0..70 {
        big.extend(dir_entry(b"a", 0, 65_489));
    }
    let size = big.len() - dir_at;
    assert!(size > filetype::MAX_ZIP_DIRECTORY);
    big.extend(end_record(70, size as u32, dir_at as u32, b""));
    let c = classify_counted(&big, None);
    assert_eq!(c.content_kind, FileKind::Zip);
    assert_fails_closed(&c, ParseError::ZipDirectoryTruncated);

    let over = zip64_of(filetype::MAX_ZIP_ENTRIES as u64 + 1);
    assert!(over.len() < filetype::MAX_ZIP_DIRECTORY);
    let c = classify_counted(&over, None);
    assert_eq!(c.content_kind, FileKind::Zip);
    assert_fails_closed(&c, ParseError::ZipDirectoryTruncated);
    let at = classify_counted(&zip64_of(filetype::MAX_ZIP_ENTRIES as u64), None);
    assert_eq!((at.content_kind, at.parse_error), (FileKind::Zip, None));

    // Large decoy in comment & overlapping decoy.
    let names: Vec<String> = (0..4000)
        .map(|i| format!("assets/file-{i:05}.bin"))
        .collect();
    let mut refs: Vec<&str> = names.iter().map(String::as_str).collect();
    refs.push("AppxManifest.xml");
    let rec4m = [
        b"PK\x06\x06".as_slice(),
        &44_u64.to_le_bytes(),
        &[0; 28],
        &(4_u64 << 20).to_le_bytes(),
        &[0; 28],
    ]
    .concat();
    let mut data = vec![0_u8; 5 << 20];
    data[..4].copy_from_slice(b"PK\x03\x04");
    data.extend_from_slice(&zip_with_last_comment(&refs, &rec4m));
    assert_fails_closed(&classify(&data, None), ParseError::ZipDirectoryAmbiguous);
    let r_at = data.windows(4).rposition(|w| w == b"PK\x06\x06").unwrap();
    data[r_at - (4 << 20)..r_at - (4 << 20) + 4].copy_from_slice(b"PK\x01\x02");
    assert_fails_closed(&classify(&data, None), ParseError::ZipDirectoryAmbiguous);

    let jar = ["META-INF/MANIFEST.MF"];
    let base = zip(b"", &jar);
    let sz = get32(&base, base.len() - 10);
    let c = classify(&zip64_hidden(&jar, 0xffff, sz, 0xffff_ffff, true), None);
    assert_eq!((c.content_kind, c.parse_error), (FileKind::Jar, None));
    for (s, o) in [(sz + 1, 0xffff_ffff), (sz, 0)] {
        assert_fails_closed(
            &classify(&zip64_hidden(&jar, 0xffff, s, o, true), None),
            ParseError::ZipDirectoryAmbiguous,
        );
    }

    let mut data = vec![0_u8; 4_600_000];
    data[..4].copy_from_slice(b"PK\x03\x04");
    data.extend_from_slice(&zip_with_last_comment(&["AppxManifest.xml"], &rec4m));
    let r_at = data.windows(4).rposition(|w| w == b"PK\x06\x06").unwrap();
    data[r_at - (4 << 20)..r_at - (4 << 20) + 4].copy_from_slice(b"PK\x01\x02");
    let off = (r_at - 4_500_000) as u64;
    data[off as usize..off as usize + 4].copy_from_slice(b"PK\x01\x02");
    data[r_at + 48..r_at + 56].copy_from_slice(&off.to_le_bytes());
    assert_fails_closed(&classify(&data, None), ParseError::ZipDirectoryAmbiguous);

    // Huge decoy entries & cut decoy walk.
    let mut data = b"PK\x03\x04".to_vec();
    data.resize(64, 0);
    let decoy_at = data.len() as u64;
    for _ in 0..64 {
        data.extend(dir_entry(b"d", 0, 65_489));
    }
    data.push(0);
    let real_at = data.len() as u32;
    for i in 0..4000 {
        data.extend(dir_entry(
            format!("assets/file-{i:05}.bin").as_bytes(),
            0,
            0,
        ));
    }
    data.extend(dir_entry(b"AppxManifest.xml", 0, 0));
    let (real_len, rec_at) = (data.len() as u32 - real_at, data.len() as u64);
    data.extend(zip64_eocd(64, 64 * 65_536, decoy_at, 0));
    data.extend(zip64_locator(rec_at));
    data.extend(end_record(4001, real_len, real_at, b""));
    assert_fails_closed(&classify(&data, None), ParseError::ZipDirectoryAmbiguous);

    let mut data = b"PK\x03\x04".to_vec();
    data.resize(64, 0);
    let decoy_at = data.len();
    let big_e = dir_entry(&[b'd'; 65_535], 65_535, 65_535);
    assert_eq!(big_e.len(), 196_651);
    let mut decoy = Vec::new();
    for _ in 0..21 {
        decoy.extend_from_slice(&big_e);
    }
    let last_len = (4 << 20) - decoy.len() - 48;
    let last = dir_entry(b"d", 0, (last_len - 47) as u16);
    assert_eq!(last.len(), last_len);
    decoy.extend_from_slice(&last);
    let real_at = decoy_at + decoy.len() - 22 * 48;
    data.extend_from_slice(&decoy);
    data.truncate(real_at);
    let mut real = Vec::new();
    for i in 0..23 {
        real.extend(dir_entry(format!("{i:02}").as_bytes(), 0, 0));
    }
    real.extend(dir_entry(b"AppxManifest.xml", 0, 0));
    data.extend_from_slice(&real);
    let rec_at = data.len() as u64;
    data.extend(zip64_eocd(1, 1, decoy_at as u64, 0));
    data.extend(zip64_locator(rec_at));
    data.extend(end_record(24, real.len() as u32, real_at as u32, b""));
    assert_fails_closed(&classify(&data, None), ParseError::ZipDirectoryAmbiguous);

    // Linear Unicode path & digital signature floods.
    let push_u = |sub: &mut Vec<u8>, name: &[u8]| {
        sub.extend_from_slice(&0x7075_u16.to_le_bytes());
        sub.extend_from_slice(&(5 + name.len() as u16).to_le_bytes());
        sub.extend_from_slice(&[1, 0, 0, 0, 0]);
        sub.extend_from_slice(name);
    };
    let check_flood = |sub: &[u8], shebang: Option<&[u8]>| {
        let mut data = [shebang.unwrap_or_default(), &lfh()].concat();
        if shebang.is_some() {
            data.resize(0x8800, 0);
            data[0x8000..0x8007].copy_from_slice(b"\x01CD001\x01");
        }
        let dir_at = data.len() as u32;
        let mut count = 0_u16;
        while data.len() + sub.len() + 47 < (4 << 20) - 64 {
            let mut e = dir_entry(b"d", 0, 0);
            put16(&mut e, 30, sub.len() as u16);
            e.extend_from_slice(sub);
            data.extend_from_slice(&e);
            count += 1;
        }
        let sz = data.len() as u32 - dir_at;
        data.extend(end_record(count, sz, dir_at, b""));
        let started = std::time::Instant::now();
        for name in [None, Some("a.exe"), Some("a.pyz")] {
            let c = classify(&data, name);
            if shebang.is_some() {
                assert!(
                    c.content_kind == FileKind::Script(ScriptKind::Shell) && !c.flags.python_zipapp,
                    "{name:?}"
                );
            } else {
                assert!(
                    !c.is_executable_content()
                        && c.content_kind == FileKind::Zip
                        && c.parse_error.is_none(),
                    "{name:?}"
                );
            }
        }
        assert!(started.elapsed() < std::time::Duration::from_secs(5));
    };
    let mut sub = Vec::new();
    for i in 0.. {
        let name: &[u8] = if i % 2 == 0 { b"a" } else { b"%41" };
        if sub.len() + 9 + name.len() > 65_535 {
            break;
        }
        push_u(&mut sub, name);
    }
    check_flood(&sub, None);
    for name in [
        &b"AppxMetadata/AppxBundleManifest.xm%"[..],
        b"AppxMetadata/AppxBundleManifest.x%6d",
        b"AppxMetadata/AppxBundleManifest.xm\0",
    ] {
        let mut sub = Vec::new();
        while sub.len() + 9 + name.len() <= 65_535 {
            push_u(&mut sub, name);
        }
        check_flood(&sub, None);
        check_flood(&sub, Some(b"#!/bin/sh\n"));
    }

    let mut sled = lfh();
    let dir_at = sled.len() as u32;
    sled.extend(b"PK\x05\x05\0\0".iter().copied().cycle().take(4 << 20));
    let sz = sled.len() as u32 - dir_at;
    sled.extend(end_record(0, sz, dir_at, b""));
    let started = std::time::Instant::now();
    for name in [None, Some("a.exe"), Some("a.pyz")] {
        assert_fails_closed(&classify(&sled, name), ParseError::ZipDirectoryAmbiguous);
    }
    assert!(started.elapsed() < std::time::Duration::from_secs(5));
}

// ---------------------------------------------------------------------------
// Text, scripts, encodings, polyglots, planted descriptors, shebang+ZIP

#[test]
fn scripts_markers_encodings_and_com() {
    let ps = classify(POWERSHELL.as_bytes(), None);
    assert!(
        ps.content_kind == FileKind::Script(ScriptKind::PowerShell)
            && ps.confidence == Confidence::Medium
            && ps.heuristic
            && !ps.extension_assisted
    );
    for (src, want) in [
        (BATCH, FileKind::Script(ScriptKind::Batch)),
        (VBSCRIPT, FileKind::Script(ScriptKind::VbScript)),
        (JSCRIPT, FileKind::Script(ScriptKind::JScript)),
        ("just some words, nothing more.\n", FileKind::Text),
    ] {
        assert_eq!(kind(src.as_bytes(), None), want);
    }
    let hta = classify(HTA.as_bytes(), None);
    assert_eq!(
        (hta.content_kind, hta.confidence),
        (FileKind::Hta, Confidence::High)
    );

    // Definite markers.
    for (text, want) in [
        (
            "#!/usr/bin/env python3\nprint(1)\n",
            FileKind::Script(ScriptKind::Python),
        ),
        (
            "#!/bin/bash\necho hi\n",
            FileKind::Script(ScriptKind::Shell),
        ),
        ("#!/usr/bin/perl -w\n", FileKind::Script(ScriptKind::Perl)),
        ("#!/usr/bin/env ruby\n", FileKind::Script(ScriptKind::Ruby)),
        (
            "#!/opt/tool/runner\nx\n",
            FileKind::Script(ScriptKind::Shell),
        ),
        (
            "#!python3\nprint(1)\n",
            FileKind::Script(ScriptKind::Python),
        ),
        (
            "#!/usr/bin/env -S -u PYTHONPATH python3\nprint(1)\n",
            FileKind::Script(ScriptKind::Python),
        ),
        (
            "#!/usr/bin/env -i A=1 -u B perl\n",
            FileKind::Script(ScriptKind::Perl),
        ),
        (
            "Windows Registry Editor Version 5.00\r\n\r\n[HKEY_CURRENT_USER\\X]\r\n",
            FileKind::Reg,
        ),
        ("REGEDIT4\r\n", FileKind::Reg),
        (
            "<html>\n<?php echo 1; ?>",
            FileKind::Script(ScriptKind::Php),
        ),
        (
            "<?XML version=\"1.0\"?><scriptlet><registration progid=\"x\"/></scriptlet>",
            FileKind::Script(ScriptKind::Wsc),
        ),
        (
            "<component><registration/><script language=\"JScript\"></script></component>",
            FileKind::Script(ScriptKind::Wsc),
        ),
        (
            "<job id=\"a\"><script language=\"VBScript\">x</script></job>",
            FileKind::Script(ScriptKind::Wsf),
        ),
        (
            "<xsl:stylesheet xmlns:msxsl=\"urn:x\"><msxsl:script language=\"JScript\"/></xsl:stylesheet>",
            FileKind::Script(ScriptKind::Xsl),
        ),
        (
            "<?xml version=\"1.0\"?><PCSettings><SearchableContent><ApplicationInformation><DeepLink>x</DeepLink></ApplicationInformation></SearchableContent></PCSettings>",
            FileKind::Script(ScriptKind::SettingContent),
        ),
        (
            "[Version]\r\nSignature=\"$Windows NT$\"\r\n",
            FileKind::Script(ScriptKind::Inf),
        ),
    ] {
        let c = classify(text.as_bytes(), None);
        assert!(
            c.content_kind == want && c.confidence == Confidence::High && c.is_executable_content(),
            "{text}"
        );
    }
    assert_eq!(
        kind(b"<xsl:stylesheet></xsl:stylesheet>", None),
        FileKind::Text
    );

    // Rust inner attributes are not shebangs unless named .sh.
    for src in [
        &b"#![allow(dead_code)]\nfn main() {}\n"[..],
        b"#! [forbid(unsafe_code)]\n\nmod a;\n",
    ] {
        let c = classify(src, None);
        assert!(
            c.content_kind != FileKind::Script(ScriptKind::Shell) && !c.is_executable_content(),
            "{c:?}"
        );
    }
    assert_eq!(
        kind(b"#![allow(dead_code)]\n", Some("build.sh")),
        FileKind::Script(ScriptKind::Shell)
    );

    // HTA by name & definite markers overriding HTA name.
    let page = b"<html><body><script>var a = 1;</script></body></html>";
    let c = classify(page, Some("app.hta"));
    assert!(
        c.content_kind == FileKind::Hta
            && c.extension_assisted
            && !c.mismatch
            && kind(page, None) != FileKind::Hta
    );
    assert_eq!(
        kind(b"<svg onload=\"x()\"></svg>", Some("a.hta")),
        FileKind::Hta
    );
    let c = classify(b"plain words\n", Some("app.hta"));
    assert_eq!(
        (c.content_kind, c.mismatch_severity),
        (FileKind::Text, MismatchSeverity::Benign)
    );
    let c = classify(
        b"<job id=\"a\"><script language=\"VBScript\">x</script></job>",
        Some("app.hta"),
    );
    assert!(
        c.content_kind == FileKind::Script(ScriptKind::Wsf)
            && c.confidence == Confidence::High
            && !c.extension_assisted
            && c.mismatch
    );
    assert_eq!(
        kind(
            b"<html><body><?php echo 1; ?></body></html>",
            Some("app.hta")
        ),
        FileKind::Script(ScriptKind::Php)
    );
    let c = classify(b"<html><body>hi</body></html>", Some("app.hta"));
    assert!(
        c.content_kind == FileKind::Hta
            && c.confidence == Confidence::Medium
            && c.extension_assisted
            && !c.mismatch
    );

    // Encodings & signature blocks (head + tail + encoded scripts + HTA/REG preservation).
    let c = classify(&[b"\xef\xbb\xbf".as_slice(), HTA.as_bytes()].concat(), None);
    assert_eq!(
        (c.content_kind, c.text_encoding),
        (FileKind::Hta, Some(TextEncoding::Utf8Bom))
    );
    let c = classify(&utf16le(POWERSHELL, true), None);
    assert_eq!(
        (c.content_kind, c.text_encoding),
        (
            FileKind::Script(ScriptKind::PowerShell),
            Some(TextEncoding::Utf16Le)
        )
    );
    let c = classify(&utf16le(HTA, false), None);
    assert_eq!(
        (c.content_kind, c.text_encoding),
        (FileKind::Hta, Some(TextEncoding::Utf16LeNoBom))
    );
    let mut be = vec![0xfe, 0xff];
    be.extend("REGEDIT4\r\n".encode_utf16().flat_map(u16::to_be_bytes));
    assert_eq!(kind(&be, None), FileKind::Reg);
    let mut u32le = vec![0xff, 0xfe, 0, 0];
    u32le.extend("#!/bin/sh\n".chars().flat_map(|c| (c as u32).to_le_bytes()));
    let c = classify(&u32le, None);
    assert_eq!(
        (c.content_kind, c.text_encoding),
        (
            FileKind::Script(ScriptKind::Shell),
            Some(TextEncoding::Utf32Le)
        )
    );

    let c = classify(b"Write-Host hi\r\n# SIG # Begin signature block\r\n# MIIa\r\n# SIG # End signature block\r\n", None);
    assert!(
        c.content_kind == FileKind::Script(ScriptKind::PowerShell)
            && c.confidence == Confidence::High
            && c.flags.script_signature_block
    );
    assert_eq!(
        kind(b"x = 1\r\n'' SIG '' Begin signature block\r\n", None),
        FileKind::Script(ScriptKind::VbScript)
    );
    let long = [
        "Write-Host hi\r\n".repeat(HEAD_LEN / 8).as_bytes(),
        b"# SIG # Begin signature block\r\n",
    ]
    .concat();
    let c = classify(&long, None);
    assert!(
        c.flags.script_signature_block
            && c.content_kind == FileKind::Script(ScriptKind::PowerShell)
    );
    let long16 = [
        utf16le(&"x\r\n".repeat(HEAD_LEN / 4), true),
        utf16le("// SIG // Begin signature block\r\n", false),
    ]
    .concat();
    assert_eq!(kind(&long16, None), FileKind::Script(ScriptKind::JScript));
    let enc = classify(b"#@~^XAAAAA==abcdef^#~@", Some("a.vbe"));
    assert!(enc.content_kind == FileKind::Script(ScriptKind::VbScript) && enc.flags.encoded_script);
    assert_eq!(
        kind(b"#@~^XAAAAA==abcdef^#~@", Some("a.jse")),
        FileKind::Script(ScriptKind::JScript)
    );

    let hta_sig = format!("{HTA}\n'' SIG '' Begin signature block\n");
    assert_eq!(kind(hta_sig.as_bytes(), None), FileKind::Hta);
    let c = classify(hta_sig.as_bytes(), Some("app.hta"));
    assert!(c.flags.script_signature_block && !c.mismatch);
    assert_eq!(
        kind(b"REGEDIT4\r\n# SIG # Begin signature block\r\n", None),
        FileKind::Reg
    );

    // Weak script guesses & extensions.
    let c = classify(b"echo hello\r\n", Some("run.cmd"));
    assert!(
        c.content_kind == FileKind::Script(ScriptKind::Batch)
            && c.heuristic
            && c.extension_assisted
            && !c.mismatch
            && c.confidence == Confidence::Low
    );
    let c = classify(VBSCRIPT.as_bytes(), Some("a.js"));
    assert!(c.content_kind == FileKind::Script(ScriptKind::JScript) && !c.mismatch);
    let c = classify(b"#!/usr/bin/env python3\n", Some("a.js"));
    assert_eq!(
        (c.content_kind, c.mismatch_severity),
        (
            FileKind::Script(ScriptKind::Python),
            MismatchSeverity::Benign
        )
    );
    for ext in ["bat", "cmd", "vbs", "js"] {
        assert!(
            matches!(
                kind(b"a\nb\n", Some(&format!("x.{ext}"))),
                FileKind::Script(_)
            ),
            "{ext}"
        );
    }

    // Binary noise, empty file, DOS COM programs.
    let noise = prng(4096);
    let c = classify(&noise, None);
    assert!(c.content_kind == FileKind::Unknown && !c.mismatch && !c.is_executable_content());
    assert_eq!(
        classify(&noise, Some("photo.jpg")).mismatch_severity,
        MismatchSeverity::None
    );
    let empty = classify(b"", Some("x.exe"));
    assert_eq!(
        (empty.content_kind, empty.mismatch, empty.file_size),
        (FileKind::Unknown, false, 0)
    );

    let code = prng(512);
    let c = classify(&code, Some("EDIT.COM"));
    assert!(
        c.content_kind == FileKind::Com
            && c.heuristic
            && c.extension_assisted
            && !c.mismatch
            && c.is_executable_content()
    );
    assert_eq!(kind(&code, None), FileKind::Unknown);
    let sized = |n: usize| code.iter().copied().cycle().take(n).collect::<Vec<_>>();
    let c = classify(&sized(MAX_COM_SIZE as usize + 1), Some("a.com"));
    assert_eq!((c.content_kind, c.mismatch), (FileKind::Unknown, false));
    assert_eq!(
        kind(&sized(MAX_COM_SIZE as usize), Some("a.com")),
        FileKind::Com
    );
    assert_eq!(kind(b"hello\n", Some("a.com")), FileKind::Com);
    assert_eq!(kind(b"MSCF\0\0\0\0", Some("a.com")), FileKind::Cab);
    let pe_com = classify(&PeBuilder::default().build(), Some("a.com"));
    assert_eq!(
        (pe_com.content_kind, pe_com.mismatch),
        (FileKind::Pe, false)
    );
}

#[test]
fn polyglots_binary_padding_utf16_tricks_and_planted_descriptors() {
    // Binary padding does not hide scripts or markers.
    for (text, want) in [
        ("#!/bin/sh\necho hi\n", FileKind::Script(ScriptKind::Shell)),
        (HTA, FileKind::Hta),
        ("Windows Registry Editor Version 5.00\r\n", FileKind::Reg),
        (
            "<job><script>WScript.Echo 1</script></job>",
            FileKind::Script(ScriptKind::Wsf),
        ),
    ] {
        for tail in [&b"\0"[..], b"\x01\x02\x03\x04\x05", &[0xff; 64]] {
            let c = classify(&[text.as_bytes(), tail].concat(), None);
            assert!(c.content_kind == want && c.is_executable_content());
        }
    }
    let sfx = [
        b"#!/bin/sh\ntail -c +100 \"$0\" | tar x\nexit 0\n".as_slice(),
        &prng(4096),
    ]
    .concat();
    assert_eq!(kind(&sfx, None), FileKind::Script(ScriptKind::Shell));
    let c = classify(&[BATCH.as_bytes(), b"\0\0\0"].concat(), None);
    assert!(
        c.content_kind == FileKind::Script(ScriptKind::Batch)
            && c.heuristic
            && !c.extension_assisted
    );
    let c = classify(&[BATCH.as_bytes(), b"\0"].concat(), Some("run.cmd.txt"));
    assert_eq!(
        (c.content_kind, c.mismatch_severity),
        (
            FileKind::Script(ScriptKind::Batch),
            MismatchSeverity::Suspicious
        )
    );
    let c = classify(b"echo\0\x01\x02", Some("run.cmd"));
    assert!(c.content_kind == FileKind::Script(ScriptKind::Batch) && c.extension_assisted);
    assert_eq!(
        kind(b"echo\0\x01\x02", Some("run.cmd.txt")),
        FileKind::Unknown
    );

    for (data, want) in [
        (
            &b"<!-- \0 --><html><HTA:APPLICATION/></html>"[..],
            FileKind::Hta,
        ),
        (
            b"<!-- \xa9 --><?php system($x); ?>\0",
            FileKind::Script(ScriptKind::Php),
        ),
        (
            b"\0<scriptlet><registration/></scriptlet>",
            FileKind::Script(ScriptKind::Wsc),
        ),
        (
            b"\x01\x02<job><script>x</script></job>",
            FileKind::Script(ScriptKind::Wsf),
        ),
        (
            b"\0\0#@~^AAAA==abc^#~@",
            FileKind::Script(ScriptKind::VbScript),
        ),
        (
            b"\0\0# SIG # Begin signature block\r\n",
            FileKind::Script(ScriptKind::PowerShell),
        ),
    ] {
        let c = classify(data, None);
        assert!(
            c.content_kind == want && c.is_executable_content(),
            "{data:?}"
        );
    }
    assert!(
        classify(b"\0\0#@~^AAAA==abc^#~@", None)
            .flags
            .encoded_script
    );
    assert!(
        classify(b"\0\0# SIG # Begin signature block\r\n", None)
            .flags
            .script_signature_block
    );
    let c = classify(
        b"<html><script>x()</script></html>\0",
        Some("invoice.pdf.hta"),
    );
    assert_eq!(
        (c.content_kind, c.mismatch_severity),
        (FileKind::Hta, MismatchSeverity::Critical)
    );
    assert_eq!(kind(&prng(512), Some("a.hta")), FileKind::Hta);
    assert_ne!(
        kind(b"\0#!/bin/sh\n", None),
        FileKind::Script(ScriptKind::Shell)
    );

    // Zero padding & fake UTF-16 tricks.
    let fake_u16 =
        |marker: &[u8]| [b"<!--".as_slice(), &b" \0".repeat(250), b" -->", marker].concat();
    assert_eq!(
        kind(&fake_u16(b"<html><HTA:APPLICATION/></html>\n"), None),
        FileKind::Hta
    );
    assert_eq!(
        kind(
            &fake_u16(b"<html><script>x()</script></html>\n"),
            Some("evil.hta")
        ),
        FileKind::Hta
    );
    assert_eq!(
        kind(&fake_u16(b"<?php system($x); ?>\n"), None),
        FileKind::Script(ScriptKind::Php)
    );
    assert_eq!(
        kind(&fake_u16(b"#@~^AAAA==abc^#~@\n"), Some("a.vbe")),
        FileKind::Script(ScriptKind::VbScript)
    );
    assert_eq!(
        kind(
            &[
                b"#!/bin/sh\n#".as_slice(),
                &b"A\0".repeat(250),
                b"\necho hi\n"
            ]
            .concat(),
            None
        ),
        FileKind::Script(ScriptKind::Shell)
    );
    assert_eq!(
        kind(
            &[fake_u16(b"\n"), POWERSHELL.repeat(200).into_bytes()].concat(),
            None
        ),
        FileKind::Script(ScriptKind::PowerShell)
    );
    let c = classify(&utf16le(POWERSHELL, false), None);
    assert_eq!(
        (c.text_encoding, c.content_kind),
        (
            Some(TextEncoding::Utf16LeNoBom),
            FileKind::Script(ScriptKind::PowerShell)
        )
    );

    let poly_u16 = |marker: &[u8]| {
        [
            marker,
            b"<!--",
            &utf16le("dim x : msgbox x", false),
            &b"A\0".repeat(400),
            b"-->\n",
        ]
        .concat()
    };
    let c = classify(&poly_u16(b"#!/usr/bin/env python3\n"), Some("a.js"));
    assert!(c.content_kind == FileKind::Script(ScriptKind::Python) && c.mismatch);
    assert_eq!(
        kind(&poly_u16(b"<html><HTA:APPLICATION/>"), None),
        FileKind::Hta
    );
    assert_eq!(kind(&poly_u16(b"REGEDIT4\r\n"), None), FileKind::Reg);
    assert_eq!(
        kind(&poly_u16(b"<?php x(); ?>"), Some("a.com")),
        FileKind::Script(ScriptKind::Php)
    );
    let long_sig = [
        b"Write-Host hi\n<#".as_slice(),
        &b" \0".repeat(HEAD_LEN),
        b"#>\r\n# SIG # Begin signature block\r\n",
    ]
    .concat();
    let c = classify(&long_sig, None);
    assert!(
        c.flags.script_signature_block
            && c.content_kind == FileKind::Script(ScriptKind::PowerShell)
    );

    // Weak marker in one view vs strong marker; code-page bytes in printable start.
    let c = classify(
        &[
            b"#!/usr/bin/env python3\n# #\0@\0~\0^\0".as_slice(),
            &b"A\0".repeat(300),
            b"\nprint(1)\n",
        ]
        .concat(),
        Some("a.js"),
    );
    assert!(c.content_kind == FileKind::Script(ScriptKind::Python) && c.mismatch);
    let pad_bat = [
        BATCH.as_bytes(),
        &b"\x01\0".repeat(600),
        &b"A\0".repeat(4800),
    ]
    .concat();
    assert_eq!(kind(&pad_bat, None), FileKind::Script(ScriptKind::Batch));
    let cp_bat = [b":: \x93hi\x94\r\n".as_slice(), &pad_bat].concat();
    assert_eq!(kind(&cp_bat, None), FileKind::Script(ScriptKind::Batch));

    // Planted ISO/UDF descriptors.
    let plant_fill = |body: &[u8], fill: u8| {
        let mut out = body.to_vec();
        out.resize(0x8000, fill);
        out.extend_from_slice(b"\x01CD001\x01\0");
        out.resize(0x9800, 0);
        out
    };
    let plant_rep = |body: &[u8]| {
        let mut out = body.repeat(0x9000 / body.len() + 1);
        out.truncate(0x9800);
        out[0x8000..0x8007].copy_from_slice(b"\x01CD001\x01");
        out
    };
    assert_eq!(
        kind(&plant_fill(&cp_bat, 0), Some("invoice.pdf")),
        FileKind::Script(ScriptKind::Batch)
    );
    let batch_rep = plant_rep(b"echo hi\r\nexit /b 0\r\n");
    let c = classify(&batch_rep, Some("evil.bat"));
    assert!(c.content_kind == FileKind::Script(ScriptKind::Batch) && !c.mismatch);
    assert_eq!(
        classify(&batch_rep, Some("invoice.pdf.ps1")).mismatch_severity,
        MismatchSeverity::Critical
    );
    assert_eq!(
        kind(&plant_rep(POWERSHELL.as_bytes()), None),
        FileKind::Script(ScriptKind::PowerShell)
    );
    assert_eq!(
        kind(
            &plant_rep(b"<html><script>x()</script></html>\n"),
            Some("a.hta")
        ),
        FileKind::Hta
    );

    let mut disc = iso(b"CD001");
    disc.extend_from_slice(b"# SIG # Begin signature block\r\n");
    assert_eq!(kind(&disc, None), FileKind::Iso);

    for fill in [0, b' '] {
        let poly = plant_fill(b"@echo off\r\necho pwned\r\nexit /b 0\r\n", fill);
        for name in [Some("evil.bat"), Some("invoice.pdf.bat"), None] {
            assert_eq!(kind(&poly, name), FileKind::Script(ScriptKind::Batch));
        }
        assert_eq!(
            classify(&poly, Some("invoice.pdf.bat")).mismatch_severity,
            MismatchSeverity::Critical
        );
    }
    let mut udf = POWERSHELL
        .repeat(0x8000 / POWERSHELL.len() + 1)
        .into_bytes();
    udf.truncate(0x8000);
    udf.extend_from_slice(b"\0BEA01\x01");
    udf.resize(0x9800, 0);
    assert_eq!(kind(&udf, None), FileKind::Script(ScriptKind::PowerShell));
    let mut notes = b"Just some notes.\n".repeat(0x8000 / 17 + 1);
    notes.truncate(0x8000);
    notes.extend_from_slice(b"\x01CD001\x01\0");
    notes.resize(0x9800, 0);
    assert_eq!(kind(&notes, None), FileKind::Text);
    let mut boot = iso(b"CD001");
    boot[..4].copy_from_slice(&[0xeb, 0x63, 0x90, 0x10]);
    assert_eq!(kind(&boot, Some("disc.iso")), FileKind::Iso);

    let noisy = [
        b"::".as_slice(),
        &[1; 20],
        b"\r\n@echo off\r\nsetlocal\r\nset /a x=1\r\nexit /b 0\r\n",
    ]
    .concat();
    for name in ["evil.bat", "invoice.pdf.bat"] {
        assert!(matches!(
            kind(&plant_fill(&noisy, 0), Some(name)),
            FileKind::Script(_)
        ));
        assert_eq!(
            kind(&plant_fill(b"calc\r\n", 0), Some(name)),
            FileKind::Script(ScriptKind::Batch)
        );
    }
    let c = classify(
        &plant_fill(b"::\xe9\r\npowershell -enc AAAA\r\nexit /b 0\r\n", 0),
        Some("invoice.pdf.bat"),
    );
    assert_eq!(
        (c.content_kind, c.mismatch_severity),
        (
            FileKind::Script(ScriptKind::Batch),
            MismatchSeverity::Critical
        )
    );
    let hta_pad = [
        b"<!--".as_slice(),
        &b" \0".repeat(15_000),
        &b"\x01\0".repeat(200),
        b" --><html><HTA:APPLICATION/></html>",
    ]
    .concat();
    assert_eq!(
        kind(&plant_fill(&hta_pad, 0), Some("invoice.pdf")),
        FileKind::Hta
    );

    let mut after_iso = b"<!-- ".to_vec();
    after_iso.resize(0x8000, b' ');
    after_iso.extend_from_slice(
        b"\x01CD001\x01 --><html><HTA:APPLICATION/><script>x()</script></html>\n",
    );
    let c = classify(&after_iso, Some("invoice.pdf.hta"));
    assert_eq!(
        (c.content_kind, c.mismatch_severity),
        (FileKind::Hta, MismatchSeverity::Critical)
    );
    assert_eq!(kind(&after_iso, Some("invoice.pdf")), FileKind::Hta);
    let mut pyc_iso = vec![0_u8; 0x9000];
    put16(&mut pyc_iso, 0, 3495);
    pyc_iso[2..4].copy_from_slice(b"\r\n");
    pyc_iso[0x8000..0x8007].copy_from_slice(b"\x01CD001\x01");
    assert_eq!(
        kind(&pyc_iso, Some("invoice.pdf")),
        FileKind::Script(ScriptKind::Python)
    );
    let mut long_img = b"Some readme text\n".repeat(0x8000 / 17 + 1);
    long_img.truncate(0x8000);
    long_img.extend_from_slice(b"\x01CD001\x01\0");
    long_img.resize(HEAD_LEN * 3, 0);
    let n = long_img.len();
    long_img[n - 40..n - 10].copy_from_slice(b"# SIG # Begin signature block\n");
    assert!(!classify(&long_img, None).is_executable_content());

    let mut notes_hta = b"Some notes\n".repeat(0x8000 / 11 + 1);
    notes_hta.truncate(0x8000);
    notes_hta.extend_from_slice(b"\x01CD001\x01\0<script>x()</script>");
    notes_hta.resize(0x9800, 0);
    let c = classify(&notes_hta, Some("invoice.pdf.hta"));
    assert_eq!(
        (c.content_kind, c.mismatch_severity),
        (FileKind::Hta, MismatchSeverity::Critical)
    );
    let boot2 = plant_fill(
        &[b"I\0S\0O\0 \0b\0o\0o\0t\0".as_slice(), &prng(480)].concat(),
        0,
    );
    assert_eq!(kind(&boot2, None), FileKind::Iso);

    let mut sh_iso = "Write-Host hi\n".repeat(0x9000 / 14).into_bytes();
    sh_iso.resize(0x9800, b'\n');
    sh_iso[..9].copy_from_slice(b"#!/bin/sh");
    sh_iso[0x8000..0x8007].copy_from_slice(b"\x01CD001\x01");
    assert_eq!(kind(&sh_iso, None), FileKind::Script(ScriptKind::Shell));
    assert_eq!(kind(&iso(b"CD001"), None), FileKind::Iso);

    // Any `#!` line before a ZIP stays executable and decides over extension & archive bytes.
    for line in [
        &b"#![x]\n"[..],
        b"#! \t[x]\n",
        b"#!\x0c[x]\n",
        b"#!\r[x]\n",
        b"#!\0[x]\n",
        b"#!\x85[x]\n",
    ] {
        assert!(
            classify(&zip(line, &["__main__.py"]), None)
                .flags
                .python_zipapp,
            "{line:?}"
        );
        for names in [&["__main__.py"][..], &["x"]] {
            let mut junk = zip(line, names);
            junk.push(b'X');
            for hint in [None, Some("a.pdf"), Some("disk.iso")] {
                let c = classify(&junk, hint);
                assert!(
                    c.content_kind == FileKind::Script(ScriptKind::Shell)
                        && c.confidence == Confidence::High
                        && !c.flags.python_zipapp
                        && c.is_executable_content()
                );
            }
        }
        let mut data = [line, b"PK\x03\x04"].concat();
        data.resize(0x8800, 0);
        data[0x8000..0x8007].copy_from_slice(b"\x01CD001\x01");
        data.resize(HEAD_LEN + 100_000, 0);
        let c = filetype::classify(&mut FailFrom(Cursor::new(data), HEAD_LEN as u64), None);
        assert_eq!(
            (c.content_kind, c.parse_error),
            (FileKind::Script(ScriptKind::Shell), DENIED)
        );
    }
    assert!(!classify(b"#![allow(dead_code)]\nfn main() {}\n", None).is_executable_content());

    for line in [&b"#![x]\n"[..], b"#!/bin/sh\n"] {
        let mut data = [line, b"PK\x03\x04"].concat();
        data.resize(0x8800, 0);
        data[0x8000..0x8007].copy_from_slice(b"\x01CD001\x01");
        for hint in ["app.hta", "run.ps1", "x.vbs", "x.com"] {
            assert_shebang_script(&data, hint, ScriptKind::Shell);
            assert!(classify(&data, Some(hint)).mismatch, "{line:?} {hint}");
        }
        assert!(!classify(&data, Some("tool.sh")).mismatch);
    }
    let mut kw = zip(b"#![dim x : msgbox x]\n", &["__main__.py"]);
    kw.push(b'X');
    let php = zip(b"#![x]\n", &["<?php system($x); ?>"]);
    let enc = zip(b"#![x]\n", &["#@~^AAAAAA==^#~@"]);
    let hta_z = [
        zip(b"#!/usr/bin/env python3\n", &["x"]),
        utf16le("<HTA:APPLICATION/>", false),
    ]
    .concat();
    for (data, sk) in [
        (&kw, ScriptKind::Shell),
        (&php, ScriptKind::Shell),
        (&enc, ScriptKind::Shell),
        (&hta_z, ScriptKind::Python),
    ] {
        for hint in ["x.com", "x.ps1", "x.hta", "x.bin"] {
            assert_shebang_script(data, hint, sk);
        }
        assert!(!classify(data, None).flags.encoded_script);
    }
}

// ---------------------------------------------------------------------------
// Mismatches, baseline, versions, readers, IO errors, properties, seeds

#[test]
fn mismatches_baseline_versions_and_display() {
    let pe = PeBuilder::default().build();
    for name in ["invoice.pdf", "notes.txt", "cat.jpg"] {
        let c = classify(&pe, Some(name));
        assert!(
            c.content_kind == FileKind::Pe
                && c.extension_kind == ExtensionKind::Inert
                && c.mismatch
                && c.mismatch_severity == MismatchSeverity::Suspicious,
            "{name}"
        );
    }
    let msi = classify(&cfb(installer_clsid(0x000c_1084)), Some("readme.txt"));
    assert_eq!(
        (msi.content_kind, msi.mismatch_severity),
        (FileKind::Msi, MismatchSeverity::Suspicious)
    );
    let ps = classify(POWERSHELL.as_bytes(), Some("holiday.jpg"));
    assert_eq!(
        (ps.content_kind, ps.mismatch_severity),
        (
            FileKind::Script(ScriptKind::PowerShell),
            MismatchSeverity::Suspicious
        )
    );

    for name in [
        "invoice.pdf.exe",
        "invoice\u{202E}fdp.exe",
        "a\u{202E}gpj.scr",
        "disc.udf.exe",
        "backup.tgz.exe",
        "photos.7z.exe",
        "invoice.pdf..exe",
        "invoice.pdf. .exe",
        "photos.zip.exe",
        "page.html.exe",
    ] {
        let c = classify(&pe, Some(name));
        assert_eq!(c.mismatch_severity, MismatchSeverity::Critical, "{name}");
        assert!(c.flags.name_bidi_control || c.flags.name_double_extension);
    }
    assert_eq!(
        classify(&pe, Some("tool.dll.exe")).mismatch_severity,
        MismatchSeverity::None
    );
    let bidi_inert = classify(b"hello\n", Some("a\u{202E}txt.txt"));
    assert!(bidi_inert.flags.name_bidi_control && !bidi_inert.mismatch);
    assert_eq!(
        classify(&pe, Some("setup.tmp")).mismatch_severity,
        MismatchSeverity::Benign
    );
    assert_eq!(
        classify(b"hello\n", Some("x.exe")).mismatch_severity,
        MismatchSeverity::Benign
    );
    assert!(!classify(&pe, Some("app.exe")).mismatch && !classify(&pe, None).mismatch);
    assert_eq!(
        classify(&pe, Some("C:\\dir\\APP.EXE")).extension.as_deref(),
        Some("exe")
    );
    assert_eq!(
        classify(&pe, Some(r"C:\temp\a.txt:payload.exe")).mismatch_severity,
        MismatchSeverity::Suspicious
    );
    assert_eq!(
        classify(&pe, Some(r"C:\temp\a:payload.exe")).extension_kind,
        ExtensionKind::None
    );
    let c = classify(&pe, Some(&format!("a.{}", "x".repeat(40))));
    assert_eq!(
        (c.extension_kind, c.mismatch_severity),
        (ExtensionKind::Other, MismatchSeverity::Benign)
    );
    assert_eq!(
        classify(&zip(b"", &["AppxManifest.xml"]), Some("a.zip")).mismatch_severity,
        MismatchSeverity::Suspicious
    );

    // Security baseline from content alone.
    let dll = PeBuilder {
        entry_point: 0x1000,
        ..PeBuilder::dll()
    };
    let ocx = pe_with(
        dll.clone(),
        exports_and_named_resource(&["DllRegisterServer"], "TYPELIB"),
        &[(0, 0, 40), (2, 0x400, 0x400)],
    );
    let cpl = pe_with(dll.clone(), exports(&["CPlApplet"]), &[(0, 0, 40)]);
    for (img, want) in [
        (pe.clone(), PeSubKind::Exe),
        (dll.build(), PeSubKind::Dll),
        (ocx, PeSubKind::Ocx),
        (cpl, PeSubKind::Cpl),
    ] {
        assert_eq!(pe_details(&img, None).sub_kind, want);
    }
    for (data, name, want) in [
        (
            POWERSHELL.as_bytes().to_vec(),
            None,
            FileKind::Script(ScriptKind::PowerShell),
        ),
        (cfb(installer_clsid(0x000c_1084)), None, FileKind::Msi),
        (cfb(installer_clsid(0x000c_1086)), None, FileKind::Msp),
        (cfb(installer_clsid(0x000c_1082)), None, FileKind::Mst),
        (b"ITSF\x03\0\0\0".to_vec(), None, FileKind::Chm),
        (HTA.as_bytes().to_vec(), None, FileKind::Hta),
        (
            BATCH.as_bytes().to_vec(),
            None,
            FileKind::Script(ScriptKind::Batch),
        ),
        (
            VBSCRIPT.as_bytes().to_vec(),
            None,
            FileKind::Script(ScriptKind::VbScript),
        ),
        (
            JSCRIPT.as_bytes().to_vec(),
            None,
            FileKind::Script(ScriptKind::JScript),
        ),
        (vec![0xb4, 0x4c, 0xcd, 0x21], Some("x.com"), FileKind::Com),
    ] {
        assert_eq!(kind(&data, name), want);
    }

    // Version, executable kinds, ParseError Display.
    for data in [&b""[..], b"x", b"MZ", &pe] {
        assert_eq!(classify(data, None).classifier_version, CLASSIFIER_VERSION);
    }
    for k in [
        FileKind::Pe,
        FileKind::Ne16,
        FileKind::Le,
        FileKind::Lx,
        FileKind::Mz16,
        FileKind::Com,
        FileKind::Msi,
        FileKind::Msp,
        FileKind::Mst,
        FileKind::Msm,
        FileKind::Msix,
        FileKind::Appx,
        FileKind::MsixBundle,
        FileKind::AppxBundle,
        FileKind::Jar,
        FileKind::Chm,
        FileKind::Hta,
        FileKind::Lnk,
        FileKind::Reg,
        FileKind::Script(ScriptKind::Batch),
        FileKind::Script(ScriptKind::SettingContent),
    ] {
        assert!(k.is_executable_content(), "{k:?}");
    }
    for k in [
        FileKind::OtherCfb,
        FileKind::Cab,
        FileKind::Zip,
        FileKind::Iso,
        FileKind::SevenZip,
        FileKind::Rar,
        FileKind::Gzip,
        FileKind::Text,
        FileKind::Unknown,
    ] {
        assert!(!k.is_executable_content(), "{k:?}");
    }
    assert_eq!(
        ParseError::ZipDirectoryMissing.to_string(),
        "no ZIP end of central directory record"
    );
    let e: &dyn std::error::Error = &ParseError::CfbHeader;
    assert!(!e.to_string().is_empty() && !ParseError::PeHeadersTruncated.to_string().is_empty());
}

#[test]
fn bounded_sparse_real_file_and_io_error_readers() {
    const GIB: u64 = 1 << 30;
    let mut a = Virtual {
        len: GIB,
        pos: 0,
        byte: |_| 0,
        read: 0,
    };
    assert!(
        filetype::classify(&mut a, None).content_kind == FileKind::Unknown && a.read <= READ_BOUND
    );
    let ps = POWERSHELL.as_bytes();
    let mut b = Virtual {
        len: GIB,
        pos: 0,
        byte: |o| ps[(o % ps.len() as u64) as usize],
        read: 0,
    };
    assert!(
        matches!(
            filetype::classify(&mut b, None).content_kind,
            FileKind::Script(_)
        ) && b.read <= READ_BOUND
    );
    let mut c = Virtual {
        len: GIB,
        pos: 0,
        byte: |o| if o < 4 { b"PK\x03\x04"[o as usize] } else { 0 },
        read: 0,
    };
    let r = filetype::classify(&mut c, None);
    assert_eq!(
        (r.content_kind, r.parse_error, r.file_size),
        (FileKind::Zip, Some(ParseError::ZipDirectoryMissing), GIB)
    );
    assert!(c.read <= READ_BOUND);

    // Failing reader, non-zero cursor position, real file on disk.
    struct Failing;
    impl Read for Failing {
        fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
            Err(io::ErrorKind::PermissionDenied.into())
        }
    }
    impl Seek for Failing {
        fn seek(&mut self, _: SeekFrom) -> io::Result<u64> {
            Ok(100)
        }
    }
    let r = filetype::classify(&mut Failing, Some(OsStr::new("a.exe")));
    assert_eq!(
        (r.content_kind, r.parse_error, r.mismatch),
        (FileKind::Unknown, DENIED, false)
    );

    let pe = PeBuilder::default().build();
    let mut cur = Cursor::new(pe.clone());
    cur.set_position(100);
    assert_eq!(
        filetype::classify(&mut cur, None).content_kind,
        FileKind::Pe
    );

    let dir = std::env::temp_dir().join(format!("palisade-filetype-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("report.pdf");
    std::fs::write(&path, &pe).unwrap();
    let r = filetype::classify(
        &mut std::fs::File::open(&path).unwrap(),
        Some(path.as_os_str()),
    );
    std::fs::remove_dir_all(&dir).unwrap();
    assert_eq!(
        (r.content_kind, r.mismatch_severity),
        (FileKind::Pe, MismatchSeverity::Suspicious)
    );

    // Short ZIP reader & ZIP64 read failure.
    let mut big_zip = vec![0_u8; HEAD_LEN];
    big_zip[..4].copy_from_slice(b"PK\x03\x04");
    let c = classify_ending_early(&big_zip, HEAD_LEN, 4096);
    assert!(
        c.content_kind == FileKind::Zip && c.parse_error.is_some() && c.is_executable_content()
    );

    struct FailPast(Cursor<Vec<u8>>, u64);
    impl Read for FailPast {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            let pos = self.0.position();
            if (pos < self.1 && pos + buf.len() as u64 > self.1)
                || (pos >= self.1 && pos < self.1 + 56)
            {
                return Err(io::ErrorKind::PermissionDenied.into());
            }
            self.0.read(buf)
        }
    }
    impl Seek for FailPast {
        fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
            self.0.seek(pos)
        }
    }
    let z64 = zip64_hidden(&["AppxManifest.xml"], 0, 0, 0, true);
    let rec = z64.windows(4).rposition(|w| w == b"PK\x06\x06").unwrap() as u64;
    let mut stub = vec![0_u8; HEAD_LEN];
    stub[..4].copy_from_slice(b"PK\x03\x04");
    let shift = stub.len() as u64;
    stub.extend_from_slice(&z64);
    let c = filetype::classify(&mut FailPast(Cursor::new(stub), shift + rec), None);
    assert!(matches!(c.parse_error, Some(ParseError::Io(_))) && c.is_executable_content());

    // Unreadable signature tail, readers ending early, short CFB head.
    let fail_tail = |data: &[u8]| {
        filetype::classify(
            &mut FailFrom(Cursor::new(data.to_vec()), HEAD_LEN as u64),
            None,
        )
    };
    let text_sig = [
        b"just some words\n".repeat(HEAD_LEN / 8).as_slice(),
        b"# SIG # Begin signature block\n",
    ]
    .concat();
    assert_eq!(
        (
            fail_tail(&text_sig).content_kind,
            fail_tail(&text_sig).parse_error
        ),
        (FileKind::Text, DENIED)
    );
    assert_eq!(
        (
            classify(&text_sig, None).content_kind,
            classify(&text_sig, None).parse_error
        ),
        (FileKind::Script(ScriptKind::PowerShell), None)
    );
    let shell_long = [
        b"#!/bin/sh\n".as_slice(),
        &b"echo hi\n".repeat(HEAD_LEN / 4),
    ]
    .concat();
    assert_eq!(
        (
            fail_tail(&shell_long).content_kind,
            fail_tail(&shell_long).parse_error
        ),
        (FileKind::Script(ScriptKind::Shell), DENIED)
    );
    let c = classify(&shell_long, None);
    assert!(
        !c.flags.script_signature_block
            && c.content_kind == FileKind::Script(ScriptKind::Shell)
            && c.parse_error.is_none()
    );

    let c = classify_ending_early(&pe, 0, 0);
    assert_eq!(
        (c.content_kind, c.parse_error, c.file_size),
        (FileKind::Unknown, EOF, pe.len() as u64)
    );
    let hta = b"<!-- a note -->\n<html><HTA:APPLICATION id=\"x\"/></html>\n";
    assert_eq!(classify_ending_early(hta, 16, 0).parse_error, EOF);
    let c = classify_ending_early(&pe, pe.len(), 4096);
    assert_eq!((c.content_kind, c.parse_error), (FileKind::Pe, EOF));
    let c = classify_ending_early(&text_sig, HEAD_LEN, 0);
    assert_eq!((c.content_kind, c.parse_error), (FileKind::Text, EOF));

    let shift = 0x2_0000;
    let mut moved = vec![0_u8; pe.len() + shift];
    moved[..0x40].copy_from_slice(&pe[..0x40]);
    put32(&mut moved, 0x3c, (E_LFANEW + shift) as u32);
    moved[E_LFANEW + shift..0x400 + shift].copy_from_slice(&pe[E_LFANEW..0x400]);
    let c = classify_ending_early(&moved, HEAD_LEN, 0);
    assert!(c.parse_error == EOF && c.is_executable_content());
    assert!(
        classify(&pe, None).parse_error.is_none()
            && kind(hta, None) == FileKind::Hta
            && kind(&moved, None) == FileKind::Pe
    );

    let msi = cfb(installer_clsid(0x000c_1084));
    for limit in [8, 20, 51, 600] {
        let c = classify_ending_early(&msi, limit, 0);
        assert_eq!(
            (c.content_kind, c.parse_error),
            (FileKind::OtherCfb, EOF),
            "limit {limit}"
        );
    }
    assert_eq!(
        classify(&msi[..20], None).parse_error,
        Some(ParseError::CfbHeader)
    );

    // Failed reads in planted descriptor polyglot, shebang zip probe, PE directory, and shebang+ISO probe.
    let mut poly_tail = b"just some words\n".repeat(HEAD_LEN / 8);
    poly_tail[0x8000..0x8007].copy_from_slice(b"\x01CD001\x01");
    poly_tail.extend_from_slice(b"# SIG # Begin signature block\n");
    assert_eq!(
        kind(&poly_tail, None),
        FileKind::Script(ScriptKind::PowerShell)
    );
    assert_eq!(fail_tail(&poly_tail).parse_error, DENIED);

    let app = zip(
        b"#!/bin/sh\n",
        &["__main__.py", &"a".repeat(40_000), &"b".repeat(40_000)],
    );
    assert!(app.len() > HEAD_LEN + 70_000 && classify(&app, None).flags.python_zipapp);
    let c = fail_tail(&app);
    assert_eq!(
        (c.content_kind, c.parse_error),
        (FileKind::Script(ScriptKind::Shell), DENIED)
    );

    let native = PeBuilder {
        subsystem: 1,
        ..PeBuilder::default()
    };
    let mut img = pe_with(native.clone(), imports(&["ntdll.dll"]), &[(1, 0, 40)]);
    let hdr = native.section_table_offset() + 40;
    let (raw_ptr, raw_len) = (
        get32(&img, hdr + 20) as usize,
        get32(&img, hdr + 16) as usize,
    );
    let sec = img[raw_ptr..raw_ptr + raw_len].to_vec();
    img.resize(HEAD_LEN, 0);
    img.extend_from_slice(&sec);
    put32(&mut img, hdr + 20, HEAD_LEN as u32);
    let d = pe_details(&img, None);
    assert_eq!((d.sub_kind, d.incomplete), (PeSubKind::Exe, false));
    let c = fail_tail(&img);
    assert!(c.content_kind == FileKind::Pe && c.pe.unwrap().incomplete && c.parse_error == DENIED);

    let mut sh_zip_iso = b"#!/bin/sh\nPK\x03\x04".to_vec();
    sh_zip_iso.resize(0x8800, 0);
    sh_zip_iso[0x8000..0x8007].copy_from_slice(b"\x01CD001\x01");
    sh_zip_iso.resize(HEAD_LEN + 100_000, 0);
    for name in [None, Some("tool.sh"), Some("disk.iso")] {
        let c = filetype::classify(
            &mut FailFrom(Cursor::new(sh_zip_iso.clone()), HEAD_LEN as u64),
            name.map(OsStr::new),
        );
        assert_eq!(c.parse_error, DENIED, "{name:?}");
    }
    assert_eq!(classify(&sh_zip_iso, None).parse_error, None);
}

fn seeds() -> Vec<Vec<u8>> {
    let dll = PeBuilder {
        entry_point: 0x1000,
        ..PeBuilder::dll()
    };
    vec![
        PeBuilder::default().build(),
        pe_with(
            dll,
            exports_and_named_resource(&["DllRegisterServer"], "TYPELIB"),
            &[(0, 0, 40), (2, 0x400, 0x400)],
        ),
        pe_with(
            PeBuilder {
                subsystem: 1,
                ..PeBuilder::default()
            },
            imports(&["ntoskrnl.exe"]),
            &[(1, 0, 40)],
        ),
        cfb(installer_clsid(0x000c_1084)),
        zip(b"", &["AppxManifest.xml", "AppxSignature.p7x"]),
        zip(b"#!/usr/bin/env python3\n", &["__main__.py"]),
        lnk(),
        POWERSHELL.as_bytes().to_vec(),
        utf16le(HTA, true),
        b"Windows Registry Editor Version 5.00\r\n".to_vec(),
    ]
}

fn check(data: &[u8]) {
    for name in [
        None,
        Some("a.exe"),
        Some("x.com"),
        Some("a.pdf.exe"),
        Some("s.ps1"),
    ] {
        let c = classify_counted(data, name);
        assert_eq!(
            (c.classifier_version, c.file_size),
            (CLASSIFIER_VERSION, data.len() as u64)
        );
        assert_eq!(c.mismatch, c.mismatch_severity != MismatchSeverity::None);
        assert_eq!(c.pe.is_some(), c.content_kind == FileKind::Pe);
        if c.content_kind == FileKind::Com {
            assert!(c.heuristic && data.len() as u64 <= MAX_COM_SIZE);
        }
        if c.content_kind == FileKind::Unknown {
            assert!(!c.mismatch);
        }
        if c.content_kind == FileKind::Zip && c.parse_error.is_some() {
            assert!(c.is_executable_content());
        }
    }
}

#[test]
fn every_truncation_of_every_seed() {
    for seed in seeds() {
        for len in (0..seed.len()).step_by(7).chain([seed.len()]) {
            check(&seed[..len]);
        }
    }
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 512, ..ProptestConfig::default() })]

    #[test]
    fn random_bytes(data in proptest::collection::vec(any::<u8>(), 0..2048)) {
        check(&data);
    }

    #[test]
    fn mutated_seeds(
        index in 0_usize..10,
        edits in proptest::collection::vec((any::<usize>(), any::<u8>()), 1..16),
        cut in any::<usize>(),
    ) {
        let mut data = seeds().swap_remove(index);
        for (at, value) in edits {
            let len = data.len();
            data[at % len] = value;
        }
        let keep = cut % (data.len() + 1);
        data.truncate(keep.max(data.len() / 2));
        check(&data);
    }
}

#[test]
#[ignore = "writes files; run by hand to seed the fuzz corpus"]
fn write_fuzz_seeds() {
    let dir = std::env::var_os("PALISADE_FUZZ_SEED_DIR").expect("set PALISADE_FUZZ_SEED_DIR");
    std::fs::create_dir_all(&dir).unwrap();
    for (i, seed) in seeds().iter().enumerate() {
        std::fs::write(
            std::path::Path::new(&dir).join(format!("seed-{i:02}")),
            seed,
        )
        .unwrap();
    }
}
