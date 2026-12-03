//! PE sub-classification and legacy MZ/NE/LE/LX detection via bounded directory probes.

#![forbid(unsafe_code)]

use std::io::{Read, Seek};

use super::name::NameInfo;
use super::source::Source;
use super::{
    Classification, Confidence, DotNetKind, FileKind, HybridKind, MAX_EXPORT_NAMES,
    MAX_IMPORT_DESCRIPTORS, ParseError, PeDetails, PeSubKind,
};
use crate::pe::read::{bytes, u16_at, u32_at, u64_at};
use crate::pe::{
    self, DataDirectoryKind, DllCharacteristics, Layout, Machine, PeErrorKind, PeFormat, PeInfo,
    SectionCharacteristics, Subsystem,
};

const DOS_HEADER_MIN: usize = 28;
const DOS_HEADER_PARAGRAPHS_AT: usize = 8;
const E_LFANEW_AT: usize = 0x3c;
const COFF_LEN: u64 = 20;
const SECTION_HEADER_LEN: u64 = 40;
const IMPORT_DESCRIPTOR_LEN: usize = 20;
const MODULE_NAME_LEN: usize = 256;
const EXPORT_NAME_LEN: usize = 18;
const MAX_NAMED_RESOURCE_TYPES: usize = 256;
const TYPELIB_LEN: usize = 7;
const LOAD_CONFIG_LEN: usize = 0xd0;
const HYBRID_POINTER_32: usize = 0x7c;
const HYBRID_POINTER_64: usize = 0xc8;
const IL_ONLY: u32 = 1;

pub(super) fn classify<R: Read + Seek + ?Sized>(
    src: &mut Source<'_, R>,
    name: &NameInfo,
    out: &mut Classification,
) {
    if src.head().len() < DOS_HEADER_MIN {
        super::text::classify(src, name, out);
        return;
    }
    out.content_kind = FileKind::Mz16;
    out.confidence = Confidence::High;
    let head = src.head();
    let paragraphs = u16_at(head, DOS_HEADER_PARAGRAPHS_AT);
    let e_lfanew = u32_at(head, E_LFANEW_AT);
    let signature = match e_lfanew.map(|at| src.read_at(u64::from(at), 4)) {
        Some(Ok(sig)) => sig,
        Some(Err(e)) => {
            out.parse_error = Some(e.into());
            return;
        }
        None => Vec::new(),
    };
    match (signature.as_slice(), e_lfanew) {
        ([b'P', b'E', 0, 0], Some(e_lfanew)) => classify_pe(src, e_lfanew, name, out),
        ([b'N', b'E', ..], _) => out.content_kind = FileKind::Ne16,
        ([b'L', b'E', ..], _) => out.content_kind = FileKind::Le,
        ([b'L', b'X', ..], _) => out.content_kind = FileKind::Lx,
        _ => {
            if paragraphs.map_or(0, u64::from) * 16 > src.len() {
                out.content_kind = FileKind::Unknown;
                out.confidence = Confidence::Low;
                super::text::classify(src, name, out);
            }
        }
    }
}

fn classify_pe<R: Read + Seek + ?Sized>(
    src: &mut Source<'_, R>,
    e_lfanew: u32,
    name: &NameInfo,
    out: &mut Classification,
) {
    if e_lfanew > pe::MAX_E_LFANEW {
        out.parse_error = Some(ParseError::Pe(PeErrorKind::LfanewOutOfRange(e_lfanew)));
        return;
    }
    let info = match parse_headers(src, e_lfanew) {
        Ok(info) => info,
        Err(e) => {
            out.parse_error = Some(e);
            return;
        }
    };
    let layout = Layout {
        sections: &info.sections,
        size_of_headers: info.optional.size_of_headers,
        section_alignment: info.optional.section_alignment,
        file_alignment: info.optional.file_alignment,
        file_len: usize::try_from(src.len()).unwrap_or(usize::MAX),
    };
    let mut probe = Probe {
        src,
        layout,
        incomplete: false,
        read_error: None,
    };
    let details = probe.details(&info, name, out);
    out.content_kind = FileKind::Pe;
    out.confidence = Confidence::High;
    out.pe = Some(details);
    out.parse_error = probe.read_error;
}

fn parse_headers<R: Read + Seek + ?Sized>(
    src: &mut Source<'_, R>,
    e_lfanew: u32,
) -> Result<PeInfo, ParseError> {
    let coff_at = u64::from(e_lfanew) + 4;
    let coff = src.read_at(coff_at, 20)?;
    let sections = u16_at(&coff, 2)
        .map_or(0, u64::from)
        .min(u64::try_from(pe::MAX_SECTIONS).unwrap_or(u64::MAX));
    let optional_len = u16_at(&coff, 16).map_or(0, u64::from);
    let end = coff_at + COFF_LEN + optional_len + sections * SECTION_HEADER_LEN;
    let len = usize::try_from(end).map_err(|_| ParseError::ReadBudgetExceeded)?;
    let headers = src.read_at(0, len)?;
    let info = pe::parse_headers_only(&headers, src.len()).map_err(|e| ParseError::Pe(e.kind))?;
    if headers.len() < len {
        return Err(ParseError::PeHeadersTruncated);
    }
    Ok(info)
}

struct Probe<'s, 'r, 'l, R: ?Sized> {
    src: &'s mut Source<'r, R>,
    layout: Layout<'l>,
    incomplete: bool,
    read_error: Option<ParseError>,
}

impl<R: Read + Seek + ?Sized> Probe<'_, '_, '_, R> {
    fn details(&mut self, info: &PeInfo, name: &NameInfo, out: &mut Classification) -> PeDetails {
        let machine = info.coff.machine;
        let subsystem = info.optional.subsystem;
        let is_dll = info.coff.characteristics.is_dll();
        let imports = self.imports(info);
        let (cpl_applet, dll_register_server) = self.exports(info);
        let has_type_library = self.has_type_library(info);
        let dot_net = self.dot_net(info);
        let hybrid = self.hybrid(info);

        let has_code = info.sections.iter().any(|s| {
            s.characteristics.contains(SectionCharacteristics::CNT_CODE)
                || s.characteristics
                    .contains(SectionCharacteristics::MEM_EXECUTE)
        });
        let native_kernel_signal = info
            .sections
            .iter()
            .any(|s| s.raw_name.starts_with(b"INIT\0"))
            || info.coff.characteristics.is_system();
        let driver = info
            .optional
            .dll_characteristics
            .contains(DllCharacteristics::WDM_DRIVER)
            || imports.kernel
            || (subsystem == Subsystem::Native && (!imports.ntdll || native_kernel_signal));
        let sub_kind = if subsystem.is_efi() {
            PeSubKind::Efi
        } else if driver {
            PeSubKind::Driver
        } else if is_dll && cpl_applet {
            PeSubKind::Cpl
        } else if is_dll && dll_register_server && has_type_library {
            PeSubKind::Ocx
        } else if info.optional.entry_point == 0 && !has_code {
            PeSubKind::ResourceOnly
        } else if is_dll {
            PeSubKind::Dll
        } else if name.is_ext(&["scr"]) {
            out.extension_assisted = true;
            PeSubKind::Scr
        } else {
            PeSubKind::Exe
        };
        PeDetails {
            sub_kind,
            machine,
            subsystem,
            is_dll,
            dot_net,
            hybrid,
            imports_kernel: imports.kernel,
            exports_cpl_applet: cpl_applet,
            exports_dll_register_server: dll_register_server,
            has_type_library,
            incomplete: self.incomplete,
        }
    }

    fn read_rva(&mut self, rva: u32, len: usize) -> Option<Vec<u8>> {
        let extent = (rva != 0)
            .then(|| self.layout.backed_extent(rva))
            .flatten()
            .and_then(|(offset, available)| {
                let len = usize::try_from(available).map_or(len, |a| a.min(len));
                Some((u64::try_from(offset).ok()?, len))
            });
        let got = extent.and_then(|(offset, len)| match self.src.read_at(offset, len) {
            Ok(bytes) => Some(bytes),
            Err(e) => {
                self.read_error.get_or_insert(e.into());
                None
            }
        });
        if got.is_none() {
            self.incomplete = true;
        }
        got
    }

    fn read_exact(&mut self, rva: u32, len: usize) -> Option<Vec<u8>> {
        let got = self.read_rva(rva, len).filter(|b| b.len() == len);
        if got.is_none() {
            self.incomplete = true;
        }
        got
    }

    fn read_name(&mut self, rva: u32, len: usize) -> Option<Vec<u8>> {
        let mut raw = self.read_rva(rva, len)?;
        let Some(nul) = raw.iter().position(|b| *b == 0) else {
            if raw.len() < len {
                self.incomplete = true;
            }
            return None;
        };
        raw.truncate(nul);
        Some(raw)
    }

    fn directory(info: &PeInfo, kind: DataDirectoryKind) -> Option<u32> {
        info.data_directory(kind)
            .map(|d| d.virtual_address)
            .filter(|rva| *rva != 0)
    }

    fn imports(&mut self, info: &PeInfo) -> Imports {
        let mut found = Imports::default();
        let Some(rva) = Self::directory(info, DataDirectoryKind::Import) else {
            return found;
        };
        let Some(table) = self.read_rva(rva, MAX_IMPORT_DESCRIPTORS * IMPORT_DESCRIPTOR_LEN) else {
            return found;
        };
        let mut terminated = false;
        for descriptor in table.as_chunks::<IMPORT_DESCRIPTOR_LEN>().0 {
            let name_rva = u32_at(descriptor, 12).unwrap_or(0);
            let thunks = u32_at(descriptor, 16).unwrap_or(0);
            if name_rva == 0 || thunks == 0 {
                terminated = true;
                break;
            }
            let Some(module) = self.read_name(name_rva, MODULE_NAME_LEN) else {
                self.incomplete = true;
                continue;
            };
            let module = module.to_ascii_lowercase();
            found.kernel |= is_kernel_module(&module);
            found.ntdll |= module == b"ntdll.dll";
        }
        if !terminated {
            self.incomplete = true;
        }
        found
    }

    fn exports(&mut self, info: &PeInfo) -> (bool, bool) {
        let Some(rva) = Self::directory(info, DataDirectoryKind::Export) else {
            return (false, false);
        };
        let Some(dir) = self.read_exact(rva, 40) else {
            return (false, false);
        };
        let count = u32_at(&dir, 24).map_or(0, |n| usize::try_from(n).unwrap_or(usize::MAX));
        let names_rva = u32_at(&dir, 32).unwrap_or(0);
        if count > MAX_EXPORT_NAMES {
            self.incomplete = true;
        }
        let count = count.min(MAX_EXPORT_NAMES);
        if count == 0 {
            return (false, false);
        }
        let Some(names) = self.read_exact(names_rva, count * 4) else {
            return (false, false);
        };
        let (mut cpl, mut register) = (false, false);
        for entry in names.as_chunks::<4>().0 {
            let Some(name) = self.read_name(u32_at(entry, 0).unwrap_or(0), EXPORT_NAME_LEN) else {
                continue;
            };
            cpl |= name == b"CPlApplet";
            register |= name == b"DllRegisterServer";
            if cpl && register {
                break;
            }
        }
        (cpl, register)
    }

    fn has_type_library(&mut self, info: &PeInfo) -> bool {
        let Some(root) = Self::directory(info, DataDirectoryKind::Resource) else {
            return false;
        };
        let Some(header) = self.read_exact(root, 16) else {
            return false;
        };
        let named = u16_at(&header, 12).map_or(0, usize::from);
        if named > MAX_NAMED_RESOURCE_TYPES {
            self.incomplete = true;
        }
        let named = named.min(MAX_NAMED_RESOURCE_TYPES);
        if named == 0 {
            return false;
        }
        let Some(entries) = root
            .checked_add(16)
            .and_then(|at| self.read_exact(at, named * 8))
        else {
            self.incomplete = true;
            return false;
        };
        for entry in entries.as_chunks::<8>().0 {
            let Some(field) = u32_at(entry, 0).filter(|f| f & 0x8000_0000 != 0) else {
                continue;
            };
            let Some(at) = root.checked_add(field & 0x7fff_ffff) else {
                self.incomplete = true;
                continue;
            };
            let Some(length) = self.read_exact(at, 2) else {
                continue;
            };
            if u16_at(&length, 0).map(usize::from) != Some(TYPELIB_LEN) {
                continue;
            }
            if self
                .read_exact(at, 2 + 2 * TYPELIB_LEN)
                .is_some_and(|s| is_typelib(&s))
            {
                return true;
            }
        }
        false
    }

    fn dot_net(&mut self, info: &PeInfo) -> Option<DotNetKind> {
        let rva = Self::directory(info, DataDirectoryKind::ClrRuntime)?;
        let flags = self.read_exact(rva, 0x14).and_then(|h| u32_at(&h, 0x10));
        Some(match flags {
            Some(f) if f & IL_ONLY != 0 => DotNetKind::IlOnly,
            Some(_) => DotNetKind::Mixed,
            None => DotNetKind::Unknown,
        })
    }

    fn hybrid(&mut self, info: &PeInfo) -> Option<HybridKind> {
        let machine = info.coff.machine;
        match machine {
            Machine::Arm64X => return Some(HybridKind::Arm64X),
            Machine::Arm64Ec => return Some(HybridKind::Arm64Ec),
            Machine::ChpeX86 => return Some(HybridKind::Chpe),
            _ => {}
        }
        let rva = Self::directory(info, DataDirectoryKind::LoadConfig)?;
        let config = self.read_rva(rva, LOAD_CONFIG_LEN)?;
        let Some(size) = u32_at(&config, 0) else {
            self.incomplete = true;
            return None;
        };
        let size = usize::try_from(size).unwrap_or(usize::MAX);
        let (at, width) = match info.optional.format {
            PeFormat::Pe32Plus => (HYBRID_POINTER_64, 8),
            _ => (HYBRID_POINTER_32, 4),
        };
        if size < at + width {
            return None;
        }
        let pointer = if width == 8 {
            u64_at(&config, at)
        } else {
            u32_at(&config, at).map(u64::from)
        };
        let Some(pointer) = pointer else {
            self.incomplete = true;
            return None;
        };
        if pointer == 0 {
            return None;
        }
        match machine {
            Machine::Arm64 => Some(HybridKind::Arm64X),
            Machine::Amd64 => Some(HybridKind::Arm64Ec),
            Machine::I386 => Some(HybridKind::Chpe),
            _ => None,
        }
    }
}

#[derive(Default)]
struct Imports {
    kernel: bool,
    ntdll: bool,
}

fn is_kernel_module(name: &[u8]) -> bool {
    const KERNEL: [&[u8]; 5] = [
        b"ntoskrnl.exe",
        b"ntkrnlpa.exe",
        b"ntkrnlmp.exe",
        b"ntkrpamp.exe",
        b"hal.dll",
    ];
    KERNEL.contains(&name) || (name.len() > 4 && name.ends_with(b".sys"))
}

fn is_typelib(string: &[u8]) -> bool {
    if u16_at(string, 0).map(usize::from) != Some(TYPELIB_LEN) {
        return false;
    }
    let Some(units) = bytes(string, 2, 2 * TYPELIB_LEN) else {
        return false;
    };
    units
        .as_chunks::<2>()
        .0
        .iter()
        .zip(b"TYPELIB")
        .all(|(unit, want)| {
            let u = u16_at(unit, 0);
            u == Some(u16::from(*want)) || u == Some(u16::from(want.to_ascii_lowercase()))
        })
}

#[cfg(test)]
#[allow(clippy::cast_possible_truncation)]
mod tests {
    use super::*;

    #[test]
    fn kernel_modules_and_typelib_names() {
        for (name, want) in [
            (b"very-long-name-something.sys.dll".as_slice(), false),
            (b"ntoskrnl.exe", true),
            (b"hal.dll", true),
            (b"wdf01000.sys", true),
            (b".sys", false),
            (b"kernel32.dll", false),
        ] {
            assert_eq!(is_kernel_module(name), want, "{name:?}");
        }
        let encode = |s: &str| {
            let mut out = (s.len() as u16).to_le_bytes().to_vec();
            out.extend(s.encode_utf16().flat_map(u16::to_le_bytes));
            out
        };
        for (s, want) in [
            ("TYPELIB", true),
            ("TypeLib", true),
            ("TYPELIX", false),
            ("TYPELIBS", false),
        ] {
            assert_eq!(is_typelib(&encode(s)), want, "{s}");
        }
        assert!(!is_typelib(&encode("TYPELIB")[..10]));
    }
}
