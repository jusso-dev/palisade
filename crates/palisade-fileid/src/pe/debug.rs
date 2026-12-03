//! The debug directory: CodeView (RSDS) PDB information, `REPRO` and POGO.

#![forbid(unsafe_code)]

use super::read::{bytes, to_u64, to_usize, u32_at};
use super::{DataDirectory, DataDirectoryKind, Layout, WarningKind, Warnings};

/// At most this many debug directory entries are read.
pub const MAX_DEBUG_ENTRIES: usize = 64;
/// PDB paths longer than this many bytes are cut off.
pub const MAX_PDB_PATH: usize = 4096;

const DEBUG_ENTRY_SIZE: usize = 28;
const RSDS_SIGNATURE: u32 = 0x5344_5352;
const NB10_SIGNATURE: u32 = 0x3031_424e;
const RSDS_FIXED: usize = 24;

/// The `Type` of a debug directory entry (`IMAGE_DEBUG_TYPE_*`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum DebugType {
    /// `2`: CodeView (PDB reference).
    CodeView,
    /// `12`: compiler and linker feature counts (`VC_FEATURE`).
    VcFeature,
    /// `13`: profile-guided optimisation (POGO) data.
    Pogo,
    /// `16`: reproducible build.
    Repro,
    /// `20`: extended DLL characteristics (`EX_DLLCHARACTERISTICS`).
    ExDllCharacteristics,
    /// Any other value.
    Other(u32),
}

impl DebugType {
    const fn from_raw(value: u32) -> Self {
        match value {
            2 => Self::CodeView,
            12 => Self::VcFeature,
            13 => Self::Pogo,
            16 => Self::Repro,
            20 => Self::ExDllCharacteristics,
            other => Self::Other(other),
        }
    }
}

/// One debug directory entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DebugEntry {
    /// File offset of the 28-byte entry.
    pub entry_offset: u64,
    /// The entry type.
    pub debug_type: DebugType,
    /// `TimeDateStamp`.
    pub time_date_stamp: u32,
    /// `SizeOfData`.
    pub size_of_data: u32,
    /// `AddressOfRawData` (an RVA).
    pub address_of_raw_data: u32,
    /// `PointerToRawData` (a file offset).
    pub pointer_to_raw_data: u32,
}

/// A CodeView RSDS record: which PDB the image was built with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CodeViewPdb {
    /// File offset of the record.
    pub offset: u64,
    /// The PDB GUID as stored (first three fields little-endian).
    pub guid: [u8; 16],
    /// The PDB age.
    pub age: u32,
    /// The PDB path, lossily decoded as UTF-8.
    pub path: String,
}

impl CodeViewPdb {
    /// The GUID in registry format, e.g. `"{01234567-89AB-CDEF-0123-456789ABCDEF}"`.
    #[must_use]
    pub fn guid_string(&self) -> String {
        let [a, b, c, d, e, f, g, h, i, j, k, l, m, n, o, p] = self.guid;
        format!(
            "{{{d:02X}{c:02X}{b:02X}{a:02X}-{f:02X}{e:02X}-{h:02X}{g:02X}-{i:02X}{j:02X}-{k:02X}{l:02X}{m:02X}{n:02X}{o:02X}{p:02X}}}"
        )
    }
}

/// What the debug directory says.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DebugInfo {
    /// Entries read, at most [`MAX_DEBUG_ENTRIES`].
    pub entries: Vec<DebugEntry>,
    /// The first CodeView RSDS record, if any.
    pub codeview: Option<CodeViewPdb>,
    /// A `REPRO` entry is present.
    pub has_repro: bool,
    /// A POGO entry is present.
    pub has_pogo: bool,
}

pub(super) fn parse(
    data: &[u8],
    layout: Layout<'_>,
    dir: DataDirectory,
    warnings: &mut Warnings,
) -> DebugInfo {
    let mut info = DebugInfo::default();
    let Some(start) = (dir.virtual_address != 0)
        .then(|| layout.rva_to_offset(dir.virtual_address, dir.size))
        .flatten()
    else {
        warnings.push(
            usize::try_from(dir.entry_offset).unwrap_or(usize::MAX),
            WarningKind::DirectoryNotMapped(DataDirectoryKind::Debug),
        );
        return info;
    };
    let Some(table) = to_usize(dir.size).and_then(|len| bytes(data, start, len)) else {
        warnings.push(start, WarningKind::DebugDirectoryMalformed);
        return info;
    };
    if table.len() % DEBUG_ENTRY_SIZE != 0 {
        warnings.push(start, WarningKind::DebugDirectoryMalformed);
    }
    if table.len() / DEBUG_ENTRY_SIZE > MAX_DEBUG_ENTRIES {
        warnings.push(start, WarningKind::TooManyDebugEntries);
    }
    for (i, raw) in table
        .as_chunks::<DEBUG_ENTRY_SIZE>()
        .0
        .iter()
        .take(MAX_DEBUG_ENTRIES)
        .enumerate()
    {
        let f = |at| u32_at(raw, at).unwrap_or(0);
        let entry = DebugEntry {
            entry_offset: to_u64(start.saturating_add(i.saturating_mul(DEBUG_ENTRY_SIZE))),
            debug_type: DebugType::from_raw(f(12)),
            time_date_stamp: f(4),
            size_of_data: f(16),
            address_of_raw_data: f(20),
            pointer_to_raw_data: f(24),
        };
        match entry.debug_type {
            DebugType::Repro => info.has_repro = true,
            DebugType::Pogo => info.has_pogo = true,
            DebugType::CodeView if info.codeview.is_none() => {
                match parse_rsds(data, layout, &entry) {
                    CodeView::Rsds(pdb) => info.codeview = Some(pdb),
                    CodeView::Unsupported => {}
                    CodeView::Malformed => warnings.push(
                        usize::try_from(entry.entry_offset).unwrap_or(usize::MAX),
                        WarningKind::DebugDirectoryMalformed,
                    ),
                }
            }
            _ => {}
        }
        info.entries.push(entry);
    }
    info
}

#[derive(Debug, PartialEq, Eq)]
enum CodeView {
    Rsds(CodeViewPdb),
    Unsupported,
    Malformed,
}

fn parse_rsds(data: &[u8], layout: Layout<'_>, entry: &DebugEntry) -> CodeView {
    read_codeview(data, layout, entry).unwrap_or(CodeView::Malformed)
}

fn read_codeview(data: &[u8], layout: Layout<'_>, entry: &DebugEntry) -> Option<CodeView> {
    let offset = if entry.pointer_to_raw_data != 0 {
        to_usize(entry.pointer_to_raw_data)?
    } else if entry.address_of_raw_data != 0 {
        layout.rva_to_offset(entry.address_of_raw_data, entry.size_of_data)?
    } else {
        return None;
    };
    let record = bytes(data, offset, to_usize(entry.size_of_data)?)?;
    match u32_at(record, 0)? {
        RSDS_SIGNATURE => {}
        NB10_SIGNATURE => return Some(CodeView::Unsupported),
        _ => return None,
    }
    let mut guid = [0_u8; 16];
    guid.copy_from_slice(bytes(record, 4, 16)?);
    let age = u32_at(record, 20)?;
    let path_area = record.get(RSDS_FIXED..)?;
    let scanned = path_area.get(..path_area.len().min(MAX_PDB_PATH))?;
    let path_len = match scanned.iter().position(|&b| b == 0) {
        Some(nul) => nul,
        None if scanned.len() == path_area.len() => return None,
        None => scanned.len(),
    };
    let path = String::from_utf8_lossy(scanned.get(..path_len)?).into_owned();
    Some(CodeView::Rsds(CodeViewPdb {
        offset: to_u64(offset),
        guid,
        age,
        path,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    const NO_SECTIONS: Layout<'static> = Layout {
        sections: &[],
        size_of_headers: 0,
        section_alignment: 0x1000,
        file_alignment: 0x200,
        file_len: usize::MAX,
    };

    fn record() -> Vec<u8> {
        let mut data = vec![0_u8; 8];
        data.extend_from_slice(b"RSDS");
        data.extend_from_slice(&[0xaa; 16]);
        data.extend_from_slice(&7_u32.to_le_bytes());
        data.extend_from_slice(b"C:\\build\\app.pdb\0junk");
        data
    }

    fn entry(data: &[u8]) -> DebugEntry {
        DebugEntry {
            entry_offset: 0,
            debug_type: DebugType::CodeView,
            time_date_stamp: 0,
            size_of_data: u32::try_from(data.len() - 8).unwrap(),
            address_of_raw_data: 0,
            pointer_to_raw_data: 8,
        }
    }

    fn rsds(data: &[u8], e: &DebugEntry) -> CodeViewPdb {
        match parse_rsds(data, NO_SECTIONS, e) {
            CodeView::Rsds(pdb) => pdb,
            other => panic!("expected RSDS, got {other:?}"),
        }
    }

    #[test]
    fn guid_and_debug_types() {
        let guid = [
            0x67, 0x45, 0x23, 0x01, 0xab, 0x89, 0xef, 0xcd, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab,
            0xcd, 0xef,
        ];
        let pdb = CodeViewPdb {
            offset: 0,
            guid,
            age: 1,
            path: String::new(),
        };
        assert_eq!(pdb.guid_string(), "{01234567-89AB-CDEF-0123-456789ABCDEF}");
        assert_eq!(DebugType::from_raw(12), DebugType::VcFeature);
        assert_eq!(DebugType::from_raw(20), DebugType::ExDllCharacteristics);
        assert_eq!(DebugType::from_raw(99), DebugType::Other(99));
    }

    #[test]
    fn codeview_parsing_and_bounds() {
        let data = record();
        let base = entry(&data);
        let pdb = rsds(&data, &base);
        assert_eq!(
            (pdb.age, pdb.path.as_str(), pdb.offset),
            (7, "C:\\build\\app.pdb", 8)
        );

        for bad in [
            DebugEntry {
                size_of_data: 10,
                ..base.clone()
            },
            DebugEntry {
                size_of_data: u32::MAX,
                ..base.clone()
            },
            DebugEntry {
                pointer_to_raw_data: 0,
                ..base.clone()
            },
        ] {
            assert_eq!(parse_rsds(&data, NO_SECTIONS, &bad), CodeView::Malformed);
        }
        let mut bad_sig = data.clone();
        bad_sig[8] = b'X';
        assert_eq!(
            parse_rsds(&bad_sig, NO_SECTIONS, &base),
            CodeView::Malformed
        );

        let mut nb10 = data.clone();
        nb10[8..12].copy_from_slice(b"NB10");
        assert_eq!(
            parse_rsds(&nb10, NO_SECTIONS, &entry(&nb10)),
            CodeView::Unsupported
        );

        let mut cut = data.clone();
        cut.truncate(8 + RSDS_FIXED + 5);
        assert_eq!(
            parse_rsds(&cut, NO_SECTIONS, &entry(&cut)),
            CodeView::Malformed
        );
        cut.push(0);
        assert_eq!(rsds(&cut, &entry(&cut)).path, "C:\\bu");
    }

    #[test]
    fn rsds_path_scan_is_capped() {
        let mut long = record();
        long.truncate(8 + RSDS_FIXED);
        long.extend(std::iter::repeat_n(b'a', MAX_PDB_PATH * 4));
        assert_eq!(rsds(&long, &entry(&long)).path.len(), MAX_PDB_PATH);
        long.truncate(8 + RSDS_FIXED + MAX_PDB_PATH);
        assert_eq!(
            parse_rsds(&long, NO_SECTIONS, &entry(&long)),
            CodeView::Malformed
        );
    }
}
