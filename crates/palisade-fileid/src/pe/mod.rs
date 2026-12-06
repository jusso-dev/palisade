//! Hardened PE32 / PE32+ parser (#45).

#![forbid(unsafe_code)]

mod analysis;
mod debug;
mod driver;
mod imports;
pub mod legacy;
pub mod manifest;
mod name;
pub(crate) mod read;
mod resource;
mod types;
pub mod version;

pub use analysis::{compute_checksum, shannon_entropy};
pub use debug::{CodeViewPdb, DebugEntry, DebugInfo, DebugType, MAX_DEBUG_ENTRIES, MAX_PDB_PATH};
pub use driver::{
    DYNAMIC_CODE_IMPORTS, DriverClass, DriverSignal, HVCI_PAGE_ALIGNMENT, HvciIssue,
    HvciReadinessReport, KERNEL_MODULES, analyze_hvci_readiness,
};
pub use imports::{
    Export, ExportInfo, ExportTarget, ImportInfo, ImportedFunction, ImportedModule,
    MAX_EXPORT_SLOTS, MAX_EXPORTS, MAX_IMPORT_DESCRIPTORS, MAX_IMPORT_MODULES,
    MAX_IMPORTED_FUNCTIONS, MAX_MODULE_NAME_BYTES, MAX_NAME_LEN, MAX_ORDINAL_SCAN,
    MAX_READ_EXTENTS, NotableExports,
};
pub use manifest::{
    AssemblyIdentity, Elevation, ElevationReason, ExecutionLevel, Manifest, ManifestError,
};
pub use name::NormalizedName;
pub use resource::{
    MAX_KEPT_RESOURCES, MAX_RESOURCE_DEPTH, MAX_RESOURCE_ENTRIES, MAX_RESOURCE_NAME_UNITS,
    MAX_RESOURCE_TYPES, ResourceData, ResourceId, ResourceSummary, resource_type,
};
pub use types::{
    DataDirectoryKind, DllCharacteristics, FileCharacteristics, Machine, SectionCharacteristics,
    Subsystem,
};

use read::{bytes, to_u64, to_usize, u8_at, u16_at, u32_at, u64_at};
use version::VersionInfo;

/// `e_lfanew` values above this are rejected.
pub const MAX_E_LFANEW: u32 = 1024 * 1024;
/// At most this many warnings are kept in [`PeInfo::parse_warnings`].
pub const MAX_WARNINGS: usize = 256;
/// At most this many section headers are read.
pub const MAX_SECTIONS: usize = 1024;
/// Minimum virtual size for flagging a raw-empty section as virtual-only.
pub const LARGE_VIRTUAL_SIZE: u32 = 64 * 1024;

const DOS_SIGNATURE: u16 = 0x5a4d;
const SECTOR_SIZE: u32 = 0x200;
const PE_SIGNATURE: u32 = 0x0000_4550;
const COFF_HEADER_SIZE: usize = 20;
const SECTION_HEADER_SIZE: usize = 40;
const DATA_DIRECTORY_COUNT: usize = 16;

/// A fatal parse error: the headers could not be read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeError {
    /// File offset at which the problem was found.
    pub offset: u64,
    /// What went wrong.
    pub kind: PeErrorKind,
}

/// The kind of a [`PeError`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum PeErrorKind {
    /// The input is shorter than a DOS header (64 bytes).
    TooSmall,
    /// The input does not start with `MZ`.
    NoDosSignature,
    /// `e_lfanew` is above [`MAX_E_LFANEW`] or leaves no room for the PE signature.
    LfanewOutOfRange(u32),
    /// There is no `PE\0\0` signature at `e_lfanew`.
    NoPeSignature,
    /// The COFF header is cut off by the end of the input.
    TruncatedCoffHeader,
    /// The optional header is cut off by the end of the input.
    TruncatedOptionalHeader,
    /// `SizeOfOptionalHeader` is too small for the fixed fields.
    OptionalHeaderTooSmall(u16),
    /// The optional header magic is neither PE32 (`0x10b`) nor PE32+ (`0x20b`).
    UnknownOptionalHeaderMagic(u16),
    /// [`parse_prefix`] was given fewer bytes than the headers and section table need.
    PrefixTooShort {
        /// Bytes the headers and section table need.
        needed: u64,
    },
}

crate::impl_display_error!(PeError => {
    Self { offset, kind: PeErrorKind::TooSmall } => "input is smaller than a DOS header (at offset {offset:#x})";
    Self { offset, kind: PeErrorKind::NoDosSignature } => "missing MZ signature (at offset {offset:#x})";
    Self { offset, kind: PeErrorKind::LfanewOutOfRange(v) } => "e_lfanew {v:#x} is out of range (at offset {offset:#x})";
    Self { offset, kind: PeErrorKind::NoPeSignature } => "missing PE signature (at offset {offset:#x})";
    Self { offset, kind: PeErrorKind::TruncatedCoffHeader } => "COFF header is truncated (at offset {offset:#x})";
    Self { offset, kind: PeErrorKind::TruncatedOptionalHeader } => "optional header is truncated (at offset {offset:#x})";
    Self { offset, kind: PeErrorKind::OptionalHeaderTooSmall(v) } => "SizeOfOptionalHeader {v} is too small (at offset {offset:#x})";
    Self { offset, kind: PeErrorKind::UnknownOptionalHeaderMagic(v) } => "unknown optional header magic {v:#x} (at offset {offset:#x})";
    Self { offset, kind: PeErrorKind::PrefixTooShort { needed } } => "the headers need the first {needed} bytes (at offset {offset:#x})";
});

/// A non-fatal problem; the rest of [`PeInfo`] is still valid.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParseWarning {
    /// File offset at which the problem was found.
    pub offset: u64,
    /// What went wrong.
    pub kind: WarningKind,
}

/// The kind of a [`ParseWarning`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum WarningKind {
    /// The section table is cut off; only `parsed` of `declared` sections were read.
    SectionTableTruncated {
        /// `NumberOfSections` from the COFF header.
        declared: u16,
        /// Section headers actually read.
        parsed: u16,
    },
    /// `NumberOfRvaAndSizes` is above 16; only 16 directories are read.
    TooManyDataDirectories(u32),
    /// `SizeOfOptionalHeader` has room for fewer data directories than declared.
    DataDirectoriesTruncated {
        /// `NumberOfRvaAndSizes` (capped at 16).
        declared: u32,
        /// Directories that fit.
        parsed: u32,
    },
    /// More than [`MAX_SECTIONS`] sections are declared; only the first [`MAX_SECTIONS`] were read.
    TooManySections(u16),
    /// Overlapping sections exhausted the entropy scan budget; entropy is `None` from `index` on.
    EntropyBudgetExhausted {
        /// Index of the first section without entropy.
        index: u16,
    },
    /// A section's raw data extends past the end of the input.
    SectionDataOutOfFile {
        /// Index in the section table.
        index: u16,
    },
    /// A data directory's RVA range does not map to raw file data.
    DirectoryNotMapped(DataDirectoryKind),
    /// The certificate table range lies outside the input.
    CertificateTableOutOfFile,
    /// The certificate table entry has a zero offset/size or points into headers.
    CertificateTableInvalid,
    /// The certificate table range overlaps a section's file data.
    CertificateTableOverlapsSection,
    /// The file is too large (over 4 GiB) for the PE checksum.
    ChecksumUnavailable,
    /// A resource directory or entry is out of bounds.
    ResourceOutOfBounds,
    /// A resource directory refers back to one of its own ancestors.
    ResourceLoop,
    /// A resource entry has a numeric ID with bits 16..=30 set.
    ResourceIdInvalid(u32),
    /// `RT_VERSION` resources exist, but none is the standard `VS_VERSION_INFO` ID 1 resource.
    NoStandardVersionResource,
    /// A resource directory on a loader lookup path has non-ascending ID entries.
    ResourceDirectoryNotSorted,
    /// The resource tree exceeds [`MAX_RESOURCE_DEPTH`].
    ResourceTooDeep,
    /// More than [`MAX_RESOURCE_ENTRIES`] resource entries were encountered.
    ResourceEntryLimit,
    /// A debug directory entry or its data is out of bounds or malformed.
    DebugDirectoryMalformed,
    /// More than [`MAX_DEBUG_ENTRIES`] debug directory entries were present.
    TooManyDebugEntries,
    /// The version resource could not be parsed, or parsed only in part.
    VersionInfo(version::VersionInfoIssue),
    /// An import descriptor or its data is out of bounds or malformed.
    ImportTableMalformed,
    /// The import descriptor table has no terminator within mapped data or [`MAX_IMPORT_DESCRIPTORS`].
    ImportTableTruncated,
    /// The export directory's tables are out of bounds or malformed.
    ExportTableMalformed,
    /// The standard manifest could not be parsed.
    Manifest(ManifestError),
}

/// Header fields from the COFF file header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CoffHeader {
    /// File offset of the COFF header.
    pub offset: u64,
    /// Target machine.
    pub machine: Machine,
    /// `NumberOfSections` as declared.
    pub number_of_sections: u16,
    /// `TimeDateStamp` (or build hash when [`DebugInfo::has_repro`] is set).
    pub time_date_stamp: u32,
    /// `PointerToSymbolTable`.
    pub pointer_to_symbol_table: u32,
    /// `NumberOfSymbols`.
    pub number_of_symbols: u32,
    /// `SizeOfOptionalHeader`.
    pub size_of_optional_header: u16,
    /// `Characteristics`.
    pub characteristics: FileCharacteristics,
}

/// The optional header format.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum PeFormat {
    /// PE32, magic `0x10b` (32-bit images).
    Pe32,
    /// PE32+, magic `0x20b` (64-bit images).
    Pe32Plus,
}

/// Fields from the optional header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OptionalHeader {
    /// File offset of the optional header.
    pub offset: u64,
    /// PE32 or PE32+.
    pub format: PeFormat,
    /// Linker version, `(major, minor)`.
    pub linker_version: (u8, u8),
    /// `SizeOfCode`.
    pub size_of_code: u32,
    /// `SizeOfInitializedData`.
    pub size_of_initialized_data: u32,
    /// `SizeOfUninitializedData`.
    pub size_of_uninitialized_data: u32,
    /// `AddressOfEntryPoint` (an RVA; zero for many DLLs).
    pub entry_point: u32,
    /// `BaseOfCode`.
    pub base_of_code: u32,
    /// `ImageBase`, widened to 64 bits for PE32.
    pub image_base: u64,
    /// `SectionAlignment`.
    pub section_alignment: u32,
    /// `FileAlignment`.
    pub file_alignment: u32,
    /// Operating system version, `(major, minor)`.
    pub os_version: (u16, u16),
    /// Image version, `(major, minor)`.
    pub image_version: (u16, u16),
    /// Subsystem version, `(major, minor)`.
    pub subsystem_version: (u16, u16),
    /// `Win32VersionValue` (reserved, should be zero).
    pub win32_version_value: u32,
    /// `SizeOfImage`.
    pub size_of_image: u32,
    /// `SizeOfHeaders`.
    pub size_of_headers: u32,
    /// The stored `CheckSum`.
    pub checksum: u32,
    /// File offset of the `CheckSum` field.
    pub checksum_offset: u64,
    /// `Subsystem`.
    pub subsystem: Subsystem,
    /// `DllCharacteristics`.
    pub dll_characteristics: DllCharacteristics,
    /// `SizeOfStackReserve`.
    pub size_of_stack_reserve: u64,
    /// `SizeOfStackCommit`.
    pub size_of_stack_commit: u64,
    /// `SizeOfHeapReserve`.
    pub size_of_heap_reserve: u64,
    /// `SizeOfHeapCommit`.
    pub size_of_heap_commit: u64,
    /// `LoaderFlags`.
    pub loader_flags: u32,
    /// `NumberOfRvaAndSizes` as declared (may exceed 16).
    pub number_of_rva_and_sizes: u32,
}

/// One optional header data directory entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DataDirectory {
    /// Which directory this is.
    pub kind: DataDirectoryKind,
    /// `VirtualAddress` (an RVA, or a file offset for [`DataDirectoryKind::Security`]).
    pub virtual_address: u32,
    /// `Size` in bytes.
    pub size: u32,
    /// File offset of this 8-byte entry in the optional header.
    pub entry_offset: u64,
}

impl DataDirectory {
    /// Whether the entry is non-zero.
    #[must_use]
    pub const fn is_present(&self) -> bool {
        self.virtual_address != 0 || self.size != 0
    }
}

/// A range of bytes in the input file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileRange {
    /// Start offset.
    pub offset: u64,
    /// Length in bytes.
    pub size: u64,
}

/// One section header, plus analysis of its raw data.
#[derive(Debug, Clone, PartialEq)]
pub struct Section {
    /// File offset of the 40-byte section header.
    pub header_offset: u64,
    /// The name up to the first NUL, lossily decoded as UTF-8.
    pub name: String,
    /// The 8 raw name bytes.
    pub raw_name: [u8; 8],
    /// `VirtualSize`.
    pub virtual_size: u32,
    /// `VirtualAddress` (an RVA).
    pub virtual_address: u32,
    /// `SizeOfRawData`.
    pub size_of_raw_data: u32,
    /// `PointerToRawData` (a file offset).
    pub pointer_to_raw_data: u32,
    /// `Characteristics`.
    pub characteristics: SectionCharacteristics,
    /// Shannon entropy of the section's raw data (`0.0..=8.0`), if computed.
    pub entropy: Option<f64>,
}

impl Section {
    /// Both `MEM_WRITE` and `MEM_EXECUTE` are set.
    #[must_use]
    pub const fn is_writable_and_executable(&self) -> bool {
        self.characteristics
            .contains(SectionCharacteristics::MEM_WRITE | SectionCharacteristics::MEM_EXECUTE)
    }

    /// No raw file data, with virtual size at least [`LARGE_VIRTUAL_SIZE`].
    #[must_use]
    pub const fn is_virtual_only(&self) -> bool {
        (self.size_of_raw_data == 0 || self.pointer_to_raw_data == 0)
            && self.virtual_size >= LARGE_VIRTUAL_SIZE
    }

    /// File `(offset, size)` for this section's raw data, or `None` if zero-filled.
    #[must_use]
    pub const fn file_data(&self, file_alignment: u32) -> Option<(u32, u32)> {
        if self.pointer_to_raw_data == 0 || self.size_of_raw_data == 0 {
            return None;
        }
        let start = if file_alignment >= SECTOR_SIZE {
            self.pointer_to_raw_data & !(SECTOR_SIZE - 1)
        } else {
            self.pointer_to_raw_data
        };
        Some((start, self.size_of_raw_data))
    }
}

/// The stored and computed PE checksums.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Checksum {
    /// The stored `CheckSum` field (zero means unset).
    pub stored: u32,
    /// The computed PE checksum, if computed and the file fits in 4 GiB.
    pub computed: Option<u32>,
}

impl Checksum {
    /// The stored checksum equals the computed one.
    #[must_use]
    pub fn is_valid(&self) -> bool {
        self.computed == Some(self.stored)
    }
}

/// Everything [`parse`] extracts from one image.
#[derive(Debug, Clone, PartialEq)]
pub struct PeInfo {
    /// Length of the parsed input, in bytes.
    pub file_size: u64,
    /// `e_lfanew`: the file offset of the PE signature.
    pub e_lfanew: u32,
    /// The COFF file header.
    pub coff: CoffHeader,
    /// The optional header.
    pub optional: OptionalHeader,
    /// Data directories present in the optional header (up to 16, in index order).
    pub data_directories: Vec<DataDirectory>,
    /// The section headers that were read.
    pub sections: Vec<Section>,
    /// Stored and computed checksums.
    pub checksum: Checksum,
    /// Validated certificate table (security directory) file range, if present.
    pub certificate_table: Option<FileRange>,
    /// Reason a non-zero security directory entry was rejected, if any.
    pub certificate_table_issue: Option<WarningKind>,
    /// Bytes after the headers, last section raw data, and certificate table, if any.
    pub overlay: Option<FileRange>,
    /// The debug directory.
    pub debug: DebugInfo,
    /// Summary of the resource tree, if present.
    pub resources: Option<ResourceSummary>,
    /// Parsed `RT_VERSION` resource, if present.
    pub version_info: Option<VersionInfo>,
    /// The import table, if present.
    pub imports: Option<ImportInfo>,
    /// The export table, if present.
    pub exports: Option<ExportInfo>,
    /// Parsed application manifest from the lowest present standard `RT_MANIFEST` ID (1..=3).
    pub manifest: Option<Manifest>,
    /// The `RT_MANIFEST` ID (1..=3) associated with [`Self::manifest`].
    pub manifest_id: Option<u16>,
    /// Kernel driver signals and verdict.
    pub driver: DriverClass,
    /// Non-fatal problems, at most [`MAX_WARNINGS`].
    pub parse_warnings: Vec<ParseWarning>,
    /// More than [`MAX_WARNINGS`] warnings occurred; the rest were dropped.
    pub parse_warnings_truncated: bool,
}

impl PeInfo {
    /// The data directory of `kind`, if present and non-zero.
    #[must_use]
    pub fn data_directory(&self, kind: DataDirectoryKind) -> Option<DataDirectory> {
        self.data_directories
            .get(kind.index())
            .copied()
            .filter(DataDirectory::is_present)
    }

    /// Whether the COFF timestamp is a reproducible-build hash (`REPRO` debug entry present).
    #[must_use]
    pub const fn timestamp_is_reproducible(&self) -> bool {
        self.debug.has_repro
    }

    /// Whether the image is a kernel-mode driver.
    #[must_use]
    pub const fn is_kernel_driver(&self) -> bool {
        self.driver.is_kernel_driver
    }

    /// Evaluates static HVCI (memory integrity) compatibility for this PE image (#105).
    #[must_use]
    pub fn hvci_readiness(&self) -> HvciReadinessReport {
        driver::analyze_hvci_readiness(self)
    }

    /// Evaluates the #45 elevation heuristic from the process manifest (ID 1) and heuristics.
    #[must_use]
    pub fn requires_elevation(&self, file_name: Option<&str>) -> Elevation {
        use version::VersionField as F;
        let mut fields = Vec::new();
        if let Some(v) = &self.version_info {
            for field in [
                F::FileDescription,
                F::ProductName,
                F::InternalName,
                F::OriginalFileName,
            ] {
                if let Some(value) = v.get(field) {
                    fields.push((field.event_name(), value));
                }
            }
        }
        let process_manifest = self
            .manifest
            .as_ref()
            .filter(|_| self.manifest_id == Some(1));
        if self.manifest_id == Some(1) && process_manifest.is_none() {
            return Elevation {
                requires_elevation: true,
                reason: ElevationReason::ManifestUnreadable,
            };
        }
        manifest::requires_elevation(process_manifest, file_name, &fields)
    }

    /// The section whose mapped virtual range contains `rva`.
    #[must_use]
    pub fn section_for_rva(&self, rva: u32) -> Option<&Section> {
        self.layout().section_for(rva)
    }

    /// Maps the file-backed RVA range `rva..rva + len` to a file offset.
    #[must_use]
    pub fn rva_to_offset(&self, rva: u32, len: u32) -> Option<u64> {
        self.layout().rva_to_offset(rva, len).map(to_u64)
    }

    fn layout(&self) -> Layout<'_> {
        Layout {
            sections: &self.sections,
            size_of_headers: self.optional.size_of_headers,
            section_alignment: self.optional.section_alignment,
            file_alignment: self.optional.file_alignment,
            file_len: usize::try_from(self.file_size).unwrap_or(usize::MAX),
        }
    }
}

#[derive(Default)]
pub(crate) struct Warnings {
    list: Vec<ParseWarning>,
    truncated: bool,
}

impl Warnings {
    pub(crate) fn push(&mut self, offset: usize, kind: WarningKind) {
        if self.list.len() < MAX_WARNINGS {
            self.list.push(ParseWarning {
                offset: to_u64(offset),
                kind,
            });
        } else {
            self.truncated = true;
        }
    }
}

fn fatal(offset: usize, kind: PeErrorKind) -> PeError {
    PeError {
        offset: to_u64(offset),
        kind,
    }
}

#[derive(Clone, Copy)]
pub(crate) struct Layout<'a> {
    pub(crate) sections: &'a [Section],
    pub(crate) size_of_headers: u32,
    pub(crate) section_alignment: u32,
    pub(crate) file_alignment: u32,
    pub(crate) file_len: usize,
}

impl<'a> Layout<'a> {
    fn section_for(&self, rva: u32) -> Option<&'a Section> {
        self.sections.iter().find(|s| {
            fits_rva_space(s, self.section_alignment)
                && rva
                    .checked_sub(s.virtual_address)
                    .is_some_and(|d| d < mapped_span(s, self.section_alignment))
        })
    }

    pub(crate) fn backed_extent(&self, rva: u32) -> Option<(usize, u32)> {
        match self.extent(rva) {
            Extent::Backed(o, n) => Some((o, n)),
            _ => None,
        }
    }

    pub(crate) fn extent(&self, rva: u32) -> Extent {
        if let Some(s) = self.section_for(rva) {
            let Some(delta) = rva.checked_sub(s.virtual_address) else {
                return Extent::Unmapped;
            };
            let span = mapped_span(s, self.section_alignment);
            let Some((start, raw_size)) = s.file_data(self.file_alignment) else {
                return Extent::Zero(span.saturating_sub(delta));
            };
            let backed = raw_size.min(span);
            if delta >= backed {
                return Extent::Zero(span.saturating_sub(delta));
            }
            return start
                .checked_add(delta)
                .and_then(to_usize)
                .and_then(|o| clamp_to_file(o, backed - delta, self.file_len))
                .map_or(Extent::Unmapped, |(o, n)| Extent::Backed(o, n));
        }
        let limit = self
            .sections
            .iter()
            .map(|s| s.virtual_address)
            .min()
            .map_or(self.size_of_headers, |first| {
                first.min(self.size_of_headers)
            });
        if rva < limit {
            to_usize(rva)
                .and_then(|o| clamp_to_file(o, limit - rva, self.file_len))
                .map_or(Extent::Unmapped, |(o, n)| Extent::Backed(o, n))
        } else {
            Extent::Unmapped
        }
    }

    pub(crate) fn rva_to_offset(&self, rva: u32, len: u32) -> Option<usize> {
        let (offset, available) = self.backed_extent(rva)?;
        (len <= available).then_some(offset)
    }
}

#[derive(Clone, Copy)]
pub(crate) enum Extent {
    Backed(usize, u32),
    Zero(u32),
    Unmapped,
}

fn clamp_to_file(offset: usize, available: u32, file_len: usize) -> Option<(usize, u32)> {
    let in_file = file_len.checked_sub(offset).filter(|&n| n > 0)?;
    Some((
        offset,
        available.min(u32::try_from(in_file).unwrap_or(u32::MAX)),
    ))
}

fn fits_rva_space(s: &Section, section_alignment: u32) -> bool {
    u64::from(s.virtual_address) + mapped_span_u64(s, section_alignment) <= 1_u64 << 32
}

fn mapped_span_u64(s: &Section, section_alignment: u32) -> u64 {
    let size = u64::from(if s.virtual_size == 0 {
        s.size_of_raw_data
    } else {
        s.virtual_size
    });
    if section_alignment.is_power_of_two() {
        size.next_multiple_of(u64::from(section_alignment))
    } else {
        size
    }
}

fn mapped_span(s: &Section, section_alignment: u32) -> u32 {
    u32::try_from(mapped_span_u64(s, section_alignment)).unwrap_or(u32::MAX)
}

/// Which whole-file analyses [`parse_with`] runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ParseOptions {
    /// Compute the PE checksum ([`Checksum::computed`]).
    pub compute_checksum: bool,
    /// Compute each section's Shannon entropy ([`Section::entropy`]).
    pub section_entropy: bool,
}

impl Default for ParseOptions {
    fn default() -> Self {
        Self {
            compute_checksum: true,
            section_entropy: true,
        }
    }
}

impl ParseOptions {
    /// Both whole-file analyses off: only structures are parsed.
    #[must_use]
    pub const fn metadata_only() -> Self {
        Self {
            compute_checksum: false,
            section_entropy: false,
        }
    }
}

/// Parses a PE32 or PE32+ image held in memory, with every analysis enabled.
pub fn parse(data: &[u8]) -> Result<PeInfo, PeError> {
    parse_with(data, &ParseOptions::default())
}

/// Like [`parse`], with a choice of whole-file analyses.
pub fn parse_with(data: &[u8], options: &ParseOptions) -> Result<PeInfo, PeError> {
    parse_impl(data, to_u64(data.len()), options, true)
}

/// Parses PE headers from `prefix` of a file of length `file_len` (metadata-only if whole).
pub fn parse_prefix(prefix: &[u8], file_len: u64) -> Result<PeInfo, PeError> {
    prefix_impl(prefix, file_len, true)
}

pub(crate) fn parse_headers_only(prefix: &[u8], file_len: u64) -> Result<PeInfo, PeError> {
    prefix_impl(prefix, file_len, false)
}

fn prefix_impl(prefix: &[u8], file_len: u64, directories: bool) -> Result<PeInfo, PeError> {
    let prefix = prefix
        .get(
            ..usize::try_from(file_len)
                .unwrap_or(usize::MAX)
                .min(prefix.len()),
        )
        .unwrap_or(prefix);
    let file_len = file_len.max(to_u64(prefix.len()));
    let whole = to_u64(prefix.len()) == file_len;
    let info = parse_impl(
        prefix,
        file_len,
        &ParseOptions::metadata_only(),
        whole && directories,
    )?;
    if !whole {
        let sections = usize::from(info.coff.number_of_sections).min(MAX_SECTIONS);
        let needed = info
            .optional
            .offset
            .saturating_add(u64::from(info.coff.size_of_optional_header))
            .saturating_add(to_u64(sections.saturating_mul(SECTION_HEADER_SIZE)))
            .min(file_len);
        if needed > to_u64(prefix.len()) {
            return Err(fatal(prefix.len(), PeErrorKind::PrefixTooShort { needed }));
        }
    }
    Ok(info)
}

fn parse_impl(
    data: &[u8],
    file_len: u64,
    options: &ParseOptions,
    directories: bool,
) -> Result<PeInfo, PeError> {
    let mut warnings = Warnings::default();
    if data.len() < 64 {
        return Err(fatal(0, PeErrorKind::TooSmall));
    }
    if u16_at(data, 0) != Some(DOS_SIGNATURE) {
        return Err(fatal(0, PeErrorKind::NoDosSignature));
    }
    let e_lfanew = u32_at(data, 0x3c).ok_or_else(|| fatal(0x3c, PeErrorKind::TooSmall))?;
    let pe_offset = to_usize(e_lfanew)
        .filter(|_| e_lfanew <= MAX_E_LFANEW)
        .filter(|off| off.checked_add(4).is_some_and(|end| end <= data.len()))
        .ok_or_else(|| fatal(0x3c, PeErrorKind::LfanewOutOfRange(e_lfanew)))?;
    if u32_at(data, pe_offset) != Some(PE_SIGNATURE) {
        return Err(fatal(pe_offset, PeErrorKind::NoPeSignature));
    }

    let coff_offset = pe_offset + 4;
    let coff = parse_coff(data, coff_offset)?;
    let opt_offset = coff_offset + COFF_HEADER_SIZE;
    let (optional, dd_offset) = parse_optional(data, opt_offset, coff.size_of_optional_header)?;
    let section_table = opt_offset.saturating_add(usize::from(coff.size_of_optional_header));
    let data_directories = parse_data_directories(
        data,
        dd_offset,
        section_table,
        optional.number_of_rva_and_sizes,
        &mut warnings,
    );
    let mut sections = parse_sections(data, section_table, coff.number_of_sections, &mut warnings);

    let mut entropy_budget = options.section_entropy.then_some(data.len());
    for (index, section) in sections.iter_mut().enumerate() {
        let index = u16::try_from(index).unwrap_or(u16::MAX);
        let Some(raw) = section_raw_data(
            data,
            file_len,
            section,
            optional.file_alignment,
            index,
            &mut warnings,
        ) else {
            continue;
        };
        let Some(budget) = entropy_budget else {
            continue;
        };
        if let Some(left) = budget.checked_sub(raw.len()) {
            entropy_budget = Some(left);
            section.entropy = Some(analysis::shannon_entropy(raw));
        } else {
            warnings.push(
                to_usize(section.pointer_to_raw_data).unwrap_or(usize::MAX),
                WarningKind::EntropyBudgetExhausted { index },
            );
            entropy_budget = None;
        }
    }

    let computed = if options.compute_checksum {
        let c = analysis::compute_checksum(
            data,
            usize::try_from(optional.checksum_offset).unwrap_or(usize::MAX),
        );
        if c.is_none() {
            warnings.push(0, WarningKind::ChecksumUnavailable);
        }
        c
    } else {
        None
    };
    let checksum = Checksum {
        stored: optional.checksum,
        computed,
    };

    let headers_end = section_table
        .saturating_add(sections.len().saturating_mul(SECTION_HEADER_SIZE))
        .max(to_usize(optional.size_of_headers).unwrap_or(0));
    let mut certificate_table_issue = None;
    let certificate_table = data_directories
        .get(DataDirectoryKind::Security.index())
        .filter(|d| d.is_present())
        .and_then(|d| {
            let entry = usize::try_from(d.entry_offset).unwrap_or(usize::MAX);
            let range = FileRange {
                offset: u64::from(d.virtual_address),
                size: u64::from(d.size),
            };
            let end = range.offset.saturating_add(range.size);
            let rejection = if d.size == 0
                || d.virtual_address == 0
                || to_usize(d.virtual_address).unwrap_or(usize::MAX) < headers_end
            {
                Some(WarningKind::CertificateTableInvalid)
            } else if end > file_len {
                Some(WarningKind::CertificateTableOutOfFile)
            } else if sections
                .iter()
                .filter_map(|s| in_file_data(s, optional.file_alignment, file_len))
                .any(|(s_start, s_end)| range.offset < s_end && s_start < end)
            {
                Some(WarningKind::CertificateTableOverlapsSection)
            } else {
                None
            };
            match rejection {
                Some(kind) => {
                    warnings.push(entry, kind.clone());
                    certificate_table_issue = Some(kind);
                    None
                }
                None => Some(range),
            }
        });

    let overlay = find_overlay(
        file_len,
        headers_end,
        optional.file_alignment,
        &sections,
        certificate_table,
    );
    let layout = Layout {
        sections: &sections,
        size_of_headers: optional.size_of_headers,
        section_alignment: optional.section_alignment,
        file_alignment: optional.file_alignment,
        file_len: data.len(),
    };
    let dir = |kind: DataDirectoryKind| {
        data_directories
            .get(kind.index())
            .copied()
            .filter(|d| directories && d.is_present())
    };
    let debug = dir(DataDirectoryKind::Debug)
        .map(|d| debug::parse(data, layout, d, &mut warnings))
        .unwrap_or_default();
    let (mut resources, mut version_info, mut manifest, mut manifest_id) = (None, None, None, None);
    if let Some(d) = dir(DataDirectoryKind::Resource)
        && let Some(summary) = resource::walk(data, layout, d, &mut warnings)
    {
        version_info = version_from_resources(data, &summary, &mut warnings);
        (manifest, manifest_id) = manifest_from_resources(data, &summary, &mut warnings);
        resources = Some(summary);
    }
    let imports = dir(DataDirectoryKind::Import)
        .and_then(|d| imports::parse_imports(data, layout, d, optional.format, &mut warnings));
    let exports = dir(DataDirectoryKind::Export)
        .and_then(|d| imports::parse_exports(data, layout, d, &mut warnings));
    let driver = if directories {
        driver::classify(
            optional.subsystem,
            coff.characteristics,
            &sections,
            imports.as_ref(),
        )
    } else {
        DriverClass::default()
    };

    Ok(PeInfo {
        file_size: file_len,
        e_lfanew,
        coff,
        optional,
        data_directories,
        sections,
        checksum,
        certificate_table,
        certificate_table_issue,
        overlay,
        debug,
        resources,
        version_info,
        imports,
        exports,
        manifest,
        manifest_id,
        driver,
        parse_warnings: warnings.list,
        parse_warnings_truncated: warnings.truncated,
    })
}

fn parse_coff(data: &[u8], offset: usize) -> Result<CoffHeader, PeError> {
    let h = bytes(data, offset, COFF_HEADER_SIZE)
        .ok_or_else(|| fatal(offset, PeErrorKind::TruncatedCoffHeader))?;
    let (f16, f32) = (
        |at| u16_at(h, at).unwrap_or(0),
        |at| u32_at(h, at).unwrap_or(0),
    );
    Ok(CoffHeader {
        offset: to_u64(offset),
        machine: Machine::from_raw(f16(0)),
        number_of_sections: f16(2),
        time_date_stamp: f32(4),
        pointer_to_symbol_table: f32(8),
        number_of_symbols: f32(12),
        size_of_optional_header: f16(16),
        characteristics: FileCharacteristics(f16(18)),
    })
}

fn parse_optional(
    data: &[u8],
    offset: usize,
    declared_size: u16,
) -> Result<(OptionalHeader, usize), PeError> {
    let magic =
        u16_at(data, offset).ok_or_else(|| fatal(offset, PeErrorKind::TruncatedOptionalHeader))?;
    let (format, fixed_len) = match magic {
        0x10b => (PeFormat::Pe32, 96_usize),
        0x20b => (PeFormat::Pe32Plus, 112_usize),
        other => {
            return Err(fatal(
                offset,
                PeErrorKind::UnknownOptionalHeaderMagic(other),
            ));
        }
    };
    if usize::from(declared_size) < fixed_len {
        return Err(fatal(
            offset,
            PeErrorKind::OptionalHeaderTooSmall(declared_size),
        ));
    }
    let h = bytes(data, offset, fixed_len)
        .ok_or_else(|| fatal(offset, PeErrorKind::TruncatedOptionalHeader))?;
    let (f8, f16, f32, f64) = (
        |at| u8_at(h, at).unwrap_or(0),
        |at| u16_at(h, at).unwrap_or(0),
        |at| u32_at(h, at).unwrap_or(0),
        |at| u64_at(h, at).unwrap_or(0),
    );
    let pe32 = format == PeFormat::Pe32;
    let wide = |at32, at64| {
        if pe32 {
            u64::from(f32(at32))
        } else {
            f64(at64)
        }
    };
    let header = OptionalHeader {
        offset: to_u64(offset),
        format,
        linker_version: (f8(2), f8(3)),
        size_of_code: f32(4),
        size_of_initialized_data: f32(8),
        size_of_uninitialized_data: f32(12),
        entry_point: f32(16),
        base_of_code: f32(20),
        image_base: wide(28, 24),
        section_alignment: f32(32),
        file_alignment: f32(36),
        os_version: (f16(40), f16(42)),
        image_version: (f16(44), f16(46)),
        subsystem_version: (f16(48), f16(50)),
        win32_version_value: f32(52),
        size_of_image: f32(56),
        size_of_headers: f32(60),
        checksum: f32(64),
        checksum_offset: to_u64(offset.saturating_add(64)),
        subsystem: Subsystem::from_raw(f16(68)),
        dll_characteristics: DllCharacteristics(f16(70)),
        size_of_stack_reserve: wide(72, 72),
        size_of_stack_commit: wide(76, 80),
        size_of_heap_reserve: wide(80, 88),
        size_of_heap_commit: wide(84, 96),
        loader_flags: f32(if pe32 { 88 } else { 104 }),
        number_of_rva_and_sizes: f32(if pe32 { 92 } else { 108 }),
    };
    Ok((header, offset.saturating_add(fixed_len)))
}

fn parse_data_directories(
    data: &[u8],
    start: usize,
    opt_end: usize,
    declared: u32,
    warnings: &mut Warnings,
) -> Vec<DataDirectory> {
    let wanted = if declared > 16 {
        warnings.push(start, WarningKind::TooManyDataDirectories(declared));
        DATA_DIRECTORY_COUNT
    } else {
        to_usize(declared).unwrap_or(DATA_DIRECTORY_COUNT)
    };
    let mut dirs = Vec::with_capacity(wanted);
    for (i, &kind) in DataDirectoryKind::ALL.iter().take(wanted).enumerate() {
        let Some(at) = i.checked_mul(8).and_then(|o| o.checked_add(start)) else {
            break;
        };
        let in_header = at.checked_add(8).is_some_and(|end| end <= opt_end);
        let (Some(virtual_address), Some(size)) = (u32_at(data, at), u32_at(data, at + 4)) else {
            break;
        };
        if !in_header {
            break;
        }
        dirs.push(DataDirectory {
            kind,
            virtual_address,
            size,
            entry_offset: to_u64(at),
        });
    }
    if dirs.len() < wanted {
        warnings.push(
            start,
            WarningKind::DataDirectoriesTruncated {
                declared: u32::try_from(wanted).unwrap_or(u32::MAX),
                parsed: u32::try_from(dirs.len()).unwrap_or(u32::MAX),
            },
        );
    }
    dirs
}

fn parse_sections(
    data: &[u8],
    table: usize,
    declared: u16,
    warnings: &mut Warnings,
) -> Vec<Section> {
    if usize::from(declared) > MAX_SECTIONS {
        warnings.push(table, WarningKind::TooManySections(declared));
    }
    let wanted = usize::from(declared).min(MAX_SECTIONS);
    let count = wanted.min(data.len().saturating_sub(table) / SECTION_HEADER_SIZE);
    let mut sections = Vec::with_capacity(count);
    for i in 0..count {
        let Some(at) = i
            .checked_mul(SECTION_HEADER_SIZE)
            .and_then(|o| o.checked_add(table))
        else {
            break;
        };
        let Some(h) = bytes(data, at, SECTION_HEADER_SIZE) else {
            break;
        };
        let mut raw_name = [0_u8; 8];
        if let Some(name) = bytes(h, 0, 8) {
            raw_name.copy_from_slice(name);
        }
        let name_len = raw_name.iter().position(|&b| b == 0).unwrap_or(8);
        let name =
            String::from_utf8_lossy(raw_name.get(..name_len).unwrap_or_default()).into_owned();
        let f32 = |off| u32_at(h, off).unwrap_or(0);
        sections.push(Section {
            header_offset: to_u64(at),
            name,
            raw_name,
            virtual_size: f32(8),
            virtual_address: f32(12),
            size_of_raw_data: f32(16),
            pointer_to_raw_data: f32(20),
            characteristics: SectionCharacteristics(f32(36)),
            entropy: None,
        });
    }
    if sections.len() < wanted {
        warnings.push(
            table,
            WarningKind::SectionTableTruncated {
                declared,
                parsed: u16::try_from(sections.len()).unwrap_or(u16::MAX),
            },
        );
    }
    sections
}

fn section_raw_data<'a>(
    data: &'a [u8],
    file_len: u64,
    section: &Section,
    file_alignment: u32,
    index: u16,
    warnings: &mut Warnings,
) -> Option<&'a [u8]> {
    let (start, size) = section.file_data(file_alignment)?;
    if u64::from(start) + u64::from(size) > file_len {
        warnings.push(
            to_usize(start).unwrap_or(usize::MAX),
            WarningKind::SectionDataOutOfFile { index },
        );
    }
    let start = to_usize(start)?;
    data.get(start..start.saturating_add(to_usize(size)?).min(data.len()))
        .filter(|raw| !raw.is_empty())
}

fn in_file_data(s: &Section, file_alignment: u32, file_len: u64) -> Option<(u64, u64)> {
    let (start, size) = s.file_data(file_alignment)?;
    let start = u64::from(start);
    (start < file_len).then(|| (start, start.saturating_add(u64::from(size)).min(file_len)))
}

fn find_overlay(
    file_len: u64,
    headers_end: usize,
    file_alignment: u32,
    sections: &[Section],
    certificate_table: Option<FileRange>,
) -> Option<FileRange> {
    let sections_end = sections
        .iter()
        .filter_map(|s| in_file_data(s, file_alignment, file_len))
        .map(|(_, end)| end)
        .max()
        .unwrap_or(0)
        .max(to_u64(headers_end));
    let start = sections_end.max(certificate_table.map_or(0, |c| c.offset.saturating_add(c.size)));
    (start < file_len).then(|| FileRange {
        offset: start,
        size: file_len - start,
    })
}

fn version_from_resources(
    data: &[u8],
    summary: &ResourceSummary,
    warnings: &mut Warnings,
) -> Option<VersionInfo> {
    let root = usize::try_from(summary.offset).unwrap_or(usize::MAX);
    let Some(entry) = &summary.version_resource else {
        if !summary.version_entries.is_empty() {
            warnings.push(root, WarningKind::NoStandardVersionResource);
        }
        return None;
    };
    let base = entry
        .file_offset
        .and_then(|o| usize::try_from(o).ok())
        .unwrap_or(root);
    let Some(raw) = entry.bytes(data) else {
        warnings.push(base, WarningKind::ResourceOutOfBounds);
        return None;
    };
    let push = |warnings: &mut Warnings, issue: version::VersionInfoIssue| {
        warnings.push(
            base.saturating_add(usize::try_from(issue.offset).unwrap_or(usize::MAX)),
            WarningKind::VersionInfo(issue),
        );
    };
    match version::parse_version_info(raw) {
        Ok(info) => {
            for issue in &info.issues {
                push(warnings, issue.clone());
            }
            Some(info)
        }
        Err(issue) => {
            push(warnings, issue);
            None
        }
    }
}

fn manifest_from_resources(
    data: &[u8],
    summary: &ResourceSummary,
    warnings: &mut Warnings,
) -> (Option<Manifest>, Option<u16>) {
    let Some(first) = summary.first_standard_manifest_id else {
        return (None, None);
    };
    let root = usize::try_from(summary.offset).unwrap_or(usize::MAX);
    let Some(entry) = summary
        .standard_manifests
        .iter()
        .find(|e| e.name == ResourceId::Id(first))
    else {
        warnings.push(root, WarningKind::ResourceOutOfBounds);
        return (None, Some(first));
    };
    let at = entry
        .file_offset
        .and_then(|o| usize::try_from(o).ok())
        .unwrap_or(root);
    let Some(raw) = entry.bytes(data) else {
        warnings.push(at, WarningKind::ResourceOutOfBounds);
        return (None, Some(first));
    };
    match manifest::parse_manifest(raw) {
        Ok(m) => (Some(m), Some(first)),
        Err(e) => {
            warnings.push(at, WarningKind::Manifest(e));
            (None, Some(first))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn put16(b: &mut [u8], at: usize, v: u16) {
        b[at..at + 2].copy_from_slice(&v.to_le_bytes());
    }
    fn put32(b: &mut [u8], at: usize, v: u32) {
        b[at..at + 4].copy_from_slice(&v.to_le_bytes());
    }

    fn native_driver() -> Vec<u8> {
        let mut b = vec![0_u8; 0x400];
        b[..2].copy_from_slice(b"MZ");
        put32(&mut b, 0x3c, 0x40);
        b[0x40..0x44].copy_from_slice(b"PE\0\0");
        let (coff, o) = (0x44, 0x58);
        for (at, v) in [
            (coff, 0x8664),
            (coff + 2, 1),
            (coff + 16, 240),
            (coff + 18, 0x22),
            (o, 0x20b),
            (o + 40, 6),
            (o + 48, 6),
            (o + 68, 1),
        ] {
            put16(&mut b, at, v);
        }
        let s = o + 240;
        b[s..s + 5].copy_from_slice(b".data");
        for (at, v) in [
            (o + 16, 0x1000),
            (o + 32, 0x1000),
            (o + 36, 0x200),
            (o + 56, 0x2000),
            (o + 60, 0x200),
            (o + 108, 16),
            (o + 120, 0x1000),
            (o + 124, 40),
            (s + 8, 0x200),
            (s + 12, 0x1000),
            (s + 16, 0x200),
            (s + 20, 0x200),
            (s + 36, 0x4000_0040),
            (0x20c, 0x1100),
            (0x210, 0x1080),
        ] {
            put32(&mut b, at, v);
        }
        b[0x300..0x30c].copy_from_slice(b"ntoskrnl.exe");
        b
    }

    #[test]
    fn headers_only_never_parses_directories() {
        let image = native_driver();
        let len = to_u64(image.len());
        let full = parse_prefix(&image, len).unwrap();
        assert!(
            full.imports.is_some() && full.is_kernel_driver(),
            "{:?}",
            full.driver
        );
        let headers = parse_headers_only(&image, len).unwrap();
        assert!(headers.imports.is_none() && headers.exports.is_none());
        assert!(headers.resources.is_none() && headers.manifest.is_none());
        assert_eq!(headers.driver, DriverClass::default());
        assert_eq!(headers.sections, full.sections);
        assert_eq!(headers.data_directories, full.data_directories);
        let short = parse_headers_only(&image[..0x150], len).unwrap_err();
        assert!(matches!(short.kind, PeErrorKind::PrefixTooShort { .. }));
    }
}
