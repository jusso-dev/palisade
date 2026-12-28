//! PE import and export table parsing (#45).

#![forbid(unsafe_code)]

use std::borrow::Cow;
use std::cmp::Ordering;
use std::collections::BTreeSet;

use super::read::{bytes, to_usize, u16_at, u32_at};
use super::{DataDirectory, DataDirectoryKind, Extent, Layout, PeFormat, WarningKind, Warnings};

/// At most this many imported modules are listed.
pub const MAX_IMPORT_MODULES: usize = 4096;
/// At most this many imported functions are listed, across all modules.
pub const MAX_IMPORTED_FUNCTIONS: usize = 10_000;
/// At most this many import descriptors are read.
pub const MAX_IMPORT_DESCRIPTORS: usize = 65_536;
/// At most this many exports are listed.
pub const MAX_EXPORTS: usize = 10_000;
/// At most this many export address table slots are scanned for unnamed exports.
pub const MAX_EXPORT_SLOTS: u32 = 65_536;
/// At most this many ordinal table entries are scanned to find named export slots.
pub const MAX_ORDINAL_SCAN: u32 = 131_072;
/// Module, function and forwarder names are kept up to this many bytes.
pub const MAX_NAME_LEN: usize = 512;
/// At most this many bytes of module names are kept in [`ImportInfo::all_module_names`].
pub const MAX_MODULE_NAME_BYTES: usize = 1024 * 1024;
/// Maximum mapped extents a single name, descriptor or thunk read may cross.
pub const MAX_READ_EXTENTS: usize = 4;

const DESCRIPTOR_SIZE: usize = 20;
const EXPORT_DIRECTORY_SIZE: usize = 40;

/// One imported function.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ImportedFunction {
    /// Imported by name, with the loader's hint.
    Name {
        /// The function name.
        name: String,
        /// The hint (index into the exporter's name table).
        hint: u16,
    },
    /// Imported by ordinal.
    Ordinal(u16),
}

/// One imported module.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImportedModule {
    /// The module name as written (`KERNEL32.dll`).
    pub name: String,
    /// The name exceeded [`MAX_NAME_LEN`] and was truncated.
    pub name_cut: bool,
    /// The name was not valid UTF-8 and was lossily decoded.
    pub name_lossy: bool,
    /// The functions imported from it that were listed.
    pub functions: Vec<ImportedFunction>,
    /// Number of functions counted for this module.
    pub function_count: usize,
}

/// The import table.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ImportInfo {
    /// The listed modules, in table order.
    pub modules: Vec<ImportedModule>,
    /// Complete ASCII-lowercased module names in table order, deduplicated.
    pub all_module_names: Vec<String>,
    /// Imported [`super::KERNEL_MODULES`], lowercase, in that list's order.
    pub kernel_modules: Vec<&'static str>,
    /// Imported functions across all listed modules.
    pub function_count: usize,
    /// A limit was reached, or part of the table was unreadable.
    pub truncated: bool,
}

impl ImportInfo {
    /// Whether an import descriptor names `module` (ASCII case-insensitive, whole name).
    #[must_use]
    pub fn imports_module(&self, module: &str) -> bool {
        let wanted = module.to_ascii_lowercase();
        self.kernel_modules.contains(&wanted.as_str())
            || self.all_module_names.contains(&wanted)
            || self
                .modules
                .iter()
                .any(|m| !m.name_cut && !m.name_lossy && m.name.eq_ignore_ascii_case(&wanted))
    }
}

/// Where an export leads.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExportTarget {
    /// Code or data in this image, at this RVA.
    Rva(u32),
    /// A forwarder: `MODULE.Function` or `MODULE.#ordinal`.
    Forwarder(String),
}

/// One exported symbol.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Export {
    /// The name, if exported by name.
    pub name: Option<String>,
    /// The ordinal (`Base` plus index).
    pub ordinal: u32,
    /// Where it leads.
    pub target: ExportTarget,
}

/// The well-known exports that mark a module's role.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct NotableExports {
    /// `CPlApplet`: a control panel applet.
    pub cpl_applet: bool,
    /// `DllRegisterServer`: a self-registering COM server.
    pub dll_register_server: bool,
    /// `DllGetClassObject`: a COM in-process server.
    pub dll_get_class_object: bool,
    /// `ServiceMain`: a service DLL.
    pub service_main: bool,
}

/// The export table.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ExportInfo {
    /// The module name the table gives itself.
    pub dll_name: Option<String>,
    /// `NumberOfFunctions`.
    pub number_of_functions: u32,
    /// `NumberOfNames`.
    pub number_of_names: u32,
    /// Listed exports (named, then unnamed), at most [`MAX_EXPORTS`].
    pub exports: Vec<Export>,
    /// Well-known exports found by loader-style binary search.
    pub notable: NotableExports,
    /// A limit was reached, or part of the table was unreadable.
    pub truncated: bool,
}

impl ExportInfo {
    /// The number of forwarders among the listed exports.
    #[must_use]
    pub fn forwarder_count(&self) -> usize {
        self.exports
            .iter()
            .filter(|e| matches!(e.target, ExportTarget::Forwarder(_)))
            .count()
    }
}

struct Name {
    text: String,
    cut: bool,
    lossy: bool,
}

fn name_at(data: &[u8], layout: Layout<'_>, rva: u32) -> Option<Name> {
    let (raw, terminated) = c_string(data, layout, rva, MAX_NAME_LEN)?;
    let (text, lossy) = match String::from_utf8_lossy(&raw) {
        Cow::Borrowed(text) => (text.to_owned(), false),
        Cow::Owned(text) => (text, true),
    };
    Some(Name {
        text,
        cut: !terminated,
        lossy,
    })
}

fn c_string<'a>(
    data: &'a [u8],
    layout: Layout<'_>,
    rva: u32,
    max: usize,
) -> Option<(Cow<'a, [u8]>, bool)> {
    if rva == 0 {
        return None;
    }
    let limit = max.saturating_add(1);
    let mut out: Cow<'a, [u8]> = Cow::Borrowed(&[]);
    let mut at = rva;
    for _ in 0..MAX_READ_EXTENTS {
        let (offset, available) = match layout.extent(at) {
            Extent::Backed(o, n) => (o, n),
            Extent::Zero(_) => return Some((out, true)),
            Extent::Unmapped => return None,
        };
        let len = to_usize(available)?.min(limit.saturating_sub(out.len()));
        let raw = bytes(data, offset, len)?;
        let end = raw.iter().position(|&b| b == 0);
        let piece = raw.get(..end.unwrap_or(raw.len()))?;
        if out.is_empty() {
            out = Cow::Borrowed(piece);
        } else {
            out.to_mut().extend_from_slice(piece);
        }
        if end.is_some() {
            return Some((out, true));
        }
        if out.len() > max {
            match &mut out {
                Cow::Borrowed(b) => *b = b.get(..max)?,
                Cow::Owned(v) => v.truncate(max),
            }
            return Some((out, false));
        }
        if len == 0 {
            return None;
        }
        at = at.checked_add(u32::try_from(len).ok()?)?;
    }
    None
}

struct Once {
    at: usize,
    kind: WarningKind,
    done: bool,
}

impl Once {
    const fn new(at: usize, kind: WarningKind) -> Self {
        Self {
            at,
            kind,
            done: false,
        }
    }
    fn report(&mut self, warnings: &mut Warnings) {
        if !self.done {
            self.done = true;
            warnings.push(self.at, self.kind.clone());
        }
    }
    fn fail(&mut self, truncated: &mut bool, warnings: &mut Warnings) {
        *truncated = true;
        self.report(warnings);
    }
}

fn mapped<const N: usize>(data: &[u8], layout: Layout<'_>, rva: u32) -> Option<[u8; N]> {
    let (mut out, mut done) = ([0_u8; N], 0);
    for _ in 0..MAX_READ_EXTENTS {
        if done >= N {
            break;
        }
        let at = rva.checked_add(u32::try_from(done).ok()?)?;
        match layout.extent(at) {
            Extent::Backed(offset, available) => {
                let n = to_usize(available)?.min(N - done);
                out.get_mut(done..done + n)?
                    .copy_from_slice(bytes(data, offset, n)?);
                done += n;
            }
            Extent::Zero(len) => done += to_usize(len)?.min(N - done),
            Extent::Unmapped => return None,
        }
    }
    (done >= N).then_some(out)
}

fn at_rva<'a>(data: &'a [u8], layout: Layout<'_>, rva: u32, len: usize) -> Option<&'a [u8]> {
    if rva == 0 {
        return None;
    }
    bytes(
        data,
        layout.rva_to_offset(rva, u32::try_from(len).ok()?)?,
        len,
    )
}

pub(super) fn parse_imports(
    data: &[u8],
    layout: Layout<'_>,
    dir: DataDirectory,
    format: PeFormat,
    warnings: &mut Warnings,
) -> Option<ImportInfo> {
    let entry_offset = usize::try_from(dir.entry_offset).unwrap_or(usize::MAX);
    let Some((start, _)) = (dir.virtual_address != 0)
        .then(|| layout.backed_extent(dir.virtual_address))
        .flatten()
    else {
        warnings.push(
            entry_offset,
            WarningKind::DirectoryNotMapped(DataDirectoryKind::Import),
        );
        return None;
    };
    let mut info = ImportInfo::default();
    let mut bad = Once::new(start, WarningKind::ImportTableMalformed);
    let (mut seen, mut name_bytes, mut terminated) = (BTreeSet::new(), 0_usize, false);
    let mut kernel = [false; super::KERNEL_MODULES.len()];
    let thunk_size = if format == PeFormat::Pe32Plus { 8 } else { 4 };
    for i in 0..MAX_IMPORT_DESCRIPTORS {
        let Some(d) = u32::try_from(i.saturating_mul(DESCRIPTOR_SIZE))
            .ok()
            .and_then(|at| dir.virtual_address.checked_add(at))
            .and_then(|rva| mapped::<DESCRIPTOR_SIZE>(data, layout, rva))
        else {
            break;
        };
        let f = |o| u32_at(&d, o).unwrap_or(0);
        if f(12) == 0 || f(16) == 0 {
            terminated = true;
            break;
        }
        let Some(name) = name_at(data, layout, f(12)) else {
            bad.fail(&mut info.truncated, warnings);
            continue;
        };
        if name.cut {
            bad.fail(&mut info.truncated, warnings);
        }
        if name.lossy {
            info.truncated = true;
        }
        let exact = !name.cut && !name.lossy;
        let lower = name.text.to_ascii_lowercase();
        for (found, module) in kernel.iter_mut().zip(super::KERNEL_MODULES) {
            *found |= exact && lower == module;
        }
        if exact && !seen.contains(&lower) {
            if name_bytes.saturating_add(lower.len()) > MAX_MODULE_NAME_BYTES {
                info.truncated = true;
            } else {
                name_bytes = name_bytes.saturating_add(lower.len());
                seen.insert(lower.clone());
                info.all_module_names.push(lower);
            }
        }
        if info.modules.len() >= MAX_IMPORT_MODULES {
            info.truncated = true;
            continue;
        }
        let thunks = if f(0) != 0 { f(0) } else { f(16) };
        let mut module = ImportedModule {
            name: name.text,
            name_cut: name.cut,
            name_lossy: name.lossy,
            functions: Vec::new(),
            function_count: 0,
        };
        if !read_thunks(data, layout, thunks, thunk_size, &mut module, &mut info) {
            bad.report(warnings);
        }
        info.modules.push(module);
    }
    if !terminated {
        warnings.push(start, WarningKind::ImportTableTruncated);
        info.truncated = true;
    }
    info.kernel_modules = super::KERNEL_MODULES
        .iter()
        .zip(kernel)
        .filter_map(|(m, found)| found.then_some(*m))
        .collect();
    Some(info)
}

fn read_thunks(
    data: &[u8],
    layout: Layout<'_>,
    rva: u32,
    thunk_size: usize,
    module: &mut ImportedModule,
    info: &mut ImportInfo,
) -> bool {
    if rva == 0 {
        info.truncated = true;
        return false;
    }
    for i in 0_usize.. {
        let at = u32::try_from(i.saturating_mul(thunk_size))
            .ok()
            .and_then(|o| rva.checked_add(o));
        let raw = if thunk_size == 8 {
            at.and_then(|a| mapped::<8>(data, layout, a))
                .map(u64::from_le_bytes)
        } else {
            at.and_then(|a| mapped::<4>(data, layout, a))
                .map(|b| u64::from(u32::from_le_bytes(b)))
        };
        let Some(v) = raw else {
            break;
        };
        let (value, by_ordinal) = if thunk_size == 8 {
            (v & 0x7fff_ffff_ffff_ffff, v >> 63 == 1)
        } else {
            (v & 0x7fff_ffff, v >> 31 == 1)
        };
        if value == 0 && !by_ordinal {
            return true;
        }
        if info.function_count >= MAX_IMPORTED_FUNCTIONS {
            info.truncated = true;
            return true;
        }
        let function = if by_ordinal {
            ImportedFunction::Ordinal(u16::try_from(value & 0xffff).unwrap_or(0))
        } else {
            let hint = u32::try_from(value)
                .ok()
                .and_then(|r| Some((r, u16_at(at_rva(data, layout, r, 2)?, 0)?)));
            let name = hint
                .and_then(|(r, _)| r.checked_add(2))
                .and_then(|r| name_at(data, layout, r));
            match (hint, name) {
                (Some((_, hint)), Some(name)) => {
                    if name.cut {
                        info.truncated = true;
                    }
                    ImportedFunction::Name {
                        name: name.text,
                        hint,
                    }
                }
                _ => {
                    info.truncated = true;
                    return false;
                }
            }
        };
        module.functions.push(function);
        module.function_count = module.function_count.saturating_add(1);
        info.function_count = info.function_count.saturating_add(1);
    }
    info.truncated = true;
    false
}

pub(super) fn parse_exports(
    data: &[u8],
    layout: Layout<'_>,
    dir: DataDirectory,
    warnings: &mut Warnings,
) -> Option<ExportInfo> {
    let entry_offset = usize::try_from(dir.entry_offset).unwrap_or(usize::MAX);
    let Some(header) = at_rva(data, layout, dir.virtual_address, EXPORT_DIRECTORY_SIZE) else {
        warnings.push(
            entry_offset,
            WarningKind::DirectoryNotMapped(DataDirectoryKind::Export),
        );
        return None;
    };
    let f = |o| u32_at(header, o).unwrap_or(0);
    let (base, num_fns, num_names) = (f(16), f(20), f(24));
    let (functions, names, ordinals) = (f(28), f(32), f(36));
    let mut info = ExportInfo {
        number_of_functions: num_fns,
        number_of_names: num_names,
        ..ExportInfo::default()
    };
    let dir_start = u64::from(dir.virtual_address);
    let dir_end = dir_start.saturating_add(u64::from(dir.size));
    let mut bad = Once::new(
        layout
            .rva_to_offset(dir.virtual_address, 0)
            .unwrap_or(entry_offset),
        WarningKind::ExportTableMalformed,
    );
    match (f(12), name_at(data, layout, f(12))) {
        (0, _) => {}
        (_, Some(name)) => {
            if name.cut {
                info.truncated = true;
            }
            info.dll_name = Some(name.text);
        }
        (_, None) => bad.fail(&mut info.truncated, warnings),
    }

    let u32_at_idx = |base_rva: u32, i: u32| -> Option<u32> {
        let base_rva = (base_rva != 0).then_some(base_rva)?;
        u32_at(
            at_rva(data, layout, base_rva.checked_add(i.checked_mul(4)?)?, 4)?,
            0,
        )
    };
    let ordinal_at = |i: u32| -> Option<u16> {
        let ordinals = (ordinals != 0).then_some(ordinals)?;
        u16_at(
            at_rva(data, layout, ordinals.checked_add(i.checked_mul(2)?)?, 2)?,
            0,
        )
    };
    let slot_at = |index: u32| -> Slot {
        let Some(rva) = (index < num_fns)
            .then(|| u32_at_idx(functions, index))
            .flatten()
        else {
            return Slot::Bad;
        };
        if rva == 0 {
            Slot::Unused
        } else if (dir_start..dir_end).contains(&u64::from(rva)) {
            let inside = dir_end.saturating_sub(u64::from(rva));
            match c_string(data, layout, rva, MAX_NAME_LEN) {
                Some((raw, terminated)) => {
                    let needed = u64::try_from(raw.len())
                        .unwrap_or(u64::MAX)
                        .saturating_add(if terminated { 1 } else { 2 });
                    let flaw = if needed > inside {
                        Flaw::PastDirectory
                    } else if terminated {
                        Flaw::None
                    } else {
                        Flaw::Cut
                    };
                    Slot::Export(
                        ExportTarget::Forwarder(String::from_utf8_lossy(&raw).into_owned()),
                        flaw,
                    )
                }
                None => Slot::Bad,
            }
        } else {
            Slot::Export(ExportTarget::Rva(rva), Flaw::None)
        }
    };

    let backed_slots = (functions != 0)
        .then(|| layout.backed_extent(functions))
        .flatten()
        .map_or(0, |(_, n)| n / 4);
    let slots = num_fns.min(MAX_EXPORT_SLOTS).min(backed_slots);
    let backed = |rva: u32, count: u32, size: u32| {
        count == 0
            || (rva != 0
                && layout
                    .backed_extent(rva)
                    .is_some_and(|(_, n)| u64::from(n) >= u64::from(count) * u64::from(size)))
    };
    if !backed(functions, num_fns, 4)
        || !backed(names, num_names, 4)
        || !backed(ordinals, num_names, 2)
    {
        bad.fail(&mut info.truncated, warnings);
    }
    let mut named = vec![false; to_usize(slots).unwrap_or(0)];
    let ordinal_table = (ordinals != 0)
        .then(|| layout.backed_extent(ordinals))
        .flatten();
    let known_names = ordinal_table.map_or(0, |(_, n)| n / 2).min(num_names);
    let list_unnamed = known_names == num_names && known_names <= MAX_ORDINAL_SCAN;
    if known_names > MAX_ORDINAL_SCAN {
        info.truncated = true;
    }
    if let Some((offset, _)) = ordinal_table.filter(|_| list_unnamed) {
        for i in 0..known_names {
            let idx = to_usize(i)
                .and_then(|i| offset.checked_add(i.checked_mul(2)?))
                .and_then(|at| u16_at(data, at));
            if let Some(slot) = idx.and_then(|idx| named.get_mut(usize::from(idx))) {
                *slot = true;
            }
        }
    }
    let mut listed_notable = NotableExports::default();
    let listed_names = num_names.min(u32::try_from(MAX_EXPORTS).unwrap_or(u32::MAX));
    for i in 0..listed_names {
        let (Some(name), Some(index)) = (
            u32_at_idx(names, i).and_then(|r| name_at(data, layout, r)),
            ordinal_at(i),
        ) else {
            bad.fail(&mut info.truncated, warnings);
            continue;
        };
        if name.cut {
            info.truncated = true;
        }
        let Slot::Export(target, flaw) = slot_at(u32::from(index)) else {
            bad.fail(&mut info.truncated, warnings);
            continue;
        };
        let Some(ordinal) = base.checked_add(u32::from(index)) else {
            bad.fail(&mut info.truncated, warnings);
            continue;
        };
        flaw.record(&mut info.truncated, &mut bad, warnings);
        if !name.cut {
            match name.text.as_str() {
                "CPlApplet" => listed_notable.cpl_applet = true,
                "DllRegisterServer" => listed_notable.dll_register_server = true,
                "DllGetClassObject" => listed_notable.dll_get_class_object = true,
                "ServiceMain" => listed_notable.service_main = true,
                _ => {}
            }
        }
        info.exports.push(Export {
            name: Some(name.text),
            ordinal,
            target,
        });
    }
    if num_names > listed_names || num_fns > slots {
        info.truncated = true;
    }
    for index in 0..if list_unnamed { slots } else { 0 } {
        if to_usize(index)
            .and_then(|i| named.get(i))
            .copied()
            .unwrap_or(false)
        {
            continue;
        }
        match slot_at(index) {
            Slot::Unused => {}
            Slot::Export(target, flaw) => {
                if info.exports.len() >= MAX_EXPORTS {
                    info.truncated = true;
                    break;
                }
                let Some(ordinal) = base.checked_add(index) else {
                    bad.fail(&mut info.truncated, warnings);
                    continue;
                };
                flaw.record(&mut info.truncated, &mut bad, warnings);
                info.exports.push(Export {
                    name: None,
                    ordinal,
                    target,
                });
            }
            Slot::Bad => bad.fail(&mut info.truncated, warnings),
        }
    }

    let find = |wanted: &str| -> Lookup {
        let Some(mut high) = num_names.checked_sub(1) else {
            return Lookup::Absent;
        };
        let mut low = 0_u32;
        while low <= high {
            let mid = low + (high - low) / 2;
            let Some((name, terminated)) =
                u32_at_idx(names, mid).and_then(|r| c_string(data, layout, r, wanted.len()))
            else {
                return Lookup::Unknown;
            };
            let order = match name.as_ref().cmp(wanted.as_bytes()) {
                Ordering::Equal if !terminated => Ordering::Greater,
                other => other,
            };
            match order {
                Ordering::Equal => {
                    return match ordinal_at(mid).map(|i| slot_at(u32::from(i))) {
                        Some(Slot::Export(_, flaw)) => Lookup::Found(flaw),
                        Some(Slot::Unused) => Lookup::Absent,
                        Some(Slot::Bad) | None => Lookup::Unknown,
                    };
                }
                Ordering::Less => low = mid + 1,
                Ordering::Greater => match mid.checked_sub(1) {
                    Some(h) => high = h,
                    None => return Lookup::Absent,
                },
            }
        }
        Lookup::Absent
    };
    let lookups = [
        "CPlApplet",
        "DllRegisterServer",
        "DllGetClassObject",
        "ServiceMain",
    ]
    .map(find);
    for lookup in lookups {
        match lookup {
            Lookup::Found(flaw) => flaw.record(&mut info.truncated, &mut bad, warnings),
            Lookup::Unknown => bad.fail(&mut info.truncated, warnings),
            Lookup::Absent => {}
        }
    }
    let [
        cpl_applet,
        dll_register_server,
        dll_get_class_object,
        service_main,
    ] = lookups.map(|l| matches!(l, Lookup::Found(_)));
    info.notable = NotableExports {
        cpl_applet: cpl_applet || listed_notable.cpl_applet,
        dll_register_server: dll_register_server || listed_notable.dll_register_server,
        dll_get_class_object: dll_get_class_object || listed_notable.dll_get_class_object,
        service_main: service_main || listed_notable.service_main,
    };
    Some(info)
}

#[derive(Clone, Copy)]
enum Lookup {
    Found(Flaw),
    Absent,
    Unknown,
}
enum Slot {
    Unused,
    Export(ExportTarget, Flaw),
    Bad,
}
#[derive(Clone, Copy)]
enum Flaw {
    None,
    Cut,
    PastDirectory,
}

impl Flaw {
    fn record(self, truncated: &mut bool, bad: &mut Once, warnings: &mut Warnings) {
        match self {
            Self::None => {}
            Self::Cut => *truncated = true,
            Self::PastDirectory => bad.fail(truncated, warnings),
        }
    }
}
