//! PE resource tree parsing and loader-style lookups.

#![forbid(unsafe_code)]

use std::collections::BTreeSet;

use super::read::{bytes, to_u64, to_usize, u16_at, u32_at, utf16_until_nul};
use super::{DataDirectory, DataDirectoryKind, Layout, WarningKind, Warnings};

/// Directory levels the general walk allows, counting the root as level 1.
pub const MAX_RESOURCE_DEPTH: usize = 4;
/// Entries visited at most by the general walk, and by each direct lookup.
pub const MAX_RESOURCE_ENTRIES: usize = 65_535;
/// Version or manifest resources kept at most, each.
pub const MAX_KEPT_RESOURCES: usize = 64;
/// Distinct resource types recorded at most.
pub const MAX_RESOURCE_TYPES: usize = 256;
/// Resource names are cut to this many UTF-16 code units.
pub const MAX_RESOURCE_NAME_UNITS: usize = 256;

const DIRECTORY_SIZE: usize = 16;
const ENTRY_SIZE: usize = 8;
const DATA_ENTRY_SIZE: usize = 16;
const HIGH_BIT: u32 = 0x8000_0000;
const VS_VERSION_INFO_ID: u16 = 1;
const STANDARD_MANIFEST_IDS: [u16; 3] = [1, 2, 3];
const PREFERRED_LANGUAGES: [u16; 3] = [0x0000, 0x0409, 0x0009];

/// Well-known resource type IDs.
pub mod resource_type {
    /// `RT_ICON`.
    pub const ICON: u16 = 3;
    /// `RT_GROUP_ICON`.
    pub const GROUP_ICON: u16 = 14;
    /// `RT_VERSION`.
    pub const VERSION: u16 = 16;
    /// `RT_MANIFEST`.
    pub const MANIFEST: u16 = 24;
}

/// A resource type, name or language: a numeric ID or a string.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum ResourceId {
    /// A numeric ID.
    Id(u16),
    /// A name, cut to [`MAX_RESOURCE_NAME_UNITS`] code units.
    Name(String),
}

/// One leaf of the resource tree.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResourceData {
    /// The type (level 1).
    pub type_id: ResourceId,
    /// The name (level 2).
    pub name: ResourceId,
    /// The language (level 3).
    pub language: ResourceId,
    /// RVA of the data.
    pub rva: u32,
    /// Size of the data in bytes.
    pub size: u32,
    /// The code page recorded in the data entry.
    pub code_page: u32,
    /// File offset of the data, if the whole RVA range maps to file data.
    pub file_offset: Option<u64>,
}

impl ResourceData {
    /// The resource bytes, if they lie inside `file`.
    #[must_use]
    pub fn bytes<'a>(&self, file: &'a [u8]) -> Option<&'a [u8]> {
        bytes(
            file,
            usize::try_from(self.file_offset?).ok()?,
            to_usize(self.size)?,
        )
    }
}

/// What the resource passes found.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ResourceSummary {
    /// File offset of the root resource directory.
    pub offset: u64,
    /// Directory entries visited by the general walk.
    pub entry_count: usize,
    /// Distinct resource types, at most [`MAX_RESOURCE_TYPES`].
    pub types: BTreeSet<ResourceId>,
    /// Distinct numeric language IDs of all leaves the general walk reached.
    pub languages: BTreeSet<u16>,
    /// `RT_VERSION` leaves in tree order, capped at [`MAX_KEPT_RESOURCES`].
    pub version_entries: Vec<ResourceData>,
    /// The loader-selected `RT_VERSION` (`VS_VERSION_INFO`, ID 1) resource.
    pub version_resource: Option<ResourceData>,
    /// Numeric-language leaves under `RT_VERSION` ID 1, at most [`MAX_KEPT_RESOURCES`].
    pub version_languages: Vec<ResourceData>,
    /// `RT_MANIFEST` leaves in tree order, capped at [`MAX_KEPT_RESOURCES`].
    pub manifest_entries: Vec<ResourceData>,
    /// Standard manifests (`RT_MANIFEST` IDs 1..=3) found by loader-style lookup.
    pub standard_manifests: Vec<ResourceData>,
    /// Lowest standard manifest ID (1..=3) present or not ruled out under `RT_MANIFEST`.
    pub first_standard_manifest_id: Option<u16>,
    /// An `RT_ICON` or `RT_GROUP_ICON` resource exists.
    pub has_icons: bool,
}

struct Tree<'a> {
    bytes: &'a [u8],
    base: usize,
    layout: Layout<'a>,
}
struct Entry {
    at: usize,
    name_field: u32,
    target: u32,
}
struct Budget {
    left: usize,
    exhausted: bool,
}

impl Entry {
    const fn is_directory(&self) -> bool {
        self.target & HIGH_BIT != 0
    }
    const fn target_offset(&self) -> u32 {
        self.target & !HIGH_BIT
    }
}

impl Budget {
    const fn new() -> Self {
        Self {
            left: MAX_RESOURCE_ENTRIES,
            exhausted: false,
        }
    }
    fn take(&mut self) -> bool {
        if let Some(left) = self.left.checked_sub(1) {
            self.left = left;
            true
        } else {
            self.exhausted = true;
            false
        }
    }
}

impl<'a> Tree<'a> {
    fn file_offset(&self, at: usize) -> usize {
        self.base.saturating_add(at)
    }

    fn dir_counts(&self, offset: usize, warnings: &mut Warnings) -> Option<(usize, usize)> {
        let (Some(named), Some(ids)) = (
            u16_at(self.bytes, offset.saturating_add(12)),
            u16_at(self.bytes, offset.saturating_add(14)),
        ) else {
            warnings.push(self.file_offset(offset), WarningKind::ResourceOutOfBounds);
            return None;
        };
        Some((usize::from(named), usize::from(ids)))
    }

    fn read_entry(&self, at: usize, warnings: &mut Warnings) -> Option<Entry> {
        let (Some(name_field), Some(target)) = (
            u32_at(self.bytes, at),
            u32_at(self.bytes, at.saturating_add(4)),
        ) else {
            warnings.push(self.file_offset(at), WarningKind::ResourceOutOfBounds);
            return None;
        };
        Some(Entry {
            at,
            name_field,
            target,
        })
    }

    fn entries(&self, offset: u32, budget: &mut Budget, warnings: &mut Warnings) -> Vec<Entry> {
        let Some(offset) = to_usize(offset) else {
            return Vec::new();
        };
        let Some((named, ids)) = self.dir_counts(offset, warnings) else {
            return Vec::new();
        };
        let (declared, first) = (named + ids, offset.saturating_add(DIRECTORY_SIZE));
        let mut out =
            Vec::with_capacity(declared.min(self.bytes.len().saturating_sub(first) / ENTRY_SIZE));
        for i in 0..declared {
            let Some(entry) =
                self.read_entry(first.saturating_add(i.saturating_mul(ENTRY_SIZE)), warnings)
            else {
                break;
            };
            if !budget.take() {
                break;
            }
            out.push(entry);
        }
        out
    }

    fn entry_id(&self, entry: &Entry, warnings: &mut Warnings) -> Option<ResourceId> {
        let field = entry.name_field;
        if field & HIGH_BIT == 0 {
            return match u16::try_from(field) {
                Ok(id) => Some(ResourceId::Id(id)),
                Err(_) => {
                    warnings.push(
                        self.file_offset(entry.at),
                        WarningKind::ResourceIdInvalid(field),
                    );
                    None
                }
            };
        }
        let name = to_usize(field & !HIGH_BIT).and_then(|at| {
            let units = usize::from(u16_at(self.bytes, at)?).min(MAX_RESOURCE_NAME_UNITS);
            let raw = bytes(self.bytes, at.checked_add(2)?, units.checked_mul(2)?)?;
            Some(ResourceId::Name(utf16_until_nul(raw).text))
        });
        if name.is_none() {
            warnings.push(self.file_offset(entry.at), WarningKind::ResourceOutOfBounds);
        }
        name
    }

    fn has_data_entry(&self, entry: &Entry) -> bool {
        to_usize(entry.target_offset())
            .and_then(|at| bytes(self.bytes, at, DATA_ENTRY_SIZE))
            .is_some()
    }

    fn leaf(
        &self,
        entry: &Entry,
        path: [ResourceId; 3],
        warnings: &mut Warnings,
    ) -> Option<ResourceData> {
        let at = to_usize(entry.target_offset())?;
        let Some(raw) = bytes(self.bytes, at, DATA_ENTRY_SIZE) else {
            warnings.push(self.file_offset(at), WarningKind::ResourceOutOfBounds);
            return None;
        };
        let f = |off| u32_at(raw, off).unwrap_or(0);
        let (rva, size) = (f(0), f(4));
        let [type_id, name, language] = path;
        Some(ResourceData {
            type_id,
            name,
            language,
            rva,
            size,
            code_page: f(8),
            file_offset: self.layout.rva_to_offset(rva, size).map(to_u64),
        })
    }

    fn id_entries(&self, offset: u32, warnings: &mut Warnings) -> Vec<Entry> {
        self.id_entries_checked(offset, warnings).0
    }

    fn id_entries_checked(&self, offset: u32, warnings: &mut Warnings) -> (Vec<Entry>, bool) {
        let Some(offset) = to_usize(offset) else {
            return (Vec::new(), false);
        };
        let Some((named, ids)) = self.dir_counts(offset, warnings) else {
            return (Vec::new(), false);
        };
        let first = offset
            .saturating_add(DIRECTORY_SIZE)
            .saturating_add(named.saturating_mul(ENTRY_SIZE));
        let mut out =
            Vec::with_capacity(ids.min(self.bytes.len().saturating_sub(first) / ENTRY_SIZE));
        let (mut prev, mut sorted, mut complete) = (None::<u32>, true, true);
        for i in 0..ids {
            let Some(entry) =
                self.read_entry(first.saturating_add(i.saturating_mul(ENTRY_SIZE)), warnings)
            else {
                complete = false;
                break;
            };
            if prev.is_some_and(|p| entry.name_field <= p) {
                sorted = false;
            }
            prev = Some(entry.name_field);
            out.push(entry);
        }
        if !sorted {
            warnings.push(
                self.file_offset(offset),
                WarningKind::ResourceDirectoryNotSorted,
            );
        }
        (out, complete)
    }

    fn find_id(
        &self,
        offset: u32,
        id: u16,
        want_dir: bool,
        warnings: &mut Warnings,
    ) -> Option<Entry> {
        self.id_entries(offset, warnings)
            .into_iter()
            .find(|e| e.name_field == u32::from(id))
            .filter(|e| e.is_directory() == want_dir)
    }

    fn lookup_standard(
        &self,
        type_id: u16,
        name_id: u16,
        warnings: &mut Warnings,
    ) -> (Option<ResourceData>, Vec<ResourceData>, bool) {
        let (types, types_ok) = self.id_entries_checked(0, warnings);
        let Some(type_dir) = types
            .into_iter()
            .find(|e| e.name_field == u32::from(type_id))
        else {
            return (None, Vec::new(), !types_ok);
        };
        if !type_dir.is_directory() {
            return (None, Vec::new(), true);
        }
        let (names, names_ok) = self.id_entries_checked(type_dir.target_offset(), warnings);
        let Some(name_dir) = names
            .into_iter()
            .find(|e| e.name_field == u32::from(name_id))
        else {
            return (None, Vec::new(), !names_ok);
        };
        if !name_dir.is_directory() {
            return (None, Vec::new(), true);
        }
        let (mut languages, mut preferred) = (Vec::new(), None::<(usize, ResourceData)>);
        for entry in self.id_entries(name_dir.target_offset(), warnings) {
            if entry.is_directory() {
                continue;
            }
            let Ok(lang) = u16::try_from(entry.name_field) else {
                warnings.push(
                    self.file_offset(entry.at),
                    WarningKind::ResourceIdInvalid(entry.name_field),
                );
                continue;
            };
            let keep = languages.len() < MAX_KEPT_RESOURCES;
            let rank = PREFERRED_LANGUAGES
                .iter()
                .position(|&p| p == lang)
                .filter(|r| preferred.as_ref().is_none_or(|(best, _)| r < best));
            if !keep && rank.is_none() {
                continue;
            }
            let path = [
                ResourceId::Id(type_id),
                ResourceId::Id(name_id),
                ResourceId::Id(lang),
            ];
            let Some(leaf) = self.leaf(&entry, path, warnings) else {
                continue;
            };
            if let Some(rank) = rank {
                preferred = Some((rank, leaf.clone()));
            }
            if keep {
                languages.push(leaf);
            }
        }
        let chosen = preferred
            .map(|(_, leaf)| leaf)
            .or_else(|| languages.first().cloned());
        (chosen, languages, true)
    }

    fn lookup_type(&self, type_id: u16, warnings: &mut Warnings) -> Vec<ResourceData> {
        let (mut budget, mut found) = (Budget::new(), Vec::new());
        let Some(type_dir) = self.find_id(0, type_id, true, warnings) else {
            return found;
        };
        'names: for name_entry in self.entries(type_dir.target_offset(), &mut budget, warnings) {
            if !name_entry.is_directory() {
                continue;
            }
            let Some(name) = self.entry_id(&name_entry, warnings) else {
                continue;
            };
            for lang_entry in self.entries(name_entry.target_offset(), &mut budget, warnings) {
                if lang_entry.is_directory() {
                    continue;
                }
                let Some(lang) = self.entry_id(&lang_entry, warnings) else {
                    continue;
                };
                if let Some(leaf) = self.leaf(
                    &lang_entry,
                    [ResourceId::Id(type_id), name.clone(), lang],
                    warnings,
                ) {
                    found.push(leaf);
                    if found.len() >= MAX_KEPT_RESOURCES {
                        break 'names;
                    }
                }
            }
        }
        if budget.exhausted {
            warnings.push(self.base, WarningKind::ResourceEntryLimit);
        }
        found
    }
}

pub(super) fn walk(
    data: &[u8],
    layout: Layout<'_>,
    dir: DataDirectory,
    warnings: &mut Warnings,
) -> Option<ResourceSummary> {
    let entry_offset = usize::try_from(dir.entry_offset).unwrap_or(usize::MAX);
    let Some((start, available)) = (dir.virtual_address != 0)
        .then(|| layout.backed_extent(dir.virtual_address))
        .flatten()
    else {
        warnings.push(
            entry_offset,
            WarningKind::DirectoryNotMapped(DataDirectoryKind::Resource),
        );
        return None;
    };
    let end = start
        .saturating_add(to_usize(available).unwrap_or(0))
        .min(data.len());
    let tree_bytes = data.get(start..end).unwrap_or_default();
    if tree_bytes.len() < DIRECTORY_SIZE {
        warnings.push(start, WarningKind::ResourceOutOfBounds);
        return None;
    }
    let tree = Tree {
        bytes: tree_bytes,
        base: start,
        layout,
    };
    let version_entries = tree.lookup_type(resource_type::VERSION, warnings);
    let manifest_entries = tree.lookup_type(resource_type::MANIFEST, warnings);
    let (version_resource, version_languages, _) =
        tree.lookup_standard(resource_type::VERSION, VS_VERSION_INFO_ID, warnings);
    let (mut standard_manifests, mut first_standard_manifest_id) = (Vec::new(), None);
    for id in STANDARD_MANIFEST_IDS {
        let (chosen, _, present) = tree.lookup_standard(resource_type::MANIFEST, id, warnings);
        if present && first_standard_manifest_id.is_none() {
            first_standard_manifest_id = Some(id);
        }
        standard_manifests.extend(chosen);
    }

    let mut summary = ResourceSummary {
        offset: to_u64(start),
        version_entries,
        version_resource,
        version_languages,
        manifest_entries,
        standard_manifests,
        first_standard_manifest_id,
        ..ResourceSummary::default()
    };
    let mut general = General {
        tree: &tree,
        budget: Budget::new(),
        stack: Vec::with_capacity(MAX_RESOURCE_DEPTH),
        too_deep: false,
    };
    general.directory(
        0,
        &mut Vec::with_capacity(MAX_RESOURCE_DEPTH),
        &mut summary,
        warnings,
    );
    summary.entry_count = MAX_RESOURCE_ENTRIES - general.budget.left;
    if general.budget.exhausted {
        warnings.push(start, WarningKind::ResourceEntryLimit);
    }
    if general.too_deep {
        warnings.push(start, WarningKind::ResourceTooDeep);
    }
    Some(summary)
}

struct General<'t, 'a> {
    tree: &'t Tree<'a>,
    budget: Budget,
    stack: Vec<u32>,
    too_deep: bool,
}

impl General<'_, '_> {
    fn directory(
        &mut self,
        offset: u32,
        path: &mut Vec<ResourceId>,
        summary: &mut ResourceSummary,
        warnings: &mut Warnings,
    ) {
        if self.stack.len() >= MAX_RESOURCE_DEPTH {
            self.too_deep = true;
            return;
        }
        if self.stack.contains(&offset) {
            warnings.push(
                self.tree
                    .file_offset(to_usize(offset).unwrap_or(usize::MAX)),
                WarningKind::ResourceLoop,
            );
            return;
        }
        self.stack.push(offset);
        for entry in self.tree.entries(offset, &mut self.budget, warnings) {
            let Some(id) = self.tree.entry_id(&entry, warnings) else {
                continue;
            };
            path.push(id);
            if entry.is_directory() {
                self.directory(entry.target_offset(), path, summary, warnings);
            } else if self.tree.has_data_entry(&entry) {
                record_leaf(path, summary);
            } else {
                warnings.push(
                    self.tree
                        .file_offset(to_usize(entry.target_offset()).unwrap_or(usize::MAX)),
                    WarningKind::ResourceOutOfBounds,
                );
            }
            path.pop();
        }
        self.stack.pop();
    }
}

fn record_leaf(path: &[ResourceId], summary: &mut ResourceSummary) {
    let Some(type_id) = path.first() else {
        return;
    };
    if summary.types.len() < MAX_RESOURCE_TYPES || summary.types.contains(type_id) {
        summary.types.insert(type_id.clone());
    }
    if let Some(ResourceId::Id(lang)) = path.get(2) {
        summary.languages.insert(*lang);
    }
    if matches!(
        type_id,
        ResourceId::Id(resource_type::ICON | resource_type::GROUP_ICON)
    ) {
        summary.has_icons = true;
    }
}
