//! The version resource (`VS_VERSIONINFO`, resource type `RT_VERSION`).

#![forbid(unsafe_code)]

use std::collections::BTreeMap;

use super::read::{align4, bytes, to_u64, u16_at, u32_at, utf16_until_nul};

/// Language blocks (`StringTable`s) kept at most in [`VersionInfo::all_langs`].
pub const MAX_STRING_TABLES: usize = 64;
/// Strings kept at most per language block.
pub const MAX_STRINGS_PER_TABLE: usize = 256;
/// `Translation` entries kept at most.
pub const MAX_TRANSLATIONS: usize = 64;
/// The US English language ID, `0x0409`.
pub const LANG_EN_US: u16 = 0x0409;
/// The Unicode (UTF-16) code page, `0x04b0` (1200).
pub const CODE_PAGE_UNICODE: u16 = 0x04b0;

const MAX_CHILDREN: usize = 4096;
const BLOCK_HEADER: usize = 6;
const FIXED_INFO_SIZE: usize = 52;
const FIXED_SIGNATURE: u32 = 0xfeef_04bd;
const ROOT_KEY: &str = "VS_VERSION_INFO";

/// A problem in the version resource, with `offset` relative to the resource start.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VersionInfoIssue {
    /// Offset from the start of the resource data.
    pub offset: u64,
    /// What went wrong.
    pub kind: VersionIssueKind,
}

/// The kind of a [`VersionInfoIssue`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum VersionIssueKind {
    /// A block header or key is cut off.
    Truncated,
    /// The root key is not `VS_VERSION_INFO`.
    BadRootKey(String),
    /// The fixed file info has a wrong signature or size and was ignored.
    BadFixedInfo,
    /// A block's `wLength` runs past its parent and was clamped.
    BlockOverrun,
    /// A `StringTable` key is not eight hex digits (language + code page).
    BadStringTableKey(String),
    /// More than [`MAX_STRING_TABLES`] language blocks; the rest were skipped.
    TooManyStringTables,
    /// More than [`MAX_STRINGS_PER_TABLE`] strings in one block; the rest were skipped.
    TooManyStrings,
    /// More child blocks than the walker examines in one parent.
    TooManyChildren,
    /// A duplicate `StringFileInfo`, `VarFileInfo` or `Translation` block was ignored.
    DuplicateBlock(String),
}

crate::impl_display!(VersionInfoIssue => {
    Self { kind, offset } => "{kind:?} at version resource offset {offset:#x}";
});

/// A four-part numeric version, `major.minor.build.revision`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Default)]
pub struct FileVersionQuad(pub u16, pub u16, pub u16, pub u16);

impl FileVersionQuad {
    /// Builds a version from the fixed file info's most and least significant 32-bit halves.
    #[must_use]
    pub const fn from_ms_ls(ms: u32, ls: u32) -> Self {
        #[allow(clippy::cast_possible_truncation)]
        Self(
            (ms >> 16) as u16,
            (ms & 0xffff) as u16,
            (ls >> 16) as u16,
            (ls & 0xffff) as u16,
        )
    }

    /// Parses 1 to 4 leading `.` or `,`-separated numeric parts from a version string.
    #[must_use]
    pub fn parse_prefix(text: &str) -> Option<Self> {
        let (mut parts, mut count, mut rest) = ([0_u16; 4], 0_usize, text.trim_start());
        loop {
            let digits = rest.bytes().take_while(u8::is_ascii_digit).count();
            if digits == 0 {
                break;
            }
            let (number, tail) = rest.split_at(digits);
            *parts.get_mut(count)? = number.parse().ok()?;
            count += 1;
            if count == 4 {
                break;
            }
            match tail.trim_start().strip_prefix(['.', ',']) {
                Some(after) if after.trim_start().starts_with(|c: char| c.is_ascii_digit()) => {
                    rest = after.trim_start()
                }
                _ => break,
            }
        }
        (count > 0).then(|| {
            let [a, b, c, d] = parts;
            Self(a, b, c, d)
        })
    }
}

crate::impl_display!(FileVersionQuad => {
    Self(a, b, c, d) => "{a}.{b}.{c}.{d}";
});

/// `VS_FIXEDFILEINFO`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FixedFileInfo {
    /// Offset of the structure from the start of the resource data.
    pub offset: u64,
    /// `dwStrucVersion`.
    pub struct_version: u32,
    /// `dwFileVersionMS` / `dwFileVersionLS`.
    pub file_version: FileVersionQuad,
    /// `dwProductVersionMS` / `dwProductVersionLS`.
    pub product_version: FileVersionQuad,
    /// `dwFileFlagsMask`.
    pub file_flags_mask: u32,
    /// `dwFileFlags`.
    pub file_flags: u32,
    /// `dwFileOS`.
    pub file_os: u32,
    /// `dwFileType`.
    pub file_type: u32,
    /// `dwFileSubtype`.
    pub file_subtype: u32,
    /// `dwFileDateMS` and `dwFileDateLS` combined.
    pub file_date: u64,
}

/// A `Translation` entry: a language and code page pair.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Translation {
    /// Language ID, such as `0x0409`.
    pub language: u16,
    /// Code page, such as `0x04b0`.
    pub code_page: u16,
}

/// One `StringTable`: the strings for one language and code page.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StringTable {
    /// Offset of the block from the start of the resource data.
    pub offset: u64,
    /// The block key as stored, normally eight hex digits such as `"040904B0"`.
    pub key: String,
    /// Language and code page decoded from the key, if valid hex.
    pub translation: Option<Translation>,
    /// The strings in file order, as `(key, value)`, cut at the first NUL.
    pub strings: Vec<(String, String)>,
}

impl StringTable {
    /// The value for `key` (ASCII case-insensitive; first match wins).
    #[must_use]
    pub fn get(&self, key: &str) -> Option<&str> {
        self.strings
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(key))
            .map(|(_, v)| v.as_str())
    }
}

macro_rules! version_fields {
    ($( $(#[$meta:meta])* $var:ident => $key:literal, )*) => {
        /// The standard `StringFileInfo` keys.
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
        pub enum VersionField { $( $(#[$meta])* $var, )* }

        impl VersionField {
            /// Every field.
            pub const ALL: [Self; 12] = [ $( Self::$var, )* ];
            /// The file-name fallback chain used by OS-native policy rules.
            pub const FILE_NAME_CHAIN: [Self; 4] = [
                Self::OriginalFileName, Self::InternalName, Self::FileDescription, Self::ProductName,
            ];
            /// The key as stored in the resource (note lowercase `n` in `OriginalFilename`).
            #[must_use]
            pub const fn resource_key(self) -> &'static str {
                match self { $( Self::$var => $key, )* }
            }
            /// The field name used in OS audit events.
            #[must_use]
            pub const fn event_name(self) -> &'static str {
                match self { Self::OriginalFileName => "OriginalFileName", other => other.resource_key() }
            }
        }
    };
}

version_fields! {
    /// `OriginalFilename`: the name the file was built with.
    OriginalFileName => "OriginalFilename",
    /// `InternalName`.
    InternalName => "InternalName",
    /// `FileDescription`.
    FileDescription => "FileDescription",
    /// `ProductName`.
    ProductName => "ProductName",
    /// `CompanyName`.
    CompanyName => "CompanyName",
    /// `FileVersion` (the string form).
    FileVersion => "FileVersion",
    /// `ProductVersion` (the string form).
    ProductVersion => "ProductVersion",
    /// `LegalCopyright`.
    LegalCopyright => "LegalCopyright",
    /// `LegalTrademarks`.
    LegalTrademarks => "LegalTrademarks",
    /// `Comments`.
    Comments => "Comments",
    /// `PrivateBuild`.
    PrivateBuild => "PrivateBuild",
    /// `SpecialBuild`.
    SpecialBuild => "SpecialBuild",
}

/// How [`VersionInfo::selected`] was chosen.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum LanguageSelection {
    /// Matches the first matching `Translation` entry.
    Translation,
    /// US English, Unicode (`040904B0`).
    EnglishUnicode,
    /// Fallback to the first block.
    First,
}

/// The result of [`VersionInfo::effective_file_name`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EffectiveFileName<'a> {
    /// The field the name came from.
    pub field: VersionField,
    /// The value, as stored.
    pub value: &'a str,
}

/// The parsed version resource.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VersionInfo {
    /// `VS_FIXEDFILEINFO`, if present and valid.
    pub fixed: Option<FixedFileInfo>,
    /// Language blocks of the first `StringFileInfo`, at most [`MAX_STRING_TABLES`].
    pub all_langs: Vec<StringTable>,
    /// First [`MAX_TRANSLATIONS`] `VarFileInfo\Translation` entries in file order.
    pub translations: Vec<Translation>,
    /// Index into [`all_langs`](Self::all_langs) of the selected block.
    pub selected: Option<usize>,
    /// How the block was selected.
    pub selection: Option<LanguageSelection>,
    /// Non-fatal problems.
    pub issues: Vec<VersionInfoIssue>,
}

impl VersionInfo {
    /// The selected language block.
    #[must_use]
    pub fn selected_table(&self) -> Option<&StringTable> {
        self.all_langs.get(self.selected?)
    }

    /// The value of `field` in the selected language block, as stored.
    #[must_use]
    pub fn get(&self, field: VersionField) -> Option<&str> {
        self.selected_table()?.get(field.resource_key())
    }

    /// The file version from fixed info, falling back to the `FileVersion` string.
    #[must_use]
    pub fn file_version(&self) -> Option<FileVersionQuad> {
        self.fixed.map(|f| f.file_version).or_else(|| {
            self.get(VersionField::FileVersion)
                .and_then(FileVersionQuad::parse_prefix)
        })
    }

    /// The product version from fixed info, falling back to the `ProductVersion` string.
    #[must_use]
    pub fn product_version(&self) -> Option<FileVersionQuad> {
        self.fixed.map(|f| f.product_version).or_else(|| {
            self.get(VersionField::ProductVersion)
                .and_then(FileVersionQuad::parse_prefix)
        })
    }

    /// Whether the `FileVersion` string parses to a different version than fixed info.
    #[must_use]
    pub fn file_version_mismatch(&self) -> bool {
        mismatch(
            self.fixed.map(|f| f.file_version),
            self.get(VersionField::FileVersion),
        )
    }

    /// Whether the `ProductVersion` string parses to a different version than fixed info.
    #[must_use]
    pub fn product_version_mismatch(&self) -> bool {
        mismatch(
            self.fixed.map(|f| f.product_version),
            self.get(VersionField::ProductVersion),
        )
    }

    /// Walks [`VersionField::FILE_NAME_CHAIN`] from `level` and returns the first non-blank value.
    #[must_use]
    pub fn effective_file_name(&self, level: VersionField) -> Option<EffectiveFileName<'_>> {
        let start = VersionField::FILE_NAME_CHAIN
            .iter()
            .position(|f| *f == level)?;
        VersionField::FILE_NAME_CHAIN
            .iter()
            .skip(start)
            .find_map(|&field| {
                let value = self.get(field)?;
                (!value.trim().is_empty()).then_some(EffectiveFileName { field, value })
            })
    }
}

fn mismatch(fixed: Option<FileVersionQuad>, text: Option<&str>) -> bool {
    matches!((fixed, text.and_then(FileVersionQuad::parse_prefix)), (Some(f), Some(p)) if f != p)
}

fn issue(offset: usize, kind: VersionIssueKind) -> VersionInfoIssue {
    VersionInfoIssue {
        offset: to_u64(offset),
        kind,
    }
}

#[derive(Clone)]
struct Block {
    start: usize,
    end: usize,
    value_len: u16,
    w_type: u16,
    key: String,
    value_start: usize,
}

impl Block {
    fn value<'a>(&self, data: &'a [u8], byte_len: usize) -> &'a [u8] {
        data.get(self.value_start..self.value_start.saturating_add(byte_len).min(self.end))
            .unwrap_or_default()
    }
    fn binary_value_bytes(&self) -> usize {
        usize::from(self.value_len)
    }
    fn binary_children_start(&self) -> usize {
        align4(self.value_start.saturating_add(self.binary_value_bytes()))
            .unwrap_or(usize::MAX)
            .min(self.end)
    }
    fn children_start(&self) -> usize {
        let byte_len = if self.w_type == 0 {
            usize::from(self.value_len)
        } else {
            usize::from(self.value_len).saturating_mul(2)
        };
        align4(self.value_start.saturating_add(byte_len))
            .unwrap_or(usize::MAX)
            .min(self.end)
    }
}

fn read_block(
    data: &[u8],
    start: usize,
    limit: usize,
    issues: &mut Vec<VersionInfoIssue>,
) -> Result<Option<Block>, VersionInfoIssue> {
    let truncated = || issue(start, VersionIssueKind::Truncated);
    let Some(header) =
        bytes(data, start, BLOCK_HEADER).filter(|_| start.saturating_add(BLOCK_HEADER) <= limit)
    else {
        return Err(truncated());
    };
    let len = usize::from(u16_at(header, 0).unwrap_or(0));
    if len == 0 {
        return Ok(None);
    }
    if len < BLOCK_HEADER {
        return Err(truncated());
    }
    let mut end = start.saturating_add(len);
    if end > limit {
        issues.push(issue(start, VersionIssueKind::BlockOverrun));
        end = limit;
    }
    let key_start = start.saturating_add(BLOCK_HEADER);
    let key = utf16_until_nul(data.get(key_start..end).unwrap_or_default());
    if !key.terminated {
        return Err(truncated());
    }
    let value_start = align4(key_start.saturating_add(key.consumed))
        .unwrap_or(usize::MAX)
        .min(end);
    Ok(Some(Block {
        start,
        end,
        value_len: u16_at(header, 2).unwrap_or(0),
        w_type: u16_at(header, 4).unwrap_or(0),
        key: key.text,
        value_start,
    }))
}

fn for_each_child(
    data: &[u8],
    first: usize,
    parent_end: usize,
    issues: &mut Vec<VersionInfoIssue>,
    mut each: impl FnMut(&Block, &mut Vec<VersionInfoIssue>),
) {
    let mut pos = first;
    for _ in 0..MAX_CHILDREN {
        if pos.saturating_add(BLOCK_HEADER) > parent_end {
            return;
        }
        match read_block(data, pos, parent_end, issues) {
            Ok(Some(child)) => {
                each(&child, issues);
                pos = match align4(child.end) {
                    Some(next) if next > pos => next,
                    _ => return,
                };
            }
            Ok(None) => return,
            Err(err) => {
                issues.push(err);
                return;
            }
        }
    }
    issues.push(issue(pos, VersionIssueKind::TooManyChildren));
}

/// Parses a `VS_VERSIONINFO` resource.
pub fn parse_version_info(data: &[u8]) -> Result<VersionInfo, VersionInfoIssue> {
    let mut issues = Vec::new();
    let root = read_block(data, 0, data.len(), &mut issues)?
        .ok_or_else(|| issue(0, VersionIssueKind::Truncated))?;
    if !root.key.eq_ignore_ascii_case(ROOT_KEY) {
        return Err(issue(0, VersionIssueKind::BadRootKey(root.key)));
    }
    // VS_VERSIONINFO's value is always binary VS_FIXEDFILEINFO bytes regardless of wType.
    let value_bytes = root.binary_value_bytes();
    let fixed = if value_bytes == 0 {
        None
    } else {
        let parsed = parse_fixed(root.value(data, value_bytes), root.value_start);
        if parsed.is_none() {
            issues.push(issue(root.value_start, VersionIssueKind::BadFixedInfo));
        }
        parsed
    };
    let (mut string_file_info, mut var_file_info) = (None, None);
    for_each_child(
        data,
        root.binary_children_start(),
        root.end,
        &mut issues,
        |child, issues| {
            let slot = if child.key.eq_ignore_ascii_case("StringFileInfo") {
                &mut string_file_info
            } else if child.key.eq_ignore_ascii_case("VarFileInfo") {
                &mut var_file_info
            } else {
                return;
            };
            if slot.is_some() {
                issues.push(issue(
                    child.start,
                    VersionIssueKind::DuplicateBlock(child.key.clone()),
                ));
            } else {
                *slot = Some(child.clone());
            }
        },
    );
    let all_translations = var_file_info
        .map(|b| translation_pairs(data, &b, &mut issues))
        .unwrap_or_default();
    let mut tables = Vec::new();
    if let Some(b) = string_file_info {
        for_each_child(data, b.children_start(), b.end, &mut issues, |t, _| {
            tables.push(t.clone())
        });
    }
    let keys: Vec<Option<Translation>> = tables.iter().map(|t| parse_table_key(&t.key)).collect();
    let (winner, selection) = select_language(&keys, &all_translations);

    let leading = if winner.is_some_and(|w| w >= MAX_STRING_TABLES) {
        MAX_STRING_TABLES - 1
    } else {
        MAX_STRING_TABLES
    };
    let keep = |i: usize| i < leading || winner == Some(i);
    let (mut all_langs, mut selected) = (Vec::new(), None);
    for (index, (block, translation)) in tables.iter().zip(&keys).enumerate() {
        if !keep(index) {
            continue;
        }
        if winner == Some(index) {
            selected = Some(all_langs.len());
        }
        all_langs.push(decode_table(data, block, *translation, &mut issues));
    }
    if let Some(dropped) = (0..tables.len())
        .find(|&i| !keep(i))
        .and_then(|i| tables.get(i))
    {
        issues.push(issue(dropped.start, VersionIssueKind::TooManyStringTables));
    }
    let translations = all_translations
        .into_iter()
        .take(MAX_TRANSLATIONS)
        .collect();
    Ok(VersionInfo {
        fixed,
        all_langs,
        translations,
        selected,
        selection,
        issues,
    })
}

fn parse_fixed(value: &[u8], offset: usize) -> Option<FixedFileInfo> {
    if value.len() < FIXED_INFO_SIZE || u32_at(value, 0)? != FIXED_SIGNATURE {
        return None;
    }
    let f = |i: usize| u32_at(value, i.saturating_mul(4)).unwrap_or(0);
    Some(FixedFileInfo {
        offset: to_u64(offset),
        struct_version: f(1),
        file_version: FileVersionQuad::from_ms_ls(f(2), f(3)),
        product_version: FileVersionQuad::from_ms_ls(f(4), f(5)),
        file_flags_mask: f(6),
        file_flags: f(7),
        file_os: f(8),
        file_type: f(9),
        file_subtype: f(10),
        file_date: (u64::from(f(11)) << 32) | u64::from(f(12)),
    })
}

fn decode_table(
    data: &[u8],
    table: &Block,
    translation: Option<Translation>,
    issues: &mut Vec<VersionInfoIssue>,
) -> StringTable {
    if translation.is_none() {
        issues.push(issue(
            table.start,
            VersionIssueKind::BadStringTableKey(table.key.clone()),
        ));
    }
    let (mut strings, mut overflow) = (Vec::new(), false);
    for_each_child(data, table.children_start(), table.end, issues, |s, _| {
        if strings.len() >= MAX_STRINGS_PER_TABLE {
            overflow = true;
            return;
        }
        let declared = usize::from(s.value_len).saturating_mul(2);
        strings.push((s.key.clone(), utf16_until_nul(s.value(data, declared)).text));
    });
    if overflow {
        issues.push(issue(table.start, VersionIssueKind::TooManyStrings));
    }
    StringTable {
        offset: to_u64(table.start),
        key: table.key.clone(),
        translation,
        strings,
    }
}

fn translation_pairs(
    data: &[u8],
    block: &Block,
    issues: &mut Vec<VersionInfoIssue>,
) -> Vec<Translation> {
    let (mut pairs, mut seen) = (Vec::new(), false);
    for_each_child(
        data,
        block.children_start(),
        block.end,
        issues,
        |var, issues| {
            if !var.key.eq_ignore_ascii_case("Translation") {
                return;
            }
            if seen {
                issues.push(issue(
                    var.start,
                    VersionIssueKind::DuplicateBlock(var.key.clone()),
                ));
                return;
            }
            seen = true;
            // Var/Translation values are always binary (language, codepage) byte pairs regardless of wType.
            for pair in var.value(data, var.binary_value_bytes()).as_chunks::<4>().0 {
                let (Some(language), Some(code_page)) = (u16_at(pair, 0), u16_at(pair, 2)) else {
                    break;
                };
                pairs.push(Translation {
                    language,
                    code_page,
                });
            }
        },
    );
    pairs
}

fn parse_table_key(key: &str) -> Option<Translation> {
    if key.len() != 8 || !key.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    Some(Translation {
        language: u16::from_str_radix(key.get(0..4)?, 16).ok()?,
        code_page: u16::from_str_radix(key.get(4..8)?, 16).ok()?,
    })
}

fn select_language(
    keys: &[Option<Translation>],
    translations: &[Translation],
) -> (Option<usize>, Option<LanguageSelection>) {
    let mut first_index = BTreeMap::new();
    for (index, key) in keys.iter().enumerate() {
        if let Some(key) = key {
            first_index.entry(*key).or_insert(index);
        }
    }
    let find = |want: Translation| first_index.get(&want).copied();
    if let Some(i) = translations.iter().find_map(|t| find(*t)) {
        return (Some(i), Some(LanguageSelection::Translation));
    }
    if let Some(i) = find(Translation {
        language: LANG_EN_US,
        code_page: CODE_PAGE_UNICODE,
    }) {
        return (Some(i), Some(LanguageSelection::EnglishUnicode));
    }
    if keys.is_empty() {
        (None, None)
    } else {
        (Some(0), Some(LanguageSelection::First))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quad_parsing_order_and_keys() {
        for (input, expected) in [
            (
                "10.0.19041.1 (build.160101-0800)",
                Some(FileVersionQuad(10, 0, 19041, 1)),
            ),
            ("1, 2, 3, 4", Some(FileVersionQuad(1, 2, 3, 4))),
            ("5.812", Some(FileVersionQuad(5, 812, 0, 0))),
            ("  7", Some(FileVersionQuad(7, 0, 0, 0))),
            ("1.2.", Some(FileVersionQuad(1, 2, 0, 0))),
            ("1.2.3.4.5", Some(FileVersionQuad(1, 2, 3, 4))),
            ("v1.2", None),
            ("", None),
            ("70000.1", None),
        ] {
            assert_eq!(FileVersionQuad::parse_prefix(input), expected);
        }
        assert!(FileVersionQuad(10, 0, 2, 0) > FileVersionQuad(9, 9, 9, 9));
        assert!(FileVersionQuad(5, 812, 10240, 0) > FileVersionQuad(5, 812, 9999, 65535));
        assert_eq!(
            FileVersionQuad::from_ms_ls(0x000a_0000, 0x4a61_0001),
            FileVersionQuad(10, 0, 19041, 1)
        );
        assert_eq!(FileVersionQuad(1, 2, 3, 4).to_string(), "1.2.3.4");
        assert_eq!(
            parse_table_key("040904B0"),
            Some(Translation {
                language: 0x0409,
                code_page: 0x04b0
            })
        );
        for bad in ["040904b", "04090+b0", "0409\u{e9}b0"] {
            assert_eq!(parse_table_key(bad), None);
        }
        assert_eq!(
            VersionField::OriginalFileName.resource_key(),
            "OriginalFilename"
        );
        assert_eq!(
            VersionField::OriginalFileName.event_name(),
            "OriginalFileName"
        );
        assert_eq!(VersionField::ProductName.event_name(), "ProductName");
        for bad in [&[][..], &[0, 0, 0, 0, 0, 0], &[3, 0, 0, 0, 0, 0]] {
            assert!(parse_version_info(bad).is_err());
        }
    }

    fn build_block(
        key: &str,
        w_type: u16,
        value_len: u16,
        value: &[u8],
        children: &[Vec<u8>],
    ) -> Vec<u8> {
        let mut out = vec![0u8; 6];
        for u in key.encode_utf16().chain(std::iter::once(0)) {
            out.extend_from_slice(&u.to_le_bytes());
        }
        while !out.len().is_multiple_of(4) {
            out.push(0);
        }
        out.extend_from_slice(value);
        for child in children {
            while !out.len().is_multiple_of(4) {
                out.push(0);
            }
            out.extend_from_slice(child);
        }
        let total = u16::try_from(out.len()).unwrap();
        out[0..2].copy_from_slice(&total.to_le_bytes());
        out[2..4].copy_from_slice(&value_len.to_le_bytes());
        out[4..6].copy_from_slice(&w_type.to_le_bytes());
        out
    }

    #[test]
    fn root_and_translation_blocks_ignore_bogus_text_w_type() {
        let mut fixed = vec![0u8; FIXED_INFO_SIZE];
        fixed[0..4].copy_from_slice(&FIXED_SIGNATURE.to_le_bytes());
        fixed[8..12].copy_from_slice(&0x0002_0001u32.to_le_bytes());
        fixed[12..16].copy_from_slice(&0x0004_0003u32.to_le_bytes());

        let orig_val: Vec<u8> = "tool.exe\0"
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect();
        let orig = build_block("OriginalFilename", 1, 9, &orig_val, &[]);
        let table = build_block("040904B0", 1, 0, &[], &[orig]);
        let sfi = build_block("StringFileInfo", 1, 0, &[], &[table]);

        let mut trans_val = Vec::new();
        trans_val.extend_from_slice(&LANG_EN_US.to_le_bytes());
        trans_val.extend_from_slice(&CODE_PAGE_UNICODE.to_le_bytes());
        // Crafted wType = 1 on both Translation and root VS_VERSION_INFO.
        let trans = build_block("Translation", 1, 4, &trans_val, &[]);
        let vfi = build_block("VarFileInfo", 1, 0, &[], &[trans]);

        let root = build_block(
            ROOT_KEY,
            1,
            u16::try_from(FIXED_INFO_SIZE).unwrap(),
            &fixed,
            &[sfi, vfi],
        );

        let parsed = parse_version_info(&root).unwrap();
        assert_eq!(parsed.file_version(), Some(FileVersionQuad(2, 1, 4, 3)));
        assert_eq!(parsed.get(VersionField::OriginalFileName), Some("tool.exe"));
        assert_eq!(
            parsed.translations,
            vec![Translation {
                language: LANG_EN_US,
                code_page: CODE_PAGE_UNICODE,
            }]
        );
        assert_eq!(parsed.selection, Some(LanguageSelection::Translation));
    }
}
