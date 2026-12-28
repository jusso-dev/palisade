//! ZIP container classification by central directory entry names.

#![forbid(unsafe_code)]

use std::io::{Read, Seek};

use super::name::NameInfo;
use super::source::Source;
use super::{
    Classification, Confidence, FileKind, MAX_ZIP_DIRECTORY, MAX_ZIP_ENTRIES, ParseError,
    ScriptKind,
};
use crate::pe::read::{bytes, u16_at, u32_at, u64_at};

const LOCAL_HEADER: &[u8; 4] = b"PK\x03\x04";
const END_OF_DIRECTORY: &[u8; 4] = b"PK\x05\x06";
const ZIP64_LOCATOR: &[u8; 4] = b"PK\x06\x07";
const ZIP64_END: &[u8; 4] = b"PK\x06\x06";
const DIRECTORY_ENTRY: &[u8; 4] = b"PK\x01\x02";
const SPANNED: &[u8; 4] = b"PK\x07\x08";

const END_LEN: usize = 22;
const MAX_COMMENT: usize = 0xffff;
const ZIP64_LOCATOR_LEN: usize = 20;
const ZIP64_END_LEN: usize = 56;
const DIRECTORY_ENTRY_LEN: usize = 46;
const TAIL_LEN: usize = MAX_COMMENT + END_LEN + ZIP64_END_LEN + ZIP64_LOCATOR_LEN;
const ZIP64_PLAIN_SIZE: u64 = 44;
const UNICODE_PATH: u16 = 0x7075;

pub(super) fn starts_like_zip(head: &[u8]) -> bool {
    [LOCAL_HEADER, END_OF_DIRECTORY, SPANNED]
        .iter()
        .any(|sig| head.starts_with(*sig))
}

#[derive(Debug, Default, Clone, Copy)]
pub(super) struct Entries {
    appx_manifest: bool,
    appx_signature: bool,
    bundle_manifest: bool,
    jar_manifest: bool,
    python_main: bool,
    vba_project: bool,
}

impl Entries {
    fn note_entry(&mut self, name: &[u8], extra: &[u8], scratch: &mut Vec<u8>) -> bool {
        self.note_name(name, scratch);
        let mut rest = extra;
        while !rest.is_empty() {
            let (Some(id), Some(len)) = (u16_at(rest, 0), u16_at(rest, 2)) else {
                return false;
            };
            let Some(body) = bytes(rest, 4, usize::from(len)) else {
                return false;
            };
            if id == UNICODE_PATH
                && let Some(unicode) = body.get(5..)
            {
                self.note_name(unicode, scratch);
            }
            rest = rest.get(4 + usize::from(len)..).unwrap_or_default();
        }
        true
    }

    fn note_name(&mut self, name: &[u8], scratch: &mut Vec<u8>) {
        self.note_with_nul(name);
        if percent_decode_into(name, scratch) {
            let decoded = std::mem::take(scratch);
            self.note_with_nul(&decoded);
            *scratch = decoded;
        }
    }

    fn note_with_nul(&mut self, name: &[u8]) {
        self.note(name);
        if let Some(nul) = name.iter().position(|b| *b == 0) {
            self.note(name.get(..nul).unwrap_or_default());
        }
    }

    fn note(&mut self, mut name: &[u8]) {
        // Strip leading `./`, `.\`, `/`, or `\` prefixes so prefixed member
        // names cannot evade JAR/MSIX/AppX/zipapp/macro classification.
        while let Some(rest) = name
            .strip_prefix(b"./")
            .or_else(|| name.strip_prefix(b".\\"))
            .or_else(|| name.strip_prefix(b"/"))
            .or_else(|| name.strip_prefix(b"\\"))
        {
            name = rest;
        }
        let is = |want: &[u8]| same_name(name, want);
        match name.len() {
            11 => self.python_main |= name == b"__main__.py",
            12 => self.python_main |= name == b"__main__.pyc",
            14 => self.vba_project |= is(b"vbaProject.bin"),
            16 => self.appx_manifest |= is(b"AppxManifest.xml"),
            17 => self.appx_signature |= is(b"AppxSignature.p7x"),
            20 => self.jar_manifest |= is(b"META-INF/MANIFEST.MF"),
            35 => self.bundle_manifest |= is(b"AppxMetadata/AppxBundleManifest.xml"),
            _ => {}
        }
        if !self.vba_project && matches!(name.last(), Some(b'n' | b'N')) {
            self.vba_project = name
                .len()
                .checked_sub(15)
                .filter(|start| *start > 0)
                .and_then(|start| name.get(start..))
                .is_some_and(|tail| same_name(tail, b"/vbaProject.bin"));
        }
    }
}

fn same_name(name: &[u8], want: &[u8]) -> bool {
    let fold = |b: u8| if b == b'\\' { b'/' } else { b };
    name.len() == want.len()
        && name
            .iter()
            .zip(want)
            .all(|(a, b)| fold(*a).eq_ignore_ascii_case(b))
}

fn percent_decode_into(name: &[u8], out: &mut Vec<u8>) -> bool {
    let hex = |b: Option<&u8>| {
        b.and_then(|b| char::from(*b).to_digit(16))
            .and_then(|d| u8::try_from(d).ok())
    };
    let escape = |i: usize| hex(name.get(i + 1)).zip(hex(name.get(i + 2)));
    let Some(first) = name
        .iter()
        .enumerate()
        .position(|(i, b)| *b == b'%' && escape(i).is_some())
    else {
        return false;
    };
    out.clear();
    out.extend_from_slice(name.get(..first).unwrap_or_default());
    let mut i = first;
    while let Some(&b) = name.get(i) {
        match (b == b'%').then(|| escape(i)).flatten() {
            Some((hi, lo)) => {
                out.push(hi << 4 | lo);
                i += 3;
            }
            _ => {
                out.push(b);
                i += 1;
            }
        }
    }
    true
}

pub(super) fn classify<R: Read + Seek + ?Sized>(
    src: &mut Source<'_, R>,
    name: &NameInfo,
    out: &mut Classification,
    behind_shebang: bool,
) -> bool {
    let (entries, error) = match read_entries(src) {
        Ok(found) => found,
        Err(e) if behind_shebang => {
            if matches!(e, ParseError::Io(_) | ParseError::ReadBudgetExceeded) {
                out.parse_error = Some(e);
            }
            return false;
        }
        Err(e) => {
            out.content_kind = FileKind::Zip;
            out.confidence = Confidence::High;
            out.parse_error = Some(e);
            return true;
        }
    };
    if behind_shebang {
        if !entries.python_main || error.is_some() {
            return false;
        }
        out.flags.python_zipapp = true;
        out.content_kind = FileKind::Script(ScriptKind::Python);
        out.confidence = Confidence::High;
        out.parse_error = error;
        return true;
    }
    out.confidence = Confidence::High;
    out.parse_error = error;
    out.flags.macro_capable_container = entries.vba_project;
    out.content_kind = if entries.bundle_manifest {
        out.flags.package_signature_present = entries.appx_signature;
        if name.is_ext(&["appxbundle"]) {
            out.extension_assisted = true;
            FileKind::AppxBundle
        } else {
            FileKind::MsixBundle
        }
    } else if entries.appx_manifest {
        out.flags.package_signature_present = entries.appx_signature;
        if name.is_ext(&["appx"]) {
            out.extension_assisted = true;
            FileKind::Appx
        } else {
            FileKind::Msix
        }
    } else if entries.jar_manifest {
        FileKind::Jar
    } else if entries.python_main && name.is_ext(&["pyz", "pyzw"]) {
        out.flags.python_zipapp = true;
        out.extension_assisted = true;
        FileKind::Script(ScriptKind::Python)
    } else {
        FileKind::Zip
    };
    true
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Directory {
    offset: u64,
    size: u64,
    count: u64,
}

fn read_entries<R: Read + Seek + ?Sized>(
    src: &mut Source<'_, R>,
) -> Result<(Entries, Option<ParseError>), ParseError> {
    let dir = find_directory(src)?;
    walk(src, dir)
}

fn walk<R: Read + Seek + ?Sized>(
    src: &mut Source<'_, R>,
    dir: Directory,
) -> Result<(Entries, Option<ParseError>), ParseError> {
    let cap = to_u64(MAX_ZIP_DIRECTORY);
    let over = dir.size > cap;
    let want = usize::try_from(dir.size.min(cap)).unwrap_or(MAX_ZIP_DIRECTORY);
    let data = src.read_at(dir.offset, want)?;
    let mut entries = Entries::default();
    let mut scratch = Vec::new();
    let cut = |e: ParseError| {
        if over {
            ParseError::ZipDirectoryTruncated
        } else {
            e
        }
    };
    let (mut at, mut seen) = (0_usize, 0_usize);
    let error = loop {
        if at == data.len() {
            break if over {
                Some(ParseError::ZipDirectoryTruncated)
            } else if to_u64(seen) != dir.count {
                Some(ParseError::ZipDirectoryAmbiguous)
            } else {
                None
            };
        }
        if seen >= MAX_ZIP_ENTRIES {
            break Some(ParseError::ZipDirectoryTruncated);
        }
        let rest = data.get(at..).unwrap_or_default();
        let Some(sig) = rest.get(..4) else {
            break Some(cut(ParseError::ZipDirectoryMalformed));
        };
        if sig != DIRECTORY_ENTRY {
            break Some(ParseError::ZipDirectoryAmbiguous);
        }
        let Some(header) = rest.get(..DIRECTORY_ENTRY_LEN) else {
            break Some(cut(ParseError::ZipDirectoryMalformed));
        };
        let field = |off| u16_at(header, off).map_or(0, usize::from);
        let (name_len, extra_len, comment_len) = (field(28), field(30), field(32));
        let name_at = at.saturating_add(DIRECTORY_ENTRY_LEN);
        let Some(name) = bytes(&data, name_at, name_len) else {
            break Some(cut(ParseError::ZipDirectoryMalformed));
        };
        let extra = name_at
            .checked_add(name_len)
            .and_then(|e| bytes(&data, e, extra_len));
        let whole_extra = entries.note_entry(name, extra.unwrap_or_default(), &mut scratch);
        let next = name_at
            .checked_add(name_len)
            .and_then(|n| n.checked_add(extra_len))
            .and_then(|n| n.checked_add(comment_len))
            .filter(|n| *n <= data.len());
        let Some(next) = next else {
            break Some(cut(ParseError::ZipDirectoryMalformed));
        };
        if !whole_extra {
            break Some(ParseError::ZipDirectoryMalformed);
        }
        seen = seen.saturating_add(1);
        at = next;
    };
    Ok((entries, error))
}

fn to_u64(value: usize) -> u64 {
    u64::try_from(value).unwrap_or(u64::MAX)
}

fn find_directory<R: Read + Seek + ?Sized>(
    src: &mut Source<'_, R>,
) -> Result<Directory, ParseError> {
    let tail_start = src.len().saturating_sub(to_u64(TAIL_LEN));
    let tail = src.read_at(tail_start, TAIL_LEN)?;
    let last = |sig: &[u8; 4], from: usize| {
        tail.get(from..)
            .and_then(|t| t.windows(4).rposition(|w| w == sig))
            .map(|i| i + from)
    };
    let end_at = last(END_OF_DIRECTORY, 0).ok_or(ParseError::ZipDirectoryMissing)?;
    let end = bytes(&tail, end_at, END_LEN).ok_or(ParseError::ZipDirectoryAmbiguous)?;
    let comment = u16_at(end, 20).map_or(0, usize::from);
    if end_at + END_LEN + comment != tail.len() {
        return Err(ParseError::ZipDirectoryAmbiguous);
    }
    let nested = (0..end_at).any(|p| {
        bytes(&tail, p, 4) == Some(&END_OF_DIRECTORY[..])
            && u16_at(&tail, p + 20).is_none_or(|c| p + END_LEN + usize::from(c) > end_at)
    });
    if nested {
        return Err(ParseError::ZipDirectoryAmbiguous);
    }
    let end_pos = tail_start + to_u64(end_at);
    let f16 = |off| u16_at(end, off).unwrap_or(0);
    let f32 = |off| u32_at(end, off).unwrap_or(0);
    let (disk, dir_disk, here, total) = (f16(4), f16(6), f16(8), f16(10));
    let (size, offset) = (f32(12), f32(16));

    let locator_at = end_at.checked_sub(ZIP64_LOCATOR_LEN);
    let record_at = locator_at.and_then(|l| l.checked_sub(ZIP64_END_LEN));
    let locator = locator_at
        .and_then(|l| bytes(&tail, l, ZIP64_LOCATOR_LEN))
        .filter(|l| l.get(..4) == Some(&ZIP64_LOCATOR[..]));
    let record = record_at
        .and_then(|r| bytes(&tail, r, ZIP64_END_LEN))
        .filter(|r| r.get(..4) == Some(&ZIP64_END[..]));

    let (dir, next_record) = match (locator, record, record_at) {
        (Some(locator), Some(record), Some(record_at)) => {
            let record_pos = tail_start + to_u64(record_at);
            if u32_at(locator, 4) != Some(0)
                || u32_at(locator, 16) != Some(1)
                || u64_at(locator, 8) != Some(record_pos)
                || u64_at(record, 4) != Some(ZIP64_PLAIN_SIZE)
                || last(ZIP64_END, record_at + 4).is_some()
            {
                return Err(ParseError::ZipDirectoryAmbiguous);
            }
            let g32 = |off| u32_at(record, off).unwrap_or(u32::MAX);
            let g64 = |off| u64_at(record, off).unwrap_or(u64::MAX);
            let dir = Directory {
                offset: g64(48),
                size: g64(40),
                count: g64(32),
            };
            let agrees16 = |v: u16, want: u64| v == u16::MAX || u64::from(v) == want;
            let agrees32 = |v: u32, want: u64| v == u32::MAX || u64::from(v) == want;
            if g32(16) != 0
                || g32(20) != 0
                || g64(24) != dir.count
                || !agrees16(disk, 0)
                || !agrees16(dir_disk, 0)
                || !agrees16(here, dir.count)
                || !agrees16(total, dir.count)
                || !agrees32(size, dir.size)
                || !agrees32(offset, dir.offset)
            {
                return Err(ParseError::ZipDirectoryAmbiguous);
            }
            (dir, record_pos)
        }
        (Some(_), _, _) | (None, Some(_), _) => return Err(ParseError::ZipDirectoryAmbiguous),
        (None, None, _) => {
            if disk != 0 || dir_disk != 0 || here != total {
                return Err(ParseError::ZipDirectoryAmbiguous);
            }
            if total == u16::MAX || size == u32::MAX || offset == u32::MAX {
                return Err(ParseError::ZipDirectoryMalformed);
            }
            (
                Directory {
                    offset: u64::from(offset),
                    size: u64::from(size),
                    count: u64::from(total),
                },
                end_pos,
            )
        }
    };
    if dir.offset.checked_add(dir.size) != Some(next_record) {
        return Err(ParseError::ZipDirectoryAmbiguous);
    }
    Ok(dir)
}
