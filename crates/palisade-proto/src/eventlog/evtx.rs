//! A bounded reader for exported event-log files (`.evtx`), for imports
//! (#73).
//!
//! An exported log is a 4 KiB file header followed by 64 KiB chunks. Each
//! chunk holds records, and each record is binary XML ("BinXML"): a token
//! stream that usually instantiates a template defined in the same chunk
//! with the record's substitution values. This reader renders every record
//! back to the event XML the OS would render for it, and [`decode`] reads
//! that, exactly as the agent reads the OS's rendering (#58). There is one
//! decoder, so an imported record maps the same as a live one.
//!
//! The input is untrusted. Nothing here indexes without a bounds check,
//! and everything is capped:
//!
//! - the file: at most [`Limits::max_file`] bytes, the `ElfFile` header
//!   (major version 3) with a matching CRC-32 unless the header says it
//!   has none;
//! - each chunk: the `ElfChnk` magic, its header and records CRC-32s
//!   (unless it says it has none), and records only below its
//!   free-space offset. A bad chunk is reported and skipped; the reader
//!   goes on with the next;
//! - each record: its magic, a size that fits the chunk and matches its
//!   trailing copy, at most [`MAX_NESTING`] levels of templates and
//!   embedded fragments, at most [`Limits::max_nodes`] elements and text
//!   pieces, and rendered XML no larger than [`decode::MAX_XML`]. A
//!   record that breaks one is reported and skipped;
//! - the whole file: at most [`Limits::max_records`] records.
//!
//! Fail closed (ADR 0018): a value this reader does not render exactly
//! (array substitutions, handles, embedded raw XML, a value whose size does
//! not match its type) makes the record an error, never a guess. A string
//! with an unpaired UTF-16 surrogate, or with a control character XML
//! cannot carry, has that character replaced with U+FFFD, and its record
//! is still read.
//!
//! The layout is the one the OS documents for its event-log file format;
//! [`fixture`] writes small files in it, for tests and fuzz seeds.

#![forbid(unsafe_code)]

use std::fmt;
use std::fmt::Write as _;

use super::decode::{self, Decoded};
use crate::events::Timestamp;

/// The file header block's size.
pub const HEADER_SIZE: usize = 4096;
/// A chunk's size.
pub const CHUNK_SIZE: usize = 65_536;
/// A chunk header's size: records start here.
pub const CHUNK_HEADER_SIZE: usize = 512;
/// A record header's size.
const RECORD_HEADER_SIZE: usize = 24;
/// The deepest nesting of template instances and embedded fragments.
pub const MAX_NESTING: usize = 8;

const FILE_MAGIC: &[u8; 8] = b"ElfFile\0";
const CHUNK_MAGIC: &[u8; 8] = b"ElfChnk\0";
const RECORD_MAGIC: [u8; 4] = [0x2a, 0x2a, 0, 0];
/// The header flag saying there are no CRC-32s.
const NO_CRC32: u32 = 0x4;

/// What a read may cost.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    /// The largest file read, in bytes.
    pub max_file: usize,
    /// The most records read from one file. Records past it are not read,
    /// and [`Records::truncated`] says so.
    pub max_records: usize,
    /// The most elements and text pieces one record may render.
    pub max_nodes: usize,
}

impl Limits {
    /// The defaults: 512 MiB, a million records, 4,096 nodes a record.
    pub const DEFAULT: Self = Self {
        max_file: 512 * 1024 * 1024,
        max_records: 1_000_000,
        max_nodes: 4096,
    };
}

impl Default for Limits {
    fn default() -> Self {
        Self::DEFAULT
    }
}

/// Why a file cannot be read at all.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FileError {
    /// Larger than [`Limits::max_file`].
    TooLarge(usize),
    /// Not an event-log file: no `ElfFile` header.
    NotEvtx,
    /// A file format version this reader does not know.
    Version(u16, u16),
    /// The header's CRC-32 does not match.
    HeaderChecksum,
}

impl fmt::Display for FileError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooLarge(n) => write!(f, "{n} bytes is larger than an import accepts"),
            Self::NotEvtx => f.write_str("not an exported event-log file"),
            Self::Version(major, minor) => {
                write!(f, "event-log file version {major}.{minor} is not supported")
            }
            Self::HeaderChecksum => f.write_str("the file header's checksum does not match"),
        }
    }
}

impl std::error::Error for FileError {}

/// Why a chunk or a record was skipped.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RecordError {
    /// The chunk at this index is damaged; none of its records were read.
    Chunk(usize, &'static str),
    /// A record of this chunk is damaged; the rest of the chunk was not
    /// read, because the next record's start is not known.
    Layout(usize, &'static str),
    /// The record with this ID could not be rendered.
    Render(u64, String),
    /// The record with this ID rendered, but [`decode`] refused it.
    Decode(u64, decode::DecodeError),
}

impl fmt::Display for RecordError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Chunk(i, why) => write!(f, "chunk {i}: {why}"),
            Self::Layout(i, why) => write!(f, "chunk {i}: a record is damaged: {why}"),
            Self::Render(id, why) => write!(f, "record {id}: {why}"),
            Self::Decode(id, e) => write!(f, "record {id}: {e}"),
        }
    }
}

impl std::error::Error for RecordError {}

/// One record, rendered and decoded.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Rendered {
    /// The record's ID in the file.
    pub record_id: u64,
    /// The rendered event XML.
    pub xml: String,
    /// What [`decode`] made of it.
    pub decoded: Decoded,
}

/// The records of a file, in file order.
#[derive(Debug)]
pub struct Records<'a> {
    data: &'a [u8],
    limits: Limits,
    chunk: usize,
    chunks: usize,
    /// The chunk being read and the next record's offset in it.
    current: Option<(usize, usize, usize)>,
    read: usize,
    truncated: bool,
}

/// Opens an exported event-log file.
///
/// # Errors
///
/// [`FileError`] if the file is too large or its header is not a valid
/// event-log file header.
pub fn open(data: &[u8], limits: Limits) -> Result<Records<'_>, FileError> {
    if data.len() > limits.max_file {
        return Err(FileError::TooLarge(data.len()));
    }
    let header = data.get(..HEADER_SIZE).ok_or(FileError::NotEvtx)?;
    if header.get(..8) != Some(FILE_MAGIC.as_slice()) {
        return Err(FileError::NotEvtx);
    }
    let minor = u16_at(header, 36).ok_or(FileError::NotEvtx)?;
    let major = u16_at(header, 38).ok_or(FileError::NotEvtx)?;
    if major != 3 {
        return Err(FileError::Version(major, minor));
    }
    let block = u16_at(header, 40).ok_or(FileError::NotEvtx)?;
    if usize::from(block) != HEADER_SIZE {
        return Err(FileError::NotEvtx);
    }
    let flags = u32_at(header, 120).ok_or(FileError::NotEvtx)?;
    let stored = u32_at(header, 124).ok_or(FileError::NotEvtx)?;
    if flags & NO_CRC32 == 0 && header.get(..120).map(crc32) != Some(stored) {
        return Err(FileError::HeaderChecksum);
    }
    let body = data.len().saturating_sub(HEADER_SIZE);
    // A partial chunk at the end is counted as a chunk, and reported.
    Ok(Records {
        data,
        limits,
        chunk: 0,
        chunks: body.div_ceil(CHUNK_SIZE),
        current: None,
        read: 0,
        truncated: false,
    })
}

impl Records<'_> {
    /// Whether [`Limits::max_records`] stopped the read early.
    #[must_use]
    pub const fn truncated(&self) -> bool {
        self.truncated
    }

    /// The number of chunks in the file.
    #[must_use]
    pub const fn chunks(&self) -> usize {
        self.chunks
    }

    /// Opens the next chunk, or reports why it cannot be read.
    fn next_chunk(&mut self) -> Option<Result<(), RecordError>> {
        if self.chunk >= self.chunks {
            return None;
        }
        let index = self.chunk;
        self.chunk += 1;
        let start = HEADER_SIZE.saturating_add(index.saturating_mul(CHUNK_SIZE));
        let Some(chunk) = self.data.get(start..start.saturating_add(CHUNK_SIZE)) else {
            return Some(Err(RecordError::Chunk(index, "truncated")));
        };
        if chunk.get(..8) != Some(CHUNK_MAGIC.as_slice()) {
            // An unused chunk at the end of a log is all zeros.
            if chunk.iter().all(|b| *b == 0) {
                return Some(Ok(()));
            }
            return Some(Err(RecordError::Chunk(index, "no chunk signature")));
        }
        let (Some(free), Some(data_crc), Some(flags), Some(header_crc)) = (
            u32_at(chunk, 48),
            u32_at(chunk, 52),
            u32_at(chunk, 120),
            u32_at(chunk, 124),
        ) else {
            return Some(Err(RecordError::Chunk(index, "truncated header")));
        };
        let free = usize::try_from(free).unwrap_or(usize::MAX);
        if !(CHUNK_HEADER_SIZE..=CHUNK_SIZE).contains(&free) {
            return Some(Err(RecordError::Chunk(index, "bad free-space offset")));
        }
        if flags & NO_CRC32 == 0 {
            let mut c = Crc32::new();
            c.update(chunk.get(..120).unwrap_or_default());
            c.update(chunk.get(128..CHUNK_HEADER_SIZE).unwrap_or_default());
            if c.finish() != header_crc {
                return Some(Err(RecordError::Chunk(index, "header checksum mismatch")));
            }
            if chunk.get(CHUNK_HEADER_SIZE..free).map(crc32) != Some(data_crc) {
                return Some(Err(RecordError::Chunk(index, "records checksum mismatch")));
            }
        }
        self.current = Some((index, CHUNK_HEADER_SIZE, free));
        Some(Ok(()))
    }

    /// Reads the next record of the current chunk, if there is one.
    fn next_record(&mut self) -> Option<Result<Rendered, RecordError>> {
        let (index, at, free) = self.current?;
        let start = HEADER_SIZE.saturating_add(index.saturating_mul(CHUNK_SIZE));
        let chunk = self.data.get(start..start.saturating_add(CHUNK_SIZE))?;
        let layout = |why| Some(Err(RecordError::Layout(index, why)));
        // The end of the records, or zero padding up to the free-space
        // offset (archived logs pad the rest of a chunk with zeros).
        if at >= free
            || chunk
                .get(at..free)
                .is_some_and(|rest| rest.iter().all(|b| *b == 0))
        {
            self.current = None;
            return None;
        }
        if at.saturating_add(RECORD_HEADER_SIZE) > free {
            self.current = None;
            return layout("a record header is cut short");
        }
        if chunk.get(at..at + 4) != Some(RECORD_MAGIC.as_slice()) {
            self.current = None;
            return layout("no record signature");
        }
        let (Some(size), Some(record_id)) = (u32_at(chunk, at + 4), u64_at(chunk, at + 8)) else {
            self.current = None;
            return layout("truncated header");
        };
        let size = usize::try_from(size).unwrap_or(usize::MAX);
        let end = at.saturating_add(size);
        if size < RECORD_HEADER_SIZE + 4 || end > free {
            self.current = None;
            return layout("bad size");
        }
        if u32_at(chunk, end - 4).and_then(|s| usize::try_from(s).ok()) != Some(size) {
            self.current = None;
            return layout("size copy mismatch");
        }
        self.current = Some((index, end, free));
        if self.read >= self.limits.max_records {
            self.truncated = true;
            self.current = None;
            self.chunk = self.chunks;
            return None;
        }
        self.read += 1;
        let mut r = Renderer {
            chunk,
            nodes: 0,
            max_nodes: self.limits.max_nodes,
            bytes: 0,
        };
        let roots = match r.stream(at + RECORD_HEADER_SIZE, end - 4, None, 0) {
            Ok(n) => n,
            Err(e) => return Some(Err(RecordError::Render(record_id, e.0))),
        };
        let mut xml = String::new();
        if let Err(e) = write_nodes(&mut xml, &roots) {
            return Some(Err(RecordError::Render(record_id, e.0)));
        }
        Some(match decode::decode(xml.as_bytes()) {
            Ok(decoded) => Ok(Rendered {
                record_id,
                xml,
                decoded,
            }),
            Err(e) => Err(RecordError::Decode(record_id, e)),
        })
    }
}

impl Iterator for Records<'_> {
    type Item = Result<Rendered, RecordError>;

    fn next(&mut self) -> Option<Self::Item> {
        loop {
            if self.current.is_some() {
                if let Some(r) = self.next_record() {
                    return Some(r);
                }
                continue;
            }
            match self.next_chunk()? {
                Ok(()) => {}
                Err(e) => return Some(Err(e)),
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Bytes
// ---------------------------------------------------------------------------

fn u16_at(b: &[u8], at: usize) -> Option<u16> {
    let s = b.get(at..at.checked_add(2)?)?;
    Some(u16::from_le_bytes(s.try_into().ok()?))
}

fn u32_at(b: &[u8], at: usize) -> Option<u32> {
    let s = b.get(at..at.checked_add(4)?)?;
    Some(u32::from_le_bytes(s.try_into().ok()?))
}

fn u64_at(b: &[u8], at: usize) -> Option<u64> {
    let s = b.get(at..at.checked_add(8)?)?;
    Some(u64::from_le_bytes(s.try_into().ok()?))
}

/// The CRC-32 (IEEE 802.3, reflected) the file format uses.
#[derive(Clone, Copy, Debug)]
pub struct Crc32(u32);

const CRC_TABLE: [u32; 256] = {
    let mut t = [0_u32; 256];
    let mut i = 0;
    while i < 256 {
        #[allow(clippy::cast_possible_truncation, reason = "i is below 256")]
        let mut c = i as u32;
        let mut k = 0;
        while k < 8 {
            c = if c & 1 == 1 {
                0xedb8_8320 ^ (c >> 1)
            } else {
                c >> 1
            };
            k += 1;
        }
        #[allow(clippy::indexing_slicing, reason = "i is below 256")]
        {
            t[i] = c;
        }
        i += 1;
    }
    t
};

impl Crc32 {
    /// A new checksum.
    #[must_use]
    pub const fn new() -> Self {
        Self(0xffff_ffff)
    }

    /// Adds `data`.
    pub fn update(&mut self, data: &[u8]) {
        for b in data {
            let i = usize::from(self.0.to_le_bytes()[0] ^ *b);
            self.0 = CRC_TABLE.get(i).copied().unwrap_or(0) ^ (self.0 >> 8);
        }
    }

    /// The checksum.
    #[must_use]
    pub const fn finish(self) -> u32 {
        !self.0
    }
}

impl Default for Crc32 {
    fn default() -> Self {
        Self::new()
    }
}

/// The CRC-32 of `data`.
#[must_use]
pub fn crc32(data: &[u8]) -> u32 {
    let mut c = Crc32::new();
    c.update(data);
    c.finish()
}

// ---------------------------------------------------------------------------
// BinXML
// ---------------------------------------------------------------------------

#[derive(Debug)]
struct RenderError(String);

fn fail<T>(why: impl Into<String>) -> Result<T, RenderError> {
    Err(RenderError(why.into()))
}

/// A rendered node.
#[derive(Clone, Debug)]
enum Node {
    Element(Element),
    Text(String),
}

#[derive(Clone, Debug, Default)]
struct Element {
    name: String,
    attrs: Vec<(String, String)>,
    children: Vec<Node>,
}

/// One substitution value of a template instance.
#[derive(Clone, Copy, Debug)]
struct Value<'a> {
    kind: u8,
    bytes: &'a [u8],
    /// Where `bytes` start in the chunk, for embedded fragments.
    at: usize,
}

const NULL: u8 = 0x00;
const BINXML: u8 = 0x21;

/// An element being built.
struct Open {
    element: Element,
    /// The template value it depends on: left out when that is null.
    dependency: Option<u16>,
    /// The start tag is closed: values are content, not attribute text.
    started: bool,
    /// The attribute being read: its name, value, and whether every part of
    /// it so far was a null optional substitution.
    attr: Option<(String, String, bool)>,
}

impl Open {
    fn finish_attr(&mut self) {
        if let Some((name, value, only_null)) = self.attr.take()
            && !(only_null && value.is_empty())
        {
            self.element.attrs.push((name, value));
        }
    }
}

struct Renderer<'a> {
    chunk: &'a [u8],
    nodes: usize,
    max_nodes: usize,
    /// Text bytes kept so far, against [`decode::MAX_XML`].
    bytes: usize,
}

/// A cursor over the chunk.
struct Cursor<'a> {
    chunk: &'a [u8],
    at: usize,
}

impl<'a> Cursor<'a> {
    fn u8(&mut self) -> Result<u8, RenderError> {
        let v = *self
            .chunk
            .get(self.at)
            .ok_or_else(|| RenderError("truncated".into()))?;
        self.at += 1;
        Ok(v)
    }

    fn u16(&mut self) -> Result<u16, RenderError> {
        let v = u16_at(self.chunk, self.at).ok_or_else(|| RenderError("truncated".into()))?;
        self.at += 2;
        Ok(v)
    }

    fn u32(&mut self) -> Result<u32, RenderError> {
        let v = u32_at(self.chunk, self.at).ok_or_else(|| RenderError("truncated".into()))?;
        self.at += 4;
        Ok(v)
    }

    fn skip(&mut self, n: usize) -> Result<(), RenderError> {
        let to = self
            .at
            .checked_add(n)
            .filter(|to| *to <= self.chunk.len())
            .ok_or_else(|| RenderError("truncated".into()))?;
        self.at = to;
        Ok(())
    }

    fn bytes(&mut self, n: usize) -> Result<&'a [u8], RenderError> {
        let from = self.at;
        self.skip(n)?;
        let chunk: &'a [u8] = self.chunk;
        chunk
            .get(from..self.at)
            .ok_or_else(|| RenderError("truncated".into()))
    }
}

/// Reads UTF-16LE text, dropping trailing NULs and an odd last byte.
fn utf16(bytes: &[u8]) -> String {
    let units: Vec<u16> = bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|p| u16::from_le_bytes(*p))
        .collect();
    let end = units.iter().rposition(|u| *u != 0).map_or(0, |i| i + 1);
    String::from_utf16_lossy(units.get(..end).unwrap_or_default())
}

impl<'a> Renderer<'a> {
    fn count(&mut self) -> Result<(), RenderError> {
        self.nodes += 1;
        if self.nodes > self.max_nodes {
            return fail(format!("more than {} nodes", self.max_nodes));
        }
        Ok(())
    }

    /// Charges `n` bytes of kept text (names, attribute values, content)
    /// to the record's budget, before they are kept.
    fn charge(&mut self, n: usize) -> Result<(), RenderError> {
        self.bytes = self.bytes.saturating_add(n);
        if self.bytes > decode::MAX_XML {
            return fail(format!("renders to more than {} bytes", decode::MAX_XML));
        }
        Ok(())
    }

    /// The name at chunk offset `offset`.
    fn name(&self, offset: u32) -> Result<String, RenderError> {
        let at = usize::try_from(offset).map_err(|_| RenderError("bad name offset".into()))?;
        let len = u16_at(self.chunk, at.saturating_add(6))
            .ok_or_else(|| RenderError("bad name offset".into()))?;
        let from = at + 8;
        let bytes = self
            .chunk
            .get(from..from + usize::from(len) * 2)
            .ok_or_else(|| RenderError("bad name".into()))?;
        let name = utf16(bytes);
        if name.is_empty()
            || !name
                .chars()
                .all(|c| c.is_alphanumeric() || matches!(c, '_' | '-' | '.' | ':'))
        {
            return fail("bad name");
        }
        Ok(name)
    }

    /// Reads a name reference, skipping the name when it is stored right
    /// after the reference.
    fn name_ref(&mut self, c: &mut Cursor<'a>) -> Result<String, RenderError> {
        let offset = c.u32()?;
        let name = self.name(offset)?;
        // A name is written twice for an element, once for an attribute.
        self.charge(name.len().saturating_mul(2).saturating_add(4))?;
        if usize::try_from(offset).ok() == Some(c.at) {
            let len = u16_at(self.chunk, c.at + 6).unwrap_or(0);
            c.skip(8 + usize::from(len) * 2 + 2)?;
        }
        Ok(name)
    }

    /// Renders the token stream in `[from, to)`. `values` are the template
    /// instance's values when the stream is a template definition (whose
    /// element starts carry a dependency).
    fn stream(
        &mut self,
        from: usize,
        to: usize,
        values: Option<&[Value<'_>]>,
        depth: usize,
    ) -> Result<Vec<Node>, RenderError> {
        if depth > MAX_NESTING {
            return fail("nested too deeply");
        }
        let chunk = self
            .chunk
            .get(..to)
            .ok_or_else(|| RenderError("truncated".into()))?;
        let mut c = Cursor { chunk, at: from };
        let mut roots: Vec<Node> = Vec::new();
        let mut stack: Vec<Open> = Vec::new();
        while c.at < to {
            let token = c.u8()?;
            match token {
                0x00 => break,
                0x0c => {
                    let nodes = self.instance(&mut c, depth)?;
                    for n in nodes {
                        attach(&mut stack, &mut roots, n, values)?;
                    }
                }
                0x01 | 0x41 => {
                    self.count()?;
                    let dependency = match values {
                        Some(_) => Some(c.u16()?).filter(|d| *d != 0xffff),
                        None => None,
                    };
                    c.u32()?; // data size
                    let name = self.name_ref(&mut c)?;
                    if token == 0x41 {
                        c.u32()?; // attribute list size
                    }
                    if stack.len() >= 64 {
                        return fail("elements nested too deeply");
                    }
                    stack.push(Open {
                        element: Element {
                            name,
                            ..Element::default()
                        },
                        dependency,
                        started: false,
                        attr: None,
                    });
                }
                0x02 => {
                    let top = open_tag(&mut stack)?;
                    top.finish_attr();
                    top.started = true;
                }
                0x03 | 0x04 => {
                    let mut top = stack
                        .pop()
                        .ok_or_else(|| RenderError("unbalanced".into()))?;
                    if token == 0x03 && top.started {
                        return fail("empty close after start close");
                    }
                    if token == 0x04 && !top.started {
                        return fail("end before start close");
                    }
                    top.finish_attr();
                    let left_out = match (top.dependency, values) {
                        (Some(d), Some(v)) => v.get(usize::from(d)).is_none_or(|v| v.kind == NULL),
                        _ => false,
                    };
                    if !left_out {
                        attach(&mut stack, &mut roots, Node::Element(top.element), values)?;
                    }
                }
                0x05 | 0x45 => {
                    let kind = c.u8()?;
                    let text = match kind {
                        0x01 => {
                            let n = c.u16()?;
                            utf16(c.bytes(usize::from(n) * 2)?)
                        }
                        _ => return fail(format!("value token of type {kind:#04x}")),
                    };
                    self.text(&mut stack, text, false)?;
                }
                0x06 | 0x46 => {
                    let name = self.name_ref(&mut c)?;
                    let top = open_tag(&mut stack)?;
                    top.finish_attr();
                    top.attr = Some((name, String::new(), true));
                }
                0x07 | 0x47 => {
                    let n = c.u16()?;
                    let text = utf16(c.bytes(usize::from(n) * 2)?);
                    self.text(&mut stack, text, false)?;
                }
                0x08 | 0x48 => {
                    let code = c.u16()?;
                    let ch = char::from_u32(u32::from(code)).unwrap_or('\u{fffd}');
                    self.text(&mut stack, ch.to_string(), false)?;
                }
                0x09 | 0x49 => {
                    let name = self.name_ref(&mut c)?;
                    let ch = match name.as_str() {
                        "amp" => '&',
                        "lt" => '<',
                        "gt" => '>',
                        "quot" => '"',
                        "apos" => '\'',
                        _ => return fail("undefined entity"),
                    };
                    self.text(&mut stack, ch.to_string(), false)?;
                }
                0x0a => {
                    self.name_ref(&mut c)?;
                }
                0x0b => {
                    let n = c.u16()?;
                    c.skip(usize::from(n) * 2)?;
                }
                0x0d | 0x0e => {
                    let index = c.u16()?;
                    c.u8()?; // the declared type; the value's own is used
                    let Some(values) = values else {
                        return fail("substitution outside a template");
                    };
                    let optional = token == 0x0e;
                    match values.get(usize::from(index)) {
                        None => self.text(&mut stack, String::new(), optional)?,
                        Some(v) if v.kind == NULL => {
                            self.text(&mut stack, String::new(), optional)?;
                        }
                        Some(v) if v.kind == BINXML => {
                            if stack.last().is_some_and(|t| !t.started) {
                                return fail("a fragment in an attribute");
                            }
                            let end = v.at + v.bytes.len();
                            for n in self.stream(v.at, end, None, depth + 1)? {
                                attach(&mut stack, &mut roots, n, Some(values))?;
                            }
                        }
                        Some(v) => {
                            let text = render_value(*v)?;
                            self.text(&mut stack, text, false)?;
                        }
                    }
                }
                0x0f => c.skip(3)?,
                _ => return fail(format!("unknown token {token:#04x}")),
            }
        }
        if !stack.is_empty() {
            return fail("unclosed element");
        }
        Ok(roots)
    }

    /// Adds text to the open element: to its attribute being read, or as
    /// content. `null` marks text from a null optional substitution.
    fn text(&mut self, stack: &mut [Open], text: String, null: bool) -> Result<(), RenderError> {
        let Some(top) = stack.last_mut() else {
            // Text outside any element is whitespace in practice; drop it.
            return Ok(());
        };
        // Escaping at most sextuples a character (`"` becomes `&quot;`).
        self.charge(text.len().saturating_mul(6))?;
        if let Some((_, value, only_null)) = top.attr.as_mut() {
            value.push_str(&text);
            *only_null &= null;
            return Ok(());
        }
        if !top.started {
            return fail("content inside a start tag");
        }
        if text.is_empty() {
            return Ok(());
        }
        self.count()?;
        match top.element.children.last_mut() {
            Some(Node::Text(t)) => t.push_str(&text),
            _ => top.element.children.push(Node::Text(text)),
        }
        Ok(())
    }

    /// Reads a template instance at the cursor and renders it.
    fn instance(&mut self, c: &mut Cursor<'a>, depth: usize) -> Result<Vec<Node>, RenderError> {
        c.u8()?;
        c.u32()?; // template ID
        let def = usize::try_from(c.u32()?).map_err(|_| RenderError("bad template".into()))?;
        if def == c.at {
            // The definition is stored here: skip it.
            let size =
                u32_at(self.chunk, def + 20).ok_or_else(|| RenderError("bad template".into()))?;
            c.skip(24 + usize::try_from(size).map_err(|_| RenderError("bad template".into()))?)?;
        }
        let size = u32_at(self.chunk, def.saturating_add(20))
            .and_then(|s| usize::try_from(s).ok())
            .ok_or_else(|| RenderError("bad template".into()))?;
        let body = def + 24;
        let body_end = body
            .checked_add(size)
            .filter(|e| *e <= self.chunk.len())
            .ok_or_else(|| RenderError("bad template".into()))?;
        let count = usize::try_from(c.u32()?).map_err(|_| RenderError("too many values".into()))?;
        if count > 1024 {
            return fail("too many values");
        }
        let mut descriptors = Vec::with_capacity(count);
        for _ in 0..count {
            let size = c.u16()?;
            let kind = c.u8()?;
            c.u8()?;
            descriptors.push((size, kind));
        }
        let mut values = Vec::with_capacity(count);
        for (size, kind) in descriptors {
            let at = c.at;
            let bytes = c.bytes(usize::from(size))?;
            // Only an explicit null, or empty text, binary or BinXML, is
            // absent; an empty fixed-width value fails when it is rendered.
            let kind = if size == 0 && matches!(kind, 0x01 | 0x02 | 0x0e | BINXML) {
                NULL
            } else {
                kind
            };
            values.push(Value { kind, bytes, at });
        }
        self.stream(body, body_end, Some(&values), depth + 1)
    }
}

fn open_tag(stack: &mut [Open]) -> Result<&mut Open, RenderError> {
    match stack.last_mut() {
        Some(top) if !top.started => Ok(top),
        _ => fail("attribute outside a start tag"),
    }
}

fn attach(
    stack: &mut [Open],
    roots: &mut Vec<Node>,
    node: Node,
    _values: Option<&[Value<'_>]>,
) -> Result<(), RenderError> {
    match stack.last_mut() {
        Some(top) => {
            if !top.started {
                return fail("content inside a start tag");
            }
            match (top.element.children.last_mut(), node) {
                (Some(Node::Text(t)), Node::Text(more)) => t.push_str(&more),
                (_, n) => top.element.children.push(n),
            }
        }
        None => roots.push(node),
    }
    Ok(())
}

/// The text the OS renders for a value.
fn render_value(v: Value<'_>) -> Result<String, RenderError> {
    let b = v.bytes;
    let fixed = |n: usize| -> Result<&[u8], RenderError> {
        if b.len() == n {
            Ok(b)
        } else {
            fail(format!(
                "a value of type {:#04x} with {} bytes",
                v.kind,
                b.len()
            ))
        }
    };
    let le = |n: usize| -> Result<u64, RenderError> {
        let s = fixed(n)?;
        let mut a = [0_u8; 8];
        for (d, s) in a.iter_mut().zip(s) {
            *d = *s;
        }
        Ok(u64::from_le_bytes(a))
    };
    Ok(match v.kind {
        0x01 => utf16(b),
        0x02 => {
            // The code page is not known: only ASCII is read exactly.
            let end = b.iter().rposition(|x| *x != 0).map_or(0, |i| i + 1);
            let t = b.get(..end).unwrap_or_default();
            if !t.is_ascii() {
                return fail("ANSI text outside ASCII, in an unknown code page");
            }
            String::from_utf8_lossy(t).into_owned()
        }
        0x03 => i8::from_le_bytes([fixed(1)?.first().copied().unwrap_or(0)]).to_string(),
        0x04 => le(1)?.to_string(),
        0x05 => i16::from_le_bytes(u16::try_from(le(2)?).unwrap_or(0).to_le_bytes()).to_string(),
        0x06 => le(2)?.to_string(),
        0x07 => i32::from_le_bytes(u32::try_from(le(4)?).unwrap_or(0).to_le_bytes()).to_string(),
        0x08 => le(4)?.to_string(),
        0x09 => i64::from_le_bytes(le(8)?.to_le_bytes()).to_string(),
        0x0a => le(8)?.to_string(),
        0x0d => match le(4)? {
            0 => "false".to_owned(),
            1 => "true".to_owned(),
            n => n.to_string(),
        },
        0x0e => {
            let mut s = String::with_capacity(b.len() * 2);
            for x in b {
                let _ = write!(s, "{x:02X}");
            }
            s
        }
        0x0f => guid(fixed(16)?),
        0x10 => match b.len() {
            4 => format!("{:#x}", le(4)?),
            _ => format!("{:#x}", le(8)?),
        },
        0x11 => filetime(le(8)?)?,
        0x12 => systime(fixed(16)?)?,
        0x13 => sid(b)?,
        0x14 => format!("{:#x}", le(4)?),
        0x15 => format!("{:#x}", le(8)?),
        k => return fail(format!("values of type {k:#04x} are not read")),
    })
}

fn guid(b: &[u8]) -> String {
    const ORDER: [usize; 16] = [3, 2, 1, 0, 5, 4, 7, 6, 8, 9, 10, 11, 12, 13, 14, 15];
    let mut s = String::with_capacity(38);
    s.push('{');
    for (i, idx) in ORDER.iter().enumerate() {
        if matches!(i, 4 | 6 | 8 | 10) {
            s.push('-');
        }
        let _ = write!(s, "{:02X}", b.get(*idx).copied().unwrap_or(0));
    }
    s.push('}');
    s
}

/// 100-ns intervals from 1601-01-01 to 1970-01-01.
const FILETIME_UNIX: u64 = 116_444_736_000_000_000;

fn filetime(ft: u64) -> Result<String, RenderError> {
    let micros = i64::try_from(ft / 10).map_err(|_| RenderError("bad time".into()))?
        - i64::try_from(FILETIME_UNIX / 10).unwrap_or(0);
    let t = Timestamp::from_unix_micros(micros).ok_or_else(|| RenderError("bad time".into()))?;
    let s = t.to_string();
    // Keep the seventh digit the OS writes (100 ns).
    let tenth = ft % 10;
    Ok(match s.strip_suffix('Z') {
        Some(body) => format!("{body}{tenth}Z"),
        None => s,
    })
}

fn systime(b: &[u8]) -> Result<String, RenderError> {
    let f = |i: usize| u16_at(b, i * 2).unwrap_or(0);
    let (y, mo, d, h, mi, s, ms) = (f(0), f(1), f(3), f(4), f(5), f(6), f(7));
    if ms > 999 {
        return fail("bad time");
    }
    let text = format!("{y:04}-{mo:02}-{d:02}T{h:02}:{mi:02}:{s:02}.{ms:03}Z");
    Timestamp::parse_utc(&text).map_err(|_| RenderError("bad time".into()))?;
    Ok(text)
}

fn sid(b: &[u8]) -> Result<String, RenderError> {
    let revision = b
        .first()
        .copied()
        .ok_or_else(|| RenderError("bad SID".into()))?;
    let count = usize::from(b.get(1).copied().unwrap_or(0));
    if b.len() != 8 + count * 4 || count > 15 {
        return fail("bad SID");
    }
    let mut authority = 0_u64;
    for x in b.get(2..8).unwrap_or_default() {
        authority = (authority << 8) | u64::from(*x);
    }
    let mut s = format!("S-{revision}-{authority}");
    for i in 0..count {
        let _ = write!(s, "-{}", u32_at(b, 8 + i * 4).unwrap_or(0));
    }
    Ok(s)
}

// ---------------------------------------------------------------------------
// XML text
// ---------------------------------------------------------------------------

fn push_escaped(out: &mut String, text: &str, attr: bool) {
    for ch in text.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' if attr => out.push_str("&quot;"),
            '\t' | '\n' | '\r' => out.push(ch),
            // Characters XML 1.0 excludes: C0 controls other than tab, line
            // feed and carriage return, surrogates (never in a `char`), and
            // U+FFFE and U+FFFF.
            c if u32::from(c) < 0x20 || c == '\u{fffe}' || c == '\u{ffff}' => {
                out.push('\u{fffd}');
            }
            c => out.push(c),
        }
    }
}

fn write_nodes(out: &mut String, nodes: &[Node]) -> Result<(), RenderError> {
    for n in nodes {
        match n {
            Node::Text(t) => push_escaped(out, t, false),
            Node::Element(e) => {
                out.push('<');
                out.push_str(&e.name);
                for (k, v) in &e.attrs {
                    out.push(' ');
                    out.push_str(k);
                    out.push_str("=\"");
                    push_escaped(out, v, true);
                    out.push('"');
                }
                if e.children.is_empty() {
                    out.push_str("/>");
                } else {
                    out.push('>');
                    write_nodes(out, &e.children)?;
                    out.push_str("</");
                    out.push_str(&e.name);
                    out.push('>');
                }
            }
        }
        if out.len() > decode::MAX_XML {
            return fail(format!("renders to more than {} bytes", decode::MAX_XML));
        }
    }
    Ok(())
}

pub mod fixture;

#[cfg(test)]
mod tests;
