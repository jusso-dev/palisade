//! Bounded MS-CFB (structured storage) container reader for Windows Installer packages.

#![forbid(unsafe_code)]

use std::cmp::Ordering;

use palisade_core::bytes::{u16_le, u32_le};

pub(crate) const SIGNATURE: [u8; 8] = [0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1];

/// Maximum number of CFB directory entries read.
pub const MAX_DIRECTORY_ENTRIES: usize = 65_536;
/// Maximum storage nesting depth accepted.
pub const MAX_STORAGE_DEPTH: usize = 16;

const HEADER_LEN: usize = 512;
const DIR_ENTRY_LEN: usize = 128;
const MINI_SECTOR_LEN: usize = 64;
const MINI_STREAM_CUTOFF: u64 = 4096;
const HEADER_DIFAT_ENTRIES: usize = 109;

const MAXREGSECT: u32 = 0xffff_fffa;
const ENDOFCHAIN: u32 = 0xffff_fffe;
const FREESECT: u32 = 0xffff_ffff;
const NOSTREAM: u32 = 0xffff_ffff;

const TYPE_UNUSED: u8 = 0;
const TYPE_STORAGE: u8 = 1;
const TYPE_STREAM: u8 = 2;
const TYPE_ROOT: u8 = 5;

/// Error returned when a compound file cannot be parsed cleanly.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum CfbError {
    /// Input is shorter than a CFB header or lacks the CFB signature.
    NotCompoundFile,
    /// Header field violates MS-CFB constraints.
    BadHeader(&'static str),
    /// Sector or mini-sector number falls outside the file or FAT.
    SectorOutOfRange(u32),
    /// Sector chain terminates before its declared stream length.
    TruncatedChain,
    /// Sector chain continues past its declared stream length.
    ChainTooLong,
    /// Sector or mini-sector is claimed more than once (cycle or overlap).
    SharedSector(u32),
    /// Directory entry has invalid fields, name, type, or link ID.
    BadDirectoryEntry(u32),
    /// Directory entry is visited more than once during tree traversal.
    DirectoryCycle(u32),
    /// Two sibling entries in the same storage share a case-folded name.
    DuplicateName,
    /// Directory entry count or storage depth exceeds limits.
    TooComplex,
}

crate::impl_display_error!(CfbError => {
    Self::NotCompoundFile => "not a compound file";
    Self::BadHeader(what) => "bad compound file header: {what}";
    Self::SectorOutOfRange(s) => "sector {s} is out of range";
    Self::TruncatedChain => "a sector chain ends before its stream";
    Self::ChainTooLong => "a sector chain runs past its stream";
    Self::SharedSector(s) => "sector {s} is claimed twice";
    Self::BadDirectoryEntry(i) => "directory entry {i} is malformed";
    Self::DirectoryCycle(i) => "directory entry {i} is reached twice";
    Self::DuplicateName => "two entries in one storage share a name";
    Self::TooComplex => "too many directory entries or storage levels";
});

type Result<T> = std::result::Result<T, CfbError>;

/// One reachable storage or stream directory entry in a compound file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    /// Entry name as UTF-16 code units without the trailing NUL.
    pub name: Vec<u16>,
    /// Directory entry index.
    pub id: u32,
    /// Entry CLSID (16 bytes, all zero for streams).
    pub clsid: [u8; 16],
    /// Entry state bits.
    pub state_bits: [u8; 4],
    /// Raw creation and modification FILETIME bytes.
    pub times: [u8; 16],
    /// Stream size in bytes (0 for storages).
    pub size: u64,
    /// Raw 8-byte stream size field as stored.
    pub raw_size: [u8; 8],
    /// Child entries (empty for streams).
    pub children: Vec<Entry>,
    /// Whether this entry is a storage (including the root).
    pub is_storage: bool,
    extents: Vec<(usize, usize)>,
}

impl Entry {
    /// Decodes the entry name lossily as UTF-8.
    #[must_use]
    pub fn name_lossy(&self) -> String {
        String::from_utf16_lossy(&self.name)
    }

    /// Finds the unique child matching `name` case-insensitively.
    #[must_use]
    pub fn child(&self, name: &[u16]) -> Option<&Entry> {
        let want = fold(name);
        self.children.iter().find(|c| fold(&c.name) == want)
    }

    /// Reports whether this entry's name equals `name` case-insensitively.
    #[must_use]
    pub fn is_named(&self, name: &str) -> bool {
        let units: Vec<u16> = name.encode_utf16().collect();
        fold(&self.name) == fold(&units)
    }
}

/// Parsed MS-CFB compound file backed by an in-memory byte slice.
#[derive(Debug, Clone)]
pub struct CompoundFile<'a> {
    data: &'a [u8],
    /// Root storage entry.
    pub root: Entry,
    /// CFB major version (3 or 4).
    pub version: u16,
    /// Unclaimed trailing bytes after the last referenced sector.
    pub trailing_bytes: u64,
}

impl<'a> CompoundFile<'a> {
    /// Parses a compound file from `data`.
    pub fn parse(data: &'a [u8]) -> Result<Self> {
        Parser::new(data)?.run()
    }

    /// Returns the full byte content of `entry` (empty for storages).
    #[must_use]
    pub fn stream(&self, entry: &Entry) -> Vec<u8> {
        let mut out = Vec::with_capacity(usize::try_from(entry.size).unwrap_or(0));
        self.for_each_chunk(entry, |chunk| out.extend_from_slice(chunk));
        out
    }

    /// Streams the content of `entry` to `sink` chunk by chunk.
    pub fn for_each_chunk(&self, entry: &Entry, mut sink: impl FnMut(&[u8])) {
        for &(offset, len) in &entry.extents {
            if let Some(chunk) = self.data.get(offset..offset.saturating_add(len)) {
                sink(chunk);
            }
        }
    }
}

fn claim_slot(
    slots: &mut [bool],
    id: u32,
    oob: fn(u32) -> CfbError,
    dup: fn(u32) -> CfbError,
) -> Result<()> {
    let slot = usize::try_from(id)
        .ok()
        .and_then(|i| slots.get_mut(i))
        .ok_or_else(|| oob(id))?;
    if *slot {
        return Err(dup(id));
    }
    *slot = true;
    Ok(())
}

struct Claims(Vec<bool>);

impl Claims {
    fn claim(&mut self, sector: u32) -> Result<()> {
        claim_slot(
            &mut self.0,
            sector,
            CfbError::SectorOutOfRange,
            CfbError::SharedSector,
        )
    }
}

fn array_at<const N: usize>(data: &[u8], at: usize) -> [u8; N] {
    let mut b = [0_u8; N];
    if let Some(s) = data.get(at..at.saturating_add(N)) {
        b.copy_from_slice(s);
    }
    b
}

struct Parser<'a> {
    data: &'a [u8],
    version: u16,
    sector_len: usize,
    sector_count: u32,
    fat: Vec<u32>,
    claims: Claims,
    minifat: Vec<u32>,
    mini_claims: Claims,
    mini_stream: Vec<u32>,
    mini_stream_len: u64,
    dir: Vec<u8>,
}

impl<'a> Parser<'a> {
    fn new(data: &'a [u8]) -> Result<Self> {
        if data.len() < HEADER_LEN || data.get(..8) != Some(&SIGNATURE[..]) {
            return Err(CfbError::NotCompoundFile);
        }
        let version = u16_le(data, 0x1a).unwrap_or(0);
        if u16_le(data, 0x1c) != Some(0xfffe) {
            return Err(CfbError::BadHeader("byte order"));
        }
        let sector_len = match (version, u16_le(data, 0x1e).unwrap_or(0)) {
            (3, 9) => 512,
            (4, 12) => 4096,
            _ => return Err(CfbError::BadHeader("version and sector size")),
        };
        if u16_le(data, 0x20) != Some(6) {
            return Err(CfbError::BadHeader("mini sector size"));
        }
        if u64::from(u32_le(data, 0x38).unwrap_or(0)) != MINI_STREAM_CUTOFF {
            return Err(CfbError::BadHeader("mini stream cutoff"));
        }
        if version == 3 && u32_le(data, 0x28).unwrap_or(0) != 0 {
            return Err(CfbError::BadHeader("directory sector count"));
        }
        if data.len() < sector_len {
            return Err(CfbError::BadHeader("file shorter than one sector"));
        }
        let body = data.len().saturating_sub(sector_len);
        let sector_count = u32::try_from(body.div_ceil(sector_len))
            .ok()
            .filter(|&n| n <= MAXREGSECT)
            .ok_or(CfbError::BadHeader("too many sectors"))?;
        Ok(Self {
            data,
            version,
            sector_len,
            sector_count,
            fat: Vec::new(),
            claims: Claims(vec![false; usize::try_from(sector_count).unwrap_or(0)]),
            minifat: Vec::new(),
            mini_claims: Claims(Vec::new()),
            mini_stream: Vec::new(),
            mini_stream_len: 0,
            dir: Vec::new(),
        })
    }

    fn sector(&self, s: u32) -> Result<usize> {
        if s >= self.sector_count {
            return Err(CfbError::SectorOutOfRange(s));
        }
        usize::try_from(s)
            .ok()
            .and_then(|n| n.checked_add(1))
            .and_then(|n| n.checked_mul(self.sector_len))
            .filter(|&o| o < self.data.len())
            .ok_or(CfbError::SectorOutOfRange(s))
    }

    fn sector_bytes(&self, s: u32) -> Result<&'a [u8]> {
        let at = self.sector(s)?;
        self.data
            .get(at..at.saturating_add(self.sector_len))
            .ok_or(CfbError::SectorOutOfRange(s))
    }

    fn extent(&self, at: usize, len: usize, s: u32) -> Result<(usize, usize)> {
        if at
            .checked_add(len)
            .is_some_and(|end| end <= self.data.len())
        {
            Ok((at, len))
        } else {
            Err(CfbError::SectorOutOfRange(s))
        }
    }

    fn run(mut self) -> Result<CompoundFile<'a>> {
        self.load_fat()?;
        self.load_directory()?;
        self.load_minifat()?;
        let root = self.walk()?;
        let last = self
            .claims
            .0
            .iter()
            .rposition(|&c| c)
            .map_or(1, |i| i.saturating_add(2));
        let used = last.saturating_mul(self.sector_len).min(self.data.len());
        let trailing_bytes =
            u64::try_from(self.data.len().saturating_sub(used)).unwrap_or(u64::MAX);
        Ok(CompoundFile {
            data: self.data,
            root,
            version: self.version,
            trailing_bytes,
        })
    }

    fn load_fat(&mut self) -> Result<()> {
        let fat_count = u32_le(self.data, 0x2c).unwrap_or(0);
        if fat_count > self.sector_count {
            return Err(CfbError::BadHeader("FAT sector count"));
        }
        let fat_count = usize::try_from(fat_count).unwrap_or(usize::MAX);
        let mut fat_sectors: Vec<u32> = (0..HEADER_DIFAT_ENTRIES.min(fat_count))
            .map(|i| u32_le(self.data, 0x4c + 4 * i).unwrap_or(0))
            .collect();
        let per_difat = self.sector_len / 4 - 1;
        let mut next = u32_le(self.data, 0x44).unwrap_or(0);
        let mut difat_left = u32_le(self.data, 0x48).unwrap_or(0);
        while fat_sectors.len() < fat_count {
            if difat_left == 0 || next > MAXREGSECT {
                return Err(CfbError::BadHeader("DIFAT ends before the FAT"));
            }
            self.claims.claim(next)?;
            let sector = self.sector_bytes(next)?;
            for i in 0..per_difat.min(fat_count - fat_sectors.len()) {
                fat_sectors.push(u32_le(sector, 4 * i).unwrap_or(0));
            }
            next = u32_le(sector, 4 * per_difat).unwrap_or(0);
            difat_left -= 1;
        }
        let read_any = fat_count > HEADER_DIFAT_ENTRIES;
        if difat_left != 0 || (read_any && next != ENDOFCHAIN && next != FREESECT) {
            return Err(CfbError::BadHeader("DIFAT longer than the FAT"));
        }
        for &s in &fat_sectors {
            self.claims.claim(s)?;
        }
        self.fat = self.read_u32_sectors(&fat_sectors)?;
        Ok(())
    }

    fn read_u32_sectors(&self, sectors: &[u32]) -> Result<Vec<u32>> {
        let mut out = Vec::with_capacity(sectors.len().saturating_mul(self.sector_len / 4));
        for &s in sectors {
            out.extend(
                self.sector_bytes(s)?
                    .as_chunks::<4>()
                    .0
                    .iter()
                    .map(|c| u32::from_le_bytes(*c)),
            );
        }
        Ok(out)
    }

    fn chain(&mut self, start: u32, count: Option<usize>) -> Result<Vec<u32>> {
        let mut out = Vec::new();
        let mut s = start;
        loop {
            if count.is_some_and(|c| out.len() == c) {
                return if s == ENDOFCHAIN {
                    Ok(out)
                } else {
                    Err(CfbError::ChainTooLong)
                };
            }
            if s == ENDOFCHAIN {
                return match count {
                    Some(_) => Err(CfbError::TruncatedChain),
                    None => Ok(out),
                };
            }
            if s > MAXREGSECT {
                return Err(CfbError::SectorOutOfRange(s));
            }
            self.sector(s)?;
            self.claims.claim(s)?;
            out.push(s);
            s = usize::try_from(s)
                .ok()
                .and_then(|i| self.fat.get(i))
                .copied()
                .ok_or(CfbError::SectorOutOfRange(s))?;
        }
    }

    fn load_directory(&mut self) -> Result<()> {
        let start = u32_le(self.data, 0x30).unwrap_or(0);
        let count = if self.version == 4 {
            let n = u32_le(self.data, 0x28).unwrap_or(0);
            if n == 0 || n > self.sector_count {
                return Err(CfbError::BadHeader("directory sector count"));
            }
            Some(usize::try_from(n).map_err(|_| CfbError::BadHeader("directory sector count"))?)
        } else {
            None
        };
        let sectors = self.chain(start, count)?;
        if sectors
            .len()
            .saturating_mul(self.sector_len / DIR_ENTRY_LEN)
            > MAX_DIRECTORY_ENTRIES
        {
            return Err(CfbError::TooComplex);
        }
        let mut dir = Vec::with_capacity(sectors.len().saturating_mul(self.sector_len));
        for s in sectors {
            dir.extend_from_slice(self.sector_bytes(s)?);
        }
        if dir.is_empty() {
            return Err(CfbError::BadHeader("empty directory"));
        }
        self.dir = dir;
        Ok(())
    }

    fn load_minifat(&mut self) -> Result<()> {
        let start = u32_le(self.data, 0x3c).unwrap_or(0);
        let count = u32_le(self.data, 0x40).unwrap_or(0);
        if count > self.sector_count {
            return Err(CfbError::BadHeader("mini FAT sector count"));
        }
        let sectors = if count == 0 {
            Vec::new()
        } else {
            self.chain(start, Some(usize::try_from(count).unwrap_or(usize::MAX)))?
        };
        self.minifat = self.read_u32_sectors(&sectors)?;

        let Some(root) = self.raw_entry(0)? else {
            return Err(CfbError::BadDirectoryEntry(0));
        };
        if root.kind != TYPE_ROOT {
            return Err(CfbError::BadDirectoryEntry(0));
        }
        let len = root.size(self.version);
        let needed = self.sectors_for(len, self.sector_len)?;
        self.mini_stream = if needed == 0 {
            Vec::new()
        } else {
            self.chain(root.start, Some(needed))?
        };
        self.mini_stream_len = len;
        let mini_sectors = len.div_ceil(MINI_SECTOR_LEN as u64);
        self.mini_claims = Claims(vec![false; usize::try_from(mini_sectors).unwrap_or(0)]);
        Ok(())
    }

    fn sectors_for(&self, len: u64, unit: usize) -> Result<usize> {
        let limit = u64::from(self.sector_count).saturating_mul(self.sector_len as u64);
        if len > limit {
            return Err(CfbError::TruncatedChain);
        }
        usize::try_from(len.div_ceil(unit as u64)).map_err(|_| CfbError::TruncatedChain)
    }

    fn raw_entry(&self, id: u32) -> Result<Option<RawEntry>> {
        let at = usize::try_from(id)
            .ok()
            .and_then(|i| i.checked_mul(DIR_ENTRY_LEN))
            .ok_or(CfbError::BadDirectoryEntry(id))?;
        let e = self
            .dir
            .get(at..at + DIR_ENTRY_LEN)
            .ok_or(CfbError::BadDirectoryEntry(id))?;
        let name_len = usize::from(u16_le(e, 0x40).unwrap_or(0));
        let kind = e.get(0x42).copied().unwrap_or(0);
        if kind == TYPE_UNUSED {
            return Ok(None);
        }
        if !matches!(kind, TYPE_STORAGE | TYPE_STREAM | TYPE_ROOT)
            || !(4..=64).contains(&name_len)
            || name_len % 2 != 0
        {
            return Err(CfbError::BadDirectoryEntry(id));
        }
        let units = name_len / 2 - 1;
        let name: Vec<u16> = (0..units).map(|i| u16_le(e, 2 * i).unwrap_or(0)).collect();
        let illegal = [
            0,
            u16::from(b'/'),
            u16::from(b'\\'),
            u16::from(b':'),
            u16::from(b'!'),
        ];
        if u16_le(e, 2 * units) != Some(0) || name.iter().any(|u| illegal.contains(u)) {
            return Err(CfbError::BadDirectoryEntry(id));
        }
        Ok(Some(RawEntry {
            kind,
            name,
            left: u32_le(e, 0x44).unwrap_or(0),
            right: u32_le(e, 0x48).unwrap_or(0),
            child: u32_le(e, 0x4c).unwrap_or(0),
            clsid: array_at(e, 0x50),
            state_bits: array_at(e, 0x60),
            times: array_at(e, 0x64),
            start: u32_le(e, 0x74).unwrap_or(0),
            raw_size: array_at(e, 0x78),
        }))
    }

    fn entry_count(&self) -> u32 {
        u32::try_from(self.dir.len() / DIR_ENTRY_LEN).unwrap_or(u32::MAX)
    }

    fn walk(&mut self) -> Result<Entry> {
        let mut visited = vec![false; usize::try_from(self.entry_count()).unwrap_or(0)];
        let mut mark = |id: u32| {
            claim_slot(
                &mut visited,
                id,
                CfbError::BadDirectoryEntry,
                CfbError::DirectoryCycle,
            )
        };
        mark(0)?;
        let root_raw = self.raw_entry(0)?.ok_or(CfbError::BadDirectoryEntry(0))?;
        let mut root = self.make_entry(0, &root_raw)?;
        root.children = self.build_children(&root_raw, 0, &mut mark)?;
        Ok(root)
    }

    fn siblings(
        &self,
        top: u32,
        mark: &mut impl FnMut(u32) -> Result<()>,
    ) -> Result<Vec<(u32, RawEntry)>> {
        let mut out = Vec::new();
        if top == NOSTREAM {
            return Ok(out);
        }
        let count = self.entry_count();
        let mut pending = vec![top];
        while let Some(id) = pending.pop() {
            if id >= count {
                return Err(CfbError::BadDirectoryEntry(id));
            }
            mark(id)?;
            if out.len() >= MAX_DIRECTORY_ENTRIES {
                return Err(CfbError::TooComplex);
            }
            let Some(raw) = self.raw_entry(id)? else {
                return Err(CfbError::BadDirectoryEntry(id));
            };
            if !matches!(raw.kind, TYPE_STORAGE | TYPE_STREAM) {
                return Err(CfbError::BadDirectoryEntry(id));
            }
            for next in [raw.left, raw.right] {
                if next != NOSTREAM {
                    pending.push(next);
                }
            }
            out.push((id, raw));
        }
        Ok(out)
    }

    fn build_children(
        &mut self,
        storage: &RawEntry,
        depth: usize,
        mark: &mut impl FnMut(u32) -> Result<()>,
    ) -> Result<Vec<Entry>> {
        if depth >= MAX_STORAGE_DEPTH {
            return Err(CfbError::TooComplex);
        }
        let items = self.siblings(storage.child, mark)?;
        let mut children = Vec::with_capacity(items.len());
        for (id, raw) in items {
            let mut entry = self.make_entry(id, &raw)?;
            if raw.kind == TYPE_STORAGE {
                entry.children = self.build_children(&raw, depth + 1, mark)?;
            }
            children.push(entry);
        }
        let mut keys: Vec<Vec<u16>> = children.iter().map(|c| fold(&c.name)).collect();
        keys.sort_unstable();
        if keys.windows(2).any(|w| w.first() == w.get(1)) {
            return Err(CfbError::DuplicateName);
        }
        children.sort_by(|a, b| tree_order(&a.name, &b.name));
        Ok(children)
    }

    fn make_entry(&mut self, id: u32, raw: &RawEntry) -> Result<Entry> {
        let is_storage = raw.kind != TYPE_STREAM;
        let size = if is_storage {
            0
        } else {
            raw.size(self.version)
        };
        let extents = if is_storage || size == 0 {
            Vec::new()
        } else if size < MINI_STREAM_CUTOFF {
            self.mini_extents(raw.start, size)?
        } else {
            let n = self.sectors_for(size, self.sector_len)?;
            let sectors = self.chain(raw.start, Some(n))?;
            let mut left = size;
            let mut out = Vec::with_capacity(sectors.len());
            for s in sectors {
                let at = self.sector(s)?;
                let len = usize::try_from(left.min(self.sector_len as u64)).unwrap_or(0);
                out.push(self.extent(at, len, s)?);
                left -= len as u64;
            }
            out
        };
        Ok(Entry {
            name: raw.name.clone(),
            id,
            clsid: raw.clsid,
            state_bits: raw.state_bits,
            times: raw.times,
            size,
            raw_size: raw.raw_size,
            children: Vec::new(),
            is_storage,
            extents,
        })
    }

    fn mini_extents(&mut self, start: u32, size: u64) -> Result<Vec<(usize, usize)>> {
        let n = usize::try_from(size.div_ceil(MINI_SECTOR_LEN as u64)).unwrap_or(usize::MAX);
        let mut out = Vec::with_capacity(n);
        let (mut s, mut left) = (start, size);
        for _ in 0..n {
            if s > MAXREGSECT {
                return Err(CfbError::TruncatedChain);
            }
            self.mini_claims.claim(s)?;
            let len = left.min(MINI_SECTOR_LEN as u64);
            let begin = u64::from(s) * MINI_SECTOR_LEN as u64;
            if begin.saturating_add(len) > self.mini_stream_len {
                return Err(CfbError::SectorOutOfRange(s));
            }
            let sector_index = usize::try_from(begin / self.sector_len as u64)
                .map_err(|_| CfbError::SectorOutOfRange(s))?;
            let within = usize::try_from(begin % self.sector_len as u64).unwrap_or(0);
            let host = *self
                .mini_stream
                .get(sector_index)
                .ok_or(CfbError::SectorOutOfRange(s))?;
            let at = self.sector(host)?.saturating_add(within);
            let len = usize::try_from(len).unwrap_or(0);
            out.push(self.extent(at, len, s)?);
            left -= len as u64;
            s = usize::try_from(s)
                .ok()
                .and_then(|i| self.minifat.get(i))
                .copied()
                .ok_or(CfbError::SectorOutOfRange(s))?;
        }
        if s != ENDOFCHAIN {
            return Err(CfbError::ChainTooLong);
        }
        Ok(out)
    }
}

struct RawEntry {
    kind: u8,
    name: Vec<u16>,
    left: u32,
    right: u32,
    child: u32,
    clsid: [u8; 16],
    state_bits: [u8; 4],
    times: [u8; 16],
    start: u32,
    raw_size: [u8; 8],
}

impl RawEntry {
    fn size(&self, version: u16) -> u64 {
        let full = u64::from_le_bytes(self.raw_size);
        if version == 3 {
            full & 0xffff_ffff
        } else {
            full
        }
    }
}

fn fold(name: &[u16]) -> Vec<u16> {
    name.iter()
        .map(|&u| {
            char::from_u32(u32::from(u))
                .and_then(|c| {
                    let mut up = c.to_uppercase();
                    match (up.next(), up.next()) {
                        (Some(x), None) => u16::try_from(u32::from(x)).ok(),
                        _ => None,
                    }
                })
                .unwrap_or(u)
        })
        .collect()
}

fn tree_order(a: &[u16], b: &[u16]) -> Ordering {
    a.len().cmp(&b.len()).then_with(|| fold(a).cmp(&fold(b)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn basic_rejection_and_fold() {
        assert_eq!(
            CompoundFile::parse(b"").unwrap_err(),
            CfbError::NotCompoundFile
        );
        assert_eq!(
            CompoundFile::parse(&[0_u8; 1024]).unwrap_err(),
            CfbError::NotCompoundFile
        );
        assert_eq!(fold(&[u16::from(b'a')]), vec![u16::from(b'A')]);
        assert_eq!(fold(&[0x4840]), vec![0x4840]);
        assert_eq!(fold(&[0xd800]), vec![0xd800]);
    }
}
