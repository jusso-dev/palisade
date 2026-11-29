//! Writes small exported event-log files, for tests and fuzz seeds.
//!
//! Each record is written the way the OS writes one: a template instance
//! whose definition is stored inline, with typed substitution values, so
//! the reader's template, substitution, name and value paths are all
//! exercised. The XML each record renders to is the event schema's
//! `System` block and `EventData`, as [`super::super::decode`] reads it.

use super::{CHUNK_HEADER_SIZE, CHUNK_SIZE, HEADER_SIZE, crc32};
use crate::eventlog::os_ids::EVENT_NS;

/// A substitution value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Value {
    /// A UTF-16 string.
    Str(String),
    /// An unsigned 16-bit number.
    U16(u16),
    /// An unsigned 32-bit number.
    U32(u32),
    /// An unsigned 64-bit number.
    U64(u64),
    /// Binary, rendered as uppercase hex.
    Bin(Vec<u8>),
    /// A GUID, in its text byte order.
    Guid([u8; 16]),
    /// A 32-bit number rendered as hex.
    Hex32(u32),
    /// A boolean.
    Bool(bool),
    /// No value: the element or attribute is left out.
    Null,
}

/// One record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Record {
    /// `System/EventID`.
    pub event_id: u16,
    /// `System/TimeCreated/@SystemTime`, as a file time.
    pub filetime: u64,
    /// `System/EventRecordID`.
    pub record_id: u64,
    /// `System/Provider/@Name`.
    pub provider: String,
    /// `System/Channel`.
    pub channel: String,
    /// `System/Computer`.
    pub computer: String,
    /// `System/Correlation/@ActivityID`.
    pub activity: Option<[u8; 16]>,
    /// `System/Execution/@ProcessID`.
    pub pid: u32,
    /// `System/Security/@UserID`, as a binary SID.
    pub user_sid: Option<Vec<u8>>,
    /// `EventData/Data[@Name]`.
    pub data: Vec<(String, Value)>,
}

/// The file time of a Unix time in seconds.
#[must_use]
pub const fn filetime(unix_secs: u64) -> u64 {
    unix_secs * 10_000_000 + 116_444_736_000_000_000
}

/// The binary form of `S-1-5-<sub...>`.
#[must_use]
pub fn nt_sid(subs: &[u32]) -> Vec<u8> {
    let mut b = vec![
        1_u8,
        u8::try_from(subs.len()).unwrap_or(0),
        0,
        0,
        0,
        0,
        0,
        5,
    ];
    for s in subs {
        b.extend_from_slice(&s.to_le_bytes());
    }
    b
}

/// The bytes of a GUID written as text (`a244370e-44c9-...`), in text
/// order.
#[must_use]
pub fn guid_bytes(text: &str) -> [u8; 16] {
    let hex: Vec<u8> = text
        .bytes()
        .filter(u8::is_ascii_hexdigit)
        .collect::<Vec<_>>()
        .chunks(2)
        .map(|p| {
            let s = std::str::from_utf8(p).unwrap_or("0");
            u8::from_str_radix(s, 16).unwrap_or(0)
        })
        .collect();
    let mut t = [0_u8; 16];
    for (d, s) in t.iter_mut().zip(&hex) {
        *d = *s;
    }
    t
}

/// A GUID's text-order bytes in the order the file stores them: the first
/// three groups little-endian.
#[allow(clippy::indexing_slicing, reason = "a fixed 16-byte array")]
const fn guid_disk(t: [u8; 16]) -> [u8; 16] {
    [
        t[3], t[2], t[1], t[0], t[5], t[4], t[7], t[6], t[8], t[9], t[10], t[11], t[12], t[13],
        t[14], t[15],
    ]
}

/// A BinXML writer that knows its offset in the chunk.
struct W {
    buf: Vec<u8>,
    base: usize,
}

impl W {
    fn pos(&self) -> usize {
        self.base + self.buf.len()
    }

    fn u8(&mut self, v: u8) {
        self.buf.push(v);
    }

    fn u16(&mut self, v: u16) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }

    fn u32(&mut self, v: u32) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }

    fn off(&mut self) -> u32 {
        u32::try_from(self.pos()).unwrap_or(u32::MAX)
    }

    fn utf16(&mut self, s: &str) {
        for u in s.encode_utf16() {
            self.u16(u);
        }
    }

    /// A name stored inline after its reference.
    fn name(&mut self, name: &str) {
        let at = self.off() + 4;
        self.u32(at);
        self.u32(0); // next link
        self.u16(0); // hash, unchecked
        self.u16(u16::try_from(name.encode_utf16().count()).unwrap_or(0));
        self.utf16(name);
        self.u16(0);
    }

    fn open(&mut self, name: &str, attrs: bool) {
        self.open_dep(name, attrs, 0xffff);
    }

    /// An element start that is left out when value `dependency` is null.
    fn open_dep(&mut self, name: &str, attrs: bool, dependency: u16) {
        self.u8(if attrs { 0x41 } else { 0x01 });
        self.u16(dependency);
        self.u32(0);
        self.name(name);
        if attrs {
            self.u32(0);
        }
    }

    fn attr(&mut self, name: &str) {
        self.u8(0x06);
        self.name(name);
    }

    fn text(&mut self, s: &str) {
        self.u8(0x05);
        self.u8(0x01);
        self.u16(u16::try_from(s.encode_utf16().count()).unwrap_or(0));
        self.utf16(s);
    }

    fn sub(&mut self, index: u16, kind: u8) {
        self.u8(0x0e);
        self.u16(index);
        self.u8(kind);
    }

    /// `<name attr=%sub/>`.
    fn empty_with_sub(&mut self, name: &str, attr: &str, index: u16, kind: u8) {
        self.open(name, true);
        self.attr(attr);
        self.sub(index, kind);
        self.u8(0x03);
    }

    /// `<name>%sub</name>`.
    fn element_sub(&mut self, name: &str, index: u16, kind: u8) {
        self.open(name, false);
        self.u8(0x02);
        self.sub(index, kind);
        self.u8(0x04);
    }
}

fn encode(v: &Value) -> (u8, Vec<u8>) {
    match v {
        Value::Str(s) => (0x01, s.encode_utf16().flat_map(u16::to_le_bytes).collect()),
        Value::U16(n) => (0x06, n.to_le_bytes().to_vec()),
        Value::U32(n) => (0x08, n.to_le_bytes().to_vec()),
        Value::U64(n) => (0x0a, n.to_le_bytes().to_vec()),
        Value::Bin(b) => (0x0e, b.clone()),
        Value::Guid(g) => (0x0f, guid_disk(*g).to_vec()),
        Value::Hex32(n) => (0x14, n.to_le_bytes().to_vec()),
        Value::Bool(b) => (0x0d, u32::from(*b).to_le_bytes().to_vec()),
        Value::Null => (0x00, Vec::new()),
    }
}

/// The record's BinXML, written at chunk offset `base`.
fn binxml(r: &Record, base: usize) -> Vec<u8> {
    let mut values: Vec<(u8, Vec<u8>)> = vec![
        encode(&Value::Str(r.provider.clone())),
        encode(&Value::U16(r.event_id)),
        (0x11, r.filetime.to_le_bytes().to_vec()),
        encode(&Value::U64(r.record_id)),
        encode(&r.activity.map_or(Value::Null, Value::Guid)),
        encode(&Value::U32(r.pid)),
        encode(&Value::Str(r.channel.clone())),
        encode(&Value::Str(r.computer.clone())),
        r.user_sid.clone().map_or((0x00, Vec::new()), |s| (0x13, s)),
    ];
    let mut w = W {
        buf: Vec::new(),
        base,
    };
    w.buf.extend_from_slice(&[0x0f, 1, 1, 0]);
    w.u8(0x0c);
    w.u8(0x01);
    w.u32(1); // template ID
    let def = w.off() + 4;
    w.u32(def);
    // The definition, inline.
    let header_at = w.buf.len();
    w.u32(0);
    w.buf.extend_from_slice(&[0x5a; 16]);
    w.u32(0); // size, patched below
    let body_from = w.buf.len();
    w.buf.extend_from_slice(&[0x0f, 1, 1, 0]);
    w.open("Event", true);
    w.attr("xmlns");
    w.text(EVENT_NS);
    w.u8(0x02);
    w.open("System", false);
    w.u8(0x02);
    w.empty_with_sub("Provider", "Name", 0, 0x01);
    w.element_sub("EventID", 1, 0x06);
    w.empty_with_sub("TimeCreated", "SystemTime", 2, 0x11);
    w.element_sub("EventRecordID", 3, 0x0a);
    w.empty_with_sub("Correlation", "ActivityID", 4, 0x0f);
    w.empty_with_sub("Execution", "ProcessID", 5, 0x08);
    w.element_sub("Channel", 6, 0x01);
    w.element_sub("Computer", 7, 0x01);
    w.empty_with_sub("Security", "UserID", 8, 0x13);
    w.u8(0x04);
    w.open("EventData", false);
    w.u8(0x02);
    for (name, v) in &r.data {
        let index = u16::try_from(values.len()).unwrap_or(u16::MAX);
        let (kind, bytes) = encode(v);
        values.push((kind, bytes));
        // A null value leaves its `Data` element out, as the OS's
        // templates do.
        w.open_dep("Data", true, index);
        w.attr("Name");
        w.text(name);
        w.u8(0x02);
        w.sub(index, kind);
        w.u8(0x04);
    }
    w.u8(0x04);
    w.u8(0x04);
    w.u8(0x00);
    let size = u32::try_from(w.buf.len() - body_from).unwrap_or(0);
    if let Some(s) = w.buf.get_mut(header_at + 20..header_at + 24) {
        s.copy_from_slice(&size.to_le_bytes());
    }
    w.u32(u32::try_from(values.len()).unwrap_or(0));
    for (kind, bytes) in &values {
        w.u16(u16::try_from(bytes.len()).unwrap_or(0));
        w.u8(*kind);
        w.u8(0);
    }
    for (_, bytes) in &values {
        w.buf.extend_from_slice(bytes);
    }
    w.u8(0x00);
    w.buf
}

#[allow(
    clippy::indexing_slicing,
    reason = "fixed offsets in a chunk-sized buffer"
)]
fn finish_chunk(chunk: &mut [u8], free: usize, first: u64, last: u64, last_at: usize) {
    chunk[..8].copy_from_slice(b"ElfChnk\0");
    chunk[8..16].copy_from_slice(&first.to_le_bytes());
    chunk[16..24].copy_from_slice(&last.to_le_bytes());
    chunk[24..32].copy_from_slice(&first.to_le_bytes());
    chunk[32..40].copy_from_slice(&last.to_le_bytes());
    chunk[40..44].copy_from_slice(&128_u32.to_le_bytes());
    chunk[44..48].copy_from_slice(&u32::try_from(last_at).unwrap_or(0).to_le_bytes());
    chunk[48..52].copy_from_slice(&u32::try_from(free).unwrap_or(0).to_le_bytes());
    let data_crc = crc32(&chunk[CHUNK_HEADER_SIZE..free]);
    chunk[52..56].copy_from_slice(&data_crc.to_le_bytes());
    let mut c = super::Crc32::new();
    c.update(&chunk[..120]);
    c.update(&chunk[128..CHUNK_HEADER_SIZE]);
    let header_crc = c.finish();
    chunk[124..128].copy_from_slice(&header_crc.to_le_bytes());
}

/// An exported event-log file holding `records`, as many chunks as they
/// need.
///
/// # Panics
///
/// If one record is larger than a chunk (a test fixture defect).
#[must_use]
#[allow(
    clippy::indexing_slicing,
    reason = "fixed offsets in buffers of known size"
)]
pub fn file(records: &[Record]) -> Vec<u8> {
    let mut chunks: Vec<Vec<u8>> = Vec::new();
    let mut chunk = vec![0_u8; CHUNK_SIZE];
    let mut at = CHUNK_HEADER_SIZE;
    let mut first = None;
    let mut last = 0;
    let mut last_at = 0;
    for r in records {
        let mut body = binxml(r, at + 24);
        let mut size = 24 + body.len() + 4;
        if at + size > CHUNK_SIZE {
            finish_chunk(&mut chunk, at, first.unwrap_or(0), last, last_at);
            chunks.push(std::mem::replace(&mut chunk, vec![0_u8; CHUNK_SIZE]));
            at = CHUNK_HEADER_SIZE;
            first = None;
            body = binxml(r, at + 24);
            size = 24 + body.len() + 4;
            assert!(at + size <= CHUNK_SIZE, "a record larger than a chunk");
        }
        let size32 = u32::try_from(size).unwrap_or(0);
        let rec = &mut chunk[at..at + size];
        rec[..4].copy_from_slice(&[0x2a, 0x2a, 0, 0]);
        rec[4..8].copy_from_slice(&size32.to_le_bytes());
        rec[8..16].copy_from_slice(&r.record_id.to_le_bytes());
        rec[16..24].copy_from_slice(&r.filetime.to_le_bytes());
        rec[24..24 + body.len()].copy_from_slice(&body);
        rec[size - 4..].copy_from_slice(&size32.to_le_bytes());
        first.get_or_insert(r.record_id);
        last = r.record_id;
        last_at = at;
        at += size;
    }
    finish_chunk(&mut chunk, at, first.unwrap_or(0), last, last_at);
    chunks.push(chunk);
    let mut out = vec![0_u8; HEADER_SIZE];
    out[..8].copy_from_slice(b"ElfFile\0");
    let n = u64::try_from(chunks.len()).unwrap_or(0);
    out[16..24].copy_from_slice(&n.saturating_sub(1).to_le_bytes());
    out[24..32].copy_from_slice(&(last + 1).to_le_bytes());
    out[32..36].copy_from_slice(&128_u32.to_le_bytes());
    out[36..38].copy_from_slice(&1_u16.to_le_bytes());
    out[38..40].copy_from_slice(&3_u16.to_le_bytes());
    out[40..42].copy_from_slice(&4096_u16.to_le_bytes());
    out[42..44].copy_from_slice(&u16::try_from(chunks.len()).unwrap_or(0).to_le_bytes());
    let crc = crc32(&out[..120]);
    out[124..128].copy_from_slice(&crc.to_le_bytes());
    for c in chunks {
        out.extend_from_slice(&c);
    }
    out
}

/// A code integrity audit record (3076) and its one signature record
/// (3089), with the same activity ID: what an audit-mode policy writes for
/// a signed program. For tests and seeds.
#[must_use]
pub fn audit_pair(record_id: u64, unix_secs: u64, sha256: [u8; 32], path: &str) -> [Record; 2] {
    let activity = guid_bytes("a244370e-44c9-4c06-b551-f6016e563076");
    let base = |event_id: u16, record_id: u64, data: Vec<(String, Value)>| Record {
        event_id,
        filetime: filetime(unix_secs),
        record_id,
        provider: "X-Windows-CodeIntegrity".to_owned(),
        channel: "X-Windows-CodeIntegrity/Operational".to_owned(),
        computer: "host-1.example.test".to_owned(),
        activity: Some(activity),
        pid: 4,
        user_sid: Some(nt_sid(&[21, 1, 2, 3, 1001])),
        data,
    };
    let s = |k: &str, v: Value| (k.to_owned(), v);
    [
        base(
            3076,
            record_id,
            vec![
                s("File Name", Value::Str(path.to_owned())),
                s(
                    "Process Name",
                    Value::Str("C:\\Windows\\explorer.exe".to_owned()),
                ),
                s("Requested Signing Level", Value::U32(8)),
                s("Validated Signing Level", Value::U32(4)),
                s("Status", Value::Hex32(0xc0e9_0002)),
                s("SHA1 Hash", Value::Bin(vec![0x11; 20])),
                s("SHA256 Hash", Value::Bin(vec![0x22; 32])),
                s("SHA1 Flat Hash", Value::Bin(vec![0x33; 20])),
                s("SHA256 Flat Hash", Value::Bin(sha256.to_vec())),
                s("SI Signing Scenario", Value::U32(1)),
                s("PolicyName", Value::Str("Audit base".to_owned())),
                s(
                    "PolicyID",
                    Value::Str("{11111111-2222-3333-4444-555555555555}".to_owned()),
                ),
                s("OriginalFileName", Value::Str("tool.exe".to_owned())),
                s("ProductName", Value::Str("Example Tool".to_owned())),
                s("FileVersion", Value::Str("1.2.3.4".to_owned())),
                s("UserWriteable", Value::Bool(false)),
                s("TotalSignatureCount", Value::U32(1)),
            ],
        ),
        base(
            3089,
            record_id.saturating_add(1),
            vec![
                s("TotalSignatureCount", Value::U32(1)),
                s("Signature", Value::U32(0)),
                s("PublisherName", Value::Str("Example Publisher".to_owned())),
                s("IssuerName", Value::Str("Example Issuing CA".to_owned())),
                s("PublisherTBSHash", Value::Bin(vec![0x44; 32])),
                s("IssuerTBSHash", Value::Bin(vec![0x55; 32])),
                s("SignatureType", Value::U32(1)),
                s("ValidatedSigningLevel", Value::U32(4)),
                s("VerificationError", Value::U32(0)),
            ],
        ),
    ]
}
