//! Writes small exported event-log files, for tests and fuzz seeds.

#![allow(
    clippy::indexing_slicing,
    reason = "test fixture builder writes fixed-layout buffers"
)]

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

/// The bytes of a GUID written as text (`a244370e-44c9-...`), in text order.
#[must_use]
pub fn guid_bytes(text: &str) -> [u8; 16] {
    let hex: Vec<u8> = text.bytes().filter(u8::is_ascii_hexdigit).collect();
    let mut t = [0_u8; 16];
    for (d, p) in t.iter_mut().zip(hex.chunks(2)) {
        *d = std::str::from_utf8(p)
            .ok()
            .and_then(|s| u8::from_str_radix(s, 16).ok())
            .unwrap_or(0);
    }
    t
}

#[allow(clippy::indexing_slicing, reason = "a fixed 16-byte array")]
const fn guid_disk(t: [u8; 16]) -> [u8; 16] {
    [
        t[3], t[2], t[1], t[0], t[5], t[4], t[7], t[6], t[8], t[9], t[10], t[11], t[12], t[13],
        t[14], t[15],
    ]
}

struct W {
    buf: Vec<u8>,
    base: usize,
}

impl W {
    fn u8(&mut self, v: u8) {
        self.buf.push(v);
    }
    fn u16(&mut self, v: u16) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }
    fn u32(&mut self, v: u32) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }
    fn off(&self) -> u32 {
        u32::try_from(self.base + self.buf.len()).unwrap_or(u32::MAX)
    }
    fn utf16(&mut self, s: &str) {
        for u in s.encode_utf16() {
            self.u16(u);
        }
    }

    fn name(&mut self, name: &str) {
        let at = self.off() + 4;
        self.u32(at);
        self.u32(0);
        self.u16(0);
        self.u16(u16::try_from(name.encode_utf16().count()).unwrap_or(0));
        self.utf16(name);
        self.u16(0);
    }

    fn open_dep(&mut self, name: &str, attrs: bool, dep: u16) {
        self.u8(if attrs { 0x41 } else { 0x01 });
        self.u16(dep);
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

    fn sub(&mut self, idx: u16, kind: u8) {
        self.u8(0x0e);
        self.u16(idx);
        self.u8(kind);
    }

    fn empty_with_sub(&mut self, name: &str, attr: &str, idx: u16, kind: u8) {
        self.open_dep(name, true, 0xffff);
        self.attr(attr);
        self.sub(idx, kind);
        self.u8(0x03);
    }

    fn element_sub(&mut self, name: &str, idx: u16, kind: u8) {
        self.open_dep(name, false, 0xffff);
        self.u8(0x02);
        self.sub(idx, kind);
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
    w.buf.extend_from_slice(&[0x0f, 1, 1, 0, 0x0c, 0x01]);
    w.u32(1);
    let def = w.off() + 4;
    w.u32(def);
    let header_at = w.buf.len();
    w.u32(0);
    w.buf.extend_from_slice(&[0x5a; 16]);
    w.u32(0);
    let body_from = w.buf.len();
    w.buf.extend_from_slice(&[0x0f, 1, 1, 0]);
    w.open_dep("Event", true, 0xffff);
    w.attr("xmlns");
    w.text(EVENT_NS);
    w.u8(0x02);
    w.open_dep("System", false, 0xffff);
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
    w.open_dep("EventData", false, 0xffff);
    w.u8(0x02);
    for (name, v) in &r.data {
        let idx = u16::try_from(values.len()).unwrap_or(u16::MAX);
        let (kind, bytes) = encode(v);
        values.push((kind, bytes));
        w.open_dep("Data", true, idx);
        w.attr("Name");
        w.text(name);
        w.u8(0x02);
        w.sub(idx, kind);
        w.u8(0x04);
    }
    w.buf.extend_from_slice(&[0x04, 0x04, 0x00]);
    let size = u32::try_from(w.buf.len() - body_from).unwrap_or(0);
    if let Some(s) = w.buf.get_mut(header_at + 20..header_at + 24) {
        s.copy_from_slice(&size.to_le_bytes());
    }
    w.u32(u32::try_from(values.len()).unwrap_or(0));
    for (kind, bytes) in &values {
        w.u16(u16::try_from(bytes.len()).unwrap_or(0));
        w.buf.extend_from_slice(&[*kind, 0]);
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
    for (at, v) in [(8, first), (16, last), (24, first), (32, last)] {
        chunk[at..at + 8].copy_from_slice(&v.to_le_bytes());
    }
    for (at, v) in [
        (40, 128_u32),
        (44, u32::try_from(last_at).unwrap_or(0)),
        (48, u32::try_from(free).unwrap_or(0)),
    ] {
        chunk[at..at + 4].copy_from_slice(&v.to_le_bytes());
    }
    let data_crc = crc32(&chunk[CHUNK_HEADER_SIZE..free]).to_le_bytes();
    chunk[52..56].copy_from_slice(&data_crc);
    let mut c = super::Crc32::new();
    c.update(&chunk[..120]);
    c.update(&chunk[128..CHUNK_HEADER_SIZE]);
    chunk[124..128].copy_from_slice(&c.finish().to_le_bytes());
}

/// An exported event-log file holding `records`, as many chunks as they need.
#[must_use]
#[allow(
    clippy::indexing_slicing,
    reason = "fixed offsets in buffers of known size"
)]
pub fn file(records: &[Record]) -> Vec<u8> {
    let mut chunks = Vec::new();
    let (mut chunk, mut at, mut first, mut last, mut last_at) =
        (vec![0_u8; CHUNK_SIZE], CHUNK_HEADER_SIZE, None, 0, 0);
    for r in records {
        let mut body = binxml(r, at + 24);
        let mut size = 28 + body.len();
        if at + size > CHUNK_SIZE {
            finish_chunk(&mut chunk, at, first.unwrap_or(0), last, last_at);
            chunks.push(std::mem::replace(&mut chunk, vec![0_u8; CHUNK_SIZE]));
            at = CHUNK_HEADER_SIZE;
            first = None;
            body = binxml(r, at + 24);
            size = 28 + body.len();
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
    for (at, v) in [
        (36, 1_u16),
        (38, 3),
        (40, 4096),
        (42, u16::try_from(chunks.len()).unwrap_or(0)),
    ] {
        out[at..at + 2].copy_from_slice(&v.to_le_bytes());
    }
    let hdr_crc = crc32(&out[..120]).to_le_bytes();
    out[124..128].copy_from_slice(&hdr_crc);
    for c in chunks {
        out.extend_from_slice(&c);
    }
    out
}

/// A code integrity audit record (3076) and its one signature record (3089), with the same activity ID.
#[must_use]
pub fn audit_pair(record_id: u64, unix_secs: u64, sha256: [u8; 32], path: &str) -> [Record; 2] {
    let activity = guid_bytes("a244370e-44c9-4c06-b551-f6016e563076");
    let base = |event_id, record_id, data| Record {
        event_id,
        filetime: filetime(unix_secs),
        record_id,
        provider: "X-Windows-CodeIntegrity".into(),
        channel: "X-Windows-CodeIntegrity/Operational".into(),
        computer: "host-1.example.test".into(),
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
                s("File Name", Value::Str(path.into())),
                s(
                    "Process Name",
                    Value::Str("C:\\Windows\\explorer.exe".into()),
                ),
                s("Requested Signing Level", Value::U32(8)),
                s("Validated Signing Level", Value::U32(4)),
                s("Status", Value::Hex32(0xc0e9_0002)),
                s("SHA1 Hash", Value::Bin(vec![0x11; 20])),
                s("SHA256 Hash", Value::Bin(vec![0x22; 32])),
                s("SHA1 Flat Hash", Value::Bin(vec![0x33; 20])),
                s("SHA256 Flat Hash", Value::Bin(sha256.to_vec())),
                s("SI Signing Scenario", Value::U32(1)),
                s("PolicyName", Value::Str("Audit base".into())),
                s(
                    "PolicyID",
                    Value::Str("{11111111-2222-3333-4444-555555555555}".into()),
                ),
                s("OriginalFileName", Value::Str("tool.exe".into())),
                s("ProductName", Value::Str("Example Tool".into())),
                s("FileVersion", Value::Str("1.2.3.4".into())),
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
                s("PublisherName", Value::Str("Example Publisher".into())),
                s("IssuerName", Value::Str("Example Issuing CA".into())),
                s("PublisherTBSHash", Value::Bin(vec![0x44; 32])),
                s("IssuerTBSHash", Value::Bin(vec![0x55; 32])),
                s("SignatureType", Value::U32(1)),
                s("ValidatedSigningLevel", Value::U32(4)),
                s("VerificationError", Value::U32(0)),
            ],
        ),
    ]
}
