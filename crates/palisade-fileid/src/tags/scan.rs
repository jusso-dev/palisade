//! Linear bounded-chunk content scanner.

#![forbid(unsafe_code)]

use std::io::{self, Read, Seek, SeekFrom};
use std::time::Instant;

use palisade_core::bytes::{u16_le, u32_le};

use super::rules::{Compiled, Location};
use super::{CONTENT_SCAN_PARTIAL, ContentRules, ScanLimits, ScanStatus, TAIL_SCAN_LEN, TagReport};
use crate::pe;

pub(super) const CHUNK_LEN: usize = 1024 * 1024;
const CLOCK_EVERY: u32 = 4096;

enum Stop {
    Budget,
    Io(io::ErrorKind),
}

impl From<io::Error> for Stop {
    fn from(e: io::Error) -> Self {
        Self::Io(e.kind())
    }
}

struct Scan<'a, R: ?Sized> {
    reader: &'a mut R,
    compiled: &'a Compiled,
    limits: &'a ScanLimits,
    started: Instant,
    len: u64,
    overlay: Option<u64>,
    found: Vec<bool>,
    bytes: u64,
    steps: u64,
    since_clock: u32,
    next_anchored: usize,
    prefix_hits: Vec<Option<bool>>,
    ended: Option<io::ErrorKind>,
}

pub(super) fn run<R: Read + Seek + ?Sized>(
    reader: &mut R,
    rules: &ContentRules,
    limits: &ScanLimits,
) -> TagReport {
    let compiled = &rules.compiled;
    let mut report = TagReport {
        tags: Vec::new(),
        status: ScanStatus::Complete,
        builtin_version: super::BUILTIN_VERSION,
        rules_version: rules.rules_version,
        rules_digest: rules.rules_digest,
        file_size: 0,
        is_pe: false,
        bytes_scanned: 0,
        match_steps: 0,
    };
    let started = Instant::now();
    let len = match reader.seek(SeekFrom::End(0)) {
        Ok(len) => len,
        Err(e) => {
            report.status = ScanStatus::ReadError(e.kind());
            report.tags.extend(report.status.tag().map(str::to_owned));
            return report;
        }
    };
    report.file_size = len;
    let mut scan = Scan {
        reader,
        compiled,
        limits,
        started,
        len,
        overlay: None,
        found: vec![false; compiled.strings.len()],
        bytes: 0,
        steps: 0,
        since_clock: 0,
        next_anchored: 0,
        prefix_hits: vec![None; compiled.prefixes.len()],
        ended: None,
    };
    let partial = len > limits.max_file_size;
    let result = scan
        .check_clock()
        .and_then(|()| scan.prefixes())
        .and_then(|()| scan.probe_pe())
        .and_then(|()| {
            let tail = len.saturating_sub(TAIL_SCAN_LEN);
            if partial && tail > limits.max_file_size {
                scan.region(0, limits.max_file_size)?;
                scan.region(tail, len)
            } else {
                scan.region(0, len)
            }
        });
    report.status = match result {
        Err(Stop::Io(kind)) => ScanStatus::ReadError(kind),
        Err(Stop::Budget) => scan
            .ended
            .map_or(ScanStatus::Timeout, ScanStatus::ReadError),
        Ok(()) if partial => ScanStatus::Partial,
        Ok(()) => ScanStatus::Complete,
    };
    report.is_pe = scan.overlay.is_some();
    report.bytes_scanned = scan.bytes;
    report.match_steps = scan.steps;
    for rule in &compiled.rules {
        if (rule.require_pe && !report.is_pe)
            || rule.max_file_size.is_some_and(|max| len > max)
            || rule
                .unless
                .is_some_and(|i| scan.prefix_hits.get(i).copied().flatten() != Some(false))
        {
            continue;
        }
        let hits = scan
            .found
            .get(rule.strings.clone())
            .map_or(0, |f| f.iter().filter(|&&hit| hit).count());
        if hits >= rule.need {
            report.tags.push(rule.tag.clone());
        }
    }
    if partial && report.status != ScanStatus::Partial {
        report.tags.push(CONTENT_SCAN_PARTIAL.to_owned());
    }
    report.tags.extend(report.status.tag().map(str::to_owned));
    report
}

impl<R: Read + Seek + ?Sized> Scan<'_, R> {
    fn read_at(&mut self, offset: u64, len: usize) -> Result<Vec<u8>, Stop> {
        let len = usize::try_from(self.len.saturating_sub(offset)).map_or(len, |a| a.min(len));
        if len == 0 {
            return Ok(Vec::new());
        }
        self.check_clock()?;
        let cost = u64::try_from(len).unwrap_or(u64::MAX);
        if self.bytes.saturating_add(cost) > self.limits.max_scan_bytes {
            return Err(Stop::Budget);
        }
        self.reader.seek(SeekFrom::Start(offset))?;
        let mut buf = vec![0_u8; len];
        let deadline = self
            .limits
            .timeout
            .and_then(|t| self.started.checked_add(t));
        let (got, outcome) = read_full(self.reader, &mut buf, deadline);
        buf.truncate(got);
        self.bytes = self
            .bytes
            .saturating_add(u64::try_from(got).unwrap_or(u64::MAX));
        match outcome {
            Filled::Done if got < len => {
                self.ended.get_or_insert(io::ErrorKind::UnexpectedEof);
            }
            Filled::Done => {}
            Filled::Failed(kind) => {
                self.ended.get_or_insert(kind);
            }
            Filled::TimedOut => return Err(Stop::Budget),
        }
        Ok(buf)
    }

    fn eof(&self) -> Result<(), Stop> {
        self.ended.map_or(Ok(()), |kind| Err(Stop::Io(kind)))
    }

    fn prefixes(&mut self) -> Result<(), Stop> {
        if self.compiled.prefixes.is_empty() {
            return Ok(());
        }
        let head = self.read_at(0, self.compiled.prefix_len)?;
        self.eof()?;
        for (i, matcher) in self.compiled.prefixes.iter().enumerate() {
            self.step(matcher.cost())?;
            if let Some(hit) = self.prefix_hits.get_mut(i) {
                *hit = Some(matcher.matches_at(&head, 0));
            }
        }
        Ok(())
    }

    fn probe_pe(&mut self) -> Result<(), Stop> {
        const DOS_LEN: usize = 0x40;
        const COFF_LEN: u64 = 20;
        const SECTION_HEADER_LEN: u64 = 40;
        if self.len < DOS_LEN as u64 {
            return Ok(());
        }
        let dos = self.read_at(0, DOS_LEN)?;
        self.eof()?;
        let Some(e_lfanew) = (dos.starts_with(b"MZ"))
            .then(|| u32_le(&dos, 0x3c))
            .flatten()
        else {
            return Ok(());
        };
        if e_lfanew > pe::MAX_E_LFANEW {
            return Ok(());
        }
        let coff_at = u64::from(e_lfanew) + 4;
        let nt = self.read_at(u64::from(e_lfanew), 24)?;
        self.eof()?;
        if nt.get(..4) != Some(&b"PE\0\0"[..]) {
            return Ok(());
        }
        let field = |at| u16_le(&nt, at).map_or(0, u64::from);
        let sections = field(6).min(u64::try_from(pe::MAX_SECTIONS).unwrap_or(u64::MAX));
        let end = coff_at + COFF_LEN + field(20) + sections * SECTION_HEADER_LEN;
        let want = usize::try_from(end).map_err(|_| Stop::Budget)?;
        let headers = self.read_at(0, want)?;
        self.eof()?;
        if headers.len() < want {
            return Ok(());
        }
        let Ok(info) = pe::parse_headers_only(&headers, self.len) else {
            return Ok(());
        };
        let align = info.optional.file_alignment;
        let sections_end = info
            .sections
            .iter()
            .filter_map(|s| s.file_data(align))
            .filter(|(start, _)| u64::from(*start) < self.len)
            .map(|(start, size)| u64::from(start).saturating_add(u64::from(size)))
            .max()
            .unwrap_or(0);
        self.overlay = Some(
            sections_end
                .max(u64::from(info.optional.size_of_headers))
                .max(end)
                .min(self.len),
        );
        Ok(())
    }

    fn region(&mut self, start: u64, end: u64) -> Result<(), Stop> {
        let end = end.min(self.len);
        if start >= end {
            return Ok(());
        }
        let keep = self.compiled.window.saturating_sub(1);
        let (mut buf, mut base, mut owned_from, mut next) = (Vec::new(), start, start, start);
        while next < end {
            self.check_clock()?;
            let want = usize::try_from(end - next).map_or(CHUNK_LEN, |n| n.min(CHUNK_LEN));
            let chunk = self.read_at(next, want)?;
            next = next.saturating_add(u64::try_from(chunk.len()).unwrap_or(u64::MAX));
            buf.extend_from_slice(&chunk);
            let buf_end = base.saturating_add(u64::try_from(buf.len()).unwrap_or(u64::MAX));
            let last = next >= end || self.ended.is_some();
            let owned_to = if last {
                buf_end
            } else {
                buf_end
                    .saturating_sub(u64::try_from(keep).unwrap_or(u64::MAX))
                    .max(owned_from)
            };
            self.chunk(&buf, base, owned_from, owned_to)?;
            if last {
                self.eof()?;
                return self.check_clock();
            }
            let drop = usize::try_from(owned_to - base).unwrap_or(buf.len());
            buf.drain(..drop.min(buf.len()));
            base = owned_to;
            owned_from = owned_to;
        }
        Ok(())
    }

    fn chunk(&mut self, buf: &[u8], base: u64, owned_from: u64, owned_to: u64) -> Result<(), Stop> {
        let compiled = self.compiled;
        while let Some(a) = compiled.anchored.get(self.next_anchored) {
            if a.start >= owned_to {
                break;
            }
            self.next_anchored += 1;
            if a.start >= owned_from {
                self.check(buf, base, a.string, a.start)?;
            }
        }
        let Some(searcher) = &compiled.searcher else {
            return Ok(());
        };
        let Ok(matches) = searcher.try_find_overlapping_iter(buf) else {
            return Err(Stop::Budget);
        };
        for m in matches {
            let at = base.saturating_add(u64::try_from(m.start()).unwrap_or(u64::MAX));
            let users = compiled
                .atom_users
                .get(m.pattern().as_usize())
                .map_or(&[][..], Vec::as_slice);
            for &(string, offset) in users {
                self.step(1)?;
                if self.found.get(string).copied().unwrap_or(true) {
                    continue;
                }
                let Some(start) = at.checked_sub(u64::try_from(offset).unwrap_or(u64::MAX)) else {
                    continue;
                };
                if (owned_from..owned_to).contains(&start) {
                    self.check(buf, base, string, start)?;
                }
            }
        }
        Ok(())
    }

    fn check(&mut self, buf: &[u8], base: u64, string: usize, start: u64) -> Result<(), Stop> {
        let Some(s) = self.compiled.strings.get(string) else {
            return Ok(());
        };
        let allowed = match s.location {
            Location::Anywhere => true,
            Location::At(n) => start == n,
            Location::From(n) => start >= n,
            Location::Range { start: lo, end: hi } => (lo..hi).contains(&start),
            Location::Overlay => self.overlay.is_some_and(|o| start >= o),
            Location::Tail(n) => start >= self.len.saturating_sub(n),
        };
        if !allowed {
            return Ok(());
        }
        self.step(s.matcher.cost())?;
        let Some(at) = start
            .checked_sub(base)
            .and_then(|d| usize::try_from(d).ok())
        else {
            return Ok(());
        };
        if s.matcher.matches_at(buf, at)
            && let Some(hit) = self.found.get_mut(string)
        {
            *hit = true;
        }
        Ok(())
    }

    fn step(&mut self, n: u64) -> Result<(), Stop> {
        let total = self.steps.saturating_add(n);
        if total > self.limits.max_match_steps {
            return Err(Stop::Budget);
        }
        self.steps = total;
        self.since_clock += 1;
        if self.since_clock >= CLOCK_EVERY {
            self.check_clock()?;
        }
        Ok(())
    }

    fn check_clock(&mut self) -> Result<(), Stop> {
        self.since_clock = 0;
        match self.limits.timeout {
            Some(t) if self.started.elapsed() >= t => Err(Stop::Budget),
            _ => Ok(()),
        }
    }
}

enum Filled {
    Done,
    Failed(io::ErrorKind),
    TimedOut,
}

fn read_full<R: Read + ?Sized>(
    reader: &mut R,
    buf: &mut [u8],
    deadline: Option<Instant>,
) -> (usize, Filled) {
    let mut filled = 0;
    while let Some(rest) = buf.get_mut(filled..) {
        if rest.is_empty() {
            break;
        }
        match reader.read(rest) {
            Ok(0) => break,
            Ok(n) => filled = filled.saturating_add(n),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {
                if deadline.is_some_and(|d| Instant::now() >= d) {
                    return (filled, Filled::TimedOut);
                }
            }
            Err(e) => return (filled, Filled::Failed(e.kind())),
        }
    }
    (filled, Filled::Done)
}
