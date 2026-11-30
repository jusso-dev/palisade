//! Multi-part PowerShell 4104 script block reassembly (#207).
//!
//! PowerShell splits large script blocks across multiple Event ID 4104 records
//! sharing a `ScriptBlockId`, numbered `MessageNumber` = `1..=MessageTotal`.
//! [`ScriptBlockAssembler`] buffers parts until all pieces arrive (or a
//! bounded wait elapses), concatenates them in order, computes the SHA-256
//! digest of the complete script text (`content_sha256`), and truncates
//! `ScriptBlockText` on a UTF-8 boundary to [`MAX_SCRIPT_TEXT_CHARS`] (the
//! canonical `script.text` limit) so the mapping engine never has to drop
//! oversized scripts silently.
//!
//! Every bound is finite and counted: at most [`MAX_PENDING_BLOCKS`] partial
//! blocks wait at once, at most [`MAX_PARTS`] parts per block, and at most
//! [`MAX_ASSEMBLED_BYTES`] bytes per block.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, VecDeque};

use crate::events::Sha256Hex;
use crate::mapping::Record;
use crate::secrets::sha256_hex;

/// Event ID for PowerShell script block logging (ISM-1623).
pub const EVENT_SCRIPT_BLOCK: u32 = 4104;
/// Default wait before releasing an incomplete multi-part script block (30 s).
pub const DEFAULT_SCRIPT_WAIT_MICROS: u64 = 30_000_000;
/// Maximum number of concurrent partial script blocks held in memory.
pub const MAX_PENDING_BLOCKS: usize = 256;
/// Maximum number of parts accepted for one script block.
pub const MAX_PARTS: usize = 256;
/// Maximum total assembled byte length for one script block (1 MiB).
pub const MAX_ASSEMBLED_BYTES: usize = 1 << 20;
/// Maximum Unicode scalar values stored in canonical `script.text` (matches
/// `Text<32_767>` in `palisade-proto::events`).
pub const MAX_SCRIPT_TEXT_CHARS: usize = 32_767;

/// Drop / eviction counters for [`ScriptBlockAssembler`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ScriptBlockStats {
    /// Partial blocks released early because the pending table was full.
    pub evicted: u64,
    /// Partial blocks released incomplete after the wait window expired.
    pub timed_out: u64,
    /// Records whose `MessageNumber` or `MessageTotal` exceeded limits or were
    /// malformed (released as standalone best-effort records).
    pub malformed: u64,
    /// Assembled blocks whose text exceeded [`MAX_SCRIPT_TEXT_CHARS`] and was
    /// truncated after hashing the full content.
    pub truncated: u64,
}

/// One reassembled (or standalone) PowerShell 4104 record ready for mapping.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AssembledScriptBlock {
    /// Record with `ScriptBlockText` reassembled (and truncated to
    /// [`MAX_SCRIPT_TEXT_CHARS`] if oversized).
    pub record: Record,
    /// SHA-256 of the full reassembled `ScriptBlockText` before truncation, if
    /// text was present.
    pub content_sha256: Option<Sha256Hex>,
    /// Whether one or more parts were missing (timeout, eviction, or byte cap).
    pub incomplete: bool,
    /// Whether `ScriptBlockText` was truncated to [`MAX_SCRIPT_TEXT_CHARS`].
    pub truncated: bool,
}

struct PendingBlock {
    base: Record,
    total: usize,
    parts: BTreeMap<usize, String>,
    total_bytes: usize,
    capped: bool,
    deadline: u64,
}

/// Reassembles multi-part PowerShell 4104 script blocks by `ScriptBlockId`.
pub struct ScriptBlockAssembler {
    wait: u64,
    pending: BTreeMap<String, PendingBlock>,
    order: VecDeque<(u64, String)>,
    stats: ScriptBlockStats,
}

impl std::fmt::Debug for ScriptBlockAssembler {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ScriptBlockAssembler")
            .field("pending", &self.pending.len())
            .field("stats", &self.stats)
            .finish_non_exhaustive()
    }
}

impl ScriptBlockAssembler {
    /// Creates an assembler with `wait` microseconds before emitting an
    /// incomplete block.
    #[must_use]
    pub const fn new(wait: u64) -> Self {
        Self {
            wait,
            pending: BTreeMap::new(),
            order: VecDeque::new(),
            stats: ScriptBlockStats {
                evicted: 0,
                timed_out: 0,
                malformed: 0,
                truncated: 0,
            },
        }
    }

    /// Creates an assembler with [`DEFAULT_SCRIPT_WAIT_MICROS`].
    #[must_use]
    pub const fn with_default_wait() -> Self {
        Self::new(DEFAULT_SCRIPT_WAIT_MICROS)
    }

    /// Counters for evictions, timeouts, malformed part numbers, and
    /// truncations.
    #[must_use]
    pub const fn stats(&self) -> ScriptBlockStats {
        self.stats
    }

    /// Feeds one PowerShell record at monotonic time `now` (microseconds),
    /// returning any completed (or evicted/expired) records ready for mapping.
    pub fn push(&mut self, record: Record, now: u64) -> Vec<AssembledScriptBlock> {
        let mut out = self.expire(now);
        if record.event_id != EVENT_SCRIPT_BLOCK {
            out.push(AssembledScriptBlock {
                record,
                content_sha256: None,
                incomplete: false,
                truncated: false,
            });
            return out;
        }

        let total = parse_positive_usize(record.fields.get("MessageTotal").map(String::as_str));
        let number = parse_positive_usize(record.fields.get("MessageNumber").map(String::as_str));
        let block_id = record
            .fields
            .get("ScriptBlockId")
            .map(|s| s.trim())
            .filter(|s| !s.is_empty());

        match (block_id, number, total) {
            // Single-part block (or no multi-part numbering): finish immediately.
            (_, _, None) | (_, Some(1), Some(1)) => {
                out.push(self.finalize_single(record, false));
            }
            // Valid multi-part fragment.
            (Some(id), Some(num), Some(tot)) if tot <= MAX_PARTS && num <= tot => {
                let id_owned = id.to_owned();
                if let Some(existing) = self.pending.get(&id_owned)
                    && existing.total != tot
                {
                    self.stats.malformed = self.stats.malformed.saturating_add(1);
                    out.push(self.finalize_single(record, true));
                    return out;
                }
                if !self.pending.contains_key(&id_owned)
                    && self.pending.len() >= MAX_PENDING_BLOCKS
                    && let Some(evicted) = self.evict_oldest()
                {
                    out.push(evicted);
                }
                let text = record
                    .fields
                    .get("ScriptBlockText")
                    .cloned()
                    .unwrap_or_default();
                let deadline = now.saturating_add(self.wait);
                let is_new = !self.pending.contains_key(&id_owned);
                let entry = self
                    .pending
                    .entry(id_owned.clone())
                    .or_insert_with(|| PendingBlock {
                        base: record.clone(),
                        total: tot,
                        parts: BTreeMap::new(),
                        total_bytes: 0,
                        capped: false,
                        deadline,
                    });
                if is_new {
                    self.order.push_back((deadline, id_owned.clone()));
                }
                // Keep part 1's metadata (timestamp, Path, UserID, ProcessID) as base.
                if num == 1 {
                    entry.base = record;
                }
                // Ignore duplicate part numbers so a replayed part cannot bloat memory.
                if !entry.parts.contains_key(&num) {
                    if entry.total_bytes.saturating_add(text.len()) <= MAX_ASSEMBLED_BYTES {
                        entry.total_bytes = entry.total_bytes.saturating_add(text.len());
                        entry.parts.insert(num, text);
                    } else {
                        entry.capped = true;
                    }
                }
                let ready = entry.parts.len() == entry.total || entry.capped;
                if ready && let Some(done) = self.pending.remove(&id_owned) {
                    self.order.retain(|(_, pending_id)| pending_id != &id_owned);
                    let incomplete = done.parts.len() != done.total || done.capped;
                    out.push(self.finalize_pending(done, incomplete));
                }
            }
            // Malformed part metadata: release standalone, counted.
            _ => {
                self.stats.malformed = self.stats.malformed.saturating_add(1);
                out.push(self.finalize_single(record, true));
            }
        }
        out
    }

    /// Releases any partial script blocks whose wait window has elapsed by `now`.
    pub fn expire(&mut self, now: u64) -> Vec<AssembledScriptBlock> {
        let mut out = Vec::new();
        while let Some(&(deadline, _)) = self.order.front() {
            if deadline > now {
                break;
            }
            if let Some((_, id)) = self.order.pop_front()
                && self
                    .pending
                    .get(&id)
                    .is_some_and(|pending| pending.deadline <= now)
                && let Some(done) = self.pending.remove(&id)
            {
                self.stats.timed_out = self.stats.timed_out.saturating_add(1);
                out.push(self.finalize_pending(done, true));
            }
        }
        out
    }

    /// Releases every waiting partial script block (on shutdown).
    pub fn flush(&mut self) -> Vec<AssembledScriptBlock> {
        self.order.clear();
        let pending = std::mem::take(&mut self.pending);
        pending
            .into_values()
            .map(|done| self.finalize_pending(done, true))
            .collect()
    }

    fn evict_oldest(&mut self) -> Option<AssembledScriptBlock> {
        while let Some((deadline, id)) = self.order.pop_front() {
            if self
                .pending
                .get(&id)
                .is_some_and(|pending| pending.deadline == deadline)
                && let Some(done) = self.pending.remove(&id)
            {
                self.stats.evicted = self.stats.evicted.saturating_add(1);
                return Some(self.finalize_pending(done, true));
            }
        }
        None
    }

    fn finalize_single(&mut self, mut record: Record, incomplete: bool) -> AssembledScriptBlock {
        let (content_sha256, truncated) = if let Some(text) = record.fields.get("ScriptBlockText") {
            let hash = sha256_hex(text.as_bytes());
            let cut = (text.chars().count() > MAX_SCRIPT_TEXT_CHARS)
                .then(|| text.chars().take(MAX_SCRIPT_TEXT_CHARS).collect::<String>());
            let trunc = if let Some(short) = cut {
                record.fields.insert("ScriptBlockText".to_owned(), short);
                self.stats.truncated = self.stats.truncated.saturating_add(1);
                true
            } else {
                false
            };
            (Some(hash), trunc)
        } else {
            (None, false)
        };
        AssembledScriptBlock {
            record,
            content_sha256,
            incomplete,
            truncated,
        }
    }

    fn finalize_pending(
        &mut self,
        pending: PendingBlock,
        incomplete: bool,
    ) -> AssembledScriptBlock {
        let mut combined = String::with_capacity(pending.total_bytes);
        for part in pending.parts.values() {
            combined.push_str(part);
        }
        let hash = sha256_hex(combined.as_bytes());
        let mut record = pending.base;
        let truncated = if combined.chars().count() > MAX_SCRIPT_TEXT_CHARS {
            let cut: String = combined.chars().take(MAX_SCRIPT_TEXT_CHARS).collect();
            record.fields.insert("ScriptBlockText".to_owned(), cut);
            self.stats.truncated = self.stats.truncated.saturating_add(1);
            true
        } else {
            record.fields.insert("ScriptBlockText".to_owned(), combined);
            false
        };
        AssembledScriptBlock {
            record,
            content_sha256: Some(hash),
            incomplete,
            truncated,
        }
    }
}

fn parse_positive_usize(raw: Option<&str>) -> Option<usize> {
    let val = raw?.trim().parse::<usize>().ok()?;
    (val >= 1).then_some(val)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::events::Timestamp;

    fn block_part(id: &str, num: usize, total: usize, text: &str) -> Record {
        let mut fields = BTreeMap::new();
        fields.insert("ScriptBlockId".to_owned(), id.to_owned());
        fields.insert("MessageNumber".to_owned(), num.to_string());
        fields.insert("MessageTotal".to_owned(), total.to_string());
        fields.insert("ScriptBlockText".to_owned(), text.to_owned());
        fields.insert("Path".to_owned(), r"C:\Scripts\deploy.ps1".to_owned());
        Record {
            event_id: EVENT_SCRIPT_BLOCK,
            record_id: Some(u64::try_from(num).unwrap_or(0)),
            channel: Some("Windows-PowerShell/Operational".to_owned()),
            activity_id: None,
            time_created: Timestamp::from_unix_micros(1_700_000_000_000_000).unwrap(),
            fields,
        }
    }

    #[test]
    fn reassembles_out_of_order_parts_and_hashes_full_script() {
        let mut asm = ScriptBlockAssembler::with_default_wait();
        let id = "11111111-2222-3333-4444-555555555555";
        assert!(
            asm.push(block_part(id, 3, 3, "Write-Host 'done'"), 10)
                .is_empty()
        );
        assert!(asm.push(block_part(id, 1, 3, "$x = 1;\n"), 20).is_empty());
        let ready = asm.push(block_part(id, 2, 3, "$y = $x + 2;\n"), 30);
        assert_eq!(ready.len(), 1);
        let assembled = ready.first().unwrap();
        let expected = "$x = 1;\n$y = $x + 2;\nWrite-Host 'done'";
        assert_eq!(
            assembled
                .record
                .fields
                .get("ScriptBlockText")
                .map(String::as_str),
            Some(expected)
        );
        assert_eq!(
            assembled.content_sha256,
            Some(sha256_hex(expected.as_bytes()))
        );
        assert!(!assembled.incomplete);
        assert!(!assembled.truncated);
    }

    #[test]
    fn oversized_script_is_hashed_in_full_before_truncation() {
        let mut asm = ScriptBlockAssembler::with_default_wait();
        let id = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee";
        let part_a = "A".repeat(20_000);
        let part_b = "B".repeat(20_000);
        let full = format!("{part_a}{part_b}");

        assert!(asm.push(block_part(id, 1, 2, &part_a), 0).is_empty());
        let ready = asm.push(block_part(id, 2, 2, &part_b), 100);
        assert_eq!(ready.len(), 1);
        let assembled = ready.first().unwrap();
        assert!(assembled.truncated);
        assert!(!assembled.incomplete);
        assert_eq!(assembled.content_sha256, Some(sha256_hex(full.as_bytes())));
        assert_eq!(
            assembled
                .record
                .fields
                .get("ScriptBlockText")
                .map(|s| s.chars().count()),
            Some(MAX_SCRIPT_TEXT_CHARS)
        );
        assert_eq!(asm.stats().truncated, 1);
    }

    #[test]
    fn timed_out_partial_block_is_emitted_as_incomplete() {
        let mut asm = ScriptBlockAssembler::new(1_000);
        let id = "99999999-8888-7777-6666-555555555555";
        assert!(asm.push(block_part(id, 1, 3, "part1"), 100).is_empty());
        assert!(asm.expire(1_099).is_empty());
        let expired = asm.expire(1_100);
        assert_eq!(expired.len(), 1);
        assert!(expired.first().unwrap().incomplete);
        assert_eq!(asm.stats().timed_out, 1);
    }

    #[test]
    fn rejects_mismatched_total_and_cleans_order_queue() {
        let mut asm = ScriptBlockAssembler::new(10_000);
        let id = "aaaaaaaa-1111-2222-3333-444444444444";
        assert!(asm.push(block_part(id, 1, 2, "part1"), 100).is_empty());
        // Mismatched total (3 vs pending 2) must be rejected as malformed.
        let bad = asm.push(block_part(id, 3, 3, "part3"), 150);
        assert_eq!(bad.len(), 1);
        assert!(bad.first().unwrap().incomplete);
        assert_eq!(asm.stats().malformed, 1);
        // Completing with the real 2/2 succeeds and cleans the order queue.
        let ok = asm.push(block_part(id, 2, 2, "part2"), 200);
        assert_eq!(ok.len(), 1);
        assert!(!ok.first().unwrap().incomplete);
        assert_eq!(
            ok.first()
                .unwrap()
                .record
                .fields
                .get("ScriptBlockText")
                .map(String::as_str),
            Some("part1part2")
        );
        assert!(asm.order.is_empty());
    }
}
