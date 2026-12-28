//! Multi-part PowerShell 4104 script block reassembly (#207).

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};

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
/// Maximum Unicode scalar values stored in canonical `script.text`.
pub const MAX_SCRIPT_TEXT_CHARS: usize = 32_767;

/// Drop / eviction counters for [`ScriptBlockAssembler`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ScriptBlockStats {
    /// Partial blocks released early because the pending table was full.
    pub evicted: u64,
    /// Partial blocks released incomplete after the wait window expired.
    pub timed_out: u64,
    /// Records whose `MessageNumber` or `MessageTotal` exceeded limits or were malformed.
    pub malformed: u64,
    /// Assembled blocks whose text exceeded [`MAX_SCRIPT_TEXT_CHARS`].
    pub truncated: u64,
}

/// One reassembled (or standalone) PowerShell 4104 record ready for mapping.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AssembledScriptBlock {
    /// Record with `ScriptBlockText` reassembled (and truncated to [`MAX_SCRIPT_TEXT_CHARS`] if oversized).
    pub record: Record,
    /// SHA-256 of the full reassembled `ScriptBlockText` before truncation, if text was present.
    pub content_sha256: Option<Sha256Hex>,
    /// Whether one or more parts were missing.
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
    order: BTreeSet<(u64, String)>,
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
    /// Creates an assembler with `wait` microseconds before emitting an incomplete block.
    #[must_use]
    pub const fn new(wait: u64) -> Self {
        Self {
            wait,
            pending: BTreeMap::new(),
            order: BTreeSet::new(),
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

    /// Number of multipart blocks still waiting for fragments.
    #[must_use]
    pub fn pending(&self) -> usize {
        self.pending.len()
    }

    /// Counters for evictions, timeouts, malformed part numbers, and truncations.
    #[must_use]
    pub const fn stats(&self) -> ScriptBlockStats {
        self.stats
    }

    /// Feeds one PowerShell record at monotonic time `now` (microseconds).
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
            (_, None, None)
                if !record.fields.contains_key("MessageNumber")
                    && !record.fields.contains_key("MessageTotal") =>
            {
                out.push(self.finalize_single(record, false));
            }
            (_, Some(1), Some(1)) => out.push(self.finalize_single(record, false)),
            (Some(id), Some(num), Some(tot)) if tot <= MAX_PARTS && num <= tot => {
                let id_owned = id.to_owned();
                if self.pending.get(&id_owned).is_some_and(|e| e.total != tot) {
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
                let text = record.fields.get("ScriptBlockText").cloned();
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
                    self.order.insert((deadline, id_owned.clone()));
                }
                if let Some(existing) = entry.parts.get(&num) {
                    if text.as_deref() != Some(existing.as_str()) {
                        self.stats.malformed = self.stats.malformed.saturating_add(1);
                    }
                } else {
                    if num == 1 {
                        entry.base = record;
                    }
                    if let Some(text) = text {
                        if entry.total_bytes.saturating_add(text.len()) <= MAX_ASSEMBLED_BYTES {
                            entry.total_bytes = entry.total_bytes.saturating_add(text.len());
                            entry.parts.insert(num, text);
                        } else {
                            entry.capped = true;
                        }
                    }
                }
                if (entry.parts.len() == entry.total || entry.capped)
                    && let Some(done) = self.pending.remove(&id_owned)
                {
                    self.order.remove(&(done.deadline, id_owned));
                    let incomplete = done.parts.len() != done.total || done.capped;
                    out.push(self.finalize_pending(done, incomplete));
                }
            }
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
        while self
            .order
            .first()
            .is_some_and(|&(deadline, _)| deadline <= now)
        {
            if let Some((_, id)) = self.order.pop_first()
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
        std::mem::take(&mut self.pending)
            .into_values()
            .map(|d| self.finalize_pending(d, true))
            .collect()
    }

    fn evict_oldest(&mut self) -> Option<AssembledScriptBlock> {
        while let Some((_, id)) = self.order.pop_first() {
            if let Some(done) = self.pending.remove(&id) {
                self.stats.evicted = self.stats.evicted.saturating_add(1);
                return Some(self.finalize_pending(done, true));
            }
        }
        None
    }

    fn finish_text(&mut self, mut record: Record, text: String) -> AssembledScriptBlock {
        let hash = sha256_hex(text.as_bytes());
        let truncated = if text.chars().count() > MAX_SCRIPT_TEXT_CHARS {
            record.fields.insert(
                "ScriptBlockText".to_owned(),
                text.chars().take(MAX_SCRIPT_TEXT_CHARS).collect(),
            );
            self.stats.truncated = self.stats.truncated.saturating_add(1);
            true
        } else {
            record.fields.insert("ScriptBlockText".to_owned(), text);
            false
        };
        AssembledScriptBlock {
            record,
            content_sha256: Some(hash),
            incomplete: false,
            truncated,
        }
    }

    fn finalize_single(&mut self, mut record: Record, incomplete: bool) -> AssembledScriptBlock {
        match (record.fields.remove("ScriptBlockText"), incomplete) {
            (Some(text), false) => self.finish_text(record, text),
            _ => AssembledScriptBlock {
                record,
                content_sha256: None,
                incomplete,
                truncated: false,
            },
        }
    }

    fn finalize_pending(
        &mut self,
        pending: PendingBlock,
        incomplete: bool,
    ) -> AssembledScriptBlock {
        if incomplete {
            // The canonical event has no partial-script marker. Keep metadata,
            // and never attribute a fragment or its hash to the whole script.
            return self.finalize_single(pending.base, true);
        }
        let mut combined = String::with_capacity(pending.total_bytes);
        for part in pending.parts.values() {
            combined.push_str(part);
        }
        self.finish_text(pending.base, combined)
    }
}

fn parse_positive_usize(raw: Option<&str>) -> Option<usize> {
    let s = raw?.trim();
    (!s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()))
        .then(|| s.parse::<usize>().ok())
        .flatten()
        .filter(|&v| v >= 1)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::indexing_slicing)]
    use super::*;
    use crate::events::Timestamp;

    fn block_part(id: &str, num: usize, total: usize, text: &str) -> Record {
        Record {
            event_id: EVENT_SCRIPT_BLOCK,
            record_id: Some(u64::try_from(num).unwrap_or(0)),
            channel: Some("Windows-PowerShell/Operational".into()),
            activity_id: None,
            time_created: Timestamp::from_unix_micros(1_700_000_000_000_000).unwrap(),
            fields: BTreeMap::from([
                ("ScriptBlockId".into(), id.into()),
                ("MessageNumber".into(), num.to_string()),
                ("MessageTotal".into(), total.to_string()),
                ("ScriptBlockText".into(), text.into()),
                ("Path".into(), r"C:\Scripts\deploy.ps1".into()),
            ]),
        }
    }

    #[test]
    fn reassembles_truncates_expires_and_rejects_mismatched_totals() {
        let mut asm = ScriptBlockAssembler::with_default_wait();
        let id = "11111111-2222-3333-4444-555555555555";
        assert!(
            asm.push(block_part(id, 3, 3, "Write-Host 'done'"), 10)
                .is_empty()
        );
        assert!(asm.push(block_part(id, 1, 3, "$x = 1;\n"), 20).is_empty());
        let ready = asm.push(block_part(id, 2, 3, "$y = $x + 2;\n"), 30);
        let a = ready.first().unwrap();
        let exp = "$x = 1;\n$y = $x + 2;\nWrite-Host 'done'";
        assert_eq!(
            (
                ready.len(),
                a.record.fields.get("ScriptBlockText").map(String::as_str),
                a.content_sha256,
                a.incomplete,
                a.truncated
            ),
            (1, Some(exp), Some(sha256_hex(exp.as_bytes())), false, false)
        );

        let (pa, pb) = ("A".repeat(20_000), "B".repeat(20_000));
        let full = format!("{pa}{pb}");
        assert!(asm.push(block_part("big", 1, 2, &pa), 0).is_empty());
        let ready = asm.push(block_part("big", 2, 2, &pb), 100);
        let a = ready.first().unwrap();
        assert!(
            a.truncated && !a.incomplete && a.content_sha256 == Some(sha256_hex(full.as_bytes()))
        );
        assert_eq!(
            (
                a.record.fields["ScriptBlockText"].chars().count(),
                asm.stats().truncated
            ),
            (MAX_SCRIPT_TEXT_CHARS, 1)
        );

        let mut asm = ScriptBlockAssembler::new(1_000);
        assert!(asm.push(block_part("t", 1, 3, "part1"), 100).is_empty());
        assert!(asm.expire(1_099).is_empty());
        let expired = asm.expire(1_100);
        assert!(expired.len() == 1 && expired[0].incomplete && asm.stats().timed_out == 1);
        assert!(expired[0].content_sha256.is_none());
        assert!(!expired[0].record.fields.contains_key("ScriptBlockText"));
        assert_eq!(expired[0].record.fields["Path"], r"C:\Scripts\deploy.ps1");

        let mut asm = ScriptBlockAssembler::new(10_000);
        assert!(asm.push(block_part("m", 1, 2, "part1"), 100).is_empty());
        let bad = asm.push(block_part("m", 3, 3, "part3"), 150);
        assert!(bad.len() == 1 && bad[0].incomplete && asm.stats().malformed == 1);
        assert!(bad[0].content_sha256.is_none());
        assert!(!bad[0].record.fields.contains_key("ScriptBlockText"));
        let ok = asm.push(block_part("m", 2, 2, "part2"), 200);
        assert!(
            ok.len() == 1
                && !ok[0].incomplete
                && ok[0].record.fields["ScriptBlockText"] == "part1part2"
                && asm.order.is_empty()
        );
    }

    #[test]
    fn incomplete_or_malformed_fragments_never_supply_a_whole_script_identity() {
        let mut asm = ScriptBlockAssembler::with_default_wait();
        let oversized = block_part("large", 1, 2, &"x".repeat(MAX_ASSEMBLED_BYTES + 1));
        let mut malformed = block_part("bad-total", 1, 2, "fragment");
        malformed
            .fields
            .insert("MessageTotal".into(), "invalid".into());
        let mut missing = block_part("missing-text", 1, 2, "unused");
        missing.fields.remove("ScriptBlockText");
        assert!(asm.push(missing, 0).is_empty());
        assert!(
            asm.push(block_part("missing-text", 2, 2, "tail"), 1)
                .is_empty()
        );
        let mut blocks = asm.flush();
        blocks.extend(asm.push(oversized, 2));
        blocks.extend(asm.push(malformed, 3));
        assert_eq!(blocks.len(), 3);
        for block in blocks {
            assert!(block.incomplete);
            assert!(block.content_sha256.is_none());
            assert!(!block.record.fields.contains_key("ScriptBlockText"));
        }
    }

    #[test]
    fn handles_out_of_order_deadlines_conflicting_duplicates_and_signed_numbers() {
        // Earlier deadline inserted after a later deadline must still expire on time.
        let mut asm = ScriptBlockAssembler::new(1_000);
        assert!(asm.push(block_part("later", 1, 2, "a"), 500).is_empty());
        assert!(asm.push(block_part("earlier", 1, 2, "b"), 100).is_empty());
        let expired = asm.expire(1_200);
        assert_eq!(expired.len(), 1);
        assert_eq!(
            expired[0]
                .record
                .fields
                .get("ScriptBlockId")
                .map(String::as_str),
            Some("earlier")
        );
        assert_eq!(asm.pending(), 1);

        // Conflicting duplicate part 1 must not overwrite part 1's metadata or text.
        let mut asm = ScriptBlockAssembler::new(10_000);
        assert!(asm.push(block_part("dup", 1, 2, "first"), 10).is_empty());
        let mut spoofed = block_part("dup", 1, 2, "tampered");
        spoofed.fields.insert("Path".into(), r"C:\evil.ps1".into());
        assert!(asm.push(spoofed, 20).is_empty());
        assert_eq!(asm.stats().malformed, 1);
        let ready = asm.push(block_part("dup", 2, 2, "second"), 30);
        assert_eq!(ready.len(), 1);
        assert_eq!(ready[0].record.fields["ScriptBlockText"], "firstsecond");
        assert_eq!(ready[0].record.fields["Path"], r"C:\Scripts\deploy.ps1");

        // Signed MessageNumber/MessageTotal must be treated as malformed.
        let mut signed = block_part("signed", 1, 1, "Write-Host 1");
        signed.fields.insert("MessageNumber".into(), "+1".into());
        let out = asm.push(signed, 40);
        assert!(out.len() == 1 && out[0].incomplete && out[0].content_sha256.is_none());
        assert_eq!(asm.stats().malformed, 2);
    }
}
