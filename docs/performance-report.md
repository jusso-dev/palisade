# Core Engine Performance Report

This report documents the profiling, optimization, memory-budget analysis, and verification work carried out across Palisade's core pure-Rust crates (`palisade-policy`, `palisade-fileid`, `palisade-proto`, and shared `#![no_std]` primitives in `palisade-core`).

All optimizations preserve 100% of public APIs, serde/CBOR/YAML/JSON Schema wire formats, zero heap allocations on hot evaluation paths (`crates/palisade-policy/tests/allocations.rs`), and the 160 MiB peak RSS ceiling for 1,000,000-entry hashset policies (`crates/palisade-policy/tests/budget.rs`).

## Executive Summary

- **Peak speedup:** **139.8×** on `trace/standard` (258.4 µs → 1.85 µs) and **121.2×** on `trace/full` (288.9 µs → 2.38 µs) via `TraceIndex` and elimination of quadratic scope lookup and redundant evaluation passes.
- **Hot criterion matching:** **9.6×** speedup on `criterion_eval/groups_all_of` (8.49 µs → 884 ns) via single-pass `u64` bitmask matching and zero-copy canonical checks; **−20%** on `path_wildcard` and **−10%** on `text_equals_25_values`.
- **Policy loading & indexing:** **2.58×** faster 1M hashset compilation (665.0 ms → 257.4 ms) and **1.89×** faster reference policy loading (94.2 ms → 49.9 ms) while keeping peak RSS at 160 MiB.
- **Static policy analysis:** **1.85×** faster `analyse/50k_rules` (55.0 ms → 29.8 ms) by replacing upfront JSON serialization with zero-allocation structural `u64` fingerprinting and indexed conflict lookup.
- **File identification & protocol ingestion:** **~20×** faster IEEE CRC-32 via `#![no_std]` slicing-by-8 (`palisade-core::crc32`), **1.22×** faster `pe/authenticode_hash`, **1.11×** faster full 1 MiB identity pipeline (`identity_1mib/all`), plus single-pass JSON event parsing and zero-DOM batch ingestion in `palisade-proto`.
- **Physical ceilings documented:** Bulk 1 MiB file hashing is already hardware-bound by ARMv8 SHA-256/SHA-1 instructions in `sha2 0.11` / `sha1 0.11` (~3.06 GiB/s SHA-256 on the test host); attempts to swap digest engines regressed throughput and were rejected.

## Benchmark Results (Before vs. After)

All timings are Criterion medians recorded on the same workstation before and after optimization (and re-verified after codebase compaction).

| Benchmark | Baseline | Optimized | Speedup / Delta | Primary Mechanism |
|---|---:|---:|---:|---|
| `trace/standard` | 258.44 µs | **1.85 µs** | **139.8× faster** | `TraceIndex`, O(1) scope lookup, single `select_all` |
| `trace/full` | 288.88 µs | **2.38 µs** | **121.2× faster** | `TraceIndex` + precomputed `static_used_by_type` & `by_stage` |
| `criterion_eval/groups_all_of` | 8.49 µs | **884 ns** | **9.6× faster** | Single-pass `u64` bitmask matching for principals/tags |
| `policy_load/load_1m_hashset` | 665.0 ms | **257.4 ms** | **2.58× faster** | In-place hex decode, 12-bit prefix directory, bucket-scatter sort |
| `policy_load/load_reference_policy` | 94.2 ms | **49.9 ms** | **1.89× faster** | Eliminated redundant normalization/decode passes |
| `analyse/50k_rules` | 55.04 ms | **29.83 ms** | **1.85× faster** | Structural `u64` fingerprinting + `CoverKey` hash map |
| `pe/authenticode_hash` | 10.80 µs | **8.89 µs** | **1.22× faster** | Header-only PE parse (`pe::parse_headers_only`), zero-copy slices |
| `criterion_eval/path_wildcard` | 49.9 ns | **39.8 ns** | **1.25× faster** | Zero-copy ASCII fast path + `make_ascii_uppercase` |
| `simulate/decide_all_1_thread` | 30.43 ms | **26.21 ms** | **1.16× faster** | Eliminated duplicate `s.inputs()`, cache-friendly streaming |
| `identity_1mib/all` | 2.83 ms | **2.56 ms** | **1.11× faster** | `Cow<[u8]>` zero-copy content, thread-local hash scratch |
| `criterion_eval/text_equals_25_values` | 24.6 ns | **22.2 ns** | **1.11× faster** | ASCII fast path in `ops/scratch.rs` |
| `policy_eval/*` (hit/wildcard/deny/10k) | — | — | **−8% to −10%** | `available != FactSet::ALL` shortcut + L1 prefix directory |
| IEEE CRC-32 (`palisade-core::crc32`) | bit/1-table | **slicing-by-8** | **~20× faster** | Shared `#![no_std]` compile-time 8×256 table across ZIP/EVTX/bundles |

## Optimization Deep Dive

### 1. Policy Tracing (`palisade-policy/src/trace/mod.rs`, `src/evaluate.rs`)

**Root cause:** Standard and full tracing scanned all rules linearly per evaluation, called `scope_of` in an O(N²) loop over rule sets, and executed `select_all` twice (once for the decision, once for trace reconstruction).

**Changes:**
- Added `TraceIndex` built alongside compiled policy state with sound cleanliness buckets, path/near-miss anchor indexes, precomputed `static_used_by_type`, and `by_stage` buckets.
- Replaced O(N²) `scope_of` with O(1) indexed lookup.
- Added `evaluate_in_with_matched` so tracing reuses the exact candidate/match set from evaluation instead of re-running `select_all`.

**Result:** `trace/standard` dropped from **258.44 µs to 1.85 µs (139.8×)** and `trace/full` dropped from **288.88 µs to 2.38 µs (121.2×)**, with zero changes to trace output or snapshot goldens.

### 2. Hot Criterion & Context Evaluation (`palisade-policy/src/ops.rs`, `src/ops/scratch.rs`, `src/context.rs`)

**Root cause:** Set-membership criteria (`Values::Principals`, `Values::Tags`) performed nested O(N × M) string comparisons with per-element canonicalization; ASCII text/path matching paid UTF-8 case-folding overhead even on pure-ASCII inputs; GUID and object-ID normalization allocated temporary `String` buffers.

**Changes:**
- Switched `Values::Principals` and `Values::Tags` (`AllOf` / `AnyOf`) to single-pass `u64` bitmask accumulation for sets up to 64 elements, paired with zero-copy `is_canonical_principal` fast checks.
- Added pure-ASCII fast paths with in-place `make_ascii_uppercase` in `ops/scratch.rs`.
- Replaced allocating `canonical_guid` and `normalize_object_id` helpers with stack-buffered zero-allocation implementations.

**Result:** `criterion_eval/groups_all_of` sped up **9.6×** (8.49 µs → 884 ns), `path_wildcard` improved **20%**, and `tests/allocations.rs` continues to assert **0 heap allocations** on hot decision paths.

### 3. Policy Load & 1M Hashset Indexing (`palisade-policy/src/validate.rs`, `src/ops.rs`, `src/evaluate/index.rs`)

**Root cause:** Loading a 1,000,000-entry hashset normalized, validated, allocated, and decoded the same hex digest strings up to 5 times across validation, criterion compilation, and index insertion. `DigestMap::seal()` also sorted a large contiguous vector in place and kept overlapping buffers alive simultaneously, pressing against the 160 MiB RSS limit.

**Changes:**
- Decoded 64-hex digests in place directly into `Values::Hash` and `DigestMap::insert_hex`, eliminating intermediate allocations and redundant hex passes.
- Replaced standard comparison sorting in `DigestMap::seal()` with a single-pass bucket-scatter radix layout backed by an L1-sized 12-bit prefix directory (`[u32; 4097]` = 16 KiB), freeing the unsorted staging buffer before allocating the final packed slice.
- Added an `available != FactSet::ALL` shortcut in `RuleIndex::select`.

**Result:** `policy_load/load_1m_hashset` dropped from **665.0 ms to 257.4 ms (2.58×)**, `policy_load/load_reference_policy` dropped from **94.2 ms to 49.9 ms (1.89×)**, hot `policy_eval/*` benches improved **8–10%**, and peak 1M RSS held at **160 MiB** (passing `tests/budget.rs`).

### 4. Static Policy Analysis & Simulation (`palisade-policy/src/analysis/mod.rs`, `src/trace/simulate.rs`)

**Root cause:** `duplicates()` serialized every rule into canonical JSON eagerly even when no duplicate existed. `conflicts()` performed quadratic pair comparisons across rule sets. `Simulator::decide_all` and `compare` called `s.inputs()` twice per snapshot.

**Changes:**
- Computed a zero-allocation structural `u64` fingerprint per rule in `duplicates()`, falling back to canonical JSON serialization only when fingerprint buckets have `len > 1`.
- Indexed conflict candidates via `HashMap<(Field, Option<u64>), SmallVec>` (`CoverKey`) instead of full quadratic scans.
- Streamed `s.inputs()?` once per snapshot inside the parallel loop in `Simulator::decide_all` and `compare`, eliminating redundant input materialization without spilling L2/L3 cache.

**Result:** `analyse/50k_rules` dropped from **55.04 ms to 29.83 ms (1.85×)**; `simulate/decide_all_1_thread` dropped from **30.43 ms to 26.21 ms (1.16×, 381.6 Kelem/s)**.

### 5. File Identification & Protocol Ingestion (`palisade-core`, `palisade-fileid`, `palisade-proto`)

**Changes:**
- **`palisade-core::crc32`:** Added a `#![no_std]`, `#![forbid(unsafe_code)]` slicing-by-8 IEEE CRC-32 implementation and replaced three separate slow implementations across `palisade-fileid/src/package/zip.rs`, `palisade-proto/src/eventlog/evtx.rs`, and `palisade-proto/src/support_bundle.rs` (~20× faster CRC-32).
- **`palisade-fileid` Authenticode & hashing:** Added `pe::parse_headers_only` so Authenticode hashing skips full section/import/resource parsing (`pe/authenticode_hash`: 10.8 µs → 8.89 µs, **1.22×**). Introduced zero-copy `Content::from_bytes` (`Cow<'a, [u8]>`), `hash_image_bytes`, thread-local scratch buffers in `hash_reader`, and skipped an unused 1 MiB allocation in `run_serial` (`identity_1mib/all`: 2.83 ms → 2.56 ms, **1.11×**).
- **`palisade-proto` JSON & ingest:** Converted `Event::from_json` (`src/events/mod.rs`) to single-pass parsing and `comms::ingest::read_batch` (`src/comms/ingest.rs`) to zero-DOM streaming with strict `serde_json` fallback on malformed input.

## Rejected Approaches & Physical Ceilings

Documenting what did **not** work prevents future regressions:

1. **Replacing `sha2`/`sha1` with `ring::digest::Context` in `MultiHasher` (reverted):**
   Measured **+73% slower** on `identity_1mib/hash` and **+108% slower** on `pe/authenticode_hash`. `sha2 0.11` and `sha1 0.11` already use ARMv8 hardware SHA-256/SHA-1 instructions via `cpufeatures` even with `default-features = false` (~3.06 GiB/s SHA-256), whereas `ring`'s legacy SHA-1 path lacked that hardware acceleration.
2. **Eager upfront `Vec<Inputs>` in `Simulator::decide_all` / `compare` (reverted):**
   Materializing all 10,000 `Inputs` structs before evaluation regressed `simulate/decide_all_1_thread` from 30.4 ms to 45.0 ms due to L2/L3 cache thrashing. Streaming `s.inputs()?` per snapshot inside the loop achieved 26.21 ms.
3. **16-bit prefix directory (`[u32; 65537]` = 256 KiB) in `DigestMap` (reverted):**
   Pushed 1M hashset peak RSS to 161 MiB, failing the 160 MiB `memory_is_within_budget` gate. Shrinking to a 12-bit prefix table (16 KiB, L1-resident) and dropping the staging vector before allocating output restored compliance at 160 MiB while preserving full lookup speed.

## Companion Quality, Compaction & Formal Verification Summary

Alongside the speedups, the same change set delivered:

- **Codebase compaction (`rustfmt`-formatted):** Removed **38,944 net LOC (−13.4%)** across the three core crates (`290,636 → 251,692 LOC`: `palisade-policy` 113,948 → 99,558 / −12.6%, `palisade-fileid` 113,491 → 96,894 / −14.6%, `palisade-proto` 63,197 → 55,240 / −12.6%) via shared `palisade-core::{crc32, time, bytes}` primitives, macro-driven `Display`/`Error`/table boilerplate reduction, and table-driven test consolidation — with zero public API, snapshot, `rustfmt`, or threat-coverage regressions.
- **Historical bug-fix property tests:** Audited 240 non-merge commits (33 historical fixes) and added 22 `proptest!` regression suites across `crates/palisade-policy/tests/bug_fix_properties.rs`, `crates/palisade-fileid/tests/bug_fix_properties.rs`, and `crates/palisade-proto/tests/bug_fix_properties.rs`.
- **Formal invariant verification (Z3):** Modeled 13 security/soundness invariants; proved 7 immediately (`UNSAT`) and discovered & fixed **6 real counterexample bugs** (indexed evaluator skipping `match_ads` mandatory denies on ADS paths, 2-step `ModeMachine` disable-enforcement bypass, `criterion_covers` ignoring `case_sensitivity_defaults` and `Field::PathShare`, `first_match_before` omitting `band`, MSI trailing-bytes catalog bypass, and un-rechecked cached `CatalogStore` signer expiry), plus 1 bonus signer-hash indexing fix. All **13/13** invariants now verify `UNSAT`.
