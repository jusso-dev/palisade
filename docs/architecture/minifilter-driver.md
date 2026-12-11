# Palisade Minifilter Driver Architecture (#110)

This document defines the architecture, pre-execution blocking model, wire ABI,
port security, caching semantics, and operational readiness plan for the
optional Palisade Windows filesystem minifilter driver (`palisade-driver`).

Per [ADR 0002](../adr/0002-enforcement-strategy.md), the minifilter is an
optional layered enforcement component that narrows execution beyond the
OS-native code integrity baseline for rules requiring runtime context (user,
parent process, command line, alternate data streams, removable/network media,
and file origin/owner).

---

## 1. Rust-in-Kernel Maturity and Two-Layer Split

`palisade-driver` is structured into two strictly separated layers:

1. **Portable decision core (`#![no_std]`, `#![forbid(unsafe_code)]`)**:
   - Contains `minifilter::{port, cache, callbacks, exclusions}` (#110) and
     the kernel notification engine (`context`, `engine`, `handle`, `registry`,
     `registration`, `ring`, `text`, #111).
   - Zero heap allocations: every table (`StreamContextCache`, `FilterPort`
     in-flight queue, `VolumeTable`, `ExclusionRegistry`, `TrustedAgentList`)
     uses fixed-capacity structures so memory usage is statically bounded.
   - Zero OS calls and zero `unsafe` blocks, allowing full unit, adversarial,
     and 10k-event stress testing on every host OS.
   - Depends exclusively on `palisade-core` (`default-features = false`).

2. **Thin Windows Driver Kit (WDK) FFI shim (`kernel` module, `wdk` feature,
   `x86_64` / `arm64` Windows only)**:
   - The sole allowlisted `unsafe` boundary in `palisade-driver`
     ([ADR 0011](../adr/0011-msrv-and-unsafe-code-policy.md), tracked in
     `unsafe-allowlist.txt`).
   - Converts `FLT_CALLBACK_DATA`, `PCFLT_RELATED_OBJECTS`, `UNICODE_STRING`,
     and Filter Communication Port buffers into plain inputs for the portable
     engine and applies the returned `NTSTATUS` (`STATUS_SUCCESS` or
     `STATUS_ACCESS_DENIED`).

### Maturity Assessment

Using `#![no_std]` Rust in the Windows kernel offers strong memory-safety
guarantees for parser, cache, and state-machine code, but carries real
ecosystem risks:

- **Panic / unwinding**: kernel builds must compile with `panic = "abort"` and
  forbid panicking paths (`unwrap_used`, `expect_used`, checked arithmetic,
  and bounds-checked slicing).
- **WDK binding churn**: upstream Rust WDK crates track evolving Windows SDK
  headers and linker flags across Windows 10/11 and Server releases.
- **Certification tooling**: hardware certification and static driver
  verification pipelines are historically C-first.

---

## 2. C Fallback Plan

If Rust-in-kernel faces a blocking regression, the architecture supports a
low-friction fallback to a thin C driver without disturbing user-mode
components or policy semantics.

### Explicit Fallback Triggers

Switch the kernel shim (or full driver) to C if any of the following occur:

1. **Certification blocker**: Hardware Lab Kit (HLK) / attestation signing
   rejects Rust-compiled `.sys` binaries or fails Code Integrity / HVCI
   verification due to compiler-emitted sections or relocations.
2. **WDK ABI breakage**: A supported Windows release introduces WDK header or
   mitigation changes that Rust WDK bindings cannot track within one release
   cycle.
3. **Toolchain / MSRV blocker**: Kernel-mode linking or `no_std` codegen
   introduces unresolvable Driver Verifier or stack-usage regressions.

### Fallback Seam

- **Shared `#[repr(C)]` wire ABI**: `palisade-core::driver_abi` and
  `palisade-proto::driver_wire` define explicit `#[repr(C)]` headers
  (`WireHeader`, `VerdictRequestFixed`, `VerdictReplyFixed`) and canonical
  little-endian framing with `N-1` minor version negotiation.
- A C shim implements the exact same `\PalisadePort` framing, callback
  registration order, pool tags (`PlsD` / `PlsC`), and `StreamContext` cache
  invariants. Neither `palisade-agent` nor `palisade-proto` requires any
  protocol change.
- Alternatively, the portable `#![no_std]` Rust core can be compiled as a
  `staticlib` invoked from a thin C `DriverEntry` / Filter Manager wrapper if
  only the WDK binding layer is affected.

---

## 3. Altitude Allocation and Coexistence

Windows Filter Manager orders minifilters by numeric altitude within load
order groups:

| Load Order Group | Altitude Range | Role |
|---|---|---|
| `FSFilter Activity Monitor` | `360000` – `389999` | Preferred group for application control and pre-execution policy gating |
| `FSFilter Anti-Virus` | `320000` – `329999` | Alternative group if ordered alongside antimalware scanners |

### Altitude Strategy

- **Development / lab test altitude**: `365100` (inside `FSFilter Activity
  Monitor`), coordinated with `ObRegisterCallbacks` and `CmRegisterCallbackEx`
  altitudes in `palisade-driver::registration`.
- **Production release**: Request an officially assigned altitude from the OS
  vendor's Filter Manager altitude registry before any production signing
  submission; never ship a hardcoded unallocated altitude in signed releases.
- **Coexistence with AV/EDR filters**:
  - Placing Palisade in `FSFilter Activity Monitor` (`360000`–`389999`) sits
    above `FSFilter Anti-Virus` (`320000`–`329999`), allowing Palisade to
    deny unauthorized section creation quickly while avoiding re-entrancy
    deadlocks with lower-layer antimalware scanners.
  - Coexisting filters are inventoried by the agent capability matrix (#113)
    and surfaced via `CapabilityAlert::CoexistenceConflict` when conflicts are
    detected.
  - Known storage/backup filter deadlocks can be mitigated through audited
    **path interoperability exclusions**, which require a mandatory written
    justification.

---

## 4. Lazy Name Normalization

Querying `FltGetFileNameInformation(..., FLT_FILE_NAME_NORMALIZED)` resolves
short (8.3) names, mount points, and symbolic links, but is expensive because
it may issue directory queries down the filesystem stack.

Palisade applies a two-tier **lazy name normalization** strategy:

1. **Fast path (`FLT_FILE_NAME_OPENED`)**:
   - Used for non-executable / non-`SyncTypeCreateSection` pass-throughs,
     trusted-agent/break-glass checks, default ADS/network/removable blocks,
     and **`StreamContext` cache hits** keyed by `(volume_serial, file_id,
     stream_hash)` validated against `usn_or_last_write`.
   - Zero `FLT_FILE_NAME_NORMALIZED` calls are issued on warm cache hits.

2. **Slow path (`FLT_FILE_NAME_NORMALIZED`)**:
   - Invoked lazily only on cache misses, **Second look** re-evaluations, and
     path interoperability exclusion checks before dispatching a
     `VerdictRequest` over `\PalisadePort`.
   - Guarantees the user-mode policy engine always evaluates canonical paths,
     defeating 8.3 short-name, casing, and reparse-point alias bypasses.

---

## 5. Section-Sync and Process-Notify Correlation

Pre-execution blocking is anchored in `IRP_MJ_ACQUIRE_FOR_SECTION_SYNCHRONIZATION`
and correlated with the kernel notification callbacks (#111):

```mermaid
flowchart TD
    A["IRP_MJ_CREATE (FILE_EXECUTE)"] --> B["Track execute intent"]
    C["IRP_MJ_ACQUIRE_FOR_SECTION_SYNCHRONIZATION Pre-Op"] --> D{"SyncTypeCreateSection + PAGE_EXECUTE*?"}
    D -- "No" --> E["Pass through (STATUS_SUCCESS)"]
    D -- "Yes" --> F["Check TrustedAgent / BreakGlass / ADS / Volume Policy / Process Exclusion"]
    F -- "Denied" --> G["Return STATUS_ACCESS_DENIED before code runs"]
    F -- "Continue" --> H{"StreamContext Cache Lookup"}
    H -- "Hit (Opened name)" --> I["Apply cached verdict"]
    H -- "Miss / Second Look" --> J["Lazy Normalized name + Query Agent via \\PalisadePort"]
    J --> K{"VerdictReply / 5s Timeout"}
    K -- "Deny" --> G
    K -- "Allow / AuditAllow" --> L["Update StreamContext + STATUS_SUCCESS"]
    L --> M["PsSetCreateProcessNotifyRoutineEx2 (Parent / Cmdline / Subsystem)"]
    M --> N["PsSetLoadImageNotifyRoutineEx (Observe-only attribution)"]
```

### Key Callback Responsibilities

- **`IRP_MJ_ACQUIRE_FOR_SECTION_SYNCHRONIZATION` (pre-op)**:
  - Intercepts `SyncTypeCreateSection` with `PAGE_EXECUTE*` (`PAGE_EXECUTE`,
    `PAGE_EXECUTE_READ`, `PAGE_EXECUTE_READWRITE`, `PAGE_EXECUTE_WRITECOPY`).
  - Returns `STATUS_ACCESS_DENIED` (`0xC0000022`) **before** any instruction
    in the target EXE, DLL, SYS, CPL, or ADS can execute.
  - **`DataExec`** (non-image data sections mapped executable): audited by
    default (`DataExecPolicy::AuditDefault`), configurable to `Enforce`.
  - **Alternate Data Streams (ADS)**: named streams (`file:stream`) are denied
    by default (`AdsPolicy::DenyByDefault`) and keyed independently in
    `StreamContextCache` so an ADS never inherits the default `$DATA` stream's
    cached Allow verdict.
  - **Volume policies** (`VolumeContext`: `Fixed | Removable | Network |
    Optical | Virtual`):
    - `network_execution`: `Evaluate` or `DenyAll`.
    - `removable_execution`: `Evaluate`, `SignatureRulesOnly` (unsigned
      binaries denied in-kernel; signed binaries forwarded with signature-only
      flag), or `DenyAll`.
  - **`blocked_exe_ux`**:
    - `Fail` (default): fails section creation with `STATUS_ACCESS_DENIED`.
    - `MessageStub`: still fails process creation with `STATUS_ACCESS_DENIED`
      and **never** redirects the executable image to a stub binary; emits a
      `NotifierRequest` asking the user-mode agent to display a notification in
      the caller's Terminal Services session.
  - **No implicit administrator or `SYSTEM` exemption**: elevated and `SYSTEM`
    tokens are evaluated identically to standard users. Only the explicit
    `TrustedAgentList`, an active time-bounded `BreakGlassState` (capped at 4
    hours), or audited exclusions bypass blocking.

- **`IRP_MJ_CREATE` (post-op)**:
  - Tracks handles opened with `FILE_EXECUTE` / `GENERIC_EXECUTE` desired
    access to correlate execute intent with subsequent section creation.

- **`IRP_MJ_WRITE`, `IRP_MJ_SET_INFORMATION`, `IRP_MJ_CLEANUP`**:
  - `IRP_MJ_WRITE`: invalidates the file's `StreamContext` cache entries,
    clears any cached SHA-256 digest, and records writer `origin_pid` and
    `owner_sid` attribution.
  - `IRP_MJ_SET_INFORMATION`: invalidates cached verdicts on rename, hard-link
    creation, and delete disposition.
  - `IRP_MJ_CLEANUP`: on handles closed after writing, finalizes origin/owner
    attribution and guarantees cache invalidation.

- **Cache & Second Look**:
  - `StreamContext` caches `(file_id, usn_or_last_write, verdict,
    policy_generation, hash_cached)`.
  - On policy generation change (or while a policy update is in progress),
    cached entries undergo a **Second look** re-evaluation within the
    configured window (default 10 seconds), passing `hash_cached` so the agent
    can re-evaluate new rules without re-hashing unchanged files.

- **Correlation with #111 Callbacks**:
  - `PsSetCreateProcessNotifyRoutineEx2` receives the full command line,
    creator PID/TID (defeating PPID spoofing), and subsystem flags after
    primary section creation, and can veto via `CreationStatus`.
  - `PsSetLoadImageNotifyRoutineEx` is strictly observe-only; it verifies that
    every user-mode image load was preceded by a section-sync verdict and flags
    any gap as `image_loaded_without_verdict`.

---

## 6. Filter Communication Port Security and Failure Handling

`\PalisadePort` connects `palisade-driver` to `palisade-agent`:

- **Single-connection security**:
  - Port security descriptor enforces a **SYSTEM-only DACL** (`S-1-5-18`).
  - `FilterConnectCommunicationPort` rejects any caller that is not
    `LocalSystem`, fails the minimum code-signing level (`SignerLevel`), is not
    present in the explicit allowed-client binary list, attempts a second
    simultaneous connection, or fails `N-1` ABI version negotiation.
- **Bounded concurrency & back-pressure**:
  - In-flight verdict queue is statically bounded (default **256** requests).
  - Requests arriving when the queue is full trigger immediate back-pressure
    fallback (`FallbackReason::BackPressure`) and increment
    `backpressure_rejections` without blocking kernel threads indefinitely or
    growing memory.
- **Hard 5-second timeout & failure modes** ([ADR 0018](../adr/0018-fail-open-vs-fail-closed-defaults-revised.md)):
  - Any request waiting longer than `verdict_timeout_ms` (default 5,000 ms)
    or arriving while the agent is disconnected resolves via `DriverFailureMode`:
    - `FailSafe`: returns `AuditAllow` while OS-native code integrity remains
      enforcing.
    - `FailSecure`: allows only OS-signed or boot-cached binaries and denies
      all others with `STATUS_ACCESS_DENIED`.
- **Automatic recovery**:
  - On agent crash/disconnect (`FilterDisconnectNotify`), all pending in-flight
    requests fail over cleanly.
  - When the agent restarts and passes `\PalisadePort` authentication, normal
    verdict dispatch resumes automatically and increments `reconnects`.

---

## 7. Driver Verifier and HVCI Readiness

To qualify for Windows hardware certification and hypervisor-enforced code
integrity (HVCI):

- **Non-Paged NX pool allocations only**:
  - All dynamic allocations in the WDK shim use `ExAllocatePool2` with
    `POOL_FLAG_NON_PAGED` (non-executable) and explicit four-byte pool tags:
    - `PlsD` (`POOL_TAG_DRIVER`) for driver/port/context state.
    - `PlsC` (`POOL_TAG_CACHE`) for `StreamContext` verdict cache entries.
  - No RWX sections, no self-modifying code, and no executable pool tags.
- **IRQL discipline**:
  - `IRP_MJ_ACQUIRE_FOR_SECTION_SYNCHRONIZATION` executes at `PASSIVE_LEVEL`;
    `\PalisadePort` synchronous waits (`FltSendMessage`) are issued only at
    `PASSIVE_LEVEL` with no spinlocks held.
  - Short-lived locks protecting cache/port tables are never held across
    `FltSendMessage` or filename queries.
- **Dev-only unload guard**:
  - Production builds always return `STATUS_FLT_DO_NOT_DETACH` from
    `FilterUnloadCallback` for non-mandatory unload attempts, defeating
    `fltmc unload` tampering.
  - Voluntary unload is permitted only when **both** compiled as a development
    build and explicitly configured with `allow_unload_dev_only = true`.
- **Driver Verifier qualification matrix** (executed in the Windows VM test
  harness before any release):
  - Standard settings: Special Pool, Pool Tracking, Force IRQL Checking,
    Deadlock Detection, I/O Verification, Security Checks, and DDI Compliance.
  - HVCI / Code Integrity verification enabled (`verifier /flags 0x02000000`
    plus Memory Integrity active on the test VM) alongside `fltmc` attach /
    detach stress and simulated agent crash/restart loops.
