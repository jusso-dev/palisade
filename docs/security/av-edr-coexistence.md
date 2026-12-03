# Antivirus and EDR coexistence

Palisade is designed to run alongside existing antivirus (AV) and endpoint detection and response
(EDR) agents on Windows workstations, servers, and multi-session hosts without degrading interactive
or server workloads. Because application-control scanning, event spooling, and real-time process
telemetry overlap with the file-system and kernel hooks used by other security tools, explicit
coexistence configuration prevents feedback loops, database lock contention, and Event Tracing for
Windows (ETW) session exhaustion.

## Exclusions to configure in third-party AV/EDR products

Exclude Palisade's own signed executables and state directories from real-time on-access scanning in
third-party AV/EDR products. Scanning Palisade's append-only event spool or SQLite stores on every
write causes lock contention and double I/O.

### Executables (process exclusions)

| Binary | Default path | Purpose |
|---|---|---|
| Agent service | `%ProgramFiles%\Palisade\palisade-agent.exe` | Policy evaluation, ETW consumer, inventory scanner, event uploader |
| Watchdog service | `%ProgramFiles%\Palisade\palisade-watchdog.exe` | Service liveness and tamper monitor |
| Tray helper | `%ProgramFiles%\Palisade\palisade-tray.exe` | Per-session status and notification helper |

### Data and state paths (folder exclusions)

| Directory | Contents | Reason |
|---|---|---|
| `%ProgramData%\Palisade\data\spool` | Append-only segmented event spool (`*.seg`, `spool.state`) | High-frequency sequential appends and segment rotation |
| `%ProgramData%\Palisade\data\inventory` | SQLite inventory store (`inventory.sqlite3`, WAL/SHM files) | Frequent transactional updates during baseline scans and USN polling |
| `%ProgramData%\Palisade\data\policy` | Signed policy bundle cache and rollback state | Atomic durable renames during policy activation |
| `%ProgramData%\Palisade\data\health.json` | Local health snapshot | Rewritten every health interval |

Keep tamper protection enabled on these folders so only `SYSTEM` and local administrators can
modify them. Never grant broad write access to excluded directories.

## Scoped performance exclusions inside Palisade

When another security tool, build system, or database engine generates heavy temporary file churn,
use Palisade's typed, time-boxed performance exclusions (`policy.exclusions.*`) rather than turning
off monitoring globally:

- `inventory_exclusions`: absolute path prefixes omitted from background inventory and consistency
  scans (for example, large ephemeral build output or database staging directories).
- `hash_skip_paths`: large non-executable data directories classified by extension only. Files with
  executable extensions are always hashed regardless of this setting.
- `monitoring_exclusions`: process image paths or `sha256:<hex>` digests whose child activity and
  image loads are omitted from event enrichment. Execution decisions for the excluded process itself
  are still evaluated.

### Security boundaries

- Performance exclusions **never** bypass execution decisions in M1. Any unknown exclusion kind is
  rejected fail-closed.
- Every exclusion requires an `owner`, a `reason`, and an `expires_at` timestamp at most one year
  after creation. Validation and audit logs flag every active exclusion as weakening visibility.
- Protected locations cannot be excluded: Palisade's own install and data folders, `%SystemRoot%`,
  entire drive roots, or top-level user-writable roots (`Users`, `ProgramData`, `Temp`, and the
  roots of `Program Files` / `Program Files (x86)`). Narrow sub-directories inside a program folder
  (such as `C:\Program Files\ExampleDb\Data`) are permitted when justified.

## ETW session limits and kernel logger contention

Windows enforces a system-wide limit on concurrent ETW trace logger sessions (64 by default; once
exhausted, new trace sessions fail with `ERROR_NO_SYSTEM_RESOURCES`, error `1450`). In addition,
only a single consumer on the host may own the legacy `NT Kernel Logger` session at a time.

### How Palisade avoids kernel-logger conflicts

- Palisade starts its own dedicated real-time session named `Palisade-Agent-Trace` and enables the
  kernel process provider by GUID rather than claiming `NT Kernel Logger`.
- On startup, if a stale `Palisade-Agent-Trace` session remains after an unclean shutdown, Palisade
  stops only its own named session and recreates it; it never stops sessions owned by other tools.

### Automated health diagnostics (`EtwSessionLimit`)

The agent's `resources` subsystem periodically queries active ETW sessions via `QueryAllTracesW`
and surfaces interop warnings in agent health (`health.json` and check-in `HealthDetail`):

- **Healthy**: sufficient session headroom remains (fewer than 56 of 64 active sessions by default).
- **Degraded (`EtwSessionLimit`) — near limit**: active sessions have reached the warning threshold
  (default 56/64). If another product also holds `NT Kernel Logger`, the diagnostic notes that
  contention alongside the session count.
- **Degraded (`EtwSessionLimit`) — limit reached**: active sessions have reached the OS maximum
  (64/64). If `Palisade-Agent-Trace` is not running, the health message explicitly flags that
  process monitoring telemetry is impacted.

Only aggregate counts and well-known OS logger state are reported in health diagnostics; third-party
session names and local paths are never exported.

### Operator troubleshooting

1. List active ETW sessions on an affected host as Administrator:

   ```powershell
   logman query -ets
   ```

2. Identify stale or duplicate diagnostic sessions left by monitoring tools, performance profilers,
   or overlapping security agents.
3. Verify `Palisade-Agent-Trace` appears in the active list and check `palisade-agent --status` for
   `EtwSessionLimit` or `os_lost` counters.
4. On hosts that legitimately require more than 64 concurrent ETW sessions, follow the operating
   system's documented `MaxLoggers` registry tuning guidance and test under representative load.

## Resource budgets and multi-volume I/O isolation

When coexisting with other endpoint agents on shared storage or multi-session hosts:

- Configure per-device-class budgets under `policy.perf` (`cpu_avg_pct`, `cpu_burst_pct`,
  `memory_soft_mb`, `memory_hard_mb`, `io_read_mbps_background`, `disk_space_min_free_mb`,
  `on_battery`).
- Set the optional `policy.perf.cpu_hard_cap_pct` to enforce a Windows Job Object
  (`JOB_OBJECT_CPU_RATE_CONTROL`) hard ceiling on the agent process tree as a coarse backstop
  alongside cooperative scheduling.
- Background scanners run at `THREAD_MODE_BACKGROUND_BEGIN` (low CPU, I/O, and memory priority),
  pause automatically during user activity, fullscreen/presentation mode, high system CPU, or low
  battery, and isolate each volume in its own I/O token-bucket queue so a slow network share or
  removable drive cannot stall local scans.
