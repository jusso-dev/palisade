# Agent Tamper Protection, Service Privileges, and Host Class Expectations

This document records the user-mode tamper protection model (`#220`), the
versioned local IPC access model (`#56`, `#220`), Windows service privilege
justifications (`#56`), the operational Event Log channel manifest, and
reduced-protection expectations on Domain Controllers and Server Core.

## Policy-Delivered Tamper Settings (`tamper.*`)

Signed policy bundles may configure `policy.settings.tamper`:

| Field | Values | Default | Behaviour |
|---|---|---|---|
| `tamper.level` | `off \| minimal \| moderate \| strong` | `moderate` | Controls ACL hardening, process mitigation policies, IPC caller verification, and driver enforcement (when present). |
| `tamper.config_read_level` | `0 \| 1 \| 2` | `1` | `0`: SYSTEM full + Administrators read (`pal agent config show` permitted for elevated admins, secrets redacted). `1`: SYSTEM full only (admin reads denied unless a maintenance unlock session is active). `2`: SYSTEM full only plus machine-scope DPAPI encryption at rest. |
| `tamper.safe_mode_register` | `bool` | `true` | Verifies `PalisadeAgent` and `PalisadeWatchdog` remain registered under `SafeBoot\Minimal` and `SafeBoot\Network`. |
| `tamper.integrity_check_interval_s` | `60..=86400` | `300` | Periodic interval for SHA-256 and Authenticode self-integrity verification and protected backup restoration. |
| `tamper.clock_skew_threshold_s` | `60..=3600` | `300` | Maximum divergence between wall clock and counted trusted monotonic time before emitting `tamper.clock.skew`. |

### Tamper Levels

- **`off`**: Protection disabled (requires RBAC `agent.tamper.manage` server-side change or a time-boxed `#222` unlock session).
- **`minimal`**: File/registry/service ACL hardening, IFEO/`SilentProcessExit` monitoring, SafeBoot checks, self-integrity checks with backup restore, and mutual watchdog monitoring (`PalisadeAgent` ↔ `PalisadeWatchdog`).
- **`moderate`** *(default for workstations and servers)*: Adds Windows process mitigation policies (`ProcessDynamicCodePolicy`, `ProcessImageLoadPolicy`, `ProcessExtensionPointDisablePolicy`, `ProcessStrictHandleCheckPolicy`), versioned IPC caller verification, and kernel-driver handle/file/registry callbacks when `#8` is installed.
- **`strong`**: Adds strict image-signature loading checks and debugger-attach denial (reporting `tamper.process.debugger_detected` in user mode and denying debug handles in the driver).

Note: M1 keeps Administrators writable on `%ProgramData%\Palisade` and `HKLM\SOFTWARE\Palisade\Agent` while the installer, token handoff, and `--seal-image` run as admin; standard users cannot tamper, and `STOP` is gated by `TamperGuard`. Reducing Administrators to read-only moves to a higher tamper level once all admin writes route through the SYSTEM service.

## Versioned Local IPC (`\\.\pipe\palisade.agent.v1`)

The service exposes a single versioned, length-prefixed protobuf endpoint with
`PIPE_REJECT_REMOTE_CLIENTS`, `FILE_FLAG_FIRST_PIPE_INSTANCE`, a 64 KiB frame
cap, and a 3-tier DACL (`O:SYG:SYD:P(A;;GA;;;SY)(A;;0x00120083;;;BA)(A;;0x00120083;;;IU)`):

| Tier | Caller Identity | Permitted Verbs |
|---|---|---|
| `Interactive` | Any local interactive user | `status` (coarse enumerated state only, no free text) |
| `Admin` | Elevated local administrator + signed installed `pal.exe` + live PID-pin check | `subsystems`, `config_show` (subject to `tamper.config_read_level`), `unlock`, `collect_diagnostics` |
| `System` | `LocalSystem` (`S-1-5-18`) + signed caller + live PID-pin check | `set_tamper_level`, plus all lower-tier verbs |

For `pal agent` mutations, an elevated administrator can supply a signed unlock
token, a policy-enabled daily code, or the local CLI password via
`--auth-code-file`. Omitting the file uses an active unlock session for the
required operation. Log-level changes and diagnostic collection require
`diagnostics`. Service restart requires `stop`. Check-in, inventory rescan,
cache flush, group refresh and policy rollback require `maintenance`. Signed,
PID-pinned LocalSystem callers can run these commands directly.

## Reduced-Protection Expectations: Domain Controllers and Server Core

### Domain Controllers

The default tamper level for servers and Domain Controllers is **`moderate`**.
To avoid destabilising Active Directory Domain Services (AD DS) and authentication
paths, the following protections are intentionally scoped or reduced on Domain
Controllers:

1. **Registry callback scope (`#8`)**: Kernel registry protection filters only
   Palisade-owned keys (`HKLM\SOFTWARE\Palisade*`, `Services\Palisade*`, and
   IFEO/`SilentProcessExit` subkeys for `palisade*.exe`). It must never intercept
   or delay writes under `SAM`, `SECURITY`, `NTDS`, or Group Policy / `SYSVOL`
   replication paths.
2. **LSASS-adjacent handle stripping (`#8`)**: Process/thread handle stripping
   protects only Palisade service processes and explicitly excludes OS-critical
   system processes (`csrss.exe`, `wininit.exe`, `services.exe`, `smss.exe`,
   `lsass.exe`, and the OS antimalware service). This exclusion allowlist is
   matched by **OS publisher signature and Protected Process level**, never by
   process name alone.
3. **Safe Mode / DSRM**: Directory Services Restore Mode (`BootMode::SafeOther`)
   is detected and emits `tamper.boot.safe_mode`; enforcement follows the policy
   `safe_mode_behaviour` setting (default `audit_only`) so AD recovery workflows
   are never locked out.

### Server Core

Windows Server Core hosts have no desktop shell (`InstallationType == "Server Core"`):

1. **No tray component**: `palisade-tray.exe` and its `Run` autostart entry are
   omitted by the MSI (`Palisade.wxs`).
2. **Per-session helper**: `palisade-session.exe` is only launched for active
   non-zero interactive sessions (`HostEvent::Session`); headless Server Core
   nodes incur zero per-session helper overhead.
3. **Administration and diagnostics**: Operators use `pal agent status`,
   `pal agent subsystems`, and `pal agent config show` locally or over WinRM;
   the `Interactive` IPC tier is unused when no desktop sessions exist.

## Windows Service `RequiredPrivileges` Justification (`#56`)

Both `PalisadeAgent` and `PalisadeWatchdog` run as `LocalSystem` with
`SERVICE_SID_TYPE_UNRESTRICTED` (enabling ACLs naming `NT SERVICE\PalisadeAgent`)
and delayed auto-start disabled. Restricting the service token via
`SERVICE_CONFIG_REQUIRED_PRIVILEGES_INFO` (`RequiredPrivileges`) keeps only the
minimum privilege set needed by each subsystem:

| Privilege | Service | Justification |
|---|---|---|
| `SeSecurityPrivilege` | `PalisadeAgent` | Read SACLs, audit policy state, and subscribe to the `Security` Event Log channel (including clear event `1102`). |
| `SeBackupPrivilege` | `PalisadeAgent` | Read-only file hashing and inventory scanning (`#60`) across directories with restrictive user ACLs without modifying ACLs. |
| `SeSystemProfilePrivilege` | `PalisadeAgent` | Open and consume the kernel ETW process/image-load trace session (`#59`). |
| `SeDebugPrivilege` | `PalisadeAgent` | Limited-query inspection of running processes (`OpenProcess` with `PROCESS_QUERY_LIMITED_INFORMATION`) for process ancestry, live `--explain <pid>`, and IPC caller verification. |
| `SeTcbPrivilege` | `PalisadeAgent` | Query active interactive session tokens via `WTSQueryUserToken` to launch `palisade-session.exe` in user sessions (`#56`). |
| `SeAssignPrimaryTokenPrivilege` | `PalisadeAgent` | Spawn `palisade-session.exe` with the duplicated user primary token via `CreateProcessAsUserW` (`#56`). |
| `SeIncreaseQuotaPrivilege` | `PalisadeAgent` | Required alongside `SeAssignPrimaryTokenPrivilege` by `CreateProcessAsUserW`. |
| `SeRestorePrivilege` | *Omitted by default* | Only needed if future provenance/remediation writes require bypassing write ACLs; not requested in M1. |
| `SeChangeNotifyPrivilege` | `PalisadeAgent`, `PalisadeWatchdog` | Bypass traverse checking during directory/file checks and `ReadDirectoryChangesW` watches. |
| `SeTakeOwnershipPrivilege` | `PalisadeAgent` | Re-assert `SYSTEM` ownership when repairing tampered install/data directory or settings registry descriptors (`tamper::harden`). |

`PalisadeWatchdog` does not perform ETW tracing, inventory scanning, or
per-session launches, so its restricted privilege set is limited to
`SeChangeNotifyPrivilege` plus standard SCM query/start rights on `PalisadeAgent`.

## Operational Event Log Channel (`Palisade-Agent/Operational`)

The Windows Event Log instrumentation manifest is defined in
`packaging/eventlog/Palisade-Agent.man`. It registers the
`Palisade-Agent/Operational` channel with the explicit channel SDDL
`O:BAG:SYD:(A;;0x7;;;SY)(A;;0x1;;;BA)`, denying write and clear access to all
non-SYSTEM accounts. Any clear event (`1102` on `Security`, `104` on `System`
or `Palisade-Agent/Operational`) is detected and emitted as
`tamper.eventlog.cleared` (`ISM-1815`).
