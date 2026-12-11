# Coverage Boundaries: Subsystems, Containers, and Virtual Machines

Developer workstations frequently run Linux subsystems, container runtimes, and desktop virtual
machines. Code executed inside non-Win32 subsystems or virtualised guests is largely **outside the
visibility of Windows host application control**.

This document defines Palisade's exact enforcement and observation boundaries, the default posture
on non-developer devices, the governed allow-with-containment patterns for developer workstations,
and the compensating controls assessors should verify under the Essential Eight and Information
Security Manual (ISM).

## Summary Coverage Matrix

| Execution Environment | Host App Control Enforcement | Host Observation & Evidence | Boundary & Limits |
|---|---|---|---|
| **Windows host OS (Win32 / native / scripts / DLLs)** | Full enforcement (allow/deny/containment) | Process, image-load, origin, and decision telemetry | Full Palisade scope |
| **Windows binaries launched via Linux-subsystem interop** | **Full enforcement** — interop spawns ordinary Win32 processes whose parent is the subsystem host (`wslhost.exe` / `wslrelay.exe`) | Process creation + parent lineage + containment inheritance | Controlled by standard Windows policy; never exempted by `allow_linux_subsystem` |
| **Linux-subsystem launchers, hosts, and manager DLLs** | **Denied by default** on non-developer devices (`wsl.exe`, `bash.exe`, `wslconfig.exe`, `wslg.exe`, `wslhost.exe`, `wslservice.exe`, `wslrelay.exe`, `lxssmanager.dll`, `wslapi.dll`); governed `allow_contained` on developer devices | `devenv.subsystem_launched` events, optional-feature state, per-user installed distributions, `/etc/wsl.conf` audit | Host-side entry point is governed |
| **Linux userland inside a Linux subsystem (ELF binaries, Linux scripts, package managers)** | **Not enforced by Windows host policy** | Distribution inventory and best-effort running count only | Out of host kernel visibility; requires Linux-side compensating controls |
| **Container runtime engine, service, and CLI on Windows** | **Denied by default** on non-developer devices; publisher + product allow with CLI containment on developer devices | `devenv.container_runtime_started` events, runtime inventory by signer + product, best-effort container counts | Host runtime binaries are governed; container image pulls are outside app control |
| **Process-isolated Windows containers (server silos)** | **Evaluated on host kernel** using separate container rule set (`container_silo_policy`) | Container silo detection (`container_id` on events and evaluation context) | Host kernel sees process creation; layer storage I/O skips origin/hash tracking by default while host executions from layers remain evaluated |
| **Hypervisor-isolated containers and Linux containers** | **Not enforced by Windows host policy** | Runtime inventory, optional features, best-effort container counts | Guest kernel isolates workloads from the Windows host |
| **Desktop hypervisor managers and VM consoles** | **Denied by default** on non-developer devices; publisher + product allow with containment on developer devices | `devenv.vm_started` events (where observable), hypervisor inventory by signer + product, best-effort VM counts | Host manager/console binaries are governed |
| **Guest operating systems inside local VMs** | **Out of scope** for host application control | Best-effort running VM count only | Guest OS must run its own application control and EDR |

## Default Posture on Non-Developer Devices

On standard (non-developer) workstations, Palisade enforces a deny-by-default baseline aligned with
**ISM-1544**, **ISM-1871**, and **ISM-0846**:

1. **Linux subsystem components are blocked**: launcher and configuration binaries (`wsl.exe`,
   `bash.exe`, `wslconfig.exe`, `wslg.exe`), subsystem hosts (`wslhost.exe`, `wslservice.exe`,
   `wslrelay.exe`), and subsystem manager DLLs (`lxssmanager.dll`, `wslapi.dll`) via image-load
   control.
2. **Container CLIs and desktop hypervisor managers are blocked** unless explicitly permitted by
   policy.
3. **Optional feature drift is detected**: enabling the Linux subsystem, hypervisor platform,
   virtual machine platform, disposable sandbox, or container features on a non-developer device is
   reported as high-risk drift in the E17 **Unmanaged execution environments** view and flagged for
   an admin-approved brokered revert task.

## Governed Developer Profile Patterns

Developer workstations may opt into bounded allow patterns. Every allow pattern requires an active,
non-expired exception record in the unified exception register (annual review cap, ISM-1582) and
defaults to `require_dev_mode = true`.

### Linux Subsystem (`allow_linux_subsystem`)

- **ISM-1544 blocklist conflict**: requires a `blocklist_exemption` exception record (critical risk,
  two-person approval).
- **Containment profile**: restricts Windows-side child processes spawned by the launcher, blocks
  access to Windows credential stores and `%USERPROFILE%\.ssh` (unless explicitly exempted), and
  supports optional egress network restriction.
- **Interop hardening (`block_interop_exec`)**: recommends pushing `[interop] enabled = false` in
  `/etc/wsl.conf` via a brokered configuration task.
- **`drvfs` mount hardening (`drvfs_mount_policy`)**: checks `/etc/wsl.conf` `[automount]` for
  `options = "metadata,noexec"` so Windows-hosted files cannot be executed directly as Linux
  binaries.
- **Windows interop enforcement invariant**: even when `allow_linux_subsystem` is active and
  Linux-to-Windows interop is not disabled in `/etc/wsl.conf`, **Windows binaries launched through
  interop are still evaluated by Windows application control**. Because interop spawns standard
  Win32 processes under `wslhost.exe` or `wslrelay.exe`, an unknown or untrusted Windows
  executable invoked from inside Linux is still blocked by host policy.

### Container Runtimes (`allow_container_runtime`)

- **Identity**: allowed strictly by trusted Authenticode **publisher + PE product** (never by path
  alone) for the engine daemon, background service, and CLI binaries.
- **Containment**: attaches a containment profile to the container CLI process tree.
- **Process-isolated Windows container silos**: processes running inside Windows server silos share
  the host kernel. The agent detects silo membership (job/silo APIs and ETW container IDs) and
  tags evaluation requests and events with `container_id`, routing them to the separate
  `ContainerSiloPolicy` rule set (`deny_by_default`, `audit_only`, or `allow_signed`).
- **Performance exclusions for container layer storage**: container layer folders (such as
  `windowsfilter` and snapshot/layer directories) are excluded from origin tracking and background
  hashing by default to avoid I/O overhead during image unpacking. **Host executions originating
  from container layers are always evaluated.**
- **Troubleshooting coexistence switch (`ignore_container_io`)**: disabled (`false`) by default.
  Turning it on skips non-execution file-I/O hooks on container layer folders for troubleshooting
  only, always emits a policy lint warning, requires an active exception record, and **never**
  bypasses host execution evaluation.
- **Image supply chain**: container image pulls are outside host application control. Organisations
  should enforce an internal container registry, cryptographic image signing, and admission policy.

### Desktop Hypervisors (`allow_desktop_hypervisor`)

- **Identity**: allowed strictly by trusted Authenticode **publisher + PE product** for hypervisor
  management tools and VM consoles.
- **Guest boundary**: execution inside guest VMs is completely out of scope for host application
  control.
- **Network bridging risk**: VM network bridging (`allow_network_bridging`) is disabled by default
  and emits a policy lint warning if enabled, because bridged guests sit directly on corporate LAN
  segments without host network containment. Prefer isolated NAT or a dedicated developer VLAN.

## Required Compensating Controls

Every developer allow pattern embeds compensating-control guidance surfaced in policy templates and
the E17 **Unmanaged execution environments** console view:

1. **Linux-side application allowlisting**: deploy `fapolicyd`-style allowlisting inside Linux
   distributions or Linux VMs when Essential Eight-equivalent execution control is required inside
   the guest environment.
2. **Guest EDR**: run endpoint detection and response tooling inside guest VMs and supported Linux
   or container environments.
3. **Credential hygiene**: store **no corporate credentials**, production tokens, or domain admin
   secrets inside Linux distributions, container images, mounted volumes, or local VMs.
4. **Network segmentation**: place developer workstations and local VM/container networks on an
   isolated developer network segment separated from corporate and production networks.
5. **Container registry governance**: pull images from an internal, scanned, signed registry with
   admission controls.

## Essential Eight and ISM Mapping

- **ISM-1544**: Recommended-blocklist entries for Linux-subsystem launchers, hosts, and manager
  DLLs are enforced by default; developer allowances require governed blocklist exemptions.
- **ISM-1871**: Application control covers all host locations; non-Win32 subsystems and virtualised
  guests are explicitly surfaced as unmanaged execution environments with documented exceptions and
  compensating controls rather than hidden blind spots.
- **ISM-0846**: Prevents silent application-control bypass through subsystems or local hypervisors
  on non-developer workstations.

## Future Parity Direction

There is no general mechanism for Windows host application control to inspect Linux-side userland
execution directly. A future optional companion capability may generate `fapolicyd` policy rules
from Palisade policy definitions for organisations requiring managed Linux-side parity.
