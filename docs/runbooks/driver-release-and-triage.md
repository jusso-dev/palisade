# Driver Release Engineering, Signing, and Crash Triage Runbook

> **Audience:** Release engineers, security engineers, and incident responders building, signing, certifying, deploying, triaging, or recovering `palisade-driver`.
>
> **Related issues:** #112 (driver signing, attestation, early-launch, and release engineering), #110 (minifilter architecture), #111 (kernel notification callbacks), #85 (signed native policies and custom kernel signers), #221 / ADR 0021 (optional PPL and ELAM).
>
> **Essential Eight / ISM mapping:** ISM-0846 (tamper-resistant enforcement), ISM-1658 & ISM-1659 (Palisade's own kernel driver satisfies the same signing and blocklist scrutiny required of every other driver).

---

## 1. Signing Routes Overview

64-bit Windows requires kernel drivers to carry a signature accepted by the OS code-integrity subsystem. Legacy cross-signed certificates have been rejected for new drivers since mid-2021 and are explicitly blocked by `palisade_driver::release::hvci::verify_signing_chain`.

| Route | Target SKU / Environment | Required Credentials & EKU | Secure Boot & HVCI | Notes |
|---|---|---|---|---|
| **Lab test-signing** (`LabTestSigned`) | Throwaway lab VMs (`palisade-lab`) only | Self-signed code-signing cert (`1.3.6.1.5.5.7.3.3`) | Secure Boot **OFF**, `testsigning on`; test with HVCI both on and off | Never ship or enable on developer workstations or production hosts. |
| **Attestation signing** (`ReleaseAttestation`) | Production Windows client SKUs (e.g. Windows 11 24H2) | EV code-signing certificate in HSM (CAB submission) → portal attestation signature (`1.3.6.1.4.1.311.10.3.5.1`) | Secure Boot **ON**, HVCI **ON** | Not certified for Windows Server SKUs or `RequireCertifiedDrivers` policies. |
| **Hardware certification** (`HlkCertified`) | Windows Client, Windows Server, and `RequireCertifiedDrivers` (native option 7) | HLK filter test playlist + HLKX submission → certification EKU (`1.3.6.1.4.1.311.10.3.5`) | Secure Boot **ON**, HVCI **ON** | Required for Server SKUs and strict certified-driver-only policies. |
| **Custom kernel signer** (`CustomKernelSigner`) | Self-hosted organisations on supported builds (#85) | Organisation CA enrolled as a signed kernel-mode code-integrity signer | Secure Boot **ON**, HVCI **ON** | Allows private builds without third-party portal submission. |

### Open-Source Governance & EV Certificate Custody

- Release signing requires an Extended Validation (EV) code-signing certificate stored in a hardware security module (HSM) under E18 key custody controls, paired with an organisation account on the OS vendor's hardware developer portal.
- **Open governance decision (prior to M2 release):** Confirm which legal entity or fiscal sponsor holds the EV certificate and portal account, and record the dual-control signing ceremony in the release notes.

---

## 2. Reproducible Driver Builds & Verification

Every release candidate builds both **x64** (`x86_64-pc-windows-msvc`) and **ARM64** (`aarch64-pc-windows-msvc`) driver artefacts deterministically.

### 2.1 Pinned Inputs & Linker Flags

1. Pin exact toolchain versions in CI (`ReproducibleBuildSpec`):
   - `SOURCE_DATE_EPOCH` set to the release commit timestamp (also drives the INF `DriverVer` date via `MinifilterInfConfig::render`).
   - Pinned WDK / EWDK version and Rust toolchain from `rust-toolchain.toml`.
2. Link every `.sys` image with mandatory hardening and reproducibility flags:
   - `/INTEGRITYCHECK` — required by Windows for `ObRegisterCallbacks` and process callbacks (#111).
   - `/guard:cf` — Kernel Control Flow Guard.
   - `/CETCOMPAT` — CET shadow-stack compatibility (x64).
   - `/Brepro` — deterministic PE header timestamps and debug GUIDs.
   - `/PDBALTPATH:%_PDB%` — strips local build machine directory paths from the PE debug directory.
3. Generate the deterministic minifilter INF (`ActivityMonitor` class by default, `DefaultInstance` + altitude `365100`, `StartType = 1` system default or `StartType = 0` boot-start with SafeBoot keys when Safe Mode driver enforcement is enabled).

### 2.2 Static HVCI Readiness & Reproducibility Gate

Before submitting any binary for signing, CI runs:

1. **Dual-build reproducibility diff (`diff_builds`):** Build x64 and ARM64 twice on clean runners with the same `SOURCE_DATE_EPOCH`, generate `SbomManifest`, and verify zero `HashMismatch`, `SizeMismatch`, `MissingInSecond`, or `UnexpectedInSecond` findings.
2. **Static HVCI verification (`verify_hvci_readiness`):**
   - Rejects any PE section with both `IMAGE_SCN_MEM_WRITE` and `IMAGE_SCN_MEM_EXECUTE` (RWX).
   - Verifies `SectionAlignment >= 0x1000` (power of two) and aligned section virtual addresses.
   - Verifies `/INTEGRITYCHECK`, `NX_COMPAT`, `/guard:cf`, and `/CETCOMPAT` (x64).
   - Rejects deprecated executable pool imports (`ExAllocatePool`, `ExAllocatePoolWithTag`, etc.) and confirms NX-only pool allocations (`ExAllocatePool2` / `NonPagedPoolNx`).
3. **Driver Verifier Code Integrity option (lab VM):** Enable Driver Verifier with the Code Integrity check (`verifier /flags 0x02000000 /driver palisade.sys`) and exercise process/image/handle/registry load paths under both HVCI off and HVCI on.

### 2.3 Symbol Handling

- **Private PDBs:** Archive full private `.pdb` files to the internal private symbol store immediately after linking; never publish private PDBs publicly.
- **Public stripped PDBs:** Strip private type and source-line internals (`pdbcopy` / linker `/PDBSTRIPPED`) and publish stripped public `.pdb` files to the public symbol store for community `!analyze` crash triage.

---

## 3. Lab Test-Signing Workflow (Throwaway VMs Only)

> **Warning:** Test signing disables production kernel signature enforcement and requires Secure Boot off. Never enable `testsigning` on developer workstations, CI runners, or production machines.

1. Snapshot a throwaway `palisade-lab` Windows VM (test both x64 and ARM64). Disable Secure Boot in VM firmware.
2. Enable test signing inside the VM and reboot:
   ```cmd
   bcdedit /set testsigning on
   shutdown /r /t 0
   ```
3. Generate a lab test code-signing certificate (SHA-256) and import its public certificate into `LocalMachine\Root` and `LocalMachine\TrustedPublisher`.
4. Sign `palisade.sys` and `palisade.cat` with SHA-256 file and page hashes (`/fd sha256 /ph`).
5. Validate the test signature post-build using `palisade-fileid` and `verify_signing_chain` (`SigningRoute::LabTestSigned`, `TargetSku::LabVm`).
6. Install via the staging plan (`SetupCopyOEMInf` / `InfDefaultInstall`) and run the VM matrix with Memory Integrity (HVCI) both **off** and **on**.

---

## 4. Release EV HSM CAB Signing & Portal Attestation Submission

1. **Create the driver submission CAB** containing the reproducible x64 and ARM64 `.sys` binaries, deterministic `.inf`, and matching `.pdb` metadata as required by the DDF layout (`makecab /f palisade-driver.ddf`).
2. **Sign the CAB with the EV HSM certificate** (dual-control ceremony; token/PIN never exported to disk):
   - Use SHA-256 digest (`/fd sha256`) and an RFC 3161 timestamp server (`/tr <tsa-url> /td sha256`).
3. **Submit for attestation signing** through the OS vendor's hardware developer portal:
   - Automated release path: submit via the portal's submission REST API using short-lived OIDC/client credentials from key custody.
   - Manual fallback: upload the EV-signed `.cab` in the portal UI, select target client OS releases (x64 + ARM64), and trigger attestation signing.
4. **Download and verify the signed package:**
   - Extract the returned `.sys` and `.cat` files.
   - Inspect the signing chain, SHA-256 file/page hashes, RFC 3161 timestamp, and EKUs with `palisade-fileid` (E03).
   - Run `verify_signing_chain` (`SigningRoute::ReleaseAttestation`, `TargetSku::ProductionClient`) and confirm zero violations and `cross_signed == false`.
5. **Publish release artefacts:** Publish the signed driver package, SBOM/hash manifest (`SbomManifest`), stripped public PDBs, and manual release checklist sign-off in the release notes.

---

## 5. Hardware Certification (HLK) Checklist

Required for **Windows Server** SKUs and endpoints enforcing `RequireCertifiedDrivers` (native policy option 7).

- [ ] Provision an isolated HLK Controller and clean test clients for **x64** and **ARM64** (Client + Server SKUs) with Secure Boot and HVCI enabled.
- [ ] Install the test-signed or pre-certification driver build and load the official **Filesystem Filter Driver** HLK test playlist.
- [ ] Execute the full filter playlist (including Driver Verifier Code Integrity, Hypervisor Code Integrity Readiness, Plug and Play / Power, and Minifilter stress suites).
- [ ] Verify zero failures and archive complete HLK logs and `.hlkx` package in release storage.
- [ ] Sign the `.hlkx` package with the project's EV HSM certificate and submit to the hardware developer portal for certification signing.
- [ ] Download the certified driver package and verify via `palisade-fileid` + `verify_signing_chain` (`SigningRoute::HlkCertified`, `TargetSku::StrictCertifiedOnly`) that the certification EKU **`1.3.6.1.4.1.311.10.3.5`** is present.

---

## 6. Self-Hosted Custom Kernel Signer Route (#85)

Organisations deploying privately built or privately modified Palisade drivers on supported Windows builds can load the driver without portal submission by using an organisation-owned custom kernel signer:

1. Issue a dedicated kernel code-signing certificate from the organisation's offline/HSM internal CA carrying the code-signing EKU (`1.3.6.1.5.5.7.3.3`).
2. Add that signer certificate as a kernel-mode signing rule in the organisation's **signed** OS-native code integrity policy (#85) and deploy the policy to endpoints (do not combine with `RequireCertifiedDrivers` unless an explicit allow rule covers the signer).
3. Sign `palisade.sys` and `palisade.cat` with SHA-256 file + page hashes (`/fd sha256 /ph`) and an RFC 3161 timestamp.
4. Verify with `palisade-fileid` and `verify_signing_chain` (`SigningRoute::CustomKernelSigner`).

---

## 7. Optional ELAM & PPL Service Protection

As decided in [ADR 0021](../adr/0021-protected-process-light.md), ELAM-backed Protected Process Light (PPL) is **opt-in** for organisations eligible for the OS vendor's antimalware partner programme. Standard Palisade builds rely on E18 handle-callback protection (`ObRegisterCallbacks`, #111).

- **Resource section:** Generate the ELAM certificate-info `.rc` resource via `palisade_driver::release::elam::render_elam_resource_rc` (or `docs/spikes/ppl/elam-cert-info.py`), listing the SHA-256 (`0x800C`) TBS hash of the `palisade-agent` signer certificate and never listing the code-signing EKU (`1.3.6.1.5.5.7.3.3`) inside the resource.
- **Report-only boot callback:** Palisade's ELAM boot-driver callback (`ReportOnlyBootClassifier`) records boot-start driver hashes for telemetry and **always** returns `BdCbClassificationUnknown` (`0`) so it never blocks boot.
- **Install-time opt-out:** Pass `PALISADE_ENABLE_SERVICE_PROTECTION=0` to the MSI installer to explicitly opt out of PPL service protection; the agent automatically falls back to E18 handle-callback protection.

---

## 8. Crash Triage (`!analyze`) & Live Diagnostics

### 8.1 Symbol Server Setup

Configure the kernel debugger (`windbg` / `kd`) symbol path with the OS public symbols and the appropriate Palisade symbol store (private store for internal engineers, stripped public store for community triage):

```text
.sympath srv*C:\Symbols*https://symbols.palisade.example/public;srv*C:\Symbols*<os-public-symbol-server>
.reload /f palisade.sys
!analyze -v
```

### 8.2 Pool Tag Registry

Use `!poolused 2` or `!poolfind <Tag>` in the kernel debugger to inspect Palisade kernel memory usage:

| Tag | Little-Endian Hex | Subsystem | Purpose |
|---|---|---|---|
| `PlsD` | `0x44736C50` | `driver-core` | Minifilter registration state, communication port, and callback engine |
| `PlsC` | `0x43736C50` | `context-table` | Per-process context table, stream contexts, and verdict cache entries |
| `PlsR` | `0x52736C50` | `event-ring` | Lossy asynchronous notification ring and telemetry batch buffers |
| `PlsE` | `0x45736C50` | `elam` | Report-only early-launch boot-driver observation records |
| `PlsB` | `0x42736C50` | `crash-triage` | Non-paged secondary crash dump buffer for `KeRegisterBugCheckReasonCallback` |

### 8.3 Decoding BugCheck Secondary Data

`palisade-driver` registers a `KeRegisterBugCheckReasonCallback` (`KbCallbackSecondaryDumpData`) callback tagged with GUID **`{9E4B2F10-7C8A-4B5D-A321-6E8F04D1C2B9}`**.

1. In the kernel debugger, enumerate secondary dump blocks and locate the Palisade tag:
   ```text
   .enumtag
   ```
2. Dump the 64-byte binary block (magic prefix `PLSB`, little-endian):

   | Offset | Size | Field | Notes |
   |---|---|---|---|
   | `0x00` | 4 | `magic` | ASCII `"PLSB"` |
   | `0x04` | 2 | `format_version` | `1` |
   | `0x06` | 2 | `flags` | `0x1` pass-through, `0x2` ELAM active, `0x4` Safe Mode boot, `0x8` upgrade pending |
   | `0x08` | 8 | `driver_version` | Four `u16` values: `major`, `minor`, `patch`, `build` |
   | `0x10` | 4 | `abi_version` | Packed `(major << 16) \| minor` |
   | `0x14` | 8 | `policy_generation` | Active policy generation at crash time |
   | `0x1C` | 4 | `in_flight_requests` | Number of verdict requests in flight |
   | `0x20` | 4 | `active_process_contexts` | Tracked live process contexts |
   | `0x24` | 8 | `ring_dropped_events` | Cumulative dropped async events |
   | `0x2C` | 16 | `tag_guid` | `{9E4B2F10-7C8A-4B5D-A321-6E8F04D1C2B9}` |
   | `0x3C` | 4 | `crc32` | IEEE CRC-32 over bytes `0x00..0x3C` |

3. Parse the raw 64 bytes with `BugCheckSecondaryData::from_bytes` and render the triage report with `format_analyze_summary`.

### 8.4 WPP / TraceLogging Diagnostic Levels

`palisade-driver` exposes TraceLogging / WPP provider **`{4F7A1C32-2D19-48E6-B5A0-81C3E9D4A671}`** controlled by the agent log-level setting (E04):

- Levels: `0` (`Off`), `1` (`Error`), `2` (`Warn`, default), `3` (`Info`), `4` (`Debug`), `5` (`Trace`).
- Keywords: `0x01` lifecycle, `0x02` verdict, `0x04` callbacks, `0x08` ABI, `0x10` tamper, `0x20` upgrade (`0x3F` all).
- Capture an ETL trace on a live host:
  ```cmd
  logman start PalisadeDriverTrace -p {4F7A1C32-2D19-48E6-B5A0-81C3E9D4A671} 0x3F 4 -o C:\Windows\Temp\palisade-driver.etl -ets
  rem Reproduce issue, then stop:
  logman stop PalisadeDriverTrace -ets
  ```

---

## 9. WinRE Safe Kill Switch Recovery

If `palisade-driver` prevents normal boot (for example due to a third-party filter conflict or kernel bugcheck during startup), use the boot-read safe kill switch from the **Windows Recovery Environment (WinRE)** without removing OS-native code integrity policies.

### 9.1 How the Kill Switch Works

- During `DriverEntry`, `palisade-driver` reads the `REG_DWORD` value `Disabled` under:
  ```text
  HKLM\SYSTEM\CurrentControlSet\Services\PalisadeDriver\Parameters
  ```
- At runtime, this key is protected by E18 registry tamper protection (`AGENT_KEY_PREFIXES`), and the decision is latched once at boot (`BootKillSwitch::evaluate_at_boot`).
- If `Disabled` is non-zero (e.g. `1`), `DriverEntry` aborts cleanly before registering the minifilter or callbacks, allowing Windows to boot normally.

### 9.2 WinRE Recovery Procedure

1. **Enter WinRE Command Prompt:** Interrupt boot three times (or boot from Windows installation media) → **Troubleshoot** → **Advanced options** → **Command Prompt**.
2. **Unlock encrypted OS volume (if full-disk encryption is active):**
   ```cmd
   manage-bde -unlock C: -RecoveryPassword <48-DIGIT-RECOVERY-KEY>
   ```
3. **Identify the Windows volume letter** (`<OSVOL>`, often `D:` or `C:` in WinRE):
   ```cmd
   diskpart
   list volume
   exit
   ```
4. **Load the offline SYSTEM registry hive:**
   ```cmd
   reg load HKLM\OFFLINE_SYS <OSVOL>\Windows\System32\config\SYSTEM
   ```
5. **Determine the active ControlSet** (`Current` value under `Select`, usually `1` → `ControlSet001`):
   ```cmd
   reg query HKLM\OFFLINE_SYS\Select /v Current
   ```
6. **Set `Disabled = 1`** on the active ControlSet (substitute `ControlSet001` if `Current` differs):
   ```cmd
   reg add "HKLM\OFFLINE_SYS\ControlSet001\Services\PalisadeDriver\Parameters" /v Disabled /t REG_DWORD /d 1 /f
   ```
7. **Unload the offline hive cleanly** (mandatory so changes flush to disk):
   ```cmd
   reg unload HKLM\OFFLINE_SYS
   ```
8. **Reboot into Windows.** Confirm the system starts normally, collect `%SystemRoot%\MEMORY.DMP` / `%SystemRoot%\Minidump\*.dmp` and `palisade-driver.etl` for `!analyze` triage, and note that OS-native code integrity policies remain enforcing (ADR 0018).
9. **Re-enable the driver once remediated:** After upgrading to a fixed build, clear `Disabled` back to `0` through the authorised E18 servicing flow and reboot.

---

## 10. Staged Upgrades & Controlled E18 Uninstall

### 10.1 Reboot-Swap `.sys` Upgrades

Production builds of `palisade-driver` do not expose live driver unload:

1. The agent MSI verifies the new `.sys` signature and static HVCI readiness, stages the binary alongside the active driver, and schedules a boot-time swap (`MoveFileEx` / `PendingFileRenameOperations`).
2. **Until reboot:** The previously loaded driver continues enforcing policy, and endpoint heartbeats/inventory continue reporting the **old** running driver version while flagging `reboot_required = true` and the staged target version.
3. **After reboot:** The OS swaps in the new `.sys` before `DriverEntry` runs; the agent confirms the booted version matches the staged target (or records a rollback event if the old binary booted).
4. **ABI compatibility window:** Within one major ABI version, the driver supports `N-1` agents. If a driver and agent ever experience a major mismatch or unsupported minor gap, the driver **stays loaded in fail-safe pass-through** and emits structured ABI telemetry until the agent finishes upgrading, then automatically resumes enforcement.

### 10.2 Controlled E18 Authorised-Code Uninstall

Removing `palisade-driver` in production requires a single-use, time-bounded E18 authorisation code scoped specifically to `DriverUninstall` (`authorise_uninstall`):

1. Issue a single-use `DriverUninstall` authorisation code from the control plane with a short expiry window.
2. Supply the code to the agent/MSI uninstall flow. Expired, wrong-scope, invalid, or already-redeemed codes are refused.
3. Execution order enforced by `UninstallPlan`:
   - Consume the single-use authorisation code.
   - If PPL is active, the protected service clears its own launch protection (`SERVICE_LAUNCH_PROTECTED_NONE`) before stopping itself.
   - Stop `PalisadeAgent`, delete the `PalisadeDriver` service entry, and schedule deletion of `palisade.sys` on the next reboot.
   - If the optional ELAM driver is installed, remove it strictly **after** the protected service has been removed.
   - Emit an immutable E18 uninstall audit record and reboot to complete `.sys` removal.
