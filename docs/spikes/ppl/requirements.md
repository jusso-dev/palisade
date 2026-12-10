# Antimalware PPL requirements and their impact on Palisade (#221)

The research behind [ADR 0021](../../adr/0021-protected-process-light.md). Facts come from the
OS vendor's public documentation and the Windows SDK headers listed in the
[spike README](README.md#sources). Items marked **(spike)** are expectations that the throwaway VM
run must confirm and record in [results.md](results.md).

## 1. What the OS requires

### 1.1 The ELAM driver and its certificate-info resource

An antimalware service can only run protected if an **early-launch antimalware (ELAM) driver** is
installed that declares the certificates the service is signed with. The declaration is a
user-defined resource linked into the driver, with a fixed name and type
([template](elam-cert-info.rc.template), [generator](elam-cert-info.py)):

| Field | Format | Notes |
|---|---|---|
| Count | integer | Number of entries that follow. |
| Certificate hash | wide string, hex, zero-terminated | The hash of the certificate that signs the service binaries: a digest of the certificate's DER `TBSCertificate` (the TBS hash). The vendor tool's verbose certificate dump shows it. |
| Algorithm | integer | `0x8004` SHA-1, `0x800C` SHA-256, `0x800D` SHA-384, `0x800E` SHA-512 (the `CALG_*` values). The value, not the name. |
| EKU | wide string, zero-terminated | Optional; `L"\0"` for none. Up to three OIDs separated by `;`, combined with AND: the signing certificate must carry every one. Each OID string is at most 63 characters plus the terminator. The code-signing EKU `1.3.6.1.5.5.7.3.3` must be in the chain and must **not** be listed. |

If the service binaries are dual-signed (a public code-signing certificate plus a private CA
certificate with a product EKU), only the private CA certificate goes in the resource. When the
signing certificate changes, a new ELAM driver must ship with the new hash. A private CA with long
validity avoids frequent driver releases.

### 1.2 Registration

- **At boot.** The OS extracts the resource from the ELAM driver as it loads and registers the
  certificate information.
- **Without a reboot.** An installer opens the ELAM driver file (`FILE_READ_DATA`, share read) and
  calls `InstallELAMCertificateInfo(handle)`. The OS checks that the driver is properly signed and
  registers the resource. It fails if the driver's signature does not meet the ELAM requirements.

### 1.3 Launching the service protected

1. `CreateService`, then `SetServiceObjectSecurity`.
2. `ChangeServiceConfig2(service, SERVICE_CONFIG_LAUNCH_PROTECTED, &info)` with
   `info.dwLaunchProtected = SERVICE_LAUNCH_PROTECTED_ANTIMALWARE_LIGHT`.
   Values: `SERVICE_CONFIG_LAUNCH_PROTECTED` = 12, `SERVICE_LAUNCH_PROTECTED_NONE` = 0,
   `SERVICE_LAUNCH_PROTECTED_ANTIMALWARE_LIGHT` = 3. `palisade_agent::ppl` holds the same constants
   and checks them against the SDK bindings at compile time on Windows.
3. `StartService`. The service control manager asks code integrity to check the binary's signer
   against the registered certificate information. It fails if registration has not happened.
   The code integrity operational event log says why, including which DLLs were refused.

A protected service may start **child processes at the same level** with
`PROC_THREAD_ATTRIBUTE_PROTECTION_LEVEL` = `PROTECTION_LEVEL_SAME` and `CREATE_PROTECTED_PROCESS`;
their binaries must be signed with the registered certificate, and the signature must chain to a
known root (a bare self-signed certificate does not work for children).

### 1.4 Signing rules for everything that loads

- The service EXE must be signed with SHA-256 **file and page hashes** (`/fd sha256 /ph`).
  Certificates may still be SHA-1, but the file hashes must be SHA-256.
- Every non-Windows DLL loaded into the process must be signed with the registered certificate,
  **or** listed in a catalog file signed with it and installed with the service (`MakeCat`, sign
  the catalog, add it with `CryptCATAdminAddCatalog`). Third-party DLLs can be covered this way
  without re-signing them.
- On the first OS release with the feature, the chain had to end at a root known to driver
  verification, or include its root.

### 1.5 What a protected process cannot load or do

- **Scripting engines are refused**, directly or indirectly: `scrobj.dll`, `scrrun.dll`,
  `jscript.dll`, `jscript9.dll`, `vbscript.dll`. Signature checks of script files through the OS
  trust API load them, so they fail inside a protected process.
- **Layered Winsock providers, shell extensions and other in-process plug-ins** load only if they
  meet the signing level. In practice third-party layered providers do not load, and the agent's
  sockets bypass them. Organisations that rely on a layered provider for traffic inspection see
  no agent traffic through it.
- **No user interface.** A process with a window cannot be protected. Palisade's tray is a
  separate process already.
- **TLS through the OS's security package** needed a later OS release (it was unavailable before
  the 2017 spring feature update). Palisade uses its own TLS stack (`rustls`), so this does not
  apply, but the OS root store read for `pinned+os` goes through system DLLs, which are allowed.
- **No user-mode debugging, injection or memory writes** by unprotected callers, administrators and
  SYSTEM included. Only a kernel debugger can debug the process, and it can read the process's
  `_PS_PROTECTION` (type 1, signer 3 for antimalware light).
- **Service control is limited** to `start`, `qc`, `interrogate`, `sdshow` and `config start= auto`.
  Stop, delete, other configuration changes, recovery actions and privilege changes are refused
  for an unprotected caller.

## 2. Can an open-source project get an ELAM driver signed?

ELAM drivers are signed only through **the OS vendor's antimalware partner program**. The
documented membership criteria, read on 2026-12-11, are that the applicant:

1. is an organisation that develops antimalware technology, with a **commercially available**
   product giving real-time protection that **detects, prevents and remediates** malicious
   software;
2. develops and distributes the updates that keep that product compatible with the OS;
3. is active in the antimalware industry with a positive reputation, shown by conference
   participation, industry-body membership or analyst and test reports;
4. signs a non-disclosure agreement and a programme licence agreement, and stays active in the
   programme;
5. meets the programme's requirements, including signing through the OS vendor's cloud
   code-signing service; and
6. holds a certification from a **recognised independent antimalware test laboratory**, obtained
   within the last 12 months and renewed every year.

Applications are reviewed monthly and not every applicant is accepted.

**Outcome: no route for Palisade.** It is a non-commercial, educational, single-maintainer
application control project ([ADR 0014](../../adr/0014-educational-scope-statement.md)), not a
detection-and-remediation product, and it has no test-lab certification. Nothing in the criteria
excludes open-source code as such, so an organisation that builds a qualifying product on
Palisade could sign its own ELAM driver. That is what the opt-in `ppl` scaffold is for.

## 3. Interaction with the #8 minifilter

| Topic | Minifilter (#8) | ELAM driver (`palisade-elam`) |
|---|---|---|
| Purpose | Enforcement and handle protection | Only declares the certificate; no callbacks, no logic |
| Load order | Filter manager, by **altitude** in the band for its load-order group; an altitude is allocated by the OS vendor on request | Boot-start, before other boot drivers; no altitude |
| Production signing | Attestation signing through the hardware developer portal (client SKUs, needs an extended-validation certificate) or full hardware certification (needed for server SKUs) (#112) | Only through the antimalware partner program; the signature carries the early-launch EKU (`1.3.6.1.4.1.311.61.4.1`) |
| Lab signing | Test signing on a throwaway VM | Test signing on a throwaway VM |
| Same binary? | No. ELAM drivers are restricted to early-launch behaviour, so the minifilter cannot also be the ELAM driver | |

With PPL on, the minifilter's handle-stripping callbacks (#220 `moderate` and `strong`) are
redundant for the agent process itself, because the OS already denies those rights to
unprotected callers, but they still protect the watchdog, files and registry keys, which PPL does
not cover. Both drivers build in the same driver workspace (#8) with the Windows Driver Kit.

## 4. Server Core, ARM64 and HVCI

- **Server Core.** Protected services and ELAM have been supported on server releases since the
  2013 server release. The agent service has no UI, so nothing changes. Server SKUs need fully
  certified drivers for the minifilter (#112); the ELAM driver's signature comes from the partner
  program either way. **(spike)**: run the control matrix on a Server Core VM.
- **ARM64.** The ELAM driver must be built for ARM64 natively, and the ARM64 agent binaries signed
  the same way. Emulated x64 binaries cannot be protected services. **(spike)**: run on an ARM64 VM.
- **Hypervisor-enforced code integrity (HVCI).** Both drivers must be HVCI-compatible (no
  writable-and-executable memory; the WDK defaults are). HVCI makes it harder to load unsigned
  kernel code, but a vulnerable signed driver with arbitrary kernel write can still clear a
  process's protection, which is data, not code. R-02 is unchanged. **(spike)**: run with HVCI on.

## 5. Impact on the agent

### Binaries and DLLs

- The agent links the C runtime statically (`+crt-static`, `.cargo/config.toml`) and `dist`
  fails if an executable imports a C-runtime DLL. So the agent imports only OS DLLs, and only the
  agent's own executables need the declared signature. No catalog is needed for the shipped build.
  **(spike)**: confirm with the code integrity log that nothing is refused.
- The agent calls the OS trust API for signatures (`palisade-fileid` `os-trust`). For script files
  this would load a refused scripting engine. In a protected build those checks must move to the
  unprotected helper (see "guardian and helper" below), or be done with Palisade's own
  Authenticode parser, which needs no OS DLLs.
- Third-party ETW providers or consumers, layered Winsock providers and any plug-in DLL are out.

### Logging and ETW

- `tracing` to the agent's own log file and to the Windows Event Log goes through system DLLs and
  is expected to work. **(spike)**
- The process monitor's real-time kernel ETW session (#59) is expected to keep working, because
  consuming a session needs privileges, not a protection level. **(spike)**

### Crash dumps and diagnostics

- Unprotected tools cannot read a protected process's memory, so user-mode dumps from Task
  Manager, debuggers or the OS's dump utilities fail. The agent already opts its executable out
  of error-reporting dumps to keep secrets out of them (#227). Diagnosis of a protected agent
  relies on its own logs, `pal agent diag collect`, and a kernel debugger on a lab VM.
- Breaking into the kernel debugger when a DLL fails the signature check needs the code integrity
  `DebugFlags` value `0x400` set, with a kernel debugger attached. Lab VMs only.

### Updater and installer

- The installer cannot stop a protected service, change its configuration or delete it. The
  existing `--unlock-stop` hand-over (#222) is the model: the protected service redeems a
  verified, single-use token, clears its own launch protection, and stops itself. Then the
  package replaces files, re-registers the ELAM certificate information, restores the protection
  and starts the service. The order is fixed in `palisade_agent::ppl::servicing_plan` and tested.
- `msiexec` and the installer's `sc.exe` custom actions (recovery actions, required privileges)
  would fail against a protected service, so they run only while it is unprotected.
- A signing-certificate change needs a new ELAM driver, shipped and registered **before** the
  re-signed agent, or the new agent will not start.

### Guardian and helper

Keep the protected part small: a protected **guardian** that holds keys, talks to the driver and
enforces, and an unprotected **helper** for heavy parsing (installers, archives, script
signatures) and anything that needs DLLs outside the signed set. That also shrinks the parser
attack surface inside the protected process. This split is follow-up work, only if the opt-in is
productionised.
