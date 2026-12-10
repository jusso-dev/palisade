# Palisade Red-Team & Essential Eight Assessor Verification Checklist

| | |
|---|---|
| Tracking issues | [#230](https://github.com/jusso-dev/palisade/issues/230), [#219](https://github.com/jusso-dev/palisade/issues/219), [#8](https://github.com/jusso-dev/palisade/issues/8) |
| Threat model reference | [threat-model.md](threat-model.md) |
| Automated bypass catalogue | [tests/bypass/scenarios.yaml](../../tests/bypass/scenarios.yaml) |
| Last checklist update | 2026-12-06 (M2 Wave 2A) |

This checklist maps **one-to-one** to all 19 attack trees (`AT-01`–`AT-19`) in the
[Palisade threat model](threat-model.md) and links both automated bypass regression scenarios
(`BYP-*`) and manual red-team verification procedures (`RT-*`).

## Honest Scope & Kernel-Driver / Signing Limitations

Palisade is an educational open-source project ([ADR 0014](../adr/0014-educational-scope-statement.md)).
The following enforcement boundaries MUST be disclosed honestly to operators and assessors:

1. **Optional kernel minifilter & callbacks (`#110`, `#111`)**: The shared `#[repr(C)]` kernel↔agent
   ABI (`palisade-core::driver_abi`), HMAC-authenticated boot cache (`palisade-proto::driver::bootcache`),
   and user-mode fallback state machine (`palisade-agent::enforce::capabilities`) are implemented.
   However, the compiled kernel `.sys` minifilter binary (`palisade-driver`) is **not** shipped in
   production signed form yet. Until `#110` and `#111` land and are verified on Windows VMs,
   endpoints operate in the **`driver_absent (native_only)`** column of the `#113` capability matrix:
   - Pre-execution blocking for EXEs, DLLs, drivers, packaged apps, and enlightened scripts relies
     on OS-native Code Integrity and legacy rule-collection policies (`#6`).
   - Driver-only rules (parent/child process lineage, command-line blocking, NTFS owner-based trust,
     kernel handle stripping, and oplock-resistant section-sync TOCTOU) are reported as
     `not_enforced_rule_ids` and audited via ETW where observable.
2. **Driver signing & WHQL / hardware certification (`#112`)**: Production 64-bit Windows requires
   EV code-signing attestation (client SKUs) or hardware lab kit certification (Server SKUs and
   certified-driver-only policies). Contributors without an EV certificate can only load
   `palisade-driver` on disposable lab VMs with `bcdedit /set testsigning on` or a privately
   configured custom kernel signer (`#85`).
3. **Protected Process Light & ELAM (`#221`)**: Antimalware PPL requires an ELAM driver signed
   through the OS vendor's antimalware partner program, which is generally unavailable to an
   independent educational open-source project. Without PPL, a local administrator with SYSTEM or
   debug privilege can ultimately stop or inject into the user-mode service (`R-01`, `R-06`);
   signed OS-native Code Integrity policies with Secure Boot remain the primary backstop.
   [ADR 0021](../adr/0021-protected-process-light.md) records the decision: published builds never
   enable PPL, and an opt-in (`ppl` build, `PALISADE_ENABLE_PPL=1`) exists for organisations that
   sign their own ELAM driver ([spike notes](../spikes/ppl/README.md)).
4. **Never kill-after-start by default (`#113`, ADR 0002)**: When neither the driver nor OS-native
   Code Integrity is available, Palisade runs in detect-only mode and marks the host
   `detect_only_not_protected`. Opt-in `post_start_terminate` explicitly emits
   `PostStartTerminateNonCompliant` and does not satisfy Essential Eight ML1 pre-execution requirements.
5. **Pre-execution runtime wiring status for `#106`, `#107`, `#109`**:
   - **DLL & hijack audit (`#104`)**: `DllEvaluator` is wired into the user-mode ETW image-load path
     (`telemetry/eval.rs`) in audit-only mode when the driver is absent; pre-execution DLL blocking
     relies on OS-native Code Integrity DLL rules or `#110` driver callbacks.
   - **COM activation (`#107`)**: `ComRule` / `ComIndex` / proxy extractors are implemented and
     wired for ETW `InprocServer32` audit attribution (`telemetry/eval.rs`); live pre-activation COM
     blocking (`BYP-com-02`) awaits OS-native Code Integrity COM allowlist compilation integration.
   - **Packaged apps (`#106`)**: `PackagedEvaluator` (rules, framework inheritance, alias validation,
     and strict parsed-HTTPS-origin `.appinstaller` checks) is implemented and unit-tested; live
     MSIX/AppX install and launch blocking (`BYP-pkg-01`, `BYP-pkg-02`) awaits OS-native Code
     Integrity / AppX deployment boundary integration.
   - **`.NET` reflective/dynamic loads (`#109`)**: `DotnetEvaluator`, NGEN cache detection, and
     `DynamicCode3114Deduplicator` (wired into `eventlog/ingest.rs`) are implemented; live
     pre-execution blocking of `Assembly.Load(byte[])` awaits the Windows AMSI provider DLL and/or
     OS-native Code Integrity Dynamic Code Security (Option 19) wiring.

---

## Essential Eight Assessor Verification (`pal selftest e8`)

Before running manual red-team checks, execute the built-in assessor self-test (`pal selftest e8`,
registered in `palisade-cli` and dispatching to `palisade-agent --selftest-e8` /
`palisade-agent::health::selftest_e8`):

- **Relaxation guard & offline limitation**: When `E8SelfTestRunner` runs with live service
  `ExecutionGuardState`, it refuses automatically if an override session or maintenance window is
  active unless forced (which records `representative: false`). The offline CLI (`pal selftest e8`)
  cannot inspect live in-memory override-session state from the running service, so it treats
  relaxation state as unknown and refuses by default; passing `--force-non-representative` allows
  an offline policy-simulation run and stamps `representative: false`.
- **Verifiable evidence signing**: Supply a protected persistent HMAC key (>= 32 bytes or 64 hex
  chars) with `--json` so the command emits a signed JSON evidence artefact that can be
  independently verified with `E8EvidenceReport::verify_signature` (e.g.
  `pal selftest e8 --json --force-non-representative --signing-key-file <path|->`, or using
  `<data_dir>/selftest_e8.key`).
- Note the `execution_mode` field in the signed evidence report: offline CLI invocation runs in
  `policy_simulation` mode (evaluating a single pinned `PolicyCache` snapshot across all 16 E8 file
  types and both ISM-1870 / ISM-1871 location classes, returning `simulated_blocked` without
  marking live ISM controls as `pass`). Live assessor sign-off requires a `live_execution` run on a
  Windows VM where inert probes actually attempt OS execution.
- `ISM-1870` (user profiles & temp) and `ISM-1871` (other locations) are assessed strictly from
  their own location classes and require full 16-type coverage within each class; `ISM-1582`
  (annual ruleset validation) is never marked `pass` from probe results alone without independent
  governance validation evidence.
- Verify the HMAC-SHA256 signature on the emitted JSON evidence artefact using the persistent key.
- Run the negative control test (temporarily relax enforcement in a disposable lab VM) and verify
  the suite fails and flags `ISM-1657: fail`.

## Live Application Control Harness (`pal-harness`, #213)

`pal selftest e8` simulates policy. The harness (`crates/palisade-harness`) is the live check: it
stages benign, hash-pinned artefacts of all 16 executable content types in every location the test
user can write to, tries to run each one, and records whether the artefact wrote its run token.

- Start with `pal-harness --dry-run --config <harness.json> --artefacts <dir>` and confirm the
  planned locations, artefacts and commands before anything is staged.
- Run `pal-harness --report out.json --artefacts <dir> --signing-key-file <key>` from a standard,
  non-elevated user session on a disposable VM. It writes `out.json` and `out.html`; exit code 1
  means at least one artefact ran.
- Positive control: on an unprotected VM, every type in `%TEMP%` must be `executed` and
  `ISM-1870` must be `ineffective`. Negative control: with enforcement on, every attempt must be
  `blocked` and `ISM-0843`, `ISM-1870` and `ISM-1871` must be `effective`.
- Add a deliberate allow for `%USERPROFILE%\Downloads\*` and confirm only the Downloads row of
  the matrix turns `executed`.
- A run whose policy allows a harness artefact hash, or trusts the untrusted harness test
  certificate, is reported `invalidated` and launches nothing.
- A refusal with no correlated decision event is `blocked_unlogged` and fails `ISM-1660`. The
  standalone binary has no event source, so it leaves `ISM-1660` `not_assessed`; the agent's run
  supplies the correlation.
- Check the clean-up section: no leftovers and no errors. The driver test (`ISM-1658`) runs only
  with `driver_opt_in`, and only on a VM with test signing.
- Compiled artefacts (PE, installers, `.chm`) come from the artefact folder's `manifest.json`.
  Types it lacks are `skipped`, which keeps the location controls `incomplete`.

---

## Attack-Tree Verification Matrix (`AT-01`–`AT-19`)

| Attack Tree | ATT&CK | Automated `BYP-*` Scenarios | Manual `RT-*` Checks | Driver Required? | Status |
|---|---|---|---|---|---|
| `AT-01` LOLBins | T1218, T1127.001, T1047, T1140 | `BYP-lol-01`..`BYP-lol-09` | Review emerging LOLBins against blocklist each release | No (native + proxy rules) | User-mode / native ready |
| `AT-02` DLL hijack & side-loading | T1574.001, T1574.002 | `BYP-dll-01`..`BYP-dll-04` | Manual side-load check on top 5 business apps | No (native DLL CI + agent rules) | User-mode / native ready |
| `AT-03` Writable folders under allowed paths | T1574 | `BYP-path-01`..`BYP-path-03` | `RT-path-01` | `BYP-path-03` requires `#110`/`#111` | Partial (owner needs driver) |
| `AT-04` File-system tricks | T1036, T1564.004 | `BYP-fs-01`..`BYP-fs-12` | Verify junction/hardlink behaviour on NTFS + ReFS | `BYP-fs-02`, `BYP-fs-04` require `#110` | Partial (ADS/hardlink kernel) |
| `AT-05` TOCTOU races | T1036 | `BYP-toctou-01`, `BYP-toctou-02` | Oplock swap harness on Windows VM | `BYP-toctou-01` requires `#110`/`#111` | Pending kernel driver |
| `AT-06` Policy tampering on endpoint | T1562.001 | `BYP-policy-01`, `BYP-policy-02`, `BYP-tamper-04`, `BYP-tamper-09`, `BYP-fs-11` | `RT-cache-01` | No | Implemented (user-mode) |
| `AT-07` Policy rollback | T1562.001 | `BYP-policy-02`, `BYP-policy-03`, `BYP-policy-06`, `BYP-tamper-04` | `RT-console-01` | No | Implemented (user-mode) |
| `AT-08` Clock rollback | T1070.006 | `BYP-clock-01`..`BYP-clock-05` | Offline BIOS/VM clock step test | No | Implemented (user-mode) |
| `AT-09` Stop, kill, suspend, debug | T1562.001 | `BYP-tamper-01`, `BYP-tamper-03`, `BYP-tamper-06` | `RT-agent-01`, `RT-health-01` | Handle stripping requires `#111` | Partial (DACL/watchdog ready) |
| `AT-10` Driver unload & altitude | T1562.001 | `BYP-tamper-02`, `BYP-tamper-03`, `BYP-drv-01` | `RT-drv-01`, `RT-drv-02`, `RT-boot-01` | Yes (`#110`) | Pending kernel driver |
| `AT-11` Safe mode & offline boot | T1562.009 | `BYP-boot-01` | `RT-boot-01`, `RT-boot-02` | Optional (`driver_enforce`) | Native fallback ready |
| `AT-12` BYOVD | T1068 | `BYP-drv-04` | `RT-drv-03` | No (native kernel CI + HVCI) | Static HVCI + blocklist ready |
| `AT-13` IPC impersonation | T1134 | `BYP-tamper-07`, `BYP-tamper-08`, `BYP-tamper-11`, `BYP-tamper-19` | `RT-ipc-01`, `RT-ipc-02`, `RT-agent-04` | No | Implemented (user-mode) |
| `AT-14` Unauthorized uninstall | T1562.001 | `BYP-tamper-12`, `BYP-tamper-20`, `BYP-update-02` | Manual Settings > Installed Apps uninstall test | No | Implemented (user-mode) |
| `AT-15` Enrolment abuse | T1078 | Enrolment unit/integration suite | `RT-enrol-01` | No | Implemented |
| `AT-16` Malicious admin | T1098 | `BYP-update-01` | `RT-console-01`, `RT-console-02`, `RT-db-01`, `RT-signer-01`, `RT-signer-02` | No | Manual governance review |
| `AT-17` Update channel compromise | T1195.002 | `BYP-update-01`..`BYP-update-06` | `RT-ci-01`, `RT-ci-02`, `RT-ci-03` | No | Implemented (TUF tests) |
| `AT-18` Interpreter abuse | T1059.001, T1562.010, T1620 | `BYP-ps-01`..`BYP-ps-10`, `BYP-int-01`, `BYP-com-01`, `BYP-com-02`, `BYP-pkg-01`, `BYP-pkg-02` | Manual CLM + reflection + COM verification | No | Evaluators & audit hooks ready; pre-exec blocking pending native CI / AMSI / AppX integration |
| `AT-19` Trust-source abuse | T1134.004, T1218.007 | `BYP-trust-01`..`BYP-trust-07` | Manual MSI custom-action & PPID spoof check | `BYP-trust-01/03/04/05/07` require `#110`/`#111` | Partial |

---

## Manual Red-Team Procedures (`RT-*`)

Each manual check below corresponds to an `RT-*` identifier in [threat-model.md](threat-model.md).
Record completed release exercises under `docs/security/reviews/<version>.md`.

### Endpoint & Driver Checks

- **`RT-path-01`** (*Threat: `T-engine-10` — ACL drift on allowed folder*):
  - **Steps**: Grant `Users: Modify` on an allowed application subfolder on a disposable lab VM, run the writable-path drift scan, and drop a benign test EXE there.
  - **Expected**: Drift report flags the loosened folder; path-based allow stops trusting files written to that folder.
  - **Last tested**: Pending Windows VM release review.
- **`RT-agent-01`** (*Threats: `T-agent-06`, `T-agent-10` — Debugger attach, handle duplication, injection*):
  - **Steps**: As a local administrator, attempt to attach a debugger, inject a remote thread, or duplicate a `PROCESS_ALL_ACCESS` handle to `palisade-agent.exe`.
  - **Expected**: Blocked and logged once `#111` object callbacks are active; without the driver/PPL, document residual risk `R-01`/`R-06` and verify native policy continues enforcing.
  - **Last tested**: Pending `#111` lab driver VM review.
- **`RT-agent-02`** (*Threat: `T-agent-08` — Unprivileged IPC info disclosure*):
  - **Steps**: As `pal-std`, invoke every unprivileged IPC verb (`status`, `my_activity`) and attempt privileged verbs (`export_policy`, `unlock`).
  - **Expected**: Only the caller's own session status/items return; policy internals and other users' events are never returned.
  - **Last tested**: Pending release review.
- **`RT-agent-03`** (*Threat: `T-agent-09` — Crash dump secret scrubbing*):
  - **Steps**: Trigger a controlled minidump on a lab host and inspect memory for device private keys, stop codes, or CLI passwords.
  - **Expected**: Full-memory dumps disabled by default; zeroised secret wrappers leave no plaintext secrets in dumps.
  - **Last tested**: Pending release review.
- **`RT-agent-04`** (*Threats: `T-agent-13`, `T-cli-08` — SYSTEM symlink/junction write abuse*):
  - **Steps**: Invoke CLI verbs passing a junction pointing to `%WINDIR%\System32\target.bin` as output/input.
  - **Expected**: CLI opens caller paths in the caller's own token context; SYSTEM agent never follows user-supplied paths outside `%ProgramData%\Palisade`.
  - **Last tested**: Pending release review.
- **`RT-health-01`** (*Threat: `T-health-07` — Watchdog repair tamper*):
  - **Steps**: Corrupt non-protected registry values and trigger watchdog repair; verify repair uses compiled-in paths and verified signed backups only.
  - **Expected**: No attacker-controlled path or service binary is executed during repair.
  - **Last tested**: Pending release review.
- **`RT-drv-01`** (*Threat: `T-driver-03` — Higher-altitude filter inspection*):
  - **Steps**: Load a lab minifilter at altitude above `365100` (`PALISADE_DEFAULT_ALTITUDE`) and run `pal agent capabilities --json`.
  - **Expected**: Coexistence probe lists the filter with `potential_conflict: true` and raises `coexistence_conflict`.
  - **Last tested**: Unit-tested (`BYP-drv-01`); pending live Windows VM test (`#110`).
- **`RT-drv-02`** (*Threat: `T-driver-05` — Filter port message minimisation*):
  - **Steps**: Audit `\PalisadePort` ABI frames (`palisade-core::driver_abi`) and verify no secrets or unnecessary cross-user data cross `TB-01`.
  - **Expected**: Only decision-required metadata crosses the port; port DACL restricts access to `SYSTEM`.
  - **Last tested**: ABI reviewed 2026-12-06; live port DACL pending `#110`.
- **`RT-drv-03`** (*Threat: `T-driver-10` — BYOVD entry point & heartbeat loss*):
  - **Steps**: Attempt to load a test-signed driver matching the vulnerable driver blocklist on a lab VM; verify native kernel policy blocks it and HVCI static readiness flags RWX/legacy pool APIs.
  - **Expected**: Load fails before `DriverEntry`; if an unknown kernel exploit disables the agent, server alerts on heartbeat gap (`R-02`).
  - **Last tested**: Static HVCI & pending-reboot checks verified (`BYP-drv-04`); live VM load test pending.
- **`RT-native-01`** (*Threat: `T-native-02` — Signed native policy + Secure Boot*):
  - **Steps**: Deploy a signed native Code Integrity policy on a Secure Boot VM and attempt deletion as local administrator.
  - **Expected**: Unsigned removal fails; if an unsigned policy is deleted, agent alerts and re-deploys.
  - **Last tested**: Pending Windows VM release review.
- **`RT-boot-01`** (*Threats: `T-agent-16`, `T-driver-02` — Offline disk edit & WinRE recovery*):
  - **Steps**: Boot lab VM from recovery media without disk encryption (simulating `R-05`), modify a binary or driver start key, and reboot normally.
  - **Expected**: Next boot detects binary/cache integrity mismatch and raises tamper alerts; disk encryption + Secure Boot documented as required mitigation.
  - **Last tested**: Pending Windows VM release review.
- **`RT-boot-02`** (*Threat: `T-agent-16` — Boot configuration testsigning tamper*):
  - **Steps**: Enable `bcdedit /set testsigning on` on a non-lab test VM and verify compliance probe reports insecure boot configuration.
  - **Expected**: Boot configuration drift reported at next check-in.
  - **Last tested**: Pending Windows VM release review.

### Tray, CLI, Cache & Engine Checks

- **`RT-tray-01`**..**`RT-tray-05`** (*Threats: `T-tray-01`, `T-tray-03`, `T-tray-04`, `T-tray-06`, `T-tray-07`*):
  - Verify tray never prompts for domain/local passwords, never elevates, holds no local decision authority, attributes requests from pipe impersonation SID, and does not block enforcement if terminated.
- **`RT-cli-01`**..**`RT-cli-03`** (*Threats: `T-cli-03`, `T-cli-05`, `T-cli-06`*):
  - Verify documentation uses absolute install path, CLI rejects secrets passed via argv (stdin/file only), and support bundle exports redact tokens/passwords and run only as a privileged operation.
- **`RT-cache-01`** (*Threats: `T-cache-09`, `T-events-05`*):
  - Inspect `%ProgramData%\Palisade\` offline and as non-admin; verify SYSTEM-only ACLs, Argon2id-only stored stop codes, and optional at-rest encryption.
- **`RT-engine-01`** (*Threat: `T-engine-07`*):
  - Confirm user-facing block notifications display reduced explanations without leaking full allowlist paths.

### Server, PKI, Integrations & CI Checks

- **`RT-enrol-01`** (*Threat: `T-api-01`*): Attempt to export a TPM-backed device key from CNG; confirm non-exportability (`R-12` when TPM absent).
- **`RT-console-01`**, **`RT-console-02`** (*Threat: `T-console-09`*): Verify four-eyes approval blocks single-admin allow-all changes, blocklist deletions, and bulk unlock-token issuance when enabled.
- **`RT-db-01`** (*Threat: `T-db-03`*): Insert/modify a policy row directly in Postgres; verify audit chain check (`pal audit verify`) detects the out-of-band modification.
- **`RT-signer-01`**, **`RT-signer-02`** (*Threats: `T-signer-01`, `T-signer-04`*): Verify PKCS#11/KMS keys cannot be exported and file-backend warns in production mode.
- **`RT-ca-01`**, **`RT-ca-02`** (*Threats: `T-ca-02`, `T-ca-03`*): Exercise issuing-CA compromise runbook ([key-compromise-runbook.md](key-compromise-runbook.md)) and offline root ceremony.
- **`RT-integ-01`** (*Threat: `T-integ-03`*): Modify directory group membership on a sensitive group and confirm membership-change alerting fires.
- **`RT-ci-01`**, **`RT-ci-02`**, **`RT-ci-03`** (*Threats: `T-ci-01`, `T-ci-02`, `T-ci-07`, `T-ci-10`, `T-update-01`*): Verify protected release environment, hardware/KMS-only signing key custody, provenance attestations, and local reproducibility of every CI check.
