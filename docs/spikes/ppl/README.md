# Protected process light and ELAM spike (#221)

This directory holds the research, the reproducible harness and the results of the #221 spike:
can the Palisade agent service run as an antimalware **protected process light (PPL)**, backed
by an **early-launch antimalware (ELAM)** driver? The decision is
[ADR 0021](../../adr/0021-protected-process-light.md): driver-backed handle protection (#220) is
the default, and PPL is an opt-in scaffold (`ppl` Cargo feature, `PALISADE_ENABLE_PPL=0|1`,
default 0) for organisations that can sign their own ELAM driver.

> **Test signing is never a protection.** Everything that needs a test-signed ELAM driver runs
> only on a **throwaway VM** with Secure Boot off and `bcdedit /set testsigning on`. Never on a
> CI runner, a developer workstation or any machine you intend to keep.

## Contents

| File | What it is | Runs where |
|---|---|---|
| [requirements.md](requirements.md) | The exact requirements for antimalware PPL, partner-programme eligibility, the interaction with the #8 minifilter, Server Core, ARM64 and HVCI notes, and the impact on crash dumps, diagnostics and the updater. | Reading only |
| [elam-cert-info.py](elam-cert-info.py) | Generates the ELAM driver's certificate-info resource script (`.rc`) from one or more DER certificates: computes each certificate's TBS hash and algorithm ID and validates the EKU list. Python standard library only. Unit tests: `scripts/test_elam_cert_info.py`. | Any OS |
| [elam-cert-info.rc.template](elam-cert-info.rc.template) | The resource layout the generator fills in, for reference and hand edits. | Any OS |
| [prepare-vm.ps1](prepare-vm.ps1) | On the throwaway VM: checks it is a VM, turns on test signing, creates a test code-signing certificate and prints its TBS hash for the generator. | **Throwaway VM only** |
| [verify-ppl.ps1](verify-ppl.ps1) | On the throwaway VM: checks the service's protection, then tries administrator `taskkill /f`, `OpenProcess` for terminate, for memory write and thread creation, and debugger attach, and asserts they **fail with PPL on** and **succeed with it off** (the control). Also records service start-up time. Writes a JSON result. | **Throwaway VM only** |
| [clean-uninstall.md](clean-uninstall.md) | The clean-uninstall and update checklist for a protected agent, and recovery when it goes wrong. | Reading; steps on the VM |
| [results.md](results.md) | Where the measured results go: control matrix, DLL loads, timing, uninstall. | Filled in from VM runs |

## What runs in CI and what does not

- **CI:** the `ppl` module's unit tests in `palisade-agent` (default off, both switches needed,
  the servicing order and its unlock-token gate), the install-setting tests (`EnablePpl` missing,
  `0`, `1` and invalid), the installer property checks in `xtask` (`PALISADE_ENABLE_PPL` declared,
  documented, only `0` or `1` accepted, stored only as a literal `1`), the smoke test's refusal of
  `PALISADE_ENABLE_PPL=yes`, and the generator's unit tests.
- **Local only, on a throwaway VM with test signing:** building and test-signing the ELAM driver
  (it needs the Windows Driver Kit), registering it, launching the agent as antimalware PPL, the
  control matrix, DLL load checks, timing and the clean-uninstall run. These are recorded by hand
  in [results.md](results.md). Until they are, #221's spike measurements stay open as follow-up
  work; the ADR does not depend on them, because the default rests on partner-programme
  eligibility, not on measurements.

## Running the spike

1. Create a throwaway Windows VM (x64; repeat on ARM64 and Server Core if you can). Snapshot it.
   Turn Secure Boot off in the VM's firmware settings: test signing cannot be turned on with it on.
2. Copy this directory to the VM and run, in an elevated PowerShell:

   ```powershell
   .\prepare-vm.ps1 -ThrowawayVm -OutDir C:\ppl-spike
   ```

   It refuses to run unless the machine reports itself as a virtual machine, then sets
   `testsigning on`, creates a code-signing certificate in `Cert:\LocalMachine\My`, trusts it in
   the local machine's root and trusted-publisher stores, exports it to `C:\ppl-spike\test-signer.cer`
   and prints its TBS hash. Reboot.
3. Generate the resource script on any machine:

   ```sh
   python3 -I docs/spikes/ppl/elam-cert-info.py test-signer.cer -o palisade-elam.rc
   ```

4. Build a minimal ELAM driver (`palisade-elam`) with the Windows Driver Kit, linking
   `palisade-elam.rc`. It needs no logic: a boot-start driver whose `DriverEntry` returns
   success and registers no boot-driver callbacks. Test-sign it and the agent binaries with the
   test certificate, with SHA-256 file and page hashes (`/fd sha256 /ph`), and timestamp them.
5. Install the agent normally (`PALISADE_ENABLE_PPL=0`) and run the control:

   ```powershell
   .\verify-ppl.ps1 -ThrowawayVm -Expect Unprotected -Out C:\ppl-spike\off.json
   ```

6. Register the ELAM driver (install it as a boot-start driver, then reboot, or call
   `InstallELAMCertificateInfo` on it), set the agent service's launch protection to antimalware
   light, start it, and run:

   ```powershell
   .\verify-ppl.ps1 -ThrowawayVm -Expect Protected -Out C:\ppl-spike\on.json
   ```

7. Follow [clean-uninstall.md](clean-uninstall.md), then revert the VM to its snapshot.
8. Copy both JSON files, the code integrity operational log export and any screenshots into
   [results.md](results.md) (or next to it) in a pull request.

## Sources

- The OS vendor's documentation on protecting antimalware services (requirements, resource
  layout, registration, the allowed service-control commands, servicing and unregistering).
- The OS vendor's documentation on early-launch antimalware drivers.
- The OS vendor's antimalware partner programme criteria, read on 2026-12-11.
- Windows SDK headers: `winsvc.h` (`SERVICE_CONFIG_LAUNCH_PROTECTED` = 12,
  `SERVICE_LAUNCH_PROTECTED_ANTIMALWARE_LIGHT` = 3), `sysinfoapi.h` (`InstallELAMCertificateInfo`),
  `wincrypt.h` (`CALG_SHA1` = `0x8004`, `CALG_SHA_256` = `0x800C`, `CALG_SHA_384` = `0x800D`,
  `CALG_SHA_512` = `0x800E`).
