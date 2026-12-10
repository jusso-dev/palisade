# Clean uninstall and update of a protected agent (#221)

An unprotected process, even one running as SYSTEM, cannot stop a protected service, change its
configuration or delete it. So a protected agent must take part in its own removal. This checklist
is the procedure, and the guardrails that keep a protected agent removable. The order is the one
`palisade_agent::ppl::servicing_plan` produces and its unit tests check
([ADR 0021](../../adr/0021-protected-process-light.md)).

> Run this on the **throwaway VM** only. Record each step's result in [results.md](results.md).

## Before you start

- [ ] Snapshot the VM.
- [ ] Have a #222 unlock token for the device with the `uninstall` operation (for removal) or
      `stop` (for an update). A protected agent **refuses** both without one.
- [ ] `sc.exe qprotection PalisadeAgent` reports `ANTIMALWARE_LIGHT` (and `verify-ppl.ps1
      -Expect Protected` passes).

## Uninstall

1. [ ] **Redeem the token inside the service.** Run the installer's removal
       (`msiexec /x <package> UNLOCK_TOKEN=<token>`). Its `--unlock-uninstall` hand-over signals
       the running service, which verifies and redeems the token itself.
2. [ ] **The service clears its own protection.** Inside the service:
       `ChangeServiceConfig2(SERVICE_CONFIG_LAUNCH_PROTECTED, SERVICE_LAUNCH_PROTECTED_NONE)`.
       Check: `sc.exe qprotection PalisadeAgent` now reports `NONE`.
3. [ ] **The service stops itself.** Check: `sc.exe query PalisadeAgent` is `STOPPED`.
4. [ ] **The installer removes the service and files.** The package's normal removal, recovery
       actions included, works now that the service is unprotected.
5. [ ] **Remove the ELAM driver last.** Delete its service entry and file, then reboot. Removing it
       before step 4 would leave a protected service registered that can no longer start.
6. [ ] **Check nothing is left:** no `PalisadeAgent` or ELAM driver service, no files under
       `%ProgramFiles%\Palisade`, `%ProgramData%\Palisade` purged unless `KEEPDATA=1`, and
       `HKLM\SOFTWARE\Palisade\Agent` gone (including `EnablePpl`).

## Update

1. [ ] Redeem a `stop` token inside the service (the installer's `--unlock-stop` hand-over).
2. [ ] The service clears its own protection and stops.
3. [ ] The installer replaces the binaries.
4. [ ] The installer registers the ELAM certificate information again
       (`InstallELAMCertificateInfo` on the installed ELAM driver), in case the signer changed. If
       the signing certificate changed, the new ELAM driver must be installed **first**.
5. [ ] The installer sets the launch protection to antimalware light again and starts the service.
6. [ ] `verify-ppl.ps1 -Expect Protected` passes on the new version.

## Recovery when something goes wrong

| Symptom | Cause | Recovery |
|---|---|---|
| The service will not start after an update; the code integrity log shows a refused image | A binary or DLL not signed with the registered certificate, or the ELAM registration does not match the new signer | Boot to Safe Mode (the agent registers under `SafeBoot`), or from the snapshot. The ELAM driver does not classify boot drivers, so a broken registration never stops the OS booting. |
| The agent cannot be stopped and no token is available | Working as intended | Issue a token from the server (#222). Without the server, boot other media and remove the service registry key and the ELAM driver offline. |
| `msiexec /x` fails with the service still protected | The token was missing, wrong, or already used | Fix the token and retry. Nothing was removed: the installer's transaction rolls back. |

## Guardrails (tested in CI)

- Default off: no build publishes `ppl`, and `PALISADE_ENABLE_PPL` defaults to `0`.
- Invalid `PALISADE_ENABLE_PPL` values are refused by the installer and treated as `0` by the agent.
- A protected agent's servicing plan always starts with redeeming a token for the right operation,
  then clearing its own protection, then stopping, all inside the service. The installer's steps
  come after, and an uninstall removes the ELAM driver last.
