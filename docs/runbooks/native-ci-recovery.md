# OS-Native Code Integrity Boot-Stop Recovery Runbook

> **Audience:** Incident responders, endpoint engineers, and Windows administrators recovering a workstation or server whose OS-native code integrity policy prevents normal boot or blocks critical management tooling.
>
> **Related issues:** #85 (signed code integrity policies), #89 (deployment backends), #91 (pre-deployment linter, LKG rollback, and boot-stop recovery), ADR 0018.

## 1. Prerequisites & Pre-Deployment Safety Checks

Before rolling out enforcing OS-native code integrity policies (especially **signed** policies), verify all prerequisites:

1. **Disk Encryption Recovery Key:** Confirm every targeted device's full-disk encryption recovery key is escrowed in Active Directory, your MDM console, or an offline vault. Disabling Secure Boot during signed-policy recovery **triggers disk encryption recovery**.
2. **First-Ring Boot Options:** Ring 0 / pilot enforcing bases should enable:
   - **Option 9 (`EnabledAdvancedBootOptionsMenu`)** — exposes the F8 pre-boot recovery menu.
   - **Option 10 (`EnabledBootAuditOnFailure`)** — automatically falls back to audit mode if a boot-critical driver would be blocked.
3. **Pre-Deployment Linter (`pal native lint`):** Never deploy a plan with unresolved `NAT001`–`NAT018` hard errors.
4. **Local Break-Glass Credentials:** Confirm local administrator or WinRE recovery credentials are available for affected hosts.

---

## 2. Live Removal (System Still Boots)

### 2.1 Unsigned Multi-Policy Unit (Windows 11 22H2+ / Server 2025)

1. Identify Palisade policy GUIDs using the OS policy management executable (never remove OS inbox/system policies where `IsSystemPolicy = true`):
   ```powershell
   & "$env:SystemRoot\System32\<os-policy-tool>" --list-policies --json
   ```
2. Remove the specific unsigned policy GUID:
   ```powershell
   & "$env:SystemRoot\System32\<os-policy-tool>" --remove-policy "{<POLICY-GUID>}" --json
   ```
3. On older builds without rebootless removal, replace the policy with an unsigned allow-all policy carrying the same `PolicyID`, delete the `.cip` file from `C:\Windows\System32\CodeIntegrity\CiPolicies\Active\`, and reboot.

### 2.2 Signed Base Policy (Strict Automated Retirement Sequence — No Secure Boot Disable)

**NEVER directly delete a signed base `.cip` file while Secure Boot is enabled.** Deleting a signed base directly causes a boot stop error (`0xc0000428` / `CRITICAL_PROCESS_DIED`).

Instead, run the signed retirement sequence:

1. Generate a retirement transition policy with the **same `PolicyID`**, a strictly **higher `VersionEx`**, the existing `UpdatePolicySigners` preserved, and **Option 6 (`EnabledUnsignedPolicy`) added**.
2. Sign the transition policy with an existing authorized `UpdatePolicySigner` key (dual-control approval required).
3. Stage the signed transition policy to **both**:
   - `C:\Windows\System32\CodeIntegrity\CiPolicies\Active\{<POLICY-GUID>}.cip`
   - `<ESP>\EFI\<os-vendor-dir>\Boot\CiPolicies\Active\{<POLICY-GUID>}.cip`
4. Reboot the endpoint and confirm via Event ID `3099` (or the OS policy tool's `--list-policies` output) that the new version is active with Option 6 (`UnsignedSIP`) enabled.
5. Delete `{<POLICY-GUID>}.cip` from **both** the OS active directory and the EFI System Partition (ESP).
6. Reboot once more and confirm the policy is no longer listed.

> **Note:** Signed **supplemental** policies can be removed directly without the transition sequence.

---

## 3. Boot-Stop Recovery — Unsigned Policy (WinRE)

Use this procedure when an unsigned code integrity policy stops Windows from booting:

1. **Enter Advanced Boot Options:**
   - If Option 9 was enabled, press `F8` during boot and choose **Disable driver signature enforcement** for one boot.
   - Otherwise, interrupt boot three times (or boot from Windows installation media) to enter the **Windows Recovery Environment (WinRE)** → **Troubleshoot** → **Advanced options** → **Command Prompt**.
2. **Locate the OS Volume:**
   ```cmd
   diskpart
   list volume
   exit
   ```
   Identify the drive letter assigned to the Windows volume (often `D:` or `C:` in WinRE; substitute `<OSVOL>` below).
3. **Remove Palisade Unsigned Policies (Preserve Inbox Policies):**
   - Inspect `<OSVOL>\Windows\System32\CodeIntegrity\CiPolicies\Active\` and move or delete only the offending Palisade `{<POLICY-GUID>}.cip` file(s).
   - If using the legacy single-policy format, delete `<OSVOL>\Windows\System32\CodeIntegrity\SiPolicy.p7b`.
   - **Do NOT delete OS inbox policy files** (such as the inbox vulnerable driver blocklist `{D2BDA982-CCF6-4344-AC5B-0B44427B6816}`).
4. **Keep the agent from deploying the policy again:** add `native = "off"` under `[policy]` in `<OSVOL>\ProgramData\Palisade\agent.toml`. Without it, a running agent puts a deleted policy back within a minute.
5. **Reboot** normally into Windows. Publish a corrected policy, or the same one in `audit`, then remove the line and restart the agent. [If a policy locks you out](../dev/windows.md#if-a-policy-locks-you-out) lists the less drastic ways back.

---

## 4. Boot-Stop Recovery — Signed Policy (WinRE + Firmware)

Use this procedure when a **signed** policy stops boot and the live retirement sequence cannot run:

1. **Retrieve Disk Encryption Recovery Key:** Have the device's 48-digit recovery key ready before modifying firmware settings.
2. **Suspend Disk Encryption (if bootable into Safe Mode / WinRE unlock):**
   - If unlocking in WinRE Command Prompt:
     ```cmd
     manage-bde -unlock C: -RecoveryPassword <48-DIGIT-RECOVERY-KEY>
     manage-bde -protectors -disable C:
     ```
3. **Disable Secure Boot in UEFI Firmware:**
   - Reboot into UEFI setup and temporarily disable **Secure Boot**. Save and exit.
4. **Boot into WinRE Command Prompt** (or choose **Disable driver signature enforcement** from Advanced Boot Options).
5. **Mount the EFI System Partition (ESP):**
   ```cmd
   mountvol S: /S
   ```
6. **Delete the Signed Policy from BOTH Locations:**
   - Remove `{<POLICY-GUID>}.cip` from `<OSVOL>\Windows\System32\CodeIntegrity\CiPolicies\Active\`.
   - Remove `{<POLICY-GUID>}.cip` from `S:\EFI\<os-vendor-dir>\Boot\CiPolicies\Active\` (and `S:\EFI\<os-vendor-dir>\Boot\SiPolicy.p7b` if legacy single format).
   - Unmount the ESP:
     ```cmd
     mountvol S: /D
     ```
7. **Reboot into Windows** and confirm normal OS startup.
8. **Re-enable Secure Boot & Disk Encryption Protectors:**
   - Reboot into UEFI setup and **re-enable Secure Boot**.
   - Once back in Windows, re-enable disk encryption protectors:
     ```cmd
     manage-bde -protectors -enable C:
     ```

---

## 5. WinRE-Compatible Recovery PowerShell Script Template

Save this script on an encrypted recovery USB or offline export bundle (`recover-native-ci.ps1`):

```powershell
#Requires -RunAsAdministrator
param(
    [Parameter(Mandatory = $true)]
    [string]$OsVolume = "C:",

    [Parameter(Mandatory = $true)]
    [string[]]$PolicyGuids,

    [switch]$IncludeEsp,

    [Parameter(Mandatory = $false)]
    [string]$EfiVendorDir = "<os-vendor-dir>"
)

$ErrorActionPreference = "Stop"

# Hard guard: never allow removal of known OS inbox / reserved GUIDs
$InboxGuids = @(
    "{D2BDA982-CCF6-4344-AC5B-0B44427B6816}",
    "{A244370E-44C9-4C06-B551-F6016E563076}",
    "{2A5A0136-F09F-498E-99CC-51099011157C}"
)

$ActiveDir = Join-Path $OsVolume "Windows\System32\CodeIntegrity\CiPolicies\Active"
$LegacyFile = Join-Path $OsVolume "Windows\System32\CodeIntegrity\SiPolicy.p7b"

foreach ($rawGuid in $PolicyGuids) {
    $norm = $rawGuid.ToUpperInvariant()
    if (-not $norm.StartsWith("{")) { $norm = "{$norm}" }
    if ($InboxGuids -contains $norm) {
        throw "Refusing to remove protected OS inbox policy $norm"
    }
    $target = Join-Path $ActiveDir "$norm.cip"
    if (Test-Path -LiteralPath $target) {
        Remove-Item -LiteralPath $target -Force
        Write-Host "Removed OS active policy: $target"
    }
}

if (Test-Path -LiteralPath $LegacyFile) {
    Remove-Item -LiteralPath $LegacyFile -Force
    Write-Host "Removed legacy single policy: $LegacyFile"
}

if ($IncludeEsp) {
    $espDrive = "S:"
    & mountvol.exe $espDrive /S
    try {
        $espActive = Join-Path $espDrive "EFI\$EfiVendorDir\Boot\CiPolicies\Active"
        foreach ($rawGuid in $PolicyGuids) {
            $norm = $rawGuid.ToUpperInvariant()
            if (-not $norm.StartsWith("{")) { $norm = "{$norm}" }
            $espTarget = Join-Path $espActive "$norm.cip"
            if (Test-Path -LiteralPath $espTarget) {
                Remove-Item -LiteralPath $espTarget -Force
                Write-Host "Removed ESP signed policy: $espTarget"
            }
        }
    } finally {
        & mountvol.exe $espDrive /D
    }
}

Write-Host "Recovery complete. Reboot and re-enable Secure Boot if it was disabled."
```

---

## 6. Post-Recovery Diagnostics Collection

After recovering the endpoint, capture diagnostics before re-enabling enforcement:

1. Export the Code Integrity Operational event log (`CodeIntegrity/Operational`) covering Event IDs `3076`, `3077`, `3089`, `3095`–`3105`, and `3110`–`3114`.
2. Export the Code Integrity registry configuration:
   ```cmd
   reg export "HKLM\SYSTEM\CurrentControlSet\Control\CI" ci-registry.reg /y
   ```
3. Run `pal native ci inspect <file.cip> --json` on the offending policy and attach the pre-deployment `pal native lint` output to the incident ticket.
4. Check the agent's 3-generation LKG directory (`%ProgramData%\Palisade\data\native\lkg\lkg-index.json`) to confirm whether the dead-man rollback timer or Option 10 audit fallback fired.

---

## 7. Safe-Mode Behaviour & ADR 0018 Invariant

- OS-native code integrity policies **remain enforced in Windows Safe Mode**.
- Under **ADR 0018**, if the Palisade agent enters emergency mode due to local bundle cache corruption, it **never modifies, downgrades, or removes installed OS-native policies** — kernel enforcement stays intact until a fresh verified policy bundle is delivered.
- Clearing legacy rule-collection policies follows the separate clearing runbook emitted by `palisade_policy::native::rulecoll::clearing_runbook()`.
