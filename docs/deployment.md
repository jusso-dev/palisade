# Enterprise deployment

How to deploy, configure, upgrade, and remove the Palisade Windows agent silently across a fleet
(#57). For package internals, WiX tables, and local builds see [packaging.md](packaging.md).
Ready-to-use scripts and templates live in [examples/deploy/README.md](examples/deploy/README.md).

## Installer logging and exit codes

The MSI sets `MsiLogging=voicewarmup` so Windows Installer automatically records verbose logs
whenever `/l*v` is omitted, while keeping `MsiHiddenProperties` masked (`x` extra-debug logging is
intentionally excluded). For predictable troubleshooting across a fleet, pass the standard
per-machine log path explicitly:

```bat
msiexec /i Palisade-0.1.0-x64.msi /qn /norestart /l*v "%WINDIR%\Temp\PalisadeAgentInstall.log" ^
  SERVER_URL=https://palisade.example GROUP_KEY=workstations ENROLL_TOKEN=...
```

Standard Windows Installer exit codes:

| Code | Meaning | Action |
|---|---|---|
| `0` | Success | Agent service is installed and running |
| `3010` | Success, reboot required | Treat as success; schedule a reboot if your deployment tool tracks it |
| `1603` | Fatal error | Inspect `%WINDIR%\Temp\PalisadeAgentInstall.log` (property validation failure, unsigned downgrade, ACL rejection, or missing break-glass unlock token) |

### Secret hygiene

Five properties are marked in `MsiHiddenProperties` (`ENROLL_TOKEN`, `PROXYUSER`, `PROXYPASS`,
`UNLOCK_TOKEN`, `ALLOW_UNINSTALL`) and every custom action that consumes them uses
`HideTarget="yes"`. They are never written to `HKLM\SOFTWARE\Palisade\Agent` or plaintext
`agent.toml`:

- `ENROLL_TOKEN` is sealed with machine-scope DPAPI into `%ProgramData%\Palisade\enroll.token.dpapi`
  and deleted once enrolment succeeds.
- `PROXYUSER` and `PROXYPASS` are sealed together into `%ProgramData%\Palisade\proxy.auth.dpapi`.
- If your software-deployment tool captures full process command lines in its central audit logs,
  omit `ENROLL_TOKEN` from `msiexec` and drop the token into the SYSTEM/Administrators-only handoff
  file `%ProgramData%\Palisade\enroll.token`, or deliver a signed `CONFIGFILE` envelope instead.
- Never place `ENROLL_TOKEN`, `PROXYPASS`, or `UNLOCK_TOKEN` inside a Group Policy transform
  (`.mst`) stored on a readable network share (`SYSVOL`).

## Silent command-line deployments

### Standard fleet enrolment

```bat
msiexec /i Palisade-0.1.0-x64.msi /qn /norestart ^
  /l*v "%WINDIR%\Temp\PalisadeAgentInstall.log" ^
  SERVER_URL=https://palisade.example ^
  GROUP_KEY=finance-workstations ^
  ENROLL_TOKEN=<token> ^
  INITIALMODE=audit ^
  TELEMETRYLEVEL=standard ^
  LOGLEVEL=info ^
  TAGS="site=syd,tier=workstation"
```

### Proxy and relay configuration

```bat
msiexec /i Palisade-0.1.0-x64.msi /qn /norestart ^
  /l*v "%WINDIR%\Temp\PalisadeAgentInstall.log" ^
  SERVER_URL=https://palisade.example ^
  GROUP_KEY=branch-office ^
  ENROLL_TOKEN=<token> ^
  PROXY=http://proxy.internal:8080 ^
  PROXYUSER=svc-palisade-proxy ^
  PROXYPASS=<password> ^
  RELAYS="https://relay-a.internal,https://relay-b.internal"
```

`PROXYUSER` and `PROXYPASS` must be supplied together; the installer rejects a partial credential
pair and rolls back cleanly.

### Signed bootstrap configuration (`CONFIGFILE`)

Administrators can bundle settings, trust anchors, and an optional offline policy into a
signature-verified TOML envelope signed under `Domain::BootstrapConfig` by a `PolicySigning` key
in the embedded `SignedTrustSet`:

```bat
msiexec /i Palisade-0.1.0-x64.msi /qn /norestart ^
  /l*v "%WINDIR%\Temp\PalisadeAgentInstall.log" ^
  CONFIGFILE="C:\deploy\agent.signed.toml"
```

During installation the agent verifies the trust set and signature before service startup, strips
any embedded secrets (`enroll_token`, `proxy_user`, `proxy_pass`) into DPAPI files, writes the
clean `agent.toml`, persists offline trust anchors (`offline_trust.bin`), and activates any bundled
policy into `%ProgramData%\Palisade\policy`.

### Air-gapped immediate enforcement

Machines that never reach a management server can install offline with immediate enforcement on
first service start by pairing `SKIP_ENROLL=1` with a signed `CONFIGFILE` and/or `POLICY_BUNDLE`:

```bat
msiexec /i Palisade-0.1.0-x64.msi /qn /norestart ^
  /l*v "%WINDIR%\Temp\PalisadeAgentInstall.log" ^
  SKIP_ENROLL=1 ^
  MODE=enforce ^
  CONFIGFILE="C:\airgap\agent.signed.toml" ^
  POLICY_BUNDLE="C:\airgap\baseline.policy.bundle"
```

The installer verifies and activates the signed policy bundle into the local policy cache before
`PalisadeAgent` starts, so enforcement takes effect immediately without contacting a server.
Subsequent updates can be imported offline with `pal policy import <bundle>`.

### Golden images and VDI templates

Pass `GOLDENIMAGE=1` when installing onto a master image prior to Sysprep or VDI snapshot capture:

```bat
msiexec /i Palisade-0.1.0-x64.msi /qn /norestart ^
  /l*v "%WINDIR%\Temp\PalisadeAgentInstall.log" ^
  SERVER_URL=https://palisade.example ^
  GROUP_KEY=vdi-pool ^
  GOLDENIMAGE=1
```

The installer runs `palisade-agent.exe --seal-image` before starting the service so the template
never enrols or acquires a shared device identity. On first boot after generalisation (new machine
GUID), provision each clone with its server URL, CA pin and registration code. A first-boot
script can run the following command before starting the service. Set `PALISADE_CA_PIN` to the
trusted `sha256/...` CA pin. Restrict the code file to the provisioning account.

```bat
"%ProgramFiles%\Palisade\palisade-agent.exe" --enrol --server https://palisade.example ^
  --ca-pin "%PALISADE_CA_PIN%" --code-file "%ProgramData%\Palisade\clone-registration-code"
```

A fresh `GOLDENIMAGE=1` installation reports an unregistered template and uploads a full first
inventory. Delta seeding requires an enrolled reference device with a complete server inventory.
See [golden images, VDI and clones](packaging.md#golden-images-vdi-and-clones) for the capture
sequence and machine-protected policy cache limitation.

### Custom installation directory

By default the MSI installs to `%ProgramFiles%\Palisade\`. Passing `INSTALLDIR` alone is refused;
both `ALLOWCUSTOMDIR=1` and `INSTALLDIR` are required:

```bat
msiexec /i Palisade-0.1.0-x64.msi /qn /norestart ^
  /l*v "%WINDIR%\Temp\PalisadeAgentInstall.log" ^
  ALLOWCUSTOMDIR=1 ^
  INSTALLDIR="D:\Security\Palisade" ^
  SERVER_URL=https://palisade.example ^
  GROUP_KEY=servers
```

The installer enforces a protected DACL on the custom directory (SYSTEM and Administrators full
control, Users read-and-execute only) and the agent's tamper protection protects the custom
directory automatically.

## Authorised upgrades, downgrades, and uninstalls

Once enrolled, tamper protection prevents stopping or removing the agent without a signed,
time-limited break-glass `UNLOCK_TOKEN` for that device:

- **Upgrade** (run from an elevated context). Run the package from the agent's own folder: a computer
  that enforces its policy refuses it anywhere else (error 1625) unless a rule allows it. With
  `PALISADE_DATA_DIR` set, use the `update` folder in that directory.
  ```bat
  copy Palisade-0.2.0-x64.msi C:\ProgramData\Palisade\data\update\
  msiexec /i C:\ProgramData\Palisade\data\update\Palisade-0.2.0-x64.msi /qn /norestart ^
    /l*v "%WINDIR%\Temp\PalisadeAgentInstall.log" ^
    UNLOCK_TOKEN=<stop-or-upgrade-token>
  ```
- **Downgrade** (requires both `ALLOWDOWNGRADE=1` and a signed `Operation::Downgrade` token;
  unsigned downgrades are always refused, even on unenrolled machines):
  ```bat
  msiexec /i Palisade-0.1.0-x64.msi /qn /norestart ^
    /l*v "%WINDIR%\Temp\PalisadeAgentInstall.log" ^
    ALLOWDOWNGRADE=1 ^
    UNLOCK_TOKEN=<downgrade-token>
  ```
- **Uninstall**:
  ```bat
  msiexec /x Palisade-0.1.0-x64.msi /qn /norestart ^
    /l*v "%WINDIR%\Temp\PalisadeAgentInstall.log" ^
    UNLOCK_TOKEN=<uninstall-token>
  ```
  During an authorised uninstall, the installer sends a best-effort authenticated `POST /v1/deregister`
  notice to the management server (bounded to 5 seconds so offline machines are never blocked),
  stops the services, removes binaries and registry keys, and purges `%ProgramData%\Palisade`. Pass
  `KEEPDATA=1` to preserve `%ProgramData%\Palisade` for post-mortem diagnostics.

## Group Policy software installation (GPO MST)

Group Policy Software Installation (GPSI) deploys `.msi` packages from a read-only SMB share
assigned to Computer Configuration. Because GPSI does not accept command-line switches directly,
bake non-secret properties into a Windows Installer transform (`.mst`):

1. Copy `Palisade-<version>-x64.msi` to a software distribution share readable by `Domain Computers`
   and writable only by administrators.
2. Generate a transform with [examples/deploy/generate-gpo-mst.ps1](examples/deploy/generate-gpo-mst.ps1)
   containing non-secret settings such as `SERVER_URL`, `GROUP_KEY`, `INITIALMODE`,
   `TELEMETRYLEVEL`, `LOGLEVEL`, and `TAGS`:
   ```powershell
   .\docs\examples\deploy\generate-gpo-mst.ps1 `
     -BaseMsi "\\fileserver\deploy\Palisade-0.1.0-x64.msi" `
     -OutputMst "\\fileserver\deploy\Palisade-Workstations.mst" `
     -Properties @{
       SERVER_URL     = "https://palisade.example"
       GROUP_KEY      = "workstations"
       INITIALMODE    = "audit"
       TELEMETRYLEVEL = "standard"
       TAGS           = "tier=workstation"
     }
   ```
3. In the Group Policy Management Console, edit the target GPO under
   **Computer Configuration -> Policies -> Software Settings -> Software installation**, choose
   **New -> Package**, select the UNC path to the MSI, choose **Advanced**, and add the `.mst`
   under the **Modifications** tab.
4. Deliver the enrolment token separately through a restricted startup script or secure secrets
   channel writing `%ProgramData%\Palisade\enroll.token` (never inside the `.mst`).

## MDM line-of-business (LOB) deployment

Generic MDM services support deploying either a Line-of-Business (LOB) `.msi` package directly or
a wrapped Win32 app package running a PowerShell deployment script:

- **Direct LOB MSI**: Upload `Palisade-<version>-x64.msi` (and `-arm64.msi` for ARM64 targets),
  set the install context to **Device / SYSTEM**, and configure command-line arguments:
  ```text
  /qn /norestart /l*v "%WINDIR%\Temp\PalisadeAgentInstall.log" SERVER_URL=https://palisade.example GROUP_KEY=mdm-workstations INITIALMODE=audit
  ```
- **Wrapped Win32 app**: Package `Palisade-<version>-x64.msi` with
  [examples/deploy/deploy-silent.ps1](examples/deploy/deploy-silent.ps1) and pair it with the
  detection script [examples/deploy/detect-agent.ps1](examples/deploy/detect-agent.ps1). See
  [examples/deploy/mdm-lob-app.json](examples/deploy/mdm-lob-app.json) for a vendor-neutral app
  manifest showing install/uninstall commands, exit-code mapping, and detection criteria.

## Detection and post-install verification

- **Detection** ([examples/deploy/detect-agent.ps1](examples/deploy/detect-agent.ps1)): exits `0`
  when `PalisadeAgent` is registered and the installed binary version meets or exceeds `-MinVersion`,
  making it suitable for MDM detection rules, logon/startup scripts, and configuration management.
- **Verification** ([examples/deploy/verify-install.ps1](examples/deploy/verify-install.ps1)):
  validates service state, automatic start and recovery policy, hardened `%ProgramData%\Palisade`
  and `HKLM\SOFTWARE\Palisade\Agent` ACLs, `palisade-agent.exe --status`, and confirms no supplied
  secrets appear in `%WINDIR%\Temp\PalisadeAgentInstall.log`.
