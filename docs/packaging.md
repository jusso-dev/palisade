# Packaging

How Palisade's release binaries, Windows Installer packages, symbols and server image are built
(#22). Everything here runs on GitHub-hosted runners or on a developer machine with the same
command: `cargo xtask dist`. Signing and publishing releases is the release pipeline (#24).

## Artefacts

| Artefact | Built on | Contents |
|---|---|---|
| `Palisade-<version>-x64.msi` | `windows-latest` | `palisade-agent.exe`, `palisade-tray.exe`, `pal.exe` for x64 |
| `Palisade-<version>-arm64.msi` | `windows-11-arm` | The same, built natively for ARM64 |
| `Palisade-<version>-<arch>.msi.sha256` | with each package | Its SHA-256, in `sha256sum` format |
| `palisade-<version>-<arch>-symbols.zip` | with each package | The PDBs, in symbol-server layout |
| `palisade-server` | `ubuntu-latest` | The server for `x86_64-unknown-linux-gnu` |
| `palisade-server` OCI image | `ubuntu-latest` | That binary on a minimal base ([Server image](#server-image)) |
| `sizes-<arch>.json` | with each build | The size of every file above, for size tracking |

The ARM64 package is built and tested natively on the ARM64 runner, with an ARM64 notifier, so
it never relies on x64 emulation.

## Building locally

```sh
# On Windows x64 or ARM64: binaries, symbols, and with --msi the package.
cargo xtask dist --msi
# On Linux x64: the server binary.
cargo xtask dist
# Then the image (podman or any OCI builder):
podman build -f packaging/server/Containerfile -t palisade-server:dev target/dist/linux-x64-0.1.0
```

`--target <triple>` picks the target explicitly (`x86_64-pc-windows-msvc`,
`aarch64-pc-windows-msvc` or `x86_64-unknown-linux-gnu`). Windows targets build on Windows and
the server on Linux, each with the platform's own linker. Output goes to
`target/dist/<arch>-<version>/`, or to `--out <dir>`. `--sign <signer>` signs every executable
before it is packaged, then the package, with any `cargo xtask sign` signer (`none` only logs);
see [releasing.md](releasing.md#code-signing). `--from <dir>` packages executables built and
signed elsewhere, after checking they are this version's; the release pipeline uses it. `--bump-patch` builds as the next patch version, which CI uses to test upgrades.
`--compare-sizes <sizes.json>` warns about every binary that grew by more than 10% against an
earlier build's size report. Everything `dist` builds and downloads goes under Cargo's target
directory, wherever `CARGO_TARGET_DIR` or `build.target-dir` puts it.

A Windows build needs the MSVC build tools and, for `--msi`, the .NET runtime. `dist` downloads
the WiX toolset itself (see [WiX](#wix)). Nothing else is installed.

## What `dist` does

For each Windows executable it:

1. writes the version resource and the application manifest straight to a compiled resource
   file (`.res`), with no resource compiler and no build script (`xtask/src/dist/res.rs`);
2. builds it with `cargo rustc --release --locked`, adding the static C runtime
   (`+crt-static`), `--remap-path-prefix` for the workspace and Cargo home, and the linker
   options `/Brepro` (reproducible timestamps), `/PDBALTPATH:%_PDB%` (only the PDB's file name is
   recorded), `/MANIFEST:NO` and the `.res` file;
3. checks the result and fails the build if anything is off: the PE machine type matches the
   target (`0x8664` or `0xAA64`), there is a PDB record holding a file name and no path, a
   reproducible-build marker, no C runtime DLL is imported, and the version resource and manifest are byte for byte the ones
   step 1 wrote;
4. copies the PDB into the symbols archive.

Then, with `--msi`, it builds the package from those executables and validates it.

### Version stamping

| Field | Value |
|---|---|
| `FileVersion` | `MAJOR.MINOR.PATCH.0` from `workspace.package.version` |
| `ProductVersion` | The SemVer and the commit: `0.1.0+g1a2b3c4d5e6f` (`.dirty` for uncommitted changes) |
| `CompanyName` | `Palisade Project` |
| `ProductName` | `Palisade` |
| `OriginalFilename`, `InternalName` | The file name, with and without `.exe` |
| `FileDescription` | Per binary |
| `LegalCopyright` | The dual licence |
| Pre-release flag | Set for `-alpha`, `-beta` and `-rc` versions |

The package's `ProductVersion` is `MAJOR.MINOR.PATCH`: Windows Installer compares only three
numeric parts, and the first two must be at most 255.

### Application manifest

Every executable has the same embedded manifest: `requestedExecutionLevel` `asInvoker`,
`longPathAware`, and `supportedOS` for Windows 10 and 11. The service gets its rights from its
service account, not from elevation, and the notifier and CLI never ask for elevation.

The manifest schema only works with the operating system's fixed XML namespaces, which contain
the OS vendor's name. They, and the autostart registry path, are kept in one file,
`xtask/src/dist/os_ids.rs`, as [NAMING.md](NAMING.md) allows for identifiers the OS requires.

### C runtime

The Windows executables link the C runtime statically, so no VC++ redistributable is needed. The
choice is documented per target in `.cargo/config.toml`. That file may only define aliases
(ADR 0011), so `dist` passes the flags with `--config` for the one target it builds; a plain
`cargo build` is unaffected. The server uses the default dynamic glibc, which its image provides.

### Symbols

The release profile writes split debug info (PDBs). The PDBs are never packaged. They go to
`palisade-<version>-<arch>-symbols.zip` in the symbol-server layout,
`<name>.pdb/<GUID><age>/<name>.pdb`, where `<GUID>` is the 32 hex digits of the CodeView
signature and `<age>` its age in hex, read from each executable. Unzipped into a symbol store
directory, it serves debuggers as is.

### Reproducibility

The linker runs with `/Brepro`, so the COFF timestamp is a hash of the output rather than a
time, and `--remap-path-prefix` keeps local paths out of the binaries and PDBs. The symbols
archive uses one fixed timestamp, `SOURCE_DATE_EPOCH` or the commit time of `HEAD`.

To compare two builds of one commit:

```sh
cargo xtask dist --msi --out a
cargo clean
cargo xtask dist --msi --out b
fc /b a\palisade-0.1.0-x64\pal.exe b\palisade-0.1.0-x64\pal.exe
```

Or let xtask compare every file, recursively, by SHA-256:

```sh
cargo xtask release compare-builds a b
```

The executables, the server binary, the size reports and the SBOMs are expected to match. The
packages are not: each build gets a new product code (see below), and the package database
records its build time. `compare-builds` lists `*.msi` and `*.msi.sha256` as known
non-deterministic and reports them without failing. Exact reproducibility of the package is a
stretch goal.

`.github/workflows/reproducible.yml` checks this weekly on `ubuntu-latest` (the server) and
`windows-latest` (the x64 executables): it builds twice from one commit, removing `target/`
in between, and compares. The SBOMs must match; the builds are compared with `--advisory`, so a
difference is a warning annotation in the job summary rather than a failure, until the
remaining non-determinism is understood (#226).

## Installer package

The package is built from `packaging/wix/` with WiX and uses only standard Windows Installer 5
tables. Upgrades and repairs use the Windows JScript engine to filter the old service
environment before MSI removes it. MSI writes the six supported transport and store settings
to the protected agent registry key during the install transaction. For a custom store,
the installer gives the installed agent that directory when redeeming the signed upgrade
or downgrade grant.

Deferred actions run `sc.exe` as SYSTEM to set service recovery actions and the failure-actions
flag. The installer's failure-actions table opens the service without the right required for a
restart action. The installer also runs the installed agent as SYSTEM to protect the enrolment
token. [Enrolment token](#enrolment-token)

- **Per machine only.** Files go to `%ProgramFiles%\Palisade\` unless `ALLOWCUSTOMDIR=1` and
  `INSTALLDIR` are passed (in which case the installer applies the same hardened SYSTEM and
  Administrators ACL to the custom directory).
- **Upgrades.** One upgrade code per architecture (`xtask/src/dist/msi.rs`) and a new product
  code every build. Installing a newer package replaces the older one in place, inside the same
  transaction, so a failed upgrade rolls back to the old version. Operator downgrades require
  `ALLOWDOWNGRADE=1` and a verified signed downgrade `UNLOCK_TOKEN`. The detached
  updater uses a signed grant scoped to the device, transaction, and both packages. Packages of the same version replace each other, so
  snapshot builds of `main` can be installed in turn. The service is stopped before files change
  and started again afterwards.
- **Service.** `PalisadeAgent` ("Palisade Agent"), started automatically, without a delayed
  start (#56), as LocalSystem, with the command line `palisade-agent.exe --service`. Recovery
  restarts it after 1, 5 and 30 seconds, also when it stops itself with an error rather than
  crashing (the failure-actions flag), and the failure count resets after a day: the owner's
  decision on #56 and #220. Its service SID type is unrestricted. Splitting privileges is
  evaluated in #18.
- **Watchdog.** `PalisadeWatchdog` ("Palisade Watchdog", #56, #220) is registered the same way,
  with the same recovery, whenever the build ships `palisade-watchdog.exe`: `dist` defines
  the WiX variable `Watchdog` from its list of binaries, so the package never registers a service
  whose executable it does not install.
- **Data.** `%ProgramData%\Palisade\` with `policy`, `queue` and `logs` below it. Each of the
  four folders gets the same protected DACL and SYSTEM as owner, not only by inheritance: SYSTEM
  and Administrators have full control and nobody else has access, even if a user created one of
  the folders before the install (CI tests that case).
  Hardening is extended in #18. The agent's own files there are not the package's, so upgrades,
  repairs and removal leave them alone.
- **Settings.** The properties below, except the five hidden ones (`ENROLL_TOKEN`, `PROXYUSER`,
  `PROXYPASS`, `UNLOCK_TOKEN`, `ALLOW_UNINSTALL`), are written to
  `HKLM\SOFTWARE\Palisade\Agent`, readable by SYSTEM and Administrators only, for the agent's
  enrolment bootstrap (#57). An upgrade or repair keeps their earlier values unless they are given
  again. The earlier values are read in the elevated part of the install only: the user-interface
  part of an interactive install runs unelevated and cannot read the key.
- **Notifier.** `palisade-tray.exe` is started in every user's session at sign-in, from the
  per-machine Run key, unless `NO_TRAY=1` or the machine is Server Core, which has no desktop
  shell. The installer also leaves the notifier executable off Server Core (see [Platforms](#platforms)). The conditional parts (this entry, `ADD_TO_PATH` and
  each stored setting) are re-evaluated on a repair or reinstall, so
  `msiexec /i <package> REINSTALL=ALL REINSTALLMODE=amus NO_TRAY=1` removes the entry, and
  `NO_TRAY=0` puts it back.
- **CLI.** `pal.exe` is installed next to the agent. `ADD_TO_PATH=1` adds the folder to the
  system `PATH`.
- **Logging.** Windows Installer records every install, upgrade and removal in the Windows
  Application log (source `MsiInstaller`), and the package enables automatic verbose logging via
  `MsiLogging=voicewarmup` (without the extra-debug `x` flag so hidden properties stay masked)
  when `/l*v` is omitted. Deployment scripts and enterprise rollouts should pass
  `/l*v "%WINDIR%\Temp\PalisadeAgentInstall.log"` for a predictable per-machine log path (see
  [deployment.md](deployment.md)).
- **Licence dialog.** An interactive first install shows the educational-project notice and the
  licence; a silent install (`/qn`) shows nothing. The dialogs are written out in
  `packaging/wix/UI.wxs` instead of using a WiX UI extension, whose print button needs a native
  custom action.

### Properties

All are optional. `SERVER_URL` must start with `https://`, `CA_PIN` with `sha256/`, `MODE` / `INITIALMODE` /
`TELEMETRYLEVEL` / `LOGLEVEL` must match their accepted values, and `INSTALLDIR` is refused unless
`ALLOWCUSTOMDIR=1` is also given; otherwise the install, or a repair or reinstall that passes them,
is refused before anything changes. Removal never checks them, so a damaged stored value cannot
block it.

| Property | Meaning |
|---|---|
| `SERVER_URL` | HTTPS base URL of the management server |
| `CA_PIN` | The server's root CA, as `sha256/` and the SHA-256 of its public key in 64 lowercase hex digits. Needed to enrol: without it the agent has no way to check the server, stays unenrolled and logs why. The console shows it with every enrolment code |
| `ENROLL_TOKEN` | Enrolment token. Hidden: never written to installer logs or the registry; stored DPAPI-protected for the agent ([Enrolment token](#enrolment-token)) |
| `GROUP_KEY` | Policy group to join at enrolment |
| `PROXY` | Proxy for agent traffic (`none`, `system`, `pac:<url>`, or `http://host:port`) |
| `PROXYUSER` | Proxy username. Hidden: never written to installer logs or the registry; stored DPAPI-protected with `PROXYPASS` in `proxy.auth.dpapi` |
| `PROXYPASS` | Proxy password. Hidden: never written to installer logs or the registry; stored DPAPI-protected in `proxy.auth.dpapi` |
| `MODE` | Initial mode: `audit` (default), `monitor`, `learning`, `enforce` or `disabled` |
| `INITIALMODE` | Initial enrolment mode behaviour: `audit` (default) or `inherit` |
| `NO_TRAY` | `1`: do not start the notifier at sign-in |
| `SKIP_ENROLL` | `1`: offline install, no server |
| `GOLDENIMAGE` | `1`: prepare a golden-image template without enrolling (`--seal-image` runs at install time; clones enrol with distinct identities on first boot) |
| `KEEPDATA` | `1`: preserve `%ProgramData%\Palisade` on uninstall for diagnostics; otherwise authorised removal purges `%ProgramData%\Palisade` contents |
| `ALLOWDOWNGRADE` | Operator downgrades require `1` and a signed downgrade `UNLOCK_TOKEN`. Installed automatic recovery requires the transaction-scoped approval and the verified cached package. |
| `CONFIGFILE` | Path to a signature-verified bootstrap `agent.toml` envelope (`Domain::BootstrapConfig`); secrets are stripped into DPAPI files and any bundled offline policy is activated before service startup |
| `POLICY_BUNDLE` | Path to a signed offline policy bundle activated into the local policy cache before service startup (for air-gapped immediate enforcement) |
| `TAGS` | Comma-separated `key=value` device tags |
| `RELAYS` | Ordered comma-separated list of `https://` relay URLs |
| `TELEMETRYLEVEL` | Telemetry upload level beyond policy requirements: `full`, `standard` (default) or `minimal` |
| `LOGLEVEL` | Initial log level: `error`, `warn`, `info`, `debug` or `trace` |
| `ALLOWCUSTOMDIR` | `1`: allow overriding the install directory with `INSTALLDIR` (hardened SYSTEM/Administrators ACL is enforced on the custom directory) |
| `INSTALLDIR` | Custom installation directory; refused unless `ALLOWCUSTOMDIR=1` |
| `PALISADE_ENABLE_PPL` | `0` (default) or `1`: ask for protected process light. Any other value is refused. Only an agent built with the `ppl` feature honours `1`, and published releases never are ([ADR 0021](adr/0021-protected-process-light.md)) |
| `UNLOCK_TOKEN` | Break-glass unlock token from the server, needed to upgrade, downgrade, repair or remove an enrolled agent ([Stop and uninstall protection](#stop-and-uninstall-protection)). Hidden like the enrolment token |
| `ALLOW_UNINSTALL` | Another name for `UNLOCK_TOKEN`. Hidden |
| `ADD_TO_PATH` | `1`: add the install folder (and `pal.exe`) to the system `PATH` |

```bat
msiexec /i Palisade-0.1.0-arm64.msi /qn /norestart /l*v "%WINDIR%\Temp\PalisadeAgentInstall.log" SERVER_URL=https://palisade.example CA_PIN=sha256/... ENROLL_TOKEN=...
msiexec /i Palisade-0.1.0-x64.msi /qn /norestart /l*v "%WINDIR%\Temp\PalisadeAgentInstall.log" SKIP_ENROLL=1 CONFIGFILE=C:\deploy\agent.signed.toml POLICY_BUNDLE=C:\deploy\baseline.bundle
msiexec /x Palisade-0.1.0-x64.msi /qn /norestart /l*v "%WINDIR%\Temp\PalisadeAgentInstall.log" UNLOCK_TOKEN=... KEEPDATA=1
```

`ENROLL_TOKEN`, `PROXYUSER`, `PROXYPASS`, `UNLOCK_TOKEN` and `ALLOW_UNINSTALL` are hidden
properties (`MsiHiddenProperties`), so the installer does not log their values. One exception is
outside the package's control: when the machine's installer logging policy is set to its most
verbose debug level (`x`), Windows Installer writes command-line properties to the log regardless.

For Group Policy transforms (MST), MDM line-of-business deployment, detection scripts, and
post-install verification scripts, see [deployment.md](deployment.md).

### Stop and uninstall protection

Once the device has enrolled, the agent stops offering `STOP` to the service control manager
(#220, #222). Neither an administrator (`sc stop`, the Services console) nor the installer can stop
it, so an upgrade, repair or removal fails and rolls back unless it carries a break-glass unlock
token: a signed, time-limited token for this device, issued by the server (`palisade_proto::pki::unlock`).

```bat
copy Palisade-0.1.1-x64.msi C:\ProgramData\Palisade\data\update\
msiexec /i C:\ProgramData\Palisade\data\update\Palisade-0.1.1-x64.msi /qn UNLOCK_TOKEN=ABCDE-FGHJK-...
msiexec /x C:\ProgramData\Palisade\data\update\Palisade-0.1.1-x64.msi /qn UNLOCK_TOKEN=ABCDE-FGHJK-...
```

A computer that enforces its policy refuses an installer that no rule allows, with error 1625. The agent's
`data\update` folder is always allowed: only administrators can write it. An installer there needs no rule
of its own. With `PALISADE_DATA_DIR` set, it is the `update` folder in that directory.

Before the services are stopped, a custom action runs the installed agent with its target hidden
from the log: `palisade-agent --unlock-uninstall=<token>` for removal, deferred, as SYSTEM, and
`--unlock-stop=<token>` for an upgrade or repair. The upgrade's action is immediate and runs before
`InstallInitialize`, as the administrator running the installer, so run an upgrade from an elevated
prompt: the old version is removed right after `InstallInitialize`, and Windows Installer fails an
upgrade whose install script has anything before that removal (error 2613). The agent:

1. verifies the token offline against the device's trust set: the signature by an `unlock-token`
   key, the device and tenant, the operation, and the validity window, whose end must also be after
   the protected time floor, so setting the clock back cannot revive an expired token;
2. records the token's nonce, and an open unlock session, in the protected break-glass state
   (`%ProgramData%\Palisade\data\tamper.state`, sealed with machine-scope data protection)
   **before** anything acts on it, so a token works once;
3. signals the running service, which takes the session up and offers `STOP` for at most the
   token's remaining lifetime, counted on the monotonic clock. The session ends early if the
   service stops, the machine resumes from sleep, or the agent restarts. It is never resumed.

A missing or refused token fails removal, and the device reports `uninstall.blocked` (with
`unlock.rejected` or `unlock.replay_rejected`) at the agent's next start or signal. On a device
that has not enrolled there is no trust set to verify a token against, so tamper protection is off,
and no token is needed. An administrator can run the same switches by hand to stop the service.

### Enrolment token

A verbose installer log records every registry value, file and command line the package writes,
hidden property or not, so the package never writes `ENROLL_TOKEN` itself. Instead, a deferred
custom action, as SYSTEM and with its target hidden from the log (`msidbCustomActionTypeHideTarget`),
runs the installed agent with `palisade-agent --stash-enroll-token=<token>`, after the data folder's
ACL is applied and before the service starts. The agent (`palisade_agent::bootstrap`):

1. accepts only a single token of ASCII letters, digits and `-._~+/=:`, at most 4 KiB;
2. checks that only SYSTEM, Administrators and `TrustedInstaller` can write
   `%ProgramData%\Palisade`, and refuses otherwise;
3. protects the token with machine-scope data protection, bound to the purpose
   `palisade-enroll-token-v1`, and writes it to `%ProgramData%\Palisade\enroll.token.dpapi`,
   which inherits the folder's SYSTEM- and Administrators-only ACL.

If any step fails, the custom action fails and the install rolls back (ADR 0018): the token is
never left anywhere it could be read or replaced. Enrolment (#223) reads it through
`bootstrap::load_token` and deletes it with `bootstrap::consume_token` once the server has
accepted it, so it does not outlive enrolment. `bootstrap::Bootstrap` is what enrolment starts
from: the stored settings and whether a token is waiting.

**Handoff file**, for deployment tools that record command lines: leave `ENROLL_TOKEN` off and,
as an administrator, write the token to `%ProgramData%\Palisade\enroll.token` after the install.
The file inherits the folder's ACL. At its next start the agent checks that only SYSTEM and
administrators can write the file and the folder, stores the token as above and deletes the file.
A file that fails the check, or is not a single token, is deleted and not used, and the reason is
logged; the token itself is never logged.

```powershell
msiexec /i Palisade-0.1.0-x64.msi /qn SERVER_URL=https://palisade.example CA_PIN=sha256/...
Set-Content -NoNewline -Encoding ascii "$env:ProgramData\Palisade\enroll.token" $token
Restart-Service PalisadeAgent
```

An upgrade or repair keeps a stored token not used yet. During an authorised removal, the installer
runs `palisade-agent --deregister-uninstall`. It checks the authorisation again (an unlock token, or the
server's release of the device), removes the OS-native policy the agent deployed, and then sends a
best-effort authenticated deregistration notice to the server when online. The removal stops if it is
not authorised, or if the policy cannot be removed, since nothing would be left to manage it; the
device then stays registered. Being offline never blocks it. The installer then purges `%ProgramData%\Palisade` contents unless `KEEPDATA=1` is
passed. CI checks that a random token is in none of the verbose logs, is
stored, opens with the machine's data protection to the same value, and has the folder's ACL.

## Platforms

How the agent and the package behave on each kind of Windows (#68). The agent reads its platform
profile at every start (`palisade_agent::profile`) and logs it; enforcement is never relaxed by it.

| Platform | Detected from (`HKLM`) | Behaviour |
|---|---|---|
| Client, x64 or ARM64 | `ProductType` `WinNT` | Device class `Workstation`. The ARM64 package is built and installed natively on ARM64. Its test job also launches an x64 process and reads its architecture and emulation state from the running process handle. |
| Server with a desktop | `ProductType` `ServerNT` | Device class `Server`. |
| Server Core | `ServerNT` or `LanmanNT`, and `InstallationType` `Server Core` | Device class `Server`. The package omits the notifier executable and sign-in entry, and the agent reports no interactive helpers (`Profile::interactive_helpers`), for the session helper (#56) and the notifier (#146). Nothing else differs: the service, ACLs and settings are the same. |
| Domain controller | `ProductType` `LanmanNT` | Device class `Server`, with `Profile::domain_controller` set for server defaults (#65) and learning (E05). |
| Session host server | `TSAppCompat` 1 (not on Server Core) | Device class `MultiSession`: one service per host. Process events report the terminal session ID and kind. Remote sessions include the available client hostname, address and software build. Process and library policy rules can match `session.client_hostname` and `session.client_ip`. Windows obtains these values from the connecting client. They do not authenticate it. |
| Multi-session client edition | `EditionID` `ServerRdsh` (it reports `ServerNT`) | Device class `MultiSession`. |

A fact that cannot be read is logged and never switches a feature off: an unknown product type is a
`Workstation` with a desktop.

### Server role detection

On Windows Server hosts, the agent detects installed server roles through `ServerRoleDetector`
(`palisade_agent::profile::roles`) using read-only registry and service queries and reports them in
enrolment `DeviceFacts.server_roles` and check-in `CheckIn.server_roles` so administrators can
target role-specific policies and performance exclusions:

| Role | Wire value | Detected from (`HKLM`) |
|---|---|---|
| IIS | `iis` | `W3SVC` service enabled or `InetStp` installed |
| SQL Server | `sql_server` | `MSSQLSERVER` service enabled or `SQL Server\Instance Names\SQL` key present |
| Hyper-V | `hyper_v` | `vmms` service enabled |
| File Server | `file_server` | `LanmanServer` service enabled on Server editions (or `SRMSVC` / `DFSR`) |
| Remote Desktop Services | `rds` | `TermServLicensing`, `Tssdis`, or `TSAppCompat = 1` |
| DNS Server | `dns` | `DNS` service enabled |
| DHCP Server | `dhcp` | `DHCPServer` service enabled |
| Domain Controller | `domain_controller` | `ProductType = LanmanNT` or `NTDS` service enabled |

### Domain controllers (SYSVOL, NETLOGON and default exclusions)

Domain Controllers require special care for both Active Directory performance and script security:

- **SYSVOL and NETLOGON logon scripts.** Never blanket-allow `SYSVOL` or `NETLOGON` by local or
  UNC path, and never add execution exclusions for them. Run the Domain Controller in learning mode
  (E05) to inventory legitimate logon scripts, then pin those scripts by content hash (`hash.sha256`)
  or internal code-signing certificate (`signer.publisher` / `signer.spki_sha256`).
- **Default performance exclusions.** `palisade_policy::model::preset::domain_controller_exclusions`
  provides a validated `PerfExclusions` preset for the Active Directory database directory
  (`NTDS`), `ntds.dit`, and the DFSR `SYSVOL\staging` directory. Place `NTDS` and `SYSVOL` staging
  on a dedicated data volume (for example `D:\AD\NTDS` and `D:\AD\SYSVOL\staging`) rather than
  under `%SystemRoot%`, because Palisade rejects performance exclusions that target `%SystemRoot%`.
  Performance exclusions suppress file-access hashing churn and static inventory walks only; they
  never bypass execution control.

```yaml
{{#include examples/policies/domain-controller-baseline.yaml}}
```

### Hyper-V Cluster Shared Volumes

Cluster Shared Volumes (`CSVFS` volumes and `\ClusterStorage\...` mount points) are classified as
`OtherFixed` even when mounted under `C:\ClusterStorage`. To avoid walking multi-terabyte virtual
machine disk images, inventory scans exclude Cluster Shared Volumes by default. Hosts that store
deployable software on a Cluster Shared Volume can opt in through either policy
(`settings.inventory.scan_cluster_shared_volumes: true`) or local configuration:

```toml
[inventory]
scan_cluster_shared_volumes = true
```

### Golden images, VDI and clones

A device identity must never be shared by two machines. Before an image is generalised and
captured:

```bat
sc.exe stop PalisadeAgent
"%ProgramFiles%\Palisade\palisade-agent.exe" --seal-image
```

Sealing removes the stored enrolment token and its handoff file, the sealed device credential
(`data/identity.bin` by default), its temporary copy, the machine binding, and queued events in
`spool/`. It also clears earlier versions' device files and queue. The policy and inventory caches,
install settings, and logs stay on the image. A custom `PALISADE_DATA_DIR` must match the service's
setting when running the command. If cleanup is interrupted, rerun the command before capture.
The agent suspends enrolment until cleanup finishes.

The seal records the current machine GUID in `image.sealed` at the install root or in the custom
data directory. On a generalised image, Windows generates a new GUID on first boot. The agent
checks the marker before opening the device key or contacting the enrolment server. When an
existing installation upgrades, its first successful start binds the existing credential to its
machine GUID. For an enrolled template, `image.template` retains its server-assigned device ID.
Clones report that ID on their authenticated check-ins. The server records `vdi_clone` and links
`template_id` only when both devices belong to the same tenant and group. Images sealed before
enrolment report an unregistered template. Older servers ignore the optional header.

If first-boot provisioning runs `--enrol` before service startup, the registered clone retains
`image.inventory-pending` after claiming its new identity. At service startup the clone reads
the inventory inherited on disk before local journal processing.
Its first authenticated inventory request supplies a SHA-256 digest of the baseline, including
file paths, hashes and location facts. If the linked template has that complete inventory, the
server copies it into the clone's new generation and the agent uploads only local differences.
If either side lacks an exact baseline, the agent sends a fresh full inventory.

On fresh enrolment, a clone of a registered template requests the current group policy
with the `Palisade-Enrol-Policy: 1` header. The pinned TLS reply carries the version and
SHA-256 of the canonical payload published for the tenant and group assigned by the
registration code. Older clients receive their original response shape.

The clone checks the image's signed `active` bundle against that reference, the issued
identity's tenant and group, and the policy-signing keys in its verified trust set. If the
image holds a superseded or encrypted bundle, the clone requests the full policy over mTLS
with its own device certificate. A publication change between enrolment and retrieval can
leave neither candidate matching. A missing reference, including a reply from an older
server, also leaves the new cache empty. In both cases the clone uses emergency policy
until authenticated check-in delivers a usable policy.

A matching bundle enters the normal activation path before enrolment finishes. Standalone
`--enrol`, service startup and offline policy inspection use the clone's encrypted cache
under `data/policy/devices/<issued-device-id>/`. Its record key, keyring and rollback
records belong to that clone. Windows mirrors its rollback record in the `PolicyRecord-<issued-device-id>`
registry value. Restart uses the existing records. Later check-ins can advance the floor.
An already enrolled device keeps the cache selected by its stored identity.

While online startup waits to attach the registered clone's cache, layered enforcement uses
emergency policy. With `native_only`, the installed native policy enforces during that interval.

Native qualification still requires five Windows guests generalised with Sysprep. Capture each
guest's first pre-check-in allow and block, first reported group policy version and digest, and
a restart that refuses an older signed version. Include a level-2 template and verify independent
machine-scope DPAPI keys, the per-device HKLM mirror and the effective native enforcement mode.

At every start the agent decides its identity state (`image::identity_state`):

| State | When | The device identity | Enrolment |
|---|---|---|---|
| `SealedTemplate` | Sealed, same machine GUID | Not used | Does not enrol, so the template never gets an identity its clones inherit |
| `FirstBootClone` | Sealed, different GUID | Not used | Enrols with a new identity, then `DeviceBinding::finish` clears the seal |
| `CopiedIdentity` | No seal, but the identity was made on another GUID (an unsealed image was cloned) | Not used | Enrols again |
| `Unknown` | The GUID cannot be read | Not used | Does not enrol |
| `Normal` | Otherwise | Used | As configured |

A non-persistent desktop that resets to the sealed image at every sign-out is detected via
multi-signal clone detection (`palisade_agent::image::vdi::assess_clone`), which evaluates four
independent signals and requires at least two before classifying a host as a clone (preventing
false clones on single-signal hardware or domain changes while catching VDI platforms that preserve
hostnames or machine SIDs):

1. SMBIOS system UUID changed (`SmbiosUuidChanged`).
2. Local machine domain SID changed (`MachineSidChanged`).
3. Active Directory computer object GUID changed (`AdComputerGuidChanged`).
4. Golden-image seal marker (`image.sealed`) is present (`SealFlagPresent`).

Policy controls non-persistent VDI behaviour under `settings.vdi`:

- `vdi.non_persistent`: marks the pool as non-persistent (also auto-detected from local OS VDI
  hints such as `MiniNT`, `VhdBoot`, or `RDVGuestAgent`).
- `vdi.identity_mode`: selects server-side device-record handling — `per_clone` (default; each
  clone enrols a fresh record and stale records expire after `vdi.stale_after_hours`),
  `reuse_by_hostname`, or `reuse_by_persistent_id` (read from `HKLM\SOFTWARE\Palisade\Agent\VdiPersistentId`
  or `PALISADE_VDI_PERSISTENT_ID`).
- `vdi.logoff_flush_timeout_secs`: bounds the flush-on-logoff deadline (`1..=10` seconds, default
  `10`). When Windows delivers a session logoff or terminate notification to a non-persistent VDI
  host, `EventPipeline` drains queued events, syncs the spool, and pumps uploads immediately up to
  this bound so audit records reach the server before VM teardown without stalling shutdown.

### Multi-session hosts and logon grace

On multi-session hosts (Remote Desktop Session Host and multi-session client editions), one agent
service monitors every user session. Process and decision events carry each session's ID, user SID,
`TerminalSessionKind`, and available `WTSClient*` client hostname, address, and build.

To accommodate complex logon-script storms during initial multi-session rollouts, policy provides
an optional `settings.logon_grace` block (disabled by default; policy validation emits a
`LogonGraceEnabled` security warning whenever it is enabled):

- `logon_grace.enabled`: defaults to `false`.
- `logon_grace.max_duration_secs`: bounded grace window (`1..=300` seconds, default `60`).
- `logon_grace.end_on_shell_start`: defaults to `true`, terminating the session's grace window as
  soon as `explorer.exe` launches in that session.

`logon_grace` applies strictly to the individual session that logged on, never affects concurrent
sessions on the same host, only relaxes standard `enforce` decisions to `audit`, and **never**
relaxes lockdown mode, mandatory rule sets, or `always_enforce` deny rules.

### What is verified where

| Check | Where |
|---|---|
| Package install, upgrade, repair, removal, service, ACLs, token hand-over | CI `package` job, Windows x64 (`windows-latest`, a Server edition with a desktop) and Windows 11 ARM64 (`windows-11-arm`), natively |
| Server Core 2022 | The x64 package job runs the agent test executables, package smoke test and installed-agent harness in a process-isolated Server Core image. The package check verifies the guest build and absence of the notifier file and sign-in entry. If the container layer cannot establish a trusted volume for its file ACLs, the smoke test requires the MSI to roll back the filesystem token handoff and the installed agent to report the permission error. The installed-service harness then enrols through the service’s protected registry environment and verifies check-in and identity after upgrade. |
| Server role detection, DC presets, Hyper-V CSV (`OtherFixed`), multi-signal VDI clone detection, bounded flush-on-logoff, `logon_grace` | Cross-platform unit and integration tests in `palisade-policy`, `palisade-proto`, and `palisade-agent` (`cargo test`). |
| Multi-session RDS throughput and attribution | `crates/palisade-agent/tests/multi_session_throughput.rs` replays 2,500 encoded process starts across 50 synthetic sessions at ≥500 starts/s. It checks emitted user and client fields against independently labelled processes, including classic ETW records with an unreadable token, and verifies policy outcomes and zero drops. Live WTS capture and the RDS CPU budget require a separate host run. |
| Registered image, portable agent replay | Five simulated machine GUIDs enrol with distinct keys and device IDs. Each reopens a copy of the sealed SQLite inventory. With a shared test policy-record key, each allows and blocks the expected hashes under the signed group policy before its first HTTPS check-in. The template offer and two changes total less than 1% of the 800-file reference inventory body. With independent machine protectors, the installed cache setup refuses the inherited record key before check-in. |
| Registered image, enrolled server transports | Five mTLS clients check in over gRPC, seed from the same registered template over HTTPS, and upload a modification and deletion per clone over gRPC. The listener measures the seed and delta bodies against a zstd-compressed reference built from 547 x64 corpus entries. Each stays below 1%. The server checks every final inventory against its own expected files. |
| Install, enrolment with a server, check-in, upgrade keeping the identity, service and program-folder protection, removal | CI `package` job, after the smoke test: `cargo xtask vm hosted` ([testing.md](testing.md#windows-integration-harness)) |
| Domain controller, RDS and generalised VDI guests | The VM scenarios in #26 require Windows hosts for a 50-session RDS CPU measurement, sysprep and differencing VHD boot, and cache-key portability under machine-scope data protection. |

## Tests in CI

The `package` job in `ci.yml` runs on `windows-latest` and `windows-11-arm`. It builds the
package twice, the second time with `--bump-patch`, and runs `packaging/wix/smoke-test.ps1` on
the runner, which:

- checks the package tables: shared upgrade code, distinct product codes, both hidden
  properties, no PDBs, exactly the shipped executables, the service settings script, and that the remaining
  custom actions set properties, stop with an error, run `sc.exe` on the two services, or hand
  the token to the agent (deferred, as SYSTEM, hidden target), that the unelevated
  user-interface sequence never reads the settings key or defaults `MODE`, and that the old
  version is removed inside the install transaction with nothing writing the install script
  before it (error 2613; `cargo xtask dist` checks the sources for this too);
- refuses an unknown `MODE` and a plain-HTTP `SERVER_URL`;
- installs silently with every property set, then checks the service (state, start type,
  no delayed start, account, command line, recovery after 1, 5 and 30 seconds and on non-crash
  failures, SID type), the watchdog service when the package ships it and its absence otherwise, every binary's version
  resource and machine type, that the agent runs natively, the `%ProgramData%\Palisade` and
  settings-key ACLs, the stored settings (and that the token is not among them), the stored
  token (protected, the right value, the right ACL), the notifier entry, and the verbose log for
  the token;
- upgrades and checks that agent state in `%ProgramData%\Palisade` and the settings survive and
  the service runs the new binaries;
- tries a downgrade and checks it is refused and changes nothing;
- deletes a binary, repairs, and checks it is back;
- uninstalls and checks the service, files, settings and autostart entry are gone;
- plants a data folder with a permissive, non-inheriting ACL, as a standard user could, then
  installs offline with `SKIP_ENROLL`, `NO_TRAY`, `ADD_TO_PATH` and `MODE=enforce` and checks the
  planted folder's ACL was replaced; upgrades it with an `UNLOCK_TOKEN` (not enrolled, so the
  agent allows it; the token must stay out of the log); repairs it with the basic user interface and
  checks the settings and `MODE` are kept; damages the stored `MODE` and checks it can still be
  removed. Windows Installer runs the user-interface sequence only with reduced or full UI, which
  need a person, so that sequence is checked through the package tables above;
- checks the Application log has the install and removal events.

`wix msi validate` runs the standard ICE suite on every package; any ICE error fails the build.
Three warnings are expected and left in place: ICE61, because same-version packages replace each
other on purpose (snapshot builds); WiX's note that the installer's service configuration table
is documented as unreliable, which the smoke test checks directly on every run; and WiX's note
that the property search is suppressed in the user-interface sequence, which is intended (see
Settings above).
`cargo xtask ci` on Windows builds both packages but does not run the smoke test, which installs
a service on the machine.

### Snapshot builds

Every push to `main` whose CI passed publishes its unsigned packages and their checksums to the
rolling `main-snapshot` pre-release. See [ci.md](ci.md#main-snapshot).

## Binary size

Each build writes `sizes-<arch>.json`. `dist --compare-sizes <file>` prints a warning annotation
for every executable or server binary more than 10% larger than in that file. The release
pipeline (#24) compares each release with the previous one.

## Server image

`packaging/server/Containerfile` copies the server binary onto a minimal base image that has
glibc, the C++ runtime and CA certificates and no shell or package manager, pinned by digest.
It runs as an unprivileged user and starts `palisade-server serve --config
/etc/palisade/server.toml`; the configuration and TLS files are mounted in (see
[the server README](../crates/palisade-server/README.md)). The `server-image` job builds it with
the runner's preinstalled podman and runs `palisade-server version` in it. Image signing is #18.

## WiX

WiX 5.0.2 is pinned in `xtask/src/dist/msi.rs`. `dist` downloads the package from the NuGet
registry into `target/wix/`, checks its SHA-256 before anything in it runs, and runs it with the
.NET runtime preinstalled on the hosted Windows images. No WiX installation and no
`dotnet tool install` is needed.

WiX 5 is the last major version under its plain open-source licence (MS-RL). Version 6 and
later require each user to accept an additional maintenance-fee licence agreement before use,
and CI must not accept a licence agreement on the maintainer's behalf. Moving to a later
version is the maintainer's decision.

## Kernel driver

The optional kernel driver (#8) is not implemented yet. When it is, its package will be built
on a developer machine with the Windows Driver Kit, with `cargo xtask dist driver`, and its
files signed with a test certificate. It is **local-only**: the Driver Kit is not part of every
hosted image and installing it exceeds job limits, and no other runner type is ever used
([ci.md](ci.md)). Until then, `cargo xtask dist driver` explains this and fails.

## Not covered here

- Signing binaries and packages, and publishing releases: [releasing.md](releasing.md).
- Testing on clean x64 and ARM64 virtual machines, including the notifier in a real user
  session: the VM harness (#26).
- Image signing, uninstall protection and further ACL hardening: #18.
- Enterprise deployment guide, Group Policy transforms (MST), MDM line-of-business packages,
  detection snippets, and verification scripts: [deployment.md](deployment.md).
- Server-generated group installer ZIP/EXE bootstrapper downloads: #10 / #57 follow-up.
