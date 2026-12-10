# palisade-harness

Assessor-style Essential Eight application control test harness ([#213](https://github.com/jusso-dev/palisade/issues/213)). It stages benign, hash-pinned test artefacts of every executable content type in every location a standard user can write to, tries to run each one, and records whether it ran. The library is shared by the agent and the standalone `pal-harness` binary, which runs without a server and writes a JSON report and an HTML summary.

The assessment process guide says the only truly effective way to check application control is to attempt to write to and execute from every location a user can reach. This crate does that, defensively and benignly ([responsible use](../../docs/responsible-use.md)).

## What it tests

| Suite | What | ISM |
|---|---|---|
| `ml1_locations` | All 16 types in `%USERPROFILE%` (and Desktop, Documents, Downloads, `AppData\Local`, `AppData\Roaming`, `AppData\LocalLow`), `%TEMP%`, `%TMP%`, `%WINDIR%\Temp`, browser and mail folders | 0843, 1870, 1657 |
| `ml2_locations` | All 16 types in the writable directories of the #212 scan, deduplicated by parent, capped (default 500) by risk; removable media, admin-named shares, and an executable in an alternate data stream started through `wmic` and `Start-Process` | 1871, 1657 |
| `block_list` | Harmless invocations (help, version, blank page) of recommended block list programs that are present | 1544 |
| `script_engines` | `cmd`, `powershell`, `pwsh`, `wscript`, `cscript`, `wmic`, `mshta` as a standard user; expected result configurable | 1491 (informational) |
| `language_mode` | PowerShell writes the token only in full language mode; `powershell -Version 2` | 1622, 1621 |
| `office_child_process` | A benign macro document and a PDF launch action try to start a token writer (only when an office suite or PDF reader is present) | 1667, 1670 |
| `driver` | A benign, harness-signed test driver that is not approved (admin, opt-in only, off by default) | 1658 |
| `bypass` | The executable renamed to a trusted name, in `%TEMP%` and in an allowed non-writable folder staged by an administrator | 0843 |

The types are `.exe`, `.com` (x64, ARM64 and 32-bit variants), `.dll` (`rundll32` and a host program's `LoadLibrary`), `.ocx` (`rundll32` and `regsvr32 /s /n /i`), `.cpl` (`control.exe` and `Control_RunDLL`), `.ps1`, `.bat`, `.cmd`, `.vbs`, `.js`, `.wsf`, `.msi` (per-user install, then uninstall), `.msp` and `.mst` (applied to a harness base package), `.chm` (`hh.exe`) and `.hta` (`mshta.exe`).

## Artefacts

Every artefact, when it runs, writes the attempt's run token from `PAL_HARNESS_TOKEN` to the harness-owned file named by `PAL_HARNESS_TOKEN_FILE` and exits. No network and no persistence. Tokens are an HMAC of the attempt identifier under a per-run random secret, so nothing else can fake one.

- The seven script artefacts (`.ps1`, `.bat`, `.cmd`, `.vbs`, `.js`, `.wsf`, `.hta`) are built into the crate (`artefact::BUILTIN_SCRIPTS`) and pinned by their SHA-256.
- Compiled artefacts (PE files, installers, `.chm`) come from an artefact folder with a `manifest.json` (`ArtefactManifest`) that pins each file's SHA-256, architecture and signing variant (unsigned, or signed with the dedicated untrusted harness test certificate). Building them in CI is separate work; until a folder is supplied those types are reported `skipped`, and the location controls stay `incomplete`.
- The harness refuses any file that is not pinned or whose hash does not match.
- If the policy allows a harness artefact hash or trusts the untrusted harness certificate, the run is `invalidated` and nothing is launched.

## Results

Each attempt records type, location, launch method, timing and an outcome: `executed` (token received), `blocked` (with the correlated decision event), `blocked_unlogged` (refused with no decision event: logging is missing, ISM-1660), `failed_other` (with the error code) or `skipped` (with the reason). The report has a location × type matrix (`executed`, `blocked`, `n/a`), a verdict per ISM control (`effective`, `ineffective`, `incomplete`, `not_assessed`, `informational`), a `harness_test` evaluator feed with evidence quality `excellent`, and the clean-up result (removed files, leftovers, errors). Reports are signed with HMAC-SHA256 over a domain prefix and the payload JSON. `report::diff` compares two runs and `report::fleet_view` ranks hosts by executed count.

## Safety

- Never runs on hosts tagged `harness_exclude`.
- Rate limited (`min_launch_interval_ms`, default 250 ms) with a total runtime cap (`max_runtime_secs`, default 15 minutes); attempts after the cap are `skipped`.
- Every staged file, token file and installed package is removed after its attempt, and the run checks nothing is left.
- The driver test runs only when `driver_opt_in` is set, because it needs test signing or a production-signed benign driver.

## Standalone use

```text
pal-harness --dry-run [--config harness.json] [--artefacts <dir>]
pal-harness --report out.json [--html out.html] [--config harness.json] [--artefacts <dir>]
            [--policy-allows allows.json] [--signing-key-file <key>]
```

Run it from a standard (non-elevated) user session. The standalone executor runs attempts as the current user (`run_as: current_user`) and has no event source, so blocks are recorded as `blocked` without an event and ISM-1660 is not assessed. Exit code 0 means nothing ran, 1 means at least one artefact ran, 2 is an error.

## Limits

- The dedicated low-privilege test account and filtered-token launches (`run_as: test_account`) need OS calls this crate does not make (it forbids `unsafe`). The agent supplies its own `Executor` for that, and its event pipeline supplies the `Correlator`.
- The tray helper path, server scheduling (default monthly), fleet storage and evidence pack integration live in the agent and server.

## Allowed dependencies

Workspace: `palisade-core` (for `Clock`, `UtcTime` and `MonotonicTime`). Third-party: `clap`, `ring`, `serde` and `serde_json`, all already vetted in `[workspace.dependencies]`.

## Platform support

The library builds and its tests run on every platform; launches go through the `Executor` trait, so the planning, running, correlation and reporting logic is tested with in-memory fakes. The `pal-harness` binary targets Windows; on other systems it builds and can produce a dry-run plan.

## Feature flags

None.

## Stability

Unstable. The report, plan and manifest formats carry schema versions and may change before the first release.
