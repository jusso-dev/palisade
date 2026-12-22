# Testing

How Palisade is tested, which tests run where, and the conventions new tests follow.
[CONTRIBUTING.md](../CONTRIBUTING.md#testing-expectations) says what a change must come with, and
[ci.md](ci.md) lists every CI job.

## Kinds of test

| Kind | Where | Runs |
|---|---|---|
| Unit tests | `#[cfg(test)] mod tests` next to the code, or a `tests.rs` sibling module | Every `cargo test` / `cargo nextest run`, on every CI test runner |
| Integration tests | `crates/<crate>/tests/*.rs`, using only the crate's public API | Same |
| Property tests | `proptest`, in either of the above | Same |
| Golden-file tests | Expected output committed next to the test, regenerated on request | Same |
| Doctests | Examples in `///` comments | `cargo test --doc`, because nextest does not run them |
| Fuzz targets | `crates/<crate>/fuzz/`, cargo-fuzz (libFuzzer) | 60 s per target on every PR; 30 min per target weekly |
| Benchmarks | `crates/<crate>/benches/*.rs`, criterion | Built and run once in test mode on every PR; measured locally |
| Coverage | Unit, integration, property and golden-file tests, instrumented (not doctests, fuzzing or benchmarks) | Every PR, on Linux and Windows x64 |

## Running tests

```sh
cargo nextest run --workspace --all-features --locked   # the `default` profile
cargo nextest run --workspace --all-features --locked --profile ci
cargo test --workspace --all-features --locked --doc
cargo test --workspace --all-features --locked           # also works, without the JUnit report
```

`.config/nextest.toml` has two profiles:

- `default`: for local runs. No retries, and a test is reported as slow after 60 s.
- `ci`: the same, plus `fail-fast = false`, so one run reports every failure, and a JUnit report
  at `target/nextest/ci/junit.xml`. `cargo xtask test-summary` turns that report into the job
  summary ([ci.md](ci.md#test-reports)).

Neither profile retries. A test that passes only on a retry is flaky, and a flaky test in a
security product hides real failures, so it is fixed rather than retried. Do not add `retries` to
a profile or a per-test override.

The `postgres` test group holds `palisade-server`'s database tests (`tests/postgres.rs`). Each
test creates its own database and roles, so they run in parallel, at most four at a time so the
server's connection limit never fails a test. Outside the `postgres` CI job they skip themselves,
because `PALISADE_TEST_DATABASE_ADMIN_URL` is not set. A new test binary that needs Postgres joins
the group by adding its `binary(...)` to the filter in `.config/nextest.toml`.

The slowest tests are the 10,000-case property tests in `palisade-policy`, which take tens of
seconds in a debug build. Set `PROPTEST_CASES` to run fewer cases locally.

## Conventions

### Names

A test name says what is expected, as a sentence in snake case: what holds, or what happens in
which case. For example `hostile_descriptors_are_errors`, `every_truncation_of_a_rich_image` and
`huge_counts_do_not_overflow`. A reader of a failure should know what broke from the name alone.
Do not prefix names with `test_`.

### Determinism

- **No sleeps.** A test that waits for something uses a channel, a barrier or a mock clock. A
  `Clock` trait for code that reads the time arrives with the platform abstraction (#29). Until
  then, pass times in as values.
- **No network.** Unit and integration tests do not open sockets to anything outside the test,
  resolve names or download anything. Tests that need a real service, such as Postgres for the
  server (#126, #127), are marked and run only where that service is provided.
- **No dependence on the machine.** Tests do not read the user's home directory, environment or
  locale, or the system clock's time zone. Temporary files go in a fresh directory under
  `std::env::temp_dir()` or the target directory, and are removed afterwards.
- Randomness comes only from proptest, which reports a seed for every failure.

### Signed offline discovery round trip

Start `palisade-server dev-server` in an empty temporary directory. With its admin
listener running, exercise the installed scanner (Windows x64 or ARM64, or a local build):

```sh
python .github/scripts/offline-scan-roundtrip.py --pal <path-to-pal> --admin-url https://localhost:<admin-port> --root-ca <server-directory>/root.crt
```

The scanner reads three local files with a fresh signing key. The script pins its public
key when importing the archive as a baseline, checks the hash-only recommendations and
manual-review guardrails, and evaluates the proposed rules against the inventoried files.
Both native package jobs run this check on their connected Windows hosts. The x64
job also runs the upgraded scanner in a fresh, process-isolated Server Core 2022
container on the same disposable engine. The engine starts it with networking
disabled. The guest checks for active non-loopback interfaces before scanning.
After exit the host checks the reported network mode and copies out the archive.
It compares the archive digest with the scanner console and passes the console's
public key fingerprint to the importing server. Verified archives are saved by
digest in `target/vm-results/hosted/offline-scans`. The JSON output records the
image digest and both SHA-256 fingerprints.

To run the container scenario on a disposable Windows engine with a compatible
image already present, add `--docker-context <context> --server-core-image-file
<file> --evidence-dir <directory>` to the command above. The image file contains
one Windows Server Core image reference ending in `@sha256:<digest>`.
The capture uses the Docker control connection for console output and file
transfer. A disconnected, fully booted Windows VM still needs a separate run.

On macOS with `sandbox-exec`, the script can also verify a scan with socket access
denied to the scanner process. Point `--pal` at an executable wrapper like this,
with the absolute path to your scanner. The Python importer stays outside the sandbox.

```sh
#!/bin/sh
exec /usr/bin/sandbox-exec -p '(version 1) (allow default) (deny network*)' /absolute/path/to/pal "$@"
```

### Platforms

- Code and tests that only work on Windows are gated with `#[cfg(windows)]`, so the workspace
  builds and tests on every platform. CI runs the tests on Linux, macOS, Windows x64 and
  Windows ARM64.
- Tests that need administrator rights or a test VM are `#[ignore]`d, with a reason, and run in
  the VM harness (#26).
- Ignored tests that write files on request, such as the fuzz seed writers below, say so in
  their `#[ignore = "..."]` reason.

### Fixtures

- Fixtures are synthetic and built at test time where possible. `palisade-fileid` builds its PE
  images byte by byte (`crates/palisade-fileid/tests/common`). The identity corpus
  (`crates/palisade-fileid/tests/fixtures/identity`) signs some of them at test time with keys
  from a deterministic RNG, so no signed executable is committed; its manifest pins their
  digests, which its `generate.sh` computes and checks with independent tools.
- Small committed fixtures (policy documents, PKCS#7 signatures) live in the crate's
  `tests/fixtures/`, each set with a note, or a script, that says how it was made.
- Never commit malware, antivirus test strings or third-party signed binaries
  ([responsible-use.md](responsible-use.md)). The one exception is the content tagger's
  built-in rule for the standard anti-malware test file (#44): its rule and test fixture
  hold the string as hex only, assembled in memory at test time and never written to disk,
  and `source_files_do_not_carry_the_test_string` (`crates/palisade-fileid/tests/tags.rs`)
  fails if the string appears verbatim in the crate's sources.
  `cargo xtask check-testdata` (the `fixtures` CI job) fails if any file in the repository starts
  like an executable (`MZ`) and its SHA-256 is not in `testdata/manifest.txt` with a reason.
  Generated fixtures are never committed, so that list is normally empty, and a dropped-in PE,
  anywhere, fails the check.

### The fixture corpus

`palisade-fileid` builds a whole corpus from Rust at test time, on any OS, in
`crates/palisade-fileid/tests/corpus/`:

| Kind | Fixtures |
|---|---|
| PE | PE32+ x64 and ARM64, PE32 x86, each as an `.exe` and a `.dll`, with a version resource (original file name, product, company, file version) |
| Test PKI | A root CA, an intermediate and RSA-3072 leaves; an ECDSA P-256 leaf; expired, revoked-in-CRL, wrong-EKU (TLS server only) and self-signed leaves; a CRL |
| Signed PE | Embedded Authenticode, dual signed (nested), tampered after signing, a truncated certificate table, a page-hash-bearing signature, and one per bad leaf above |
| Catalog | A signed catalog (`.cat`) and the unsigned PE it lists by SHA-256 Authenticode digest (catalog-signed) |
| Malformed | Zero length, `MZ` only, truncated headers, overlapping sections, `NumberOfSections` 0xffff, a recursive resource directory, `SizeOfImage` near 4 GiB |
| Script | `.ps1`, `.bat`, `.cmd`, `.vbs`, `.js`, `.wsf`, `.hta`, each only printing `PALISADE-FIXTURE` |

- **Signing is pure Rust** (`tests/corpus/sign.rs`): PKCS#7 SignedData over
  `SpcIndirectDataContent` (or a catalog's trust list), as code signers write it, so no OS
  signing tools are needed.
- **Deterministic.** The RSA test keys come from an RNG seeded by the key's name, and the
  signing time is fixed, so every run on every OS makes the same bytes. The one exception is the
  ECDSA fixture, whose signature is random by nature.
- **Checked by the crate itself.** `tests/fixture_corpus.rs` parses every fixture and asserts
  the property it was built to have: machine, format and version info; signatures that verify
  and chain to the test root (and the nested one); the tampered fixture a digest mismatch; the
  wrong-EKU leaf refused because code signing is not permitted, the self-signed one because it
  reaches no anchor; the CRL listing the revoked leaf; the page hash table matching; malformed
  inputs never panicking. This runs in the `test` job on every OS.
- **On disk:** `cargo xtask fixtures` writes the corpus and a `MANIFEST` to `target/fixtures/`.
- **Golden hashes:** `cargo xtask golden` rebuilds the corpus and compares every fixture's
  SHA-256 with `testdata/golden/fixtures.txt`; `cargo xtask golden --update` rewrites it. A
  changed hash is a changed fixture, reviewed in the PR. Provenance:
  `testdata/golden/README.md`.
- **Fuzz seeds:** `write_corpus_fuzz_seeds` adds the corpus to the seed corpora of the PE,
  PKCS#7 and X.509 fuzz targets.

Not in the corpus: MSI/MSP/MST fixtures, which arrive with installer identity (#53; its
compound-file builder is on `main` since #279), and CHM and CPL fixtures, which arrive with compiled HTML
and control panel item enforcement (#98, M2).
- **Builders.** Policy tests in other crates build their inputs with `palisade-policy`'s
  `test-util` feature (`palisade_policy::test_util`) rather than hand-written JSON:

  ```toml
  [dev-dependencies]
  palisade-policy = { workspace = true, features = ["test-util"] }
  ```

  ```rust,ignore
  let policy = PolicyBuilder::new()
      .rule_set(RuleSetBuilder::allowlist(1).rule(RuleBuilder::allow(1, hash('a'))))
      .validate();
  let decision = subject(&facts().sha256('a')).decide(&policy);
  ```

### Unwrap in tests

`clippy.toml` allows `unwrap` and `expect` inside `#[test]` functions. Helpers outside them need
`#![allow(clippy::unwrap_used)]` at the top of the test file, with a comment that says why.

## Windows integration harness

`cargo xtask vm` is the Windows integration test harness (#26). For N enrolled VMs managed from
a remote console, see the [fleet lab](fleet-lab.md) (#240). This first part runs on what
GitHub-hosted Windows runners offer. They are disposable VMs themselves, so the harness installs
Palisade straight onto the runner with no nested hypervisor. The CI `package` job runs it on
`windows-latest` (x64) and `windows-11-arm` (ARM64), after the package smoke test.

```sh
cargo xtask vm scenarios          # every scenario, and which need a real VM
cargo xtask vm hosted --current target/dist/current --next target/dist/next --disposable
```

`vm hosted` installs a service and changes HKLM, so it refuses to run unless it is given
`--disposable` or `CI=true` is set. Only run it on a throwaway machine. It builds and starts
`palisade-server dev-server` on free loopback ports, then runs these scenarios in order:

| Scenario | Checks |
|---|---|
| `install` | The package installs silently (`NO_TRAY=1 MODE=audit`), and the service is running |
| `enrol` | Pointed at the dev server, the service enrols: the server logs `enrol.succeeded`, and `%ProgramData%\Palisade\data\identity.bin` exists |
| `check-in` | The server logs an `agent.checkin` from the service |
| `policy-delivery` | The loopback dev server signs an audit policy. The installed service reports the activated revision at check-in. |
| `upgrade` | The `--bump-patch` package upgrades it; the service runs and `pal.exe`'s version resource (`VersionInfo.FileVersion`) is the new version. `--bump-patch` changes the resource, not the crate version `pal --version` prints |
| `check-in-after-upgrade` | The upgraded service checks in again without enrolling again, so its identity was kept. Only check-ins after the upgrade's installer returned count, when the old service had stopped |
| `offline-scan-roundtrip` | Both Windows package jobs pass `--offline-scan-script .github/scripts/offline-scan-roundtrip.py`. The upgraded `pal.exe` signs a scan and the harness verifies its import, held recommendations and simulation over loopback TLS. Other callers can omit the option to skip the check. |
| `uninstall-protection` | No allow entry gives standard users (`BU`, `IU`, `AU`, `WD`) the right to start, stop, pause, reconfigure, delete, re-ACL or take ownership of the service, in any form (`RP`, generic `GX` or `GA`, or a numeric mask), and they cannot write to the program folder or to any installed executable |
| `uninstall-needs-token` | On the enrolled device, `msiexec /x` without an unlock token fails, its log shows `UnlockForUninstall` refusing it (not some other failure, such as 1618), and the service and program files stay: stop and uninstall protection (#220, #222) holds |
| `corpus-check` | The OS-file corpus hook for #331 (below), against the upgraded package, so selecting it adds `upgrade`; skipped without `--corpus-command` |
| `installer-learning` | Opt-in x64 check of scoped installer writes (#70), described below |
| `uninstall` | The package is removed, along with the service and the program files. It is always attempted once `install` was attempted, but removal is not guaranteed: issuing the unlock token or `msiexec /x` can fail and leave the package installed. A hosted runner is discarded after the job; on your own machine, remove it by hand as an administrator (below) or discard the VM. If neither package is installed (an install that rolled back), it passes when no service or program file is left |

For `installer-learning`, select `--scenario installer-learning` on the disposable x64
Windows harness command above. On non-draft PRs labelled `etw-pilot`, the x64 package
job installs the candidate again with a fresh ETW session after the corpus run.
The loopback dev server signs a 20-minute learning window.
After the enrolled service reports the published hash, signature enforcement and Learning mode,
a sample MSI installs one harmless executable under Program Files. A current-user
PowerShell installer copies another under `%LOCALAPPDATA%\Programs`. Python copies
a third executable into the same per-user directory as an unrelated writer. All three
payloads stay unexecuted.

The script hashes the source and installed files and reads the server's authenticated
event journal for three minutes after the writes. The job log and
`<out>/installer-learning.json` contain the expected identities, observed learning
items and discrepancies. The report also counts authenticated process starts for each
writer image during its install and how many carried the active learning policy.
The PowerShell writer stays alive during observation so delayed token enrichment can
read its SID. Its start counts use the launched PID and report missing or mismatched SIDs.
Both payloads require matching paths, hashes, writers, device,
window revision and in-window timestamps. The per-user item also requires the installing
user's SID and hash-or-publisher treatment. Missing items, unverified identities and
unexpected captures fail the scenario.

Run 46645682585 passed the ten hosted scenarios then available on both architectures. Each
package job compared 552 paths in `corpus-check` and recorded twelve
local-only skips with reasons. The separate native agent unit jobs also
exercised writer termination around rename, corrupt-generation fallback and
simulated thirty-day offline recovery on both filesystems.
[Hosted x64](https://github.com/jusso-dev/palisade/actions/runs/46645682585/job/142698483912),
[hosted ARM64](https://github.com/jusso-dev/palisade/actions/runs/46645682585/job/142698483634),
[x64 unit tests](https://github.com/jusso-dev/palisade/actions/runs/46645682585/job/142698483143),
[ARM64 unit tests](https://github.com/jusso-dev/palisade/actions/runs/46645682585/job/142698483201).

A selection of local-only scenarios alone (`--scenario server-core`) only reports their skips: it
builds and starts nothing and needs no packages.

If package discovery or development server startup fails, the report records one
`harness-setup` failure and a skip for each planned scenario. The harness replaces
the previous JUnit and Markdown reports in the output directory.

A scenario whose prerequisite did not pass is skipped with that reason; it is never run on a
broken machine. The harness supplies the bootstrap server, CA pin and registration code in the
service's `Environment` registry value and restarts the service for enrolment. It passes the
values to PowerShell through the process environment. A major upgrade recreates the service key.
The upgraded service resumes from its machine-sealed device identity and signed trust set in
ProgramData. The harness waits for a new check-in and compares the enrolment count with the count
taken before launching MSI.

Once the device has enrolled, the agent refuses `STOP` and the installer refuses to remove it
without a break-glass unlock token (#220, #222). The dev server's trust set lists an
`unlock-token` key, and `palisade-server dev-unlock <dir> --device <id> --op stop,uninstall`
(development only) prints a single-use token signed with it, valid for an hour. The harness passes
a fresh `UNLOCK_TOKEN` to MSI for the upgrade and the final removal. The tokens are redacted
like the registration code. When an `msiexec` run fails, the job log shows its verbose log around the
failed action (redacted the same way). It restarts the service with `sc.exe stop` and `sc.exe start`, because
`Restart-Service` first lists dependent services, a right the hardened service DACL does not give
Administrators. It runs Windows PowerShell 5.1 without
`PSModulePath`, because a CI step started from PowerShell 7 leaves 7.x module folders there that
5.1 cannot load. The program folder check reads the SDDL of the folder and of each installed executable with
`icacls /save` rather than `Get-Acl`, and fails closed on rights it does not recognise. Removal is
confirmed with `sc.exe query`: only error 1060 (no such service) counts as removed, never a
query that failed. A dev server log that cannot be read fails the scenario rather than counting
as no events.

The results go to `--out` (default `target/vm-results/hosted`):

- `junit.xml`, with one test case per scenario, a skip reason for every skipped one, and a
  failure message for every failed one;
- `summary.md`, which is also added to the job summary;
- `logs/`: the installer logs, the agent's own logs, the dev server's log and events, the System
  and Application event logs (`.evtx`) with their Palisade entries as text
  (`System-palisade.txt`, `Application-palisade.txt`), the program folder's ACL, and the
  agent service's configuration and security descriptor. At the first failure,
  `service-queryex-at-failure.txt` records both the agent and watchdog states, and
  `agent-at-failure.txt` records subsystem shutdown outcomes and the agent log tail.
  If uninstall later fails, the harness captures both again with the suffix
  `-at-uninstall-failure.txt`. The registration code is redacted from collected text.

No artefact action is on the CI allowlist ([ci.md](ci.md#runner-and-action-policy)), so CI shows
the report in the job summary (`cargo xtask test-summary`) rather than uploading the logs. When a
scenario fails, the harness also prints the captured snapshots, the dev server's log, the
newest Palisade event-log entries (whole entries) and the final agent service state
into the job log, in collapsible groups, with the
registration code redacted. An `enrol` or check-in failure message carries the agent's last log
lines too. Run it on a disposable VM to keep the full files.

If `uninstall` fails on your own machine, remove the package by hand from an elevated prompt,
with a token for the enrolled device (the device ID is in the dev server's `enrol.succeeded` log
line): `palisade-server dev-unlock <out>/server --device <id> --op uninstall`, then
`msiexec /x <package>.msi UNLOCK_TOKEN=<token>`. Check that `sc.exe query PalisadeAgent` reports
error 1060 and that `%ProgramFiles%\Palisade` is gone. If the dev server's directory is gone too,
no token can be issued: discard the VM.

### Installed file inventory changes (#60)

On a clean, disposable Windows guest, run from an elevated prompt with Python 3 and
the packaged agent. Use a local NTFS user profile with an active USN journal. The
hosted harness installs the MSI, enrols the service with its loopback dev server and
uninstalls it after the trial. Select this scenario explicitly.

```powershell
cargo xtask vm hosted --current target/dist/current --next target/dist/next --scenario inventory-delta --out target/inventory-trial --disposable
```

Once the server commits the baseline, the trial creates a copy of `System32/where.exe`
in the user's profile, appends bytes, renames it and deletes it. Each mutation waits
for the previous upload. For each step, the observer has five seconds from the start
of the filesystem operation to read the expected committed SQLite row. It checks the
independently calculated flat SHA-256, stable volume and file ID, rename history and
deletion timestamp. It also checks the volume's journal cursor.

Creation must appear in the first committed delta after the snapshot. All four changes
must arrive for the enrolled device in sequence, before a second check-in after the
corresponding mutation. Rename requires a removal at the original path and a present
entry at the new path. Both removals must carry the last known hash. The dev server
records the fixture entries only. `target/inventory-trial/inventory-delta.json` records
local and server observation times separately and retains completed steps on failure.

The observer passed a macOS replay using scripted SQLite changes, a benign PE and
four uploads through an enrolled gRPC client. Windows service latency and live USN
delivery still require a native run.

### Controlled-device Audit/Enforce parity (#71)

The Windows pilot archives contain 986 x64 development records, 1,209 ARM64 development
records and 1,387 held-out Windows Server 2022 records. These cover installation inventory
and file identity. The hosted ETW fixture exercises 1,000 real process starts under one
Audit evaluator. Neither source supplies a paired Enforce run. The native match percentage
remains unmeasured. [Pinned pilot archives](https://github.com/jusso-dev/palisade-catalogue/tree/91f8a2e9346fc598441bcd33732a12057e877289/pilot/native),
[hosted ETW fixture](../crates/palisade-agent/src/telemetry/windows/tests.rs).

For CI, apply `audit-enforce-pilot` before marking the PR ready or pushing its
next revision. Adding the label alone does not start CI. The x64 APPX test job
builds one MSI on a guest with no previous agent installation. The pilot enrols
once and switches the signed policy on that installation. The job summary shows each fixture's prediction,
observed outcome, unknowns and both directions of mismatch. Detailed JSON
stays on the disposable runner. A missing report or failed trial fails the job.

On a clean disposable Windows guest with Python 3 and the hosted harness packages, run

```powershell
cargo xtask vm hosted --current target/dist/current --next target/dist/next --disposable --scenario audit-enforce-parity
```

The trial copies the installed `pal.exe` and `palisade-agent.exe` to a fresh directory.
Both print their versions. One exact path and SHA-256 rule denies the CLI copy. A
hash rule allows the agent copy, and a catch-all permits unrelated activity. The enrolled
service must report each signed bundle and its corresponding device mode together
at check-in before the launches. Only the mode and revision change between phases.
Each invocation uses the same paths, hashes, command, account and guest.

`<out>/audit-enforce-parity.json` records the policy documents and receipts, two
planned pairs, launch results, matching journal event IDs and reasons. A completed
version command proves execution. A qualifying block needs a Windows policy error at
process creation and a blocked Enforce event from the enrolled device matching the
launch window, path, hash, signed policy revision, bundle hash and rule ID. An ETW
would-block for a fixture that ran in Enforce counts as a missed block if Audit
predicted a deny. Missing or ambiguous evidence leaves the pair unknown.

For complete pairs, the numerator is the number of fixtures both predicted and
actually blocked. The denominator is the number in either blocked set. The allow
control cannot inflate the percentage. An empty union or any unknown pair leaves
the percentage unset. Passing requires at least 99% and both controls behaving as
expected. A complete passing run would establish 1/1 on this two-executable workload.

### Corpus hook (#331)

`--corpus-command <powershell>` runs that command after the upgrade, on the runner, as
`corpus-check`. It gets two environment variables: `PALISADE_PAL`, the installed `pal.exe`, and
`PALISADE_CORPUS_OUT`, a folder inside `--out` for its output. A non-zero exit fails the
scenario. CI's `package` job runs `./target/debug/xtask.exe gen-fileid-fixtures --require-osquery`
directly. Invoking Cargo inside the hook can trigger a rebuild while Windows has the harness
executable open.

### OS-file identity corpus (#331)

`cargo xtask gen-fileid-fixtures` checks `palisade-fileid`, through the installed `pal.exe`,
against the OS's own answers for 500+ OS files on the runner it runs on (Windows only):

- **The corpus** (`xtask/src/os_corpus/select.rs`): System32 executables, DLLs and other PE kinds,
  `SysWOW64` or `SysArm32`, kernel drivers, driver store files, language resource satellites
  (`.mui`), PowerShell scripts and modules, cached Windows Installer packages, packaged-app
  binaries and program files. Each category's quota is spread evenly over its folder, in name
  order; categories the image lacks are made up from System32 DLLs.
- **palisade-fileid**: one `pal fileid inspect --paths-from <list> --tiers t0,t1,t2,t3,t5` run,
  with the machine's trusted roots exported to a folder for `--anchor-dir` and `System32\CatRoot` as `--catroot`. If pal
  rejects some OS catalogs (it refuses a store it cannot fully verify), the run finds and reports
  them and leaves them out.
- **The OS** (`xtask/src/os_corpus/os-reference.ps1`): `Get-FileHash` for all five flat digests,
  `Get-AuthenticodeSignature` (status, catalog or embedded, signer thumbprint),
  `[System.Diagnostics.FileVersionInfo]` (fixed version quads and the version strings),
  `signtool verify /pa /a /all` when the SDK is installed, the Windows Installer `Property` table
  (product and upgrade codes, version, manufacturer, name), and the code integrity policy
  cmdlets (Authenticode SHA-256 and SHA-1, page hashes).
- **osquery** as a third, independent source: its `hash`, `file` and `authenticode` tables.
  Test-only: CI unpacks a pinned release archive, checked against its SHA-256
  (`.github/scripts/install-osquery.ps1`), and osquery is never shipped with, or called from, the
  agent (#370).

Every field of every file is counted as one of: agree; palisade-fileid stricter (it rejects or
distrusts what the OS accepts); palisade-fileid unknown (no value, or `unverified`); OS absent or
inconclusive (an unknown error, a revocation server it could not reach, osquery's SHA-1-only
catalog lookup); a version string the OS read from the `.mui` satellite; mismatch; and
**palisade-fileid more permissive** (it trusts what the OS rejects). The run fails on any
more-permissive answer, a missing or different hash, version field or installer property when the OS
supplies a value, fewer than 500 distinct file contents, or osquery returning nothing with
`--require-osquery`. Signer display names are informational.

Two OS answers are not the file's own, and are counted apart rather than as mismatches:

- **osquery's `file.file_version` on OS files.** osquery reads `VS_FIXEDFILEINFO` with
  `GetFileVersionInfoW`, and its manifest declares no `supportedOS` compatibility, so Windows shows
  it the version a manifest-less process sees: `6.2.<build>.<revision>` for an OS file that is
  `10.0.<build>.<revision>`. `FileVersionInfo` reads the real quad, and is gated as before. A
  `6.2` from osquery with the same build and revision as palisade-fileid's later version counts
  as `os_compat_version`; any other difference still fails.
- **Catalog signers.** The OS may select a catalog signer even when the file also has an embedded
  signature. The CLI compares whole-file script members against the exact bytes and script SIP
  members against the script package digest. Whenever the OS supplies a signer TBS hash, the
  corpus requires that same certificate and hash in the CLI result.

The version resource palisade-fileid reads is the one the loader picks on an English (United
States) system: language-neutral, then English (United States), then English, then the first
language. The user's UI languages come before English for the OS, so the machine's language does
not change palisade-fileid's choice.

The report goes to the job log and summary (no artefact upload is allowed), and `summary.json`
to `--out`. The committed `testdata/os-corpus/windows-<arch>.json` is a run's summary, counts per
field only, for regression tracking: each run prints how its counts moved, and `--update` rewrites
it after a successful run. The adjacent `windows-<arch>.jsonl` records the expected
values for each distinct flat SHA-256. The generator checks the pinned native values
for recurring content and fails if a recorded byte-derived value disappears. Native
fixed-version presence distinguishes absent resources from a literal zero version. A
satellite string difference needs an independent `FileVersionInfo` match on an
isolated copy of the same bytes. The generator writes the current records to `--out/expected.jsonl`. Missing per-path CLI, OS or required osquery answers fail the run.
The OS reference for each picked path is in
`--out/os-reference.jsonl`. Each hosted package job also records these rows with the
`os-reference: ` prefix for retrieval from the job log.

The editor in System32 is always in the corpus. A second invocation runs the literal
`pal fileid inspect <editor> --json`. Both invocations check its original name,
version, Authenticode hashes and OS-selected signer. The explicit anchor set is
required to report a trusted signer. An OS-selected catalog signer must come from a
matching catalog. The policy cmdlets emit one hash rule for identical copies. The
collector joins that rule back to each original by the full SHA-256 of the scanned bytes.
Page hashes are compared wherever the policy cmdlets emit them.
For the signer's TBS hash the reference script asks Crypt32 for
`CERT_SIGNATURE_HASH_PROP_ID`. The comparison uses the certificate with the same
thumbprint. The installer comparison includes the package code from summary property 9.

CI sets `PALISADE_CORPUS_APPX` to a signed Store framework archive from a pinned
release. The generator compares its family name with `PackageFamilyNameFromId` and
requires both the OS and fileid to verify the signature. To include a package on a
local Windows VM, set that variable to the absolute path of a signed framework APPX.
Fixture updates require a verified APPX row with its package family name. Diagnostic
runs can omit the package.

### Installed self-update health and rollback (#66)

For a grouped CI run, apply `installed-update-pilot` before marking the draft
PR ready for review or pushing the next revision to a ready PR. Adding the
label alone does not start CI. The selected run adds two fresh GitHub-hosted
x64 Windows guests to the `installed-package` matrix. Each has a 120-minute
limit. Both trials count toward `ci-ok`. Their job summaries record prerequisite
and trial outcomes, terminal update state and rollout ring. The full results
tree stays on the disposable guest.

Run each command from a committed Git checkout in an elevated PowerShell 7.4+
session on its own clean, disposable Windows guest. Install the pinned Rust
toolchain, MSVC, Windows SDK SignTool, the .NET runtime and Python 3
(`python.exe`). The packaging command fetches and checksum-verifies its pinned WiX.
Each command builds two packages, installs a service and temporarily trusts a
guest-only Authenticode certificate. Under `-Out` it keeps trial evidence and
JUnit scenario outcomes. On rollback failure it checks the Windows Installer
log before uninstall and records only recognized failed actions, recovery
refusal stages and numeric installer policy settings. The certificate,
private guest results and temporary build tree are removed on exit.

```powershell
./packaging/wix/test-installed-update.ps1 -Trial commit -Disposable -Out C:\trial-results\commit
./packaging/wix/test-installed-update.ps1 -Trial rollback -Disposable -Out C:\trial-results\rollback
```

The script builds N and N+1 with distinct Cargo versions and signs every inner
binary and both MSIs. The rollback fixture changes the ETW monitor's health report
in its isolated N+1 source to report `EtwSessionLost`. It keeps collecting events.
The hosted harness verifies the packages, stages both releases under an ephemeral
update-signing root, enrols N, and publishes a signed audit policy pinned to N+1.
A rollout on the loopback development server starts the trial with an empty
rollback cache. Before handing off N+1, the enrolled agent fetches N's signed
manifest and MSI over mTLS, checks N's version, architecture, length, both hashes
and Authenticode publisher pin, and caches the verified MSI. The detached helper
checks the installed version, cached bytes and pin before running update hooks
or stopping services. The trial compares its rollback plan with the original N MSI.

`installed-update.json` records the rollout ID, target digest, last observed
transaction phase and outcome. A pass requires a protected copy of the installed
helper, the signed 180-second timeout, a fresh N+1 check-in and evidence from
the candidate health snapshot. Success requires ETW, policy and spool self-tests
and automatic progression to broad. Rollback requires seeing the candidate ETW
fault, a health timeout, restored N and an automatically halted canary. Both
trials require the enrolled device to report the same signed policy after the
transition, unchanged active policy bytes, and running agent and watchdog services.

**Evidence at base `2a0381e3d`.** The x64 and ARM64 package runs linked above
demonstrate an external MSI upgrade and subsequent check-in. The portable updater
tests exercise the commit watchdog, rollback and journal recovery using simulated
services and MSI execution. The new one-guest trials still need Windows execution.

During candidate verification the service now checks its live ETW session,
active policy engine and event spool. The helper requires a fresh check-in and
passing evidence for the installed candidate within the signed window. Retry
and restart retain the journaled deadline. If MSI completes before the helper
records its completion time, recovery counts elapsed time from the durable
transaction start. A candidate recovered after that budget expires rolls back.
The ETW probe queries the current session and checks both processing threads.
New OS loss, queue drops, decode failures or sink drops fail the check immediately.
Recovery requires a full five-second interval with successful decoding and no
new losses. On a quiet guest the probe can start the installed agent with
`--version` to generate traffic. The pilot records cumulative delivery, decode
and loss counts, allocated and free buffers, and the last rejected event type
and version. Compare successive samples to identify ongoing loss.
Portable tests cover these checks. The installed Windows trial remains outstanding.

The installed trials open the ordinary signed STOP window before rollout.
The rollback trial requests another STOP window after the candidate checks
in. Each service restart closes its previous window.
The external scenario now requires the enrolled service to reconnect on its own. Native
verification of this path is pending.

**Signed recovery approvals (#66).** A management listener with both the unlock
issuer and verified update store attached exposes
`POST /api/v1/devices/{id}/recovery-approvals`. Supply a per-update UUIDv7
`transaction`, `arch` (`x86_64` or `aarch64`), `source_version` (failed N+1),
`destination_version` (previous N), `reason`, and optionally `ticket` and
`lifetime_secs`. For a staged rollout, supply its `rollout` ID instead of `transaction`.
The server checks the tenant, target version and architecture, and derives the
same device-specific transaction as the agent. The destination must be older. The issuer takes SHA-256 and
SHA-512 for each package from the store, which checks both hashes and length
against the signed release manifest at publication.

Issuance uses the authenticated tenant, device path, `agent.unlock.issue` and
the configured downgrade ticket, lifetime and second-admin policies. HTTP 201
returns the signed approval once in `token`. HTTP 202 returns a pending record
with the exact releases in `record.recovery`. A distinct administrator with
`agent.unlock.approve` can release it at
`POST /api/v1/unlock-tokens/{id}/approve`. The existing token audit and
revocation routes use the record ID. Receipts include the recovery scope and
omit the credential.

The v2 approval uses the unlock key under the `palisade-recovery-v2` signature
domain. The recovery verifier requires the trusted tenant, device, transaction,
architecture, both versions and all four digests from independent evidence.
The installed updater can call `tamper::windows::redeem_recovery_approval`
while holding the update journal lock. It loads the enrolled identity and trust
set, checks time against the protected floor, and checks delivered revocations
under the tamper lock. First redemption atomically seals the nonce, expiry and
signed payload hash in `recovery-redemptions.sealed`. An interrupted caller
must present the grant again. Only the same verified payload can return
`Retry`. Store rollback preserves live receipts and tamper state, including
revocations delivered since snapshot capture.

Version-1 unlocks keep their existing semantics. Their
verifier rejects a scoped approval and the recovery verifier rejects v1.
Both issuance endpoints reject unknown request fields to prevent an accidental
v1 request from silently discarding release constraints.

```sh
cargo test --locked -p palisade-server -p palisade-proto --lib recovery_
cargo test --locked -p palisade-agent --lib tamper::tests::recovery
```

After verifying the offered and running release manifests, an enrolled agent
posts the transaction, architecture and both release identities to
`/v1/update/recovery-grant` on its mTLS listener. The server checks the
certificate, reservation and active approval. Retrying returns the original
signed bytes with `Cache-Control: no-store`. Pending approval blocks handoff
until the next check-in. A revoked, expired, used or absent grant supplies no
credential. Grants in the existing in-memory unlock store last for the server
process lifetime. The ordinary check-in schema is unchanged.

The agent verifies the v2 signature and scope before atomically saving the
machine-protected credential in `update/recovery.grant`. Windows uses DPAPI
in the installer's private data directory. The helper plan and transaction
journal carry `recovery_scope` with the transaction, architecture, both
versions and both pairs of digests. An older journal omits the field.

**Installed rollback authorization (#66).** Both releases must include the
checked `AuthorizeRecoveryV2` MSI action. The launcher reports unsupported
recovery before starting a detached helper for an older package. A supported
helper verifies N's installed product and package registration before capture.
On rollback it checks the active journal, hashes both MSIs, verifies their
publishers, matches N+1's Windows Installer product and package codes, and
redeems the sealed approval. The prior MSI runs as a major downgrade with
`ALLOWDOWNGRADE=1` and a public transaction ID. Its checked action calls
the candidate's installed verifier with Windows Installer's original database
path. The verifier repeats the checks against the protected installed store
while the helper owns the transaction. The MSI requires the helper's durable
receipt. That receipt binds the signed payload to a fresh, locally generated
journal ID, so replaying a saved plan cannot reopen a consumed approval.
Expiry and delivered revocations apply to every retry. An interrupted downgrade keeps its journal, package and
snapshot. After Windows registers N, recovery can resume store restoration
without another downgrade. Ordinary operator downgrades still require their
signed v1 token. TUF's `allow_downgrade` remains a separate release policy.

The native rollback fixture requests a scoped approval through the development
server's authenticated management endpoint and checks the sealed grant, exact
release scope and durable receipt. Only that fixture opts into the short-lived
development issuer credential. Windows execution remains pending.

The portable signed-package fixture uses OpenSSL and osslsigncode to make
two disposable MSIs. It exercises both authorization calls with the real
package verifier and simulated Windows Installer registration.

```sh
cargo test --locked -p palisade-agent --lib signed_packages_recover -- --ignored
```

The portable store rollback fixture exercises the helper with a disposable sealed
`identity.bin`, a committed SQLite WAL, and encrypted file-backed spools in both
the install root and a custom data directory. It interrupts file publication and
resumes through the recovery journal. After reopening, it checks the original
device key, inventory entry and journal cursor, the spool chain head, and the
exact pending event sequences and payloads.

```sh
cargo test --locked -p palisade-agent --lib update::tests::store_rollback
```

Cold capture stops the watchdog and agent and takes the inventory and spool
ownership locks. Both `inventory/inventory.sqlite3` and the flat
`inventory.sqlite3` layout are supported. The helper checkpoints a private
copy of each database with its WAL or rollback journal and keeps the
`.latest` and `.previous` inventory backups. SQLite rebuilds shared memory.
The snapshot has an 8 GiB payload limit and a 16,384-file limit. Capture
failure aborts installation.

The pipeline's live segments, acknowledgement cursors and protected keyring
carry forward. Replaying pre-update segments could redeliver acknowledged
events or lose candidate events. The verified spool copies remain available
for investigation. Legacy `queue/` directories, image ownership markers and
the separate event-log journal remain under their existing owners. An older
snapshot manifest restores only the targets its helper captured.

During rollback the helper stops both services again after the MSI returns.
A failed restoration keeps the journal, snapshot and displaced files for
`palisade-updater --recover <data-dir>`. Native qualification still requires
a Windows guest reset during publication, SCM stop and boot ordering under
tamper protection, LocalSystem DPAPI or TPM-backed identity reuse, and an
authenticated check-in with the same enrolled device after recovery.

A one-device rollout uses zero soak and 100% eligibility in each ring. The
ten-VM canary with a real soak, ETW session startup failure, and guest resets
during MSI execution require separate native runs.

### Local hypervisor harness, scenario DSL, and E8 matrix

Scenarios that need things a hosted runner cannot do (reboots, Server Core, a domain controller,
a multi-session host, sysprep, or `--test-signing` kernel driver loads) are tagged `local-only` so
hosted runners skip them with their recorded JUnit reason while local developers run them on real
VMs through `crates/palisade-vmtest`:

| Scenario | Why not on a hosted runner |
|---|---|
| `reboot-persistence` | A reboot ends the job |
| `server-core` | A full machine boot needs a VM. The hosted x64 package job separately runs the agent tests, MSI smoke test and service integration harness in a pinned Server Core 2022 container. |
| `domain-controller` | Needs a domain controller VM |
| `rds-session-host` | Needs a multi-session host with several users |
| `sysprep-clone` | Needs sysprep and a second VM |
| `driver-test-signing` | Needs test signing on, Secure Boot off and a reboot (#8) |

The dev-only crate [`crates/palisade-vmtest`](../crates/palisade-vmtest/README.md) (never linked
into shipped binaries) implements the `VmBackend` trait (`QemuKvmBackend`, `HyperVBackend`,
`VirtualizationBackend`, and `MockVmBackend`), unattended base-image provisioning, the declarative
YAML scenario DSL validated against `schemas/vm/scenario.v1.json`, the test-only
`pal-guest-helper` execution verifier, and the Essential Eight 16 file-type by location matrix:

```sh
cargo xtask vm image build --os win11-24h2 --arch x64 --iso /path/to/win11.iso [--test-signing]
cargo xtask vm image list
cargo xtask vm image delete win11-24h2-x64
cargo xtask vm test --os win11-24h2 --arch x64 [--scenario <name|path>] [--jobs 2] [--keep]
cargo xtask vm matrix --profile e8-ml2 --os win11-24h2 --arch x64
```

Declarative scenarios live under `tests/vm/scenarios/` and validate against
`schemas/vm/scenario.v1.json` before execution. To prevent broken launchers from being mistaken for
policy blocks, a `blocked` outcome requires all three proofs: the execution marker file was never
created, the guest OS returned a policy-block or access-denied error code, and a matching Palisade
deny event was recorded. Unexpected allows in the E8 matrix fail the command with a non-zero exit
code and are highlighted in `matrix.html`, `summary.md`, and `junit.xml`. For Linux and Unix host
setup (QEMU/KVM, ARM64 TCG fallback, and `vfkit`), see
[docs/dev/unix.md](dev/unix.md#the-vm-test-harness).

## Property tests

Property tests use [`proptest`](https://docs.rs/proptest). Use them for invariants that must hold
for every input: parsers never panic and respect their limits, serialisation round-trips, and
matching agrees with a simpler reference.

- Failing cases are saved and replayed first on every run, so a fixed bug stays fixed: for unit
  tests in `proptest-regressions/` next to the crate's sources, and for integration tests in
  `tests/<name>.proptest-regressions`. Commit those files.
- Check that a property can fail: plant a bug (an off-by-one at a bound, say), run it, and
  revert. `tests/version_properties.rs` in `palisade-policy` says which bugs it was checked
  against.
- Prefer mutating valid inputs (flip, truncate, overwrite) over purely random bytes: they reach
  much deeper into a parser.
- The default case count is 256. Expensive properties set a smaller count with
  `ProptestConfig::with_cases`; important cheap ones set a larger one.

## Golden-file tests

A golden-file test compares generated output with a committed file. The convention is the one
`palisade-policy`'s JSON Schema test uses (`crates/palisade-policy/tests/schema.rs`):

- The test fails with a message that says how to regenerate the file.
- Setting `PALISADE_BLESS=1` makes the test rewrite the file instead of failing:
  `PALISADE_BLESS=1 cargo test -p palisade-policy --test schema`.
- A change to a golden file is reviewed in the PR like code. The diff shows what changed in the
  output.

## Snapshot tests

Structured output that people and other systems rely on is checked with
[`insta`](https://insta.rs) snapshots: the test serialises the value, and `insta` compares it with
a reviewed `.snap` file next to the test.

| Crate | Test | What is snapshotted |
|---|---|---|
| `palisade-policy` | `tests/decision_snapshots.rs` | Whole-pipeline decisions (outcome, deciding rule, overridden rules, annotations, directives, effects, reason code), for policies built with `test_util` |
| `palisade-proto` | `tests/event_snapshots.rs` | Event JSON: the canonical bytes, and a readable pretty-printed copy |

Conventions:

- **One directory per test file**, set with `Settings::set_snapshot_path` (for example
  `tests/snapshots/pipeline/`), and **named snapshots** (`assert_json_snapshot!("name", value)`), so
  file names say what they hold and do not depend on test function names.
- **Deterministic input.** Fixed IDs (the `test_util` builders make them), fixed times, fixed trace
  IDs. Never snapshot a random or time-dependent value; redact it or set it.
- **`.gitattributes` with `* -text`** in each snapshot directory, so Windows checkouts keep LF and
  the byte comparison holds on every runner.
- **Review like code.** A snapshot diff in a PR is a change to output. After a deliberate change:

  ```sh
  cargo insta test -p palisade-policy --all-features   # writes .snap.new files for changes
  cargo insta review                                   # accept or reject each one
  ```

  `INSTA_UPDATE=always cargo test ...` writes them directly; read the diff before committing.
- **CI** (the `snapshots` job) runs `cargo insta test --check --unreferenced reject`, offline
  after `cargo fetch --locked`: it fails if any snapshot differs, is missing, or is no longer
  referenced by a test. The normal `test` job
  also fails on a differing snapshot, because `insta` does not write files when `CI` is set.

The older golden-file convention above (`PALISADE_BLESS=1`) stays for committed artefacts that are
not snapshots of a test value: the JSON Schemas and the event registry. Snapshots of the compiled
OS-native policy XML and of CLI output arrive with that code (#84, #15), using the same
conventions. `xtask` snapshots its own `--help` output (`xtask/src/snapshots/`, #29); after a
change to the command list, run `cargo insta test -p xtask` and review.

## Fuzzing

Every parser of untrusted input has a coverage-guided fuzz target. The targets live in a
separate cargo-fuzz workspace per crate (`crates/<crate>/fuzz/`), so normal builds never compile
them, and only they need a nightly toolchain. There are five projects:

- `crates/palisade-fileid/fuzz`, with fifteen targets: `pe_parse`, `version_info_parse`,
  `authenticode_ranges`, `authenticode_pkcs7`, `fsctx_parse`, `x509_chain`, `timestamp_crl`,
  `fuzz_ctl`, `fuzz_classify`, `fuzz_msi_tables`, `legacy_parse`, `fuzz_tags`, `script_sig`,
  `fuzz_appx_manifest` and `identity_bytes`. The project builds `palisade-fileid` with its
  `content-rules` feature, for `fuzz_tags`.
- `crates/palisade-proto/fuzz`, with three targets: `trust_set_decode`, `policy_envelope_decode`
  (the signed policy bundle envelope, its verification and delta rebuilding, #325) and
  `sntp_reply` (the SNTP reply checker behind the server's clock health check, #224), and
  `unlock_token_decode` (break-glass unlock tokens in binary and text form, and their offline
  verification, #222), `evtx_file` (the exported event-log file reader that imports use,
  #73), `discovery_import` (the CSV, osquery and offline-scan importers, #73), and
  `osquery_remote` (the osquery companion's remote API enrolment, distributed write and logger
  bodies, #370).
- `crates/palisade-agent/fuzz`, with three targets: `kernel_records` (the kernel process
  provider's ETW record decoder and the process monitor that consumes it, #59),
  `eventlog_records` (the rendered event-log XML decoder and the ingest chain behind it, #58) and
  `spool_segment` (the event spool's segment reader and recovery, #63, #197).
- `crates/palisade-policy/fuzz`, with five targets: `fuzz_policy_json` (the strict JSON reader,
  the migrating and lenient readers, validation and the evaluator build), `fuzz_policy_yaml`
  (the YAML reader),
  `fuzz_wildcard_regex_compile` (compiling and matching wildcards, regular expressions and text
  values), `fuzz_bundle_decode` (the policy bundle's header-only and strict decoders, #43) and
  `fuzz_bundle_delta` (reading a bundle delta and applying it, #43, #325).
- `crates/palisade-osquery-ext/fuzz`, with one target: `osquery_reply_parse` (the osquery
  extension's agent reply parser and the table generators behind it, #371).

Target names are unique across projects, so `--target` names one without its project. Each fuzz
workspace has its own committed `Cargo.lock`. Dependabot keeps it up to date, cargo-deny checks it against the root `deny.toml` on every PR and daily, and
`cargo xtask audit` runs cargo-audit over it. cargo-vet covers only the root workspace, so a
fuzz-only dependency is reviewed in its PR instead
([dependencies.md](dependencies.md)). The fuzz crates are never shipped.

One command builds every target of every project, seeds its corpus from the synthetic test fixtures, and runs it:

```sh
rustup toolchain install nightly-2026-11-20 --profile minimal
cargo install --locked cargo-fuzz@0.13.2
cargo xtask fuzz                         # 60 s per target, every target, as a PR runs them
cargo xtask fuzz --shard 2/6             # only the targets of one of CI's 6 shards
cargo xtask fuzz --seconds 1800 --target pe_parse
```

The nightly is pinned by date in `xtask/src/fuzz.rs`, so a new nightly cannot break CI. The
lockfile is checked with `cargo fetch --locked` on that nightly, and the build and runs are then
offline, so they cannot download anything or re-resolve the lockfile. The
corpus and any findings go to `target/fuzz-smoke/<target>/`. Each target runs with a 10 s limit
per input and a 2 GiB memory limit, so hangs and runaway allocation count as findings too.

- **On every PR**, eight parallel jobs run each target exactly once for 60 s.
  Use `cargo xtask fuzz --shard I/8` to run one job's contiguous slice in
  project order. `cargo xtask ci` runs all targets locally.
- **Every week**, `fuzz.yml` runs each target for 30 minutes, as one job per target. If any
  fails, it opens an `area:security` issue, or comments on the open one.

A finding fails the job. The job summary lists each target's result and, for each failing input
up to 64 KiB, the input itself as base64 with the command that reproduces it. That stands in for
an artefact upload, which would need an action outside the allowlist ([ci.md](ci.md)). To fix a
finding:

1. Reproduce it locally with the command from the job summary.
2. Fix the parser.
3. Add the input as a regression test in the crate's normal tests, so it runs on every platform
   on every PR, not only under the fuzzer.

`xtask/src/fuzz.rs` lists every fuzz project and target. Its tests fail if a target is missing
from the list, from a project's `Cargo.toml` or from `fuzz.yml`'s matrix, if two projects use the
same target name, if a `crates/*/fuzz` project is not listed, or if a project has no committed
lockfile. To add a target:

1. Add the target to `fuzz_targets/` and as a `[[bin]]` in the project's `Cargo.toml`.
2. Add it to `PROJECTS` in `xtask/src/fuzz.rs`, with its dictionary and the ignored tests that
   write its seed inputs (they read the output directory from `PALISADE_FUZZ_SEED_DIR`).
3. Add it to the matrix in `.github/workflows/fuzz.yml`.

A test also fails if the PR `fuzz` job's shards would have more than 5 targets each. Then add
shards: extend the `shard` list in the job's matrix in `.github/workflows/ci.yml`, and change the
`/6` in its `SHARD` to the new count, so no shard nears its 30-minute limit.

For a new crate's fuzz project, also add it to `PROJECTS` with the package whose tests write its
seeds, commit its `Cargo.lock` (and keep `Cargo.lock` out of its `.gitignore`), add it to
`.github/dependabot.yml`, and add its cargo-deny step to the `deps` job in `ci.yml`, to
`audit.yml` and to `xtask/src/ci.rs`. The tests in `xtask/src/fuzz.rs` fail
until all of these are in place. A seed writer that writes nothing fails the run, because libtest
passes when `--exact` matches no test.

## Coverage

The `coverage` job in `ci.yml` runs the nextest suite under
[cargo-llvm-cov](https://github.com/taiki-e/cargo-llvm-cov), on ubuntu-latest and windows-latest.
`cargo xtask coverage-summary` then writes a table to the job summary page: line, function and
region coverage for each crate, and the total. The instrumentation needs `llvm-tools-preview`,
which `rust-toolchain.toml` installs.

Coverage is reported, not enforced, with one exception. The initial targets are 80% line
coverage for `palisade-policy` and `palisade-fileid` (#25). A crate below its target gets a
warning annotation on the run, and the job still passes.

The exception: **`palisade-policy` line coverage must not decrease.** On every pull request the
`coverage-gate` job measures the crate's own tests at the base commit and at the PR, in the same
job, and fails if the share of covered lines went down. New code needs tests in the same PR; new
code at the same ratio passes. `PROPTEST_RNG_SEED` is fixed for both runs, so property tests
generate the same cases and the number is reproducible. To check before pushing:

```sh
cargo xtask coverage-gate --base origin/main
```

The full line-by-line report is not uploaded as an artefact, because that needs an action
outside the CI allowlist ([ci.md](ci.md#runner-and-action-policy)); generate it locally with
`cargo llvm-cov report --html` (below). For the same reason the table goes to the job summary,
not a PR comment, which would also need a write token on pull requests.

To see the report locally:

```sh
cargo install --locked cargo-llvm-cov@0.9.2
cargo llvm-cov nextest --workspace --all-features --locked --profile ci \
  --json --summary-only --output-path target/llvm-cov-summary.json
cargo xtask coverage-summary local target/llvm-cov-summary.json
cargo llvm-cov report --html --open      # line-by-line, from the same run
```

## Benchmarks

Benchmarks use [criterion](https://docs.rs/criterion), in `crates/<crate>/benches/`:

| Crate | Bench | What it measures |
|---|---|---|
| `palisade-policy` | `criterion_eval` | One compiled criterion against an object's facts: hash, 25-value text, path wildcard, regex and version range |
| `palisade-policy` | `policy_eval` | Whole-policy evaluation on the #42 reference policy (10k rules, a 100k hash set), under `deny_wins`, `first_match` and `specificity`; a decision-cache hit; loading the reference and 1M-hash policies |
| `palisade-fileid` | `hash_and_parse` | Flat hashing of 1 MiB with each algorithm set, streamed hashing, PE parsing (full and metadata-only), the Authenticode hash, and each file identity tier on a small and a 1 MiB image |

Run them locally, on a quiet machine:

```sh
cargo bench -p palisade-policy --bench criterion_eval
cargo bench -p palisade-policy --bench policy_eval
cargo bench -p palisade-fileid --bench hash_and_parse
cargo bench -p palisade-policy --bench criterion_eval -- --save-baseline before   # then, after a change:
cargo bench -p palisade-policy --bench criterion_eval -- --baseline before
```

The `bench` job in CI builds every bench and runs each benchmark once in test mode
(`cargo test --bench <name>`). That catches benches that no longer build or that panic, but it
measures nothing. Shared hosted runners vary too much from run to run for their timings to be
compared. A test in `xtask/src/ci.rs` fails if a `benches/*.rs` file is missing from the job.

criterion 0.7 was chosen because later releases needed a newer Rust than the MSRV of the time
(1.85), and the `msrv` job builds every target, including benches. The MSRV is now 1.94
([workspace.md](workspace.md#toolchain-and-msrv)); moving to a newer criterion is a separate
change. Its plotting and parallel features are off.

### Regression gate

`.github/workflows/bench.yml` runs `cargo xtask bench-compare --base <commit>` weekly (`main`
against `main` a week earlier) and on demand for any branch. It measures every bench at the base
commit and at the head, in one job on one runner, twice each, alternating (base, head, base,
head), keeps each side's faster median, and compares them. A benchmark **regresses** when its
median is more than 10% slower **and** the 95% confidence intervals of the two medians do not
overlap. The table is in the job summary.

How it copes with noise on shared hosted runners, which vary by tens of percent between runs and
machines:

- **Same job, back to back.** A stored baseline from another run would not be comparable, so the
  base is measured again every time.
- **Iteration counts.** criterion runs many iterations per sample and 100 samples per benchmark,
  which gives the confidence intervals.
- **Alternating rounds, best of two.** Noise on a shared machine almost only ever slows a run
  down, and alternating means a slow patch hits both sides alike.
- **Two conditions.** Over the threshold *and* outside the noise.
- **Aligned functions.** Both sides are built with `-Cllvm-args=-align-all-functions=6`, so every
  function starts on a 64-byte boundary. Otherwise a change elsewhere in the binary, such as a
  dependency bump, moves unchanged hot code within a cache line. On x86_64 that alone made two
  unchanged benchmarks look 16 to 20% slower (#666). The flag replaces any `RUSTFLAGS` from the
  environment, so a local run builds exactly as CI does.

Small changes still show up as noise, so treat a regression as a prompt to measure locally, where
a quiet machine gives sharper numbers:

```sh
cargo xtask bench-compare --base origin/main    # the same comparison, locally
```

The gate was checked by slowing one benchmark (`hash_1mib/sha256`) by 20% on purpose. The
comparison measured it at +19.7%, reported it as regressed and failed, and reported the other
eleven benchmarks within ±5% as unchanged.

The policy performance budget (#42) is in `crates/palisade-policy/perf-budget.toml`, and
`crates/palisade-policy/tests/budget.rs` checks it. CI runs that test in its smoke mode: it checks
the memory budget, which is counted by a counting allocator and so is the same on every runner, and
reports the timings without comparing them. On reference hardware,
`PALISADE_BUDGET=enforce cargo test --release -p palisade-policy --test budget -- --nocapture`
fails on any breach.

Bundle-loading benchmarks arrive with the code they measure (#43). The gate covers the policy
benchmarks (`policy_eval`, over whole policies and the decision cache) as it does every
`crates/*/benches/*.rs`. The 100 MB and 1 GB file hashing runs stay local and on demand.

### Full identity of a 50 MB PE

Run the #3 workload locally with an optimized build. Set `PALISADE_BUDGET=enforce`
to fail the test if the full identity takes 150 ms or more at p50, or if the
cached record lookup takes 50 µs or more at p50.

```sh
cargo test --locked --release -p palisade-agent --features palisade-fileid/content-rules \
  --test eval latency::full_identity_50mb_budget -- --ignored --exact --nocapture
```

The workload creates a 50,000,000-byte unsigned PE32+ with a file-backed code
section. After a serial reference read, it measures 21 calls through the single-file
`pal fileid inspect` identification path. All six tiers and all five flat digests
are requested. The built-in content scanner uses its standard 32 MiB limit and tail
scan. Each call reopens and reads the file with a warm OS file cache. The test
checks the hashes, signing state and content tags against the serial result.
The second measurement
times 1,001 lookups of that complete record in the agent's in-memory identity
cache, including cloning the returned record. The separate native execution
workload includes the NTFS change-stamp lookup and policy evaluation.

Single-file inspection can distribute independent digests across cores for
files of at least 32 MiB on hosts with four or more available CPUs. Agent
background scans, directory walks and file lists use serial hashing.

On 2 December 2026, an 18-core Apple M5 Max running macOS 27.2.1 and Rust
1.100.0 recorded **118.48 ms** at p50 for full identification and **0.75 µs**
at p50 for the in-memory lookup. Both passed with the budgets enforced.
Windows-specific filesystem and OS trust fields require a Windows run.

### Initial inventory on the reference workstation (#60)

The acceptance targets are a full initial inventory of a Windows workstation with about
400,000 files on C:, under 60 minutes at low priority with interactive responsiveness
intact, and under 15 minutes at high priority. The archived foreground trial below
observed 603 listed records at both sample boundaries. The OS corpus compared 552 selected
paths per architecture (547 x64 and 549 ARM64 distinct SHA-256 values). Neither run
timed a complete workstation inventory. [OS corpus measurements](../testdata/os-corpus/README.md)

#### Native Windows trial

Use an existing disposable workstation image with a single fixed NTFS volume and an active
USN journal. Record Windows build, CPU and logical processor count, RAM, storage model,
free space, power source, device class, effective policy, agent version and binary SHA-256.
Use the same pre-install image for every fresh trial. Preserve the same OS and applications.
Keep reports outside the measured volume where possible. Run native 64-bit Python 3.11+ as administrator.

1. Enumerate the image in a separate preparation run. Record regular paths, distinct
   filesystem IDs, directories, logical bytes, extension histogram, skipped reparse points
   and access errors. Resolve or quantify inaccessible trees before claiming full coverage.
   On Windows, NTFS hard links can yield multiple paths per file ID. The MFT checkpoint's
   `files_seen` also includes directory records. Its value cannot supply the regular-file count.

   ```powershell
   python.exe -I scripts/inventory-scale.py census C:\ | Out-File -Encoding utf8 census.json
   fsutil fsinfo ntfsinfo C:
   fsutil usn queryjournal C:
   ```

2. Restore the image and record the OS file-cache condition (for example, first boot
   after restore, no content pre-read). A fresh agent database and a cold OS cache are
   independent conditions. Select stable, existing executable samples from the OS and
   installed applications. Set `$serial` to the full 16 hex digits of the **NTFS Volume
   Serial Number** without `0x`. Use the service's actual data directory for `$db`.

   ```powershell
   $db = Join-Path $env:ProgramData 'Palisade/data/inventory/inventory.sqlite3'
   $samples = @('--sample', "$env:SystemRoot\System32\where.exe", '--sample', "$env:SystemRoot\System32\cmd.exe")
   $common = @('-I', 'scripts/inventory-scale.py', 'service', '--db', $db, '--volume', $serial) + $samples
   python.exe @common --await-install --cache 'first boot after restore' | Tee-Object -Variable trial
   $trial | Out-File -Encoding utf8 initial.jsonl
   ```

   As soon as the collector emits `start`, install the offline MSI in a second elevated
   terminal. The clock includes installer and operator delay, so the measured duration
   is an upper bound. With an already provisioned, stopped service and a fresh data
   directory, omit `--await-install` to time the SCM start directly. The collector polls
   once per second. Completion requires an observed initial checkpoint on the selected
   volume, its replacement by a valid journal cursor, and independently matching SHA-256
   for each sample in a present, existing-at-install row. The elapsed value ends at cursor
   observation, before the row summary and sample verification. Retain the JSONL and the
   service log, including any scan errors. Report inventory file IDs, existing-at-install
   rows, rows with a flat hash, distinct hashes, content kinds and states (0 present, 1 deleted, 2 unreadable,
   3 deferred) alongside the independent census.

3. For the low-priority trial use the installed workstation defaults and record periods
   of desktop activity, idle time and governor pauses. Collect Performance Monitor
   `Process(palisade-agent)\% Processor Time`, `Working Set`, `IO Read Bytes/sec` and
   `ID Process` every five seconds from service start through completion. Normalize CPU
   by logical processors and report sampled mean/peak CPU, p99 working set, interval
   and PID. Process I/O includes other subsystems and cached reads. Report the effective
   background content-read allowance separately (workstation default 20,000,000 B/s,
   CPU average 1%, burst 25%). Use the interactive document-launch trial below on the
   same restored image for the paired p50/p95 check. Keep input pauses in scan wall time.

4. For the reboot trial, restore once more. Repeat step 2 with
   `--mark-after N`, saving its JSONL as `interrupted.jsonl`. Choose N near half the
   independent file-ID plus directory count and record the actual saved position. The
   collector records the committed position and exits when it sees the threshold. Reboot
   promptly while the scan is still active. Run the observer again while the automatically
   restarted service is scanning.

   ```powershell
   python.exe @common --resume-from interrupted.jsonl --cache 'after reboot' | Out-File -Encoding utf8 resumed.jsonl
   ```

   Recreate the shell variables from step 2 after reboot. The observer checks that
   the boot timestamp changed, the checkpoint still uses the same initial journal ID and high USN,
   the saved file reference and record count never regress, and a later checkpoint
   advances both before completion. Compare the final sample digests, counts, state and
   kind distributions with the uninterrupted run. Account for actual OS churn. Missing
   the checkpoint after reboot leaves recovery unverified. Keep both timed legs and
   reboot downtime separate from fresh-scan timing.

5. Repeat the fresh, uninterrupted service trial with a signed policy containing
   `policy.settings.inventory.scan_priority: high`. The accepted values are
   `low` (default), `normal` and `high`. They request minimum waits of 20, 2 and 0 ms
   before each initial listing page. Every level uses Windows background thread mode,
   the same foreground pauses and the configured CPU and I/O caps. A binding cap can
   make all three levels take the same time.

   Stage the policy through the normal provisioning path on the restored image before
   timing. Retain the service's `initial scan priority applied` records for the measured
   volume, including priority, policy version and page wait. A live policy update takes
   effect at the next page admission. If the run starts at low and later switches to
   high, report mixed-priority timing and repeat for a full high-priority result.
   Keep the image, file-cache condition, budgets and foreground workload matched.

The platform-independent regression test signs and activates four policies during one
running baseline. Its synthetic volume times nine page admissions per setting with a
monotonic clock. Directory-only pages isolate scheduling from hashing and disk latency.
Reproduce the measurement with:

```sh
cargo test --locked -p palisade-agent --lib signed_priority_changes_page_admission -- --nocapture
```

#### Portable measurement

Use existing disjoint roots. The portable CLI walks ordinary files, classifies content
and emits one row per selected path. Keep full runs out of CI. Put the JSON output
outside the roots. For example, in Bash set `roots[0]` to the absolute path of
`crates/palisade-fileid/tests/fixtures` and append the other absolute roots:

```sh
python3 -I scripts/inventory-scale.py census "${roots[@]}" > census.json
time pal scan "${roots[@]}" --kinds executable --tiers t3 --no-software --low-priority --out scan.json
python3 -I scripts/inventory-scale.py scan-report scan.json --sample "${roots[0]}/installer/product-sha256.msi"
```

The verifier rejects partial output, duplicate paths and missing requested samples. It reopens every returned file
and checks its flat SHA-256. It reports content kinds and distinct digests separately
and fingerprints the sorted path/digest/kind triples for repeated runs at the same paths.
The timer wraps the CLI process only. The CLI's low-priority
setting uses one worker and yields between files. Its parallel worker count measures
portable throughput only. Native MFT enumeration, the service governor, trust store,
interactive desktop and reboot recovery require separate evidence.

On 3 December 2026, the macOS 27.2.1 arm64 run used an 18-core M5 Max, 128 GiB RAM
and the release CLI built from `73b55b806` with Rust 1.100.0 (LTO off, 16 codegen units).
Its binary SHA-256 was `d0a93a2e3f6e4c6915be93e3fbf9c69a0c9758e65fbc7884fc53bff178300422`.
The six read-only roots were the committed fileid fixtures, Homebrew .NET 11.0.100,
the local crates.io source cache, Rust 1.99.0 HTML documentation, Xcode's Developer/Platforms
directory and the Command Line Tools MacOSX27.2.sdk. The source cache and installed
SDKs can change. Repeat comparisons require the same root contents.

The independent census matched when repeated after both scans. It found
**402,017 regular paths, 402,017 filesystem IDs**,
70,654 directories, 17,854 links skipped, 10,557,890,415 logical file bytes and zero
traversal errors. Source and documentation dominated the input (103,396 `.rs`, 78,155
`.h`, 62,360 `.html`). The executable-content scan returned **25,653 paths and
17,039 distinct SHA-256 values**. The classified mix was 20,575 scripts, 4,205 PE,
773 Mach-O, 53 ZIPs retained on parse errors, 25 COM, 10 MSIX, 5 ELF, 4 MSI, 2 MSIX
bundles and 1 CHM. An independent walk of the .NET tree found 4,188 regular DLLs with
both MZ and PE headers. Every one appeared as PE. The fileid fixture tree contributed
116 paths with 116 distinct digests.

Both runs completed. Rehashing every returned path after timing found the same
path/digest/kind fingerprint in both outputs,
`a1d885d996093c2d1c1610fb4f0eaf0519ea9f9191efb1ac706455de8e6e5d79`.

| Portable CLI run | OS cache condition | Wall time | User + system CPU | Peak RSS |
| --- | --- | ---: | ---: | ---: |
| One worker, `--low-priority` | Uncontrolled first pass. Directory metadata and small fixtures previously accessed. Independent metadata census overlapped. | 883.52 s | 84.34 s | 1,757 MiB |
| Eight workers, `--threads 8` | Same roots immediately after first pass, OS cache retained | 375.15 s | 81.31 s | 1,946 MiB |

Timing includes enumeration, classification, identification and writing the JSON.
Worker count, yielding and cache state all changed between runs. Peak RSS includes
the CLI's in-memory output document. The installed service uses SQLite.

The local engine checks ran separately. The eight-file SQLite reopen matched an
uninterrupted inventory and both server check-in bodies after an offline change and
deletion. The 4,000,000-byte pacing test interrupted the first 1 MB read allowance,
reopened SQLite and completed the replay in 1.074 s, with four 250 ms waits and a
largest read of 65,536 bytes. Both use real file bytes and a scripted volume. These
measurements leave the native workstation timing, resource samples and reboot open.

### Foreground process launches during an inventory scan

The automated `one_inventory_page_paces_hash_reads_between_files` test lists 16
files of 250,000 bytes on one inventory page. It counts bytes hashed between
actual pacing waits at a 4 MB/s budget and verifies the SHA-256 records in
SQLite. The companion `large_file_pause_replays_the_uncommitted_file_and_charges_each_read_once`
test uses one 4,000,000-byte file. The production background reader at 4 MB/s
reads at most 64 KiB at a time and waits 250 ms after each 1,000,000 bytes.
The test interrupts the first wait and checks that SQLite retains the page's
starting cursor. On replay it verifies the elapsed time, all four waits and
the saved identity against ordinary inspection. Both tests use a fixture
volume listing and real files, hashing, SQLite and pacing waits.

Run the #65 workload on an idle machine with the same build profile for each comparison.

```sh
cargo test --locked -p palisade-agent --lib foreground_launches_during_an_initial_scan -- --ignored --nocapture
```

The workload hashes 64 generated 1 MiB files through the inventory engine and records their
identities in SQLite. After the first hash, it supplies a recent-input sample to the governor.
It times 50 fresh foreground test processes during that pause and 50 each before and after the
scan. It reports median and p95 launch time, resumes the checkpoint, and verifies all 64 hashes.
The volume listing and input signal are fixtures.

The **Benchmarks** workflow accepts `windows_foreground_only=true` on a manual dispatch.
One x64 Windows runner builds two release agents in separate target directories. The reference is
pinned to `03aa186e62cf851cbcfbdc0c9f3899330a0dce32`, the revision from the archived native run
below. After both builds finish, the job runs that revision's collector and document script
first with the reference agent, then with the candidate. Each gets fresh inventory storage.
The Linux Criterion job uses the dispatch's `base` input independently.

The Windows job fails if mean normalized agent CPU, active launch p50 or p95, or p99 working
set increases by **more than 10%** over the freshly measured reference. Exactly 10% passes
this comparison. Each trial also enforces its own strict foreground limit against launches
with the agent stopped. The job checks workload hashes, host details, sample counts and a
common initial-scan volume. A checkpoint advancing in only one trial makes the comparison
inconclusive and fails the job. Logs and the job summary retain both raw reports and the
comparison when measurements complete.

For the foreground reference test, use an elevated terminal on a disposable Windows
workstation with a logged-on user and no agent running. Build the same release binary and run:

```powershell
cargo build --release --locked --bin palisade-agent
python.exe -I .github/scripts/windows-foreground-perf.py --agent target/release/palisade-agent.exe --mode interactive --samples 40 --out target/interactive-foreground.json --disposable
```

Each trial opens the same generated document in a fresh Windows PowerShell process. In
interactive mode the form refreshes its text and emits its ready timestamp. In headless
mode the process emits the timestamp after reading the document. The parent times
process creation to readiness using the Windows performance counter. One warm-up precedes
20 baseline launches, 40 with the agent, and 20 after the agent stops. All three
phases space launches at least one second apart. Interactive trials
require input in the measuring session within the previous 30 seconds. Let the initial
scan read candidate files, then use the desktop when the tool reports that the scan started.

The agent uses fresh storage and no enrolment. Read-only queries verify that the same volume
has an unfinished initial scan with observed files throughout the active trials. Both
nearest-rank p50 and p95 must increase by less than 10% over the pooled baseline. The JSON
includes each launch, the before/after percentiles, scan checkpoints, binary and workload
digests, and the workflow commit and run IDs where available. The short-interval CPU figure
divides the agent's user and kernel CPU time by elapsed time and logical processors. Its
p99 working set uses OS samples at launch boundaries.

On a Windows Server 2025 x64 runner (build 26100, four logical CPUs), 40 headless launches during
an unfinished initial scan passed the 10% gate against 40 baseline launches. The p50
increased from 165.872 to 170.335 ms (+2.69%) and p95 from 173.476 to 183.509 ms (+5.78%).
The scan checkpoint recorded 603 files at both boundaries. Across 41 samples in 39.28 s,
the agent averaged 1.55% normalized CPU and its p99 working set was 296.11 MiB.
Interactive launch latency, eight-hour workstation CPU and memory, and two-hour server
CPU and ETW loss still require reference-host runs.
[Native job and raw measurements](https://github.com/jusso-dev/palisade/actions/runs/46757137882/job/143035675883).

Those archived values establish provenance for the reference revision. Hosted runner hardware,
image contents and cache state can change between jobs. The paired gate covers the short
scripted document workload. The unchanged checkpoint in the archive shows no observed
inventory progress during that interval. Nightly execution and a measured build/file-churn
workload remain open alongside the reference-host trials.

On Windows the governor samples every five seconds. It pauses background scans when any active
interactive session recorded input in the past 30 seconds. The governor compares the
`LastInputTime` and `CurrentTime` fields of `WTSINFO` and publishes one activity flag.

## Held-out native inventory triage

The optional inbox test reads the [published evaluator inventory](https://github.com/jusso-dev/palisade-catalogue/tree/91f8a2e9346fc598441bcd33732a12057e877289/pilot/native/held-out-windows-2022).
It verifies the uncompressed digest before using the file identities. Use a local copy of the archive.

```sh
curl -fsSLo evaluator-inventory.json.gz https://raw.githubusercontent.com/jusso-dev/palisade-catalogue/91f8a2e9346fc598441bcd33732a12057e877289/pilot/native/held-out-windows-2022/evaluator-inventory.json.gz
gzip -dc evaluator-inventory.json.gz > evaluator-inventory.json
# Uncompressed SHA-256: 005492ecbb389f3532237f568496093d16824851d95c9878bb187c34736ea91d
PAL_INBOX_PILOT="$PWD/evaluator-inventory.json" cargo test -p palisade-server --lib held_out_native_inventory_bulk_triage -- --ignored --nocapture
```

The single image has 707 native registrations. Of these, 652 have file identities (653 distinct files).
Starting with an empty policy, grouping and triage produced 465 applications and 11 fallback subjects, including 66 multi-file subjects.
The test selected 50 applications in the low inbox priority band, covering 106 files. This band measures triage priority. The capture supplies no catalogue risk assessment for these grouped subjects.
Every recommendation hit the low-evidence and unavailable-simulation guardrails. After two test reviewers approved each held item, one test policy revision explicitly decided all 50 applications. The readiness report contained 50 of 476 subjects decided and 426 unmanaged. A separate test revision explicitly denied the remaining 426 subjects by hash. All 653 files and all 476 subjects then had explicit policy decisions. Readiness reported 100% application coverage and zero ready devices. The image supplied zero execution events. Every policy decision in this scenario is simulated.

### Production group triage coverage (#79, #71)

With `PALISADE_TEST_DATABASE_ADMIN_URL` set to disposable PostgreSQL 16 or newer, run
`cargo test --locked -p palisade-server --test tls_compliance group_triage_coverage`.
The fixture seeds a signed Audit policy and enrolls devices through the production TLS listeners.
The devices upload inventory and file identities over mTLS. A scoped operator calls
`POST /api/v1/groups/{group}/inbox/refresh` to persist triage and
`POST /api/v1/groups/{group}/readiness/reports` to save each observation.

| Fixture subject | Initial decision | Decision after inventory delta |
| --- | --- | --- |
| Alpha, two executables in one install root | Main allowed by hash, helper unresolved | Helper allowed by explicit path rule |
| Beta, one executable | Allowed by hash | Allowed |
| Gamma, one executable | Denied by hash | Denied |
| Delta, one standalone executable | Unresolved | Denied by explicit path rule |

Initially **2 of 4 subjects (50%)** and **3 of 5 files (60%)** have explicit decisions.
The target device then reports fixed-volume, non-writable locations for the helper and Delta.
Refresh resolves both open items and records their rule IDs. The next saved report has
**4 of 4 subjects (100%)**, **5 of 5 files**, two denied subjects and zero unresolved items.
The application denominator counts each grouped application and each fallback subject once.
The separate top-level report field `coverage` measures the share of replayed events allowed
by an explicit rule. With zero events it is 0.0 and readiness is `insufficient_data`.

The test checks sibling inventory isolation, a foreign tenant's identity for the same hash,
incomplete inventory, missing identity after full coverage, atomic audit failure and retry.
Earlier report IDs retain their original contents. This is a constructed integration fixture
with a seeded policy. Customer pilot coverage and operator policy-authoring outcomes remain unmeasured.

### Malicious reputation in bulk triage (#79)

The production group refresh fixture above stages a catalogue deny indicator for the benign
Delta hash in two tenants. Acceptance in the foreign tenant leaves both target rows unflagged.
After the target tenant accepts the release, refresh flags the existing Delta row. Coverage
stays at two of four subjects decided until explicit policy rules cover the remaining files.

Run the authenticated bulk fixture with
`cargo test --locked -p palisade-server --test enrol file_indicators_obey_tenant_acceptance`.
It submits two labelled hashes to the development server’s admin routes. After catalogue
acceptance, a mixed inbox approval links the ordinary item to review and returns 422 for the
indicator. Recommendation bulk approval returns 409 (G018) for its existing review. The denied
item keeps its revision, metadata and audit history. Its sibling records the verified operator.
Bulk results commit per item. A foreign-tenant token, read-only token and out-of-group inbox
selection are rejected. Refresh excludes the indicator from the default selection.

For existing authored proposals, submit `POST /api/v1/groups/{group}/recommendations/bulk/approve`
with an `items` array of 1–500 entries. Each entry contains the recommendation `id`, `rule` ID
and an `approval` object with the `revision` and `evaluation_hash` from that rule's group replay.
The approval can also include a `reason`. A group or tenant recommendation write grant is required.
The response lists `results` in request order. Each successful entry reports status 200, the
new revision, review status and audit receipt. A failed entry reports its status and error.
Each signoff commits independently. After a timeout, re-read each item to see which signoffs
committed. Replaying a successful entry at its old revision returns 409.

With disposable PostgreSQL, run
`cargo test --locked -p palisade-server --test tls_compliance authored_replay`.
Through the production TLS listener, the fixture submits a catalogue-flagged proposal and
an ordinary proposal together. G018 keeps the first held. The second advances with the
authenticated reviewer's audit. Retrying adds no audit. The fixture also exercises copied
and stale replay receipts, group and tenant isolation, incomplete evidence and dual approval.

The explicit per-item advisory confirmation criterion remains open. Current malicious
classifications in the inbox carry a mandatory catalogue block. Tenant-scoped advisory
verdicts are still needed to qualify a confirmable item. Bulk signoff ends at review approval.
The separate draft operation below takes the approved revisions.
[Advisory reputation dependency (#206)](https://github.com/jusso-dev/palisade/issues/206).

### One group draft from 50 approved applications (#79)

On the PostgreSQL-backed production admin listener, send
`POST /api/v1/groups/{group}/recommendations/drafts` with the signed publication's
`base_hash` and an `items` array. Copy `id`, `rule` and the **approved** `revision`
from each successful signoff. Select 1–500 distinct items. The caller needs
`policy:group_draft:{group}` or `policy:tenant_draft`. The optional `source` is the
original single-policy authoring document. Supply it when the signed bundle carries
a digest of stripped governance metadata. The source must reproduce the signed body.

The server rechecks each item's scoped signoff against current evidence under the approval
writer lock, adds its reviewed rules to one next-revision document and commits the
change, item revisions and apply audits together. The response includes the draft under
`change.document`. Retrying the same selection, source and base with the same token
returns the saved record in any selection order. A policy reader with
`policy:group_read:{group}` or `policy:tenant_read` can retrieve it at
`GET /api/v1/groups/{group}/recommendations/drafts/{id}`. An applied review item
means its rules entered this draft. Signing and deploying a rule change remain separate.

With `PALISADE_TEST_DATABASE_ADMIN_URL` pointing at disposable PostgreSQL, run

```sh
cargo test --locked -p palisade-server --test tls_compliance recommendation_draft_from_fifty_approved_applications -- --nocapture
```

The fixture starts with a signed base, stored application groups, an accepted synthetic
catalogue and 50 seeded proposal rows. Three enrolled test devices upload synthetic file
identities, inventory and 300 decisions over mTLS. Each file exceeds the tenant rarity
threshold. A production group inbox refresh finds 50 distinct applications whose publisher and product match an assessed entry with a
combined rating of at most 3. The test checks each stored inbox application ID and file
hash against the proposal manifest. All 50 rule edits, replays and approvals go through
the operator listener. A separate policy editor assembles the draft. Direct database
counts give 50 applied application clusters, one change and 50 apply audits. The saved
document contains the 50 exact reviewed matches. Concurrent retries return the same ID.
The test checks stale revisions, missing source metadata, changed guardrails, scope
refusals and rollback on audit failure. The signed base remains at revision 1.

This qualifies assembly from **existing proposals** with constructed risk assessments.
Production inbox refresh can project application groups for triage. The fixture supplies
durable application groups and initial proposal rows separately. The held-out Windows
capture above has zero execution events and no catalogue assessment for its selected
50 applications. Live pilot intake, independently assessed customer applications and
publication of a customer rule change remain unmeasured.

### Tenant file rarity in review and triage (#76)

An enrolled device contributes one vote per SHA-256 in its last completed inventory.
Path aliases and batch retries contribute no extra votes. A replacement snapshot takes
effect when its final batch commits. Across the tenant, zero through two votes are
rare and exactly one is a singleton. While a device lacks its first complete inventory,
a flag stays unknown unless the observed count already rules it out.

Learning closure and daily review persist G013 for rare files even when the group's
execution thresholds pass. Authored replay binds the flags and the group's pinned
reference capture to signoff. A complete, agent-collected reference can lower G013 to
a warning under the default settings. Mandatory blocks retain their severity. Group
inbox refresh adds 10 priority points if any undecided file is rare and another 5 if
any is a singleton. Group results expose flags for locally observed hashes and keep
device details scoped to the group.

The PostgreSQL-backed TLS tests exercise enrolled inventory uploads, Learning closure,
authored replay and group inbox refresh. The authored replay fixture seeds the pending
review and immutable reference capture in PostgreSQL, then assigns the capture and
changes the rule through the mounted operator routes.

### Recommendation review acceptance (#75)

The held-out inventory test above also runs opt-in auto-apply on the 50 reviewed
recommendations. All 50 hit G013 and G016. Zero items qualify, zero auto
approvals are recorded and no automatic draft is created. Dismissing a
recommendation hides its stable key on regeneration. Restoring it returns
the same review ID with its guardrail hold. Two test reviewers then approve
each item. Reverting their draft restores the starting coverage over all 653
files. The serialized document matches byte for byte after accounting for
the forward revision increment.

For the positive auto-apply path, the server tests use nine protocol fixture
events across two devices and three days. The recommender produces three
hash recommendations. The real guardrail and simulation APIs replay all
nine events for each proposal. A limit of two creates one draft with two
items and a pair of attributed approve/apply history entries for each.
The test exercises the kill switch, a stale daily-budget read and a full-run
revert. The three evaluator decisions match the starting policy. Serialized
policy revisions are 2, 3 and 4. Comparing revisions 2 and 4 gives a
one-field difference in `policy.revision`.

```sh
cargo test --locked -p palisade-server --lib recommend::
cargo test --locked -p palisade-server --test enrol inbox_approval_respects_a_file_dismissal
# With PALISADE_TEST_DATABASE_ADMIN_URL set to a disposable local Postgres 16+:
cargo test --locked -p palisade-server --test postgres recommendation_review_is_tenant_scoped_and_append_only
```

The HTTP test places a file dismissal past the first 1,000 review items.
Both bulk preview and commit refuse the overlapping live proposal until a
reviewer restores the dismissal. The Postgres test races two automatic changes
for the last daily slot and verifies the durable count.

#### Guardrail qualification

The server library suite exercises the following inputs. The floor is the
lowest severity a group can save. `floors_cannot_be_lowered_through_settings`
checks all three settings through the setter, JSON reader and stored config
validator. The authenticated group-profile PUT test pins the expected floor for
each ID, saves the floors together, checks every lower value returns HTTP 422
with that guardrail's error, and reads the saved profile back from the store.
The profile route runs on the development admin listener with an in-memory store
in this test.

| Code | Floor | Input that raises the finding | Input that clears it |
| --- | --- | --- | --- |
| G001 | Block | Known writable path, scanner-flagged directory or unproven sighting ACL | Separate Program Files directory with proven sightings |
| G002 | Hold | Drive root, shallow wildcard, untrusted share or unproven fixed volume | Deep directory wildcard or explicitly trusted share |
| G003 | Block | Shell or interpreter as parent or grandparent | Dedicated updater with an exact image name |
| G004 | Block | Filename, unsigned version text or package family alone | Publisher and product together |
| G005 | Hold | Bare publisher | Publisher with product, or a broad-trust exception |
| G005b | Block | Restricted bare publisher, including one also on the broad-trust list | Same broad-trust publisher before restriction |
| G006 | Hold | Masquerade score of 50 on an additional file matched by a publisher proposal, or a suspicious or malicious combined reputation on a covered file | Same proposal at 49, or exact hash excluding the flagged file; reputation clean, unknown or pua |
| G007 | Block | Proposed hash denied by the current policy | Current deny names a different hash |
| G008 | Warn | Other product or more additional matches than the limit | Same product with additional matches exactly at the limit |
| G009 | Block | MD5 or SHA-1 alone | SHA-256 |
| G010 | Hold | Covered file with effective signing-chain revocation or expired leaf lacking an in-period verified timestamp. A configured publisher name also triggers review. | Expired leaf with an in-period verified timestamp and no effective revocation |
| G011 | Block | Path rule applies to drivers, including an unrestricted object class | Same path limited to executables |
| G012 | Warn | Global destination with evidence on 2 of 100 devices | Same evidence on 2 of 10 |
| G013 | Warn | Too few observed devices or days, rare file, or incomplete tenant inventory | Captured evidence, or sufficient observations and common inventory |
| G014 | Warn | Sighting under a build output directory | Normal Suite install directory |
| G015 | Block | Replay newly allows an outside file or newly blocks an execution | Exact hash replay stays within the proposal |
| G016 | Hold | Missing, empty or partly unreplayable event window | Completed, nonempty clean replay |
| G017 | Hold | Priority-review catalogue category or high risk rating | Low-risk productivity assessment |
| G018 | Block | Known-malicious application or covered catalogue hash | Benign productivity assessment |
| G019 | Hold | File supported only by imported discovery records | File with agent evidence |
| G020 | Hold | Imported scan or partial agent baseline | Complete agent template capture |
| G900 (custom) | Warn | Matching product condition or catalogue category | Category predicate with no matching assessment |

Recommendation runs and inbox intake call `guard::check`. Authored rule review
calls `check_rule` for rule text and `check_evidence` during replay. Baseline
proposals call the shared checker and append G020 for unverified captures.
See the [rule and recommendation fixtures](../crates/palisade-server/src/recommend/guard/tests.rs),
[G017–G018 catalogue fixtures](../crates/palisade-server/src/catalogue/tests.rs),
[G020 baseline route fixtures](../crates/palisade-server/src/baseline/tests.rs)
and [HTTP floor matrix](../crates/palisade-server/src/recommend/routes/tests/guardrail_floors.rs).

The [G010 HTTPS test](../crates/palisade-server/tests/enrol/signer_evidence.rs)
uses signed PE fixtures, test code-signing and timestamp roots, and signed CRLs.
An enrolled device uploads `IdentityContent` to `/v1/repo/identities`. The server
checks the reported content hash against the upload key and stores the record
for the tenant. Investigation reads the computed `signing_state.signer_issue`
for each covered hash. The message identifies the affected file. Checks also
cover additional files matched by the selected proposal and SHA-2 catalog
members whose catalog signature received a validity assessment.

This evidence describes the agent's verification time. Fileid checks the leaf’s
own validity period, including the accuracy bounds of verified RFC 3161 and
legacy timestamps. A signer’s claimed signing time cannot excuse expiry.
An effective certificate revocation takes precedence. An unavailable revocation
check, a revoked file hash, or a missing legacy field supplies no certificate
revocation verdict. Catalog lookup’s separate fail-closed `signer_revoked` flag
alone cannot establish one either.

For enrolled inventory discovery and requested recomputation, provision public
DER certificates and issuer-signed DER CRLs in `policy.settings.file_signing`.
Use unwrapped, standard padded base64 for each entry. For example, given
public fixture files in the current directory, this prints the setting value:

```sh
python3 - <<'PYTHON'
import base64, json
from pathlib import Path

def der(name):
    return base64.b64encode(Path(name).read_bytes()).decode("ascii")

print(json.dumps({"code_roots": [der("root.der")], "tsa_roots": [der("tsa-root.der")],
                  "crls": [der("crl-leaf-before.der")]}))
PYTHON
```

Compile and sign the effective policy for the enrolled tenant and target at a
higher policy version. The development server's `POST /dev/v1/policy` accepts
the complete JSON policy document and performs this step for its development
group. Each purpose accepts up to eight roots of 16 KiB each, plus up to four
CRLs of 128 KiB each across the policy. File signatures supply any needed
intermediates. Invalid base64 or oversized material fails policy validation.
Malformed certificates or CRLs fail activation and preserve the current policy.
The format-2 keys are critical. Readers predating them refuse an opted-in
bundle and keep their current policy. Omitting the setting preserves the
legacy encoding.

The [enrolled uploader test](../crates/palisade-agent/src/comms/tests/inventory_signing.rs)
delivers policies over loopback mTLS and inspects the uploaded identity of a
synthetic timestamped PE. Fileid checks code and TSA chains separately, verifies
each CRL against its issuer and uses local inputs throughout. Each identity
uses one active signed revision and must match the requested SHA-256. A new
revision replaces all three lists. Removing the setting, loading a tolerated
unsigned policy or recovering to the previous policy supplies no file trust.
Pending inventory records are reassessed on retry after a trust change.
Already stored records require a fresh, server-requested assessment.

Catalog members still depend on [policy catalog delivery and a validity-checked
store](https://github.com/jusso-dev/palisade/issues/51). This setting carries
only certificates and CRLs. An unsigned file with no catalog lookup supplies
no signer finding. The live telemetry identifier also uses empty trust and
revocation sets.

The G003 route test uses inert process metadata for both ancestor depths.
It changes the destination or its blocked list after intake, then verifies
single and bulk approval refuse the item. A scheduled run persists the block.
A separate mixed-batch test verifies that an older publisher-labelled rule
with ancestor trust stays in manual review while an eligible sibling reaches
the draft. These tests use the in-memory tenant store.

For proposed ancestor trust, G003 accepts exact names, filename wildcards
that exclude listed images, and wildcard paths with a fixed executable name.
Other positive image predicates require a more specific proposal. Ancestor
hash criteria must use exact SHA-256 values.

G003 can identify a hash-pinned ancestor by name when the event records its
image path. A hash alone has no executable name. The approval endpoint checks
the current rule and stored findings. New process observations enter the
guardrail evaluation on the next recommendation run. Inbox intake uses the
destination group's profile. Recommendation runs, investigations and approvals
check the configured default group's guardrails when the destination is omitted.

The review library checks authored rule replacements for G003 and clears prior
approvals. Safe ancestor trust still requires a human approval. Moving an
approved item reopens review and clears its destination-specific replay. An
older ancestor proposal with an approved status and no human approval record
cannot enter a draft. Approval on the authenticated recommendation API requires
a reviewer identity on the verified token.

With PostgreSQL configured, the production admin listener exposes
`GET` and `POST /api/v1/groups/{group}/recommendations/{item}/rules/{rule}`.
GET returns the stored rule and item revision. POST accepts `base_revision`
and a replacement inline `match`. The token supplies the tenant and actor.
Use `recommend:group_read:{group}` or `recommend:group_write:{group}` for one
group, or `recommend:read` or `recommend:write` for the tenant. The writer
can read before editing. Global destinations require a tenant grant.

The server validates the proposed rules and runs rule-text guardrails using
the destination profile. It clears approvals and replay and stores the old and
proposed matches in the append-only audit under the same transaction. A stale
revision returns 409. Generated recommendation runs preserve the pending edit.
The PostgreSQL test `authored_match::propose_match_is_scoped_revision_checked_and_atomic`
covers destination settings, scope checks, concurrent submissions and rollback
when the audit insert fails.

Read the stored proposal's replay with
`GET /api/v1/groups/{group}/recommendations/{item}/rules/{rule}/replay?revision=N`.
The response identifies the author, revision, proposal hash, signed policy hash,
group membership, profile and observation window. Completed evaluations include
an evidence digest, contextual findings and replay counts. PostgreSQL supplies
these inputs from one repeatable-read snapshot. Each device must have completed
inventory. Each enabled rule must decide recorded in-scope executions under the
signed policy and meet the group's device and observation-day thresholds.
Positive trust alternatives need witnesses from the same matching branch.
An execution whose object type disagrees with its stored identity blocks review.
Missing inputs produce a G016 block. Global proposals still need fleet-wide
evidence. Replay reads leave the item's stored G016 and immutable audit intact.
A writer can submit the displayed revision and evaluation hash to the sibling
`/approve` endpoint. The server replays current inputs under a tenant transaction
lock shared by evidence writers, then saves the item and attributed audit receipt
atomically. Each previous signoff must match the current evidence and authored
body. A block or stale replay leaves the item and audit untouched.

With disposable PostgreSQL configured, run
`cargo test --locked -p palisade-server --test tls_compliance authored_replay`.
The production TLS test checks the default guardrail thresholds with two enrolled
devices, a sibling group, simulated and forwarded events, a changed ancestor
observation, a racing edit and a signed bundle for the wrong destination. It also
checks approval scopes, author separation, a concurrent membership change, stale
policy and profile receipts, duplicate retries, two independent reviewers on a
manual hold and rollback after a failed audit insert.

The production group Enforce endpoint requires a tenant or destination-group
publish grant and readiness evidence bound to the signed base. It preserves
reviewed rules and rejects changes to their matching criteria. The agent's
`pal policy import` activates a bundle under its signature, target and rollback
checks. Governance metadata travels as a digest. Neither path receives new
rule text for scoped approval. The raw JSON/CBOR publisher is confined to
the loopback development server. A production writer for general policy imports
and authored rules, including library fragment resolution, remains open.

The public inventory leaves positive pilot acceptance open. Measuring it needs
recorded execution events, group and device membership, observation dates,
file identities and the policy in force for the same pilot. At least one
recommendation must qualify with the normal guardrails. To observe a cap,
the pilot must also contain more eligible items than the configured budget.

#### Requirement audit

| Issue #75 requirement | Current implementation and remaining work |
| --- | --- |
| Guardrails at every rule origin | Recommendation runs, inbox proposals, baseline proposals and scoped authored edits use the server checker. Policy analysis and learning also have their own safety checks. General policy import and consistent qualification across all learning and CLI lint paths remain open. |
| G001–G004 | G001 checks known writable paths, supplied scanner directories and sighting ACLs. The MachineKeys directory depends on scanner input. G002 checks wildcard depth, roots, share trust and volume type. G004 checks weak name identities. G003 checks proposed parent and grandparent image names against the group’s configured launcher list and checks recorded ancestor paths at intake. Its severity floor is Block. The proposed trusted-launcher exception registry remains open. |
| G005–G010 | G005/G005b support tenant broad-trust and restricted publisher lists. The restricted list defaults to empty. G006 checks masquerade scores. Advisory reputation and the unsigned, single-device unknown-reputation warning remain open. G007 checks policy denies and replay overrides. G008 checks repository over-match. G009 rejects weak hashes. G010 checks verified signer evidence on covered files and reports configured publisher-list matches separately. Enrolled inventory uses the active signed policy’s file-signing roots and CRLs when configured. Catalog-only verification remains open. |
| G011–G014 and custom predicates | Driver path, excessive scope, low evidence and developer artifact checks have fixtures. G013 also accepts administrative assertions. G900 evaluates tenant condition trees and catalogue categories. |
| Queue and review | The development API lists by status and returns history. Inbox supports scoped views, bulk actions with combined replay, identity and allowlist selection. The recommendation queue still needs authenticated administration, group/trust/risk/application/category filters and console views. |
| Review actions and history | Approval, reasoned hold/reject/dismiss, three dismissal scopes, restore and two distinct approvers for a hold have core support. Editing clears approvals. Generated rules have names and review dates. Review-time name/date editing, configured second-approval guard IDs, and policy-editor integration of review history remain open. |
| Auto-apply | Group profiles default to disabled. The scheduled run checks destinations, identity, review holds, risk, replay and rate limits before creating a draft. Tests call `run_scheduled_if_due` directly. A production scheduler invoking this entry point and digest delivery remain open. |
| Transparency | The server documents IDs, severities and floors and exposes rationales in code. Review history stores the evaluated findings and replay summary. Console explanations and per-rule evaluation history across all origins remain open. |

The [owner decision](https://github.com/jusso-dev/palisade/issues/75#issuecomment-7261711741)
retains the strongest identities and the separate publish step. The development
recommendation run endpoint replays the tenant’s recorded events. The scheduled
group run invokes opt-in auto-apply.

## Recommendation replay and explanations (#74)

`cargo test -p palisade-server --lib recommend::routes::tests::every_recommendation` exercises the mounted run and investigation routes. A signed executable and an unsigned helper belong to one application. Their proposals newly allow one and two executions respectively. Each carries its own replay, review findings and deterministic explanation. On macOS the suite repeats the default server test inside a sandbox that kills the process on outbound connections. A loopback connection attempt must be killed for the control to pass.

The enrolment integration suite submits an inventory-only executable over mTLS and investigates it over HTTPS. The investigation records zero replayed events and a G016 hold. A run selecting that file stores the same replay and explanation for review. If the simulator itself fails, the proposal carries the failure in `simulation.error` and G016 records the reason for manual review.

## Windows execution and installer recommendation pilot

The [Nextron Windows 10 goodware capture](https://github.com/NextronSystems/evtx-baseline/releases/tag/v0.8.5) includes Sysmon process starts during software installation and ordinary desktop use. The pilot treats the upstream goodware designation as the workload label. It includes every Event ID 1 in the pinned log. Event ID 7 supplies an independent signature label only when the SHA-256 matches and its signature observations agree. Company names, paths and load-event signatures cannot grant Palisade repository trust. The held-out Windows Server inventory above shares zero process-image hashes with this log.

| Windows 10 process-start replay | Result |
| --- | ---: |
| Observed starts / distinct executable hashes / devices | 2,215 / 286 / 1 |
| Starts newly allowed over an empty enforce policy | 1,967 / 2,215 (88.8%) |
| Covered hashes | 84 / 286 |
| Starts with a valid-signature label / unsigned label / unknown | 1,965 / 87 / 163 |
| Covered starts and files with a valid-signature label | 1,756 / 1,965 starts and 80 / 253 files |
| Publisher+product share of covered signed files | 0 / 80 |
| Bare-publisher rules / extra observed files allowed | 0 / 0 |

Both the default hash-first preference and the opt-in update-tolerant preference select hashes on this evidence. The 248 missed starts span 202 hashes observed fewer than three times. The project requires a trusted file identity before proposing a publisher rule. Neither the 98% execution target nor the 70% signed-file target is met here. The simulator compares the combined proposed rules with an empty enforce policy. These numbers describe proposed coverage before review.

Reproduce using Python 3.11 or newer. The projection checks the SHA-256 of the raw log. The Rust test checks the projection digest before replay. No executable from the capture is needed.

```sh
curl -fL https://github.com/NextronSystems/evtx-baseline/releases/download/v0.8.5/win10-client.tgz -o win10-client.tgz
event_log=$(tar -tzf win10-client.tgz | grep '^Logs_Client/[^/]*-Windows-Sysmon%4Operational\.evtx$')
tar -xOzf win10-client.tgz "$event_log" > sysmon.evtx
uv run --no-project --python 3.12 --with evtx==0.15.0 python crates/palisade-server/tests/fixtures/recommend/project_sysmon.py sysmon.evtx > process.jsonl
PAL_SYSMON_PILOT="$PWD/process.jsonl" cargo test -p palisade-server --lib observed_windows_process_start_coverage -- --ignored
```

The separate Windows Server inventory contains 624 MSI files among 653 files and records zero executions. Single-file review requests qualified 598 of the 624 for signer plus exact ProductCode. Each proposed rule matched zero additional files across all 653. Thirteen installers had untrusted signatures, eleven lacked a verified database signature, and two lacked installer properties. The positive overmatch test uses the committed MSI fixtures. Two independently signed variants share the same signer and ProductCode, so selecting one also allows the other. The unsigned variant stays blocked. This identity requires manual review.

```sh
PAL_INBOX_PILOT="$PWD/evaluator-inventory.json" cargo test -p palisade-server --lib held_out_native_installer_product_qualification -- --ignored
cargo test -p palisade-server --lib signed_installer_product_uses_verified_bytes_and_requires_review
```

### Paired public execution measurement (#74)

The frozen cohort contains every Event ID 1 in all seven OS-specific Sysmon
logs from the Nextron v0.8.5 goodware release. Each capture is a separate
scope. All starts count, including rare and unpaired images. The independent
signed-file label requires unanimous same-hash signature observations from
Event ID 7 and the native inventory where available. Missing or conflicting
observations remain unknown. The three pinned native inventories come from
the project's development x64 and ARM64 captures and held-out Server 2022
capture. Repository trust requires a concordant same-SHA-256 fileid record.
The projection pins source digests and keeps signing labels out of rule input.

Run the mounted recommendation endpoint at the last observed time in each
capture, first with its default request and separately with update-tolerant
preference. Score all starts over an empty enforce policy. Count publisher
plus product using a separate replay of rules requiring both fields. Report
its share of distinct covered signed hashes per capture and the number of
all independently signed hashes. Replay extra inventory executables as
collateral controls, outside the recommendation input. This retrospective
measurement scores proposed rules before human review. The AD log contains
the same short host name before and after domain join and counts as one device.

| Seven independent capture scopes | Default | Update-tolerant |
| --- | ---: | ---: |
| Newly allowed benign starts | 13,879 / 15,092 (91.96%) | 13,879 / 15,092 (91.96%) |
| Signed files covered by any proposal | 493 / 1,318 | 493 / 1,318 |
| Publisher+product share of covered signed files | 0 / 493 | 1 / 493 (0.20%) |
| Bare-publisher rules | 0 / 454 | 0 / 454 |
| Extra observed hashes matched outside a proposal's subject | 0 | 0 |
| Unobserved inventory executables matched | 0 / 1,418 | 1 / 1,418 |
| Proposals held for review | 454 / 454 | 454 / 454 |

The 98% execution and 70% signed-file targets remain open. File counts in
the table count a hash once per capture, since each capture generated its
own rules. The 15,092 starts span 1,259 distinct hashes globally. Five starts
across three Server captures share one verified image, `TextInputHost.exe`
(SHA-256 `2492bf020877275d0ebd0c2f3b01c956e3dbcfc739e85410ac0304c1796053c8`).
The AD capture observed it three times and qualified for a publisher+product
proposal with update-tolerant preference. The other two captures observed
one start each. Unpaired images retain their hashes, with unknown signer
facts in the evaluator. The signed-file labels do not estimate how many
would qualify if the corresponding binaries had been inspected.

The three archives contain 1,250 distinct inventory hashes. The 993 with
concordant fileid records include 203 executable hashes. Each capture tests
those executables outside its observed set, giving 202 or 203 controls.
The one collateral match was another executable registered to
`MicrosoftWindows.Client.CBS`, SHA-256
`69a06b2c7b8de4e247546dfdfb45ed4f9b2051bc8ff842e88ccd972638c76c5a`.
The replay checks the [per-capture counts and matched hashes](../crates/palisade-server/tests/fixtures/recommend/paired-results.jsonl).
The original Windows 10 replay and its digest remain independently reproducible.

Reproduce from the [upstream goodware release](https://github.com/NextronSystems/evtx-baseline/releases/tag/v0.8.5)
and the [published native observations](https://github.com/jusso-dev/palisade-catalogue/tree/91f8a2e9346fc598441bcd33732a12057e877289/pilot/native).
Run from the repository root in Bash with Python 3.11 or later. Allow about
8 GiB for the uncompressed event logs. The input directory contains logs and
JSON only.

```sh
inputs=$(mktemp -d)
assets=https://api.github.com/repos/NextronSystems/evtx-baseline/releases/assets
native=https://raw.githubusercontent.com/jusso-dev/palisade-catalogue/91f8a2e9346fc598441bcd33732a12057e877289/pilot/native
while read -r name asset digest; do
  curl -fsSL -H 'Accept: application/octet-stream' "$assets/$asset" -o "$inputs/archive.tgz" || exit 1
  member=$(tar -tzf "$inputs/archive.tgz" | grep -i 'windows-sysmon%4operational\.evtx$')
  tar -xOzf "$inputs/archive.tgz" "$member" > "$inputs/$name.evtx" || exit 1
done < crates/palisade-server/tests/fixtures/recommend/paired-archives.tsv
curl -fsSL "$native/held-out-windows-2022/observations.jsonl.gz" -o "$inputs/native.jsonl.gz"
for arch in x64 arm64; do
  curl -fsSL "$native/development/$arch/observations.jsonl.gz" -o "$inputs/$arch.jsonl.gz"
done
uv run --no-project --python 3.12 --with evtx==0.15.0 python crates/palisade-server/tests/fixtures/recommend/project_paired.py "$inputs" > "$inputs/paired.json"
PAL_PAIRED_PILOT="$inputs/paired.json" cargo test --locked -p palisade-server --lib independently_labelled_windows_recommendation_coverage -- --ignored --nocapture
```

### Same-host Windows recommendation measurements (#74)

A retained ARM64 job recorded 1,000 `cmd.exe` starts and 1,000 Audit decisions
with zero ETW losses. The same job timed identity inspection of `cmd.exe`,
`whoami.exe` and `where.exe`. The log retains timing aggregates and 552 OS
reference rows. None of those rows names `cmd.exe`. The log lacks per-start
hashes and matching trusted fileid records for the storm. Its publisher+product
share and execution coverage remain unmeasured.
[Native package job](https://github.com/jusso-dev/palisade/actions/runs/46892152779/job/143500165696)

The published Server 2022 inventory supports a separate file investigation.
For each of its 55 distinct records classified as executables by fileid, the
test calls `recommend_for_item` and simulates that file’s chosen rules against
its independently collected Windows hash, signature and version facts. All
55 hashes stay in scope. Windows marked 51 signatures valid. The archive
supplies inventory observations only, so the test creates zero process events.
[Source archive](https://github.com/jusso-dev/palisade-catalogue/tree/91f8a2e9346fc598441bcd33732a12057e877289/pilot/native/held-out-windows-2022)

| File investigations on Server 2022 | Default | Update-tolerant |
| --- | ---: | ---: |
| Files matched by their own proposed rules | 55 / 55 | 52 / 55 |
| OS-valid signed files matched | 51 / 51 | 48 / 51 |
| Publisher+product matches among those signed files | 0 / 51 | 38 / 48 |

The three update-tolerant misses each fail one criterion. All three chosen
rules match their stored fileid facts. Reinspection with `pal fileid inspect`
on byte-identical vendor executables reproduced their file-version quads,
trusted embedded publishers and leaf TBS hashes. The archived collector recorded
`FileVersionInfo.FileVersion` (display text) and the single signer selected by
`Get-AuthenticodeSignature`. [Pinned collector](https://github.com/jusso-dev/palisade/blob/bff4340dd18228556f3eca5b5694ad00e107a8ea/.github/scripts/collect-windows-pilot.ps1#L149-L187)

- **Firefox** (`4ddac0767cb3cf7196d5c3c5fad7fb0a83413453d59ff49a71168311455e1df2`).
  The PE fixed file version is `160.0.1.575`. Its own display string is
  `160.0.1`, exactly as Windows reported. Policy fills the omitted fourth
  component with zero, so the archived value falls below the observed floor.
  Both sources identify Mozilla Corporation and product Firefox. The file
  is `core/firefox.exe` inside the [Mozilla x64 en-US installer](https://archive.mozilla.org/pub/firefox/releases/160.0.1/win64/en-US/Firefox%20Setup%20160.0.1.exe).
- **SystemSettings.exe** (`bbd69b6a26fe46cbc91d3fda18da7fcc09e7cd71b0a066648d1e27e70108031b`).
  The executable's fixed version and its own display string both give
  `10.0.20348.5622`. The accompanying en-US `SystemSettings.exe.mui`
  (SHA-256 `3873c479fb94ce0a7ed37f13120e6c42b1e088c3186d71c982d659447cd70165`)
  contains the archived display string `10.0.20348.3692 (WinBuild.160101.0800)`.
  Windows can combine fixed information from the executable with localized
  strings from its MUI file. Stripping the suffix still leaves revision 3692
  below the floor of 5622. The archive omits the runner's MUI hash.
- **ECApp executable** (`9e74aca0b905fcc765f9539eb7913556ae4d99bf4d08252c716fa25f18aa107a`).
  Fileid selected the valid embedded signer
  (leaf TBS SHA-256 `35dd0185d267595760e222c9a32f5be4f650692377c5b5e6cfba8b2b5d4e8bd9`).
  Windows reported a valid catalog signer (leaf certificate
  thumbprint `667bba1e1f478221aa65de4f75187a751b03a453`). Product and version
  match. On the same executable, `osslsigncode verify` validated the embedded
  signature and, separately, catalog membership and signature with the archived
  leaf thumbprint required. The build 5870 server features
  catalog has SHA-256 `d7c56d703ede3b83189643573ead57e26d84ce1c05fac9366179eb5ee037f0d0`.
  With that catalog supplied, fileid reported `embedded: valid`,
  `catalog: listed_trusted` and selected the embedded signer. PowerShell
  selects the catalog signature when both are present. The archive omits
  the path of the catalog Windows used.

The two OS samples come from the compressed layers of the Windows Server image
for the runner’s build, 10.0.20348.5870 x64.
The base layer contains ECApp under `Files/Windows/SystemApps` and the MUI
under `Files/Windows/ImmersiveControlPanel/en-US`. The update layer contains
SystemSettings under `Files/Windows/ImmersiveControlPanel` and the catalog
under `Files/Windows/servicing/Packages`. Each executable's flat SHA-256
matches its inventory row. The source fixture records the exact signer and package
names, the pinned image manifest, and the Windows documentation for both lookups.
[Source fixture](../crates/palisade-server/tests/fixtures/recommend/windows-2022-sources.json)

All three remain misses against the frozen reference. The separate execution
pilot retains its 15,092 starts and its open 98% execution and 70% signed-file targets.

```sh
curl -fsSLo observations.jsonl.gz https://raw.githubusercontent.com/jusso-dev/palisade-catalogue/91f8a2e9346fc598441bcd33732a12057e877289/pilot/native/held-out-windows-2022/observations.jsonl.gz
gzip -dc observations.jsonl.gz > observations.jsonl
PAL_RECOMMEND_INVENTORY="$PWD/observations.jsonl" cargo test --locked -p palisade-server --lib archived_file_investigations_match_native_labels -- --ignored --nocapture
```

For new process evidence, the existing Windows package job runs the controlled
workload on non-draft PRs carrying `recommend-pilot`. On a disposable Windows
machine with the hosted corpus harness complete, set `ARCH` to `x64` or
`arm64` and run `.github/scripts/hosted-recommend-pilot.ps1` from native
64-bit PowerShell 7. The frozen plan declares 12 training starts, five held-out
starts (one image unseen in training), and two unlaunched collateral controls.
The collector keeps all seven files locked against writes and replacement
across native verification, process creation and fileid inspection. Each
receipt records the image path from the child’s process handle, PID, creation
time and independently measured hash. A failed launch invalidates the capture.
[Frozen cohort](../crates/palisade-server/tests/fixtures/recommend/hosted-cohort.json)

Only training starts and their matching fileid records enter the mounted
recommendation run route. The policy simulator scores the five later starts
and both controls using Windows labels. A missing fileid leaves the start
in the denominator. The report counts unique covered OS-valid signed hashes
and the subset matched by publisher+product rules alone. A zero denominator
leaves that share undefined. Proposals are measured before review.

The collector replays `target/vm-results/hosted/recommend-capture.json`
locally. A labelled hosted job also logs the replay input and its digest.
To recover one architecture, set `JOB_ID` to its package job ID and run

```sh
gh api --allow-escape-sequences "repos/jusso-dev/palisade/actions/jobs/$JOB_ID/logs" > package.log
awk 'sub(/^[^ ]+Z recommend-capture: /, "") { sub(/\r$/, ""); print }' package.log > recommend-capture.json
awk '/^[^ ]+Z recommend-sha256: / { sub(/\r$/, ""); print $NF "  recommend-capture.json" }' package.log > recommend.sha256
shasum -a 256 -c recommend.sha256 &&
  PAL_RECOMMEND_CAPTURE="$PWD/recommend-capture.json" cargo test --locked -p palisade-server --lib recommend::routes::tests::hosted::replay_hosted_capture -- --exact --ignored --nocapture
```

Run the portable calibration with
`cargo test --locked -p palisade-server --lib synthetic_holdout_keeps_unpaired_files_and_counts_collateral -- --ignored`.
Its constructed records check missing identity, unseen-file coverage and a
collateral match through the same HTTP and policy paths.

### Mode lifecycle acceptance (#69)

| Criterion | Reproducible evidence |
| --- | --- |
| Two-hour signed Learning window expires offline | `signed_learning_window_expires_offline_and_reports_on_reconnect` enrols over TLS, downloads a device-targeted signed policy over mTLS, then advances the agent's monotonic clock without another check-in. The running mode subsystem queues a Learning-to-Enforce event at the signed deadline, with the original reason, ticket and policy version. Reconnection uploads the start, decision and expiry events and reports partial protection. |
| Per-class modes in traces | The same test runs the agent's file explanation on a PowerShell script and an executable with identical contents after expiry. Both traces identify the installed bundle. The script records the object-type override and an audited outcome. The executable records the device mode and a blocked decision. |
| Mandatory blocklist exclusion | During that window the execution evaluator identifies a file by its actual SHA-256, returns a mandatory deny, skips the learning recorder and emits a would-block observation. The learning set stays empty. This exercises post-launch telemetry. |
| Failed readiness gate and human override | `readiness_replays_ingested_events_against_the_published_policy` posts 16 decisions over mTLS. The saved report requires acknowledgement when the threshold drops to zero. `unresolved_triage_and_coverage_gate_enforce_transition` verifies that a failed report holds the state machine in Audit until the request has an actor, acknowledgement and nonblank reason. The PostgreSQL test below follows the authenticated group promotion through signature verification, publication, durable audit and device retrieval. |

The agent integration test uses the comms suite's certificate-issuing test peer.
The server suite exercises its own ingest and health routes.
`authenticated_device_health_is_bounded_scrubbed_and_scoped` reads the reported mode
with a scoped admin token. The memory and Postgres receipt tests cover old agents
and out-of-order check-ins. Existing controller tests cover wall-clock rollback,
a lost time anchor and offline startup.

Run the device scenario with
`cargo test --locked -p palisade-agent --lib signed_learning_window_expires_offline_and_reports_on_reconnect`.
Run server route coverage with `cargo test --locked -p palisade-server --test enrol`.

#### Authenticated group promotion

With enrolment and PostgreSQL configured, the admin listener accepts
`POST /api/v1/groups/{group}/policy/enforce`. The server records the verified token’s
tenant, creator as actor, and credential ID. Grant `policy:group_publish:{group}` for one
group or `policy:tenant_publish` for all groups in that tenant. The JSON body
by default contains `report_id`, `base_hash` (SHA-256 of the observed bundle payload)
and the authored Enforce `draft`. A failed readiness report also requires
`readiness_ack: true` and a nonblank `reason`. The optional `ticket` is
recorded with the transition.

The draft must reproduce the signed single-policy group bundle, including
metadata and pinned libraries, after restoring its previous mode and revision.
Only the base mode and its next revision may change. The compiler runs the
ordinary policy-assistant gate. PostgreSQL commits the signed envelope and
audit receipt together. The receipt retains its referenced report. Repeating the same request with the same credential
returns the original receipt even after a subsequent publication.

With readiness required, the writer consumes an existing signed group policy
and a stored live-group report. The latest eligible report must still match the group membership,
policy and bundle bytes. Its observation window must overlap a lookback of the
same length ending now. Collect a promotion observation with
`POST /api/v1/groups/{group}/readiness/reports?purpose=enforce`. Its period and
daily would-block limit come from the group (defaults 7 days and 2 per device).
The stored bounds and declared period must agree. Stricter thresholds can qualify.
Reports missing a required threshold or digest need a fresh observation.
General-purpose reports still default to 14 days.

The `saved_readiness_uses_scoped_live_inputs_and_durable_triage` test in
`tls_compliance` collects both windows over authenticated device events,
changes the group's settings between collection and promotion, and checks
the gate settings recorded in the promotion receipt.

Run `cargo test --locked -p palisade-server --test tls_compliance optional_group_readiness`
with the same disposable PostgreSQL fixture. It exercises the authenticated
settings route, migrated and new group defaults, tenant and child isolation,
settings audit rollback, report-free publication, conflicting retries and a
publisher queued behind a gate re-enable. The PostgreSQL publication test
below also replays a receipt and request digest written under the old schema.

Run `cargo test --locked -p palisade-server --test postgres scoped_group_enforcement`
with `PALISADE_TEST_DATABASE_ADMIN_URL` pointing to disposable PostgreSQL.
The fixture uses disposable signing keys, seeds a signed Audit policy, runs
the lookback and submits promotions over HTTPS on the production operator
route. It checks failed and ready reports, permission and membership changes, stale evidence, competing writers,
exact retries, rollback after an audit insert fails, and retrieval of the
committed envelope over mTLS with the device certificate. Replaying a
mandatory blocklist match against the retrieved policy verifies the deny.
See [#69](https://github.com/jusso-dev/palisade/issues/69) and the
[#36 mode decisions](https://github.com/jusso-dev/palisade/issues/36).

#### End an active signed Learning window

On the PostgreSQL-backed admin listener, send `POST /api/v1/groups/{group}/policy/learning/end`
with the same group or tenant publication permission as Enforce. Supply the current signed
bundle’s `base_hash`, a nonblank `reason` and an optional `ticket`. The server removes
the active Learning time box and signs the next version and policy revision.
The signed Audit or Enforce base already determines the return mode, so the mode
machine’s restoration rule requires no readiness report. A fresh promotion from
Audit to Enforce still uses the readiness-gated route.

The development learning-window API closes its capture record and builds a
learning report. Its `learning:user_end` permission applies when that record
permits end-user closure. Publishing a signed group version requires the policy
publication permission.

The receipt records the original window, both versions and hashes, actor, token ID,
closure time and reason. An exact retry with the same credential returns that receipt,
including after a later publication. Devices adopt the change when they receive the
signed version. Offline devices retain their existing signed deadline. Group initial
learning and its baseline wait remain independent.

With `PALISADE_TEST_DATABASE_ADMIN_URL` set to disposable PostgreSQL, run
`cargo test --locked -p palisade-server --test tls_compliance scoped_learning_end`.
For enrolled adoption, build `palisade-agent`, set `PALISADE_TEST_AGENT` to the
binary’s absolute path, and run
`cargo test --locked -p palisade-server --test tls_compliance foreground_agent_adopts_group_learning_end -- --ignored`.
The foreground host must report Learning on the original version, then Enforce on
the receipt’s signed hash before the original deadline. The test also reads the
host’s `policy.mode_changed` event from authenticated ingest and checks the
successor version, `policy_changed` cause and `learning_ended` flag.

#### Learned candidates at group window end

Operator closure uses the signed base’s `mode_options.learning.auto_promote`.
With `on_window_end`, the server reads authenticated `learning.item` rows for
the closing tenant and group. The device must still belong to the group and be
active. The observation and its first sighting must fall within its current
membership, after the bundle was generated, and within the window up to closure.
The item must report `learned`, the same bundle version in `window_revision`,
and the exact bundle digest in `policy.hash`. Legacy version-only events stay
in the journal.

The agent now records the observed bundle hash in `learning.item` events.
Process starts, image loads and file writes carry `policy.hash` and `policy.version`
from the same snapshot used for evaluation. Equal version numbers with different
hashes start distinct recorder windows. Built-in policies have no bundle digest.
Earlier hashless events cannot be attributed from a later check-in.

The server rechecks the signed Learning filters and policy denies, then runs
the destination recommendation guardrails and review intake. The receipt’s
`review_items` lists new or refreshed review IDs. Dismissals and reviewer holds
survive subsequent windows. Missing replay evidence carries its guardrail finding.
With `never` or `daily`, operator closure produces an empty list. The signed
successor restores the base mode with its existing rules.

The `scoped_learning_end` mounted TLS/PostgreSQL test moves an enrolled
device between groups with equally numbered, differently signed windows. It
uploads dated, hash-bound, legacy and denied items over mTLS and checks the
persisted files, audits and receipt. A failed receipt write rolls back the
publication and review changes. A competing evidence writer or changed review
revision returns 409 and allows a fresh attempt. The test races reviewer hold
and dismissal writes against closure, then checks the retry. Concurrent
identical closures return the same receipt and audit history.

For offline expiry the stock mode controller stamps the active bundle digest
and version on `policy.mode_changed`. Starting with migration 0038, replacing
a group policy archives its signed envelope. The reconnecting device needs a
journaled expiry transition, and the original signer must still verify. Ingest checks
the original target, digest, version, deadline, restored mode, reason and ticket.
Both the transition and its observations must belong to the same continuous
membership. Observations start at the latest of enrolment, reassignment, window
start, bundle generation and publication, and end strictly before the deadline.
The server rechecks original denies and replays against the current signed head.

`learning_expiry_pairs_each_member_and_accepts_late_batches_once` exercises
two enrolled mTLS clients, a replacement deny, a failed audit write and retries.
A device's proof unlocks its earlier journal rows and later uploads. Only
members with their own proofs contribute window candidates. The batch,
expiry proof and resulting review changes commit together.

Version-only transitions, missing historical envelopes and policies combining
initial learning with a group window stay journal-only. Both expiry causes
share a wire value, and observations do not identify which of two overlapping
windows admitted a file. A conditional trigger cannot disambiguate that mode transition.
Operator-closed windows use their existing receipt. The opt-in foreground-agent
closure test also leaves a signed group window installed through its real deadline
and checks the resulting authenticated expiry proof.

#### Conditional Learning observations

Event schema 1.10 adds optional `learning.trigger`. Upgrade event readers before
agents. Older journal rows retain their canonical encoding. Each witnessed
item records the exact kernel timestamp of the first match and its zero-based
index into the active signed bundle’s ordered trigger list. The device evaluates
the match with its own resolved paths and user variables. A process-start or
installer trigger requires an observed start and a verified final image path.
A path-write trigger comes from a positive kernel write by an identified,
tracked writer. Opens, renames and unresolved writers cannot attest a write.

The recorder can vouch for the first match when this agent witnessed a signed
activation above its previous version floor. Startup, fallback and same-version
repair cannot establish whether a previous agent already opened the window.
An event predating activation, an untrusted clock or a match later than the trusted
processing second cannot supply a dated opening. Repeated matches keep the first
deadline. Every item carries its own evidence through authenticated upload.

Closure, offline expiry and Daily review require the opening and both sighting
times to fit one device membership, the exact signed group digest and version,
and a continuous Learning interval. A conditional item at the whole-second
post-trigger deadline is already too late. Missing or conflicting openings,
an out-of-range trigger index, clock-corrected or aggregated items, and
observations after receipt stay in the journal. A peer’s trigger cannot
qualify another device’s file. Operator closure also excludes an opening that
could belong to initial learning or its baseline wait. Trigger evidence creates
review proposals only.

The portable evaluator tests feed process starts, Windows Installer and
Kernel-File records through the stock evaluator. Mounted PostgreSQL tests
exercise conditional evidence, expired and conflicting openings, missing
proof, rollback, retry and late uploads. The foreground test exercises real
enrolment, signed conditional policy adoption and expiry. On Windows with ETW
access it starts the system `whoami.exe` and requires its exact digest in the
review queue. macOS exercises the authenticated lifecycle and portable
evaluator separately.

#### Daily learning review

Migration 0039 adds the time of the last committed Daily pass to each group.
Configure the worker's tenant list in `[enrol].learning_scheduler_tenants` (or
`PALISADE_ENROL__LEARNING_SCHEDULER_TENANTS`, comma-separated). The worker locks
the group, rechecks the rolling 24-hour interval and takes the review evidence
fence. Proposals, audit entries and the group's timestamp commit together.

Each observation needs a retained signed group bundle with `auto_promote: daily`.
The worker checks both journal timestamps against continuous membership,
publication, bundle validity and any early closure. New journal rows retain the
authenticated batch receipt time. An observation later than receipt stays
ineligible on subsequent passes. Older rows use migration time as their latest
possible receipt because the earlier schema lacked that timestamp. The signed policy must grant
Learning through the observation, from initial learning, a time box or the base
mode. A conditional scope also requires the device’s dated trigger. Time
spent waiting solely for baseline completion still lacks dated completion
evidence and stays journal-only.

Daily uses the same review intake as window closure. It checks the original
policy at observation and the current destination's denies and guardrails.
Historical observations can arrive after the window ends. Equivalent rules
keep their IDs and earlier review dates. Reviewer holds and dismissals survive
later passes. Publishing a rule requires the normal approval path.

With `PALISADE_TEST_DATABASE_ADMIN_URL` set to disposable PostgreSQL, run
`cargo test --locked -p palisade-server --test tls_compliance learning_`.
The Daily test starts two mounted workers, uploads evidence over mTLS, stops a
worker during its audit write, and restarts it against the same database. It
checks the exact 24-hour boundary, stable proposal IDs, hold and dismissal,
both signed deny policies, early closure and membership changes. The same
filter runs the operator-close and device-expiry tests for OnWindowEnd and Never.

#### Production decision replay

Run `cargo test --locked -p palisade-server --test tls_compliance production_event_window`
with `PALISADE_TEST_DATABASE_ADMIN_URL` pointing to disposable PostgreSQL.
The test sends duplicate batches concurrently, injects a database write failure,
then restarts the server and retries over gRPC. It checks both window boundaries,
group moves, token scope, certificate revocation, unknown signer evidence and
visibility of completed inventories.

## Historical policy replay at 10 million events

Run the opt-in journal benchmark with about 10 GiB free in the temporary directory.

```sh
cargo test --release --locked -p palisade-server --lib replay_ten_million_recorded_events -- --ignored --nocapture
```

On an 18-core Apple M5 Max with 128 GiB of memory, the fixture wrote 10 million
synthetic event envelopes for 64 devices in 23.61 seconds (8,051,388,897 bytes).
Reading the journal and replaying the policies took **89.217 seconds**. The test
process reached a peak memory footprint of 503.7 MiB. Replay reported 5,000,000
blocked and 2,500,000 would-block events, with zero recorded-decision mismatches
and zero unreplayable events. The draft newly allowed 2,500,000 and left
7,500,000 unchanged. These timings cover journal replay on this host. Live
readiness requests also construct inbox coverage data, whose memory use is
outside this measurement. [Issue #71](https://github.com/jusso-dev/palisade/issues/71)

## Offline event replay and crash qualification (#63, #197)

The default 512 MiB spool delivered every injected block and audit after seven
virtual days. With a larger cap, a new block reached the server with more than
1 GiB of allowed payload waiting. Paced process-kill trials met the 250 ms
accepted-event loss bound during stalled and retrying uploads. The workstation
fixture exceeded the 1% Summary target.

The earlier 160 KiB test uses memory storage and a recording uploader. The
opt-in trial reopens the real segment files, enrols with a fresh loopback
development server, replays through the agent's mTLS client, and inspects the
server's canonical JSON-lines journal in arrival order. SQLite holds native
Windows event records and bookmarks before handoff. The new block traverses
that SQLite transaction, journal reopen, projection and sync into the canonical
segment spool. The bulk workload enters through the ordinary decision pipeline.

| Virtual offline period and mode | Segment bytes at reconnect | Allowed rows delivered | Allowed occurrences evicted | Block / audit rows delivered |
| --- | ---: | ---: | ---: | ---: |
| Seven days, Complete, 512 MiB | 506,842,319 | 199,461 | 300,539 | 51 / 50 |
| 72 hours, Complete, 1.5 GiB | 1,269,754,756 | 500,000 | 0 | 51 / 50 |
| 72 hours, Summary, 1.5 GiB | 31,188,624 | 6,920 | 0 | 51 / 50 |

- The 512 setting means 536,870,912 bytes with 4,194,304-byte segments. The
  95% soft limit rounds down to 510,027,366 bytes. The highest sample after an
  input was 510,027,356 bytes. The server received 182 loss reports. Their
  classes, counts and sequence ranges reconciled every missing occurrence.
- The larger 1,610,612,736-byte cap permits a retained backlog beyond either
  1 decimal GB or 1 binary GiB. After the first 2,000 bulk acknowledgements,
  1,236,219,829 bytes of allowed event JSON still awaited replay. The new
  SQLite-sourced block arrived before bulk replay resumed. Each class arrived
  in sequence order. The 72-hour Complete journal held 500,101 unique records.
- In every trial the server committed a 50-block batch before the agent
  recorded an acknowledgement. An explicit repeat returned 50 duplicates,
  then normal delivery retried the batch and drained all classes. The server
  journal contained one row per retained device sequence. The spool contained
  zero pending records and zero segment bytes after replay.

### Summary volume

The baseline comparisons used the same chronological inputs in Complete and Summary
mode at commit `ebe094e7b`. The denominator includes every full allowed event,
with collection throttling disabled and sufficient spool space to avoid eviction. Bytes are
canonical event JSON, excluding framing, TLS, compression and journal
newlines. Full first sightings and partial checkpoints count toward Summary.

| Input | Summary / Complete rows | Summary / Complete bytes | Row ratio | Byte ratio |
| --- | ---: | ---: | ---: | ---: |
| 50,000 starts in one workstation day | 1,774 / 50,000 | 2,018,127 / 45,305,680 | 3.548% | 4.454% |
| 500,000 starts across 72 hours | 6,920 / 500,000 | 30,717,056 / 1,241,174,496 | 1.384% | 2.475% |

The workstation model uses six hot binaries and twenty occasional binaries.
All 26 first sightings survived. Each partial and final rollup matched the
count and timestamp endpoints of its tuple's consecutive Complete records.
Both fixtures met the 95% reduction in #63 by row count and canonical
bytes. Both exceeded the 1% ceiling in #197. Six hot tuples with a five-minute
checkpoint can produce 1,728 rows per day before occasional binaries are counted. A 1% row budget allows 500.
The capacity fixture deliberately repeats long command lines across eight
binaries to produce a GiB of real payload. It measures storage and replay.
Both input distributions are synthetic. A captured workstation day would
provide an independent typical-workload result.

#### Workstation upload bytes

The workstation fixture sends small batches at the default 30-second cadence.
At `ebe094e7b`, 400 online batches carried partial and final rollups, and
another 20 carried full first sightings. Summary now gives tuples opened
less than 30 seconds apart common checkpoint and close deadlines, up to
1,000 new tuples per group. Later tuples in a group can report earlier. Each
tuple keeps its own exemplar, command-line samples, count and timestamp
endpoints. The five-minute crash checkpoint still applies. The same day
then needed 288 batches for rollups and 20 for first sightings.

| Volume on the pinned 50,000-launch day | Complete bytes | Summary before | Summary after | After / Complete |
| --- | ---: | ---: | ---: | ---: |
| Canonical event JSON | 45,305,680 | 2,018,127 | 2,018,127 | 4.454% |
| Online upload bodies, 30-second cadence | 5,596,886 | 498,115 | 387,300 | 6.920% |
| Backlog upload bodies, default replay budget | 3,928,239 | 185,618 | 180,178 | 4.587% |

The fixture feeds the stored bytes through the normal delivery batcher and
event upload encoder in both modes. It measures the representation selected
when the receiver advertises zstd, including the clear-body fallback. At equal
timestamps the aggregator can emit tuples in different orders, so compressed
sizes vary slightly between runs. A separate loopback mTLS run sent these batch bodies
through the agent HTTPS client. The receiver checked the decoded bytes and
acknowledged every row. Including HTTP/1.1 request headers gave 442,881 /
6,121,046 bytes online and 180,726 / 3,937,389 bytes on replay. These
measurements exclude TLS records, handshakes and responses.

The online Summary bodies spent 368,395 bytes on rollups and 18,905 on full
first sightings. Re-encoding the same online batch boundaries without the
process, file and user objects, optional host details and command-line samples
saved 63,873 bytes in a diagnostic run. On replay, removing just `prev_hash`
saved 83,694 bytes, leaving 96,484 bytes against a budget of 39,282.
The measured production totals include all these fields.

**The 1% criterion remains open.** All 50,000 launches were accounted for in
26 full first sightings, 1,604 partials and 144 final rollups. Encoding just
the timestamp, sequence, event ID, type, tenant ID, host ID and previous hash
for those rows consumed 546,977 canonical bytes. The entire 1% budget is
453,056 bytes. Meeting that canonical target requires changing how many
checkpoint rows are published or how they are represented. Any such design
must still recover exact counts after a crash and retry issued sequences
byte-for-byte.

#### Negotiated Summary batches

The merged pipeline design publishes partials every five minutes. Each partial
therefore keeps its issued sequence in the existing durable spool. After an
authenticated check-in advertises `Palisade-Summary-Format: chain-v1`, agents
can encode Summary batches with a field-presence mask and the raw JSON values.
A chain link can be inferred only when it matches the preceding record's
digest in that batch. The receiver reconstructs the canonical body and verifies
its SHA-256 before ingesting any row. Legacy peers receive the ordinary batch.
[Pipeline design (#423)](https://github.com/jusso-dev/palisade/pull/423)

The same 50,000-launch fixture encoded every batch twice with the production
body encoders at identical batch boundaries. Both columns include the 26
full first sightings, 1,604 partials and 144 final summaries. The online
run sent 308 requests and backlog replay sent three. The totals exclude
headers, TLS and responses.

| Upload body bytes | Complete | Legacy Summary | Negotiated Summary | Negotiated / Complete |
| --- | ---: | ---: | ---: | ---: |
| Online, 30-second cadence | 5,596,886 | 387,151 | 345,401 | 6.171% |
| Backlog, default replay budget | 3,928,239 | 180,173 | 91,595 | 2.332% |

Four process exits exercised a synced five-minute checkpoint, issuance before
acknowledgement, a persisted prefix acknowledgement and retirement. Reopening
recovered the expected pending sequences and their original canonical bytes.
A loopback mTLS server stored eight summaries over HTTPS. A gRPC retry of
the last five returned five duplicates, and a legacy retry of all eight returned
eight duplicates. The journal retained the eight original events.

The synthetic day still exceeds the 1% limit in #197 on both delivery paths.
Canonical Summary volume remains 2,018,127 bytes against 45,305,680 in Complete.
A captured workstation day remains outstanding.

### Process kill and outstanding evidence

The parent kills a disposable agent worker after a fixed number of successful
`Intake::offer` calls, with 4 ms sleeps between offers. It reopens the spool,
validates the events, and matches individual receipts. The state file records
the sequence through which the writer synced the segments. A process kill can
preserve later writes in the OS page cache, so the test also checks receipts
beyond that checkpoint.

On `ebe094e7b`, the worker waited for the transport before draining intake.
All 125 bulk offers during the stalled upload were missing after termination.
The oldest was already 726.7 ms old at the kill request. The writer now hands
one synced batch to a blocking transport task and continues draining both
intake queues. On reply, the writer acknowledges the handled prefix of that
batch and checks priority classes again.

Five repetitions on the same Mac produced the following results. The loss age
uses process exit as its upper bound. The checkpoint age measures the oldest
offer beyond the synced head at the kill request.

| Upload | Process kills | Recovered / accepted bulk offers | Oldest missing offer | Max checkpoint age |
| --- | ---: | ---: | ---: | ---: |
| Offline | 15 | 1,740 / 1,740 | No loss | 191.2 ms |
| Stalled | 5 | 625 / 625 | No loss | 74.0 ms |
| Retrying | 5 | 625 / 625 | No loss | 83.9 ms |

All 50 priority markers survived and were covered by the synced head.
The retry fixture verifies that the second attempt contains the original
marker bytes. A separate loopback proxy test fills the bulk queue, witnesses
one refusal, and admits a priority event. While the proxy withholds its
response, the writer syncs both accepted priority events, the accepted bulk
event and a `queue_full` report. All four replay after restart. The 250 ms
measurement covers the paced workload on this host. The backlog trials below
exercise input above the writer's throughput. Stalled local storage remains
unqualified.

A five-kill rerun on the combined branch recovered 596 of 598 bulk offers.
One offline offer and one retrying offer were missing, with loss-age upper
bounds of 3.9 ms and 5.5 ms respectively. The stalled trial recovered all
125 offers. The oldest offer beyond the synced head was 189.8 ms old.

Delivery now syncs issued records before a network call can expose a sequence.
The regression test discards an acknowledgement and discards every unsynced
storage byte. On the original code the head disappeared. With the fix, reopen
returns the exact sequence, chain and bytes for retry.

#### Abrupt termination with an intake backlog

On agent base `b0d3b7a70`, the oldest accepted event missing after a process
kill was **at least 593.5 ms old**. The 250 ms acceptance criterion fails for
offers waiting in the default in-memory intake queues. Every spool reopened.

The parent runs the sustained-load fixture’s loopback mTLS peer. Each child
enrols, opens a fresh file spool with the **default 512 MiB cap**, and offers
the same numbered process and security events. The parent records a ten-bit
acceptance mask and monotonic time interval per ten offers. It kills the writer
at a fixed offer count. Normal delivery returns validated ACKs. The stalled
peer validates its first request and withholds the response. Cold reopen uses
the parent process and fresh spool handles after the writer exits.

| Base trial | Cut (offers) | Refused | Unique peer receipts | Additional IDs on disk | Accepted IDs missing | Oldest missing, ms |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Online, 10,000/s | 7,930 | 0 | 7,000 | 928 | 2 | 0–7.9 |
| Online, 10,000/s | 14,410 | 0 | 14,000 | 410 | 0 | — |
| Stalled, 10,000/s | 7,930 | 0 | 1 | 7,929 | 0 | — |
| Stalled, 10,000/s | 14,410 | 0 | 1 | 14,406 | 3 | 0–6.5 |
| Online, burst | 73,130 | 10,600 | 16,999 | 1,842 | 43,689 | 342.9–350.4 |
| Online, burst | 75,670 | 11,099 | 23,998 | 1,355 | 39,218 | 593.5–600.4 |
| Stalled, burst | 73,130 | 10,542 | 1 | 38,841 | 23,746 | 329.4–335.9 |
| Stalled, burst | 75,670 | 10,632 | 1 | 55,398 | 9,639 | 574.5–581.7 |

Burst trials first offer 10,000 events in one second, inject 60,000 unpaced
offers, then resume ten per millisecond. Each row reconciles all offers.
Refused IDs come directly from the producer. Peer receipts and reopened
records together cover every sequence from zero to the recovered head, and
no informational spool eviction was reported. The remaining IDs had been
accepted by intake. Neither the peer nor the reopened spool had their data.

The lower age bound runs from the end of an offer group to the final witness
on the child clock. The upper bound runs from the start of that group to
observed child exit, conservatively including the parent-to-child start
handshake. Printed checkpoint ages also include recovered IDs above the last
synced head. A process kill can leave unsynced writes in the OS page cache.

The 500-record sync trigger in #63 was also missing. In a separate test,
999 informational appends with no intervening tick left zero recoverable
records on the base when the storage model discarded every unsynced byte.
The worker now syncs at the 500th unsynced append as well as on its existing
timed and priority paths. The same test recovers 500 records with a valid
chain. Queue capacities, upload settings, spool caps and timer retain their
defaults.

Two repeats after the change on the Apple M5 Max (macOS 27.2.1 arm64,
rustc 1.100.0, optimized build) yielded these totals across both delivery
modes. Other build activity overlapped the measurements.

| Workload | Kills | Offers | Refused | Peer | Additional on disk | Accepted missing | Largest loss-age upper bound |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 10,000/s | 8 | 89,360 | 0 | 42,004 | 46,906 | 450 | 24.7 ms |
| 10,000/s plus burst | 8 | 595,200 | 84,859 | 64,000 | 81,118 | 365,223 | 619.1 ms |

All 16 spools reopened with intact state, zero torn tails, no sequence gaps
and at most 500 appended records beyond the saved head. The largest
checkpoint age at 10,000/s was 48.4 ms. Every burst cut lost accepted offers
already at least 338 ms old. The worst online cut bracketed the age at
610.1–619.1 ms. More frequent spool sync cannot recover events still waiting
in RAM. Covering that queue requires a durable handoff at intake that preserves
capture ownership, filtering, redaction and optional encryption. Producers
currently receive success as soon as the nonblocking queue accepts the event.

A separate five-second run of `scripts/event-pipeline-load.py --seconds 5`
offered and accepted 50,000 IDs. The peer had 48,999 at cutoff and all
50,000 after 25.166 seconds of drain and stop. There were no refusals,
evictions, duplicate receipts or pending records on reopen.

These trials cover process termination and spool reopen on macOS. Physical
power loss and native Windows SCM termination remain unmeasured. The simulated
discard of unsynced bytes exercises the storage contract in isolation.

Run all eight cuts on macOS or Linux using locked dependencies. The final
assertion checks the age bound after printing the result of every cut.

```sh
CARGO_PROFILE_RELEASE_LTO=false cargo test --locked --offline --release -j 4 \
  -p palisade-agent --lib process_kill_under_load -- --ignored --nocapture
```

#### Can a one-batch intake queue meet the 250 ms budget?

On `7ef7607e7`, a local experiment reduced `intake::BULK_CAPACITY` from
50,000 to 500, the spool sync batch size. Both builds used the 10,000-slot
priority queue and the release command above. Each row totals four process
kills across online and stalled-peer runs.

| Workload | Bulk slots | Offered | Refused | Unique IDs at peer or on disk | Accepted IDs missing | Oldest missing, upper bound |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 10,000/s | 50,000 | 44,680 | 0 | 44,192 | 488 | 23.6 ms |
| 10,000/s | 500 | 44,680 | 97 | 44,352 | 231 | 15.0 ms |
| 10,000/s plus burst | 50,000 | 297,600 | 41,934 | 76,402 | 179,264 | 603.9 ms |
| 10,000/s plus burst | 500 | 297,600 | 240,434 | 57,114 | 52 | 5.4 ms |

The smaller queue passed all eight cuts. All 32 burst priority markers were
accepted and recovered, and persisted loss reports counted all 240,434 burst
refusals. The smaller queue also left **19,288 fewer unique burst events**
available at recovery. Both builds passed the five lightly paced offline,
stalled and retrying cuts, recovering all 598 bulk offers and ten priority
markers.

In a separate five-second sustained trial, both producers offered 50,000
events. The default queue delivered all 50,000. The 500-slot queue delivered
49,665 and reported 335 refusals. Neither run had duplicates, spool errors
or pending records on reopen. All five priority markers reached the peer in
each run, with maximum latencies of 133 ms and 129 ms respectively.

The local-write trial holds the 5,001st write to the optional JSON-lines
mirror. The producer keeps offering ten events per millisecond. The parent
witnesses entry to the write and kills at 10,100 offers. On `99e7c8747`,
the spool worker called the sink before append. With default queues, intake
accepted all 10,100.
The first 5,000 reached the peer. The other 5,100 were missing, with the
oldest already 509.3 ms old at the last witness. With 500 bulk slots,
5,000 IDs survived, 4,598
were refused and 502 accepted IDs were missing. The oldest missing offer was
509.0–512.1 ms old. Intake accepted both priority markers. One survived. The
worker was still in the write when killed, so its in-memory refusal counters
had produced zero persisted loss reports.

The optional mirror now writes and flushes on one worker. It accepts up to
64 queued messages, each record limited to the spool's 1 MiB payload cap.
Each queued write keeps its redacted canonical bytes and its original sink.
When the queue fills, `PipelineStats::mirror_skipped` counts skipped copies.
Sink I/O errors produce warnings. On shutdown, the worker gets 250 ms to
drain. A blocked OS call can finish later.

Two macOS arm64 release runs with the default queues repeated the same cut.
Each accepted all 10,100 offers, recovered 9,000 IDs at the peer and 1,000
additional IDs on disk, and missed 100 accepted IDs, including the second
priority marker. Both spools reopened with intact state, a continuous issued
sequence and zero torn tails. The oldest missing ID was at most 17.7 ms old
in the first run and 19.6 ms old in the second. The corresponding upper
bounds against the saved checkpoint were 67.8 ms and 69.2 ms. This compares
with 5,100 missing IDs and a 509.0–517.6 ms oldest loss in a repeat on the
original base. All three runs observed entry to the stalled write.

```sh
CARGO_PROFILE_RELEASE_LTO=false cargo test --locked --offline --release -j 4 \
  -p palisade-agent --lib process_kill_during_local_write -- --ignored --nocapture
```

Production retains the 50,000-slot bulk intake queue. A stall in authoritative
spool I/O can still consume the entire budget before an accepted event becomes
durable. A burst can also leave accepted events in volatile intake past 250 ms.
`TelemetrySink::offer` must return without waiting, and its boolean result
is the producer's final disposition. A strict age guarantee needs a recoverable
copy before success, or a source that retains the event until a later durable
acknowledgement. Any disk handoff must preserve capture ownership, filtering,
redaction before storage, configured encryption and idempotent replay into the
acknowledged chain.

#### Which producer owns a pending event?

The service wires the ETW process monitor to `EvaluatingSink`. One process
observation can yield a process record and several decision records. Each
record gets its own `Intake::offer` result. The monitor counts the combined
boolean and releases the observation. Retrying the whole observation after
a partial refusal could duplicate records already accepted. The learning
recorder also uses queue success to mark a candidate as reported. Policy
cache and mode transitions emit once and discard the sink result.

Intake stamps the capture owner and uses separate bounded priority and bulk
senders. Refusals increment per-class atomics. The spool worker later drains
those counters into loss reports, applies filtering and redaction, folds or
forwards admitted events and assigns the canonical sequence on forward.
A kill loses events still held only in intake and refusal counts still held
only in memory.

Windows Event Log subscriptions have a different source contract. The
native journal commits a protected observation or terminal loss together
with its bookmark. During delivery it retains prepared canonical bytes
until the spool handoff settles. That source has a cursor to resume after
failure. The live ETW monitor, learning recorder and one-shot transition
sinks have no equivalent replay cursor for the emitted records.

The crash fixture witnesses every boolean before the kill. After reopening,
it checks each ID against the peer and the pending spool rows. Outstanding
means accepted without a peer receipt. It equals the sum of IDs recovered
only from disk and IDs missing from both. Reopened rows can overlap peer
receipts when the ACK is outstanding. The fixture counts reopened rows
covered by the saved sync checkpoint separately. A unique peer receipt
measures delivery to the test peer. Its ledger survives the writer process.

The authoritative storage stall pauses the 5,001st segment append immediately
before the file write. A child witness confirms entry. The producer continues
to the same paced or burst cutoff. The parent kills the child with the write
still pending. Run all enrolled crash trials serially with their original age
and priority checks:

```sh
CARGO_PROFILE_RELEASE_LTO=false cargo test --locked --offline --release -j 4 \
  -p palisade-agent --lib 'comms::tests::event_load::crash::process_kill_' \
  -- --ignored --nocapture --test-threads=1
```

An optimized run on macOS 27.2.1 arm64 (Apple M5 Max, rustc 1.100.0,
base `8a7da06fd`) produced the following counts. The online and withheld-ACK
rows each total two kills. Each other row represents one kill. The paced
producer targeted 10,000/s and the burst added 60,000 unpaced offers.

| Trial | Accepted | Refused | Delivered | Outstanding | Reopened | Disk only | Accepted missing |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Online, paced | 22,340 | 0 | 21,000 | 1,340 | 1,335 | 1,335 | 5 |
| Online, burst | 127,830 | 20,970 | 33,998 | 93,832 | 2,000 | 1,000 | 92,832 |
| Withheld ACK, paced | 22,340 | 0 | 2 | 22,338 | 22,337 | 22,335 | 3 |
| Withheld ACK, burst | 128,226 | 20,574 | 2 | 128,224 | 49,256 | 49,254 | 78,970 |
| Stalled mirror, paced | 10,100 | 0 | 9,000 | 1,100 | 1,000 | 1,000 | 100 |
| Stalled append, paced | 10,100 | 0 | 5,000 | 5,100 | 1,000 | 0 | 5,100 |
| Stalled append, burst | 55,008 | 20,662 | 5,000 | 50,008 | 1,000 | 0 | 50,008 |

With the append stalled, both cuts reopened 1,000 checkpointed rows, all
already at the peer. The oldest missing offer was at least 509 ms old in
the paced cut and 1,111 ms old in the burst. The longest individual intake
call took 26.8 µs and 22.9 µs respectively. All priority markers were
accepted. One of two survived the paced cut and one of eight survived the
burst. The stalled worker recorded zero of the 20,662 refusals on disk or
at the peer. The four bursts with a functioning spool reported all 41,544
refusals and recovered all 32 priority markers. The oldest missing event
was at least 599 ms old in one online burst. The mirror and the four paced
online/withheld-ACK cuts met the 250 ms bound.

For a nonblocking handoff, each source needs a recoverable per-record ID and
payload (or a replay cursor) before it can release its copy. A pending receipt
would keep that obligation at the source until the worker acknowledges a
durable disposition. ETW fan-out needs a disposition for each derived record,
and learning needs to commit its reported state consistently with that
disposition. A process-local retry table dies with the writer. A refusal that
must survive the same crash also needs a recoverable count.

The alternative is to wait for recoverable capture before returning success
from the producer. On the same stalled storage, that wait can last for the
entire stall. Proceeding with nonblocking capture requires choosing who
owns replay for the live sources during a storage outage. That owner must
reserve priority capacity, retain the capture identity and apply the storage
privacy policy. On replay it must settle each ID once across filtering,
summaries and the canonical spool. The existing boolean API gives no caller
a way to complete that protocol.

### Reproduction

The 2 December 2026 run used an Apple M5 Max with 128 GiB RAM, macOS 27.2.1
arm64 and rustc 1.100.0. The three trials took 371.99 seconds excluding
compilation. Seven-day Complete took 142.67 seconds, 72-hour Complete took
141.97 seconds and 72-hour Summary took 87.15 seconds. Allow 4 GiB of
temporary fixture space plus the
Cargo target. Each trial owns its loopback server, credentials, SQLite file,
spool and server journal and removes them on exit. Run from the workspace root
with the locked dependencies already cached.

```sh
export CARGO_TARGET_DIR="$PWD/target"
export CARGO_PROFILE_DEV_OPT_LEVEL=1 CARGO_PROFILE_DEV_DEBUG=0 CARGO_INCREMENTAL=0
cargo build --locked --offline -p palisade-server
PALISADE_QUALIFICATION_SERVER="$CARGO_TARGET_DIR/debug/palisade-server" \
  cargo test --locked --offline -p palisade-agent --lib offline_reconnect_at_capacity -- --ignored --nocapture
cargo test --locked --offline -p palisade-agent --lib process_kill_during_intake -- --ignored --nocapture
cargo test --locked --offline -p palisade-agent --test event_pipeline_acceptance -- --nocapture
cargo test --locked --offline -p palisade-agent --lib a_batch_exposed_to_the_server
cargo clean
```

Offline duration and replay tokens use virtual time. The fixture advances
Summary's 250 ms maintenance timer and coalesces Complete's periodic sync
ticks. The subprocess trial uses real time. The tests exercise the spool limits
through the Rust API. Physical power interruption, Windows SCM termination,
live Windows channel capture and a multi-day wall-clock soak still need
separate runs.

### Sustained online event load (#63)

Run `python3 scripts/event-pipeline-load.py` from the workspace checkout on
macOS or Linux with locked dependencies cached. The runner builds an optimized
agent library test with four build jobs and LTO disabled. It checks for
256 MiB free on the temporary volume after compilation and removes its own
enrolment files and spool on exit. For a shorter comparison use
`python3 scripts/event-pipeline-load.py --seconds 90`. This changes only
the offer window. Use `cargo clean` after testing.

The producer offers ten uniquely numbered events per millisecond for 600 real
seconds. One in every 10,000 is a synthetic `agent.tamper` priority marker.
The rest are informational `process.created` events, forwarded in full.
Offers use the normal nonblocking intake, disk spool and enrolled
`LiveEventUploader`. The fixture caps segments at 128 MiB total and uses the
default 4 MiB segment size, intake capacities, quotas and delivery settings.
The existing in-process loopback mTLS peer validates envelopes and sender
identity before counting a workload ID and constructing its ACK. Its receipt
ledger has a fixed size. It retains no batch bodies during this test.

“Offered” counts calls started inside the window. “Accepted” counts successful
intake calls. Only IDs offered and accepted can count toward delivery. After
the window, the worker has up to 150 seconds for normal online delivery,
then stops, drains intake and syncs. The fixture reopens the spool and checks
unique pending IDs against peer receipts. An accepted ID missing from both
is counted as lost. A receipt proves the test peer handled the event. The peer
has no persistent server-side journal. The receiver clock measures priority
latency from immediately before the producer's call to the first validated
receipt. Unreceived markers have no latency sample.

CPU time and peak resident memory cover the test process from startup through
verification, including the producer, pipeline, TLS peer and drain. CPU percent
uses one logical CPU as 100%. Build costs are excluded. A passing test checks
producer rate, readable spool state, unique workload receipts and agreement
between missing IDs, the agent counter and emitted loss reports. Delivery capacity
and loss must be read from the measured counts. Graceful recovery after this
run does not measure a crash under sustained overload.

The 2 December 2026 trial used agent base `b8abc47a8`, macOS 27.2.1 arm64,
Apple M5 Max (18 logical CPUs, 128 GiB RAM), rustc 1.100.0, and two Tokio
worker threads. The host had no CPU affinity or process memory limit.

| Measure | Observed |
| --- | ---: |
| Offered / accepted / refused in 600 s | 6,000,000 / 6,000,000 / 0 |
| Unoffered / min–max offers per one-second bucket | 0 / 9,930–10,070 |
| Unique workload IDs validated at first post-window snapshot | 852,279 |
| Last published spool snapshot at cutoff, all classes | 214,658 pending / 125,146,911 bytes |
| Online drain plus graceful stop | 107.687 s |
| Unique workload IDs received after allowing drain | 1,069,209 (17.82%) |
| Duplicate workload receipts / reopened pending records | 0 / 0 |
| Accepted workload IDs missing after drain | 4,930,791 (82.18%) |
| Priority markers offered / accepted / received | 600 / 600 / 600 |
| Priority offer-to-peer p50 / p95 / p99 / maximum | 42.761 / 3,082.154 / 4,047.431 / 5,019.721 ms |
| Whole-fixture user / system CPU, wall time | 219.708 / 50.471 / 707.751 s |
| Mean CPU / peak RSS | 38.17% of one CPU / 374,620,160 bytes (357.3 MiB) |

Every batch exposed to the peer went through the agent's pre-upload spool
sync. The 1,069,209 receipts therefore also establish a lower bound on
workload IDs synced during the trial. The fixture cannot tell which missing
events were once synced and later evicted. The agent reported zero spool
errors and 4,957,636 losses across all classes. Its counter includes records
evicted beyond the last *applied* ACK. With a batch in flight, the peer can
receive one of those records. The 26,845 difference was not traced per
sequence. End-to-end loss above uses direct workload-ID reconciliation.

This run sustained 10,000 intake accepts/s. The bounded spool and default
bulk replay budget (2,000/s) did not sustain lossless delivery of that stream.
The maximum marker latency exceeded five seconds by 19.721 ms. This measures
offer-to-receipt latency for synthetic security events on this host.

#### Reconciling eviction with a transport reply

The spool deletes whole segments to enforce its byte and age limits. Before
the fix, a segment deleted while a batch was in flight could contribute the
same sequence to both `agent.dropped` and the peer's committed receipts.
The original run retained no per-sequence eviction trace.

The worker now defers loss reporting for evicted records in its single active
batch until it receives the reply. The byte cap and victim order still apply
during the request. A handled prefix settles those evictions, with terminal
rejections counted by delivery. Evicted records beyond the handled prefix
retain their original class, reason and sequence. Records still on disk remain
available for retry.

`PipelineStats.lost` and `agent.dropped` count local losses across all classes.
If the transport loses the reply and the only local copy has been evicted,
the agent counts that discard once. The peer may have committed it. Exact
end-to-end loss in that case requires peer receipts. Deferred eviction
metadata lives in memory until the reply or graceful stop. A process kill can
interrupt this accounting before a loss report reaches the spool.

The deterministic `eviction_during_committed_upload_reports_only_missing_sequences`
test uses a 12,000-byte spool and a SQLite receipt ledger. It loses a response
after committing two records, retries their sequence numbers, then commits
three of four records before applying the retry's ACK. Bulk pressure evicts
the batch while the ACK is outstanding. The test drains the spool, verifies
priority delivery and compares both reported losses and the local counter
with 45 offered events minus unique committed receipts.

The post-fix run on 2 December 2026 used the same host, 128 MiB cap, workload
and default 2,000/s bulk replay budget. Other local build and test activity
overlapped this run. Intake throughput and latency are host observations.

| Measure | Post-fix result |
| --- | ---: |
| Offered / accepted / refused in 600 s | 6,000,000 / 5,606,054 / 393,946 |
| Min–max offers per one-second bucket | 9,930–10,070 |
| Unique peer receipts at cutoff / after drain | 893,219 / 1,111,873 |
| Last published spool snapshot at cutoff | 217,244 pending / 126,654,559 bytes |
| Online drain plus graceful stop | 108.672 s |
| Duplicate workload receipts / reopened pending / spool errors | 0 / 0 / 0 |
| Accepted workload IDs missing after drain | 4,494,181 |
| Reported informational events discarded as `spool_full` | 4,494,181 |
| All offers missing / agent counter / total in loss reports | 4,888,127 / 4,888,127 / 4,888,127 |
| Priority markers offered / accepted / received | 600 / 600 / 600 |
| Priority offer-to-peer p50 / p95 / p99 / maximum | 61.797 / 3,125.587 / 4,080.231 / 5,022.132 ms |
| Whole-fixture user / system CPU / wall time | 195.938 / 57.729 / 708.762 s |
| Mean CPU / peak RSS | 35.79% of one CPU / 379,191,296 bytes |

The 393,946 intake refusals plus 4,494,181 informational spool evictions
account for every missing offered ID. The reporting discrepancy in this run
was zero. The capped spool still discarded bulk traffic as designed under
overload. The maximum priority latency exceeded five seconds by 22.132 ms.

#### Online bulk delivery and reconnect replay

Issue #63 assigns the default 2,000/s budget to offline backlog replay.
Previously every ordinary bulk ACK spent replay tokens, including first
delivery on a healthy connection. After its initial burst the limiter capped
sustained bulk delivery at one fifth of the offered rate. A normal window
opened every 30 seconds. Evictions could remove all records eligible in
that window before the next opened. The documented
six-million-offer baseline averaged 1,489 validated workload receipts/s at
cutoff.

The worker now uses the spool head at the first accepted ACK after startup,
transport failure, server throttle or attachment change as its replay
boundary. Older bulk records, including records appended while that ACK was
in flight, consume replay tokens. Newer records are eligible during their
normal upload window. An unhandled suffix stays on the spool for retry unless
evicted under the existing cap. Priority selection, server backoff, pre-send
sync and durable per-class acknowledgement use the same paths as before.

Two 90-second trials used the shared runner at 10,000 offers/s. A used
`ead1c83a0` delivery code. B used the replay boundary. Both accepted all
900,000 offers and received all 90 priority markers.

| Measure | A | B |
| --- | ---: | ---: |
| Unique workload receipts at cutoff | 92,058 | 428,867 |
| Unique receipts after drain | 311,679 (34.63%) | 648,488 (72.05%) |
| Missing IDs / reported informational spool evictions | 588,321 / 588,321 | 251,512 / 251,512 |
| Cutoff snapshot, pending / segment bytes | 218,544 / 126,756,855 | 219,014 / 127,029,306 |
| Drain and graceful stop | 109.065 s | 11.130 s |
| Priority offer-to-peer p50 / p95 / maximum | 62.903 / 4,023.106 / 5,023.414 ms | 2,015.779 / 4,042.129 / 5,023.898 ms |
| Whole-fixture user / system CPU | 48.440 / 11.244 s | 17.534 / 8.000 s |
| Mean CPU, one logical core = 100% | 29.90% | 25.23% |
| Peak RSS | 362,807,296 bytes | 365,117,440 bytes |

Both short trials finished with zero duplicate receipts, reopened records or
spool errors. Measurements cover the local macOS fixture with an in-process
mTLS peer and in-memory receipt ledger.

The subsequent 600-second trial used the same host and release runner as the
90-second pair. The historical ten-minute baseline above had other local
build and test activity. CPU figures in both cases include the producer, peer,
drain and verification.

| Measure | Online bulk result |
| --- | ---: |
| Offered / accepted / refused | 6,000,000 / 5,834,951 / 165,049 |
| Min–max offers per one-second bucket | 9,704–10,306 |
| Unique workload receipts at cutoff | 4,065,610 (6,776/s) |
| Cutoff snapshot, pending / segment bytes | 217,005 / 126,515,257 |
| Online drain and graceful stop | 11.764 s |
| Unique workload receipts after drain | 4,283,447 (71.39%) |
| Accepted workload missing / reported informational spool evictions | 1,551,504 / 1,551,504 |
| Missing offers / agent loss counter / emitted loss total | 1,716,553 (28.61%) / 1,716,553 / 1,716,553 |
| Duplicate workload receipts / reopened records / spool errors | 0 / 0 / 0 |
| Priority markers offered / accepted / received | 600 / 600 / 600 |
| Priority offer-to-peer p50 / p95 / p99 / maximum | 1,066.975 / 4,065.043 / 4,079.477 / 5,027.882 ms |
| Whole-fixture user / system CPU / wall time | 115.346 / 50.549 / 611.826 s |
| Mean CPU / peak RSS | 27.11% of one logical CPU / 374,882,304 bytes |

The default 30-second normal window collects 300,000 offers at this rate.
Ordinary traffic can occupy 95% of the 128 MiB segment cap. A filesystem
sample 22 seconds after spool creation found 127,033,897 informational segment
bytes with sequence zero still present. By 24 seconds the oldest informational
segment started at sequence 21,867. Bulk eviction had begun before the first
normal window opened. Intake also saturated during the run. All 165,049
refusals and 1,551,504 accepted IDs missing after drain appear in the loss
total. The slowest priority marker took 27.882 ms over five seconds.

#### Opening a bulk window when a batch accumulates

At `e32016043`, the configured batch size limited request contents. Only the
normal timer made bulk records eligible for delivery. The worker now also
opens a window through the current spool head after `batch_events` successful
appends since the last window. This uses the existing append counter, adds
no timer and leaves smaller bursts on their scheduled cadence. A failed
upload suspends early windows until an ACK confirms progress. Each window
uses the same priority selector, replay budget, pre-send sync, single
in-flight batch and durable ACK path.

The following consecutive 90-second trials used the same instrumented runner,
128 MiB cap, 10,000 offers/s, 30-second interval and 2,000/s reconnect budget.
Both accepted all 900,000 offers, with 10,000 offers in each second. The
fixture timestamps its first validated bulk workload ID at the peer. At every
10,000th offer it reads the worker's latest published loss and segment counts.
Peak sampled bytes include the cutoff snapshot and can miss peaks between samples.

| Measure | Timer only | Timer or full batch |
| --- | ---: | ---: |
| First bulk receipt from start of offers | 30.078 s | 0.141 s |
| First sample with a nonzero loss counter | 23 s | None |
| Peak sampled segment bytes | 127,473,296 | 2,852,450 |
| Unique workload receipts at cutoff / after drain | 428,867 / 648,488 | 899,000 / 900,000 |
| Missing offers / reported informational spool evictions | 251,512 / 251,512 | 0 / 0 |
| Cutoff snapshot, pending / segment bytes | 218,891 / 126,958,115 | 251 / 1,171,030 |
| Drain and graceful stop | 11.774 s | 0.233 s |
| Priority markers received / offered | 90 / 90 | 90 / 90 |
| Priority offer-to-peer p50 / p95 / maximum | 2,014.620 / 4,047.344 / 5,022.732 ms | 44.956 / 59.282 / 123.233 ms |
| Whole-fixture user / system CPU | 18.072 / 8.343 s | 20.070 / 6.984 s |
| Mean CPU / peak RSS | 25.94% / 362,807,296 bytes | 29.96% / 362,184,704 bytes |

Both runs reconciled missing offers, agent loss counters and emitted loss
reports exactly. Neither produced duplicate workload receipts, pending
records on reopen or spool errors.

The ten-minute repeat kept the same fixture settings. The peer received
every accepted ID after drain. All remaining losses occurred at intake.

| Measure | Timer or full batch, 600 s |
| --- | ---: |
| Offered / accepted / refused | 6,000,000 / 5,849,661 / 150,339 |
| Min–max offers per one-second bucket | 10,000–10,000 |
| First bulk receipt / first sample with a nonzero loss counter | 147 ms / 72 s |
| Unique workload receipts at cutoff / after drain | 5,848,654 / 5,849,661 |
| Cutoff snapshot, pending / segment bytes | 1 / 2,688,223 |
| Peak sampled segment bytes / drain and graceful stop | 4,694,336 / 0.410 s |
| Accepted IDs missing / reported informational spool evictions | 0 / 0 |
| Missing offers / agent counter / emitted loss total | 150,339 / 150,339 / 150,339 |
| Duplicate workload receipts / reopened records / spool errors | 0 / 0 / 0 |
| Priority markers offered / accepted / received | 600 / 600 / 600 |
| Priority offer-to-peer p50 / p95 / p99 / maximum | 40.266 / 110.963 / 1,588.827 / 4,285.613 ms |
| Whole-fixture user / system CPU / wall time | 137.350 / 47.001 / 600.472 s |
| Mean CPU / peak RSS | 30.70% of one logical CPU / 377,585,664 bytes |

Against the preceding six-million-offer trial, accepted IDs missing after
drain fell from 1,551,504 to zero. Total offer loss fell from 28.61% to
2.51%. The 128 MiB cap still applied. This measures local delivery to the
in-process mTLS peer. The cutoff receipt count and periodically published
spool snapshot are separate observations.
