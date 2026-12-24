# Developing on Windows

The agent, the tray and the driver are Windows programs, and this guide sets up a Windows machine
to build and run them. Most other work does not need Windows; see [unix.md](unix.md).

> **Never enforce a policy on the machine you develop on.** Palisade is application control: a
> wrong policy in enforce mode can stop a machine from running its own tools. Run the agent in
> audit mode on a development machine. Test enforcement, drivers and test signing only in a
> virtual machine with a snapshot to roll back to.

## Tools

1. **The C++ build tools for Windows** (the MSVC toolchain and a Windows SDK). The Rust
   `*-pc-windows-msvc` targets link with them. In the build tools installer, select the C++ build
   tools workload, and add the **ARM64 build tools** component as well as x64, so you can build
   `aarch64-pc-windows-msvc` too. When rustup's installer offers to install the build tools for
   you, it installs only the x64 components; add ARM64 afterwards from the same installer.
2. **Rust**, through [rustup](https://rustup.rs). The first `cargo` command in the repository
   installs the toolchain pinned in `rust-toolchain.toml`, with its components and the
   `x86_64-pc-windows-msvc` and `aarch64-pc-windows-msvc` targets.
3. **Git**, which also provides the Bash the opt-in Git hooks use.
4. **WiX Toolset v4 or later**, only to build the MSI. The packaging work
   ([#22](https://github.com/jusso-dev/palisade/issues/22)) pins the version and its install
   command; `cargo xtask dist --msi` will say what is missing.
5. **The Windows Driver Kit** (optional), only for the kernel driver
   ([#8](https://github.com/jusso-dev/palisade/issues/8),
   [#110](https://github.com/jusso-dev/palisade/issues/110)). Today the driver crate is a
   placeholder that builds anywhere, and `cargo build` leaves it out. Install the Driver Kit that
   matches your SDK version when driver work starts.

Then, from the repository root:

```powershell
cargo build
cargo test --workspace
cargo xtask ci --fast        # the CI checks; see docs/ci.md for the extra tools
```

Build for ARM64 from an x64 machine with `cargo build --target aarch64-pc-windows-msvc`. Tests for
that target only run on an ARM64 machine; CI runs them natively on an ARM64 runner.

## Running the agent without installing it

The agent runs as a console program, in the foreground, without being installed as a service:

```powershell
cargo run -p palisade-agent -- --console --config dev.toml
```

(#29 calls this `palisade-agent run --foreground`; the flag is `--console`, as the
[agent README](../../crates/palisade-agent/README.md#running) describes.) It runs until Ctrl-C and
logs to standard error. A minimal `dev.toml` for a development machine:

```toml
# dev.toml: never enforce on a development machine.
fail_mode = "fail_open"
safe_mode_behaviour = "audit_only"

[log]
level = "debug"
```

The agent reads `%ProgramData%\Palisade\agent.toml` only when `--config` is not given, so an
explicit `--config` keeps your development settings separate from any installed agent.

Run the terminal as a standard user unless the code you are testing needs administrator rights.
Code that reads process tokens or other users' files will need them (#59), and the console
reports what it could not read.

The service mode, `--service`, only works when the service control manager starts the agent. The
installer registers it ([#57](https://github.com/jusso-dev/palisade/issues/57)); until then, test
the service code in a VM.

The install-time configuration can require encryption of policy files on this device.

```toml
[tamper]
config_read_level = 2

[policy]
signature_mode = "enforce"
reverify_interval_secs = 900
stale_after_secs = 604800
enforcement_strategy = "native_only"
```

Levels 0 and 1 permit a signed plaintext cache. Level 2 encrypts both retained generations and keeps their signatures available for verification. The service and administrative commands retain encryption after lowering the level. Use the enforcement strategy installed on the device. Under `native_only`, the installed Windows policy continues to enforce during emergency recovery. The agent rechecks its signed policy on Windows cache changes and at the configured interval. Development builds with `test-util` may select `warn` to show a notification when they accept an unverified policy. Production builds use `enforce` for install-time settings.

## Tracing

The agent writes structured logs to standard error in console mode. Raise the level with
`[log] level = "trace"` in the configuration file.

The agent will observe process starts through Event Tracing for Windows (ETW,
[#59](https://github.com/jusso-dev/palisade/issues/59)). To see the events it will consume, record
the kernel process provider yourself, from an elevated terminal:

```powershell
# Start a session for the kernel process provider (keyword 0x10: process start and stop).
logman create trace palisade-dev -p "{22FB2CD6-0E7B-422B-A0C7-2FAD1FD0E716}" 0x10 -o "$env:TEMP\palisade-dev.etl" -ets
# ... start some programs ...
logman stop palisade-dev -ets
tracerpt "$env:TEMP\palisade-dev.etl" -o "$env:TEMP\palisade-dev.xml" -of XML
```

Always stop the session when you are done: an ETW session keeps running, and writing, until it is
stopped or the machine restarts. `logman query -ets` lists the sessions that are running.

The OS's own application control logs (code integrity and the legacy rule collections) are read by
the agent in [#58](https://github.com/jusso-dev/palisade/issues/58), which lists their exact channel
names. Event Viewer shows them under the OS application logs.

## Test signing in a VM

Loading a driver you built yourself needs test signing. Turn it on **only in a VM**, never on
your main machine: test signing lets any test-signed driver load, which weakens the machine.

1. Make a VM with Secure Boot off (test signing cannot be turned on while it is on), and take a
   snapshot.
2. In the VM, from an elevated terminal: `bcdedit /set testsigning on`, then restart. The desktop
   shows a "Test Mode" watermark.
3. Sign the driver with a test certificate that only the VM trusts. The driver build
   ([#22](https://github.com/jusso-dev/palisade/issues/22)) and signing
   ([#24](https://github.com/jusso-dev/palisade/issues/24)) work describes this when the driver
   exists.
4. When you are done, `bcdedit /set testsigning off` and restart, or roll back to the snapshot.

The VM test harness ([#26](https://github.com/jusso-dev/palisade/issues/26)) automates VMs for
end-to-end tests.

## If a policy locks you out

An installed agent enforces: when the active policy's mode is `enforce`, it compiles the policy to
the OS's own code integrity policy and activates it, and the kernel then blocks what the policy
does not allow, whether or not the agent runs
([agent README](../../crates/palisade-agent/README.md#os-native-enforcement)). On a development
machine:

- **Audit mode only.** Every policy you deploy there uses mode `audit` (or `monitor`), never
  `enforce` ([#36](https://github.com/jusso-dev/palisade/issues/36)). To be sure, set
  `native = "off"` under `[policy]` in `agent.toml`: the agent then never deploys to the OS.
- **Enforce only in a VM with a snapshot.** If an enforce test goes wrong, roll back the snapshot.

### What the agent does by itself

A new enforcing policy is on trial. The agent brings the previous one back at once if the policy
blocks Palisade's own programs, blocks a file in the system folder, makes the OS start in audit mode
because a boot driver was blocked, or if the machine or agent starts three times without settling.
It also does so if it cannot reach the server within the trial (30 minutes, `native_soak_secs`). A
policy that would stop the machine or the agent is not deployed at all. A service that could not
start under the bad policy stays stopped after the rollback: start it, or restart the computer.
`pal agent health` says what happened, and which rules the OS cannot enforce.

What stays blocked is what the policy says: often a tool nobody wrote a rule for. PowerShell runs in
Constrained Language Mode, so scripts that use .NET directly fail in an administrator's shell too.

### Getting back in

From least to most drastic. All but the first need an elevated terminal.

1. **Change the policy.** Publish the same policy in `audit`. The agent takes the blocking policy
   away at its next check-in.
2. **Turn it off on the device.** Put `native = "off"` under `[policy]` in
   `%ProgramData%\Palisade\agent.toml` and restart the computer. The agent removes its policy as it
   starts, and deploys none until the line is gone.
3. **Remove it without a restart.** The agent puts its policy back within a minute, so it has to
   stop first, and an installed agent stops only with an unlock token from the server:

   ```powershell
   $agent = "$env:ProgramFiles\Palisade\palisade-agent.exe"
   & $agent --unlock-stop=<token>
   sc.exe stop PalisadeAgent       # Stop-Service asks for more rights than administrators have
   & $agent --remove-native-policy
   ```

   This removes Palisade's policies and no other. They come back when the agent starts, unless
   `native = "off"` is set.
4. **If the agent's program does not start**, set `native = "off"` as in step 2, delete Palisade's
   policy files, and restart the computer:

   ```powershell
   cd $env:SystemRoot\System32\CodeIntegrity\CiPolicies\Active
   findstr /m /r "p.a.l.i.s.a.d.e.-.a.g.e.n.t" *.cip | Remove-Item
   Restart-Computer
   ```

   `findstr` lists only the files with Palisade's mark. Leave the others: they are the OS's own.
5. **If no terminal starts**, restart into the Windows Recovery Environment (hold Shift while
   choosing Restart, or let the machine fail to start twice), open a command prompt and find the
   Windows drive, which is often not `C:` there. Do step 4 on that drive with `findstr` and `del`. A
   cloud VM has no recovery console. If the provider offers a serial console, log in there and do
   steps 2 to 4 in its command prompt, which the policy allows; otherwise attach the VM's disk to
   another VM. The [recovery runbook](../runbooks/native-ci-recovery.md) has the details.
6. **Roll back the VM**, if this happened in one.

Uninstalling removes the policy first, and stops if it cannot. A device the server revoked keeps its
policy until one of these is done ([ADR 0018](../adr/0018-fail-open-vs-fail-closed-defaults-revised.md)).

## Git hooks

Opt-in hooks check formatting, spelling, banned terms and the commit message before each commit.
They run under Git's Bash. Turn them on with `git config core.hooksPath .githooks`; see
[`.githooks/README.md`](../../.githooks/README.md).


## Offline policy diagnostics

Run `pal policy import <bundle>` from the installed CLI directory to verify and activate a signed policy for the enrolled tenant and group. The protected policy directory keeps the latest 512 import audit records in `import-audit.log` and five verified diagnostic generations in `history-<version>`. Startup recovery uses the authenticated active and previous generations.

Use `pal explain <file> --json` to evaluate a file and record its redacted trace. The agent expires traces after 24 hours. Directory sync results remain available on the device for seven days. Cloud-group scope evaluations apply the signed `group_cache_max_age_secs` freshness window of one to 24 hours. Set `group_resolution_offline` to `treat_as_not_member` to exclude cloud groups during disconnection. The default is `use_cache`. Groups from the process token remain authoritative for that token.

Run the policy-cache child-process interruption test on the Windows VM filesystem with `cargo test -p palisade-agent --lib terminating_the_writer_before_and_after_rename_recovers_a_verified_policy`. For the timing budget, use `cargo test --release -p palisade-agent --lib signed_activation_and_decision_latency_at_the_rule_limit -- --ignored --nocapture`. This measures 1,000 and 100,000 individually signed-policy rules. The policy model caps documents at 100,000 rules. The separate million-entry workload uses grouped hash predicates and runs with `cargo bench -p palisade-policy --features test-util --bench policy_eval -- policy_load/load_1m_hashset`.
