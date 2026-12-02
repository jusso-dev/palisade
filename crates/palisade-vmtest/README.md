# palisade-vmtest

Development-only Windows VM integration test harness (#26), kept outside every shipped Palisade binary. It provides the `VmBackend` abstraction, hypervisor drivers (Linux QEMU/KVM with ARM64 TCG fallback, Windows built-in hypervisor management, an optional desktop OS virtualization backend on ARM64 hosts, and a deterministic in-memory mock backend), unattended Windows image generation, the YAML scenario DSL validated against `schemas/vm/scenario.v1.json`, the Essential Eight file-type by location matrix runner, JUnit/Markdown/HTML reporting, and the test-only `pal-guest-helper` guest binary.

## Allowed dependencies

Workspace: `palisade-core` (for `Clock`, `UtcTime`, and `MonotonicTime`). No shipped product crate may depend on `palisade-vmtest`; only `xtask` links it to drive `cargo xtask vm`. Third-party: `boon`, `clap`, `ring`, `serde`, `serde_json`, `sha2`, `yaml-rust2`, and `zeroize`, all already vetted in `[workspace.dependencies]`.

## Platform support

Builds and runs unit and mock-backend tests on all platforms. Live hypervisor backends target Linux (QEMU/KVM and TCG), Windows (built-in hypervisor PowerShell management), and ARM64 desktop OS virtualization hosts. `pal-guest-helper` runs inside Windows guest VMs and also builds on Unix hosts for protocol testing.

## Feature flags

None.

## Stability

Internal test-only crate, not published and never linked into release artefacts. APIs, scenario fields, and report formats may change.
