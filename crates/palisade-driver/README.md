# palisade-driver

An optional Windows kernel minifilter for enforcement gaps the OS-native policy formats cannot cover.

**Status:** the kernel notification callbacks of [#111](https://github.com/jusso-dev/palisade/issues/111) (process creation, image load, thread creation, object handles and the optional registry callback) are implemented as a portable engine with Windows kernel bindings. The minifilter, its filter port and `DriverEntry` are [#110](https://github.com/jusso-dev/palisade/issues/110); the epic is [#8](https://github.com/jusso-dev/palisade/issues/8).

The crate has two layers:

- **The portable engine** (`context`, `ring`, `handle`, `registry`, `registration`, `engine`, `text`). Every decision the callbacks make: the bounded PID → `{start_key, image_file_id, verdict_rule, tags}` process context table (the start key defeats PID reuse), the lossy-on-overflow async ring with its dropped-events counter, process-create veto and `subsystem_processes`, image-load attribution (`image_loaded_without_verdict`, main-image mismatch), remote-thread and injection-origin detection, handle access-right stripping with the generic memory access rules and rate-limited `handle_access_stripped` records, agent-key registry protection, break-glass windows (E09), and registration order with reverse-order rollback. It has no `unsafe` code and no OS calls, and its unit and acceptance tests run on every platform.
- **The kernel bindings** (`kernel`, `wdk` feature, 64-bit Windows only, never in a test build). Thin callback shims that convert the OS structures into engine inputs and apply the engine's decisions. This is the only module that relaxes `unsafe_code` ([ADR 0011](../../docs/adr/0011-msrv-and-unsafe-code-policy.md)).

The image-load and thread callbacks never block; only process creation (through `CreationStatus`), handle creation (by stripping rights) and agent-key registry writes are refused. Blocking an image itself happens at section creation (#110).

## Allowed dependencies

`palisade-core` only, without its `std` feature. No third-party crates. The rules are enforced by `cargo xtask check-deps`.

## Platform support

The portable engine builds and is tested on every platform as a `no_std` library. The kernel bindings build only for 64-bit Windows with the `wdk` feature, and link only in the separate driver build against the Windows Driver Kit, so the crate is left out of the workspace `default-members`. Driver Verifier and VM acceptance runs are follow-up work.

## Feature flags

- `wdk`: the `kernel` module (kernel callback bindings). Off by default; ignored on other targets and in test builds.

## Stability

Unstable and not published. Anything may change.
