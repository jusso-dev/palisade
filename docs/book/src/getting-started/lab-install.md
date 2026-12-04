# Lab install

> **Only on machines you own and can throw away.** Palisade is educational software
> ([ADR 0014](../../../adr/0014-educational-scope-statement.md)).

## Build from source

You need [rustup](https://rustup.rs) and Git; the toolchain is pinned in `rust-toolchain.toml`.

```sh
git clone https://github.com/jusso-dev/palisade.git
cd palisade
cargo build --workspace --exclude palisade-driver
cargo test --workspace --exclude palisade-driver
```

The full build instructions, for Windows and other platforms, are in the
[README](../../../../README.md#building).

## Collect and replay a sample

On Linux or macOS, start a throwaway development server and enrol a simulated endpoint.
The command checks delivery and saves the server's event stream. It stops the server and
removes the lab credentials when it finishes. Give it a new filename each time.

```sh
cargo xtask e2e --events-out lab-events.jsonl
```

Replay those events against the minimal audit policy and a candidate that approves one tool.
The report shows the audit outcome, what enforcement would have done, and whether the
candidate changes that decision. The commands evaluate the policies locally.

```sh
cargo run --locked -p palisade-cli -- policy validate docs/examples/policies/minimal.yaml
cargo run --locked -p palisade-cli -- policy test --policy docs/examples/policies/minimal.yaml --candidate docs/examples/policies/lab-tool.yaml --events lab-events.jsonl
```

The sample contains five file decisions. The candidate allows the simulated example tool
by hash. The other four still hit the implicit deny in audit mode. Add `--json` for a
machine-readable comparison. The candidate contains one rule:

```yaml
{{#include ../../../examples/policies/lab-tool.yaml}}
```

## Inspect a telemetry export

Import the [sample CSV](../../../examples/simulation/lab-telemetry.csv) to inspect two synthetic
observations offline. The output lists the reported device, path, action and hash for each item.
It also counts rejected and skipped rows.

```sh
cargo run --locked -p palisade-cli -- discover import-csv docs/examples/simulation/lab-telemetry.csv --out discovery.json
```

Substitute your own export to inspect it. Use `--profile` with a JSON column mapping when your
export uses different headers. For native Windows event collection, see the
[Windows lab harness](../../../testing.md#windows-integration-harness).
