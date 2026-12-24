# Palisade

[![CI](https://github.com/jusso-dev/palisade/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/jusso-dev/palisade/actions/workflows/ci.yml)
[![Licence: Apache-2.0 OR MIT](https://img.shields.io/badge/licence-Apache--2.0%20OR%20MIT-blue.svg)](#license)

**An educational application allowlisting and application control project for Windows, written in Rust.**

Palisade explores how application control works end to end on Windows: deciding which programs, scripts and libraries may run, enforcing that with the operating system's own policy engines and an optional driver, explaining each decision, and managing policy centrally. It is written in Rust and built in public as a learning project.

> **About this project:** Palisade is a personal learning project that I've worked on for my own professional development, to understand how application control works end to end. It is **not** a replacement for enterprise products or enterprise support, and it should not be relied on to protect production environments. Use it to learn, experiment and explore.

> **Status: pre-alpha.** You can install a server, enrol Windows computers, and audit or block what they run from one console. That whole path was tested on Windows Server 2025 virtual machines in December 2026, with some [known gaps](#known-gaps). Anything may still change. Open work is in [GitHub Issues](https://github.com/jusso-dev/palisade/issues).

> **Palisade is an educational, personal-development project. It is not a replacement for commercial application control products and comes with no support or warranty. Do not rely on it to protect production systems.**

## What it explores

- **Allowlisting and denylisting** using hash, publisher/certificate, path, file attributes, parent process, trusted installer/updater and ownership rules
- **Native enforcement** by compiling Palisade policy to Windows' built-in application control policy formats, with an optional enforcement driver for gaps those formats can't cover
- **Script control**: PowerShell (Constrained Language Mode, signed scripts), JS/VBS/HTA/MSI/batch/Python and interpreter arguments
- **DLL, driver and packaged-app control**, including recommended block rules
- **Learning/audit mode**, file inventory, baselines and policy recommendations
- **Offline override codes** (OTP), temporary bypass and maintenance/install windows
- **Self-service requests and approvals**
- **Just-in-time elevation** without giving users local admin
- **Trusted developer workstations** with scoped, audited exemptions
- **Application containment**: limit what allowed apps can touch (files, registry, network, child processes)
- **Central management**: groups, policy inheritance, RBAC, multi-tenancy
- **REST API**, `pal` CLI, **policy-as-code** with GitOps and CI/CD gates
- **Audit logging and SIEM** export (syslog/CEF, HTTP event collectors, OTLP)
- **Australian Essential Eight** (ML1 to ML3) application control concepts and evidence reporting

## Architecture

Palisade enforces baseline allowlists through Windows' own Code Integrity / rule-collection engines ([ADR 0002](docs/adr/0002-enforcement-strategy.md)), augments them with an optional minifilter driver (`palisade-driver`) and script/containment controls, and separates its central server into two independent TLS surfaces (`Admin HTTPS :8443` and `Agent mTLS :8444`) backed by PostgreSQL 16 or later with two-role `FORCE ROW LEVEL SECURITY` tenant isolation. What administrators change is saved in PostgreSQL together with its audit record, so it survives a restart and applies on every replica ([ADR 0023](docs/adr/0023-management-state-storage.md)).

![Palisade End-to-End System Architecture](docs/architecture/diagrams/export/01-system-architecture.svg)

See the full 6-diagram suite in [docs/architecture/README.md](docs/architecture/README.md) (editable draw.io source in [docs/architecture/diagrams/](docs/architecture/diagrams/README.md)):

- [01 — End-to-End System Architecture](docs/architecture/diagrams/export/01-system-architecture.svg)
- [02 — Pre-Execution Enforcement, Script Control & Containment Pipeline](docs/architecture/diagrams/export/02-enforcement-and-containment.svg)
- [03 — Privilege Elevation Broker & Trusted Developer Workstations](docs/architecture/diagrams/export/03-elevation-and-developer-trust.svg)
- [04 — Policy-as-Code, Static Lint (52 Rules), Simulation & GitOps Rollout](docs/architecture/diagrams/export/04-policy-as-code-and-gitops.svg)
- [05 — STRIDE Threat Model & Trust Boundaries](docs/architecture/diagrams/export/05-stride-threat-model.svg)
- [06 — Application Control Bypass Attack Trees & Mitigations](docs/architecture/diagrams/export/06-bypass-attack-trees.svg)

## Security architecture & STRIDE threat model

Every trust boundary (`TB-01` to `TB-14`), STRIDE threat ID (`T-*`), and application control bypass attack tree (`AT-01` to `AT-19`) is tracked in [docs/security/threat-model.md](docs/security/threat-model.md) and linked directly from code mitigations and tests.

![Palisade STRIDE Threat Model and Trust Boundaries](docs/architecture/diagrams/export/05-stride-threat-model.svg)

![Application Control Bypass Attack Trees and Palisade Mitigations](docs/architecture/diagrams/export/06-bypass-attack-trees.svg)

## Console & end-to-end user journeys

Every console screen, browser CSRF login/logout flow, PQL search, hash-chained audit check, and REST workflow is exercised end to end by [`tools/e2e/user_journeys.mjs`](tools/e2e/user_journeys.mjs) (`./tools/e2e/run-local.sh`). See the complete 15-screen walkthrough in [docs/user-journeys.md](docs/user-journeys.md). The cloud hosting guide under [docs/](docs) shows a run on two Windows Server VMs, with desktop screenshots.

| Fleet Overview Dashboard | Execution Events & PQL Search |
|---|---|
| ![Fleet Overview Dashboard](docs/screenshots/02-dashboard.png) | ![Execution Events and PQL Search](docs/screenshots/07-events.png) |

| Approvals & Challenge/Response Workbench | Essential Eight Posture & ISM Controls |
|---|---|
| ![Approvals Workbench](docs/screenshots/08-approvals.png) | ![Essential Eight Posture](docs/screenshots/10-reports-e8.png) |

## Protect your first computer

Once the [server runs](#run-the-server), everything else happens in the console:

1. **Make a group** under **Computers, Groups**. New groups start in audit mode, which reports what a policy would block and blocks nothing.
2. **Enrol a computer** under **Computers, Enrol Computers**. Create a code, then run the command the page shows, as an administrator on the computer. It appears in the console within seconds:

   ```bat
   msiexec /i Palisade-x64.msi /qn SERVER_URL=https://palisade.example.com:8443 CA_PIN=sha256/... ENROLL_TOKEN=<code>
   ```

3. **Write a policy** under **Policies**, publish it, and assign it to the group. Each computer takes it within seconds.
4. **Look at the events.** **Events, Executions** lists what the policy would have blocked. Allow what people need, and publish again.
5. **Enforce.** Switch the group to Enforce. It asks for a readiness report or a reason. Later changes go out as [deployments](docs/architecture/console-fleet.md), to everybody at once or to a share of the computers first.

If a policy stops a computer from working or reaching the server, the agent puts the previous one back by itself, after 30 minutes at most. An enrolled agent cannot be stopped, upgraded or removed without a token from the computer's page. For a computer you cannot reach at all, see [recovering a locked-out machine](docs/dev/windows.md).

## Status by milestone

All planned milestones (M0 to M6) have core Rust implementations and automated tests on `main`. None of it is certified for production.

| Milestone | Scope | Status |
|---|---|---|
| [M0 Foundations](https://github.com/jusso-dev/palisade/milestone/1) | Workspace, CI, core policy model, threat model | Implemented |
| [M1 Audit & Inventory](https://github.com/jusso-dev/palisade/milestone/2) | Agent in audit mode, file inventory, event collection, learning mode | Implemented |
| [M2 Enforcement](https://github.com/jusso-dev/palisade/milestone/3) | Native Windows policy compilation and deployment, script and DLL control, offline override | Implemented |
| [M3 Central Management](https://github.com/jusso-dev/palisade/milestone/4) | Server, API, console, groups, approvals workflow, RBAC | Implemented |
| [M4 Elevation & Self-Service](https://github.com/jusso-dev/palisade/milestone/5) | Just-in-time elevation, user requests, trusted developer workflows | Implemented |
| [M5 Integrations & Policy-as-Code](https://github.com/jusso-dev/palisade/milestone/6) | SIEM, ITSM, identity, CLI, GitOps, CI/CD, PowerShell module | Implemented |
| [M6 Compliance & Advanced](https://github.com/jusso-dev/palisade/milestone/7) | Essential Eight reporting, application containment, minifilter driver, change control | Implemented |

### Known gaps

- **Tested on few systems.** Enrolment and enforcement were tested on virtual machines with Windows Server 2025 (x64) and Windows 11 Enterprise 25H2 (x64 and ARM64). Other versions, physical hardware and large fleets were not.
- **Some rules only audit.** Windows enforces rules by hash, publisher and path. It cannot enforce rules about the parent process, the command line, the user or the time of day. The computer's page says how many rules are not enforced, and `palisade-agent --status` lists each one with the reason. The optional driver that would cover them is not part of the installer.
- **A folder rule only works for a folder that ordinary users cannot write.** Windows ignores it otherwise, and Palisade does not tell you. On Windows 11, everybody signed in can write to a new folder under `C:\`. Use `C:\Program Files`, or remove that permission.
- **A program allowed only by its SHA-256 hash can be blocked the first time it runs** on a computer that has never seen the file. It is allowed a few seconds later, once the agent has read it.
- **Programs from the Windows vendor run from any folder**, because Windows itself needs them. Use the recommended block rules for the ones that can be misused.
- **The first file scan takes hours.** Until it ends, publisher rules only know the files seen so far. The scan uses little CPU, and stops while somebody works at the computer.
- **There is no signed release.** `main-snapshot` is an unsigned pre-release with the Windows agent packages. The server is built from source or as a container image.
- The [server README](crates/palisade-server/README.md#not-here-yet) lists what the server does not do yet.

## Try an audit run

On Linux or macOS, run these commands from the checkout with the pinned Rust toolchain.
The first command enrols a simulated endpoint with a temporary local server and saves the
events the server received. The second shows which file decisions change when you approve the example tool.

```sh
cargo xtask e2e --events-out lab-events.jsonl
cargo run --locked -p palisade-cli -- policy test --policy docs/examples/policies/minimal.yaml --candidate docs/examples/policies/lab-tool.yaml --events lab-events.jsonl
```

Choose a fresh output filename for each run. See the [lab guide](docs/book/src/getting-started/lab-install.md)
to compare a candidate policy or import your own CSV.

## Try the console

This starts the console on your own machine with sample computers, events and policies. Choose any password of 14 characters or more:

```sh
PALISADE_DEMO_USER=admin PALISADE_DEMO_PASSWORD='<your password>' \
  cargo run --locked -p palisade-server --example demo_console
```

It prints the address to open in Chrome, Edge or Firefox, and forgets everything when you stop it.

## Run the server

A real server needs PostgreSQL 16 or later. On the Linux host that runs both:

```sh
# Certificates, keys, secrets and a configuration that uses them. Prints the pin that agents check.
palisade-server init --out-dir /etc/palisade \
  --admin-host palisade.example.com --agent-host palisade.example.com
# The database, with one role for the schema and one for the server.
./deploy/scripts/bootstrap-postgres.sh --local \
  --owner-password-file /etc/palisade/secrets/db-owner.password \
  --runtime-password-file /etc/palisade/secrets/db-runtime.password
palisade-server migrate up --config /etc/palisade/server.toml
palisade-server create-admin --config /etc/palisade/server.toml \
  --username admin --email you@example.com --password-file admin.password
palisade-server serve --config /etc/palisade/server.toml
```

Sign in at `https://palisade.example.com:8443`. A systemd unit is in [`packaging/server`](packaging/server/palisade-server.service).

Back up `/etc/palisade`, and `secrets/management-kek.key` above all: it encrypts the secrets in the database, and the server does not start without it. Then move `tls/root-ca.key` to offline storage. The server never needs it.

| Where | Guide |
|---|---|
| A public cloud, with containers or on a Windows Server VM | The cloud hosting guide under [docs/](docs) |
| Your own Linux hosts, Kubernetes, or an air-gapped site | [docs/on-prem](docs/on-prem/README.md) |
| Every setting and command | [Server README](crates/palisade-server/README.md) |
| Agents on Windows | [docs/packaging.md](docs/packaging.md) |

## Building

The Cargo workspace holds one crate per component under `crates/`, plus `xtask` for repository checks. Each crate's README gives its purpose, allowed dependencies and platform support. Windows-only crates build as stubs on other platforms, so the whole workspace builds and tests anywhere.

You need [rustup](https://rustup.rs) and Git. The toolchain is pinned in `rust-toolchain.toml`, and rustup installs it on the first `cargo` command.

**Windows** (x64 or ARM64): install the C++ build tools when the rustup installer offers them, then:

```sh
cargo build --workspace --exclude palisade-driver
cargo test --workspace --exclude palisade-driver
```

The kernel driver itself needs the Windows Driver Kit and is built separately. Its decision logic is portable and has no kernel code, so `--workspace` without the exclusion also builds and tests anywhere ([driver README](crates/palisade-driver/README.md)).

**Linux and other desktop OS**:

```sh
cargo build            # the default members: every crate except the driver
cargo test --workspace
cargo xtask help       # repository checks
```

To type-check the Windows-only code from Linux or another desktop OS:

```sh
rustup target add x86_64-pc-windows-gnu
cargo check --workspace --all-targets --target x86_64-pc-windows-gnu
```

Every check CI runs, and how to run it locally: [docs/ci.md](docs/ci.md). Before opening a pull request, read [CONTRIBUTING.md](CONTRIBUTING.md).

## Documentation and project policies

The documentation site, <https://jusso-dev.github.io/palisade/>, brings all of these together with the concepts, the policy, event and CLI reference, and the Essential Eight mapping. It is built from this repository by `cargo xtask docs` ([docs/ci.md](docs/ci.md#documentation-site)).

- [CONTRIBUTING.md](CONTRIBUTING.md): development setup, coding standards, tests and pull requests
- [SECURITY.md](SECURITY.md): how to report a vulnerability privately
- [PRIVACY.md](PRIVACY.md): what data Palisade handles and where it can go
- [docs/code-signing-policy.md](docs/code-signing-policy.md): how releases are signed, and by whom
- [docs/architecture/README.md](docs/architecture/README.md): diagrams, and design notes such as [management state storage](docs/architecture/management-state-storage.md)
- [docs/security/threat-model.md](docs/security/threat-model.md): STRIDE threat model, attack trees and residual risks
- [SUPPORT.md](SUPPORT.md): where to ask questions, and what support to expect
- [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md): Contributor Covenant 2.1
- [docs/responsible-use.md](docs/responsible-use.md): Palisade is defensive; what contributions are not accepted
- [docs/ci.md](docs/ci.md): CI jobs and the runner policy
- [docs/testing.md](docs/testing.md): kinds of test, conventions, fuzzing, coverage and benchmarks
- [docs/workspace.md](docs/workspace.md): crate layout, dependency, unsafe-code and feature-flag rules
- [docs/dependencies.md](docs/dependencies.md): admitting dependencies, cargo-deny, cargo-audit, cargo-vet and the dependency report
- [docs/repo-settings.md](docs/repo-settings.md): the repository settings the project relies on
- [docs/NAMING.md](docs/NAMING.md): vendor-neutral terminology
- [docs/adr/](docs/adr/README.md): architecture decision records, and the process for proposing one

## Code signing policy

Free code signing provided by SignPath.io, certificate by SignPath Foundation.

Status: Palisade is applying to the [SignPath Foundation](https://signpath.org) programme. Until that is approved, no release file is signed with the SignPath Foundation certificate, and the `main-snapshot` pre-release is unsigned by design.

- **What is signed:** Palisade's own user-mode executables (`palisade-agent.exe`, `palisade-tray.exe`, `pal.exe`) and the x64 and ARM64 MSI packages, built from this repository in GitHub Actions. The optional kernel-mode driver and the Linux server binary are not covered.
- **Team roles:** committers, reviewers and approvers are [Justin Middler](https://github.com/jusso-dev) (the only maintainer). Some commits are co-authored with AI coding assistants and Dependabot, and Justin reviews and merges every change. Every signing request is approved manually. All team members use multi-factor authentication on GitHub and SignPath.
- **Privacy policy:** this program will not transfer any information to other networked systems unless specifically requested by the user or the person installing or operating it. Palisade has no telemetry. See [PRIVACY.md](PRIVACY.md).
- **System changes:** Palisade is an application control product, so installing it adds a Windows service and tray application, and its policy engine changes what may run when the operator turns on enforcement. It starts in audit mode, which blocks nothing. Uninstall it from Settings, Apps, or with `msiexec /x` (an enrolled agent needs the unlock token from its management server).

The full policy is in [docs/code-signing-policy.md](docs/code-signing-policy.md).

## Disclaimer

This software is provided as-is for educational purposes, without warranty of any kind. It is not a supported product, comes with no support commitment, and is not intended to replace commercial or enterprise security solutions.

## License

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or [MIT license](LICENSE-MIT), at your option.

Unless you explicitly state otherwise, any contribution intentionally submitted for inclusion in the work by you, as defined in the Apache-2.0 license, shall be dual licensed as above, without any additional terms or conditions.
