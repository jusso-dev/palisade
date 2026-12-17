# Continuous integration

CI is defined in `.github/workflows/`. It runs on **GitHub-hosted runners
only**. Self-hosted runners, third-party runner services and cloud-managed
build or pipeline services are permanently prohibited: self-hosted runners on
a public repository can be taken over by pull requests from forks, and paid
build services have caused surprise bills. The `runner-guard` job enforces
this on every PR (see below). If a job cannot run on a hosted runner, it
becomes a documented local-only step; it is never moved to another runner
type.

## Workflows

### `ci.yml` (every pull request and every push to `main`)

Draft PRs run formatting, the naming scan, the runner guard and workflow lint.
To batch related work, push issue commits to one draft branch and mark the PR
ready for review when the batch is complete. That event starts the full suite
on the combined revision. Later pushes to a ready PR and pushes to `main` also
run the full suite. The four initial checks and the fuzz lockfile check must
pass before the platform matrices start. Converting a PR back to draft cancels
its superseded run. The `ci-ok` check is reserved for full runs.

| Job | Runners | What it runs |
|---|---|---|
| `fmt` | ubuntu-latest | `cargo fmt --all --check` |
| `clippy` | ubuntu-latest, windows-latest | `cargo clippy --workspace --all-targets --all-features --locked -- -D warnings`, then the same for `palisade-core` and `palisade-driver` with `--no-default-features` (the `no_std` build), and for `palisade-core` with `--no-default-features --features schema` (`no_std` with serde and JSON Schema support) |
| `test` | ubuntu-latest, macos-latest, windows-latest (x64), windows-11-arm (ARM64, native) | `cargo nextest run --workspace --all-features --locked --profile ci`, then the doctests with `cargo test --doc`, then `cargo xtask test-summary` (see [Test reports](#test-reports)) |
| `coverage` | ubuntu-latest, windows-latest | `cargo llvm-cov nextest --workspace --all-features --locked --profile ci --json --summary-only`, then `cargo xtask coverage-summary` (see [Coverage, fuzzing and benchmarks](#coverage-fuzzing-and-benchmarks)) |
| `coverage-gate` | ubuntu-latest | On PRs, `cargo xtask coverage-gate --base <base>`: `palisade-policy` line coverage at the PR's base commit and at the PR, measured in the same job; fails if it decreased (see [Coverage, fuzzing and benchmarks](#coverage-fuzzing-and-benchmarks)) |
| `snapshots` | ubuntu-latest | `cargo fetch --locked`, then offline (`CARGO_NET_OFFLINE=true`) `cargo insta test --check --unreferenced reject --all-features -p palisade-policy -p palisade-proto -p xtask`: every `insta` snapshot matches and none is unreferenced ([testing.md](testing.md#snapshot-tests)). cargo-insta has no `--locked`, so the locked fetch and the offline run stand in for it |
| `fixtures` | ubuntu-latest | `cargo xtask check-testdata` (no executable file in the repository that `testdata/manifest.txt` does not allow), then `cargo xtask golden` (the generated fixture corpus matches `testdata/golden/fixtures.txt`) ([testing.md](testing.md#the-fixture-corpus)) |
| `fuzz-locks` | ubuntu-latest | `cargo xtask check-fuzz-locks`: `cargo metadata --locked` on every `crates/*/fuzz/Cargo.toml`, so a stale fuzz lockfile fails in seconds |
| `fuzz` | ubuntu-latest, 6 shards | After `fuzz-locks`, `cargo xtask fuzz --shard I/6` in each of 6 parallel jobs: together, every cargo-fuzz target, seeded from the test fixtures, for 60 s each, on the pinned nightly |
| `bench` | ubuntu-latest | `cargo test --bench <name>` for every criterion bench: builds them and runs each benchmark once, without timing |
| `postgres` | ubuntu-latest | `cargo nextest run -p palisade-server --test postgres --locked --profile ci` against a Postgres 17 service container (official image, pinned by digest), with `PALISADE_TEST_DATABASE_ADMIN_URL` set. Elsewhere those tests skip themselves. `cargo xtask ci` runs this step only when that variable is set locally |
| `e2e` | ubuntu-latest | `cargo xtask e2e`: builds `palisade-server` and `palisade-agent` (with `test-util`), starts `palisade-server dev-server` on free loopback ports, runs `palisade-agent --simulate` against it, and checks that every simulated event reached the server's `events.jsonl` once, numbered without a gap, naming the enrolled device ([#334](https://github.com/jusso-dev/palisade/issues/334)). The two binaries are separate processes because the agent may not link the server (ADR 0003). Then `cargo xtask fleet smoke --count 5`: the fleet lab's hosted-runner smoke test, with five fake agents and mock VMs through `up`, `status`, `exec`, `console-check` and `down` ([fleet-lab.md](fleet-lab.md), [#240](https://github.com/jusso-dev/palisade/issues/240)). `cargo xtask ci` runs both on Linux and macOS |
| `msrv` | ubuntu-latest | `cargo +1.94.0 check --workspace --all-targets --all-features --locked`, after checking that the version matches `rust-version` in `Cargo.toml` |
| `docs` | ubuntu-latest | `cargo doc --workspace --no-deps --all-features --locked` with `RUSTDOCFLAGS=-D warnings` |
| `docs-book` | ubuntu-latest | `cargo xtask docs check`, then `cargo xtask docs build`: the documentation site, with every warning an error and every internal link checked (see [Documentation site](#documentation-site)) |
| `spelling` | ubuntu-latest | `typos` over the whole repository, with the accepted words in `_typos.toml` |
| `banned-terms` | ubuntu-latest | `cargo xtask check-banned-terms`: no vendor or product names anywhere ([NAMING.md](NAMING.md)) |
| `deps` | ubuntu-latest | `cargo xtask check-deps`, `cargo xtask check-manifests`, `cargo xtask check-unsafe`, `cargo deny --locked check` for the root workspace and for each fuzz workspace (with the root `deny.toml`), `cargo xtask audit` (cargo-audit over the root and every fuzz lockfile, with the ignores from `deny.toml`) |
| `supply-chain` | ubuntu-latest | `cargo vet --locked`, `cargo xtask check-supply-chain`, and on PRs `cargo xtask deps-report --base <base>` to the job summary ([dependencies.md](dependencies.md)) |
| `feature-powerset` | ubuntu-latest | `cargo hack check --each-feature --all-targets --locked` on the portable crates (`core`, `fileid`, `policy`, `proto`, `server`, `cli`, `console`) and `agent`, so the agent is also built without `test-util`, as a release build is |
| `runner-guard` | ubuntu-latest | `cargo xtask check-workflows` ([Runner and action policy](#runner-and-action-policy)), `cargo xtask adr lint` (ADR format and index, [docs/adr/PROCESS.md](adr/PROCESS.md#index-and-tooling)), and the tests of the snapshot script (`bash .github/scripts/main-snapshot.test.sh`) |
| `doc-checks` | ubuntu-latest | `cargo xtask threat-coverage`: the threat model's tables are complete and consistent, and every test, fuzz target and CI check it cites exists ([threat model](security/threat-model.md#keeping-it-current)) |
| `workflow-lint` | ubuntu-latest | `actionlint` (checksum-verified release) and `zizmor --offline` |
| `package` | windows-latest (x64), windows-11-arm (ARM64, native) | `cargo xtask dist --msi --sign none`, then the same with `--bump-patch`, then `packaging/wix/smoke-test.ps1`: install, upgrade, downgrade, repair and removal of the package on the runner ([packaging.md](packaging.md#tests-in-ci)); then `cargo xtask vm hosted`, the integration harness: install, enrol with a dev server, check in, upgrade, signed offline-scan import and simulation, protection hooks, the OS-file identity corpus against OS tooling and osquery (`cargo xtask gen-fileid-fixtures`, after `.github/scripts/install-osquery.ps1` unpacks a pinned, checksum-verified osquery), uninstall, with the reports in the job log and summary ([testing.md](testing.md#os-file-identity-corpus-331)) |
| `sign-test` | windows-latest | Code signing end to end with throwaway certificates made on the runner and deleted: `cargo xtask dist --msi --sign test-ca`, `cargo xtask release verify` of every signature including inside the packages, then `packaging/sign/ci-test.ps1` (the `pfx` signer with a canary password that must not appear in the output, and a signed package of unsigned executables that verification must reject). No secrets ([releasing.md](releasing.md#dry-run-on-pull-requests)) |
| `installed-package` | windows-latest | `cargo test -p palisade-fileid --features os-trust --test package_installed` with `PALISADE_INSTALL_TEST_PACKAGE=1`: packs and signs a test package with a throwaway self-signed certificate made on the runner, trusts it in the machine's TrustedPeople store, installs it, checks every user's package listing (stub flag and users), executable mapping and app execution alias resolution, then removes the package and the certificate. Then the `win::package_manager` unit tests. No secrets (#333) |
| `server-image` | ubuntu-latest | `cargo xtask dist` (the Linux server binary), `podman build` of `packaging/server/Containerfile`, and `palisade-server version` in the image |
| `Installed update (commit)`, `Installed update (rollback)` | windows-latest (x64) | Extra `installed-package` matrix entries on ready PRs labelled `installed-update-pilot`. Each runs one [signed installed self-update trial](testing.md#installed-self-update-health-and-rollback-66) on its own guest. |
| `ci-ok` | ubuntu-latest | Passes only if every job above succeeded |
| `snapshot-prepare`, `snapshot`, `snapshot-finish` | ubuntu-latest; windows-latest and windows-11-arm | Pushes to `main` only, after `ci-ok`: the [`main-snapshot`](#main-snapshot) pre-release |

The merge policy requires **`ci-ok`** and the `PR title` check below.
On ready PRs labelled `audit-enforce-pilot`, the x64 `installed-package` APPX job also runs the
[controlled-device Audit/Enforce trial](testing.md#controlled-device-auditenforce-parity-71).
On a full run, `ci-ok` depends on every validation job and fails if any
failed, was cancelled or was skipped. Add `ci-ok` as a required check in the
[`main` ruleset](repo-settings.md#branch-protection-for-main) to enforce it
on GitHub.
Requiring the one aggregate check, instead of each job by name, is how the
required set in #21 (fmt, both clippy runs, the tests, msrv, deps, docs and
runner-guard), and the coverage, fuzz and bench jobs from #25, is enforced:
a matrix job's check names change whenever the matrix does, and the
aggregate cannot be left out of date.

The `test` matrix runs the whole workspace on every runner. On Linux and the
other desktop OS that means the portable crates, plus the Windows-only crates
as stubs; Windows x64 and Windows ARM64 run everything natively. The issue's
`test-portable`, `test-windows-x64` and `test-windows-arm64` are the four
entries of this one matrix.

#### Test reports

nextest writes a JUnit report (`.config/nextest.toml`, profile `ci`) to
`target/nextest/ci/junit.xml`. The `Test summary` step runs even when the
tests fail, and `cargo xtask test-summary` turns the report into a table on
the job's summary page and one error annotation per failed test. Failure
names are escaped, so a test name cannot inject a workflow command. If the
tests did not build, there is no report, and the step only warns.

#### Coverage, fuzzing and benchmarks

Details and local commands are in [testing.md](testing.md).

- `coverage` runs the same nextest suite instrumented by cargo-llvm-cov, and
  `cargo xtask coverage-summary` writes line, function and region coverage
  per crate to the job summary. It is reported, not enforced: a crate below
  its target (80% lines for `palisade-policy` and `palisade-fileid`) gets a
  warning annotation and the job still passes.
- `coverage-gate` is the one coverage rule that is enforced (#25):
  `palisade-policy` line coverage must not decrease. On a pull request,
  `cargo xtask coverage-gate` runs `cargo llvm-cov nextest -p palisade-policy`
  at the PR's base commit (in a temporary git worktree) and at the PR, with
  `PROPTEST_RNG_SEED` fixed so property tests cover the same cases each time,
  and fails if the share of covered lines went down. Adding code at the same
  coverage ratio passes. Both numbers are in the job summary. Nothing is
  stored between runs: a baseline from `main` would need an artefact or a
  cache write from a pull request, and measuring the base again in the same
  job needs neither.
- `fuzz-locks` runs `cargo metadata --locked` on each fuzz workspace (found
  on disk, so a new one is checked before it is listed anywhere). A pull
  request that changes a dependency of a crate a fuzz workspace builds, even
  indirectly, must re-lock that workspace; this job says so in seconds, with
  the minimal re-lock command (`cargo metadata --manifest-path <dir>/Cargo.toml`,
  which upgrades nothing). The `fuzz` job waits for it.
- `fuzz` runs `cargo xtask fuzz` across eight parallel jobs. Shard `I`
  runs `cargo xtask fuzz --shard I/8` for a contiguous slice of targets in
  project order. Together the shards run every target exactly once. Each shard builds only the projects
  it has a target in, each from its fuzz workspace's committed `Cargo.lock`,
  seeds each corpus from the crate's synthetic fixtures, and runs each of
  its targets for 60 s. A crash, hang, leak or out-of-memory input fails
  that shard, and so `ci-ok`; the shards do not cancel each other
  (`fail-fast: false`), and each shard's summary shows each failing input up
  to 64 KiB as base64, with the command that reproduces it.

  Grouping adjacent targets reduces the number of cold workspace builds.
  Each shard has a 30-minute limit. A unit test in `xtask/src/fuzz.rs` limits
  each shard to five targets. To add shards, extend the matrix and update
  the denominator in `SHARD` to match.

  The nightly toolchain is pinned by date. cargo-fuzz has no prebuilt
  binary in the install action, so it is built from crates.io with
  `cargo install --locked` (`fallback: cargo-install`, which passes no
  token).
- `bench` builds every criterion bench and runs each benchmark once in test
  mode, so a bench that no longer builds or panics fails. Timings are not
  measured on shared runners. A unit test fails if a `benches/*.rs` file is
  not named in the job.

#### `main-snapshot`

Every push to `main` whose CI passed replaces the files of one rolling pre-release, tagged
`main-snapshot`, with that commit's unsigned packages (`<commit>.Palisade-<version>-x64.msi` and
`-arm64.msi`, where `<commit>` is the first 12 characters of the commit) and their `.msi.sha256`
checksums (#22). The release is marked as a pre-release, never as the latest release, and its
notes say the builds are unsigned, untested snapshots and not for production use, and name the
commit and the run. Every file name starts with its commit, so an upload never replaces another
commit's file: the previous set stays published until the new one is complete, and is then
removed, so there is only ever one set.

Only the three snapshot jobs have a write scope (`contents: write`, to edit the release and
move the tag), and they run only on `push` to `main`, never on pull requests, so fork code
never runs with it. `snapshot-prepare` creates the release on first use and marks it as being
updated, `snapshot` builds and uploads each architecture's package on its own runner, and
`snapshot-finish` checks that `main` still points at the commit (a re-run of an older run's
job keeps that run's commit, and must not publish over a newer snapshot; if `main` has moved
on, the job skips and succeeds, since a newer run publishes) and that all four
files are there, then points the tag at the commit, removes older files and writes the notes.
`snapshot-prepare` stops on any release lookup failure other than "not found", so an API error
never creates a release or moves the tag. The commands are in `.github/scripts/main-snapshot.sh`, which uses
the preinstalled `gh` CLI; its tests (`main-snapshot.test.sh`, a fake `gh`) run in
`runner-guard`. Pushes to `main` queue rather than cancel each other (`concurrency`), so two
snapshots never interleave.

The `snapshot` job builds the packages again instead of reusing the `package` job's: passing
files between jobs needs an artefact action, and none is on the allowlist (see below).
The packages are built from the same commit with the same command. Pull requests build and test
the packages in `package` and publish nothing.

### `release.yml` (pushed `v*` tags and ready PRs that change release tooling)

The release pipeline: `check-tag`, `build` (x64 and ARM64, natively), `server`, `sign` (the
approval-gated `release-signing` environment), `verify`, `provenance` and `publish`. Files move
between jobs through a draft release, using the preinstalled `gh`, because no artefact action is
allowed; the draft is published only after `verify` and `provenance` pass. `provenance` is the
only job that can mint an OIDC token, to sign the SBOM and build provenance attestations. Ready PRs that change
`release.yml`, `xtask/src/dist/`, `xtask/src/release/`, `xtask/src/sbom.rs`, `xtask/src/main.rs` or `packaging/` run `dry-run`: the
same build, signing with a throwaway test CA, packaging and verification, with no secrets, no
write access and no upload. Details: [releasing.md](releasing.md).

### `update-metadata.yml` (daily at 04:23 UTC, and on demand)

| Job | Runners | What it runs |
|---|---|---|
| `verify-attestations` | ubuntu-latest | `gh attestation verify` of the latest published release's packages: SLSA provenance and the CycloneDX SBOM attestation, signed by `release.yml` at the release tag, on GitHub-hosted runners only |
| `verify-sboms` | ubuntu-latest | Checks out the latest release tag and runs `cargo xtask release verify-sboms` on the published `*.cdx.json` files |
| `refresh-timestamp` | ubuntu-latest | Only when `TUF_TIMESTAMP_REFRESH_ENABLED` is `true`: refreshes and verifies the TUF `timestamp.json` role in the `release-signing` environment |
| `report` | ubuntu-latest | On failure, opens an issue titled "Nightly release attestation check is failing" with the `area:security` label, or comments on the open one |

With no published stable release yet, the verification jobs skip and pass. See
[releasing.md](releasing.md#tuf-update-metadata-chain-and-air-gapped-bundles).

### `reproducible.yml` (weekly on Wednesday at 05:41 UTC, and on demand)

| Job | Runners | What it runs |
|---|---|---|
| `compare` | ubuntu-latest, windows-latest | `cargo xtask dist` and `cargo xtask sbom` twice from one commit, removing `target/` in between, then `cargo xtask release compare-builds`: the SBOMs must match; the builds are compared with `--advisory` |

Advisory for now: a build difference is a warning annotation, not a failure. Packages are known
not to reproduce. See [packaging.md](packaging.md#reproducibility).

### `fuzz.yml` (weekly on Sunday at 04:41 UTC, and on demand)

| Job | Runners | What it runs |
|---|---|---|
| `fuzz` | ubuntu-latest | `cargo xtask fuzz --seconds 1800 --target <name>`, one job per target of every fuzz project (target names are unique, so the name selects the project) |
| `report` | ubuntu-latest | On failure, opens an issue titled "Scheduled fuzzing found a failure" with the `area:security` label, or comments on the open one |

Longer runs find what the 60 s PR run cannot. A unit test in
`xtask/src/fuzz.rs` keeps the matrix in step with the target list. Only
`report` has `issues: write`, and it runs no repository code. The failing
input is in the failed job's summary.

### `bench.yml` (weekly on Monday at 05:23 UTC, and on demand)

| Job | Runners | What it runs |
|---|---|---|
| `compare` | ubuntu-latest | `cargo xtask bench-compare --base <commit>`: every criterion bench at the base commit and at the head, in the same job, twice each, alternating, keeping each side's faster median; fails if any median is more than 10% slower with non-overlapping 95% confidence intervals |
| `windows-foreground` | windows-latest | Manual dispatch with `windows_foreground_only=true`. Measures a pinned reference agent and the candidate on the same runner. Fails if CPU, active launch p50/p95, or p99 working set regresses by more than 10%. |

The weekly run compares `main` with `main` a week earlier. Run it on demand
from the Actions tab for any branch, with `base` (default `main`) to compare
against. It is not part of PR CI: two full benchmark runs take longer than a
PR check should, and the result is only meaningful when both runs share a
runner, which is why the base is measured again each time instead of being
stored. The comparison table is in the job summary. See
[testing.md](testing.md#benchmarks).

### `pr-title.yml` (pull requests, including title edits)

| Job | Runners | What it runs |
|---|---|---|
| `PR title` | ubuntu-latest | `bash .github/scripts/check-pr-title.test.sh`, then `.github/scripts/check-pr-title.sh` on the pull request title |

Pull requests are squash-merged with the PR title as the commit message, so
the title must be a Conventional Commit ([CONTRIBUTING.md](../CONTRIBUTING.md#conventional-commits)).
This is a separate workflow because it reruns when the title is edited,
which should not rerun the whole build. The title reaches the script through
an environment variable, never by expression interpolation into the shell.
It is also a required check.

### `dco.yml` (pull requests)

| Job | Runners | What it runs |
|---|---|---|
| `DCO` | ubuntu-latest | `bash .github/scripts/check-dco.test.sh`, then `.github/scripts/check-dco.sh` on the pull request's base and head commits |

Fails if a commit in the pull request has no `Signed-off-by:` trailer from its
author ([CONTRIBUTING.md](../CONTRIBUTING.md#sign-off)). It is not a required
check yet ([repo-settings.md](repo-settings.md#dco-check)). The commit SHAs
reach the script through environment variables. It reruns when a pull
request's base branch changes (`edited`).

Dependabot authors its commits at a noreply address but signs them off as
`dependabot[bot] <support@github.com>`. When GitHub reports that Dependabot
opened the pull request, the workflow passes `--dependabot`, and the script
accepts that sign-off for commits authored at the bot's noreply address only.
The pull request author comes from GitHub, not from the commits, so a commit
that copies the bot's address gains nothing.

Pull requests opened by the repository owner pass with a notice and are not
checked ([CONTRIBUTING.md](../CONTRIBUTING.md#sign-off)). The workflow reads
GitHub's `author_association` for the pull request, which commits cannot
change. The checker's own tests still run on those pull requests.

### `labels.yml` (label and milestone changes, and on demand)

| Job | Runners | What it runs |
|---|---|---|
| `validate` | ubuntu-latest | `bash .github/scripts/sync-labels.test.sh`, then `.github/scripts/sync-labels.sh --validate` |
| `sync` | ubuntu-latest | `.github/scripts/sync-labels.sh --apply` on a push to `main`; `--check` (a dry run) on a manual run unless `apply` is ticked |

Runs on pull requests and pushes to `main` that change `.github/labels.yml`,
`.github/milestones.yml`, the issue templates, `dependabot.yml`, the sync
script or the workflow. `sync` never runs on a pull request, and is the only
job here with a write scope (`issues: write`, plus `contents: read` for the
checkout). Details:
[repo-settings.md](repo-settings.md#labels-and-milestones).

### `pages.yml` (every push to `main`, every release tag, and on demand)

| Job | Runners | What it runs |
|---|---|---|
| `publish` | ubuntu-latest | `cargo xtask docs check` and `docs build`, `cargo doc`, then `cargo xtask docs assemble` into a clone of `gh-pages`, a push, and a Pages build request. The only job with `contents: write` and `pages: write`; see [Publishing](#publishing) |

### `links.yml` (weekly on Monday at 05:29 UTC, and on demand)

| Job | Runners | What it runs |
|---|---|---|
| `links` | ubuntu-latest | `cargo xtask docs build`, then `lychee` over every link in the built book, external ones included |
| `report` | ubuntu-latest | On failure, opens an issue titled "Documentation site has broken external links" with the `area:infra` label, or comments on the open one |

### `devcontainer.yml` (weekly on Tuesday at 04:17 UTC, on demand, and on PRs that change `.devcontainer/`)

| Job | Runners | What it runs |
|---|---|---|
| `devcontainer` | ubuntu-latest | Builds `.devcontainer/` with `docker compose` (the image and its Postgres service, as a contributor gets them), then `cargo fetch --locked` and `cargo xtask ci --fast` inside the container. No secrets, read-only permissions |

It proves the dev container in a clean environment (#29): every tool `cargo xtask ci` needs is in
the image at CI's version, and the checks pass there. Building the image compiles every cargo
tool from source, so it does not run on every PR, only when the dev container or the workflow
changes. It is a separate file from `ci.yml`, whose commands `cargo xtask ci` mirrors, so it is
not part of that mirror. See [Developing on Linux](dev/unix.md#the-dev-container).

### `audit.yml` (daily at 03:17 UTC, and on demand)

Runs `cargo deny check advisories` and `cargo xtask audit` (cargo-audit with the same ignores) against `main`, for the root workspace and every fuzz workspace's lockfile. Both
also run on every ready PR (the `deps` job). A new advisory can affect `main`
without any change here, which is why this is also scheduled. On failure, a second job opens an issue titled "Scheduled advisory
audit is failing" with the `area:security` label, or comments on the open
one. That job, the `report` jobs in `fuzz.yml` and `links.yml`, and the `sync` job in
`labels.yml` are the only places with `issues: write`.

### Dependabot (`.github/dependabot.yml`)

Weekly updates for Cargo dependencies (the workspace, and each fuzz
workspace's own lockfile) and for the pinned action SHAs, with minor and
patch bumps grouped into one PR per manifest. Security updates are
opened as soon as an advisory is published. Dependabot PRs run the full CI
like any other PR, including `DCO`, cargo-deny, cargo-audit and cargo-vet, so
a bump of the root workspace merges only once the new version is audited or
exempted with a note ([dependencies.md](dependencies.md#cargo-vet)).
cargo-deny and cargo-audit also check each fuzz workspace's lockfile; cargo-vet
covers only the root workspace, so a fuzz-only bump is reviewed in its PR.
The fuzz crates are never shipped ([testing.md](testing.md#fuzzing)). They are labelled
`area:security` (Cargo) or `area:infra` (actions), because the label sync
deletes Dependabot's default labels.

## Documentation site

The book at <https://jusso-dev.github.io/palisade/> is built from the repository's own Markdown
(`docs/`, the root policy files and every crate README) by `cargo xtask docs`. `docs/book/` holds
only the book's configuration, theme, the pages that are new, and the generated reference.

| Command | What it does |
|---|---|
| `cargo xtask docs generate` | Regenerates `docs/book/src/reference/generated/`: the policy and event reference from `schemas/*/v1.json`, the CLI reference from each binary's `--help`, the crate map from the crate READMEs and `xtask/src/deps.rs`, and the reference and ADR lists in `SUMMARY.md`. Commit the result |
| `cargo xtask docs check` | Fails if a generated page or list is stale; if a `docs/**/*.md`, crate README or root Markdown file is not in the book; if a page has no single title, skips a heading level or has an image without alt text; if a policy example is inline instead of included from `docs/examples/policies/` (where `palisade-policy`'s `tests/yaml.rs` validates it), or an example there is not shown; if a `rust` block is untested and not marked `ignore`; or if the disclaimer is missing from the README or the theme |
| `cargo xtask docs build` | Stages the sources into `target/book-src` (repository links that are not chapters become links to GitHub; a broken one fails), runs `mdbook build` with every warning an error, renders every Mermaid diagram (a diagram that does not parse fails), checks every internal link and anchor with `lychee --offline`, and checks every page has the disclaimer banner. The site is in `target/book` |
| `cargo xtask docs serve [--port <n>] [--open]` | Stages the book as `docs build` does and serves it with `mdbook serve` at `http://127.0.0.1:3000/` (this machine only) until interrupted. mdBook rebuilds when the staged copy changes, not the repository sources, so run it again after editing a page. It writes to `target/book-serve` and checks no links: run `docs build` before pushing, as CI does |
| `cargo xtask docs assemble <dir> --version <name>` | Assembles the GitHub Pages tree: the book and the `cargo doc` API docs under `<dir>/<name>/` and `<dir>/<name>/api/rust/`, `versions.json` for the version switcher, and a root redirect to `latest/` |

`docs build` needs [mdBook](https://github.com/rust-lang/mdBook) 0.5.2,
[mdbook-mermaid-ssr](https://github.com/CommanderStorm/mdbook-mermaid-ssr) 0.3.0 with the
headless browser its README names (GitHub's Ubuntu runner image has one), and [lychee](https://github.com/lycheeverse/lychee)
0.24.2; it names any that is missing. Search is mdBook's built-in search.

Spelling is checked with [typos](https://github.com/crate-ci/typos) 1.52.2 over the whole
repository; `_typos.toml` lists the accepted words (British spellings, test vectors and
abbreviations). `cargo xtask check-banned-terms` fails on any commercial vendor or product name
in any file or path, matched as whole words in any letter case; the list is
`docs/banned-terms.txt`, which holds only SHA-256 digests ([NAMING.md](NAMING.md)).

### Publishing

`pages.yml` builds the site on every push to `main` (as `latest`) and on every release tag
`vX.Y.Z` (as `vX.Y`), and pushes it to the `gh-pages` branch. A push made with the
workflow's token does not start a Pages build, so the job then requests one through the REST
API. Its write permissions, `contents: write` for the push and `pages: write` for the build
request, are on that job only. It does not use the Pages deployment actions, which are not on
the [action allowlist](#runner-and-action-policy); GitHub Pages serves the branch instead. One-time setting for the maintainer, in [repo-settings.md](repo-settings.md#github-pages).

`links.yml` checks every external link in the built book once a week, and opens or updates an
issue when one is broken. Pull requests check internal links only (offline), so a third-party
site being down never fails a PR.

## Runner and action policy

`cargo xtask check-workflows` (the `runner-guard` job) checks every workflow
file against allowlists in `xtask/src/workflows.rs`:

- `runs-on` must be one of `ubuntu-latest`, `ubuntu-24.04`, `windows-latest`,
  `windows-2025`, `windows-11-arm`, `macos-latest`, `macos-15`. The only
  expression allowed is `${{ matrix.<key> }}`, and every value of that key
  must be an allowed label. Matrix keys are matched case-insensitively, as
  GitHub does, and a matrix or `include:` entry built from an expression
  fails. Label lists, runner groups, and labels read from inputs or variables
  fail.
- Every action is on the allowlist (`actions/attest`, `actions/checkout`,
  `Swatinem/rust-cache`, `taiki-e/install-action`) and pinned to a full 40-character commit SHA, with
  the version in a trailing comment. Container actions fail.
- No job calls a reusable workflow (`jobs.<id>.uses`), local or remote. None
  are needed yet.
- The workflow has a top-level `permissions:` block that is read-only:
  `read-all`, `{}`, or scopes set only to `read` or `none`. Jobs that need
  more ask for it themselves.
- `pull_request_target` is never used, so fork PRs never run with secrets or
  a write token.
- `actions/checkout` sets `persist-credentials: false`.
- `Swatinem/rust-cache` sets `save-if` exactly once (in any letter case, as
  the runner matches input names), to `false` or to the main-branch
  expression, so only `main` writes the cache (threat model T-ci-06).
- No file under `.github/` (workflows, scripts, issue templates, anything)
  names a cloud-managed build or pipeline service, in any letter case,
  anywhere in its text or its file name. The names are kept out of this
  repository ([NAMING.md](NAMING.md)), so the check stores only their SHA-256
  digests and compares the digest of every substring of the same length.

Because the check allowlists runners and actions rather than blocklisting
services, an unapproved build service fails by default. Adding a runner label
or an action is a reviewed change to `xtask/src/workflows.rs`.

Other hardening:

- Rust caches are written only from `main` (`save-if`, checked above), so PR
  builds, including forks, cannot poison them.
- Superseded PR runs are cancelled; pushes to `main` always finish.
- Every job has a `timeout-minutes` (30 for fast checks, 60 for coverage
  and fuzz jobs, 120 for the test matrix, and 150 for `package`, which
  also runs the integration harness).
- CI sets `CARGO_TERM_COLOR=always`, `CARGO_INCREMENTAL=0` and
  `RUST_BACKTRACE=1`.
- Every Cargo command uses `--locked`, so CI builds exactly `Cargo.lock`.
  Tools that run Cargo themselves and have no `--locked` (cargo-fuzz,
  cargo-insta) run offline after a `cargo fetch --locked`, which has the
  same effect: the lockfile cannot be re-resolved and nothing new is
  downloaded.

The workspace rules the `deps` and `feature-powerset` jobs enforce are described in
[workspace.md](workspace.md).

## Running the checks locally

The toolchain is pinned in `rust-toolchain.toml`, so rustup picks it up
automatically. One command runs every check in `ci.yml`, with the same
command lines:

```sh
cargo xtask ci          # everything, including coverage, fuzz, docs, the book, feature-powerset and msrv
cargo xtask ci --fast   # skips those slow steps, and the package, signing and server-image builds
```

It runs every step even after one fails, and lists the failed ones at the
end. Before it starts, it checks that the extra tools are installed
(cargo-nextest, cargo-deny, cargo-audit, cargo-vet, cargo-hack, typos, actionlint, zizmor and,
without `--fast`, cargo-llvm-cov, the fuzzing nightly with cargo-fuzz, mdBook, and the
MSRV toolchain), and prints the install command for
each one that is missing, at the version CI uses. Jobs that differ only by
runner run once, on your machine, and the `fuzz` job's shards run as one
`cargo xtask fuzz`, every target once. Steps whose job runs only on one OS run
only there: on Windows, `ci` builds both packages (the `package` job, without
its smoke test, which installs a service); on Linux, it builds the server
binary and image (the `server-image` job, with podman). Elsewhere they are
skipped with a note, and `--fast` skips them. A unit test in `xtask/src/ci.rs`
compares its steps with `ci.yml`, so the two cannot drift.

The same checks, one by one:

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets --all-features --locked -- -D warnings
cargo clippy -p palisade-core -p palisade-driver --no-default-features --all-targets --locked -- -D warnings
cargo clippy -p palisade-core --no-default-features --features schema --all-targets --locked -- -D warnings
cargo nextest run --workspace --all-features --locked --profile ci   # needs cargo-nextest 0.9
PALISADE_TEST_DATABASE_ADMIN_URL=postgres://postgres:<pw>@127.0.0.1:5432/postgres \
  cargo nextest run -p palisade-server --test postgres --locked --profile ci  # needs a disposable Postgres 16+
cargo test --workspace --all-features --locked --doc
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --all-features --locked
cargo xtask check-deps
cargo xtask check-manifests
cargo xtask check-unsafe
cargo xtask check-workflows
cargo xtask adr lint
cargo xtask threat-coverage
cargo xtask check-banned-terms
cargo xtask docs check
cargo xtask docs build             # needs mdbook 0.5.2, mdbook-mermaid-ssr 0.3.0, lychee 0.24.2
typos                              # needs typos 1.52.2
cargo deny --locked check          # needs cargo-deny 0.22
cargo deny --locked --manifest-path crates/palisade-agent/fuzz/Cargo.toml --config deny.toml check
cargo deny --locked --manifest-path crates/palisade-fileid/fuzz/Cargo.toml --config deny.toml check
cargo deny --locked --manifest-path crates/palisade-proto/fuzz/Cargo.toml --config deny.toml check
cargo deny --locked --manifest-path crates/palisade-policy/fuzz/Cargo.toml --config deny.toml check
cargo xtask audit                  # cargo-audit 0.23, with deny.toml's ignores
cargo vet --locked                 # needs cargo-vet 0.10
cargo xtask check-supply-chain
cargo xtask deps-report            # add --base origin/main to compare
cargo llvm-cov nextest --workspace --all-features --locked --profile ci \
  --json --summary-only --output-path target/llvm-cov-summary.json   # needs cargo-llvm-cov 0.9
cargo fetch --locked && CARGO_NET_OFFLINE=true \
  cargo insta test --check --unreferenced reject --all-features -p palisade-policy -p palisade-proto -p xtask  # cargo-insta 1.49
cargo xtask check-fuzz-locks
cargo xtask check-testdata
cargo xtask fixtures               # the corpus, into target/fixtures/
cargo xtask golden                 # --update to rewrite testdata/golden/fixtures.txt
cargo xtask coverage-gate --base origin/main   # cargo-llvm-cov and cargo-nextest
cargo xtask fuzz                   # needs nightly-2026-11-20 and cargo-fuzz 0.13
cargo test --workspace --all-features --locked --bench criterion_eval --bench hash_and_parse --bench simulate --bench policy_eval
cargo hack check --each-feature --all-targets --locked \
  -p palisade-core -p palisade-fileid -p palisade-policy \
  -p palisade-proto -p palisade-server -p palisade-cli \
  -p palisade-console -p palisade-agent                   # needs cargo-hack 0.6
actionlint -color && zizmor --offline .github/workflows
cargo +1.94.0 check --workspace --all-targets --all-features --locked
bash .github/scripts/check-pr-title.test.sh
bash .github/scripts/check-pr-title.sh "docs: example title"
bash .github/scripts/check-dco.test.sh
bash .github/scripts/check-dco.sh origin/main HEAD
bash .github/scripts/sync-labels.test.sh   # needs jq and yq v4
bash .github/scripts/sync-labels.sh --validate
bash .github/scripts/main-snapshot.test.sh
cargo xtask dist --msi --sign none --out target/dist/current   # Windows, needs the .NET runtime
cargo xtask dist --out target/dist/server                      # Linux x64
podman build --file packaging/server/Containerfile --tag palisade-server:ci target/dist/server
```

To check Windows-only code from Linux or another desktop OS:

```sh
rustup target add x86_64-pc-windows-gnu
cargo check --workspace --all-targets --target x86_64-pc-windows-gnu
```

`cargo test --workspace --all-features --locked` still works and runs the
same tests, without the JUnit report.

## Not run in CI yet

Each of these arrives with the work it depends on, and runs on GitHub-hosted
runners like everything else:

- Uploading reports as artefacts (the JUnit XML, the lcov coverage report,
  fuzz crash inputs, the dependency report) and posting summaries as PR
  comments. **These are not done, by policy, not by omission.** Artefacts
  need an action outside the allowlist, and comments need a write token on
  pull requests, which no workflow here is given. Every one of these is in
  the job summary instead: test results, the coverage table and the
  coverage gate, fuzz findings as base64 with a reproducer, the dependency
  report, and the benchmark comparison.
- The absolute performance budget of policy evaluation, with the benchmarks
  it is measured on (#42).
- The `vm-smoke` subset of the Windows VM harness (#26).
