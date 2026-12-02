# Golden-image and reference baselines

> **Educational-purpose disclaimer.** Palisade is an educational, personal-development project. It
> is not a replacement for commercial application control products and comes with no support or
> warranty. Do not rely on it to protect production systems. Community reference baselines are
> published strictly for lab, learning and reproducibility exercises: they carry no warranty of
> completeness, accuracy or security, and must never be trusted without independent verification.

A **baseline** ([#77](https://github.com/jusso-dev/palisade/issues/77),
[#481](https://github.com/jusso-dev/palisade/issues/481)) is a named, versioned, immutable
snapshot of file identities captured from a clean reference device, a sealed golden image, or an
offline scan. Each capture under a name creates the next version; stored entries are never
rewritten, and the baseline header records the SHA-256 digest of its sorted entries.

## Usage modes per group

A computer group selects how it uses its baseline:

- **`reference_only` (default).** Compares devices against the pinned capture for drift reporting
  and passes the agent-collected baseline's known-good hashes to the recommendation guardrails,
  lowering `G013` (`low_evidence`) from a hold to a warning when every file in a recommendation
  matches the group's reference image. No allow rules are compiled directly.
- **`trust_source`.** Compiles a verified, complete, agent-collected baseline into allow coverage
  for review and simulation: signed non-driver files with a publisher and PE version-resource
  product name fold into publisher-and-product rules, while drivers and remaining unsigned or
  unattributed files compile into chunked SHA-256 hash rules. Path rules are never emitted unless
  they pass the recommendation guardrails. Compilation reports rule counts and emits an explicit
  bloat warning when the hash remainder exceeds 10,000 distinct hashes. Publishing a compiled
  draft always remains a separate reviewed step.
- **`implicit`.** Device-local initial-scan baseline mode matching
  [#69](https://github.com/jusso-dev/palisade/issues/69): each device uses its own initial
  inventory snapshot as its baseline rather than sharing a group-pinned capture.

## Architecture validation

Captures and offline scans record the target CPU architecture (`arch`, normalised so `x86_64` and
`amd64` compare equal to `x64`, and `aarch64` compares equal to `arm64`). Assigning a baseline to
a group or evaluating a baseline against a device rejects architecture mismatches cleanly so an
`x64` image cannot be applied to an `arm64` group.

## Drift, execution-status mismatches and caching

Comparing a device inventory against a baseline reports `added`, `changed`, `missing` (when the
device inventory is complete) and `moved` files, together with `drift`, `weighted_drift` and
`risk_drift` metrics.

Each device drift result also records `exec_mismatch[]`, comparing per-device approved state
(from the reference baseline or the active policy evaluator) against observed execution state:

- **`executed_not_approved`**: a file ran or loaded on the device without approval (for example
  under audit mode).
- **`approved_but_blocked`**: an approved file was blocked on the device (for example due to a
  stale policy on the endpoint).

Per-device drift results can be maintained in an incremental drift cache that indexes the
reference baseline once and reconciles only the paths and hashes touched by each inventory delta
or execution update, avoiding full recomputation across large baselines.

## Review guardrail for imported or partial baselines

Proposals generated from an imported offline scan or a partial inventory are never
auto-approvable. They carry the dedicated guardrail `G020` (`unverified_baseline`), which has a
default severity and floor of `hold`. Tenants may raise `G020` to `block` in their guardrail
settings, and can never lower it below `hold`. The baseline recommendations endpoint reads the
tenant's saved recommendation profile for the default group. Pass `target_group=<group UUID>` to
preview another destination group's guardrails. A group without a saved profile uses the defaults.

## Signed baseline transfer

The server CLI uses the configured runtime database login and an explicit tenant for each
operation. Export signs the stored entry digest, baseline metadata and signing time with the
project's P-384 content key. Import verifies the v2 envelope against an independently pinned
SPKI public key and recomputes the entry digest before writing.

```sh
palisade-server -c server.toml baseline --tenant "$SOURCE_TENANT" export "$BASELINE_ID" \
  --key content.pk8 > baseline.signed.json
palisade-server -c server.toml baseline --tenant "$DESTINATION_TENANT" import baseline.signed.json \
  --public-key content.spki.der --by "$OPERATOR"
```

Import keeps the signed name and version. A conflict leaves the existing capture intact.
The receiving tenant gets a fresh ID, local importer and import time. Its source reference is
the SHA-256 of the exact envelope file. Imported entries lose publisher and volume/write
attestations, and the local entry digest reflects those changes. Proposals use offline-scan
confidence and require manual review under G020.

Existing stored captures remain readable. The library verifier still reads v1 community
reference signatures with a pinned publisher key. The CLI accepts v2 project content signatures.
For scanner-generated `.palscan` archives or raw offline inventories, use
`POST /dev/v1/baselines/import?name=...`.

## Reproducible community reference baselines

Community reference baselines are built from clean OS image roots with the deterministic builder
[`scripts/build-reference-baseline.py`](../../../../scripts/build-reference-baseline.py), which
uses only the Python standard library:

- Walks the image root in sorted order (skipping symbolic links), normalises paths with Palisade's
  baseline variables (`%system32%`, `%windir%`, `%programfiles%`, `%programdata%`), and applies
  the capture filter.
- Sorts and deduplicates entries by `(path, sha256)` and computes the canonical entry digest
  matching `palisade_server::baseline::digest`.
- Produces a `palisade.signed-baseline.v1` JSON envelope signed with RFC 8032 Ed25519 over
  Palisade's domain-separated signing payload.

Example reproducible build (pinning `--timestamp` and `--signing-key`):

```sh
python3 scripts/build-reference-baseline.py \
  --root /path/to/clean-image-root \
  --name "Stock OS Reference" \
  --version 1 \
  --os "Windows 11" \
  --os-build "26100" \
  --arch x64 \
  --timestamp 2026-01-01T00:00:00Z \
  --signing-key /path/to/ed25519-key.pem \
  --public-key-out reference-baseline.spki.der \
  --out reference-baseline.signed.json
```

Running the command twice against the same directory, timestamp and signing key produces
byte-for-byte identical output. Before importing any community reference baseline into a lab
server, verify its signature against the publisher's pinned public key (`SubjectPublicKeyInfo`
DER) out-of-band, or rebuild it locally from your own clean reference image and compare the
resulting entry digest.
