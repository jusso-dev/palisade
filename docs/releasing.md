# Releasing

How a Palisade release is cut, signed, checked and published (#24). Everything runs on
GitHub-hosted runners, from `.github/workflows/release.yml`, with the steps in
`cargo xtask release` and `cargo xtask sign`. Building the artefacts themselves is described in
[packaging.md](packaging.md).

**Until the maintainer has done the one-time setup in [Code signing](#code-signing), pushing a
release tag fails at its first job.** A release never produces unsigned packages. Pull requests
and `main` produce unsigned builds only, clearly marked as such: the `package` job's packages and
the [`main-snapshot`](ci.md#main-snapshot) pre-release.

## Versioning

- SemVer for the whole workspace, one version for every binary: `workspace.package.version` in
  the root `Cargo.toml`.
- Pre-releases are `-alpha.N`, `-beta.N` and `-rc.N`, and are published as GitHub pre-releases.
- Tags are `vX.Y.Z` or `vX.Y.Z-rc.N` (and so on), **annotated and signed** with SSH or GPG
  (`git tag -s`). `cargo xtask release check-tag` refuses a lightweight or unsigned tag, a name
  that is not a release version, and a tag whose commit's `Cargo.toml` has another version. In
  the release workflow it then verifies the signature cryptographically with `git tag -v`
  against the maintainer keys committed in `packaging/sign/allowed_tag_signers` (SSH, in
  `allowed_signers` format) and `packaging/sign/tag-signers.asc` (GPG), and fails if neither
  file is there.

## The pipeline

A pushed `v*` tag runs these jobs. Files move between jobs through a **draft** GitHub Release,
because no allowed action carries artefacts between jobs
([ci.md](ci.md#runner-and-action-policy)). Nobody sees a draft but maintainers, and it is
published only after `verify` passes.

| Job | Runner | Secrets | What it does |
|---|---|---|---|
| `check-tag` | ubuntu-latest | none | Checks the tag (above) and that `CHANGELOG.md` has its section, fails unless signing is configured, creates the draft |
| `build` | windows-latest (x64), windows-11-arm (ARM64) | none | `cargo xtask dist --locked` release builds, natively; uploads the unsigned executables, the symbols archive and the size report, warning about binaries more than 10% larger than in the previous release |
| `server` | ubuntu-latest | none | The Linux server binary |
| `sign` | windows-latest | `release-signing` environment | After a reviewer approves: signs every executable, builds each architecture's package from the **signed** executables (`dist --from`, which first checks they are this version's), signs each package, signs the [update manifests](#update-manifest), writes `SHA256SUMS` over the final files and signs it; replaces the unsigned files in the draft |
| `verify` | windows-latest (x64), windows-11-arm (ARM64) | none | Checks `SHA256SUMS`, then each architecture's package, on its own architecture's runner, and every executable **inside** it (unpacked with an administrative install) with the OS signing tool's default policy, every signature, SHA-256, and an RFC 3161 timestamp, and the architecture's [update manifest](#update-manifest) and the package it names. Any unsigned, invalid or untimestamped file fails the release |
| `provenance` | ubuntu-latest | none | Checks the SBOMs and attests build provenance and the SBOMs (#18, #226); see [Provenance](#provenance) |
| `publish` | ubuntu-latest | none | The `CHANGELOG.md` section as release notes, followed by the [code signing policy](code-signing-policy.md) section from `packaging/sign/release-notes-code-signing.md`, the pre-release flag for `-alpha`, `-beta` and `-rc`, and publishes the draft |

Only `check-tag`, `build`, `server`, `sign` and `publish` can write to releases
(`contents: write`), only `sign` sees a secret, only `provenance` can mint an OIDC token or
write attestations, and nothing in this workflow uses a cache. A test in
`xtask/src/release/mod.rs` keeps these rules: secrets only in the environment job, pull
requests run only the dry run, releases are always timestamped, publishing needs `verify`
and `provenance`, and only `provenance` attests, after `verify`.

A release contains:

- `Palisade-<version>-x64.msi` and `Palisade-<version>-arm64.msi`, signed, with signed
  executables inside;
- `palisade-<version>-x64-symbols.zip` and `palisade-<version>-arm64-symbols.zip`;
- `palisade-server-<version>-linux-x64`;
- `sizes-x64.json`, `sizes-arm64.json` and `sizes-linux-x64.json`, for the next release's size
  comparison;
- `palisade-<version>-x64.cdx.json`, `palisade-<version>-arm64.cdx.json` and
  `palisade-server-<version>-linux-x64.cdx.json`, the [SBOMs](#sbom);
- `palisade-<version>-x64-update.json` and `palisade-<version>-arm64-update.json`, the signed
  [update manifests](#update-manifest), for release versions once their key is set up;
- `SHA256SUMS` and `SHA256SUMS.sig`, covering every file above.

Every file also has a [build provenance attestation](#build-provenance) on GitHub.

### Dry run on pull requests

A pull request that changes `release.yml`, `xtask/src/dist/`, `xtask/src/release/`,
`xtask/src/sbom.rs` or `packaging/` runs the `dry-run` job instead: the same build, signed with a throwaway test CA
created on the runner, packaged, signed again, every signature verified (timestamps aside, as
there is no timestamp server in a test), the SBOMs written, and the checksums written and
checked, with `release provenance` over the result. It has no secrets, no environment, no write
access and uploads nothing, and it attests nothing: attestations need an OIDC token, which only
the tag run's `provenance` job gets.

In addition, CI's `sign-test` job ([ci.md](ci.md)) runs on every pull request: the test-CA build
and verification, the `pfx` signer with a throwaway PFX whose password is a canary that must not
appear in the output, and a signed package of unsigned executables, which `release verify` must
reject.

## Code signing

Signing is pluggable (`cargo xtask sign --signer <kind>`, `xtask/src/release/sign.rs`). Every
signer signs PE files and packages in place with a SHA-256 file digest and an RFC 3161 timestamp,
and verifies them.

| Signer | Used by | Key material |
|---|---|---|
| `none` | Pull request and `main` builds | None: logs what it would sign |
| `test-ca` | CI tests and the release dry run | A throwaway root CA and leaf made on the runner and deleted; its signatures are trusted only where its root was installed |
| `pfx` | Releases | A PKCS#12 file with its password, from the `release-signing` environment |
| `cloud-hsm` | Releases | A remote signing service, through a command template; the key never leaves the service |

There is no publicly trusted code-signing certificate yet. That is the one step only the
maintainer can do; everything else is in place.

### Hardware-token vs cloud-HSM code signing

Publicly trusted code-signing certificate authorities require private keys to be generated and
kept inside FIPS-compliant hardware rather than exportable software files. Organisations choosing
a signing backend typically compare two models:

| Option | Operational model | Pros | Cons |
|---|---|---|---|
| **Hardware security token (USB HSM / smart card)** | Private key generated on a physical token held by the maintainer; signing runs on an operator-attended machine or offline ceremony | One-time hardware purchase, no recurring HSM hosting fee, physical possession required for every signature | Cannot run unattended on GitHub-hosted runners; requires manual signing or shipping artefacts to a maintainer workstation |
| **Remote signing service / cloud HSM** | Private key generated inside a managed HSM; CI invokes the signing client through `PALISADE_SIGN_COMMAND` (`--signer cloud-hsm`) after environment approval | Works directly from GitHub-hosted runners with audit logs, role-based access control, and no private key material on the runner | Recurring monthly HSM and certificate-subscription fees plus cloud identity configuration |

**Educational cost note:** Palisade is a personal, educational project (ADR 0014). Both publicly
trusted code-signing certificates on hardware tokens and managed cloud-HSM signing services carry
ongoing commercial identity-verification and hosting costs (typically hundreds of dollars per year
and up) that are out of scope for an unfunded educational repository. The release pipeline therefore
keeps the signing interface pluggable (`test-ca` in CI dry runs, `pfx` for internal enterprise CAs,
and `cloud-hsm` for managed HSMs) without bundling or requiring a paid subscription.

### Enterprise and kernel-mode driver signing

The optional kernel-mode driver (`palisade-driver`) is governed by stricter OS loader rules than
user-mode executables and MSI packages:

- **Publicly distributed kernel drivers** require an Extended Validation (EV) / hardware-backed
  code-signing identity enrolled in the OS hardware developer portal so the driver package can be
  countersigned via OS kernel-mode attestation signing or formal hardware certification testing.
- **Internal enterprise deployments** can sign drivers with an internal enterprise CA whose root
  and code-signing policy are deployed to managed endpoints through OS code-integrity policy
  (SIPolicy), avoiding external submission for private fleets.
- **Development and CI testing** uses isolated disposable VMs with test-signing enabled and a
  throwaway per-run test CA (`test-ca`), never installing test roots on production hosts.

### What the maintainer sets up

1. **A code-signing certificate.** Either:
   - an **Authenticode code-signing certificate** (the "code signing" extended key usage,
     1.3.6.1.5.5.7.3.3) from a publicly trusted certificate authority, with its private key, as
     a password-protected PKCS#12 (`.pfx`) file, for the `pfx` signer. Current CA rules require
     such keys to be generated and kept on hardware, so a PFX export is often only possible
     for an internal enterprise CA; or
   - a **remote signing service or HSM** that signs files through a command-line client, for
     the `cloud-hsm` signer.

   An educational project may not have either. Without a publicly trusted certificate, the OS
   download-reputation check warns when the package is downloaded. That is an accepted
   limitation; it does not change what `verify` checks.

2. **The `release-signing` environment** (Settings → Environments → New environment):
   - **Required reviewers**: the maintainer (and any co-maintainer). Prevent self-review if
     there is more than one.
   - **Wait timer**: for example 5 minutes, so a mistaken tag can be cancelled.
   - **Deployment branches and tags**: *Selected branches and tags*, with the tag rule `v*`
     only. No branch can deploy to it.

   With `gh`:

   ```sh
   gh api -X PUT repos/jusso-dev/palisade/environments/release-signing --input - <<'EOF'
   {
     "wait_timer": 5,
     "prevent_self_review": false,
     "reviewers": [{ "type": "User", "id": <maintainer user id> }],
     "deployment_branch_policy": { "protected_branches": false, "custom_branch_policies": true }
   }
   EOF
   gh api -X POST repos/jusso-dev/palisade/environments/release-signing/deployment-branch-policies \
     -f name='v*' -f type=tag
   ```

3. **Environment secrets** (in `release-signing`, never repository secrets):

   | Secret | Signer | Value |
   |---|---|---|
   | `PALISADE_SIGN_PFX_BASE64` | `pfx` | The `.pfx` file, base64-encoded (`base64 -w0 signing.pfx`) |
   | `PALISADE_SIGN_PFX_PASSWORD` | `pfx` | Its password |
   | `PALISADE_SIGN_COMMAND` | `cloud-hsm` | The client command that signs one file in place, with `{file}` where the path goes, for example `remote-sign --profile palisade --digest sha256 --timestamp {file}`. It is split on spaces and run without a shell. The client reads its own credentials from further environment secrets, which the maintainer adds to the `sign` job's `env` |
   | `RELEASE_CHECKSUM_KEY` | all | The Ed25519 SSH private key that signs `SHA256SUMS` ([below](#checksum-signing-key)) |
   | `PALISADE_UPDATE_SIGNING_KEY` | all | The base64 PKCS#8 P-384 `update-signing` key that signs the [update manifests](#update-manifest) |

4. **Repository variables** (Settings → Variables; not secret):

   | Variable | Value |
   |---|---|
   | `RELEASE_SIGNER` | `pfx` or `cloud-hsm`. Until it is set, `check-tag` fails every release tag with "Signing not configured" |
   | `RELEASE_TSA_URLS` | One or more RFC 3161 timestamp server URLs, separated by spaces, tried in order. Use the certificate authority's own server first |

5. **Protect `v*` tags** with a tag ruleset, so only the maintainer can create, move or delete
   release tags:

   ```sh
   gh api -X POST repos/jusso-dev/palisade/rulesets --input - <<'EOF'
   {
     "name": "release tags",
     "target": "tag",
     "enforcement": "active",
     "conditions": { "ref_name": { "include": ["refs/tags/v*"], "exclude": [] } },
     "rules": [{ "type": "creation" }, { "type": "update" }, { "type": "deletion" }, { "type": "required_signatures" }],
     "bypass_actors": [{ "actor_id": 5, "actor_type": "RepositoryRole", "bypass_mode": "always" }]
   }
   EOF
   ```

   This stops anyone but the maintainer creating, moving or deleting a `v*` tag. It does not
   check tag signatures (the signatures rule covers commits, and the maintainer bypasses
   creation); the release workflow does that against the committed keys (below).

6. **Commit the keys that may sign release tags and checksums**, in a pull request:
   - `packaging/sign/allowed_tag_signers`: one line per SSH key that may sign tags,
     `<email> namespaces="git" <public key>` (`git config gpg.ssh.allowedSignersFile` format); or
     `packaging/sign/tag-signers.asc`: the armoured public GPG keys that may sign tags.
   - `packaging/sign/update-signing.pem`: the public half of `PALISADE_UPDATE_SIGNING_KEY`
     ([Update manifest](#update-manifest)). Releases sign update manifests once it is there.
   - `packaging/sign/release-checksum.pub`: the public half of `RELEASE_CHECKSUM_KEY`
     ([below](#checksum-signing-key)). `verify` checks `SHA256SUMS.sig` against it and fails if
     it is missing.

### How secrets are handled

- They exist only in the `release-signing` environment, which only `v*` tags can use and a
  reviewer must approve. Pull request workflows never see them (`pull_request` runs get no
  secrets from environments they cannot deploy to, and this one has a tag-only policy).
- They are passed to `cargo xtask sign` in the environment, never on a command line. The PFX is
  written to a temporary folder only the job's user can read, imported into that user's
  certificate store for one signature, then removed from the store and deleted in a `finally`
  block, whatever happens. The signing tool only ever gets the certificate thumbprint.
- `cargo xtask sign` replaces any secret value in the signing tool's output with `***` before
  printing it, on top of GitHub's own masking of secrets. No signing step uses `set -x`.
- The checksum key is written to a mode-600 file under the runner's temporary folder and
  removed by a `trap` on exit. A final `always()` step removes the signing work folders.
- The `sign-test` job proves this with a canary: it signs with a throwaway PFX whose password is
  a random value, and fails if that value, or the PFX, appears in the output.

### Key rotation

1. Obtain the new certificate (or service key) before the old one expires.
2. Replace the environment secrets. Releases signed with the old certificate stay valid: every
   signature is timestamped, so it outlives the certificate.
3. If a key may have been exposed, revoke the certificate with the CA first, then rotate, then
   follow [Yanking](#yanking) for any release signed after the possible exposure.
4. Rotate `RELEASE_CHECKSUM_KEY` the same way and publish the new public key in this file.
   Pinning the publisher certificate in the agent, and dual-signing during rollover, are #226;
   key management as a whole is #18.

### Checksum signing key

`SHA256SUMS.sig` is an SSH signature (`ssh-keygen -Y sign`, namespace `palisade-release`) made
with an Ed25519 key held as `RELEASE_CHECKSUM_KEY`. Create it once:

```sh
ssh-keygen -t ed25519 -N '' -C 'palisade-release' -f palisade-release
# Secret: the contents of palisade-release.
# Public key: commit palisade-release.pub as packaging/sign/release-checksum.pub.
```

To check a download, here `Palisade-0.2.0-x64.msi`: the signature first, and only then that
exact file's line in the checksums, compared as a literal name (`grep .` fails if the file is
not listed).

```sh
file=Palisade-0.2.0-x64.msi
echo "palisade-release $(cat release-checksum.pub)" > allowed_signers
ssh-keygen -Y verify -f allowed_signers -I palisade-release -n palisade-release \
  -s SHA256SUMS.sig < SHA256SUMS \
  && FILE="$file" awk 'substr($0, 65, 2) == "  " && substr($0, 67) == ENVIRON["FILE"]' SHA256SUMS \
     | grep . | sha256sum --check --strict - \
  && echo "$file is verified"
```

Install it only if the last line prints. `release-checksum.pub` is
`packaging/sign/release-checksum.pub` in the repository, once the maintainer has committed it.

### Update manifest

Each release version (not `-alpha`, `-beta` or `-rc`: the agent updates only to releases)
carries `palisade-<version>-x64-update.json` and `palisade-<version>-arm64-update.json`. These
are the signed manifests the agent's self-update (#66) checks before it installs anything, in
the one format `palisade_proto::update` defines (`SignedManifest` around an `UpdateManifest`).
Each names its package by version and architecture, with its exact size, SHA-256 and SHA-512,
the channel (`stable` unless `--channel` says otherwise), `min_from_version`, whether a
restart is needed, the release notes URL, the issue and expiry times (7 days), and a
`manifest_version`. The `manifest_version` is the signing time in seconds, so it rises with
every signing, re-runs included.

The manifests are signed with an `update-signing` key (ECDSA P-384, ADR 0008) in the
`palisade-update-v1` domain. Only the release pipeline holds that key; the server never does
(threat model AC-08). The `sign` job writes and signs them after the packages are signed and
before `SHA256SUMS` is written, so the checksum signature and the build provenance cover them
too. `verify` then checks each architecture's manifest and the package it names.

The agent accepts a manifest only when (`SignedManifest::verify`, in this order): the
envelope is at most 64 KiB and parses strictly (unknown or duplicate fields refused); a
threshold of the update root's keys signed it, and no listed key's signature is bad; the
payload parses strictly; it is inside its `issued_at`/`expires_at` window (freeze protection);
and its `manifest_version` is not below the last one the agent accepted, nor the same version
with different bytes (rollback and replay protection). It then installs only a package whose
size, SHA-256 and SHA-512 all match (`UpdateManifest::check_package`). The update root, the
key list and threshold, is named by the trust set's update-root pointer; until a trust set
carries one, agents install nothing.

**One-time setup.** Until it is done, releases ship without update manifests and the `sign`
job warns. After it is done, a missing key fails the release.

```sh
cargo run -p palisade-cli -- update keygen --private update-signing.b64 --public update-signing.pem
# Secret: the contents of update-signing.b64, as PALISADE_UPDATE_SIGNING_KEY in the
#         release-signing environment (never a repository secret). Keep an offline backup;
#         delete the file.
# Public key: commit update-signing.pem as packaging/sign/update-signing.pem.
```

A P-384 PKCS#8 key from another tool works too: `openssl genpkey -algorithm EC -pkeyopt
ec_paramgen_curve:P-384 -outform DER | base64`.

To check a download, with the committed public key:

```sh
pal update verify palisade-0.2.0-x64-update.json --key update-signing.pem
```

This checks the signature and expiry, and the package the manifest names if it is in the same
folder. Add `--require-all` to fail if the package is missing. With several `--key` files,
`--threshold` sets how many must have signed.

### TUF update metadata chain and air-gapped bundles

In addition to the single-file release manifests above, `palisade_proto::update::tuf` and
`palisade-cli` implement the full four-role TUF-style update metadata chain
([ADR 0020](adr/0020-tuf-update-metadata-and-release-signing.md), #226):

| Role | Signing model | Lifetime | What it protects |
|---|---|---|---|
| `root` | Offline threshold (default 2-of-3 maintainer keys, ECDSA P-384 or Ed25519) | Long-lived (e.g. 1 year) | Delegates keys/thresholds for all four roles and carries optional Authenticode publisher SPKI pins; rotates consecutively (`v1 -> v2 -> ...`) requiring both old and new root thresholds |
| `targets` | Release targets key(s) | Medium (e.g. 30 days) | Lists artefact name, exact length, SHA-256, SHA-512, version, platform (`windows-x64`, `windows-arm64`), channel (`stable`, `beta`, `canary`), `min_from_version`, and optional `allow_downgrade` |
| `snapshot` | Snapshot key(s) | Short/medium (e.g. 14 days) | Pins exact `targets` version, length, and SHA-256 (mix-and-match protection) |
| `timestamp` | Online timestamp key | Short-lived (default 7 days) | Pins exact `snapshot` version, length, and SHA-256 (freeze protection); expiry refuses updates while enforcement continues and raises `update.metadata_stale` |

Every role enforces a strict per-role byte cap before JSON parsing (endless-data protection),
monotonic version numbers and equivocation checks across all four roles (rollback protection), and
role-separated signing prefixes under `Domain::Update`. Downgrades require **both**
`allow_downgrade: true` in the signed `targets` entry and a verified `#222` unlock token carrying
`Operation::Downgrade`.

To initialize, refresh, verify, or export an air-gapped TUF bundle for an untrusted mirror or
relay:

```sh
# Generate keys (ECDSA P-384 default, or --algorithm ed25519)
pal update keygen --private root-1.b64 --public root-1.pem

# Initialize a TUF repository with 2-of-3 root keys and an Authenticode publisher SPKI pin
pal update tuf-init --out tuf-repo --packages-dir dist --version 0.2.0 \
  --root-threshold 2 --root-key root-1.b64 --root-key root-2.b64 --root-key root-3.b64 \
  --targets-key targets.b64 --snapshot-key snapshot.b64 --timestamp-key timestamp.b64 \
  --publisher-spki <64-hex-spki-sha256>

# Refresh the short-lived 7-day timestamp role (reads PALISADE_TUF_TIMESTAMP_KEY from env)
pal update tuf-refresh tuf-repo --expires-days 7

# Verify the repository chain and target artefacts against an independently trusted root
pal update tuf-verify tuf-repo --trusted-root 1.root.json --require-all

# Export a verified bundle for an untrusted air-gapped mirror or relay
pal update bundle export --repo tuf-repo --trusted-root 1.root.json \
  --out airgap-bundle --channel stable --require-all
```

`.github/workflows/update-metadata.yml` runs daily on `ubuntu-latest` to re-verify the latest
published release's SLSA provenance and CycloneDX SBOM attestations, regenerates its SBOMs from
the tag and compares them byte for byte (`cargo xtask release verify-sboms`), and optionally refreshes the
short-lived TUF `timestamp.json` role when `TUF_TIMESTAMP_REFRESH_ENABLED=true` is configured in
the `release-signing` environment.

### Stage releases on the development server

Run `palisade-server dev-server DIR --update-source updates.toml` to exercise
rollout creation and mTLS downloads with signed release files. Keep the TOML
under operator control. Set the root version and digest from the trusted update
root pointer and the manifest digest from verified release checksums. Paths
resolve relative to the TOML file.

```toml
root = "update-root.json"
root_version = 1
root_sha256 = "<64 hex digits>"

[[release]]
manifest = "palisade-0.2.0-x64-update.json"
manifest_sha256 = "<64 hex digits>"
package = "Palisade-0.2.0-x64.msi"
```

Add one `[[release]]` per staged package, including the last known-good release.
At startup the server verifies the root and publishes its pointer in the signed
development trust set. An invalid root stops startup. Each release must pass
its manifest pin, signature threshold, validity window and package digests.
A rejected entry logs `update.release_rejected`; the other verified releases
remain available. Correct the files and restart to retry.

Create a rollout with `POST /dev/v1/updates/rollouts`. Update-capable check-ins
evaluate promotion for their tenant and architecture. After the soak, meeting
the success threshold and resolving outstanding offers allows one ring to
advance. Widening the eligible cohort requires fresh successes for the next
promotion. A rollback report can halt the rollout during that same check-in.
Restart with the same `DIR` to recover rollout decisions, soak start times,
health counts, outstanding reservations, hourly quotas and device report
history from `rollouts.sqlite3`. Each check-in commits its report and offer
together. The server revalidates release files on startup. An existing rollout
can issue offers only for its original signed manifest.

Development enrolments and the development CA still have process lifetime.
Re-enrolling assigns a new device ID. History and reservations keep their
original device IDs. A reservation with reported progress needs a terminal
report from that identity to release its slot. The stock agent needs
the Windows updater helper before it can advertise update capability.

### Verify candidate package refusal

With an update source configured, the agent sends a pending failure on its
next authenticated check-in. Look for the server's JSON event
`agent.update_report` with `state=Failed`. Its fields identify the enrolled
tenant and device, target version, matched rollout and scrubbed failure reason.
On the development admin listener, `GET /dev/v1/updates/devices/{id}/history`
returns the device's recorded reason and time. That history survives a server
restart with the same rollout database.

Run the portable trial on macOS or Linux with the disposable signed installer fixtures.

```sh
cargo build --locked -p palisade-server --bin palisade-server --example vm_update_source
cargo test --locked -p palisade-agent --lib enrolled_candidate_verification_failure_reaches_operator -- --ignored
```

The first trial signs the release manifest over an MSI with a changed cabinet
stream. Package hashes match and the agent reports
`update MSI Authenticode signature invalid: no valid primary signature`.
The second resumes an intact release from a changed partial download and
reports `downloaded package failed digest verification`. Both trials check
staging cleanup and zero installer calls. Each reopens the enrolled client,
replays the pending failure with a competing rollout present, then verifies
that a fresh attempt on that rollout records its own failure. The native
Windows trust and installer paths require a Windows guest.

### Deliver approved recovery grants in production

For `palisade-server serve`, apply PostgreSQL migration 0026 and configure the
production enrolment CA, operator credentials, unlock signing key and stable
32-byte `enrol.escrow_kek_file`. Set both paths below in the existing
`[enrol]` section.

```toml
update_source_file = "/srv/palisade/updates/updates.toml"
rollout_state_file = "/var/lib/palisade/rollouts.sqlite3"
```

The source uses the release format above. Its root must match the update root
in the ceremony-signed trust set. Supply the rollout database containing the
device's assignment and keep both approved releases available. Production
rollout provisioning is separate from grant delivery.

Retain the PostgreSQL data, rollout database, enrolment identities and escrow
key across restarts. A retry with the same enrolled device certificate returns
the original signed grant until expiry, revocation or recorded use. Revocation
and recorded use remove its encrypted delivery copy. Previously issued
memory-only approvals cannot be imported after their server process exits.

## Release checklist

### Pre-flight

1. `main` is green, and nothing is waiting that must be in the release.
2. Check open security advisories (Security → Advisories). A fix under embargo is released as
   in [Security fixes](#security-fixes), not as an ordinary release.
3. Prepare the release on a branch:

   ```sh
   git switch -c release/v0.2.0 origin/main
   RELEASE_DATE=2026-12-01 cargo xtask release prepare 0.2.0
   ```

   This sets `workspace.package.version`, updates `Cargo.lock` and each fuzz workspace's lock
   file to match (the release builds with `--locked`), and adds a `CHANGELOG.md` section generated from the
   Conventional Commit titles merged since the last release tag, under Breaking, Security,
   Features, Fixes, Docs and Internal. Edit the wording if needed, commit every changed file, then
   open a pull request
   titled `chore(release): 0.2.0` and merge it once CI passes.
4. Tag the merge commit and push the tag:

   ```sh
   git switch main && git pull
   git tag -s v0.2.0 -m "Palisade 0.2.0"
   git push origin v0.2.0
   ```

5. Approve the `sign` job when it asks (Actions → the run → Review deployments), after checking
   the run is for the tag you pushed.

### Security fixes

Under the [coordinated disclosure](../SECURITY.md#coordinated-disclosure) process, a fix is
prepared in the advisory's private fork, merged and released at the agreed time. Keep the
changelog entry vague (`security: fix a policy bypass`) until the advisory is published, then
publish the advisory, which links the release, the same day. Do not tag before the fix is ready
to ship: tags are public.

### Post-release verification

1. Download the release files and check the checksums and their signature as in
   [Checksum signing key](#checksum-signing-key).
2. On a Windows machine, check a package: `Get-AuthenticodeSignature Palisade-0.2.0-x64.msi`.
   It should be valid and timestamped.
3. Install it on a test machine or VM, silently, and check the service runs
   ([packaging.md](packaging.md#properties)). `cargo xtask vm hosted --disposable` automates
   this on a throwaway machine ([testing.md](testing.md#windows-integration-harness)).
4. Check the release is marked as a pre-release exactly when its version has `-alpha`, `-beta`
   or `-rc`.

## Yanking

A published release is never deleted or replaced: someone may already have it, and a deleted
release cannot be audited. To withdraw one:

1. Edit the release: put `**Withdrawn: <reason>. Use <version> instead.**` at the top of its
   notes, and mark it as a pre-release so it is no longer *latest*.
2. Publish a security advisory if the reason is a vulnerability.
3. Release the fixed version as usual.
4. The update channel's signed metadata (#18, #226) stops offering the withdrawn version.
   Until that exists, the release notes are the notice.

The tag stays. A tag that was pushed but whose release failed before publishing leaves only a
draft. Delete the draft, fix the problem, then release a new patch version rather than moving
the tag: run `cargo xtask release prepare <next version>`, merge that pull request, and tag its
merge commit as in the [checklist](#release-checklist). `check-tag` refuses a tag whose
`Cargo.toml` still has the old version.

## Provenance

Every release carries a software bill of materials per artefact set and GitHub artifact
attestations for every file (#226). Both are made on GitHub-hosted runners only.

### SBOM

`cargo xtask sbom` writes one CycloneDX 1.5 JSON SBOM per artefact set:

| File | Describes |
|---|---|
| `palisade-<version>-x64.cdx.json` | The x64 package: the agent, the notifier and `pal` |
| `palisade-<version>-arm64.cdx.json` | The ARM64 package |
| `palisade-server-<version>-linux-x64.cdx.json` | The Linux server binary |

Each lists every Rust crate compiled into, or run to build, that set's binaries for that target
(`cargo tree --locked`, normal and build-time dependencies, so build scripts and proc-macros are
in it), with the crate's SHA-256 from `Cargo.lock`, its licence as an SPDX expression, its
repository and the dependency graph. The Windows SBOMs also list the pinned WiX toolset that
builds the package, with the SHA-256 `dist` checks, as an excluded build tool. Only crates.io
packages are accepted; a crate from anywhere else fails the command, as it fails `cargo deny`.

The files are deterministic: the timestamp is `SOURCE_DATE_EPOCH` (or the commit time) and the
serial number is derived from the content, so two runs on one commit write the same bytes. No
generator tool is installed: the command reads `cargo tree` and `Cargo.lock`, so it adds no
dependency to vet. Run it locally with `cargo xtask sbom` (output in `target/dist/sbom/`).

The `server` job writes the SBOMs (nothing is compiled, so one Linux job covers every target),
`sign` lists them in `SHA256SUMS`, which the release key signs, and `provenance` attests each
one against its artefact. `cargo xtask release provenance <dir>` fails the release if an SBOM is
missing, malformed, for another version, or not in `SHA256SUMS`.

Because the SBOMs are deterministic, anyone can check a published SBOM against the source: check
out the release tag and run `cargo xtask release verify-sboms <dir>` on a directory holding the
release's `*.cdx.json` files. It regenerates every SBOM and fails if any published one is missing
or differs by a byte. `update-metadata.yml` does this nightly for the latest published release.

### Build provenance

The `provenance` job runs after `verify`, with `id-token: write` and `attestations: write` and
nothing else: no secrets, and no write access to the release. It downloads the release files,
checks `SHA256SUMS.sig` against the committed key and every file against `SHA256SUMS`, then uses
`actions/attest` (pinned by SHA, on the action allowlist) to attest:

- SLSA build provenance (`https://slsa.dev/provenance/v1`) for every file `SHA256SUMS` lists;
- each SBOM (`https://cyclonedx.org/bom`) against its package or server binary.

The attestations are signed with a short-lived certificate that the public-good Sigstore
instance issues for this workflow's OIDC identity, and stored on GitHub. No key is held anywhere,
and no build step can forge them, because the build jobs cannot mint the token.

### Verifying a download

With `gh` 2.49 or later, for any release file:

```sh
gh attestation verify Palisade-0.2.0-x64.msi \
  --repo jusso-dev/palisade \
  --signer-workflow jusso-dev/palisade/.github/workflows/release.yml \
  --source-ref refs/tags/v0.2.0 \
  --deny-self-hosted-runners
```

It checks the file's SHA-256 against a provenance statement signed for `release.yml` running on
the `v0.2.0` tag on a GitHub-hosted runner, and prints the commit it was built from. Check the
SBOM attestation the same way with `--predicate-type https://cyclonedx.org/bom`. Offline,
download the bundle once with `gh attestation download` and pass `--bundle` and
`--custom-trusted-root` (from `gh attestation trusted-root`).

#### Offline verification of a release MSI

On a connected machine, download the MSI's attestations with
`gh attestation download Palisade-0.2.0-x64.msi --repo jusso-dev/palisade`. Keep both
predicate types in the resulting JSONL file. Obtain the update-signing public key from a
trusted source and obtain the Sigstore trust roots independently with
`gh attestation trusted-root > trusted-root.jsonl`. Trusting a root supplied by the
package distributor alone would let that distributor choose the signer.

On the offline machine, put the MSI, `palisade-0.2.0-x64-update.json` and
`palisade-0.2.0-x64.cdx.json` together under their original release names. With a
local GitHub CLI supporting the offline flags above, run:

```sh
pal verify Palisade-0.2.0-x64.msi --key update-signing.pem \
  --publisher-spki <64-hex-spki-sha256> \
  --bundle package.jsonl --trusted-root trusted-root.jsonl
```

Alternatively, verify against a local TUF repository or air-gapped bundle instead of `--key`:

```sh
pal verify Palisade-0.2.0-x64.msi --tuf-repo airgap-bundle --tuf-root 1.root.json \
  --bundle package.jsonl --trusted-root trusted-root.jsonl
```

Here `package.jsonl` is the downloaded attestation file. Repeat `--key` and set
`--threshold N` for multiple trusted update signers, or pass `--tuf-repo` and `--tuf-root` to
verify the full four-role TUF chain (including chained root rotations). Repeat `--publisher-spki`
to pin the expected Authenticode leaf or intermediate certificate SPKI SHA-256 (pins declared in
verified TUF root or target metadata are also enforced automatically). The command checks the
signed metadata's time window against the local clock, package name, size, SHA-256, SHA-512, and
(when pins are supplied) the Authenticode signature and verified leaf/intermediate certificate
SPKI. It requires signed SLSA provenance covering the exact MSI and SBOM bytes, and compares the
local SBOM with the signed CycloneDX predicate for that MSI. Both attestations must come from this
repository's release workflow on the version tag and a GitHub-hosted runner. A missing file or
failed check exits non-zero. Add `--json` for machine-readable results.

Verify OS trust-store revocation and RFC 3161 timestamps on Windows as part of host verification,
and verify the detached checksum signature as described under
[Checksum signing key](#checksum-signing-key).

## Not covered here

- Signing the server's container image: #18.
- Installing a release on clean VMs as part of the release: #26.
- Driver catalog signing automation: #8.
