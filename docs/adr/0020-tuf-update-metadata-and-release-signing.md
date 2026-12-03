# 0020. TUF-style update metadata and release signing

- Status: accepted
- Date: 2026-12-02
- Deciders: Palisade maintainer

## Context

Palisade endpoints install self-updates distributed through servers, relays, and air-gapped
mirrors (#66, #226). The threat model (AC-08, T-update-01 through T-update-04) assumes that the
distribution server, relay, mirror, or build cache can be compromised. A single online signing key
or a single flat manifest cannot simultaneously defend against key compromise, freeze attacks,
mix-and-match attacks across architectures and channels, endless-data attacks, and unauthorised
downgrades.

The provisional single-file `SignedManifest` introduced in #66 verified a per-architecture package
manifest under a single update root pointer, but deferred role separation, offline threshold root
rotation, short-lived freshness metadata, Authenticode publisher SPKI pinning, and air-gapped
mirror export to #226.

## Decision drivers

- A compromised distribution server, relay, or air-gapped mirror must never be able to serve a
  forged, tampered, replayed, frozen, mixed-and-matched, or oversized update.
- Offline maintainer keys must stay offline; routine freshness renewals must use a separate,
  low-privilege online key with minimal blast radius.
- Root key compromise or scheduled rotation must recover cleanly through verifiable chained
  transitions without re-enrolling every endpoint.
- Endpoint verification must combine update-metadata signatures with Authenticode publisher
  certificate SPKI pinning (leaf or intermediate) so both release metadata and binary code-signing
  must be subverted together.
- Downgrades must require explicit dual authorisation: both a signed release target entry and a
  device-bound break-glass unlock token (#222).
- No new unvetted cryptographic dependencies; reuse the `ring`-backed primitives of ADR 0017 and
  the `palisade-fileid` Authenticode verifier.

## Considered options

1. **Single-role signed manifests only.** Keep the provisional per-architecture `SignedManifest`
   and re-sign every manifest weekly with the same key.
   - Pros: Minimal metadata files and simple server code.
   - Cons: Forces the package-signing key online for weekly freshness refreshes, offers no
     separation between package authorisation and snapshot consistency, and provides no chained
     root key rotation mechanism.

2. **Four-role TUF-style metadata chain with Authenticode SPKI pinning.** Implement `root`,
   `targets`, `snapshot`, and `timestamp` roles in `palisade_proto::update::tuf`, signed with
   role-separated prefixes under `Domain::Update` using ECDSA P-384 (default) or Ed25519 keys,
   paired with Authenticode leaf/intermediate SPKI pin verification and `pal update bundle export`.
   - Pros: Separates offline threshold `root` (default 2-of-3) from `targets`, `snapshot`, and
     short-lived (7-day) `timestamp`; defends against the full TUF attack list (arbitrary package,
     rollback, freeze, mix-and-match, endless-data, and root compromise); enables untrusted
     air-gapped mirrors; and adds defence in depth via Authenticode SPKI pins.
   - Cons: Four metadata documents to publish and refresh on a schedule, and a slightly larger
     verification state machine in the client.

3. **Adopt a third-party TUF library crate.** Depend on an external Rust TUF crate for metadata
   parsing and verification.
   - Pros: Less in-repo code for role verification.
   - Cons: Pulls in additional unvetted cryptographic, HTTP, and canonical-JSON dependencies that
     conflict with ADR 0017's single-crypto-module rule (`ring` only) and `palisade-proto`'s strict
     bounded-decoding invariants.

## Decision

We adopt **Option 2: a four-role TUF-style metadata chain with Authenticode publisher SPKI
pinning**, implemented directly in `palisade_proto::update::tuf` and
`palisade_proto::update::publisher` and wired into `palisade-agent` and `palisade-cli`:

- **Four roles with strict domain separation:** Each envelope signs exact JSON payload bytes over
  `palisade-update-v1\0 || tuf-<role>-v1\0 || payload`, preventing cross-role and cross-domain
  replay. Both ECDSA P-384 (ADR 0017 default) and Ed25519 keys are supported.
- **`root` (offline threshold, default 2-of-3):** Delegates key IDs and thresholds for `root`,
  `targets`, `snapshot`, and `timestamp`, and carries optional Authenticode publisher SPKI SHA-256
  pins. Root rotation is verified consecutively (`v1 -> v2 -> ... -> vN`), requiring both the
  previous root's threshold and the new root's threshold at every step.
- **`targets`:** Lists artefact name, exact byte length, SHA-256, SHA-512, release `version`,
  `platform` (`windows-x64` or `windows-arm64`), `channel` (`stable`, `beta`, `canary`),
  `min_from_version`, and optional `allow_downgrade`.
- **`snapshot`:** Pins the exact `targets` version, byte length, and SHA-256, preventing
  mix-and-match attacks across releases or architectures.
- **`timestamp` (short-lived, default 7 days):** Pins the exact `snapshot` version, byte length,
  and SHA-256. An expired timestamp refuses updates, leaves active enforcement unchanged, and
  raises `update.metadata_stale` (T-update-03).
- **Bounded decoding and monotonicity:** Every role enforces a strict per-role byte cap before
  JSON parsing (endless-data protection), rejects unknown fields, and enforces monotonic version
  numbers plus payload-hash equivocation checks across all four roles (rollback protection).
- **Dual-gated downgrades:** A target older than the running version is installed only when BOTH
  `target.allow_downgrade == true` in signed `targets` metadata AND a verified `#222` unlock token
  with `Operation::Downgrade` is presented for that device and tenant.
- **Authenticode publisher SPKI pinning:** Both `pal verify` (`--publisher-spki` or TUF root pins)
  and `palisade-agent` verify that the package's Authenticode signature is cryptographically valid
  and that its verified leaf or intermediate certificate SPKI SHA-256 matches a pinned value.
  Self-signed roots are excluded from intermediate matching so pinning cannot accidentally trust a
  broad root CA.
- **Air-gapped bundles:** `pal update bundle export` verifies the entire TUF chain and matching
  artefacts before exporting them so mirrors and relays remain untrusted caches.
- **Compatibility:** The existing single-manifest `SignedManifest` and `UpdateRoot` APIs remain
  supported alongside the TUF chain while the server transitions its rollout source.

## Consequences

### Positive

- Compromising the update server, a relay, an air-gapped mirror, or the online `timestamp` key
  cannot forge packages or mix incompatible metadata.
- Chained root rotation (`v1 -> v2 -> ...`) lets maintainers rotate offline keys without
  re-enrolling endpoints.
- Expired metadata is detected deterministically via `update.metadata_stale` without disrupting
  policy enforcement (ADR 0018).
- Authenticode SPKI pinning enforces dual independent signatures (TUF metadata + code-signing
  certificate chain) in both `pal verify` and the agent.

### Negative

- Maintainers must manage separate offline root keys (2-of-3 ceremony) and an online timestamp
  refresh key, and run a scheduled refresh workflow before the 7-day timestamp window lapses.
- Both legacy single-manifest and 4-role TUF verification paths coexist in `palisade-proto` and
  `palisade-cli` until server rollout staging migrates fully to TUF repositories.

## Security impact

This decision directly mitigates threat-model entries T-update-01 (forged updates from a
compromised server/mirror), T-update-02 (rollback and equivocation), T-update-03 (freeze attacks
via short-lived timestamp expiry and `update.metadata_stale`), T-update-04 (TOCTOU package swap via
pre-install hash and Authenticode SPKI re-verification), mix-and-match attacks, endless-data
attacks, and unauthorised downgrades. All parsers enforce strict size caps before deserialisation
and reject unknown fields; every verification failure fails closed and preserves active endpoint
enforcement.

## Links

- Issue #226 (Signed releases and updates, SBOM and SLSA provenance)
- Issue #66 (Agent self-update)
- Issue #222 (Break-glass unlock tokens)
- [ADR 0017](0017-cryptographic-algorithms-and-nonces.md)
- [ADR 0018](0018-fail-open-vs-fail-closed-defaults-revised.md)
- [docs/releasing.md](../releasing.md)
- [docs/security/threat-model.md](../security/threat-model.md)
