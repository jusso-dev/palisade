# Developer Workstation Risk Trade-offs

Every developer allowance is a governed deviation from strict Essential Eight
application control. Under the Essential Eight Assessment Process Guide (E8-APG)
and the Information Security Manual (ISM-0846, ISM-1544, ISM-1582), developer
allowances are recorded as time-boxed, approved exceptions with explicit
compensating controls, before/after risk ratings, residual-risk acceptance, and
an annual review date (`<= 365 days`).

This document mirrors the machine-readable risk trade-off table in
`palisade_policy::devrisk::table::RISK_TABLE` (`GET /api/v1/dev-exceptions/risk-table`),
which also pre-fills draft exceptions whenever a developer mechanism is enabled.

## Summary Matrix

| Category (`snake_case`) | Mechanism | Default Expiry Action | Affected E8 / ISM Controls | Default Risk (Before -> After) |
|---|---|---|---|---|
| `dev_folder` | Dev folders | `audit` | ISM-1870, ISM-1392, ISM-0846 | 4x4 (Critical) -> 2x3 (Medium) |
| `toolchain` | Toolchain chained trust | `audit` | ISM-1657, ISM-0846 | 4x4 (Critical) -> 2x3 (Medium) |
| `ephemeral_trust` | Ephemeral build trust | `audit` | ISM-0955 | 3x3 (Medium) -> 2x2 (Low) |
| `dev_mode_standing` | Developer mode standing | `audit` | ISM-0846 | 4x4 (Critical) -> 3x3 (Medium) |
| `blocklist_conflict` | Recommended-blocklist conflicts | `disable` | ISM-1544 | 5x4 (Critical) -> 3x3 (Medium) |
| `subsystem` | Subsystems and VMs | `audit` | ISM-1871 | 4x4 (Critical) -> 2x3 (Medium) |
| `debug_privilege` | Debug privilege | `audit` | ISM-1508, ISM-1861 | 4x5 (Critical) -> 2x3 (Medium) |
| `test_signing` | Test signing and kernel debug | `disable` | ISM-1658, ISM-1659, ISM-1896 | 4x5 (Critical) -> 2x4 (Medium) |
| `ai_tooling` | AI tooling | `audit` | ISM-1491, ISM-1870 | 4x4 (Critical) -> 2x3 (Medium) |
| `perf_exclusion` | Perf exclusions | `audit` | ISM-0585 | 2x2 (Low) -> 1x2 (Low) |
| `internal_ca_broad_trust` | Broad internal-CA trust | `audit` | ISM-1471 | 3x5 (High) -> 2x3 (Medium) |
| `other` | Other developer exception | `audit` | ISM-0846, ISM-1582 | 4x4 (Critical) -> 2x3 (Medium) |

## Mechanism Trade-offs

### 1. Dev folders (`dev_folder`)

- **What it allows:** Execution of unsigned build outputs inside designated developer project directories.
- **Threat opened:** A user-dropped or malware-dropped binary executes if it masquerades as toolchain output.
- **Likelihood factors:**
  - User-writable directory exposure to browser downloads or untrusted archives.
  - Missing provenance check linking file creation to an approved compiler process.
  - Overbroad folder path encompassing non-build directories.
- **Default compensating controls:**
  - Require `created_by` approved toolchain provenance.
  - Enforce strict NTFS ACL validation restricting write access to the assigned developer.
  - Gate execution behind active developer-mode sessions.
  - Enable full allow-event logging with file hash and parent lineage.
- **Affected E8/ISM controls:** ISM-1870, ISM-1392, ISM-0846 (plus ISM-1746 for folder ACL evidence).
- **Recommended alternative:** Ephemeral build trust or automated code signing in the build pipeline.
- **Default expiry action:** `audit`.

### 2. Toolchain chained trust (`toolchain`)

- **What it allows:** Build tools and package managers with `trust_mode` beyond `run_only` to pass trust to spawned tools or generated outputs.
- **Threat opened:** Supply-chain code such as package install scripts or prebuilt native binaries inherits execution trust.
- **Likelihood factors:**
  - Use of public package registries without hash pinning or internal mirroring.
  - Post-install lifecycle scripts executing arbitrary shell commands.
  - Unbounded process inheritance depth from the trusted toolchain.
- **Default compensating controls:**
  - Set `install_scripts` to `contain` to restrict lifecycle script actions.
  - Set `trust_fetched_binaries` to `signed_only`.
  - Pin package fetches to an internal vetted registry mirror.
  - Enforce a strict child-process inheritance depth limit.
- **Affected E8/ISM controls:** ISM-1657, ISM-0846.
- **Recommended alternative:** Run toolchains in `run_only` mode with pre-signed internal packages or isolated build runners.
- **Default expiry action:** `audit`.

### 3. Ephemeral build trust (`ephemeral_trust`)

- **What it allows:** Short-lived hash-based execution trust for freshly compiled local binaries on a single workstation.
- **Threat opened:** A compromised build script produces a trusted binary that can execute for up to 12 hours on that device.
- **Likelihood factors:**
  - Long trust TTL extending beyond active edit-compile-test cycles.
  - Build tasks permitted to fetch remote executables during compilation.
  - Shared workstation usage without per-user scoping.
- **Default compensating controls:**
  - Scope ephemeral hashes strictly to the initiating user and single device.
  - Enforce a short TTL (maximum 12 hours) with automatic revocation.
  - Enable network-fetch guard blocking downloaded executables from gaining build trust.
  - Emit full allow and creation telemetry for every ephemeral hash.
- **Affected E8/ISM controls:** ISM-0955 (remains hash-based).
- **Recommended alternative:** CI-backed Authenticode signing for shared or long-lived test artefacts.
- **Default expiry action:** `audit`.

### 4. Developer mode standing (`dev_mode_standing`)

- **What it allows:** Continuous developer-profile policy relaxation (`dev_mode.entry = always`) without per-session activation.
- **Threat opened:** Permanent looser application control posture persists during non-development browsing and email activity.
- **Likelihood factors:**
  - Same workstation used for general internet browsing and corporate email.
  - Absence of time-boxed session boundaries or periodic re-authentication.
  - Broad group assignment extending beyond active engineering staff.
- **Default compensating controls:**
  - Restrict standing mode to explicit device and user pairs.
  - Log all developer-profile allow decisions for continuous SIEM monitoring.
  - Require quarterly or annual review attestation with usage validation.
- **Affected E8/ISM controls:** ISM-0846.
- **Recommended alternative:** Time-boxed on-demand developer mode sessions with automatic expiry.
- **Default expiry action:** `audit`.

### 5. Recommended-blocklist conflicts (`blocklist_conflict`)

- **What it allows:** Execution of developer tools listed on the recommended application blocklist (build engines, interactive compilers and REPLs, managed runtime hosts, subsystem launchers, debuggers).
- **Threat opened:** Well-known living-off-the-land binary (LOLBin) abuse to bypass application control or execute arbitrary payloads.
- **Likelihood factors:**
  - Unrestricted command-line arguments allowing arbitrary script or project execution.
  - Execution permitted outside developer profiles or by non-developer users.
  - Lack of process containment restricting network and credential-store access.
- **Default compensating controls:**
  - Restrict allowance strictly to developer workstation profiles.
  - Apply application containment restricting sensitive file, registry, and network access.
  - Enforce strict command-line argument and parent-process allow rules.
  - Record explicit ISM-1544 alternate-control attestation and allow logging.
- **Affected E8/ISM controls:** ISM-1544 (direct deviation; assessor evidence packs label affected devices as `Alternate control` at best).
- **Recommended alternative:** Remove the conflicting tool from workstations and execute builds in hardened remote CI runners.
- **Default expiry action:** `disable`.

### 6. Subsystems and VMs (`subsystem`)

- **What it allows:** Execution inside a local guest operating system subsystem, container runtime, or workstation virtual machine.
- **Threat opened:** An unmanaged execution environment operates outside host-level application control enforcement.
- **Likelihood factors:**
  - Bidirectional host-guest filesystem mounts exposing host user profiles and credentials.
  - Host interoperability allowing guest processes to launch host binaries.
  - Unpatched or unmonitored guest images with unrestricted outbound internet access.
- **Default compensating controls:**
  - Apply guest-side application control or immutable container image verification.
  - Disable or restrict host-guest binary interop bridges.
  - Enforce credential-path protection preventing guest access to host tokens and keys.
- **Affected E8/ISM controls:** ISM-1871.
- **Recommended alternative:** Managed remote development environments with centralised policy enforcement.
- **Default expiry action:** `audit`.

### 7. Debug privilege (`debug_privilege`)

- **What it allows:** Granting process debugging rights (`SeDebugPrivilege`) or elevated debugger attachment on developer workstations.
- **Threat opened:** Arbitrary memory read or injection into other processes, leading to credential exposure or control bypass.
- **Likelihood factors:**
  - Unrestricted debugger binary allowlist permitting arbitrary process inspection.
  - High-integrity debugger sessions able to inspect system or credential processes.
  - Absence of LSA protection or credential isolation on the host.
- **Default compensating controls:**
  - Permit only named, publisher-verified debugger binaries.
  - Restrict debugging to medium-integrity developer-owned target processes.
  - Verify LSA protection (`RunAsPPL`) and credential guard are enabled.
- **Affected E8/ISM controls:** ISM-1508, ISM-1861.
- **Recommended alternative:** User-mode debugging of child processes owned by the developer without `SeDebugPrivilege`.
- **Default expiry action:** `audit`.

### 8. Test signing and kernel debug (`test_signing`)

- **What it allows:** Enabling OS test-signing boot mode or kernel debugging to load locally signed kernel drivers.
- **Threat opened:** Arbitrary unsigned or self-signed kernel driver loading and weakened hypervisor-enforced code integrity protections.
- **Likelihood factors:**
  - Persistent test-signing boot configuration left enabled after driver testing.
  - Non-isolated workstation connected to corporate production networks.
  - Weak protection of the test-signing private key.
- **Default compensating controls:**
  - Restrict eligibility strictly to the dedicated `driver_dev` device group.
  - Require MFA and explicit two-person approval prior to activation.
  - Enforce automatic boot-configuration revert after the approved test window.
  - Raise device risk score and isolate network access while test signing is active.
- **Affected E8/ISM controls:** ISM-1658, ISM-1659, ISM-1896.
- **Recommended alternative:** Isolated hardware test lab or virtualised kernel-debugging VM excluded from corporate network trust.
- **Default expiry action:** `disable`.

### 9. AI tooling (`ai_tooling`)

- **What it allows:** Execution of autonomous or interactive AI coding agents and model-driven tool runners on developer workstations.
- **Threat opened:** Prompt-injected or unintended autonomous command execution, credential access, and source or secret exfiltration.
- **Likelihood factors:**
  - Unattended command execution against untrusted repositories or external inputs.
  - Broad filesystem read access including local credential stores and SSH keys.
  - Unrestricted outbound network egress to arbitrary endpoints.
- **Default compensating controls:**
  - Run AI tooling inside strict application containment profiles.
  - Enforce never-elevate policy blocking administrative privilege acquisition.
  - Apply command-policy allowlists and destructive-command blocks.
  - Restrict network egress to approved model API endpoints via allowlist.
- **Affected E8/ISM controls:** ISM-1491, ISM-1870.
- **Recommended alternative:** Sandboxed remote workspace or read-only suggestion mode without autonomous local shell execution.
- **Default expiry action:** `audit`.

### 10. Perf exclusions (`perf_exclusion`)

- **What it allows:** Skipping high-volume telemetry or container I/O tracking (such as `ignore_container_io`) to reduce build latency.
- **Threat opened:** Reduced forensic visibility and telemetry granularity for excluded build I/O paths, without relaxing execution enforcement.
- **Likelihood factors:**
  - Exclusions scoped too broadly beyond ephemeral build cache directories.
  - Lack of aggregated health or summary counters for excluded paths.
- **Default compensating controls:**
  - Keep application control execution enforcement unchanged on excluded paths.
  - Retain aggregated execution and volume statistics for anomaly detection.
- **Affected E8/ISM controls:** ISM-0585 (minimal Essential Eight enforcement impact).
- **Recommended alternative:** Tune file-identity cache sizes and path-specific telemetry budgets instead of excluding telemetry.
- **Default expiry action:** `audit`.

### 11. Broad internal-CA trust (`internal_ca_broad_trust`)

- **What it allows:** Trusting executables signed by an internal corporate certificate authority without product-level or EKU scoping.
- **Threat opened:** Any binary signed by the corporate CA executes fleet-wide; a compromised signing key or pipeline grants universal trust.
- **Likelihood factors:**
  - Developer workstations holding direct access to code-signing private keys.
  - Signing service lacking automated build-provenance and review gates.
  - Absence of product-name, leaf-certificate, or EKU constraints in publisher rules.
- **Default compensating controls:**
  - Narrow trust rules to product-scoped publisher criteria where supported.
  - Store CA and code-signing keys exclusively in hardware security modules (HSM).
  - Enforce signing-service policy checks and CI build-provenance verification.
  - Maintain signed-artefact transparency logs and revocation monitoring.
- **Affected E8/ISM controls:** ISM-1471.
- **Recommended alternative:** Product-scoped publisher rules backed by dedicated per-pipeline signing certificates.
- **Default expiry action:** `audit`.

### 12. Other developer exception (`other`)

- **What it allows:** Custom developer workstation deviation not covered by a specialised built-in mechanism.
- **Threat opened:** Unclassified relaxation of application control increases the risk of unauthorised code execution.
- **Likelihood factors:**
  - Bespoke rule scope lacking standard automated guardrails.
  - Potential overlap with user-writable paths or unverified binaries.
- **Default compensating controls:**
  - Restrict scope to named devices and users with explicit justification.
  - Enable full allow-event telemetry and SIEM review.
  - Require security-authority residual risk sign-off and annual review.
- **Affected E8/ISM controls:** ISM-0846, ISM-1582.
- **Recommended alternative:** Adopt a publisher-signed or hash-pinned standard policy rule without custom deviation.
- **Default expiry action:** `audit`.

## Activation Gating, Expiry, and Evidence Outcomes

- **Activation gating:** Policy compilation downgrades any developer allowance linked to a `draft`, `pending_approval`, `retired`, missing, or unresolved exception from `enforce` to `audit` with a structured compiler diagnostic. Only `active` exceptions with `now < review_by` compile in `enforce` mode.
- **Pre-expiry alerts and expiry actions:** The server alerts exception owners at 30, 7, and 1 days prior to `review_by`. Once `review_by` passes, linked allowances automatically fall back to `audit` or `disable` (`disable` by default for `blocklist_conflict` and `test_signing`, `audit` for all other categories), emitting both an event and an alert.
- **Annual validation (ISM-1582):** Review campaigns snapshot active and expired developer exceptions with 90-day hit counts, distinct users, distinct devices, and 60-day unused-exception retirement flags, recording `attest`, `renew`, or `retire` decisions.
- **E8 assessment outcome labelling:**
  - Enforcing devices with no developer exceptions: `Effective`.
  - Enforcing devices whose only deviation is active governed developer exceptions: `Effective with documented exceptions`.
  - Enforcing devices carrying an active `blocklist_conflict` exception (ISM-1544): `Alternate control`.
  - Devices with any expired developer exception or non-enforcing base policy: `Ineffective`.
