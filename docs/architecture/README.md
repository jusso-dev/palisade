# Palisade Architecture Overview

Palisade is a pure-Rust Windows application control, privilege elevation, and central management platform. Its design centres on three security invariants established in the [Architecture Decision Records](../adr/README.md):

1. **OS-native enforcement first ([ADR 0002](../adr/0002-enforcement-strategy.md)).** Palisade compiles policies to Windows' native Code Integrity and rule-collection layers so the baseline allowlist keeps enforcing even if the user-mode agent stops or crashes. An optional filesystem minifilter driver (`palisade-driver`) adds pre-execution section-synchronisation blocking, application containment, and file integrity monitoring.
2. **Everything the endpoint trusts is signed end to end ([ADR 0005](../adr/0005-agent-server-protocol.md), [ADR 0008](../adr/0008-cryptographic-algorithms.md)).** Policy bundles, trust sets, break-glass unlock tokens, and TUF-style updates are cryptographically signed (`Ed25519` / `ECDSA-P384`) and checked against monotonic revision counters.
3. **Decisions never wait on the network ([ADR 0009](../adr/0009-async-runtime-and-concurrency.md)).** Execution, script, and elevation decisions evaluate locally from signed policy state in sub-millisecond hot paths; server latency or disconnection never blocks or weakens enforcement.

All architecture and threat-model diagrams below are generated deterministically from [`docs/architecture/diagrams/build_drawio.py`](diagrams/build_drawio.py) into an editable draw.io workbook ([`palisade-architecture.drawio`](diagrams/palisade-architecture.drawio)) and exported to SVG and 2x PNG.

---

## 1. End-to-End System Architecture

Palisade separates its control plane into two independent TLS listeners (`Admin HTTPS :8443` for operators, REST API, and enrolment; `Agent mTLS :8444` for enrolled Windows endpoints), backed by PostgreSQL 16 with two-role `FORCE ROW LEVEL SECURITY` tenant isolation ([ADR 0006](../adr/0006-server-database.md), [ADR 0016](../adr/0016-server-database-and-tenant-scope.md)) and an offline Root CA / pluggable `Signer` trust plane.

![Palisade End-to-End System Architecture](diagrams/export/01-system-architecture.svg)

See also: [Crate map](../book/src/reference/generated/crates.md), [Workspace rules](../workspace.md), [Minifilter driver architecture](minifilter-driver.md), [Enterprise deployment guide](../deployment.md), and [On-premises hosting diagrams](../on-prem/diagrams/README.md).

---

## 2. Pre-Execution Enforcement, Script Control & Application Containment

Baseline allowlisting is enforced directly by Windows' compiled native Code Integrity / rule-collection policy in kernel mode, so it continues enforcing even if `palisade-agent` stops or crashes ([ADR 0002](../adr/0002-enforcement-strategy.md), [ADR 0012](../adr/0012-fail-open-vs-fail-closed-defaults.md)). For richer runtime decisions handled by the agent, optional minifilter driver (`palisade-driver`), and script adapters, evaluation flows through shared pure-Rust `palisade-fileid` (Authenticode, PageHash, canonical NT path hygiene, reparse-point/junction/ADS rejection, Mark-of-the-Web origin) and `palisade-policy` (deterministic precedence per [ADR 0004](../adr/0004-default-rule-precedence-model.md) plus containment and explainable decision traces).

![Pre-Execution Enforcement, Script Control and Application Containment Pipeline](diagrams/export/02-enforcement-and-containment.svg)

---

## 3. Privilege Elevation Broker & Trusted Developer Workstations

Palisade eliminates standing Local Administrator privileges (Essential Eight `ISM-1175`) through a per-process elevation broker, stripped token profiles, UAC consent replacement, MFA/OIDC/RADIUS prompts, pre-elevation risk hooks, JIT grants, and offline challenge/response codes. For engineering endpoints, audited Developer Mode combines per-user ACL-verified dev folders (with Mark-of-the-Web rejection), verified compiler/toolchain taint tracking, ephemeral build trust with sliding TTLs, an internal Signing CA with CI OIDC ring promotion, and a governed Essential Eight exception register.

![Least-Privilege Elevation Broker and Trusted Developer Workstation Architecture](diagrams/export/03-elevation-and-developer-trust.svg)

---

## 4. Policy-as-Code, Static Analysis, Corpus Simulation & GitOps Rollout

Policies can be authored declaratively in Git, checked against 52 static lint rules (`PALxxxx`, outputting SARIF 2.1.0), replayed against recorded fleet NDJSON/EVTX corpora and `*.palisade-test.yaml` unit tests before merge, reviewed with semantic rule-ID diffs, cryptographically signed, and promoted through deterministic canary and rollout rings with automatic block-delta rollback.

![Policy-as-Code, Static Analysis, Corpus Simulation and Staged GitOps Rollout](diagrams/export/04-policy-as-code-and-gitops.svg)

---

## 5. STRIDE Threat Model & Bypass Attack Trees

Every trust boundary (`TB-01` through `TB-14`), STRIDE threat ID (`T-driver-*`, `T-agent-*`, `T-cache-*`, `T-api-*`, `T-console-*`, `T-db-*`, `T-signer-*`, `T-integ-*`, `T-ci-*`), and application control bypass attack tree (`AT-01` through `AT-19`) is documented in full in the [Palisade Threat Model](../security/threat-model.md).

![Palisade STRIDE Threat Model and Trust Boundaries](diagrams/export/05-stride-threat-model.svg)

![Application Control Bypass Attack Trees and Palisade Mitigations](diagrams/export/06-bypass-attack-trees.svg)
