# 0022. osquery as a server-side companion, never in the agent

- Status: proposed
- Date: 2026-12-11
- Deciders: Palisade maintainer

## Context

Administrators want to ask endpoints ad-hoc questions about files and processes from the
Palisade dashboard: what is running and from where, which executables sit in user-writable
folders, what is installed, and how those files are signed and hashed (#370). osquery is an
open-source endpoint agent that answers SQL queries about the operating system, and many
fleets already run it.

The owner decided on 2026-11-28 that osquery sits alongside Palisade, usable from the server
tooling and the dashboard, and never inside the Palisade agent. This ADR records that boundary
so later work can be checked against it.

Three facts shape the decision:

- osquery polls or snapshots. It misses short-lived processes and cannot decide anything at
  execution time. Palisade's own ETW monitoring (#59) is the source for every allow or deny
  decision.
- osquery is a large C++ program. It sits outside ADR 0011 (Rust, minimal allowlisted
  `unsafe`) and outside the project's dependency review.
- File identity (hashes, signatures, versions) is `palisade-fileid`'s job. A second source of
  truth inside the agent would split it.

## Decision drivers

- The privileged agent's trusted computing base stays small, Rust-only and reviewed.
- Allow and deny decisions rest only on evidence Palisade gathers and verifies itself.
- Fleets that already run osquery should not have to deploy anything new to use it.
- Live queries run with the endpoint daemon's privileges, so they must be authorised,
  audited, bounded and read-only.

## Considered options

1. **Embed or launch osquery from the agent.** One deployment, but it adds a large C++ program
   to the agent's trust boundary, duplicates file identity, and tempts decisions on polled data.
   Rejected against the first two drivers.
2. **No osquery support.** Smallest surface, but fleets that already run it gain nothing, and
   administrators keep using separate tools without audit or RBAC.
3. **Server-side companion.** The server implements osquery's remote TLS API. Operators point
   their existing `osqueryd` at Palisade with a separate enrolment secret. The agent never
   depends on it, and results enter discovery as lower-confidence evidence.

## Decision

Option 3. Specifically:

- `palisade-agent` never bundles, launches, links or talks to `osqueryd`. `cargo xtask
  check-deps` bans osquery client crates from the agent's dependency tree, beside the server
  and database stacks it already bans.
- The server implements enrol, config, distributed read and write, and logger endpoints.
  osquery enrolment uses its own tenant secret, stored only as a SHA-256 digest and separate
  from agent mTLS (#223). Each node gets a 256-bit node key, also stored only as a digest, that
  an administrator can revoke.
- Nodes map to Palisade computers by SMBIOS UUID, else serial number, never by host name.
  Firmware placeholder values and ambiguous matches map nothing.
- Live queries need the `osquery.query` permission. Viewing results needs `osquery.view`, which
  view-only roles do not get because results carry command lines, users and paths. Managing
  secrets, saved queries and node keys needs `osquery.manage`. Every live query, saved-query
  change, secret registration and revocation writes an admin audit entry (#132).
- Live SQL must be one read-only `SELECT` or `WITH` statement with no comments, and must not use
  the tables that upload files or reach the network. Queries expire after 24 hours, target at
  most 1,000 nodes and keep at most 50,000 rows. The remote API is rate limited per node and per
  enrolment source. Request bodies are capped at 1 MiB and parsed by bounded, fuzzed parsers in
  `palisade-proto`.
- Live and scheduled results feed discovery (#72 to #74) as `osquery` imports, the same way
  the #73 uploads do. They have lower confidence than agent evidence, are never a trusted
  signer or a path identity, and never auto-approve a rule on their own (#75). osquery data
  never makes an allow or deny decision by itself.

## Consequences

### Positive

- Fleets already running osquery get live file and process queries in the dashboard with RBAC
  and audit, without a new agent.
- The agent's trust boundary and supply chain do not change.
- osquery evidence reaches recommendations under the same guardrails as other imported
  evidence.

### Negative

- Operators deploy, configure and update `osqueryd` themselves. Palisade does not install it.
- osquery results are only as fresh as its polling. Short-lived processes may be missed.
- In-memory node, query and saved-query state is lost on restart until it is persisted through
  the `osquery_*` tables from migration 0047. Imported evidence is persisted already.

## Security impact

The server gains an unauthenticated-until-enrolled endpoint set. It is gated by the tenant
enrolment secret, then per-node keys, and is rate limited and size limited. A stolen node key
lets an attacker submit false advisory evidence or answers for that node only. It cannot
approve rules, because osquery evidence alone never auto-approves. Administrators can revoke
the key. A compromised administrator account with `osquery.query` could read endpoint data
through `SELECT`. The read-only SQL check and the deny list stop writes, file carving and
outbound requests, and every query is audited. The agent's attack surface is unchanged.

## Links

- Issue #370 (osquery companion), parent epic #5
- Issues #59, #72, #73, #74, #75, #132, #223
- [ADR 0011](0011-msrv-and-unsafe-code-policy.md)
- [ADR 0016](0016-server-database-and-tenant-scope.md)
- [docs/integrations/osquery.md](../integrations/osquery.md)
