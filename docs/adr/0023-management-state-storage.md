# 0023. Management state storage

- Status: proposed
- Date: 2026-12-22
- Deciders: Palisade maintainer

## Context

Everything an administrator changed through the console or the management API lived in the memory of
one server process. Only the admin audit log was written to Postgres. The tables for the rest
existed (migration `0046`), and startup read four of them, but nothing wrote them.

- **A restart undid security changes.** A disabled account worked again, a removed role came back,
  and MFA enrolled through the console was forgotten, so a password alone signed in.
- **Two servers disagreed.** The Kubernetes manifest runs two replicas and the cloud template scales
  to five. Each had its own users, sessions and policies.
- **The audit log could be wrong.** The change was made first and the record written afterwards, in a
  separate transaction that most handlers did not check.
- **One-time codes could repeat.** Override counters and the keys behind response codes started again
  after a restart.

[ADR 0016](0016-server-database-and-tenant-scope.md) already chose Postgres with row-level security.
This ADR decides how the management stores use it. The detail is in the
[design document](../architecture/management-state-storage.md).

## Decision drivers

1. A change that was acknowledged survives a crash, and one that failed leaves no trace.
2. Every server applies a security change from the next request.
3. A change and its audit record are stored together or not at all.
4. It is hard to add state that is silently not saved. That is how this gap arose.
5. The tested rules in about 35 stores, called from about 250 write routes, are not rewritten.

## Considered options

1. **Each store queries Postgres directly.** The usual design, with no copy in memory to go stale.
   It rewrites every store as async SQL (drivers 4 and 5): each new field needs a column, a read and
   a write, and forgetting one fails silently.
2. **Memory as a checked copy, saved around each request.** Middleware opens one transaction for a
   request that can change state, runs the existing handler, and writes whatever objects it changed.
   A version number tells every server when its copy is old. It meets all five drivers. It costs a
   small query per request, memory for the state, and changes that run one at a time.
3. **Save the whole state periodically.** Little work, but a crash loses recent changes and two
   servers overwrite each other (drivers 1 and 2).
4. **Rebuild state from the audit log.** No new tables, but the log is redacted by design, so
   passwords, secrets and full documents are not in it.

## Decision

Option 2.

- **One transaction per change.** Middleware around every management and console route takes a lock in
  Postgres, catches up with other servers, runs the handler, and commits what it changed together
  with its audit records. The client gets the answer after the commit. If anything fails, the client
  gets 503 and the copy in memory is loaded again.
- **Stores report changes by themselves.** Their lock notices when its content is borrowed for
  writing, so no store or handler has to remember to save.
- **Every request checks the version** and catches up first if its copy is behind. If the database
  cannot be reached, management requests are refused.
- **One table of documents**, `palisade.mgmt_object`, holds every kind of object. Tenants are also
  rows of `palisade.tenant`, which other tables reference.
- **Documents are encrypted unless their kind is marked readable**, with the row envelope of #227
  under `management.kek_file`. `serve` does not start with a database and without that file.
- **Every field of `MgmtState` is classified** as stored, not state, or not stored yet. A test fails
  for one that is not.

This stays `proposed` until the maintainer has two more results, gathered from a trial installation: the
time of a change in a tenant with 10,000 users and 50,000 approvals, and two replicas serving the same
console. If a change there takes longer than 250 ms at the 99th percentile, the largest stores move to
option 1.

## Consequences

### Positive

- Restarts, upgrades and extra replicas stop changing who can do what.
- Handlers and store rules stay as they are, and a new field in a stored object is saved without more
  code.
- The audit log and the state cannot disagree.

### Negative

- Management depends on the database being up. Agents keep enforcing their cached policy.
- Changes run one at a time across the installation. Reads do not wait for them.
- A change writes only the objects that differ, but finds them by serialising every object of the
  kinds it touched, so its cost grows with the number of those objects.
- The database does not check the documents, and reports over readable ones need JSON queries.
- Operators must create, back up and rotate one more key. Without it the server does not start.
- Some stores are not covered yet. `serve` logs which; the design document lists them.

## Security impact

This closes the failures above, which let a restart bypass account disabling, role removal and MFA.
Authorisation runs after catching up, so a right removed on one server cannot be used on another.
Failure is closed: without the database nobody signs in or changes anything, including the
break-glass account, whose recovery path is restoring the database. Stored state that does not parse
or decrypt stops startup, where it used to become the defaults.

The database becomes a more valuable target (TB-06). It now holds accounts, sessions and integration
secrets. A stolen backup does not reveal them without the key file, and session tokens are only
stored as hashes. Each encrypted value is bound to its tenant, kind and key, so moving one to another
row makes it unreadable. As ADR 0016 says, a compromised server can still reach every tenant.

`palisade.tenant_index` lists tenant IDs without row-level security, because the server must find its
tenants before it can set a scope. It holds nothing else.

## Links

- Design: [management state storage](../architecture/management-state-storage.md)
- Builds on [ADR 0016](0016-server-database-and-tenant-scope.md) and
  [ADR 0017](0017-cryptographic-algorithms-and-nonces.md)
- Issues #126, #127, #128, #132, #227
