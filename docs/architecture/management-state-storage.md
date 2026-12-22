# Management state storage

How the server keeps what administrators change, for
[ADR 0023](../adr/0023-management-state-storage.md). The code is in
`crates/palisade-server/src/mgmt/persist.rs` and `tracked.rs`.

## The parts

- The **stores** in `MgmtState` hold users, roles, policies and the rest in maps in memory, as
  before. Handlers read and change them.
- `Tracked<T>` replaces their `Mutex<T>`. It counts how often its content was borrowed for writing.
- Each store lists its maps in `parts()`: the name of the kind, which tenant owns an entry, and
  whether its documents may be stored readable.
- `persist::layer` is the middleware that connects the stores to the database.

## Making a change

For every request that is not a `GET`, `HEAD` or `OPTIONS`:

1. Read the whole body, so that a slow client holds up nobody.
2. Begin a transaction and lock the one row of `palisade.mgmt_head`. This orders changes across every
   server.
3. If the version in that row is newer than this server's copy, load the objects changed since.
4. Run the handler. It authenticates, authorises and changes the stores as usual. Its audit records
   are appended in this transaction.
5. For each store that was borrowed for writing, compare its objects with the last saved hashes, and
   write the ones that differ under a new version.
6. Commit. Then send live events and forward the audit records, and answer the client.

The handler runs in its own task, so a client that disconnects does not stop it half way. If it
answers 500 or 503, or panics, or the commit fails, nothing is kept: the transaction rolls back and
the copy in memory is loaded again before it is next used. If the connection is lost during the
commit, the reload finds out whether it happened.

A few handlers hash a password or wait for another system: signing in, connection tests and
synchronisation. They run without the lock and save when they finish. If another server changed the
same object meanwhile, the client gets 409 and tries again.

Changes made outside requests, such as last-activity times and job progress, are saved every five
seconds and at shutdown.

## Staying in step

A read compares the version in `mgmt_head` with its copy, which is one small query, and catches up if
they differ. A session revoked on one server is refused by the next request on any other.

A notification channel could avoid some of these queries, but a missed message would leave a disabled
account working, so the check stays.

## Tables

Migration `0050` adds three:

| Table | Holds | Row-level security |
|---|---|---|
| `mgmt_object` | One row per object: tenant, kind, key, version, and the document as `doc` (readable) or `sealed` (encrypted). A deleted object stays as a marker without a document, so that other servers see the deletion. | Yes |
| `mgmt_head` | The version of the last change | No, it holds one number |
| `tenant_index` | The IDs of all tenants, kept by a trigger on `tenant` | No, it holds IDs only |

The other management tables of migration `0046` stay unused, except that `create-admin` writes the
first account, role and binding there. The server takes those over the next time it starts.

A document has a `format`. A server that meets a newer one than it knows does not start.

## Secrets

Documents are encrypted with `EncryptedField` (AES-256-GCM, one key per row), under the key in
`management.kek_file`. A kind is stored readable only if its store says so, so a kind someone forgets
to classify is encrypted. Fields that hold a secret refuse to serialise except for storage, so they
cannot reach an API response.

To rotate the key, set `management.kek_file` to the new key and `management.previous_kek_file` to the
old one, and restart. The server encrypts everything again at startup. Then remove the old setting.
With several replicas, stop the others first: they cannot read objects under the new key.

## What is not stored yet

`serve` logs this list as `not_stored`, and it is lost at a restart:

- Alert rules and incidents, SIEM export jobs, OTLP export settings, the webhook delivery queue
- Ticketing connectors, chat account links
- The code-signing CA, OAuth signing keys, evidence packs, the elevation event log

Until these are stored, two replicas also hold different copies of them.

## Limits

- **Measured small only.** Between two VMs with a nearly empty installation, a read took 1.4 ms and a
  change 4.8 ms at the median
  ([run](../azure/windows-vm-walkthrough.md#the-browser-test-suite-passes)). Large tenants are not
  measured.
- **Large tenants.** Finding what changed serialises every object of a touched kind. The cost of one
  change grows with the number of those objects, not with the size of the installation. Closed
  approvals and old sessions are not pruned yet.
- **One change at a time.** Changes across the whole installation run in order.

## The console is not connected to the fleet

A separate piece of work: in a production server nothing fills the console's list of computers or its
execution events, and starting a deployment in the console only records it. Enrolled devices, their
events and the policy bundles they receive are handled by the enrolment service, which the management
code does not call.

When that is connected, computers and events should be read from the enrolment service's tables and
not copied into management state. A deployment ring should publish its bundle in the transaction of
the change that advances it.

## Tests

`crates/palisade-server/tests/postgres/mgmt_state.rs`, against a real database:

- After a kill, a new server has every object the old one had, and the session still works.
- A sign-out on one server ends the session on the other. Twenty changes made on two servers at once
  all succeed, and both end with the same state.
- When the audit insert or the state insert fails, the client gets 503 and neither is kept.
- Without the database, reads and changes are refused.
- Damaged documents and a wrong key stop startup. A rotated key works.
- A TOTP secret does not appear in the stored rows.

`every_field_is_classified` in `mgmt/mod.rs` fails when a new store is neither stored nor listed.
