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
- `TouchMap<K, V>` replaces a map that grows, such as alerts, ticket links or the signing audit log.
  It remembers which entries changed, so a save serialises those and not the whole map.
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
   write the ones that differ under a new version. Write the webhook deliveries the change queued.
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

A background job that must run on one server only, or that belongs together with its result, uses
`MgmtState::change`. It does the same as steps 2 to 6 for work that is not a request.

## Staying in step

A read compares the version in `mgmt_head` with its copy, which is one small query, and catches up if
they differ. A session revoked on one server is refused by the next request on any other.

A notification channel could avoid some of these queries, but a missed message would leave a disabled
account working, so the check stays.

## Tables

Migrations `0050` and `0052` add:

| Table | Holds | Row-level security |
|---|---|---|
| `mgmt_object` | One row per object: tenant, kind, key, version, and the document as `doc` (readable) or `sealed` (encrypted). A deleted object stays as a marker without a document, so that other servers see the deletion. | Yes |
| `mgmt_head` | The version of the last change | No, it holds one number |
| `tenant_index` | The IDs of all tenants, kept by a trigger on `tenant` | No, it holds IDs only |
| `mgmt_blob` | Files that belong to an object: evidence packs, and the input and result of an export job. Deleted when they expire. | Yes |
| `webhook_delivery` | The webhook queue and its log, kept for 30 days | Yes |
| `elevation_log` | The head of each tenant's elevation event chain, its retention and its pseudonym key | Yes |
| `elevation_event` | The elevation events. A trigger refuses changes, and lets go only of events that retention recorded as removed. | Yes |

The last four are not copied into memory. The server reads them when asked, in the transaction of the
running change if there is one. `mgmt/vault.rs` encrypts their contents.

The other management tables of migration `0046` stay unused, except that `create-admin` writes the
first account, role and binding there. The server takes those over the next time it starts.

A document has a `format`. A server that meets a newer one than it knows does not start.

## Secrets

Documents are encrypted with `EncryptedField` (AES-256-GCM, one key per row), under the key in
`management.kek_file`. A kind is stored readable only if its store says so, so a kind someone forgets
to classify is encrypted. Fields that hold a secret refuse to serialise except for storage, so they
cannot reach an API response.

Some keys belong to the whole installation: the OAuth signing key, the pepper for API tokens, and the
keys behind SIEM checkpoints, export links and approval links. The first server to start makes them
while it holds the lock on `mgmt_head`, and every other server loads them. A tenant's code-signing CA is
made by one request. Its private keys are stored only while the software key store is used; a hardware
module or key service keeps its own. The offline root key is exported once and never stored.

To rotate the key, set `management.kek_file` to the new key and `management.previous_kek_file` to the
old one, and restart. The server encrypts everything again at startup. Then remove the old setting.
With several replicas, stop the others first: they cannot read objects under the new key.

## Work that only one server may do

- **Webhook deliveries.** A server claims due deliveries with `FOR UPDATE SKIP LOCKED` and a lease of two
  minutes on the database's clock, sends them, and records the results in one change. If it stops in
  between, another server sends them again after the lease: delivery is at least once, and a repeat
  has the same event ID (`Palisade-Webhook-Id`), which receivers must use to recognise it.
- **Export jobs.** Claimed in a change, for 15 minutes. A job whose server went away starts again. Only
  the server that holds the claim can finish it. Finished jobs and their files are kept for 7 days.
- **Ticket polls.** Claimed in a change, per connector. A ticket is created with the same idempotency key
  every time, or looked up by its correlation ID first, so a repeated create does not make a second one.
  A note can be posted twice if a server stops just after posting it.

## Logs that are hash-chained

- **Admin audit** (`admin_audit`) is appended in the transaction of the change. The SIEM pull streams
  `admin-audit` and `policy-changes` read it, so a checkpoint works on every server.
- **Elevation events** are chained under a lock on the tenant's row in `elevation_log`, not under the
  lock for changes, so that many events do not hold up administrators.
- **Signing audit** is a kind of object, one per entry. Entries are appended in a change, so they are
  in one order. It has no retention.

## What is not stored

`serve` logs this as `not_stored`. It is the console's own copy of execution events and what is derived
from it: the event search, the SIEM pull stream `events`, and telemetry waiting to be sent to a
collector. In a production server nothing fills it (see below), and the enrolment service stores the
events themselves. After a restart a SIEM checkpoint for `events` answers 410 with the oldest checkpoint
that is valid, instead of skipping events.

Rate limits, access tokens fetched from other systems, and counters shown as status are each server's
own. `every_lock_in_a_store_is_classified` names them all with the reason.

## Limits

- **Measured small only.** Between two VMs with a nearly empty installation, a read took 1.4 ms and a
  change 4.8 ms at the median. Large tenants are not measured.
- **Large tenants.** Finding what changed serialises every object of a touched kind, unless its store
  uses `TouchMap`. The cost of one change grows with the number of those objects, not with the size of
  the installation. Closed approvals and old sessions are not pruned yet.
- **Memory.** Every server holds all objects, up to 50,000 alerts per tenant among them, and loads
  them again after a change that failed. Reports over the elevation log read the events they cover
  into memory.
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

`mgmt_stores.rs`, with two servers on one database:

- Forty webhook events arrive once each. One whose server stopped while sending arrives again under the
  same ID, after its claim ran out and not before.
- Events appended on both servers at once form one valid chain, which survives a restart and retention. A
  removed event is noticed.
- Two servers that start together have the same keys. API secrets, tokens and checkpoints from one
  work on the other.
- An evidence pack and an export made on one server can be downloaded from the other. No private key
  and no content appears in the rows. After a key rotation every table is under the new key.

`mgmt/restart_tests.rs` checks the rules of each store across a restart, without a database.

`every_field_is_classified` in `mgmt/mod.rs` fails when a new store is not stored.
`every_lock_in_a_store_is_classified` fails when a store keeps something in memory without a reason.
