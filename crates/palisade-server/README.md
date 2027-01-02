# palisade-server

The central management server: policy distribution, approvals, inventory and event storage.

**Status:** pre-alpha. It serves the console and management API, device enrolment and check-in, policy
delivery and event upload, with everything stored in Postgres. See [Not here yet](#not-here-yet).

## Setting up

```sh
# 1. Certificates, keys, secrets and server.toml. Prints the CA pin for agents.
palisade-server init --out-dir /etc/palisade \
  --admin-host palisade.example.com --agent-host palisade.example.com
# 2. The database and its two roles, with the generated passwords (as root). For a server elsewhere,
#    use `palisade-server create-database --admin-user <name> --admin-password-file <path>` instead.
./deploy/scripts/bootstrap-postgres.sh --local \
  --owner-password-file /etc/palisade/secrets/db-owner.password \
  --runtime-password-file /etc/palisade/secrets/db-runtime.password
# 3. The schema and the first administrator.
palisade-server migrate up --config /etc/palisade/server.toml
palisade-server create-admin --config /etc/palisade/server.toml \
  --username admin --email you@example.com --password-file admin.password
# 4. Start.
palisade-server serve --config /etc/palisade/server.toml
```

Then sign in to `https://palisade.example.com:8443`, create a group, and make an enrolment code under
**Computers, Enrol Computers**. That page shows the command that installs an agent.

`init` keeps files that exist and makes the ones that are missing. To replace the server certificate
before its 397 days end, delete `tls/server.crt` and `tls/server.key`, run it again with the same names,
and send `SIGHUP` (or wait up to 30 seconds for automatic hot reload). `tls/root-ca.key` is not needed for that: keep it offline. The issuing CA and
the policy and unlock keys last five years.

Agents check that the server's certificate chain ends in the root CA they were given (`CA_PIN`). A
certificate from another CA works for browsers only.

## Commands

```text
palisade-server init          --out-dir <DIR> --admin-host <NAME> --agent-host <NAME>
palisade-server serve         --config <PATH>   # run until SIGTERM or Ctrl-C
palisade-server check-config  --config <PATH>   # validate, then print the effective config
palisade-server migrate up      --config <PATH> # apply pending migrations, then verify
palisade-server migrate status  --config <PATH> # applied vs embedded migrations, as JSON
palisade-server migrate verify  --config <PATH> # checksums and row-level security checks
palisade-server inventory-top --config <PATH> --tenant <ID> [--group <ID>] [--limit 20]
palisade-server version
palisade-server dev-server <DIR> [--admin-port 8443] [--agent-port 8444]   # development only
                [--bind ADDR] [--server-name NAME]... [--enrol-rate N] [--checkin-interval SECS]
palisade-server dev-unlock <DIR> --device <ID> --op stop[,uninstall]      # development only
```

`--config` can also come from `PALISADE_CONFIG`. Exit codes: `0` success (including a
completed shutdown), `1` runtime failure, `2` invalid configuration or command line. `migrate
status` exits `3` when migrations are pending.

`check-config` runs every check `serve` runs before it binds a socket: the TOML and environment
overrides, value ranges, the certificate chain and private key, the agent CA bundle, the TLS
policy, the database password files and CA file, `management.kek_file` (required whenever
`[database]` is configured) and `management.previous_kek_file`, the refused `PG*` variables (see
[Database](#database)), and that each `public_url` host is a subject alternative name (DNS or IP) of the server
certificate. It reports every problem at once, prints placement warnings (see
[Overlay deployments](#overlay-deployments)), and prints the effective configuration as JSON
with secret files shown by path only.

## Offline application folder capture

Scan the same absolute directory on the packaging device before and after a
change. It may contain several applications. Each invocation prints its own
scan-key SHA-256. Keep those fingerprints with the corresponding archives.

```text
pal scan "C:\Apps" --device PACKAGER --out before.palscan
pal scan "C:\Apps" --device PACKAGER --out after.palscan
palisade-server capture-folder after.palscan --key-sha256 <after-pin> --root "C:\Apps\Billing" --name Billing --before before.palscan --before-key-sha256 <before-pin>
```

The offline command writes JSON containing the application, its
`palisade.capture.v1` definition, duplicate file paths and the rescan.
Omit both `--before` options for a single capture. Add `--csv` to export
the comparison, or `--flat` to include only immediate children. An
absolute UNC share path works when the scanner can read the share.

Membership covers identified programs, DLLs, drivers, scripts, Windows
installers and app packages under the selected root. Background changes
outside it are excluded. Every qualifying file inside it is in scope,
regardless of which process wrote it. The command compares observations
by relative path. Scan the entire selected folder in both runs because
scan archives carry file entries and a partial flag, without a list
of scan roots. A missing row means the later archive did not observe that
path. Importing the resulting definition or changing policy is a separate
administrative operation.

To reproduce the EXE/DLL install and patch check with MinGW-w64 installed:

```sh
cargo build --locked -p palisade-cli -p palisade-server
python3 .github/scripts/folder-capture-roundtrip.py --pal target/debug/pal --server target/debug/palisade-server
```

## Capture an installer process tree offline

Finish a signed baseline scan of the packaging folder. Run the installer,
record the UTC session end, then scan the same folder again. Keep the two
scan key fingerprints. Export canonical Palisade events for that device and
time window from a trusted event store, for example the development server's
`events.jsonl`. Supply the enrolled host ID and the installer's
`process.process_key` from its `process.created` record.

```text
palisade-server capture-install after.palscan --key-sha256 <after-pin> --before before.palscan --before-key-sha256 <before-pin> --root "C:\Apps\Billing" --name Billing --events events.jsonl --host-id <host-uuid> --root-process <pid>-<unix-microseconds> --until <utc-timestamp> --catalog-os-attr 2:10.0
```

The session includes the root creation time and ends immediately before
`--until`. Both signed inventories must cover the whole selected root.
The root event must name the scanned device. The event export supplies
the tenant and enrolled host identity. The scan signatures authenticate
the inventories only. Keep the trusted export with the archives for replay.

The report lists the installer, descendants and supporting event IDs.
Upgrade event readers before rolling out agents that emit schema 1.9.
These agents carry the creator's process key from the kernel process tracker. An older start without that field cannot establish a descendant.
A file enters the application when an individual event for a scoped process
names the same path and SHA-256 as the final scan. File integrity events
with a creator or modifier as actor establish writes. Process starts and
allowed or audited execution, module, installer and script observations
establish runtime use. Loaded OS files under the Windows directory are
filtered. Changes without a matching writer appear in `unresolved`.
This includes writes seen only through inventory deltas. The standard
process monitor supplies starts and image observations. Writer coverage
requires a source of attributed `integrity.fim.changed` events.

The JSON includes the existing application and capture formats. Requesting
`--catalog-os-attr` also returns an unsigned DER catalog definition in
`unsigned_catalog.der_base64` with PE image hashes and flat hashes for
the other captured files. `inventory_changes` covers the whole selected
folder. To check a patch, repeat the command with the original evidence
and add `--rescan patched.palscan --rescan-key-sha256 <patch-pin>`.
`rescan.member_changes` compares previously attributed paths. Newly
appearing paths remain candidates in `rescan.unattributed_new_paths`.

### Reproduce the bounded installation fixture

```sh
cargo build --locked -p palisade-cli -p palisade-server
python3 .github/scripts/install-capture-roundtrip.py --pal target/debug/pal --server target/debug/palisade-server
```

The POSIX fixture requires Python 3, `ps` and MinGW-w64. A local Python
installer and its child copy a locally built unsigned Windows EXE, a DLL
and two scripts. An unrelated process writes a fifth file in the same
directory. The harness records actual process IDs, creation times and
content hashes at copy completion, then wraps those receipts as canonical
test events. It replays the same inputs in reverse order and checks
byte-identical output.

| Replay | Known application files | Captured | Unrelated files included |
| --- | ---: | ---: | ---: |
| All writer receipts | 4 | 4 | 0 |
| One child write receipt withheld | 4 | 3 | 0 |

The complete catalog contains the four expected digests. Withholding
the receipt leaves `unseen.cmd` unresolved. The patch rescan finds one
changed member, one missing member, two unchanged members and one new
candidate. These measurements cover one instrumented installation.
Native Windows packaging with independently observed writer telemetry,
and the labelled 20-device, roughly 150-application grouping pilot with
a 90% correct-grouping target, still need qualification.

## Configuration

A TOML file; [`config/server.example.toml`](config/server.example.toml) documents every key.
Unknown keys are errors. Relative paths resolve against the directory of the file.

Every key can be overridden by an environment variable: `PALISADE_` plus the key path in upper
case, with `__` (two underscores) between levels. For example `PALISADE_LISTEN__ADMIN__PORT=9443`
or `PALISADE_TLS__KEY_FILE=/run/secrets/server.key`. Unknown `PALISADE_*` variables are reported
as warnings and ignored, so variables meant for other Palisade components do not stop the server.

| Key | Default | Notes |
|---|---|---|
| `deployment.profile` | `standard` | `standard` or `overlay` |
| `tls.cert_file` | required | PEM chain, leaf first |
| `tls.key_file` | required | PEM key (PKCS#8, PKCS#1 or SEC1). A secret file, see below |
| `tls.min_version` | `1.2` | `1.2` or `1.3`. TLS 1.3 is always preferred |
| `tls.profile` | `default` | `default` or `asd-strict`, see [TLS](#tls) |
| `listen.<name>.bind` | required (`127.0.0.1` for metrics) | An IP address, or a network interface name |
| `listen.<name>.port` | required (`9464` for metrics) | |
| `listen.<name>.public_url` | none | `https` URL clients use; checked against the certificate. Not on metrics |
| `listen.<name>.body_limit_bytes` | admin 16 MiB, agent 8 MiB, metrics 64 KiB | Up to 1 GiB |
| `listen.<name>.request_timeout_secs` | `30` | 1 to 3600 |
| `listen.<name>.max_connections` | admin and agent 4096, metrics 64 | |
| `listen.agent.client_ca_file` | required | CA bundle that agent client certificates must chain to |
| `shutdown.grace_secs` | `30` | Up to 3600 |
| `log.level` | `info` | `error`, `warn`, `info`, `debug`, `trace` |
| `database.host` | required if `[database]` is present | Host name or IP address |
| `database.port` | `5432` | |
| `database.name` | required | Database name |
| `database.user` | required | The **runtime** role. Must not own the schema or bypass RLS |
| `database.password_file` | required | A secret file holding the runtime role's password |
| `database.tls` | `verify-full` | `verify-full`, `verify-ca`, `require` or `disable`. The last two warn |
| `database.ca_file` | none | Extra trusted CA certificates (PEM). Only with `verify-*` |
| `database.max_connections` | `16` | Runtime pool size, 1 to 1000 |
| `database.connect_timeout_secs` | `5` | 1 to 300 |
| `database.auto_migrate` | on if `[database.migration]` is set | Apply pending migrations at start |
| `database.migration.user` | none | The **migration** role, which owns the schema |
| `database.migration.password_file` | none | A secret file holding its password |
| `management.kek_file` | required by `serve` with `[database]` | The 32-byte key that encrypts secrets in stored management state, as hex or base64 text. A secret file. Back it up: without it the server does not start |
| `management.previous_kek_file` | none | The key before a rotation. Remove it after one start |
| `clock.ntp_servers` | none | NTP servers for the clock health check, as `host`, `host:port`, `IPv4[:port]` or `[IPv6][:port]`, at most 8. In an environment variable, comma-separated. Empty: the clock is not checked and `serve` warns |
| `clock.max_offset_ms` | `1000` | Largest offset from NTP before health reports `clock_offset`, 1 to 3600000 |
| `clock.check_interval_secs` | `64` | 16 to 86400 |

`<name>` is `admin` (console, REST API, SSO callbacks), `agent` (agent traffic) or `metrics`
(probes with full detail, Prometheus/OpenMetrics `/metrics`, and `/version`). `admin` and `agent` are required.
`metrics` is optional; it is enabled by its section or by any `PALISADE_LISTEN__METRICS__*`
variable. Two listeners may not share a port on the same address (or on a wildcard of the same
address family); serving every surface on one port with path routing is not supported yet.

### Secret files

Secrets are only ever given as file paths, never as values, so the configuration file, the
environment, `check-config` output and the logs never contain them. The secrets are `tls.key_file`,
the database password files, and `management.kek_file` (plus `management.previous_kek_file` during
rotation). Each must be a regular file: `tls.key_file` is at most 64 KiB, and each management KEK
file is at most 4 KiB. On Unix it must not grant any
access to the group or others (`chmod 600` or stricter); otherwise the server refuses to start.
The database password files (`database.password_file`, `database.migration.password_file`) follow
the same rules, with a limit of 4 KiB; a trailing newline is not part of the password.
Its contents are held in zeroising buffers while loading, and error messages name the path and
the problem, never any content.

On Windows, provision each secret on a local volume with persistent ACLs, such as NTFS (SMB/network shares are not supported).
Use a directory where only the service account, SYSTEM and built-in Administrators can
create, replace or delete files. Before writing secret bytes, set the file owner to one of
those three identities and grant the account running the server Read access. Use ordinary
allow/deny entries. Remove any access grants to other accounts or groups, including
inherited grants to Users, Authenticated Users or Everyone. Disable inheritance if needed.
For example, an Administrators-owned file can grant the service account Read and
SYSTEM and Administrators Full Control. Use the same ACL when staging a replacement.
Inspect the owner with PowerShell `(Get-Acl -LiteralPath $path).Owner` and grants with
`icacls $path`. Run `check-config` as the service account to verify its access.
Development PKI creates both private keys with a protected DACL from the start.

## TLS

Every listener is TLS only; there is no plaintext listener and no option to add one. TLS is
provided by `rustls` with the `ring` provider
([ADR 0008](../../docs/adr/0008-cryptographic-algorithms.md)), cut down to an explicit
allowlist so a future default change in `rustls` cannot widen it:

| Profile | TLS 1.3 suites | TLS 1.2 suites | Key exchange |
|---|---|---|---|
| `default` | AES-256-GCM-SHA384, AES-128-GCM-SHA256 | ECDHE-ECDSA and ECDHE-RSA with AES-256-GCM-SHA384 or AES-128-GCM-SHA256 | X25519, P-256, P-384 |
| `asd-strict` | AES-256-GCM-SHA384 | ECDHE-ECDSA and ECDHE-RSA with AES-256-GCM-SHA384 | P-384 |

ChaCha20-Poly1305 is excluded. TLS 1.0 and 1.1 are not implemented by `rustls`. TLS 1.2 requires
the extended master secret extension, and the server's suite order is used. ALPN offers `h2` and
`http/1.1`.

The agent listener requires a client certificate that chains to `listen.agent.client_ca_file`;
a handshake without one fails. Matching the certificate to an enrolled device and checking
revocation is enrolment work ([#223](https://github.com/jusso-dev/palisade/issues/223)).

The HTTP listeners' (`admin`, `agent`, `metrics`) certificate chain, private key, and per-listener
`client_ca_file` bundles can be rotated without restarting the server (inbound syslog TLS still
requires a restart): send `SIGHUP` on Unix, or replace the files on disk (the server re-checks file
metadata every 30 seconds and swaps every HTTP listener's TLS configuration atomically once the new
identity, client CA bundles, and `public_url` SANs validate). Active connections finish cleanly on
their existing TLS session; on any validation error, the previous certificates stay active.

## Listeners and binding

`bind` takes an IP address (`127.0.0.1`, `100.64.0.7`, `::1`, `[fd7a::7]`, or `0.0.0.0` / `::`
for every interface) or the name of a network interface (for example `overlay0`; on Windows the
interface's friendly name). An interface binds every address it has. IPv6 sockets are always
IPv6-only, so `::` never silently covers IPv4 too.

Each listener has a supervisor that keeps it bound:

- An address that cannot be bound yet (an interface that is not up, an address not assigned yet,
  a port in use) is retried with exponential backoff from 1 s to 30 s. Readiness reports
  `listener_unbound:<name>` until every address is bound. This covers an overlay interface that
  comes up after the server at boot.
- A named interface is re-resolved every 5 s. New addresses are bound; addresses that vanish stop
  accepting.

Connections: the TLS handshake must finish within 10 s. The protocol follows ALPN: a connection
that negotiated `h2` is served as HTTP/2 only, and any other (including one with no ALPN) as
HTTP/1.1 only, so a client cannot switch protocols by sending another preface. The first request
must arrive within 30 s of the handshake, whatever the protocol, and each later HTTP/1.1 request
head within 30 s of the previous response; otherwise the connection is closed, so an idle or
stalled client cannot hold a connection slot. HTTP/1.1 request heads are limited to 64 KiB.
HTTP/2 allows 128 concurrent streams and 64 KiB of headers per request, with keep-alive pings.
A listener serves at most `max_connections` connections; a connection is accepted before it takes
a slot, so a socket with no clients never holds one, and while every slot is taken further
clients wait in the TCP backlog.

## HTTP stack

Every listener's router runs inside this middleware stack (outermost first):

1. **Request ID.** A client-supplied `Palisade-Request-Id` of 1 to 64 characters from
   `A-Z a-z 0-9 . _ : -` is kept; anything else is replaced by 128 random bits in hex. The ID is
   echoed on every response.
2. **Errors as problem details.** Every 4xx and 5xx response is an RFC 9457
   `application/problem+json` document with `type`
   (`https://palisade.dev/problems/<slug>`), `title`, `status`, `detail`, `instance`
   (`urn:palisade:request:<id>`) and `request_id`. Error bodies from inside the stack are
   replaced, so they cannot leak internals; only the `Allow`, `Retry-After` and
   `WWW-Authenticate` headers are kept. A 5xx `detail` tells the client to re-read before
   retrying a change. Errors that hyper produces before a request reaches the router (a malformed
   request line, oversized headers) are hyper's own minimal responses.
3. **Trace.** One span per request with `request_id`, `listener`, `method`, the matched route
   template (never the raw path or query) and `peer`, and one log line per response with
   `status` and `latency_ms`.
4. **Panic guard.** A panicking handler becomes a 500 problem. The panic message goes to the log.
5. **Timeout.** A handler still running after `request_timeout_secs` is cancelled with a 503
   problem.
6. **Body limit.** A body over `body_limit_bytes` gets a 413 problem, whether the size is
   declared in `Content-Length` or discovered while streaming.

Every response also carries `X-Content-Type-Options: nosniff`.

## Probes

Every listener serves:

- `GET /healthz`: liveness. `200 {"status":"alive"}` while the process can serve requests.
- `GET /readyz`: readiness. `200` when every listener is bound on every wanted address and the
  server is not shutting down; otherwise a `503` problem (`type` ending `not-ready`). On the
  admin and agent listeners the body carries only the overall status. On the metrics listener
  (loopback by default) it also lists the indicators:

| Indicator | Meaning | Readiness |
|---|---|---|
| `listener_unbound:<name>` | An address of the listener is not bound yet | 503 |
| `public_exposure:<name>` | `deployment.profile = "overlay"` and the listener is reachable on a public address | 200, status `degraded` |
| `shutting_down` | Shutdown has started | 503 |
| `database_down` | `[database]` is configured and the runtime role cannot reach it (also before the first check) | 503 |
| `database_schema:<verdict>` | The schema is `behind` (pending migrations), `newer` than this binary, or `damaged` | 503 |
| `database_role_unsafe` | The runtime role, or any role it is a member of, is a superuser, has `BYPASSRLS`, or owns or can create objects in the schema; or it is not in `palisade_runtime` | 503 |
| `clock_offset` | The system clock is further from NTP than `clock.max_offset_ms` (1 s by default) | 200, status `degraded` |
| `clock_unknown` | `clock.ntp_servers` is set but no server gave a valid reply (also before the first check) | 200, status `degraded` |

The database is checked every 5 seconds. The clock is checked every `clock.check_interval_secs`
over SNTP: the servers are tried in order and the first valid reply decides (#224, ISM-0988).
Replies are checked strictly (`palisade_proto::sntp`; fuzzed as `sntp_reply`), and a change
between synced, skewed and unknown is logged once. The check only reports; keeping the clock
right is the operating system's time service's job. A bad clock degrades the status but leaves
the server ready, because failing readiness would strand every agent for a problem a restart
cannot fix. Job-runner readiness joins this list with #126.

## Database

Postgres 16 or later, through `sqlx` ([ADR 0006](../../docs/adr/0006-server-database.md)).
Without a `[database]` section the server runs without one, as before, and logs a warning.

**Roles.** Two logins, never the same role:

- The **migration role** owns the database, the `palisade` schema and every table. Only
  `migrate up` and `auto_migrate` use it.
- The **runtime role** serves every request. It owns nothing, is `NOSUPERUSER NOBYPASSRLS`, and
  gets its table privileges through the `palisade_runtime` group role, which the migrations
  grant to. These properties are checked through role membership too, because a role can
  `SET ROLE` to any role it is a member of: no role the runtime login can reach may be a
  superuser, have `BYPASSRLS`, or own the schema or any table, function or type in it (an owner
  of `palisade.current_tenant_ids()` could replace it). `serve` refuses to start, and readiness
  reports `database_role_unsafe`, if any check fails.

[`sql/bootstrap.sql`](sql/bootstrap.sql) creates the three roles and the database; run it once as
a database administrator with `psql` (the file shows the command), then set the two passwords
with `\password`. `palisade-server` never needs a superuser.

**Migrations.** Forward-only numbered SQL files in [`migrations/`](migrations/), embedded in the
binary with `sqlx::migrate!`. Each runs in a transaction, as the migration role. Before anything
is created, `migrate up` checks that role: not a superuser, not linked to `palisade_runtime` by
membership in either direction, and the owner of the `palisade` schema once it exists. A run as
the wrong role changes nothing. The history
lives in `palisade._sqlx_migrations` with a SHA-384 checksum per file, so an edited migration is a
hard error. At start, `serve` refuses a database whose schema is newer than the binary, and with
`auto_migrate` applies pending migrations first; otherwise it starts not ready until someone runs
`migrate up`. `serve` also refuses a damaged schema. `migrate verify` also checks the structure that ADR 0006 requires: every table with
a `tenant_id` column (and the tenant table) has row-level security enabled and forced and has a
policy and `tenant_id uuid NOT NULL`, every foreign key between tenant-owned tables includes
`tenant_id`, and no role a `palisade_runtime` login can act as owns anything in the schema or is
a superuser or `BYPASSRLS`. New migrations must stay forward-only and avoid long table rewrites
(expand/contract).

**Tables so far.** `tenant` (a tree with one `root`, `organisation` and `template` kinds, a
`settings` object), `computer_group` (a tree per tenant), and `application` with
`application_member` (see [Applications](#applications)), `readiness_report`, and the
recommendation review tables `recommendation_item`, `recommendation_audit` and
`recommendation_change`, and the inbox tables `inbox_item` and `inbox_audit` (see
[Application inbox and policy coverage](#application-inbox-and-policy-coverage)). The audit tables
are append-only and have their own identity key and
`created_at`; every other top-level table has `created_at`, `updated_at`
and `revision`, maintained by a trigger: inserts start at revision 1 and every update adds 1, so
a client can use the revision for optimistic concurrency (#185). A row's `id` and `tenant_id`
never change. The rest of the schema arrives with the issues that use it.

**Tenant isolation.** Every tenant-owned table has `tenant_id uuid NOT NULL`, `FORCE ROW LEVEL
SECURITY` (the policies apply to the table owner too), and a policy
`tenant_id = ANY (palisade.current_tenant_ids())`, for reads and writes. The function reads the
`palisade.tenant_ids` setting; when it is unset or empty, no rows match. The only way the server
code runs a tenant-scoped query is `Database::tenant_tx(scope)`, which begins a transaction and
sets the scope with `set_config(..., true)`, the function form of `SET LOCAL`. The scope ends with
the transaction, so a pooled connection never carries it to the next request. Foreign keys
between tenant-owned tables include `tenant_id`, so a row can never reference another tenant's
row.

**What row-level security does and does not protect.** It stops a bug in a handler (a missing
`WHERE`, a wrong ID) from reading or changing another tenant's rows: the database filters every
query, whatever the code asks. The runtime role cannot turn it off: it does not own the tables, so
it cannot `DISABLE` or `NO FORCE` row-level security or change the policies, and with
`row_security = off` a filtered query fails rather than returning everything. It does **not**
protect against a compromised server process. That process holds the runtime role and chooses
the scope itself, so it can ask for any tenant (threat model AC-08). The integration tests
demonstrate both sides.

**Environment.** The Postgres client library reads some `PG*` environment variables. The server
refuses to start, and `migrate` refuses to run, while `PGPASSWORD`, `PGPASSFILE`, `PGOPTIONS`,
`PGSSLKEY`, `PGSSLCERT`, `PGSSLMODE`, `PGSSLROOTCERT` or `PGHOSTADDR` is set, because these would
override the configuration (a password outside a `*_file`, or a session setting such as
`row_security`).

**Queries.** Fixed SQL strings with typed bind parameters only. Compile-time-checked queries
(`query!`) need a live database or committed offline metadata; they are not used yet, and adopting
them, with a lint against string-built SQL, is part of #229.

## Overlay deployments

For a fleet reachable only through a private overlay network
([#239](https://github.com/jusso-dev/palisade/issues/239)), bind the admin and agent listeners
to the overlay interface or address, keep metrics on loopback, and set
`deployment.profile = "overlay"`:

```toml
[deployment]
profile = "overlay"

[listen.admin]
bind = "overlay0"              # or the overlay address, e.g. "100.64.0.7"
port = 8443
public_url = "https://palisade-server.overlay.example:8443"

[listen.agent]
bind = "overlay0"
port = 8444
public_url = "https://palisade-server.overlay.example:8444"
client_ca_file = "tls/agent-ca.crt"

[listen.metrics]
bind = "127.0.0.1"
```

Under the overlay profile, `check-config` and `serve` warn when a listener binds every interface,
is reachable on a public address, or (for metrics) is not on loopback. While the server runs,
public reachability is also reported as `public_exposure:<name>` in readiness. "Public" means
anything outside loopback, RFC 1918, the RFC 6598 shared space `100.64.0.0/10`, link-local,
IPv6 unique-local `fc00::/7`, and the documentation, benchmarking and reserved ranges.

The certificate must name every `public_url` host (the overlay DNS name or overlay IP) as a SAN;
`check-config` fails otherwise. The overlay is transport only: TLS and client certificates stay
mandatory over it.

Registration code `allowed_sources` and tenant console `ip_allowlist` / `ip_blocklist` entries
accept the presets `overlay-cgnat` (`100.64.0.0/10`) and `overlay-ula` (`fc00::/7`). Every overlay
node shares those ranges, so they only keep out machines that are not on the overlay. Duplicate
detection does not treat a move between an overlay and a direct address as a clone. The device
list reports `via`, `source_address` and `connectivity` (see
[Connectivity on the device list](#connectivity-on-the-device-list)). The deployment guide is
[docs/deploy/overlay-network.md](../../docs/deploy/overlay-network.md).

## Logs

`serve` writes one JSON object per line to standard error: `timestamp`, `level`, `target`,
`fields` (including `message`), `span` (the current span) and `spans` (every enclosing span, so
the request span's fields stay on the line when a handler opens a child span). The level comes
from `log.level`. No secret value is passed to the logger: the configuration holds only secret
paths, and the secret reader's errors never contain file contents. Secrets read from files are
held in `secret::Secret`, which is wiped on drop and prints as `[REDACTED]` in `Debug` and
`Display`. As a second line of defence, every log line is redacted on its way out
(`redact`, #227): any field, in the event or in any span, whose name has a segment such as
`password`, `secret`, `token`, `key`, `authorization`, `cookie` or `code` is replaced by
`[REDACTED]` (names ending in `file` or `path`, such as `key_file`, are kept, since they hold
paths), and admin API tokens (`pal_<env>_<id>_` keeps its prefix), `Bearer` and `Basic`
credentials and PEM private key bodies are masked wherever they appear. Tenant and principal fields
join the request span with the API work.

## Shutdown

On SIGTERM or SIGINT (Ctrl-C), or on Windows Ctrl-C, Ctrl-Break and the console close, logoff
and shutdown events (the handlers are registered before any socket is bound, so an early signal is
never lost): readiness fails, every listener stops accepting, and open connections are asked to
finish their in-flight requests and close (HTTP/1.1 after the current response, HTTP/2 with
GOAWAY). If any remain after `shutdown.grace_secs`, they are dropped. The process exits `0`
either way. A second signal during the drain exits `1` immediately.

## Not here yet

**Management state needs a database.** What administrators change is stored in Postgres and shared by
every replica ([design](../../docs/architecture/management-state-storage.md)). Without a `[database]`
section nothing is saved. What is kept in memory only is the SIEM pull stream of execution
events and telemetry waiting to be sent; `serve` lists them as `not_stored` at startup.

**The console and enrolled devices** share groups, computers, events and policy when the
configuration has `[database]`, `[enrol]` and `enrol.policy_key_file`
([design and limits](../../docs/architecture/console-fleet.md)).

The server does not have these yet:

- **Backup and restore commands.** Use PostgreSQL's own tools, and back up the configuration folder with
  `secrets/management-kek.key`: the stored secrets cannot be read without it.
- **The relay role**, runtime changes of the log level, and one port for both listeners.

## How long events are kept

Every hour the server deletes the events that agents uploaded more than `retention_days_events` days ago
(default 400). Set it per tenant, from 90 to 3650 days, with `PATCH /api/v1/tenants/{id}` or as
`events_days` in `PUT /api/v1/settings/retention`. The console shows it under **Settings**. The database
itself refuses to delete anything received in the last 90 days, which is as far back as the checks before
enforcement look. Every run that deleted something is in the audit log (`event.retention.delete`).

An active legal hold on a group or a computer keeps its events. A hold on the tenant, on a user, or on a
name that no longer exists keeps every event of the tenant, because which ones it means is not certain.

Deleting frees space inside the database for new events. The files on disk shrink only after
`VACUUM FULL`. The other periods in `/api/v1/settings/retention` are stored and not applied yet.

## Applications

The `apps` module ([#72](https://github.com/jusso-dev/palisade/issues/72)) groups the file
repository's identities (#64) and the files seen in decision events into **applications**, the
unit administrators approve, version and report on.

- **Evidence.** The facts of each file come from the stored `fileid.v1` record: the trusted
  signer's publisher and product, the version resource, Windows Installer codes, the package
  family name, the kind and the masquerade score. A file seen only in an event is never treated
  as signed. Devices' paths come from the repository's observations and the events.
- **Grouping** is a pure function, re-run as evidence arrives. Strong signals (score at least
  0.7) join files: the same `UpgradeCode` or `ProductCode` or package family (1.0), the same
  install root under `Program Files` or `%LOCALAPPDATA%\Programs` (0.9, split per product
  inside a vendor folder), the same trusted publisher and product (0.8), and a library loaded on
  at least 80% of a program's runs (the ratio). Weak signals (an unsigned file's company and
  product, a shared folder) only make suggestions to confirm. Libraries loaded by programs of
  three or more otherwise unrelated applications, framework packages and files installed under
  two roots are **shared components**, grouped on their own so a runtime never glues
  applications together. Files with a masquerade score of 50 or more are held for review, never
  grouped. Applications keep their ID across runs.
- **Edits**: merge, split (by version or folder), move, rename, confirm and remove. Each pins
  what it places, so the heuristics never undo it, and returns a record for the audit trail.
  Per-version views show what each version adds and removes, and the dependency check lists the
  libraries an application's programs load that are not members.
- **Capture.** Every capture workflow (packaging machine, running process, folder or share)
  produces one import format, `palisade.capture.v1`. Importing one makes an application of
  pinned members, and a rescan after patching lists changed, unchanged, missing and new files,
  with CSV export.
- **Storage.** `ApplicationStore`, in memory or in Postgres (`0003_application.sql`): both
  tables are tenant-scoped with row-level security, and a file is in at most one application per
  tenant.

Nothing here allows a file: rules come from recommendations (#74) an administrator accepts
(#75). Not here yet: the admin API, agent capture sessions and `pal capture`, signed offline
capture files, catalogue matching (#78) and incremental regrouping.

## Rule recommendations

The `recommend` module ([#74](https://github.com/jusso-dev/palisade/issues/74)) proposes allow
rules for what legitimately runs. Proposals only: guardrails, review, applying and auto-apply
([#75](https://github.com/jusso-dev/palisade/issues/75)) are below.

- **Candidates**: executable files seen at least 3 times on at least 2 devices (1 in a
  single-device tenant), or placed by a capture or an administrator. Files the current policy
  already allows, or explicitly denies, are skipped (a recommendation never works around a deny),
  as are masquerades.
- **Clusters**: one per application (#72), split by trusted publisher and product.
- **Identities**, in the policy trace's draft order: hash, publisher + product + lowest observed
  version, publisher + product, then path. A publisher rule needs a trusted signer and a product
  name on every file (ISM-1471), so no bare publisher rule is ever made. A path rule needs every
  sighting to be on a fixed disk with an ACL proving users cannot write it, and is never made for
  drivers. Each identity's drafts are validated with `palisade-policy` and evaluated: they must
  allow every file of the cluster, and every other repository file they would allow is reported.
- **Output**: the chosen rules (strongest by default; `UpdateTolerant` prefers publisher, product
  and version for signed files), alternatives, refused identities with why, the evidence, risk
  notes and a templated explanation. Drafts carry `source: recommendation` and a `review_by` date
  a year out (ISM-1582).
- **Default rule order** (decided in #75): `Strongest`, hash first, stays the default, so a
  recommended rule is never broader than its evidence. `UpdateTolerant` (publisher, product and a
  version floor for signed files) is an opt-in per run or profile.

### Guardrails and applying recommendations

`recommend::guard` ([#75](https://github.com/jusso-dev/palisade/issues/75)) holds the checks a
rule must pass before it can be applied. `check_rule` looks at one rule alone, so it runs for
every origin (recommendation, learning, manual, import); `check` adds the recommendation's
evidence, the policy in force and a lookback replay of the change. Each result has a stable ID,
a severity (`block`, `hold` for a second approver, or `warn`) and a message. A tenant may raise a
severity, or lower it to the guardrail's floor, never below: the floors are enforced when settings
are set and again when they are read.

| ID | Guardrail | Default | Floor |
|---|---|---|---|
| G001 | Path rule where users can write, or the ACL is not proven | block | block |
| G002 | Wildcard or prefix near the root, a share no administrator vouched for, or off a fixed disk | block | hold |
| G003 | Trust in a parent or grandparent process that matches a blocked launcher or whose identity is too broad to check | block | block |
| G004 | Identity is only a name or version-resource text | block | block |
| G005 | Publisher without product | hold | hold |
| G005b | Publisher without product, for a restricted publisher | block | block |
| G006 | A covered file looks like a masquerade, or advisory reputation rates it suspicious or malicious | hold | hold |
| G007 | Would allow something a deny rule in force blocks | block | block |
| G008 | Allows more than 50 other repository files, or files of another product | hold | warn |
| G009 | SHA-1 or MD5 only | block | block |
| G010 | Revoked or expired signer | hold | hold |
| G011 | Path rule that applies to drivers | block | block |
| G012 | Global destination for evidence from under 10% of its devices | warn | warn |
| G013 | Under 2 devices or 2 days of evidence, unless captured | hold | warn |
| G014 | Files in build output folders | warn | warn |
| G015 | Replayed events show the change allowing more than its own files, or blocking anything | block | block |
| G016 | Replay missing, empty or incomplete | hold | hold |
| G017 | Catalogue: priority-review category, end of life, below the supported version, or combined rating 8 or more | hold | hold |
| G018 | Catalogue: a known malicious tool | block | block |
| G019 | Evidence comes only from imported or offline sources (no agent evidence) | hold | hold |

Unknown facts count against the rule: an unproven ACL is user-writable, an unknown volume is
removable, and a change that was not replayed is held. Approval rechecks G003 against the
destination group's current settings. G006 uses the masquerade score and, when looked up,
advisory file reputation (see [File reputation](#file-reputation)).

`recommend::change` turns accepted rules into a **draft**: a copy of the published policy at the
next revision with the rules in a tagged "Recommended rules" allowlist, validated, to go through
the normal publish path. A published policy is never edited in place. `revert` is the forward
change that removes what an applied change added; reverting the latest change gives back the
previous document exactly, apart from the revision.

`recommend::review` is the review workflow. A run's checked recommendations enter review as
items (`intake`): `proposed`, or `held` when a guardrail holds them. Recommendations that a
dismissal hides, or that were already decided, are left out. Reviewers `approve`, `reject`, `hold`,
`dismiss` (scope: this recommendation, its cluster, or its files forever) and `restore`; reject,
hold, dismiss and revert need a reason. An item with a `block` result can never be approved. A held
item needs two approvals by different people. A reviewer can request a hold with a reason
through the development review action endpoint. It survives edits, subsequent recommendation
runs and dismissal followed by restoration. Editing an item clears its approvals. Every action
returns an attributed history entry carrying the guardrail and replay summary at the time.
`apply` puts approved items into one draft, with `approved_by`, `approved_at` and a justification
on each rule; `revert` undoes a recorded change with a forward draft.

On a PostgreSQL-backed production server, read a pending rule with
`GET /api/v1/groups/{group}/recommendations/{item}/rules/{rule}`. To propose an edit,
POST to the same URL with the returned item revision in `base_revision` and a replacement
inline `match`. Use a token with `recommend:group_write:{group}` for that group or
`recommend:write` for the tenant. Both grants allow reading. Read-only callers can use
`recommend:group_read:{group}` or `recommend:read`. Global destinations require a tenant grant.

The response includes the new revision and audit entry. An HTTP 409 can indicate a stale
revision. Read the current rule before retrying. Editing clears earlier approvals and replay.

To review the edit, use `GET` on the same rule URL with `/replay?revision=N` appended,
where `N` is the revision returned by the edit. The replay checks the current signed group
policy and the group's recorded evidence. Inspect `guardrails` and `missing_evidence`
for a blocked result. A `manual_review` result leaves the stored approvals and audit history
untouched. An HTTP 409 requires checking the revision and current group policy.

Inspect the edited rule at `GET .../rules/{rule}/replay?revision=N`. A human reviewer
with a destination write grant can POST the returned `revision` and `evaluation_hash`
to `.../rules/{rule}/approve`, with an optional `reason`. Each reviewer must use their
own token. The server checks the stored proposal against the current signed group
policy, settings, membership and evidence before saving the actor and replay receipt.
An author cannot approve the item. A manual hold or configured dual-review finding
requires two distinct reviewers of the same evaluation. After the first approval, read
the replay at the returned revision. Its `current_approvals` lists the signoffs that
still count. HTTP 409 requires inspecting the current item before retrying. Approval
records a review decision. Publication is a separate operation.

Auto-apply is **off by default** (`Mode::Disabled`) and opt-in per group (`Mode::AutoApply`). It
picks only items that:

- have neither a reviewer hold nor a `block` or `hold` guardrail result (warnings require opt-in);
- use hash or publisher + product + version rules (settings naming any weaker identity are
  refused);
- go to a named destination group (the global group only if allowed);
- were replayed against recorded events;
- fit `max_per_run` (25) and `max_per_day` (100).

Auto-applied rules are tagged `created_by: auto` and `auto-applied`. Turning the mode off stops
the next run, and applied rules stay until they are reverted.

Review state is kept in `ReviewStore`, in memory or in Postgres
(`0005_recommendation_review.sql`): items, an append-only history and the change records, all
tenant-scoped with row-level security. A write is refused if the item changed since it was read,
and a change can be reverted only once.

## File reputation

`reputation` (#206) asks pluggable file reputation lookup providers what they know about a file
hash, and folds their answers into one **advisory** status. Reputation informs review, alerts and
reports. It is never a reason to allow execution: a cloud-reputation check is not application
control (Essential Eight).

- **Providers** implement `ReputationProvider` (`id`, `kind`, `supports`, `rate_limit`, `health`,
  `lookup`). Built in: `rest_hash_lookup` (an `https` URL template with `{hash}` or `{hashes}`,
  an auth header from the secret store, per-minute and per-day limits, and a JSONPath-style
  response mapping), `local_list` (CSV or JSON known-bad and known-good lists, pinned by SHA-256),
  `known_good_set` (a reference set of known software, `clean` with confidence 30: known is not
  safe), and `fleet_prevalence` (hosts seen and first seen across the tenant, no opinion).
- **Verdicts** carry status (`clean`, `unknown`, `pua`, `suspicious`, `malicious`), confidence,
  detections (`matched/total`), threat names, first and last seen, prevalence and a provider
  reference. The combined status is the worst counted one (`malicious > suspicious > pua >
  unknown > clean`); a verdict counts when its confidence times its provider's weight reaches
  `min_confidence` (30). Disagreements are recorded.
- **Cache**: table `reputation_cache` (migration 0048), every answer including `unknown`.
  Default TTLs: clean 7 days, unknown and suspicious 1 day, malicious 30 days; a provider's own
  shorter TTL wins. Answers from public providers are shared across tenants only through
  `reputation_cache_shared`, and only between tenants that set `share_public_results`.
- **Scheduling**: a token bucket per provider for the per-minute limit, a per-day quota that
  resets at UTC midnight, and a circuit breaker (5 failures open it for 60 s). Files over the
  limit are returned as deferred. A provider failing for 30 minutes is reported `down`, and an
  exhausted quota is reported until it resets.
- **Privacy**: providers receive `FileHash` values only (SHA-256, and SHA-1 or MD5 when a provider
  needs them), so names, paths and contents cannot reach them. URL templates must be `https` to
  a public host, with no user information and no other placeholder, and the transport refuses
  non-public resolved addresses. File upload is off by default and needs the tenant setting, a
  per-file administrator approval and a size limit (5 MiB); every permitted upload is audited.
- **Consumers**: `file.reputation` events and approval panels show each verdict and detection
  ratio; G006 holds a recommendation covering a suspicious or malicious file; re-checks of
  allowed hashes (weekly by default) raise `detection.reputation.changed` with every rule that
  allows a file that turned malicious.
- **Guardrail**: the policy model has no reputation field, so no rule can test it, and
  reputation-based auto-approval is not offered. The optional `block_on_malicious` tenant setting
  generates a deny rule with its provenance in the justification, never an allow.

Wiring the lookup triggers (first sighting, approval-request creation, console and the periodic
re-check), the Postgres store and the production HTTPS transport into `serve` is follow-up work.

## Known-application catalogue

`palisade_server::catalogue` ([#78](https://github.com/jusso-dev/palisade/issues/78)) reads a
community-maintained catalogue of well-known applications, `palisade.catalogue.v1` (the JSON form
of the YAML source; see [the example](../../docs/examples/catalogue/README.md)). The catalogue
**only suggests**: a match never allows anything.

- **Entries** carry an ID (reverse-DNS slug), name, vendor, a category from a fixed taxonomy,
  identification, member entries, rule templates (publisher + product, with or without a version
  floor, or package family; never a bare publisher), risk factors, a business value, CPE names
  and review metadata. Unknown fields are refused, and every problem is reported at once.
- **Identification** is a trusted signer **with** one of the entry's products (optionally pinned
  to a leaf TBS hash), a package family with its publisher, or an installer upgrade code with its
  signer. A file name alone never matches. An application whose files match two entries is
  reported as ambiguous and left unassessed.
- **Risk** is reproducible from the factors: `1 + round(9 · Σ wᵢ·(vᵢ/maxᵢ) / 24)`, with weights
  remote control 4, credential access 3, code execution surface 3, known exploited
  vulnerabilities 4 (capped at 3), end of life 3, update cadence 1, signing hygiene 2, data
  exfiltration 3 and admin required 1. Factors based on a vendor's country or ownership are not
  included. The combined rating is the risk if it is higher than the business value, else
  `0.8·risk + 0.2·business`.
- **Recommendations** show the rating as a `catalogue` risk note. Guardrail `G017` holds
  recommendations for priority-review categories (remote access, file transfer, password
  managers, AI assistants, games, interpreters, admin tools), end-of-life entries, files below
  the supported version, and combined ratings of 8 or more. `G018` blocks known malicious tools.
- **Updates** carry a P-384 signature from a pinned catalogue content key. Under the default
  `notify_only` policy, both offline imports and scheduled downloads stage verified releases.
  An administrator must accept the reviewed revision before it changes ratings or holds.
  Older settings containing `auto_accept` load as `notify_only`. The `off` setting disables
  staging. Existing accepted releases and tenant overrides survive the upgrade.
- **Identity-only entries** declare `unassessed: true` and omit both ratings. The inbox
  prioritises these matches and G017 holds any recommendation.

On the development admin listener, `GET /api/v1/catalogue` returns the tenant's revision,
accepted catalogue, staged catalogue, overlay and pending diff. Use a bearer token with
`catalogue:read`. The development server writes its scoped token to
`catalogue-admin.token` in the private development directory. Submit changes to
`POST /api/v1/catalogue/changes` with `catalogue:write`, the revision just read, and
the action object. For offline staging, send `{"type":"stage","release":SIGNED_RELEASE}`,
where `SIGNED_RELEASE` is the complete JSON object generated by
`cargo xtask catalogue sign SOURCE PRIVATE_KEY.der`. Install the matching DER
SubjectPublicKeyInfo with `--catalogue-public-key PATH`. Repeat the flag during key
rotation. A release cannot supply its own trust anchor.

With content keys installed, the server uses the system `curl` to fetch the signed
release at startup and daily over HTTPS. Set `--catalogue-url URL` to select another
release channel. Use `--catalogue-offline` for a disconnected site. The release includes
the advisory mappings, so its signature and review cover both definitions and CVEs.

By default the development server holds the catalogue in memory. To keep it across restarts,
pass `--catalogue-db-config PATH` to `dev-server`. The named development database must
already be migrated and contain tenant `019a0000-0000-7000-8000-0000000000aa`. Catalogue
reads and changes run under the configured runtime role and tenant row-level security.

Review the diff, then send `{"revision":1,"action":{"type":"accept"}}`. A concurrent edit
returns HTTP 409. Read the new state and review it again before accepting. The
`settings` action sets `enabled` and `auto_update`. Its optional
`business_weight_percent` ranges from 0 to 100 and defaults to 20. When business value
exceeds risk, the combined rating moves that percentage of the distance from risk to
business value, rounded to the nearest whole number. Risk is the minimum combined rating.
Omitting the percentage keeps the tenant's previous setting. The `set_override` action takes an
accepted entry ID (`entry`) and its local changes (`value`). An optional `value.dictionary`
contains a source description, a `cpe` array and an `advisories` array with the same
version bounds and CVSS fields as the signed catalogue. Supply the complete desired
entry override on each edit. These offline mappings add to the signed advisories for
that entry and survive a catalogue update. Recommendation runs and inbox
scans use the same accepted snapshot and verified file identities.

For a catalogue proposal, submit an inbox action such as
`{"type":"approve_catalogue","entry":"org.example.editor","template":"publisher_product_version","revision":2}`
to `POST /dev/v1/inbox/actions` alongside the item IDs and actor. Use the current catalogue
revision. The request checks the selected template against each observed file, replays
the proposed organisation rules and submits them to recommendation review. The inbox
links the matching review items and waits for the organisation to publish. For an
optional catalogue deny proposal, submit `deny_catalogue` with an `entry`, `revision`
and a reason. Only the observed hashes matching that entry become deny-rule drafts.
A known-malicious entry can specify `identification.deny_hashes`, a list of whole-file
SHA-256 values with source references and the `deny_hash` template.

An entry's optional `advisories` list maps its CPE identifiers to CVEs. Each row contains
`cpe`, `cve`, `cvss_tenths` (0–100), and inclusive numeric product versions `first` and
`last`. The inbox shows the highest-scoring advisory per observed product version. Rule
hygiene flags coverage of affected file hashes. Missing or unparseable product versions
produce no finding.

## Prevalence, metering and rule hygiene

`inventory-top` reads the configured database using its runtime login. After migration 0013,
the command returns up to 20 files by default. Use `--limit` to request 1–100. It ranks each
hash by the number of enrolled, unrevoked devices that have it in their active inventories.
Multiple paths for one hash on a device count once. Completed snapshots,
including linked template copies, contribute inventory presence. Execution counts are available
through the separate metering report.

With `[enrol]` and `[database]` configured, production `serve` accepts snapshot
batches and deltas at `POST /v1/inventory` on the agent listener. The enrolled
certificate selects the device and tenant. The previous snapshot stays visible
until the final batch commits, including across server restarts.

The admin listener serves `GET /api/v1/analytics/inventory/top`. Give the
bootstrap operator token the `inventory:tenant_read` scope for its tenant.
Pass `?limit=1` for the first file or
`?group=UUID&limit=20` for a group. A token carrying only `inventory:group_read:UUID`
requires that exact group. The JSON array contains `sha256` and `devices_present`.
For development, start `dev-server` with `--inventory-db-config PATH`. The
development directory's `inventory-admin.token` grants tenant read access to
completed inventories in that database. Development agent uploads use memory.

Production inventory uploads also record `PropagatingFile` alerts. Read the newest
alerts with `GET /api/v1/analytics/inventory/propagation/alerts`. This endpoint
accepts the same inventory read scopes, group filter and limit as the ranking.
Each alert includes its group, SHA-256, emission time, blocked flag and ordered
device timeline. The default threshold is five devices or 2% of active group
members (rounded up), whichever is lower, within 24 hours.

Only directly reported copies in committed inventories count toward a crossing.
The server evaluates the current signed group policy and typed file identity.
If identity arrives later, the original cohort must still qualify. Template
copies need direct confirmation from the clone. Migration preserves known
non-clone copies with unknown first-seen times. Those copies become eligible
for a new crossing after removal and reappearance. Legacy clone rows
require fresh direct observations because their provenance was not recorded.

### Production per-file prevalence

The management HTTPS listener serves one SHA-256 at
`GET /api/v1/analytics/files/{sha256}` for `analytics:tenant_read`.
Use `GET /api/v1/groups/{group}/analytics/files/{sha256}` with either that
tenant grant or `analytics:group_read:UUID`. A hash without evidence in the
requested scope returns 404. Both routes read one PostgreSQL snapshot. The
counts and dates describe evidence observed by the service.

- `device_count_present` and `groups_present` use distinct unrevoked devices
  with a copy in their completed inventory, including template copies. The
  last 30 days of enrolment or check-in determine `active_devices`.
  `prevalence_pct` is 100 times `device_count_present / active_devices`.
  It can exceed 100 when stale devices retain copies. An empty denominator
  returns null. `active_devices_present` counts copies within the active cohort.
  Tenant-wide rarity uses the current copy count (at most two devices for `rare`, exactly one for `singleton`).
- `approval_by_group` contains one entry per group in `groups_present`. It
  evaluates the signed policy published for that tenant and group at `as_of`.
  An explicit rule returns its ID in `rule` and its decision in `by`
  (`allowed`, `denied`, or `other`). When every applicable deciding rule can
  be evaluated and none matches, the
  entry is `{"by":"unhandled"}`. Missing or unverifiable policy, insufficient
  file or runtime facts, or copies with different deciding rules yield `null`.
  A file with only historical evidence has an empty map.
  The evaluator uses the repository's content-based file kind and metadata.
  Where a rule needs copy-specific evidence, it uses the enrolled device ID
  and hostname, inventory size and Authenticode hash, and resolved fixed-volume
  paths with their reported writability. Path rules must agree under both
  directory case modes. Ambiguous invocation types return unknown. Signer rules
  can use a confirmed unsigned identity or a complete set of trusted embedded
  signatures with no catalog matches. A preferred publisher alone cannot
  establish the full signer list.
  These decisions describe explicit policy coverage. Device enforcement mode,
  execution outcomes and recommendation review status are separate.
- `device_count_executed_{1d,7d,30d,all}`, `execution_count_{7d,30d}` and
  `user_count` use successful execution and module-load decisions from
  authenticated event uploads. User counts cover distinct reported SIDs.
  Summary and Repeat counts fall at their last reported observation, in
  `(as_of - window, as_of]`. A summary crossing a cutoff has no exact
  individual launch times. Simulated, forwarded and future-dated observations
  are excluded. A blocked decision supplies dated evidence only.
- `first_seen_device`, `first_seen` and `last_seen` use dated decisions,
  committed direct inventory and explicit repository observations. Historical
  dates survive file removal. Staging, template seeding and a repository
  insertion time supply no sighting date. Legacy mutable inventory can establish
  a last sighting while its first remains unknown. An unknown first has a null
  scalar and no entry in the per-device map.
- Tenant history spans membership changes. The group route includes current,
  unrevoked members' evidence attributable to their current membership period.
  A decision window crossing a reassignment remains tenant-only. Group reports
  return null for tenant-wide `first_seen_tenant`, `rare` and `singleton`.

A newly inserted decision updates its device, distinct-user membership and UTC
day in the journal transaction. A rolling cutoff inside a day's observations
uses indexed journal rows for that hash and device. If raw retention removes
evidence needed to split a day, that window returns null. Whole-day aggregates
and sequence receipts survive pruning. Counts saturate at the wire limit of
an unsigned 64-bit integer. The existing inventory top-N and development
prevalence routes keep their response formats.

### Production publisher, product and application prevalence

On the management HTTPS listener, send a JSON target to
`POST /api/v1/analytics/prevalence` or
`POST /api/v1/groups/{group}/analytics/prevalence`. The grants, observation
windows, inventory semantics and tenant-only fields match the per-file report.

| Target | JSON fields |
| --- | --- |
| Publisher | `"by":"publisher"`, `"certificate":"leaf"` or `"pca"`, `"tbs_sha256":"<64 hex digits>"` |
| Publisher and product | The publisher fields plus `"product":"<exact product name>"` |
| Application | `"by":"application"`, `"id":"<application UUID>"` |
| File | `"by":"file"`, `"sha256":"<64 hex digits>"` |

The certificate key is the SHA-256 of the leaf or PCA to-be-signed certificate
from a computed, trusted repository signing state. Matching uses the requested
certificate role. Display names, unsigned records and incomplete certificate
keys supply no publisher attribution. A wire record containing text PostgreSQL
cannot represent in JSONB (such as an escaped NUL) retains its raw identity
with unknown report dimensions. Product uses the signer's product name
with a fallback to the computed PE product name. Current repository identities
and current #72 application membership classify historical observations. In a
group report, each included hash must have a current copy or attributable
history in that group. An empty match returns 404.

Each host and reported SID counts once across matched hashes. Execution totals
sum occurrences, and a partial day with insufficient evidence makes the whole
window null. `device_count_executed_30d` reports hosts that used the target in
30 days. `active_devices_present` counts hosts in the active fleet with a
current copy.

`distinct_files` counts matched hashes and `distinct_versions` counts their
known versions. Publisher reports use the computed PE file version. Application
reports use the stored member version, falling back to computed product version
and then file version. `versions` maps each known version to distinct hosts
with a current copy. A host with two versions counts once in each.
`files_without_version` counts matched files lacking a version.
`devices_without_version` counts hosts currently carrying any such file.
Repository insertion supplies no sighting time, and a device's past execution
supplies no current copy.

For the most prevalent targets, append `/top` to either prevalence route
and POST one of these bodies with the same analytics grant.

| Ranking | Example body |
| --- | --- |
| Publisher | `{"by":"publisher","certificate":"leaf","limit":20}` |
| Publisher and product | `{"by":"publisher","certificate":"pca","group_by_product":true}` |
| Application | `{"by":"application","limit":10}` |

Each array entry contains a detail-report `target` and `device_count_present`.
The default limit is 20, with 1–100 accepted. Results include attributed targets
with at least one current copy in scope. Missing or untrusted certificate roles,
unknown products and unassigned hashes contribute no vote to the corresponding
ranking. Each device votes once per target across paths and hashes. Counts sort
descending, then by certificate digest or application UUID and exact product
name in ascending byte order. An empty scope returns `[]`.

PostgreSQL updates the tenant and group counts in the same transaction as a
completed inventory change, group move, revocation, identity refresh or
application membership edit. Rank reads use these stored counts.

#### Execution prevalence scale qualification

Point `PALISADE_TEST_DATABASE_ADMIN_URL` at a disposable local PostgreSQL 16+
cluster with database and role creation privileges. Run this command from the
workspace root.

```sh
cargo test --locked -p palisade-server --test tls_compliance production_execution_prevalence_at_scale -- --ignored --nocapture
```

The fixture enrols 1,000 software-key devices across two groups of 500, plus
one foreign-tenant control. For every device, it obtains a registration code
with `POST /api/v1/enrol/codes`, submits a signed `POST /v1/enrol` and uses
the issued client certificate for `POST /v1/events` over mTLS. The test clock
advances one minute per ten enrolments. The fixture simulates the agents,
launches and Summary construction. The fixture
seeds tenants, groups and application memberships directly in PostgreSQL.
Trusted signing metadata for 2,000 hashes enters through the authenticated
repository route `POST /v1/repo/identities`. The fixture issues operator
grants through the token store. Inventory uploads and check-ins are omitted.

The independent ledger contains 303,004 launches over 100,000 distinct hashes,
including 176,727 launches in the 7-day window and 252,491 in the 30-day
window. Each fleet device sends its newer half-batch first, delivers older
sequences late, then resends the complete chain. All 101,004 original Summary records receive
stored acknowledgements and all 101,004 replays receive duplicate
acknowledgements. The foreign device uploads another 97 launches for the
shared file. After restarting both listeners and reconnecting to PostgreSQL,
the fixture replays one device again. On Apple Silicon, the trial passed all
comparisons in 109.95 seconds on PostgreSQL 16.16 and 103.11 seconds on
PostgreSQL 17.12. Both timings exclude compilation.

- Every daily counter across 101,000 file/device/UTC-day rows. All 100,999
  file/device pairs also have matching first observation, last observation,
  last execution and distinct user count.
- Authenticated reports for all 100 applications in tenant and both group
  scopes, 12 individual files, two leaf certificates, their common PCA and
  both PCA/product combinations. The checks cover distinct executing devices
  over 1/7/30 days and ever, distinct users, 7/30-day execution totals and
  per-device first sightings. The shared file exercises all 1,000 fleet
  devices and the foreign tenant with different expected totals.
- UTC midnight and the exact rolling cutoffs, including adjacent
  microseconds, same-day buckets split by a cutoff, and group-token denial
  for sibling and tenant-wide reads.

This fixture covers sequential loopback HTTP uploads and simultaneous
launches within each Summary. Windows collection and spooling, launches
spread through a single Summary across a cutoff, concurrent upload capacity
and a 10,000-device execution fleet remain outside its measured scope.
The smaller `production_file_metrics_follow_commits_and_observation_time`
test covers a Summary spanning a cutoff, membership changes and raw retention.

### Production software metering

With PostgreSQL and enrolment configured, the management HTTPS listener accepts
`POST /api/v1/groups/{group}/analytics/meter`. Grant the operator token
`analytics:group_read:UUID` for that group or `analytics:tenant_read` for its tenant.
Supply a target and an explicit half-open UTC window.

```json
{
  "target": {"by": "hash", "sha256": "abababababababababababababababababababababababababababababababab"},
  "from": "2026-11-24T00:00:00.000000Z",
  "until": "2026-11-25T00:00:00.000000Z"
}
```

Supported target objects include:

- `{"by":"hash","sha256":"..."}` for one SHA-256 digest.
- `{"by":"product","publisher":"Example Ltd","product":"Editor"}` for an exact trusted publisher and product from the tenant's stored file identity.
- `{"by":"file_name","name":"editor.exe","directory":"C:\\Apps"}` counts decisions whose reported path matches the name and optional directory, case-insensitively. Identical files launched from other directories are counted separately when a directory filter is set. Completed process intervals match their own start path.
- `{"by":"application","id":"..."}` for the tenant's stored application member hashes.

Product and application lookups use the current database snapshot and only hashes
in scoped decisions or completed process intervals overlapping the window.
Missing attribution contributes no matching files. JSON is the default response.
Use `?format=csv` for day, user, device and group counts or `?format=summary_csv`
for one row with totals and concurrency coverage.

The JSON report counts executions from enrolled `/v1/events` uploads by UTC day,
device, group and tenant-salted user pseudonym. Only events recorded for the
requested group on its current unrevoked devices contribute. An exact upload
retry counts once. A Summary contributes its count on its last observed day.
Location totals use the path carried by the decision envelope. FirstSeen counters
and audit repeats can group identical hashes from multiple paths under one exemplar.
Older Summary producers could also merge different normalised paths sharing a raw path.
`boundary_occurrences` counts occurrences in aggregates overlapping a window
edge, including aggregates whose last observation falls outside the window.
The launch total includes the aggregate only if its last observation is inside.
Paired process observations can establish a lower bound on peak concurrent users.
Without an attributable overlapping pair, the peak is null and coverage is `unknown`.

This read scans the group's retained journal because aggregate observation times
and process endpoints can straddle the requested window. It returns HTTP 422
if scoped envelopes and attribution records together exceed 64 MiB.

### Production rule hygiene

With PostgreSQL and enrolment configured, the admin listener serves
`GET /api/v1/groups/{group}/analytics/hygiene`. Grant the operator token
`analytics:group_read:UUID` for that group or `analytics:tenant_read` for its tenant.
The report verifies the signed group publication and reads its enabled rules,
current unrevoked membership and counter history in one database snapshot.
It returns the publication hash, version, policy revision and per-rule evidence.

Agents upload counters over mTLS at `POST /v1/hits`. The server records the group
at ingestion and deduplicates retries. Moving or reactivating a device starts a
new membership period. Counters spanning that boundary can establish a dated
match within the new group. Their deltas and observation window cannot establish
group totals or inactivity. Existing enrollments begin a known membership period
when migration 0033 runs. A rule qualifies as unused after 90 days
of continuous observations on every current group device at the published policy
revision. Missing, legacy, stale or conflicting evidence leaves activity unknown
unless a recent match establishes use.

Each rule returns `review_due`, its effective UTC review date, or null when
unknown. A date before the report day adds `stale`. Allow and trust rules can
derive the date from authored creation time plus 365 days. Enforce promotion
retains these dates with the exact publication hash after verifying the draft
against the signed base and governance digest. Closing its Learning window
preserves them. Legacy and envelope-only publications usually carry only the
digest. The report lists `stale` in `unassessed_flags` whenever any reported
rule lacks a date.

For `risky_coverage`, the report checks version advisories in the tenant's
accepted catalogue, including its enabled overrides. It reads live files from
the active inventory generations of current group members, resolves their
tenant-scoped identities, and checks each enabled permit rule against files
whose observed product versions fall in an advisory's affected range. The
response identifies this source as `catalogue_version_advisories`.

A rule can have a confirmed hit while `unassessed_flags` still includes
`risky_coverage`. This happens when other evidence is incomplete, for example
when a member lacks inventory, a file lacks a unique catalogue match or a
parseable version, or an unflagged rule needs missing execution facts. An
absent or disabled advisory source also leaves the flag unassessed. A complete
result covers the accepted version advisories only.

#### Draft a bulk retirement

On the admin listener, POST to `/api/v1/groups/{group}/analytics/hygiene/retire`
with the `policy:group_draft:UUID` or `policy:tenant_draft` grant. Supply
`change_id` (a new UUIDv7), the hygiene report's `policy_hash` as `base_hash`, the full authored
policy under `source`, the selected rule IDs under `rules`, and a `reason`.
For a policy with empty governance metadata, `source` can be omitted.
The source must reproduce the signed single-policy group body, including its
governance digest. An envelope alone cannot recover missing governance metadata.

The server rechecks every selected rule under the same transaction that saves
the draft. Each current member must report continuous coverage for the exact
bundle hash over the 90-day window. An agent with zero hits sends an empty
report. Older reports without a hash still contribute to hygiene and can
establish use. They cannot authorize retirement. A new match, insufficient
coverage, a protected rule or a changed publication prevents the whole edit.

The receipt contains one validated next-revision document, the authenticated
actor and token ID, the reason, each rule edit, the signed base and the usage
evidence. Retrying with the same token, change ID and request returns the saved
receipt. GET `/api/v1/groups/{group}/analytics/hygiene/retire/{change_id}` with
`policy:group_read:UUID` or `policy:tenant_read` to review it later. Publication
requires a separate manual decision.

### Fleet lab routes (#240)

`dev-server` writes a private `fleet-admin.token` with `enrol:read`, `enrol:write`,
`devices:read`, `devices:write`, `health:tenant_read`, `policy:read` and `policy:write`, for
`cargo xtask fleet` ([fleet-lab.md](../../docs/fleet-lab.md)). `--bind` and `--server-name` put
the listeners on a lab network under a name in the certificate. The unauthenticated `/dev/v1/*`
routes still answer loopback callers only. `POST /api/v1/dev/policy` takes the same body as
`POST /dev/v1/policy` with a `policy:write` bearer token, so a remote console can publish.
`--enrol-rate` raises the per-source enrolment limit (default 10 a minute) for guests behind
one NAT address, and `--checkin-interval` shortens the check-in interval.

`POST /api/v1/devices/{id}/check-in` requires `devices:write`. It queues a signed
`ForceCheckIn` command for the device, valid for 10 minutes, and nudges the device over its
push stream. It replies `202` with the `command_id`, or `404` for an unknown or revoked device.
`GET /api/v1/devices/{id}/commands/{command_id}` requires `devices:read` and reports where that
command stands: `pending`, or `acknowledged` with the agent's `status` and `acked_at`, the server
time the acknowledgement arrived. An agent fetches and acknowledges commands inside a check-in,
so a check-in after `acked_at` came after the command ran.
Device rows in `GET /api/v1/devices` include `last_ip`, the source address of the latest
check-in.

### Mode on the device list

`GET /api/v1/devices` requires `devices:read` and lists the caller's tenant.
Each device row includes two nullable fields.

- **`last_reported_mode`** comes from the latest stored, authenticated check-in.
  It includes the device's base `mode`, protection `status`, any reported time-box
  details, and the server receipt time `received_at`. Read access requires
  `health:tenant_read` or `health:group_read:UUID` for the current group. A device
  awaiting its first report or whose latest check-in omitted mode shows null.
  `stale` becomes true after three configured check-in intervals, when the
  reported window expires, when a reported class-default change is due, when
  a later device contact supersedes the receipt,
  or when the device is marked stale. A receipt ahead of server time is also stale.
- **`desired_policy_mode`** requires `policy:read`. It gives the verified signed
  bundle's `base_mode`, explicit `mode_by_type` overrides, `policy_version` and
  `bundle_hash`. The source is `group` for a group publication or `quarantine`
  for a signed lockdown bundle already cached for delivery. It stays null until a
  signed bundle matches the device's tenant, group and publication metadata.

Both fields are null on revoked devices. A missing read grant leaves its field
null. For example, `last_reported_mode.mode = learning` alongside
`desired_policy_mode.base_mode = enforce` means the device last reported Learning.

An agent with an installed bundle can also supply `last_reported_mode.class_defaults`.
Its `policy_version` and `bundle_hash` identify the agent's running bundle.
An optional `next_change_at` gives the next scheduled base-mode change. Each
entry in `modes` gives an `object_type` (including the script kind) and the mode
the evaluator resolves for that class, sampled at check-in before matching rules
or applying object-specific facts. This includes the current base mode, per-type
overrides, control-level caps and the device state used by the evaluator. For
example, `dll_control: off` yields `library: monitor` if a library is evaluated.
A mandatory deny, early-boot driver policy or logon grace can change an individual
decision. Use event and native-control evidence to establish what happened to a launch.

The first check-in uses the release format. An authenticated check-in response
advertises `palisade-class-modes: 1` in HTTP headers or gRPC metadata for the
next round. An absent field or absent class means unknown, including reports
from older agents and built-in policies. A newer receipt supersedes older class
evidence even when it contains aggregate mode alone. Migration 0029 stores
class defaults alongside the aggregate, tied to the same receipt. Apply it
before starting the updated server.

### Connectivity on the device list

Each row of `GET /api/v1/devices` also carries:

- **`via`**: `overlay` when the last authenticated connection (enrolment or check-in) came from an
  overlay address (`100.64.0.0/10` or `fc00::/7`), otherwise `direct`. A relayed connection
  arrives from the relay's address. Null before any connection is recorded.
- **`source_address`**: that connection's source address.
- **`connectivity`**: `online` while the device holds a gRPC push stream, `polling` while its
  check-ins arrive within three check-in intervals, `offline` after that (or before the first
  check-in), and `stale` once the cleanup policy has marked it. Revoked devices are never
  `online`.

### Device health

The admin listener serves `GET /api/v1/devices/{device}/health`. A bearer
token needs `health:tenant_read` or `health:group_read:UUID` for the
device's current group. The endpoint resolves the tenant from the token and
returns HTTP 404 for unknown devices, revoked devices, devices outside the
granted group or tenant, and devices awaiting their first check-in.

The JSON response contains the latest coarse `summary` and its server
receipt time `received_at`. The `mode` field contains the base mode, protection
status, any time-box details and optional class defaults from that same check-in.
`mode_stale` uses the device list's freshness calculation. A missing mode report
leaves both `mode` and `mode_stale` null. The `detail` and `detail_at` fields refer to
the latest check-in that included bounded diagnostics. Older agents can
send just the summary. Both detail fields are null until the first detailed
report arrives. The server scrubs diagnostic credentials before storage.

`dev-server` issues a private `health-admin.token` in its development
directory. It stores one snapshot per enrolled device in memory by default.
Pass `--health-db-config PATH` to store health in a migrated development
database containing the development tenant. Development enrolments and
their certificates remain specific to that server instance. Production
composition requires the enrolment service and an operator token provider.

`palisade_server::analytics` ([#76](https://github.com/jusso-dev/palisade/issues/76)) computes,
from the evidence, the applications, the policy and agents' rule hit reports, with the time given
by the caller:

- **Prevalence** per file, trusted publisher, publisher and product, and application:
  - devices present;
  - devices executed in the last 1, 7 and 30 days and ever;
  - users and executions in the last 7 and 30 days;
  - first and last seen, first sightings per device and the current file approval in each enrolled group.
  - prevalence over the active devices (activity in the last 30 days), and rarity (`singleton`,
    or `rare` at 2 devices or fewer);
  - for applications, devices per version.
- **Propagation**: unapproved or blocked files that reached at least 5 new devices, or 2% of
  active devices (whichever is fewer), within 24 hours, with the spread timeline. The group
  query uses the published policy and reports newly seen files on identified servers after
  checking earlier sightings across the tenant.
  The development agent listener also emits `PropagatingFile` when a newly accepted
  execution decision crosses the default threshold during an event upload. Its denominator
  is enrolled, unrevoked group members seen or enrolled in the past 30 days. Each device
  contributes its earliest observed timestamp for that file, including the first timestamp
  in an allowed summary. Simulations and future-dated reports contribute zero. A reported
  block or would-block qualifies in any mode. Other decisions use the published group
  policy, observed paths and the repository identity to establish coverage.
  `GET /dev/v1/analytics/propagation/alerts` returns the group's emitted alerts and
  timelines. The development process retains the latest 128 alerts per tenant. An
  evicted file's first sightings are recovered from that tenant's retained events.
  The authenticated inventory endpoint also checks newly committed snapshots and deltas.
  Alerts identify the evidence as `source: current_inventory` or `source: execution_event`.
  Inventory timelines include only current, directly reported copies from distinct group
  members. Removing the final path ends a device's period of presence. Replacing a
  snapshot or moving a file between paths preserves that period while a copy remains.
  A clone's template seed contributes to inventory prevalence. Its own uploaded inventory
  supplies direct propagation evidence. If the file's policy object type is unknown,
  its accepted repository identity triggers a fresh check against current membership,
  the published policy and surviving copies. Inventory evidence records no executions.
  These live alerts use the development ingest path and process-local history.
- **Software meters** by hash, publisher and product, application, or file name (optionally under
  a directory). File name meters count launches at each decision's normalised path (or its
  reported path when no normalised path was recorded). Pathless launches still count in
  matching hash, product and application meters. Reports include executions by day, user, device
  and enrolled group, unique users and peak daily users. The JSON field `peak_concurrent_users` counts distinct SIDs
  whose observed process lifetimes overlap inside `[from, until)`. Each SID counts once
  across processes and devices. The meter pairs synchronised `process.created` and
  `process.exited` events by tenant, device and process instance (PID plus creation time).
  A start supplies the user and target image or path. Native Kernel-Process stops carry
  the instance key. PID-only OS audit or classic kernel stops cannot close an interval.
  The numeric peak has `concurrency_coverage: observed_lower_bound` because collection
  can miss processes. With no matching, completed intervals the peak is `null` and
  coverage is `unknown`. This includes summary-only, start-only and inventory-only evidence.
  Use `?format=summary_csv` for a row of totals with both peaks and coverage. An empty peak
  cell means unknown. The existing `?format=csv` exports execution counts by dimension.
  Allowed summaries and repeats carry their reported
  counts. The agent groups allowed Summary-mode decisions by UTC day. Meters assign each
  batch to its last observation and report counts crossing the requested interval in
  `boundary_occurrences`. Enforced blocks, module loads and simulated
  decisions contribute zero runs. Run `cargo xtask analytics-fleet` for the replayed
  Summary-mode meter and the 1,000- and 10,000-device in-memory file counts.
- **Rule hygiene**:
  - hits in the last 7, 30 and 90 days, devices hit and last hit, merged across hit reports
    (snapshots are skipped);
  - Each rule has an `activity` of `matched`, `unused` or `unknown`. The default
    lookback is 90 days. To qualify as unused, the published revision needs
    continuous counter coverage on every currently enrolled, unrevoked group
    device. The window ends at the earliest of their latest reports. Each must
    be within the policy's reporting interval. A match exactly at the cutoff
    qualifies as old. Missing history, including legacy reports without
    `observed_since`, cannot establish inactivity. A counter reset or restart
    begins a new observation window.
  - Other flags include `stale`, `over_broad`, `redundant`, `exception_ageing`
    and `risky_coverage`.
  - To review a retirement, POST `/dev/v1/analytics/hygiene/retire` with
    `policy_id`, `base_revision`, selected rule IDs in `rules`, `actor` and
    `reason`. Both hygiene routes accept `unused_days` from 1 through 3650.
    The server checks every selection against current evidence and returns
    `document` at the next revision plus one `change` with actor, time, reason
    and before/after values. The server logs the receipt as one structured
    `dev.policy.retirement_drafted` event per successful draft request. Submit
    the reviewed document through the usual policy publication path to apply it.
    Drafting uses the JSON authoring document retained by the development server.
    An imported agent bundle omits governance metadata and cannot supply that source.

## Imported and offline discovery sources

The `discovery` module ([#73](https://github.com/jusso-dev/palisade/issues/73)) learns from evidence
that doesn't come from a live agent, and feeds it into application grouping (#72) and
recommendations (#74). The parsers are in `palisade_proto::discovery`, and every one has a size
cap and a fuzz target:

- **EVTX**: an exported OS code integrity or rule-collection log. It goes through the same
  decoder, 3076/3077 ↔ 3089 correlation and mapping files as the agent (#58).
- **CSV**: a telemetry export, read through a column profile. The built-in profile is the
  documented column set (`Timestamp`, `DeviceId`, `DeviceName`, `ActionType`, `FileName`,
  `FolderPath`, `SHA1`, `SHA256`, `IssuerName`, `IssuerTBSHash`, `PublisherName`,
  `PublisherTBSHash`, `AuthenticodeHash`, `PolicyId`, `PolicyName`). Columns can come in any
  order, values are strict, and rejected rows are reported with reasons. If broken CSV syntax
  makes the next row boundary uncertain, parsing stops. The import reports `truncated: true`
  when input remains unread.
- **osquery**: `file`, `hash`, `authenticode`, `processes` and `programs` results (or joins of
  them), as JSON logger output or an `osqueryi --json` export. osquery is never part of the agent
  (#370).
- **Offline scan**: `palisade.offline-scan.v1`, defined here for the future `pal scan`.

Imported evidence is weaker than agent evidence, and is labelled that way:

- A file is keyed by SHA-256, falling back to the Authenticode SHA-256. SHA-1 is kept as evidence
  only and never identifies a file (ADR 0008/0017).
- Reported signers are never trusted publishers, and imports can't show a path is on a fixed disk
  users can't write. So a recommendation built from imports alone can only be a hash rule.
- Each source's confidence is below the agent's (EVTX 70, offline scan 60, osquery 50, CSV 40).
  A labelled recommendation lists its `sources` and carries `confidence` and `auto_approvable`.
  `auto_approvable` is `false` whenever a file has imported evidence only, and the guardrails of
  #75 must honour it.
- Devices named by an import become virtual devices: stable per tenant and name, never enrolled.

Imports are stored once, with an audit line (who, which file, its size and SHA-256, and items
kept, rejected and skipped), behind `ImportStore`: in memory, or in Postgres in
`discovery_import` and `discovery_item` (migration `0006`, row-level security). The development
server serves `/dev/v1/discovery/{imports,files,recommendations}` (unauthenticated, loopback
only, like the other dev routes).

## Application inbox and policy coverage

`palisade_server::inbox` ([#79](https://github.com/jusso-dev/palisade/issues/79)) lists every
application no rule handles yet, and measures how much of the estate explicit rules decide.

- **What is unhandled.** Every executable file in scope is evaluated against the policy in force.
  A file is handled when an explicit rule decides it (allow, deny or another rule action), and
  unhandled when only the default does (the unknown-application policy or the implicit deny).
  Files roll up into one item per application (#72), falling back to the trusted publisher and
  product, then to the file. A path rule counts only when every place the file was seen is a
  fixed disk users cannot write. Without a policy, nothing is handled.
- **Signing evidence.** `dimensions.signatures` lists the distinct observations across scoped
  member files, including decided files. `signed=true` requires every member to be signed.
  An embedded signature or signing catalog listing counts regardless of trust. `signed=false`
  requires at least one confirmed unsigned member. Omit the filter to include rows with only
  signed and unknown evidence, only unknown evidence, or legacy rows without observations.
  The score's `unsigned` weight still applies when a member lacks a trusted publisher.
- **Priority.** A documented integer formula (`inbox::score`) of devices, executions and
  would-blocks (from the evidence and a lookback report, #71), plus risk signals: unsigned,
  user-writable location, masquerade, a reported server OS, propagation (#76) and the catalogue's rating, review
  priority, end of life and known-malicious flag (#78). A catalogue-matched, low-risk item with
  publisher and product identity gets a credit. Every weight and the `high`/`medium` bands can be
  changed.
- **Triage.** Approve by recommendation, hash or publisher/product, deny, ignore, snooze (up to
  90 days), assign, reopen or request a file from a device that reported it. An ignore needs
  a reason. It can expire within 365 days, last until new files or devices appear, or last
  indefinitely. Approval can target an active, writable allowlist in the published policy.
  The destination follows the rules through preview and review. Every action is attributed and kept in an append-only history. **No action adds a
  rule.** Approve links the item to recommendation review items (#74, #75) that cover every file
  it lacks a rule for. The rules reach a policy only through review and the draft and publish
  path. Deny stores validated deny-rule drafts for the policy editor. Both leave the item
  `awaiting_policy` until the published policy decides it. A known malicious application cannot
  be approved.
- **Refresh.** Items rules now cover resolve on their own (`covered_by_rule` or `denied`), and
  items whose files are gone resolve as `gone`. Expired snoozes and ignores reopen, and so does an
  approval the review rejected, dismissed, reverted or lost. "No application stays unhandled":
  an open item untriaged past its band's threshold (2, 7 and 30 days by default) is escalated
  once, and escalated items list first.
- **Coverage** reports applications detected, decided, denied and unmanaged, and
  `coverage_pct`; files detected and decided; `executions_covered_pct` (executions in the last 30
  days of files an explicit allow rule decides) and `executions_decided_pct`; and the devices
  whose every execution is decided. Tenant coverage counts distinct subjects and files across
  enrolled groups. A subject is decided only when every group where it appears explicitly
  decides its observed members under that group’s own published policy.
  The `trend` and `tenant-trend` routes replay the last 30 days against those published policies.
  Each observed UTC day lists explicit allows, would-blocks, enforced blocks and replayable events.
  The response identifies groups without a policy, counts unreadable events and supplies the 100%
  application-coverage target. It also returns up to 200 timestamped group coverage observations
  from live readiness runs in the window. Each links to its immutable report. Historical and
  candidate simulations do not contribute observations.

Items are kept behind `InboxStore`: in memory, or in Postgres in `inbox_item` and `inbox_audit`
(migration `0007`, row-level security; items are never deleted and their group and key never
change). The development server serves `POST /dev/v1/inbox/refresh`, `GET /dev/v1/inbox`,
`GET /dev/v1/inbox/coverage`, `GET /dev/v1/inbox/{id}` and `POST /dev/v1/inbox/actions`
(single or bulk), unauthenticated and on loopback only like the other dev routes.
The admin listener also serves these routes under `/api/v1/inbox` using a tenant-scoped
bearer token. Group reads require `inbox:read`, and refresh and actions require `inbox:write`.
`GET /api/v1/inbox/tenant-coverage` requires `inbox:tenant_read`.
Action history records the operator associated with the verified token. The development
server writes a private `inbox-admin.token` in its state directory for the `pal inbox` CLI.

On the PostgreSQL-backed production admin listener, send an empty
`POST /api/v1/groups/{group}/inbox/refresh` with `inbox:group_write:{group}`
or `inbox:tenant_write`. The response includes current group coverage and the
number of items opened and resolved. The server checks the signed policy,
active membership, completed device inventories and file identities in one
database snapshot and commits item revisions and audit history together.
Incomplete evidence returns 409. Group readiness uses the same projection
when saving its immutable report. [Production coverage fixture](../../docs/testing.md#production-group-triage-coverage-79-71).

Production operators can read the committed, ranked items with
`GET /api/v1/groups/{group}/inbox` using `inbox:group_read:{group}` or
`inbox:tenant_read`. For example, `?status=open&view=file` groups the open
items by file. An empty group returns an empty list. A group above 10,000
stored items returns 409 because a partial list could hide higher-priority items.
With a published policy and completed device inventory, refresh the group using a write token,
then list the results with a read token. Supply the same admin HTTPS origin and CA for both.

```sh
pal inbox --server "$ADMIN_ORIGIN" --ca admin-ca.pem --token-file write.token refresh --group "$GROUP"
pal inbox --server "$ADMIN_ORIGIN" --ca admin-ca.pem --token-file read.token list --group "$GROUP" --status open --view file
```

Submit `{"items":["<item-id>"],"action":{"type":"open_ticket"},"reason":"Investigate installation"}`
to `POST /api/v1/inbox/actions` with an `inbox:write` bearer. Add `"preview":true`
to inspect the request before saving. Each accepted item returns status 202 and
`item.ticket_request` with the original operator, time, reason and `delivery: "unavailable"`.
The inbox item ID identifies the local request across retries. Ticket requests preserve
the item’s triage status. E16 needs an ITSM connector before external ticket creation can be confirmed.
With `dev-server --inbox-db-config PATH`, requests and audit history survive restarts.
Use a migrated development database containing the configured development tenant and group.
The default inbox is in memory.

Upload discovery evidence for the configured group with
`POST /api/v1/groups/{group}/discovery/imports?source=osquery&file_name=rows.json`.
Use the same file formats and options as the development discovery endpoint. The route
requires `inbox:write` and records the verified operator. Refresh the inbox, then use
`GET /api/v1/inbox?kind=imported_discovery` to list both imported-only and mixed rows.
Each row's `dimensions.imported` maps file hashes to formats and their confidence percentages.
Reported device names do not establish group membership, count as enrolled hosts, or
authorize file retrieval. Imported-only recommendations enter manual review. Legacy and
development uploads have no group. Re-upload them through the scoped route to include them.

## Coverage and enforcement posture

`palisade_server::compliance::coverage` ([#209](https://github.com/jusso-dev/palisade/issues/209))
computes where application control is actually in force. `coverage::evaluate` is a pure function of
the host inventory (directory sync, asset feeds and agent check-ins), the compiled effective policy
assigned to each host, the blocklist content packs, the thresholds and a caller-supplied time, so
the report is deterministic and every list in it is sorted.

- **Asset class** per host: `workstation`, `internet_facing_server`,
  `non_internet_facing_server` or `unknown`, from the OS product type, raised to internet-facing
  by the `internet-facing` tag, an internet-facing host group, a public interface address, an
  externally reachable listener or an attestation. Unknown hosts are listed for an administrator.
- **Status**: hosts with no agent, or no check-in for 7 days, are `unregulated` and reported by OU
  and class. Hosts quiet for more than 24 hours are `stale` and never count as enforced.
- **File types** (`exe`, `com`, `dll`, `ocx`, `ps1`, `bat`, `cmd`, `vbs`, `js`, `wsf`, `msi`,
  `msp`, `mst`, `chm`, `hta`, `cpl`, `sys`, `msix`) map to an enforcement domain and are
  `enforced`, `audit` or `not_covered`. `.cpl` needs both the control panel applet and module
  loads governed.
- **Locations**: a path-only allow that reaches user profiles, temporary folders, removable
  media, network shares, alternate data streams or a directory the writable-path scan flagged
  makes the location `not_covered`, with the rule cited.
- **Blocklists**: the recommended block list and the vulnerable driver blocklist per host, with
  the content-pack version and date, whether it is enforced, and whether it wins over allows.
  Memory integrity plus the OS-native blocklist activation event also counts for drivers.
- **Degradation flags**: stale agent, policy behind or mismatched, agent-reported mode weaker
  than the compiled policy, local override, long maintenance, learning, OTP or tamper-off
  windows, more than 21 days in audit, permit-all policies and path-only allows on user-writable
  paths.
- **Rule methods**: allows relying only on easily changed attributes, publisher allows without a
  product name, and the share of file-name-only allows.
- **Control outcomes** for ISM-0843, 1490, 1656, 1870, 1871, 1657, 1544, 1658, 1659, 0846, 0955
  and 1471 (`effective`, `ineffective` or `not_applicable`, with evidence), and a posture score:
  effective controls among applicable ones, in basis points.

## Baselines and drift reports

The `baseline` module ([#77](https://github.com/jusso-dev/palisade/issues/77)) keeps named,
versioned, immutable snapshots of file identities, and reports how far devices have drifted from
them.

- **Capture**: a baseline is captured from an enrolled device's inventory (`device_snapshot`, or
  `template_image` for a sealed golden image from #68), or imported from a
  `palisade.offline-scan.v1` file (`offline_scan`). A new capture under the same name is the next
  version. Paths are normalised with variables (`%system32%`, `%windir%`, `%programfiles%`,
  `%programdata%`, `%public%`, `%userprofile%`, `%appdata%`, `%localappdata%`, `%temp%`); a folder
  filter such as `C:\Windows` still covers `%system32%`. By default the capture filter leaves out
  user profiles and temporary folders. Each physical location retains its own volume and writability
  evidence. If copies share a template path and hash, the capture records a writable or non-fixed
  location if any copy has one. Enforcement-blocked runs do not count as executions. An offline scan
  with rejected entries is a partial baseline. The baseline and its two preset reports are stored
  together or not at all, and a capture that loses a race for a version takes the next one.
- **Drift**: a device or group is compared with a baseline, another device, or the group's
  consensus (files on at least 90% of its devices). Use `"reference": {"kind":"none"}` in
  a development report definition to list the target inventory against an empty reference.
  This includes profile and temp folders and applies the report's explicit filters.
  The results are `added`, `changed` (same path,
  other content), `missing` and `moved`. Each one has both identities and a severity: an unsigned
  program, library, script or driver that appears in the Windows or program-files folders, or
  anything that looks like a masquerade, is `critical`. The metrics are `drift`, `weighted_drift`
  (by kind: driver 10, exe 5, dll 3, script 3, installer 2, other 1) and `risk_drift` (unsigned,
  user-writable, masquerade, executed). Matching is by content, by location, or by both. Filters
  cover kind, executed only, removals, change type, signed state, approval and paths.
  Set `options.filters.approved_state` to `true` or `false` to filter both findings and execution
  mismatches. Saved reports use reference matches for approval. With an empty reference,
  every observed entry is unapproved by that reference. Two baselines can be
  diffed to see what an image update changes; files outside the newer capture's filter are never
  reported missing. Results can be viewed by device, by file or by
  application (#72). For the latest stored run, request
  `GET /dev/v1/drift/reports/{id}/latest?view=csv` or `?view=pdf`. PDF includes device
  metrics, findings, execution mismatches and alerts. Empty runs still produce a report.
- **Reports**: a saved definition has a target, a reference, filters, a schedule (every N hours)
  and per-device or total thresholds. Every capture stores two daily presets: drift against the
  baseline, and new executables (added and executed, of a kind that runs). `drift::due` is the scheduling hook for the
  job runner (#126). Exceeded thresholds are recorded on the run and logged, because the alert
  routes (E16) do not exist yet.
- **Recommendations**: `baseline::source` turns a baseline into rule proposals through the
  recommendation engine (#74), preferring publisher, product and version rules for signed files,
  so a stock image yields mostly signer rules plus a hash remainder. Path rules are never offered.
  Proposals go through review (#75), and nothing is applied.
- **Imported baselines are weaker.** An offline-scan baseline has confidence 60, below the agent's
  100, and never records a trusted signer. Its proposals, like those from a partial baseline, are
  never auto-approvable and always get a `hold` guardrail result.
- **Trust-source preview.** Set `meta.arch` when capturing an enrolled device or template. On
  the development server, POST `{"target_arch":"x64"}` as JSON to
  `/dev/v1/baselines/{id}/trust-source`. A complete capture of matching architecture returns
  validated publisher-and-product rules, SHA-256 rules for the remaining files, counts of both,
  skipped entries and a warning above 10,000 distinct remainder hashes. The
  `isolated_rule_simulation` replays the executable entries against these rules in enforce
  mode. Counts include the deciding signer and hash rules. Non-executable entries have no
  decision. Use the group preview below to include the group's policy and recorded context.
- **Inventory completeness.** A committed full upload can support a trust-source preview and
  missing-file drift. With only repository observations or events, the server marks the capture
  partial and reports `missing_unknown: true`. Partial captures and offline imports remain
  available for recommendation review.

Baselines, report definitions and runs are kept behind `BaselineStore`: in memory, or in Postgres
in `baseline`, `baseline_entry`, `drift_report` and `drift_run` (migration `0008`, row-level
security). Baselines and runs are never updated, and an entry cannot be added to a stored baseline;
reading one checks its entries against the recorded count and digest. The development server serves `/dev/v1/baselines`
and `/dev/v1/drift` (unauthenticated, loopback only, like the other dev routes).

The `palisade-server baseline` CLI exports a stored capture as signed JSON and verifies it on
import into a named tenant. [Signed baseline transfer](../../docs/book/src/concepts/reference-baselines.md#signed-baseline-transfer)

### Assign a capture to a group

Start `dev-server` with `--baseline-db-config PATH` pointing to a migrated development
database containing the development tenant and target computer group. Captures, imports,
drift reports and assignments then share PostgreSQL. Authenticate assignment requests with
the bearer from `DIR/baseline-admin.token`.

Use `PUT /api/v1/groups/{group}/baseline` with the immutable capture ID and the group's
operator-declared CPU architecture, for example:

```json
{"baseline_id":"019a0000-0000-7000-8000-000000000001","target_arch":"amd64"}
```

Omitting `mode` selects `reference_only`. To record a `trust_source` assignment, supply
that mode explicitly with a recognized x64, arm64 or x86 target. The server runs the
trust-source preview compiler before saving it.
Both modes require the capture's recorded architecture to match the declared target.
At assignment time, a conflicting CPU architecture from any non-revoked member's signed
enrolment facts returns 422 and preserves the previous pin and schedule. Members without
a recorded architecture contribute no constraint. Aliases such as `amd64` and `x86_64`
match `x64`. Recapture historical baselines missing
architecture before assigning them. Assignment records operator intent. Policy publication
and recommendation review are separate operations.

`GET` reads the current assignment and authenticated creator. `DELETE` clears it.
Successful writes return 204. Reading an unassigned group returns 404. Capturing a newer
version under the same name leaves the assignment pinned. Grant `baseline:group_read:UUID`
or `baseline:group_write:UUID` for one group and `baseline:tenant_read` or
`baseline:tenant_write` for all groups within the token's tenant.

Production `serve` mounts the assignment resource when PostgreSQL and enrolment are configured.
To poll a tenant's scheduled reports, include its UUID in `[enrol].drift_scheduler_tenants`
on each worker node. The default is an empty list. Each worker checks its configured tenants
at startup and every minute using the runtime database role.

To schedule a group comparison, PUT a reference-only assignment with the desired cadence and
optional per-device or total thresholds. This example runs daily and records an alert for any drift.

```json
{"baseline_id":"019a0000-0000-7000-8000-000000000001","target_arch":"x64","schedule":{"every_hours":24},"thresholds":{"total":{"drift":0}}}
```

GET the assignment to read its `scheduled_report` definition. GET
`/api/v1/groups/{group}/baseline/scheduled/latest` with the same read scope for the latest run
(404 until the first commit). The default response and `?view=device` return the stored run as
JSON. Use `?view=csv` to download one row per device finding, or `?view=pdf` to download
the report with device coverage, findings and threshold alerts. The run covers the group's
unrevoked devices, using their last committed inventory generation. Devices still awaiting a
complete upload have partial results.
Threshold crossings appear in the run and server log. Repeating the PUT preserves the report
and its cadence. Changing its baseline, cadence or thresholds starts a fresh report. Omit
`schedule` and `thresholds` on PUT, or DELETE the assignment, to stop scheduling. The database
retains prior report definitions, runs and audit records.

On the development server, `GET /api/v1/groups/{group}/baseline/drift/{device}` uses the same read scope to compare
one active group member with the group's current `reference_only` capture. The response
includes the group ID, the pinned baseline summary and the device's drift findings.
The development server uses its live enrolment, inventory, file observations and events.
A complete upload supports missing-file findings. A partial inventory sets
`drift.missing_unknown` to true. A missing reference or a device outside the active
membership of that tenant and group returns 404. Append `?view=pdf` to download the same
authorized comparison as a PDF. Both PDF routes embed the report font, wrap long paths,
and preserve searchable Unicode. Characters outside the font render as `<U+XXXX>`;
control characters are escaped in both displayed and copied text.

### Preview a TrustSource policy draft

POST a versioned simulator facts file to `/api/v1/groups/{group}/baseline/trust-source` on
the admin listener. The bearer needs baseline read access to this group and `policy:read`
to see the authoring document. The service resolves the immutable TrustSource assignment and
adds its validated rules to a draft of the group's published authoring document. A group
without that source document gets HTTP 409.

For example, a decision snapshot can contain only a digest and object type.

```json
{"facts_schema_version":"1.0.0","snapshots":[{"event_id":"file-1","object_type":"executable","facts":{"values":{"hash.sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}}}]}
```

Use independently recorded publisher, product, path, user and device facts where available.
`draft_simulation.evaluated` counts submitted snapshots. `outcomes` counts the simulator's
actual decisions, `would_block` counts enforce-mode block decisions, and
`signer_rule_allows` and `hash_rule_allows` count allows attributed to the proposed rules.
Other rules, including mandatory denies, participate in the simulation. These counts describe
the supplied sample. Missing facts and device modes affect the results.

Preview leaves the published policy and assignment untouched. Review the returned
`baseline.id` and `draft.base_revision` against the current assignment and publication
before submitting `draft.document` to the normal publisher. Re-run preview if either changed.
The local acceptance test signs the reviewed draft with the development authority and replays
the decoded bundle. [Windows observations and scope](../../testdata/os-corpus/README.md#trustsource-replay)

## Allowed dependencies

`palisade-core`, `palisade-fileid`, `palisade-policy`, `palisade-proto`. The rules are enforced by
`cargo xtask check-deps`.

## Platform support

Secret-file permissions are checked on Unix and Windows. Unix handles SIGTERM. Windows uses
the console events above.

## Feature flags

None yet.

## Stability

Unstable and not published. Anything may change.

## Enrolment and check-in

Devices enrol and check in through the routes in `src/enrol` ([#223](https://github.com/jusso-dev/palisade/issues/223), [#62](https://github.com/jusso-dev/palisade/issues/62)), with the messages in `palisade_proto::comms` in their JSON encoding (ADR 0015).

- `POST /v1/enrol`, on the **admin** listener (no client certificate). The order of checks is: the per-source rate limit (10 a minute), the device key's proof of possession over the bytes received, the request's age (5 minutes) and nonce (replay), the per-code rate limit (100 an hour), and then the registration code. The code must be known by its peppered hash, not revoked, not expired, have uses left, come from an allowed source network, and use a hardware key if the code requires one. A device ID (UUIDv7) is assigned only after every check passes. The device certificate is then issued for the request's key: 30 days, `clientAuth` only, with the device and tenant URNs. Refusals are logged as `enrol.rejected.{code,source,ratelimit,hardware_key,replay}` and answered with a problem document whose `code` member the agent acts on. The registration code is never echoed or logged.
- `POST /v1/checkin`, `GET /v1/policy` and `GET /v1/trust`, on the **agent** listener (mTLS). The handshake checks the chain to the issuing CA. Each request's certificate serial and key hash must also be the current certificate of an enrolled device that is not revoked, so a revocation takes effect at the next request with no CRL delay. The tenant and group come from the device record, never from the request (ADR 0016). Policy and trust sets are served as the signed envelopes the agent verifies itself.
- `POST /v1/events` and gRPC `UploadEvents` use the same agent certificate and schema checks. Each event must name the authenticated device and tenant. The acknowledgement covers the longest prefix with readable, strictly increasing sequence numbers. Each entry is stored, a duplicate, or rejected as `invalid` or `wrong_device`. A PostgreSQL deployment commits the prefix before replying and records each accepted envelope under the device's current group. Retries match by tenant, device and sequence. A mismatched link to a stored neighbor logs `events.chain_break` and preserves both envelopes. Local services can attach an `EventStore` with `EnrolService::set_events`.

- The file repository ([#64](https://github.com/jusso-dev/palisade/issues/64), `src/enrol/repo.rs`), on the **agent** listener with the same per-request device check. `POST /v1/repo/have` answers which of up to 1,000 content hashes the tenant lacks, or holds only from an older `palisade-fileid` library. `POST /v1/repo/identities` stores up to 100 identities: each must name the hash it is stored under, the content-derived record is kept once per tenant and hash, and each device's path, owner and writability apart from it. The server asks a device for a file with an `upload_file` command in the check-in reply. `POST /v1/repo/file` takes 1 MiB chunks of a requested file only from the device asked, only at the next offset (so a dropped upload resumes where the reply says), and never past the request's size limit; when the last byte arrives the server hashes the file itself and keeps it only if the SHA-256 matches. `POST /v1/repo/file/refused` closes a request the device declined, with its reason. Requests, verified files, mismatches and refusals are logged as `repo.file.{requested,verified,hash_mismatch,refused}` with the request ID and who asked. State is behind the `FileRepository` trait; `MemoryRepository` is the development store.

`serve` mounts enrolment when configured with the ceremony CA artifacts. With PostgreSQL configured it reads device membership and current credentials from tenant-scoped tables. Development uses `MemoryStore`.

`dev-server` is the development path for the fake agent ([#334](https://github.com/jusso-dev/palisade/issues/334)). It generates a throwaway CA, writes the TLS files and a `server.toml` into `<DIR>`, and serves enrolment, check-in and event upload on loopback. It prints a registration code and the CA pin (`sha256/<hex>` of the root key) to give the agent. The root certificate is written to `<DIR>/root.crt`. Uploaded events are kept in memory and appended to `<DIR>/events.jsonl`, one canonical event per line. `cargo xtask e2e` runs it with the fake agent ([docs/dev/unix.md](../../docs/dev/unix.md#the-fake-agent-and-a-development-server)). Its admin listener also has unauthenticated, loopback-only development routes for the file repository: `POST /dev/v1/devices/{device}/commands` queues a command (for example `{"type":"upload_file","id":"<uuidv7>","sha256":"<hex>","reason":"triage","max_size":1048576,"requested_by":"me"}`), and `GET /dev/v1/repo/identities/{sha256}` and `GET /dev/v1/repo/files/{sha256}` return what arrived. The real admin API, with access control and audit, is #229.

The development trust set also lists an `unlock-token` key, written to `<DIR>/unlock-token.key` (mode 0600 on Unix). `dev-unlock <DIR> --device <ID> --op stop,uninstall` prints a single-use break-glass unlock token ([#222](https://github.com/jusso-dev/palisade/issues/222)) for that enrolled device, valid for an hour, which the agent accepts as `UNLOCK_TOKEN=` or `--unlock-stop=`. `cargo xtask vm hosted` uses it to stop and remove an enrolled agent. Production servers configure `[enrol].unlock_key_file` and `[enrol].escrow_kek_file` (written by `palisade-server init`) and issue audited unlock tokens through `/api/v1/computers/{id}/unlock-token` and `/api/v1/devices/{id}/unlock-tokens`.

## Assessor evidence packs

`compliance::evidence` ([#216](https://github.com/jusso-dev/palisade/issues/216)) exports one
self-contained, tamper-evident ZIP per maturity level and scope, organised by ISM control.
Every route needs `compliance.export_evidence`, and generation is audited as
`admin.evidence_pack.generated`.

- `POST /api/v1/compliance/evidence-packs` with `{ target_level: ML1|ML2|ML3, strategies,
  scope: { group_ids, asset_classes }, as_of, sample_window_days (30), sample_size (50),
  include_raw_events, redaction_profile: hash_identities|include_identities }` starts a
  background job (`202`, `Location: /api/v1/jobs/{id}`). The job result names the pack.
- `GET /api/v1/compliance/evidence-packs` lists stored packs with their SHA-256 and content
  digest; `GET .../{id}/download` returns the ZIP. Packs are kept for
  `[evidence].retention_days` (default 395, 13 months).
- `POST /api/v1/compliance/attestations` records a manual attestation for a process control
  (ISM-0109, 0123, 0140, 1228, 1819, 1906, 1907), with base64 documents that later packs include
  and hash.

The pack holds `index.html` (offline, no external assets), `summary.pdf`, `summary.json`,
`controls/<ISM-ID>/evaluation.json` plus `evidence.json`, and `policy/`, `coverage/`, `events/`,
`logging/` and `governance/` sections. `harness/`, `acl/` and `probes/` say explicitly that the
server does not yet record that evidence (#210, #212, #213). Outcomes use the assessment guide
vocabulary; hosts in audit mode never pass an enforcement control, and controls Palisade cannot
see are `No visibility` until attested. `manifest.json` lists every file with its SHA-256 and
size. When `[evidence].signing_key_file` names a `content-signing` key (PEM PKCS#8 P-384, a
secret file), `manifest.sig` signs the exact manifest bytes under the
`palisade-evidence-pack-v1` domain and the pack includes the public key and verification
instructions. Check a pack offline with `pal evidence verify pack.zip --key evidence.pem`.

Every evidence file depends only on the data at `as_of` and the parameters, so regenerating for
the same `as_of` gives the same evaluation content and content digest; only the manifest's
`generated_at` changes. By default usernames in event samples (including inside profile paths
and command lines) and admin identities in audit excerpts become tenant-salted pseudonyms, and
secrets are always redacted.

## Lookback and enforcement readiness

To end an active signed group Learning window early on a PostgreSQL-backed server,
send `POST /api/v1/groups/{group}/policy/learning/end` with the current group bundle's
`base_hash`, a nonblank `reason`, and an optional `ticket`. The operator needs
`policy:group_publish:{group}` or `policy:tenant_publish`. The server restores the
window's signed Audit or Enforce base and returns the new bundle hash and version.
Retrying the same request with the same credential returns the original receipt.
Confirm adoption at the next authenticated check-in by comparing the reported
bundle hash to the receipt. A fresh Audit-to-Enforce promotion uses the readiness gate.

When `mode_options.learning.auto_promote` is `on_window_end`, operator closure
queues eligible learned items for review and returns their IDs in `review_items`.
The default is `never`. At normal expiry, each device restores its base mode
locally. On reconnect, authenticated event ingest pairs that device's signed
bundle digest and expiry transition with its dated learning items. Proposals
enter the same review queue as each member's evidence arrives.
[Candidate attribution and the production test](../../docs/testing.md#learned-candidates-at-group-window-end)

For `daily`, list the tenant UUID in `[enrol].learning_scheduler_tenants` on
a PostgreSQL-backed server. Each listed tenant is checked at startup and once
per minute. One worker per group queues reviewed proposals at most once per
24 hours. The next pass includes delayed observations under retained signed
policies. Publishing an allow still requires the normal review and publication
steps. [Daily qualification and evidence limits](../../docs/testing.md#daily-learning-review)

`GET /api/v1/groups/{group}/policy/mode-history` on the PostgreSQL-backed admin
listener lists committed Enforce promotions and early Learning closures. Grant
`policy:group_read:{group}` for one group or `policy:tenant_read` for the caller’s tenant.
An existing group with no receipts returns an empty `transitions` array.
An unknown group or a group outside the caller’s tenant returns HTTP 404 to an
otherwise authorized reader.

The response contains `group_id` and up to 100 `transitions`, newest signed version first.
Each entry has a ledger `version`, an `action` of `enforce` or `learning_end`,
and the original `receipt`. For older entries, request `?before_version=N` with
the last returned version. The receipt carries `old_mode`, `new_mode`, `actor`,
`published_at`, `reason` and `ticket` when recorded. A missing field means the
historical receipt did not record it. An explicit JSON null remains null.

Device-local expiry, initial learning, overrides and adoption are separate from
group publication. Device check-ins and `policy.mode_changed` events describe
observed device state. Readiness-setting edits have their own audit ledger.
Direct bundle provisioning can leave gaps between versions in this history.

The production admin HTTPS listener serves `GET /api/v1/groups/{group}/readiness/replay`.
Grant `readiness:group_read:{group}` for one group or `readiness:tenant_read` for a tenant.
Replay covers the 14 days before the exclusive `until` Unix second (default server time).
With an explicit `until`, the result describes historical decisions. Historical inbox
and triage evidence is unknown.

Without `until`, the server also projects the current group inbox. One PostgreSQL
snapshot supplies the signed policy, active members, their completed inventory generations,
group-at-ingest events, application membership, group imports, inbox decisions and reviews.
The inbox scanner evaluates the group's observed hashes using uploaded tenant file identities.
It includes executions from its 30-day window. Current readiness uses the default replay
thresholds and requires zero unresolved items per device. The projection leaves inbox items
and review history untouched.

`POST /api/v1/groups/{group}/readiness/reports` saves the current observation and returns
the immutable report with HTTP 201. It takes an empty body and requires
`readiness:group_write:{group}` or `readiness:tenant_write`. Complete observations carry the
signed policy hash, membership hash and live coverage used by the publication gate.
Incomplete observations supersede earlier reports and cannot authorize publication.

When readiness is required for group Enforce promotion, append `?purpose=enforce` to the report POST.
PostgreSQL supplies `enforce_period_days` (default 7, range 7–90) and
`enforce_max_would_blocks_per_device_per_day` (default 2) from the selected
`computer_group` row. Readiness uses each device’s average per observed day,
requires at least seven observed days, allows at most two distinct new items
per observed day and requires zero unresolved triage items. An ordinary report
POST continues to use 14 days. Publication checks the saved window and thresholds
against the current group settings and records those settings in its receipt.

Every existing and newly created group starts with `require_readiness_for_enforce`
set to true. A failed qualifying report still requires `readiness_ack: true` and a
nonblank reason. To change the requirement for one group on the admin HTTPS
listener, grant `policy:group_configure:{group}` or `policy:tenant_configure`.
Publication and report-writing grants alone cannot change this setting.

1. `GET /api/v1/groups/{group}/policy/readiness-gate` returns the flag and gate
   revision (initially 0). Use the same settings grant for the read and write.
2. `PUT` that URL with the observed revision and a reason, for example
   `{"expected_revision":0,"require_readiness_for_enforce":false,"reason":"Approved pilot rollout","ticket":"CHG-69"}`.
   The ticket is optional. A stale revision returns 409. Read the current
   state before deciding whether to retry. A change records its old and new
   values, revision, verified token creator and ID, database timestamp, reason
   and ticket in the tenant-scoped `palisade.group_readiness_change` table.
3. While disabled, a publisher can send the usual signed-base hash and mode-only
   draft to `POST /api/v1/groups/{group}/policy/enforce`. Omit `report_id` and
   `readiness_ack`. The receipt identifies the disabled gate revision and has
   null report and threshold fields. The same credential and request retrieve
   the original receipt, including after re-enabling the gate.
4. To require evidence again, PUT `true` with the current revision and a reason.
   Changes apply to future promotions of that group only. Child groups retain
   their own settings. Published mode and stored reports survive either change.

The switch governs publication on the PostgreSQL-backed operator route. General
#71 reporting and promotion observations remain available while disabled. The
settings endpoint changes only the boolean. Inspect historical changes in the
database by tenant, group and revision. Older report-backed receipts keep their
original shape and retry identity.

A missing inventory generation or file identity leaves coverage and triage unknown.
The response names the gap in `missing_evidence` and uses JSON null for unknown triage
counts. An observed zero is numeric. Production stores authenticated file identities in
PostgreSQL by tenant and SHA-256. A readiness report can use those identities immediately
after a restart. Missing identities, hashless decisions, multi-execution aggregates and
files the inbox cannot classify leave live coverage unknown. Live inventory and event collection has a 64 MiB input budget per request.
Historical decision replay retains its separate streamed implementation.

A development report over the current group's published policy includes live inbox coverage and
per-device unresolved triage counts. It uses the same enrolled, unrevoked devices and
published policy bundle as the group inbox. New and newly covered applications are
reflected even before the next inbox refresh. A historical report or explicit simulation
can provide its own coverage snapshot through `inbox_coverage` and
`unresolved_triage_by_device`.

`palisade_server::lookback` ([#71](https://github.com/jusso-dev/palisade/issues/71)) answers "what
would enforce mode have blocked?" from recorded events. It turns each file decision event
(`exec.decision`, `library.decision`, `script.decision` and the other file decisions) into the
policy simulator's input, and replays it through the evaluator the agent runs, against the
published policy or a draft. The report counts simulated denies (enforce would block, the device's
mode let it run) apart from real blocks, groups them by item, publisher, directory and object
class, and decides per device whether it is ready for enforce. The defaults are 14 days, at most 2
would-blocks and 2 new items per observed day, and at least 7 observed days. A device with fewer
days is `insufficient_data`, never ready. With a candidate policy it also lists the items the
candidate newly blocks or allows. Events recorded under the same policy revision are compared with
the replay, and mismatches are counted.

The replay never guesses a fact the event did not record: path variables, device groups and
signatures without a known verification result are unknown, so an allow rule that needs them does
not apply and the event counts as a would-block. Reports are stored behind `ReportStore`: in
memory for development, and in the tenant-scoped `palisade.readiness_report` table (migration
`0003`, with row-level security) for production.

The development server serves it on its admin listener, without authentication like its other
`/dev/v1` routes: `POST /dev/v1/readiness` runs an analysis over the ingested events and stores
the report (optional JSON body: `policy`, `candidate`, `devices`, `until`, `params`),
`GET /dev/v1/readiness` lists reports, `GET /dev/v1/readiness/{id}` returns one, and
`GET /dev/v1/readiness/{id}/items?simulated=true|false|any` returns its top items.

Download a saved report with `GET /api/v1/readiness/{id}/export.csv` on the
development admin listener. Use the inbox admin bearer with `inbox:tenant_read`
for the report's tenant. Each CSV row gives a section, its key (such as device ID
or file identity), a field and its value. Report rows include the window, policy,
thresholds, group totals and any draft comparison counts. Candidate rows identify
each listed newly blocked or newly allowed item. Device rows include readiness
and its reasons, including devices without observed events. List cells contain
JSON arrays. Unknown publisher and rule values have empty cells. Downloading
reads the saved snapshot, so later changes to policies or devices do not affect it.
