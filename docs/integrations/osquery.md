# Osquery Companion Integration

Palisade provides an optional **server-side** osquery remote TLS API (#370) so
operators who already deploy `osqueryd` across their fleet can run live, read-only
SQL file and process queries from the dashboard and the API, and feed the results
into discovery as advisory evidence. The boundary is recorded in
[ADR 0022](../adr/0022-osquery-companion-boundary.md).

## Architectural Boundary

- **Server-only companion:** `palisade-server` implements the osquery remote TLS
  endpoints. `palisade-agent` never bundles, launches, links, or communicates with
  `osqueryd`, and `cargo xtask check-deps` bans osquery crates from the agent.
- **External deployment required:** deploying, configuring and updating `osqueryd`
  is an operator step outside the Palisade installer and agent lifecycle.
- **Advisory evidence only:** live and scheduled results are tagged
  `osquery_advisory` and imported into discovery (#73) as `osquery` evidence at
  50 % confidence, below agent evidence. They are never a trusted signer or a path
  identity, never auto-approve a rule on their own (#75), and never make an
  allow or deny decision.
- **Stable device mapping:** nodes map to Palisade computers by SMBIOS UUID, else
  serial number, never by host name. Firmware placeholder values and ambiguous
  matches map nothing.

## Permissions

| Permission | Grants |
|---|---|
| `osquery.view` | Nodes, saved queries, live queries and their result rows. Not in view-only roles: results carry command lines, users and paths. |
| `osquery.query` | Run and cancel live queries. |
| `osquery.manage` | Register enrolment secrets, save and delete queries, revoke node keys. Sensitive. |

Super Admin and Tenant Admin hold all three.

## Server Endpoints

### Osquery Remote TLS Protocol (Enrol Secret & Per-Node Key)

| Endpoint | Auth | Purpose |
|---|---|---|
| `POST /api/v1/osquery/enroll` | Tenant enrolment secret | Enrols a node by hardware UUID and returns a 256-bit `node_key` (stored as SHA-256 only). Re-enrolling the same hardware keeps its node ID and retires the old key. Separate from agent mTLS (#223). |
| `POST /api/v1/osquery/config` | `node_key` | Returns the TLS plugin options and the scheduled built-in queries. |
| `POST /api/v1/osquery/logger` | `node_key` | Receives `result` and `status` logs. Results become discovery evidence. |
| `POST /api/v1/osquery/distributed/read` | `node_key` | Returns live queries targeted at this node that it has not answered and that have not expired. |
| `POST /api/v1/osquery/distributed/write` | `node_key` | Accepts answers only to queries delivered to this node. Rows, statuses and messages are kept and successful rows become discovery evidence. |

Limits: 1 MiB request bodies, 256 query results per write, 10,000 rows per
result, 256 columns per row, 64 KiB per value, 10,000 logger records per
request, 120 requests per node per minute and 30 enrolments per source address
per minute.

### Management & Audit API (RBAC-Protected)

| Endpoint | Permission | Purpose |
|---|---|---|
| `POST /api/v1/osquery/enroll-secrets` | `osquery.manage` | Registers a tenant enrolment secret (16 to 1024 characters, stored as SHA-256). Audited. |
| `GET /api/v1/osquery/nodes` | `osquery.view` | Lists nodes with hardware identity and mapped computer. |
| `POST /api/v1/osquery/nodes/{id}/revoke` | `osquery.manage` | Revokes a node key. Audited. |
| `GET /api/v1/osquery/saved-queries` | `osquery.view` | Lists the built-in queries and the tenant's saved ones. |
| `POST /api/v1/osquery/saved-queries` | `osquery.manage` | Saves a read-only query. Audited. |
| `DELETE /api/v1/osquery/saved-queries/{id}` | `osquery.manage` | Deletes a saved query (built-in ones cannot be deleted). Audited. |
| `GET /api/v1/osquery/queries` | `osquery.view` | Lists live queries (without rows). |
| `POST /api/v1/osquery/queries` | `osquery.query` | Queues a live query. Audited with its SQL and targets. |
| `GET /api/v1/osquery/queries/{id}` | `osquery.view` | One live query with every node's rows, status and evidence import. |
| `POST /api/v1/osquery/queries/{id}/cancel` | `osquery.query` | Cancels a running query. Audited. |

A live query body names exactly one of `sql` and `saved_query_id`, and any of
`node_ids`, `computer_ids` (their mapped nodes), `group_ids` (the mapped nodes of
the group's computers) or `all_nodes`. With no target it runs on every active
node. At most 30 live queries per administrator per minute, 1,000 target nodes,
50,000 stored rows, and a 24-hour expiry.

### Read-only SQL guardrails

The server accepts one `SELECT` or `WITH ... SELECT` statement of up to 8 KiB.
It refuses comments, a second statement, and the keywords `INSERT`, `UPDATE`,
`DELETE`, `CREATE`, `DROP`, `ALTER`, `ATTACH`, `DETACH`, `PRAGMA`, `VACUUM` and
`REINDEX` outside string literals. It also refuses the `carves`, `curl` and
`curl_certificate` tables, because they upload files or reach the network.

### Built-in queries

| ID | Answers |
|---|---|
| `builtin:running-processes` | Running processes with image path, command line, user and SHA-256 (`processes`, `hash`). |
| `builtin:process-signatures` | Authenticode result, signer and issuer of running images (`authenticode`). |
| `builtin:user-writable-files` | Executables, libraries, installers and scripts in profile, temp, public and program-data folders (`file`, `hash`). |
| `builtin:user-writable-signatures` | Signatures of those files (`authenticode`). |
| `builtin:installed-programs` | Registered programs (`programs`). |

## Console

**Files & Catalogue → Live Queries** (`/osquery`, needs `osquery.view`) lists
enrolled nodes and their mapped computers, the saved queries, and recent live
queries. Users with `osquery.query` get a run form that targets one node, a
computer group, or all nodes. Each query's results page shows rows per node,
labelled as osquery advisory evidence, with the number of discovery items they
added.

## Configuring an External `osqueryd` Host

1. Register an enrolment secret for your tenant with
   `POST /api/v1/osquery/enroll-secrets` and write it to an administrator-only
   secret file on the endpoint.
2. Configure `osqueryd` with the TLS plugins pointing at your Palisade Admin
   listener URL and pinned CA bundle:

```text
--tls_hostname=palisade.example.org:8443
--tls_server_certs=/etc/palisade/ca.pem
--enroll_secret_path=/etc/osquery/palisade_enroll_secret
--enroll_tls_endpoint=/api/v1/osquery/enroll
--config_plugin=tls
--config_tls_endpoint=/api/v1/osquery/config
--logger_plugin=tls
--logger_tls_endpoint=/api/v1/osquery/logger
--disable_distributed=false
--distributed_plugin=tls
--distributed_tls_read_endpoint=/api/v1/osquery/distributed/read
--distributed_tls_write_endpoint=/api/v1/osquery/distributed/write
```

3. Check the node appears under `GET /api/v1/osquery/nodes` (or the Live Queries
   page) with its hardware UUID and mapped computer, then run a built-in query.

## Known limits

Node, live-query and saved-query state is held in memory and is lost on restart.
The `osquery_*` tables in migration `0047` are not yet written. Evidence imported
into discovery is persisted in the discovery import store.
