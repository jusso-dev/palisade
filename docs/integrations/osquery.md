# Osquery Companion Integration

Palisade provides an optional **server-side** osquery Remote TLS API (#370) so
operators who already deploy `osqueryd` across their fleet can run live SQL
file and process queries and collect advisory inventory snapshots alongside
Palisade.

## Architectural Boundary

Per the 2026-11-28 project boundary decision:

- **Server-only companion:** `palisade-server` implements the osquery Remote
  TLS endpoints. `palisade-agent` never bundles, launches, links, or
  communicates with `osqueryd`.
- **External deployment required:** Deploying, configuring, and updating
  `osqueryd` on endpoints is an external operator step outside the Palisade
  installer and agent lifecycle.
- **Advisory evidence only:** Osquery results and logger payloads are tagged as
  `osquery_advisory` (lower confidence than agent ETW/minifilter telemetry).
  Osquery observations never make allow/deny execution decisions and never
  auto-approve policy rules.
- **Stable device mapping:** Nodes are mapped by hardware UUID (and optional
  serial number), never by hostname alone.

## Server Endpoints

All endpoints are served on the `palisade-server` Admin listener over TLS:

### Osquery Remote TLS Protocol (Enrol Secret & Per-Node Key)

| Endpoint | Auth | Purpose |
|---|---|---|
| `POST /api/v1/osquery/enroll` | Tenant enrolment secret (`enroll_secret`) | Enrols an external `osqueryd` node by hardware UUID and returns a 256-bit `node_key`. Separate from agent mTLS (#223). |
| `POST /api/v1/osquery/config` | Per-node `node_key` | Returns scheduled advisory queries and TLS plugin configuration. |
| `POST /api/v1/osquery/logger` | Per-node `node_key` | Receives scheduled result/status logs (capped at 1 MiB per request) tagged `osquery_advisory`. |
| `POST /api/v1/osquery/distributed/read` | Per-node `node_key` | Returns queued tenant-scoped live SQL queries for this node. |
| `POST /api/v1/osquery/distributed/write` | Per-node `node_key` | Submits live query result rows and status codes for the calling node's tenant. |

### Management & Audit API (RBAC-Protected)

| Endpoint | Permission | Purpose |
|---|---|---|
| `POST /api/v1/osquery/enroll-secrets` | `integration.manage` | Registers a tenant-scoped enrolment secret (stored as SHA-256 hash only) and writes an `admin_audit` record. |
| `GET /api/v1/osquery/nodes` | `integration.view` | Lists enrolled `osqueryd` nodes for the acting tenant. |
| `GET /api/v1/osquery/queries` | `integration.view` | Lists live distributed queries and collected advisory results for the acting tenant. |
| `POST /api/v1/osquery/queries` | `integration.manage` | Queues a live SQL query against one node or all tenant nodes and records the SQL in `admin_audit`. |

## Configuring an External `osqueryd` Host

1. Provision an enrolment secret for your tenant via
   `POST /api/v1/osquery/enroll-secrets` (minimum 16 characters) and write it to
   an administrator-only secret file on the endpoint.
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

3. Verify the node appears under `GET /api/v1/osquery/nodes` with its hardware
   UUID and submit a read-only query via `POST /api/v1/osquery/queries`.
