# Syslog output

Palisade forwards events to a SIEM or log collector over syslog (#198). Each
destination picks a header format, a body encoding and a transport:

| Setting | Values | Default |
|---|---|---|
| `transport` | `tls` (RFC 5425), `tcp` (RFC 6587), `udp` (RFC 5426) | `tls` |
| `framing` | `rfc5424`, `rfc3164` | `rfc5424` |
| `encoding` | `json` (canonical event), `cef`, `leef`, `kv` | `json` |
| `tcp_framing` | `octet-counting`, `lf` | `octet-counting` |
| `facility` | `kern` … `local7` | `local0` |

What is forwarded: every event an agent uploads, once it is stored, and the
server's admin audit records as `admin.action`, `admin.login` and
`admin.login_failed` events. Inbound syslog (#207) is not forwarded again.

## Configuration

Destinations live in the server configuration file. Changing them needs a
restart.

```toml
[syslog_output]
# One durable queue file per destination.
queue_dir = "/var/lib/palisade/syslog-queue"
# The device ID and name admin audit events carry (optional).
server_host_id = "01950000-0000-7000-8000-5345525645ff"
server_host_name = "palisade-01"

[[syslog_output.destinations]]
name = "siem"
host = "siem.example.org"
port = 6514
transport = "tls"
framing = "rfc5424"
encoding = "cef"

[syslog_output.destinations.tls]
ca_file = "siem-ca.pem"                   # leave out to use the OS roots
client_cert_file = "palisade-client.pem"  # mutual TLS (optional)
client_key_file = "palisade-client.key"   # a secret file, mode 0600
min_version = "1.2"                       # or "1.3" for TLS 1.3 only
profile = "default"                       # or "asd-strict"

[syslog_output.destinations.filter]
min_severity = 4
exclude_categories = ["admin_audit"]

# Admin audit to its own collector.
[[syslog_output.destinations]]
name = "audit"
host = "audit.example.org"
encoding = "json"
[syslog_output.destinations.filter]
categories = ["admin_audit"]
```

Other destination keys, with their defaults:

| Key | Default | Notes |
|---|---|---|
| `enabled` | `true` | A disabled destination queues nothing. |
| `port` | 6514 for TLS, 514 otherwise | |
| `app_name` | `palisade` | RFC 5424 `APP-NAME`, RFC 3164 tag. |
| `structured_data` | `true` | The `[palisade@<PEN> …]` element. |
| `pen` | `32473` | See [Private enterprise number](#private-enterprise-number). |
| `leef_version` | `2.0` | Or `1.0` (always tab-delimited). |
| `leef_delimiter` | tab | One character, or `tab`. Not `=` or `\|`. |
| `max_message_bytes` | 8192 for UDP, 65536 otherwise | 1024 to 1048576 (65507 for UDP). |
| `max_queue_age_secs` | 604800 (7 days) | Older messages are dropped. |
| `max_queue_bytes` | 1073741824 (1 GiB) | The oldest messages are dropped beyond it. |
| `backlog_alert_messages` | 10000 | Raises `integration.destination.backlog`. |
| `backlog_alert_age_secs` | 300 | Raises it when the oldest message is this old. |
| `retry_initial_ms`, `retry_max_secs` | 500, 60 | Exponential backoff between attempts. |
| `timeout_secs` | 10 | Connect, handshake and write timeout. |

Filter keys (all optional; an empty list matches anything): `categories`,
`exclude_categories`, `event_types`, `min_severity` (0 to 10), `outcomes`,
`tenants` (IDs) and `groups` (device group names).

## Transport security

- TLS is 1.2 or 1.3 with the server's cipher suite allowlist (AES-GCM with
  ECDHE; `asd-strict` narrows it to AES-256-GCM and P-384). `min_version =
  "1.3"` restricts it to TLS 1.3.
- The server certificate is always verified, against `ca_file` or the OS
  roots, and its name is always checked against `host` (or `server_name`).
  SNI is always sent. There is no option to turn verification off.
- A client certificate and key give mutual TLS. The key file must be a
  secret file (mode `0600` on Unix).
- **UDP is lossy and unencrypted**: datagrams are dropped silently when the
  network or the receiver is busy, and nothing tells Palisade. The server
  warns at start-up when a destination uses it, and the API marks it
  `lossy`. Plain TCP is reliable but unencrypted; prefer TLS (ISM-1984).

## Reliability

Every destination has a durable queue on disk. An event is encoded when it
arrives and appended to the queue; a worker sends the queue in order, in
batches, and deletes messages only after the transport accepted them. When
the destination is down the worker retries with exponential backoff, and
the queue survives a server restart. When the destination comes back, the
backlog is delivered in order and nothing is lost, within the queue's age
and size limits.

Delivery over TCP and TLS is at least once: a batch whose write failed is
sent again, so a receiver can see a message twice after a reconnect. Use
the event ID (`externalId` in CEF, `palisade_event_id` in LEEF, `event_id`
in the structured data) to de-duplicate.

Messages dropped because of the age or size limit are counted and logged as
`integration.destination.dropped`. A backlog above the alert thresholds is
logged once as `integration.destination.backlog`, and
`integration.destination.backlog_cleared` when it drains.

## API

- `GET /api/v1/integrations/syslog` (`integration.view`): each destination's
  queue depth, delivered and dropped counters, last error and backlog flag.
- `POST /api/v1/integrations/syslog/{name}/test` (`integration.manage`):
  sends a synthetic `agent.started` event on a fresh connection, outside the
  queue, and returns `{ "ok": …, "detail": …, "message": … }`. The detail
  names what failed: resolution, connection, TLS handshake (for example an
  expired or wrongly named certificate) or the write. The test is audited.

## Formats

The encoders are pure functions in `palisade_proto::encode`, so an agent
sending directly to syslog produces the same bytes as the server.

### Header

RFC 5424:

```text
<132>1 2026-11-24T03:15:22.123456Z WS-0001 palisade - exec.decision [palisade@32473 type="exec.decision" outcome="blocked" host="WS-0001" severity="6" tenant="…" event_id="…"] <body>
```

`PROCID` is always nil, `MSGID` is the event type, and the timestamp is the
event time in UTC. RFC 3164 (`<132>Nov 24 03:15:22 WS-0001 palisade: <body>`)
uses the event time in UTC to the second.

### Severity and facility

`PRI` is `facility × 8 + severity`. Severities map as follows:

| Canonical | Syslog | CEF | LEEF |
|---|---|---|---|
| 0 | 7 debug | 0 | 1 |
| 1 to 3 | 6 informational | same | same |
| 4, 5 | 5 notice | same | same |
| 6, 7 | 4 warning | same | same |
| 8 | 3 error | 8 | 8 |
| 9 | 2 critical | 9 | 9 |
| 10 | 1 alert | 10 | 10 |

### JSON

The body is the event's canonical JSON (the same bytes the event store
holds), with DEL, C1 controls and U+2028/U+2029 escaped as `\uXXXX`.

### CEF

```text
CEF:0|Palisade|Palisade|<version>|<signature id>|<description>|<severity>|<extensions>
```

The signature ID is the event type's stable number from
[`events/REGISTRY.md`](../../crates/palisade-proto/events/REGISTRY.md)
(`exec.decision` is 1001). It never changes once released. The extension
mapping is documented in
[`encode/cef.rs`](../../crates/palisade-proto/src/encode/cef.rs): `rt`,
`cat`, `dvchost`, `dvc`, `duser`, `suser`, `fname`, `filePath`, `fileHash`,
`fileType`, `sproc`, `spid`, `cs1` (rule), `cs2` (policy), `cs3` (mode), `cs4`
(publisher), `cs5` (parent), `cs6` (command line), `act`, `outcome`,
`externalId`, `src`, `spt`, `dst`, `dpt`, `proto`, `dhost`, `request` and
`msg`. Header fields escape `\` and `|`; extension values escape `\` and `=`
and write line breaks as `\n` and `\r`.

### LEEF

```text
LEEF:2.0|Palisade|Palisade|<version>|<event type>|x09|devTime=…<tab>cat=…<tab>…
```

LEEF 1.0 has no delimiter field and always uses tabs. Attributes are `devTime`,
`devTimeFormat`, `cat`, `sev`, `src`, `srcPort`, `dst`, `dstPort`, `proto`,
`srcHostName`, `usrName`, `identSrc`, `filePath`, `fileName`, `fileHash`,
`policy`, `ruleName`, `resource`, `action`, `outcome` and `palisade_*` keys
(event ID and type, tenant, host ID, mode, publisher, process, PID, parent,
actor, URL, command line, description). The mapping is in
[`encode/leef.rs`](../../crates/palisade-proto/src/encode/leef.rs). LEEF has
no escaping, so the delimiter and line breaks in values become spaces.

### Key-value

Space-separated `key=value` pairs; values with spaces, `"`, `=` or `\` are
quoted with `"` and `\` escaped.

### Injection safety

No encoded message contains CR, LF, NUL, any other control character (except
the LEEF tab delimiter) or U+2028/U+2029, whatever the event holds. Header
fields are restricted to printable ASCII. A property test and a fuzz target
(`syslog_encode`) check this.

### Size

A message longer than `max_message_bytes` is shortened: command lines,
script text and admin before and after documents are cut first, in steps,
and end in `...[truncated]`. The message is then marked: `truncated="true"`
in the structured data, `cn1=1 cn1Label=truncated` in CEF,
`palisade_truncated=true` in LEEF and `truncated=true` in key-value. Only if
that is not enough is the message cut at the limit.

## Private enterprise number

The structured-data ID is `palisade@<PEN>`. Palisade has no registered IANA
private enterprise number yet, so the default is `32473`, the number RFC 5612
reserves for documentation. If your organisation has its own number, set
`pen` on each destination; SIEM parsers keyed on the SD-ID need the same
value.

## Testing with rsyslog or syslog-ng

Run a receiver in a container (name the context explicitly, for example
`docker --context <name> run …`), point a destination at it and call the
test API. The loopback tests in `crates/palisade-server/src/forward/tests.rs`
cover UDP, TCP (both framings), TLS with mutual authentication, TLS failures
(expired certificate, wrong host name, untrusted CA, missing client
certificate) and an outage with a restart that must lose nothing.
