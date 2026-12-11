# OTLP / OpenTelemetry export and local OS Event Log channel

Palisade exports canonical telemetry through two complementary standards (#200):

1. **OpenTelemetry Protocol (OTLP)** (`palisade_proto::otlp`, `palisade_server::otlp_export`):
   exports canonical events as OTLP log records, operational counters/histograms as OTLP
   metrics, and management API / policy-pipeline operations as OTLP trace spans.
2. **Local OS Event Log** (`palisade_agent::os_eventlog`): publishes endpoint events to
   dedicated Windows Event Log channels under provider `Palisade`, with deterministic
   `.man` manifest generation, hardened SDDL channel ACLs, E17 retention evidence, and
   Windows Event Forwarding (WEF) integration.

---

## 1. OTLP / OpenTelemetry export

### Deployment modes

| Mode | Behaviour |
|---|---|
| `server` (default) | The management server batches ingested events, server metrics snapshots, and trace spans per tenant and exports them to the tenant's collector. |
| `agent_direct` | Endpoints export directly to the configured collector; server-side flush is disabled (`409 Conflict`). |
| `both` | Both endpoints and the central management server export telemetry. |

### Exporter configuration

| Field | Values / Bounds | Default | Notes |
|---|---|---|---|
| `protocol` | `grpc`, `http_protobuf`, `http_json` | `http_protobuf` | Uses `application/grpc`, `application/x-protobuf`, or `application/json`. |
| `endpoint` | `https://…` (1–2048 chars) | required | Must use HTTPS; embedded userinfo, query strings, and fragments are rejected. |
| `headers` | Map of header name -> secret-ref name | `{}` | **Secret-reference names only.** Plaintext bearer/basic tokens, `pal_*` credentials, `=`, whitespace, and PEM headers are rejected. |
| `compression` | `gzip`, `none` | `gzip` | RFC 1952 gzip (`Content-Encoding: gzip`). |
| `tls.ca_pem_ref` | Optional secret-ref name | omitted | Custom root CA bundle reference. |
| `tls.client_cert_ref` | Optional secret-ref name | omitted | Mutual-TLS client certificate reference (requires `client_key_ref`). |
| `tls.client_key_ref` | Optional secret-ref name | omitted | Mutual-TLS client private key reference (requires `client_cert_ref`). |
| `timeout_secs` | `1..=300` | `10` | Per-request collector timeout. |
| `batch_max_size` | `1..=10000` | `512` | Maximum records per exported batch. |
| `batch_flush_secs` | `1..=3600` | `5` | Maximum age before flushing a partial batch. |
| `mode` | `agent_direct`, `server`, `both` | `server` | Export topology mode. |

### Management REST API

All endpoints are tenant-isolated and reuse the existing `integration.view` and
`integration.manage` RBAC permissions:

| Method | Path | Permission | Description |
|---|---|---|---|
| `GET` | `/api/v1/integrations/otlp/config` | `integration.view` | Read the tenant's OTLP exporter config (secret-ref names only). |
| `PUT` | `/api/v1/integrations/otlp/config` | `integration.manage` | Validate and store the tenant's OTLP exporter config (audited). |
| `POST` | `/api/v1/integrations/otlp/test` | `integration.manage` | Send a synthetic `agent.started` probe to the collector (audited). |
| `POST` | `/api/v1/integrations/otlp/flush` | `integration.manage` | Flush queued logs, metrics snapshots, and trace spans (audited). |
| `GET` | `/api/v1/integrations/otlp/metrics` | `integration.view` | Inspect the tenant's current server OTLP metrics payload. |
| `GET` | `/api/v1/integrations/otlp/status` | `integration.view` | Inspect queue depth, batch/event counters, and last transport error. |

### Canonical event to OTLP `LogRecord` mapping

`palisade_proto::otlp::logs` maps every canonical `Event` deterministically into OTLP/JSON
and OTLP/protobuf (`ExportLogsServiceRequest`):

- **Timestamps**: `timeUnixNano` from `event.ts`; `observedTimeUnixNano` from the
  producer's injectable clock.
- **Body**: canonical JSON (`Event::to_canonical_json()`) by default, or concise summary
  (`[event_type] outcome: description`).
- **Resource attributes**: `service.name`, `service.version`, `service.instance.id`,
  `host.name`, `host.id`, `os.type`, `host.arch`, `palisade.tenant.id`.
- **OpenTelemetry semantic convention attributes**:
  - Host & OS: `host.name`, `host.id`, `os.type`
  - Process: `process.pid`, `process.executable.path`, `process.command_line`,
    `process.parent_pid`
  - User: `user.name`, `user.id`
  - File: `file.path`, `file.name`
  - Network: `network.peer.address`, `server.port`
- **Palisade attributes**: `palisade.event.id`, `palisade.event.type`, `palisade.category`,
  `palisade.action`, `palisade.rule.id`, `palisade.policy.id`, `palisade.policy.version`,
  `palisade.outcome`, `palisade.mode`, `palisade.tenant.id`.

#### Severity mapping

| Canonical Severity | OTLP `severityNumber` | OTLP `severityText` | Windows Event Level |
|---|---|---|---|
| `0` | `5` | `DEBUG` | `5` (`win:Verbose`) |
| `1..=3` | `9` | `INFO` | `4` (`win:Informational`) |
| `4..=5` | `10` | `INFO2` | `4` (`win:Informational`) |
| `6..=7` | `13` | `WARN` | `3` (`win:Warning`) |
| `8` | `17` | `ERROR` | `2` (`win:Error`) |
| `9` | `21` | `FATAL` | `1` (`win:Critical`) |
| `10` | `22` | `FATAL2` | `1` (`win:Critical`) |

### Metrics catalogue

- **Agent metrics** (`build_agent_metrics_request`):
  - `palisade.agent.decisions.total` (cumulative monotonic `Sum`, attributes `palisade.outcome`, `palisade.category`)
  - `palisade.agent.decision.latency` (`Histogram`, unit `ms`)
  - `palisade.agent.cache.hit_rate` (`Gauge`, unit `1`)
  - `palisade.agent.spool.size` (`Gauge`, unit `By`)
  - `palisade.agent.spool.events` (`Gauge`, unit `{event}`)
  - `palisade.agent.events.dropped` (monotonic `Sum`)
  - `palisade.agent.events.throttled` (monotonic `Sum`)
  - `palisade.agent.driver.health` (`Gauge`, `1` = healthy, `0` = degraded)
  - `palisade.agent.cpu.utilization` (`Gauge`, unit `%`)
  - `palisade.agent.memory.usage` (`Gauge`, unit `By`)
- **Server metrics** (`build_server_metrics_request`):
  - `palisade.server.ingest.rate` (`Gauge`, unit `{event}/s`)
  - `palisade.server.ingest.events.total` (monotonic `Sum`)
  - `palisade.server.export.queue_depth` (`Gauge`, attribute `palisade.destination`)
  - `palisade.server.api.latency` (`Histogram`, unit `ms`)
  - `palisade.server.db.pool.connections` (`Gauge`, attribute `state` = `active` | `idle` | `max`)
  - `palisade.server.alert.evaluations.total` (monotonic `Sum`)
  - `palisade.server.alert.matches.total` (monotonic `Sum`)

### Traces

`palisade_proto::otlp::traces` models distributed spans (`ExportTraceServiceRequest`) for:
- **Server API requests** (`api_request_span`, `SpanKind::Server`): records
  `http.request.method`, `http.route`, `http.response.status_code`, `palisade.tenant.id`,
  and `palisade.request.id`.
- **Policy compile/deploy pipelines** (`policy_pipeline_span`, `SpanKind::Internal`):
  links parent/child stages (`policy.compile` -> `policy.deploy`) with
  `palisade.policy.id`, `palisade.policy.version`, `palisade.pipeline.stage`,
  `palisade.pipeline.item_count`, and `palisade.deploy.ring`.

### OpenTelemetry Collector guide

Example OpenTelemetry Collector (`otelcol`) configuration receiving OTLP over TLS on both
gRPC (`4317`) and HTTP (`4318`) with bearer token verification:

```yaml
extensions:
  bearertokenauth:
    token: "${env:PALISADE_OTLP_COLLECTOR_TOKEN}"

receivers:
  otlp:
    protocols:
      grpc:
        endpoint: 0.0.0.0:4317
        auth:
          authenticator: bearertokenauth
        tls:
          cert_file: /etc/otelcol/tls/server.crt
          key_file: /etc/otelcol/tls/server.key
          client_ca_file: /etc/otelcol/tls/client-ca.crt
      http:
        endpoint: 0.0.0.0:4318
        auth:
          authenticator: bearertokenauth
        tls:
          cert_file: /etc/otelcol/tls/server.crt
          key_file: /etc/otelcol/tls/server.key
          client_ca_file: /etc/otelcol/tls/client-ca.crt

processors:
  memory_limiter:
    check_interval: 5s
    limit_mib: 512
  batch:
    send_batch_size: 512
    timeout: 5s

exporters:
  otlphttp/downstream:
    endpoint: https://observability.internal.example:4318
    compression: gzip

service:
  extensions: [bearertokenauth]
  pipelines:
    logs:
      receivers: [otlp]
      processors: [memory_limiter, batch]
      exporters: [otlphttp/downstream]
    metrics:
      receivers: [otlp]
      processors: [memory_limiter, batch]
      exporters: [otlphttp/downstream]
    traces:
      receivers: [otlp]
      processors: [memory_limiter, batch]
      exporters: [otlphttp/downstream]
```

Configure the Palisade tenant to target the collector using a secret reference name (never
a raw token):

```json
{
  "protocol": "http_protobuf",
  "endpoint": "https://otel.internal.example:4318",
  "headers": {
    "Authorization": "otlp-collector-bearer"
  },
  "compression": "gzip",
  "tls": {
    "ca_pem_ref": "otlp-collector-ca",
    "client_cert_ref": "otlp-client-cert",
    "client_key_ref": "otlp-client-key"
  },
  "timeout_secs": 10,
  "batch_max_size": 512,
  "batch_flush_secs": 5,
  "mode": "server"
}
```

---

## 2. Local OS Event Log channel

### Provider and channels

The endpoint agent publishes structured Windows Event Log records under provider
`Palisade` (`{8A4E7C10-5F3B-4D2A-9B81-7C3E2A1F0401}`):

| Channel | Type | Default state | Default max size | Retention | Purpose |
|---|---|---|---|---|---|
| `Palisade/Operational` | Operational | Enabled | 100 MiB | `OverwriteAsNeeded` | Enforcement decisions, approvals, elevation, containment, identity, and operational events. |
| `Palisade/Admin` | Admin | Enabled | 100 MiB | `OverwriteAsNeeded` | Agent lifecycle, health, pipeline drops/throttling, policy activation/integrity, and tamper alerts. |
| `Palisade/Debug` | Analytic | **Disabled** | 100 MiB | `OverwriteAsNeeded` | Verbose analytic diagnostics (`exec.origin_check`, `policy.native_diagnostic`). |
| `Application` (fallback) | OS Classic | Optional per event type | OS-managed | OS-managed | Mutually-exclusive per-event-type fallback under source `Palisade`. |

Routing between `Palisade/*` channels and the `Application` fallback is **mutually
exclusive per event type**: routing an event type to `Application` guarantees it is
written only once and never duplicated into `Palisade/Operational` or `Palisade/Admin`.

### Channel ACL, payload bounds, E17 retention evidence, and TraceLogging

- **Hardened SDDL ACL**: every Palisade channel restricts write/clear (`0x7`) exclusively
  to the Palisade Agent service SID (`NT SERVICE\PalisadeAgent`,
  `S-1-5-80-3139157870-2983391045-3678747466-658725712-1809340420`) and grants read-only
  (`0x1`) access to Built-in Administrators (`BA`) and Event Log Readers (`S-1-5-32-573`):

  ```text
  O:BAG:SYD:(A;;0x7;;;S-1-5-80-3139157870-2983391045-3678747466-658725712-1809340420)(A;;0x1;;;BA)(A;;0x1;;;S-1-5-32-573)
  ```

  Standard users, Event Log Readers, and Administrators cannot write forged events or clear
  the channels.
- **Named EventData & 31 KiB payload cap**: each record writes structured named fields
  (`EventUuid`, `EventType`, `Category`, `Action`, `Outcome`, `Severity`, `Mode`,
  `TenantId`, `HostId`, `HostName`, `UserName`, `UserSid`, `ProcessPid`, `ProcessPath`,
  `FilePath`, `RuleId`, `PolicyVersion`, `Description`, `PayloadTruncated`, `Payload`).
  The canonical JSON `Payload` field is truncated safely on a UTF-8 character boundary at
  **31 KiB (31,744 bytes)** with `...[truncated]` so records never exceed the Windows Event
  Log record size limit.
- **Auto-backup & E17 retention evidence**: channels support optional `auto_backup`
  rollover archiving and emit an E17 retention-evidence snapshot
  (`palisade.e17.os_eventlog_retention.v1`) recording enablement, effective size vs.
  minimum requirement, record counts, oldest/newest record timestamps, archive rollover
  count, ACL compliance, and any active `Application` fallback routes.
- **Diagnostic TraceLogging**: low-level agent diagnostics are separated onto the
  off-by-default ETW TraceLogging provider `Palisade-Agent-Trace`
  (`{9C2F1B30-7A4D-4E81-A612-5D4F8E2B0902}`).

### Instrumentation manifest registration

`palisade_agent::os_eventlog::manifest::generate_manifest_xml` emits a deterministic
Windows Instrumentation Manifest (`.man`) verified by `validate_manifest_xml`. Install on
Windows with:

```powershell
wevtutil im Palisade.man /rf:"%ProgramFiles%\Palisade\palisade-agent.exe" /mf:"%ProgramFiles%\Palisade\palisade-agent.exe"
```

### Event Viewer query XML sample

Filter `Palisade/Operational` and `Palisade/Admin` for Warning, Error, and Critical events
(`Level <= 3`):

```xml
<QueryList>
  <Query Id="0" Path="Palisade/Operational">
    <Select Path="Palisade/Operational">*[System[Level&lt;=3]]</Select>
    <Select Path="Palisade/Admin">*[System[Level&lt;=3]]</Select>
  </Query>
</QueryList>
```

### Windows Event Forwarding (WEF) subscription XML sample

Use `palisade_agent::os_eventlog::wef::render_wef_subscription_xml` to generate a ready-to-import
WEF subscription XML file (including the OS-required subscription schema namespace URI) and
register it on a Windows Event Collector with `wecutil cs palisade-wef.xml`:

```xml
<?xml version="1.0" encoding="utf-8"?>
<!-- Generated verbatim with the OS subscription schema namespace by
     palisade_agent::os_eventlog::wef::render_wef_subscription_xml() -->
<Subscription xmlns="http://schemas.example.invalid/2006/03/windows/events/subscription">
  <SubscriptionId>Palisade-Endpoint-Events</SubscriptionId>
  <SubscriptionType>SourceInitiated</SubscriptionType>
  <Description>Forwards Palisade Operational and Admin endpoint events over HTTPS.</Description>
  <Enabled>true</Enabled>
  <Uri>http://schemas.dmtf.org/wbem/wsman/1/windows/EventLog</Uri>
  <ConfigurationMode>MinLatency</ConfigurationMode>
  <Query><![CDATA[
<QueryList>
  <Query Id="0" Path="Palisade/Operational">
    <Select Path="Palisade/Operational">*</Select>
    <Select Path="Palisade/Admin">*</Select>
  </Query>
</QueryList>
]]></Query>
  <ReadExistingEvents>false</ReadExistingEvents>
  <TransportName>HTTPS</TransportName>
  <ContentFormat>RenderedText</ContentFormat>
  <Locale Language="en-US" />
  <LogFile>ForwardedEvents</LogFile>
  <AllowedSourceDomainComputers>O:NSG:NSD:(A;;GA;;;DC)(A;;GA;;;NS)</AllowedSourceDomainComputers>
</Subscription>
```

---

## 3. Pinned Windows Event ID table

Every canonical Palisade event type maps to an immutable numeric Event ID (`1001`–`1085`),
pinned by unit test `os_eventlog::tests::pinned_event_id_stability_table_never_changes`.
Existing Event IDs are never renumbered.

| Event ID | Canonical Event Type | Default Channel | Default Level |
|---:|---|---|---|
| 1001 | `exec.decision` | `Palisade/Operational` | Informational |
| 1002 | `library.decision` | `Palisade/Operational` | Informational |
| 1003 | `driver.decision` | `Palisade/Operational` | Informational |
| 1004 | `script.decision` | `Palisade/Operational` | Informational |
| 1005 | `installer.decision` | `Palisade/Operational` | Informational |
| 1006 | `packaged_app.decision` | `Palisade/Operational` | Informational |
| 1007 | `com.decision` | `Palisade/Operational` | Informational |
| 1008 | `exec.origin_check` | `Palisade/Debug` | Informational |
| 1009 | `policy.applied` | `Palisade/Admin` | Informational |
| 1010 | `policy.failed` | `Palisade/Admin` | Warning |
| 1011 | `policy.activated` | `Palisade/Admin` | Informational |
| 1012 | `agent.started` | `Palisade/Admin` | Informational |
| 1013 | `agent.stopped` | `Palisade/Admin` | Informational |
| 1014 | `agent.health` | `Palisade/Admin` | Informational |
| 1015 | `agent.tamper` | `Palisade/Admin` | Critical |
| 1016 | `agent.throttled` | `Palisade/Admin` | Informational |
| 1017 | `agent.dropped` | `Palisade/Admin` | Warning |
| 1018 | `agent.clock_unsynced` | `Palisade/Admin` | Informational |
| 1019 | `process.created` | `Palisade/Operational` | Informational |
| 1020 | `script.block_logged` | `Palisade/Operational` | Informational |
| 1021 | `script.language_audit` | `Palisade/Operational` | Informational |
| 1022 | `containment.decision` | `Palisade/Operational` | Informational |
| 1023 | `device.attached` | `Palisade/Operational` | Informational |
| 1024 | `device.detached` | `Palisade/Operational` | Informational |
| 1025 | `storage.decision` | `Palisade/Operational` | Informational |
| 1026 | `network.app.decision` | `Palisade/Operational` | Informational |
| 1027 | `network.host.decision` | `Palisade/Operational` | Informational |
| 1028 | `web.decision` | `Palisade/Operational` | Informational |
| 1029 | `elevation.requested` | `Palisade/Operational` | Informational |
| 1030 | `elevation.decision` | `Palisade/Operational` | Informational |
| 1031 | `elevation.ended` | `Palisade/Operational` | Informational |
| 1032 | `approval.requested` | `Palisade/Operational` | Informational |
| 1033 | `approval.decided` | `Palisade/Operational` | Informational |
| 1034 | `exception.created` | `Palisade/Operational` | Informational |
| 1035 | `exception.changed` | `Palisade/Operational` | Informational |
| 1036 | `exception.removed` | `Palisade/Operational` | Informational |
| 1037 | `exception.expired` | `Palisade/Operational` | Informational |
| 1038 | `otp.session.started` | `Palisade/Operational` | Warning |
| 1039 | `otp.session.ended` | `Palisade/Operational` | Informational |
| 1040 | `admin.action` | `Palisade/Operational` | Informational |
| 1041 | `admin.login` | `Palisade/Operational` | Informational |
| 1042 | `admin.login_failed` | `Palisade/Operational` | Informational |
| 1043 | `identity.logon` | `Palisade/Operational` | Informational |
| 1044 | `identity.logon_failed` | `Palisade/Operational` | Informational |
| 1045 | `identity.local_group.changed` | `Palisade/Operational` | Warning |
| 1046 | `identity.group.changed` | `Palisade/Operational` | Warning |
| 1047 | `detection.log_cleared` | `Palisade/Admin` | Critical |
| 1048 | `detection.audit_policy_changed` | `Palisade/Admin` | Warning |
| 1049 | `integrity.fim.changed` | `Palisade/Operational` | Informational |
| 1050 | `compliance.probe.result` | `Palisade/Operational` | Informational |
| 1051 | `policy.signature.invalid` | `Palisade/Admin` | Critical |
| 1052 | `policy.rollback_rejected` | `Palisade/Admin` | Critical |
| 1053 | `policy.target_mismatch` | `Palisade/Admin` | Error |
| 1054 | `policy.stale` | `Palisade/Admin` | Warning |
| 1055 | `policy.lkg_loaded` | `Palisade/Admin` | Warning |
| 1056 | `policy.emergency_loaded` | `Palisade/Admin` | Critical |
| 1057 | `policy.schema_unsupported` | `Palisade/Admin` | Warning |
| 1058 | `tamper.policy.rollback_suspected` | `Palisade/Admin` | Critical |
| 1059 | `learning.item` | `Palisade/Operational` | Informational |
| 1060 | `policy.mode_changed` | `Palisade/Admin` | Informational |
| 1061 | `policy.native_diagnostic` | `Palisade/Debug` | Informational |
| 1062 | `agent.chain_reset` | `Palisade/Admin` | Warning |
| 1063 | `agent.ingest.lagging` | `Palisade/Admin` | Warning |
| 1064 | `process.exited` | `Palisade/Operational` | Informational |
| 1065 | `identity.privilege.assigned` | `Palisade/Operational` | Informational |
| 1066 | `identity.account.changed` | `Palisade/Operational` | Warning |
| 1067 | `detection.service.changed` | `Palisade/Admin` | Warning |
| 1068 | `script.host.activity` | `Palisade/Operational` | Informational |
| 1069 | `credential.access.denied` | `Palisade/Operational` | Error |
| 1070 | `credential.access.detected` | `Palisade/Operational` | Warning |
| 1071 | `credential.lsass_access` | `Palisade/Operational` | Error |
| 1072 | `credential.lure.used` | `Palisade/Operational` | Critical |
| 1073 | `boot.tamper.denied` | `Palisade/Admin` | Critical |
| 1074 | `privilege.admin_removed` | `Palisade/Operational` | Warning |
| 1075 | `privilege.admin_restored` | `Palisade/Operational` | Warning |
| 1076 | `privilege.group_change_reverted` | `Palisade/Operational` | Error |
| 1077 | `privilege.account_creation_reverted` | `Palisade/Operational` | Error |
| 1078 | `web.denied` | `Palisade/Operational` | Informational |
| 1079 | `web.redirected` | `Palisade/Operational` | Informational |
| 1080 | `web.allowed` | `Palisade/Operational` | Informational |
| 1081 | `web.request.created` | `Palisade/Operational` | Informational |
| 1082 | `browser.extension.blocked` | `Palisade/Operational` | Informational |
| 1083 | `browser.extension.allowed` | `Palisade/Operational` | Informational |
| 1084 | `browser.extension.audited` | `Palisade/Operational` | Informational |
| 1085 | `browser.extension.tampered` | `Palisade/Operational` | Error |
