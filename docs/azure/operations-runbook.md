# Palisade on Microsoft Azure — Operations Runbook

Day-2 operational procedures for monitoring, secret & certificate rotation, private PostgreSQL maintenance, audit hash-chain verification, scaling, backup/restore drills, and safe teardown of Palisade on Microsoft Azure.

## 1. Health monitoring and Log Analytics KQL queries

`palisade-server` writes structured JSON logs to `stderr`, collected automatically by `palisade-<env>-logs` (`ContainerAppConsoleLogs_CL`).

### Readiness failures and startup configuration errors

```kql
ContainerAppConsoleLogs_CL
| where ContainerAppName_s in ("palisade-prod-admin", "palisade-prod-agent")
| extend parsed = parse_json(Log_s)
| where tostring(parsed.level) in ("ERROR", "WARN")
| project TimeGenerated, ContainerAppName_s, Level=tostring(parsed.level), Target=tostring(parsed.target), Message=tostring(parsed.fields.message)
| order by TimeGenerated desc
| take 100
```

### Clock skew alerts (ISM-0988) and database role safety checks

```kql
ContainerAppConsoleLogs_CL
| where Log_s has_any ("clock_offset", "clock_unknown", "database_role_unsafe", "database_schema", "database_down")
| project TimeGenerated, ContainerAppName_s, Log_s
| order by TimeGenerated desc
```

### High-latency or 5xx API / agent requests

```kql
ContainerAppConsoleLogs_CL
| extend parsed = parse_json(Log_s)
| extend status = toint(parsed.fields.status), latency_ms = toint(parsed.fields.latency_ms)
| where status >= 500 or latency_ms > 2000
| project TimeGenerated, ContainerAppName_s, RequestId=tostring(parsed.span.request_id), Route=tostring(parsed.span.route), status, latency_ms
| order by TimeGenerated desc
```

### Key Vault AuditEvent tracking (secret access)

```kql
AzureDiagnostics
| where ResourceProvider == "MICROSOFT.KEYVAULT"
| where OperationName in ("SecretGet", "KeySign", "CertificateGet")
| project TimeGenerated, Resource, OperationName, ResultSignature, CallerIPAddress, identity_claim_oid_g
| order by TimeGenerated desc
```

---

## 2. Private PostgreSQL maintenance via Azure Bastion

`deploy.sh` applies migrations through its setup job, so an upgrade needs no jump host. For anything else (`migrate verify`, `audit verify`, `psql`), use a jump host in the VNet reached via **Azure Bastion** (protected by Entra PIM JIT), after [admitting it to the database subnet](first-run-admin-bootstrap.md#when-another-team-runs-the-database):

```bash
# 1. Confirm pending migrations (exits 0 if up to date, 3 if pending)
palisade-server migrate status --config /etc/palisade/jump-owner.toml

# 2. Apply forward-only migrations as palisade_owner
palisade-server migrate up --config /etc/palisade/jump-owner.toml

# 3. Verify migration SHA-384 checksums, FORCE RLS on every tenant table,
#    composite tenant_id foreign keys, and runtime role safety
palisade-server migrate verify --config /etc/palisade/jump-owner.toml
```

---

## 3. Verifying the tamper-evident admin audit hash chain

Schedule a weekly or monthly verification job from the Bastion jump host (or an automated Container Apps Job) and archive the signed output to `palisade-audit-archive`:

```bash
palisade-server audit verify --config /etc/palisade/jump-runtime.toml
```

Any exit code other than `0` indicates a broken hash link or out-of-band tampering in the audit table and must immediately trigger a security incident response workflow.

---

## 4. Rotating TLS certificates, Agent CA, and database passwords

### Server TLS certificate rotation (`tls.cert_file` / `tls.key_file`)

1. Issue the replacement P-384 certificate covering both `adminPublicHostname` and `agentPublicHostname` SANs.
2. Validate locally with `palisade-server check-config --config <staging-toml>` (verifies key match, chain order, and SAN coverage before touching Azure).
3. Update the Key Vault secret / `secrets-dir/tls/server.{crt,key}` and re-run `deploy.sh` with the current pinned `@sha256` digest. Container Apps rolls out a new revision with zero downtime (`Startup` + `Readiness` probes gate cutover).

### Database runtime password rotation (`palisade_app`)

1. From the Bastion jump host, rotate `palisade_app`'s password in PostgreSQL (dual-window or planned maintenance window) and update `secrets/db-runtime.password` (`chmod 0600`) and Key Vault.
2. Re-run `deploy.sh` to roll out refreshed `admin` and `agent` revisions with the updated password.
3. Verify `/readyz` returns `200` and zero `database_down` warnings appear in Log Analytics.

### Agent Issuing CA rollover

1. Append the **new** Issuing CA certificate alongside the **old** Issuing CA certificate inside `tls/agent-ca.crt` (bundle of both CAs) and deploy.
2. Roll out new agent device certificates chaining to the new Issuing CA across the Windows fleet.
3. Once 100% of enrolled devices have rotated, remove the retired CA from `tls/agent-ca.crt` and re-deploy.

---

## 5. Scaling for fleet growth

| Fleet Size | Admin Replicas (`adminMinReplicas`–`adminMaxReplicas`) | Agent Replicas (`agentMinReplicas`–`agentMaxReplicas`) | PostgreSQL Tier & `database.max_connections` |
|---|---|---|---|
| `< 1,000` endpoints | `1`–`3` (`1.0 vCPU / 2 GiB`) | `1`–`4` (`1.0 vCPU / 2 GiB`) | `Standard_B2s` (`max_connections = 16` per replica) |
| `1,000`–`10,000` endpoints | `2`–`5` (`2.0 vCPU / 4 GiB`) | `2`–`10` (`2.0 vCPU / 4 GiB`) | `Standard_D2ds_v4` `ZoneRedundant` (`max_connections = 24`) |
| `10,000`–`50,000+` endpoints | `3`–`8` (`2.0 vCPU / 4 GiB`) | `4`–`20` (`2.0 vCPU / 4 GiB`) | `Standard_D4ds_v4` or `D8ds_v4` `ZoneRedundant` + PgBouncer |

Always verify that `(adminMaxReplicas + agentMaxReplicas) * database.max_connections` stays below PostgreSQL's `max_connections` limit (leaving 20% headroom for `migrate` and admin sessions).

---

## 6. Backup and Point-in-Time Restore (PITR) drill

Run quarterly restore drills into a temporary validation server inside the same VNet:

```bash
# 1. Restore PostgreSQL Flexible Server to a point in time (new server name)
az postgres flexible-server restore \
  --resource-group rg-palisade-prod \
  --name palisade-prod-pg-drill \
  --source-server palisade-prod-pg-<hash> \
  --restore-time "2026-12-10T02:00:00Z"

# 2. From the Bastion jump host, verify schema checksums, RLS policies, and audit hash chain
palisade-server migrate verify --config /etc/palisade/drill.toml
palisade-server audit verify --config /etc/palisade/drill.toml

# 3. Record RPO/RTO evidence and delete the drill server
az postgres flexible-server delete -g rg-palisade-prod -n palisade-prod-pg-drill --yes
```

---

## 7. Safe teardown

```bash
./deploy/azure/destroy.sh --resource-group rg-palisade-dev
```

Note: Purge-protected Azure Key Vaults enter soft-deleted state for up to 90 days and cannot be permanently purged until retention expires.
