# Palisade on Microsoft Azure — Deployment Guide

This guide walks platform administrators through building, deploying, bootstrapping, hardening, verifying, and upgrading self-hosted Palisade on **Microsoft Azure Container Apps** using the Bicep templates and scripts under `deploy/azure/`.

Every deployment is **idempotent**: re-running `deploy.sh`, `Deploy-PalisadeAzure.ps1`, or `az deployment group create` converges only changed resources (such as promoting a new `@sha256` container image digest).

## 1. What gets deployed

![Palisade on Microsoft Azure logical architecture](diagrams/export/01-logical-architecture.png)

One Azure resource group holds one isolated Palisade environment (`dev`, `test`, or `prod`).

| Layer | Resources (`deploy/azure/main.bicep`) | Security & Availability Posture |
|---|---|---|
| **Networking** | VNet `palisade-<env>-vnet` (`10.70.0.0/16`), 3 subnets (`apps /23`, `postgres /24`, `private-endpoints /24`), NSGs `pg-nsg` & `pe-nsg`, Private DNS Zones | PostgreSQL has **no public IP** (`publicNetworkAccess: Disabled`); `pg-nsg` allows TCP `5432` ONLY from `apps-subnet`; `pe-nsg` allows TCP `443` ONLY from `apps-subnet` |
| **Compute** | Container Apps Environment `palisade-<env>-apps` (Workload Profiles), `palisade-<env>-admin` (`:8443` TLS), `palisade-<env>-agent` (`:8444` TCP mTLS passthrough) | Distroless non-root (`65532:65532`), `allowInsecure: false`, `0600` secret-mode initContainer, Startup/Liveness/Readiness probes, immutable `@sha256` image pin |
| **Database** | Azure Database for PostgreSQL Flexible Server v16 (`palisade-<env>-pg-<hash>`) | Private VNet-integrated, `require_secure_transport=ON`, `ssl_min_protocol_version=TLSv1.2`, two-role split (`palisade_owner` + `palisade_app`), `FORCE ROW LEVEL SECURITY` |
| **Storage** | Storage Account `pal<env>st<hash>`, private containers `palisade-updates` and `palisade-audit-archive` | `allowSharedKeyAccess: false`, `allowBlobPublicAccess: false`, `allowCrossTenantReplication: false`, `defaultAction: Deny`, 14d soft delete, versioning, container-scoped `storage-mi` RBAC |
| **Registry (Companion)** | Private ACR (`deploy/azure/acr.bicep`) | `adminUserEnabled: false`, pulled via `palisade-<env>-acr-pull` Managed Identity (`AcrPull` only) |
| **Key Vault (Companion)** | Purge-protected Key Vault Premium (`deploy/azure/key-vault.bicep`) | RBAC-only (`enableRbacAuthorization: true`), 90d soft delete, purge protection, `AuditEvent` diagnostics, `palisade-<env>-kv-secrets` MI |
| **Observability** | Log Analytics Workspace (`palisade-<env>-logs`) + Application Insights (`palisade-<env>-ai`) | 90–730d retention, Container Apps console/system logs, PostgreSQL logs, Blob Read/Write/Delete logs, Key Vault `AuditEvent` |

---

## 2. Prerequisites and workstation tooling

### Azure subscription and region

- An active Azure subscription in your Microsoft Entra ID tenant.
- Recommended Australian regions: **`australiaeast`** (Sydney — full Availability Zone support for Container Apps, PostgreSQL Flexible Server `ZoneRedundant` HA, and Key Vault Premium HSM) or **`australiasoutheast`** (Melbourne).
- Required resource providers (auto-registered by `deploy.sh`): `Microsoft.App`, `Microsoft.DBforPostgreSQL`, `Microsoft.Storage`, `Microsoft.Network`, `Microsoft.OperationalInsights`, `Microsoft.Insights`, `Microsoft.ContainerRegistry`, `Microsoft.KeyVault`, `Microsoft.ManagedIdentity`.

### Workstation CLI tools

| Tool | Minimum Version | Install (macOS) | Install (Windows) |
|---|---|---|---|
| Azure CLI (`az`) | `2.65+` | `brew install azure-cli` | `winget install Microsoft.AzureCLI` |
| Bicep CLI (`az bicep`) | `0.30+` | `az bicep install` | `az bicep install` |
| `jq` (Bash scripts) | `1.6+` | `brew install jq` | N/A (use PowerShell 7) |
| `openssl` | `3.x` | Built-in / Homebrew | N/A (or Git Bash / WSL) |
| PowerShell 7 (`pwsh`) | `7.4+` | `brew install --cask powershell` | `winget install Microsoft.PowerShell` |

Sign in and verify the active tenant and subscription:

```bash
az login --tenant <tenant-guid>
az account set --subscription <subscription-guid>
az account show --query "{name:name, id:id, tenantId:tenantId, user:user.name}" -o table
```

---

## 3. Azure RBAC roles required

| Mode | Deployment-Time Role on Resource Group | Runtime Workload Roles |
|---|---|---|
| **Recommended (Least-Privilege Managed Identities)** | **Contributor** + **Role Based Access Control Administrator** (or **Owner**) | Zero control-plane roles. Workloads hold only scoped `AcrPull`, container-scoped `Storage Blob Data Contributor`, and `Key Vault Secrets User`. |
| **Separate Security Team RBAC** | Platform team runs `main.bicep` with `acrName=''` / `keyVaultName=''`; Security team applies the 3 data-plane role assignments independently | Same strict runtime least privilege. |

See [Threat Model & Least Privilege](threat-model.md#3-least-privilege-azure-rbac-matrix) for exact Role Definition GUIDs and scopes.

---

## 4. Building and pinning the container image

![Palisade on Microsoft Azure build, Bicep IaC and safe upgrade pipeline](diagrams/export/05-deployment-pipeline.png)

Use `deploy/azure/acr-build.yaml` with **`az acr run`** (Docker BuildKit) to compile `palisade-server` natively on `linux/amd64` inside Azure—no local Docker daemon or QEMU emulation is needed:

```bash
# 1. Provision the private ACR (admin user disabled)
ACR_NAME=$(az deployment group create \
  -g rg-palisade-prod \
  -n palisade-prod-acr \
  -f deploy/azure/acr.bicep \
  -p environmentName=prod location=australiaeast skuName=Premium \
  --query properties.outputs.acrName.value -o tsv)

# 2. Build linux/amd64 distroless image in ACR using BuildKit
COMMIT_SHA=$(git rev-parse --short=7 HEAD)
TAG="0.1.0-${COMMIT_SHA}"

az acr run \
  --registry "$ACR_NAME" \
  --resource-group rg-palisade-prod \
  --file deploy/azure/acr-build.yaml \
  --platform linux/amd64 \
  --set "TAG=${TAG}" \
  --set "TARGET=distroless" \
  .

# 3. Resolve and pin the immutable @sha256 digest (never deploy :latest)
ACR_SERVER=$(az acr show -g rg-palisade-prod -n "$ACR_NAME" --query loginServer -o tsv)
DIGEST=$(az acr repository show --name "$ACR_NAME" --image "palisade-server:${TAG}" --query digest -o tsv)
export PALISADE_AZURE_IMAGE="${ACR_SERVER}/palisade-server@${DIGEST}"
echo "Pinned image: $PALISADE_AZURE_IMAGE"
```

---

## 5. Preparing PKI certificates and secret files

`palisade-server check-config` verifies that `tls.cert_file` contains Subject Alternative Names (SANs) matching **both** `adminPublicHostname` and `agentPublicHostname`.

For evaluation or staging, generate a P-384 Root CA, Agent Issuing CA, SAN-matched server certificate, and `0600` database passwords:

```bash
./deploy/scripts/bootstrap-pki.sh \
  --out-dir ./palisade-secrets \
  --admin-host palisade-admin.corp.example \
  --agent-host palisade-agent.corp.example
```

For production, issue `tls/server.crt` and `tls/server.key` from your enterprise PKI (AD CS, HashiCorp Vault, or DigiCert/Sectigo for public endpoints) using ECDSA P-384 if enabling `tlsProfile = 'asd-strict'`, and store master copies inside your purge-protected Azure Key Vault (`deploy/azure/key-vault.bicep`).

---

## 6. First-time deployment

### Standard production deployment (Bash)

```bash
# Preview changes first with --what-if
./deploy/azure/deploy.sh \
  --resource-group rg-palisade-prod \
  --location australiaeast \
  --environment prod \
  --admin-host palisade-admin.corp.example \
  --agent-host palisade-agent.corp.example \
  --secrets-dir ./palisade-secrets \
  --build-image \
  --what-if

# Apply and run 14-point post-deployment verification
./deploy/azure/deploy.sh \
  --resource-group rg-palisade-prod \
  --location australiaeast \
  --environment prod \
  --admin-host palisade-admin.corp.example \
  --agent-host palisade-agent.corp.example \
  --secrets-dir ./palisade-secrets \
  --build-image
```

### Standard production deployment (PowerShell 7)

```powershell
./deploy/azure/Deploy-PalisadeAzure.ps1 `
  -ResourceGroupName rg-palisade-prod `
  -Location australiaeast `
  -EnvironmentName prod `
  -AdminHost palisade-admin.corp.example `
  -AgentHost palisade-agent.corp.example `
  -SecretsDir ./palisade-secrets `
  -BuildImage
```

### High-assurance / PROTECTED deployment

Pass `--protected` (Bash) or `-Protected` (PowerShell) to activate all IRAP / ISM hardening switches in one command:

- `internalIngressOnly = true` (removes public Container Apps IP; front via Hub Front Door Premium WAF + Hub Standard LB TCP passthrough)
- `zoneRedundantContainerApps = true`
- `enablePrivateEndpoints = true` (Blob PE + Key Vault PE; disables public storage access)
- `tlsProfile = 'asd-strict'` (`AES-256-GCM-SHA384` + `P-384` only)
- `postgresSkuName = 'Standard_D2ds_v4'`, `postgresSkuTier = 'GeneralPurpose'`, `postgresHighAvailabilityMode = 'ZoneRedundant'`, `postgresBackupRetentionDays = 35`, `postgresGeoRedundantBackup = 'Enabled'`
- `logRetentionInDays = 365`
- Auto-provisions purge-protected Key Vault Premium (`deploy/azure/key-vault.bicep`) and Premium ACR.

### Post-deploy PostgreSQL two-role bootstrap and first admin

Because PostgreSQL has `publicNetworkAccess: Disabled`, connect from a VNet jump host via **Azure Bastion** (see [First-Run Admin Bootstrap](first-run-admin-bootstrap.md)):

1. Run `deploy/scripts/bootstrap-postgres.sh` once as `pgbootstrapadmin` to create `palisade_runtime`, `palisade_owner`, `palisade_app`, and the `palisade` database.
2. Run `palisade-server migrate up --config <path>` as `palisade_owner`, then `palisade-server migrate verify --config <path>`.
3. Create the break-glass Super Admin with `palisade-server create-admin --config <path> --tenant <uuid7> --username breakglass-admin --email secops@corp.example --password-file <0600-file>`.

---

## 7. Post-deployment verification (14-point check)

Run `verify.sh` (or `Test-PalisadeAzure.ps1`) after every initial deployment and upgrade:

```bash
./deploy/azure/verify.sh --resource-group rg-palisade-prod --environment prod
```

The verifier asserts:

1. PostgreSQL `publicNetworkAccess == Disabled`
2. PostgreSQL `require_secure_transport == ON`
3. PostgreSQL `ssl_min_protocol_version >= TLSv1.2`
4. `pg-nsg` enforces `DenyOtherVnetInbound`
5. `pe-nsg` enforces `DenyOtherVnetInbound`
6. Storage Account `allowSharedKeyAccess == false`
7. Storage Account `allowBlobPublicAccess == false`
8. Storage Account `networkAcls.defaultAction == Deny`
9. `palisade-<env>-admin` pinned to an immutable `@sha256` digest
10. `palisade-<env>-agent` pinned to an immutable `@sha256` digest
11. `palisade-<env>-admin` enforces `allowInsecure == false`
12. `palisade-<env>-agent` uses `transport == Tcp` (end-to-end mTLS passthrough)
13. `palisade-<env>-admin` running status is `Running`
14. `palisade-<env>-agent` running status is `Running`

Verify mTLS fail-closed behaviour on the Agent listener (a connection without a client certificate issued by `agent-ca.crt` must fail the TLS handshake):

```bash
openssl s_client -connect palisade-agent.corp.example:8444 -servername palisade-agent.corp.example </dev/null
# Expected: TLS alert "certificate required" / handshake failure
```

---

## 8. Upgrades and rollbacks

1. Build and push the new release to ACR via `az acr run --file deploy/azure/acr-build.yaml` and record the new `@sha256` digest.
2. Preview schema delta from the Bastion jump host: `palisade-server migrate status --config <path>` (exits `3` if pending).
3. Take an on-demand PostgreSQL backup or verify PITR timestamp, then run `palisade-server migrate up --config <path>` and `palisade-server migrate verify --config <path>`.
4. Re-run `deploy.sh --image <new-digest>` (first with `--what-if`, then live). Container Apps keeps the old revision live until the new revision passes Startup and Readiness probes.
5. **Rollback:** Because all Palisade migrations are forward-only expand/contract, rolling back compute simply requires re-running `deploy.sh --image <previous-sha256-digest>` (or reactivating the prior Container Apps revision).

---

## 9. Complete Bicep parameter and output reference

| Parameter | Type | Default | Description |
|---|---|---|---|
| `location` | `string` | `resourceGroup().location` | Azure region (`australiaeast` recommended) |
| `environmentName` | `string` | `'prod'` | 2–16 char environment slug |
| `image` | `string` | *(required)* | Immutable `@sha256` `palisade-server` OCI image |
| `adminPublicHostname` | `string` | *(required)* | Admin Console/API HTTPS FQDN (must match cert SAN) |
| `agentPublicHostname` | `string` | *(required)* | Agent mTLS FQDN (must match cert SAN) |
| `tlsProfile` | `string` | `'default'` | `'default'` or `'asd-strict'` (P-384 + AES-256-GCM-SHA384) |
| `tlsMinVersion` | `string` | `'1.2'` | `'1.2'` or `'1.3'` |
| `ntpServers` | `string` | `'time.windows.com,au.pool.ntp.org'` | Comma-separated SNTP servers (ISM-0988) |
| `postgresAdminUser` | `string` | `'pgbootstrapadmin'` | Initial PostgreSQL admin for one-time role bootstrap |
| `postgresRuntimeUser` | `string` | `'palisade_app'` | Non-owner `NOBYPASSRLS` runtime login |
| `postgresOwnerUser` | `string` | `'palisade_owner'` | Schema owner login (migrations only) |
| `autoMigrate` | `bool` | `false` | Apply migrations on startup (`false` recommended in prod) |
| `internalIngressOnly` | `bool` | `false` | Internal VNet ILB only (set `true` for PROTECTED/WAF) |
| `zoneRedundantContainerApps` | `bool` | `false` | Spread Container Apps across 3 AZs |
| `enablePrivateEndpoints` | `bool` | `false` | Private Endpoints for Blob + Key Vault; disables public storage |
| `postgresSkuName` | `string` | `'Standard_B2s'` | PostgreSQL SKU (`Standard_D2ds_v4` for enterprise/PROTECTED) |
| `postgresSkuTier` | `string` | `'Burstable'` | `'Burstable'`, `'GeneralPurpose'`, or `'MemoryOptimized'` |
| `postgresHighAvailabilityMode` | `string` | `'Disabled'` | `'Disabled'`, `'SameZone'`, or `'ZoneRedundant'` |
| `logRetentionInDays` | `int` | `90` | Log Analytics retention (`30`–`730`; `365`+ for ISM) |

### Key outputs

`adminFqdn`, `agentFqdn`, `postgresFqdn`, `storageAccountName`, `logAnalyticsWorkspaceId`, `appsEnvironmentStaticIp`, `vnetResourceId`, `storageIdentityPrincipalId`, `acrPullIdentityPrincipalId`, `keyVaultIdentityPrincipalId`.

---

## 10. Troubleshooting

| Symptom | Root Cause | Resolution |
|---|---|---|
| Container exits with code `2`: `host of ... is not in the subject alternative names` | `tlsServerCertPem` does not list both `adminPublicHostname` and `agentPublicHostname` as DNS SANs | Re-issue leaf certificate with both SANs and re-run `deploy.sh` |
| Container exits with code `2`: `secret file ... has mode 0644` | Secret file mounted directly without `0600` mode | Verify `secret-mode-init` initContainer completed cleanly in `ContainerAppConsoleLogs` |
| `/readyz` returns `503` with `database_role_unsafe` | Runtime user `palisade_app` is superuser, has `BYPASSRLS`, owns a schema object, or is not in `palisade_runtime` | Re-run `deploy/scripts/bootstrap-postgres.sh` and `palisade-server migrate verify` |
| `/readyz` returns `503` with `database_schema:behind` | Pending embedded `sqlx` migrations while `autoMigrate = false` | Run `palisade-server migrate up` from Bastion jump host using `palisade_owner` |
| Windows agent mTLS handshake rejected on `:8444` | Agent client cert not chained to `agentClientCaCertPem`, or an L7 proxy terminated TLS in front of `:8444` | Confirm `transport: tcp` on `palisade-<env>-agent` and verify CA bundle matches issuing CA |
| `clock_offset` / `clock_unknown` in metrics `/readyz` | Egress firewall blocking UDP `123` to configured `ntpServers` | Allow UDP `123` to internal NTP / `time.windows.com` in Azure Firewall UDR |
